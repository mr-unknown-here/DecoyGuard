using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Xml;

namespace DecoyGuard {
public enum Verdict { Ignore, Alert, Stop }

public enum SigStatus { Unsigned, Valid, CatalogSigned, Revoked, Invalid }

public class SigInfo {
    public SigStatus Status;
    public string Publisher = "";
    public bool IsTrustedSig { get { return Status == SigStatus.Valid || Status == SigStatus.CatalogSigned; } }
}

public class BrowserWatch {
    public string Path = "";
    public string Family = "";
}

public class FileAccessEvent {
    public string File = "";
    public string ProgramPath = "";
    public string AccessMask = "";
    public string AccessText = "Opened";
    public string UserName = "";
    public int Pid;
}

public class NetRow {
    public string Proto = "";
    public string State = "";
    public string Local = "";
    public string Remote = "";
    public string Path = "";
    public string Name = "";
    public int LocalPort;
    public int RemotePort;
    public int Pid;
}

public class StartupItem {
    public string Name = "";
    public string Command = "";
    public string Path = "";
    public string TargetPath = "";
    public string Where = "";
    public string Key { get { return Where + "|" + Name + "|" + Command; } }
}

public class Folders {
    public string Windows = "";
    public string ProgramData = "";
    public string ProgramFiles = "";
    public string ProgramFilesX86 = "";
    public string LocalAppData = "";
    public string AppData = "";
    public string UserProfile = "";
}

// Pure rules only: nothing here touches Windows, so all of it is unit-testable.
public static class Logic {
    static readonly string[] CriticalSys32 = {
        "csrss", "wininit", "winlogon", "services", "lsass", "lsaiso", "smss", "svchost",
        "dwm", "fontdrvhost", "sihost", "taskhostw", "RuntimeBroker", "spoolsv", "dllhost",
        "conhost", "LogonUI", "SecurityHealthService", "SecurityHealthSystray",
        "audiodg", "ctfmon"
    };

    static readonly string[] WritableWindowsSubfolders = {
        @"Temp", @"Tasks", @"Tracing", @"Debug", @"System32\Tasks", @"System32\spool\drivers\color"
    };

    static readonly string[] DefenderNames = {
        "MsMpEng.exe", "MpCmdRun.exe", "NisSrv.exe", "MpDefenderCoreService.exe"
    };

    static readonly string[] ScriptExtensions = {
        ".vbs", ".vbe", ".js", ".jse", ".ps1", ".psm1", ".bat", ".cmd", ".hta", ".scr", ".wsf", ".wsh"
    };

    static readonly string[] CommandExtensions = {
        ".exe", ".bat", ".cmd", ".vbs", ".vbe", ".ps1", ".js", ".jse", ".hta", ".msc", ".scr", ".wsf", ".wsh"
    };

    static readonly string[] SuspiciousCmdPatterns = {
        " -enc ", " -enco", " -encodedcommand", "/enc ", "frombase64string",
        "downloadstring", "downloadfile", "invoke-expression", " iex ", "iex(",
        "-w hidden", "-windowstyle hidden", "mshta", "wscript", "cscript",
        "regsvr32 /s /i:http", "regsvr32.exe /s /i:http", "certutil -urlcache",
        "certutil.exe -urlcache", "bitsadmin /transfer", "bitsadmin.exe /transfer",
        "rundll32 javascript:", "powershell -nop -w hidden", "curl.exe http",
        "invoke-webrequest", "start-bitstransfer"
    };

    static readonly string[] BrowserFamilies = { "chrome", "edge", "brave", "firefox", "opera", "vivaldi" };

    public static string NormalizePath(string p) {
        if (string.IsNullOrEmpty(p)) return "";
        string s = p.Trim();
        if (s.StartsWith(@"\\?\", StringComparison.Ordinal)) s = s.Substring(4);
        s = s.Replace('/', '\\');
        while (s.Length > 3 && s.EndsWith("\\", StringComparison.Ordinal)) s = s.Substring(0, s.Length - 1);
        return s;
    }

    public static bool Same(string a, string b) {
        return string.Equals(NormalizePath(a), NormalizePath(b), StringComparison.OrdinalIgnoreCase);
    }

    public static bool Under(string path, string folder) {
        string np = NormalizePath(path);
        string nf = NormalizePath(folder);
        if (string.IsNullOrEmpty(np) || string.IsNullOrEmpty(nf)) return false;
        return np.StartsWith(nf.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsWindowsSystemBin(string p, Folders f) {
        string np = NormalizePath(p);
        if (string.IsNullOrEmpty(np) || f == null || string.IsNullOrEmpty(f.Windows)) return false;
        if (Same(np, f.Windows.TrimEnd('\\') + @"\explorer.exe")) return true;

        foreach (string rel in WritableWindowsSubfolders) {
            if (Under(np, f.Windows.TrimEnd('\\') + "\\" + rel)) return false;
        }

        string win = f.Windows.TrimEnd('\\');
        return Under(np, win + @"\System32")
            || Under(np, win + @"\SysWOW64")
            || Under(np, win + @"\WinSxS");
    }

    public static bool IsWindowsReader(string p, Folders f) {
        string np = NormalizePath(p);
        if (string.IsNullOrEmpty(np) || f == null || string.IsNullOrEmpty(f.Windows)) return false;
        string win = f.Windows.TrimEnd('\\');
        if (Same(np, win + @"\explorer.exe")) return true;
        string[] readers = { "SearchIndexer.exe", "SearchProtocolHost.exe", "SearchFilterHost.exe" };
        for (int i = 0; i < readers.Length; i++) {
            if (Same(np, win + @"\System32\" + readers[i])) return true;
        }
        return false;
    }

    public static bool IsDefender(string p, Folders f) {
        string np = NormalizePath(p);
        if (string.IsNullOrEmpty(np) || f == null) return false;
        string pfDef = string.IsNullOrEmpty(f.ProgramFiles) ? "" : f.ProgramFiles.TrimEnd('\\') + @"\Windows Defender";
        string pdPlat = string.IsNullOrEmpty(f.ProgramData) ? "" : f.ProgramData.TrimEnd('\\') + @"\Microsoft\Windows Defender\Platform";
        for (int i = 0; i < DefenderNames.Length; i++) {
            string name = DefenderNames[i];
            if (pfDef != "" && Same(np, pfDef + "\\" + name)) return true;
            if (pdPlat != "" && Under(np, pdPlat) && np.EndsWith("\\" + name, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    // Killing these can crash Windows or leave security services broken.
    public static bool IsCritical(string p, Folders f) {
        string np = NormalizePath(p);
        if (string.IsNullOrEmpty(np) || f == null) return false;
        if (IsDefender(np, f)) return true;
        if (string.IsNullOrEmpty(f.Windows)) return false;
        string win = f.Windows.TrimEnd('\\');
        if (Same(np, win + @"\explorer.exe")) return true;
        for (int i = 0; i < CriticalSys32.Length; i++) {
            string name = CriticalSys32[i] + ".exe";
            if (Same(np, win + @"\System32\" + name) || Same(np, win + @"\SysWOW64\" + name)) return true;
        }
        string[] shellHosts = { "SearchHost.exe", "StartMenuExperienceHost.exe", "ShellExperienceHost.exe" };
        for (int i = 0; i < shellHosts.Length; i++) {
            if (Under(np, win + @"\SystemApps") && np.EndsWith("\\" + shellHosts[i], StringComparison.OrdinalIgnoreCase)) return true;
            if (!string.IsNullOrEmpty(f.ProgramFiles) && Under(np, f.ProgramFiles.TrimEnd('\\') + @"\WindowsApps")
                && np.EndsWith("\\" + shellHosts[i], StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    static bool PublisherMatches(SigInfo sig, string expectedSubstr) {
        if (sig == null || sig.Status != SigStatus.Valid) return false;
        if (string.IsNullOrEmpty(sig.Publisher)) return false;
        return sig.Publisher.IndexOf(expectedSubstr, StringComparison.OrdinalIgnoreCase) >= 0;
    }

    public static bool IsCloudSyncReader(string p, SigInfo sig, Folders f) {
        string np = NormalizePath(p);
        if (string.IsNullOrEmpty(np) || sig == null || sig.Status != SigStatus.Valid) return false;
        if (np.EndsWith(@"\OneDrive.exe", StringComparison.OrdinalIgnoreCase) && PublisherMatches(sig, "Microsoft")) return true;
        if (np.EndsWith(@"\Dropbox.exe", StringComparison.OrdinalIgnoreCase) && PublisherMatches(sig, "Dropbox")) return true;
        if (np.EndsWith(@"\GoogleDriveFS.exe", StringComparison.OrdinalIgnoreCase) && PublisherMatches(sig, "Google")) return true;
        return false;
    }

    static string ExpectedPublisherForFamily(string family) {
        if (string.Equals(family, "chrome", StringComparison.OrdinalIgnoreCase)) return "Google";
        if (string.Equals(family, "edge", StringComparison.OrdinalIgnoreCase)) return "Microsoft";
        if (string.Equals(family, "brave", StringComparison.OrdinalIgnoreCase)) return "Brave";
        if (string.Equals(family, "firefox", StringComparison.OrdinalIgnoreCase)) return "Mozilla";
        if (string.Equals(family, "opera", StringComparison.OrdinalIgnoreCase)) return "Opera";
        if (string.Equals(family, "vivaldi", StringComparison.OrdinalIgnoreCase)) return "Vivaldi";
        return "";
    }

    static bool MatchesBrowserPath(string procPath, string family, Folders f) {
        string np = NormalizePath(procPath);
        if (string.IsNullOrEmpty(np) || f == null) return false;
        string[] roots = { f.ProgramFiles, f.ProgramFilesX86, f.LocalAppData };

        if (string.Equals(family, "opera", StringComparison.OrdinalIgnoreCase)) {
            if (!np.EndsWith(@"\opera.exe", StringComparison.OrdinalIgnoreCase)) return false;
            if (np.IndexOf(@"\Opera\", StringComparison.OrdinalIgnoreCase) < 0
                && np.IndexOf(@"\Opera GX\", StringComparison.OrdinalIgnoreCase) < 0) return false;
            for (int i = 0; i < roots.Length; i++) {
                if (!string.IsNullOrEmpty(roots[i]) && Under(np, roots[i])) return true;
            }
            return false;
        }

        string suffix = "";
        if (string.Equals(family, "chrome", StringComparison.OrdinalIgnoreCase)) suffix = @"\Google\Chrome\Application\chrome.exe";
        else if (string.Equals(family, "edge", StringComparison.OrdinalIgnoreCase)) suffix = @"\Microsoft\Edge\Application\msedge.exe";
        else if (string.Equals(family, "brave", StringComparison.OrdinalIgnoreCase)) suffix = @"\BraveSoftware\Brave-Browser\Application\brave.exe";
        else if (string.Equals(family, "firefox", StringComparison.OrdinalIgnoreCase)) suffix = @"\Mozilla Firefox\firefox.exe";
        else if (string.Equals(family, "vivaldi", StringComparison.OrdinalIgnoreCase)) suffix = @"\Vivaldi\Application\vivaldi.exe";
        else return false;

        for (int i = 0; i < roots.Length; i++) {
            if (!string.IsNullOrEmpty(roots[i]) && Same(np, roots[i].TrimEnd('\\') + suffix)) return true;
        }
        return false;
    }

    public static bool IsMatchingVerifiedBrowser(string procPath, SigInfo sig, string family, Folders f) {
        string expectedPub = ExpectedPublisherForFamily(family);
        if (expectedPub == "") return false;
        if (!PublisherMatches(sig, expectedPub)) return false;
        return MatchesBrowserPath(procPath, family, f);
    }

    public static bool IsAnyVerifiedBrowser(string procPath, SigInfo sig, Folders f) {
        for (int i = 0; i < BrowserFamilies.Length; i++) {
            if (IsMatchingVerifiedBrowser(procPath, sig, BrowserFamilies[i], f)) return true;
        }
        return false;
    }

    public static bool IsReadOnlyMask(string accessMask) {
        if (string.IsNullOrEmpty(accessMask)) return true;
        long m;
        if (!TryParseHexOrDec(accessMask, out m)) return true;
        // WriteData (0x2), AppendData (0x4), WriteEA (0x10), WriteAttributes (0x100), Delete (0x10000), GenericWrite (0x40000000), GenericAll (0x10000000)
        const long writeBits = 0x2L | 0x4L | 0x10L | 0x100L | 0x10000L | 0x10000000L | 0x40000000L;
        return (m & writeBits) == 0;
    }

    public static Verdict Decide(FileAccessEvent e, ICollection<string> decoys, ICollection<BrowserWatch> browserFiles,
                                 ICollection<string> trusted, SigInfo sig, bool stopMode, int ownPid, Folders f) {
        if (e == null || string.IsNullOrEmpty(e.File)) return Verdict.Ignore;
        string file = NormalizePath(e.File);
        string p = NormalizePath(e.ProgramPath);

        bool isDecoy = false;
        if (decoys != null) {
            foreach (string d in decoys) {
                if (Same(file, d)) { isDecoy = true; break; }
            }
        }

        BrowserWatch bw = null;
        if (!isDecoy && browserFiles != null) {
            foreach (BrowserWatch b in browserFiles) {
                if (b != null && Same(file, b.Path)) { bw = b; break; }
            }
        }

        if (!isDecoy && bw == null) return Verdict.Ignore;
        if (e.Pid == ownPid) return Verdict.Ignore;
        if (IsDefender(p, f)) return Verdict.Ignore;

        bool sigBad = sig != null && (sig.Status == SigStatus.Revoked || sig.Status == SigStatus.Invalid);
        if (!sigBad && IsWindowsReader(p, f)) return Verdict.Ignore;

        if (trusted != null) {
            foreach (string t in trusted) {
                if (Same(p, t)) return Verdict.Ignore;
            }
        }

        if (isDecoy && IsCloudSyncReader(p, sig, f) && IsReadOnlyMask(e.AccessMask)) return Verdict.Ignore;
        if (bw != null && IsMatchingVerifiedBrowser(p, sig, bw.Family, f)) return Verdict.Ignore;

        if (!stopMode || e.Pid <= 4 || p == "" || IsCritical(p, f)) return Verdict.Alert;
        if (isDecoy && IsAnyVerifiedBrowser(p, sig, f)) return Verdict.Alert;
        return Verdict.Stop;
    }

    static bool TryParseHexOrDec(string raw, out long value) {
        value = 0;
        if (string.IsNullOrEmpty(raw)) return false;
        string s = raw.Trim();
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) {
            return long.TryParse(s.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);
        }
        return long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
    }

    public static string AccessMaskToText(string accessMask) {
        long m;
        if (!TryParseHexOrDec(accessMask, out m)) return "Opened";
        var parts = new List<string>();
        if ((m & 0x1L) != 0) parts.Add("Read");
        if ((m & 0x2L) != 0 || (m & 0x4L) != 0) parts.Add("Write");
        if ((m & 0x10000L) != 0) parts.Add("Delete");
        if (parts.Count == 0) return "Opened";
        return string.Join("/", parts.ToArray());
    }

    public static FileAccessEvent ParseEvent(string xml) {
        if (string.IsNullOrEmpty(xml)) return null;
        try {
            var doc = new XmlDocument();
            doc.XmlResolver = null;
            doc.LoadXml(xml);
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (XmlNode node in doc.GetElementsByTagName("Data")) {
                var el = node as XmlElement;
                if (el == null) continue;
                string name = el.GetAttribute("Name");
                if (!string.IsNullOrEmpty(name)) d[name] = el.InnerText;
            }
            string pidStr, objName;
            if (!d.TryGetValue("ProcessId", out pidStr) || !d.TryGetValue("ObjectName", out objName)) return null;
            if (string.IsNullOrEmpty(objName)) return null;
            long pidVal;
            if (!TryParseHexOrDec(pidStr, out pidVal)) return null;

            string procName = "";
            d.TryGetValue("ProcessName", out procName);
            string mask = "";
            d.TryGetValue("AccessMask", out mask);
            string domain = "";
            string user = "";
            d.TryGetValue("SubjectDomainName", out domain);
            d.TryGetValue("SubjectUserName", out user);
            string fullUser = string.IsNullOrEmpty(user) ? "" : (string.IsNullOrEmpty(domain) ? user : domain + "\\" + user);

            return new FileAccessEvent {
                File = NormalizePath(objName),
                ProgramPath = NormalizePath(procName),
                AccessMask = mask ?? "",
                AccessText = AccessMaskToText(mask),
                UserName = fullUser,
                Pid = (int)pidVal
            };
        } catch {
            return null;
        }
    }

    // "auditpol /backup" ends each line with a number; bit 1 means success auditing.
    public static bool AuditWasOn(IEnumerable<string> lines, string guid) {
        if (lines == null || string.IsNullOrEmpty(guid)) return false;
        foreach (string l in lines) {
            if (l != null && l.IndexOf(guid, StringComparison.OrdinalIgnoreCase) >= 0) {
                string[] parts = l.Trim().Split(',');
                if (parts.Length == 0) continue;
                int v;
                if (int.TryParse(parts[parts.Length - 1].Trim(), out v)) return (v & 1) == 1;
            }
        }
        return false;
    }

    public static bool IsLoopback(string ip) {
        IPAddress a;
        return !string.IsNullOrEmpty(ip) && IPAddress.TryParse(ip, out a) && IPAddress.IsLoopback(a);
    }

    public static bool IsOpenPort(NetRow r) {
        return r != null && r.State == "Listening" && !IsLoopback(r.Local);
    }

    public static bool IsOutside(NetRow r) {
        return r != null && (r.State == "Connected" || r.State == "Connecting")
            && !string.IsNullOrEmpty(r.Remote) && !IsLoopback(r.Remote);
    }

    public static string PortKey(NetRow r) {
        if (r == null) return "";
        string who = string.IsNullOrEmpty(r.Path) ? (r.Name ?? "") : NormalizePath(r.Path);
        string proto = string.IsNullOrEmpty(r.Proto) ? "TCP" : r.Proto;
        return proto + "|" + r.LocalPort + "|" + who;
    }

    public static string ProgramFromCommand(string cmd) {
        cmd = (cmd ?? "").Trim();
        if (cmd.Length == 0) return "";
        if (cmd.StartsWith("\"", StringComparison.Ordinal)) {
            int q = cmd.IndexOf('"', 1);
            return NormalizePath(q > 0 ? cmd.Substring(1, q - 1) : cmd.Trim('"'));
        }
        int best = -1;
        for (int i = 0; i < CommandExtensions.Length; i++) {
            string ext = CommandExtensions[i];
            int idx = 0;
            while (idx < cmd.Length) {
                int hit = cmd.IndexOf(ext, idx, StringComparison.OrdinalIgnoreCase);
                if (hit < 0) break;
                int end = hit + ext.Length;
                if (end == cmd.Length || char.IsWhiteSpace(cmd[end])) {
                    if (best < 0 || end < best) best = end;
                    break;
                }
                idx = end;
            }
        }
        if (best > 0) return NormalizePath(cmd.Substring(0, best));
        int sp = cmd.IndexOf(' ');
        return NormalizePath(sp > 0 ? cmd.Substring(0, sp) : cmd);
    }

    public static bool HasScriptExtension(string path) {
        if (string.IsNullOrEmpty(path)) return false;
        string np = NormalizePath(path);
        for (int i = 0; i < ScriptExtensions.Length; i++) {
            if (np.EndsWith(ScriptExtensions[i], StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    public static bool IsSuspiciousCommand(string cmd) {
        if (string.IsNullOrEmpty(cmd)) return false;
        string low = " " + cmd.ToLowerInvariant() + " ";
        for (int i = 0; i < SuspiciousCmdPatterns.Length; i++) {
            if (low.IndexOf(SuspiciousCmdPatterns[i], StringComparison.Ordinal) >= 0) return true;
        }
        string prog = ProgramFromCommand(cmd);
        if (HasScriptExtension(prog)) return true;
        return false;
    }

    public static string Describe(string path, SigInfo sig, Folders f, out bool suspicious) {
        suspicious = false;
        string np = NormalizePath(path);
        if (string.IsNullOrEmpty(np)) return "Windows system";

        SigInfo s = sig ?? new SigInfo { Status = SigStatus.Unsigned };
        if (s.Status == SigStatus.Revoked) {
            suspicious = true;
            return string.IsNullOrEmpty(s.Publisher) ? "REVOKED certificate" : "REVOKED cert: " + s.Publisher;
        }
        if (s.Status == SigStatus.Invalid) {
            suspicious = true;
            return "INVALID signature";
        }
        if (s.Status == SigStatus.Valid) {
            return string.IsNullOrEmpty(s.Publisher) ? "Signed" : "Signed: " + s.Publisher;
        }
        if (s.Status == SigStatus.CatalogSigned) {
            return string.IsNullOrEmpty(s.Publisher) ? "Windows signed" : "Windows signed: " + s.Publisher;
        }

        // Unsigned
        if (IsWindowsSystemBin(np, f)) {
            suspicious = true;
            return "Unsigned in System32 - check it";
        }
        if (f != null && !Under(np, f.ProgramFiles) && !Under(np, f.ProgramFilesX86)) {
            suspicious = true;
            return "Unsigned - check it";
        }
        return "Unsigned";
    }
}
}
