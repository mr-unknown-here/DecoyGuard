using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;

namespace DecoyGuard {
// Ask: pause the program and let the user choose.
public enum Verdict { Ignore, Alert, Ask, Stop }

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
    public string Kind = "";
    public bool Enabled = true;
    public bool CanToggle = true;
    public bool Running = false;
    public int RunningPid = 0;
    public string Hive = "";
    public string ApprovedSubKey = "";
    public string ValueName = "";
    public string PackageRoot = "";
    public string Key { get { return Kind + "|" + Hive + "|" + Where + "|" + Name + "|" + ValueName; } }
}

public class ReleaseInfo {
    public string Tag = "";
    public string Version = "";
    public string HtmlUrl = "";
    public string DownloadUrl = "";
    public string ExpectedSha256 = "";
    public string SignatureUrl = "";
    public string Notes = "";
    public bool IsNewer;
}

#pragma warning disable 0649
[DataContract]
class GhAssetDto {
    [DataMember(Name = "name")] public string Name;
    [DataMember(Name = "browser_download_url")] public string BrowserDownloadUrl;
}

[DataContract]
class GhReleaseDto {
    [DataMember(Name = "tag_name")] public string TagName;
    [DataMember(Name = "html_url")] public string HtmlUrl;
    [DataMember(Name = "body")] public string Body;
    [DataMember(Name = "draft")] public bool Draft;
    [DataMember(Name = "prerelease")] public bool Prerelease;
    [DataMember(Name = "assets")] public GhAssetDto[] Assets;
}

[DataContract]
class ExtManifestDto {
    [DataMember(Name = "name")] public string Name;
    [DataMember(Name = "version")] public string Version;
    [DataMember(Name = "author")] public string Author;
    [DataMember(Name = "update_url")] public string UpdateUrl;
    [DataMember(Name = "permissions")] public string[] Permissions;
    [DataMember(Name = "host_permissions")] public string[] HostPermissions;
    [DataMember(Name = "optional_permissions")] public string[] OptionalPermissions;
}
#pragma warning restore 0649

public class ExclusionItem {
    public string Kind = "";
    public string Value = "";
    public bool Broad;
    public string Key { get { return Kind + "|" + Value; } }
}

public class HostEntry {
    public string Ip = "";
    public string Host = "";
    public bool Suspicious;
    public string Reason = "";
}

public class BrowserExtension {
    public string Browser = "";
    public string Profile = "";
    public string Id = "";
    public string Name = "";
    public string Version = "";
    public string Risk = "Low";
    public string Reasons = "";
    public string FolderPath = "";
    public bool Sideloaded;
    public bool IsBuiltIn;
    public bool IsMod;
    public string Key { get { return Browser + "|" + Profile + "|" + Id; } }
}

public class ConnRecord {
    public DateTime FirstSeen;
    public DateTime LastSeen;
    public string Proto = "";
    public string Program = "";
    public string Path = "";
    public string Remote = "";
    public string Domain = "";
    public int RemotePort;
    public int Pid;
    public string Key { get { return Proto + "|" + Path + "|" + Program + "|" + Remote + "|" + RemotePort; } }
}

public class LiveThreat {
    public string Category = "";
    public string Severity = "High";
    public string Name = "";
    public string Path = "";
    public string Detail = "";
    public string CommandLine = "";
    public int Pid;
    public double CpuPct;
    public string Key { get { return Category + "|" + Pid + "|" + Name + "|" + Path; } }
}

public class QuarantineItem {
    public string Id = "";
    public string OriginalPath = "";
    public string Reason = "";
    public string Sha256 = "";
    public string VaultFile = "";
    public string MetaFile = "";
    public DateTime Time;
    public long Size;
    public int XorLen;
}

public class VtResult {
    public bool Found;
    public int Malicious;
    public int Suspicious;
    public int Undetected;
    public int Harmless;
    public string ThreatLabel = "";
    public int Total { get { return Malicious + Suspicious + Undetected + Harmless; } }
    public string Summary {
        get {
            if (!Found) return "Not in VirusTotal yet (brand-new or unseen file)";
            if (Malicious > 0) return Malicious + "/" + Total + " MALICIOUS" + (string.IsNullOrEmpty(ThreatLabel) ? "" : " (" + ThreatLabel + ")");
            if (Suspicious > 0) return Suspicious + "/" + Total + " Suspicious";
            return "0/" + Total + " Clean";
        }
    }
}

#pragma warning disable 0649
[DataContract]
class VtStatsDto {
    [DataMember(Name = "malicious")] public int Malicious;
    [DataMember(Name = "suspicious")] public int Suspicious;
    [DataMember(Name = "undetected")] public int Undetected;
    [DataMember(Name = "harmless")] public int Harmless;
}

[DataContract]
class VtThreatClassDto {
    [DataMember(Name = "suggested_threat_label")] public string SuggestedThreatLabel;
}

[DataContract]
class VtAttributesDto {
    [DataMember(Name = "last_analysis_stats")] public VtStatsDto LastAnalysisStats;
    [DataMember(Name = "popular_threat_classification")] public VtThreatClassDto PopularThreatClass;
}

[DataContract]
class VtDataDto {
    [DataMember(Name = "attributes")] public VtAttributesDto Attributes;
}

[DataContract]
class VtRootDto {
    [DataMember(Name = "data")] public VtDataDto Data;
}
#pragma warning restore 0649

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
public static partial class Logic {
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
        "invoke-webrequest", "start-bitstransfer",
        "system.net.sockets.tcpclient", "vssadmin delete shadows", "wmic shadowcopy delete",
        "bcdedit /set {default} recoveryenabled no", "set-mppreference -disablerealtimemonitoring",
        "add-mppreference -exclusionpath", "net localgroup administrators", "net user /add",
        "wevtutil cl security"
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
        // A signed app is often a search, a backup or a password import, so ask. Tools that come with Windows are stopped: attackers use them.
        if (sig != null && sig.Status == SigStatus.Valid && !Under(p, f.Windows)) return Verdict.Ask;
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

    // Browsers, games and calls open UDP ports all day, and signed programs may listen. Only an unsigned program waiting for connections is worth telling anyone about.
    public static bool IsUnknownListener(NetRow r, bool signed, Folders f) {
        return IsOpenPort(r) && r.Proto == "TCP" && !string.IsNullOrEmpty(r.Path) && !signed && !IsDefender(r.Path, f) && !IsProtection(r.Path, f);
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

    // ---- Startup state helpers ----
    public static bool IsStartupApprovedEnabled(byte[] data) {
        if (data == null || data.Length == 0) return true;
        return (data[0] & 1) == 0;
    }

    public static bool IsStoreStartupEnabled(int state) {
        return state == 2 || state == 4;
    }

    public static string FriendlyStoreName(string packageFamilyName, string registryDisplayName) {
        if (!string.IsNullOrEmpty(registryDisplayName)) {
            string trimmed = registryDisplayName.Trim();
            if (trimmed.Length > 0 && !trimmed.StartsWith("@{", StringComparison.Ordinal)) return trimmed;
        }
        if (string.IsNullOrEmpty(packageFamilyName)) return "Store app";
        string stem = packageFamilyName.Trim();
        int us = stem.LastIndexOf('_');
        if (us > 0) stem = stem.Substring(0, us);
        int dot = stem.IndexOf('.');
        if (dot >= 0 && dot + 1 < stem.Length) {
            string after = stem.Substring(dot + 1);
            if (after.Length > 0) return after;
        }
        return stem;
    }

    // ---- GitHub release updater helpers ----
    public static Version NormalizeVersion(string raw) {
        if (string.IsNullOrEmpty(raw)) return null;
        string s = raw.Trim();
        if (s.StartsWith("v", StringComparison.OrdinalIgnoreCase)) s = s.Substring(1);
        int dash = s.IndexOf('-');
        if (dash >= 0) s = s.Substring(0, dash);
        int plus = s.IndexOf('+');
        if (plus >= 0) s = s.Substring(0, plus);
        string[] parts = s.Split('.');
        if (parts.Length < 2 || parts.Length > 4) return null;
        int[] nums = new int[4];
        for (int i = 0; i < parts.Length; i++) {
            int n;
            if (!int.TryParse(parts[i].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out n)) return null;
            nums[i] = n;
        }
        return new Version(nums[0], nums[1], nums[2], nums[3]);
    }

    public static bool IsNewerVersion(string currentVer, string remoteTag) {
        Version cur = NormalizeVersion(currentVer);
        Version rem = NormalizeVersion(remoteTag);
        if (rem == null) return false;
        if (cur == null) return true;
        return rem > cur;
    }

    public static bool IsTrustedDownloadUrl(string url, string owner, string repo) {
        if (string.IsNullOrEmpty(url)) return false;
        Uri u;
        if (!Uri.TryCreate(url, UriKind.Absolute, out u)) return false;
        if (!string.Equals(u.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) return false;
        string host = u.Host.ToLowerInvariant();
        if (host == "github.com") {
            string prefix = "/" + (owner ?? "").ToLowerInvariant() + "/" + (repo ?? "").ToLowerInvariant() + "/releases/download/";
            return u.AbsolutePath.ToLowerInvariant().StartsWith(prefix, StringComparison.Ordinal);
        }
        return host == "objects.githubusercontent.com" || host.EndsWith(".githubusercontent.com", StringComparison.Ordinal);
    }

    public static string ExtractSha256ForAsset(string releaseBody, string assetName) {
        if (string.IsNullOrEmpty(releaseBody) || string.IsNullOrEmpty(assetName)) return "";
        string[] lines = releaseBody.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
        Regex rx = new Regex(@"\b([0-9a-fA-F]{64})\b");
        for (int i = 0; i < lines.Length; i++) {
            string line = lines[i];
            if (line.IndexOf(assetName, StringComparison.OrdinalIgnoreCase) < 0) continue;
            Match m = rx.Match(line);
            if (m.Success) return m.Groups[1].Value.ToLowerInvariant();
        }
        return "";
    }

    public static ReleaseInfo ParseGitHubRelease(string json, string currentVer, string owner, string repo) {
        if (string.IsNullOrEmpty(json)) return null;
        try {
            GhReleaseDto dto;
            byte[] bytes = Encoding.UTF8.GetBytes(json);
            using (var ms = new MemoryStream(bytes)) {
                var ser = new DataContractJsonSerializer(typeof(GhReleaseDto));
                dto = ser.ReadObject(ms) as GhReleaseDto;
            }
            if (dto == null || dto.Draft || dto.Prerelease) return null;
            Version v = NormalizeVersion(dto.TagName);
            if (v == null) return null;

            string downloadUrl = "", signatureUrl = "";
            if (dto.Assets != null) {
                for (int i = 0; i < dto.Assets.Length; i++) {
                    GhAssetDto a = dto.Assets[i];
                    if (a != null && string.Equals(a.Name, "DecoyGuard.exe", StringComparison.OrdinalIgnoreCase)) {
                        downloadUrl = a.BrowserDownloadUrl ?? "";
                    } else if (a != null && string.Equals(a.Name, "DecoyGuard.exe.sig", StringComparison.OrdinalIgnoreCase)) {
                        signatureUrl = a.BrowserDownloadUrl ?? "";
                    }
                }
            }
            if (!IsTrustedDownloadUrl(downloadUrl, owner, repo)) return null;

            string body = dto.Body ?? "";
            return new ReleaseInfo {
                Tag = dto.TagName ?? "",
                Version = v.ToString(3),
                HtmlUrl = dto.HtmlUrl ?? "",
                DownloadUrl = downloadUrl,
                SignatureUrl = signatureUrl,
                ExpectedSha256 = ExtractSha256ForAsset(body, "DecoyGuard.exe"),
                Notes = body,
                IsNewer = IsNewerVersion(currentVer, dto.TagName)
            };
        } catch {
            return null;
        }
    }

    // ---- Defender Exclusion rules ----
    static readonly string[] BroadExtensions = {
        ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".scr", "*", "exe", "dll", "ps1", "bat", "cmd", "vbs"
    };

    static readonly string[] BroadProcesses = {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
        "rundll32.exe", "regsvr32.exe", "explorer.exe", "svchost.exe", "*"
    };

    static readonly string[] BroadEnvPaths = {
        "%temp%", "%tmp%", "%appdata%", "%localappdata%", "%userprofile%", "%programdata%", "%windir%", "%systemroot%"
    };

    public static bool IsBroadExclusion(string kind, string val) {
        if (string.IsNullOrEmpty(val)) return false;
        string v = val.Trim();
        if (v == "*") return true;
        string low = v.ToLowerInvariant().Replace('/', '\\');

        if (string.Equals(kind, "Extension", StringComparison.OrdinalIgnoreCase)) {
            for (int i = 0; i < BroadExtensions.Length; i++) {
                if (low == BroadExtensions[i]) return true;
            }
            return false;
        }

        if (string.Equals(kind, "Process", StringComparison.OrdinalIgnoreCase)) {
            string fileOnly = low;
            int sl = low.LastIndexOf('\\');
            if (sl >= 0 && sl + 1 < low.Length) fileOnly = low.Substring(sl + 1);
            for (int i = 0; i < BroadProcesses.Length; i++) {
                if (fileOnly == BroadProcesses[i]) return true;
            }
            return false;
        }

        // Path exclusion
        string trimmed = low.TrimEnd('\\');
        if (trimmed.EndsWith(@"\*", StringComparison.Ordinal)) trimmed = trimmed.Substring(0, trimmed.Length - 2);
        if (trimmed.Length == 2 && char.IsLetter(trimmed[0]) && trimmed[1] == ':') return true; // C:\, D:\, etc.
        if (trimmed == @"c:\users" || trimmed == @"c:\programdata" || trimmed == @"c:\windows"
            || trimmed == @"c:\windows\temp" || trimmed == @"c:\windows\system32"
            || trimmed == @"c:\program files" || trimmed == @"c:\program files (x86)") return true;
        for (int i = 0; i < BroadEnvPaths.Length; i++) {
            if (trimmed == BroadEnvPaths[i]) return true;
        }
        return false;
    }

    // ---- hosts file parser ----
    static readonly string[] SensitiveHostKeywords = {
        "microsoft", "windowsupdate", "defender", "virustotal", "malwarebytes",
        "kaspersky", "bitdefender", "avast", "norton", "github", "google",
        "apple", "paypal", "binance", "coinbase", "chase", "bank"
    };

    public static List<HostEntry> ParseHostsFile(string content) {
        var result = new List<HostEntry>();
        if (string.IsNullOrEmpty(content)) return result;

        string[] lines = content.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < lines.Length; i++) {
            string line = lines[i];
            int hash = line.IndexOf('#');
            if (hash >= 0) line = line.Substring(0, hash);
            line = line.Trim();
            if (line.Length == 0) continue;

            string[] parts = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;

            IPAddress addr;
            if (!IPAddress.TryParse(parts[0], out addr)) continue;

            bool isLoop = IPAddress.IsLoopback(addr);
            bool isZero = addr.Equals(IPAddress.Any) || addr.Equals(IPAddress.IPv6Any);

            for (int j = 1; j < parts.Length; j++) {
                string host = parts[j].Trim();
                if (host.Length == 0) continue;
                string low = host.ToLowerInvariant();

                if (isLoop && (low == "localhost" || low == "ip6-localhost" || low == "ip6-loopback")) continue;

                bool suspicious = false;
                string reason = "";
                for (int k = 0; k < SensitiveHostKeywords.Length; k++) {
                    if (low.Contains(SensitiveHostKeywords[k])) {
                        suspicious = true;
                        reason = "Overrides sensitive domain";
                        break;
                    }
                }
                if (!suspicious && !isLoop && !isZero) {
                    suspicious = true;
                    reason = "Redirects to non-local IP";
                }

                result.Add(new HostEntry {
                    Ip = parts[0],
                    Host = host,
                    Suspicious = suspicious,
                    Reason = reason
                });
            }
        }
        return result;
    }

    // ---- Browser extension manifest analyzer ----
    static readonly string[] BroadHostPatterns = {
        "<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*.com/*"
    };

    static readonly string[] HighImpactPerms = {
        "cookies", "webrequest", "webrequestblocking", "nativemessaging", "debugger",
        "proxy", "clipboardread", "management", "tabs"
    };

    static readonly string[] TrustedUpdateHosts = {
        "clients2.google.com", "edge.microsoft.com", "autoupdate.geo.opera.com",
        "extension-updates.opera.com", "api.gx.me", "go-updater.brave.com"
    };

    public static BrowserExtension ParseExtensionManifest(string json, string browser, string profile, string id,
                                                            string folderPath, string resolvedName, bool hasVerifiedContents) {
        if (string.IsNullOrEmpty(json)) return null;
        try {
            ExtManifestDto dto;
            byte[] bytes = Encoding.UTF8.GetBytes(json);
            using (var ms = new MemoryStream(bytes)) {
                var ser = new DataContractJsonSerializer(typeof(ExtManifestDto));
                dto = ser.ReadObject(ms) as ExtManifestDto;
            }
            if (dto == null) return null;

            var perms = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (dto.Permissions != null) {
                for (int i = 0; i < dto.Permissions.Length; i++) {
                    if (!string.IsNullOrEmpty(dto.Permissions[i])) perms.Add(dto.Permissions[i].Trim());
                }
            }
            if (dto.HostPermissions != null) {
                for (int i = 0; i < dto.HostPermissions.Length; i++) {
                    if (!string.IsNullOrEmpty(dto.HostPermissions[i])) perms.Add(dto.HostPermissions[i].Trim());
                }
            }

            bool broadHost = false;
            var flagged = new List<string>();
            bool hasCookies = false, hasWebReq = false, hasNative = false, hasDebugger = false, hasProxy = false, hasClipboard = false;

            foreach (string p in perms) {
                string low = p.ToLowerInvariant();
                for (int i = 0; i < BroadHostPatterns.Length; i++) {
                    if (low == BroadHostPatterns[i]) { broadHost = true; break; }
                }
                for (int i = 0; i < HighImpactPerms.Length; i++) {
                    if (low == HighImpactPerms[i]) {
                        flagged.Add(p);
                        if (low == "cookies") hasCookies = true;
                        else if (low == "webrequest" || low == "webrequestblocking") hasWebReq = true;
                        else if (low == "nativemessaging") hasNative = true;
                        else if (low == "debugger") hasDebugger = true;
                        else if (low == "proxy") hasProxy = true;
                        else if (low == "clipboardread") hasClipboard = true;
                        break;
                    }
                }
            }

            bool trustedUpdate = false;
            if (!string.IsNullOrEmpty(dto.UpdateUrl)) {
                string uLow = dto.UpdateUrl.ToLowerInvariant();
                for (int i = 0; i < TrustedUpdateHosts.Length; i++) {
                    if (uLow.Contains(TrustedUpdateHosts[i])) { trustedUpdate = true; break; }
                }
            }
            bool sideloaded = !hasVerifiedContents && !trustedUpdate;
            bool sensitivePerms = flagged.Count > 0;
            bool isMod = Regex.IsMatch(json, "\"mod\"\\s*:\\s*\\{", RegexOptions.IgnoreCase);
            bool operaUpd = !string.IsNullOrEmpty(dto.UpdateUrl)
                && dto.UpdateUrl.IndexOf("extension-updates.opera.com", StringComparison.OrdinalIgnoreCase) >= 0;
            bool operaAuth = (!string.IsNullOrEmpty(dto.Author)
                    && (dto.Author.IndexOf("Opera Software", StringComparison.OrdinalIgnoreCase) >= 0
                        || dto.Author.IndexOf("Opera Norway", StringComparison.OrdinalIgnoreCase) >= 0))
                || (!string.IsNullOrEmpty(dto.Name)
                    && (dto.Name.IndexOf("Opera Software", StringComparison.OrdinalIgnoreCase) >= 0
                        || dto.Name.IndexOf("Opera Norway", StringComparison.OrdinalIgnoreCase) >= 0));
            bool isOperaBuiltIn = operaUpd && (operaAuth || (hasVerifiedContents && (browser ?? "").StartsWith("Opera", StringComparison.OrdinalIgnoreCase)));

            string risk;
            var reasons = new List<string>();
            if (isOperaBuiltIn) {
                risk = "Built-in";
                reasons.Add("Official Opera built-in component");
                if (flagged.Count > 0) reasons.Add(string.Join(", ", flagged.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray()));
            } else if (isMod && !broadHost && !sensitivePerms && !sideloaded) {
                risk = "Low";
                reasons.Add("Opera GX Mod (theme/sound)");
            } else {
                if ((sideloaded && (broadHost || sensitivePerms))
                    || (broadHost && (hasCookies || hasWebReq || hasNative || hasDebugger || hasProxy))) {
                    risk = "High";
                } else if (sideloaded || broadHost || hasCookies || hasNative || hasClipboard || hasDebugger || hasProxy) {
                    risk = "Medium";
                } else {
                    risk = "Low";
                }
                if (sideloaded) reasons.Add("Sideloaded / unverified");
                if (broadHost) reasons.Add("All websites access");
                if (flagged.Count > 0) reasons.Add(string.Join(", ", flagged.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray()));
            }

            string name = !string.IsNullOrEmpty(resolvedName) ? resolvedName : (dto.Name ?? id);
            if (name.StartsWith("__MSG_", StringComparison.OrdinalIgnoreCase)) name = id;

            return new BrowserExtension {
                Browser = browser ?? "",
                Profile = profile ?? "",
                Id = id ?? "",
                Name = name,
                Version = dto.Version ?? "",
                Risk = risk,
                Reasons = reasons.Count == 0 ? "Standard permissions" : string.Join(" · ", reasons.ToArray()),
                FolderPath = folderPath ?? "",
                Sideloaded = isOperaBuiltIn ? false : sideloaded,
                IsBuiltIn = isOperaBuiltIn,
                IsMod = isMod
            };
        } catch {
            return null;
        }
    }

    // ---- Crypto-Miner & Remote-Access / Hacker Watch rules ----
    static readonly int[] MiningPorts = {
        3333, 4444, 5555, 7777, 8888, 9999, 14433, 14444, 14455, 33333
    };

    static readonly string[] MiningDomainTokens = {
        "stratum", "minexmr", "nanopool", "supportxmr", "2miners", "f2pool",
        "ethermine", "nicehash", "unmineable", "herominers", "hashvault",
        "flexpool", "miningpool", "xmrig", "pool.minergate", "xmrpool"
    };

    static readonly string[] KnownMinerNames = {
        "xmrig", "nbminer", "t-rex", "lolminer", "gminer", "phoenixminer",
        "cgminer", "bfgminer", "ccminer", "ethminer", "cpuminer", "minerd",
        "claymore", "srbminer", "teamredminer", "bzminer"
    };

    static string BaseExeName(string procNameOrPath) {
        if (string.IsNullOrEmpty(procNameOrPath)) return "";
        string s = NormalizePath(procNameOrPath);
        int sl = s.LastIndexOf('\\');
        if (sl >= 0 && sl + 1 < s.Length) s = s.Substring(sl + 1);
        if (s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) s = s.Substring(0, s.Length - 4);
        return s.ToLowerInvariant();
    }

    public static bool IsMiningPort(int port) {
        for (int i = 0; i < MiningPorts.Length; i++) {
            if (MiningPorts[i] == port) return true;
        }
        return false;
    }

    public static bool IsMiningDomain(string domain) {
        if (string.IsNullOrEmpty(domain)) return false;
        string low = domain.ToLowerInvariant();
        for (int i = 0; i < MiningDomainTokens.Length; i++) {
            if (low.Contains(MiningDomainTokens[i])) return true;
        }
        return false;
    }

    public static bool IsKnownMinerName(string procNameOrPath) {
        string baseName = BaseExeName(procNameOrPath);
        if (baseName.Length == 0) return false;
        for (int i = 0; i < KnownMinerNames.Length; i++) {
            if (baseName == KnownMinerNames[i]) return true;
        }
        return false;
    }

    public static string DetectRemoteTool(string procNameOrPath) {
        string n = BaseExeName(procNameOrPath);
        if (n.Length == 0) return "";
        if (n == "anydesk") return "AnyDesk";
        if (n == "teamviewer" || n == "teamviewer_service") return "TeamViewer";
        if (n == "rustdesk") return "RustDesk";
        if (n.StartsWith("screenconnect", StringComparison.Ordinal)) return "ScreenConnect";
        if (n == "strwinclt" || n == "sragentsvc" || n == "splashtop") return "Splashtop";
        if (n == "ultraviewer" || n == "ultraviewer_desktop" || n == "ultraviewer_service") return "UltraViewer";
        if (n == "aeroadmin") return "AeroAdmin";
        if (n == "aa_v3" || n == "ammyy") return "Ammyy Admin";
        if (n == "parsecd") return "Parsec";
        if (n == "meshagent") return "MeshAgent";
        if (n == "dwagent") return "DWAgent";
        if (n == "ateraagent") return "Atera";
        if (n == "winvnc" || n == "tvnserver" || n == "uvnc_service") return "VNC Server";
        if (n == "lmiguardiansvc" || n == "logmein") return "LogMeIn";
        if (n == "ngrok") return "ngrok tunnel";
        if (n == "cloudflared") return "Cloudflare tunnel";
        if (n == "chisel") return "Chisel tunnel";
        if (n == "frpc") return "FRP tunnel";
        return "";
    }

    // ---- VirusTotal v3 hash lookup helpers ----
    public static bool IsValidSha256(string s) {
        if (string.IsNullOrEmpty(s) || s.Length != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = s[i];
            bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) return false;
        }
        return true;
    }

    public static VtResult ParseVirusTotalJson(string json) {
        if (string.IsNullOrEmpty(json)) return null;
        try {
            VtRootDto root;
            byte[] bytes = Encoding.UTF8.GetBytes(json);
            using (var ms = new MemoryStream(bytes)) {
                var ser = new DataContractJsonSerializer(typeof(VtRootDto));
                root = ser.ReadObject(ms) as VtRootDto;
            }
            if (root == null || root.Data == null || root.Data.Attributes == null || root.Data.Attributes.LastAnalysisStats == null) {
                return null;
            }
            VtStatsDto st = root.Data.Attributes.LastAnalysisStats;
            string label = root.Data.Attributes.PopularThreatClass != null
                ? (root.Data.Attributes.PopularThreatClass.SuggestedThreatLabel ?? "")
                : "";
            return new VtResult {
                Found = true,
                Malicious = st.Malicious,
                Suspicious = st.Suspicious,
                Undetected = st.Undetected,
                Harmless = st.Harmless,
                ThreatLabel = label
            };
        } catch {
            return null;
        }
    }

    // ---- Quarantine safety rules ----
    public static bool CanQuarantine(string path, SigInfo sig, Folders f, string selfPath, bool autoMode) {
        string np = NormalizePath(path);
        if (string.IsNullOrEmpty(np)) return false;
        if (!string.IsNullOrEmpty(selfPath) && Same(np, selfPath)) return false;
        if (f != null) {
            if (IsCritical(np, f) || IsDefender(np, f) || IsWindowsSystemBin(np, f)) return false;
            if (!string.IsNullOrEmpty(f.Windows) && Under(np, f.Windows)) return false;
        }
        if (autoMode) {
            if (sig != null && sig.IsTrustedSig) return false;
            if (f != null && (Under(np, f.ProgramFiles) || Under(np, f.ProgramFilesX86))) return false;
        }
        return true;
    }
}
}
