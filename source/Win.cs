using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace DecoyGuard {
public class DefenderInfo {
    public bool Known;
    public bool On;
    public string OtherAv = "";
    public int SignatureAge = -1;
    public bool Tamper;
}

public class ProcInfo {
    public int Pid;
    public int ParentPid;
    public string Path = "";
    public string ParentPath = "";
    public string CommandLine = "";
}

// Everything that talks to Windows. DecoyGuard opens no listening port and contacts no remote server.
public static class Win {
    public const string FileAudit = "{0CCE921D-69AE-11D9-BED3-505054503030}";
    public const string GitHubOwner = "mr-unknown-here";
    public const string GitHubRepo = "DecoyGuard";
    const string Group = "DecoyGuard";
    const string TaskName = "DecoyGuard";
    static readonly int[] Profiles = { 1, 2, 4 }; // domain, private, public

    static readonly Guid FolderDocuments = new Guid("FDD39AD0-238F-46AF-ADB4-6C85480369C7");
    static readonly Guid FolderDesktop = new Guid("B4BFCC3A-DB2C-424C-B029-7FE99A87C641");
    static readonly Guid FolderDownloads = new Guid("374DE290-123F-4565-9164-39C4925E467B");
    static readonly Guid FolderPictures = new Guid("33E28130-4E1E-4676-835A-98395C3BC3BB");

    [DllImport("shell32.dll")]
    static extern int SHGetKnownFolderPath(ref Guid rfid, uint dwFlags, IntPtr hToken, out IntPtr ppszPath);

    static string KnownFolder(Guid id, string fallback) {
        IntPtr ptr = IntPtr.Zero;
        try {
            if (SHGetKnownFolderPath(ref id, 0, IntPtr.Zero, out ptr) == 0 && ptr != IntPtr.Zero) {
                string s = Marshal.PtrToStringUni(ptr);
                if (!string.IsNullOrEmpty(s)) return s;
            }
        } catch {
        } finally {
            if (ptr != IntPtr.Zero) Marshal.FreeCoTaskMem(ptr);
        }
        return fallback;
    }

    public static string DocumentsDir() { return KnownFolder(FolderDocuments, Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments)); }
    public static string DesktopDir() { return KnownFolder(FolderDesktop, Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory)); }
    public static string DownloadsDir() { return KnownFolder(FolderDownloads, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads")); }
    public static string PicturesDir() { return KnownFolder(FolderPictures, Environment.GetFolderPath(Environment.SpecialFolder.MyPictures)); }

    public static Folders Folders() {
        return new Folders {
            Windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            ProgramData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            ProgramFiles = Environment.GetEnvironmentVariable("ProgramW6432") ?? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            ProgramFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            LocalAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            AppData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            UserProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
        };
    }

    // Returns the current user profile plus the interactive explorer.exe owner's profile (handles Standard User + UAC Admin).
    public static List<string> GetInteractiveUserProfiles() {
        var profiles = new List<string>();
        string current = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrEmpty(current) && Directory.Exists(current)) profiles.Add(Logic.NormalizePath(current));

        try {
            foreach (ManagementBaseObject o in Query(@"root\cimv2", "SELECT ProcessId FROM Win32_Process WHERE Name='explorer.exe'")) {
                var mo = o as ManagementObject;
                if (mo == null) continue;
                try {
                    object[] outSid = new object[1];
                    uint rc = Convert.ToUInt32(mo.InvokeMethod("GetOwnerSid", outSid));
                    if (rc != 0 || outSid[0] == null) continue;
                    string sid = outSid[0].ToString();
                    using (var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + sid)) {
                        if (key == null) continue;
                        string path = key.GetValue("ProfileImagePath") as string;
                        if (!string.IsNullOrEmpty(path)) {
                            string expanded = Logic.NormalizePath(Environment.ExpandEnvironmentVariables(path));
                            if (Directory.Exists(expanded) && !profiles.Any(p => Logic.Same(p, expanded))) {
                                profiles.Add(expanded);
                            }
                        }
                    }
                } catch { }
            }
        } catch { }
        return profiles;
    }

    public static string Sys(string exe) {
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), exe);
    }

    public static int Run(string exe, string args, int timeoutMs = 60000) {
        var psi = new ProcessStartInfo(exe, args);
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;
        using (var p = Process.Start(psi)) {
            if (p == null) return -1;
            if (timeoutMs < 0) p.WaitForExit();
            else if (!p.WaitForExit(timeoutMs)) {
                try { p.Kill(); } catch { }
                return -1;
            }
            return p.ExitCode;
        }
    }

    public static string PrepareStateDir() {
        string dir = Path.Combine(Folders().ProgramData, "DecoyGuard");
        Directory.CreateDirectory(dir);
        // Only Administrators and SYSTEM may read or modify decoys, trusted apps, settings, and logs.
        Run(Sys("icacls.exe"), "\"" + dir + "\" /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F");
        return dir;
    }

    // Secure single-instance handle so non-admin processes cannot squat on the name and block DecoyGuard from starting.
    public static EventWaitHandle CreateSingleInstanceEvent(out bool createdNew) {
        var sec = new EventWaitHandleSecurity();
        sec.AddAccessRule(new EventWaitHandleAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), EventWaitHandleRights.FullControl, AccessControlType.Allow));
        sec.AddAccessRule(new EventWaitHandleAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), EventWaitHandleRights.FullControl, AccessControlType.Allow));
        try {
            return new EventWaitHandle(false, EventResetMode.AutoReset, @"Global\DecoyGuard.Show.v3", out createdNew, sec);
        } catch {
            return new EventWaitHandle(false, EventResetMode.AutoReset, @"DecoyGuard.Show.v3", out createdNew, sec);
        }
    }

    // ---- File auditing ----
    public static void EnableAudit(string backup) {
        if (!File.Exists(backup) && Run(Sys("auditpol.exe"), "/backup /file:\"" + backup + "\"") != 0)
            throw new Exception("Could not save the current audit settings.");
        if (Run(Sys("auditpol.exe"), "/set /subcategory:" + FileAudit + " /success:enable") != 0)
            throw new Exception("Could not turn on Windows file auditing.");
    }

    public static void RestoreAudit(string backup) {
        if (!File.Exists(backup)) return;
        try {
            if (!Logic.AuditWasOn(File.ReadAllLines(backup), FileAudit))
                Run(Sys("auditpol.exe"), "/set /subcategory:" + FileAudit + " /success:disable");
        } finally {
            try { File.Delete(backup); } catch { }
        }
    }

    public static bool IsFileAuditOn(string tempCheckFile) {
        try {
            if (File.Exists(tempCheckFile)) File.Delete(tempCheckFile);
            if (Run(Sys("auditpol.exe"), "/backup /file:\"" + tempCheckFile + "\"") != 0) return false;
            if (!File.Exists(tempCheckFile)) return false;
            return Logic.AuditWasOn(File.ReadAllLines(tempCheckFile), FileAudit);
        } catch {
            return false;
        } finally {
            try { if (File.Exists(tempCheckFile)) File.Delete(tempCheckFile); } catch { }
        }
    }

    public static bool HasAuditRule(string path) {
        if (string.IsNullOrEmpty(path) || !File.Exists(path)) return false;
        try {
            var world = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
            var acl = File.GetAccessControl(path, AccessControlSections.Audit);
            AuthorizationRuleCollection rules = acl.GetAuditRules(true, false, typeof(SecurityIdentifier));
            foreach (FileSystemAuditRule r in rules) {
                if (r.IdentityReference.Equals(world) && (r.AuditFlags & AuditFlags.Success) != 0) {
                    if ((r.FileSystemRights & FileSystemRights.ReadData) != 0) return true;
                }
            }
            return false;
        } catch {
            return false;
        }
    }

    public static void WatchFile(string path, bool readsOnly, bool on) {
        if (string.IsNullOrEmpty(path) || !File.Exists(path)) return;
        var rights = readsOnly
            ? FileSystemRights.ReadData
            : FileSystemRights.ReadData | FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete;
        var world = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        var acl = File.GetAccessControl(path, AccessControlSections.Audit);
        if (on) {
            var rule = new FileSystemAuditRule(world, rights, AuditFlags.Success);
            acl.RemoveAuditRuleAll(new FileSystemAuditRule(world, FileSystemRights.FullControl, AuditFlags.Success));
            acl.AddAuditRule(rule);
        } else {
            acl.RemoveAuditRuleAll(new FileSystemAuditRule(world, FileSystemRights.FullControl, AuditFlags.Success));
        }
        File.SetAccessControl(path, acl);
    }

    public static IDisposable StartWatcher(Action<string> onXml, Action<string> onError) {
        var w = new EventLogWatcher(new EventLogQuery("Security", PathType.LogName, "*[System[(EventID=4663)]]"));
        w.EventRecordWritten += (s, e) => {
            try {
                if (e.EventException != null) { onError(e.EventException.Message); return; }
                if (e.EventRecord != null) {
                    using (e.EventRecord) onXml(e.EventRecord.ToXml());
                }
            } catch (Exception x) {
                onError(x.Message);
            }
        };
        w.Enabled = true;
        return w;
    }

    // ---- Programs & Forensics ----
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr h, uint code);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool QueryFullProcessImageName(IntPtr h, uint flags, StringBuilder name, ref int size);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetProcessTimes(IntPtr h, out long creation, out long exit, out long kernel, out long user);
    [DllImport("ntdll.dll")] static extern int NtSuspendProcess(IntPtr h);

    static string PathOf(IntPtr h) {
        var sb = new StringBuilder(2048);
        int n = sb.Capacity;
        return QueryFullProcessImageName(h, 0, sb, ref n) ? Logic.NormalizePath(sb.ToString()) : "";
    }

    public static string ProgramPath(int pid) {
        if (pid <= 4) return "";
        IntPtr h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return "";
        try { return PathOf(h); } finally { CloseHandle(h); }
    }

    public static ProcInfo GetProcInfo(int pid) {
        var info = new ProcInfo { Pid = pid };
        if (pid <= 4) return info;
        info.Path = ProgramPath(pid);
        try {
            foreach (ManagementBaseObject o in Query(@"root\cimv2", "SELECT ProcessId, ParentProcessId, CommandLine, ExecutablePath FROM Win32_Process WHERE ProcessId = " + pid)) {
                info.ParentPid = Convert.ToInt32(o["ParentProcessId"]);
                info.CommandLine = o["CommandLine"] as string ?? "";
                if (string.IsNullOrEmpty(info.Path)) info.Path = Logic.NormalizePath(o["ExecutablePath"] as string ?? "");
                break;
            }
            if (info.ParentPid > 4) info.ParentPath = ProgramPath(info.ParentPid);
        } catch { }
        return info;
    }

    // Freezes first (stops sending immediately), then kills it and safe non-critical descendants.
    public static string Kill(int pid, string expectedPath) {
        int ownPid = Process.GetCurrentProcess().Id;
        if (pid <= 4 || pid == ownPid) return "protected process";
        IntPtr h = OpenProcess(0x1000 | 0x0800 | 0x0001, false, pid);
        if (h == IntPtr.Zero) return "it had already closed or could not be opened";
        try {
            if (!Logic.Same(PathOf(h), expectedPath)) return "it had already closed";
            string r = NtSuspendProcess(h) == 0 ? "frozen, " : "";
            var kids = new List<int>();
            try { kids = Descendants(pid); } catch { }
            r += TerminateProcess(h, 1) ? "killed" : "KILL FAILED";
            Folders f = Folders();
            int kidsKilled = 0;
            foreach (int k in kids) {
                if (k <= 4 || k == ownPid) continue;
                IntPtr c = OpenProcess(0x1000 | 0x0001, false, k);
                if (c == IntPtr.Zero) continue;
                try {
                    string kp = PathOf(c);
                    if (kp == "" || Logic.IsCritical(kp, f) || Logic.IsDefender(kp, f)) continue;
                    if (TerminateProcess(c, 1)) kidsKilled++;
                } finally {
                    CloseHandle(c);
                }
            }
            if (kidsKilled > 0) r += " (+" + kidsKilled + " child)";
            return r;
        } finally {
            CloseHandle(h);
        }
    }

    static List<int> Descendants(int root) {
        var all = new List<Tuple<int, int, string>>();
        foreach (ManagementBaseObject o in Query(@"root\cimv2", "SELECT ProcessId, ParentProcessId, CreationDate FROM Win32_Process")) {
            all.Add(Tuple.Create(Convert.ToInt32(o["ProcessId"]), Convert.ToInt32(o["ParentProcessId"]), (string)o["CreationDate"] ?? ""));
        }
        var found = new List<int>();
        var todo = new Queue<Tuple<int, int, string>>(all.Where(x => x.Item1 == root));
        while (todo.Count > 0) {
            var p = todo.Dequeue();
            foreach (var c in all.Where(x => x.Item2 == p.Item1 && x.Item1 != p.Item1 && string.CompareOrdinal(x.Item3, p.Item3) >= 0 && !found.Contains(x.Item1) && x.Item1 != root)) {
                found.Add(c.Item1);
                todo.Enqueue(c);
            }
        }
        return found;
    }

    static List<ManagementBaseObject> Query(string scope, string q) {
        using (var s = new ManagementObjectSearcher(scope, q)) {
            return s.Get().Cast<ManagementBaseObject>().ToList();
        }
    }

    // ---- Signatures (Authenticode + Cached CRL Revocation + Windows Catalog) & SHA-256 ----
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct TrustFile {
        public uint Size;
        [MarshalAs(UnmanagedType.LPWStr)] public string Path;
        public IntPtr File;
        public IntPtr Subject;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct TrustData {
        public uint Size;
        public IntPtr Policy;
        public IntPtr Sip;
        public uint Ui;
        public uint Revocation;
        public uint Union;
        public IntPtr File;
        public uint State;
        public IntPtr StateData;
        public IntPtr Url;
        public uint Flags;
        public uint Context;
        public IntPtr Settings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct CATALOG_INFO {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }

    [DllImport("wintrust.dll")]
    static extern int WinVerifyTrust(IntPtr wnd, ref Guid action, ref TrustData data);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, ref Guid pgSubsystem, string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, IntPtr hFile, ref uint pcbHash, byte[] pbHash, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    static extern bool CryptCATAdminAcquireContext(out IntPtr phCatAdmin, ref Guid pgSubsystem, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    static extern bool CryptCATAdminCalcHashFromFileHandle(IntPtr hFile, ref uint pcbHash, byte[] pbHash, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, ref IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

    static readonly ConcurrentDictionary<string, SigInfo> sigCache = new ConcurrentDictionary<string, SigInfo>();
    static readonly ConcurrentDictionary<string, string> hashCache = new ConcurrentDictionary<string, string>();
    const int MaxCacheEntries = 2048;

    static string FileCacheKey(string path) {
        try {
            var fi = new FileInfo(path);
            if (!fi.Exists) return null;
            return path.ToLowerInvariant() + "|" + fi.Length + "|" + fi.LastWriteTimeUtc.Ticks + "|" + fi.CreationTimeUtc.Ticks;
        } catch {
            return null;
        }
    }

    static string ExtractSignerName(string filePath) {
        try {
            using (var c = new X509Certificate2(X509Certificate.CreateFromSignedFile(filePath))) {
                return c.GetNameInfo(X509NameType.SimpleName, false) ?? "";
            }
        } catch {
            return "";
        }
    }

    static uint VerifyFileTrust(string path) {
        var f = new TrustFile { Size = (uint)Marshal.SizeOf(typeof(TrustFile)), Path = path };
        IntPtr pf = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(TrustFile)));
        Marshal.StructureToPtr(f, pf, false);
        try {
            // Revocation = 1 (WTD_REVOKE_WHOLECHAIN), Flags = 0x1000 (WTD_CACHE_ONLY_URL_RETRIEVAL) -> no outbound network calls.
            var d = new TrustData {
                Size = (uint)Marshal.SizeOf(typeof(TrustData)),
                Ui = 2,
                Revocation = 1,
                Union = 1,
                File = pf,
                Flags = 0x1000
            };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            return unchecked((uint)WinVerifyTrust(new IntPtr(-1), ref action, ref d));
        } finally {
            Marshal.DestroyStructure(pf, typeof(TrustFile));
            Marshal.FreeHGlobal(pf);
        }
    }

    static SigInfo CheckCatalogSignature(string path) {
        Guid driverAction = new Guid("F750E6C3-38EE-11d1-85E5-00C04FC295EE");
        // Try SHA256 catalog first (Windows 8+), then SHA1 fallback.
        SigInfo info = TryCatalogPass(path, ref driverAction, true);
        if (info != null) return info;
        return TryCatalogPass(path, ref driverAction, false);
    }

    static SigInfo TryCatalogPass(string path, ref Guid subsystem, bool sha256) {
        IntPtr hAdmin = IntPtr.Zero;
        IntPtr hCatInfo = IntPtr.Zero;
        try {
            bool okAdmin;
            if (sha256) {
                try { okAdmin = CryptCATAdminAcquireContext2(out hAdmin, ref subsystem, "SHA256", IntPtr.Zero, 0); }
                catch { return null; }
            } else {
                okAdmin = CryptCATAdminAcquireContext(out hAdmin, ref subsystem, 0);
            }
            if (!okAdmin || hAdmin == IntPtr.Zero) return null;

            byte[] hash = null;
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
                uint size = 0;
                if (sha256) {
                    CryptCATAdminCalcHashFromFileHandle2(hAdmin, fs.SafeFileHandle.DangerousGetHandle(), ref size, null, 0);
                    if (size == 0) return null;
                    hash = new byte[size];
                    if (!CryptCATAdminCalcHashFromFileHandle2(hAdmin, fs.SafeFileHandle.DangerousGetHandle(), ref size, hash, 0)) return null;
                } else {
                    CryptCATAdminCalcHashFromFileHandle(fs.SafeFileHandle.DangerousGetHandle(), ref size, null, 0);
                    if (size == 0) return null;
                    hash = new byte[size];
                    if (!CryptCATAdminCalcHashFromFileHandle(fs.SafeFileHandle.DangerousGetHandle(), ref size, hash, 0)) return null;
                }
            }

            IntPtr prev = IntPtr.Zero;
            hCatInfo = CryptCATAdminEnumCatalogFromHash(hAdmin, hash, (uint)hash.Length, 0, ref prev);
            if (hCatInfo == IntPtr.Zero) return null;

            var catInfo = new CATALOG_INFO();
            catInfo.cbStruct = (uint)Marshal.SizeOf(typeof(CATALOG_INFO));
            if (!CryptCATCatalogInfoFromContext(hCatInfo, ref catInfo, 0)) return null;
            if (string.IsNullOrEmpty(catInfo.wszCatalogFile) || !File.Exists(catInfo.wszCatalogFile)) return null;

            uint trust = VerifyFileTrust(catInfo.wszCatalogFile);
            string pub = ExtractSignerName(catInfo.wszCatalogFile);
            if (trust == 0) {
                return new SigInfo { Status = SigStatus.CatalogSigned, Publisher = string.IsNullOrEmpty(pub) ? "Microsoft Windows" : pub };
            }
            if (trust == 0x800B010CU) {
                return new SigInfo { Status = SigStatus.Revoked, Publisher = pub };
            }
            return new SigInfo { Status = SigStatus.Invalid, Publisher = pub };
        } catch {
            return null;
        } finally {
            if (hCatInfo != IntPtr.Zero && hAdmin != IntPtr.Zero) CryptCATAdminReleaseCatalogContext(hAdmin, hCatInfo, 0);
            if (hAdmin != IntPtr.Zero) CryptCATAdminReleaseContext(hAdmin, 0);
        }
    }

    public static SigInfo CheckSignature(string path) {
        string np = Logic.NormalizePath(path);
        if (string.IsNullOrEmpty(np) || !File.Exists(np)) return new SigInfo { Status = SigStatus.Unsigned };
        string key = FileCacheKey(np);
        if (key == null) return new SigInfo { Status = SigStatus.Unsigned };

        SigInfo cached;
        if (sigCache.TryGetValue(key, out cached)) return cached;

        SigInfo result;
        try {
            uint rc = VerifyFileTrust(np);
            if (rc == 0) {
                result = new SigInfo { Status = SigStatus.Valid, Publisher = ExtractSignerName(np) };
            } else if (rc == 0x800B010CU) { // CERT_E_REVOKED
                result = new SigInfo { Status = SigStatus.Revoked, Publisher = ExtractSignerName(np) };
            } else if (rc == 0x80096010U || rc == 0x800B0109U) { // TRUST_E_BAD_DIGEST / CERT_E_UNTRUSTEDROOT
                result = new SigInfo { Status = SigStatus.Invalid, Publisher = ExtractSignerName(np) };
            } else if (rc == 0x800B0100U) { // TRUST_E_NOSIGNATURE -> check Windows Catalog
                result = CheckCatalogSignature(np) ?? new SigInfo { Status = SigStatus.Unsigned };
            } else if (rc == 0x80092013U || rc == 0x80092012U) {
                // CRYPT_E_REVOCATION_OFFLINE / CRYPT_E_NO_REVOCATION_CHECK: offline cache lacked CRL; treat embedded valid sig cautiously by retrying without revocation.
                result = new SigInfo { Status = SigStatus.Unsigned, Publisher = ExtractSignerName(np) };
                if (TryVerifyIgnoreOfflineRevocation(np)) {
                    result = new SigInfo { Status = SigStatus.Valid, Publisher = ExtractSignerName(np) };
                }
            } else {
                result = new SigInfo { Status = SigStatus.Unsigned };
            }
        } catch {
            result = new SigInfo { Status = SigStatus.Unsigned };
        }

        if (sigCache.Count > MaxCacheEntries) sigCache.Clear();
        sigCache[key] = result;
        return result;
    }

    static bool TryVerifyIgnoreOfflineRevocation(string path) {
        var f = new TrustFile { Size = (uint)Marshal.SizeOf(typeof(TrustFile)), Path = path };
        IntPtr pf = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(TrustFile)));
        Marshal.StructureToPtr(f, pf, false);
        try {
            var d = new TrustData {
                Size = (uint)Marshal.SizeOf(typeof(TrustData)),
                Ui = 2,
                Revocation = 0,
                Union = 1,
                File = pf,
                Flags = 0x1010
            };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            return WinVerifyTrust(new IntPtr(-1), ref action, ref d) == 0;
        } finally {
            Marshal.DestroyStructure(pf, typeof(TrustFile));
            Marshal.FreeHGlobal(pf);
        }
    }

    public static string Publisher(string path) {
        SigInfo s = CheckSignature(path);
        return s.IsTrustedSig ? (string.IsNullOrEmpty(s.Publisher) ? "Verified" : s.Publisher) : null;
    }

    public static string Sha256(string path) {
        string np = Logic.NormalizePath(path);
        if (string.IsNullOrEmpty(np) || !File.Exists(np)) return "";
        string key = FileCacheKey(np);
        if (key == null) return "";
        string cached;
        if (hashCache.TryGetValue(key, out cached)) return cached;
        try {
            using (var sha = SHA256.Create())
            using (var fs = new FileStream(np, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
                byte[] b = sha.ComputeHash(fs);
                var sb = new StringBuilder(64);
                for (int i = 0; i < b.Length; i++) sb.Append(b[i].ToString("x2"));
                string hex = sb.ToString();
                if (hashCache.Count > MaxCacheEntries) hashCache.Clear();
                hashCache[key] = hex;
                return hex;
            }
        } catch {
            return "";
        }
    }

    // ---- Network ----
    [DllImport("iphlpapi.dll")] static extern uint GetExtendedTcpTable(IntPtr buf, ref int size, bool order, int family, int cls, uint res);
    [DllImport("iphlpapi.dll")] static extern uint GetExtendedUdpTable(IntPtr buf, ref int size, bool order, int family, int cls, uint res);

    static byte[] Table(bool tcp, int family) {
        int size = 0;
        for (int i = 0; i < 6; i++) {
            IntPtr b = Marshal.AllocHGlobal(Math.Max(size, 4));
            try {
                uint r = tcp ? GetExtendedTcpTable(b, ref size, false, family, 5, 0) : GetExtendedUdpTable(b, ref size, false, family, 1, 0);
                if (r == 0) { var a = new byte[size]; Marshal.Copy(b, a, 0, size); return a; }
                if (r != 122) break;
                size += 4096;
            } finally {
                Marshal.FreeHGlobal(b);
            }
        }
        return new byte[4];
    }

    static string Ip(byte[] t, int o, int len) { var a = new byte[len]; Array.Copy(t, o, a, 0, len); return new IPAddress(a).ToString(); }
    static int Port(byte[] t, int o) { return (t[o] << 8) | t[o + 1]; }

    public static List<NetRow> Network() {
        var rows = new List<NetRow>();
        int[] fams = { 2, 23 };
        foreach (int fam in fams) {
            bool v4 = fam == 2;
            byte[] t = Table(true, fam);
            int n = BitConverter.ToInt32(t, 0);
            int w = v4 ? 24 : 56;
            for (int i = 0, o = 4; i < n && o + w <= t.Length; i++, o += w) {
                int st = BitConverter.ToInt32(t, v4 ? o : o + 48);
                if (st != 2 && st != 5 && st != 3) continue;
                rows.Add(new NetRow {
                    Proto = "TCP",
                    State = st == 2 ? "Listening" : st == 5 ? "Connected" : "Connecting",
                    Local = v4 ? Ip(t, o + 4, 4) : Ip(t, o, 16),
                    LocalPort = Port(t, v4 ? o + 8 : o + 20),
                    Remote = st == 2 ? "" : v4 ? Ip(t, o + 12, 4) : Ip(t, o + 24, 16),
                    RemotePort = st == 2 ? 0 : Port(t, v4 ? o + 16 : o + 44),
                    Pid = BitConverter.ToInt32(t, v4 ? o + 20 : o + 52)
                });
            }
            t = Table(false, fam);
            n = BitConverter.ToInt32(t, 0);
            w = v4 ? 12 : 28;
            for (int i = 0, o = 4; i < n && o + w <= t.Length; i++, o += w) {
                rows.Add(new NetRow {
                    Proto = "UDP",
                    State = "Listening",
                    Local = v4 ? Ip(t, o, 4) : Ip(t, o, 16),
                    LocalPort = Port(t, v4 ? o + 4 : o + 20),
                    Remote = "",
                    Pid = BitConverter.ToInt32(t, v4 ? o + 8 : o + 24)
                });
            }
        }
        var names = new Dictionary<int, string>();
        foreach (var p in Process.GetProcesses()) {
            using (p) { names[p.Id] = p.ProcessName; }
        }
        var paths = new Dictionary<int, string>();
        foreach (var r in rows) {
            if (!paths.ContainsKey(r.Pid)) paths[r.Pid] = ProgramPath(r.Pid);
            r.Path = paths[r.Pid];
            string nm;
            r.Name = r.Pid == 4 ? "Windows (System)" : (names.TryGetValue(r.Pid, out nm) ? nm : "PID " + r.Pid);
        }
        return rows;
    }

    // Zero-lag network polling: never calls Process.GetProcesses() and caches PID -> (Name, Path).
    public static List<NetRow> NetworkFast(Dictionary<int, Tuple<string, string>> pidCache) {
        var rows = new List<NetRow>();
        int[] fams = { 2, 23 };
        foreach (int fam in fams) {
            bool v4 = fam == 2;
            byte[] t = Table(true, fam);
            int n = BitConverter.ToInt32(t, 0);
            int w = v4 ? 24 : 56;
            for (int i = 0, o = 4; i < n && o + w <= t.Length; i++, o += w) {
                int st = BitConverter.ToInt32(t, v4 ? o : o + 48);
                if (st != 2 && st != 5 && st != 3) continue;
                rows.Add(new NetRow {
                    Proto = "TCP",
                    State = st == 2 ? "Listening" : st == 5 ? "Connected" : "Connecting",
                    Local = v4 ? Ip(t, o + 4, 4) : Ip(t, o, 16),
                    LocalPort = Port(t, v4 ? o + 8 : o + 20),
                    Remote = st == 2 ? "" : v4 ? Ip(t, o + 12, 4) : Ip(t, o + 24, 16),
                    RemotePort = st == 2 ? 0 : Port(t, v4 ? o + 16 : o + 44),
                    Pid = BitConverter.ToInt32(t, v4 ? o + 20 : o + 52)
                });
            }
            t = Table(false, fam);
            n = BitConverter.ToInt32(t, 0);
            w = v4 ? 12 : 28;
            for (int i = 0, o = 4; i < n && o + w <= t.Length; i++, o += w) {
                rows.Add(new NetRow {
                    Proto = "UDP",
                    State = "Listening",
                    Local = v4 ? Ip(t, o, 4) : Ip(t, o, 16),
                    LocalPort = Port(t, v4 ? o + 4 : o + 20),
                    Remote = "",
                    Pid = BitConverter.ToInt32(t, v4 ? o + 8 : o + 24)
                });
            }
        }
        if (pidCache == null) pidCache = new Dictionary<int, Tuple<string, string>>();
        if (pidCache.Count > 512) pidCache.Clear();

        foreach (NetRow r in rows) {
            Tuple<string, string> cached;
            if (!pidCache.TryGetValue(r.Pid, out cached)) {
                string path = ProgramPath(r.Pid);
                string nm = r.Pid == 4 ? "Windows (System)" : (string.IsNullOrEmpty(path) ? ("PID " + r.Pid) : Path.GetFileNameWithoutExtension(path));
                cached = Tuple.Create(nm, path);
                pidCache[r.Pid] = cached;
            }
            r.Name = cached.Item1;
            r.Path = cached.Item2;
        }
        return rows;
    }

    // ---- 100% Local Windows DNS Cache (ZERO network traffic) ----
    const uint DNS_QUERY_NO_WIRE_QUERY = 0x00000010;

    [DllImport("dnsapi.dll", EntryPoint = "DnsGetCacheDataTable")]
    static extern int DnsGetCacheDataTable(out IntPtr ppEntry);

    [DllImport("dnsapi.dll", EntryPoint = "DnsQuery_W", CharSet = CharSet.Unicode)]
    static extern int DnsQuery_W(string pszName, ushort wType, uint options, IntPtr pExtra, out IntPtr ppQueryResults, IntPtr pReserved);

    [DllImport("dnsapi.dll", EntryPoint = "DnsRecordListFree")]
    static extern void DnsRecordListFree(IntPtr pRecordList, int freeType);

    public static Dictionary<string, string> GetLocalDnsMap() {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var queries = new List<Tuple<string, ushort>>();
        IntPtr head = IntPtr.Zero;
        try {
            if (DnsGetCacheDataTable(out head) == 0 || head == IntPtr.Zero) return map;
            IntPtr cur = head;
            int guard = 0;
            while (cur != IntPtr.Zero && guard < 250) {
                guard++;
                IntPtr next = Marshal.ReadIntPtr(cur, 0);
                IntPtr namePtr = Marshal.ReadIntPtr(cur, IntPtr.Size);
                ushort wType = (ushort)Marshal.ReadInt16(cur, IntPtr.Size * 2);
                string host = namePtr != IntPtr.Zero ? Marshal.PtrToStringUni(namePtr) : null;
                if (!string.IsNullOrEmpty(host) && (wType == 1 || wType == 28)) {
                    queries.Add(Tuple.Create(host, wType));
                }
                cur = next;
            }
        } catch {
            return map;
        }

        int dataOffset = IntPtr.Size * 2 + 16;
        for (int i = 0; i < queries.Count; i++) {
            string host = queries[i].Item1;
            ushort wType = queries[i].Item2;
            IntPtr pRec = IntPtr.Zero;
            try {
                if (DnsQuery_W(host, wType, DNS_QUERY_NO_WIRE_QUERY, IntPtr.Zero, out pRec, IntPtr.Zero) != 0 || pRec == IntPtr.Zero) continue;
                IntPtr r = pRec;
                int inner = 0;
                while (r != IntPtr.Zero && inner < 32) {
                    inner++;
                    IntPtr next = Marshal.ReadIntPtr(r, 0);
                    ushort rt = (ushort)Marshal.ReadInt16(r, IntPtr.Size * 2);
                    if (rt == 1) {
                        byte[] ip4 = new byte[4];
                        Marshal.Copy(IntPtr.Add(r, dataOffset), ip4, 0, 4);
                        string ip = new IPAddress(ip4).ToString();
                        if (!map.ContainsKey(ip)) map[ip] = host;
                    } else if (rt == 28) {
                        byte[] ip6 = new byte[16];
                        Marshal.Copy(IntPtr.Add(r, dataOffset), ip6, 0, 16);
                        string ip = new IPAddress(ip6).ToString();
                        if (!map.ContainsKey(ip)) map[ip] = host;
                    }
                    r = next;
                }
            } catch { }
            finally {
                if (pRec != IntPtr.Zero) {
                    try { DnsRecordListFree(pRec, 1); } catch { }
                }
            }
        }
        return map;
    }

    // ---- Defender Exclusions ----
    public static List<ExclusionItem> GetDefenderExclusions() {
        var list = new List<ExclusionItem>();
        try {
            foreach (ManagementBaseObject o in Query(@"root\Microsoft\Windows\Defender", "SELECT ExclusionPath, ExclusionExtension, ExclusionProcess FROM MSFT_MpPreference")) {
                AddExclusions(list, "Path", o["ExclusionPath"] as string[]);
                AddExclusions(list, "Extension", o["ExclusionExtension"] as string[]);
                AddExclusions(list, "Process", o["ExclusionProcess"] as string[]);
            }
        } catch { }
        return list.OrderByDescending(x => x.Broad).ThenBy(x => x.Kind).ThenBy(x => x.Value, StringComparer.OrdinalIgnoreCase).ToList();
    }

    static void AddExclusions(List<ExclusionItem> list, string kind, string[] vals) {
        if (vals == null) return;
        for (int i = 0; i < vals.Length; i++) {
            string v = vals[i];
            if (string.IsNullOrEmpty(v)) continue;
            list.Add(new ExclusionItem { Kind = kind, Value = v.Trim(), Broad = Logic.IsBroadExclusion(kind, v) });
        }
    }

    // ---- hosts file monitor ----
    public static string HostsFilePath { get { return Path.Combine(Folders().Windows, @"System32\drivers\etc\hosts"); } }

    public static string GetHostsStamp() {
        try {
            string p = HostsFilePath;
            if (!File.Exists(p)) return "missing";
            var fi = new FileInfo(p);
            return fi.LastWriteTimeUtc.Ticks + "|" + fi.Length;
        } catch {
            return "";
        }
    }

    public static List<HostEntry> ReadHostsEntries() {
        try {
            string p = HostsFilePath;
            if (!File.Exists(p)) return new List<HostEntry>();
            using (var fs = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var sr = new StreamReader(fs, Encoding.UTF8)) {
                return Logic.ParseHostsFile(sr.ReadToEnd());
            }
        } catch {
            return new List<HostEntry>();
        }
    }

    // ---- On-demand Browser Extension Auditor ----
    static string ResolveExtensionMsgName(string verDir, string rawName) {
        if (string.IsNullOrEmpty(rawName) || !rawName.StartsWith("__MSG_", StringComparison.OrdinalIgnoreCase)) return "";
        string key = rawName.Substring(6).TrimEnd('_').Trim();
        if (key.Length == 0) return "";
        string[] locales = { @"_locales\en\messages.json", @"_locales\en_US\messages.json", @"_locales\en_GB\messages.json" };
        for (int i = 0; i < locales.Length; i++) {
            string path = Path.Combine(verDir, locales[i]);
            if (!File.Exists(path)) continue;
            try {
                string txt = File.ReadAllText(path, Encoding.UTF8);
                var rx = new Regex("\"" + Regex.Escape(key) + "\"\\s*:\\s*\\{[^}]*?\"message\"\\s*:\\s*\"([^\"]+)\"", RegexOptions.IgnoreCase | RegexOptions.Singleline);
                Match m = rx.Match(txt);
                if (m.Success) return m.Groups[1].Value;
            } catch { }
        }
        return "";
    }

    public static List<BrowserExtension> ScanBrowserExtensions() {
        var found = new List<BrowserExtension>();
        var defs = new[] {
            new[] { "Chrome", @"AppData\Local\Google\Chrome\User Data" },
            new[] { "Edge", @"AppData\Local\Microsoft\Edge\User Data" },
            new[] { "Brave", @"AppData\Local\BraveSoftware\Brave-Browser\User Data" },
            new[] { "Vivaldi", @"AppData\Local\Vivaldi\User Data" },
            new[] { "Opera", @"AppData\Roaming\Opera Software\Opera Stable" },
            new[] { "Opera GX", @"AppData\Roaming\Opera Software\Opera GX Stable" }
        };

        foreach (string userRoot in GetInteractiveUserProfiles()) {
            foreach (string[] def in defs) {
                string browser = def[0];
                string root = Path.Combine(userRoot, def[1]);
                if (!Directory.Exists(root)) continue;

                var profileDirs = new List<string>();
                if (Directory.Exists(Path.Combine(root, "Extensions"))) profileDirs.Add(root);
                try {
                    foreach (string sub in Directory.GetDirectories(root)) {
                        string nm = Path.GetFileName(sub) ?? "";
                        if ((nm == "Default" || nm.StartsWith("Profile ", StringComparison.OrdinalIgnoreCase))
                            && Directory.Exists(Path.Combine(sub, "Extensions"))) {
                            profileDirs.Add(sub);
                        }
                    }
                } catch { }

                foreach (string profDir in profileDirs) {
                    string profName = Logic.Same(profDir, root) ? "Default" : (Path.GetFileName(profDir) ?? "Default");
                    string extRoot = Path.Combine(profDir, "Extensions");
                    string[] extIds;
                    try { extIds = Directory.GetDirectories(extRoot); } catch { continue; }
                    foreach (string idDir in extIds) {
                        string id = Path.GetFileName(idDir) ?? "";
                        if (id == "Temp" || id.Length == 0) continue;
                        string[] vers;
                        try { vers = Directory.GetDirectories(idDir); } catch { continue; }
                        if (vers.Length == 0) continue;
                        string newest = vers.OrderByDescending(v => Path.GetFileName(v), StringComparer.OrdinalIgnoreCase).First();
                        string manifestPath = Path.Combine(newest, "manifest.json");
                        if (!File.Exists(manifestPath)) continue;
                        try {
                            string json = File.ReadAllText(manifestPath, Encoding.UTF8);
                            bool verified = File.Exists(Path.Combine(newest, @"_metadata\verified_contents.json"));
                            string resolved = "";
                            if (json.IndexOf("__MSG_", StringComparison.OrdinalIgnoreCase) >= 0) {
                                var m = Regex.Match(json, "\"name\"\\s*:\\s*\"(__MSG_[^\"]+)\"", RegexOptions.IgnoreCase);
                                if (m.Success) resolved = ResolveExtensionMsgName(newest, m.Groups[1].Value);
                            }
                            BrowserExtension ext = Logic.ParseExtensionManifest(json, browser, profName, id, newest, resolved, verified);
                            if (ext != null) found.Add(ext);
                        } catch { }
                    }
                }
            }
        }

        return found
            .OrderBy(x => x.Risk == "High" ? 0 : (x.Risk == "Medium" ? 1 : 2))
            .ThenBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    // ---- Firewall ----
    static object Com(string id) { return Activator.CreateInstance(Type.GetTypeFromProgID(id, true)); }
    static object Get(object o, string p, params object[] a) { return o.GetType().InvokeMember(p, BindingFlags.GetProperty, null, o, a); }
    static void Set(object o, string p, params object[] a) { o.GetType().InvokeMember(p, BindingFlags.SetProperty, null, o, a); }
    static object Call(object o, string m, params object[] a) { return o.GetType().InvokeMember(m, BindingFlags.InvokeMethod, null, o, a); }

    public static bool FirewallOn() {
        object p = Com("HNetCfg.FwPolicy2");
        return Profiles.All(x => (bool)Get(p, "FirewallEnabled", x));
    }

    public static void TurnFirewallOn() {
        object p = Com("HNetCfg.FwPolicy2");
        foreach (int x in Profiles) Set(p, "FirewallEnabled", x, true);
    }

    public static string InboundState() {
        object p = Com("HNetCfg.FwPolicy2");
        return string.Join(",", Profiles.Select(x => (bool)Get(p, "BlockAllInboundTraffic", x) ? "1" : "0").ToArray());
    }

    public static void SetInbound(string state) {
        if (string.IsNullOrEmpty(state)) state = "0,0,0";
        string[] s = state.Split(',');
        if (s.Length < 3) s = new[] { "0", "0", "0" };
        object p = Com("HNetCfg.FwPolicy2");
        for (int i = 0; i < 3; i++) Set(p, "BlockAllInboundTraffic", Profiles[i], s[i].Trim() == "1");
    }

    static string RuleName(string path) { return "DecoyGuard block: " + Logic.NormalizePath(path); }

    public static void Block(string path) {
        string np = Logic.NormalizePath(path);
        if (string.IsNullOrEmpty(np)) throw new Exception("No executable path was provided to block.");
        Unblock(np);
        object rules = Get(Com("HNetCfg.FwPolicy2"), "Rules");
        int[] dirs = { 1, 2 };
        foreach (int dir in dirs) {
            object r = Com("HNetCfg.FWRule");
            Set(r, "Name", RuleName(np));
            Set(r, "ApplicationName", np);
            Set(r, "Grouping", Group);
            Set(r, "Direction", dir);
            Set(r, "Action", 0);
            Set(r, "Profiles", 0x7fffffff);
            Set(r, "Enabled", true);
            Call(rules, "Add", r);
        }
    }

    public static List<string> Blocked() {
        var list = new List<string>();
        foreach (object r in (IEnumerable)Get(Com("HNetCfg.FwPolicy2"), "Rules")) {
            if (string.Equals(Get(r, "Grouping") as string, Group, StringComparison.OrdinalIgnoreCase)) {
                string app = Get(r, "ApplicationName") as string;
                if (!string.IsNullOrEmpty(app)) list.Add(Logic.NormalizePath(app));
            }
        }
        return list.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static bool Unblock(string path) {
        string target = RuleName(path);
        var toRemove = new List<string>();
        object rules = Get(Com("HNetCfg.FwPolicy2"), "Rules");
        foreach (object r in (IEnumerable)rules) {
            string name = Get(r, "Name") as string;
            if (!string.IsNullOrEmpty(name) && string.Equals(name, target, StringComparison.OrdinalIgnoreCase)) {
                toRemove.Add(name);
            }
        }
        foreach (string name in toRemove) {
            try { Call(rules, "Remove", name); } catch { }
        }
        return toRemove.Count > 0;
    }

    // ---- Whole-PC internet kill-switch (prefers MSFT_NetAdapter to include VPN/USB/virtual NICs) ----
    public static List<string> CutInternet() {
        var ids = new List<string>();
        bool usedModern = false;
        try {
            foreach (ManagementBaseObject o in Query(@"root\StandardCimv2", "SELECT InterfaceGuid, Status, InterfaceOperationalStatus, Virtual FROM MSFT_NetAdapter")) {
                var a = o as ManagementObject;
                if (a == null) continue;
                string guid = a["InterfaceGuid"] as string;
                if (string.IsNullOrEmpty(guid)) continue;
                uint opStatus = 0;
                try { opStatus = Convert.ToUInt32(a["InterfaceOperationalStatus"]); } catch { }
                string statusText = a["Status"] as string ?? "";
                bool isUp = opStatus == 1 || string.Equals(statusText, "Up", StringComparison.OrdinalIgnoreCase);
                if (!isUp) continue;
                try {
                    a.InvokeMethod("Disable", null);
                    if (!ids.Contains(guid, StringComparer.OrdinalIgnoreCase)) ids.Add(guid);
                    usedModern = true;
                } catch { }
            }
        } catch { }

        if (!usedModern && ids.Count == 0) {
            foreach (ManagementBaseObject o in Query(@"root\cimv2", "SELECT * FROM Win32_NetworkAdapter WHERE PhysicalAdapter=TRUE AND NetEnabled=TRUE")) {
                var a = o as ManagementObject;
                if (a == null) continue;
                string guid = a["GUID"] as string;
                if (string.IsNullOrEmpty(guid)) continue;
                try {
                    if (Convert.ToInt32(a.InvokeMethod("Disable", null)) == 0 && !ids.Contains(guid, StringComparer.OrdinalIgnoreCase)) {
                        ids.Add(guid);
                    }
                } catch { }
            }
        }
        return ids;
    }

    public static List<string> Reconnect(IEnumerable<string> ids) {
        var failed = (ids ?? new string[0]).Where(x => !string.IsNullOrEmpty(x)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (failed.Count == 0) return failed;

        try {
            foreach (ManagementBaseObject o in Query(@"root\StandardCimv2", "SELECT InterfaceGuid FROM MSFT_NetAdapter")) {
                var a = o as ManagementObject;
                if (a == null) continue;
                string guid = a["InterfaceGuid"] as string;
                if (string.IsNullOrEmpty(guid)) continue;
                int idx = failed.FindIndex(x => string.Equals(x, guid, StringComparison.OrdinalIgnoreCase));
                if (idx >= 0) {
                    try { a.InvokeMethod("Enable", null); failed.RemoveAt(idx); } catch { }
                }
            }
        } catch { }

        if (failed.Count > 0) {
            foreach (ManagementBaseObject o in Query(@"root\cimv2", "SELECT * FROM Win32_NetworkAdapter WHERE GUID IS NOT NULL")) {
                var a = o as ManagementObject;
                if (a == null) continue;
                string guid = a["GUID"] as string;
                if (string.IsNullOrEmpty(guid)) continue;
                int idx = failed.FindIndex(x => string.Equals(x, guid, StringComparison.OrdinalIgnoreCase));
                if (idx >= 0) {
                    try {
                        if (Convert.ToInt32(a.InvokeMethod("Enable", null)) == 0) failed.RemoveAt(idx);
                    } catch { }
                }
            }
        }
        return failed;
    }

    // ---- Microsoft Defender ----
    public static DefenderInfo Defender() {
        var d = new DefenderInfo();
        try {
            foreach (ManagementBaseObject o in Query(@"root\Microsoft\Windows\Defender", "SELECT * FROM MSFT_MpComputerStatus")) {
                d.Known = true;
                d.On = (bool)o["RealTimeProtectionEnabled"];
                d.SignatureAge = (int)Math.Min(9999u, Convert.ToUInt32(o["AntivirusSignatureAge"]));
                try { d.Tamper = (bool)o["IsTamperProtected"]; } catch { }
            }
        } catch { }
        if (!d.On) {
            try {
                foreach (ManagementBaseObject o in Query(@"root\SecurityCenter2", "SELECT * FROM AntiVirusProduct")) {
                    string n = o["displayName"] as string ?? "";
                    int state = Convert.ToInt32(o["productState"]);
                    if (n.IndexOf("Defender", StringComparison.OrdinalIgnoreCase) < 0 && ((state >> 12) & 0xF) == 1) d.OtherAv = n;
                }
            } catch { }
        }
        return d;
    }

    static string PowerShell { get { return Sys(@"WindowsPowerShell\v1.0\powershell.exe"); } }

    public static void TurnDefenderOn() {
        Run(PowerShell, "-NoProfile -NonInteractive -Command \"Set-MpPreference -DisableRealtimeMonitoring $false\"");
    }

    public static string FindMpCmdRun() {
        try {
            string platRoot = Path.Combine(Folders().ProgramData, @"Microsoft\Windows Defender\Platform");
            if (Directory.Exists(platRoot)) {
                var dirs = Directory.GetDirectories(platRoot)
                    .OrderByDescending(d => Path.GetFileName(d), StringComparer.OrdinalIgnoreCase)
                    .ToList();
                foreach (string d in dirs) {
                    string candidate = Path.Combine(d, "MpCmdRun.exe");
                    if (File.Exists(candidate)) return candidate;
                }
            }
        } catch { }
        return Path.Combine(Folders().ProgramFiles, @"Windows Defender\MpCmdRun.exe");
    }

    public static int ScanWithOutput(string args, Action<string> onLine, CancellationToken ct) {
        string exe = FindMpCmdRun();
        if (!File.Exists(exe)) throw new Exception("Microsoft Defender command-line scanner (MpCmdRun.exe) was not found on this PC.");
        var psi = new ProcessStartInfo(exe, args);
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;
        psi.RedirectStandardOutput = true;
        psi.RedirectStandardError = true;

        using (var p = new Process { StartInfo = psi }) {
            p.OutputDataReceived += (s, e) => { if (!string.IsNullOrEmpty(e.Data) && onLine != null) onLine(e.Data); };
            p.ErrorDataReceived += (s, e) => { if (!string.IsNullOrEmpty(e.Data) && onLine != null) onLine(e.Data); };
            if (!p.Start()) throw new Exception("Could not start Microsoft Defender scanner.");
            p.BeginOutputReadLine();
            p.BeginErrorReadLine();
            while (!p.WaitForExit(250)) {
                if (ct.IsCancellationRequested) {
                    try { p.Kill(); } catch { }
                    return -2;
                }
            }
            p.WaitForExit();
            return p.ExitCode;
        }
    }

    public static int Scan(string args) {
        return ScanWithOutput(args, null, CancellationToken.None);
    }

    public static int OfflineScan() {
        return Run(PowerShell, "-NoProfile -NonInteractive -Command \"$ErrorActionPreference='Stop'; Start-MpWDOScan\"", -1);
    }

    public static List<string[]> Threats() {
        var l = new List<string[]>();
        foreach (ManagementBaseObject o in Query(@"root\Microsoft\Windows\Defender", "SELECT * FROM MSFT_MpThreat")) {
            var res = o["Resources"] as string[];
            l.Add(new[] {
                (string)o["ThreatName"] ?? "",
                (bool)o["IsActive"] ? "ACTIVE" : "Handled",
                res == null ? "" : string.Join("; ", res)
            });
        }
        return l;
    }

    // ---- Startup & Persistence (Discovery + Enable/Disable + Stop/Start) ----
    static string GetInteractiveUserSid(out string profilePath) {
        profilePath = "";
        string mySid = WindowsIdentity.GetCurrent().User.Value;
        try {
            foreach (ManagementBaseObject o in Query(@"root\cimv2", "SELECT ProcessId FROM Win32_Process WHERE Name='explorer.exe'")) {
                var mo = o as ManagementObject;
                if (mo == null) continue;
                try {
                    object[] outSid = new object[1];
                    uint rc = Convert.ToUInt32(mo.InvokeMethod("GetOwnerSid", outSid));
                    if (rc != 0 || outSid[0] == null) continue;
                    string sid = outSid[0].ToString();
                    if (string.IsNullOrEmpty(sid)) continue;
                    if (string.Equals(sid, mySid, StringComparison.OrdinalIgnoreCase)) continue;
                    using (var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + sid)) {
                        if (key != null) {
                            string p = key.GetValue("ProfileImagePath") as string;
                            if (!string.IsNullOrEmpty(p)) profilePath = Logic.NormalizePath(Environment.ExpandEnvironmentVariables(p));
                        }
                    }
                    return sid;
                } catch { }
            }
        } catch { }
        return "";
    }

    static Dictionary<string, bool> ReadApprovedMap(RegistryKey root, string subKey) {
        var map = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        try {
            using (var k = root.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\" + subKey)) {
                if (k == null) return map;
                foreach (string name in k.GetValueNames()) {
                    byte[] data = k.GetValue(name) as byte[];
                    if (data != null && data.Length > 0) map[name] = Logic.IsStartupApprovedEnabled(data);
                }
            }
        } catch { }
        return map;
    }

    static string PackageFamilyFromFullName(string fullName) {
        if (string.IsNullOrEmpty(fullName)) return "";
        int firstUs = fullName.IndexOf('_');
        int doubleUs = fullName.LastIndexOf("__", StringComparison.Ordinal);
        if (firstUs <= 0 || doubleUs <= firstUs || doubleUs + 2 >= fullName.Length) return fullName;
        return fullName.Substring(0, firstUs) + "_" + fullName.Substring(doubleUs + 2);
    }

    class StorePkgMeta { public string DisplayName = ""; public string RootFolder = ""; }

    static Dictionary<string, StorePkgMeta> ReadStorePackagesMap(RegistryKey root) {
        var map = new Dictionary<string, StorePkgMeta>(StringComparer.OrdinalIgnoreCase);
        try {
            using (var k = root.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages")) {
                if (k == null) return map;
                foreach (string sub in k.GetSubKeyNames()) {
                    try {
                        using (var pk = k.OpenSubKey(sub)) {
                            if (pk == null) continue;
                            string family = PackageFamilyFromFullName(sub);
                            string disp = pk.GetValue("DisplayName") as string ?? "";
                            string rootDir = Logic.NormalizePath(pk.GetValue("PackageRootFolder") as string ?? "");
                            if (!string.IsNullOrEmpty(family)) {
                                map[family] = new StorePkgMeta { DisplayName = disp, RootFolder = rootDir };
                            }
                        }
                    } catch { }
                }
            }
        } catch { }
        return map;
    }

    static string FindPrimaryExeInPackage(string pkgRoot) {
        if (string.IsNullOrEmpty(pkgRoot) || !Directory.Exists(pkgRoot)) return "";
        try {
            string[] top = Directory.GetFiles(pkgRoot, "*.exe");
            if (top.Length == 1) return Logic.NormalizePath(top[0]);
            if (top.Length > 1) {
                var preferred = top.Where(x => {
                    string n = Path.GetFileNameWithoutExtension(x) ?? "";
                    return !n.StartsWith("unins", StringComparison.OrdinalIgnoreCase)
                        && !n.EndsWith("crashhandler", StringComparison.OrdinalIgnoreCase)
                        && !n.EndsWith("updater", StringComparison.OrdinalIgnoreCase);
                }).OrderByDescending(x => { try { return new FileInfo(x).Length; } catch { return 0L; } }).FirstOrDefault();
                if (!string.IsNullOrEmpty(preferred)) return Logic.NormalizePath(preferred);
            }
        } catch { }
        return "";
    }

    static void ResolveShortcut(string lnkPath, out string target, out string args) {
        target = lnkPath;
        args = "";
        try {
            object sh = Com("WScript.Shell");
            object link = Call(sh, "CreateShortcut", lnkPath);
            string tp = Get(link, "TargetPath") as string;
            string ag = Get(link, "Arguments") as string;
            if (!string.IsNullOrEmpty(tp)) target = Logic.NormalizePath(tp);
            if (!string.IsNullOrEmpty(ag)) args = ag.Trim();
        } catch { }
    }

    static void EnumerateRunKeys(RegistryKey root, string hiveLabel, string wherePrefix, RegistryView view, bool is32, List<StartupItem> outList) {
        string approvedSub = is32 ? "Run32" : "Run";
        Dictionary<string, bool> approved = ReadApprovedMap(root, approvedSub);
        string[] runKeys = { "Run", "RunOnce" };
        foreach (string key in runKeys) {
            try {
                using (var k = root.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\" + key)) {
                    if (k == null) continue;
                    foreach (string n in k.GetValueNames()) {
                        string c = Convert.ToString(k.GetValue(n)) ?? "";
                        string prog = Logic.ProgramFromCommand(Environment.ExpandEnvironmentVariables(c));
                        bool enabled = true;
                        bool enVal;
                        if (key == "Run" && approved.TryGetValue(n, out enVal)) enabled = enVal;
                        string where = wherePrefix
                            + (is32 ? " (32-bit)" : "")
                            + (key == "RunOnce" ? " (once)" : "");
                        outList.Add(new StartupItem {
                            Name = n,
                            Command = c,
                            Path = prog,
                            TargetPath = prog,
                            Where = where,
                            Kind = "Run",
                            Enabled = enabled,
                            CanToggle = (key == "Run"),
                            Hive = hiveLabel,
                            ApprovedSubKey = approvedSub,
                            ValueName = n
                        });
                    }
                }
            } catch { }
        }
    }

    static void EnumerateStartupFolder(string dir, string hiveLabel, string whereLabel, RegistryKey approvedRoot, List<StartupItem> outList) {
        if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return;
        Dictionary<string, bool> approved = ReadApprovedMap(approvedRoot, "StartupFolder");
        try {
            foreach (string x in Directory.GetFiles(dir)) {
                if (x.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                string fileName = Path.GetFileName(x);
                string target = x;
                string args = "";
                string cmd = x;
                if (x.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase)) {
                    ResolveShortcut(x, out target, out args);
                    cmd = string.IsNullOrEmpty(args) ? target : "\"" + target + "\" " + args;
                }
                bool enabled = true;
                bool enVal;
                if (approved.TryGetValue(fileName, out enVal)) enabled = enVal;
                outList.Add(new StartupItem {
                    Name = fileName,
                    Command = cmd,
                    Path = x,
                    TargetPath = target,
                    Where = whereLabel,
                    Kind = "StartupFolder",
                    Enabled = enabled,
                    CanToggle = true,
                    Hive = hiveLabel,
                    ApprovedSubKey = "StartupFolder",
                    ValueName = fileName
                });
            }
        } catch { }
    }

    static void EnumerateStoreStartupTasks(RegistryKey root, string hiveLabel, List<StartupItem> outList) {
        Dictionary<string, StorePkgMeta> pkgMap = ReadStorePackagesMap(root);
        try {
            using (var am = root.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData")) {
                if (am == null) return;
                foreach (string pkg in am.GetSubKeyNames()) {
                    try {
                        using (var pkgKey = am.OpenSubKey(pkg)) {
                            if (pkgKey == null) continue;
                            foreach (string taskId in pkgKey.GetSubKeyNames()) {
                                try {
                                    using (var tk = pkgKey.OpenSubKey(taskId)) {
                                        if (tk == null) continue;
                                        object rawState = tk.GetValue("State");
                                        if (rawState == null) continue;
                                        int state = Convert.ToInt32(rawState);
                                        StorePkgMeta meta;
                                        pkgMap.TryGetValue(pkg, out meta);
                                        string disp = meta != null ? meta.DisplayName : "";
                                        string pkgRoot = meta != null ? meta.RootFolder : "";
                                        string primaryExe = FindPrimaryExeInPackage(pkgRoot);
                                        string target = !string.IsNullOrEmpty(primaryExe) ? primaryExe : pkgRoot;
                                        string name = Logic.FriendlyStoreName(pkg, disp);
                                        bool canToggle = (state != 3 && state != 4); // disabled/enabled by policy cannot be toggled here
                                        outList.Add(new StartupItem {
                                            Name = name,
                                            Command = !string.IsNullOrEmpty(target) ? target : (pkg + "\\" + taskId),
                                            Path = target,
                                            TargetPath = target,
                                            Where = "Microsoft Store app",
                                            Kind = "StoreApp",
                                            Enabled = Logic.IsStoreStartupEnabled(state),
                                            CanToggle = canToggle,
                                            Hive = hiveLabel,
                                            ValueName = pkg + "\\" + taskId,
                                            PackageRoot = pkgRoot
                                        });
                                    }
                                } catch { }
                            }
                        }
                    } catch { }
                }
            }
        } catch { }
    }

    // Zero-lag background persistence baseline: zero Process.GetProcesses(), zero Schedule.Service COM walk, zero WindowsApps exe scans.
    public static List<StartupItem> StartupQuick() {
        var l = new List<StartupItem>();
        RegistryView[] views = { RegistryView.Registry64, RegistryView.Registry32 };
        foreach (RegistryView view in views) {
            bool is32 = (view == RegistryView.Registry32);
            try {
                using (var b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view)) {
                    EnumerateRunKeys(b, "HKLM", "Machine registry", view, is32, l);
                }
            } catch { }
            try {
                using (var b = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view)) {
                    EnumerateRunKeys(b, "HKCU", "User registry", view, is32, l);
                }
            } catch { }
        }
        try {
            string uDir = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
            if (Directory.Exists(uDir)) {
                foreach (string x in Directory.GetFiles(uDir)) {
                    if (x.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                    string fn = Path.GetFileName(x);
                    l.Add(new StartupItem { Name = fn, Command = x, Path = x, TargetPath = x, Where = "User Startup folder", Kind = "StartupFolder", Hive = "HKCU", ValueName = fn });
                }
            }
            string cDir = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
            if (Directory.Exists(cDir)) {
                foreach (string x in Directory.GetFiles(cDir)) {
                    if (x.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                    string fn = Path.GetFileName(x);
                    l.Add(new StartupItem { Name = fn, Command = x, Path = x, TargetPath = x, Where = "All-users Startup folder", Kind = "StartupFolder", Hive = "HKLM", ValueName = fn });
                }
            }
        } catch { }
        return l;
    }

    public static List<StartupItem> Startup() {
        var l = new List<StartupItem>();

        string interactiveProfile;
        string interactiveSid = GetInteractiveUserSid(out interactiveProfile);

        // 1. Registry Run / RunOnce (HKLM 64+32, HKCU 64+32, and interactive HKU\<SID> if elevated as separate admin)
        RegistryView[] views = { RegistryView.Registry64, RegistryView.Registry32 };
        foreach (RegistryView view in views) {
            bool is32 = (view == RegistryView.Registry32);
            try {
                using (var b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view)) {
                    EnumerateRunKeys(b, "HKLM", "Machine registry", view, is32, l);
                }
            } catch { }
            try {
                using (var b = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view)) {
                    EnumerateRunKeys(b, "HKCU", "User registry", view, is32, l);
                }
            } catch { }
        }
        if (!string.IsNullOrEmpty(interactiveSid)) {
            try {
                using (var u = Registry.Users.OpenSubKey(interactiveSid)) {
                    if (u != null) {
                        EnumerateRunKeys(u, @"HKU\" + interactiveSid, "Signed-in user registry", RegistryView.Registry64, false, l);
                        EnumerateStoreStartupTasks(u, @"HKU\" + interactiveSid, l);
                    }
                }
            } catch { }
        }

        // 2. Startup folders (with .lnk resolution + StartupApproved state)
        try {
            using (var cu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64)) {
                EnumerateStartupFolder(Environment.GetFolderPath(Environment.SpecialFolder.Startup), "HKCU", "User Startup folder", cu, l);
                EnumerateStoreStartupTasks(cu, "HKCU", l);
            }
        } catch { }
        try {
            using (var lm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)) {
                EnumerateStartupFolder(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "HKLM", "All-users Startup folder", lm, l);
            }
        } catch { }
        if (!string.IsNullOrEmpty(interactiveSid) && !string.IsNullOrEmpty(interactiveProfile)) {
            string iStartup = Path.Combine(interactiveProfile, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup");
            try {
                using (var u = Registry.Users.OpenSubKey(interactiveSid)) {
                    if (u != null) EnumerateStartupFolder(iStartup, @"HKU\" + interactiveSid, "Signed-in user Startup folder", u, l);
                }
            } catch { }
        }

        // 3. Winlogon Userinit / Shell
        try {
            using (var b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var k = b.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon")) {
                if (k != null) {
                    string win = Folders().Windows.TrimEnd('\\');
                    string ui = (k.GetValue("Userinit") as string ?? "").Trim();
                    string sh = (k.GetValue("Shell") as string ?? "").Trim();
                    if (!string.IsNullOrEmpty(ui)) {
                        string expectedUi = win + @"\system32\userinit.exe,";
                        string first = ui.Split(',')[0].Trim();
                        string resolved = string.IsNullOrEmpty(first) ? "" : Logic.ProgramFromCommand(Environment.ExpandEnvironmentVariables(first));
                        bool modified = !string.Equals(ui, expectedUi, StringComparison.OrdinalIgnoreCase)
                            && !string.Equals(ui.TrimEnd(','), expectedUi.TrimEnd(','), StringComparison.OrdinalIgnoreCase);
                        l.Add(new StartupItem {
                            Name = modified ? "Userinit (modified)" : "Userinit",
                            Command = ui,
                            Path = resolved,
                            TargetPath = resolved,
                            Where = "Winlogon",
                            Kind = "Winlogon",
                            Enabled = true,
                            CanToggle = false,
                            Hive = "HKLM",
                            ValueName = "Userinit"
                        });
                    }
                    if (!string.IsNullOrEmpty(sh)) {
                        string resolved = string.Equals(sh, "explorer.exe", StringComparison.OrdinalIgnoreCase)
                            ? win + @"\explorer.exe"
                            : Logic.ProgramFromCommand(Environment.ExpandEnvironmentVariables(sh));
                        bool isDefault = string.Equals(sh, "explorer.exe", StringComparison.OrdinalIgnoreCase)
                            || Logic.Same(sh, win + @"\explorer.exe");
                        l.Add(new StartupItem {
                            Name = isDefault ? "Shell" : "Shell (modified)",
                            Command = sh,
                            Path = resolved,
                            TargetPath = resolved,
                            Where = "Winlogon",
                            Kind = "Winlogon",
                            Enabled = true,
                            CanToggle = false,
                            Hive = "HKLM",
                            ValueName = "Shell"
                        });
                    }
                }
            }
        } catch { }

        // 4. Scheduled Tasks (both Enabled and Disabled non-system tasks)
        try {
            object sched = Com("Schedule.Service");
            Call(sched, "Connect");
            object root = Call(sched, "GetFolder", @"\");
            Folders f = Folders();
            WalkTasks(root, @"\", f, l, 0);
        } catch { }

        // Deduplicate by stable Key
        var dedup = new List<StartupItem>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (StartupItem item in l) {
            if (seen.Add(item.Key)) dedup.Add(item);
        }

        // Snapshot running processes once so every item shows accurate live Running state
        var procs = new List<Tuple<int, string>>();
        foreach (Process p in Process.GetProcesses()) {
            using (p) {
                try {
                    if (p.Id <= 4) continue;
                    string path = ProgramPath(p.Id);
                    if (!string.IsNullOrEmpty(path)) procs.Add(Tuple.Create(p.Id, path));
                } catch { }
            }
        }
        foreach (StartupItem item in dedup) {
            for (int i = 0; i < procs.Count; i++) {
                var pr = procs[i];
                bool match = false;
                if (item.Kind == "StoreApp" && !string.IsNullOrEmpty(item.PackageRoot) && Logic.Under(pr.Item2, item.PackageRoot)) {
                    match = true;
                } else if (!string.IsNullOrEmpty(item.TargetPath) && Logic.Same(pr.Item2, item.TargetPath)) {
                    match = true;
                }
                if (match) {
                    item.Running = true;
                    item.RunningPid = pr.Item1;
                    break;
                }
            }
        }

        return dedup;
    }

    static void WalkTasks(object folder, string folderPath, Folders f, List<StartupItem> outList, int depth) {
        if (depth > 8 || outList.Count > 500) return;
        try {
            object tasks = Call(folder, "GetTasks", 0);
            foreach (object t in (IEnumerable)tasks) {
                try {
                    bool enabled = (bool)Get(t, "Enabled");
                    string name = Get(t, "Name") as string ?? "";
                    string full = Get(t, "Path") as string ?? (folderPath + name);
                    if (string.Equals(name, TaskName, StringComparison.OrdinalIgnoreCase) && string.Equals(folderPath, @"\", StringComparison.Ordinal)) {
                        continue;
                    }
                    object def = Get(t, "Definition");
                    object actions = Get(def, "Actions");
                    foreach (object a in (IEnumerable)actions) {
                        int type = Convert.ToInt32(Get(a, "Type"));
                        if (type != 0) continue; // TASK_ACTION_EXEC
                        string exe = Get(a, "Path") as string ?? "";
                        string args = Get(a, "Arguments") as string ?? "";
                        if (string.IsNullOrEmpty(exe)) continue;
                        string expandedExe = Logic.NormalizePath(Environment.ExpandEnvironmentVariables(exe.Trim('"')));
                        string fullCmd = string.IsNullOrEmpty(args) ? exe : (exe + " " + args);

                        bool inMsWin = full.StartsWith(@"\Microsoft\Windows\", StringComparison.OrdinalIgnoreCase);
                        if (inMsWin) {
                            if (Logic.IsWindowsSystemBin(expandedExe, f) && !Logic.IsSuspiciousCommand(fullCmd)) continue;
                        }
                        outList.Add(new StartupItem {
                            Name = name,
                            Command = fullCmd,
                            Path = expandedExe,
                            TargetPath = expandedExe,
                            Where = "Scheduled task (" + folderPath.TrimEnd('\\') + (folderPath == @"\" ? @"\" : "") + ")",
                            Kind = "ScheduledTask",
                            Enabled = enabled,
                            CanToggle = true,
                            Hive = "Task",
                            ValueName = full
                        });
                    }
                } catch { }
            }
        } catch { }
        try {
            object subs = Call(folder, "GetFolders", 0);
            foreach (object sub in (IEnumerable)subs) {
                string subPath = Get(sub, "Path") as string ?? folderPath;
                WalkTasks(sub, subPath, f, outList, depth + 1);
            }
        } catch { }
    }

    static RegistryKey OpenHiveWritable(string hiveLabel) {
        if (string.Equals(hiveLabel, "HKLM", StringComparison.OrdinalIgnoreCase)) {
            return RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        }
        if (!string.IsNullOrEmpty(hiveLabel) && hiveLabel.StartsWith(@"HKU\", StringComparison.OrdinalIgnoreCase)) {
            string sid = hiveLabel.Substring(4);
            return Registry.Users.OpenSubKey(sid, true);
        }
        return RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
    }

    public static void SetStartupEnabled(StartupItem item, bool enable) {
        if (item == null || !item.CanToggle) throw new Exception("This startup entry cannot be toggled here.");

        if (item.Kind == "Run" || item.Kind == "StartupFolder") {
            if (string.IsNullOrEmpty(item.ApprovedSubKey) || string.IsNullOrEmpty(item.ValueName)) {
                throw new Exception("Missing startup approval metadata for this entry.");
            }
            using (RegistryKey root = OpenHiveWritable(item.Hive)) {
                if (root == null) throw new Exception("Could not open registry hive " + item.Hive + ".");
                using (RegistryKey k = root.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\" + item.ApprovedSubKey)) {
                    byte[] data = new byte[12];
                    if (enable) {
                        data[0] = 0x02;
                    } else {
                        data[0] = 0x03;
                        byte[] ft = BitConverter.GetBytes(DateTime.UtcNow.ToFileTimeUtc());
                        Array.Copy(ft, 0, data, 4, 8);
                    }
                    k.SetValue(item.ValueName, data, RegistryValueKind.Binary);
                }
            }
            return;
        }

        if (item.Kind == "StoreApp") {
            using (RegistryKey root = OpenHiveWritable(item.Hive)) {
                if (root == null) throw new Exception("Could not open registry hive " + item.Hive + ".");
                string sub = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\" + item.ValueName;
                using (RegistryKey k = root.OpenSubKey(sub, true)) {
                    if (k == null) throw new Exception("Microsoft Store startup task key was not found.");
                    k.SetValue("State", enable ? 2 : 1, RegistryValueKind.DWord);
                    if (enable) k.SetValue("UserEnabledStartupOnce", 1, RegistryValueKind.DWord);
                }
            }
            return;
        }

        if (item.Kind == "ScheduledTask") {
            string flag = enable ? "/enable" : "/disable";
            int rc = Run(Sys("schtasks.exe"), "/change /tn \"" + item.ValueName + "\" " + flag);
            if (rc != 0) throw new Exception("Windows refused to " + (enable ? "enable" : "disable") + " the scheduled task (exit " + rc + ").");
            return;
        }

        throw new Exception("Unsupported startup item type: " + item.Kind);
    }

    public static int StopStartupApp(StartupItem item) {
        if (item == null) return 0;
        int ownPid = Process.GetCurrentProcess().Id;
        Folders f = Folders();
        int stopped = 0;
        foreach (Process p in Process.GetProcesses()) {
            using (p) {
                try {
                    if (p.Id <= 4 || p.Id == ownPid) continue;
                    string path = ProgramPath(p.Id);
                    if (string.IsNullOrEmpty(path)) continue;
                    if (Logic.IsCritical(path, f) || Logic.IsDefender(path, f)) continue;
                    bool match = (item.Kind == "StoreApp" && !string.IsNullOrEmpty(item.PackageRoot) && Logic.Under(path, item.PackageRoot))
                        || (!string.IsNullOrEmpty(item.TargetPath) && Logic.Same(path, item.TargetPath));
                    if (match) {
                        Kill(p.Id, path);
                        stopped++;
                    }
                } catch { }
            }
        }
        return stopped;
    }

    public static void StartStartupApp(StartupItem item) {
        if (item == null) throw new Exception("No startup item selected.");
        if (item.Kind == "ScheduledTask") {
            int rc = Run(Sys("schtasks.exe"), "/run /tn \"" + item.ValueName + "\"");
            if (rc != 0) throw new Exception("Could not start scheduled task (exit " + rc + ").");
            return;
        }
        if (item.Kind == "StoreApp") {
            string target = item.TargetPath;
            if (!string.IsNullOrEmpty(target) && File.Exists(target)) {
                OpenUrlSafe(target);
                return;
            }
            string exe = FindPrimaryExeInPackage(item.PackageRoot);
            if (!string.IsNullOrEmpty(exe)) {
                OpenUrlSafe(exe);
                return;
            }
            throw new Exception("Could not find a direct launcher for this Microsoft Store app.");
        }
        if (!string.IsNullOrEmpty(item.Path) && item.Path.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) && File.Exists(item.Path)) {
            OpenUrlSafe(item.Path);
            return;
        }
        string targetPath = string.IsNullOrEmpty(item.TargetPath) ? item.Path : item.TargetPath;
        if (string.IsNullOrEmpty(targetPath) || !File.Exists(targetPath)) {
            throw new Exception("Program file was not found: " + targetPath);
        }
        // Launch non-elevated via explorer.exe when there are no extra arguments
        string expandedCmd = Environment.ExpandEnvironmentVariables(item.Command ?? "").Trim();
        string prog = Logic.ProgramFromCommand(expandedCmd);
        string rest = "";
        if (!string.IsNullOrEmpty(expandedCmd) && !string.IsNullOrEmpty(prog) && expandedCmd.Length > prog.Length) {
            rest = expandedCmd.TrimStart('"');
            if (rest.StartsWith(prog, StringComparison.OrdinalIgnoreCase)) rest = rest.Substring(prog.Length).TrimStart('"', ' ');
            else rest = "";
        }
        if (!string.IsNullOrEmpty(rest)) {
            var psi = new ProcessStartInfo(targetPath, rest);
            psi.UseShellExecute = false;
            psi.WorkingDirectory = Path.GetDirectoryName(targetPath);
            Process.Start(psi);
        } else {
            OpenUrlSafe(targetPath);
        }
    }

    // ---- GitHub Auto-Updater ----
    public static ReleaseInfo CheckLatestRelease(string currentVer) {
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        string url = "https://api.github.com/repos/" + GitHubOwner + "/" + GitHubRepo + "/releases/latest";
        var req = (HttpWebRequest)WebRequest.Create(url);
        req.Method = "GET";
        req.UserAgent = "DecoyGuard/" + (currentVer ?? "3.1.0.0");
        req.Accept = "application/vnd.github+json";
        req.Timeout = 15000;
        req.ReadWriteTimeout = 15000;
        using (var resp = (HttpWebResponse)req.GetResponse())
        using (Stream s = resp.GetResponseStream())
        using (var sr = new StreamReader(s, Encoding.UTF8)) {
            string json = sr.ReadToEnd();
            return Logic.ParseGitHubRelease(json, currentVer, GitHubOwner, GitHubRepo);
        }
    }

    public static string DownloadAndApplyUpdate(ReleaseInfo rel, string stateDir, Action<int> onProgress) {
        if (rel == null || !Logic.IsTrustedDownloadUrl(rel.DownloadUrl, GitHubOwner, GitHubRepo)) {
            throw new Exception("Update download URL is missing or not from GitHub.");
        }
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        string staged = Path.Combine(stateDir, "update-staging.exe");
        if (File.Exists(staged)) { try { File.Delete(staged); } catch { } }

        var req = (HttpWebRequest)WebRequest.Create(rel.DownloadUrl);
        req.Method = "GET";
        req.AllowAutoRedirect = true;
        req.UserAgent = "DecoyGuard/" + VersionOf(Me);
        req.Timeout = 30000;
        req.ReadWriteTimeout = 30000;

        using (var resp = (HttpWebResponse)req.GetResponse()) {
            if (!Logic.IsTrustedDownloadUrl(resp.ResponseUri.AbsoluteUri, GitHubOwner, GitHubRepo)) {
                throw new Exception("Update redirect pointed to an untrusted host: " + resp.ResponseUri.Host);
            }
            long total = resp.ContentLength;
            long received = 0;
            int lastPct = -1;
            using (Stream input = resp.GetResponseStream())
            using (var output = new FileStream(staged, FileMode.Create, FileAccess.Write, FileShare.None)) {
                byte[] buf = new byte[16384];
                int read;
                while ((read = input.Read(buf, 0, buf.Length)) > 0) {
                    output.Write(buf, 0, read);
                    received += read;
                    if (total > 0 && onProgress != null) {
                        int pct = (int)Math.Min(100, (received * 100) / total);
                        if (pct != lastPct) { lastPct = pct; onProgress(pct); }
                    }
                }
            }
        }

        try {
            var fi = new FileInfo(staged);
            if (!fi.Exists || fi.Length < 32768) throw new Exception("Downloaded update file is incomplete.");
            using (var fs = new FileStream(staged, FileMode.Open, FileAccess.Read, FileShare.Read)) {
                if (fs.ReadByte() != 'M' || fs.ReadByte() != 'Z') {
                    throw new Exception("Downloaded update is not a valid Windows executable.");
                }
            }

            if (!string.IsNullOrEmpty(rel.ExpectedSha256)) {
                string actual = Sha256(staged);
                if (!string.Equals(actual, rel.ExpectedSha256, StringComparison.OrdinalIgnoreCase)) {
                    throw new Exception("Download integrity check failed (SHA-256 mismatch).");
                }
            }

            string newVer = VersionOf(staged);
            if (!Logic.IsNewerVersion(VersionOf(Me), newVer)) {
                throw new Exception("Downloaded binary (v" + newVer + ") is not newer than the running version.");
            }

            string target = Me;
            string old = target + ".old";
            if (File.Exists(old)) { try { File.Delete(old); } catch { } }
            File.Move(target, old);
            try {
                File.Copy(staged, target, true);
            } catch {
                try { File.Move(old, target); } catch { }
                throw;
            }

            if (File.Exists(InstalledExe) && !Logic.Same(InstalledExe, target)) {
                string instOld = InstalledExe + ".old";
                if (File.Exists(instOld)) { try { File.Delete(instOld); } catch { } }
                try {
                    File.Move(InstalledExe, instOld);
                    File.Copy(staged, InstalledExe, true);
                } catch {
                    try { if (!File.Exists(InstalledExe) && File.Exists(instOld)) File.Move(instOld, InstalledExe); } catch { }
                }
            }

            if (File.Exists(InstalledExe)) {
                try {
                    using (var b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                    using (var k = b.OpenSubKey(UninstallKey, true)) {
                        if (k != null) {
                            k.SetValue("DisplayVersion", VersionOf(InstalledExe));
                            k.SetValue("EstimatedSize", (int)(new FileInfo(InstalledExe).Length / 1024));
                        }
                    }
                } catch { }
            }

            return old;
        } finally {
            try { if (File.Exists(staged)) File.Delete(staged); } catch { }
        }
    }

    public static void CleanupOldUpdateFiles(string stateDir, string extraOldPath) {
        var candidates = new List<string>();
        if (!string.IsNullOrEmpty(extraOldPath)) candidates.Add(extraOldPath);
        candidates.Add(Me + ".old");
        if (File.Exists(InstalledExe)) candidates.Add(InstalledExe + ".old");
        if (!string.IsNullOrEmpty(stateDir)) candidates.Add(Path.Combine(stateDir, "update-staging.exe"));
        foreach (string p in candidates.Distinct(StringComparer.OrdinalIgnoreCase)) {
            if (!File.Exists(p)) continue;
            for (int i = 0; i < 10; i++) {
                try { File.Delete(p); break; }
                catch { Thread.Sleep(200); }
            }
        }
    }

    // ---- Optional VirusTotal v3 Hash-Only Lookup (never uploads private files) ----
    public static VtResult LookupVirusTotal(string sha256, string apiKey) {
        if (!Logic.IsValidSha256(sha256)) throw new Exception("Invalid SHA-256 hash.");
        string key = (apiKey ?? "").Trim();
        if (key.Length == 0) throw new Exception("No VirusTotal API key is configured.");

        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        string url = "https://www.virustotal.com/api/v3/files/" + sha256.ToLowerInvariant();
        var req = (HttpWebRequest)WebRequest.Create(url);
        req.Method = "GET";
        req.Headers["x-apikey"] = key;
        req.UserAgent = "DecoyGuard/" + VersionOf(Me);
        req.Accept = "application/json";
        req.Timeout = 15000;
        req.ReadWriteTimeout = 15000;

        try {
            using (var resp = (HttpWebResponse)req.GetResponse())
            using (Stream s = resp.GetResponseStream())
            using (var sr = new StreamReader(s, Encoding.UTF8)) {
                VtResult parsed = Logic.ParseVirusTotalJson(sr.ReadToEnd());
                if (parsed == null) throw new Exception("Unexpected response from VirusTotal.");
                return parsed;
            }
        } catch (WebException wx) {
            var http = wx.Response as HttpWebResponse;
            if (http != null) {
                int code = (int)http.StatusCode;
                if (code == 404) return new VtResult { Found = false };
                if (code == 401 || code == 403) throw new Exception("VirusTotal API key was rejected. Check your key in Scan > VirusTotal key.");
                if (code == 429) throw new Exception("VirusTotal free API rate limit reached (4 lookups/min). Wait a moment and try again.");
                throw new Exception("VirusTotal returned HTTP " + code + ".");
            }
            throw new Exception("Could not reach VirusTotal: " + wx.Message);
        }
    }

    // ---- Quarantine Vault (neutralizes first 4KB via XOR 0x5A so files cannot execute) ----
    const byte QuarantineXor = 0x5A;
    const int QuarantineXorMax = 4096;

    static void ToggleXorHeader(string filePath, int xorLen) {
        if (xorLen <= 0) return;
        using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) {
            int n = (int)Math.Min(xorLen, fs.Length);
            if (n <= 0) return;
            byte[] buf = new byte[n];
            int read = fs.Read(buf, 0, n);
            for (int i = 0; i < read; i++) buf[i] ^= QuarantineXor;
            fs.Position = 0;
            fs.Write(buf, 0, read);
        }
    }

    public static QuarantineItem QuarantineFile(string sourcePath, string vaultDir, string reason) {
        string np = Logic.NormalizePath(sourcePath);
        if (string.IsNullOrEmpty(np) || !File.Exists(np)) throw new Exception("File not found: " + np);
        if (!Logic.CanQuarantine(np, CheckSignature(np), Folders(), Me, false)) {
            throw new Exception("Protected Windows or DecoyGuard file cannot be quarantined.");
        }

        Directory.CreateDirectory(vaultDir);
        string sha = Sha256(np);
        long size = new FileInfo(np).Length;
        int xorLen = (int)Math.Min(size, QuarantineXorMax);
        string id = DateTime.UtcNow.ToString("yyyyMMddHHmmss") + "_" + Guid.NewGuid().ToString("N").Substring(0, 8);
        string vaultFile = Path.Combine(vaultDir, id + ".dgq");
        string metaFile = Path.Combine(vaultDir, id + ".meta");
        DateTime now = DateTime.Now;

        File.Copy(np, vaultFile, true);
        ToggleXorHeader(vaultFile, xorLen);

        File.WriteAllLines(metaFile, new[] {
            "id=" + id,
            "originalPath=" + np,
            "reason=" + (reason ?? "").Replace('\r', ' ').Replace('\n', ' '),
            "sha256=" + sha,
            "time=" + now.ToString("o"),
            "size=" + size,
            "xorLen=" + xorLen
        }, Encoding.UTF8);

        try {
            FileAttributes attrs = File.GetAttributes(np);
            if ((attrs & (FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System)) != 0) {
                File.SetAttributes(np, FileAttributes.Normal);
            }
            File.Delete(np);
        } catch (Exception x) {
            try { File.Delete(vaultFile); } catch { }
            try { File.Delete(metaFile); } catch { }
            throw new Exception("Could not remove original file (still locked?): " + x.Message);
        }

        return new QuarantineItem {
            Id = id,
            OriginalPath = np,
            Reason = reason ?? "",
            Sha256 = sha,
            VaultFile = vaultFile,
            MetaFile = metaFile,
            Time = now,
            Size = size,
            XorLen = xorLen
        };
    }

    public static List<QuarantineItem> ListQuarantine(string vaultDir) {
        var list = new List<QuarantineItem>();
        if (string.IsNullOrEmpty(vaultDir) || !Directory.Exists(vaultDir)) return list;
        string[] metas;
        try { metas = Directory.GetFiles(vaultDir, "*.meta"); } catch { return list; }
        for (int i = 0; i < metas.Length; i++) {
            try {
                string mf = metas[i];
                var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (string line in File.ReadAllLines(mf, Encoding.UTF8)) {
                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;
                    d[line.Substring(0, eq).Trim()] = line.Substring(eq + 1);
                }
                string id = d.ContainsKey("id") ? d["id"] : Path.GetFileNameWithoutExtension(mf);
                string vf = Path.Combine(vaultDir, id + ".dgq");
                DateTime t;
                long sz = 0;
                int xl = 0;
                DateTime.TryParse(d.ContainsKey("time") ? d["time"] : "", out t);
                long.TryParse(d.ContainsKey("size") ? d["size"] : "0", out sz);
                int.TryParse(d.ContainsKey("xorLen") ? d["xorLen"] : "0", out xl);
                list.Add(new QuarantineItem {
                    Id = id,
                    OriginalPath = d.ContainsKey("originalPath") ? d["originalPath"] : "",
                    Reason = d.ContainsKey("reason") ? d["reason"] : "",
                    Sha256 = d.ContainsKey("sha256") ? d["sha256"] : "",
                    VaultFile = vf,
                    MetaFile = mf,
                    Time = t,
                    Size = sz,
                    XorLen = xl
                });
            } catch { }
        }
        return list.OrderByDescending(x => x.Time).ToList();
    }

    public static void RestoreQuarantine(QuarantineItem item) {
        if (item == null || string.IsNullOrEmpty(item.VaultFile) || !File.Exists(item.VaultFile)) {
            throw new Exception("Quarantined file data is missing.");
        }
        if (File.Exists(item.OriginalPath)) {
            throw new Exception("A file already exists at the original location. Move or delete it first.");
        }
        string parent = Path.GetDirectoryName(item.OriginalPath);
        if (!string.IsNullOrEmpty(parent) && !Directory.Exists(parent)) Directory.CreateDirectory(parent);

        File.Copy(item.VaultFile, item.OriginalPath, false);
        ToggleXorHeader(item.OriginalPath, item.XorLen);

        if (!string.IsNullOrEmpty(item.Sha256)) {
            string actual = Sha256(item.OriginalPath);
            if (!string.Equals(actual, item.Sha256, StringComparison.OrdinalIgnoreCase)) {
                try { File.Delete(item.OriginalPath); } catch { }
                throw new Exception("Restored file checksum mismatch — vault file may be damaged.");
            }
        }
        try { File.Delete(item.VaultFile); } catch { }
        try { File.Delete(item.MetaFile); } catch { }
    }

    public static void DeleteQuarantine(QuarantineItem item) {
        if (item == null) return;
        if (!string.IsNullOrEmpty(item.VaultFile) && File.Exists(item.VaultFile)) File.Delete(item.VaultFile);
        if (!string.IsNullOrEmpty(item.MetaFile) && File.Exists(item.MetaFile)) File.Delete(item.MetaFile);
    }

    public static bool AutoStartOn() {
        return Run(Sys("schtasks.exe"), "/query /tn " + TaskName) == 0;
    }

    public static void SetAutoStart(bool on, string stateDir) {
        if (!on) {
            Run(Sys("schtasks.exe"), "/delete /tn " + TaskName + " /f");
            return;
        }
        string exe = InstalledExe;
        if (!File.Exists(exe)) Install();
        string user = System.Security.SecurityElement.Escape(WindowsIdentity.GetCurrent().User.Value);
        string xml = Path.Combine(stateDir, "task.xml");
        File.WriteAllText(xml,
            "<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">" +
            "<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>" + user + "</UserId></LogonTrigger></Triggers>" +
            "<Principals><Principal id=\"A\"><UserId>" + user + "</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>" +
            "<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings>" +
            "<Actions Context=\"A\"><Exec><Command>" + System.Security.SecurityElement.Escape(exe) + "</Command><Arguments>--tray</Arguments></Exec></Actions></Task>",
            Encoding.Unicode);
        try {
            int r = Run(Sys("schtasks.exe"), "/create /tn " + TaskName + " /xml \"" + xml + "\" /f");
            if (r != 0) throw new Exception("Windows refused to create the startup task.");
        } finally {
            try { if (File.Exists(xml)) File.Delete(xml); } catch { }
        }
    }

    // ---- Install, Uninstall & Safe Shell Launches ----
    const string UninstallKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\DecoyGuard";
    public static string Me { get { return Assembly.GetExecutingAssembly().Location; } }
    public static string InstalledExe { get { return Path.Combine(Folders().ProgramFiles, @"DecoyGuard\DecoyGuard.exe"); } }
    static string Shortcut { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "DecoyGuard.lnk"); } }
    public static string VersionOf(string exe) { return FileVersionInfo.GetVersionInfo(exe).FileVersion; }

    public static void OpenExplorerSelect(string path) {
        string explorer = Path.Combine(Folders().Windows, "explorer.exe");
        Process.Start(new ProcessStartInfo(explorer, "/select,\"" + path + "\"") { UseShellExecute = false });
    }

    public static void OpenUrlSafe(string url) {
        string explorer = Path.Combine(Folders().Windows, "explorer.exe");
        Process.Start(new ProcessStartInfo(explorer, "\"" + url + "\"") { UseShellExecute = false });
    }

    public static void CloseOthers() {
        int me = Process.GetCurrentProcess().Id;
        string[] names = { "DecoyGuard", "DecoyTest" };
        foreach (string n in names) {
            foreach (var p in Process.GetProcessesByName(n)) {
                using (p) {
                    if (p.Id == me) continue;
                    try { p.Kill(); p.WaitForExit(5000); }
                    catch (InvalidOperationException) { }
                    catch (Win32Exception) { }
                }
            }
        }
    }

    public static void Install() {
        string exe = InstalledExe;
        string dir = Path.GetDirectoryName(exe);
        Directory.CreateDirectory(dir);
        if (!Logic.Same(exe, Me)) File.Copy(Me, exe, true);
        object link = Call(Com("WScript.Shell"), "CreateShortcut", Shortcut);
        Set(link, "TargetPath", exe);
        Set(link, "WorkingDirectory", dir);
        Set(link, "Description", "DecoyGuard");
        Call(link, "Save");
        using (var b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
        using (var k = b.CreateSubKey(UninstallKey)) {
            k.SetValue("DisplayName", "DecoyGuard");
            k.SetValue("DisplayVersion", VersionOf(exe));
            k.SetValue("Publisher", "DecoyGuard");
            k.SetValue("DisplayIcon", exe);
            k.SetValue("InstallLocation", dir);
            k.SetValue("UninstallString", "\"" + exe + "\" --uninstall");
            k.SetValue("NoModify", 1);
            k.SetValue("NoRepair", 1);
            k.SetValue("EstimatedSize", (int)(new FileInfo(exe).Length / 1024));
        }
    }

    // Call ONLY after the engine has undone its changes AND the final confirmation dialog has closed.
    public static void DeleteInstall(string stateDir) {
        if (File.Exists(Shortcut)) File.Delete(Shortcut);
        using (var b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)) {
            b.DeleteSubKeyTree(UninstallKey, false);
        }
        if (Directory.Exists(stateDir)) Directory.Delete(stateDir, true);
        string dir = Path.GetDirectoryName(InstalledExe);
        if (!Directory.Exists(dir)) return;
        if (!Logic.Same(Me, InstalledExe)) { Directory.Delete(dir, true); return; }
        Process.Start(new ProcessStartInfo(Sys("cmd.exe"), "/d /c ping 127.0.0.1 -n 4 >nul & rmdir /s /q \"" + dir + "\"") {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System)
        });
    }

    // ---- Crypto-Miner, Remote-Access & Attack Shell Checks ----
    public static List<LiveThreat> SampleHighCpuProcesses(Dictionary<int, Tuple<long, DateTime>> cpuState, double minPct) {
        var found = new List<LiveThreat>();
        int ownPid = Process.GetCurrentProcess().Id;
        DateTime now = DateTime.UtcNow;
        var seenPids = new HashSet<int>();
        Folders f = Folders();
        int cores = Math.Max(1, Environment.ProcessorCount);
        if (cpuState == null) cpuState = new Dictionary<int, Tuple<long, DateTime>>();

        foreach (Process p in Process.GetProcesses()) {
            using (p) {
                try {
                    if (p.Id <= 4 || p.Id == ownPid) continue;
                    seenPids.Add(p.Id);
                    string pName = p.ProcessName ?? "";
                    bool knownMiner = Logic.IsKnownMinerName(pName);

                    double pct = 0.0;
                    IntPtr h = OpenProcess(0x1000, false, p.Id);
                    if (h != IntPtr.Zero) {
                        try {
                            long cTime, eTime, kTime, uTime;
                            if (GetProcessTimes(h, out cTime, out eTime, out kTime, out uTime)) {
                                long total = kTime + uTime;
                                Tuple<long, DateTime> prev;
                                if (cpuState.TryGetValue(p.Id, out prev)) {
                                    double elapsed = (now - prev.Item2).TotalSeconds;
                                    if (elapsed >= 2.0) {
                                        long delta = total - prev.Item1;
                                        if (delta > 0) pct = (delta / (elapsed * 10000000.0 * cores)) * 100.0;
                                    }
                                }
                                cpuState[p.Id] = Tuple.Create(total, now);
                            }
                        } finally {
                            CloseHandle(h);
                        }
                    }

                    if (!knownMiner && pct < minPct) continue;
                    string path = ProgramPath(p.Id);
                    if (!knownMiner && (Logic.IsWindowsSystemBin(path, f) || Logic.IsDefender(path, f))) continue;
                    SigInfo sig = File.Exists(path) ? CheckSignature(path) : new SigInfo { Status = SigStatus.Unsigned };
                    if (!knownMiner && sig.IsTrustedSig) continue;

                    found.Add(new LiveThreat {
                        Category = "Miner",
                        Severity = knownMiner ? "High" : "Medium",
                        Name = knownMiner ? ("Known miner: " + pName) : pName,
                        Path = path,
                        Pid = p.Id,
                        CpuPct = Math.Round(pct, 1),
                        Detail = knownMiner
                            ? ("Known crypto-miner binary running" + (pct > 0 ? (" (" + Math.Round(pct, 1) + "% CPU)") : ""))
                            : ("Unsigned app using " + Math.Round(pct, 1) + "% CPU")
                    });
                } catch { }
            }
        }

        // Prune dead PIDs so cpuState stays tiny
        var dead = cpuState.Keys.Where(id => !seenPids.Contains(id)).ToList();
        for (int i = 0; i < dead.Count; i++) cpuState.Remove(dead[i]);
        return found;
    }

    public static List<LiveThreat> FindRemoteTools() {
        var found = new List<LiveThreat>();
        int ownPid = Process.GetCurrentProcess().Id;
        foreach (Process p in Process.GetProcesses()) {
            using (p) {
                try {
                    if (p.Id <= 4 || p.Id == ownPid) continue;
                    string tool = Logic.DetectRemoteTool(p.ProcessName);
                    if (string.IsNullOrEmpty(tool)) continue;
                    string path = ProgramPath(p.Id);
                    bool isTunnel = tool.IndexOf("tunnel", StringComparison.OrdinalIgnoreCase) >= 0;
                    found.Add(new LiveThreat {
                        Category = "Remote",
                        Severity = isTunnel ? "High" : "Medium",
                        Name = tool,
                        Path = path,
                        Pid = p.Id,
                        Detail = isTunnel ? "Reverse-tunnel tool running (bypasses firewall)" : "Remote-access tool running"
                    });
                } catch { }
            }
        }
        return found;
    }

    public static List<LiveThreat> FindSuspiciousShells() {
        var found = new List<LiveThreat>();
        int ownPid = Process.GetCurrentProcess().Id;
        try {
            string q = "SELECT ProcessId, Name, ExecutablePath, CommandLine FROM Win32_Process WHERE "
                + "Name='powershell.exe' OR Name='pwsh.exe' OR Name='cmd.exe' OR Name='mshta.exe' "
                + "OR Name='wscript.exe' OR Name='cscript.exe' OR Name='rundll32.exe' OR Name='regsvr32.exe' "
                + "OR Name='certutil.exe' OR Name='bitsadmin.exe'";
            foreach (ManagementBaseObject o in Query(@"root\cimv2", q)) {
                try {
                    int pid = Convert.ToInt32(o["ProcessId"]);
                    if (pid <= 4 || pid == ownPid) continue;
                    string name = o["Name"] as string ?? "";
                    string cmd = o["CommandLine"] as string ?? "";
                    if (!Logic.IsSuspiciousCommand(cmd)) continue;
                    string path = Logic.NormalizePath(o["ExecutablePath"] as string ?? "");
                    if (string.IsNullOrEmpty(path)) path = ProgramPath(pid);
                    found.Add(new LiveThreat {
                        Category = "Shell",
                        Severity = "High",
                        Name = name,
                        Path = path,
                        Pid = pid,
                        CommandLine = cmd,
                        Detail = "Suspicious hidden or attack command line"
                    });
                } catch { }
            }
        } catch { }
        return found;
    }

    public static bool IsRdpEnabled() {
        try {
            using (var b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var k = b.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Terminal Server")) {
                if (k == null) return false;
                object v = k.GetValue("fDenyTSConnections");
                if (v == null) return false;
                return Convert.ToInt32(v) == 0;
            }
        } catch {
            return false;
        }
    }

    public static List<LiveThreat> ScanLiveThreats(Dictionary<string, string> dnsMap, ICollection<string> trusted) {
        var list = new List<LiveThreat>();
        var trustSet = new HashSet<string>(trusted ?? new string[0], StringComparer.OrdinalIgnoreCase);

        // 1. Active mining pool sockets / known miners
        try {
            var pidCache = new Dictionary<int, Tuple<string, string>>();
            List<NetRow> net = NetworkFast(pidCache);
            var seenPool = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < net.Count; i++) {
                NetRow r = net[i];
                if (!Logic.IsOutside(r)) continue;
                if (!string.IsNullOrEmpty(r.Path) && trustSet.Contains(r.Path)) continue;
                string dom = "";
                if (dnsMap != null && !string.IsNullOrEmpty(r.Remote)) dnsMap.TryGetValue(r.Remote, out dom);
                bool knownMiner = Logic.IsKnownMinerName(r.Name) || Logic.IsKnownMinerName(r.Path);
                bool poolDom = Logic.IsMiningDomain(dom);
                bool poolPort = Logic.IsMiningPort(r.RemotePort);
                if (!knownMiner && !poolDom && !poolPort) continue;
                string key = r.Pid + "|" + r.Remote + "|" + r.RemotePort;
                if (!seenPool.Add(key)) continue;
                list.Add(new LiveThreat {
                    Category = "Miner",
                    Severity = (knownMiner || poolDom) ? "High" : "Medium",
                    Name = r.Name,
                    Path = r.Path,
                    Pid = r.Pid,
                    Detail = knownMiner ? "Known crypto-miner connected to " + r.Remote + ":" + r.RemotePort
                        : poolDom ? "Mining pool connection: " + dom + " (" + r.Remote + ":" + r.RemotePort + ")"
                        : "Connected to common mining port " + r.RemotePort + " (" + r.Remote + ")"
                });
            }
        } catch { }

        // 2. Remote-access & reverse-tunnel tools
        foreach (LiveThreat rt in FindRemoteTools()) {
            if (!string.IsNullOrEmpty(rt.Path) && trustSet.Contains(rt.Path)) continue;
            list.Add(rt);
        }

        // 3. Suspicious attack shells
        foreach (LiveThreat sh in FindSuspiciousShells()) {
            if (!string.IsNullOrEmpty(sh.Path) && trustSet.Contains(sh.Path)) continue;
            list.Add(sh);
        }

        // 4. Windows Remote Desktop (RDP) enabled check
        if (IsRdpEnabled()) {
            list.Add(new LiveThreat {
                Category = "RDP",
                Severity = "Medium",
                Name = "Windows Remote Desktop (RDP)",
                Path = "",
                Pid = 0,
                Detail = "RDP is ON — turn it off in Windows Settings if you don't use it"
            });
        }

        return list
            .OrderBy(x => x.Severity == "High" ? 0 : 1)
            .ThenBy(x => x.Category)
            .ThenBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    // ---- Looks ----
    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr h, int a, ref int v, int s);
    [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)] static extern int SetWindowTheme(IntPtr h, string app, string ids);
    public static void DarkTitle(IntPtr h) { try { int on = 1; DwmSetWindowAttribute(h, 20, ref on, 4); } catch { } }
    public static void DarkScroll(IntPtr h) { try { SetWindowTheme(h, "DarkMode_Explorer", null); } catch { } }
}
}
