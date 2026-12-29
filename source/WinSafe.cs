using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace DecoyGuard {
// Windows calls added in 3.4: safe file handling, fast freezing, launching without admin rights, CPU and GPU use.
public static partial class Win {
    // ---- State folder ----
    public static string PrepareStateDir() {
        string dir = Path.Combine(Folders().ProgramData, "DecoyGuard");
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        if (Directory.Exists(dir)) {
            if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0) throw new Exception("The DecoyGuard settings folder is a link to another place. Delete " + dir + " and start again.");
            // Any program can create folders in ProgramData. One that no administrator made cannot be believed, so set it aside.
            IdentityReference owner = Directory.GetAccessControl(dir, AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier));
            if (!admins.Equals(owner) && !system.Equals(owner)) Directory.Move(dir, dir + ".untrusted-" + DateTime.UtcNow.Ticks);
        }
        Directory.CreateDirectory(dir);
        string q = "\"" + dir + "\"";
        Run(Sys("icacls.exe"), q + " /setowner *S-1-5-32-544 /T /C /Q");
        // Only Administrators and SYSTEM may read or modify decoys, trusted apps, settings and logs.
        // Versions before 2.2.1 let every program read them, so that access is taken away too.
        if (Run(Sys("icacls.exe"), q + " /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F /Q") != 0
            || Run(Sys("icacls.exe"), q + " /remove:g *S-1-5-32-545 /Q") != 0) throw new Exception("Could not lock the DecoyGuard settings folder.");
        Run(Sys("icacls.exe"), "\"" + dir + "\\*\" /reset /T /C /Q"); // fails harmlessly when the folder is empty
        return dir;
    }

    // ---- Files in places that other programs can change ----
    // DecoyGuard runs as administrator. A plain copy or delete by path could be redirected with a folder link,
    // so every step works on one open handle whose real location has been checked.
    const uint GenericRead = 0x80000000, GenericWrite = 0x40000000, AccessDelete = 0x10000, WriteAttributes = 0x100;
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sec, uint mode, uint flags, IntPtr template);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder path, uint size, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern uint GetLongPathNameW(string path, StringBuilder longPath, uint size);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetFileInformationByHandle(SafeFileHandle h, int cls, byte[] info, int size);

    static string LongPath(string path) {
        var sb = new StringBuilder(32768);
        uint n = GetLongPathNameW(path, sb, (uint)sb.Capacity);
        return n > 0 && n < sb.Capacity ? Logic.NormalizePath(sb.ToString()) : path;
    }
    static string RealPath(SafeFileHandle h) {
        var sb = new StringBuilder(32768);
        uint n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);
        if (n == 0 || n >= sb.Capacity) throw new Win32Exception();
        return Logic.NormalizePath(sb.ToString());
    }
    static SafeFileHandle OpenFile(string path, uint access, uint share, uint mode) {
        SafeFileHandle h = CreateFileW(path, access, share, IntPtr.Zero, mode, 0x00200000, IntPtr.Zero); // do not follow a link
        if (h.IsInvalid) { int err = Marshal.GetLastWin32Error(); h.Dispose(); throw new Win32Exception(err); }
        return h;
    }
    static void DeleteByHandle(SafeFileHandle h) {
        var basic = new byte[40]; // FILE_BASIC_INFO: zero times mean "leave unchanged"
        BitConverter.GetBytes((uint)FileAttributes.Normal).CopyTo(basic, 32);
        SetFileInformationByHandle(h, 0, basic, basic.Length);
        if (!SetFileInformationByHandle(h, 4, new byte[] { 1 }, 1)) throw new Win32Exception();
    }

    // Creates a new file and refuses to overwrite. It must not land in a folder that only administrators may change.
    public static void CreateUserFile(string path, byte[] content) {
        using (SafeFileHandle h = OpenFile(path, GenericWrite | AccessDelete | WriteAttributes, 0, 1)) {
            if (Logic.IsAdminOnlyFolder(RealPath(h), Folders())) { DeleteByHandle(h); throw new Exception("This folder leads into a protected Windows folder: " + path); }
            using (var fs = new FileStream(h, FileAccess.Write, 4096, false)) { fs.Write(content, 0, content.Length); fs.Flush(); }
        }
    }

    // ---- Quarantine Vault (neutralizes the first 4 KB so the file cannot run) ----
    const byte QuarantineXor = 0x5A;
    const int QuarantineXorMax = 4096;

    // Copies input to output, flipping the first xorLen bytes. Returns the hash of the original side.
    static string CopyFlipped(Stream input, Stream output, int xorLen, bool hashOutput) {
        using (SHA256 sha = SHA256.Create()) {
            var buf = new byte[65536];
            long pos = 0;
            int n;
            while ((n = input.Read(buf, 0, buf.Length)) > 0) {
                if (!hashOutput) sha.TransformBlock(buf, 0, n, null, 0);
                for (int i = 0; i < n && pos + i < xorLen; i++) buf[i] ^= QuarantineXor;
                if (hashOutput) sha.TransformBlock(buf, 0, n, null, 0);
                output.Write(buf, 0, n);
                pos += n;
            }
            sha.TransformFinalBlock(new byte[0], 0, 0);
            return BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
        }
    }

    public static QuarantineItem QuarantineFile(string sourcePath, string vaultDir, string reason) {
        string np = Logic.NormalizePath(sourcePath);
        if (string.IsNullOrEmpty(np) || !File.Exists(np)) throw new Exception("File not found: " + np);
        np = LongPath(np);
        if (!Logic.CanQuarantine(np, CheckSignature(np), Folders(), Me, false)) throw new Exception("Protected Windows or DecoyGuard file cannot be quarantined.");

        Directory.CreateDirectory(vaultDir);
        DateTime now = DateTime.Now;
        string id = DateTime.UtcNow.ToString("yyyyMMddHHmmss") + "_" + Guid.NewGuid().ToString("N").Substring(0, 8);
        var item = new QuarantineItem {
            Id = id, OriginalPath = np, Reason = (reason ?? "").Replace('\r', ' ').Replace('\n', ' '), Time = now,
            VaultFile = Path.Combine(vaultDir, id + ".dgq"), MetaFile = Path.Combine(vaultDir, id + ".meta")
        };
        try {
            // Others may read, but nobody can change, rename or replace the file while it is held.
            using (SafeFileHandle h = OpenFile(np, GenericRead | AccessDelete | WriteAttributes, 1, 3)) {
                if (!Logic.Same(RealPath(h), np)) throw new Exception("The path goes through a folder link, so it was left alone.");
                using (var input = new FileStream(h, FileAccess.Read, 4096, false)) {
                    item.Size = input.Length;
                    item.XorLen = (int)Math.Min(item.Size, QuarantineXorMax);
                    using (var output = new FileStream(item.VaultFile, FileMode.CreateNew, FileAccess.Write, FileShare.None)) item.Sha256 = CopyFlipped(input, output, item.XorLen, false);
                    File.WriteAllLines(item.MetaFile, new[] {
                        "id=" + id, "originalPath=" + np, "reason=" + item.Reason, "sha256=" + item.Sha256,
                        "time=" + now.ToString("o"), "size=" + item.Size, "xorLen=" + item.XorLen
                    }, Encoding.UTF8);
                    DeleteByHandle(h);
                }
            }
        } catch (Exception x) {
            try { File.Delete(item.VaultFile); } catch { }
            try { File.Delete(item.MetaFile); } catch { }
            throw new Exception("Could not quarantine the file: " + x.Message);
        }
        return item;
    }

    public static void RestoreQuarantine(QuarantineItem item) {
        if (item == null || string.IsNullOrEmpty(item.VaultFile) || !File.Exists(item.VaultFile)) throw new Exception("Quarantined file data is missing.");
        if (File.Exists(item.OriginalPath)) throw new Exception("A file already exists at the original location. Move or delete it first.");
        string parent = Path.GetDirectoryName(item.OriginalPath);
        if (string.IsNullOrEmpty(parent) || !Directory.Exists(parent)) throw new Exception("The original folder no longer exists. Create it first: " + parent);

        using (SafeFileHandle h = OpenFile(item.OriginalPath, GenericWrite | AccessDelete | WriteAttributes, 0, 1)) { // never overwrites
            if (!Logic.Same(RealPath(h), item.OriginalPath)) { DeleteByHandle(h); throw new Exception("The original folder now leads somewhere else, so nothing was restored."); }
            using (var input = new FileStream(item.VaultFile, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var output = new FileStream(h, FileAccess.Write, 4096, false)) {
                string sha = CopyFlipped(input, output, item.XorLen, true);
                output.Flush();
                if (!string.IsNullOrEmpty(item.Sha256) && !string.Equals(sha, item.Sha256, StringComparison.OrdinalIgnoreCase)) {
                    DeleteByHandle(h);
                    throw new Exception("Checksum mismatch. The vault file may be damaged, so nothing was restored.");
                }
            }
        }
        DeleteQuarantine(item);
    }

    // ---- Freeze first, ask questions later ----
    [DllImport("ntdll.dll")] static extern int NtResumeProcess(IntPtr h);

    // A frozen program. Disposing it without Kill lets it run again.
    public class HeldProcess : IDisposable {
        IntPtr h; readonly int pid; readonly bool frozen; bool killTried;
        internal HeldProcess(IntPtr handle, int id) { h = handle; pid = id; frozen = NtSuspendProcess(handle) == 0; }
        public string Kill() {
            killTried = true;
            var kids = new List<int>();
            try { kids = Descendants(pid); } catch { }
            string r = (frozen ? "frozen, " : "") + (TerminateProcess(h, 1) ? "killed" : "KILL FAILED");
            Folders f = Folders();
            int own = Process.GetCurrentProcess().Id, n = 0;
            foreach (int k in kids) {
                if (k <= 4 || k == own) continue;
                IntPtr c = OpenProcess(0x1000 | 0x0001, false, k);
                if (c == IntPtr.Zero) continue;
                try {
                    string kp = PathOf(c);
                    if (kp == "" || Logic.IsCritical(kp, f) || Logic.IsDefender(kp, f)) continue;
                    if (TerminateProcess(c, 1)) n++;
                } finally { CloseHandle(c); }
            }
            return r + (n > 0 ? " (+" + n + " child)" : "");
        }
        public void Dispose() {
            if (h == IntPtr.Zero) return;
            if (frozen && !killTried) NtResumeProcess(h);
            CloseHandle(h);
            h = IntPtr.Zero;
        }
    }

    // Null when the program has already closed, or is one that must never be frozen.
    public static HeldProcess Hold(int pid, string expectedPath) {
        if (pid <= 4 || pid == Process.GetCurrentProcess().Id || Logic.IsCritical(expectedPath, Folders())) return null;
        IntPtr h = OpenProcess(0x1000 | 0x0800 | 0x0001, false, pid);
        if (h == IntPtr.Zero) return null;
        if (!Logic.Same(PathOf(h), expectedPath)) { CloseHandle(h); return null; }
        return new HeldProcess(h, pid);
    }
    public static string Kill(int pid, string expectedPath) {
        using (HeldProcess p = Hold(pid, expectedPath)) return p == null ? "it had already closed or could not be opened" : p.Kill();
    }
    public static bool SignatureKnown(string path) {
        string key = FileCacheKey(Logic.NormalizePath(path));
        return key != null && sigCache.ContainsKey(key);
    }

    // Tells two programs apart that were given the same number one after the other.
    public static long StartTicks(int pid) {
        IntPtr h = pid <= 4 ? IntPtr.Zero : OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return 0;
        try { long c, e, k, u; return GetProcessTimes(h, out c, out e, out k, out u) ? c : 0; } finally { CloseHandle(h); }
    }
    // What a trusted program must still be next time: the same signer, or exactly the same file when it is not signed.
    // Reads the file again instead of using the caches, because file dates can be faked.
    public static string Identity(string path) {
        string np = Logic.NormalizePath(path), key = FileCacheKey(np);
        if (key == null) return "";
        SigInfo oldSig;
        string oldHash;
        sigCache.TryRemove(key, out oldSig);
        hashCache.TryRemove(key, out oldHash);
        SigInfo s = CheckSignature(np);
        if (s.Status == SigStatus.Valid && !string.IsNullOrEmpty(s.Publisher)) return "signer:" + s.Publisher;
        string sha = Sha256(np);
        return sha == "" ? "" : "sha256:" + sha;
    }

    // ---- Start a program with the signed-in user's normal rights ----
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct StartupInfo {
        public int Size; public string Reserved, Desktop, Title; public int X, Y, XSize, YSize, XChars, YChars, Fill, Flags;
        public short Show, Reserved2Size; public IntPtr Reserved2, StdIn, StdOut, StdErr;
    }
    [StructLayout(LayoutKind.Sequential)] struct ProcessInfo { public IntPtr Process, Thread; public int Pid, Tid; }
    [DllImport("user32.dll")] static extern IntPtr GetShellWindow();
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr wnd, out int pid);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr attributes, int level, int type, out IntPtr copy);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr token, int cls, out int value, int size, out int needed);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcessWithTokenW(IntPtr token, uint logonFlags, string app, StringBuilder command, uint flags, IntPtr env, string dir, ref StartupInfo si, out ProcessInfo pi);

    public static void StartAsUser(string exe, string args) {
        int shell;
        IntPtr process = IntPtr.Zero, token = IntPtr.Zero, copy = IntPtr.Zero;
        GetWindowThreadProcessId(GetShellWindow(), out shell);
        if (shell == 0 || !Logic.Same(ProgramPath(shell), Path.Combine(Folders().Windows, "explorer.exe"))) throw new Exception("The Windows desktop was not found, so this app was not started. Open it yourself instead.");
        try {
            process = OpenProcess(0x1000, false, shell);
            int elevated, needed;
            if (process == IntPtr.Zero || !OpenProcessToken(process, 0x0002 | 0x0008, out token) || !GetTokenInformation(token, 20, out elevated, 4, out needed)) throw new Win32Exception();
            if (elevated != 0) throw new Exception("Windows itself is running with administrator rights, so this app was not started from here.");
            if (!DuplicateTokenEx(token, 0x0001 | 0x0002 | 0x0008 | 0x0080 | 0x0100, IntPtr.Zero, 2, 1, out copy)) throw new Win32Exception();
            var si = new StartupInfo { Size = Marshal.SizeOf(typeof(StartupInfo)) };
            ProcessInfo pi;
            string workDir = Path.GetDirectoryName(exe);
            if (string.IsNullOrEmpty(workDir)) workDir = null;
            if (!CreateProcessWithTokenW(copy, 0, exe, new StringBuilder("\"" + exe + "\" " + args), 0, IntPtr.Zero, workDir, ref si, out pi)) {
                int err = Marshal.GetLastWin32Error();
                if (err == 740) throw new Exception("This app needs administrator rights. Open it yourself so Windows can ask you.");
                if (err == 1058) throw new Exception("Windows Secondary Logon service is turned off, so DecoyGuard cannot launch this app safely without admin rights. Open it yourself instead.");
                throw new Exception(new Win32Exception(err).Message);
            }
            CloseHandle(pi.Thread);
            CloseHandle(pi.Process);
        } finally {
            if (copy != IntPtr.Zero) CloseHandle(copy);
            if (token != IntPtr.Zero) CloseHandle(token);
            if (process != IntPtr.Zero) CloseHandle(process);
        }
    }

    // ---- Updates ----
    public const string ReleasePage = "https://github.com/" + GitHubOwner + "/" + GitHubRepo + "/releases/latest";
    public static bool CanInstallUpdate(ReleaseInfo rel) {
        return rel != null && UpdateKey.PublicXml.Length > 0 && Logic.IsValidSha256(rel.ExpectedSha256) && Logic.IsTrustedDownloadUrl(rel.SignatureUrl, GitHubOwner, GitHubRepo);
    }
    static void VerifyDownloadedUpdate(string file, ReleaseInfo rel) {
        var req = (HttpWebRequest)WebRequest.Create(rel.SignatureUrl);
        req.UserAgent = "DecoyGuard/" + VersionOf(Me);
        req.Timeout = 30000;
        string text;
        using (var resp = (HttpWebResponse)req.GetResponse()) {
            if (!Logic.IsTrustedDownloadUrl(resp.ResponseUri.AbsoluteUri, GitHubOwner, GitHubRepo)) throw new Exception("The signature came from an untrusted address.");
            using (var r = new StreamReader(resp.GetResponseStream())) {
                var buf = new char[8192];
                text = new string(buf, 0, r.ReadBlock(buf, 0, buf.Length));
            }
        }
        byte[] sig;
        try { sig = Convert.FromBase64String(text.Trim()); } catch (FormatException) { sig = null; }
        if (!Logic.VerifyUpdate(File.ReadAllBytes(file), sig, UpdateKey.PublicXml)) throw new Exception("This update is not signed with the DecoyGuard release key, so it was not installed.");
    }

    // ---- Startup: services and hidden places ----
    public static List<StartupItem> StartupDeep() {
        var l = new List<StartupItem>();
        try {
            object sched = Com("Schedule.Service");
            Call(sched, "Connect");
            WalkTasks(Call(sched, "GetFolder", @"\"), @"\", Folders(), l, 0);
        } catch { }
        AddServices(l);
        AddHidden(l);
        return l;
    }
    static void AddServices(List<StartupItem> l) {
        Folders f = Folders();
        List<ManagementBaseObject> all;
        try { all = Query(@"root\cimv2", "SELECT Name, DisplayName, PathName, StartMode FROM Win32_Service"); } catch { return; }
        foreach (ManagementBaseObject o in all) {
            string name = o["Name"] as string ?? "", cmd = Environment.ExpandEnvironmentVariables(o["PathName"] as string ?? ""), mode = o["StartMode"] as string;
            string exe = Logic.NormalizePath(Logic.ProgramFromCommand(cmd.StartsWith(@"\??\") ? cmd.Substring(4) : cmd));
            // Services that share svchost keep their real code in a DLL.
            if (exe.EndsWith(@"\svchost.exe", StringComparison.OrdinalIgnoreCase)) try {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name + @"\Parameters")) {
                    string dll = k == null ? null : k.GetValue("ServiceDll") as string;
                    if (!string.IsNullOrEmpty(dll)) { exe = Logic.NormalizePath(Environment.ExpandEnvironmentVariables(dll)); cmd = exe; }
                }
            } catch { }
            if (mode == "Manual" || !Logic.ShowService(exe, cmd, f)) continue;
            l.Add(new StartupItem { Name = o["DisplayName"] as string ?? name, Command = cmd, Path = exe, TargetPath = exe, Where = "Service", Kind = "Service", Hive = "Service", ValueName = name,
                Enabled = mode == "Auto", CanToggle = !Logic.IsProtection(exe, f) });
        }
    }
    // WMI can run a command whenever something happens. Normal programs almost never use this; malware does.
    static void AddHidden(List<StartupItem> l) {
        foreach (var c in new[] { new[] { "CommandLineEventConsumer", "CommandLineTemplate" }, new[] { "ActiveScriptEventConsumer", "ScriptText" } }) {
            List<ManagementBaseObject> found;
            try { found = Query(@"root\subscription", "SELECT * FROM " + c[0]); } catch { continue; }
            foreach (ManagementBaseObject o in found) {
                string cmd = o[c[1]] as string ?? "", exe = c[0][0] == 'C' ? Logic.ProgramFromCommand(cmd) : "";
                l.Add(new StartupItem { Name = Convert.ToString(o["Name"]), Command = cmd, Path = exe, TargetPath = exe, Where = "Hidden WMI event", Kind = "WMI", Hive = "WMI", ValueName = c[0] + ":" + o["Name"], CanToggle = false });
            }
        }
    }
    static void SetServiceEnabled(string name, bool on) {
        using (var s = new ManagementObject(@"root\cimv2", "Win32_Service.Name='" + name.Replace("\\", "\\\\").Replace("'", "\\'") + "'", null)) {
            int r = Convert.ToInt32(s.InvokeMethod("ChangeStartMode", new object[] { on ? "Automatic" : "Disabled" }));
            if (r != 0) throw new Exception(r == 2 ? "Windows does not allow this service to be changed." : "Windows could not change this service (code " + r + ").");
        }
    }

    // ---- CPU and GPU use ----
    [StructLayout(LayoutKind.Sequential)] struct LastInput { public uint Size, Time; }
    [DllImport("user32.dll")] static extern bool GetLastInputInfo(ref LastInput i);
    public static int IdleSeconds() {
        var i = new LastInput { Size = 8 };
        return GetLastInputInfo(ref i) ? (int)(unchecked((uint)Environment.TickCount - i.Time) / 1000) : 0;
    }
    public static List<ProcUse> CpuTimes() {
        var l = new List<ProcUse>();
        foreach (Process p in Process.GetProcesses()) using (p) {
            if (p.Id <= 4) continue;
            IntPtr h = OpenProcess(0x1000, false, p.Id);
            if (h == IntPtr.Zero) continue;
            try {
                long c, e, k, u;
                if (GetProcessTimes(h, out c, out e, out k, out u)) l.Add(new ProcUse { Pid = p.Id, Name = p.ProcessName, Path = PathOf(h), CpuTicks = k + u, Start = c });
            } catch (InvalidOperationException) { }
            finally { CloseHandle(h); }
        }
        return l;
    }
    // Busiest GPU engine per process, as Task Manager shows it.
    public static Dictionary<int, double> GpuUse() {
        var d = new Dictionary<int, double>();
        foreach (ManagementBaseObject o in Query(@"root\cimv2", "SELECT Name, UtilizationPercentage FROM Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine")) {
            int pid;
            if (!Logic.ParseGpuName(o["Name"] as string, out pid)) continue;
            double v = Convert.ToDouble(o["UtilizationPercentage"]), had;
            d.TryGetValue(pid, out had);
            if (v > had) d[pid] = v;
        }
        return d;
    }
}

// Measures use between one call and the next.
public class UsageMeter {
    List<ProcUse> last;
    DateTime at;
    public string GpuError;
    public List<UseRow> Sample(bool gpu) {
        var g = new Dictionary<int, double>();
        if (gpu) try { g = Win.GpuUse(); GpuError = null; } catch (Exception x) { GpuError = x.Message; }
        List<ProcUse> now = Win.CpuTimes(), before = last;
        DateTime t = DateTime.UtcNow;
        long ticks = (t - at).Ticks;
        last = now;
        at = t;
        // The first reading, or one after sleep, has nothing fair to compare with.
        return before == null || ticks <= 0 || ticks > TimeSpan.TicksPerMinute * 2 ? null : Logic.Usage(before, now, ticks, Environment.ProcessorCount, g);
    }
}
}
