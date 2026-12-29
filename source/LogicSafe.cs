using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;

namespace DecoyGuard {
public class ProcUse { public int Pid; public string Name = "", Path = ""; public long CpuTicks, Start; }

public class UseRow {
    public string Name = "", Path = "";
    public int Pid;
    public double Cpu, Gpu;
    public string Key { get { return Path == "" ? Name : Path; } }
}

// Pure rules added in 3.4. Nothing here touches Windows.
public static partial class Logic {
    // ---- Rapid response ----
    // The most favourable signature any program could have. If the verdict is still Ask or Stop with this one,
    // the program can be frozen before anything slow runs.
    public static readonly SigInfo BestCaseSig = new SigInfo { Status = SigStatus.Valid, Publisher = "Google Microsoft Brave Mozilla Opera Vivaldi Dropbox" };

    // ---- Folders that a program running as the user cannot change ----
    public static bool IsAdminOnlyFolder(string path, Folders f) {
        return Under(path, f.Windows) || Under(path, f.ProgramFiles) || Under(path, f.ProgramFilesX86) || Under(path, f.ProgramData);
    }

    // DecoyGuard never helps anyone switch off the protection.
    public static bool IsProtection(string path, Folders f) {
        return Under(path, f.ProgramData + @"\Microsoft\Windows Defender") || Under(path, f.ProgramFiles + @"\Windows Defender")
            || Under(path, f.ProgramFiles + @"\Windows Defender Advanced Threat Protection") || Under(path, f.ProgramFiles + @"\DecoyGuard");
    }

    // ---- Alerts switched off by the user. This never allows access to watched files. ----
    public static string ShellQuietKey(string commandLine) {
        return "cmd:" + (commandLine ?? "").Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ').Trim();
    }

    // ---- Startup ----
    public static bool ShowService(string exe, string command, Folders f) {
        if (string.IsNullOrEmpty(exe)) return false;
        bool windowsOwned = Under(exe, f.Windows) && !WritableWindowsSubfolders.Any(r => Under(exe, f.Windows + "\\" + r));
        return !windowsOwned || IsScriptHost(exe) || IsSuspiciousCommand(command);
    }
    public static string DeepKey(StartupItem i) {
        return (i.Key + "|" + i.Command).Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ').Trim();
    }
    // Updates change commands. A known entry that now points to a signed program is not news, unless it runs a script or attack command.
    // sameProgram: also report a known entry that now starts a different program, even a signed one.
    public static bool IsNewStartup(StartupItem i, ICollection<string> known, Func<string, bool> signed, bool sameProgram = false) {
        if (known.Contains(DeepKey(i), StringComparer.OrdinalIgnoreCase)) return false;
        string prefix = (i.Key + "|").Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ');
        var before = known.Where(k => k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)).ToList();
        bool seenBefore = before.Count > 0;
        if (sameProgram && !before.Any(k => BaseExeName(ProgramFromCommand(k.Substring(prefix.Length))) == BaseExeName(i.TargetPath))) return true;
        return !(seenBefore && !IsSuspiciousCommand(i.Command) && !IsScriptHost(i.TargetPath) && signed(i.TargetPath));
    }
    // Remembers exactly what is there now and returns what was not there before. The very first look only records.
    // An empty list is a valid first look, and something that was removed is news if it comes back.
    public static List<string> TakeNew(IEnumerable<string> now, List<string> known, ref bool baseline) {
        var current = now.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var fresh = baseline ? current.Where(k => !known.Contains(k, StringComparer.OrdinalIgnoreCase)).ToList() : new List<string>();
        known.Clear();
        known.AddRange(current);
        baseline = true;
        return fresh;
    }
    static readonly string[] ScriptHosts = { "powershell", "pwsh", "cmd", "wscript", "cscript", "mshta", "rundll32", "regsvr32" };
    public static bool IsScriptHost(string path) { return ScriptHosts.Contains(BaseExeName(path)); }

    // ---- Update signature ----
    public static bool VerifyUpdate(byte[] file, byte[] signature, string publicKeyXml) {
        if (file == null || signature == null || string.IsNullOrEmpty(publicKeyXml)) return false;
        try {
            using (var rsa = new RSACryptoServiceProvider()) {
                rsa.PersistKeyInCsp = false;
                rsa.FromXmlString(publicKeyXml);
                return rsa.KeySize >= 2048 && rsa.VerifyData(file, "SHA256", signature);
            }
        } catch (CryptographicException) { return false; }
        catch (FormatException) { return false; }
    }

    // ---- CPU and GPU use ----
    public static bool IsBusy(UseRow r) { return r.Cpu >= 20 || r.Gpu >= 40; }

    // publisher must come from a verified signature, or be null.
    public static bool BusyExpected(UseRow r, string publisher, Folders f) {
        if (IsDefender(r.Path, f)) return true;
        if (Under(r.Path, f.ProgramFiles) && publisher != null
            && (publisher.StartsWith("Adobe", StringComparison.OrdinalIgnoreCase) || publisher.StartsWith("Blackmagic Design", StringComparison.OrdinalIgnoreCase))) return true;
        return Same(r.Path, f.Windows + @"\System32\SearchIndexer.exe") || Same(r.Path, f.Windows + @"\System32\dwm.exe") || Same(r.Path, f.Windows + @"\servicing\TrustedInstaller.exe")
            || (Under(r.Path, f.Windows + @"\WinSxS") && BaseExeName(r.Path) == "tiworker")
            || (Under(r.Path, f.Windows + @"\Microsoft.NET") && BaseExeName(r.Path) == "mscorsvw");
    }

    // Counter names look like pid_1234_luid_0x0_0x1_phys_0_eng_3_engtype_3D.
    // Ignore video playback/encoding and copy engines so watching YouTube or movies never alerts as a miner.
    public static bool ParseGpuName(string name, out int pid) {
        pid = 0;
        if (string.IsNullOrEmpty(name)) return false;
        string[] a = name.Split('_');
        if (a.Length <= 2 || a[0] != "pid" || !int.TryParse(a[1], out pid)) return false;
        int idx = name.IndexOf("_engtype_", StringComparison.OrdinalIgnoreCase);
        if (idx >= 0) {
            string eng = name.Substring(idx + 9);
            if (eng.StartsWith("Video", StringComparison.OrdinalIgnoreCase)
                || eng.StartsWith("Copy", StringComparison.OrdinalIgnoreCase)
                || eng.StartsWith("Security", StringComparison.OrdinalIgnoreCase)
                || eng.StartsWith("Overlay", StringComparison.OrdinalIgnoreCase)) return false;
        }
        return true;
    }

    // Share of the whole CPU per program between two snapshots. Copies of one program are added together.
    public static List<UseRow> Usage(List<ProcUse> before, List<ProcUse> now, long elapsedTicks, int cores, IDictionary<int, double> gpu) {
        var old = new Dictionary<int, ProcUse>();
        foreach (ProcUse p in before) old[p.Pid] = p;
        var rows = new Dictionary<string, UseRow>(StringComparer.OrdinalIgnoreCase);
        var top = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
        foreach (ProcUse p in now) {
            ProcUse o;
            double c = 0, g;
            if (elapsedTicks > 0 && old.TryGetValue(p.Pid, out o) && o.Start == p.Start) c = Math.Max(0, 100.0 * (p.CpuTicks - o.CpuTicks) / elapsedTicks / cores);
            gpu.TryGetValue(p.Pid, out g);
            string key = p.Path == "" ? p.Name : p.Path;
            UseRow r;
            if (!rows.TryGetValue(key, out r)) { rows[key] = r = new UseRow { Name = p.Name, Path = p.Path, Pid = p.Pid }; top[key] = -1; }
            r.Cpu = Math.Min(100, r.Cpu + c);
            r.Gpu = Math.Min(100, r.Gpu + g);
            if (c + g > top[key]) { top[key] = c + g; r.Pid = p.Pid; }
        }
        return rows.Values.ToList();
    }
}

// Reports a program that was busy in at least 16 of the last 20 samples (10 minutes at one sample every 30 seconds).
public class BusyTracker {
    public const int Window = 20, Need = 16;
    readonly Dictionary<string, Queue<UseRow>> seen = new Dictionary<string, Queue<UseRow>>(StringComparer.OrdinalIgnoreCase);
    public void Reset() { seen.Clear(); }
    public List<UseRow> Add(IEnumerable<UseRow> sample) {
        var now = sample.ToDictionary(r => r.Key, StringComparer.OrdinalIgnoreCase);
        var hits = new List<UseRow>();
        foreach (UseRow r in now.Values) if (Logic.IsBusy(r) && !seen.ContainsKey(r.Key)) seen[r.Key] = new Queue<UseRow>();
        foreach (string k in seen.Keys.ToList()) {
            UseRow r;
            if (!now.TryGetValue(k, out r)) r = new UseRow { Name = k };
            Queue<UseRow> q = seen[k];
            q.Enqueue(r);
            if (q.Count > Window) q.Dequeue();
            var busy = q.Where(Logic.IsBusy).ToList();
            if (busy.Count == 0) { seen.Remove(k); continue; }
            if (busy.Count >= Need) {
                UseRow l = busy.Last();
                hits.Add(new UseRow { Name = l.Name, Path = l.Path, Pid = l.Pid, Cpu = busy.Average(x => x.Cpu), Gpu = busy.Average(x => x.Gpu) });
            }
        }
        return hits;
    }
}
}
