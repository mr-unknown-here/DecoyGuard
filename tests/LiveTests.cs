using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using DecoyGuard;

// Runs the real engine on a real Windows machine: it plants decoys, changes audit settings and kills a harmless fake intruder.
// For throwaway build machines only, so it refuses to start unless DG_LIVE_TEST=1.
class LiveTests {
    static int passed, failed;
    static readonly List<LogRow> log = new List<LogRow>();
    static void Check(string name, bool ok, string detail = "") {
        if (ok) passed++; else failed++;
        Console.WriteLine((ok ? "  PASS  " : "  FAIL  ") + name + (detail == "" ? "" : " -> " + detail));
    }
    static bool Wait(Func<bool> done, int ms) {
        for (int i = 0; i < ms / 50; i++) { if (done()) return true; Thread.Sleep(50); }
        return done();
    }
    static string Run(string exe, string args) {
        using (Process p = Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true })) {
            string o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit();
            return o;
        }
    }
    static LogRow Row(string kind, string program) { lock (log) return log.LastOrDefault(r => r.Kind == kind && Logic.Same(r.Program, program)); }

    // Opens the file, then writes the time over and over until something stops it.
    static int Intruder(string file, string beat) {
        File.ReadAllText(file);
        DateTime start = DateTime.UtcNow;
        while ((DateTime.UtcNow - start).TotalSeconds < 25) {
            File.WriteAllText(beat, (DateTime.UtcNow - start).TotalMilliseconds.ToString("0"));
            Thread.Sleep(5);
        }
        return 0;
    }

    // Runs a program that opens the decoy and then keeps writing the time.
    static Process Start(string exe, string args) { return Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = false }); }
    static bool Moving(string beat) {
        Func<string> read = () => { try { using (var r = new StreamReader(new FileStream(beat, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))) return r.ReadToEnd(); } catch (IOException) { return ""; } };
        var seen = new HashSet<string>();
        for (int i = 0; i < 20; i++) { seen.Add(read()); Thread.Sleep(50); }
        seen.Remove("");
        return seen.Count > 1;
    }

    static int Main(string[] a) {
        if (a.Length == 3 && a[0] == "--intruder") return Intruder(a[1], a[2]);
        if (Environment.GetEnvironmentVariable("DG_LIVE_TEST") != "1") { Console.WriteLine("Live tests change system settings, so they only run on build machines."); return 1; }
        try { All(); } catch (Exception x) { failed++; Console.WriteLine("UNHANDLED EXCEPTION: " + x); }
        lock (log) foreach (LogRow r in log) Console.WriteLine("    log: " + r.Kind + " | " + r.Program + " | " + r.Text);
        Console.WriteLine("Live summary: " + passed + " passed, " + failed + " failed.");
        return failed == 0 ? 0 : 1;
    }

    static void All() {
        string tmp = Path.Combine(Environment.GetEnvironmentVariable("SystemDrive") + "\\", "dglive_" + Guid.NewGuid().ToString("N").Substring(0, 8));
        string link = Path.Combine(tmp, "link"), mine = Path.Combine(tmp, "mine"), into = Path.Combine(tmp, "win");
        Directory.CreateDirectory(tmp);
        try {
        Folders f = Win.Folders();

        // Settings folder from an old version, readable by every program
        string state = Path.Combine(f.ProgramData, "DecoyGuard");
        Directory.CreateDirectory(state);
        File.WriteAllText(Path.Combine(state, "settings.txt"), "schema=3\r\ntrusted=C:\\Tools\\Old.exe\r\n");
        Run("icacls.exe", "\"" + state + "\" /setowner *S-1-5-32-544 /T");
        Run("icacls.exe", "\"" + state + "\" /grant *S-1-5-32-545:(OI)(CI)RX");
        var en = new Engine();
        en.Logged += r => { lock (log) log.Add(r); };
        string acl = Run("icacls.exe", "\"" + Path.Combine(state, "settings.txt") + "\"");
        Check("Other programs can no longer read the settings", !acl.Contains("Users") && acl.Contains("Administrators"), acl.Trim().Replace("\r\n", " "));
        Check("Settings from 3.3 are kept", en.GetTrusted().Contains(@"C:\Tools\Old.exe"));

        // Folder links must not redirect quarantine or restore
        string real = Path.Combine(tmp, "real"), vault = Path.Combine(tmp, "vault"), victim = Path.Combine(real, "victim.exe");
        Directory.CreateDirectory(real);
        File.WriteAllText(victim, "keep me");
        Run("cmd.exe", "/c mklink /J \"" + link + "\" \"" + real + "\"");
        string why = "";
        try { Win.QuarantineFile(Path.Combine(link, "victim.exe"), vault, "test"); } catch (Exception x) { why = x.Message; }
        Check("Quarantine refuses a folder link", why.Contains("folder link") && File.Exists(victim), why);
        Directory.CreateDirectory(mine);
        string sample = Path.Combine(mine, "new.exe");
        File.WriteAllText(sample, "sample");
        QuarantineItem q = Win.QuarantineFile(sample, vault, "test");
        Directory.Delete(mine);
        Run("cmd.exe", "/c mklink /J \"" + mine + "\" \"" + real + "\"");
        why = "";
        try { Win.RestoreQuarantine(q); } catch (Exception x) { why = x.Message; }
        Check("Restore refuses a swapped folder", why.Contains("somewhere else") && !File.Exists(Path.Combine(real, "new.exe")) && File.Exists(q.VaultFile), why);
        why = "";
        Run("cmd.exe", "/c mklink /J \"" + into + "\" \"" + Path.Combine(f.Windows, "Temp") + "\"");
        try { Win.CreateUserFile(Path.Combine(into, "dg_test.txt"), new byte[] { 1 }); } catch (Exception x) { why = x.Message; }
        Check("Decoys cannot be planted inside Windows", why.Contains("protected") && !File.Exists(Path.Combine(f.Windows, @"Temp\dg_test.txt")), why);

        // Alert only, then stop. The intruder is padded, as real malware often is.
        en.SetGuard(true);
        Check("Decoys planted and watched", en.DecoyCount > 0 && en.Watching, en.DecoyCount + " decoys");
        string decoy = en.GetDecoys().First(File.Exists), me = System.Reflection.Assembly.GetExecutingAssembly().Location;
        string quiet = Path.Combine(tmp, "quiet.exe"), bad = Path.Combine(tmp, "stealer.exe"), beat = Path.Combine(tmp, "beat.txt");
        File.Copy(me, quiet);
        using (Process p = Process.Start(new ProcessStartInfo(quiet, "--intruder \"" + decoy + "\" \"" + beat + "\"") { UseShellExecute = false })) {
            Check("Alert mode reports the intruder", Wait(() => Row("Alert", quiet) != null, 15000));
            Check("Alert mode kills nothing", !p.HasExited);
            try { p.Kill(); } catch { }
        }
        File.Copy(me, bad);
        using (var fs = new FileStream(bad, FileMode.Append)) { var pad = new byte[1 << 20]; for (int i = 0; i < 300; i++) fs.Write(pad, 0, pad.Length); }
        en.Quiet(bad); // alerts off must not open the door to watched files
        File.Delete(beat);
        en.SetStopMode(true);
        using (Process p = Process.Start(new ProcessStartInfo(bad, "--intruder \"" + decoy + "\" \"" + beat + "\"") { UseShellExecute = false })) {
            bool dead = p.WaitForExit(15000);
            string alive = File.Exists(beat) ? File.ReadAllText(beat) : "0";
            Check("Stop mode kills a padded 300 MB intruder", dead, "it ran for " + alive + " ms after opening the decoy");
        }
        Check("Stop is logged", Wait(() => Row("Stopped", bad) != null, 60000), Row("Stopped", bad) == null ? "" : Row("Stopped", bad).Text);
        Check("Intruder is blocked in the firewall", Win.Blocked().Any(x => Logic.Same(x, bad)));
        Check("Intruder is quarantined", !File.Exists(bad) && en.GetQuarantined().Any(x => Logic.Same(x.OriginalPath, bad)));
        Check("Settings survive a restart", new Engine().GetQuiet().Any(x => Logic.Same(x, bad)));

        // Health check: a dead connection to the Security log is noticed and repaired
        en.RepairGuard();
        Check("Health check hears its own file alert", en.AuditHealthy);
        var field = typeof(Engine).GetField("watcher", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
        ((IDisposable)field.GetValue(en)).Dispose();
        en.PulseWaitMs = 5000;
        en.RepairGuard();
        lock (log) Check("Lost file alerts are noticed and reconnected", en.AuditHealthy && log.Any(r => r.Kind == "Fixed" && r.Text.Contains("Reconnected")));
        en.PulseWaitMs = 15000;

        // Trust belongs to the file that was trusted, not to its path
        var asked = new List<AskRequest>();
        en.Asking += r => { lock (asked) asked.Add(r); };
        Func<int> askCount = () => { lock (asked) return asked.Count; };
        string backup = Path.Combine(tmp, "backup.exe"), intrude = "--intruder \"" + decoy + "\" \"" + beat + "\"";
        File.Copy(me, backup);
        en.Trust(backup);
        using (Process p = Start(backup, intrude)) {
            Check("Trusted app may open a decoy", !p.WaitForExit(5000) && askCount() == 0 && Moving(beat));
            try { p.Kill(); p.WaitForExit(); } catch { }
        }
        using (var fs = new FileStream(backup, FileMode.Append)) fs.WriteByte(1);
        using (Process p = Start(backup, intrude)) {
            Check("Swapped trusted app is paused", Wait(() => askCount() == 1, 15000) && asked[0].Changed && !p.HasExited && !Moving(beat));
            if (askCount() == 1) en.Answer(asked[0], AskAnswer.Close);
            Check("'Close it' closes it", p.WaitForExit(5000));
            Check("It is not blocked or quarantined", File.Exists(backup) && !Win.Blocked().Any(x => Logic.Same(x, backup)));
        }

        // A signed app is asked about
        string node = new[] { @"nodejs\node.exe" }.Select(x => Path.Combine(f.ProgramFiles, x)).FirstOrDefault(File.Exists);
        SigInfo nodeSig = node == null ? new SigInfo() : Win.CheckSignature(node);
        Check("A signed app is available for the test", nodeSig.Status == SigStatus.Valid, node + " " + nodeSig.Status + " " + nodeSig.Publisher);
        if (nodeSig.Status == SigStatus.Valid) {
            string js = Path.Combine(tmp, "read.js");
            File.WriteAllText(js, "const f=require('fs');f.readFileSync(process.argv[2]);setInterval(()=>f.writeFileSync(process.argv[3],String(Date.now())),5);setTimeout(()=>process.exit(),40000);");
            string args = "\"" + js + "\" \"" + decoy + "\" \"" + beat + "\"";
            asked.Clear();
            using (Process p = Start(node, args)) {
                Check("Signed app is paused, not killed", Wait(() => askCount() == 1, 15000) && !p.HasExited && !Moving(beat));
                if (askCount() == 1) en.Answer(asked[0], AskAnswer.AllowOnce);
                Check("'Allow this time' lets it continue", !p.WaitForExit(1000) && Moving(beat));
                try { p.Kill(); p.WaitForExit(); } catch { }
            }
            asked.Clear();
            en.AskTimeoutMs = 2000;
            using (Process p = Start(node, args)) Check("Without an answer it is closed", p.WaitForExit(20000) && askCount() == 1);
            Check("A signed app is never blocked", !Win.Blocked().Any(x => Logic.Same(x, node)));
        }

        // Defender exclusions and Run entries
        Func<string, int> alerts = text => { lock (log) return log.Count(r => r.Kind == "Alert" && r.Text.Contains(text)); };
        en.CheckExclusions(new List<ExclusionItem>());
        en.CheckExclusions(new List<ExclusionItem> { new ExclusionItem { Kind = "Path", Value = @"C:\dglive_ex" } });
        Check("The very first Defender exclusion alerts", alerts(@"exclusion added: C:\dglive_ex") == 1);
        Func<string, List<StartupItem>> run = c => new List<StartupItem> { new StartupItem { Kind = "Run", Hive = "HKCU", Where = "User registry", Name = "DGLive", ValueName = "DGLive", Command = c, TargetPath = c } };
        en.CheckRunEntries(run(@"C:\dglive\good.exe"));
        en.CheckRunEntries(run(@"C:\dglive\good.exe"));
        Check("A known Run entry is quiet", alerts("DGLive") == 0);
        en.CheckRunEntries(run(@"C:\dglive\evil.exe"));
        Check("A hijacked Run entry alerts", alerts("It now starts: C:\\dglive\\evil.exe") == 1);
        en.CheckRunEntries(run(@"C:\dglive\good.exe"));
        en.CheckRunEntries(run(@"C:\dglive\evil.exe"));
        Check("A re-hijacked Run entry alerts again", alerts("It now starts: C:\\dglive\\evil.exe") == 2);
        en.SetThreatWatch(en.ThreatWatch); // saves, as the normal loop does after every check
        Check("Trust, exclusions and startup survive a restart", new Engine().GetTrusted().Any(x => Logic.Same(x, backup)) && !new Engine().CheckRunEntries(run(@"C:\dglive\evil.exe")));

        // Startup: hidden task and service, off and on again
        string idle = Path.Combine(tmp, "idle.exe");
        File.Copy(me, idle);
        Run("sc.exe", "create DGLiveTest binPath= \"" + idle + "\" start= auto");
        Run("schtasks.exe", "/create /f /tn DGLiveTest /sc onlogon /tr \"" + idle + "\"");
        foreach (string kind in new[] { "Service", "ScheduledTask" }) {
            Func<StartupItem> find = () => Win.StartupDeep().FirstOrDefault(x => x.Kind == kind && Logic.Same(x.TargetPath, idle));
            StartupItem it = find();
            Check(kind + " is listed", it != null && it.Enabled);
            if (it == null) continue;
            Win.SetStartupEnabled(it, false);
            it = find();
            Check(kind + " can be turned off", it != null && !it.Enabled);
            Win.SetStartupEnabled(it, true);
            it = find();
            Check(kind + " can be turned on again", it != null && it.Enabled);
        }
        StartupItem defender = Win.StartupDeep().FirstOrDefault(x => x.Kind == "Service" && Logic.IsProtection(x.TargetPath, f));
        Check("Defender's service cannot be turned off here", defender == null || !defender.CanToggle, defender == null ? "not listed on this machine" : defender.Name);
        Run("sc.exe", "delete DGLiveTest");
        Run("schtasks.exe", "/delete /f /tn DGLiveTest");

        var meter = new UsageMeter();
        meter.Sample(true);
        DateTime until = DateTime.UtcNow.AddSeconds(2);
        while (DateTime.UtcNow < until) { }
        List<UseRow> use = meter.Sample(true);
        Check("CPU use is measured", use != null && use.Any(r => Logic.Same(r.Path, me) && r.Cpu > 5), "GPU: " + (meter.GpuError ?? "readable"));

        List<string> decoys = en.GetDecoys();
        en.RemoveEverything();
        Check("Remove everything cleans up", !decoys.Any(File.Exists) && Win.Blocked().Count == 0 && !en.Watching);
        lock (log) Check("No errors were logged", !log.Any(r => r.Kind == "Error"));
        } finally {
            foreach (string j in new[] { link, mine, into }) {
                try { if (Directory.Exists(j)) Directory.Delete(j); } catch { }
            }
            try { if (Directory.Exists(tmp)) Directory.Delete(tmp, true); } catch { }
        }
    }
}
