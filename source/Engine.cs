using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;

namespace DecoyGuard {
public class LogRow {
    public DateTime Time;
    public string Kind = "";
    public string Program = "";
    public string Text = "";
    public string File = "";
    public string Access = "";
    public string User = "";
    public string CommandLine = "";
    public string ParentPath = "";
    public string Publisher = "";
    public string Sha256 = "";
    public int Pid;
}

public class DecoyStatus {
    public string Path = "";
    public bool IsCustom;
    public bool Exists;
    public bool Audited;
    public string State {
        get {
            if (!Exists) return "Missing";
            if (!Audited) return "Needs repair";
            return "Protected";
        }
    }
}

public enum AskAnswer { Close, AllowOnce, AlwaysAllow, NoAnswer }

// A paused program that waits for the user's choice.
public class AskRequest {
    public string Program = "", Publisher = "", File = "", Access = "", CommandLine = "", ParentPath = "";
    public bool Changed; // on the trusted list, but no longer the file that was trusted
    public volatile bool Done;
    public event Action Finished;
    internal readonly List<Win.HeldProcess> Holds = new List<Win.HeldProcess>();
    internal readonly List<string> Keys = new List<string>();
    internal Timer Timer;
    internal FileAccessEvent Event;
    internal void Finish() { Action h = Finished; if (h != null) h(); }
}

public class Engine {
    public event Action<AskRequest> Asking;
    public event Action<LogRow> Logged;
    public event Action Changed;

    readonly object gate = new object();
    readonly object logGate = new object();
    readonly Dictionary<string, DateTime> recent = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<int, Tuple<string, string>> pidPathCache = new Dictionary<int, Tuple<string, string>>();
    readonly Dictionary<int, Tuple<long, DateTime>> cpuState = new Dictionary<int, Tuple<long, DateTime>>();
    readonly Dictionary<int, int> highCpuStrikes = new Dictionary<int, int>();
    readonly HashSet<string> alertedThreats = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<string, ConnRecord> connHistory = new Dictionary<string, ConnRecord>(StringComparer.OrdinalIgnoreCase);
    Dictionary<string, string> dnsCache = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    DateTime lastDnsRefresh = DateTime.MinValue;
    string lastHostsStamp = "";
    bool rdpWasOn;
    readonly object repairGate = new object();
    readonly HashSet<string> busyKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);    // being checked, or waiting for an answer
    readonly HashSet<string> allowedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase); // running copies that may continue
    readonly Dictionary<string, AskRequest> asks = new Dictionary<string, AskRequest>(StringComparer.OrdinalIgnoreCase);
    Dictionary<string, string> trustIds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); // path -> signer or hash
    bool startupBaseline, exclusionBaseline, pinOldTrust, pulseFailed;
    volatile string pulseFile = "";
    long lastPulse;
    readonly string dir, settingsFile, logFile, oldLogFile, auditFile, auditCheckFile;
    public readonly Folders F = Win.Folders();

    IDisposable watcher;
    Thread loop;
    volatile bool quit;
    List<BrowserWatch> browserFiles = new List<BrowserWatch>();
    DateTime lastRepair = DateTime.MinValue;
    bool fwWasOff, avWasOff, avTamperAlerted;
    DateTime lastUpdateCheck = DateTime.MinValue;
    string lastNotifiedUpdateTag = "";
    const long MaxLogBytes = 5 * 1024 * 1024;
    const int CurrentSchema = 5;
    public int AskTimeoutMs = 120000;
    public int PulseWaitMs = 15000;
    public int MinerTickMs = 30000;
    public const int AwaySeconds = 300;
    bool reviewTrust, deepBaseline;
    List<string> quiet = new List<string>();      // alerts off only; never access to watched files
    List<string> knownDeep = new List<string>();  // tasks, services, hidden events

    // Saved settings (guarded by gate)
    List<string> decoys = new List<string>();
    List<string> customDecoys = new List<string>();
    List<string> trusted = new List<string>();
    List<string> knownPorts = new List<string>();
    List<string> knownStartup = new List<string>();
    List<string> knownExclusions = new List<string>();
    List<string> knownExtensions = new List<string>();
    List<string> cutAdapters = new List<string>();
    string inboundBefore = "";
    string vtApiKey = "";

    public volatile bool GuardOn;
    public volatile bool StopMode;
    public volatile bool KeepOn;
    public volatile bool BlockInbound;
    public volatile bool AutoStart;
    public volatile bool AutoCheckUpdates = true;
    public volatile bool ThreatWatch = true;

    // Live status
    public volatile DefenderInfo Av = new DefenderInfo();
    public volatile bool FirewallOn;
    public volatile bool FirewallKnown;
    public volatile bool Ready;
    public volatile bool AuditHealthy = true;
    public volatile int OpenPorts;
    public volatile ReleaseInfo AvailableUpdate;
    public volatile string UpdateStatus = "";

    public string StateDir { get { return dir; } }
    public string QuarantineDir { get { return Path.Combine(dir, "Quarantine"); } }
    public string LogFile { get { return logFile; } }
    public bool Watching { get { lock (gate) { return watcher != null; } } }
    public int BrowserFileCount { get { lock (gate) { return browserFiles.Count; } } }
    public int DecoyCount { get { lock (gate) { return decoys.Count; } } }

    public List<string> GetDecoys() { lock (gate) { return new List<string>(decoys); } }
    public List<string> GetCustomDecoys() { lock (gate) { return new List<string>(customDecoys); } }
    public List<string> GetTrusted() { lock (gate) { return new List<string>(trusted); } }
    public List<string> GetCutAdapters() { lock (gate) { return new List<string>(cutAdapters); } }
    public List<BrowserWatch> GetBrowserFiles() { lock (gate) { return browserFiles.Select(b => new BrowserWatch { Path = b.Path, Family = b.Family }).ToList(); } }
    public List<ConnRecord> GetRecentConnections() {
        lock (gate) {
            return connHistory.Values
                .OrderByDescending(c => c.LastSeen)
                .Select(c => new ConnRecord {
                    FirstSeen = c.FirstSeen, LastSeen = c.LastSeen, Proto = c.Proto,
                    Program = c.Program, Path = c.Path, Remote = c.Remote,
                    Domain = c.Domain, RemotePort = c.RemotePort, Pid = c.Pid
                }).ToList();
        }
    }
    public bool HasVtKey { get { lock (gate) { return !string.IsNullOrEmpty(vtApiKey); } } }
    public string GetVtApiKey() { lock (gate) { return vtApiKey; } }
    public void SetVtApiKey(string key) {
        string cleaned = (key ?? "").Trim();
        lock (gate) { vtApiKey = cleaned; }
        Save();
        // Never log the API key value itself.
        Log("Info", "", cleaned.Length > 0 ? "VirusTotal API key saved." : "VirusTotal API key cleared.");
    }

    public List<string> GetKnownExtensions() { lock (gate) { return new List<string>(knownExtensions); } }
    public bool IsKnownExtension(string key) {
        if (string.IsNullOrEmpty(key)) return false;
        lock (gate) { return knownExtensions.Contains(key, StringComparer.OrdinalIgnoreCase); }
    }
    public void MarkExtensionKnown(string key, string displayName, bool known) {
        if (string.IsNullOrEmpty(key)) return;
        lock (gate) {
            if (known) {
                if (!knownExtensions.Contains(key, StringComparer.OrdinalIgnoreCase)) knownExtensions.Add(key);
            } else {
                knownExtensions.RemoveAll(x => string.Equals(x, key, StringComparison.OrdinalIgnoreCase));
            }
        }
        Save();
        Log("Info", "", (known ? "Marked extension as known: " : "Unmarked known extension: ") + (string.IsNullOrEmpty(displayName) ? key : displayName));
    }
    public void ClearRecentConnections() { lock (gate) { connHistory.Clear(); } }
    public Dictionary<string, string> GetDnsCacheSnapshot() {
        lock (gate) { return new Dictionary<string, string>(dnsCache, StringComparer.OrdinalIgnoreCase); }
    }
    public List<LiveThreat> GetActiveHighCpuSuspects() {
        lock (gate) {
            return Win.SampleHighCpuProcesses(cpuState, 40.0);
        }
    }
    public string GetCachedDnsDomain(string ip) {
        if (string.IsNullOrEmpty(ip)) return "";
        lock (gate) {
            string d;
            return dnsCache.TryGetValue(ip, out d) ? d : "";
        }
    }

    public Engine() {
        dir = Win.PrepareStateDir();
        settingsFile = Path.Combine(dir, "settings.txt");
        logFile = Path.Combine(dir, "log.txt");
        oldLogFile = Path.Combine(dir, "log.old.txt");
        auditFile = Path.Combine(dir, "audit-before.csv");
        auditCheckFile = Path.Combine(dir, "audit-check.csv");
        Load();
    }

    static string CleanTab(string x) {
        return (x ?? "").Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ').Trim();
    }

    static string CleanPipe(string x) {
        return (x ?? "").Replace('|', '/').Replace('\r', ' ').Replace('\n', ' ').Trim();
    }

    void Load() {
        lock (gate) {
            if (!File.Exists(settingsFile)) return;
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string line in File.ReadAllLines(settingsFile)) {
                if (string.IsNullOrEmpty(line)) continue;
                int eq = line.IndexOf('=');
                if (eq <= 0) continue;
                string k = line.Substring(0, eq).Trim();
                string v = line.Substring(eq + 1);
                d[k] = v;
            }
            Func<string, string> s = k => d.ContainsKey(k) ? d[k] : "";
            Func<string, List<string>> list = k => s(k).Split(new[] { '\t' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(x => x.Trim())
                .Where(x => x.Length > 0)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            int schema = 2;
            int.TryParse(s("schema"), out schema);

            decoys = list("decoys");
            customDecoys = list("customDecoys");
            trusted = list("trusted");
            knownPorts = list("ports").Where(x => x.IndexOf('|') < 0).ToList(); // older versions listed every port
            knownStartup = list("startup");
            knownExclusions = list("exclusions");
            knownExtensions = list("knownExtensions");
            cutAdapters = list("cut");
            quiet = list("quiet");
            knownDeep = list("startupDeep");
            deepBaseline = s("deepBaseline") == "1";
            // 3.4 already watched exclusions, so an empty list saved by it means "none".
            startupBaseline = schema < 5 ? knownStartup.Count > 0 : s("startupBaseline") == "1";
            exclusionBaseline = schema < 5 ? schema == 4 || knownExclusions.Count > 0 : s("exclusionBaseline") == "1";
            pinOldTrust = schema < 5 && trusted.Count > 0;
            foreach (string t in list("trustedId")) {
                int bar = t.IndexOf('|');
                if (bar > 0) trustIds[t.Substring(0, bar)] = t.Substring(bar + 1);
            }
            // Before 3.4, "Trust app" on a miner or remote-tool alert also gave access to password files.
            reviewTrust = schema < 4 && trusted.Count > 0;

            GuardOn = s("guard") == "1";
            StopMode = s("stop") == "1";
            KeepOn = s("keep") == "1";
            BlockInbound = s("inbound") == "1";
            AutoCheckUpdates = s("updates") != "0";
            ThreatWatch = s("threatWatch") != "0";
            inboundBefore = s("inboundBefore");
            vtApiKey = s("vtKey").Trim();
        }
    }

    void Save() {
        lock (gate) {
            Func<bool, string> b = v => v ? "1" : "0";
            Func<List<string>, string> l = v => string.Join("\t", v.Where(x => !string.IsNullOrEmpty(x)).Select(CleanTab).ToArray());
            string tmp = settingsFile + ".new";
            string bak = settingsFile + ".bak";
            File.WriteAllLines(tmp, new[] {
                "schema=" + CurrentSchema,
                "guard=" + b(GuardOn),
                "stop=" + b(StopMode),
                "keep=" + b(KeepOn),
                "inbound=" + b(BlockInbound),
                "updates=" + b(AutoCheckUpdates),
                "threatWatch=" + b(ThreatWatch),
                "inboundBefore=" + CleanTab(inboundBefore),
                "vtKey=" + CleanTab(vtApiKey),
                "decoys=" + l(decoys),
                "customDecoys=" + l(customDecoys),
                "trusted=" + l(trusted),
                "trustedId=" + l(trustIds.Select(x => x.Key + "|" + x.Value).ToList()),
                "startupBaseline=" + b(startupBaseline),
                "exclusionBaseline=" + b(exclusionBaseline),
                "quiet=" + l(quiet),
                "startupDeep=" + l(knownDeep),
                "deepBaseline=" + b(deepBaseline),
                "ports=" + l(knownPorts),
                "startup=" + l(knownStartup),
                "exclusions=" + l(knownExclusions),
                "knownExtensions=" + l(knownExtensions),
                "cut=" + l(cutAdapters)
            }, Encoding.UTF8);

            if (File.Exists(settingsFile)) {
                File.Replace(tmp, settingsFile, bak, true);
            } else {
                File.Move(tmp, settingsFile);
            }
        }
    }

    public void Log(string kind, string program, string text) {
        LogRow r = new LogRow { Time = DateTime.Now, Kind = kind ?? "Info", Program = program ?? "", Text = text ?? "" };
        EmitLog(r);
    }

    void EmitLog(LogRow r) {
        lock (logGate) {
            try {
                if (File.Exists(logFile)) {
                    var fi = new FileInfo(logFile);
                    if (fi.Length > MaxLogBytes) {
                        if (File.Exists(oldLogFile)) File.Delete(oldLogFile);
                        File.Move(logFile, oldLogFile);
                    }
                }
                string line = r.Time.ToString("yyyy-MM-dd HH:mm:ss") + " | " + CleanPipe(r.Kind) + " | " + CleanPipe(r.Program) + " | " + CleanPipe(r.Text);
                if (!string.IsNullOrEmpty(r.File) || !string.IsNullOrEmpty(r.Sha256) || !string.IsNullOrEmpty(r.CommandLine)) {
                    line += " || file=" + CleanPipe(r.File)
                        + "; access=" + CleanPipe(r.Access)
                        + "; user=" + CleanPipe(r.User)
                        + "; pid=" + r.Pid
                        + "; pub=" + CleanPipe(r.Publisher)
                        + "; sha256=" + CleanPipe(r.Sha256)
                        + "; parent=" + CleanPipe(r.ParentPath)
                        + "; cmd=" + CleanPipe(r.CommandLine);
                }
                File.AppendAllText(logFile, line + Environment.NewLine, Encoding.UTF8);
            } catch { }
        }
        Action<LogRow> h = Logged;
        if (h != null) h(r);
    }

    void Notify() {
        Action h = Changed;
        if (h != null) h();
    }

    public void Start() {
        loop = new Thread(Loop) { IsBackground = true, Priority = ThreadPriority.BelowNormal };
        loop.Start();
        new Thread(MinerLoop) { IsBackground = true, Priority = ThreadPriority.BelowNormal }.Start();
        if (reviewTrust) {
            reviewTrust = false;
            Save();
            Log("Alert", "", "Please review Decoys & Rules > Trusted apps. In older versions, trusting an app to stop an alert also let it open your browser password files. Remove any you do not need.");
        }
    }

    public void Stop() {
        quit = true;
        SetWatcher(null);
        // Nothing may stay frozen after DecoyGuard closes.
        for (int i = 0; i < 60; i++) {
            List<AskRequest> open;
            lock (asks) { open = asks.Values.ToList(); }
            foreach (AskRequest r in open) Answer(r, AskAnswer.NoAnswer);
            lock (busyKeys) { if (busyKeys.Count == 0) break; }
            Thread.Sleep(50);
        }
    }

    // Closing a watcher waits for its running callbacks, and those need the gate, so never close it inside the gate.
    void SetWatcher(IDisposable w) {
        IDisposable old;
        lock (gate) { old = watcher; watcher = w; }
        if (old != null) old.Dispose();
    }
    IDisposable NewWatcher() { return Win.StartWatcher(OnXml, m => Log("Error", "", "Log watcher: " + m)); }

    void Try(string what, Action a) {
        try { a(); }
        catch (Exception x) { Log("Error", "", what + ": " + (x.InnerException ?? x).Message); }
    }

    void Loop() {
        Try("Startup check", () => { AutoStart = Win.AutoStartOn(); });
        lastHostsStamp = Win.GetHostsStamp();
        rdpWasOn = Win.IsRdpEnabled();
        Try("Trusted apps", PinOldTrust);
        if (GuardOn) Try("Decoy guard", StartGuard);
        for (int tick = 0; !quit; tick++) {
            bool medium = tick % 6 == 0;   // every 60s
            bool slow = tick % 30 == 0;    // every 5 min
            try { Check(medium, slow, tick % 90 == 0); Ready = true; }
            catch (Exception x) { if (medium) Log("Error", "", "Protection check: " + (x.InnerException ?? x).Message); }
            Notify();
            for (int i = 0; i < 50 && !quit; i++) Thread.Sleep(200); // 10s fast interval (low CPU)
        }
    }

    // Heavy use while nobody is at the PC. Signed programs count too, because miners can hide behind real ones.
    void MinerLoop() {
        var meter = new UsageMeter();
        var busy = new BusyTracker();
        var told = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        bool failed = false;
        while (!quit) {
            if (ThreatWatch) {
                try {
                    bool away = Win.IdleSeconds() >= AwaySeconds;
                    List<UseRow> rows = away ? meter.Sample(true) : null;
                    if (away && meter.GpuError != null && !failed) { failed = true; Log("Error", "", "GPU use cannot be read on this PC, so only the CPU is checked for miners: " + meter.GpuError); }
                    if (rows == null) busy.Reset();
                    else foreach (UseRow h in busy.Add(rows)) {
                        DateTime t;
                        if (IsQuiet(h.Key) || Logic.BusyExpected(h, Win.Publisher(h.Path), F) || (told.TryGetValue(h.Key, out t) && (DateTime.Now - t).TotalHours < 6)) continue;
                        told[h.Key] = DateTime.Now;
                        Log("Alert", h.Key, "Busy for 10 minutes while you were away (CPU " + h.Cpu.ToString("0") + "%, GPU " + h.Gpu.ToString("0") + "%). Normal for a render, game or AI job you left running. If you do not know it, it could be a miner.");
                    }
                } catch (Exception x) { if (!failed) { failed = true; Log("Error", "", "Miner check: " + x.Message); } }
            } else busy.Reset();
            for (int i = 0; i < MinerTickMs && !quit; i += 200) Thread.Sleep(Math.Min(200, MinerTickMs));
        }
    }

    // Tasks, services and hidden events: every 15 minutes, because reading them all is slower.
    bool CheckDeepStartup() {
        List<StartupItem> items = Win.StartupDeep();
        bool changed = false;
        foreach (StartupItem s in items) {
            string key = Logic.DeepKey(s);
            List<string> known;
            lock (gate) { known = new List<string>(knownDeep); }
            if (known.Contains(key)) continue;
            // The first look only records what is there. Hidden events always alert.
            bool tell = s.Kind == "WMI" || (deepBaseline && Logic.IsNewStartup(s, known, p => Win.CheckSignature(p).IsTrustedSig));
            lock (gate) { knownDeep.Add(key); }
            changed = true;
            if (tell) Log("Alert", s.TargetPath, "'" + s.Name + "' can now start by itself (" + s.Where + "). Check it in Startup apps.");
        }
        if (!deepBaseline) { deepBaseline = true; changed = true; }
        return changed;
    }

    // Tiered low-overhead loop: fast=10s, medium=60s, slow=5min.
    void Check(bool medium, bool slow, bool deep) {
        FirewallOn = Win.FirewallOn();
        FirewallKnown = true;
        if (!FirewallOn && !fwWasOff) Log("Alert", "", "Windows Firewall is off.");
        fwWasOff = !FirewallOn;
        if (KeepOn && !FirewallOn) {
            Win.TurnFirewallOn();
            FirewallOn = Win.FirewallOn();
            Log(FirewallOn ? "Fixed" : "Error", "", FirewallOn ? "Turned Windows Firewall back on." : "Could not turn Windows Firewall back on.");
            fwWasOff = !FirewallOn;
        }
        if (BlockInbound && Win.InboundState() != "1,1,1") {
            Win.SetInbound("1,1,1");
            Log("Fixed", "", "Something allowed incoming connections. Blocked them again.");
        }

        List<NetRow> net = Win.NetworkFast(pidPathCache);
        var unknown = net.Where(r => Logic.IsOpenPort(r) && r.Proto == "TCP" && r.Path != "").GroupBy(r => r.Path, StringComparer.OrdinalIgnoreCase).Select(g => g.First())
            .Where(r => Logic.IsUnknownListener(r, Win.CheckSignature(r.Path).IsTrustedSig, F) && !IsQuiet(r.Path)).ToList();
        OpenPorts = unknown.Count;
        bool changed = false;

        DateTime now = DateTime.Now;
        var outside = net.Where(Logic.IsOutside).ToList();
        bool needDns = false;
        lock (gate) {
            foreach (NetRow r in unknown) {
                if (knownPorts.Contains(r.Path, StringComparer.OrdinalIgnoreCase)) continue;
                knownPorts.Add(r.Path); // told once per program
                changed = true;
                Log("Alert", r.Path, "Unknown program '" + r.Name + "' is waiting for connections from other devices. If you do not know it, close it and run a scan.");
            }
            for (int i = 0; i < outside.Count; i++) {
                NetRow r = outside[i];
                if (!string.IsNullOrEmpty(r.Remote) && !dnsCache.ContainsKey(r.Remote)) needDns = true;
            }
        }

        // Refresh local DNS cache (zero network packets) only when an unseen remote IP appears, max once per 15s.
        if (needDns && (now - lastDnsRefresh).TotalSeconds >= 15) {
            lastDnsRefresh = now;
            Dictionary<string, string> freshDns = Win.GetLocalDnsMap();
            if (freshDns.Count > 0) {
                lock (gate) {
                    foreach (var kv in freshDns) dnsCache[kv.Key] = kv.Value;
                    if (dnsCache.Count > 512) dnsCache = freshDns;
                }
            }
        }

        lock (gate) {
            for (int i = 0; i < outside.Count; i++) {
                NetRow r = outside[i];
                string dom = "";
                if (!string.IsNullOrEmpty(r.Remote)) dnsCache.TryGetValue(r.Remote, out dom);
                var rec = new ConnRecord {
                    FirstSeen = now, LastSeen = now, Proto = r.Proto,
                    Program = r.Name, Path = r.Path, Remote = r.Remote,
                    Domain = dom ?? "", RemotePort = r.RemotePort, Pid = r.Pid
                };
                ConnRecord existing;
                if (connHistory.TryGetValue(rec.Key, out existing)) {
                    existing.LastSeen = now;
                    existing.Pid = r.Pid;
                    if (string.IsNullOrEmpty(existing.Domain) && !string.IsNullOrEmpty(rec.Domain)) existing.Domain = rec.Domain;
                } else {
                    connHistory[rec.Key] = rec;
                }
            }
            if (connHistory.Count > 200) {
                var drop = connHistory.OrderBy(kv => kv.Value.LastSeen).Take(connHistory.Count - 200).Select(kv => kv.Key).ToList();
                for (int i = 0; i < drop.Count; i++) connHistory.Remove(drop[i]);
            }
            if (alertedThreats.Count > 512) alertedThreats.Clear();
        }

        // Fast-tier miner socket check (zero extra OS calls — piggybacks on sockets already fetched)
        if (ThreatWatch) {
            var trustSet = new HashSet<string>(GetAlertsOff(), StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < outside.Count; i++) {
                NetRow r = outside[i];
                if (!string.IsNullOrEmpty(r.Path) && trustSet.Contains(r.Path)) continue;
                string dom = GetCachedDnsDomain(r.Remote);
                bool knownMiner = Logic.IsKnownMinerName(r.Name) || Logic.IsKnownMinerName(r.Path);
                bool poolDom = Logic.IsMiningDomain(dom);
                bool poolPort = Logic.IsMiningPort(r.RemotePort) && !Logic.IsWindowsSystemBin(r.Path, F);
                if (!knownMiner && !poolDom && !poolPort) continue;
                string aKey = "pool|" + r.Pid + "|" + r.Remote + "|" + r.RemotePort;
                bool isNew;
                lock (gate) { isNew = alertedThreats.Add(aKey); }
                if (isNew) {
                    string msg = knownMiner
                        ? ("Known crypto-miner '" + r.Name + "' connected to " + r.Remote + ":" + r.RemotePort + ".")
                        : poolDom
                            ? ("Possible mining pool connection: '" + r.Name + "' → " + dom + " (" + r.Remote + ":" + r.RemotePort + ").")
                            : ("'" + r.Name + "' connected to common mining port " + r.RemotePort + " (" + r.Remote + ").");
                    Log("Alert", r.Path, msg);
                }
            }
        }

        if (medium) {
            Av = Win.Defender();
            bool off = Av.Known && !Av.On && Av.OtherAv == "";
            if (off && !avWasOff) {
                Log("Alert", "", Av.Tamper
                    ? "Microsoft Defender real-time protection is off. Windows Tamper Protection prevents automatic re-enabling — open Windows Security."
                    : "Microsoft Defender real-time protection is off.");
                avTamperAlerted = Av.Tamper;
            }
            if (KeepOn && off) {
                if (Av.Tamper) {
                    if (!avTamperAlerted) {
                        Log("Alert", "", "Tamper Protection blocked DecoyGuard from turning Defender back on. Re-enable it in Windows Security.");
                        avTamperAlerted = true;
                    }
                } else if ((DateTime.Now - lastRepair).TotalSeconds > 60) {
                    lastRepair = DateTime.Now;
                    Win.TurnDefenderOn();
                    Av = Win.Defender();
                    if (Av.On) Log("Fixed", "", "Turned Defender real-time protection back on.");
                    else if (!avWasOff) Log("Error", "", "Defender could not be turned back on. Open Windows Security and check it now.");
                }
            }
            if (!off) avTamperAlerted = false;
            avWasOff = off;

            // Monitor Defender exclusions (catches malware adding C:\ or .exe exclusions)
            bool exclusionsRead;
            List<ExclusionItem> excl = Win.GetDefenderExclusions(out exclusionsRead);
            if (exclusionsRead && CheckExclusions(excl)) changed = true;

            // Monitor hosts file via single NTFS stat (zero read unless modified)
            string stamp = Win.GetHostsStamp();
            if (!string.IsNullOrEmpty(stamp) && stamp != lastHostsStamp) {
                bool hadPrev = !string.IsNullOrEmpty(lastHostsStamp);
                lastHostsStamp = stamp;
                if (hadPrev) {
                    List<HostEntry> entries = Win.ReadHostsEntries();
                    int badCount = entries.Count(e => e.Suspicious);
                    Log("Alert", Win.HostsFilePath, badCount > 0
                        ? ("Windows hosts file was modified (" + badCount + " suspicious override(s)). Open Security Audit to inspect.")
                        : "Windows hosts file was modified.");
                }
            }

            if (AutoCheckUpdates && (DateTime.Now - lastUpdateCheck).TotalHours >= 6) {
                try { CheckForUpdates(false); } catch { }
            }

            // Medium-tier Miner & Hacker Watch (runs once per minute — near-zero CPU)
            if (ThreatWatch) {
                var trustSet = new HashSet<string>(GetAlertsOff(), StringComparer.OrdinalIgnoreCase);

                List<LiveThreat> cpuHits;
                lock (gate) { cpuHits = Win.SampleHighCpuProcesses(cpuState, 40.0); }
                var activeHighPids = new HashSet<int>();
                for (int i = 0; i < cpuHits.Count; i++) {
                    LiveThreat t = cpuHits[i];
                    if (!string.IsNullOrEmpty(t.Path) && trustSet.Contains(t.Path)) continue;
                    if (t.Severity == "High") {
                        string aKey = "miner|" + t.Pid + "|" + t.Name;
                        bool isNew;
                        lock (gate) { isNew = alertedThreats.Add(aKey); }
                        if (isNew) Log("Alert", t.Path, t.Detail + " (PID " + t.Pid + ").");
                    } else {
                        activeHighPids.Add(t.Pid);
                        int strikes;
                        lock (gate) {
                            highCpuStrikes.TryGetValue(t.Pid, out strikes);
                            strikes++;
                            highCpuStrikes[t.Pid] = strikes;
                        }
                        if (strikes >= 3) {
                            string aKey = "highcpu|" + t.Pid;
                            bool isNew;
                            lock (gate) { isNew = alertedThreats.Add(aKey); }
                            if (isNew) Log("Alert", t.Path, "Possible crypto miner: '" + t.Name + "' held " + t.CpuPct + "% CPU for 3+ min (unsigned).");
                        }
                    }
                }
                lock (gate) {
                    var cool = highCpuStrikes.Keys.Where(pid => !activeHighPids.Contains(pid)).ToList();
                    for (int i = 0; i < cool.Count; i++) highCpuStrikes.Remove(cool[i]);
                }

                foreach (LiveThreat rt in Win.FindRemoteTools()) {
                    if (!string.IsNullOrEmpty(rt.Path) && trustSet.Contains(rt.Path)) continue;
                    string aKey = "remote|" + rt.Name + "|" + rt.Pid;
                    bool isNew;
                    lock (gate) { isNew = alertedThreats.Add(aKey); }
                    if (isNew) Log("Alert", rt.Path, rt.Detail + ": " + rt.Name + " (PID " + rt.Pid + ").");
                }

                foreach (LiveThreat sh in Win.FindSuspiciousShells()) {
                    if (trustSet.Contains(Logic.ShellQuietKey(sh.CommandLine))) continue; // one command, never all of PowerShell
                    string aKey = "shell|" + sh.Pid;
                    bool isNew;
                    lock (gate) { isNew = alertedThreats.Add(aKey); }
                    if (isNew) EmitLog(new LogRow { Time = DateTime.Now, Kind = "Alert", Program = sh.Path, Pid = sh.Pid, CommandLine = sh.CommandLine, Text = "Suspicious shell command: " + sh.Name + " — " + sh.CommandLine });
                }

                bool rdpNow = Win.IsRdpEnabled();
                if (rdpNow && !rdpWasOn) Log("Alert", "", "Windows Remote Desktop (RDP) was turned ON.");
                rdpWasOn = rdpNow;
            }
        }

        if (slow) {
            if (CheckRunEntries(Win.StartupQuick())) changed = true;

            if (GuardOn) {
                CheckAndRepairDrift();
            }
        }
        if (deep && CheckDeepStartup()) changed = true;

        if (changed) Save();
    }

    // Returns true when there is something new to save.
    public bool CheckExclusions(List<ExclusionItem> now) {
        List<string> fresh;
        bool first, changed;
        lock (gate) {
            var before = new List<string>(knownExclusions);
            first = !exclusionBaseline;
            fresh = Logic.TakeNew(now.Select(x => x.Key), knownExclusions, ref exclusionBaseline);
            changed = first || !before.SequenceEqual(knownExclusions, StringComparer.OrdinalIgnoreCase);
        }
        foreach (ExclusionItem ex in now) {
            if (fresh.Contains(ex.Key, StringComparer.OrdinalIgnoreCase)) Log("Alert", ex.Value, "New Defender " + ex.Kind.ToLowerInvariant() + " exclusion added: " + ex.Value + (ex.Broad ? " (BROAD / DANGEROUS)" : ""));
            else if (first && ex.Broad) Log("Alert", ex.Value, "Broad Defender " + ex.Kind.ToLowerInvariant() + " exclusion detected: " + ex.Value);
        }
        return changed;
    }

    // Registry Run entries and Startup folders, including known entries that now start something else.
    public bool CheckRunEntries(List<StartupItem> now) {
        bool changed = false;
        foreach (StartupItem s in now) {
            string key = Logic.DeepKey(s), nameOnly = CleanTab(s.Key);
            List<string> known;
            bool baseline;
            lock (gate) { known = new List<string>(knownStartup); baseline = startupBaseline; }
            if (known.Contains(key, StringComparer.OrdinalIgnoreCase)) continue;
            bool old = known.Contains(nameOnly, StringComparer.OrdinalIgnoreCase); // before 3.4.1 only the name was saved
            bool seen = known.Any(k => k.StartsWith(nameOnly + "|", StringComparison.OrdinalIgnoreCase));
            bool tell = baseline && !old && Logic.IsNewStartup(s, known, p => Win.CheckSignature(p).IsTrustedSig, true);
            lock (gate) {
                knownStartup.RemoveAll(k => string.Equals(k, nameOnly, StringComparison.OrdinalIgnoreCase)
                    || k.StartsWith(nameOnly + "|", StringComparison.OrdinalIgnoreCase));
                knownStartup.Add(key);
            }
            changed = true;
            if (tell) Log("Alert", s.TargetPath != "" ? s.TargetPath : s.Path, seen
                ? "'" + s.Name + "' in " + s.Where + " was changed. It now starts: " + s.Command
                : "'" + s.Name + "' was added to " + s.Where + ".");
        }
        if (now.Count > 0) {
            var currentKeys = new HashSet<string>(now.Select(Logic.DeepKey), StringComparer.OrdinalIgnoreCase);
            lock (gate) {
                int removed = knownStartup.RemoveAll(k => k.IndexOf('|') >= 0 && !currentKeys.Contains(k));
                if (removed > 0) changed = true;
            }
        }
        lock (gate) { if (!startupBaseline) { startupBaseline = true; changed = true; } }
        return changed;
    }

    // Opens a watched file itself and waits for Windows to report it. This proves the whole chain works, not only the settings.
    bool Pulse() {
        foreach (string p in GetDecoys().Concat(GetBrowserFiles().Select(b => b.Path)).Where(File.Exists)) {
            pulseFile = p;
            Interlocked.Exchange(ref lastPulse, 0);
            try { using (var fs = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1)) fs.ReadByte(); }
            catch (IOException) { continue; }
            catch (UnauthorizedAccessException) { continue; }
            for (int t = 0; t < PulseWaitMs && !quit && GuardOn; t += 50) {
                if (Interlocked.Read(ref lastPulse) != 0) return true;
                Thread.Sleep(50);
            }
            return quit || !GuardOn || Interlocked.Read(ref lastPulse) != 0;
        }
        return false;
    }

    bool CheckPulse() {
        bool hasWatcher;
        lock (gate) { hasWatcher = watcher != null; }
        bool ok = hasWatcher && Pulse(), was = pulseFailed;
        if (quit || !GuardOn) return true;
        if (!ok) {
            try { SetWatcher(NewWatcher()); ok = Pulse(); } catch (Exception x) { Log("Error", "", "Could not reconnect to the Windows Security log: " + x.Message); }
            if (quit || !GuardOn) { SetWatcher(null); return true; } // switched off while this was running
            if (ok) Log("Fixed", "", "DecoyGuard had stopped receiving file alerts from Windows. Reconnected.");
        } else if (was) Log("Fixed", "", "File alerts from Windows are arriving again.");
        if (!ok && !was) Log("Alert", "", "DecoyGuard is NOT receiving file alerts from Windows, so it cannot see intruders. Check that the 'Windows Event Log' service is running, then restart the PC.");
        pulseFailed = !ok;
        return ok;
    }

    void CheckAndRepairDrift() { lock (repairGate) Repair(); }

    void Repair() {
        bool ok = true;
        if (!Win.IsFileAuditOn(auditCheckFile)) {
            ok = false;
            try {
                Win.EnableAudit(auditFile);
                ok = Win.IsFileAuditOn(auditCheckFile);
                if (ok) Log("Fixed", "", "Windows file auditing had been turned off. Re-enabled it automatically.");
                else Log("Error", "", "Windows file auditing is off and could not be re-enabled.");
            } catch (Exception x) {
                Log("Error", "", "Could not restore file auditing: " + x.Message);
            }
        }

        List<string> curDecoys = GetDecoys();
        List<string> curCustom = GetCustomDecoys();
        foreach (string d in curDecoys) {
            if (!File.Exists(d)) {
                bool isCustom = curCustom.Contains(d, StringComparer.OrdinalIgnoreCase);
                if (!isCustom) {
                    try {
                        WriteDecoyFile(d, new Random());
                        Win.WatchFile(d, false, true);
                        File.SetAttributes(d, FileAttributes.Hidden | FileAttributes.Archive);
                        Log("Fixed", "", "Recreated missing decoy file: " + Path.GetFileName(d));
                    } catch { ok = false; }
                } else {
                    ok = false;
                }
            } else if (!Win.HasAuditRule(d)) {
                try {
                    Win.WatchFile(d, false, true);
                    Log("Fixed", "", "Restored audit rule on decoy: " + Path.GetFileName(d));
                } catch { ok = false; }
            }
        }

        // Rescan browser profiles in case a browser was installed, added a profile, or recreated Cookies/Login Data.
        List<BrowserWatch> latest = FindBrowserFiles();
        int repaired = 0;
        foreach (BrowserWatch b in latest) {
            if (!Win.HasAuditRule(b.Path)) {
                try { Win.WatchFile(b.Path, true, true); repaired++; } catch { ok = false; }
            }
        }
        lock (gate) { browserFiles = latest; }
        if (repaired > 0) Log("Fixed", "", "Applied auditing to " + repaired + " new or recreated browser credential file(s).");

        if (!CheckPulse()) ok = false;
        AuditHealthy = ok;
    }

    public void RepairGuard() {
        if (!GuardOn) {
            SetGuard(true);
            return;
        }
        CheckAndRepairDrift();
        Log("Info", "", AuditHealthy ? "Decoy guard health check passed. File alerts are arriving." : "Decoy guard health check finished, but something still needs attention.");
    }

    // ---- Decoy generation ----
    static readonly string[] SeedWords = {
        "anchor", "badge", "breeze", "canyon", "cipher", "copper", "cradle", "dagger",
        "desert", "ember", "falcon", "forest", "garden", "harbor", "horizon", "island",
        "jungle", "lantern", "meadow", "mirror", "nebula", "nectar", "orbit", "paddle",
        "pepper", "quartz", "rabbit", "ribbon", "saddle", "shadow", "silver", "spruce",
        "sunset", "temple", "timber", "tunnel", "valley", "velvet", "walnut", "winter"
    };

    static string Junk(Random r, int len) {
        const string c = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789";
        return new string(Enumerable.Range(0, len).Select(i => c[r.Next(c.Length)]).ToArray());
    }

    static string FakeMnemonic(Random r) {
        var words = new string[12];
        for (int i = 0; i < 12; i++) words[i] = SeedWords[r.Next(SeedWords.Length)];
        return string.Join(" ", words);
    }

    static string DecoyContentForName(string path, Random r) {
        string name = (Path.GetFileName(path) ?? "").ToLowerInvariant();
        if (name.Contains("seed") || name.Contains("wallet")) {
            return "Main Vault Recovery Backup\r\n" +
                "Network: BTC / ETH\r\n" +
                "Recovery phrase:\r\n" + FakeMnemonic(r) + "\r\n" +
                "PIN: " + r.Next(100000, 999999) + "\r\n";
        }
        if (name.EndsWith(".csv")) {
            return "name,url,username,password,note\r\n" +
                "Primary Mail,https://accounts.google.com,owner.backup@mail.local," + Junk(r, 16) + ",2FA enabled\r\n" +
                "Cloud Console,https://console.aws.amazon.com,ops-admin," + Junk(r, 20) + ",Billing\r\n" +
                "Banking Portal,https://online.chase.com,j.miller84," + Junk(r, 14) + ",Checking\r\n";
        }
        if (name.Contains("private_key") || name.Contains("ssh")) {
            return "-----BEGIN OPENSSH PRIVATE KEY-----\r\n" +
                Junk(r, 64) + "\r\n" +
                Junk(r, 64) + "\r\n" +
                Junk(r, 48) + "\r\n" +
                "-----END OPENSSH PRIVATE KEY-----\r\n";
        }
        return "Two-Factor Recovery Codes\r\n" +
            "-------------------------\r\n" +
            "Account: primary-admin\r\n" +
            Junk(r, 5) + "-" + Junk(r, 5) + "\r\n" +
            Junk(r, 5) + "-" + Junk(r, 5) + "\r\n" +
            Junk(r, 5) + "-" + Junk(r, 5) + "\r\n" +
            Junk(r, 5) + "-" + Junk(r, 5) + "\r\n" +
            "API token: dg_" + Junk(r, 28) + "\r\n";
    }

    static void WriteDecoyFile(string path, Random r) {
        Win.CreateUserFile(path, Encoding.UTF8.GetBytes(DecoyContentForName(path, r)));
    }

    void StartGuard() {
        lock (gate) {
            if (watcher != null) return;
            Win.EnableAudit(auditFile);

            var r = new Random();
            // Keep existing v2.1 decoys intact if they already exist on disk.
            if (decoys.Count == 0) {
                string docs = Win.DocumentsDir();
                string desk = Win.DesktopDir();
                string down = Win.DownloadsDir();
                string pics = Win.PicturesDir();

                var plan = new[] {
                    new[] { docs, "00_Account_Recovery_Codes.txt" },
                    new[] { desk, "00_Wallet_Seed_Backup.txt" },
                    new[] { down, "00_Saved_Logins_Export.csv" },
                    new[] { pics, "00_Private_Keys_Backup.txt" }
                };

                foreach (string[] p in plan) {
                    if (string.IsNullOrEmpty(p[0]) || !Directory.Exists(p[0])) continue;
                    string path = Path.Combine(p[0], p[1]);
                    for (int n = 2; File.Exists(path) && !decoys.Contains(path, StringComparer.OrdinalIgnoreCase); n++) {
                        path = Path.Combine(p[0], Path.GetFileNameWithoutExtension(p[1]) + "_" + n + Path.GetExtension(p[1]));
                    }
                    Try("Decoy " + p[1], () => {
                        if (!File.Exists(path)) WriteDecoyFile(path, r);
                        if (!decoys.Contains(path, StringComparer.OrdinalIgnoreCase)) decoys.Add(path);
                        Win.WatchFile(path, false, true);
                        File.SetAttributes(path, FileAttributes.Hidden | FileAttributes.Archive);
                    });
                }
                Save();
            } else {
                foreach (string d in decoys.ToList()) {
                    bool isCustom = customDecoys.Contains(d, StringComparer.OrdinalIgnoreCase);
                    Try("Decoy " + Path.GetFileName(d), () => {
                        if (!File.Exists(d) && !isCustom) {
                            WriteDecoyFile(d, r);
                            File.SetAttributes(d, FileAttributes.Hidden | FileAttributes.Archive);
                        }
                        if (File.Exists(d)) Win.WatchFile(d, false, true);
                    });
                }
            }

            browserFiles = FindBrowserFiles();
            foreach (BrowserWatch b in browserFiles) {
                Try("Browser file", () => Win.WatchFile(b.Path, true, true));
            }
            if (decoys.Count == 0 && browserFiles.Count == 0) throw new Exception("There was nothing to watch.");

            watcher = NewWatcher();
            pulseFailed = false;
            AuditHealthy = true;
        }
        Log("Info", "", "Watching " + DecoyCount + " decoy file(s) and " + BrowserFileCount + " browser credential file(s).");
    }

    public List<BrowserWatch> FindBrowserFiles() {
        var found = new List<BrowserWatch>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        Action<string, string> add = (path, family) => {
            if (!File.Exists(path)) return;
            string np = Logic.NormalizePath(path);
            if (seen.Add(np)) found.Add(new BrowserWatch { Path = np, Family = family });
        };

        List<string> profiles = Win.GetInteractiveUserProfiles();
        var chromiumDefs = new[] {
            new[] { "chrome", @"AppData\Local\Google\Chrome\User Data" },
            new[] { "edge", @"AppData\Local\Microsoft\Edge\User Data" },
            new[] { "brave", @"AppData\Local\BraveSoftware\Brave-Browser\User Data" },
            new[] { "vivaldi", @"AppData\Local\Vivaldi\User Data" },
            new[] { "opera", @"AppData\Roaming\Opera Software\Opera Stable" },
            new[] { "opera", @"AppData\Roaming\Opera Software\Opera GX Stable" }
        };
        string[] chromiumFiles = { "Local State", "Login Data", "Login Data For Account", "Web Data", @"Network\Cookies", "Cookies" };
        string[] firefoxFiles = { "logins.json", "key4.db", "cookies.sqlite" };

        foreach (string userRoot in profiles) {
            foreach (string[] def in chromiumDefs) {
                string family = def[0];
                string root = Path.Combine(userRoot, def[1]);
                if (!Directory.Exists(root)) continue;

                // Top-level Local State / direct Opera profile files
                add(Path.Combine(root, "Local State"), family);
                foreach (string fn in chromiumFiles) add(Path.Combine(root, fn), family);

                try {
                    foreach (string prof in Directory.GetDirectories(root)) {
                        string nm = Path.GetFileName(prof) ?? "";
                        if (nm == "Default" || nm.StartsWith("Profile ", StringComparison.OrdinalIgnoreCase)) {
                            foreach (string fn in chromiumFiles) add(Path.Combine(prof, fn), family);
                        }
                    }
                } catch { }
            }

            // Firefox profiles
            string ffRoot = Path.Combine(userRoot, @"AppData\Roaming\Mozilla\Firefox\Profiles");
            if (Directory.Exists(ffRoot)) {
                try {
                    foreach (string prof in Directory.GetDirectories(ffRoot)) {
                        foreach (string fn in firefoxFiles) add(Path.Combine(prof, fn), "firefox");
                    }
                } catch { }
            }
        }

        return found;
    }

    public List<DecoyStatus> GetDecoyStatuses() {
        List<string> list = GetDecoys();
        List<string> cust = GetCustomDecoys();
        var result = new List<DecoyStatus>();
        foreach (string d in list) {
            bool exists = File.Exists(d);
            result.Add(new DecoyStatus {
                Path = d,
                IsCustom = cust.Contains(d, StringComparer.OrdinalIgnoreCase),
                Exists = exists,
                Audited = exists && Win.HasAuditRule(d)
            });
        }
        return result;
    }

    void OnXml(string xml) {
        FileAccessEvent e = Logic.ParseEvent(xml);
        if (e != null) Handle(e);
    }

    // One program can cause many events. True only for the first one in a short while.
    bool FirstTime(FileAccessEvent e, Verdict v) {
        lock (recent) {
            if (recent.Count > 256) {
                DateTime cutoff = DateTime.Now.AddMinutes(-5);
                foreach (string k in recent.Where(kv => kv.Value < cutoff).Select(kv => kv.Key).ToList()) recent.Remove(k);
            }
            string key = e.Pid + "|" + e.ProgramPath + "|" + e.File + "|" + v;
            DateTime t;
            if (recent.TryGetValue(key, out t) && (DateTime.Now - t).TotalSeconds < (v == Verdict.Stop ? 5 : 60)) return false;
            recent[key] = DateTime.Now;
            return true;
        }
    }

    static string InstanceKey(FileAccessEvent e) { return e.Pid + "|" + Win.StartTicks(e.Pid) + "|" + e.ProgramPath; }
    void Allow(string key) { lock (busyKeys) { if (allowedKeys.Count > 512) allowedKeys.Clear(); allowedKeys.Add(key); } }

    public void Handle(FileAccessEvent e) {
        if (e == null) return;
        int own = Process.GetCurrentProcess().Id;
        if (e.Pid == own) {
            if (Logic.Same(e.File, pulseFile)) Interlocked.Exchange(ref lastPulse, 1);
            return;
        }
        List<string> decSnap, trustSnap;
        List<BrowserWatch> bwSnap;
        lock (gate) {
            decSnap = new List<string>(decoys);
            trustSnap = new List<string>(trusted);
            bwSnap = new List<BrowserWatch>(browserFiles);
        }
        bool stop = StopMode;
        // Being on the trusted list is not enough, so it is checked separately: the file must still be the one that was trusted.
        Func<SigInfo, Verdict> decide = s => Logic.Decide(e, decSnap, bwSnap, null, s, stop, own, F);
        Verdict worst = decide(null);
        bool listed = worst != Verdict.Ignore && trustSnap.Any(t => Logic.Same(t, e.ProgramPath));

        // Checking a signature reads the whole file, and malware is often padded to hundreds of MB to make that slow.
        // So decide without it whenever it cannot matter, and freeze before doing anything else.
        Verdict best = decide(Logic.BestCaseSig);
        if (best == Verdict.Stop && !listed) {
            if (FirstTime(e, best)) StopIntruder(e, Win.Hold(e.Pid, e.ProgramPath));
            return;
        }
        // Hold it while it is checked: always when it could be an intruder, and also when it claims to be a browser or
        // sync app but runs from a folder malware can write to.
        bool freeze = stop && worst == Verdict.Stop
            && (listed || best == Verdict.Ask || (!Logic.IsAdminOnlyFolder(e.ProgramPath, F) && !Win.SignatureKnown(e.ProgramPath)));
        if (!freeze && !listed) { Judge(e, null, null, false, decide); return; }

        string key = InstanceKey(e);
        lock (busyKeys) { if (allowedKeys.Contains(key) || !busyKeys.Add(key)) return; }
        Win.HeldProcess hold = freeze ? Win.Hold(e.Pid, e.ProgramPath) : null;
        // The slow part runs elsewhere, so a second intruder is frozen without waiting for this one.
        ThreadPool.QueueUserWorkItem(_ => {
            bool waiting = false;
            try { waiting = Judge(e, key, hold, listed, decide); }
            catch (Exception x) { Log("Error", e.ProgramPath, "Could not check a program: " + x.Message); }
            finally { if (!waiting) lock (busyKeys) busyKeys.Remove(key); }
        });
    }

    // Final decision, once the signature is known. Returns true while the program is paused and waits for an answer.
    bool Judge(FileAccessEvent e, string key, Win.HeldProcess hold, bool listed, Func<SigInfo, Verdict> decide) {
        try {
            if (listed && TrustHolds(e.ProgramPath)) { Allow(key); return false; }
            SigInfo sig = Win.CheckSignature(e.ProgramPath);
            Verdict v = decide(sig);
            if (v == Verdict.Ask && Logic.Same(e.ProgramPath, Win.Me)) v = Verdict.Stop; // the self-test
            if (v == Verdict.Stop && listed) v = Verdict.Ask; // the file changed: perhaps an update, perhaps a swap
            if (v == Verdict.Stop) {
                if (!FirstTime(e, v)) return false;
                Win.HeldProcess h = hold ?? Win.Hold(e.Pid, e.ProgramPath);
                hold = null;
                StopIntruder(e, h);
                return false;
            }
            string note = ". Alert only — nothing was stopped.";
            if (v == Verdict.Ask) {
                Win.HeldProcess h = hold ?? Win.Hold(e.Pid, e.ProgramPath);
                hold = null;
                if (h != null) { AskUser(e, key ?? InstanceKey(e), h, sig, listed); return true; }
                note = ". It had already closed, so nothing was stopped.";
                v = Verdict.Alert;
            }
            if (v == Verdict.Alert && FirstTime(e, v)) {
                ProcInfo pi = Win.GetProcInfo(e.Pid);
                ThreadPool.QueueUserWorkItem(_ => Try("Alert details", () => {
                    LogRow row = Describe(e, pi);
                    bool test = Logic.Same(e.ProgramPath, Win.Me);
                    row.Kind = test ? "Passed" : "Alert";
                    row.Text = test ? "Test passed. DecoyGuard noticed a program opening a fake file."
                        : What(e) + note + (listed ? " You trusted this app, but its file has changed since. If you updated it, trust it again." : "");
                    EmitLog(row);
                }));
            }
            return false;
        } finally { if (hold != null) hold.Dispose(); } // a real browser simply carries on
    }

    // ---- Ask first: signed apps, and trusted apps whose file changed ----
    void AskUser(FileAccessEvent e, string key, Win.HeldProcess hold, SigInfo sig, bool changed) {
        ProcInfo pi = Win.GetProcInfo(e.Pid);
        AskRequest r;
        lock (busyKeys) busyKeys.Add(key);
        lock (asks) {
            // More copies of the same program wait for the same answer.
            if (asks.TryGetValue(e.ProgramPath, out r)) { r.Holds.Add(hold); r.Keys.Add(key); return; }
            r = new AskRequest {
                Program = e.ProgramPath, Publisher = sig.Status == SigStatus.Valid ? sig.Publisher : "", File = e.File, Access = e.AccessText,
                CommandLine = pi.CommandLine, ParentPath = pi.ParentPath, Changed = changed, Event = e
            };
            r.Holds.Add(hold);
            r.Keys.Add(key);
            asks[e.ProgramPath] = r;
            r.Timer = new Timer(_ => Answer(r, AskAnswer.NoAnswer), null, AskTimeoutMs, Timeout.Infinite);
        }
        EmitLog(new LogRow {
            Time = DateTime.Now, Kind = "Alert", Program = r.Program, File = r.File, Access = r.Access, User = e.UserName, Pid = e.Pid,
            CommandLine = r.CommandLine, ParentPath = r.ParentPath, Publisher = r.Publisher == "" ? "Unsigned" : "Valid: " + r.Publisher,
            Text = What(e) + ". Paused until you choose what to do." + (changed ? " You trusted this app, but its file has changed since." : "")
        });
        Action<AskRequest> h = Asking;
        if (h != null) {
            try { h(r); }
            catch (Exception x) {
                Log("Error", r.Program, "Could not show prompt: " + x.Message);
                Answer(r, AskAnswer.NoAnswer);
                return;
            }
        }
        if (quit) Answer(r, AskAnswer.NoAnswer);
    }

    public void Answer(AskRequest r, AskAnswer a) {
        lock (asks) {
            if (r.Done) return;
            r.Done = true;
            asks.Remove(r.Program);
        }
        r.Timer.Dispose();
        try {
            if (a == AskAnswer.AllowOnce || a == AskAnswer.AlwaysAllow) {
                if (a == AskAnswer.AlwaysAllow) Try("Trust", () => Trust(r.Program));
                foreach (string k in r.Keys) Allow(k);
                foreach (Win.HeldProcess h in r.Holds) h.Dispose();
                if (a == AskAnswer.AllowOnce) Log("Info", r.Program, "Allowed until it closes.");
            } else {
                var results = new List<string>();
                foreach (Win.HeldProcess h in r.Holds) using (h) {
                    try { results.Add(h.Kill()); } catch (Exception x) { results.Add("KILL FAILED: " + x.Message); }
                }
                string done = results.Count == 0 ? "it had already closed" : string.Join("; ", results.Distinct().ToArray());
                if (results.Count > 1) done += " (" + results.Count + " copies)";
                EmitLog(new LogRow {
                    Time = DateTime.Now, Kind = "Stopped", Program = r.Program, File = r.File, Access = r.Access, User = r.Event.UserName, Pid = r.Event.Pid,
                    CommandLine = r.CommandLine, ParentPath = r.ParentPath, Publisher = r.Publisher == "" ? "Unsigned" : "Valid: " + r.Publisher,
                    Text = What(r.Event) + ": " + done + (a == AskAnswer.NoAnswer ? " because nobody answered" : " as you chose") + ". Not blocked or quarantined."
                });
            }
        } finally {
            lock (busyKeys) foreach (string k in r.Keys) busyKeys.Remove(k);
            r.Finish();
        }
    }

    bool TrustHolds(string path) {
        string saved;
        lock (gate) { trustIds.TryGetValue(Logic.NormalizePath(path), out saved); }
        return !string.IsNullOrEmpty(saved) && string.Equals(saved, Win.Identity(path), StringComparison.OrdinalIgnoreCase);
    }

    // Before 3.4.1 only the path was saved. Remember what is there now.
    void PinOldTrust() {
        if (!pinOldTrust) return;
        pinOldTrust = false;
        foreach (string p in GetTrusted()) {
            string id = Win.Identity(p);
            if (id != "") lock (gate) trustIds[p] = id;
        }
        Save();
        Log("Info", "", "Trusted apps are now also checked by signer or file contents, not only by location. Please look through Decoys & Rules > Trusted apps once.");
    }

    static string What(FileAccessEvent e) {
        string n = Path.GetFileName(e.File);
        return e.AccessText + " '" + (string.IsNullOrEmpty(n) ? e.File : n) + "'";
    }

    // Slow: signature and hash both read the whole program file.
    LogRow Describe(FileAccessEvent e, ProcInfo pi) {
        SigInfo sig = Win.CheckSignature(e.ProgramPath);
        return new LogRow {
            Time = DateTime.Now, Program = e.ProgramPath, File = e.File, Access = e.AccessText, User = e.UserName, Pid = e.Pid,
            CommandLine = pi.CommandLine, ParentPath = pi.ParentPath, Sha256 = Win.Sha256(e.ProgramPath),
            Publisher = sig.Status == SigStatus.Unsigned ? "Unsigned" : sig.Status + (string.IsNullOrEmpty(sig.Publisher) ? "" : ": " + sig.Publisher)
        };
    }

    void StopIntruder(FileAccessEvent e, Win.HeldProcess hold) {
        string done;
        var pi = new ProcInfo();
        using (hold) {
            if (hold == null) done = "it had already closed";
            else {
                pi = Win.GetProcInfo(e.Pid); // already frozen, so nothing can leave while this is read
                try { done = hold.Kill(); } catch (Exception x) { done = "KILL FAILED: " + x.Message; }
            }
        }
        bool self = Logic.Same(e.ProgramPath, Win.Me), system = Logic.IsWindowsSystemBin(e.ProgramPath, F);
        if (self) done += ", not firewall-blocked (DecoyGuard self-test)";
        else if (system) done += ", not blocked (Windows system binary)";
        else {
            try { Win.Block(e.ProgramPath); done += ", internet blocked"; }
            catch (Exception x) { done += ", BLOCK FAILED: " + (x.InnerException ?? x).Message; }
        }
        const long MaxAutoQuarantineBytes = 512L * 1024 * 1024;
        long fileSize = 0;
        try { if (!string.IsNullOrEmpty(e.ProgramPath) && File.Exists(e.ProgramPath)) fileSize = new FileInfo(e.ProgramPath).Length; } catch { }
        if (!self && fileSize > 50L * 1024 * 1024) {
            Log("Info", e.ProgramPath, What(e) + ": " + done + ". Checking file and locking it in Quarantine...");
        }
        ThreadPool.QueueUserWorkItem(_ => Try("Stop details", () => {
            SigInfo sig = Win.CheckSignature(e.ProgramPath);
            var row = new LogRow {
                Time = DateTime.Now, Program = e.ProgramPath, File = e.File, Access = e.AccessText, User = e.UserName, Pid = e.Pid,
                CommandLine = pi.CommandLine, ParentPath = pi.ParentPath,
                Publisher = sig.Status == SigStatus.Unsigned ? "Unsigned" : sig.Status + (string.IsNullOrEmpty(sig.Publisher) ? "" : ": " + sig.Publisher)
            };
            if (!self && !system && Logic.CanQuarantine(e.ProgramPath, sig, F, Win.Me, true)) {
                if (fileSize > MaxAutoQuarantineBytes) {
                    done += ", too large to auto-quarantine (>512 MB)";
                } else {
                    Thread.Sleep(200); // Windows needs a moment to let go of the file
                    try {
                        QuarantineItem q = Win.QuarantineFile(e.ProgramPath, QuarantineDir, "Stop mode: touched " + Path.GetFileName(e.File));
                        row.Sha256 = q.Sha256;
                        done += ", quarantined";
                    } catch (Exception x) { done += ", not quarantined (" + x.Message + ")"; }
                }
            }
            if (string.IsNullOrEmpty(row.Sha256) && fileSize <= MaxAutoQuarantineBytes) row.Sha256 = Win.Sha256(e.ProgramPath);
            row.Kind = self ? "Passed" : "Stopped";
            row.Text = self ? "Test passed. DecoyGuard caught and stopped the test program." : What(e) + ": " + done + ".";
            EmitLog(row);
        }));
    }

    // ---- Switches & Management (called on a worker thread) ----
    public void SetGuard(bool on) {
        if (on) {
            StartGuard();
            GuardOn = true;
            Save();
        } else {
            List<string> decSnap;
            List<BrowserWatch> bwSnap;
            lock (gate) {
                GuardOn = false;
                pulseFailed = false;
                decSnap = new List<string>(decoys);
                bwSnap = new List<BrowserWatch>(browserFiles);
            }
            SetWatcher(null);
            // Clean teardown: remove SACLs and restore auditpol so the Security Event Log isn't flooded while off.
            foreach (string d in decSnap) Try("Remove decoy audit", () => Win.WatchFile(d, false, false));
            foreach (BrowserWatch b in bwSnap) Try("Remove browser audit", () => Win.WatchFile(b.Path, true, false));
            Try("Restore audit policy", () => Win.RestoreAudit(auditFile));
            Save();
            Log("Info", "", "Decoy guard turned off. Stopped watching decoy and browser files.");
        }
    }

    public void SetStopMode(bool on) {
        StopMode = on;
        Save();
        Log("Info", "", on ? "Stop intruders turned on: unknown apps touching watched files will be closed, blocked, and quarantined. Signed apps are paused while DecoyGuard asks you." : "Alert only. Nothing will be killed.");
    }

    public void SetKeepOn(bool on) {
        KeepOn = on;
        Save();
        Log("Info", "", on ? "Firewall and Defender will be kept on." : "No longer keeping Firewall and Defender on.");
    }

    public void SetBlockInbound(bool on) {
        if (on) {
            if (!BlockInbound) inboundBefore = Win.InboundState();
            Win.SetInbound("1,1,1");
            BlockInbound = true;
        } else {
            BlockInbound = false;
            Win.SetInbound(string.IsNullOrEmpty(inboundBefore) ? "0,0,0" : inboundBefore);
        }
        Save();
        Log("Info", "", on ? "All incoming connections are blocked." : "Incoming connections are restored.");
    }

    public void SetAutoStart(bool on) {
        Win.SetAutoStart(on, dir);
        AutoStart = on;
        Log("Info", "", on ? "Will start with Windows." : "Will not start with Windows.");
    }

    public void Trust(string p) {
        string np = Logic.NormalizePath(p);
        if (string.IsNullOrEmpty(np)) return;
        string id = Win.Identity(np);
        if (id == "") throw new Exception("This program could not be read, so it was not trusted: " + np);
        lock (gate) {
            trustIds[np] = id;
            if (!trusted.Contains(np, StringComparer.OrdinalIgnoreCase)) trusted.Add(np);
        }
        Save();
        Log("Info", np, "Trusted. It may open watched files.");
    }

    // Stops miner, remote-tool and shell alerts for one program or command. It still cannot open watched files.
    public void Quiet(string key) {
        string k = key.StartsWith("cmd:", StringComparison.Ordinal) ? CleanTab(key) : Logic.NormalizePath(key);
        if (string.IsNullOrEmpty(k)) return;
        lock (gate) { if (!quiet.Contains(k, StringComparer.OrdinalIgnoreCase)) quiet.Add(k); }
        Save();
        Log("Info", k, "Alerts turned off. It still cannot open watched files.");
    }
    public void Unquiet(string key) {
        lock (gate) { quiet.RemoveAll(x => string.Equals(x, key, StringComparison.OrdinalIgnoreCase)); }
        Save();
        Log("Info", key, "Alerts turned back on.");
    }
    public List<string> GetQuiet() { lock (gate) { return new List<string>(quiet); } }
    public List<string> GetAlertsOff() { lock (gate) { return trusted.Union(quiet, StringComparer.OrdinalIgnoreCase).ToList(); } }
    public bool IsQuiet(string key) { return GetAlertsOff().Contains(key, StringComparer.OrdinalIgnoreCase); }

    public void Untrust(string p) {
        string np = Logic.NormalizePath(p);
        lock (gate) {
            trusted.RemoveAll(x => Logic.Same(x, np));
            trustIds.Remove(np);
        }
        Save();
        lock (busyKeys) allowedKeys.Clear();
        Log("Info", np, "Removed from trusted apps.");
    }

    public void AddCustomDecoy(string path) {
        string np = Logic.NormalizePath(path);
        if (string.IsNullOrEmpty(np) || !File.Exists(np)) throw new Exception("Selected decoy file does not exist.");
        lock (gate) {
            if (!decoys.Contains(np, StringComparer.OrdinalIgnoreCase)) decoys.Add(np);
            if (!customDecoys.Contains(np, StringComparer.OrdinalIgnoreCase)) customDecoys.Add(np);
        }
        if (GuardOn) {
            Win.EnableAudit(auditFile);
            Win.WatchFile(np, false, true);
        }
        Save();
        Log("Info", np, "Added custom decoy file to watch list.");
    }

    public void RemoveDecoy(string path, bool deleteFile) {
        string np = Logic.NormalizePath(path);
        Try("Remove decoy audit", () => Win.WatchFile(np, false, false));
        lock (gate) {
            decoys.RemoveAll(x => Logic.Same(x, np));
            customDecoys.RemoveAll(x => Logic.Same(x, np));
        }
        if (deleteFile && File.Exists(np)) {
            File.Delete(np);
        }
        Save();
        Log("Info", np, deleteFile ? "Removed and deleted decoy file." : "Stopped watching decoy file.");
    }

    public void Block(string p) { Win.Block(p); Log("Info", p, "Internet blocked."); }
    public void Unblock(string p) { bool ok = Win.Unblock(p); Log("Info", p, ok ? "Internet unblocked." : "This program was not blocked."); }
    public void UnblockAll() {
        List<string> all = Win.Blocked();
        foreach (string p in all) Win.Unblock(p);
        Log("Info", "", "Unblocked " + all.Count + " program(s).");
    }
    public void KillProgram(int pid, string p) { Log("Info", p, "Closed by user: " + Win.Kill(pid, p) + "."); }

    // ---- Quarantine Vault ----
    public List<QuarantineItem> GetQuarantined() { return Win.ListQuarantine(QuarantineDir); }

    public QuarantineItem Quarantine(string path, string reason, int pidToKill = 0) {
        if (pidToKill > 4) {
            try { Win.Kill(pidToKill, path); } catch { }
            Thread.Sleep(200);
        }
        if (!string.IsNullOrEmpty(path) && !Logic.IsWindowsSystemBin(path, F) && !Logic.Same(path, Win.Me)) {
            try { Win.Block(path); } catch { }
        }
        QuarantineItem item = Win.QuarantineFile(path, QuarantineDir, reason);
        Log("Stopped", item.OriginalPath, "Moved to Quarantine Vault (" + reason + ").");
        Notify();
        return item;
    }

    public void RestoreQuarantined(QuarantineItem item) {
        Win.RestoreQuarantine(item);
        Log("Info", item.OriginalPath, "Restored file from Quarantine Vault.");
        Notify();
    }

    public void DeleteQuarantined(QuarantineItem item) {
        Win.DeleteQuarantine(item);
        Log("Info", item.OriginalPath, "Permanently deleted quarantined file.");
        Notify();
    }

    public void Cut() {
        List<string> ids = Win.CutInternet();
        if (ids.Count == 0) throw new Exception("No active network adapter could be turned off.");
        lock (gate) {
            cutAdapters = cutAdapters.Union(ids, StringComparer.OrdinalIgnoreCase).Where(x => !string.IsNullOrEmpty(x)).ToList();
        }
        Save();
        Log("Info", "", "This PC is disconnected from the internet.");
    }

    public void Reconnect() {
        List<string> pending;
        lock (gate) { pending = new List<string>(cutAdapters); }
        List<string> remaining = Win.Reconnect(pending);
        lock (gate) { cutAdapters = remaining; }
        Save();
        if (remaining.Count > 0) throw new Exception("Some adapters did not turn on. Enable them in Settings > Network.");
        Log("Info", "", "This PC is connected again.");
    }

    public void RemoveEverything() {
        SetGuard(false);
        if (GetCutAdapters().Count > 0) Try("Reconnect", Reconnect);
        if (BlockInbound) Try("Incoming connections", () => SetBlockInbound(false));
        KeepOn = false;
        StopMode = false;

        foreach (BrowserWatch b in FindBrowserFiles()) Try("Browser file", () => Win.WatchFile(b.Path, true, false));
        List<string> curDecoys = GetDecoys();
        List<string> curCustom = GetCustomDecoys();
        foreach (string d in curDecoys) {
            bool isCustom = curCustom.Contains(d, StringComparer.OrdinalIgnoreCase);
            Try("Decoy", () => {
                Win.WatchFile(d, false, false);
                if (!isCustom && File.Exists(d)) File.Delete(d);
            });
        }
        foreach (string p in Win.Blocked()) Try("Unblock", () => Win.Unblock(p));
        Try("Audit setting", () => Win.RestoreAudit(auditFile));
        Try("Startup task", () => SetAutoStart(false));

        lock (gate) {
            decoys = new List<string>();
            customDecoys = new List<string>();
            trusted = new List<string>();
            trustIds.Clear();
            startupBaseline = false;
            knownPorts = new List<string>();
            knownStartup = new List<string>();
            knownExclusions = new List<string>();
            exclusionBaseline = false;
            pulseFailed = false;
            knownDeep = new List<string>();
            quiet = new List<string>();
            deepBaseline = false;
        }
        lock (busyKeys) allowedKeys.Clear();
        Save();
        Log("Info", "", "Removed decoys, firewall blocks, audit rules, and settings.");
    }

    // Launches DecoyGuard itself with --test-read (no self-copying to ProgramData).
    public void Test() {
        List<string> cur = GetDecoys();
        if (!Watching || cur.Count == 0) throw new Exception("Turn on Decoy guard first.");
        string target = cur[0];
        Process.Start(new ProcessStartInfo(Win.Me, "--test-read \"" + target + "\"") { UseShellExecute = false, CreateNoWindow = true });
        Log("Info", "", "Self-test started: a benign test process is reading '" + Path.GetFileName(target) + "'.");
    }

    // ---- GitHub Auto-Updater ----
    public ReleaseInfo CheckForUpdates(bool manual) {
        lastUpdateCheck = DateTime.Now;
        ReleaseInfo rel = null;
        try {
            rel = Win.CheckLatestRelease(Win.VersionOf(Win.Me));
        } catch (Exception x) {
            if (manual) {
                UpdateStatus = "Update check failed: " + x.Message;
                Notify();
                throw;
            }
            return null;
        }

        if (rel != null && rel.IsNewer) {
            AvailableUpdate = rel;
            UpdateStatus = "Update available: " + rel.Tag;
            if (!string.Equals(lastNotifiedUpdateTag, rel.Tag, StringComparison.OrdinalIgnoreCase)) {
                lastNotifiedUpdateTag = rel.Tag;
                Log("Info", "", "Update available on GitHub: DecoyGuard " + rel.Tag + " (current v" + Win.VersionOf(Win.Me) + ").");
            }
        } else {
            AvailableUpdate = null;
            UpdateStatus = "Up to date (v" + Win.VersionOf(Win.Me) + ")";
        }
        Notify();
        return rel;
    }

    public void SetAutoCheckUpdates(bool on) {
        AutoCheckUpdates = on;
        Save();
        Log("Info", "", on ? "Automatic GitHub update checks enabled." : "Automatic GitHub update checks disabled.");
        if (on) {
            lastUpdateCheck = DateTime.MinValue;
            Notify();
        }
    }

    public void SetThreatWatch(bool on) {
        ThreatWatch = on;
        Save();
        Log("Info", "", on ? "Miner & hacker watch enabled." : "Miner & hacker watch disabled.");
    }

    public string ApplyAvailableUpdate(Action<int> onProgress) {
        ReleaseInfo rel = AvailableUpdate;
        if (rel == null || !rel.IsNewer) throw new Exception("No update is currently available.");
        string oldPath = Win.DownloadAndApplyUpdate(rel, dir, onProgress);
        Log("Info", "", "Downloaded and installed DecoyGuard " + rel.Tag + ". Restarting...");
        return oldPath;
    }

    // ---- Startup Control ----
    public void SetStartupEnabled(StartupItem item, bool enable) {
        Win.SetStartupEnabled(item, enable);
        Log("Info", item.TargetPath != "" ? item.TargetPath : item.Path,
            (enable ? "Enabled" : "Disabled") + " startup entry '" + item.Name + "' (" + item.Where + ").");
    }

    public int StopStartupApp(StartupItem item) {
        int n = Win.StopStartupApp(item);
        Log("Info", item.TargetPath != "" ? item.TargetPath : item.Path,
            n > 0 ? ("Stopped " + n + " running process(es) for '" + item.Name + "'.") : ("No running process found for '" + item.Name + "'."));
        return n;
    }

    public void StartStartupApp(StartupItem item) {
        Win.StartStartupApp(item);
        Log("Info", item.TargetPath != "" ? item.TargetPath : item.Path, "Started '" + item.Name + "'.");
    }
}
}
