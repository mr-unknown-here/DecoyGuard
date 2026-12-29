# DecoyGuard (v3.4.2)

[![Build, Test & Release](https://github.com/mr-unknown-here/DecoyGuard/actions/workflows/build-and-release.yml/badge.svg)](https://github.com/mr-unknown-here/DecoyGuard/actions/workflows/build-and-release.yml)

DecoyGuard is a lightweight, 100% local Windows security utility that combines **decoy (honeypot) file monitoring**, **browser credential-store monitoring**, **Defender exclusion & `hosts` tamper alerts**, **on-demand browser extension auditing**, **network/DNS visibility**, **full startup app management**, and a **one-click network kill-switch**.

It opens **no listening ports** and sends **no telemetry**. The only optional outbound HTTPS requests are: GitHub update checks (`api.github.com` / `github.com`), and optional **VirusTotal hash-only lookups** (`www.virustotal.com`, never uploads your files) if you enter a free API key or click **VirusTotal**.

## Zero-Lag / Low-Overhead Design

Unlike traditional antivirus suites that hook every file open in Windows Explorer, DecoyGuard is explicitly engineered to stay invisible to everyday PC performance:

- **No filesystem minifilter driver & no broad disk scanning:** NTFS auditing is attached **only** to your 4 decoy files and browser credential stores — never to your whole disk, Downloads, or Explorer browsing.
- **`BelowNormal` priority tiered background loop:**
  - **Every 10s:** Lightweight Win32 TCP/UDP socket table check using a cached PID map (never calls `Process.GetProcesses()`).
  - **Every 60s:** Defender status, exclusions, and a single `stat` on the `hosts` file (zero disk reads unless modified).
  - **Every 5 min:** Lightweight `StartupQuick()` registry baseline (no COM Task Scheduler walks or `WindowsApps` scanning).
- **100% on-demand heavy audits:** Browser extension scanning, full Scheduled Task enumeration, and SHA-256 hashing run **only** when you open those tabs or inspect an item.
- **Zero-traffic local DNS:** Domain names next to IP addresses are read strictly from Windows' local DNS cache (`DNS_QUERY_NO_WIRE_QUERY`) — no reverse-DNS lookups over the network.

## Honest Threat Model

It is important to be clear about what a user-mode security tool can and cannot do:

- **Detection & rapid response, NOT kernel-level pre-blocking:** DecoyGuard relies on Windows NTFS SACLs and Security Event Log `4663` (`EventLogWatcher`). Event `4663` fires *after* Windows grants the file handle. In **Stop intruders (rapid response)** mode, DecoyGuard freezes (`NtSuspendProcess`), kills the process tree, and applies inbound/outbound firewall blocks before anything slow (signature, hash) runs — however, a fast infostealer may read bytes before termination.
- **No external dependencies, not a replacement for AV:** Keep Microsoft Defender (or another reputable AV/EDR) enabled. DecoyGuard complements AV by watching high-value local targets and giving you direct visibility into persistence, sockets, signatures, and Defender scans.
- **Code signing:** Locally compiled builds are unsigned. Windows SmartScreen or third-party AV tools may warn on unsigned executables that monitor the Security Event Log or modify firewall rules. For public distribution, sign binaries with a trusted code-signing certificate (e.g., Microsoft Azure Trusted Signing).

## Key Features (v3.4)

- **Hardened decoy & browser monitoring**
  - Plants 4 hidden decoy files across **Documents, Desktop, Downloads, and Pictures** (via `SHGetKnownFolderPath`).
  - Watches **Chromium** (`Chrome`, `Edge`, `Brave`, `Opera`, `Opera GX`, `Vivaldi`: `Local State`, `Login Data`, `Login Data For Account`, `Web Data`, `Cookies`) and **Firefox** (`logins.json`, `key4.db`, `cookies.sqlite`) across interactive user profiles.
  - Verifies **Authenticode + cached CRL revocation + Windows catalog (`.cat`) signatures** and matches browser executable paths + publishers per browser family (preventing unsigned `%LocalAppData%` spoofing and cross-browser reads).
  - Recognizes validly signed **OneDrive / Dropbox / Google Drive** for *read-only* decoy sync so Stop mode does not kill your cloud backup (while still stopping writes/deletes).
  - **Self-healing drift detection** every 5 minutes checks `auditpol`, decoy existence, SACLs, and newly created browser profiles.
  - **Clean teardown** removes SACLs and restores `auditpol` when Decoy Guard is switched off.
  - **Asks about signed apps:** in Stop mode, unknown programs are stopped at once. Apps with a valid signature (a code search, a backup, a browser importing passwords) are paused while you choose **Close it**, **Allow this time** or **Always allow**. Without an answer within 2 minutes the app is closed, but not blocked or quarantined.
  - **Trust follows the program, not the path:** a trusted app must keep the same signer, or the same SHA-256 if it is unsigned. If its file changes, DecoyGuard asks again.
  - **End-to-end health check:** every 5 minutes DecoyGuard opens a watched file itself and confirms that Windows reports it. If not, it reconnects, or warns you.
- **Security & reliability hardening**
  - `C:\ProgramData\DecoyGuard` ACL restricted to `Administrators` and `SYSTEM` only (standard-user malware cannot read your decoy map or trusted list).
  - Single-instance `EventWaitHandle` protected with Admin/SYSTEM-only ACLs (`Global\DecoyGuard.Show.v3`).
  - Atomic settings persistence (`File.Replace`) and 5 MB log rotation (`log.old.txt`).
  - Restricts Windows-binary trust checks to `System32`, `SysWOW64`, and `WinSxS` — never `C:\Windows\Temp` or `C:\Windows\Tasks`.
  - Respects Windows Defender **Tamper Protection** instead of repeatedly spawning failing PowerShell commands.
  - Modern `MSFT_NetAdapter` internet kill-switch (includes Wi-Fi, Ethernet, USB tethering, and active VPN adapters) with `Win32_NetworkAdapter` fallback.
  - Safe `--test-read` self-test (no copying the executable to `ProgramData`).
  - Fixed uninstall self-delete race condition.
- **Authentic dark UI & management**
  - **Decoys & Rules** tab: manage decoy files (add/remove/repair), view watched browser stores, manage trusted apps, unblock firewall-blocked executables, and manage the **Quarantine Vault** (neutralized `.dgq` files with 1-click **Restore** or **Delete forever**; Stop mode safely auto-quarantines unsigned intruders outside `Windows`/`Program Files`).
  - **Security Audit** tab (on-demand): Scans **Chrome, Edge, Brave, Vivaldi, Opera, and Opera GX extensions** (recognizes Opera GX Mods & built-ins, supports **Mark as known**, flags sideloaded/unverified installs and risky permissions), inspects **Defender exclusions**, audits the **Windows `hosts` file**, and checks **Miners & Remote** (live crypto-miner, remote-access tool, reverse tunnel, RDP, and suspicious shell scanner with Stop / Block / Trust actions).
  - **Miner & hacker watch** (Home toggle, low CPU): Alerts on known miners, unsigned processes holding high CPU (40%+ for 3+ min), mining pool ports/domains, remote-control tools (AnyDesk, TeamViewer, RustDesk, VNC, ngrok, etc.), RDP turning on, and hidden attack/ransomware-prep shells. While you are away, it also reports any program (signed or not) that keeps the CPU above 20% or the GPU above 40% for about 10 minutes.
  - **Alerts off is not trust:** turning off an alert never lets a program open your decoys or browser password files. Those are two separate lists.
  - **CPU and GPU** tab: what is using the PC right now.
  - **Network** tab: TCP outbound (`Connected` & `Connecting`) with **local Windows DNS domain names**, TCP/UDP listening ports, and a bounded **Recent history** view of short-lived connections (max 200), plus search filter, sortable columns, details inspector, SHA-256 copy, VirusTotal hash lookup.
  - **Startup apps** tab: Discovers **Registry `Run`/`RunOnce`** (64-bit, 32-bit, and signed-in `HKU\<SID>`), **Startup folders** (with `.lnk` target resolution), **Microsoft Store / MSIX startup tasks** (`AppModel\SystemAppData`), **Winlogon `Userinit`/`Shell`**, and **both enabled & disabled Scheduled Tasks**. Reads Task Manager's **`StartupApproved`** state, shows live **Running** status, and lets you **Enable/Disable at startup**, **Stop running**, and **Start now** directly in-app. Also lists **services** (including DLLs hidden behind `svchost`), **hidden tasks** and **WMI event commands**, and alerts within 15 minutes when a new one appears. Apps started from here never get administrator rights.
  - **Signed updates only**: checks GitHub every 6 hours (or manually). It installs a release only if the SHA-256 matches **and** the file is signed with the offline release key in `source/UpdateKey.cs`. Until that key exists, it just opens the release page.
  - **Scan** tab: Defender `MpCmdRun.exe` quick/full/folder/update/offline scans with live output & cancellation, plus a **Check a file** button (with drag-and-drop) combining signature check, Defender scan, SHA-256, and **optional VirusTotal API key** live scoring (hash-only — never uploads private files).
  - **Activity** tab: searchable/filterable log with forensic details (PID, parent process, command line, user, access mask, signature, SHA-256) and built-in dark log viewer.
  - Dynamic color-coded tray shield icon and Per-Monitor v2 DPI awareness.

## Building & Testing

DecoyGuard compiles using Windows' built-in **.NET Framework 4.x `csc.exe`** (C# 5.0 syntax, zero NuGet dependencies).

- **Build only:** `Build DecoyGuard.bat --build-only`
- **Build and launch:** `Build DecoyGuard.bat`
- **Run unit & read-only API tests:** `Run Tests.bat`

## Releasing an update

1. Once only: run `Sign Release.ps1`, commit `source/UpdateKey.cs`, and save a backup of the key offline with `-Backup`. **Never put the private key on GitHub.**
2. Push a `v*` tag. GitHub builds it, runs every test, and creates the release.
3. Download `DecoyGuard.exe` from that release, check it, run `Sign Release.ps1 -File DecoyGuard.exe`, and add `DecoyGuard.exe.sig` to the release.

## Roadmap

- Split into a background `LocalSystem` **Windows Service** + non-elevated UI communicating over an ACL-protected Named Pipe.
- Add **ETW** (`Microsoft-Windows-Kernel-Network` / `Kernel-Process`) to catch short-lived C2 connections and process spawns.
- Optional **Canarytokens** integration for exfiltration detection.
- Code signing + WiX/MSI installer.
