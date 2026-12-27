# DecoyGuard (v3.1)

DecoyGuard is a lightweight, 100% local Windows security utility that combines **decoy (honeypot) file monitoring**, **browser credential-store monitoring**, **Defender integration**, **network/port visibility**, **full startup app management**, and a **one-click network kill-switch**.

It opens **no listening ports** and sends **no telemetry**. The **only** outbound network request DecoyGuard makes is an optional HTTPS check to `api.github.com` / `github.com` when the **Check for updates on GitHub** switch is enabled (or when you click **Check updates** or **VirusTotal**).

## Honest Threat Model

It is important to be clear about what a user-mode security tool can and cannot do:

- **Detection & rapid response, NOT kernel-level pre-blocking:** DecoyGuard relies on Windows NTFS SACLs and Security Event Log `4663` (`EventLogWatcher`). Event `4663` fires *after* Windows grants the file handle. In **Stop intruders (rapid response)** mode, DecoyGuard freezes (`NtSuspendProcess`), kills the process tree, and applies inbound/outbound firewall blocks immediately upon receiving the event — however, a fast infostealer may read bytes before termination.
- **No external dependencies, not a replacement for AV:** Keep Microsoft Defender (or another reputable AV/EDR) enabled. DecoyGuard complements AV by watching high-value local targets and giving you direct visibility into persistence, sockets, signatures, and Defender scans.
- **Code signing:** Locally compiled builds are unsigned. Windows SmartScreen or third-party AV tools may warn on unsigned executables that monitor the Security Event Log or modify firewall rules. For public distribution, sign binaries with a trusted code-signing certificate (e.g., Microsoft Azure Trusted Signing).

## Key Features (v3.1)

- **Hardened decoy & browser monitoring**
  - Plants 4 hidden decoy files across **Documents, Desktop, Downloads, and Pictures** (via `SHGetKnownFolderPath`).
  - Watches **Chromium** (`Chrome`, `Edge`, `Brave`, `Opera`, `Opera GX`, `Vivaldi`: `Local State`, `Login Data`, `Login Data For Account`, `Web Data`, `Cookies`) and **Firefox** (`logins.json`, `key4.db`, `cookies.sqlite`) across interactive user profiles.
  - Verifies **Authenticode + cached CRL revocation + Windows catalog (`.cat`) signatures** and matches browser executable paths + publishers per browser family (preventing unsigned `%LocalAppData%` spoofing and cross-browser reads).
  - Recognizes validly signed **OneDrive / Dropbox / Google Drive** for *read-only* decoy sync so Stop mode does not kill your cloud backup (while still stopping writes/deletes).
  - **Self-healing drift detection** every 30s checks `auditpol`, decoy existence, SACLs, and newly created browser profiles.
  - **Clean teardown** removes SACLs and restores `auditpol` when Decoy Guard is switched off.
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
  - **Decoys & Rules** tab: manage decoy files (add/remove/repair), view watched browser stores, manage trusted apps, and unblock firewall-blocked executables.
  - **Network** tab: TCP outbound (`Connected` & `Connecting`) and TCP/UDP listening ports, search filter, sortable columns, details inspector, SHA-256 copy, VirusTotal hash lookup.
  - **Startup apps** tab: Discovers **Registry `Run`/`RunOnce`** (64-bit, 32-bit, and signed-in `HKU\<SID>`), **Startup folders** (with `.lnk` target resolution), **Microsoft Store / MSIX startup tasks** (`AppModel\SystemAppData`), **Winlogon `Userinit`/`Shell`**, and **both enabled & disabled Scheduled Tasks**. Reads Task Manager's **`StartupApproved`** state, shows live **Running** status, and lets you **Enable/Disable at startup**, **Stop running**, and **Start now** directly in-app.
  - **In-app GitHub Auto-Updater**: Checks `github.com/mr-unknown-here/DecoyGuard/releases/latest` over TLS 1.2 every 6 hours (or manually from the sidebar), restricts download URLs to `github.com` / `*.githubusercontent.com`, verifies the release's **SHA-256 checksum** and binary version, safely swaps the running executable, and restarts cleanly.
  - **Scan** tab: Defender `MpCmdRun.exe` quick/full/folder/update/offline scans with live output, cancellation, and accurate exit code reporting (`0` clean, `2` threat found).
  - **Activity** tab: searchable/filterable log with forensic details (PID, parent process, command line, user, access mask, signature, SHA-256) and built-in dark log viewer.
  - Dynamic color-coded tray shield icon and Per-Monitor v2 DPI awareness.

## Building & Testing

DecoyGuard compiles using Windows' built-in **.NET Framework 4.x `csc.exe`** (C# 5.0 syntax, zero NuGet dependencies).

- **Build only:** `Build DecoyGuard.bat --build-only`
- **Build and launch:** `Build DecoyGuard.bat`
- **Run unit & read-only API tests:** `Run Tests.bat`

## Roadmap

- Split into a background `LocalSystem` **Windows Service** + non-elevated UI communicating over an ACL-protected Named Pipe.
- Add **ETW** (`Microsoft-Windows-Kernel-Network` / `Kernel-Process`) to catch short-lived C2 connections and process spawns.
- Optional **Canarytokens** integration for exfiltration detection.
- Code signing + WiX/MSI installer + GitHub Actions CI.
