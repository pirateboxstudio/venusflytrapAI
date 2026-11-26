# Device Watch

Self-hosted behavioural intrusion monitoring for **your own Windows PCs and Android devices**, with a shared alert and response dashboard. Native agents collect endpoint activity; the server learns a per-device baseline, scores anomalies, stores evidence, and queues containment actions.

![status](https://img.shields.io/badge/status-prototype-orange)

## What it detects

| Signal | Collected from | Example alert |
| --- | --- | --- |
| Remote-control software | Process list | AnyDesk, TeamViewer, RustDesk, ScreenConnect, VNC, Quick Assist |
| Process masquerading | Process name and path | `scvhost.exe` outside `System32` |
| Execution from risky folders | Process path and connections | Executable in `%TEMP%` with an outbound connection |
| New external destinations | TCP connections | First-ever connection to an IP on port 4444 |
| New autostarts | Registry `Run`/`RunOnce`, Startup folders | A new program configured to start at sign-in |
| Failed sign-in bursts | Windows Security log 4625 | Six failures for one account in ten minutes |
| Defender detections | Microsoft Defender history | Active `Trojan:Win32/...` detection |
| Android app installs | Package manager | New sideloaded app requesting overlay or SMS access |
| Android accessibility/admin changes | Android settings | A new accessibility service or device administrator enabled |
| Android security posture | Settings and Keyguard | USB debugging enabled, no secure lock screen, stale patch |
| Android remote-control use | Usage access | TeamViewer or AnyDesk in the foreground |
| Behavioural novelty | Learned baseline | Many never-before-seen programs at once |

The anomaly score is an **unsupervised statistical model per device**, not a malware classifier and not a large language model. It compares current process identities, destinations and autostarts with what that device normally does. Novel but legitimate software will be flagged and needs review.

## What it cannot do

- It cannot guarantee detection of every intruder, kernel-level malware, fileless attacks or a compromised administrator account.
- It is not an antivirus and does not scan files or memory. Keep Microsoft Defender enabled.
- It does not identify *who* an intruder is or where they are. It records the observable evidence (process, hash, address, port, sign-in events).
- It does not automatically cut a Windows PC off the network. Full network isolation is a manual decision because it can lock you out of your own PC. The Windows agent can block a specific remote IP, stop a process, and copy a file for evidence.
- On Android it cannot see other apps' memory, files or per-app remote destinations without root. Network isolation is a blunt kill switch for other apps, not identification of an intruder. Remote lock requires device-admin permission.
- It does **not** access, scan or counter-hack the intruder's device. Unauthorised access to another system is illegal in most jurisdictions and would destroy evidence.
- If malware runs with administrator or root rights it may stop or tamper with the agent. This is a user-mode monitoring tool, not a tamper-proof security product.

For a suspected serious compromise: disconnect the PC from the network, use another trusted device to change passwords and revoke sessions, preserve the evidence folder, and contact a qualified incident responder.

## Architecture

```
Windows agent (agent.py + collect.ps1)        Android agent (native APK)
        |  observations over authenticated HTTPS      |
        +----------------------+----------------------+
                               v
                 Device Watch server (Python, SQLite)
           baseline -> anomaly scoring -> alerts -> evidence
                               |
                     queued, platform-specific commands
                               v
 Windows: block IP / stop process / quarantine / collect evidence
 Android: isolate or restore network / lock device / collect evidence

Windows or Android browser -> shared dashboard
```

The server and dashboard are the same Python process. Windows and Android agents share the token, alert pipeline and baseline model, while each supports only the response actions its platform allows.

## Install on Windows

Download **DeviceWatch-Setup-0.3.1.exe** from the [latest release](https://github.com/pirateboxstudio/venusflytrapAI/releases/latest) and run it. The installer is per-user, needs no administrator rights, and bundles a private Python 3.11 runtime, so Python does **not** need to be installed separately. It installs to `%LOCALAPPDATA%\DeviceWatch`, adds Start-menu shortcuts, optionally adds a desktop shortcut, and preserves `token.txt`, `watch.sqlite3` and `evidence` on upgrade. The bundled Android APK is copied into the install folder for transfer to a phone.

1. Run the installer and leave **Start Device Watch dashboard** checked on the final page, or open **Device Watch** from the Start menu.
2. The console prints the dashboard token; enter it in the browser.
3. Open **Start monitoring agent** from the Start menu and keep the console window open. The first 20 observations build the baseline; the dashboard shows `Learning baseline` until then.
4. For sign-in failure monitoring and firewall actions, right-click the agent shortcut and choose **Run as administrator**.

To start the agent automatically at sign-in with elevated rights, right-click **Install agent autostart (admin)** in the Device Watch Start-menu folder and choose **Run as administrator**. The installer also offers an optional non-elevated startup shortcut, which monitors processes, connections, autostarts and Defender history but cannot read the Security log or change Windows Firewall.

The installer is not code-signed, so Windows SmartScreen may show “Unknown publisher”; choose **More info → Run anyway** only if you downloaded it from this repository. The portable **DeviceWatch-Windows.zip** remains available as an alternative; it requires Python 3.9+ with the Python launcher.

## Android agent

Download **DeviceWatchAgent.apk** from the [latest release](https://github.com/pirateboxstudio/venusflytrapAI/releases/latest). The APK is signed with a debug key for sideloading, not a Play Store release key. Build it yourself with the instructions in [`android/README.md`](android/README.md).

1. On the phone, allow your browser or file manager to install unknown apps, open the APK, and install it.
2. Put the server behind HTTPS (or reach it through WireGuard/Tailscale). Open **Device Watch Agent** and enter the server URL, the agent token, and a device name.
3. Tap **Save**, then **Test connection**.
4. Grant **Usage access** for app-launch monitoring and allow notifications. Optionally enable **device admin** (remote lock, failed-unlock counts) and **VPN permission** (isolation).
5. Tap **Start monitoring** and disable battery optimization for the app so Android does not suspend it. The app runs a foreground service with a persistent notification.

The Android agent reports app installs and sensitive permissions, remote-access apps, accessibility services, device administrators, notification listeners, foreground app usage, ADB/developer/unknown-source settings, screen-lock state, security-patch age, and failed unlocks. It uses Android Keystore encryption for the token and sends observations only to the configured server.

It cannot inspect another app's memory, files, notifications or per-app network destinations without root. It cannot stop another app. Its optional isolation mode starts a local VPN that Device Watch itself bypasses, blocking all other apps' traffic for 5–120 minutes (15 by default) or until **Restore network**. That is a kill switch, not identification of an intruder. Do not expose the server's raw HTTP port; Android permits HTTP only for localhost/private LAN addresses.

### Android dashboard

The dashboard is also an installable PWA: open the HTTPS address in Chrome and choose **Install app**. It caches only the interface shell. There are no push notifications, so alerts are visible when the dashboard is open; the agent continues reporting while the app is closed.

## Dashboard and response actions

- **Devices**: online/offline, platform, anomaly score, baseline progress, capabilities.
- **Alerts**: severity, first/last seen, repeat count, evidence fields, acknowledge, mark as expected.
- **Windows — Block address**: adds expiring inbound and outbound Windows Firewall rules for the remote IP (5–1440 minutes, default 60). Requires an elevated agent. The running agent removes the rule at expiry; if the agent is stopped, remove it manually with `Remove-NetFirewallRule -DisplayName "Device Watch Block <ip>"`.
- **Windows — Stop process**: re-checks the PID and process name before stopping it to avoid killing a recycled PID. PIDs 4 and below are refused.
- **Windows — Quarantine copy**: copies the file to `evidence\quarantine` with its SHA-256 in the name and marks the copy read-only. The original is not deleted.
- **Android — Isolate / restore network**: starts or stops the local-VPN kill switch. Isolation restores automatically when its timer expires.
- **Android — Lock device**: locks the phone if device-admin permission was granted.
- **Collect evidence**: writes the latest observation and platform details to the agent's evidence folder.

Windows evidence is under `%LOCALAPPDATA%\DeviceWatch\evidence`. Android evidence is under the app-specific external folder `Android/data/org.devicewatch.agent/files/evidence`. Protect it; it can contain usernames, package names, paths and addresses. Response history is in the dashboard and in the `commands` table.

## Configuration

Server environment variables:

- `WATCH_TOKEN` (required, at least 32 characters): dashboard token.
- `WATCH_AGENT_TOKEN` (optional): separate agent token; defaults to `WATCH_TOKEN`.
- `WATCH_HOST` (default `127.0.0.1`), `WATCH_PORT` (default `8765`), `WATCH_DB` (default `watch.sqlite3`).

Windows agent options: `--server`, `--token-file`, `--token`, `--device`, `--interval` (default 15 seconds, minimum 5), `--fixture FILE` for replay testing, `--evidence-dir`.

Android agent settings are in the app: server URL, agent token, device name, reboot autostart. The poll interval is 60 seconds.

## Security notes

- The dashboard token grants full read/write access, including queuing commands. Keep it private and use a separate `WATCH_AGENT_TOKEN` when exposing the dashboard.
- The server database and Windows token file are **not encrypted at rest**. Use full-disk encryption and restrict the install folder to your Windows account. The Android token is encrypted with a non-exportable Android Keystore key.
- Android's `QUERY_ALL_PACKAGES` and Usage Access expose the app list and launch history to this agent. Install it only on a phone you own or administer. The agent does not send notification contents.
- The Android APK is **debug-signed** for sideloading. It has no Play Store review, auto-update channel or push notifications. Rebuilding with a different key requires uninstalling the old app (which deletes its settings and evidence).
- Android permits cleartext HTTP only for localhost and private LAN addresses, enforced by the app. Use HTTPS for any remote server.
- There are no user accounts, audit log, rate limiting or multi-user roles. This is a single-operator prototype; do not expose it publicly.
- The dashboard is served with a restrictive Content Security Policy and all dynamic text is rendered with `textContent` to avoid script injection from process names.
- Alerts are deduplicated per device and signature for one hour, then a new alert is opened if the behaviour persists.

## Development

Requires Python 3.9+. No third-party packages.

```bash
python -m unittest discover -s tests -v
```

The test suite covers 30 backend tests: detection rules, Android install/accessibility/setting detections, baseline warm-up, alert deduplication, allowlisting, authentication, platform-specific command validation and dispatch, agent execution, evidence hashing, offline queuing, and installer reinstall preservation. The Windows PowerShell collectors and firewall actions and the Android UI/VPN service cannot be executed in this Linux test environment. The APK build, manifest, signatures and DEX contents are verified, but the app has not been run on a physical phone or emulator here.

### Android build

See [`android/README.md`](android/README.md). The included `android/build-apk.sh` builds and signs the APK with the Android SDK and JDK, without Gradle. A standard Gradle project is also included for Android Studio.

### Windows installer build

The EXE installer is built with NSIS from `installer/windows/DeviceWatch.nsi`:

```bash
./installer/windows/build-installer.sh
```

It downloads the Python 3.11 embeddable runtime if needed, stages the server, agents, web UI, launchers and APK, converts batch files to CRLF, and writes `dist/DeviceWatch-Setup-<version>.exe`. Requirements: `makensis` (NSIS 3), `curl`, `unzip`, and `zip`. The generated installer is unsigned.

## Legal and ethical use

Use this only on devices you own or are explicitly authorised to monitor. Do not use it to access, surveil or retaliate against another person's device. If you believe you are under attack, preserve logs and contact law enforcement or a qualified incident responder rather than attempting counter-access.
