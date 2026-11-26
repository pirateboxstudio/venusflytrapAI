# Device Watch

Self-hosted behavioural intrusion monitoring for **your own Windows PC**, with an alert and response dashboard that also works in an Android browser. A Windows agent collects endpoint activity; the server learns a per-device baseline, scores anomalies, stores evidence, and queues containment actions.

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
| Behavioural novelty | Learned baseline | Many never-before-seen programs at once |

The anomaly score is an **unsupervised statistical model per device**, not a malware classifier and not a large language model. It compares current process identities, destinations and autostarts with what that device normally does. Novel but legitimate software will be flagged and needs review.

## What it cannot do

- It cannot guarantee detection of every intruder, kernel-level malware, fileless attacks or a compromised administrator account.
- It is not an antivirus and does not scan files or memory. Keep Microsoft Defender enabled.
- It does not identify *who* an intruder is or where they are. It records the observable evidence (process, hash, address, port, sign-in events).
- It does not automatically cut the whole device off the network. Full network isolation is a manual decision because it can lock you out of your own PC. The agent can block a specific remote IP, stop a process, and copy a file for evidence.
- It does **not** access, scan or counter-hack the intruder's device. Unauthorised access to another system is illegal in most jurisdictions and would destroy evidence.
- If malware runs with administrator rights it may stop or tamper with the agent. This is a user-mode monitoring tool, not a tamper-proof security product.

For a suspected serious compromise: disconnect the PC from the network, use another trusted device to change passwords and revoke sessions, preserve the evidence folder, and contact a qualified incident responder.

## Architecture

```
Windows agent (collect.ps1 + agent.py)
        |  observations over authenticated HTTPS
        v
Device Watch server (Python, SQLite)
  baseline -> anomaly scoring -> alerts -> evidence
        |  queued commands
        v
Agent executes: block IP / stop process / quarantine copy / collect evidence

Windows or Android browser -> dashboard (same server)
```

The server and dashboard are the same Python process. There is no Android APK; Android connects through its browser, and the dashboard can be added to the home screen.

## Install on Windows

1. Download `DeviceWatch-Windows.zip` from the [latest release](https://github.com/pirateboxstudio/venusflytrapAI/releases/latest) and extract it.
2. Install Python 3.9 or newer from python.org, including the **Python launcher** and **Add python.exe to PATH**.
3. Double-click **Install Device Watch.cmd**. It installs to `%LOCALAPPDATA%\DeviceWatch` without administrator rights and preserves `token.txt` and `watch.sqlite3` on reinstall.
4. Start **Start Device Watch.cmd**. It opens the dashboard and prints the token. Enter that token in the browser.
5. Start **Start Device Watch Agent.cmd**. Keep both console windows open. The first 20 observations build the baseline; the dashboard shows `Learning baseline` until then.

For sign-in failure monitoring the agent must run elevated; right-click **Start Device Watch Agent.cmd** and choose **Run as administrator**. Without elevation it still monitors processes, connections, autostarts and Defender history, and reports that the Security log is unavailable.

To start the agent automatically at sign-in, right-click **Install Agent Autostart.cmd** and choose **Run as administrator**. Remove it with **Remove Agent Autostart.cmd**.

## Android and remote access

The server speaks plain HTTP and binds to `127.0.0.1` by default. To use Android, put the server behind a properly configured HTTPS reverse proxy with authentication, or reach it through a VPN such as WireGuard or Tailscale. Open the HTTPS address in Chrome and enter the token. Do **not** expose the raw HTTP port to the internet; the token would travel in clear text.

No native Android app is included. The dashboard is an installable PWA: open the HTTPS address in Chrome, use the menu, and choose **Install app** (or **Add to Home screen**). It loads from the server and caches only the interface shell; alerts require the dashboard to be open, and there are no push notifications. Keep the Windows agent and server running for continuous monitoring.

## Dashboard and response actions

- **Devices**: online/offline, last check-in, anomaly score, baseline progress.
- **Alerts**: severity, first/last seen, repeat count, evidence fields, acknowledge, mark as expected.
- **Block address**: adds expiring inbound and outbound Windows Firewall rules for the remote IP (5–1440 minutes, default 60). Requires an elevated agent. The running agent removes the rule at expiry; if the agent is stopped, remove it manually with `Remove-NetFirewallRule -DisplayName "Device Watch Block <ip>"`.
- **Stop process**: re-checks the PID and process name before stopping it to avoid killing a recycled PID. PIDs 4 and below are refused.
- **Quarantine copy**: copies the file to `evidence\quarantine` with its SHA-256 in the name and marks the copy read-only. The original is not deleted.
- **Collect evidence**: writes the latest observation and platform details to the evidence folder.

Evidence is stored under `%LOCALAPPDATA%\DeviceWatch\evidence`. Protect it; it can contain usernames, paths and remote addresses. Response history is in the dashboard and in the `commands` table.

## Configuration

Server environment variables:

- `WATCH_TOKEN` (required, at least 32 characters): dashboard token.
- `WATCH_AGENT_TOKEN` (optional): separate agent token; defaults to `WATCH_TOKEN`.
- `WATCH_HOST` (default `127.0.0.1`), `WATCH_PORT` (default `8765`), `WATCH_DB` (default `watch.sqlite3`).

Agent options: `--server`, `--token-file`, `--token`, `--device`, `--interval` (default 15 seconds, minimum 5), `--fixture FILE` for replay testing, `--evidence-dir`.

## Security notes

- The dashboard token grants full read/write access, including queuing commands. Keep it private and use a separate `WATCH_AGENT_TOKEN` when exposing the dashboard.
- The database and tokens are **not encrypted at rest**. Use full-disk encryption and restrict the install folder to your Windows account.
- There are no user accounts, audit log, rate limiting or multi-user roles. This is a single-operator prototype; do not expose it publicly.
- The dashboard is served with a restrictive Content Security Policy and all dynamic text is rendered with `textContent` to avoid script injection from process names.
- Alerts are deduplicated per device and signature for one hour, then a new alert is opened if the behaviour persists.

## Development

Requires Python 3.9+. No third-party packages.

```bash
python -m unittest discover -s tests -v
```

The test suite covers detection rules, baseline warm-up, alert deduplication, allowlisting, authentication, command validation and dispatch, agent execution, evidence hashing, offline queuing, and installer reinstall preservation. The Windows PowerShell collectors and firewall actions cannot be executed in the Linux test environment; they are reviewed but not covered by automated tests.

## Legal and ethical use

Use this only on devices you own or are explicitly authorised to monitor. Do not use it to access, surveil or retaliate against another person's device. If you believe you are under attack, preserve logs and contact law enforcement or a qualified incident responder rather than attempting counter-access.
