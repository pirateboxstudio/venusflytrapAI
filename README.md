# Device Watch

A small, self-hosted incident journal accessible from Windows and Android browsers. Devices connected to the same server share incident notes; refresh to see changes. Suggested actions are fixed rules, not AI.

**This is not a security monitoring product.** It does not continuously watch devices, detect malware or remote access, isolate devices, collect forensic evidence automatically, or establish an intruder's identity. It does not access anyone else's device. Use Windows Security and Android's built-in protections, keep systems updated, and consult a qualified incident responder for suspected compromise. If concerned, disconnect the affected device from networks and change passwords from a trusted device.

## Run

Requires Python 3.9 or newer, with no external dependencies. On the server machine, generate a long random secret and set `WATCH_TOKEN` before starting `python server.py`. For example, in Windows PowerShell:

```powershell
$env:WATCH_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(32))"
python server.py
```

Open `http://127.0.0.1:8765` on that machine and enter the token from `$env:WATCH_TOKEN`. Keep the token private. Data is stored in `incidents.sqlite3` beside the server; protect and back up this file. The token grants full read and write access to all incidents. Restart with the same token to keep access; changing it invalidates the old token.

For Android or another PC to connect, deploy the server behind a properly configured HTTPS reverse proxy with access restricted to trusted users or a VPN. Use the HTTPS address in each browser and the same token. The server itself provides **no TLS**; do not expose its HTTP port to untrusted networks or send the token over plain HTTP. The default listener is loopback only. `WATCH_HOST`, `WATCH_PORT`, and `WATCH_DB` can change the bind address, port, and database path. This prototype has no user accounts, rate limiting, encryption at rest, automatic sync, or production hardening. Do not expose it publicly.

Run tests with `python -m unittest discover -s tests -v`.

## Windows installer

Extract the entire installer ZIP, install Python 3.9 or newer from python.org (including the Python launcher), and double-click `Install Device Watch.cmd`. It installs for the current Windows user in `%LOCALAPPDATA%\DeviceWatch` and does not require administrator access. Open `Start Device Watch.cmd` in that folder; keep the console window open and enter the token it displays into the browser. The installer preserves `token.txt` and `incidents.sqlite3` on reinstall. Protect the installation folder: anyone who can read the token or database has access to your incident notes. To uninstall, delete the installation folder; this also deletes the token and incident history, so back them up first if needed.

The launcher only listens on the local PC. It does not set up secure remote access or an Android APK. To use Android, arrange the HTTPS proxy or VPN deployment described above and open it in Android's browser.
