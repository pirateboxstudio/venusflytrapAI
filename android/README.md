# Device Watch Agent for Android

Native Android agent that sends security observations to the Device Watch server. It is a separate app from the Windows agent; both appear on the same dashboard and support only their own response actions.

## What it monitors

With normal Android permissions (no root):

- Installed apps, install source, first-install time and sensitive permissions
- Newly installed apps since the previous scan
- Known remote-control apps (AnyDesk, TeamViewer, RustDesk, VNC, Splashtop, LogMeIn, Parsec, RDP clients, ScreenConnect, Supremo, and similar)
- Enabled accessibility services, device administrators and notification listeners
- Foreground app and recent app launches via Usage Access
- Apps holding the overlay permission
- USB debugging (ADB), developer options, unknown-source installation setting
- Secure screen lock, security-patch age, VPN state
- Failed unlock attempts (requires device administrator)

It cannot read other apps' memory, files or notifications, cannot see other apps' remote IP addresses, and cannot stop other apps without root. Network isolation is an optional local VPN kill switch that blocks all other apps' traffic; Device Watch itself bypasses it. It does not identify an intruder and never accesses another device.

## Requirements

- Android 8.0 (API 26) or newer
- A Device Watch server that supports the Android platform and actions (this repository's server, v0.3.0 or newer)
- HTTPS for a remote server; plain HTTP is accepted only for localhost and private LAN addresses

## Install

Download `DeviceWatchAgent.apk` from the repository release, or build it below. Allow your browser/file manager to install unknown apps, install the APK, then:

1. Enter the server URL (`https://...`), the agent token, and a device name. Save.
2. Test the connection.
3. Grant Usage Access for app-launch monitoring and allow notifications.
4. Optional: enable device admin for remote lock and failed-unlock counts; grant VPN permission for network isolation.
5. Disable battery optimization for Device Watch Agent, then tap **Start monitoring**.

A persistent notification keeps the foreground service alive. The first 20 observations form the dashboard baseline.

## Build

The project has no external library dependencies. A standard Gradle project is included for Android Studio (`app/build.gradle.kts`, `settings.gradle.kts`).

The command-line build needs JDK 17, Android SDK platform 34, and build-tools 34.0.0:

```bash
export JAVA_HOME=/path/to/jdk-17
export ANDROID_SDK_ROOT=/path/to/android-sdk
./build-apk.sh
```

Output: `dist/DeviceWatchAgent.apk`. The script compiles resources with `aapt2`, compiles Java, dexes with `d8`, aligns with `zipalign`, generates a debug keystore under `keystore/`, and signs with `apksigner`. The keystore and build output are ignored by git.

This is a **debug-signed sideload build**, not a Play Store release. There is no auto-update. If you rebuild with a different key, uninstall the old app first; uninstalling deletes its settings and evidence.

## Privacy and security

- The token is encrypted with AES-GCM using a non-exportable Android Keystore key.
- No notification contents are uploaded.
- The app requests `QUERY_ALL_PACKAGES` and Usage Access. Both are powerful; install it only on a device you own or administer.
- HTTPS uses the platform trust store. Self-signed certificates are rejected.
- Cleartext HTTP is rejected except for localhost/private addresses, where the token otherwise could be intercepted on a shared LAN. Prefer HTTPS everywhere.
- The server token grants full read/write access to your dashboard. Use a separate `WATCH_AGENT_TOKEN` if the dashboard is exposed.
- Android can stop or restrict background services. Battery optimization must be disabled for reliable monitoring.

## Response actions

- `collect_forensics`: writes a JSON snapshot to app-specific external storage.
- `isolate_network` / `restore_network`: starts/stops the local VPN kill switch (5–120 minutes, 15 default). Auto-restores on expiry.
- `lock_device`: locks the phone when device admin is enabled.

Windows-only actions (block IP, stop process, quarantine) are rejected by the server for Android devices.
