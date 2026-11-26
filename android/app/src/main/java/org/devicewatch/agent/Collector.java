package org.devicewatch.agent;

import android.app.AppOpsManager;
import android.app.KeyguardManager;
import android.app.admin.DevicePolicyManager;
import android.app.usage.UsageEvents;
import android.app.usage.UsageStatsManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.Process;
import android.provider.Settings;

import org.json.JSONArray;
import org.json.JSONObject;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;

/** Collects the security-relevant signals Android exposes to a non-root app. */
final class Collector {
    private static final Set<String> REMOTE_KEYWORDS = new HashSet<>(Arrays.asList(
            "anydesk", "teamviewer", "rustdesk", "vnc", "splashtop", "logmein", "parsec",
            "radmin", "supremo", "screenconnect", "ammyy", "remotepc", "quickassist",
            "remotedesktop", "rdclient", "gotomypc"));

    private static final Set<String> SENSITIVE_PERMISSIONS = new HashSet<>(Arrays.asList(
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS", "android.permission.READ_CONTACTS",
            "android.permission.RECORD_AUDIO", "android.permission.CAMERA",
            "android.permission.CALL_PHONE", "android.permission.READ_CALL_LOG",
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "android.permission.MANAGE_EXTERNAL_STORAGE",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.BIND_DEVICE_ADMIN",
            "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"));

    private final Context context;
    private final Config config;
    private final PackageManager packages;

    Collector(Context context, Config config) {
        this.context = context.getApplicationContext();
        this.config = config;
        this.packages = this.context.getPackageManager();
    }

    JSONObject collect() throws Exception {
        JSONObject observation = new JSONObject();
        JSONObject android = new JSONObject();
        JSONArray processes = new JSONArray();
        JSONArray autoruns = new JSONArray();
        JSONArray apps = new JSONArray();
        List<String> remoteApps = new ArrayList<>();

        scanPackages(processes, apps, autoruns, remoteApps, android);

        android.put("apps", apps);
        android.put("remote_access_apps", new JSONArray(remoteApps));
        android.put("accessibility", accessibilityServices());
        android.put("device_admins", deviceAdmins());
        android.put("notification_listeners", notificationListeners());
        android.put("usage", usageSummary());
        android.put("security", securitySummary());
        android.put("capabilities", capabilities());
        android.put("isolation_active", isolationActive());
        android.put("isolation_until", config.isolationUntil() > System.currentTimeMillis()
                ? config.isolationUntil() : 0L);

        observation.put("hostname", config.device());
        observation.put("os", "Android " + Build.VERSION.RELEASE + " (SDK " + Build.VERSION.SDK_INT + ")");
        observation.put("platform", "android");
        observation.put("processes", processes);
        observation.put("connections", new JSONArray());
        observation.put("autoruns", autoruns);
        observation.put("logon_failures", unlockFailures());
        observation.put("defender_threats", new JSONArray());
        observation.put("android", android);
        return observation;
    }

    private void scanPackages(JSONArray processes, JSONArray apps, JSONArray autoruns,
                              List<String> remoteApps, JSONObject android) {
        List<PackageInfo> installed;
        try {
            installed = packages.getInstalledPackages(PackageManager.GET_PERMISSIONS);
        } catch (Exception error) {
            installed = Collections.emptyList();
        }
        long now = System.currentTimeMillis();
        JSONObject known = new JSONObject();
        try {
            String previous = config.knownApps();
            if (!previous.isEmpty()) known = new JSONObject(previous);
        } catch (Exception ignored) {
        }
        boolean firstScan = known.length() == 0;
        JSONArray newInstalls = new JSONArray();
        Map<String, Long> current = new LinkedHashMap<>();

        List<PackageInfo> sorted = new ArrayList<>(installed);
        sorted.sort((left, right) -> Long.compare(right.firstInstallTime, left.firstInstallTime));
        for (PackageInfo info : sorted) {
            ApplicationInfo app = info.applicationInfo;
            if (app == null) continue;
            String pkg = info.packageName;
            if (pkg == null || pkg.equals(context.getPackageName())) continue;
            boolean system = (app.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
            current.put(pkg, info.firstInstallTime);
            String label;
            try {
                label = String.valueOf(packages.getApplicationLabel(app));
            } catch (Exception error) {
                label = pkg;
            }
            String lower = pkg.toLowerCase(Locale.US) + " " + label.toLowerCase(Locale.US);
            boolean remote = isRemoteTool(lower);
            if (remote) remoteApps.add(pkg);

            List<String> sensitive = new ArrayList<>();
            if (info.requestedPermissions != null) {
                for (String permission : info.requestedPermissions) {
                    if (SENSITIVE_PERMISSIONS.contains(permission)) {
                        sensitive.add(permission.substring(permission.lastIndexOf('.') + 1));
                    }
                }
            }
            if (canDrawOverlays(pkg, app.uid) && !sensitive.contains("SYSTEM_ALERT_WINDOW")) {
                sensitive.add("SYSTEM_ALERT_WINDOW");
            }
            JSONObject appJson = new JSONObject();
            try {
                appJson.put("package", pkg);
                appJson.put("label", label);
                appJson.put("version", info.versionName == null ? "" : info.versionName);
                appJson.put("first_install", info.firstInstallTime);
                appJson.put("installer", installerOf(pkg));
                appJson.put("system", system);
                appJson.put("remote_access", remote);
                appJson.put("debuggable", (app.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0);
                appJson.put("sensitive_permissions", new JSONArray(sensitive));
                appJson.put("target_sdk", app.targetSdkVersion);
                apps.put(appJson);
                if (apps.length() >= 500) break;
            } catch (Exception ignored) {
            }

            if (!system || remote) {
                try {
                    JSONObject process = new JSONObject();
                    process.put("pid", JSONObject.NULL);
                    process.put("name", pkg);
                    process.put("path", app.sourceDir == null ? "" : app.sourceDir);
                    process.put("command_line", label + (remote ? " [remote access]" : ""));
                    process.put("sha256", JSONObject.NULL);
                    processes.put(process);
                } catch (Exception ignored) {
                }
            }

            if (!firstScan && !known.has(pkg)) {
                try {
                    JSONObject item = new JSONObject();
                    item.put("package", pkg);
                    item.put("label", label);
                    item.put("installer", installerOf(pkg));
                    item.put("first_install", info.firstInstallTime);
                    item.put("remote_access", remote);
                    item.put("sensitive_permissions", new JSONArray(sensitive));
                    item.put("age_hours", Math.max(0, (now - info.firstInstallTime) / 3_600_000L));
                    newInstalls.put(item);
                } catch (Exception ignored) {
                }
            }
        }
        try {
            android.put("new_installs", newInstalls);
            android.put("app_count", current.size());
            android.put("first_scan", firstScan);
            android.put("known_apps_count", known.length());
            config.setKnownApps(new JSONObject(new LinkedHashMap<>(current)).toString());
        } catch (Exception ignored) {
        }

    }


    private JSONObject autorun(String location, String name, String command) {
        JSONObject entry = new JSONObject();
        try {
            entry.put("location", location);
            entry.put("name", name);
            entry.put("command", command);
        } catch (Exception ignored) {
        }
        return entry;
    }

    private static boolean isRemoteTool(String value) {
        for (String keyword : REMOTE_KEYWORDS) {
            if (value.contains(keyword)) return true;
        }
        return false;
    }

    private String installerOf(String pkg) {
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                String installer = packages.getInstallSourceInfo(pkg).getInstallingPackageName();
                return installer == null ? "sideloaded" : installer;
            }
            String installer = packages.getInstallerPackageName(pkg);
            return installer == null ? "sideloaded" : installer;
        } catch (Exception error) {
            return "unknown";
        }
    }

    private boolean canDrawOverlays(String pkg, int uid) {
        try {
            AppOpsManager ops = (AppOpsManager) context.getSystemService(Context.APP_OPS_SERVICE);
            if (ops == null) return false;
            int mode;
            if (Build.VERSION.SDK_INT >= 29) {
                mode = ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, uid, pkg);
            } else {
                mode = ops.checkOpNoThrow(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, uid, pkg);
            }
            return mode == AppOpsManager.MODE_ALLOWED;
        } catch (Exception error) {
            return false;
        }
    }

    private List<String> accessibilityServices() {
        List<String> result = new ArrayList<>();
        String enabled = Settings.Secure.getString(context.getContentResolver(),
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
        if (enabled == null) return result;
        for (String component : enabled.split(":")) {
            int slash = component.indexOf('/');
            if (slash > 0) result.add(component.substring(0, slash));
        }
        return result;
    }

    private List<String> notificationListeners() {
        List<String> result = new ArrayList<>();
        String enabled = Settings.Secure.getString(context.getContentResolver(),
                "enabled_notification_listeners");
        if (enabled == null) return result;
        for (String component : enabled.split(":")) {
            int slash = component.indexOf('/');
            if (slash > 0) result.add(component.substring(0, slash));
        }
        return result;
    }

    private List<String> deviceAdmins() {
        List<String> result = new ArrayList<>();
        try {
            DevicePolicyManager manager = (DevicePolicyManager) context.getSystemService(Context.DEVICE_POLICY_SERVICE);
            List<ComponentName> admins = manager == null ? null : manager.getActiveAdmins();
            if (admins != null) {
                for (ComponentName admin : admins) result.add(admin.getPackageName());
            }
        } catch (Exception ignored) {
        }
        return result;
    }

    private JSONObject usageSummary() {
        JSONObject usage = new JSONObject();
        try {
            boolean available = usageAccess();
            usage.put("available", available);
            if (!available) return usage;
            UsageStatsManager manager = (UsageStatsManager) context.getSystemService(Context.USAGE_STATS_SERVICE);
            if (manager == null) return usage;
            long now = System.currentTimeMillis();
            UsageEvents events = manager.queryEvents(now - 15 * 60_000L, now);
            Map<String, Integer> launches = new LinkedHashMap<>();
            List<String> recent = new ArrayList<>();
            String foreground = "";
            if (events != null) {
                UsageEvents.Event event = new UsageEvents.Event();
                while (events.hasNextEvent()) {
                    events.getNextEvent(event);
                    String pkg = event.getPackageName();
                    if (pkg == null) continue;
                    if (event.getEventType() == UsageEvents.Event.MOVE_TO_FOREGROUND) {
                        launches.merge(pkg, 1, Integer::sum);
                        if (!recent.contains(pkg) && recent.size() < 10) recent.add(pkg);
                        foreground = pkg;
                    }
                }
            }
            JSONObject counts = new JSONObject();
            for (Map.Entry<String, Integer> entry : launches.entrySet()) counts.put(entry.getKey(), entry.getValue());
            usage.put("foreground", foreground);
            usage.put("foreground_label", foreground.isEmpty() ? "" : labelOf(foreground));
            usage.put("foreground_remote", !foreground.isEmpty()
                    && isRemoteTool(foreground.toLowerCase(Locale.US) + " " + labelOf(foreground).toLowerCase(Locale.US)));
            usage.put("recent", new JSONArray(recent));
            usage.put("launches", counts);
        } catch (Exception ignored) {
        }
        return usage;
    }

    private JSONObject securitySummary() {
        JSONObject security = new JSONObject();
        try {
            security.put("adb_enabled", globalInt(Settings.Global.ADB_ENABLED, 0) == 1);
            security.put("developer_options", globalInt(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1);
            security.put("unknown_sources", secureInt("install_non_market_apps", 0) == 1);
            boolean screenLock = false;
            try {
                KeyguardManager keyguard = (KeyguardManager) context.getSystemService(Context.KEYGUARD_SERVICE);
                screenLock = keyguard != null && keyguard.isDeviceSecure();
            } catch (Exception ignored) {
            }
            security.put("screen_lock", screenLock);
            security.put("patch_level", Build.VERSION.SECURITY_PATCH);
            security.put("patch_age_days", patchAgeDays());
            security.put("vpn_active", vpnActive());
            security.put("isolation_active", isolationActive());
            security.put("usage_access", usageAccess());
            security.put("device_admin", isDeviceAdmin());
            security.put("notification_access", notificationListeners().contains(context.getPackageName()));
        } catch (Exception ignored) {
        }
        return security;
    }

    private int globalInt(String key, int fallback) {
        try {
            return Settings.Global.getInt(context.getContentResolver(), key, fallback);
        } catch (Exception error) {
            return fallback;
        }
    }

    private int secureInt(String key, int fallback) {
        try {
            return Settings.Secure.getInt(context.getContentResolver(), key, fallback);
        } catch (Exception error) {
            return fallback;
        }
    }


    private JSONArray capabilities() {
        JSONArray result = new JSONArray();
        result.put("collect_forensics");
        try {
            if (VpnService.prepare(context) == null) {
                result.put("isolate_network");
                result.put("restore_network");
            }
        } catch (Exception ignored) {
        }
        if (isDeviceAdmin()) result.put("lock_device");
        return result;
    }

    private boolean usageAccess() {
        try {
            AppOpsManager ops = (AppOpsManager) context.getSystemService(Context.APP_OPS_SERVICE);
            if (ops == null) return false;
            int mode = Build.VERSION.SDK_INT >= 29
                    ? ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.getPackageName())
                    : ops.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.getPackageName());
            return mode == AppOpsManager.MODE_ALLOWED;
        } catch (Exception error) {
            return false;
        }
    }

    private boolean isDeviceAdmin() {
        try {
            DevicePolicyManager manager = (DevicePolicyManager) context.getSystemService(Context.DEVICE_POLICY_SERVICE);
            return manager != null && manager.isAdminActive(new ComponentName(context, AdminReceiver.class));
        } catch (Exception error) {
            return false;
        }
    }

    private boolean vpnActive() {
        try {
            ConnectivityManager manager = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
            Network network = manager == null ? null : manager.getActiveNetwork();
            NetworkCapabilities capabilities = network == null ? null : manager.getNetworkCapabilities(network);
            return capabilities != null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
        } catch (Exception error) {
            return false;
        }
    }

    private boolean isolationActive() {
        return IsolationVpnService.isRunning(context);
    }

    private JSONArray unlockFailures() {
        JSONArray output = new JSONArray();
        JSONArray retained = new JSONArray();
        try {
            JSONArray stored = new JSONArray(config.unlockFailures());
            long now = System.currentTimeMillis();
            for (int index = 0; index < stored.length(); index++) {
                long time = stored.optLong(index, 0);
                if (time <= 0 || time < now - 24 * 3_600_000L) continue;
                retained.put(time);
                if (time >= now - 30 * 60_000L) {
                    JSONObject event = new JSONObject();
                    event.put("time", iso(time));
                    event.put("user", "device");
                    event.put("source_ip", "");
                    output.put(event);
                }
            }
            config.setUnlockFailures(retained.toString());
        } catch (Exception ignored) {
        }
        return output;
    }

    private int patchAgeDays() {
        try {
            String patch = Build.VERSION.SECURITY_PATCH;
            if (patch == null || patch.isEmpty()) return -1;
            SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd", Locale.US);
            format.setTimeZone(TimeZone.getTimeZone("UTC"));
            Date date = format.parse(patch);
            if (date == null) return -1;
            return (int) ((System.currentTimeMillis() - date.getTime()) / 86_400_000L);
        } catch (Exception error) {
            return -1;
        }
    }

    private String labelOf(String pkg) {
        try {
            return String.valueOf(packages.getApplicationLabel(packages.getApplicationInfo(pkg, 0)));
        } catch (Exception error) {
            return pkg;
        }
    }

    private static String iso(long time) {
        SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return format.format(new Date(time));
    }
}

