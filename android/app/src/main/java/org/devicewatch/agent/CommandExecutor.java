package org.devicewatch.agent;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.net.VpnService;
import android.os.Build;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;

/** Executes the small, fixed set of actions the Android agent supports. */
final class CommandExecutor {
    static final String VERSION = "android-0.1.0";
    private final Context context;
    private final Config config;

    CommandExecutor(Context context, Config config) {
        this.context = context.getApplicationContext();
        this.config = config;
    }

    JSONObject execute(JSONObject command) {
        String action = command.optString("action", "");
        JSONObject params = command.optJSONObject("params");
        if (params == null) params = new JSONObject();
        String status = "completed";
        JSONObject result = new JSONObject();
        try {
            switch (action) {
                case "collect_forensics":
                    result = collectForensics();
                    break;
                case "isolate_network":
                    result = isolate(params.optInt("minutes", 15));
                    break;
                case "restore_network":
                    IsolationVpnService.stop(context);
                    result.put("isolation", false).put("status", "restore_requested");
                    break;
                case "lock_device":
                    result = lock();
                    break;
                default:
                    status = "failed";
                    result.put("error", "The Android agent does not support action: " + action);
            }
        } catch (Exception error) {
            status = "failed";
            try {
                result = new JSONObject().put("error", String.valueOf(error.getMessage()));
            } catch (Exception ignored) {
            }
        }
        JSONObject record = new JSONObject();
        try {
            record.put("command_id", command.optString("id"));
            record.put("device", config.device());
            record.put("action", action);
            record.put("status", status);
            record.put("result", result);
            record.put("finished", iso(System.currentTimeMillis()));
        } catch (Exception ignored) {
        }
        writeEvidence("command-" + action, record);
        return record;
    }

    private JSONObject isolate(int minutes) throws Exception {
        if (VpnService.prepare(context) != null) {
            throw new IllegalStateException("VPN permission has not been granted. Open Device Watch Agent and tap Grant VPN permission.");
        }
        int bounded = Math.max(5, Math.min(minutes, 120));
        IsolationVpnService.start(context, bounded);
        for (int attempt = 0; attempt < 10; attempt++) {
            if (IsolationVpnService.isRunning(context)) {
                return new JSONObject().put("isolation", true).put("minutes", bounded)
                        .put("note", "Other apps' network traffic is blocked; Device Watch keeps its own connection. Restores automatically.")
                        .put("status", "isolation_active");
            }
            try {
                Thread.sleep(200);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        throw new IllegalStateException("Isolation did not start. Check VPN permission and whether another VPN is active.");
    }

    private JSONObject lock() throws Exception {
        DevicePolicyManager manager = (DevicePolicyManager) context.getSystemService(Context.DEVICE_POLICY_SERVICE);
        ComponentName admin = new ComponentName(context, AdminReceiver.class);
        if (manager == null || !manager.isAdminActive(admin)) {
            throw new IllegalStateException("Device administrator is not enabled. Open Device Watch Agent and enable it first.");
        }
        manager.lockNow();
        return new JSONObject().put("locked", true);
    }

    private JSONObject collectForensics() throws Exception {
        Collector collector = new Collector(context, config);
        JSONObject observation = collector.collect();
        JSONObject document = new JSONObject();
        document.put("collected", iso(System.currentTimeMillis()));
        document.put("device", config.device());
        document.put("platform", "Android " + Build.VERSION.RELEASE);
        document.put("observation", observation);
        File file = writeEvidence("forensics", document);
        return new JSONObject().put("evidence", file == null ? "" : file.getAbsolutePath())
                .put("apps", observation.optJSONObject("android") == null ? 0
                        : observation.optJSONObject("android").optInt("app_count"))
                .put("note", "Evidence is stored in app-specific external storage.");
    }

    private File writeEvidence(String name, JSONObject document) {
        try {
            File base = context.getExternalFilesDir(null);
            if (base == null) base = context.getFilesDir();
            File folder = new File(base, "evidence");
            if (!folder.exists() && !folder.mkdirs()) return null;
            String stamp = new SimpleDateFormat("yyyyMMdd'T'HHmmss'Z'", Locale.US).format(new Date());
            File file = new File(folder, stamp + "-" + name + ".json");
            try (FileOutputStream output = new FileOutputStream(file)) {
                output.write(document.toString(2).getBytes(StandardCharsets.UTF_8));
            }
            return file;
        } catch (Exception error) {
            return null;
        }
    }

    private static String iso(long time) {
        SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return format.format(new Date(time));
    }
}
