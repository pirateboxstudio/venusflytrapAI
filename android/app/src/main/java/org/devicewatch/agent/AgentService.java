package org.devicewatch.agent;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.graphics.drawable.Icon;
import android.os.Build;
import android.os.IBinder;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/** Foreground service that collects observations and syncs them with the server. */
public class AgentService extends Service {
    static final String ACTION_START = "org.devicewatch.agent.START";
    static final String ACTION_STOP = "org.devicewatch.agent.STOP";
    private static final String CHANNEL = "monitoring";
    private static final int NOTIFICATION_ID = 4101;
    private static final String RUNNING = "agent_running";

    private ScheduledExecutorService scheduler;
    private volatile boolean stopping;

    static void start(Context context) {
        Intent intent = new Intent(context, AgentService.class).setAction(ACTION_START);
        if (Build.VERSION.SDK_INT >= 26) {
            context.startForegroundService(intent);
        } else {
            context.startService(intent);
        }
    }

    static void stop(Context context) {
        context.getSharedPreferences("devicewatch", Context.MODE_PRIVATE)
                .edit().putBoolean(RUNNING, false).apply();
        context.stopService(new Intent(context, AgentService.class));
    }

    static boolean isRunning(Context context) {
        return context.getSharedPreferences("devicewatch", MODE_PRIVATE)
                .getBoolean(RUNNING, false);
    }

    @Override
    public void onCreate() {
        super.onCreate();
        createChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopMonitoring();
            return START_NOT_STICKY;
        }
        startForegroundCompat();
        getSharedPreferences("devicewatch", MODE_PRIVATE).edit().putBoolean(RUNNING, true).apply();
        Config config = new Config(this);
        if (scheduler == null || scheduler.isShutdown()) {
            scheduler = Executors.newSingleThreadScheduledExecutor();
            scheduler.scheduleWithFixedDelay(this::cycleSafely, 0,
                    config.intervalSeconds(), TimeUnit.SECONDS);
        }
        return START_STICKY;
    }

    private void cycleSafely() {
        if (stopping) return;
        try {
            cycle();
        } catch (Throwable error) {
            updateNotification("Sync error", shorten(String.valueOf(error.getMessage())));
        }
    }

    private void cycle() {
        Config config = new Config(this);
        if (!config.configured()) {
            updateNotification("Setup required", "Open Device Watch Agent and enter the server address and token.");
            return;
        }
        if (config.isolationUntil() > 0 && config.isolationUntil() <= System.currentTimeMillis()
                && IsolationVpnService.isRunning(this)) {
            IsolationVpnService.stop(this);
        }
        JSONObject payload = null;
        try {
            JSONObject observation = new Collector(this, config).collect();
            payload = new JSONObject()
                    .put("device", config.device())
                    .put("agent_version", CommandExecutor.VERSION)
                    .put("observation", observation);
            JSONObject response = ApiClient.post(config, "/api/agent/observations", payload);
            flushQueue(config);
            flushResults(config);
            handleResponse(config, response);
        } catch (Exception error) {
            if (payload != null) enqueueObservation(config, payload);
            updateNotification("Server unreachable", shorten(error.getMessage()));
        }
    }

    private void handleResponse(Config config, JSONObject response) {
        JSONArray alerts = response.optJSONArray("alerts");
        JSONArray commands = response.optJSONArray("commands");
        int anomaly = response.optInt("anomaly", 0);
        int alertCount = alerts == null ? 0 : alerts.length();
        if (commands != null) {
            CommandExecutor executor = new CommandExecutor(this, config);
            for (int index = 0; index < commands.length(); index++) {
                JSONObject command = commands.optJSONObject(index);
                if (command == null) continue;
                JSONObject result = executor.execute(command);
                try {
                    ApiClient.post(config, "/api/agent/results", result);
                } catch (Exception error) {
                    enqueueResult(config, result);
                }
            }
        }
        String text = alertCount == 0
                ? "No new alerts · anomaly " + anomaly + "/100"
                : alertCount + " new alert(s) · anomaly " + anomaly + "/100";
        updateNotification("Monitoring " + config.device(), text);
    }

    private void enqueueObservation(Config config, JSONObject payload) {
        try {
            JSONArray queue = new JSONArray(config.queue());
            queue.put(payload);
            config.setQueue(trim(queue, 20).toString());
        } catch (Exception ignored) {
        }
    }

    private void flushQueue(Config config) {
        try {
            JSONArray queue = new JSONArray(config.queue());
            JSONArray remaining = new JSONArray();
            for (int index = 0; index < queue.length(); index++) {
                JSONObject payload = queue.optJSONObject(index);
                if (payload == null) continue;
                try {
                    ApiClient.post(config, "/api/agent/observations", payload);
                } catch (Exception error) {
                    remaining.put(payload);
                }
            }
            config.setQueue(remaining.toString());
        } catch (Exception ignored) {
        }
    }

    private void enqueueResult(Config config, JSONObject result) {
        try {
            JSONArray queue = new JSONArray(config.prefs().getString("result_queue", "[]"));
            queue.put(result);
            config.prefs().edit().putString("result_queue", trim(queue, 20).toString()).apply();
        } catch (Exception ignored) {
        }
    }

    private void flushResults(Config config) {
        try {
            JSONArray queue = new JSONArray(config.prefs().getString("result_queue", "[]"));
            JSONArray remaining = new JSONArray();
            for (int index = 0; index < queue.length(); index++) {
                JSONObject result = queue.optJSONObject(index);
                if (result == null) continue;
                try {
                    ApiClient.post(config, "/api/agent/results", result);
                } catch (Exception error) {
                    remaining.put(result);
                }
            }
            config.prefs().edit().putString("result_queue", remaining.toString()).apply();
        } catch (Exception ignored) {
        }
    }

    private static JSONArray trim(JSONArray array, int limit) {
        JSONArray output = new JSONArray();
        int start = Math.max(0, array.length() - limit);
        for (int index = start; index < array.length(); index++) output.put(array.opt(index));
        return output;
    }

    private static String shorten(String value) {
        if (value == null) return "Unknown error";
        return value.length() > 120 ? value.substring(0, 120) : value;
    }

    private void createChannel() {
        NotificationManager manager = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (Build.VERSION.SDK_INT >= 26 && manager.getNotificationChannel(CHANNEL) == null) {
            manager.createNotificationChannel(new NotificationChannel(
                    CHANNEL, "Device monitoring", NotificationManager.IMPORTANCE_LOW));
        }
    }

    private void startForegroundCompat() {
        Notification notification = notification("Starting monitor", "Collecting device security signals");
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIFICATION_ID, notification);
        }
    }

    private void updateNotification(String title, String text) {
        NotificationManager manager = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        manager.notify(NOTIFICATION_ID, notification(title, text));
    }

    private Notification notification(String title, String text) {
        PendingIntent open = PendingIntent.getActivity(this, 0,
                new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = PendingIntent.getService(this, 1,
                new Intent(this, AgentService.class).setAction(ACTION_STOP),
                PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder builder = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL)
                : new Notification.Builder(this);
        return builder.setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle(title)
                .setContentText(text)
                .setContentIntent(open)
                .setOngoing(true)
                .addAction(new Notification.Action.Builder(
                        Icon.createWithResource(this, android.R.drawable.ic_lock_lock),
                        "Stop", stop).build())
                .build();
    }

    private void stopMonitoring() {
        stopping = true;
        if (scheduler != null) scheduler.shutdownNow();
        scheduler = null;
        getSharedPreferences("devicewatch", MODE_PRIVATE).edit().putBoolean(RUNNING, false).apply();
        if (Build.VERSION.SDK_INT >= 24) {
            stopForeground(STOP_FOREGROUND_REMOVE);
        } else {
            stopForeground(true);
        }
        stopSelf();
    }

    @Override
    public void onDestroy() {
        stopping = true;
        if (scheduler != null) scheduler.shutdownNow();
        getSharedPreferences("devicewatch", MODE_PRIVATE).edit().putBoolean(RUNNING, false).apply();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}

