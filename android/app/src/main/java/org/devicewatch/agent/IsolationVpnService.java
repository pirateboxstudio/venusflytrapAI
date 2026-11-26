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
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.ParcelFileDescriptor;

import java.io.FileInputStream;
import java.io.IOException;

/**
 * Optional network-isolation kill switch. It establishes a VPN that the agent
 * itself bypasses, and deliberately does not forward other apps' packets.
 * It is not a packet inspector and cannot identify remote addresses.
 */
public class IsolationVpnService extends VpnService {
    static final String ACTION_START = "org.devicewatch.agent.ISOLATE";
    static final String ACTION_STOP = "org.devicewatch.agent.RESTORE";
    private static final String CHANNEL = "isolation";
    private static final int NOTIFICATION_ID = 4102;
    private static final String RUNNING = "isolation_running";

    private ParcelFileDescriptor tunnel;
    private volatile boolean active;
    private Thread reader;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable expiry = this::stopIsolation;

    static boolean isRunning(Context context) {
        return context.getSharedPreferences("devicewatch", Context.MODE_PRIVATE)
                .getBoolean(RUNNING, false);
    }

    static void start(Context context, int minutes) {
        Intent intent = new Intent(context, IsolationVpnService.class)
                .setAction(ACTION_START)
                .putExtra("minutes", Math.max(1, Math.min(minutes, 120)));
        if (Build.VERSION.SDK_INT >= 26) {
            context.startForegroundService(intent);
        } else {
            context.startService(intent);
        }
    }

    static void stop(Context context) {
        context.getSharedPreferences("devicewatch", Context.MODE_PRIVATE)
                .edit().putBoolean(RUNNING, false).putLong("isolation_until", 0L).apply();
        context.stopService(new Intent(context, IsolationVpnService.class));
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopIsolation();
            return START_NOT_STICKY;
        }
        startForegroundCompat();
        if (VpnService.prepare(this) != null) {
            stopIsolation();
            return START_NOT_STICKY;
        }
        if (tunnel != null) return START_STICKY;

        int minutes = intent == null ? 15 : intent.getIntExtra("minutes", 15);
        Builder builder = new Builder()
                .setSession("Device Watch isolation")
                .addAddress("10.111.222.1", 32)
                .addRoute("0.0.0.0", 0)
                .setBlocking(true);
        try {
            builder.addDisallowedApplication(getPackageName());
        } catch (Exception ignored) {
        }
        try {
            builder.addAddress("fd00:1111:2222::1", 128);
            builder.addRoute("::", 0);
        } catch (Exception ignored) {
        }
        try {
            tunnel = builder.establish();
        } catch (Exception error) {
            tunnel = null;
        }
        if (tunnel == null) {
            stopIsolation();
            return START_NOT_STICKY;
        }

        active = true;
        long until = System.currentTimeMillis() + minutes * 60_000L;
        getSharedPreferences("devicewatch", MODE_PRIVATE)
                .edit().putBoolean(RUNNING, true).putLong("isolation_until", until).apply();
        notification("Network isolation active", "Other apps are blocked for up to " + minutes + " minutes.");
        handler.removeCallbacks(expiry);
        handler.postDelayed(expiry, minutes * 60_000L);

        reader = new Thread(() -> {
            byte[] buffer = new byte[32768];
            try (FileInputStream input = new FileInputStream(tunnel.getFileDescriptor())) {
                while (active) {
                    if (input.read(buffer) < 0) break;
                }
            } catch (IOException ignored) {
            } finally {
                if (active) handler.post(this::stopIsolation);
            }
        }, "devicewatch-isolation");
        reader.setDaemon(true);
        reader.start();
        return START_STICKY;
    }

    private void startForegroundCompat() {
        NotificationManager manager = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (Build.VERSION.SDK_INT >= 26 && manager.getNotificationChannel(CHANNEL) == null) {
            manager.createNotificationChannel(new NotificationChannel(
                    CHANNEL, "Network isolation", NotificationManager.IMPORTANCE_LOW));
        }
        Notification notification = notificationBuilder()
                .setContentTitle("Device Watch isolation")
                .setContentText("Blocking other apps' network traffic")
                .build();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIFICATION_ID, notification);
        }
    }

    private void notification(String title, String text) {
        NotificationManager manager = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        manager.notify(NOTIFICATION_ID,
                notificationBuilder().setContentTitle(title).setContentText(text).build());
    }

    private Notification.Builder notificationBuilder() {
        PendingIntent open = PendingIntent.getActivity(this, 0,
                new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = PendingIntent.getService(this, 1,
                new Intent(this, IsolationVpnService.class).setAction(ACTION_STOP),
                PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder builder = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL)
                : new Notification.Builder(this);
        return builder.setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentIntent(open)
                .setOngoing(true)
                .addAction(new Notification.Action.Builder(
                        Icon.createWithResource(this, android.R.drawable.ic_lock_lock),
                        "Restore network", stop).build());
    }

    private void stopIsolation() {
        handler.removeCallbacks(expiry);
        active = false;
        try {
            if (tunnel != null) tunnel.close();
        } catch (IOException ignored) {
        }
        tunnel = null;
        getSharedPreferences("devicewatch", MODE_PRIVATE)
                .edit().putBoolean(RUNNING, false).putLong("isolation_until", 0L).apply();
        if (Build.VERSION.SDK_INT >= 24) {
            stopForeground(STOP_FOREGROUND_REMOVE);
        } else {
            stopForeground(true);
        }
        stopSelf();
    }

    @Override
    public void onRevoke() {
        stopIsolation();
    }

    @Override
    public void onDestroy() {
        handler.removeCallbacks(expiry);
        active = false;
        try {
            if (tunnel != null) tunnel.close();
        } catch (IOException ignored) {
        }
        getSharedPreferences("devicewatch", MODE_PRIVATE)
                .edit().putBoolean(RUNNING, false).putLong("isolation_until", 0L).apply();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return super.onBind(intent);
    }
}

