package org.devicewatch.agent;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;

/** Non-secret agent settings. The token is stored separately in SecurePrefs. */
public final class Config {
    private static final String PREFS = "devicewatch";
    private final SharedPreferences prefs;
    private final SecurePrefs secure;

    public Config(Context context) {
        Context app = context.getApplicationContext();
        this.prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        this.secure = new SecurePrefs(app);
    }

    public String server() {
        return prefs.getString("server", "").replaceAll("/+$", "");
    }

    public void setServer(String value) {
        prefs.edit().putString("server", value.replaceAll("/+$", "")).apply();
    }

    public String token() {
        return secure.loadToken();
    }

    public boolean setToken(String value) {
        return secure.saveToken(value);
    }

    public boolean hasToken() {
        return secure.hasToken();
    }

    public void clearToken() {
        secure.clearToken();
    }

    public String device() {
        String value = prefs.getString("device", "");
        return value.isEmpty() ? Build.MODEL : value;
    }

    public void setDevice(String value) {
        prefs.edit().putString("device", value.trim()).apply();
    }

    public int intervalSeconds() {
        return Math.max(15, prefs.getInt("interval", 60));
    }

    public void setInterval(int seconds) {
        prefs.edit().putInt("interval", Math.max(15, Math.min(seconds, 3600))).apply();
    }

    public boolean autostart() {
        return prefs.getBoolean("autostart", true);
    }

    public void setAutostart(boolean value) {
        prefs.edit().putBoolean("autostart", value).apply();
    }

    public boolean configured() {
        return !server().isEmpty() && !token().isEmpty();
    }

    SharedPreferences prefs() {
        return prefs;
    }

    String queue() {
        return prefs.getString("queue", "[]");
    }

    void setQueue(String value) {
        prefs.edit().putString("queue", value).apply();
    }

    String knownApps() {
        return prefs.getString("known_apps", "");
    }

    void setKnownApps(String value) {
        prefs.edit().putString("known_apps", value).apply();
    }

    String unlockFailures() {
        return prefs.getString("unlock_failures", "[]");
    }

    void setUnlockFailures(String value) {
        prefs.edit().putString("unlock_failures", value).apply();
    }

    long isolationUntil() {
        return prefs.getLong("isolation_until", 0L);
    }

    void setIsolationUntil(long value) {
        prefs.edit().putLong("isolation_until", value).apply();
    }
}
