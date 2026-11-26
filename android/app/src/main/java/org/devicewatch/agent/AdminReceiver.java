package org.devicewatch.agent;

import android.app.admin.DeviceAdminReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.UserHandle;

import org.json.JSONArray;

/** Optional device administrator used only to lock the device on request and count failed unlocks. */
public class AdminReceiver extends DeviceAdminReceiver {
    @Override
    public void onPasswordFailed(Context context, Intent intent, UserHandle user) {
        recordFailure(context);
    }

    @Override
    public void onPasswordSucceeded(Context context, Intent intent, UserHandle user) {
        new Config(context).setUnlockFailures("[]");
    }

    static void recordFailure(Context context) {
        Config config = new Config(context);
        try {
            JSONArray stored = new JSONArray(config.unlockFailures());
            JSONArray updated = new JSONArray();
            long now = System.currentTimeMillis();
            for (int index = 0; index < stored.length(); index++) {
                long value = stored.optLong(index, 0);
                if (value >= now - 24 * 3_600_000L) updated.put(value);
            }
            updated.put(now);
            while (updated.length() > 50) {
                JSONArray trimmed = new JSONArray();
                for (int index = 1; index < updated.length(); index++) trimmed.put(updated.optLong(index));
                updated = trimmed;
            }
            config.setUnlockFailures(updated.toString());
        } catch (Exception ignored) {
        }
    }
}
