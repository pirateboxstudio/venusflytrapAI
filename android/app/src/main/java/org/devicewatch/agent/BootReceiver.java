package org.devicewatch.agent;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Restarts monitoring after reboot only when the user enabled autostart. */
public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) return;
        Config config = new Config(context);
        if (!config.autostart() || !config.configured()) return;
        try {
            AgentService.start(context);
        } catch (Exception ignored) {
            // Some Android versions restrict foreground-service starts from boot.
        }
    }
}
