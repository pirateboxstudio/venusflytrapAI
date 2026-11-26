package org.devicewatch.agent;

import android.app.Activity;
import android.app.AppOpsManager;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Process;
import android.provider.Settings;
import android.text.InputType;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONObject;

/** Setup and permission screen for the Android monitoring agent. */
public class MainActivity extends Activity {
    private EditText serverInput;
    private EditText tokenInput;
    private EditText deviceInput;
    private CheckBox autostart;
    private TextView status;
    private Config config;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        config = new Config(this);
        setContentView(buildUi());
        loadFields();
    }

    @Override
    protected void onResume() {
        super.onResume();
        tokenHint();
        updateStatus();
    }

    private View buildUi() {
        ScrollView scroll = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(20), dp(20), dp(40));
        scroll.addView(root, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView title = new TextView(this);
        title.setText("Device Watch Agent");
        title.setTextSize(26);
        root.addView(title);

        TextView intro = new TextView(this);
        intro.setText("Monitors this Android device for security-relevant changes and sends alerts to your Device Watch server. "
                + "Android sandboxing means this cannot inspect other apps' memory, files or per-app network destinations. "
                + "It never accesses another device.");
        intro.setTextSize(14);
        intro.setPadding(0, dp(8), 0, dp(16));
        root.addView(intro);

        serverInput = field(root, "Server address", "https://your-server.example", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        tokenInput = field(root, "Agent token", "At least 32 characters", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        deviceInput = field(root, "Device name", "Shown in the dashboard", InputType.TYPE_CLASS_TEXT);

        autostart = new CheckBox(this);
        autostart.setText("Start monitoring after reboot");
        autostart.setChecked(true);
        root.addView(autostart);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(12), 0, 0);
        Button save = button(row, "Save");
        Button start = button(row, "Start monitoring");
        save.setOnClickListener(view -> {
            if (saveConfig()) toast("Settings saved.");
        });
        start.setOnClickListener(view -> startMonitoring());
        root.addView(row);

        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        Button stop = button(row2, "Stop");
        Button test = button(row2, "Test connection");
        stop.setOnClickListener(view -> {
            AgentService.stop(this);
            toast("Monitoring stopped.");
            updateStatus();
        });
        test.setOnClickListener(view -> testConnection());
        root.addView(row2);
        return addSections(scroll, root);
    }

    private View addSections(ScrollView scroll, LinearLayout root) {
        section(root, "Permissions");
        permissionButton(root, "Usage access (app launch monitoring)", Settings.ACTION_USAGE_ACCESS_SETTINGS);
        permissionButton(root, "Review notification listener access", Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS);
        Button admin = button(root, "Enable device admin (remote lock, failed unlocks)");
        admin.setOnClickListener(view -> requestDeviceAdmin());
        Button vpn = button(root, "Grant VPN permission (network isolation)");
        vpn.setOnClickListener(view -> requestVpn());
        Button battery = button(root, "Battery optimization settings");
        battery.setOnClickListener(view -> openSettings(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
        Button restore = button(root, "Restore network now");
        restore.setOnClickListener(view -> {
            IsolationVpnService.stop(this);
            toast("Network isolation restore requested.");
        });

        section(root, "Status");
        status = new TextView(this);
        status.setTextSize(14);
        status.setPadding(0, dp(4), 0, dp(16));
        root.addView(status);

        section(root, "Limits");
        TextView limits = new TextView(this);
        limits.setTextSize(13);
        limits.setText("• Alerts need human review; this is not an antivirus.\n"
                + "• It cannot see which remote IP another app connects to without root or a full traffic-inspection VPN.\n"
                + "• Network isolation blocks other apps' traffic, not a verified intruder, and can interrupt calls or updates. It restores automatically (default 15 minutes) or via the button above.\n"
                + "• Keeping the agent alive during Doze requires disabling battery optimization for this app.\n"
                + "• Do not use this to access or retaliate against anyone else's device.");
        limits.setPadding(0, dp(4), 0, dp(12));
        root.addView(limits);
        return scroll;
    }

    private EditText field(LinearLayout root, String label, String hint, int inputType) {
        TextView text = new TextView(this);
        text.setText(label);
        text.setPadding(0, dp(12), 0, 0);
        root.addView(text);
        EditText input = new EditText(this);
        input.setHint(hint);
        input.setInputType(inputType);
        input.setSingleLine(true);
        root.addView(input, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return input;
    }

    private Button button(LinearLayout root, String label) {
        Button button = new Button(this);
        button.setText(label);
        button.setAllCaps(false);
        root.addView(button, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return button;
    }

    private void permissionButton(LinearLayout root, String label, String action) {
        Button button = button(root, label);
        button.setOnClickListener(view -> openSettings(action));
    }

    private void section(LinearLayout root, String label) {
        TextView text = new TextView(this);
        text.setText(label);
        text.setTextSize(18);
        text.setPadding(0, dp(20), 0, dp(4));
        root.addView(text);
    }

    private void loadFields() {
        serverInput.setText(config.server());
        deviceInput.setText(config.device());
        autostart.setChecked(config.autostart());
        tokenHint();
        updateStatus();
    }

    private void tokenHint() {
        tokenInput.setHint(config.hasToken() ? "Token saved — leave blank to keep" : "At least 32 characters");
    }

    private boolean saveConfig() {
        String server = serverInput.getText().toString().trim();
        String error = ApiClient.validationError(server);
        if (error != null) {
            toast(error);
            return false;
        }
        String token = tokenInput.getText().toString().trim();
        if (token.isEmpty()) {
            if (!config.hasToken()) {
                toast("Enter the agent token.");
                return false;
            }
        } else if (token.length() < 32) {
            toast("Token must be at least 32 characters.");
            return false;
        }
        String device = deviceInput.getText().toString().trim();
        if (device.isEmpty()) {
            toast("Device name is required.");
            return false;
        }
        config.setServer(server);
        config.setDevice(device);
        config.setAutostart(autostart.isChecked());
        if (!token.isEmpty() && !config.setToken(token)) {
            toast("Could not store the token in Android Keystore.");
            return false;
        }
        tokenInput.setText("");
        tokenHint();
        updateStatus();
        return true;
    }


    private void startMonitoring() {
        if (!saveConfig()) return;
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS}, 1);
        }
        try {
            AgentService.start(this);
            toast("Monitoring started. Keep the notification visible.");
        } catch (Exception error) {
            toast("Could not start: " + error.getMessage());
        }
        updateStatus();
    }

    private void testConnection() {
        if (!saveConfig()) return;
        final Config current = new Config(this);
        new Thread(() -> {
            try {
                JSONObject summary = ApiClient.get(current, "/api/summary");
                runOnUiThread(() -> toast("Connected. Devices: " + summary.optInt("devices")
                        + ", open alerts: " + summary.optInt("open_alerts")));
            } catch (Exception error) {
                runOnUiThread(() -> toast("Connection failed: " + error.getMessage()));
            }
        }, "devicewatch-test").start();
    }

    private void updateStatus() {
        if (status == null) return;
        boolean vpnConsent = false;
        try {
            vpnConsent = VpnService.prepare(this) == null;
        } catch (Exception ignored) {
        }
        boolean admin;
        try {
            DevicePolicyManager manager = (DevicePolicyManager) getSystemService(Context.DEVICE_POLICY_SERVICE);
            admin = manager != null && manager.isAdminActive(new ComponentName(this, AdminReceiver.class));
        } catch (Exception error) {
            admin = false;
        }
        status.setText((AgentService.isRunning(this) ? "● Monitoring is running" : "○ Monitoring is stopped") + "\n"
                + "Configured: " + (config.configured() ? "yes" : "no") + "\n"
                + "Usage access: " + (usageAccess() ? "granted" : "not granted") + "\n"
                + "VPN isolation permission: " + (vpnConsent ? "granted" : "not granted") + "\n"
                + "Device admin: " + (admin ? "enabled" : "not enabled") + "\n"
                + "Network isolation: " + (IsolationVpnService.isRunning(this) ? "ACTIVE" : "off"));
    }

    private void requestDeviceAdmin() {
        try {
            Intent intent = new Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN);
            intent.putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, new ComponentName(this, AdminReceiver.class));
            intent.putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                    "Allows Device Watch to lock this device on request and count failed unlock attempts.");
            startActivity(intent);
        } catch (Exception error) {
            toast("Could not open device admin settings.");
        }
    }

    private void requestVpn() {
        try {
            Intent prepare = VpnService.prepare(this);
            if (prepare == null) {
                toast("VPN permission is already granted.");
            } else {
                startActivityForResult(prepare, 42);
            }
        } catch (Exception error) {
            toast("Could not request VPN permission.");
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == 42) {
            updateStatus();
            toast(resultCode == RESULT_OK ? "VPN permission granted." : "VPN permission was not granted.");
        }
    }

    private void openSettings(String action) {
        try {
            startActivity(new Intent(action));
        } catch (Exception error) {
            toast("This Android version does not expose that settings screen.");
        }
    }

    private boolean usageAccess() {
        try {
            AppOpsManager ops = (AppOpsManager) getSystemService(Context.APP_OPS_SERVICE);
            if (ops == null) return false;
            int mode = Build.VERSION.SDK_INT >= 29
                    ? ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), getPackageName())
                    : ops.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), getPackageName());
            return mode == AppOpsManager.MODE_ALLOWED;
        } catch (Exception error) {
            return false;
        }
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show();
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}

