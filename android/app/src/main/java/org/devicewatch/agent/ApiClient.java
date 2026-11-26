package org.devicewatch.agent;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/** Small JSON-over-HTTP client with a strict transport policy. */
final class ApiClient {
    private static final int CONNECT_TIMEOUT = 15000;
    private static final int READ_TIMEOUT = 30000;

    private ApiClient() {
    }

    static String validationError(String server) {
        if (server == null || server.trim().isEmpty()) return "Server address is required.";
        try {
            URL url = new URL(server);
            String scheme = url.getProtocol().toLowerCase(Locale.US);
            String host = url.getHost();
            if (host == null || host.isEmpty()) return "Server address has no host.";
            if ("https".equals(scheme)) return null;
            if (!"http".equals(scheme)) return "Only http or https addresses are supported.";
            return privateHost(host) ? null
                    : "Plain HTTP is only allowed for localhost or a private LAN address. Use HTTPS for remote servers.";
        } catch (Exception error) {
            return "Invalid server address.";
        }
    }

    private static boolean privateHost(String host) {
        String value = host.toLowerCase(Locale.US);
        if (value.equals("localhost") || value.equals("::1") || value.equals("[::1]")) return true;
        String[] parts = value.split("\\.");
        if (parts.length != 4) return false;
        try {
            int a = Integer.parseInt(parts[0]);
            int b = Integer.parseInt(parts[1]);
            int c = Integer.parseInt(parts[2]);
            int d = Integer.parseInt(parts[3]);
            if (a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255) return false;
            return a == 127 || a == 10 || (a == 192 && b == 168) || (a == 172 && b >= 16 && b <= 31);
        } catch (NumberFormatException error) {
            return false;
        }
    }

    static JSONObject get(Config config, String path) throws Exception {
        return request(config, "GET", path, null);
    }

    static JSONObject post(Config config, String path, JSONObject body) throws Exception {
        return request(config, "POST", path, body);
    }

    private static JSONObject request(Config config, String method, String path, JSONObject body) throws Exception {
        String error = validationError(config.server());
        if (error != null) throw new IOException(error);
        if (config.token().isEmpty()) throw new IOException("Agent token is not configured.");
        HttpURLConnection connection = (HttpURLConnection) new URL(config.server() + path).openConnection();
        try {
            connection.setRequestMethod(method);
            connection.setConnectTimeout(CONNECT_TIMEOUT);
            connection.setReadTimeout(READ_TIMEOUT);
            connection.setInstanceFollowRedirects(false);
            connection.setRequestProperty("Authorization", "Bearer " + config.token());
            connection.setRequestProperty("Accept", "application/json");
            connection.setRequestProperty("Connection", "close");
            if (body != null) {
                byte[] payload = body.toString().getBytes(StandardCharsets.UTF_8);
                connection.setDoOutput(true);
                connection.setFixedLengthStreamingMode(payload.length);
                connection.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                try (OutputStream output = connection.getOutputStream()) {
                    output.write(payload);
                }
            }
            int status = connection.getResponseCode();
            InputStream stream = status >= 400 ? connection.getErrorStream() : connection.getInputStream();
            String text = stream == null ? "" : read(stream);
            if (status < 200 || status >= 300) {
                String detail = text.length() > 300 ? text.substring(0, 300) : text;
                throw new IOException("Server returned HTTP " + status + (detail.isEmpty() ? "" : ": " + detail));
            }
            return text.isEmpty() ? new JSONObject() : new JSONObject(text);
        } finally {
            connection.disconnect();
        }
    }

    private static String read(InputStream stream) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int count;
        int total = 0;
        while ((count = stream.read(chunk)) != -1) {
            total += count;
            if (total > 4 * 1024 * 1024) throw new IOException("Server response is too large.");
            buffer.write(chunk, 0, count);
        }
        return buffer.toString(StandardCharsets.UTF_8.name());
    }
}
