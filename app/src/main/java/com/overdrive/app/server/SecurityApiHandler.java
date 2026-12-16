package com.overdrive.app.server;

import com.overdrive.app.analytics.AnalyticsPinger;
import com.overdrive.app.config.SecurityConfig;
import com.overdrive.app.daemon.CameraDaemon;
import com.overdrive.app.logging.DaemonLogger;
import com.overdrive.app.wireguard.WireGuardStore;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Three-tier remote-control security gateway.
 *
 * <p>Every route here is JWT-only in {@code HttpServer} (never loopback-free):
 * the daemon reads the app-written security section with {@code forceReload},
 * so a VPS caller and the vehicle app see the same truth.
 *
 * <p>Tier policy for a remote request ({@code isRemoteRequest == true}):
 * <ul>
 *   <li><b>L1</b> — {@code adbRecoveryEnabled}, {@code remoteControlMasterEnabled},
 *       {@code wireguardExposeAdb}, {@code tailscaleAdbEnabled}: one-way止血, a
 *       remote caller may only set {@code false}. {@code httpBindLocalOnly} may
 *       only be tightened to {@code true} (never opened to 0.0.0.0).</li>
 *   <li><b>L2 authorization</b> — the five {@code remoteAllow*} grants and
 *       {@code httpAllowedIps}: a remote caller may only revoke (set
 *       {@code false}); the allowlist itself is never remotely editable.</li>
 *   <li><b>L2 controlled features</b> — the six parked force-kill switches:
 *       turning one OFF is always allowed; turning one ON requires both the L1
 *       master and the {@code remoteAllowParkedKillConfig} grant.</li>
 *   <li><b>L3</b> — {@code analyticsEnabled}: turning it OFF is always allowed;
 *       turning it ON requires the L1 master.</li>
 * </ul>
 * A local (vehicle-side) request may read and write every key.
 */
public class SecurityApiHandler {

    private static final String TAG = "SecurityApiHandler";
    private static final DaemonLogger logger = DaemonLogger.getInstance(TAG);

    private static final String TAILSCALE_HOME = "/data/local/tmp/.tailscale";
    private static final String TAILSCALE_ADB_SENTINEL = TAILSCALE_HOME + "/adb_enabled";
    private static final String TAILSCALE_BINARY = TAILSCALE_HOME + "/tailscale";
    private static final String TAILSCALE_SOCKET = "127.0.0.1:8532";
    private static final String ADB_PORT = "5555";

    private static final String K_ADB_RECOVERY = "adbRecoveryEnabled";
    private static final String K_HTTP_BIND_LOCAL_ONLY = "httpBindLocalOnly";
    private static final String K_REMOTE_MASTER = "remoteControlMasterEnabled";
    private static final String K_WG_EXPOSE_ADB = "wireguardExposeAdb";
    private static final String K_TAILSCALE_ADB = "tailscaleAdbEnabled";

    private static final String K_HTTP_ALLOWED_IPS = "httpAllowedIps";
    private static final String K_ALLOW_VEHICLE = "remoteAllowVehicleControl";
    private static final String K_ALLOW_CABIN_AUDIO = "remoteAllowCabinAudio";
    private static final String K_ALLOW_DEV_VIEW = "remoteAllowRemoteDevView";
    private static final String K_ALLOW_PARKED_KILL = "remoteAllowParkedKillConfig";
    private static final String K_ALLOW_PROXY = "remoteAllowProxyControl";

    private static final String K_PARKED_AUTOVOICE = "parkedKillAutovoice";
    private static final String K_PARKED_MINIKARAOKE = "parkedKillMinikaraoke";
    private static final String K_PARKED_STATUSBAR = "parkedStatusbarSlim";
    private static final String K_PARKED_AMAP_AUTO = "parkedKillAmapAuto";
    private static final String K_PARKED_KUWO_CAR = "parkedKillKuwoCar";
    private static final String K_PARKED_TELENAV = "parkedKillTelenav";

    private static final String K_ANALYTICS = "analyticsEnabled";

    private static final Set<String> L1_KEYS = new HashSet<>(Arrays.asList(
            K_ADB_RECOVERY, K_HTTP_BIND_LOCAL_ONLY, K_REMOTE_MASTER,
            K_WG_EXPOSE_ADB, K_TAILSCALE_ADB));

    private static final Set<String> L2_AUTH_BOOL_KEYS = new HashSet<>(Arrays.asList(
            K_ALLOW_VEHICLE, K_ALLOW_CABIN_AUDIO, K_ALLOW_DEV_VIEW,
            K_ALLOW_PARKED_KILL, K_ALLOW_PROXY));

    private static final Set<String> L2_PARKED_KILL_KEYS = new HashSet<>(Arrays.asList(
            K_PARKED_AUTOVOICE, K_PARKED_MINIKARAOKE, K_PARKED_STATUSBAR,
            K_PARKED_AMAP_AUTO, K_PARKED_KUWO_CAR, K_PARKED_TELENAV));

    /** @return true if handled */
    public static boolean handle(String method, String path, String body, OutputStream out,
                                 boolean isRemoteRequest) throws Exception {
        int q = path.indexOf('?');
        String p = q >= 0 ? path.substring(0, q) : path;

        if ((p.equals("/api/security") || p.equals("/api/security/state")) && method.equals("GET")) {
            handleState(out, isRemoteRequest);
            return true;
        }
        if (p.equals("/api/security/update") && method.equals("POST")) {
            handleUpdate(out, body, isRemoteRequest);
            return true;
        }
        return false;
    }

    // ==================== GET /api/security/state ====================

    private static void handleState(OutputStream out, boolean isRemoteRequest) throws Exception {
        JSONObject r = new JSONObject();
        r.put("success", true);
        r.put("isRemoteRequest", isRemoteRequest);
        r.put("security", SecurityConfig.toJson(true));
        boolean analyticsEnabled = false;
        try {
            analyticsEnabled = AnalyticsPinger.isEnabled();
        } catch (Throwable ignored) {
            analyticsEnabled = false;
        }
        r.put("analyticsEnabled", analyticsEnabled);

        JSONObject wg = new JSONObject();
        wg.put("exposeDashboard", WireGuardStore.isDashboardExposed());
        wg.put("exposeAdb", WireGuardStore.isAdbExposed());
        wg.put("running", WireGuardStore.isRunning());
        r.put("wireguard", wg);
        r.put("tailscaleAdbEnabled", isTailscaleAdbEnabled());
        r.put("tierPolicy", buildTierPolicy());
        HttpResponse.sendJsonNoCors(out, r.toString());
    }

    private static JSONObject buildTierPolicy() throws Exception {
        JSONObject policy = new JSONObject();
        policy.put("L1", new JSONArray(Arrays.asList(
                K_ADB_RECOVERY, K_HTTP_BIND_LOCAL_ONLY, K_REMOTE_MASTER,
                K_WG_EXPOSE_ADB, K_TAILSCALE_ADB)));
        policy.put("L2Authorization", new JSONArray(Arrays.asList(
                K_ALLOW_VEHICLE, K_ALLOW_CABIN_AUDIO, K_ALLOW_DEV_VIEW,
                K_ALLOW_PARKED_KILL, K_ALLOW_PROXY, K_HTTP_ALLOWED_IPS)));
        policy.put("L2ParkedKill", new JSONArray(Arrays.asList(
                K_PARKED_AUTOVOICE, K_PARKED_MINIKARAOKE, K_PARKED_STATUSBAR,
                K_PARKED_AMAP_AUTO, K_PARKED_KUWO_CAR, K_PARKED_TELENAV)));
        policy.put("L3", new JSONArray(Arrays.asList(K_ANALYTICS)));
        policy.put("notes", new JSONObject()
                .put("L1", "remote may only turn OFF (httpBindLocalOnly may only be set true)")
                .put("L2Authorization", "remote may only revoke; allowlist is not remotely editable")
                .put("L2ParkedKill", "remote OFF always allowed; remote ON needs L1 master + remoteAllowParkedKillConfig")
                .put("L3", "remote OFF always allowed; remote ON needs L1 master"));
        return policy;
    }

    // ==================== POST /api/security/update ====================

    private static void handleUpdate(OutputStream out, String body, boolean isRemoteRequest)
            throws Exception {
        JSONObject json;
        try {
            json = new JSONObject(body == null ? "" : body);
        } catch (Exception e) {
            sendError(out, 400, "Invalid JSON body");
            return;
        }
        String key = json.optString("key", "");
        if (key.isEmpty()) {
            sendError(out, 400, "Missing key");
            return;
        }
        Object rawValue = json.opt("value");
        if (rawValue == null || rawValue == JSONObject.NULL) {
            sendError(out, 400, "Missing value");
            return;
        }

        if (L1_KEYS.contains(key)) {
            handleL1Update(out, key, rawValue, isRemoteRequest);
            return;
        }
        if (L2_AUTH_BOOL_KEYS.contains(key)) {
            handleL2AuthUpdate(out, key, rawValue, isRemoteRequest);
            return;
        }
        if (K_HTTP_ALLOWED_IPS.equals(key)) {
            handleHttpAllowedIpsUpdate(out, rawValue, isRemoteRequest);
            return;
        }
        if (L2_PARKED_KILL_KEYS.contains(key)) {
            handleParkedKillUpdate(out, key, rawValue, isRemoteRequest);
            return;
        }
        if (K_ANALYTICS.equals(key)) {
            handleAnalyticsUpdate(out, rawValue, isRemoteRequest);
            return;
        }
        sendError(out, 400, "Unknown key: " + key);
    }

    // ---- L1 ----

    private static void handleL1Update(OutputStream out, String key, Object rawValue,
                                       boolean isRemoteRequest) throws Exception {
        Boolean value = asBoolean(rawValue);
        if (value == null) {
            sendError(out, 400, "Value must be a boolean for " + key);
            return;
        }
        boolean v = value;

        if (isRemoteRequest) {
            if (K_HTTP_BIND_LOCAL_ONLY.equals(key)) {
                // Remote may only tighten to loopback-only, never open 0.0.0.0.
                if (!v) {
                    deny(out, "L1 security policy: remote cannot disable httpBindLocalOnly");
                    return;
                }
            } else {
                // One-way止血: remote may only set these to false.
                if (v) {
                    deny(out, "L1 security policy: remote cannot enable " + key);
                    return;
                }
            }
        }

        try {
            if (K_ADB_RECOVERY.equals(key)) {
                if (!SecurityConfig.setAdbRecoveryEnabled(v)) {
                    sendError(out, 500, "Failed to persist " + key);
                    return;
                }
            } else if (K_HTTP_BIND_LOCAL_ONLY.equals(key)) {
                if (!SecurityConfig.setHttpBindLocalOnly(v)) {
                    sendError(out, 500, "Failed to persist " + key);
                    return;
                }
                // Hot-apply: close the listener so start() rebinds with the new config.
                HttpServer server = CameraDaemon.getHttpServer();
                if (server != null) server.triggerRebind();
            } else if (K_REMOTE_MASTER.equals(key)) {
                if (!SecurityConfig.setRemoteControlMasterEnabled(v)) {
                    sendError(out, 500, "Failed to persist " + key);
                    return;
                }
            } else if (K_WG_EXPOSE_ADB.equals(key)) {
                boolean previous = WireGuardStore.isAdbExposed();
                WireGuardStore.setAdbExposed(v);
                if (previous != v && WireGuardStore.isRunning()) {
                    WireGuardStore.restartRunningWgproxyAsync();
                }
            } else if (K_TAILSCALE_ADB.equals(key)) {
                applyTailscaleAdb(v);
            } else {
                sendError(out, 400, "Unknown key: " + key);
                return;
            }
        } catch (Exception e) {
            logger.error("Security update failed for " + key + ": " + e.getMessage());
            sendError(out, 500, "Failed to persist " + key);
            return;
        }
        logger.info("Security update " + key + "=" + v + (isRemoteRequest ? " (remote)" : " (local)"));
        sendUpdated(out, key, v, isRemoteRequest);
    }

    // ---- L2 authorization switches (remote: revoke only) ----

    private static void handleL2AuthUpdate(OutputStream out, String key, Object rawValue,
                                           boolean isRemoteRequest) throws Exception {
        Boolean value = asBoolean(rawValue);
        if (value == null) {
            sendError(out, 400, "Value must be a boolean for " + key);
            return;
        }
        boolean v = value;
        if (isRemoteRequest && v) {
            deny(out, "L2 security policy: remote cannot grant " + key);
            return;
        }
        boolean ok;
        if (K_ALLOW_VEHICLE.equals(key)) {
            ok = SecurityConfig.setRemoteAllowVehicleControl(v);
        } else if (K_ALLOW_CABIN_AUDIO.equals(key)) {
            ok = SecurityConfig.setRemoteAllowCabinAudio(v);
        } else if (K_ALLOW_DEV_VIEW.equals(key)) {
            ok = SecurityConfig.setRemoteAllowRemoteDevView(v);
        } else if (K_ALLOW_PARKED_KILL.equals(key)) {
            ok = SecurityConfig.setRemoteAllowParkedKillConfig(v);
        } else if (K_ALLOW_PROXY.equals(key)) {
            ok = SecurityConfig.setRemoteAllowProxyControl(v);
        } else {
            sendError(out, 400, "Unknown key: " + key);
            return;
        }
        if (!ok) {
            sendError(out, 500, "Failed to persist " + key);
            return;
        }
        logger.info("Security update " + key + "=" + v + (isRemoteRequest ? " (remote)" : " (local)"));
        sendUpdated(out, key, v, isRemoteRequest);
    }

    private static void handleHttpAllowedIpsUpdate(OutputStream out, Object rawValue,
                                                   boolean isRemoteRequest) throws Exception {
        if (isRemoteRequest) {
            deny(out, "L2 security policy: remote cannot modify httpAllowedIps");
            return;
        }
        if (!(rawValue instanceof JSONArray)) {
            sendError(out, 400, "Value must be an array of IP strings for " + K_HTTP_ALLOWED_IPS);
            return;
        }
        JSONArray arr = (JSONArray) rawValue;
        java.util.ArrayList<String> ips = new java.util.ArrayList<>(arr.length());
        for (int i = 0; i < arr.length(); i++) {
            Object item = arr.opt(i);
            if (!(item instanceof String)) {
                sendError(out, 400, "httpAllowedIps entries must be strings");
                return;
            }
            ips.add((String) item);
        }
        List<String> applied = new java.util.ArrayList<>();
        for (String ip : ips) {
            String t = ip == null ? "" : ip.trim();
            if (!t.isEmpty()) applied.add(t);
        }
        if (!SecurityConfig.setHttpAllowedIps(applied)) {
            sendError(out, 500, "Failed to persist " + K_HTTP_ALLOWED_IPS);
            return;
        }
        logger.info("Security update httpAllowedIps=" + applied.size() + " entr(ies) (local)");
        JSONObject r = new JSONObject();
        r.put("success", true);
        r.put("key", K_HTTP_ALLOWED_IPS);
        r.put("value", new JSONArray(applied));
        r.put("isRemoteRequest", false);
        r.put("security", SecurityConfig.toJson(true));
        HttpResponse.sendJsonNoCors(out, r.toString());
    }

    // ---- L2 controlled features: parked force-kill switches ----

    private static void handleParkedKillUpdate(OutputStream out, String key, Object rawValue,
                                               boolean isRemoteRequest) throws Exception {
        Boolean value = asBoolean(rawValue);
        if (value == null) {
            sendError(out, 400, "Value must be a boolean for " + key);
            return;
        }
        boolean v = value;
        if (isRemoteRequest && v
                && !(SecurityConfig.isRemoteControlMasterEnabled()
                && SecurityConfig.isRemoteAllowParkedKillConfig())) {
            deny(out, "L2 security policy: remote cannot enable " + key
                    + " without the L1 master and remoteAllowParkedKillConfig");
            return;
        }
        boolean ok;
        if (K_PARKED_AUTOVOICE.equals(key)) {
            ok = SecurityConfig.setParkedKillAutovoice(v);
        } else if (K_PARKED_MINIKARAOKE.equals(key)) {
            ok = SecurityConfig.setParkedKillMinikaraoke(v);
        } else if (K_PARKED_STATUSBAR.equals(key)) {
            ok = SecurityConfig.setParkedStatusbarSlim(v);
        } else if (K_PARKED_AMAP_AUTO.equals(key)) {
            ok = SecurityConfig.setParkedKillAmapAuto(v);
        } else if (K_PARKED_KUWO_CAR.equals(key)) {
            ok = SecurityConfig.setParkedKillKuwoCar(v);
        } else if (K_PARKED_TELENAV.equals(key)) {
            ok = SecurityConfig.setParkedKillTelenav(v);
        } else {
            sendError(out, 400, "Unknown key: " + key);
            return;
        }
        if (!ok) {
            sendError(out, 500, "Failed to persist " + key);
            return;
        }
        logger.info("Security update " + key + "=" + v + (isRemoteRequest ? " (remote)" : " (local)"));
        sendUpdated(out, key, v, isRemoteRequest);
    }

    // ---- L3 ----

    private static void handleAnalyticsUpdate(OutputStream out, Object rawValue,
                                              boolean isRemoteRequest) throws Exception {
        Boolean value = asBoolean(rawValue);
        if (value == null) {
            sendError(out, 400, "Value must be a boolean for " + K_ANALYTICS);
            return;
        }
        boolean v = value;
        if (isRemoteRequest && v && !SecurityConfig.isRemoteControlMasterEnabled()) {
            deny(out, "L3 security policy: remote cannot enable analytics without the L1 master switch");
            return;
        }
        if (!AnalyticsPinger.setEnabled(v)) {
            sendError(out, 500, "Failed to persist " + K_ANALYTICS);
            return;
        }
        logger.info("Security update " + K_ANALYTICS + "=" + v + (isRemoteRequest ? " (remote)" : " (local)"));
        sendUpdated(out, K_ANALYTICS, v, isRemoteRequest);
    }

    // ==================== Tailscale remote ADB (L1 sentinel) ====================

    private static boolean isTailscaleAdbEnabled() {
        File f = new File(TAILSCALE_ADB_SENTINEL);
        if (!f.isFile()) return false;
        try {
            String content = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8).trim();
            if (!content.isEmpty()) return "true".equalsIgnoreCase(content);
        } catch (Exception ignored) {
            // Fall through to existence.
        }
        return true;
    }

    private static void applyTailscaleAdb(boolean enabled) {
        if (enabled) {
            writeTailscaleAdbSentinel(true);
            runTailscaleShell("serve --bg --tcp " + ADB_PORT + " tcp://127.0.0.1:" + ADB_PORT);
        } else {
            // Fail toward "not exposed": persist the off state first, then withdraw the rule.
            deleteTailscaleAdbSentinel();
            runTailscaleShell("serve --tcp " + ADB_PORT + " off");
        }
    }

    private static void writeTailscaleAdbSentinel(boolean enabled) {
        try {
            File home = new File(TAILSCALE_HOME);
            if (!home.isDirectory() && !home.mkdirs() && !home.isDirectory()) return;
            File dest = new File(TAILSCALE_ADB_SENTINEL);
            try (FileOutputStream out = new FileOutputStream(dest, false)) {
                out.write((enabled ? "true\n" : "false\n").getBytes(StandardCharsets.UTF_8));
            }
            try {
                android.system.Os.chmod(dest.getPath(), 0600);
            } catch (Exception ignored) {
            }
        } catch (Exception e) {
            logger.warn("Failed to persist Tailscale ADB sentinel: " + e.getMessage());
        }
    }

    private static void deleteTailscaleAdbSentinel() {
        try {
            File f = new File(TAILSCALE_ADB_SENTINEL);
            if (f.exists() && !f.delete()) {
                logger.warn("Failed to delete Tailscale ADB sentinel");
            }
        } catch (Exception e) {
            logger.warn("Failed to delete Tailscale ADB sentinel: " + e.getMessage());
        }
    }

    private static void runTailscaleShell(String args) {
        try {
            String cmd = TAILSCALE_BINARY + " --socket " + TAILSCALE_SOCKET + " " + args;
            Process p = new ProcessBuilder("sh", "-c", cmd)
                    .redirectErrorStream(true)
                    .start();
            p.getOutputStream().close();
            if (!p.waitFor(5, java.util.concurrent.TimeUnit.SECONDS)) {
                p.destroy();
            }
        } catch (Exception e) {
            // Best effort: the sentinel already reflects the requested state.
            logger.warn("Tailscale command failed (" + args + "): " + e.getMessage());
        }
    }

    // ==================== helpers ====================

    private static Boolean asBoolean(Object v) {
        return v instanceof Boolean ? (Boolean) v : null;
    }

    private static void sendUpdated(OutputStream out, String key, Object value,
                                    boolean isRemoteRequest) throws Exception {
        JSONObject r = new JSONObject();
        r.put("success", true);
        r.put("key", key);
        r.put("value", value);
        r.put("isRemoteRequest", isRemoteRequest);
        r.put("security", SecurityConfig.toJson(true));
        HttpResponse.sendJsonNoCors(out, r.toString());
    }

    private static void deny(OutputStream out, String message) throws Exception {
        JSONObject r = new JSONObject();
        r.put("success", false);
        r.put("error", message);
        HttpResponse.sendJsonNoCors(out, 403, r.toString());
    }

    private static void sendError(OutputStream out, int status, String message) throws Exception {
        JSONObject r = new JSONObject();
        r.put("success", false);
        r.put("error", message);
        HttpResponse.sendJsonNoCors(out, status, r.toString());
    }
}
