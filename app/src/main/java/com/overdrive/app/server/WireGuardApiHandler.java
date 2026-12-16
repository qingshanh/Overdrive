package com.overdrive.app.server;

import com.overdrive.app.config.SecurityConfig;
import com.overdrive.app.logging.DaemonLogger;
import com.overdrive.app.wireguard.WireGuardConfig;
import com.overdrive.app.wireguard.WireGuardStore;

import org.json.JSONObject;

import java.io.OutputStream;

/**
 * WireGuard tunnel config API. Runs in the daemon process, which owns the
 * config directory. The private key is write-only: no response ever contains it.
 *
 * Endpoints:
 * - GET    /api/wireguard             → {configured, summary, running, status, expose_dashboard, expose_adb}
 * - POST   /api/wireguard/config      → store a config ({"config": "<wg-quick text>"})
 * - DELETE /api/wireguard/config      → remove the stored config
 * - POST   /api/wireguard/expose      → {"enabled": bool}, dashboard opt-in (applied on the next wgproxy start)
 * - POST   /api/wireguard/expose-adb  → {"enabled": bool}, remote ADB (5555) opt-in
 *
 * Remote-control policy (three-tier gateway):
 * - A remote request may only turn a switch OFF (or tighten the bind); enabling
 *   anything requires the L1 master switch, and remote ADB exposure can never
 *   be enabled remotely at all (L1 one-way止血).
 *
 * A saved config is picked up by a running wgproxy on its own. Starting and
 * stopping the daemon stays with the app (Daemons screen).
 */
public class WireGuardApiHandler {

    private static final String TAG = "WireGuardApiHandler";
    private static final DaemonLogger logger = DaemonLogger.getInstance(TAG);

    /** @return true if handled. Legacy signature: fails closed, treated as a remote request. */
    public static boolean handle(String method, String path, String body, OutputStream out) throws Exception {
        return handle(method, path, body, out, true);
    }

    /** @return true if handled */
    public static boolean handle(String method, String path, String body, OutputStream out,
                                 boolean isRemoteRequest) throws Exception {
        int q = path.indexOf('?');
        String p = q >= 0 ? path.substring(0, q) : path;

        if (p.equals("/api/wireguard") && method.equals("GET")) {
            handleGet(out);
            return true;
        }
        if (p.equals("/api/wireguard/config") && method.equals("POST")) {
            if (denyRemoteConfigWithoutMaster(out, isRemoteRequest)) return true;
            handleSave(out, body);
            return true;
        }
        if (p.equals("/api/wireguard/config") && method.equals("DELETE")) {
            if (denyRemoteConfigWithoutMaster(out, isRemoteRequest)) return true;
            handleDelete(out);
            return true;
        }
        if (p.equals("/api/wireguard/expose") && method.equals("POST")) {
            handleExpose(out, body, isRemoteRequest);
            return true;
        }
        if (p.equals("/api/wireguard/expose-adb") && method.equals("POST")) {
            handleExposeAdb(out, body, isRemoteRequest);
            return true;
        }
        return false;
    }

    /**
     * Config writes are remote-gated by the L1 master switch. Deleting the
     * config stays allowed locally only.
     */
    private static boolean denyRemoteConfigWithoutMaster(OutputStream out, boolean isRemoteRequest)
            throws Exception {
        if (isRemoteRequest && !SecurityConfig.isRemoteControlMasterEnabled()) {
            sendError(out, 403, "Remote control master switch is disabled on the vehicle");
            return true;
        }
        return false;
    }

    private static void handleExpose(OutputStream out, String body, boolean isRemoteRequest) throws Exception {
        boolean enabled;
        try {
            JSONObject json = new JSONObject(body);
            if (!(json.opt("enabled") instanceof Boolean)) throw new IllegalArgumentException();
            enabled = json.getBoolean("enabled");
        } catch (Exception e) {
            sendError(out, 400, Messages.get("errors.wireguard_body_required"));
            return;
        }
        // Remote disable is always allowed (one-way止血); remote enable needs the master switch.
        if (isRemoteRequest && enabled && !SecurityConfig.isRemoteControlMasterEnabled()) {
            sendError(out, 403, "Remote control master switch is disabled on the vehicle");
            return;
        }
        try {
            WireGuardStore.setDashboardExposed(enabled);
            logger.info("WireGuard dashboard exposure " + (enabled ? "enabled" : "disabled")
                    + (isRemoteRequest ? " (remote)" : " (local)"));
            HttpResponse.sendJsonNoCors(out, new JSONObject()
                    .put("success", true).put("expose_dashboard", enabled).toString());
        } catch (Exception e) {
            logger.error("WireGuard expose flag failed: " + e.getMessage());
            sendError(out, 500, Messages.get("errors.wireguard_save_failed", e.getMessage()));
        }
    }

    /**
     * Remote ADB (5555) exposure switch. L1 one-way止血: enabling can only be
     * done on the vehicle itself; a remote request may only turn it OFF, and
     * that close is always allowed and immediately restarts a running wgproxy
     * so 5555 drops off the tunnel.
     */
    private static void handleExposeAdb(OutputStream out, String body, boolean isRemoteRequest)
            throws Exception {
        boolean enabled;
        try {
            JSONObject json = new JSONObject(body);
            if (!(json.opt("enabled") instanceof Boolean)) throw new IllegalArgumentException();
            enabled = json.getBoolean("enabled");
        } catch (Exception e) {
            sendError(out, 400, Messages.get("errors.wireguard_body_required"));
            return;
        }
        if (isRemoteRequest && enabled) {
            sendError(out, 403,
                    "L1 security policy: remote ADB exposure can only be enabled on the vehicle");
            return;
        }
        try {
            WireGuardStore.setAdbExposed(enabled);
            boolean restarted = false;
            if (isRemoteRequest && !enabled && WireGuardStore.isRunning()) {
                restarted = WireGuardStore.restartRunningWgproxyAsync();
            }
            logger.info("WireGuard ADB exposure " + (enabled ? "enabled" : "disabled")
                    + (isRemoteRequest ? " (remote)" : " (local)")
                    + (restarted ? " [wgproxy restart scheduled]" : ""));
            JSONObject r = new JSONObject();
            r.put("success", true);
            r.put("expose_adb", enabled);
            r.put("restarted", restarted);
            HttpResponse.sendJsonNoCors(out, r.toString());
        } catch (Exception e) {
            logger.error("WireGuard ADB expose flag failed: " + e.getMessage());
            sendError(out, 500, Messages.get("errors.wireguard_save_failed", e.getMessage()));
        }
    }

    private static void handleGet(OutputStream out) throws Exception {
        WireGuardConfig.Summary summary = WireGuardStore.readSummary();
        JSONObject status = WireGuardStore.readStatus();
        JSONObject r = new JSONObject();
        r.put("configured", WireGuardStore.hasConfig());
        r.put("summary", summary != null ? summary.toJson() : JSONObject.NULL);
        r.put("running", WireGuardStore.isRunning());
        r.put("expose_dashboard", WireGuardStore.isDashboardExposed());
        r.put("expose_adb", WireGuardStore.isAdbExposed());
        r.put("status", status != null ? status : JSONObject.NULL);
        HttpResponse.sendJsonNoCors(out, r.toString());
    }

    private static void handleSave(OutputStream out, String body) throws Exception {
        String text;
        try {
            text = new JSONObject(body).optString("config", "");
        } catch (Exception e) {
            text = "";
        }
        if (text.isEmpty()) {
            sendError(out, 400, Messages.get("errors.wireguard_body_required"));
            return;
        }
        try {
            WireGuardConfig.Summary summary = WireGuardStore.save(text);
            logger.info("WireGuard config saved (" + summary.peerCount + " peer(s))");
            JSONObject r = new JSONObject();
            r.put("success", true);
            r.put("summary", summary.toJson());
            HttpResponse.sendJsonNoCors(out, r.toString());
        } catch (IllegalArgumentException e) {
            // Validation message only; it never echoes config contents beyond a line number.
            sendError(out, 400, e.getMessage());
        } catch (Exception e) {
            logger.error("WireGuard config save failed: " + e.getMessage());
            sendError(out, 500, Messages.get("errors.wireguard_save_failed", e.getMessage()));
        }
    }

    private static void handleDelete(OutputStream out) throws Exception {
        if (WireGuardStore.delete()) {
            logger.info("WireGuard config deleted");
            HttpResponse.sendJsonNoCors(out, "{\"success\":true}");
        } else {
            sendError(out, 500, Messages.get("errors.wireguard_delete_failed"));
        }
    }

    private static void sendError(OutputStream out, int status, String message) throws Exception {
        JSONObject r = new JSONObject();
        r.put("success", false);
        r.put("error", message);
        HttpResponse.sendJsonNoCors(out, status, r.toString());
    }
}
