package com.overdrive.app.server;

import com.overdrive.app.config.SecurityConfig;
import com.overdrive.app.daemon.GlobalProxyDaemon;
import com.overdrive.app.logging.DaemonLogger;
import com.overdrive.app.proxy.ProxyNodeStore;
import com.overdrive.app.proxy.ProxyStoreState;
import com.overdrive.app.proxy.ProxySubscription;
import com.overdrive.app.proxy.SingboxConfigBuilder;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.OutputStream;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import kotlin.Pair;

/**
 * Custom proxy (multi-protocol / multi-node / subscription) API.
 *
 * <p>Runs in the UID-2000 daemon process, which owns both the proxy node store
 * (/data/local/tmp/.proxy/proxy_nodes.json) and the sing-box process. Every
 * response is redacted: node credentials, subscription URL tokens and the raw
 * config body never leave the daemon.
 *
 * <p>Remote-control policy (three-tier gateway, L2):
 * <ul>
 *   <li>{@code GET /api/proxy}, {@code GET /api/proxy/state} — read-only, always
 *       allowed locally and remotely.</li>
 *   <li>{@code POST /api/proxy/stop} — always allowed locally and remotely
 *       (L2 one-way止血: a remote caller may always shut the proxy down).</li>
 *   <li>Everything else — a remote request needs BOTH the L1 master switch and
 *       the {@code remoteAllowProxyControl} grant, otherwise HTTP 403.</li>
 * </ul>
 */
public class ProxyApiHandler {

    private static final String TAG = "ProxyApiHandler";
    private static final DaemonLogger logger = DaemonLogger.getInstance(TAG);

    private static final String L2_DENIED =
            "L2 security policy: remote proxy control is not authorized on the vehicle";

    /**
     * @return true if handled
     */
    public static boolean handle(String method, String path, String body, OutputStream out,
                                 boolean isRemoteRequest) throws Exception {
        int q = path.indexOf('?');
        String p = q >= 0 ? path.substring(0, q) : path;
        String m = method == null ? "" : method.trim().toUpperCase(Locale.ROOT);

        // ---- read-only state (local + remote) ----
        if (p.equals("/api/proxy") || p.equals("/api/proxy/state")) {
            if (m.equals("GET")) {
                handleState(out, isRemoteRequest);
            } else {
                sendError(out, 405, "Method not allowed");
            }
            return true;
        }

        // ---- one-way止血: remote stop is always allowed ----
        if (p.equals("/api/proxy/stop")) {
            if (m.equals("POST")) {
                handleStop(out, isRemoteRequest);
            } else {
                sendError(out, 405, "Method not allowed");
            }
            return true;
        }

        boolean known = p.equals("/api/proxy/nodes")
                || p.equals("/api/proxy/subscriptions")
                || p.equals("/api/proxy/subscriptions/refresh")
                || p.equals("/api/proxy/select")
                || p.equals("/api/proxy/raw")
                || p.equals("/api/proxy/test")
                || p.equals("/api/proxy/start");
        if (!known) {
            sendError(out, 404, "Unknown proxy endpoint");
            return true;
        }

        // ---- L2 gate: every config-changing endpoint ----
        if (denyRemoteProxyControl(out, isRemoteRequest)) return true;

        if (p.equals("/api/proxy/nodes")) {
            if (m.equals("POST")) {
                handleAddNodes(out, body);
            } else if (m.equals("DELETE")) {
                handleDeleteNodes(out, body);
            } else {
                sendError(out, 405, "Method not allowed");
            }
            return true;
        }

        if (p.equals("/api/proxy/subscriptions")) {
            if (m.equals("POST")) {
                handleAddSubscription(out, body);
            } else if (m.equals("DELETE")) {
                handleDeleteSubscription(out, body);
            } else {
                sendError(out, 405, "Method not allowed");
            }
            return true;
        }

        if (p.equals("/api/proxy/subscriptions/refresh")) {
            if (m.equals("POST")) {
                handleRefreshSubscriptions(out, body);
            } else {
                sendError(out, 405, "Method not allowed");
            }
            return true;
        }

        if (p.equals("/api/proxy/select")) {
            if (m.equals("POST")) {
                handleSelect(out, body);
            } else {
                sendError(out, 405, "Method not allowed");
            }
            return true;
        }

        if (p.equals("/api/proxy/raw")) {
            if (m.equals("POST")) {
                handleRaw(out, body);
            } else {
                sendError(out, 405, "Method not allowed");
            }
            return true;
        }

        if (p.equals("/api/proxy/test")) {
            if (m.equals("POST")) {
                handleTest(out, body);
            } else {
                sendError(out, 405, "Method not allowed");
            }
            return true;
        }

        if (p.equals("/api/proxy/start")) {
            if (m.equals("POST")) {
                handleStart(out);
            } else {
                sendError(out, 405, "Method not allowed");
            }
            return true;
        }

        sendError(out, 404, "Unknown proxy endpoint");
        return true;
    }

    // ==================== L2 remote gate ====================

    /**
     * A remote caller may only change the proxy configuration when the L1 master
     * switch AND the {@code remoteAllowProxyControl} grant are both enabled.
     */
    private static boolean denyRemoteProxyControl(OutputStream out, boolean isRemoteRequest)
            throws Exception {
        if (isRemoteRequest
                && !(SecurityConfig.isRemoteControlMasterEnabled()
                && SecurityConfig.isRemoteAllowProxyControl())) {
            sendError(out, 403, L2_DENIED);
            return true;
        }
        return false;
    }

    // ==================== Handlers ====================

    private static void handleState(OutputStream out, boolean isRemoteRequest) throws Exception {
        JSONObject r = new JSONObject();
        r.put("success", true);
        r.put("isRemoteRequest", isRemoteRequest);
        r.put("running", GlobalProxyDaemon.isSingboxRunning());
        r.put("hasBinary", GlobalProxyDaemon.hasSingboxBinary());
        r.put("hasUsableConfig", ProxyNodeStore.hasUsableConfig());
        r.put("listenHost", SingboxConfigBuilder.LISTEN_HOST);
        r.put("listenPort", SingboxConfigBuilder.LISTEN_PORT);
        r.put("state", ProxyNodeStore.toRedactedSummaryJson());
        HttpResponse.sendJsonNoCors(out, r.toString());
    }

    private static void handleStop(OutputStream out, boolean isRemoteRequest) throws Exception {
        GlobalProxyDaemon.stopSingboxOnly();
        logger.info("Proxy stopped" + (isRemoteRequest ? " (remote)" : " (local)"));
        JSONObject r = new JSONObject();
        r.put("success", true);
        r.put("running", false);
        HttpResponse.sendJsonNoCors(out, r.toString());
    }

    private static void handleAddNodes(OutputStream out, String body) throws Exception {
        JSONObject json = parseBody(body);
        if (json == null) {
            sendError(out, 400, "Request body must be valid JSON");
            return;
        }
        String text = optString(json, "text");
        if (text.isEmpty()) {
            sendError(out, 400, "Field \"text\" is required");
            return;
        }

        int added;
        try {
            Pair<Integer, ProxyStoreState> result = ProxyNodeStore.addManualNodes(text);
            Integer first = result == null ? null : result.getFirst();
            added = first == null ? 0 : first;
        } catch (Throwable t) {
            logger.error("Add manual nodes failed: " + t.getMessage());
            sendError(out, 500, "Failed to parse the supplied nodes");
            return;
        }
        if (added <= 0) {
            sendError(out, 400, "No supported proxy nodes found (or they are already configured)");
            return;
        }

        JSONObject r = new JSONObject();
        r.put("success", true);
        r.put("added", added);
        r.put("state", ProxyNodeStore.toRedactedSummaryJson());
        HttpResponse.sendJsonNoCors(out, r.toString());
    }

    private static void handleDeleteNodes(OutputStream out, String body) throws Exception {
        JSONObject json = parseBody(body);
        if (json == null) {
            sendError(out, 400, "Request body must be valid JSON");
            return;
        }

        boolean removed;
        if (json.optBoolean("clearAll", false)) {
            ProxyNodeStore.clearManualNodes();
            removed = true;
        } else {
            String id = optString(json, "id");
            if (id.isEmpty()) {
                sendError(out, 400, "Field \"id\" is required (or set clearAll to true)");
                return;
            }
            removed = ProxyNodeStore.removeManualNode(id);
        }

        JSONObject r = new JSONObject();
        r.put("success", true);
        r.put("removed", removed);
        r.put("state", ProxyNodeStore.toRedactedSummaryJson());
        HttpResponse.sendJsonNoCors(out, r.toString());
    }

    private static void handleAddSubscription(OutputStream out, String body) throws Exception {
        JSONObject json = parseBody(body);
        if (json == null) {
            sendError(out, 400, "Request body must be valid JSON");
            return;
        }
        String url = optString(json, "url");
        if (url.isEmpty() || !(url.startsWith("http://") || url.startsWith("https://"))) {
            sendError(out, 400, "Field \"url\" is required and must start with http:// or https://");
            return;
        }
        String name = optString(json, "name");
        boolean refreshNow = json.optBoolean("refreshNow", true);

        String subscriptionId;
        try {
            ProxySubscription sub = ProxyNodeStore.addOrUpdateSubscription(name, url);
            subscriptionId = sub == null || sub.getId() == null ? "" : sub.getId();
        } catch (Throwable t) {
            logger.error("Save subscription failed: " + t.getMessage());
            sendError(out, 500, "Failed to save the subscription");
            return;
        }

        // A failed refresh never discards the subscription that was just saved:
        // the error is reported alongside it.
        boolean refreshOk = false;
        int refreshCount = 0;
        String refreshError = "";
        if (refreshNow && !subscriptionId.isEmpty()) {
            try {
                JSONObject outcome = ProxyNodeStore.refreshSubscription(subscriptionId).toJson();
                refreshOk = outcome.optBoolean("ok", false);
                refreshCount = outcome.optInt("nodeCount", 0);
                refreshError = outcome.optString("error", "");
            } catch (Throwable t) {
                refreshError = t.getMessage() == null ? "subscription refresh failed" : t.getMessage();
            }
        }

        JSONObject r = new JSONObject();
        r.put("success", true);
        r.put("subscriptionId", subscriptionId);
        r.put("refreshOk", refreshOk);
        r.put("refreshCount", refreshCount);
        r.put("refreshError", refreshError);
        r.put("state", ProxyNodeStore.toRedactedSummaryJson());
        HttpResponse.sendJsonNoCors(out, r.toString());
    }

    private static void handleDeleteSubscription(OutputStream out, String body) throws Exception {
        JSONObject json = parseBody(body);
        if (json == null) {
            sendError(out, 400, "Request body must be valid JSON");
            return;
        }
        String id = optString(json, "id");
        if (id.isEmpty()) {
            sendError(out, 400, "Field \"id\" is required");
            return;
        }

        boolean removed = ProxyNodeStore.removeSubscription(id);
        JSONObject r = new JSONObject();
        r.put("success", true);
        r.put("removed", removed);
        r.put("state", ProxyNodeStore.toRedactedSummaryJson());
        HttpResponse.sendJsonNoCors(out, r.toString());
    }

    private static void handleRefreshSubscriptions(OutputStream out, String body) throws Exception {
        JSONObject json = parseBody(body);
        String id = json == null ? "" : optString(json, "id");

        JSONArray results = new JSONArray();
        if (id.isEmpty()) {
            // No id (or an empty one): refresh every configured subscription.
            ProxyStoreState state = ProxyNodeStore.load();
            List<ProxySubscription> subscriptions = state == null ? null : state.getSubscriptions();
            if (subscriptions != null) {
                for (ProxySubscription sub : subscriptions) {
                    String subId = sub == null ? null : sub.getId();
                    if (subId == null || subId.isEmpty()) continue;
                    results.put(ProxyNodeStore.refreshSubscription(subId).toJson());
                }
            }
        } else {
            results.put(ProxyNodeStore.refreshSubscription(id).toJson());
        }

        JSONObject r = new JSONObject();
        r.put("success", true);
        r.put("results", results);
        r.put("state", ProxyNodeStore.toRedactedSummaryJson());
        HttpResponse.sendJsonNoCors(out, r.toString());
    }

    private static void handleSelect(OutputStream out, String body) throws Exception {
        JSONObject json = parseBody(body);
        if (json == null) {
            sendError(out, 400, "Request body must be valid JSON");
            return;
        }
        String mode = ProxyNodeStore.normalizeMode(optString(json, "mode"));
        if (mode == null) {
            sendError(out, 400, "Field \"mode\" must be one of: auto, manual, raw");
            return;
        }

        ProxyStoreState current = ProxyNodeStore.load();
        if (current == null) {
            sendError(out, 500, "Failed to read the proxy node store");
            return;
        }

        String selectedNodeId = current.getSelectedNodeId();
        if (json.has("nodeId")) {
            selectedNodeId = optString(json, "nodeId");
        }

        String urlTestUrl = current.getUrlTestUrl();
        if (json.has("urlTestUrl")) {
            String v = optString(json, "urlTestUrl");
            if (!v.isEmpty()) {
                if (!(v.startsWith("http://") || v.startsWith("https://"))) {
                    sendError(out, 400, "Field \"urlTestUrl\" must start with http:// or https://");
                    return;
                }
                urlTestUrl = v;
            }
        }

        String urlTestInterval = current.getUrlTestInterval();
        if (json.has("urlTestInterval")) {
            String v = optString(json, "urlTestInterval");
            if (!v.isEmpty()) {
                if (!v.matches("^\\d+(s|m|h)$")) {
                    sendError(out, 400, "Field \"urlTestInterval\" must look like 30s, 3m or 1h");
                    return;
                }
                urlTestInterval = v;
            }
        }

        int urlTestTolerance = current.getUrlTestTolerance();
        if (json.has("urlTestTolerance")) {
            int v = json.optInt("urlTestTolerance", urlTestTolerance);
            if (v < 0 || v > 60000) {
                sendError(out, 400, "Field \"urlTestTolerance\" must be between 0 and 60000");
                return;
            }
            urlTestTolerance = v;
        }

        ProxyStoreState next = new ProxyStoreState(
                mode,
                selectedNodeId,
                urlTestUrl,
                urlTestInterval,
                urlTestTolerance,
                current.getManualNodes(),
                current.getSubscriptions(),
                current.getSubscriptionNodes(),
                current.getRawConfig());
        if (!ProxyNodeStore.save(next)) {
            sendError(out, 500, "Failed to persist the proxy state");
            return;
        }

        // Hot reload: only touch a running sing-box, never start one implicitly.
        boolean restarted = false;
        boolean wasRunning = GlobalProxyDaemon.isSingboxRunning();
        if (wasRunning) {
            restarted = GlobalProxyDaemon.startOrReloadFromStore();
        }

        JSONObject r = new JSONObject();
        r.put("success", true);
        r.put("restarted", restarted);
        r.put("running", GlobalProxyDaemon.isSingboxRunning());
        r.put("state", ProxyNodeStore.toRedactedSummaryJson());
        HttpResponse.sendJsonNoCors(out, r.toString());
    }

    private static void handleRaw(OutputStream out, String body) throws Exception {
        JSONObject json = parseBody(body);
        if (json == null) {
            sendError(out, 400, "Request body must be valid JSON");
            return;
        }
        String config = json.optString("config", "");

        if (config.trim().isEmpty()) {
            // Empty config clears the stored raw config.
            ProxyStoreState current = ProxyNodeStore.load();
            if (current == null) {
                sendError(out, 500, "Failed to read the proxy node store");
                return;
            }
            ProxyStoreState next = new ProxyStoreState(
                    current.getMode(),
                    current.getSelectedNodeId(),
                    current.getUrlTestUrl(),
                    current.getUrlTestInterval(),
                    current.getUrlTestTolerance(),
                    current.getManualNodes(),
                    current.getSubscriptions(),
                    current.getSubscriptionNodes(),
                    "");
            if (!ProxyNodeStore.save(next)) {
                sendError(out, 500, "Failed to clear the raw config");
                return;
            }
        } else {
            String invalid = SingboxConfigBuilder.validateRawConfig(config);
            if (invalid != null) {
                // The message never echoes config contents (which may hold credentials).
                sendError(out, 400, invalid);
                return;
            }
            String saveError = ProxyNodeStore.saveRawConfig(config);
            if (saveError != null) {
                sendError(out, 500, saveError);
                return;
            }
        }

        JSONObject r = new JSONObject();
        r.put("success", true);
        r.put("state", ProxyNodeStore.toRedactedSummaryJson());
        HttpResponse.sendJsonNoCors(out, r.toString());
    }

    private static void handleTest(OutputStream out, String body) throws Exception {
        JSONObject json = parseBody(body);
        int timeoutMs = 3000;
        if (json != null && json.has("timeoutMs")) {
            timeoutMs = json.optInt("timeoutMs", 3000);
        }
        timeoutMs = Math.max(500, Math.min(8000, timeoutMs));

        Map<String, Integer> latencies = ProxyNodeStore.probeNodeLatencies(timeoutMs);
        JSONObject lat = new JSONObject();
        if (latencies != null) {
            for (Map.Entry<String, Integer> e : latencies.entrySet()) {
                Integer value = e.getValue();
                lat.put(e.getKey(), value == null ? -1 : value);
            }
        }

        JSONObject r = new JSONObject();
        r.put("success", true);
        r.put("latencies", lat);
        r.put("state", ProxyNodeStore.toRedactedSummaryJson());
        HttpResponse.sendJsonNoCors(out, r.toString());
    }

    private static void handleStart(OutputStream out) throws Exception {
        if (!ProxyNodeStore.hasUsableConfig()) {
            sendError(out, 400,
                    "No proxy nodes or subscription configured. Add custom nodes or a subscription first.");
            return;
        }
        if (!GlobalProxyDaemon.hasSingboxBinary()) {
            sendError(out, 500,
                    "sing-box binary is not installed at /data/local/tmp/sing-box. "
                            + "Start the proxy daemon once on the vehicle to extract it.");
            return;
        }

        boolean ok = GlobalProxyDaemon.startOrReloadFromStore();
        JSONObject r = new JSONObject();
        r.put("success", ok);
        r.put("running", GlobalProxyDaemon.isSingboxRunning());
        if (ok) {
            HttpResponse.sendJsonNoCors(out, r.toString());
        } else {
            HttpResponse.sendJsonNoCors(out, 500, r.toString());
        }
    }

    // ==================== Helpers ====================

    private static JSONObject parseBody(String body) {
        if (body == null) return new JSONObject();
        String text = body.trim();
        if (text.isEmpty()) return new JSONObject();
        try {
            return new JSONObject(text);
        } catch (Throwable t) {
            return null;
        }
    }

    private static String optString(JSONObject o, String key) {
        if (o == null) return "";
        Object v = o.opt(key);
        if (v == null || v == JSONObject.NULL) return "";
        return v.toString().trim();
    }

    private static void sendError(OutputStream out, int status, String message) throws Exception {
        JSONObject r = new JSONObject();
        r.put("success", false);
        r.put("error", message);
        HttpResponse.sendJsonNoCors(out, status, r.toString());
    }
}
