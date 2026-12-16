package com.overdrive.app.server;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.overdrive.app.logging.DaemonLogger;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

/**
 * Three-tier remote-control gateway coverage for {@link SecurityApiHandler} and the L2
 * proxy gate in {@link ProxyApiHandler}.
 *
 * <p>Everything a remote caller can attempt is driven through the real {@code handle(...)}
 * entry points with a {@link ByteArrayOutputStream} sink and the HTTP status line is read
 * back from the bytes that were written.
 *
 * <p>Two branches read the persisted {@code security} section through
 * {@code SecurityConfig} -> {@code UnifiedConfigManager} (Android {@code Process}/{@code Log}),
 * which is not available in a plain JVM unit test: the remote "enable a parked force-kill
 * switch" and "enable analytics" gates, and the remote proxy-control gate. Those gates are
 * pinned at the source level (the same convention as the other contract tests here) so the
 * master+grant requirement and the 403 response cannot drift.
 */
public class SecurityApiHandlerTest {

    private DaemonLogger.Config previousLogConfig;

    @Before
    public void muteLogger() {
        previousLogConfig = DaemonLogger.getConfig();
        DaemonLogger.configure(DaemonLogger.Config.defaults()
                .withConsoleLog(false).withFileLog(false).withStdoutLog(false));
    }

    @After
    public void restoreLogger() {
        DaemonLogger.configure(previousLogConfig);
    }

    // ==================== SecurityApiHandler: L1 (one-way stop-the-bleeding) ====================

    @Test
    public void remoteCannotEnableAnyL1CriticalKey() throws Exception {
        String[] keys = {
                "adbRecoveryEnabled",
                "remoteControlMasterEnabled",
                "wireguardExposeAdb",
                "tailscaleAdbEnabled",
        };
        for (String key : keys) {
            String response = postSecurity(update(key, true), true);
            assertEquals(key + " must be denied to a remote caller", "403", status(response));
            JSONObject json = new JSONObject(body(response));
            assertFalse(key, json.getBoolean("success"));
            assertTrue(key, json.getString("error").contains("L1 security policy"));
        }
    }

    @Test
    public void remoteCannotOpenHttpBindLocalOnly() throws Exception {
        String response = postSecurity(update("httpBindLocalOnly", false), true);
        assertEquals("403", status(response));
        JSONObject json = new JSONObject(body(response));
        assertFalse(json.getBoolean("success"));
        assertTrue(json.getString("error").contains("remote cannot disable httpBindLocalOnly"));
    }

    @Test
    public void remoteCannotEnableAnyL2AuthorizationGrant() throws Exception {
        String[] keys = {
                "remoteAllowVehicleControl",
                "remoteAllowCabinAudio",
                "remoteAllowRemoteDevView",
                "remoteAllowParkedKillConfig",
                "remoteAllowProxyControl",
        };
        for (String key : keys) {
            String response = postSecurity(update(key, true), true);
            assertEquals(key + " must be denied to a remote caller", "403", status(response));
            JSONObject json = new JSONObject(body(response));
            assertFalse(key, json.getBoolean("success"));
            assertTrue(key, json.getString("error").contains("L2 security policy"));
        }
    }

    @Test
    public void remoteCannotEditHttpAllowedIps() throws Exception {
        String response = postSecurity(
                update("httpAllowedIps", new JSONArray().put("192.168.1.50")), true);
        assertEquals("403", status(response));
        JSONObject json = new JSONObject(body(response));
        assertFalse(json.getBoolean("success"));
        assertTrue(json.getString("error").contains("remote cannot modify httpAllowedIps"));
    }

    @Test
    public void queryStringDoesNotBypassTheUpdateGate() throws Exception {
        String response = postSecurity("/api/security/update?remote=0",
                update("adbRecoveryEnabled", true), true);
        assertEquals("403", status(response));
    }

    // ==================== SecurityApiHandler: request validation ====================

    @Test
    public void invalidJsonAndMalformedUpdatesReturn400() throws Exception {
        String invalidJson = postSecurity("{not json", true);
        assertEquals("400", status(invalidJson));
        assertTrue(body(invalidJson).contains("Invalid JSON body"));

        assertEquals("400", status(postSecurity("", false)));

        String missingKey = postSecurity("{}", true);
        assertEquals("400", status(missingKey));
        assertTrue(body(missingKey).contains("Missing key"));

        String unknownKey = postSecurity(update("nope", true), true);
        assertEquals("400", status(unknownKey));
        assertTrue(body(unknownKey).contains("Unknown key"));

        String missingValue = postSecurity("{\"key\":\"adbRecoveryEnabled\"}", true);
        assertEquals("400", status(missingValue));
        assertTrue(body(missingValue).contains("Missing value"));
    }

    @Test
    public void nonBooleanValuesAreRejectedBeforeAnyPolicyCheck() throws Exception {
        String[] keys = {
                "adbRecoveryEnabled",
                "httpBindLocalOnly",
                "remoteControlMasterEnabled",
                "wireguardExposeAdb",
                "tailscaleAdbEnabled",
                "remoteAllowVehicleControl",
                "remoteAllowCabinAudio",
                "remoteAllowRemoteDevView",
                "remoteAllowParkedKillConfig",
                "remoteAllowProxyControl",
                "parkedKillAutovoice",
                "analyticsEnabled",
        };
        for (String key : keys) {
            String response = postSecurity(update(key, "true"), true);
            assertEquals(key, "400", status(response));
            assertTrue(key, body(response).contains("must be a boolean"));
        }
    }

    @Test
    public void unknownRoutesAreNotHandled() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        assertFalse(SecurityApiHandler.handle("GET", "/api/security/nope", "", out, true));
        assertFalse(SecurityApiHandler.handle("DELETE", "/api/security/update", "", out, true));
        assertFalse(SecurityApiHandler.handle("POST", "/api/security", "{}", out, false));
        assertFalse(SecurityApiHandler.handle("GET", "/api/security/update", "", out, false));
        assertEquals(0, out.size());
    }

    // ==================== SecurityApiHandler: tier policy ====================

    @Test
    public void tierPolicyListsEveryGatedKey() throws Exception {
        Method build = SecurityApiHandler.class.getDeclaredMethod("buildTierPolicy");
        build.setAccessible(true);
        JSONObject policy = (JSONObject) build.invoke(null);

        assertEquals(new LinkedHashSet<>(Arrays.asList(
                        "adbRecoveryEnabled", "httpBindLocalOnly", "remoteControlMasterEnabled",
                        "wireguardExposeAdb", "tailscaleAdbEnabled")),
                names(policy.getJSONArray("L1")));
        assertEquals(new LinkedHashSet<>(Arrays.asList(
                        "remoteAllowVehicleControl", "remoteAllowCabinAudio",
                        "remoteAllowRemoteDevView", "remoteAllowParkedKillConfig",
                        "remoteAllowProxyControl", "httpAllowedIps")),
                names(policy.getJSONArray("L2Authorization")));
        assertEquals(new LinkedHashSet<>(Arrays.asList(
                        "parkedKillAutovoice", "parkedKillMinikaraoke", "parkedStatusbarSlim",
                        "parkedKillAmapAuto", "parkedKillKuwoCar", "parkedKillTelenav")),
                names(policy.getJSONArray("L2ParkedKill")));
        assertEquals(new LinkedHashSet<>(Arrays.asList("analyticsEnabled")),
                names(policy.getJSONArray("L3")));
    }

    @Test
    public void parkedKillAndAnalyticsGatesRequireTheL1Master() throws Exception {
        String src = read("app/src/main/java/com/overdrive/app/server/SecurityApiHandler.java");

        int parkedStart = src.indexOf("private static void handleParkedKillUpdate(");
        int parkedEnd = src.indexOf("// ---- L3 ----", parkedStart);
        assertTrue(parkedStart >= 0 && parkedEnd > parkedStart);
        String parked = src.substring(parkedStart, parkedEnd);
        // Turning a parked force-kill switch ON remotely needs the master AND the grant.
        assertTrue(parked.contains("if (isRemoteRequest && v"));
        assertTrue(parked.contains("!(SecurityConfig.isRemoteControlMasterEnabled()"));
        assertTrue(parked.contains("&& SecurityConfig.isRemoteAllowParkedKillConfig())"));
        assertTrue(parked.contains("\"L2 security policy: remote cannot enable \" + key"));
        // Turning one OFF is never gated on the remote switches (only v == true is denied).
        assertFalse(parked.contains("if (isRemoteRequest && !v"));

        int analyticsStart = src.indexOf("private static void handleAnalyticsUpdate(");
        int analyticsEnd = src.indexOf("// ==================== Tailscale remote ADB", analyticsStart);
        assertTrue(analyticsStart >= 0 && analyticsEnd > analyticsStart);
        String analytics = src.substring(analyticsStart, analyticsEnd);
        assertTrue(analytics.contains(
                "if (isRemoteRequest && v && !SecurityConfig.isRemoteControlMasterEnabled())"));
        assertTrue(analytics.contains(
                "L3 security policy: remote cannot enable analytics without the L1 master switch"));

        // Every policy denial leaves as HTTP 403 through the shared helper.
        int denyStart = src.indexOf("private static void deny(OutputStream out, String message)");
        int denyEnd = src.indexOf("private static void sendError(", denyStart);
        assertTrue(denyStart >= 0 && denyEnd > denyStart);
        String deny = src.substring(denyStart, denyEnd);
        assertTrue(deny.contains("r.put(\"success\", false)"));
        assertTrue(deny.contains("HttpResponse.sendJsonNoCors(out, 403, r.toString())"));
    }

    // ==================== ProxyApiHandler: L2 gate and one-way stop ====================

    @Test
    public void remoteProxyMutationsSitBehindTheL2Gate() throws Exception {
        String src = read("app/src/main/java/com/overdrive/app/server/ProxyApiHandler.java");

        int gateStart = src.indexOf("private static boolean denyRemoteProxyControl(");
        int gateEnd = src.indexOf("// ==================== Handlers", gateStart);
        assertTrue(gateStart >= 0 && gateEnd > gateStart);
        String gate = src.substring(gateStart, gateEnd);
        assertTrue(gate.contains("if (isRemoteRequest"));
        assertTrue(gate.contains("!(SecurityConfig.isRemoteControlMasterEnabled()"));
        assertTrue(gate.contains("&& SecurityConfig.isRemoteAllowProxyControl())"));
        assertTrue(gate.contains("sendError(out, 403, L2_DENIED)"));
        assertTrue(src.contains(
                "L2 security policy: remote proxy control is not authorized on the vehicle"));

        // Ordering: read-only state, then the always-allowed stop, then the L2 gate, and only
        // then every configuration-changing endpoint.
        int stateBranch = src.indexOf("if (p.equals(\"/api/proxy\") || p.equals(\"/api/proxy/state\"))");
        int stopBranch = src.indexOf("if (p.equals(\"/api/proxy/stop\"))");
        int gateCall = src.indexOf("if (denyRemoteProxyControl(out, isRemoteRequest)) return true;");
        assertTrue(stateBranch >= 0 && stopBranch > stateBranch);
        assertTrue(gateCall > stopBranch);
        String[] gatedRoutes = {
                "/api/proxy/nodes",
                "/api/proxy/subscriptions",
                "/api/proxy/select",
                "/api/proxy/raw",
                "/api/proxy/test",
                "/api/proxy/start",
        };
        for (String route : gatedRoutes) {
            int branch = src.indexOf("if (p.equals(\"" + route + "\"))", gateCall);
            assertTrue(route + " must be handled after the L2 gate", branch > gateCall);
        }
    }

    @Test
    public void stopIsNeverDeniedForLocalOrRemoteCallers() throws Exception {
        String local = callProxy("POST", "/api/proxy/stop", "", false);
        assertEquals("200", status(local));
        JSONObject localJson = new JSONObject(body(local));
        assertTrue(localJson.getBoolean("success"));
        assertFalse(localJson.getBoolean("running"));

        String remote = callProxy("POST", "/api/proxy/stop", "", true);
        assertEquals("200", status(remote));
        JSONObject remoteJson = new JSONObject(body(remote));
        assertTrue(remoteJson.getBoolean("success"));
        assertFalse(remoteJson.getBoolean("running"));
    }

    @Test
    public void stopRejectsOtherMethods() throws Exception {
        assertEquals("405", status(callProxy("GET", "/api/proxy/stop", "", false)));
        assertEquals("405", status(callProxy("GET", "/api/proxy/stop", "", true)));
    }

    @Test
    public void proxyStateIsReadableLocallyAndRemotely() throws Exception {
        String local = callProxy("GET", "/api/proxy/state", "", false);
        assertEquals("200", status(local));
        JSONObject localJson = new JSONObject(body(local));
        assertTrue(localJson.getBoolean("success"));
        assertFalse(localJson.getBoolean("isRemoteRequest"));
        assertEquals("127.0.0.1", localJson.getString("listenHost"));
        assertEquals(8119, localJson.getInt("listenPort"));
        assertTrue(localJson.has("state"));

        String remote = callProxy("GET", "/api/proxy", "", true);
        assertEquals("200", status(remote));
        JSONObject remoteJson = new JSONObject(body(remote));
        assertTrue(remoteJson.getBoolean("success"));
        assertTrue(remoteJson.getBoolean("isRemoteRequest"));
        assertEquals("127.0.0.1", remoteJson.getString("listenHost"));
        assertEquals(8119, remoteJson.getInt("listenPort"));
    }

    @Test
    public void unknownProxyEndpointReturns404ForLocalAndRemoteCallers() throws Exception {
        assertEquals("404", status(callProxy("GET", "/api/proxy/nope", "", false)));
        assertEquals("404", status(callProxy("POST", "/api/proxy/nope", "{}", true)));
    }

    @Test
    public void localProxyRequestsAreValidatedBeforeAnythingIsPersisted() throws Exception {
        String noText = callProxy("POST", "/api/proxy/nodes", "{}", false);
        assertEquals("400", status(noText));
        assertTrue(new JSONObject(body(noText)).getString("error").contains("Field \"text\" is required"));

        String badJson = callProxy("POST", "/api/proxy/nodes", "{oops", false);
        assertEquals("400", status(badJson));
        assertTrue(new JSONObject(body(badJson)).getString("error").contains("Request body must be valid JSON"));

        String noUrl = callProxy("POST", "/api/proxy/subscriptions", "{}", false);
        assertEquals("400", status(noUrl));
        assertTrue(new JSONObject(body(noUrl)).getString("error").contains("Field \"url\" is required"));

        String badUrl = callProxy("POST", "/api/proxy/subscriptions", "{\"url\":\"ftp://x\"}", false);
        assertEquals("400", status(badUrl));

        String badMode = callProxy("POST", "/api/proxy/select", "{\"mode\":\"bogus\"}", false);
        assertEquals("400", status(badMode));
        assertTrue(new JSONObject(body(badMode)).getString("error").contains("Field \"mode\" must be one of"));

        String badInterval = callProxy("POST", "/api/proxy/select",
                "{\"mode\":\"auto\",\"urlTestInterval\":\"soon\"}", false);
        assertEquals("400", status(badInterval));
        assertTrue(new JSONObject(body(badInterval)).getString("error").contains("must look like"));

        String badTestUrl = callProxy("POST", "/api/proxy/select",
                "{\"mode\":\"auto\",\"urlTestUrl\":\"ftp://x\"}", false);
        assertEquals("400", status(badTestUrl));

        String badTolerance = callProxy("POST", "/api/proxy/select",
                "{\"mode\":\"auto\",\"urlTestTolerance\":60001}", false);
        assertEquals("400", status(badTolerance));

        String badRaw = callProxy("POST", "/api/proxy/raw", "{oops", false);
        assertEquals("400", status(badRaw));
        assertTrue(new JSONObject(body(badRaw)).getString("error").contains("Request body must be valid JSON"));

        assertEquals("405", status(callProxy("GET", "/api/proxy/nodes", "", false)));
    }

    @Test
    public void startRefusesWithoutAUsableConfigOrBinary() throws Exception {
        String response = callProxy("POST", "/api/proxy/start", "", false);
        String code = status(response);
        assertTrue("expected 400/500 without a configured node or sing-box binary, was " + code,
                "400".equals(code) || "500".equals(code));
        JSONObject json = new JSONObject(body(response));
        assertFalse(json.getBoolean("success"));
        String error = json.getString("error");
        assertTrue(error,
                error.contains("No proxy nodes or subscription configured")
                        || error.contains("sing-box binary is not installed"));
    }

    @Test
    public void probeReportsAnEmptyLatencyMapWithoutConfiguredNodes() throws Exception {
        String response = callProxy("POST", "/api/proxy/test", "{}", false);
        assertEquals("200", status(response));
        JSONObject json = new JSONObject(body(response));
        assertTrue(json.getBoolean("success"));
        assertTrue(json.has("latencies"));
        assertTrue(json.has("state"));
    }

    // ==================== helpers ====================

    private static String postSecurity(String body, boolean remote) throws Exception {
        return postSecurity("/api/security/update", body, remote);
    }

    private static String postSecurity(String path, String body, boolean remote) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        boolean handled = SecurityApiHandler.handle("POST", path, body, out, remote);
        assertTrue("POST " + path + " must be handled", handled);
        return out.toString(StandardCharsets.UTF_8.name());
    }

    private static String callProxy(String method, String path, String body, boolean remote)
            throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        boolean handled = ProxyApiHandler.handle(method, path, body, out, remote);
        assertTrue(method + " " + path + " must be handled", handled);
        return out.toString(StandardCharsets.UTF_8.name());
    }

    private static String update(String key, Object value) throws Exception {
        return new JSONObject().put("key", key).put("value", value).toString();
    }

    private static String status(String response) {
        int eol = response.indexOf("\r\n");
        String line = eol >= 0 ? response.substring(0, eol) : response;
        String[] parts = line.split(" ");
        return parts.length >= 2 ? parts[1] : "";
    }

    private static String body(String response) {
        int split = response.indexOf("\r\n\r\n");
        return split >= 0 ? response.substring(split + 4) : "";
    }

    private static Set<String> names(JSONArray array) {
        Set<String> out = new LinkedHashSet<>();
        for (int i = 0; i < array.length(); i++) {
            out.add(array.optString(i));
        }
        return out;
    }

    private static String read(String relativePath) throws Exception {
        Path current = Paths.get(System.getProperty("user.dir")).toAbsolutePath().normalize();
        while (current != null) {
            Path candidate = current.resolve(relativePath);
            if (Files.isRegularFile(candidate)) {
                return new String(Files.readAllBytes(candidate), StandardCharsets.UTF_8);
            }
            Path fromModule = current.resolve(relativePath.replaceFirst("^app/", ""));
            if (Files.isRegularFile(fromModule)) {
                return new String(Files.readAllBytes(fromModule), StandardCharsets.UTF_8);
            }
            current = current.getParent();
        }
        throw new AssertionError("Could not locate repository file: " + relativePath);
    }
}
