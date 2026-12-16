package com.overdrive.app.daemon;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.overdrive.app.daemon.proxy.ProxyConfiguration;
import java.net.InetAddress;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

/**
 * The daemon config is built from the user's own node store: with no custom
 * node configured it is null (never a hardcoded third-party node), and every
 * generated config keeps loopback destinations off the direct outbound.
 */
public class GlobalProxyDaemonConfigTest {

    @Test
    public void daemonConfigIsNullWithoutCustomNodes() {
        // A unit-test machine has no /data/local/tmp/.proxy/proxy_nodes.json, so
        // there is no usable node: the daemon must return null instead of
        // falling back to a built-in third-party server.
        assertNull("no hardcoded third-party node may be emitted",
                GlobalProxyDaemon.buildConfig());
    }

    @Test
    public void daemonConfigNeverSendsLoopbackDirect() throws Exception {
        String config = GlobalProxyDaemon.buildConfig();
        if (config == null) return; // expected on a machine with no node store
        JSONObject root = new JSONObject(config);
        JSONArray rules = root.getJSONObject("route").getJSONArray("rules");

        JSONObject first = rules.getJSONObject(0);
        assertEquals("block", first.getString("outbound"));
        String cidrs = first.getJSONArray("ip_cidr").toString();
        assertTrue(cidrs.contains("\"127.0.0.0/8\""));
        assertTrue(cidrs.contains("\"::1/128\""));

        assertNoLoopbackDirect(rules);
        assertTrue(rules.toString().contains("\"192.168.0.0/16\""));
    }

    @Test
    public void sharedProxyConfigNeverSendsLoopbackDirect() throws Exception {
        assertNoLoopbackDirect(new JSONObject(ProxyConfiguration.createConfig())
                .getJSONObject("route").getJSONArray("rules"));
        assertNoLoopbackDirect(new JSONObject(ProxyConfiguration.createConfig("127.0.0.1", 8121, "192.168.43.1"))
                .getJSONObject("route").getJSONArray("rules"));
    }

    @Test
    public void loopbackCoverageCheckSeesWideRanges() throws Exception {
        assertTrue(coversLoopback("0.0.0.0/0"));
        assertTrue(coversLoopback("::/0"));
        assertFalse(coversLoopback("10.0.0.0/8"));
    }

    private static void assertNoLoopbackDirect(JSONArray rules) throws Exception {
        for (int i = 0; i < rules.length(); i++) {
            JSONObject rule = rules.getJSONObject(i);
            JSONArray cidrs = rule.optJSONArray("ip_cidr");
            if (!"direct".equals(rule.optString("outbound")) || cidrs == null) continue;
            for (int j = 0; j < cidrs.length(); j++) {
                assertFalse(cidrs.getString(j), coversLoopback(cidrs.getString(j)));
            }
        }
    }

    private static boolean coversLoopback(String cidr) throws Exception {
        String[] parts = cidr.split("/");
        byte[] net = InetAddress.getByName(parts[0]).getAddress();
        byte[] lo = InetAddress.getByName(net.length == 4 ? "127.0.0.1" : "::1").getAddress();
        int bits = parts.length > 1 ? Integer.parseInt(parts[1]) : net.length * 8;
        for (int i = 0; i < bits; i++) {
            int mask = 0x80 >> (i % 8);
            if ((net[i / 8] & mask) != (lo[i / 8] & mask)) return false;
        }
        return true;
    }
}
