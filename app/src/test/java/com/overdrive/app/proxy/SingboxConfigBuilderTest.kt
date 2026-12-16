package com.overdrive.app.proxy

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Safety contract for [SingboxConfigBuilder]:
 *  - nothing configured / invalid raw config yields no config at all (never a hardcoded node),
 *  - the mixed inbound always binds 127.0.0.1:8119,
 *  - loopback destinations are blocked before every other rule, private ranges go direct,
 *  - auto mode builds a urltest group tagged `proxy`, manual mode pins the selected node,
 *  - raw mode only accepts loopback listeners and is emitted verbatim.
 */
class SingboxConfigBuilderTest {

    // ==================== empty / unusable state ====================

    @Test
    fun emptyStateOrEmptyRawConfigBuildsNothing() {
        assertNull(SingboxConfigBuilder.buildConfig(null))
        assertNull(SingboxConfigBuilder.buildConfig(ProxyStoreState()))
        assertNull(SingboxConfigBuilder.buildConfig(
            ProxyStoreState(mode = ProxyNodeStore.MODE_MANUAL, selectedNodeId = "missing")))
        assertNull(SingboxConfigBuilder.buildConfig(
            ProxyStoreState(mode = ProxyNodeStore.MODE_RAW, rawConfig = "")))
        assertNull(SingboxConfigBuilder.buildConfig(
            ProxyStoreState(mode = ProxyNodeStore.MODE_RAW, rawConfig = "not json")))
        assertNull(SingboxConfigBuilder.buildConfig(
            ProxyStoreState(mode = ProxyNodeStore.MODE_RAW, rawConfig = "{}")))
    }

    @Test
    fun unusableNodesAreSkippedAndAnAllBadStateBuildsNothing() {
        val notJson = ProxyNode(
            id = "bad", name = "bad", protocol = "vless", server = "h.example.com", port = 443,
            sourceId = "manual", rawUri = "", outboundJson = "not json")
        assertNull(SingboxConfigBuilder.buildConfig(
            ProxyStoreState(manualNodes = listOf(notJson))))

        val badPort = ProxyNode(
            id = "bad2", name = "bad2", protocol = "vless", server = "h.example.com", port = 0,
            sourceId = "manual", rawUri = "",
            outboundJson = JSONObject().put("type", "vless")
                .put("server", "h.example.com").put("server_port", 0).toString())
        assertNull(SingboxConfigBuilder.buildConfig(
            ProxyStoreState(manualNodes = listOf(badPort))))

        // One good node next to a bad one: only the good one survives, tagged as the proxy.
        val good = node("g", "vless", "good.example.com", 443) { put("uuid", "u") }
        val root = JSONObject(SingboxConfigBuilder.buildConfig(
            ProxyStoreState(manualNodes = listOf(notJson, good)))!!)
        val outbounds = root.getJSONArray("outbounds")
        assertEquals(3, outbounds.length())
        val proxy = outbounds.getJSONObject(0)
        assertEquals("proxy", proxy.getString("tag"))
        assertEquals("good.example.com", proxy.getString("server"))
    }

    // ==================== auto mode ====================

    @Test
    fun autoModeBuildsMixedInboundUrlTestGroupAndSafeRoute() {
        val state = ProxyStoreState(
            mode = ProxyNodeStore.MODE_AUTO,
            manualNodes = listOf(
                node("n1", "vless", "a.example.com", 443) {
                    put("uuid", "11111111-2222-3333-4444-555555555555")
                },
                node("n2", "trojan", "b.example.com", 8443) { put("password", "pw") },
            ),
        )
        val text = SingboxConfigBuilder.buildConfig(state)
        assertNotNull(text)
        val root = JSONObject(text!!)

        // ---- inbound ----
        val inbounds = root.getJSONArray("inbounds")
        assertEquals(1, inbounds.length())
        val inbound = inbounds.getJSONObject(0)
        assertEquals("mixed", inbound.getString("type"))
        assertEquals("the mixed inbound must stay on loopback",
            "127.0.0.1", inbound.getString("listen"))
        assertEquals(8119, inbound.getInt("listen_port"))
        assertEquals("mixed-in", inbound.getString("tag"))

        // ---- outbounds ----
        val outbounds = root.getJSONArray("outbounds")
        val byTag = HashMap<String, JSONObject>()
        for (i in 0 until outbounds.length()) {
            val o = outbounds.getJSONObject(i)
            byTag[o.getString("tag")] = o
        }
        assertEquals("vless", byTag.getValue("node-0").getString("type"))
        assertEquals("a.example.com", byTag.getValue("node-0").getString("server"))
        assertEquals(443, byTag.getValue("node-0").getInt("server_port"))
        assertEquals("trojan", byTag.getValue("node-1").getString("type"))
        assertEquals("b.example.com", byTag.getValue("node-1").getString("server"))

        val group = byTag.getValue("proxy")
        assertEquals("urltest", group.getString("type"))
        assertEquals("proxy", group.getString("tag"))
        val members = group.getJSONArray("outbounds")
        assertEquals(2, members.length())
        assertEquals("node-0", members.getString(0))
        assertEquals("node-1", members.getString(1))
        assertEquals("https://www.gstatic.com/generate_204", group.getString("url"))
        assertEquals("3m", group.getString("interval"))
        assertEquals(150, group.getInt("tolerance"))
        assertFalse(group.getBoolean("interrupt_exist_connections"))

        assertEquals("direct", byTag.getValue("direct").getString("type"))
        assertEquals("block", byTag.getValue("block").getString("type"))
        assertEquals(5, outbounds.length())

        // ---- route ----
        val route = root.getJSONObject("route")
        assertEquals("proxy", route.getString("final"))
        assertTrue(route.getBoolean("auto_detect_interface"))
        val rules = route.getJSONArray("rules")

        val loopback = rules.getJSONObject(0)
        assertEquals("block", loopback.getString("outbound"))
        val loopbackCidrs = loopback.getJSONArray("ip_cidr").toString()
        assertTrue(loopbackCidrs.contains("\"127.0.0.0/8\""))
        assertTrue(loopbackCidrs.contains("\"::1/128\""))

        val dnsRule = rules.getJSONObject(1)
        assertEquals("dns", dnsRule.getString("protocol"))
        assertEquals("proxy", dnsRule.getString("outbound"))

        val privateRule = rules.getJSONObject(2)
        assertEquals("direct", privateRule.getString("outbound"))
        val privateCidrs = privateRule.getJSONArray("ip_cidr").toString()
        assertTrue(privateCidrs.contains("\"10.0.0.0/8\""))
        assertTrue(privateCidrs.contains("\"192.168.0.0/16\""))
        assertTrue(privateCidrs.contains("\"172.16.0.0/12\""))

        assertEquals("/data/local/tmp/singbox.log", root.getJSONObject("log").getString("output"))
    }

    @Test
    fun autoModeWithASingleNodeTagsItDirectlyAsProxy() {
        val state = ProxyStoreState(
            mode = ProxyNodeStore.MODE_AUTO,
            manualNodes = listOf(node("only", "vless", "solo.example.com", 443) { put("uuid", "u") }),
        )
        val root = JSONObject(SingboxConfigBuilder.buildConfig(state)!!)
        val outbounds = root.getJSONArray("outbounds")
        assertEquals(3, outbounds.length())
        var urltest = 0
        var proxyType = ""
        for (i in 0 until outbounds.length()) {
            val o = outbounds.getJSONObject(i)
            if (o.getString("type") == "urltest") urltest++
            if (o.getString("tag") == "proxy") proxyType = o.getString("type")
        }
        assertEquals("a single node needs no urltest group", 0, urltest)
        assertEquals("vless", proxyType)
    }

    @Test
    fun outboundTagsFromTheStoreAreReplacedWithNodeTags() {
        val stale = node("t", "vless", "t.example.com", 443) {
            put("uuid", "u")
            put("tag", "stale-tag")
        }
        val second = node("t2", "trojan", "t2.example.com", 443) { put("password", "p") }
        val root = JSONObject(SingboxConfigBuilder.buildConfig(
            ProxyStoreState(manualNodes = listOf(stale, second)))!!)
        val outbounds = root.getJSONArray("outbounds")
        val tags = HashSet<String>()
        for (i in 0 until outbounds.length()) tags.add(outbounds.getJSONObject(i).getString("tag"))
        assertFalse(tags.contains("stale-tag"))
        assertTrue(tags.contains("node-0"))
        assertTrue(tags.contains("node-1"))
        assertTrue(tags.contains("proxy"))
        assertTrue(tags.contains("direct"))
        assertTrue(tags.contains("block"))
    }

    @Test
    fun customUrlTestSettingsAreHonouredAndInvalidOnesFallBack() {
        val nodes = listOf(
            node("a", "vless", "a.example.com", 443) { put("uuid", "u1") },
            node("b", "trojan", "b.example.com", 443) { put("password", "p") },
        )
        val custom = JSONObject(SingboxConfigBuilder.buildConfig(ProxyStoreState(
            urlTestUrl = "https://cp.example.com/generate_204",
            urlTestInterval = "30s",
            urlTestTolerance = 500,
            manualNodes = nodes,
        ))!!)
        val customGroup = findOutbound(custom, "proxy")
        assertEquals("https://cp.example.com/generate_204", customGroup.getString("url"))
        assertEquals("30s", customGroup.getString("interval"))
        assertEquals(500, customGroup.getInt("tolerance"))

        val invalid = JSONObject(SingboxConfigBuilder.buildConfig(ProxyStoreState(
            urlTestUrl = "ftp://nope",
            urlTestInterval = "soon",
            urlTestTolerance = -5,
            manualNodes = nodes,
        ))!!)
        val invalidGroup = findOutbound(invalid, "proxy")
        assertEquals("https://www.gstatic.com/generate_204", invalidGroup.getString("url"))
        assertEquals("3m", invalidGroup.getString("interval"))
        assertEquals(150, invalidGroup.getInt("tolerance"))

        val tooLarge = JSONObject(SingboxConfigBuilder.buildConfig(ProxyStoreState(
            urlTestTolerance = 60001,
            manualNodes = nodes,
        ))!!)
        assertEquals(150, findOutbound(tooLarge, "proxy").getInt("tolerance"))
    }

    // ==================== manual mode ====================

    @Test
    fun manualModePinsTheSelectedNodeAsTheProxy() {
        val state = ProxyStoreState(
            mode = ProxyNodeStore.MODE_MANUAL,
            selectedNodeId = "n2",
            manualNodes = listOf(
                node("n1", "vless", "a.example.com", 443) { put("uuid", "u1") },
                node("n2", "trojan", "b.example.com", 8443) { put("password", "pw") },
            ),
        )
        val root = JSONObject(SingboxConfigBuilder.buildConfig(state)!!)
        val outbounds = root.getJSONArray("outbounds")
        assertEquals(3, outbounds.length())
        val proxy = outbounds.getJSONObject(0)
        assertEquals("proxy", proxy.getString("tag"))
        assertEquals("trojan", proxy.getString("type"))
        assertEquals("b.example.com", proxy.getString("server"))
        assertEquals(8443, proxy.getInt("server_port"))
        for (i in 0 until outbounds.length()) {
            assertFalse("manual mode builds no urltest group",
                outbounds.getJSONObject(i).getString("type") == "urltest")
        }
    }

    @Test
    fun manualModeDegradesToAutoWhenTheSelectedNodeIsGone() {
        val state = ProxyStoreState(
            mode = ProxyNodeStore.MODE_MANUAL,
            selectedNodeId = "gone",
            manualNodes = listOf(
                node("n1", "vless", "a.example.com", 443) { put("uuid", "u1") },
                node("n2", "trojan", "b.example.com", 8443) { put("password", "pw") },
            ),
        )
        val root = JSONObject(SingboxConfigBuilder.buildConfig(state)!!)
        val outbounds = root.getJSONArray("outbounds")
        var urltest = false
        for (i in 0 until outbounds.length()) {
            if (outbounds.getJSONObject(i).getString("type") == "urltest") urltest = true
        }
        assertTrue("a missing selection falls back to the urltest group", urltest)
        assertEquals("urltest", findOutbound(root, "proxy").getString("type"))
    }

    // ==================== raw mode ====================

    @Test
    fun rawModeEmitsAValidatedConfigVerbatim() {
        val raw = JSONObject()
            .put("inbounds", JSONArray().put(JSONObject()
                .put("type", "mixed").put("listen", "127.0.0.1").put("listen_port", 8119)))
            .put("outbounds", JSONArray().put(JSONObject()
                .put("type", "direct").put("tag", "direct")))
            .toString()
        val state = ProxyStoreState(mode = ProxyNodeStore.MODE_RAW, rawConfig = raw)
        assertNull(SingboxConfigBuilder.validateRawConfig(raw))
        assertEquals(raw, SingboxConfigBuilder.buildConfig(state))
    }

    @Test
    fun rawModeRejectsAnInvalidOrUnsafeConfig() {
        val unsafe = JSONObject().put("inbounds", JSONArray().put(JSONObject()
            .put("type", "mixed").put("listen", "0.0.0.0").put("listen_port", 8119))).toString()
        assertNotNull(SingboxConfigBuilder.validateRawConfig(unsafe))
        assertNull(SingboxConfigBuilder.buildConfig(
            ProxyStoreState(mode = ProxyNodeStore.MODE_RAW, rawConfig = unsafe)))
    }

    @Test
    fun validateRawConfigOnlyAcceptsLoopbackListeners() {
        assertNull(SingboxConfigBuilder.validateRawConfig(
            "{\"inbounds\":[{\"listen\":\"127.0.0.1\",\"listen_port\":8119}]}"))
        assertNull(SingboxConfigBuilder.validateRawConfig(
            "{\"inbounds\":[{\"listen\":\"::1\",\"listen_port\":8119}]}"))
        assertNull(SingboxConfigBuilder.validateRawConfig(
            "{\"inbounds\":[{\"listen\":\"127.0.0.1\"}]}"))
        assertNull(SingboxConfigBuilder.validateRawConfig(
            "{\"inbounds\":[{\"listen\":\"127.0.0.1\",\"listen_port\":\"1080\"}]}"))
        // An empty array opens no listener at all; only a missing array is rejected.
        assertNull(SingboxConfigBuilder.validateRawConfig("{\"inbounds\":[]}"))

        assertNotNull(SingboxConfigBuilder.validateRawConfig(
            "{\"inbounds\":[{\"listen\":\"0.0.0.0\",\"listen_port\":1080}]}"))
        assertNotNull(SingboxConfigBuilder.validateRawConfig(
            "{\"inbounds\":[{\"listen\":\"::\",\"listen_port\":1080}]}"))
        assertNotNull(SingboxConfigBuilder.validateRawConfig(
            "{\"inbounds\":[{\"listen\":\"127.0.0.2\",\"listen_port\":1080}]}"))
        assertNotNull(SingboxConfigBuilder.validateRawConfig(
            "{\"inbounds\":[{\"listen\":\"localhost\",\"listen_port\":1080}]}"))
        assertNotNull(SingboxConfigBuilder.validateRawConfig("{\"inbounds\":[{}]}"))
        assertNotNull(SingboxConfigBuilder.validateRawConfig("{}"))
        assertNotNull(SingboxConfigBuilder.validateRawConfig("{\"inbounds\":null}"))
        assertNotNull(SingboxConfigBuilder.validateRawConfig("{\"inbounds\":[null]}"))
        assertNotNull(SingboxConfigBuilder.validateRawConfig(
            "{\"inbounds\":[{\"listen\":\"127.0.0.1\",\"listen_port\":0}]}"))
        assertNotNull(SingboxConfigBuilder.validateRawConfig(
            "{\"inbounds\":[{\"listen\":\"127.0.0.1\",\"listen_port\":70000}]}"))
        assertNotNull(SingboxConfigBuilder.validateRawConfig(
            "{\"inbounds\":[{\"listen\":\"127.0.0.1\",\"listen_port\":\"abc\"}]}"))
        assertNotNull(SingboxConfigBuilder.validateRawConfig("not json"))
        assertNotNull(SingboxConfigBuilder.validateRawConfig(""))
        assertNotNull(SingboxConfigBuilder.validateRawConfig(null))
    }

    @Test
    fun validationMessagesNeverEchoTheConfigBody() {
        val secret = "SUPER-SECRET-UUID-VALUE"
        val message = SingboxConfigBuilder.validateRawConfig(
            "{\"inbounds\":[{\"listen\":\"0.0.0.0\",\"listen_port\":1080," +
                "\"password\":\"$secret\"}]}")
        assertNotNull(message)
        assertFalse(message!!.contains(secret))
    }

    // ==================== helpers ====================

    private fun node(
        id: String,
        proto: String,
        server: String,
        port: Int,
        extra: JSONObject.() -> Unit = {},
    ): ProxyNode {
        val outbound = JSONObject()
            .put("type", proto)
            .put("server", server)
            .put("server_port", port)
            .apply(extra)
        return ProxyNode(
            id = id,
            name = "$proto-$server:$port",
            protocol = proto,
            server = server,
            port = port,
            sourceId = "manual",
            rawUri = "",
            outboundJson = outbound.toString(),
            lastLatencyMs = -1,
        )
    }

    private fun findOutbound(root: JSONObject, tag: String): JSONObject {
        val outbounds = root.getJSONArray("outbounds")
        for (i in 0 until outbounds.length()) {
            val o = outbounds.getJSONObject(i)
            if (o.optString("tag", "") == tag) return o
        }
        throw AssertionError("No outbound tagged $tag")
    }
}
