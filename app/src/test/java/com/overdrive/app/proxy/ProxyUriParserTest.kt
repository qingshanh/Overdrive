package com.overdrive.app.proxy

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/**
 * Crash-proof parsing coverage for [ProxyUriParser]: every supported share-link scheme,
 * Base64 subscriptions, Clash/Mihomo YAML (inline flow maps and indented blocks) and
 * sing-box JSON documents, plus the malformed inputs that must yield null / an empty list
 * instead of throwing.
 */
class ProxyUriParserTest {

    private val vlessRealityUri =
        "vless://11111111-2222-3333-4444-555555555555@example.com:443" +
            "?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com" +
            "&fp=chrome&pbk=PUBKEY123&sid=abcd&type=tcp#Reality-Node"

    private val vlessWsUri =
        "vless://11111111-2222-3333-4444-555555555555@ws.example.com:443" +
            "?security=tls&sni=ws.example.com&type=ws&path=%2Fws&host=cdn.example.com" +
            "&allowInsecure=1#WS-Node"

    private val trojanUri =
        "trojan://secret-pass@tr.example.com:443?sni=sni.example.com&type=ws&path=%2Ftj" +
            "&host=cdn.example.com&allowInsecure=1#Trojan-WS"

    private val ssSip002Uri =
        "ss://" + b64("aes-256-gcm:ss-pass") + "@ss.example.com:8388#SS-SIP002"

    // ==================== vless ====================

    @Test
    fun vlessRealityWithVisionAndUtls() {
        val parsed = ProxyUriParser.parseSingleUri(vlessRealityUri)
        assertNotNull(parsed)
        val node = parsed!!
        assertEquals("vless", node.protocol)
        assertEquals("example.com", node.server)
        assertEquals(443, node.port)
        assertEquals("Reality-Node", node.name)
        assertEquals("manual", node.sourceId)

        val out = outbound(node)
        assertEquals("vless", out.getString("type"))
        assertEquals("11111111-2222-3333-4444-555555555555", out.getString("uuid"))
        assertEquals("xtls-rprx-vision", out.getString("flow"))

        val tls = out.getJSONObject("tls")
        assertTrue(tls.getBoolean("enabled"))
        assertEquals("www.example.com", tls.getString("server_name"))
        val utls = tls.getJSONObject("utls")
        assertTrue(utls.getBoolean("enabled"))
        assertEquals("chrome", utls.getString("fingerprint"))
        val reality = tls.getJSONObject("reality")
        assertTrue(reality.getBoolean("enabled"))
        assertEquals("PUBKEY123", reality.getString("public_key"))
        assertEquals("abcd", reality.getString("short_id"))
        assertFalse("tcp carries no transport block", out.has("transport"))
    }

    @Test
    fun vlessWebSocketOverTls() {
        val parsed = ProxyUriParser.parseSingleUri(vlessWsUri)
        assertNotNull(parsed)
        val node = parsed!!
        assertEquals("vless", node.protocol)
        assertEquals("ws.example.com", node.server)
        assertEquals("WS-Node", node.name)

        val out = outbound(node)
        val tls = out.getJSONObject("tls")
        assertTrue(tls.getBoolean("enabled"))
        assertEquals("ws.example.com", tls.getString("server_name"))
        assertTrue(tls.getBoolean("insecure"))

        val transport = out.getJSONObject("transport")
        assertEquals("ws", transport.getString("type"))
        assertEquals("/ws", transport.getString("path"))
        assertEquals("cdn.example.com", transport.getJSONObject("headers").getString("Host"))
    }

    // ==================== vmess ====================

    @Test
    fun vmessTcpFromBase64Json() {
        val json = JSONObject()
            .put("v", "2")
            .put("ps", "VMess-TCP")
            .put("add", "vm.example.com")
            .put("port", "443")
            .put("id", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
            .put("aid", "0")
            .put("scy", "auto")
            .put("net", "tcp")
            .put("type", "none")
            .put("host", "")
            .put("path", "")
            .put("tls", "")

        val parsed = ProxyUriParser.parseSingleUri("vmess://" + b64(json.toString()))
        assertNotNull(parsed)
        val node = parsed!!
        assertEquals("vmess", node.protocol)
        assertEquals("vm.example.com", node.server)
        assertEquals(443, node.port)
        assertEquals("VMess-TCP", node.name)

        val out = outbound(node)
        assertEquals("vmess", out.getString("type"))
        assertEquals("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", out.getString("uuid"))
        assertEquals(0, out.getInt("alter_id"))
        assertEquals("auto", out.getString("security"))
        assertFalse(out.has("tls"))
        assertFalse(out.has("transport"))
    }

    @Test
    fun vmessWebSocketOverTls() {
        val json = JSONObject()
            .put("ps", "VMess-WS")
            .put("add", "ws.example.com")
            .put("port", 443)
            .put("id", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
            .put("aid", 0)
            .put("scy", "chacha20-poly1305")
            .put("net", "ws")
            .put("host", "cdn.example.com")
            .put("path", "/ray")
            .put("tls", "tls")
            .put("sni", "sni.example.com")

        val parsed = ProxyUriParser.parseSingleUri("vmess://" + b64(json.toString()))
        assertNotNull(parsed)
        val node = parsed!!
        assertEquals("vmess", node.protocol)
        assertEquals("ws.example.com", node.server)
        assertEquals(443, node.port)
        assertEquals("VMess-WS", node.name)

        val out = outbound(node)
        assertEquals("chacha20-poly1305", out.getString("security"))
        val tls = out.getJSONObject("tls")
        assertTrue(tls.getBoolean("enabled"))
        assertEquals("sni.example.com", tls.getString("server_name"))
        assertEquals("chrome", tls.getJSONObject("utls").getString("fingerprint"))

        val transport = out.getJSONObject("transport")
        assertEquals("ws", transport.getString("type"))
        assertEquals("/ray", transport.getString("path"))
        assertEquals("cdn.example.com", transport.getJSONObject("headers").getString("Host"))
    }

    // ==================== trojan ====================

    @Test
    fun trojanWithTlsSniAndWebSocket() {
        val parsed = ProxyUriParser.parseSingleUri(trojanUri)
        assertNotNull(parsed)
        val node = parsed!!
        assertEquals("trojan", node.protocol)
        assertEquals("tr.example.com", node.server)
        assertEquals(443, node.port)
        assertEquals("Trojan-WS", node.name)

        val out = outbound(node)
        assertEquals("trojan", out.getString("type"))
        assertEquals("secret-pass", out.getString("password"))
        val tls = out.getJSONObject("tls")
        assertTrue(tls.getBoolean("enabled"))
        assertEquals("sni.example.com", tls.getString("server_name"))
        assertTrue(tls.getBoolean("insecure"))
        assertEquals("chrome", tls.getJSONObject("utls").getString("fingerprint"))
        val transport = out.getJSONObject("transport")
        assertEquals("ws", transport.getString("type"))
        assertEquals("/tj", transport.getString("path"))
        assertEquals("cdn.example.com", transport.getJSONObject("headers").getString("Host"))
    }

    // ==================== shadowsocks ====================

    @Test
    fun shadowsocksSip002Base64UserInfo() {
        val parsed = ProxyUriParser.parseSingleUri(ssSip002Uri)
        assertNotNull(parsed)
        val node = parsed!!
        assertEquals("shadowsocks", node.protocol)
        assertEquals("ss.example.com", node.server)
        assertEquals(8388, node.port)
        assertEquals("SS-SIP002", node.name)

        val out = outbound(node)
        assertEquals("shadowsocks", out.getString("type"))
        assertEquals("aes-256-gcm", out.getString("method"))
        assertEquals("ss-pass", out.getString("password"))
    }

    @Test
    fun shadowsocksLegacyWholePayloadBase64() {
        val legacy = b64("chacha20-ietf-poly1305:pw@ss2.example.com:8388")
        val parsed = ProxyUriParser.parseSingleUri("ss://$legacy#SS-Legacy")
        assertNotNull(parsed)
        val node = parsed!!
        assertEquals("shadowsocks", node.protocol)
        assertEquals("ss2.example.com", node.server)
        assertEquals(8388, node.port)
        assertEquals("SS-Legacy", node.name)

        val out = outbound(node)
        assertEquals("chacha20-ietf-poly1305", out.getString("method"))
        assertEquals("pw", out.getString("password"))
    }

    // ==================== hysteria2 ====================

    @Test
    fun hysteria2WithSalamanderObfuscation() {
        val uri = "hysteria2://hy-pass@hy.example.com:8443" +
            "?obfs=salamander&obfs-password=obfs-secret&sni=hy.example.com&insecure=1#HY2-Node"
        val parsed = ProxyUriParser.parseSingleUri(uri)
        assertNotNull(parsed)
        val node = parsed!!
        assertEquals("hysteria2", node.protocol)
        assertEquals("hy.example.com", node.server)
        assertEquals(8443, node.port)
        assertEquals("HY2-Node", node.name)

        val out = outbound(node)
        assertEquals("hysteria2", out.getString("type"))
        assertEquals("hy-pass", out.getString("password"))
        val tls = out.getJSONObject("tls")
        assertTrue(tls.getBoolean("enabled"))
        assertEquals("hy.example.com", tls.getString("server_name"))
        assertTrue(tls.getBoolean("insecure"))
        val obfs = out.getJSONObject("obfs")
        assertEquals("salamander", obfs.getString("type"))
        assertEquals("obfs-secret", obfs.getString("password"))
    }

    @Test
    fun hy2SchemeAliasAndNoObfuscation() {
        val parsed = ProxyUriParser.parseSingleUri(
            "hy2://hy-pass@hy2.example.com:443?sni=hy2.example.com#HY2-Short")
        assertNotNull(parsed)
        val node = parsed!!
        assertEquals("hysteria2", node.protocol)
        assertEquals("hy2.example.com", node.server)
        assertEquals(443, node.port)
        assertEquals("HY2-Short", node.name)
        assertFalse(outbound(node).has("obfs"))

        val none = ProxyUriParser.parseSingleUri(
            "hy2://pw@hy3.example.com:443?obfs=none&sni=hy3.example.com#NoObfs")
        assertNotNull(none)
        assertFalse(outbound(none!!).has("obfs"))
    }

    // ==================== socks / http ====================

    @Test
    fun socks5WithPlainAndBase64Credentials() {
        val parsed = ProxyUriParser.parseSingleUri("socks5://user:pass@so.example.com:1080#Socks-Auth")
        assertNotNull(parsed)
        val auth = parsed!!
        assertEquals("socks", auth.protocol)
        assertEquals("so.example.com", auth.server)
        assertEquals(1080, auth.port)
        assertEquals("Socks-Auth", auth.name)
        val authOut = outbound(auth)
        assertEquals("socks", authOut.getString("type"))
        assertEquals("5", authOut.getString("version"))
        assertEquals("user", authOut.getString("username"))
        assertEquals("pass", authOut.getString("password"))

        val encodedParsed = ProxyUriParser.parseSingleUri(
            "socks5://" + b64("u2:p2") + "@so3.example.com:1080")
        assertNotNull(encodedParsed)
        val encodedOut = outbound(encodedParsed!!)
        assertEquals("u2", encodedOut.getString("username"))
        assertEquals("p2", encodedOut.getString("password"))
    }

    @Test
    fun socksWithoutAuthenticationUsesTheDefaultPort() {
        val parsed = ProxyUriParser.parseSingleUri("socks://so2.example.com")
        assertNotNull(parsed)
        val node = parsed!!
        assertEquals("socks", node.protocol)
        assertEquals(1080, node.port)
        assertEquals("socks-so2.example.com:1080", node.name)
        val out = outbound(node)
        assertEquals("5", out.getString("version"))
        assertFalse(out.has("username"))
        assertFalse(out.has("password"))
    }

    @Test
    fun httpAndHttpsEndpoints() {
        val parsedHttp = ProxyUriParser.parseSingleUri("http://user:pw@hp.example.com:8080#HTTP-Node")
        assertNotNull(parsedHttp)
        val http = parsedHttp!!
        assertEquals("http", http.protocol)
        assertEquals("hp.example.com", http.server)
        assertEquals(8080, http.port)
        assertEquals("HTTP-Node", http.name)
        val httpOut = outbound(http)
        assertEquals("http", httpOut.getString("type"))
        assertEquals("user", httpOut.getString("username"))
        assertEquals("pw", httpOut.getString("password"))
        assertFalse(httpOut.has("version"))
        assertFalse(httpOut.has("tls"))

        val parsedHttps = ProxyUriParser.parseSingleUri("https://hp2.example.com#HTTPS-Node")
        assertNotNull(parsedHttps)
        val https = parsedHttps!!
        assertEquals("http", https.protocol)
        assertEquals(443, https.port)
        val httpsTls = outbound(https).getJSONObject("tls")
        assertTrue(httpsTls.getBoolean("enabled"))
        assertEquals("hp2.example.com", httpsTls.getString("server_name"))

        val defaultPort = ProxyUriParser.parseSingleUri("http://hp4.example.com")
        assertNotNull(defaultPort)
        assertEquals(80, defaultPort!!.port)

        val parsedTlsOptIn = ProxyUriParser.parseSingleUri(
            "http://hp3.example.com:80?tls=1&sni=s.example.com#HTTP-TLS")
        assertNotNull(parsedTlsOptIn)
        val tlsOptInTls = outbound(parsedTlsOptIn!!).getJSONObject("tls")
        assertTrue(tlsOptInTls.getBoolean("enabled"))
        assertEquals("s.example.com", tlsOptInTls.getString("server_name"))
    }

    // ==================== parseContent: batches, Base64, Clash, sing-box JSON ====================

    @Test
    fun parseContentReadsMultiLineShareLinksAndDedupes() {
        val text = listOf(vlessRealityUri, trojanUri, ssSip002Uri).joinToString("\n")
        val nodes = ProxyUriParser.parseContent(text, "sub-batch")
        assertEquals(3, nodes.size)
        assertEquals(listOf("vless", "trojan", "shadowsocks"), nodes.map { it.protocol })
        assertTrue(nodes.all { it.sourceId == "sub-batch" })

        // The same URI twice collapses onto one node id.
        assertEquals(1, ProxyUriParser.parseContent("$vlessRealityUri\n$vlessRealityUri").size)

        // Blank lines, comments and junk lines are skipped.
        val noisy = "# comment\n\n$vlessRealityUri\n// another comment\nnot a link\n$trojanUri\n"
        assertEquals(2, ProxyUriParser.parseContent(noisy).size)
    }

    @Test
    fun parseContentDecodesBase64Subscriptions() {
        val text = listOf(vlessRealityUri, trojanUri, ssSip002Uri).joinToString("\n")

        val standard = ProxyUriParser.parseContent(b64(text), "sub-b64")
        assertEquals(3, standard.size)
        assertTrue(standard.all { it.sourceId == "sub-b64" })

        val urlSafe = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(text.toByteArray(Charsets.UTF_8))
        assertEquals(3, ProxyUriParser.parseContent(urlSafe).size)
    }

    @Test
    fun parseContentReadsClashInlineFlowMaps() {
        val yaml = """
            proxies:
              - {name: "VMess-Flow", type: vmess, server: c1.example.com, port: 443, uuid: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee, alterId: 0, cipher: auto, tls: true, network: ws, ws-opts: {path: /ws, headers: {Host: cdn.example.com}}}
              - {name: SS-Flow, type: ss, server: c3.example.com, port: 8388, cipher: aes-128-gcm, password: sspw}
        """.trimIndent()

        val nodes = ProxyUriParser.parseContent(yaml, "clash-inline")
        assertEquals(2, nodes.size)

        val vmess = nodes[0]
        assertEquals("vmess", vmess.protocol)
        assertEquals("c1.example.com", vmess.server)
        assertEquals(443, vmess.port)
        assertEquals("VMess-Flow", vmess.name)
        assertEquals("clash-inline", vmess.sourceId)
        val vmessOut = outbound(vmess)
        assertEquals("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", vmessOut.getString("uuid"))
        assertEquals(0, vmessOut.getInt("alter_id"))
        assertEquals("auto", vmessOut.getString("security"))
        val tls = vmessOut.getJSONObject("tls")
        assertTrue(tls.getBoolean("enabled"))
        assertEquals("c1.example.com", tls.getString("server_name"))
        val transport = vmessOut.getJSONObject("transport")
        assertEquals("ws", transport.getString("type"))
        assertEquals("/ws", transport.getString("path"))
        assertEquals("cdn.example.com", transport.getJSONObject("headers").getString("Host"))

        val ss = nodes[1]
        assertEquals("shadowsocks", ss.protocol)
        assertEquals("c3.example.com", ss.server)
        assertEquals(8388, ss.port)
        assertEquals("SS-Flow", ss.name)
        assertEquals("aes-128-gcm", outbound(ss).getString("method"))
        assertEquals("sspw", outbound(ss).getString("password"))
    }

    @Test
    fun parseContentReadsClashIndentedBlocksAndStopsAtTheNextTopLevelKey() {
        val yaml = """
            proxies:
              - name: "Trojan-Block"
                type: trojan
                server: c2.example.com
                port: 443
                password: block-pass
                sni: sni2.example.com
                skip-cert-verify: true
                network: ws
                ws-opts:
                  path: /block
                  headers:
                    Host: cdn2.example.com
            proxy-groups:
              - name: Proxy
                type: select
                proxies:
                  - Trojan-Block
        """.trimIndent()

        val nodes = ProxyUriParser.parseContent(yaml, "clash-block")
        assertEquals(1, nodes.size)
        val node = nodes[0]
        assertEquals("trojan", node.protocol)
        assertEquals("c2.example.com", node.server)
        assertEquals(443, node.port)
        assertEquals("Trojan-Block", node.name)

        val out = outbound(node)
        assertEquals("block-pass", out.getString("password"))
        val tls = out.getJSONObject("tls")
        assertTrue(tls.getBoolean("enabled"))
        assertEquals("sni2.example.com", tls.getString("server_name"))
        assertTrue(tls.getBoolean("insecure"))
        val transport = out.getJSONObject("transport")
        assertEquals("ws", transport.getString("type"))
        assertEquals("/block", transport.getString("path"))
        assertEquals("cdn2.example.com", transport.getJSONObject("headers").getString("Host"))
    }

    @Test
    fun parseContentReadsSingBoxJsonOutbounds() {
        val vless = JSONObject()
            .put("type", "vless")
            .put("tag", "sb-vless")
            .put("server", "sb.example.com")
            .put("server_port", 443)
            .put("uuid", "11111111-2222-3333-4444-555555555555")
            .put("flow", "xtls-rprx-vision")
            .put("detour", "some-other-outbound")
            .put("tls", JSONObject().put("enabled", true).put("server_name", "sb.example.com"))
        val direct = JSONObject().put("type", "direct").put("tag", "direct")
        val trojan = JSONObject()
            .put("type", "trojan")
            .put("tag", "sb-trojan")
            .put("server", "sbt.example.com")
            .put("server_port", 8443)
            .put("password", "pw")
            .put("tls", JSONObject().put("enabled", true).put("server_name", "sbt.example.com"))
        val doc = JSONObject().put("outbounds", JSONArray().put(vless).put(direct).put(trojan))

        val nodes = ProxyUriParser.parseContent(doc.toString(), "json-sub")
        assertEquals(2, nodes.size)

        val first = nodes[0]
        assertEquals("vless", first.protocol)
        assertEquals("sb.example.com", first.server)
        assertEquals(443, first.port)
        assertEquals("sb-vless", first.name)
        assertEquals("json-sub", first.sourceId)
        val firstOut = outbound(first)
        assertFalse("the tag is re-assigned by the config builder", firstOut.has("tag"))
        assertFalse("a detour points at an outbound that may not exist", firstOut.has("detour"))
        assertEquals("vless", firstOut.getString("type"))
        assertEquals(443, firstOut.getInt("server_port"))

        val second = nodes[1]
        assertEquals("trojan", second.protocol)
        assertEquals("sbt.example.com", second.server)
        assertEquals(8443, second.port)
        assertEquals("sb-trojan", second.name)
    }

    @Test
    fun parseContentReadsSingleSingBoxOutboundAndArrayDocuments() {
        val single = JSONObject()
            .put("type", "socks")
            .put("tag", "s1")
            .put("server", "so.example.com")
            .put("server_port", 1080)
        val singleNodes = ProxyUriParser.parseContent(single.toString())
        assertEquals(1, singleNodes.size)
        assertEquals("socks", singleNodes[0].protocol)
        assertEquals("s1", singleNodes[0].name)
        assertEquals(1080, singleNodes[0].port)

        val array = JSONArray().put(JSONObject()
            .put("type", "trojan")
            .put("server", "arr.example.com")
            .put("server_port", 443)
            .put("password", "p"))
        val arrayNodes = ProxyUriParser.parseContent(array.toString())
        assertEquals(1, arrayNodes.size)
        assertEquals("trojan", arrayNodes[0].protocol)
        assertEquals("trojan-arr.example.com:443", arrayNodes[0].name)
    }

    // ==================== malformed input ====================

    @Test
    fun malformedUrisReturnNullInsteadOfThrowing() {
        assertNull(ProxyUriParser.parseSingleUri(null))
        assertNull(ProxyUriParser.parseSingleUri(""))
        assertNull(ProxyUriParser.parseSingleUri("   "))
        assertNull(ProxyUriParser.parseSingleUri("not a uri"))
        assertNull(ProxyUriParser.parseSingleUri("://missing-scheme"))
        assertNull(ProxyUriParser.parseSingleUri("vless://"))
        assertNull(ProxyUriParser.parseSingleUri("vless://11111111-2222-3333-4444-555555555555@:443"))
        assertNull(ProxyUriParser.parseSingleUri(
            "vless://11111111-2222-3333-4444-555555555555@example.com:70000"))
        assertNull(ProxyUriParser.parseSingleUri(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&pbk=#NoKey"))
        assertNull(ProxyUriParser.parseSingleUri("trojan://@example.com:443"))
        assertNull(ProxyUriParser.parseSingleUri("vmess://not-base64!!!"))
        assertNull(ProxyUriParser.parseSingleUri("vmess://" + b64("{}")))
        assertNull(ProxyUriParser.parseSingleUri("ss://"))
        assertNull(ProxyUriParser.parseSingleUri("ss://" + b64("no-at-sign")))
        assertNull(ProxyUriParser.parseSingleUri("hysteria2://"))
        assertNull(ProxyUriParser.parseSingleUri("unknown://user@host:1234"))
    }

    @Test
    fun malformedContentYieldsAnEmptyListInsteadOfThrowing() {
        assertTrue(ProxyUriParser.parseContent(null).isEmpty())
        assertTrue(ProxyUriParser.parseContent("").isEmpty())
        assertTrue(ProxyUriParser.parseContent("   ").isEmpty())
        assertTrue(ProxyUriParser.parseContent("just some text without links").isEmpty())
        assertTrue(ProxyUriParser.parseContent("{not valid json").isEmpty())
        assertTrue(ProxyUriParser.parseContent("[{\"type\":\"trojan\"}]").isEmpty())
        assertTrue(ProxyUriParser.parseContent("proxies:\n  - {name: broken}").isEmpty())
        assertTrue(ProxyUriParser.parseContent("vless://\ntrojan://\nss://").isEmpty())
        assertTrue(ProxyUriParser.parseContent("vmess://not-base64!!!").isEmpty())
    }

    // ==================== helpers ====================

    private fun outbound(node: ProxyNode): JSONObject = JSONObject(node.outboundJson)

    private fun b64(text: String): String =
        Base64.getEncoder().encodeToString(text.toByteArray(Charsets.UTF_8))
}
