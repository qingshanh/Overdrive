package com.overdrive.app.proxy

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.Base64
import java.util.Locale

/**
 * Crash-proof parser for proxy share links and subscription payloads.
 *
 * Supported inputs:
 *  1. plain multi-line share links (vless / vmess / trojan / ss / hysteria2 / socks / http)
 *  2. a whole Base64-encoded link list (URL-safe and padding-less tolerated)
 *  3. one or more sing-box config JSON documents (outbounds array)
 *  4. Clash / Mihomo YAML (a dependency-free state machine over the `proxies:` block)
 *
 * Every entry point swallows malformed input and returns null / an empty list;
 * nothing here throws. Output is sing-box 1.8-1.11 compatible outbound JSON
 * without a `tag` (the config builder injects a unique tag).
 */
object ProxyUriParser {

    private const val MAX_CONTENT_CHARS = 8 * 1024 * 1024
    private const val MAX_BASE64_DEPTH = 2

    // ==================== Public API ====================

    @JvmStatic
    @JvmOverloads
    fun parseSingleUri(uri: String?, sourceId: String = "manual"): ProxyNode? {
        if (uri.isNullOrBlank()) return null
        return try {
            val raw = stripBom(uri).trim()
            val sep = raw.indexOf("://")
            if (sep <= 0) return null
            val scheme = raw.substring(0, sep).lowercase(Locale.ROOT)
            val rest = raw.substring(sep + 3)
            val src = sourceId.ifBlank { "manual" }
            when (scheme) {
                "vless" -> parseVless(raw, rest, src)
                "vmess" -> parseVmess(raw, rest, src)
                "trojan" -> parseTrojan(raw, rest, src)
                "ss" -> parseShadowsocks(raw, rest, src)
                "hysteria2", "hy2" -> parseHysteria2(raw, rest, src)
                "socks", "socks5" -> parseSocksOrHttp(raw, rest, src, isHttp = false, defaultTls = false)
                "http", "https" -> parseSocksOrHttp(raw, rest, src, isHttp = true, defaultTls = scheme == "https")
                else -> null
            }
        } catch (t: Throwable) {
            null
        }
    }

    @JvmStatic
    @JvmOverloads
    fun parseContent(rawText: String?, sourceId: String = "manual"): List<ProxyNode> {
        if (rawText.isNullOrBlank()) return emptyList()
        return try {
            var text = stripBom(rawText).trim()
            if (text.length > MAX_CONTENT_CHARS) text = text.substring(0, MAX_CONTENT_CHARS)
            val out = LinkedHashMap<String, ProxyNode>()
            collectContent(text, sourceId.ifBlank { "manual" }, 0, out)
            out.values.toList()
        } catch (t: Throwable) {
            emptyList()
        }
    }

    // ==================== Content dispatch ====================

    private fun collectContent(
        text: String,
        sourceId: String,
        depth: Int,
        out: MutableMap<String, ProxyNode>,
    ) {
        val trimmed = text.trim()
        if (trimmed.isEmpty() || depth > MAX_BASE64_DEPTH) return

        // 1) sing-box JSON (single document, array, or concatenated documents)
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            val nodes = parseJsonContent(trimmed, sourceId)
            if (nodes.isNotEmpty()) {
                addAll(out, nodes)
                return
            }
        }

        // 2) Clash / Mihomo YAML
        if (looksLikeClashYaml(trimmed)) {
            val nodes = parseClashYaml(trimmed, sourceId)
            if (nodes.isNotEmpty()) {
                addAll(out, nodes)
                return
            }
        }

        // 3) plain share-link lines
        val lineNodes = parseLinkLines(trimmed, sourceId)
        if (lineNodes.isNotEmpty()) {
            addAll(out, lineNodes)
            return
        }

        // 4) whole-body Base64 wrapping another payload
        if (depth < MAX_BASE64_DEPTH) {
            val decoded = decodeBase64Flexible(trimmed)?.let { String(it, Charsets.UTF_8).trim() }
            if (!decoded.isNullOrBlank() && decoded != trimmed && looksLikeSubscriptionPayload(decoded)) {
                collectContent(decoded, sourceId, depth + 1, out)
            }
        }
    }

    private fun looksLikeSubscriptionPayload(text: String): Boolean {
        val t = text.trimStart()
        return t.contains("://") || t.contains("proxies:") || t.startsWith("{") || t.startsWith("[")
    }

    private fun addAll(out: MutableMap<String, ProxyNode>, nodes: List<ProxyNode>) {
        for (n in nodes) {
            if (!out.containsKey(n.id)) out[n.id] = n
        }
    }

    private fun parseLinkLines(text: String, sourceId: String): List<ProxyNode> {
        val nodes = ArrayList<ProxyNode>()
        var lines = 0
        for (rawLine in text.lineSequence()) {
            lines++
            if (lines > 20000) break
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//")) continue
            if (!line.contains("://")) continue
            val node = parseSingleUri(line, sourceId)
            if (node != null) nodes.add(node)
        }
        return nodes
    }

    // ==================== sing-box JSON ====================

    private fun parseJsonContent(text: String, sourceId: String): List<ProxyNode> {
        val nodes = ArrayList<ProxyNode>()
        for (doc in splitJsonDocuments(text)) {
            try {
                if (doc.startsWith("[")) {
                    val arr = JSONArray(doc)
                    for (i in 0 until arr.length()) {
                        val item = arr.optJSONObject(i) ?: continue
                        nodes.addAll(extractFromJsonObject(item, sourceId))
                    }
                } else if (doc.startsWith("{")) {
                    val obj = JSONObject(doc)
                    nodes.addAll(extractFromJsonObject(obj, sourceId))
                }
            } catch (t: Throwable) {
                // skip malformed document
            }
        }
        return nodes
    }

    private fun extractFromJsonObject(obj: JSONObject, sourceId: String): List<ProxyNode> {
        val nodes = ArrayList<ProxyNode>()
        val outbounds = obj.optJSONArray("outbounds")
        if (outbounds != null) {
            for (i in 0 until outbounds.length()) {
                val ob = outbounds.optJSONObject(i) ?: continue
                val node = outboundToNode(ob, sourceId) ?: continue
                nodes.add(node)
            }
            return nodes
        }
        val single = outboundToNode(obj, sourceId)
        if (single != null) nodes.add(single)
        return nodes
    }

    private fun outboundToNode(ob: JSONObject, sourceId: String): ProxyNode? {
        return try {
            val rawType = ob.optString("type", "").trim().lowercase(Locale.ROOT)
            val protocol = ProxyProtocols.normalize(rawType) ?: return null
            val server = ob.optString("server", "").trim()
            val port = when (val p = ob.opt("server_port")) {
                is Number -> p.toInt()
                is String -> p.trim().toIntOrNull() ?: 0
                else -> 0
            }
            if (server.isEmpty() || port !in 1..65535) return null

            val copy = JSONObject(ob.toString())
            copy.remove("tag")
            // detour points at another outbound tag that may not exist in the built config
            copy.remove("detour")
            copy.put("type", protocol)
            copy.put("server", server)
            copy.put("server_port", port)

            val tag = ob.optString("tag", "").trim()
            val name = tag.ifEmpty { "$protocol-$server:$port" }
            val json = copy.toString()
            val id = makeNodeId(protocol, server, port, json, "")
            ProxyNode(
                id = id,
                name = name,
                protocol = protocol,
                server = server,
                port = port,
                sourceId = sourceId,
                rawUri = "",
                outboundJson = json,
                lastLatencyMs = -1,
            )
        } catch (t: Throwable) {
            null
        }
    }

    /** Split concatenated top-level JSON values; returns the trimmed text when it parses whole. */
    private fun splitJsonDocuments(text: String): List<String> {
        val trimmed = text.trim()
        try {
            if (trimmed.startsWith("{")) {
                JSONObject(trimmed)
                return listOf(trimmed)
            }
            if (trimmed.startsWith("[")) {
                JSONArray(trimmed)
                return listOf(trimmed)
            }
        } catch (t: Throwable) {
            // fall through to the scanner
        }
        val docs = ArrayList<String>()
        var depth = 0
        var start = -1
        var inString = false
        var escaped = false
        for (i in trimmed.indices) {
            val c = trimmed[i]
            if (inString) {
                if (escaped) escaped = false
                else if (c == '\\') escaped = true
                else if (c == '"') inString = false
                continue
            }
            when (c) {
                '"' -> inString = true
                '{', '[' -> {
                    if (depth == 0) start = i
                    depth++
                }
                '}', ']' -> {
                    if (depth > 0) depth--
                    if (depth == 0 && start >= 0) {
                        docs.add(trimmed.substring(start, i + 1))
                        start = -1
                        if (docs.size >= 512) return docs
                    }
                }
            }
        }
        return docs
    }

    // ==================== URI parsing ====================

    private class UriParts(
        val name: String,
        val userInfo: String,
        val host: String,
        val port: Int,
        val query: Map<String, String>,
    )

    private fun splitStandardUri(rest: String, defaultPort: Int = -1): UriParts? {
        val hashIdx = rest.indexOf('#')
        val beforeHash = if (hashIdx >= 0) rest.substring(0, hashIdx) else rest
        val name = if (hashIdx >= 0) decodePercent(rest.substring(hashIdx + 1)).trim() else ""
        val qIdx = beforeHash.indexOf('?')
        val main = if (qIdx >= 0) beforeHash.substring(0, qIdx) else beforeHash
        val query = if (qIdx >= 0) parseQuery(beforeHash.substring(qIdx + 1)) else emptyMap()
        val atIdx = main.lastIndexOf('@')
        val userInfo: String
        val hostPort: String
        if (atIdx >= 0) {
            userInfo = main.substring(0, atIdx)
            hostPort = main.substring(atIdx + 1)
        } else {
            userInfo = ""
            hostPort = main
        }
        val hp = parseHostPort(hostPort, defaultPort) ?: return null
        return UriParts(name, userInfo, hp.first, hp.second, query)
    }

    private fun parseHostPort(rawHostPort: String, defaultPort: Int = -1): Pair<String, Int>? {
        var s = rawHostPort.trim()
        val slash = s.indexOf('/')
        if (slash >= 0) s = s.substring(0, slash)
        if (s.isEmpty()) return null
        val host: String
        val portStr: String
        if (s.startsWith("[")) {
            val close = s.indexOf(']')
            if (close < 0) return null
            host = s.substring(1, close)
            val after = s.substring(close + 1)
            portStr = if (after.startsWith(":")) after.substring(1) else ""
        } else {
            val colon = s.lastIndexOf(':')
            if (colon >= 0) {
                host = s.substring(0, colon)
                portStr = s.substring(colon + 1)
            } else {
                host = s
                portStr = ""
            }
        }
        val cleanHost = host.trim()
        if (cleanHost.isEmpty()) return null
        val port = if (portStr.isEmpty()) defaultPort else (portStr.toIntOrNull() ?: return null)
        if (port !in 1..65535) return null
        return cleanHost to port
    }

    private fun parseQuery(query: String): Map<String, String> {
        val map = LinkedHashMap<String, String>()
        if (query.isEmpty()) return map
        for (part in query.split("&")) {
            if (part.isEmpty()) continue
            val eq = part.indexOf('=')
            val key = decodePercent(if (eq >= 0) part.substring(0, eq) else part).trim().lowercase(Locale.ROOT)
            val value = if (eq >= 0) decodePercent(part.substring(eq + 1)).trim() else ""
            if (key.isNotEmpty() && !map.containsKey(key)) map[key] = value
        }
        return map
    }

    private fun firstParam(q: Map<String, String>, vararg keys: String): String? {
        for (k in keys) {
            val v = q[k]
            if (!v.isNullOrBlank()) return v
        }
        return null
    }

    private fun isTrue(v: String?): Boolean {
        val s = v?.trim()?.lowercase(Locale.ROOT) ?: return false
        return s == "1" || s == "true" || s == "yes" || s == "on"
    }

    /** Percent-decoding that leaves '+' alone (base64 payloads use it). */
    private fun decodePercent(s: String): String {
        if (s.isEmpty() || !s.contains('%')) return s
        return try {
            val out = ByteArrayOutputStream(s.length)
            var i = 0
            while (i < s.length) {
                val c = s[i]
                if (c == '%' && i + 2 < s.length) {
                    val hi = hexVal(s[i + 1])
                    val lo = hexVal(s[i + 2])
                    if (hi >= 0 && lo >= 0) {
                        out.write((hi shl 4) or lo)
                        i += 3
                        continue
                    }
                }
                val cp = Character.codePointAt(s, i)
                val chunk = String(Character.toChars(cp)).toByteArray(Charsets.UTF_8)
                out.write(chunk, 0, chunk.size)
                i += Character.charCount(cp)
            }
            String(out.toByteArray(), Charsets.UTF_8)
        } catch (t: Throwable) {
            s
        }
    }

    private fun hexVal(c: Char): Int = when (c) {
        in '0'..'9' -> c - '0'
        in 'a'..'f' -> c - 'a' + 10
        in 'A'..'F' -> c - 'A' + 10
        else -> -1
    }

    private fun decodeBase64Flexible(input: String): ByteArray? {
        val cleaned = StringBuilder(input.length)
        for (ch in input) {
            if (ch == '\n' || ch == '\r' || ch == ' ' || ch == '\t' || ch == '\uFEFF') continue
            cleaned.append(ch)
        }
        if (cleaned.isEmpty()) return null
        val normalized = cleaned.toString().replace('-', '+').replace('_', '/')
        val padded = when (normalized.length % 4) {
            0 -> normalized
            2 -> "$normalized=="
            3 -> "$normalized="
            else -> return null
        }
        return try {
            Base64.getDecoder().decode(padded)
        } catch (t: Throwable) {
            null
        }
    }

    private fun alpnList(v: String?): JSONArray? {
        val raw = v?.trim().orEmpty()
        if (raw.isEmpty()) return null
        val items = raw.removePrefix("[")
            .removeSuffix("]")
            .split(',')
            .map { it.trim().trim('"', '\'') }
            .filter { it.isNotEmpty() }
        if (items.isEmpty()) return null
        val arr = JSONArray()
        for (item in items) arr.put(item)
        return arr
    }

    private fun buildTls(
        serverName: String,
        insecure: Boolean = false,
        alpn: JSONArray? = null,
        fingerprint: String? = null,
        realityPublicKey: String? = null,
        realityShortId: String? = null,
    ): JSONObject {
        val tls = JSONObject()
        tls.put("enabled", true)
        if (serverName.isNotBlank()) tls.put("server_name", serverName)
        if (insecure) tls.put("insecure", true)
        if (alpn != null) tls.put("alpn", alpn)
        val hasReality = !realityPublicKey.isNullOrBlank()
        val fp = fingerprint?.trim()?.ifEmpty { null } ?: if (hasReality) "chrome" else null
        if (fp != null) {
            val utls = JSONObject()
            utls.put("enabled", true)
            utls.put("fingerprint", fp)
            tls.put("utls", utls)
        }
        if (hasReality) {
            val reality = JSONObject()
            reality.put("enabled", true)
            reality.put("public_key", realityPublicKey!!.trim())
            reality.put("short_id", realityShortId?.trim() ?: "")
            tls.put("reality", reality)
        }
        return tls
    }

    private fun buildTransport(
        network: String,
        path: String?,
        host: String?,
        serviceName: String?,
    ): JSONObject? {
        return when (network.trim().lowercase(Locale.ROOT)) {
            "ws", "websocket" -> {
                val t = JSONObject()
                t.put("type", "ws")
                t.put("path", path?.trim()?.ifEmpty { null } ?: "/")
                val h = host?.trim().orEmpty()
                if (h.isNotEmpty()) {
                    val headers = JSONObject()
                    headers.put("Host", h)
                    t.put("headers", headers)
                }
                t
            }
            "grpc", "gun" -> {
                val t = JSONObject()
                t.put("type", "grpc")
                t.put("service_name", serviceName?.trim()?.ifEmpty { null } ?: path?.trim() ?: "")
                t
            }
            "http", "h2" -> {
                val t = JSONObject()
                t.put("type", "http")
                t.put("path", path?.trim()?.ifEmpty { null } ?: "/")
                val h = host?.trim().orEmpty()
                if (h.isNotEmpty()) {
                    val hosts = JSONArray()
                    for (item in h.split(',')) {
                        val s = item.trim()
                        if (s.isNotEmpty()) hosts.put(s)
                    }
                    if (hosts.length() > 0) t.put("host", hosts)
                }
                t
            }
            else -> null
        }
    }

    // ==================== vless ====================

    private fun parseVless(raw: String, rest: String, sourceId: String): ProxyNode? {
        val p = splitStandardUri(rest, defaultPort = 443) ?: return null
        val uuid = decodePercent(p.userInfo).trim()
        if (uuid.isEmpty()) return null
        val q = p.query

        val security = (firstParam(q, "security") ?: "none").lowercase(Locale.ROOT)
        val sni = firstParam(q, "sni", "servername", "peer")
        val fp = firstParam(q, "fp", "fingerprint")
        val flowRaw = firstParam(q, "flow")
        val flow = flowRaw?.takeIf {
            it.equals("xtls-rprx-vision", true) || it.equals("xtls-rprx-vision-udp443", true)
        }
        val network = firstParam(q, "type", "net") ?: "tcp"
        val path = firstParam(q, "path")
        val host = firstParam(q, "host")
        val serviceName = firstParam(q, "servicename", "service_name") ?: path
        val insecure = isTrue(firstParam(q, "allowinsecure", "insecure", "skip-cert-verify"))
        val alpn = alpnList(firstParam(q, "alpn"))

        val out = JSONObject()
        out.put("type", ProxyProtocols.VLESS)
        out.put("server", p.host)
        out.put("server_port", p.port)
        out.put("uuid", uuid)
        if (flow != null) out.put("flow", flow)

        if (security == "tls" || security == "reality" || security == "xtls") {
            var pbk: String? = null
            var sid: String? = null
            if (security == "reality") {
                pbk = firstParam(q, "pbk", "publickey", "public_key") ?: return null
                sid = firstParam(q, "sid", "shortid", "short_id")
            }
            out.put(
                "tls",
                buildTls(
                    serverName = sni ?: host ?: p.host,
                    insecure = insecure,
                    alpn = alpn,
                    fingerprint = fp ?: if (security == "reality") "chrome" else null,
                    realityPublicKey = pbk,
                    realityShortId = sid,
                ),
            )
        }

        val transport = buildTransport(network, path, host, serviceName)
        if (transport != null) out.put("transport", transport)

        val name = p.name.ifBlank { "vless-${p.host}:${p.port}" }
        return buildNode(ProxyProtocols.VLESS, name, p.host, p.port, sourceId, raw, out.toString())
    }

    // ==================== vmess ====================

    private fun parseVmess(raw: String, rest: String, sourceId: String): ProxyNode? {
        var body = rest
        var fragName = ""
        val hashIdx = body.indexOf('#')
        if (hashIdx >= 0) {
            fragName = decodePercent(body.substring(hashIdx + 1)).trim()
            body = body.substring(0, hashIdx)
        }
        val qIdx = body.indexOf('?')
        if (qIdx >= 0) body = body.substring(0, qIdx)
        body = body.trim()
        if (body.isEmpty()) return null
        if (body.contains('%')) body = decodePercent(body)
        val jsonText = if (body.startsWith("{")) {
            body
        } else {
            decodeBase64Flexible(body)?.let { String(it, Charsets.UTF_8) } ?: return null
        }
        val obj = try {
            JSONObject(jsonText.trim())
        } catch (t: Throwable) {
            return null
        }
        return vmessJsonToNode(obj, raw, sourceId, fragName)
    }

    private fun vmessJsonToNode(
        obj: JSONObject,
        rawUri: String,
        sourceId: String,
        fallbackName: String,
    ): ProxyNode? {
        val add = obj.optString("add", "").trim()
        val port = obj.optString("port", "").trim().toIntOrNull() ?: obj.optInt("port", 0)
        if (add.isEmpty() || port !in 1..65535) return null
        val uuid = obj.optString("id", "").trim()
        if (uuid.isEmpty()) return null

        val ps = obj.optString("ps", "").trim().ifEmpty { fallbackName }
        val aidRaw = obj.optString("aid", "").trim().ifEmpty { obj.optString("alterId", "").trim() }
        val aid = aidRaw.toIntOrNull() ?: 0
        val scy = obj.optString("scy", "").trim()
            .ifEmpty { obj.optString("security", "").trim() }
            .ifEmpty { "auto" }
        val network = obj.optString("net", "").trim().ifEmpty { "tcp" }.lowercase(Locale.ROOT)
        val host = obj.optString("host", "").trim()
        val path = obj.optString("path", "").trim()
        val sni = obj.optString("sni", "").trim().ifEmpty { host }
        val fp = obj.optString("fp", "").trim().ifEmpty { obj.optString("client-fingerprint", "").trim() }
        val alpn = obj.optString("alpn", "").trim()
        val tlsOn = when (val tlsRaw = obj.opt("tls")) {
            is Boolean -> tlsRaw
            is String -> {
                val t = tlsRaw.trim().lowercase(Locale.ROOT)
                t == "tls" || t == "true" || t == "1" || t == "reality"
            }
            else -> false
        }
        val insecure = jsonBool(obj, "allowInsecure") || jsonBool(obj, "skip-cert-verify") || jsonBool(obj, "insecure")

        val out = JSONObject()
        out.put("type", ProxyProtocols.VMESS)
        out.put("server", add)
        out.put("server_port", port)
        out.put("uuid", uuid)
        out.put("alter_id", aid)
        out.put("security", normalizeVmessSecurity(scy))
        if (tlsOn) {
            out.put("tls", buildTls(sni.ifEmpty { add }, insecure, alpnList(alpn), fp.ifEmpty { "chrome" }))
        }
        val transport = buildTransport(network, path.ifEmpty { null }, host.ifEmpty { null }, path.ifEmpty { null })
        if (transport != null) out.put("transport", transport)

        val name = ps.ifEmpty { "vmess-$add:$port" }
        return buildNode(ProxyProtocols.VMESS, name, add, port, sourceId, rawUri, out.toString())
    }

    private fun normalizeVmessSecurity(raw: String?): String {
        val v = raw?.trim()?.lowercase(Locale.ROOT) ?: return "auto"
        return when (v) {
            "none" -> "none"
            "zero" -> "zero"
            "aes-128-gcm" -> "aes-128-gcm"
            "chacha20-poly1305", "chacha20-poly1305-ietf" -> "chacha20-poly1305"
            "aes-128-ctr" -> "aes-128-ctr"
            else -> "auto"
        }
    }

    private fun jsonBool(obj: JSONObject, key: String): Boolean {
        val v = obj.opt(key) ?: return false
        return when (v) {
            is Boolean -> v
            is Number -> v.toInt() != 0
            is String -> {
                val t = v.trim().lowercase(Locale.ROOT)
                t == "true" || t == "1" || t == "yes"
            }
            else -> false
        }
    }

    // ==================== trojan ====================

    private fun parseTrojan(raw: String, rest: String, sourceId: String): ProxyNode? {
        val p = splitStandardUri(rest, defaultPort = 443) ?: return null
        val password = decodePercent(p.userInfo).trim()
        if (password.isEmpty()) return null
        val q = p.query

        val insecure = isTrue(firstParam(q, "allowinsecure", "insecure", "skip-cert-verify"))
        val sni = firstParam(q, "sni", "peer", "servername") ?: p.host
        val fp = firstParam(q, "fp", "fingerprint") ?: "chrome"
        val network = firstParam(q, "type", "net") ?: "tcp"
        val path = firstParam(q, "path")
        val host = firstParam(q, "host")
        val serviceName = firstParam(q, "servicename", "service_name") ?: path

        val out = JSONObject()
        out.put("type", ProxyProtocols.TROJAN)
        out.put("server", p.host)
        out.put("server_port", p.port)
        out.put("password", password)
        out.put("tls", buildTls(sni, insecure, alpnList(firstParam(q, "alpn")), fp))
        val transport = buildTransport(network, path, host, serviceName)
        if (transport != null) out.put("transport", transport)

        val name = p.name.ifBlank { "trojan-${p.host}:${p.port}" }
        return buildNode(ProxyProtocols.TROJAN, name, p.host, p.port, sourceId, raw, out.toString())
    }

    // ==================== shadowsocks ====================

    private fun parseShadowsocks(raw: String, rest: String, sourceId: String): ProxyNode? {
        val hashIdx = rest.indexOf('#')
        val beforeHash = if (hashIdx >= 0) rest.substring(0, hashIdx) else rest
        val name = if (hashIdx >= 0) decodePercent(rest.substring(hashIdx + 1)).trim() else ""
        val qIdx = beforeHash.indexOf('?')
        val main = (if (qIdx >= 0) beforeHash.substring(0, qIdx) else beforeHash).trim()
        if (main.isEmpty()) return null

        var method: String
        var password: String
        var host: String
        var port: Int

        val atIdx = main.lastIndexOf('@')
        if (atIdx > 0) {
            // SIP002: ss://base64(method:password)@host:port#name
            val userPart = main.substring(0, atIdx)
            val hp = parseHostPort(main.substring(atIdx + 1), -1) ?: return null
            host = hp.first
            port = hp.second
            val rawUser = decodePercent(userPart)
            val decoded = decodeBase64Flexible(rawUser)?.let { String(it, Charsets.UTF_8) } ?: rawUser
            val creds = if (decoded.contains(':')) decoded else rawUser
            if (!creds.contains(':')) return null
            method = creds.substringBefore(':').trim()
            password = creds.substringAfter(':')
        } else {
            // legacy: ss://base64(method:password@host:port)#name
            val decoded = decodeBase64Flexible(main)?.let { String(it, Charsets.UTF_8) } ?: return null
            val at = decoded.lastIndexOf('@')
            if (at <= 0) return null
            val creds = decoded.substring(0, at)
            val hp = parseHostPort(decoded.substring(at + 1), -1) ?: return null
            if (!creds.contains(':')) return null
            method = creds.substringBefore(':').trim()
            password = creds.substringAfter(':')
            host = hp.first
            port = hp.second
        }
        if (method.isEmpty()) return null

        val out = JSONObject()
        out.put("type", ProxyProtocols.SHADOWSOCKS)
        out.put("server", host)
        out.put("server_port", port)
        out.put("method", method)
        out.put("password", password)

        val displayName = name.ifBlank { "shadowsocks-$host:$port" }
        return buildNode(ProxyProtocols.SHADOWSOCKS, displayName, host, port, sourceId, raw, out.toString())
    }

    // ==================== hysteria2 ====================

    private fun parseHysteria2(raw: String, rest: String, sourceId: String): ProxyNode? {
        val p = splitStandardUri(rest, defaultPort = 443) ?: return null
        val q = p.query
        val password = decodePercent(p.userInfo).trim()

        val out = JSONObject()
        out.put("type", ProxyProtocols.HYSTERIA2)
        out.put("server", p.host)
        out.put("server_port", p.port)
        out.put("password", password)
        val insecure = isTrue(firstParam(q, "insecure", "allowinsecure", "skip-cert-verify"))
        val sni = firstParam(q, "sni", "peer", "servername") ?: p.host
        out.put("tls", buildTls(sni, insecure, alpnList(firstParam(q, "alpn")), firstParam(q, "fp", "fingerprint")))
        val obfs = firstParam(q, "obfs")?.lowercase(Locale.ROOT)
        if (!obfs.isNullOrBlank() && obfs != "none") {
            val obfsObj = JSONObject()
            obfsObj.put("type", obfs)
            obfsObj.put("password", firstParam(q, "obfs-password", "obfs_password", "obfspassword") ?: "")
            out.put("obfs", obfsObj)
        }

        val name = p.name.ifBlank { "hysteria2-${p.host}:${p.port}" }
        return buildNode(ProxyProtocols.HYSTERIA2, name, p.host, p.port, sourceId, raw, out.toString())
    }

    // ==================== socks / http ====================

    private fun parseSocksOrHttp(
        raw: String,
        rest: String,
        sourceId: String,
        isHttp: Boolean,
        defaultTls: Boolean,
    ): ProxyNode? {
        val defaultPort = if (isHttp) (if (defaultTls) 443 else 80) else 1080
        val p = splitStandardUri(rest, defaultPort = defaultPort) ?: return null
        val q = p.query
        val protocol = if (isHttp) ProxyProtocols.HTTP else ProxyProtocols.SOCKS

        var username = ""
        var password = ""
        val ui = p.userInfo.trim()
        if (ui.isNotEmpty()) {
            val decoded = decodePercent(ui)
            if (decoded.contains(':')) {
                username = decoded.substringBefore(':')
                password = decoded.substringAfter(':')
            } else {
                val b64 = decodeBase64Flexible(decoded)?.let { String(it, Charsets.UTF_8) }
                if (b64 != null && b64.contains(':')) {
                    username = b64.substringBefore(':')
                    password = b64.substringAfter(':')
                } else {
                    username = decoded
                }
            }
        }

        val out = JSONObject()
        out.put("type", protocol)
        out.put("server", p.host)
        out.put("server_port", p.port)
        if (!isHttp) out.put("version", "5")
        if (username.isNotEmpty()) out.put("username", username)
        if (password.isNotEmpty()) out.put("password", password)
        if (isHttp) {
            val insecure = isTrue(firstParam(q, "allowinsecure", "insecure", "skip-cert-verify"))
            val tlsOn = defaultTls || isTrue(firstParam(q, "tls"))
            if (tlsOn) {
                val sni = firstParam(q, "sni", "servername") ?: p.host
                out.put("tls", buildTls(sni, insecure, alpnList(firstParam(q, "alpn")), firstParam(q, "fp", "fingerprint")))
            }
        }

        val name = p.name.ifBlank { "$protocol-${p.host}:${p.port}" }
        return buildNode(protocol, name, p.host, p.port, sourceId, raw, out.toString())
    }

    // ==================== shared node helpers ====================

    private fun buildNode(
        protocol: String,
        name: String,
        server: String,
        port: Int,
        sourceId: String,
        rawUri: String,
        outboundJson: String,
    ): ProxyNode? {
        val host = server.trim()
        if (host.isEmpty() || port !in 1..65535) return null
        if (outboundJson.isBlank()) return null
        val displayName = name.trim().ifEmpty { "$protocol-$host:$port" }
        val id = makeNodeId(protocol, host, port, outboundJson, rawUri)
        return ProxyNode(
            id = id,
            name = displayName,
            protocol = protocol,
            server = host,
            port = port,
            sourceId = sourceId.ifBlank { "manual" },
            rawUri = rawUri,
            outboundJson = outboundJson,
            lastLatencyMs = -1,
        )
    }

    private fun makeNodeId(
        protocol: String,
        server: String,
        port: Int,
        outboundJson: String,
        rawUri: String,
    ): String {
        val basis = if (rawUri.isNotBlank()) {
            "$protocol|$rawUri"
        } else {
            "$protocol|${server.lowercase(Locale.ROOT)}|$port|$outboundJson"
        }
        return "$protocol-${sha256Hex(basis).substring(0, 16)}"
    }

    private fun sha256Hex(input: String): String {
        val md = MessageDigest.getInstance("SHA-256")
        val bytes = md.digest(input.toByteArray(Charsets.UTF_8))
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) sb.append(String.format(Locale.ROOT, "%02x", b))
        return sb.toString()
    }

    private fun stripBom(s: String): String = if (s.startsWith("\uFEFF")) s.substring(1) else s

    // ==================== Clash / Mihomo YAML ====================

    private class YamlLine(val indent: Int, var text: String)

    private fun looksLikeClashYaml(text: String): Boolean {
        var scanned = 0
        for (line in text.lineSequence()) {
            scanned++
            if (scanned > 50000) break
            val noComment = stripYamlComment(line)
            val t = noComment.trimStart()
            if (t.startsWith("proxies:")) {
                val indent = noComment.length - t.length
                if (indent <= 4) return true
            }
        }
        return false
    }

    private fun stripYamlComment(line: String): String {
        var inSingle = false
        var inDouble = false
        var escaped = false
        for (i in line.indices) {
            val c = line[i]
            if (inDouble) {
                if (escaped) escaped = false
                else if (c == '\\') escaped = true
                else if (c == '"') inDouble = false
                continue
            }
            if (inSingle) {
                if (c == '\'') inSingle = false
                continue
            }
            when (c) {
                '"' -> inDouble = true
                '\'' -> inSingle = true
                '#' -> if (i == 0 || line[i - 1].isWhitespace()) return line.substring(0, i)
            }
        }
        return line
    }

    private fun parseClashYaml(text: String, sourceId: String): List<ProxyNode> {
        val rawLines = text.lines()
        var startIdx = -1
        var baseIndent = 0
        for (i in rawLines.indices) {
            val noComment = stripYamlComment(rawLines[i])
            val t = noComment.trimStart()
            if (t.startsWith("proxies:")) {
                val indent = noComment.length - t.length
                if (indent <= 4) {
                    startIdx = i
                    baseIndent = indent
                    break
                }
            }
        }
        if (startIdx < 0) return emptyList()

        val block = ArrayList<YamlLine>()
        var i = startIdx + 1
        var scanned = 0
        while (i < rawLines.size && scanned < 200000) {
            scanned++
            val noComment = stripYamlComment(rawLines[i])
            if (noComment.isBlank()) {
                i++
                continue
            }
            val indent = noComment.length - noComment.trimStart().length
            val t = noComment.trim()
            if (indent <= baseIndent && !t.startsWith("- ") && t != "-") break
            block.add(YamlLine(indent, t))
            i++
        }
        if (block.isEmpty()) return emptyList()
        val first = block[0]
        if (!first.text.startsWith("- ") && first.text != "-") return emptyList()

        val nodes = ArrayList<ProxyNode>()
        try {
            val idx = intArrayOf(0)
            val items = parseYamlSequence(block, idx, first.indent)
            for (item in items) {
                val map = item as? Map<*, *> ?: continue
                val node = clashMapToNode(map, sourceId) ?: continue
                nodes.add(node)
            }
        } catch (t: Throwable) {
            return emptyList()
        }
        return nodes
    }

    private fun parseYamlSequence(
        lines: MutableList<YamlLine>,
        idx: IntArray,
        indent: Int,
    ): List<Any?> {
        val result = ArrayList<Any?>()
        var guard = 0
        while (idx[0] < lines.size && guard < 200000) {
            guard++
            val line = lines[idx[0]]
            if (line.indent < indent) break
            if (line.indent > indent) {
                idx[0]++
                continue
            }
            if (!(line.text.startsWith("- ") || line.text == "-")) break
            val afterDash = if (line.text == "-") "" else line.text.substring(1)
            val content = afterDash.trim()
            if (content.isEmpty()) {
                idx[0]++
                if (idx[0] < lines.size && lines[idx[0]].indent > indent) {
                    val next = lines[idx[0]]
                    if (next.text.startsWith("- ") || next.text == "-") {
                        result.add(parseYamlSequence(lines, idx, next.indent))
                    } else {
                        result.add(parseYamlMapping(lines, idx, next.indent))
                    }
                } else {
                    result.add(null)
                }
                continue
            }
            if (content.startsWith("{") || content.startsWith("[")) {
                result.add(try {
                    parseFlow(content)
                } catch (t: Throwable) {
                    null
                })
                idx[0]++
                continue
            }
            if (yamlKeyColon(content) > 0) {
                // Block mapping starting on the dash line: rewrite as the first entry.
                val lead = afterDash.length - afterDash.trimStart().length
                val itemIndent = indent + 1 + lead
                lines[idx[0]] = YamlLine(itemIndent, content)
                result.add(parseYamlMapping(lines, idx, itemIndent))
                continue
            }
            result.add(unquoteScalar(content))
            idx[0]++
        }
        return result
    }

    private fun parseYamlMapping(
        lines: MutableList<YamlLine>,
        idx: IntArray,
        indent: Int,
    ): Map<String, Any?> {
        val map = LinkedHashMap<String, Any?>()
        var guard = 0
        while (idx[0] < lines.size && guard < 200000) {
            guard++
            val line = lines[idx[0]]
            if (line.indent < indent) break
            if (line.indent > indent) {
                idx[0]++
                continue
            }
            if (line.text.startsWith("- ") || line.text == "-") break
            val colon = yamlKeyColon(line.text)
            if (colon < 0) {
                idx[0]++
                continue
            }
            val key = unquoteScalar(line.text.substring(0, colon).trim())
            val rest = line.text.substring(colon + 1).trim()
            idx[0]++
            if (rest.isEmpty()) {
                if (idx[0] < lines.size) {
                    val next = lines[idx[0]]
                    val isSeq = next.text.startsWith("- ") || next.text == "-"
                    if (next.indent > indent) {
                        map[key] = if (isSeq) {
                            parseYamlSequence(lines, idx, next.indent)
                        } else {
                            parseYamlMapping(lines, idx, next.indent)
                        }
                    } else if (next.indent == indent && isSeq) {
                        map[key] = parseYamlSequence(lines, idx, next.indent)
                    } else {
                        map[key] = null
                    }
                } else {
                    map[key] = null
                }
            } else if (rest.startsWith("{")) {
                map[key] = try {
                    parseFlow(rest)
                } catch (t: Throwable) {
                    null
                }
            } else if (rest.startsWith("[")) {
                map[key] = try {
                    parseFlow(rest)
                } catch (t: Throwable) {
                    null
                }
            } else if (rest == "|" || rest == ">" || rest == "|-" || rest == ">-" || rest == "|+" || rest == ">+") {
                val sb = StringBuilder()
                while (idx[0] < lines.size && lines[idx[0]].indent > indent) {
                    if (sb.isNotEmpty()) sb.append('\n')
                    sb.append(lines[idx[0]].text)
                    idx[0]++
                }
                map[key] = sb.toString()
            } else {
                map[key] = unquoteScalar(rest)
            }
        }
        return map
    }

    /** Index of the `key: value` colon (followed by whitespace or end), ignoring quoted regions. */
    private fun yamlKeyColon(text: String): Int {
        var inSingle = false
        var inDouble = false
        var escaped = false
        for (i in text.indices) {
            val c = text[i]
            if (inDouble) {
                if (escaped) escaped = false
                else if (c == '\\') escaped = true
                else if (c == '"') inDouble = false
                continue
            }
            if (inSingle) {
                if (c == '\'') inSingle = false
                continue
            }
            when (c) {
                '"' -> inDouble = true
                '\'' -> inSingle = true
                ':' -> if (i == text.length - 1 || text[i + 1] == ' ' || text[i + 1] == '\t') return i
            }
        }
        return -1
    }

    private fun unquoteScalar(s: String): String {
        val t = s.trim()
        if (t.length >= 2) {
            if (t.startsWith("\"") && t.endsWith("\"")) {
                return t.substring(1, t.length - 1)
                    .replace("\\\"", "\"")
                    .replace("\\\\", "\\")
                    .replace("\\n", "\n")
                    .replace("\\t", "\t")
            }
            if (t.startsWith("'") && t.endsWith("'")) {
                return t.substring(1, t.length - 1).replace("''", "'")
            }
        }
        return t
    }

    // ==================== flow-map / flow-list parser ====================

    private class FlowCursor(val s: String) {
        var pos = 0
    }

    private fun parseFlow(s: String): Any? {
        val c = FlowCursor(s.trim())
        return parseFlowValue(c)
    }

    private fun flowSkipWs(c: FlowCursor) {
        while (c.pos < c.s.length) {
            val ch = c.s[c.pos]
            if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') c.pos++ else break
        }
    }

    private fun parseFlowValue(c: FlowCursor): Any? {
        flowSkipWs(c)
        if (c.pos >= c.s.length) return null
        return when (c.s[c.pos]) {
            '{' -> parseFlowMap(c)
            '[' -> parseFlowList(c)
            '"', '\'' -> parseFlowQuoted(c)
            else -> unquoteScalar(flowReadBare(c, ",}]"))
        }
    }

    private fun flowReadBare(c: FlowCursor, stops: String): String {
        val sb = StringBuilder()
        while (c.pos < c.s.length) {
            val ch = c.s[c.pos]
            if (stops.indexOf(ch) >= 0) break
            sb.append(ch)
            c.pos++
        }
        return sb.toString().trim()
    }

    private fun parseFlowQuoted(c: FlowCursor): String {
        val quote = c.s[c.pos]
        c.pos++
        val sb = StringBuilder()
        while (c.pos < c.s.length) {
            val ch = c.s[c.pos]
            if (quote == '"' && ch == '\\' && c.pos + 1 < c.s.length) {
                val next = c.s[c.pos + 1]
                sb.append(
                    when (next) {
                        'n' -> '\n'
                        't' -> '\t'
                        'r' -> '\r'
                        else -> next
                    },
                )
                c.pos += 2
                continue
            }
            if (ch == quote) {
                if (quote == '\'' && c.pos + 1 < c.s.length && c.s[c.pos + 1] == '\'') {
                    sb.append('\'')
                    c.pos += 2
                    continue
                }
                c.pos++
                break
            }
            sb.append(ch)
            c.pos++
        }
        return sb.toString()
    }

    private fun parseFlowMap(c: FlowCursor): Map<String, Any?> {
        val map = LinkedHashMap<String, Any?>()
        c.pos++ // consume '{'
        var guard = 0
        while (c.pos < c.s.length && guard < 20000) {
            guard++
            flowSkipWs(c)
            if (c.pos >= c.s.length) break
            val ch = c.s[c.pos]
            if (ch == '}') {
                c.pos++
                break
            }
            if (ch == ',') {
                c.pos++
                continue
            }
            val key: String = if (c.s[c.pos] == '"' || c.s[c.pos] == '\'') {
                parseFlowQuoted(c)
            } else {
                flowReadBare(c, ":,}]").trim()
            }
            flowSkipWs(c)
            var value: Any? = null
            if (c.pos < c.s.length && c.s[c.pos] == ':') {
                c.pos++
                value = parseFlowValue(c)
            }
            if (key.isNotEmpty()) map[key] = value
            flowSkipWs(c)
            if (c.pos < c.s.length) {
                val sep = c.s[c.pos]
                if (sep == ',') {
                    c.pos++
                    continue
                }
                if (sep == '}') {
                    c.pos++
                    break
                }
                c.pos++ // skip unexpected character
            }
        }
        return map
    }

    private fun parseFlowList(c: FlowCursor): List<Any?> {
        val list = ArrayList<Any?>()
        c.pos++ // consume '['
        var guard = 0
        while (c.pos < c.s.length && guard < 20000) {
            guard++
            flowSkipWs(c)
            if (c.pos >= c.s.length) break
            val ch = c.s[c.pos]
            if (ch == ']') {
                c.pos++
                break
            }
            if (ch == ',') {
                c.pos++
                continue
            }
            list.add(parseFlowValue(c))
            flowSkipWs(c)
            if (c.pos < c.s.length && c.s[c.pos] == ',') c.pos++
        }
        return list
    }

    // ==================== Clash map -> sing-box outbound ====================

    private fun clashLookup(map: Map<*, *>, key: String): Any? {
        if (map.containsKey(key)) return map[key]
        for ((k, v) in map) {
            if (k is String && k.equals(key, ignoreCase = true)) return v
        }
        return null
    }

    private fun clashStr(map: Map<*, *>, key: String): String? {
        val v = clashLookup(map, key) ?: return null
        val s = when (v) {
            is String -> v
            is Number, is Boolean -> v.toString()
            else -> null
        } ?: return null
        val t = s.trim()
        return t.ifEmpty { null }
    }

    private fun clashBool(map: Map<*, *>, key: String): Boolean {
        val v = clashLookup(map, key) ?: return false
        return when (v) {
            is Boolean -> v
            is Number -> v.toInt() != 0
            is String -> {
                val t = v.trim().lowercase(Locale.ROOT)
                t == "true" || t == "1" || t == "yes"
            }
            else -> false
        }
    }

    private fun clashAlpn(map: Map<*, *>): JSONArray? {
        val v = clashLookup(map, "alpn") ?: return null
        val arr = JSONArray()
        when (v) {
            is List<*> -> for (item in v) {
                val s = item?.toString()?.trim() ?: continue
                if (s.isNotEmpty()) arr.put(s)
            }
            is String -> for (part in v.trim().removePrefix("[").removeSuffix("]").split(',')) {
                val s = part.trim().trim('"', '\'')
                if (s.isNotEmpty()) arr.put(s)
            }
        }
        return if (arr.length() > 0) arr else null
    }

    private fun clashTransport(map: Map<*, *>): JSONObject? {
        val network = (clashStr(map, "network") ?: "tcp").lowercase(Locale.ROOT)
        return when (network) {
            "ws", "websocket" -> {
                val t = JSONObject()
                t.put("type", "ws")
                val opts = clashLookup(map, "ws-opts") as? Map<*, *>
                var path: String? = null
                var host: String? = null
                if (opts != null) {
                    path = clashStr(opts, "path")
                    val headers = clashLookup(opts, "headers") as? Map<*, *>
                    if (headers != null) host = clashStr(headers, "Host") ?: clashStr(headers, "host")
                }
                t.put("path", path ?: "/")
                if (!host.isNullOrEmpty()) t.put("headers", JSONObject().put("Host", host))
                t
            }
            "grpc" -> {
                val opts = clashLookup(map, "grpc-opts") as? Map<*, *>
                val svc = if (opts != null) {
                    clashStr(opts, "grpc-service-name") ?: clashStr(opts, "serviceName") ?: clashStr(opts, "service-name") ?: ""
                } else {
                    ""
                }
                JSONObject().put("type", "grpc").put("service_name", svc)
            }
            "h2", "http" -> {
                val t = JSONObject()
                t.put("type", "http")
                val opts = (clashLookup(map, "h2-opts") ?: clashLookup(map, "http-opts")) as? Map<*, *>
                val path = if (opts != null) clashStr(opts, "path") else null
                t.put("path", path ?: "/")
                val hosts = if (opts != null) clashLookup(opts, "host") else null
                val hostArr = JSONArray()
                when (hosts) {
                    is List<*> -> for (item in hosts) {
                        val s = item?.toString()?.trim()
                        if (!s.isNullOrEmpty()) hostArr.put(s)
                    }
                    is String -> for (part in hosts.split(',')) {
                        val s = part.trim()
                        if (s.isNotEmpty()) hostArr.put(s)
                    }
                }
                if (hostArr.length() > 0) t.put("host", hostArr)
                t
            }
            else -> null
        }
    }

    private fun clashMapToNode(map: Map<*, *>, sourceId: String): ProxyNode? {
        return try {
            val type = clashStr(map, "type")?.lowercase(Locale.ROOT) ?: return null
            val server = clashStr(map, "server") ?: return null
            val port = clashStr(map, "port")?.toIntOrNull() ?: return null
            if (server.isEmpty() || port !in 1..65535) return null

            val protocol = when (type) {
                "vmess" -> ProxyProtocols.VMESS
                "vless" -> ProxyProtocols.VLESS
                "trojan" -> ProxyProtocols.TROJAN
                "ss", "shadowsocks" -> ProxyProtocols.SHADOWSOCKS
                "hysteria2", "hy2" -> ProxyProtocols.HYSTERIA2
                "socks5", "socks" -> ProxyProtocols.SOCKS
                "http" -> ProxyProtocols.HTTP
                else -> return null
            }

            val out = JSONObject()
            out.put("type", protocol)
            out.put("server", server)
            out.put("server_port", port)

            when (protocol) {
                ProxyProtocols.VMESS -> {
                    val uuid = clashStr(map, "uuid") ?: return null
                    out.put("uuid", uuid)
                    val aid = clashStr(map, "alterId") ?: clashStr(map, "alter-id") ?: clashStr(map, "alter_id")
                    out.put("alter_id", aid?.toIntOrNull() ?: 0)
                    out.put("security", normalizeVmessSecurity(clashStr(map, "cipher") ?: clashStr(map, "security") ?: "auto"))
                    if (clashBool(map, "tls")) {
                        val sni = clashStr(map, "servername") ?: clashStr(map, "sni") ?: clashStr(map, "server-name") ?: server
                        out.put(
                            "tls",
                            buildTls(
                                serverName = sni,
                                insecure = clashBool(map, "skip-cert-verify"),
                                alpn = clashAlpn(map),
                                fingerprint = clashStr(map, "client-fingerprint") ?: clashStr(map, "fingerprint") ?: "chrome",
                            ),
                        )
                    }
                    val transport = clashTransport(map)
                    if (transport != null) out.put("transport", transport)
                }
                ProxyProtocols.VLESS -> {
                    val uuid = clashStr(map, "uuid") ?: return null
                    out.put("uuid", uuid)
                    val flow = clashStr(map, "flow")
                    if (flow != null && (flow.equals("xtls-rprx-vision", true) || flow.equals("xtls-rprx-vision-udp443", true))) {
                        out.put("flow", flow)
                    }
                    val reality = clashLookup(map, "reality-opts") as? Map<*, *>
                    val pbk = if (reality != null) {
                        clashStr(reality, "public-key") ?: clashStr(reality, "public_key") ?: clashStr(reality, "pbk")
                    } else {
                        null
                    }
                    val sid = if (reality != null) {
                        clashStr(reality, "short-id") ?: clashStr(reality, "short_id") ?: clashStr(reality, "sid")
                    } else {
                        null
                    }
                    if (clashBool(map, "tls") || pbk != null) {
                        val sni = clashStr(map, "servername") ?: clashStr(map, "sni") ?: server
                        out.put(
                            "tls",
                            buildTls(
                                serverName = sni,
                                insecure = clashBool(map, "skip-cert-verify"),
                                alpn = clashAlpn(map),
                                fingerprint = clashStr(map, "client-fingerprint") ?: clashStr(map, "fingerprint"),
                                realityPublicKey = pbk,
                                realityShortId = sid,
                            ),
                        )
                    }
                    val transport = clashTransport(map)
                    if (transport != null) out.put("transport", transport)
                }
                ProxyProtocols.TROJAN -> {
                    val password = clashStr(map, "password") ?: return null
                    out.put("password", password)
                    val sni = clashStr(map, "sni") ?: clashStr(map, "servername") ?: server
                    out.put(
                        "tls",
                        buildTls(
                            serverName = sni,
                            insecure = clashBool(map, "skip-cert-verify"),
                            alpn = clashAlpn(map),
                            fingerprint = clashStr(map, "client-fingerprint") ?: clashStr(map, "fingerprint") ?: "chrome",
                        ),
                    )
                    val transport = clashTransport(map)
                    if (transport != null) out.put("transport", transport)
                }
                ProxyProtocols.SHADOWSOCKS -> {
                    val method = clashStr(map, "cipher") ?: return null
                    out.put("method", method)
                    out.put("password", clashStr(map, "password") ?: "")
                }
                ProxyProtocols.HYSTERIA2 -> {
                    out.put("password", clashStr(map, "password") ?: clashStr(map, "auth") ?: "")
                    val sni = clashStr(map, "sni") ?: server
                    out.put(
                        "tls",
                        buildTls(
                            serverName = sni,
                            insecure = clashBool(map, "skip-cert-verify"),
                            alpn = clashAlpn(map),
                            fingerprint = clashStr(map, "client-fingerprint") ?: clashStr(map, "fingerprint"),
                        ),
                    )
                    val obfs = clashStr(map, "obfs")
                    if (obfs != null && obfs.isNotEmpty() && !obfs.equals("none", true)) {
                        val obfsObj = JSONObject()
                        obfsObj.put("type", obfs.lowercase(Locale.ROOT))
                        obfsObj.put("password", clashStr(map, "obfs-password") ?: clashStr(map, "obfs_password") ?: "")
                        out.put("obfs", obfsObj)
                    }
                }
                ProxyProtocols.SOCKS -> {
                    out.put("version", "5")
                    clashStr(map, "username")?.takeIf { it.isNotEmpty() }?.let { out.put("username", it) }
                    clashStr(map, "password")?.takeIf { it.isNotEmpty() }?.let { out.put("password", it) }
                }
                ProxyProtocols.HTTP -> {
                    clashStr(map, "username")?.takeIf { it.isNotEmpty() }?.let { out.put("username", it) }
                    clashStr(map, "password")?.takeIf { it.isNotEmpty() }?.let { out.put("password", it) }
                    if (clashBool(map, "tls")) {
                        val sni = clashStr(map, "sni") ?: clashStr(map, "servername") ?: server
                        out.put(
                            "tls",
                            buildTls(
                                serverName = sni,
                                insecure = clashBool(map, "skip-cert-verify"),
                                alpn = clashAlpn(map),
                                fingerprint = clashStr(map, "client-fingerprint") ?: clashStr(map, "fingerprint"),
                            ),
                        )
                    }
                }
                else -> return null
            }

            val name = clashStr(map, "name") ?: "$protocol-$server:$port"
            val json = out.toString()
            val id = makeNodeId(protocol, server, port, json, "")
            ProxyNode(
                id = id,
                name = name,
                protocol = protocol,
                server = server,
                port = port,
                sourceId = sourceId.ifBlank { "manual" },
                rawUri = "",
                outboundJson = json,
                lastLatencyMs = -1,
            )
        } catch (t: Throwable) {
            null
        }
    }
}
