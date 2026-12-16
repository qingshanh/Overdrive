package com.overdrive.app.proxy

import org.json.JSONObject
import java.util.Locale

/**
 * Proxy protocol identifiers understood by the proxy core.
 *
 * The string values are the canonical sing-box outbound `type` names, so a
 * [ProxyNode.protocol] can be compared directly against what
 * [ProxyUriParser] puts into [ProxyNode.outboundJson].
 */
object ProxyProtocols {
    const val VLESS = "vless"
    const val VMESS = "vmess"
    const val TROJAN = "trojan"
    const val SHADOWSOCKS = "shadowsocks"
    const val HYSTERIA2 = "hysteria2"
    const val SOCKS = "socks"
    const val HTTP = "http"

    @JvmField
    val ALL: List<String> = listOf(VLESS, VMESS, TROJAN, SHADOWSOCKS, HYSTERIA2, SOCKS, HTTP)

    /**
     * Map a share-link scheme / Clash type / sing-box type onto the canonical
     * protocol id. Returns null for anything we do not build configs for.
     */
    @JvmStatic
    fun normalize(raw: String?): String? {
        val v = raw?.trim()?.lowercase(Locale.ROOT) ?: return null
        return when (v) {
            VLESS -> VLESS
            VMESS -> VMESS
            TROJAN -> TROJAN
            SHADOWSOCKS, "ss" -> SHADOWSOCKS
            HYSTERIA2, "hy2" -> HYSTERIA2
            SOCKS, "socks5" -> SOCKS
            HTTP -> HTTP
            else -> null
        }
    }

    @JvmStatic
    fun isSupported(raw: String?): Boolean = normalize(raw) != null
}

/**
 * One proxy node.
 *
 * [rawUri] and [outboundJson] both carry credentials (uuid / password / private
 * key). They live only in the 0600 store file and must never be handed to a web
 * client: use [toSummaryJson] for anything that leaves the daemon.
 */
data class ProxyNode(
    val id: String,
    val name: String,
    val protocol: String,
    val server: String,
    val port: Int,
    val sourceId: String,
    val rawUri: String,
    val outboundJson: String,
    val lastLatencyMs: Int = -1,
) {
    /**
     * Redacted summary safe to hand out over the local HTTP API.
     * Deliberately carries no uuid / password / privateKey / rawUri / outboundJson.
     */
    fun toSummaryJson(): JSONObject {
        val o = JSONObject()
        o.put("id", id)
        o.put("name", name)
        o.put("protocol", protocol)
        o.put("server", server)
        o.put("port", port)
        o.put("sourceId", sourceId)
        o.put("lastLatencyMs", lastLatencyMs)
        return o
    }

    /** Full record for the 0600 store file. Contains secrets. */
    fun toStorageJson(): JSONObject {
        val o = JSONObject()
        o.put("id", id)
        o.put("name", name)
        o.put("protocol", protocol)
        o.put("server", server)
        o.put("port", port)
        o.put("sourceId", sourceId)
        o.put("rawUri", rawUri)
        o.put("outboundJson", outboundJson)
        o.put("lastLatencyMs", lastLatencyMs)
        return o
    }

    companion object {
        @JvmStatic
        fun fromStorageJson(obj: JSONObject?): ProxyNode? {
            if (obj == null) return null
            return try {
                val id = optString(obj, "id")
                val server = optString(obj, "server")
                val port = optInt(obj, "port", -1)
                val protocol = ProxyProtocols.normalize(optString(obj, "protocol")) ?: return null
                val outboundJson = optString(obj, "outboundJson")
                if (id.isEmpty() || server.isEmpty() || port !in 1..65535 || outboundJson.isEmpty()) return null
                // Must be a JSON object: the config builder injects the tag into it.
                JSONObject(outboundJson)
                val name = optString(obj, "name").ifEmpty { "$protocol-$server:$port" }
                val sourceId = optString(obj, "sourceId").ifEmpty { "manual" }
                val rawUri = optString(obj, "rawUri")
                val latency = optInt(obj, "lastLatencyMs", -1)
                ProxyNode(
                    id = id,
                    name = name,
                    protocol = protocol,
                    server = server,
                    port = port,
                    sourceId = sourceId,
                    rawUri = rawUri,
                    outboundJson = outboundJson,
                    lastLatencyMs = latency,
                )
            } catch (t: Throwable) {
                null
            }
        }

        private fun optString(o: JSONObject, key: String): String {
            val v = o.opt(key) ?: return ""
            if (v === JSONObject.NULL) return ""
            return v.toString().trim()
        }

        private fun optInt(o: JSONObject, key: String, fallback: Int): Int {
            val v = o.opt(key) ?: return fallback
            if (v === JSONObject.NULL) return fallback
            return when (v) {
                is Number -> v.toInt()
                is String -> v.trim().toIntOrNull() ?: fallback
                else -> fallback
            }
        }
    }
}

/**
 * One subscription source. [url] is a bearer credential for the provider, so it
 * is only exposed masked through [toSummaryJson].
 */
data class ProxySubscription(
    val id: String,
    val name: String,
    val url: String,
    val lastUpdatedMs: Long = 0L,
    val nodeCount: Int = 0,
    val lastError: String = "",
) {
    fun toJson(): JSONObject {
        val o = JSONObject()
        o.put("id", id)
        o.put("name", name)
        o.put("url", url)
        o.put("lastUpdatedMs", lastUpdatedMs)
        o.put("nodeCount", nodeCount)
        o.put("lastError", lastError)
        return o
    }

    /** Redacted summary: subscription URL is masked (it usually embeds a token). */
    fun toSummaryJson(): JSONObject {
        val o = JSONObject()
        o.put("id", id)
        o.put("name", name)
        o.put("urlMasked", maskUrl(url))
        o.put("lastUpdatedMs", lastUpdatedMs)
        o.put("nodeCount", nodeCount)
        o.put("lastError", lastError)
        return o
    }

    companion object {
        @JvmStatic
        fun fromJson(obj: JSONObject?): ProxySubscription? {
            if (obj == null) return null
            return try {
                val id = str(obj, "id")
                val url = str(obj, "url")
                if (id.isEmpty()) return null
                val name = str(obj, "name").ifEmpty { "subscription" }
                ProxySubscription(
                    id = id,
                    name = name,
                    url = url,
                    lastUpdatedMs = long(obj, "lastUpdatedMs", 0L),
                    nodeCount = int(obj, "nodeCount", 0),
                    lastError = str(obj, "lastError"),
                )
            } catch (t: Throwable) {
                null
            }
        }

        /** Keep scheme + host, hide path/query (where the token lives). */
        @JvmStatic
        fun maskUrl(url: String?): String {
            val t = url?.trim().orEmpty()
            if (t.isEmpty()) return ""
            val schemeIdx = t.indexOf("://")
            if (schemeIdx <= 0) return "***"
            val afterScheme = t.substring(schemeIdx + 3)
            val slash = afterScheme.indexOf('/')
            val authority = if (slash >= 0) afterScheme.substring(0, slash) else afterScheme
            val qIdx = authority.indexOf('?')
            val cleanAuthority = if (qIdx >= 0) authority.substring(0, qIdx) else authority
            val host = if (cleanAuthority.contains('@')) cleanAuthority.substring(cleanAuthority.lastIndexOf('@') + 1) else cleanAuthority
            return t.substring(0, schemeIdx + 3) + host + "/***"
        }

        private fun str(o: JSONObject, key: String): String {
            val v = o.opt(key) ?: return ""
            if (v === JSONObject.NULL) return ""
            return v.toString().trim()
        }

        private fun int(o: JSONObject, key: String, fallback: Int): Int {
            val v = o.opt(key) ?: return fallback
            if (v === JSONObject.NULL) return fallback
            return when (v) {
                is Number -> v.toInt()
                is String -> v.trim().toIntOrNull() ?: fallback
                else -> fallback
            }
        }

        private fun long(o: JSONObject, key: String, fallback: Long): Long {
            val v = o.opt(key) ?: return fallback
            if (v === JSONObject.NULL) return fallback
            return when (v) {
                is Number -> v.toLong()
                is String -> v.trim().toLongOrNull() ?: fallback
                else -> fallback
            }
        }
    }
}
