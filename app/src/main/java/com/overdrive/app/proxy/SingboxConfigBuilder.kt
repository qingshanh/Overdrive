package com.overdrive.app.proxy

import org.json.JSONArray
import org.json.JSONObject

/**
 * Builds the sing-box config (1.8 - 1.11 compatible syntax, matching the
 * bundled libsingbox.so / sing-box binary) from a [ProxyStoreState].
 *
 * Hard rules baked in here:
 *  - the mixed inbound always binds 127.0.0.1:8119 (never 0.0.0.0),
 *  - loopback destinations are blocked before any other rule (SSRF guard),
 *  - private ranges go `direct`,
 *  - an empty node list yields null: we never fall back to a hardcoded node.
 */
object SingboxConfigBuilder {

    const val LISTEN_HOST = "127.0.0.1"
    const val LISTEN_PORT = 8119
    const val LOG_PATH = "/data/local/tmp/singbox.log"

    private const val MAX_AUTO_NODES = 64
    private const val PROXY_TAG = "proxy"
    private const val DIRECT_TAG = "direct"
    private const val BLOCK_TAG = "block"
    private const val MIXED_IN_TAG = "mixed-in"

    private const val DEFAULT_URL_TEST_URL = "https://www.gstatic.com/generate_204"
    private const val DEFAULT_URL_TEST_INTERVAL = "3m"
    private const val DEFAULT_URL_TEST_TOLERANCE = 150

    // ==================== Raw config validation ====================

    /**
     * Validate an advanced (user supplied) sing-box config.
     *
     * @return null when the config is acceptable, otherwise a human readable
     *   reason (never includes config contents, which may hold credentials).
     */
    @JvmStatic
    fun validateRawConfig(rawJson: String?): String? {
        val text = rawJson?.trim().orEmpty()
        if (text.isEmpty()) return "raw config is empty"
        val root: JSONObject = try {
            JSONObject(text)
        } catch (t: Throwable) {
            return "raw config is not valid JSON"
        }
        val inbounds = root.optJSONArray("inbounds")
            ?: return "raw config must contain an \"inbounds\" array"
        for (i in 0 until inbounds.length()) {
            val inbound = inbounds.optJSONObject(i) ?: return "inbounds[$i] is not an object"
            val listenVal = inbound.opt("listen")
            if (listenVal == null || listenVal === JSONObject.NULL) {
                return "inbounds[$i] has no listen address (must be $LISTEN_HOST or ::1)"
            }
            val listen = listenVal.toString().trim()
            if (listen != LISTEN_HOST && listen != "::1") {
                return "inbounds[$i] listen \"$listen\" is not allowed (must be $LISTEN_HOST or ::1)"
            }
            if (inbound.has("listen_port")) {
                val port = when (val p = inbound.opt("listen_port")) {
                    is Number -> p.toInt()
                    is String -> p.trim().toIntOrNull() ?: -1
                    else -> -1
                }
                if (port !in 1..65535) return "inbounds[$i] has an invalid listen_port"
            }
        }
        return null
    }

    // ==================== Config build ====================

    /**
     * @return the sing-box config JSON, or null when the state cannot produce a
     *   safe config (raw mode invalid, or no nodes at all).
     */
    @JvmStatic
    fun buildConfig(state: ProxyStoreState?): String? {
        if (state == null) return null
        if (state.mode == ProxyNodeStore.MODE_RAW) {
            if (validateRawConfig(state.rawConfig) != null) return null
            return state.rawConfig
        }

        val nodes = state.allNodes()
        if (nodes.isEmpty()) return null

        val usable = ArrayList<ProxyNode>()
        for (n in nodes) {
            if (isUsableOutbound(n)) usable.add(n)
        }
        if (usable.isEmpty()) return null

        // ---- manual: strictly the selected node, no urltest group ----
        if (state.mode == ProxyNodeStore.MODE_MANUAL && state.selectedNodeId.isNotBlank()) {
            val selected = usable.firstOrNull { it.id == state.selectedNodeId }
            if (selected != null) {
                val outbound = parseOutbound(selected) ?: return null
                return assemble(entries = listOf(PROXY_TAG to outbound), urlTestGroup = null)
            }
            // selected node gone: degrade to auto below
        }

        // ---- auto ----
        val capped = ArrayList<ProxyNode>()
        for (n in usable) {
            if (capped.size >= MAX_AUTO_NODES) break
            capped.add(n)
        }
        if (capped.isEmpty()) return null

        if (capped.size == 1) {
            val outbound = parseOutbound(capped[0]) ?: return null
            return assemble(entries = listOf(PROXY_TAG to outbound), urlTestGroup = null)
        }

        val entries = ArrayList<Pair<String, JSONObject>>()
        val tags = JSONArray()
        for ((index, node) in capped.withIndex()) {
            val outbound = parseOutbound(node) ?: continue
            val tag = "node-$index"
            entries.add(tag to outbound)
            tags.put(tag)
        }
        if (entries.isEmpty()) return null

        if (entries.size == 1) {
            // only one node survived parsing: tag it directly as the proxy
            val only = entries[0].second
            return assemble(entries = listOf(PROXY_TAG to only), urlTestGroup = null)
        }

        val group = JSONObject()
        group.put("type", "urltest")
        group.put("tag", PROXY_TAG)
        group.put("outbounds", tags)
        group.put("url", urlTestUrl(state))
        group.put("interval", urlTestInterval(state))
        group.put("tolerance", urlTestTolerance(state))
        group.put("interrupt_exist_connections", false)

        return assemble(entries = entries, urlTestGroup = group)
    }

    // ==================== internals ====================

    private fun isUsableOutbound(node: ProxyNode): Boolean {
        return try {
            val o = JSONObject(node.outboundJson)
            val type = o.optString("type", "").trim()
            val server = o.optString("server", "").trim()
            val port = when (val p = o.opt("server_port")) {
                is Number -> p.toInt()
                is String -> p.trim().toIntOrNull() ?: 0
                else -> 0
            }
            type.isNotEmpty() && server.isNotEmpty() && port in 1..65535
        } catch (t: Throwable) {
            false
        }
    }

    private fun parseOutbound(node: ProxyNode): JSONObject? {
        return try {
            val o = JSONObject(node.outboundJson)
            o.remove("tag")
            o
        } catch (t: Throwable) {
            null
        }
    }

    private fun urlTestUrl(state: ProxyStoreState): String {
        val v = state.urlTestUrl.trim()
        return if (v.startsWith("http://") || v.startsWith("https://")) v else DEFAULT_URL_TEST_URL
    }

    private fun urlTestInterval(state: ProxyStoreState): String {
        val v = state.urlTestInterval.trim()
        val ok = Regex("^\\d+(s|m|h)$").matches(v)
        return if (ok) v else DEFAULT_URL_TEST_INTERVAL
    }

    private fun urlTestTolerance(state: ProxyStoreState): Int {
        val v = state.urlTestTolerance
        return if (v in 0..60000) v else DEFAULT_URL_TEST_TOLERANCE
    }

    private fun assemble(
        entries: List<Pair<String, JSONObject>>,
        urlTestGroup: JSONObject?,
    ): String {
        val root = JSONObject()

        // ---- log ----
        val log = JSONObject()
        log.put("level", "warn")
        log.put("timestamp", true)
        log.put("output", LOG_PATH)
        root.put("log", log)

        // ---- dns ----
        val dns = JSONObject()
        val dnsServers = JSONArray()
        val google = JSONObject()
        google.put("tag", "google")
        google.put("address", "8.8.8.8")
        google.put("detour", PROXY_TAG)
        dnsServers.put(google)
        val local = JSONObject()
        local.put("tag", "local")
        local.put("address", "223.5.5.5")
        local.put("detour", DIRECT_TAG)
        dnsServers.put(local)
        dns.put("servers", dnsServers)

        val dnsRules = JSONArray()
        val cnRule = JSONObject()
        val cnSuffixes = JSONArray()
        cnSuffixes.put("cn")
        cnSuffixes.put("local")
        cnSuffixes.put("lan")
        cnSuffixes.put("internal")
        cnRule.put("domain_suffix", cnSuffixes)
        cnRule.put("server", "local")
        dnsRules.put(cnRule)
        dns.put("rules", dnsRules)
        dns.put("final", "google")
        dns.put("strategy", "ipv4_only")
        root.put("dns", dns)

        // ---- inbounds ----
        val inbounds = JSONArray()
        val mixed = JSONObject()
        mixed.put("type", "mixed")
        mixed.put("tag", MIXED_IN_TAG)
        mixed.put("listen", LISTEN_HOST)
        mixed.put("listen_port", LISTEN_PORT)
        mixed.put("sniff", true)
        inbounds.put(mixed)
        root.put("inbounds", inbounds)

        // ---- outbounds ----
        val outbounds = JSONArray()
        for ((tag, outbound) in entries) {
            val o = JSONObject(outbound.toString())
            o.put("tag", tag)
            outbounds.put(o)
        }
        if (urlTestGroup != null) outbounds.put(urlTestGroup)
        val direct = JSONObject()
        direct.put("type", "direct")
        direct.put("tag", DIRECT_TAG)
        outbounds.put(direct)
        val block = JSONObject()
        block.put("type", "block")
        block.put("tag", BLOCK_TAG)
        outbounds.put(block)
        root.put("outbounds", outbounds)

        // ---- route ----
        val route = JSONObject()
        route.put("auto_detect_interface", true)
        val rules = JSONArray()

        val loopback = JSONObject()
        val loopbackCidrs = JSONArray()
        loopbackCidrs.put("127.0.0.0/8")
        loopbackCidrs.put("::1/128")
        loopback.put("ip_cidr", loopbackCidrs)
        loopback.put("outbound", BLOCK_TAG)
        rules.put(loopback)

        val dnsRule = JSONObject()
        dnsRule.put("protocol", "dns")
        dnsRule.put("outbound", PROXY_TAG)
        rules.put(dnsRule)

        val privateRanges = JSONObject()
        val privateCidrs = JSONArray()
        privateCidrs.put("10.0.0.0/8")
        privateCidrs.put("192.168.0.0/16")
        privateCidrs.put("172.16.0.0/12")
        privateRanges.put("ip_cidr", privateCidrs)
        privateRanges.put("outbound", DIRECT_TAG)
        rules.put(privateRanges)

        route.put("rules", rules)
        route.put("final", PROXY_TAG)
        root.put("route", route)

        return root.toString(2)
    }
}
