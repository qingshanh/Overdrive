package com.overdrive.app.proxy

import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Persistent proxy node store.
 *
 * State file: `/data/local/tmp/.proxy/proxy_nodes.json`
 *   - directory 0711, file 0600 (it holds uuids / passwords / private keys)
 *   - written via `.tmp` + atomic rename so a crash never truncates it
 *
 * The store is meant to run inside the UID-2000 daemon; the app process talks
 * to it through the daemon IPC instead of reading the file directly.
 */
object ProxyNodeStore {

    const val MODE_AUTO = "auto"
    const val MODE_MANUAL = "manual"
    const val MODE_RAW = "raw"

    const val DIR = "/data/local/tmp/.proxy"
    const val FILE_PATH = "$DIR/proxy_nodes.json"
    private const val TMP_PATH = "$FILE_PATH.tmp"

    const val SOURCE_MANUAL = "manual"

    const val DEFAULT_URL_TEST_URL = "https://www.gstatic.com/generate_204"
    const val DEFAULT_URL_TEST_INTERVAL = "3m"
    const val DEFAULT_URL_TEST_TOLERANCE = 150

    /** Hard cap on a subscription response body: 4 MB, guards against OOM. */
    const val MAX_RESPONSE_BYTES = 4 * 1024 * 1024
    private const val MAX_STORE_BYTES = 8 * 1024 * 1024
    private const val MAX_SUBSCRIPTION_NODES = 512
    private const val FETCH_TIMEOUT_SECONDS = 15L
    private const val USER_AGENT = "v2rayN/6.23"
    private const val PROBE_MAX_THREADS = 8

    // Kotlin has no octal literals: these are 0600 / 0711 written in hex.
    private const val MODE_FILE_0600 = 0x180
    private const val MODE_DIR_0711 = 0x1C9

    private val LOCK = Any()

    private val directClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(FETCH_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .readTimeout(FETCH_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .writeTimeout(FETCH_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .callTimeout(FETCH_TIMEOUT_SECONDS + 10L, TimeUnit.SECONDS)
            .retryOnConnectionFailure(true)
            .followRedirects(true)
            .followSslRedirects(true)
            .build()
    }

    /** Fallback: reuse the running local sing-box / WireGuard egress via 127.0.0.1:8119. */
    private val localProxyClient: OkHttpClient by lazy {
        directClient.newBuilder()
            .proxy(
                java.net.Proxy(
                    java.net.Proxy.Type.HTTP,
                    InetSocketAddress(SingboxConfigBuilder.LISTEN_HOST, SingboxConfigBuilder.LISTEN_PORT),
                ),
            )
            .build()
    }

    // ==================== Mode helpers ====================

    @JvmStatic
    fun normalizeMode(raw: String?): String? {
        return when (raw?.trim()?.lowercase(Locale.ROOT)) {
            MODE_AUTO -> MODE_AUTO
            MODE_MANUAL -> MODE_MANUAL
            MODE_RAW -> MODE_RAW
            else -> null
        }
    }

    // ==================== Load / save ====================

    @JvmStatic
    fun load(): ProxyStoreState = synchronized(LOCK) {
        try {
            val file = File(FILE_PATH)
            if (!file.isFile || file.length() <= 0L || file.length() > MAX_STORE_BYTES) {
                return ProxyStoreState()
            }
            val bytes = readAllBytes(file) ?: return ProxyStoreState()
            val text = String(bytes, Charsets.UTF_8).trim()
            if (text.isEmpty()) return ProxyStoreState()
            ProxyStoreState.fromJson(JSONObject(text))
        } catch (t: Throwable) {
            ProxyStoreState()
        }
    }

    @JvmStatic
    fun save(state: ProxyStoreState): Boolean = synchronized(LOCK) {
        val tmp = File(TMP_PATH)
        val dest = File(FILE_PATH)
        try {
            val dir = File(DIR)
            if (!dir.isDirectory && !dir.mkdirs() && !dir.isDirectory) return false
            chmod(dir, MODE_DIR_0711)

            val bytes = state.toJson().toString().toByteArray(Charsets.UTF_8)
            if (tmp.exists()) tmp.delete()
            FileOutputStream(tmp).use { out ->
                out.write(bytes)
                out.flush()
                try {
                    out.fd.sync()
                } catch (ignored: Throwable) {
                    // fsync unsupported on this fs: the rename below is still atomic
                }
            }
            chmod(tmp, MODE_FILE_0600)

            if (!tmp.renameTo(dest)) {
                try {
                    Files.move(
                        tmp.toPath(),
                        dest.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE,
                    )
                } catch (t: Throwable) {
                    Files.move(tmp.toPath(), dest.toPath(), StandardCopyOption.REPLACE_EXISTING)
                }
            }
            chmod(dest, MODE_FILE_0600)
            true
        } catch (t: Throwable) {
            try {
                if (tmp.exists()) tmp.delete()
            } catch (ignored: Throwable) {
            }
            false
        }
    }

    // ==================== Usability ====================

    @JvmStatic
    fun hasUsableConfig(): Boolean = hasUsableConfig(load())

    @JvmStatic
    fun hasUsableConfig(state: ProxyStoreState?): Boolean {
        if (state == null) return false
        if (state.mode == MODE_RAW && state.rawConfig.isNotBlank()) return true
        return state.allNodes().isNotEmpty()
    }

    // ==================== Manual nodes ====================

    /**
     * Parse single / multi / Base64 / Clash / sing-box JSON input and merge the
     * nodes into `manualNodes`, de-duplicated by protocol + server + port.
     *
     * @return pair of (number of nodes added, resulting state)
     */
    @JvmStatic
    fun addManualNodes(text: String?): Pair<Int, ProxyStoreState> = synchronized(LOCK) {
        val state = load()
        if (text.isNullOrBlank()) return Pair(0, state)
        val parsed = ProxyUriParser.parseContent(text, SOURCE_MANUAL)
        if (parsed.isEmpty()) return Pair(0, state)

        val seen = HashSet<String>()
        for (n in state.manualNodes) seen.add(dedupeKey(n))
        val additions = ArrayList<ProxyNode>()
        for (n in parsed) {
            val key = dedupeKey(n)
            if (seen.add(key)) additions.add(n)
        }
        if (additions.isEmpty()) return Pair(0, state)

        val next = state.copy(manualNodes = state.manualNodes + additions)
        save(next)
        Pair(additions.size, next)
    }

    @JvmStatic
    fun removeManualNode(nodeId: String?): Boolean = synchronized(LOCK) {
        val id = nodeId?.trim().orEmpty()
        if (id.isEmpty()) return false
        val state = load()
        if (state.manualNodes.none { it.id == id }) return false
        val remaining = state.manualNodes.filter { it.id != id }
        val selected = if (state.selectedNodeId == id) "" else state.selectedNodeId
        save(state.copy(manualNodes = remaining, selectedNodeId = selected))
    }

    @JvmStatic
    fun clearManualNodes(): Boolean = synchronized(LOCK) {
        val state = load()
        val ids = state.manualNodes.map { it.id }.toSet()
        val selected = if (state.selectedNodeId in ids) "" else state.selectedNodeId
        save(state.copy(manualNodes = emptyList(), selectedNodeId = selected))
    }

    // ==================== Subscriptions ====================

    @JvmStatic
    fun addOrUpdateSubscription(name: String?, url: String?): ProxySubscription = synchronized(LOCK) {
        val cleanUrl = url?.trim().orEmpty()
        if (cleanUrl.isEmpty()) throw IllegalArgumentException("subscription url is required")
        val state = load()
        val subId = subscriptionIdFor(cleanUrl)
        val existing = state.subscriptions.firstOrNull { it.url == cleanUrl }
            ?: state.subscriptions.firstOrNull { it.id == subId }
        val cleanName = name?.trim().orEmpty().ifEmpty { existing?.name ?: hostOf(cleanUrl).ifEmpty { "subscription" } }
        val sub: ProxySubscription
        val subs: List<ProxySubscription>
        if (existing != null) {
            sub = existing.copy(name = cleanName, url = cleanUrl)
            subs = state.subscriptions.map { if (it.id == existing.id) sub else it }
        } else {
            sub = ProxySubscription(id = subId, name = cleanName, url = cleanUrl)
            subs = state.subscriptions + sub
        }
        save(state.copy(subscriptions = subs))
        sub
    }

    @JvmStatic
    fun removeSubscription(subId: String?): Boolean = synchronized(LOCK) {
        val id = subId?.trim().orEmpty()
        if (id.isEmpty()) return false
        val state = load()
        if (state.subscriptions.none { it.id == id }) return false
        val remainingSubs = state.subscriptions.filter { it.id != id }
        val removedNodes = state.subscriptionNodes.filter { it.sourceId == id }
        val remainingNodes = state.subscriptionNodes.filter { it.sourceId != id }
        val removedIds = removedNodes.map { it.id }.toSet()
        val selected = if (state.selectedNodeId in removedIds) "" else state.selectedNodeId
        save(
            state.copy(
                subscriptions = remainingSubs,
                subscriptionNodes = remainingNodes,
                selectedNodeId = selected,
            ),
        )
    }

    /**
     * Fetch the subscription (direct, then via the local proxy), parse it and
     * replace the nodes owned by this subscription. Never throws.
     */
    @JvmStatic
    fun refreshSubscription(subId: String?): RefreshResult {
        val id = subId?.trim().orEmpty()
        if (id.isEmpty()) return RefreshResult(ok = false, subId = "", error = "subscription id is required")
        val sub = synchronized(LOCK) {
            load().subscriptions.firstOrNull { it.id == id }
        } ?: return RefreshResult(ok = false, subId = id, error = "subscription not found")

        // Network I/O happens outside LOCK so summary reads never block on a slow provider.
        val outcome = fetchSubscription(sub.url)
        if (!outcome.ok) {
            val err = outcome.error.take(200).ifEmpty { "subscription fetch failed" }
            synchronized(LOCK) {
                val state = load()
                val subs = state.subscriptions.map { if (it.id == id) it.copy(lastError = err) else it }
                save(state.copy(subscriptions = subs))
            }
            return RefreshResult(ok = false, subId = id, error = err)
        }

        val parsed = ProxyUriParser.parseContent(outcome.body, id).take(MAX_SUBSCRIPTION_NODES)
        if (parsed.isEmpty()) {
            val err = "no supported proxy nodes found in subscription"
            synchronized(LOCK) {
                val state = load()
                val subs = state.subscriptions.map { if (it.id == id) it.copy(lastError = err) else it }
                save(state.copy(subscriptions = subs))
            }
            return RefreshResult(ok = false, subId = id, error = err)
        }

        val now = System.currentTimeMillis()
        val saved = synchronized(LOCK) {
            val state = load()
            val subs = state.subscriptions.map {
                if (it.id == id) it.copy(lastUpdatedMs = now, nodeCount = parsed.size, lastError = "") else it
            }
            val nodes = state.subscriptionNodes.filter { it.sourceId != id } + parsed
            val knownIds = HashSet<String>()
            for (n in state.manualNodes) knownIds.add(n.id)
            for (n in nodes) knownIds.add(n.id)
            val selected = if (state.selectedNodeId.isNotEmpty() && state.selectedNodeId !in knownIds) "" else state.selectedNodeId
            save(state.copy(subscriptions = subs, subscriptionNodes = nodes, selectedNodeId = selected))
        }
        if (!saved) {
            return RefreshResult(ok = false, subId = id, error = "failed to persist subscription")
        }
        return RefreshResult(ok = true, subId = id, nodeCount = parsed.size, updatedAtMs = now)
    }

    // ==================== Mode / raw config ====================

    @JvmStatic
    @JvmOverloads
    fun setMode(mode: String?, selectedNodeId: String? = null): Boolean = synchronized(LOCK) {
        val m = normalizeMode(mode) ?: return false
        val state = load()
        val selected = selectedNodeId?.trim() ?: state.selectedNodeId
        save(state.copy(mode = m, selectedNodeId = selected))
    }

    @JvmStatic
    fun setRawConfig(rawJson: String?): Result<Unit> = synchronized(LOCK) {
        val error = SingboxConfigBuilder.validateRawConfig(rawJson)
        if (error != null) {
            return Result.failure(IllegalArgumentException(error))
        }
        val state = load()
        val saved = save(state.copy(rawConfig = rawJson ?: ""))
        if (!saved) {
            return Result.failure(java.io.IOException("failed to persist raw config"))
        }
        Result.success(Unit)
    }

    /**
     * Java-friendly wrapper around [setRawConfig].
     *
     * A Kotlin `Result` return type is name-mangled on the JVM (it is an inline
     * value class), so the HTTP API handler calls this instead.
     *
     * @return null on success, otherwise the validation / persistence error
     */
    @JvmStatic
    fun saveRawConfig(rawJson: String?): String? {
        val outcome = setRawConfig(rawJson)
        if (outcome.isSuccess) return null
        return outcome.exceptionOrNull()?.message ?: "failed to persist raw config"
    }

    // ==================== Latency probe ====================

    /**
     * Concurrent TCP connect probe (max 8 threads). Writes results back into
     * `lastLatencyMs` and saves the store.
     *
     * @return nodeId -> latency (ms > 0), 0 = connect failed, -2 = timeout/unfinished
     */
    @JvmStatic
    @JvmOverloads
    fun probeNodeLatencies(timeoutMs: Int = 2500): Map<String, Int> {
        val state = load()
        val nodes = state.allNodes()
        if (nodes.isEmpty()) return emptyMap()

        val timeout = timeoutMs.coerceIn(200, 15000)
        val results = ConcurrentHashMap<String, Int>()
        val pool = Executors.newFixedThreadPool(minOf(PROBE_MAX_THREADS, nodes.size)) { r ->
            Thread(r, "proxy-probe").apply { isDaemon = true }
        }
        val latch = CountDownLatch(nodes.size)
        for (n in nodes) {
            pool.execute {
                try {
                    results[n.id] = tcpProbe(n.server, n.port, timeout)
                } catch (t: Throwable) {
                    results[n.id] = 0
                } finally {
                    latch.countDown()
                }
            }
        }
        try {
            latch.await((timeout + 8000).toLong(), TimeUnit.MILLISECONDS)
        } catch (ie: InterruptedException) {
            Thread.currentThread().interrupt()
        }
        pool.shutdownNow()

        val out = LinkedHashMap<String, Int>()
        for (n in nodes) {
            out[n.id] = results[n.id] ?: -2
        }
        synchronized(LOCK) {
            val current = load()
            val next = current.copy(
                manualNodes = current.manualNodes.map { it.copy(lastLatencyMs = out[it.id] ?: it.lastLatencyMs) },
                subscriptionNodes = current.subscriptionNodes.map { it.copy(lastLatencyMs = out[it.id] ?: it.lastLatencyMs) },
            )
            save(next)
        }
        return out
    }

    private fun tcpProbe(host: String, port: Int, timeoutMs: Int): Int {
        val started = System.nanoTime()
        var socket: Socket? = null
        return try {
            socket = Socket()
            socket.connect(InetSocketAddress(host, port), timeoutMs)
            val ms = ((System.nanoTime() - started) / 1_000_000L).toInt()
            if (ms <= 0) 1 else ms
        } catch (ste: SocketTimeoutException) {
            -2
        } catch (t: Throwable) {
            0
        } finally {
            try {
                socket?.close()
            } catch (ignored: Throwable) {
            }
        }
    }

    // ==================== Redacted summary ====================

    /**
     * Summary safe to return over the local HTTP API: node credentials,
     * subscription URL tokens and the raw config body are never included.
     */
    @JvmStatic
    fun toRedactedSummaryJson(): JSONObject {
        val state = load()
        val o = JSONObject()
        o.put("mode", state.mode)
        o.put("selectedNodeId", state.selectedNodeId)
        o.put("urlTestUrl", state.urlTestUrl)
        o.put("urlTestInterval", state.urlTestInterval)
        o.put("urlTestTolerance", state.urlTestTolerance)
        o.put("hasRawConfig", state.rawConfig.isNotBlank())
        o.put("rawConfigLength", state.rawConfig.length)
        o.put("nodeCount", state.allNodes().size)
        o.put("hasUsableConfig", hasUsableConfig(state))

        val manualArr = JSONArray()
        for (n in state.manualNodes) manualArr.put(n.toSummaryJson())
        o.put("manualNodes", manualArr)

        val subNodesArr = JSONArray()
        for (n in state.subscriptionNodes) subNodesArr.put(n.toSummaryJson())
        o.put("subscriptionNodes", subNodesArr)

        val subsArr = JSONArray()
        for (s in state.subscriptions) subsArr.put(s.toSummaryJson())
        o.put("subscriptions", subsArr)
        return o
    }

    // ==================== Fetch ====================

    private class FetchOutcome(val ok: Boolean, val body: String, val error: String)

    private fun fetchSubscription(url: String): FetchOutcome {
        if (url.isBlank()) return FetchOutcome(false, "", "subscription url is empty")
        var lastError = ""
        val attempts = listOf(directClient to "direct", localProxyClient to "local-proxy")
        for ((client, label) in attempts) {
            try {
                val request = Request.Builder()
                    .url(url)
                    .header("User-Agent", USER_AGENT)
                    .header("Accept", "*/*")
                    .get()
                    .build()
                client.newCall(request).execute().use { response ->
                    if (!response.isSuccessful) {
                        lastError = "HTTP ${response.code} via $label"
                    } else {
                        val body = response.body
                        if (body == null) {
                            lastError = "empty body via $label"
                        } else if (body.contentLength() > MAX_RESPONSE_BYTES) {
                            lastError = "response too large via $label"
                        } else {
                            val bytes = readBounded(body.byteStream(), MAX_RESPONSE_BYTES)
                            if (bytes == null) {
                                lastError = "response exceeds 4MB limit via $label"
                            } else {
                                val text = String(bytes, Charsets.UTF_8).trim()
                                if (text.isNotEmpty()) return FetchOutcome(true, text, "")
                                lastError = "empty response via $label"
                            }
                        }
                    }
                }
            } catch (t: Throwable) {
                lastError = "${t.javaClass.simpleName}: ${t.message ?: ""} via $label"
            }
        }
        return FetchOutcome(false, "", lastError.ifBlank { "subscription fetch failed" })
    }

    private fun readBounded(input: InputStream, maxBytes: Int): ByteArray? {
        return try {
            input.use { stream ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(16 * 1024)
                var total = 0
                while (true) {
                    val n = stream.read(buf)
                    if (n < 0) break
                    total += n
                    if (total > maxBytes) return null
                    out.write(buf, 0, n)
                }
                out.toByteArray()
            }
        } catch (t: Throwable) {
            null
        }
    }

    // ==================== Small helpers ====================

    private fun dedupeKey(node: ProxyNode): String {
        return "${node.protocol}|${node.server.lowercase(Locale.ROOT)}|${node.port}"
    }

    private fun subscriptionIdFor(url: String): String {
        return "sub-" + sha256Hex(url.trim()).substring(0, 12)
    }

    private fun hostOf(url: String): String {
        val schemeIdx = url.indexOf("://")
        val after = if (schemeIdx >= 0) url.substring(schemeIdx + 3) else url
        val slash = after.indexOf('/')
        val authority = if (slash >= 0) after.substring(0, slash) else after
        val host = if (authority.contains('@')) authority.substring(authority.lastIndexOf('@') + 1) else authority
        return host.trim()
    }

    private fun sha256Hex(input: String): String {
        val md = MessageDigest.getInstance("SHA-256")
        val bytes = md.digest(input.toByteArray(Charsets.UTF_8))
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) sb.append(String.format(Locale.ROOT, "%02x", b))
        return sb.toString()
    }

    private fun readAllBytes(file: File): ByteArray? {
        return try {
            FileInputStream(file).use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(16 * 1024)
                var total = 0
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    total += n
                    if (total > MAX_STORE_BYTES) return null
                    out.write(buf, 0, n)
                }
                out.toByteArray()
            }
        } catch (t: Throwable) {
            null
        }
    }

    /**
     * chmod via android.system.Os (reflection, so JVM unit tests keep working)
     * with a java.io.File fallback.
     */
    private fun chmod(file: File, mode: Int): Boolean {
        try {
            val osClass = Class.forName("android.system.Os")
            val method = osClass.getMethod("chmod", String::class.java, Int::class.javaPrimitiveType!!)
            method.invoke(null, file.absolutePath, mode)
            return true
        } catch (t: Throwable) {
            // fall through to the java.io fallback
        }
        return try {
            when (mode) {
                MODE_FILE_0600 -> {
                    file.setReadable(false, false)
                    file.setWritable(false, false)
                    file.setExecutable(false, false)
                    file.setReadable(true, true)
                    file.setWritable(true, true)
                }
                MODE_DIR_0711 -> {
                    file.setReadable(false, false)
                    file.setWritable(false, false)
                    file.setExecutable(false, false)
                    file.setReadable(true, true)
                    file.setWritable(true, true)
                    file.setExecutable(true, false)
                }
                else -> file.setReadable(true, false)
            }
            true
        } catch (t: Throwable) {
            false
        }
    }
}

/** Result of one subscription refresh. Carries no node credentials. */
data class RefreshResult(
    val ok: Boolean,
    val subId: String = "",
    val nodeCount: Int = 0,
    val error: String = "",
    val updatedAtMs: Long = 0L,
) {
    fun toJson(): JSONObject {
        val o = JSONObject()
        o.put("ok", ok)
        o.put("subId", subId)
        o.put("nodeCount", nodeCount)
        o.put("error", error)
        o.put("updatedAtMs", updatedAtMs)
        return o
    }
}

/** Complete persisted proxy state (see [ProxyNodeStore]). */
data class ProxyStoreState(
    val mode: String = ProxyNodeStore.MODE_AUTO,
    val selectedNodeId: String = "",
    val urlTestUrl: String = ProxyNodeStore.DEFAULT_URL_TEST_URL,
    val urlTestInterval: String = ProxyNodeStore.DEFAULT_URL_TEST_INTERVAL,
    val urlTestTolerance: Int = ProxyNodeStore.DEFAULT_URL_TEST_TOLERANCE,
    val manualNodes: List<ProxyNode> = emptyList(),
    val subscriptions: List<ProxySubscription> = emptyList(),
    val subscriptionNodes: List<ProxyNode> = emptyList(),
    val rawConfig: String = "",
) {
    /** Manual nodes first, then subscription nodes. */
    fun allNodes(): List<ProxyNode> = manualNodes + subscriptionNodes

    /** Full record for the 0600 store file. Contains secrets. */
    fun toJson(): JSONObject {
        val o = JSONObject()
        o.put("version", 1)
        o.put("mode", mode)
        o.put("selectedNodeId", selectedNodeId)
        o.put("urlTestUrl", urlTestUrl)
        o.put("urlTestInterval", urlTestInterval)
        o.put("urlTestTolerance", urlTestTolerance)

        val manualArr = JSONArray()
        for (n in manualNodes) manualArr.put(n.toStorageJson())
        o.put("manualNodes", manualArr)

        val subNodesArr = JSONArray()
        for (n in subscriptionNodes) subNodesArr.put(n.toStorageJson())
        o.put("subscriptionNodes", subNodesArr)

        val subsArr = JSONArray()
        for (s in subscriptions) subsArr.put(s.toJson())
        o.put("subscriptions", subsArr)

        o.put("rawConfig", rawConfig)
        return o
    }

    companion object {
        @JvmStatic
        fun fromJson(obj: JSONObject?): ProxyStoreState {
            if (obj == null) return ProxyStoreState()
            val defaults = ProxyStoreState()
            return try {
                val mode = ProxyNodeStore.normalizeMode(obj.optString("mode", "")) ?: defaults.mode
                val selected = obj.optString("selectedNodeId", "").trim()
                val urlTestUrl = obj.optString("urlTestUrl", "").trim().ifEmpty { defaults.urlTestUrl }
                val urlTestInterval = obj.optString("urlTestInterval", "").trim().ifEmpty { defaults.urlTestInterval }
                val toleranceRaw = obj.optInt("urlTestTolerance", defaults.urlTestTolerance)
                val tolerance = if (toleranceRaw in 0..60000) toleranceRaw else defaults.urlTestTolerance
                ProxyStoreState(
                    mode = mode,
                    selectedNodeId = selected,
                    urlTestUrl = urlTestUrl,
                    urlTestInterval = urlTestInterval,
                    urlTestTolerance = tolerance,
                    manualNodes = readNodes(obj.optJSONArray("manualNodes")),
                    subscriptions = readSubscriptions(obj.optJSONArray("subscriptions")),
                    subscriptionNodes = readNodes(obj.optJSONArray("subscriptionNodes")),
                    rawConfig = obj.optString("rawConfig", ""),
                )
            } catch (t: Throwable) {
                ProxyStoreState()
            }
        }

        private fun readNodes(arr: JSONArray?): List<ProxyNode> {
            if (arr == null) return emptyList()
            val list = ArrayList<ProxyNode>()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val node = ProxyNode.fromStorageJson(o) ?: continue
                list.add(node)
            }
            return list
        }

        private fun readSubscriptions(arr: JSONArray?): List<ProxySubscription> {
            if (arr == null) return emptyList()
            val list = ArrayList<ProxySubscription>()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val sub = ProxySubscription.fromJson(o) ?: continue
                list.add(sub)
            }
            return list
        }
    }
}
