package com.overdrive.app.ui.daemon

import android.app.Activity
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import com.google.android.material.button.MaterialButton
import com.google.android.material.button.MaterialButtonToggleGroup
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.textfield.TextInputEditText
import com.overdrive.app.R
import com.overdrive.app.ui.model.DaemonType
import com.overdrive.app.ui.viewmodel.DaemonsViewModel
import com.overdrive.app.util.DaemonHttpClient
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executors

/**
 * Configuration dialog for the custom proxy (sing-box) daemon.
 *
 * Same plumbing as [WireGuardSettingsDialog]: one single-thread `io` executor,
 * a main-looper [Handler] for every view touch, and [DaemonHttpClient] against
 * the daemon's local HTTP API. The dialog never talks to the node store
 * directly — and the API is redacted, so node credentials, subscription tokens
 * and the raw config body are never rendered here.
 *
 * Endpoints (Batch 4B):
 *   GET    /api/proxy/state
 *   POST   /api/proxy/nodes                    {"text": …}
 *   DELETE /api/proxy/nodes                    {"id": …} | {"clearAll": true}
 *   POST   /api/proxy/subscriptions            {"name", "url", "refreshNow"}
 *   DELETE /api/proxy/subscriptions            {"id": …}
 *   POST   /api/proxy/subscriptions/refresh    {"id": …} | {}
 *   POST   /api/proxy/select                   {"mode", "nodeId"}
 *   POST   /api/proxy/raw                      {"config": …}
 *   POST   /api/proxy/test                     {"timeoutMs": 3000}
 *   POST   /api/proxy/start | /api/proxy/stop
 */
class ProxySettingsDialog private constructor(
    private val context: Context,
    private val daemonsViewModel: DaemonsViewModel,
    private val onClosed: () -> Unit
) {

    private val main = Handler(Looper.getMainLooper())
    private val io = Executors.newSingleThreadExecutor()
    private lateinit var dialog: AlertDialog

    private lateinit var tvStatus: TextView
    private lateinit var tvSummary: TextView
    private lateinit var toggleMode: MaterialButtonToggleGroup
    private lateinit var etNodeInput: TextInputEditText
    private lateinit var etSubName: TextInputEditText
    private lateinit var etSubUrl: TextInputEditText
    private lateinit var containerSubs: LinearLayout
    private lateinit var tvNodeEmpty: TextView
    private lateinit var containerNodes: LinearLayout
    private lateinit var containerRaw: View
    private lateinit var etRawJson: TextInputEditText
    private lateinit var btnStart: MaterialButton
    private lateinit var btnStop: MaterialButton

    /** True once the dialog is gone — no view is touched after that. */
    private var closed = false
    /** Guard so the programmatic mode seed never posts a redundant /select. */
    private var suppressModeListener = false
    /** Last `state` object from GET /api/proxy/state (redacted summary). */
    private var proxyState: JSONObject? = null
    /** Node id → latency ms from the last POST /api/proxy/test. */
    private var latencyMap: JSONObject? = null

    // ==================== Lifecycle ====================

    private fun show() {
        val view = LayoutInflater.from(context).inflate(R.layout.dialog_proxy_settings, null)
        tvStatus = view.findViewById(R.id.tvProxyStatus)
        tvSummary = view.findViewById(R.id.tvProxySummary)
        toggleMode = view.findViewById(R.id.toggleProxyMode)
        etNodeInput = view.findViewById(R.id.etProxyNodeInput)
        etSubName = view.findViewById(R.id.etProxySubName)
        etSubUrl = view.findViewById(R.id.etProxySubUrl)
        containerSubs = view.findViewById(R.id.containerProxySubs)
        tvNodeEmpty = view.findViewById(R.id.tvProxyNodeEmpty)
        containerNodes = view.findViewById(R.id.containerProxyNodes)
        containerRaw = view.findViewById(R.id.containerProxyRaw)
        etRawJson = view.findViewById(R.id.etProxyRawJson)
        btnStart = view.findViewById(R.id.btnProxyStartReload)
        btnStop = view.findViewById(R.id.btnProxyStop)

        dialog = MaterialAlertDialogBuilder(context, R.style.Theme_Overdrive_M3_Dialog)
            .setIcon(R.drawable.ic_vpn_lock)
            .setTitle(context.getString(R.string.proxysetup_title))
            .setView(view)
            .setPositiveButton(context.getString(R.string.dialog_close), null)
            .create()
        dialog.setOnDismissListener {
            closed = true
            io.shutdown()
            onClosed()
        }
        dialog.show()

        wireListeners(view)
        refreshState()
    }

    fun dismiss() {
        if (::dialog.isInitialized && dialog.isShowing) dialog.dismiss()
    }

    // ==================== Wiring ====================

    private fun wireListeners(view: View) {
        toggleMode.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked || suppressModeListener) return@addOnButtonCheckedListener
            val mode = when (checkedId) {
                R.id.btnProxyModeManual -> "manual"
                R.id.btnProxyModeRaw -> "raw"
                else -> "auto"
            }
            val current = proxyState?.optString("mode", "auto").orEmpty().ifEmpty { "auto" }
            if (mode == current) return@addOnButtonCheckedListener
            send(
                "POST", "/api/proxy/select", JSONObject().put("mode", mode),
                failureRes = R.string.proxysetup_mode_failed
            )
        }

        view.findViewById<MaterialButton>(R.id.btnProxyPasteNode).setOnClickListener {
            pasteNodeFromClipboard()
        }
        view.findViewById<MaterialButton>(R.id.btnProxyImportNodes).setOnClickListener {
            importNodes()
        }
        view.findViewById<MaterialButton>(R.id.btnProxyClearNodes).setOnClickListener {
            confirmClearNodes()
        }
        view.findViewById<MaterialButton>(R.id.btnProxyTestLatency).setOnClickListener {
            testLatency()
        }
        view.findViewById<MaterialButton>(R.id.btnProxyAddSub).setOnClickListener {
            addSubscription()
        }
        view.findViewById<MaterialButton>(R.id.btnProxyRefreshAllSubs).setOnClickListener {
            send(
                "POST", "/api/proxy/subscriptions/refresh", JSONObject(),
                failureRes = R.string.proxysetup_sub_refresh_failed,
                successRes = R.string.proxysetup_subs_refreshed,
                readTimeoutMs = 20000
            )
        }
        view.findViewById<MaterialButton>(R.id.btnProxySaveRaw).setOnClickListener {
            saveRawConfig()
        }
        btnStart.setOnClickListener {
            send(
                "POST", "/api/proxy/start", JSONObject(),
                failureRes = R.string.proxysetup_start_failed,
                successRes = R.string.proxysetup_started,
                onOk = { daemonsViewModel.refreshDaemonStatus(DaemonType.SINGBOX_PROXY) }
            )
        }
        btnStop.setOnClickListener {
            send(
                "POST", "/api/proxy/stop", JSONObject(),
                failureRes = R.string.proxysetup_stop_failed,
                successRes = R.string.proxysetup_stopped,
                onOk = { daemonsViewModel.refreshDaemonStatus(DaemonType.SINGBOX_PROXY) }
            )
        }
    }

    // ==================== Actions ====================

    private fun pasteNodeFromClipboard() {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        val clip = clipboard?.primaryClip
        val text = if (clip != null && clip.itemCount > 0) {
            clip.getItemAt(0).coerceToText(context)?.toString()
        } else null
        if (text.isNullOrBlank()) {
            toast(R.string.proxysetup_clipboard_empty)
            return
        }
        etNodeInput.setText(text)
        etNodeInput.setSelection(etNodeInput.text?.length ?: 0)
    }

    private fun importNodes() {
        val text = etNodeInput.text?.toString().orEmpty().trim()
        if (text.isEmpty()) {
            toast(R.string.proxysetup_node_import_failed)
            return
        }
        send(
            "POST", "/api/proxy/nodes", JSONObject().put("text", text),
            failureRes = R.string.proxysetup_node_import_failed,
            onOk = { json ->
                etNodeInput.setText("")
                toast(context.getString(R.string.proxysetup_node_imported, json.optInt("added", 0)))
            }
        )
    }

    private fun confirmClearNodes() {
        MaterialAlertDialogBuilder(context, R.style.Theme_Overdrive_M3_Dialog)
            .setTitle(R.string.proxysetup_clear_confirm_title)
            .setMessage(R.string.proxysetup_clear_confirm_msg)
            .setPositiveButton(R.string.proxysetup_clear_nodes) { _, _ ->
                send(
                    "DELETE", "/api/proxy/nodes", JSONObject().put("clearAll", true),
                    failureRes = R.string.proxysetup_nodes_clear_failed,
                    successRes = R.string.proxysetup_nodes_cleared
                )
            }
            .setNegativeButton(R.string.action_cancel, null)
            .show()
    }

    private fun testLatency() {
        send(
            "POST", "/api/proxy/test", JSONObject().put("timeoutMs", 3000),
            failureRes = R.string.proxysetup_latency_failed_toast,
            successRes = R.string.proxysetup_latency_done,
            readTimeoutMs = 20000,
            onOk = { json -> latencyMap = json.optJSONObject("latencies") }
        )
    }

    private fun addSubscription() {
        val name = etSubName.text?.toString().orEmpty().trim()
        val url = etSubUrl.text?.toString().orEmpty().trim()
        if (!(url.startsWith("http://") || url.startsWith("https://"))) {
            toast(R.string.proxysetup_sub_missing)
            return
        }
        val body = JSONObject()
            .put("name", name.ifEmpty { "subscription" })
            .put("url", url)
            .put("refreshNow", true)
        send(
            "POST", "/api/proxy/subscriptions", body,
            failureRes = R.string.proxysetup_sub_add_failed,
            readTimeoutMs = 20000,
            onOk = { json ->
                etSubName.setText("")
                etSubUrl.setText("")
                val refreshOk = json.optBoolean("refreshOk", false)
                val error = json.optString("refreshError", "")
                if (!refreshOk && error.isNotEmpty()) toast(error)
                else toast(R.string.proxysetup_sub_added)
            }
        )
    }

    private fun saveRawConfig() {
        val config = etRawJson.text?.toString().orEmpty()
        if (config.trim().isEmpty()) {
            toast(R.string.proxysetup_raw_empty)
            return
        }
        send(
            "POST", "/api/proxy/raw", JSONObject().put("config", config),
            failureRes = R.string.proxysetup_raw_failed,
            successRes = R.string.proxysetup_raw_saved
        )
    }

    private fun selectNode(id: String) {
        if (id.isEmpty()) return
        send(
            "POST", "/api/proxy/select",
            JSONObject().put("mode", "manual").put("nodeId", id),
            failureRes = R.string.proxysetup_node_select_failed
        )
    }

    // ==================== Rendering ====================

    private fun refreshState() {
        if (closed) return
        io.execute {
            val reply = request("GET", "/api/proxy/state", null, 8000)
            main.post {
                if (closed) return@post
                renderState(reply?.second)
            }
        }
    }

    private fun renderState(resp: JSONObject?) {
        if (resp == null || !resp.optBoolean("success", false)) {
            showDaemonDown()
            return
        }
        val running = resp.optBoolean("running", false)
        val host = resp.optString("listenHost", "127.0.0.1").ifEmpty { "127.0.0.1" }
        val port = resp.optInt("listenPort", 8119)
        tvStatus.text = if (running) {
            context.getString(R.string.proxysetup_status_running, host, port)
        } else {
            context.getString(R.string.proxysetup_status_stopped)
        }

        val state = resp.optJSONObject("state") ?: JSONObject()
        proxyState = state
        val mode = state.optString("mode", "auto").ifEmpty { "auto" }
        val manual = state.optJSONArray("manualNodes") ?: JSONArray()
        val subNodes = state.optJSONArray("subscriptionNodes") ?: JSONArray()
        val subs = state.optJSONArray("subscriptions") ?: JSONArray()
        val nodeCount = state.optInt("nodeCount", manual.length() + subNodes.length())

        tvSummary.text = context.getString(
            R.string.proxysetup_summary_fmt, modeLabel(mode), nodeCount, subs.length()
        )

        renderMode(mode)
        renderNodes(manual, subNodes, state.optString("selectedNodeId", ""))
        renderSubscriptions(subs)
    }

    private fun showDaemonDown() {
        tvStatus.setText(R.string.proxysetup_daemon_down)
        tvSummary.text = ""
    }

    private fun modeLabel(mode: String): String = context.getString(
        when (mode) {
            "manual" -> R.string.proxysetup_mode_manual
            "raw" -> R.string.proxysetup_mode_raw
            else -> R.string.proxysetup_mode_auto
        }
    )

    private fun renderMode(mode: String) {
        suppressModeListener = true
        toggleMode.check(
            when (mode) {
                "manual" -> R.id.btnProxyModeManual
                "raw" -> R.id.btnProxyModeRaw
                else -> R.id.btnProxyModeAuto
            }
        )
        suppressModeListener = false
        containerRaw.visibility = if (mode == "raw") View.VISIBLE else View.GONE
    }

    private fun renderSubscriptions(subs: JSONArray) {
        containerSubs.removeAllViews()
        if (subs.length() == 0) {
            containerSubs.addView(
                line(context.getString(R.string.proxysetup_sub_empty),
                    android.R.attr.textColorSecondary, 12f)
            )
            return
        }
        for (i in 0 until subs.length()) {
            val sub = subs.optJSONObject(i) ?: continue
            containerSubs.addView(buildSubRow(sub))
        }
    }

    private fun buildSubRow(sub: JSONObject): View {
        val id = sub.optString("id", "")
        val row = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(8), 0, dp(8))
        }

        val header = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
        }
        header.addView(TextView(context).apply {
            text = sub.optString("name", "").ifEmpty { id }
            setTextColor(themeColor(android.R.attr.textColorPrimary))
            textSize = 14f
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        header.addView(actionLink(R.string.proxysetup_refresh) {
            send(
                "POST", "/api/proxy/subscriptions/refresh", JSONObject().put("id", id),
                failureRes = R.string.proxysetup_sub_refresh_failed,
                successRes = R.string.proxysetup_subs_refreshed,
                readTimeoutMs = 20000
            )
        })
        header.addView(actionLink(R.string.proxysetup_delete) {
            send(
                "DELETE", "/api/proxy/subscriptions", JSONObject().put("id", id),
                failureRes = R.string.proxysetup_sub_delete_failed,
                successRes = R.string.proxysetup_sub_deleted
            )
        })
        row.addView(header)

        row.addView(line(sub.optString("urlMasked", ""),
            android.R.attr.textColorSecondary, 12f, monospace = true))

        val meta = context.getString(R.string.proxysetup_sub_nodes_fmt, sub.optInt("nodeCount", 0))
        val error = sub.optString("lastError", "")
        row.addView(line(if (error.isEmpty()) meta else "$meta · $error",
            android.R.attr.textColorSecondary, 12f))

        return row
    }

    private fun renderNodes(manual: JSONArray, subNodes: JSONArray, selectedId: String) {
        containerNodes.removeAllViews()
        val entries = ArrayList<Pair<JSONObject, Boolean>>()
        for (i in 0 until manual.length()) {
            manual.optJSONObject(i)?.let { entries.add(it to true) }
        }
        for (i in 0 until subNodes.length()) {
            subNodes.optJSONObject(i)?.let { entries.add(it to false) }
        }
        tvNodeEmpty.visibility = if (entries.isEmpty()) View.VISIBLE else View.GONE
        for ((node, isManual) in entries) {
            containerNodes.addView(buildNodeRow(node, isManual, selectedId))
        }
    }

    private fun buildNodeRow(node: JSONObject, isManual: Boolean, selectedId: String): View {
        val id = node.optString("id", "")
        val row = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            setPadding(0, dp(6), 0, dp(6))
            isClickable = true
            isFocusable = true
            setOnClickListener { selectNode(id) }
        }

        val column = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }

        val title = StringBuilder(node.optString("name", "").ifEmpty { id })
        if (id.isNotEmpty() && id == selectedId) {
            title.append("  ·  ").append(context.getString(R.string.proxysetup_node_selected))
        }
        if (isManual) {
            title.append("  ·  ").append(context.getString(R.string.proxysetup_manual_badge))
        }
        column.addView(line(title.toString(), android.R.attr.textColorPrimary, 14f))

        val endpoint = "${node.optString("protocol", "")} · " +
            "${node.optString("server", "")}:${node.optInt("port", 0)}"
        column.addView(line(endpoint, android.R.attr.textColorSecondary, 12f, monospace = true))
        row.addView(column)

        row.addView(line(latencyLabel(id, node), android.R.attr.textColorSecondary, 12f))

        if (isManual) {
            row.addView(actionLink(R.string.proxysetup_delete) {
                send(
                    "DELETE", "/api/proxy/nodes", JSONObject().put("id", id),
                    failureRes = R.string.proxysetup_node_delete_failed,
                    successRes = R.string.proxysetup_node_deleted
                )
            })
        }
        return row
    }

    private fun latencyLabel(nodeId: String, node: JSONObject): String {
        val tested = latencyMap?.let { if (it.has(nodeId)) it.optInt(nodeId, -1) else null }
        val latency = tested ?: node.optInt("lastLatencyMs", -1)
        return if (latency >= 0) {
            context.getString(R.string.proxysetup_latency_ms_fmt, latency)
        } else {
            context.getString(R.string.proxysetup_latency_failed)
        }
    }

    // ==================== Small view helpers ====================

    private fun line(
        text: CharSequence,
        colorAttrRes: Int,
        sizeSp: Float,
        monospace: Boolean = false
    ): TextView = TextView(context).apply {
        this.text = text
        setTextColor(themeColor(colorAttrRes))
        textSize = sizeSp
        if (monospace) typeface = android.graphics.Typeface.MONOSPACE
    }

    private fun actionLink(labelRes: Int, onClick: () -> Unit): TextView = TextView(context).apply {
        text = context.getString(labelRes)
        setTextColor(themeColor(com.google.android.material.R.attr.colorPrimary))
        textSize = 12f
        setPadding(dp(8), dp(4), dp(8), dp(4))
        isClickable = true
        isFocusable = true
        setOnClickListener { onClick() }
    }

    private fun themeColor(attrRes: Int): Int {
        val ta = context.obtainStyledAttributes(intArrayOf(attrRes))
        val color = ta.getColor(0, 0)
        ta.recycle()
        return color
    }

    private fun dp(value: Int): Int =
        (value * context.resources.displayMetrics.density).toInt()

    // ==================== Plumbing ====================

    /**
     * Fire a request on the `io` thread and post the outcome back to the main
     * looper. [failureRes] is toasted on any non-success (and the status banner
     * switches to the "daemon not running" hint when the daemon is unreachable).
     * Every success re-reads the state so the rendered summary stays authoritative.
     */
    private fun send(
        method: String,
        path: String,
        body: JSONObject?,
        failureRes: Int,
        successRes: Int? = null,
        readTimeoutMs: Int = 8000,
        onOk: ((JSONObject) -> Unit)? = null
    ) {
        if (closed) return
        io.execute {
            val reply = request(method, path, body?.toString(), readTimeoutMs)
            val json = reply?.second
            val ok = json != null && json.optBoolean("success", false)
            main.post {
                if (closed) return@post
                if (!ok || json == null) {
                    if (reply == null) {
                        // Daemon down / HTTP unreachable: say exactly what to do.
                        showDaemonDown()
                        toast(R.string.proxysetup_daemon_down)
                    } else {
                        toast(failureRes)
                    }
                    return@post
                }
                successRes?.let { toast(it) }
                onOk?.invoke(json)
                refreshState()
            }
        }
    }

    /** Returns (http status, parsed JSON body or null), or null when the daemon is unreachable. */
    private fun request(
        method: String,
        path: String,
        body: String?,
        readTimeoutMs: Int
    ): Pair<Int, JSONObject?>? {
        return try {
            val conn = DaemonHttpClient.open(path, method, 3000, readTimeoutMs)
            try {
                if (body != null) {
                    conn.doOutput = true
                    conn.setRequestProperty("Content-Type", "application/json")
                    conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
                }
                val code = conn.responseCode
                val stream = if (code >= 400) conn.errorStream else conn.inputStream
                val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
                code to (try { JSONObject(text) } catch (e: Exception) { null })
            } finally {
                conn.disconnect()
            }
        } catch (e: Exception) {
            null
        }
    }

    private fun toast(resId: Int) {
        Toast.makeText(context, resId, Toast.LENGTH_SHORT).show()
    }

    private fun toast(text: String) {
        Toast.makeText(context, text, Toast.LENGTH_SHORT).show()
    }

    companion object {
        /**
         * Show the dialog. [onClosed] fires on dismiss so the fragment can drop
         * its reference.
         */
        fun show(
            context: Context,
            daemonsViewModel: DaemonsViewModel,
            onClosed: () -> Unit
        ): ProxySettingsDialog? {
            if (context is Activity && (context.isFinishing || context.isDestroyed)) return null
            val d = ProxySettingsDialog(context, daemonsViewModel, onClosed)
            d.show()
            return d
        }
    }
}
