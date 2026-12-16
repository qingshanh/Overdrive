package com.overdrive.app.ui.fragment.settings

import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.core.widget.doAfterTextChanged
import androidx.fragment.app.Fragment
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import com.overdrive.app.R
import com.overdrive.app.auth.PinManager
import com.overdrive.app.config.SecurityConfig
import com.overdrive.app.util.DaemonHttpClient
import org.json.JSONObject
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Settings → Security pane.
 *
 * Hosts the PIN-lock controls. The lock guards [com.overdrive.app.ui.MainActivity]
 * only — daemons, surveillance, recording, Telegram alerts, the status
 * overlay service, and the Deterrent / Blocker activities are intentionally
 * outside the gate.
 *
 * The fragment is stateless: everything reads from / writes to
 * [PinManager], which is backed by `UnifiedConfigManager`'s `pinLock`
 * section so app + daemon UIDs stay consistent (the daemon never reads
 * this section, but writes from app-UID still need to be cross-UID safe
 * because some flows read it back from the daemon process indirectly).
 */
class SettingsSecurityFragment : Fragment() {

    private lateinit var rowToggle: View
    private lateinit var rowChange: View
    private lateinit var rowAutoLock: View
    private lateinit var dividerRows: View
    private lateinit var dividerAutoLock: View
    private lateinit var swToggle: MaterialSwitch
    private lateinit var tvToggleSubtitle: TextView
    private lateinit var tvAutoLockValue: TextView

    // ---- Remote control (L1 master + L2 grants) ----
    private lateinit var rowRemoteMaster: View
    private lateinit var dividerRemoteGrants: View
    private lateinit var swRemoteMaster: MaterialSwitch
    private lateinit var swRemoteAllowVehicle: MaterialSwitch
    private lateinit var swRemoteAllowCabinAudio: MaterialSwitch
    private lateinit var swRemoteAllowDevView: MaterialSwitch
    private lateinit var swRemoteAllowParkedKill: MaterialSwitch
    private lateinit var swRemoteAllowProxy: MaterialSwitch

    // ---- Network access & ADB ----
    private lateinit var swHttpLocalOnly: MaterialSwitch
    private lateinit var rowHttpAllowedIps: View
    private lateinit var tvHttpAllowedIpsValue: TextView
    private lateinit var swAdbRecovery: MaterialSwitch

    // ---- Parked force-kill ----
    private lateinit var swParkedKillAutovoice: MaterialSwitch
    private lateinit var swParkedKillMinikaraoke: MaterialSwitch
    private lateinit var swParkedStatusbarSlim: MaterialSwitch
    private lateinit var swParkedKillAmapAuto: MaterialSwitch
    private lateinit var swParkedKillKuwoCar: MaterialSwitch
    private lateinit var swParkedKillTelenav: MaterialSwitch

    /**
     * Guard for every programmatic `isChecked = …` write below. Setting the
     * check state from a background read must never re-enter the listeners and
     * write the value straight back to disk.
     */
    private var applyingSecurityConfig = false

    /**
     * Single-thread executor for PinManager calls. PBKDF2 is ~150ms on the
     * BYD CPU and UnifiedConfigManager.updateSection is a full JSON
     * read/rewrite — both must stay off the looper or the dialog ANRs
     * on Set / Confirm / Change-PIN button presses (per memory
     * feedback_no_unified_writes_on_ui_thread).
     */
    private var pinExecutor: ExecutorService? = null
    private val mainHandler = Handler(Looper.getMainLooper())

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View = inflater.inflate(R.layout.fragment_settings_security, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        rowToggle = view.findViewById(R.id.rowSecurityToggle)
        rowChange = view.findViewById(R.id.rowSecurityChange)
        rowAutoLock = view.findViewById(R.id.rowSecurityAutoLock)
        dividerRows = view.findViewById(R.id.dividerSecurityRows)
        dividerAutoLock = view.findViewById(R.id.dividerAutoLock)
        swToggle = view.findViewById(R.id.swSecurityToggle)
        tvToggleSubtitle = view.findViewById(R.id.tvSecurityToggleSubtitle)
        tvAutoLockValue = view.findViewById(R.id.tvSecurityAutoLockValue)

        rowToggle.setOnClickListener { onToggleRowTapped() }
        rowChange.setOnClickListener { onChangePinTapped() }
        rowAutoLock.setOnClickListener { onAutoLockTapped() }

        bindSecurityViews(view)
        setupSecurityToggles()

        renderState()
    }

    override fun onResume() {
        super.onResume()
        renderState()
    }

    override fun onDestroyView() {
        super.onDestroyView()
        pinExecutor?.shutdownNow()
        pinExecutor = null
    }

    private fun executor(): ExecutorService =
        pinExecutor ?: Executors.newSingleThreadExecutor { r ->
            Thread(r, "SettingsPinIO").apply {
                isDaemon = true
                priority = Thread.NORM_PRIORITY - 1
            }
        }.also { pinExecutor = it }

    /**
     * Refresh the visible state from PinManager. Reads can hit the
     * UnifiedConfigManager cache (steady state) or trigger a disk read
     * after a daemon-side write — keep them off the UI thread either
     * way and post the resulting view updates back to the main handler.
     */
    private fun renderState() {
        executor().execute {
            val enabled = try { PinManager.isEnabled() } catch (t: Throwable) {
                android.util.Log.w("SettingsSecurity", "isEnabled threw: ${t.message}"); false
            }
            val autoLockMs = try { PinManager.getAutoLockMs() } catch (t: Throwable) {
                PinManager.DEFAULT_AUTOLOCK_MS
            }
            // The web UI / daemon UID writes the same section, so force a disk
            // re-read (cross-UID staleness) and never trust the in-process cache.
            val security = try {
                SecurityConfig.snapshot(true)
            } catch (t: Throwable) {
                android.util.Log.w("SettingsSecurity", "snapshot threw: ${t.message}")
                null
            }
            mainHandler.post {
                if (!isAdded || view == null) return@post
                swToggle.isChecked = enabled
                tvToggleSubtitle.setText(
                    if (enabled) R.string.settings_security_toggle_subtitle_on
                    else R.string.settings_security_toggle_subtitle_off
                )
                val visibleIfOn = if (enabled) View.VISIBLE else View.GONE
                rowChange.visibility = visibleIfOn
                rowAutoLock.visibility = visibleIfOn
                dividerRows.visibility = visibleIfOn
                dividerAutoLock.visibility = visibleIfOn
                tvAutoLockValue.text = autoLockLabel(autoLockMs)
                if (security != null) applySecuritySnapshot(security)
            }
        }
    }

    // ==================== Security config section ====================

    private fun bindSecurityViews(root: View) {
        rowRemoteMaster = root.findViewById(R.id.rowRemoteMaster)
        dividerRemoteGrants = root.findViewById(R.id.dividerRemoteGrants)
        swRemoteMaster = root.findViewById(R.id.swRemoteMaster)
        swRemoteAllowVehicle = root.findViewById(R.id.swRemoteAllowVehicle)
        swRemoteAllowCabinAudio = root.findViewById(R.id.swRemoteAllowCabinAudio)
        swRemoteAllowDevView = root.findViewById(R.id.swRemoteAllowDevView)
        swRemoteAllowParkedKill = root.findViewById(R.id.swRemoteAllowParkedKill)
        swRemoteAllowProxy = root.findViewById(R.id.swRemoteAllowProxy)

        swHttpLocalOnly = root.findViewById(R.id.swHttpLocalOnly)
        rowHttpAllowedIps = root.findViewById(R.id.rowHttpAllowedIps)
        tvHttpAllowedIpsValue = root.findViewById(R.id.tvHttpAllowedIpsValue)
        swAdbRecovery = root.findViewById(R.id.swAdbRecovery)

        swParkedKillAutovoice = root.findViewById(R.id.swParkedKillAutovoice)
        swParkedKillMinikaraoke = root.findViewById(R.id.swParkedKillMinikaraoke)
        swParkedStatusbarSlim = root.findViewById(R.id.swParkedStatusbarSlim)
        swParkedKillAmapAuto = root.findViewById(R.id.swParkedKillAmapAuto)
        swParkedKillKuwoCar = root.findViewById(R.id.swParkedKillKuwoCar)
        swParkedKillTelenav = root.findViewById(R.id.swParkedKillTelenav)

        rowRemoteMaster.setOnClickListener { swRemoteMaster.toggle() }
        rowHttpAllowedIps.setOnClickListener { onHttpAllowedIpsTapped() }
    }

    private fun setupSecurityToggles() {
        // ---- L1 master ----
        bindSecuritySwitch(
            swRemoteMaster,
            write = { SecurityConfig.setRemoteControlMasterEnabled(it) },
        )

        // ---- L2 grants (gated by the L1 master; renderState greys them out) ----
        bindSecuritySwitch(swRemoteAllowVehicle, write = { SecurityConfig.setRemoteAllowVehicleControl(it) })
        bindSecuritySwitch(swRemoteAllowCabinAudio, write = { SecurityConfig.setRemoteAllowCabinAudio(it) })
        bindSecuritySwitch(swRemoteAllowDevView, write = { SecurityConfig.setRemoteAllowRemoteDevView(it) })
        bindSecuritySwitch(swRemoteAllowParkedKill, write = { SecurityConfig.setRemoteAllowParkedKillConfig(it) })
        bindSecuritySwitch(swRemoteAllowProxy, write = { SecurityConfig.setRemoteAllowProxyControl(it) })

        // ---- Network access & ADB ----
        bindSecuritySwitch(
            swHttpLocalOnly,
            write = { enabled ->
                val ok = SecurityConfig.setHttpBindLocalOnly(enabled)
                // Best effort: ask the running HttpServer to rebind right away.
                if (ok) notifyHttpBindChanged(enabled)
                ok
            },
            needsConfirm = { enabled -> !enabled },
            confirmTitleRes = R.string.settings_security_confirm_http_local_title,
            confirmMsgRes = R.string.settings_security_confirm_http_local_msg,
        )
        bindSecuritySwitch(
            swAdbRecovery,
            write = { SecurityConfig.setAdbRecoveryEnabled(it) },
            needsConfirm = { enabled -> enabled },
            confirmTitleRes = R.string.settings_security_confirm_adb_recovery_title,
            confirmMsgRes = R.string.settings_security_confirm_adb_recovery_msg,
        )

        // ---- Parked force-kill (independent, all default OFF) ----
        bindSecuritySwitch(swParkedKillAutovoice, write = { SecurityConfig.setParkedKillAutovoice(it) })
        bindSecuritySwitch(swParkedKillMinikaraoke, write = { SecurityConfig.setParkedKillMinikaraoke(it) })
        bindSecuritySwitch(swParkedStatusbarSlim, write = { SecurityConfig.setParkedStatusbarSlim(it) })
        bindSecuritySwitch(swParkedKillAmapAuto, write = { SecurityConfig.setParkedKillAmapAuto(it) })
        bindSecuritySwitch(swParkedKillKuwoCar, write = { SecurityConfig.setParkedKillKuwoCar(it) })
        bindSecuritySwitch(swParkedKillTelenav, write = { SecurityConfig.setParkedKillTelenav(it) })
    }

    /**
     * Wire one security switch.
     *
     * All reads/writes go through [executor] — `UnifiedConfigManager.updateSection`
     * is a full JSON read/rewrite (plus a possible cross-UID IPC round-trip), which
     * would ANR the looper. [needsConfirm] asks for a risk confirmation before the
     * write; cancelling reverts the switch without touching the config. After every
     * attempt [renderState] re-reads the persisted section, so a failed write (or a
     * daemon-side overwrite) always lands back on the real value.
     */
    private fun bindSecuritySwitch(
        toggle: MaterialSwitch,
        write: (Boolean) -> Boolean,
        needsConfirm: (Boolean) -> Boolean = { false },
        confirmTitleRes: Int = 0,
        confirmMsgRes: Int = 0,
    ) {
        toggle.setOnCheckedChangeListener { _, checked ->
            if (applyingSecurityConfig) return@setOnCheckedChangeListener
            if (needsConfirm(checked)) {
                val ctx = context
                if (ctx == null) {
                    setSecurityChecked(toggle, !checked)
                    return@setOnCheckedChangeListener
                }
                MaterialAlertDialogBuilder(ctx)
                    .setTitle(confirmTitleRes)
                    .setMessage(confirmMsgRes)
                    .setPositiveButton(R.string.settings_security_action_continue) { _, _ ->
                        persistSecuritySwitch(toggle, checked, write)
                    }
                    .setNegativeButton(R.string.action_cancel) { _, _ ->
                        setSecurityChecked(toggle, !checked)
                    }
                    .setOnCancelListener { setSecurityChecked(toggle, !checked) }
                    .show()
                return@setOnCheckedChangeListener
            }
            persistSecuritySwitch(toggle, checked, write)
        }
    }

    private fun persistSecuritySwitch(
        toggle: MaterialSwitch,
        checked: Boolean,
        write: (Boolean) -> Boolean,
    ) {
        toggle.isEnabled = false
        executor().execute {
            val ok = try {
                write(checked)
            } catch (t: Throwable) {
                android.util.Log.w("SettingsSecurity", "security write threw: ${t.message}")
                false
            }
            mainHandler.post {
                if (!isAdded || view == null) return@post
                if (!ok) {
                    setSecurityChecked(toggle, !checked)
                    Toast.makeText(
                        requireContext(),
                        R.string.settings_security_save_failed,
                        Toast.LENGTH_LONG
                    ).show()
                }
                // Re-read from disk: restores the switch state, the enable/alpha
                // gating of the L2 grants and the allowlist summary in one pass.
                renderState()
            }
        }
    }

    /** Programmatic check that never re-enters the write listeners. */
    private fun setSecurityChecked(toggle: MaterialSwitch, checked: Boolean) {
        if (toggle.isChecked == checked) return
        applyingSecurityConfig = true
        toggle.isChecked = checked
        applyingSecurityConfig = false
    }

    private fun applySecuritySnapshot(snap: SecurityConfig.Snapshot) {
        applyingSecurityConfig = true
        try {
            swRemoteMaster.isChecked = snap.remoteControlMasterEnabled
            swRemoteAllowVehicle.isChecked = snap.remoteAllowVehicleControl
            swRemoteAllowCabinAudio.isChecked = snap.remoteAllowCabinAudio
            swRemoteAllowDevView.isChecked = snap.remoteAllowRemoteDevView
            swRemoteAllowParkedKill.isChecked = snap.remoteAllowParkedKillConfig
            swRemoteAllowProxy.isChecked = snap.remoteAllowProxyControl

            swHttpLocalOnly.isChecked = snap.httpBindLocalOnly
            swAdbRecovery.isChecked = snap.adbRecoveryEnabled

            swParkedKillAutovoice.isChecked = snap.parkedKillAutovoice
            swParkedKillMinikaraoke.isChecked = snap.parkedKillMinikaraoke
            swParkedStatusbarSlim.isChecked = snap.parkedStatusbarSlim
            swParkedKillAmapAuto.isChecked = snap.parkedKillAmapAuto
            swParkedKillKuwoCar.isChecked = snap.parkedKillKuwoCar
            swParkedKillTelenav.isChecked = snap.parkedKillTelenav
        } finally {
            applyingSecurityConfig = false
        }

        // Every non-gated switch is always interactive (a write may have disabled
        // it while in flight).
        listOf(
            swRemoteMaster, swHttpLocalOnly, swAdbRecovery,
            swParkedKillAutovoice, swParkedKillMinikaraoke, swParkedStatusbarSlim,
            swParkedKillAmapAuto, swParkedKillKuwoCar, swParkedKillTelenav,
        ).forEach { it.isEnabled = true }

        // L2 grants only mean something while the L1 master is on.
        applyRemoteGrantEnabled(snap.remoteControlMasterEnabled)

        // The allowlist is only consulted when the console is not loopback-only.
        rowHttpAllowedIps.visibility = if (snap.httpBindLocalOnly) View.GONE else View.VISIBLE
        tvHttpAllowedIpsValue.text = allowlistSummary(snap.httpAllowedIps)
    }

    private fun applyRemoteGrantEnabled(masterOn: Boolean) {
        val alpha = if (masterOn) 1f else 0.4f
        listOf(
            swRemoteAllowVehicle, swRemoteAllowCabinAudio, swRemoteAllowDevView,
            swRemoteAllowParkedKill, swRemoteAllowProxy,
        ).forEach {
            it.isEnabled = masterOn
            it.alpha = alpha
        }
        dividerRemoteGrants.alpha = alpha
    }

    private fun allowlistSummary(ips: List<String>): String {
        if (ips.isEmpty()) return getString(R.string.settings_security_http_allowlist_empty)
        if (ips.size <= 3) return ips.joinToString(", ")
        return getString(
            R.string.settings_security_http_allowlist_value_format,
            ips.take(3).joinToString(", "),
            ips.size
        )
    }

    /** Tap the allowlist row → edit the IP / CIDR list in a multi-line dialog. */
    private fun onHttpAllowedIpsTapped() {
        executor().execute {
            val current = try {
                SecurityConfig.getHttpAllowedIps()
            } catch (t: Throwable) {
                emptyList()
            }
            mainHandler.post {
                if (!isAdded || view == null) return@post
                showHttpAllowedIpsDialog(current)
            }
        }
    }

    private fun showHttpAllowedIpsDialog(current: List<String>) {
        val ctx = context ?: return
        val density = ctx.resources.displayMetrics.density
        val pad = (24 * density).toInt()

        val container = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad / 2, pad, 0)
        }
        val til = TextInputLayout(ctx, null,
            com.google.android.material.R.attr.textInputOutlinedStyle).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
            hint = getString(R.string.settings_security_http_allowlist_dialog_hint)
        }
        val et = TextInputEditText(til.context).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            gravity = android.view.Gravity.TOP or android.view.Gravity.START
            maxLines = 6
            minLines = 3
            setText(current.joinToString("\n"))
        }
        til.addView(et)
        container.addView(til)

        MaterialAlertDialogBuilder(ctx)
            .setTitle(R.string.settings_security_http_allowlist_dialog_title)
            .setMessage(R.string.settings_security_http_allowlist_dialog_body)
            .setView(container)
            .setPositiveButton(R.string.dialog_save) { _, _ ->
                val raw = et.text?.toString().orEmpty()
                val entries = raw.split('\n', ',', ';', ' ')
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                saveHttpAllowedIps(entries)
            }
            .setNegativeButton(R.string.action_cancel, null)
            .show()
    }

    private fun saveHttpAllowedIps(entries: List<String>) {
        executor().execute {
            val ok = try {
                SecurityConfig.setHttpAllowedIps(entries)
            } catch (t: Throwable) {
                android.util.Log.w("SettingsSecurity", "allowlist write threw: ${t.message}")
                false
            }
            mainHandler.post {
                if (!isAdded || view == null) return@post
                Toast.makeText(
                    requireContext(),
                    if (ok) R.string.settings_security_http_allowlist_saved
                    else R.string.settings_security_save_failed,
                    Toast.LENGTH_LONG
                ).show()
                renderState()
            }
        }
    }

    /**
     * Best-effort hot rebind of the running HTTP server after the loopback-only
     * flag changed. The config file is the source of truth, so a missing daemon
     * (or a failed request) is only logged — the new value applies on the next
     * daemon start either way. Runs on the caller's background thread.
     */
    private fun notifyHttpBindChanged(localOnly: Boolean) {
        try {
            val conn = DaemonHttpClient.open("/api/security/update", "POST", 2000, 5000)
            try {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                val payload = JSONObject()
                    .put("key", "httpBindLocalOnly")
                    .put("value", localOnly)
                    .toString()
                conn.outputStream.use { it.write(payload.toByteArray(Charsets.UTF_8)) }
                conn.responseCode
            } finally {
                conn.disconnect()
            }
        } catch (t: Throwable) {
            android.util.Log.w("SettingsSecurity", "httpBindLocalOnly notify failed: ${t.message}")
        }
    }

    private fun onToggleRowTapped() {
        // Don't block the UI thread for the cache-or-disk read — and if
        // the read hits during a pending UCM write we'd serialize on the
        // class lock. Resolve off-thread, dispatch the right dialog from
        // the main handler.
        executor().execute {
            val enabled = try { PinManager.isEnabled() } catch (t: Throwable) { false }
            mainHandler.post {
                if (!isAdded) return@post
                if (enabled) confirmDisable() else promptSetPin()
            }
        }
    }

    private fun promptSetPin() {
        val ctx = context ?: return
        val (dialogView, etPin, etConfirm, til1, til2) = buildDoublePinView(ctx)

        MaterialAlertDialogBuilder(ctx)
            .setTitle(R.string.settings_security_dialog_set_title)
            .setMessage(R.string.settings_security_dialog_set_body)
            .setView(dialogView)
            .setPositiveButton(R.string.settings_security_action_set, null)
            .setNegativeButton(R.string.action_cancel, null)
            .create()
            .also { dlg ->
                dlg.setOnShowListener {
                    val positive = dlg.getButton(android.app.AlertDialog.BUTTON_POSITIVE)
                    positive.setOnClickListener {
                        val pin = etPin.text?.toString().orEmpty()
                        val confirm = etConfirm.text?.toString().orEmpty()
                        val err = validatePinPair(pin, confirm)
                        if (err != null) {
                            til1.error = if (err.first) getString(err.second) else null
                            til2.error = if (!err.first) getString(err.second) else null
                            return@setOnClickListener
                        }
                        positive.isEnabled = false
                        executor().execute {
                            val result = PinManager.setPin(pin)
                            mainHandler.post {
                                if (!isAdded) return@post
                                positive.isEnabled = true
                                when (result) {
                                    PinManager.SetResult.OK -> {
                                        Toast.makeText(ctx, R.string.settings_security_toast_set_ok, Toast.LENGTH_SHORT).show()
                                        dlg.dismiss()
                                        renderState()
                                    }
                                    else -> til1.error = getString(R.string.settings_security_error_persist)
                                }
                            }
                        }
                    }
                }
            }
            .show()
    }

    private fun confirmDisable() {
        val ctx = context ?: return
        val (dialogView, etPin, _, til, _) = buildSinglePinView(ctx)

        MaterialAlertDialogBuilder(ctx)
            .setTitle(R.string.settings_security_dialog_disable_title)
            .setMessage(R.string.settings_security_dialog_disable_body)
            .setView(dialogView)
            .setPositiveButton(R.string.settings_security_action_disable, null)
            .setNegativeButton(R.string.action_cancel, null)
            .create()
            .also { dlg ->
                dlg.setOnShowListener {
                    val positive = dlg.getButton(android.app.AlertDialog.BUTTON_POSITIVE)
                    positive.setOnClickListener {
                        val pin = etPin.text?.toString().orEmpty()
                        positive.isEnabled = false
                        executor().execute {
                            val verify = PinManager.verify(pin)
                            val disabled = if (verify == PinManager.VerifyResult.OK) PinManager.disable() else false
                            mainHandler.post {
                                if (!isAdded) return@post
                                positive.isEnabled = true
                                when (verify) {
                                    PinManager.VerifyResult.OK -> {
                                        if (disabled) {
                                            Toast.makeText(ctx, R.string.settings_security_toast_disable_ok, Toast.LENGTH_SHORT).show()
                                            dlg.dismiss()
                                            renderState()
                                        } else {
                                            til.error = getString(R.string.settings_security_error_persist)
                                        }
                                    }
                                    PinManager.VerifyResult.WRONG ->
                                        til.error = getString(R.string.settings_security_error_wrong)
                                    PinManager.VerifyResult.LOCKED_OUT ->
                                        til.error = getString(R.string.settings_security_error_locked_out)
                                    PinManager.VerifyResult.NOT_ENABLED -> dlg.dismiss()
                                }
                            }
                        }
                    }
                }
            }
            .show()
    }

    private fun onChangePinTapped() {
        val ctx = context ?: return
        // Step 1: verify current PIN, then in success → step 2 set new PIN.
        val (dialogView, etPin, _, til, _) = buildSinglePinView(ctx)

        MaterialAlertDialogBuilder(ctx)
            .setTitle(R.string.settings_security_dialog_change_step1_title)
            .setMessage(R.string.settings_security_dialog_change_step1_body)
            .setView(dialogView)
            .setPositiveButton(R.string.settings_security_action_continue, null)
            .setNegativeButton(R.string.action_cancel, null)
            .create()
            .also { dlg ->
                dlg.setOnShowListener {
                    val positive = dlg.getButton(android.app.AlertDialog.BUTTON_POSITIVE)
                    positive.setOnClickListener {
                        val pin = etPin.text?.toString().orEmpty()
                        positive.isEnabled = false
                        executor().execute {
                            val result = PinManager.verify(pin)
                            mainHandler.post {
                                if (!isAdded) return@post
                                positive.isEnabled = true
                                when (result) {
                                    PinManager.VerifyResult.OK -> {
                                        dlg.dismiss()
                                        promptSetPin() // reuse for new PIN
                                    }
                                    PinManager.VerifyResult.WRONG ->
                                        til.error = getString(R.string.settings_security_error_wrong)
                                    PinManager.VerifyResult.LOCKED_OUT ->
                                        til.error = getString(R.string.settings_security_error_locked_out)
                                    PinManager.VerifyResult.NOT_ENABLED -> dlg.dismiss()
                                }
                            }
                        }
                    }
                }
            }
            .show()
    }

    private fun onAutoLockTapped() {
        val ctx = context ?: return
        // Pull current value off-thread; stash a snapshot for the dialog.
        executor().execute {
            val current = try { PinManager.getAutoLockMs() } catch (t: Throwable) {
                PinManager.DEFAULT_AUTOLOCK_MS
            }
            mainHandler.post {
                if (!isAdded) return@post
                showAutoLockDialog(ctx, current)
            }
        }
    }

    private fun showAutoLockDialog(ctx: android.content.Context, current: Long) {
        val labels = AUTO_LOCK_OPTIONS.map { (_, labelRes) -> getString(labelRes) }.toTypedArray()
        val checkedIndex = AUTO_LOCK_OPTIONS.indexOfFirst { it.first == current }
            .let { if (it >= 0) it else 2 } // default to 5 min

        MaterialAlertDialogBuilder(ctx)
            .setTitle(R.string.settings_security_autolock_title)
            .setSingleChoiceItems(labels, checkedIndex) { dialog, which ->
                val (ms, _) = AUTO_LOCK_OPTIONS[which]
                // setAutoLockMs writes the unified config — keep it off the looper
                // to avoid the same ANR pattern as setPin/verify. UI updates
                // optimistically; if the write fails the next renderState will
                // pick up the prior value on resume.
                executor().execute { PinManager.setAutoLockMs(ms) }
                tvAutoLockValue.text = autoLockLabel(ms)
                dialog.dismiss()
            }
            .setNegativeButton(R.string.action_cancel, null)
            .show()
    }

    private fun autoLockLabel(ms: Long): String {
        val match = AUTO_LOCK_OPTIONS.firstOrNull { it.first == ms }
        return getString(match?.second ?: R.string.settings_security_autolock_5min)
    }

    private fun validatePinPair(pin: String, confirm: String): Pair<Boolean, Int>? {
        if (pin.length < PinManager.MIN_PIN_LEN || pin.length > PinManager.MAX_PIN_LEN) {
            return true to R.string.settings_security_error_length
        }
        if (!pin.all(Char::isDigit)) {
            return true to R.string.settings_security_error_numeric
        }
        if (pin != confirm) {
            return false to R.string.settings_security_error_mismatch
        }
        return null
    }

    private data class PinDialogViews(
        val view: View,
        val etPin: TextInputEditText,
        val etConfirm: TextInputEditText,
        val tilPin: TextInputLayout,
        val tilConfirm: TextInputLayout
    )

    private fun buildSinglePinView(ctx: android.content.Context): PinDialogViews =
        buildPinView(ctx, includeConfirm = false)

    private fun buildDoublePinView(ctx: android.content.Context): PinDialogViews =
        buildPinView(ctx, includeConfirm = true)

    private fun buildPinView(ctx: android.content.Context, includeConfirm: Boolean): PinDialogViews {
        val padding = (24 * ctx.resources.displayMetrics.density).toInt()
        val container = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(padding, padding / 2, padding, 0)
        }

        val tilPin = makeTil(ctx, R.string.settings_security_pin_hint)
        val etPin = makeEt(ctx, tilPin)
        tilPin.addView(etPin)

        val tilConfirm = makeTil(ctx, R.string.settings_security_pin_confirm_hint)
        val etConfirm = makeEt(ctx, tilConfirm)
        tilConfirm.addView(etConfirm)

        // Clear errors on edit (keeps the dialog from looking stuck-red).
        etPin.doAfterTextChanged { tilPin.error = null }
        etConfirm.doAfterTextChanged { tilConfirm.error = null }

        container.addView(tilPin)
        if (includeConfirm) {
            (tilConfirm.layoutParams as? LinearLayout.LayoutParams)?.topMargin =
                (12 * ctx.resources.displayMetrics.density).toInt()
            container.addView(tilConfirm)
        }

        return PinDialogViews(container, etPin, etConfirm, tilPin, tilConfirm)
    }

    private fun makeTil(ctx: android.content.Context, hintRes: Int): TextInputLayout {
        val til = TextInputLayout(ctx, null,
            com.google.android.material.R.attr.textInputOutlinedStyle).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
            hint = getString(hintRes)
            setEndIconMode(TextInputLayout.END_ICON_PASSWORD_TOGGLE)
        }
        return til
    }

    private fun makeEt(ctx: android.content.Context, til: TextInputLayout): TextInputEditText {
        return TextInputEditText(til.context).apply {
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
            maxLines = 1
            filters = arrayOf(android.text.InputFilter.LengthFilter(PinManager.MAX_PIN_LEN))
        }
    }

    private companion object {
        // (autoLockMs, labelRes). Order = display order.
        private val AUTO_LOCK_OPTIONS = listOf(
            0L to R.string.settings_security_autolock_immediate,
            (60_000L) to R.string.settings_security_autolock_1min,
            (5L * 60_000L) to R.string.settings_security_autolock_5min,
            (15L * 60_000L) to R.string.settings_security_autolock_15min,
            (-1L) to R.string.settings_security_autolock_never,
        )
    }
}
