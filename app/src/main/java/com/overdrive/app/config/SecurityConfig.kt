package com.overdrive.app.config

import org.json.JSONArray
import org.json.JSONObject

/**
 * Typed accessor for the `security` section of [UnifiedConfigManager].
 *
 * Mirrors [com.overdrive.app.roadsense.config.RoadSenseConfig]: a feature-owned
 * wrapper over UCM's PUBLIC generic API (`loadConfig()`/`forceReload()` to read,
 * `updateSection()` to merge-write) so it never touches UCM source, and the section
 * is file-backed so both the app UID (web settings writes) and the daemon UID
 * (handlers read) see the same values. Daemon reads that need the very latest
 * app-written value pass `forceReload=true` (cross-UID staleness).
 *
 * EVERY field defaults fail-closed: a missing / partial section never opens a
 * control surface. Specifically:
 *  - HTTP control plane binds loopback-only (`httpBindLocalOnly = true`) with an
 *    empty IP allowlist;
 *  - ADB auto-recovery is OFF;
 *  - every parked force-kill switch is OFF;
 *  - in-app self-update is HARD-DISABLED ([SELF_UPDATE_DISABLED]) for this
 *    custom build — no runtime flag can re-enable it;
 *  - the three-tier remote-control grants are all OFF (L1 master + L2 per-feature
 *    switches). VPS may only remotely operate a feature when the L1 master is true
 *    AND that feature's L2 switch is true.
 */
object SecurityConfig {

    private const val SECTION = "security"

    /**
     * In-app self-update is hard-disabled in this custom build. There is no
     * config key and no runtime toggle — the constant exists so callers can
     * report the disabled state without duplicating the literal.
     */
    const val SELF_UPDATE_DISABLED = true

    // Keys (also the JSON field names the web settings page reads/writes).
    private const val K_HTTP_BIND_LOCAL_ONLY = "httpBindLocalOnly"
    private const val K_HTTP_ALLOWED_IPS = "httpAllowedIps"
    private const val K_ADB_RECOVERY_ENABLED = "adbRecoveryEnabled"
    private const val K_PARKED_KILL_AUTOVOICE = "parkedKillAutovoice"
    private const val K_PARKED_KILL_MINIKARAOKE = "parkedKillMinikaraoke"
    private const val K_PARKED_STATUSBAR_SLIM = "parkedStatusbarSlim"
    private const val K_PARKED_KILL_AMAP_AUTO = "parkedKillAmapAuto"
    private const val K_PARKED_KILL_KUWO_CAR = "parkedKillKuwoCar"
    private const val K_PARKED_KILL_TELENAV = "parkedKillTelenav"
    private const val K_REMOTE_CONTROL_MASTER_ENABLED = "remoteControlMasterEnabled"
    private const val K_REMOTE_ALLOW_VEHICLE_CONTROL = "remoteAllowVehicleControl"
    private const val K_REMOTE_ALLOW_CABIN_AUDIO = "remoteAllowCabinAudio"
    private const val K_REMOTE_ALLOW_REMOTE_DEV_VIEW = "remoteAllowRemoteDevView"
    private const val K_REMOTE_ALLOW_PARKED_KILL_CONFIG = "remoteAllowParkedKillConfig"
    private const val K_REMOTE_ALLOW_PROXY_CONTROL = "remoteAllowProxyControl"

    /** Immutable snapshot of the whole section — read once per use. */
    data class Snapshot(
        /** Bind the HTTP control plane to loopback only (default true). */
        val httpBindLocalOnly: Boolean,
        /** Non-loopback IPv4 addresses allowed to reach the HTTP control plane. */
        val httpAllowedIps: List<String>,
        /** ADB auto-recovery (default false). */
        val adbRecoveryEnabled: Boolean,
        /** Parked force-kill switches — all independent, all default false. */
        val parkedKillAutovoice: Boolean,
        val parkedKillMinikaraoke: Boolean,
        val parkedStatusbarSlim: Boolean,
        val parkedKillAmapAuto: Boolean,
        val parkedKillKuwoCar: Boolean,
        val parkedKillTelenav: Boolean,
        /** L1: master switch for remote write-control (remote can only turn OFF). */
        val remoteControlMasterEnabled: Boolean,
        /** L2: per-feature remote grants — effective only with the L1 master ON. */
        val remoteAllowVehicleControl: Boolean,
        val remoteAllowCabinAudio: Boolean,
        val remoteAllowRemoteDevView: Boolean,
        val remoteAllowParkedKillConfig: Boolean,
        val remoteAllowProxyControl: Boolean,
    )

    /**
     * Read the current section. [forceReload]=true forces a cross-UID disk re-read
     * (daemon reading app-written values) — use sparingly.
     */
    @JvmStatic
    fun snapshot(forceReload: Boolean = false): Snapshot {
        val root = if (forceReload) UnifiedConfigManager.forceReload()
        else UnifiedConfigManager.loadConfig()
        val s = root.optJSONObject(SECTION) ?: JSONObject()
        return Snapshot(
            httpBindLocalOnly = s.optBoolean(K_HTTP_BIND_LOCAL_ONLY, true),
            httpAllowedIps = readStringList(s, K_HTTP_ALLOWED_IPS),
            adbRecoveryEnabled = s.optBoolean(K_ADB_RECOVERY_ENABLED, false),
            parkedKillAutovoice = s.optBoolean(K_PARKED_KILL_AUTOVOICE, false),
            parkedKillMinikaraoke = s.optBoolean(K_PARKED_KILL_MINIKARAOKE, false),
            parkedStatusbarSlim = s.optBoolean(K_PARKED_STATUSBAR_SLIM, false),
            parkedKillAmapAuto = s.optBoolean(K_PARKED_KILL_AMAP_AUTO, false),
            parkedKillKuwoCar = s.optBoolean(K_PARKED_KILL_KUWO_CAR, false),
            parkedKillTelenav = s.optBoolean(K_PARKED_KILL_TELENAV, false),
            remoteControlMasterEnabled = s.optBoolean(K_REMOTE_CONTROL_MASTER_ENABLED, false),
            remoteAllowVehicleControl = s.optBoolean(K_REMOTE_ALLOW_VEHICLE_CONTROL, false),
            remoteAllowCabinAudio = s.optBoolean(K_REMOTE_ALLOW_CABIN_AUDIO, false),
            remoteAllowRemoteDevView = s.optBoolean(K_REMOTE_ALLOW_REMOTE_DEV_VIEW, false),
            remoteAllowParkedKillConfig = s.optBoolean(K_REMOTE_ALLOW_PARKED_KILL_CONFIG, false),
            remoteAllowProxyControl = s.optBoolean(K_REMOTE_ALLOW_PROXY_CONTROL, false),
        )
    }

    /** JSON view of the section for API display (includes the hard-disabled flag). */
    @JvmStatic
    fun toJson(forceReload: Boolean = false): JSONObject {
        val snap = snapshot(forceReload)
        val ips = JSONArray()
        snap.httpAllowedIps.forEach { ips.put(it) }
        return JSONObject()
            .put(K_HTTP_BIND_LOCAL_ONLY, snap.httpBindLocalOnly)
            .put(K_HTTP_ALLOWED_IPS, ips)
            .put(K_ADB_RECOVERY_ENABLED, snap.adbRecoveryEnabled)
            .put(K_PARKED_KILL_AUTOVOICE, snap.parkedKillAutovoice)
            .put(K_PARKED_KILL_MINIKARAOKE, snap.parkedKillMinikaraoke)
            .put(K_PARKED_STATUSBAR_SLIM, snap.parkedStatusbarSlim)
            .put(K_PARKED_KILL_AMAP_AUTO, snap.parkedKillAmapAuto)
            .put(K_PARKED_KILL_KUWO_CAR, snap.parkedKillKuwoCar)
            .put(K_PARKED_KILL_TELENAV, snap.parkedKillTelenav)
            .put("selfUpdateDisabled", SELF_UPDATE_DISABLED)
            .put(K_REMOTE_CONTROL_MASTER_ENABLED, snap.remoteControlMasterEnabled)
            .put(K_REMOTE_ALLOW_VEHICLE_CONTROL, snap.remoteAllowVehicleControl)
            .put(K_REMOTE_ALLOW_CABIN_AUDIO, snap.remoteAllowCabinAudio)
            .put(K_REMOTE_ALLOW_REMOTE_DEV_VIEW, snap.remoteAllowRemoteDevView)
            .put(K_REMOTE_ALLOW_PARKED_KILL_CONFIG, snap.remoteAllowParkedKillConfig)
            .put(K_REMOTE_ALLOW_PROXY_CONTROL, snap.remoteAllowProxyControl)
    }

    // ==================== HTTP control-plane IP allowlist ====================

    /**
     * Whether [remoteIp] may reach the HTTP control plane.
     *
     * Normalization: trim → strip IPv6 brackets → strip zoneId (`%wlan0`) →
     * strip IPv4-mapped IPv6 prefix (`::ffff:`, case-insensitive).
     *
     * Loopback is always allowed (`127.0.0.1`, `::1`, `0:0:0:0:0:0:0:1`, any
     * `127.*`). Otherwise the normalized address is matched against
     * `httpAllowedIps`: exact (`192.168.1.50`), prefix wildcard
     * (`192.168.1.*` / `192.168.1.`) or IPv4 CIDR (`192.168.1.0/24`). Malformed
     * entries are ignored and never throw.
     */
    @JvmStatic
    fun isAllowedHttpIp(remoteIp: String?): Boolean {
        val ip = normalizeIp(remoteIp)
        if (ip.isEmpty()) return false
        if (isLoopback(ip)) return true
        val allowed = snapshot().httpAllowedIps
        for (entry in allowed) {
            try {
                if (matchesEntry(ip, entry)) return true
            } catch (_: Throwable) {
                // Malformed allowlist entry — ignore, never crash the request path.
            }
        }
        return false
    }

    private fun normalizeIp(raw: String?): String {
        var s = raw?.trim() ?: return ""
        if (s.isEmpty()) return ""
        // IPv6 brackets: [::1] / [::ffff:192.168.1.5]
        if (s.startsWith("[")) {
            val close = s.indexOf(']')
            if (close > 1) s = s.substring(1, close)
        }
        // zoneId: fe80::1%wlan0
        val zone = s.indexOf('%')
        if (zone >= 0) s = s.substring(0, zone)
        // IPv4-mapped IPv6 prefixes (short and expanded forms), case-insensitive.
        if (s.startsWith("::ffff:", ignoreCase = true)) {
            s = s.substring("::ffff:".length)
        } else {
            val expanded = "0:0:0:0:0:ffff:"
            if (s.startsWith(expanded, ignoreCase = true)) {
                s = s.substring(expanded.length)
            }
        }
        return s.trim()
    }

    private fun isLoopback(ip: String): Boolean {
        if (ip.equals("127.0.0.1", ignoreCase = true)) return true
        if (ip.equals("::1", ignoreCase = true)) return true
        if (ip.equals("0:0:0:0:0:0:0:1", ignoreCase = true)) return true
        if (ip.startsWith("127.")) return true
        return false
    }

    private fun matchesEntry(ip: String, rawEntry: String): Boolean {
        val entry = rawEntry.trim()
        if (entry.isEmpty()) return false
        val slash = entry.indexOf('/')
        if (slash > 0) {
            val base = entry.substring(0, slash).trim()
            val bits = entry.substring(slash + 1).trim().toIntOrNull() ?: return false
            return matchesIpv4Cidr(ip, base, bits)
        }
        if (entry.endsWith(".*")) {
            val prefix = entry.substring(0, entry.length - 1) // keep the trailing '.'
            return ip.startsWith(prefix)
        }
        if (entry.endsWith(".")) {
            return ip.startsWith(entry)
        }
        return ip.equals(entry, ignoreCase = true)
    }

    private fun parseIpv4ToLong(s: String): Long? {
        val parts = s.split(".")
        if (parts.size != 4) return null
        var result = 0L
        for (p in parts) {
            if (p.isEmpty() || p.length > 3) return null
            val v = p.toIntOrNull() ?: return null
            if (v < 0 || v > 255) return null
            result = (result shl 8) or v.toLong()
        }
        return result
    }

    private fun matchesIpv4Cidr(ip: String, base: String, bits: Int): Boolean {
        if (bits < 0 || bits > 32) return false
        val ipLong = parseIpv4ToLong(ip) ?: return false
        val baseLong = parseIpv4ToLong(base) ?: return false
        val mask = if (bits == 0) 0L else (0xFFFFFFFFL shl (32 - bits)) and 0xFFFFFFFFL
        return (ipLong and mask) == (baseLong and mask)
    }

    private fun readStringList(s: JSONObject, key: String): List<String> {
        val arr = s.optJSONArray(key) ?: return emptyList()
        val out = ArrayList<String>(arr.length())
        for (i in 0 until arr.length()) {
            val v = arr.optString(i, "").trim()
            if (v.isNotEmpty()) out.add(v)
        }
        return out
    }

    private fun put(key: String, value: Any): Boolean =
        UnifiedConfigManager.updateSection(SECTION, JSONObject().put(key, value))

    // ==================== Convenience getters / setters ====================

    @JvmStatic
    fun isHttpBindLocalOnly(): Boolean = snapshot().httpBindLocalOnly

    @JvmStatic
    fun setHttpBindLocalOnly(enabled: Boolean): Boolean = put(K_HTTP_BIND_LOCAL_ONLY, enabled)

    @JvmStatic
    fun getHttpAllowedIps(): List<String> = snapshot().httpAllowedIps

    @JvmStatic
    fun setHttpAllowedIps(ips: List<String>?): Boolean {
        val arr = JSONArray()
        ips?.forEach {
            val v = it.trim()
            if (v.isNotEmpty()) arr.put(v)
        }
        return UnifiedConfigManager.updateSection(
            SECTION, JSONObject().put(K_HTTP_ALLOWED_IPS, arr)
        )
    }

    @JvmStatic
    fun isAdbRecoveryEnabled(): Boolean = snapshot().adbRecoveryEnabled

    @JvmStatic
    fun setAdbRecoveryEnabled(enabled: Boolean): Boolean = put(K_ADB_RECOVERY_ENABLED, enabled)

    @JvmStatic
    fun isParkedKillAutovoice(): Boolean = snapshot().parkedKillAutovoice

    @JvmStatic
    fun setParkedKillAutovoice(enabled: Boolean): Boolean = put(K_PARKED_KILL_AUTOVOICE, enabled)

    @JvmStatic
    fun isParkedKillMinikaraoke(): Boolean = snapshot().parkedKillMinikaraoke

    @JvmStatic
    fun setParkedKillMinikaraoke(enabled: Boolean): Boolean = put(K_PARKED_KILL_MINIKARAOKE, enabled)

    @JvmStatic
    fun isParkedStatusbarSlim(): Boolean = snapshot().parkedStatusbarSlim

    @JvmStatic
    fun setParkedStatusbarSlim(enabled: Boolean): Boolean = put(K_PARKED_STATUSBAR_SLIM, enabled)

    @JvmStatic
    fun isParkedKillAmapAuto(): Boolean = snapshot().parkedKillAmapAuto

    @JvmStatic
    fun setParkedKillAmapAuto(enabled: Boolean): Boolean = put(K_PARKED_KILL_AMAP_AUTO, enabled)

    @JvmStatic
    fun isParkedKillKuwoCar(): Boolean = snapshot().parkedKillKuwoCar

    @JvmStatic
    fun setParkedKillKuwoCar(enabled: Boolean): Boolean = put(K_PARKED_KILL_KUWO_CAR, enabled)

    @JvmStatic
    fun isParkedKillTelenav(): Boolean = snapshot().parkedKillTelenav

    @JvmStatic
    fun setParkedKillTelenav(enabled: Boolean): Boolean = put(K_PARKED_KILL_TELENAV, enabled)

    /** Always true in this custom build — in-app self-update cannot be enabled. */
    @JvmStatic
    fun isSelfUpdateDisabled(): Boolean = SELF_UPDATE_DISABLED

    @JvmStatic
    fun isRemoteControlMasterEnabled(): Boolean = snapshot().remoteControlMasterEnabled

    @JvmStatic
    fun setRemoteControlMasterEnabled(enabled: Boolean): Boolean =
        put(K_REMOTE_CONTROL_MASTER_ENABLED, enabled)

    @JvmStatic
    fun isRemoteAllowVehicleControl(): Boolean = snapshot().remoteAllowVehicleControl

    @JvmStatic
    fun setRemoteAllowVehicleControl(enabled: Boolean): Boolean =
        put(K_REMOTE_ALLOW_VEHICLE_CONTROL, enabled)

    @JvmStatic
    fun isRemoteAllowCabinAudio(): Boolean = snapshot().remoteAllowCabinAudio

    @JvmStatic
    fun setRemoteAllowCabinAudio(enabled: Boolean): Boolean =
        put(K_REMOTE_ALLOW_CABIN_AUDIO, enabled)

    @JvmStatic
    fun isRemoteAllowRemoteDevView(): Boolean = snapshot().remoteAllowRemoteDevView

    @JvmStatic
    fun setRemoteAllowRemoteDevView(enabled: Boolean): Boolean =
        put(K_REMOTE_ALLOW_REMOTE_DEV_VIEW, enabled)

    @JvmStatic
    fun isRemoteAllowParkedKillConfig(): Boolean = snapshot().remoteAllowParkedKillConfig

    @JvmStatic
    fun setRemoteAllowParkedKillConfig(enabled: Boolean): Boolean =
        put(K_REMOTE_ALLOW_PARKED_KILL_CONFIG, enabled)

    @JvmStatic
    fun isRemoteAllowProxyControl(): Boolean = snapshot().remoteAllowProxyControl

    @JvmStatic
    fun setRemoteAllowProxyControl(enabled: Boolean): Boolean =
        put(K_REMOTE_ALLOW_PROXY_CONTROL, enabled)
}
