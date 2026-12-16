package com.overdrive.app.analytics

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths

/**
 * The daily analytics ping is opt-in: on a fresh install there is no `analytics` section in
 * UnifiedConfigManager, and nothing may be sent to any third-party endpoint.
 *
 * `AnalyticsPinger.isEnabled()` is exercised for real (it fails closed to `false`), and the
 * source contract pins that `maybePing` returns before building any request while the section
 * is absent and that the community backend no longer resolves to a workers.dev default.
 */
class AnalyticsPingerDefaultOffTest {

    @Test
    fun analyticsIsDisabledWhenTheSectionIsAbsent() {
        // No `analytics` section in UnifiedConfigManager on a fresh install: the kill-switch
        // must read as off (fail-closed), never as on.
        assertFalse(AnalyticsPinger.isEnabled())
        assertFalse(AnalyticsPinger.isEnabled())
    }

    @Test
    fun maybePingReturnsBeforeTouchingTheNetworkWhenTheSectionIsNull() {
        val src = read("app/src/main/java/com/overdrive/app/analytics/AnalyticsPinger.kt")

        val killSwitch = src.indexOf("if (section?.optBoolean(KEY_ENABLED, false) != true) return")
        assertTrue("maybePing must bail out unless the section exists and is enabled",
            killSwitch > 0)

        val urlFallback = src.indexOf("?: DEFAULT_WORKER_URL")
        val request = src.indexOf("Request.Builder()")
        assertTrue("the worker URL fallback must sit after the kill switch", urlFallback > killSwitch)
        assertTrue("no HTTP request may be built before the kill switch", request > killSwitch)
        assertTrue("the default URL is only used once the section is enabled", urlFallback < request)

        // The section read itself is guarded so a broken config read can never throw out.
        assertTrue(src.contains("val section = try {"))
        assertTrue(src.contains("} catch (_: Throwable) { null }"))
        // isEnabled mirrors the same fail-closed check.
        assertTrue(src.contains("section?.optBoolean(KEY_ENABLED, false) == true"))
        // A self-hosted endpoint overrides the built-in one.
        assertTrue(src.contains("section?.optString(KEY_WORKER_URL, \"\")"))
    }

    @Test
    fun communityConfigWorkerUrlDefaultsToNull() {
        val src = read(
            "app/src/main/java/com/overdrive/app/community/config/CommunityConfig.kt")

        // A missing or blank `workerUrl` resolves to null (fail-closed, zero cloud calls).
        assertTrue(src.contains("workerUrl = s.optString(K_WORKER_URL, \"\").trim().ifEmpty { null }"))

        // The upstream workers.dev constant is retained for documentation only: it must never
        // be referenced anywhere else in the file (no fallback in snapshot()/baseUrl()).
        assertEquals("DEFAULT_WORKER_URL must be declared but never used as a fallback",
            1, count(src, "DEFAULT_WORKER_URL"))
        assertTrue(src.contains(
            "const val DEFAULT_WORKER_URL = \"https://community-edge.yash321sri.workers.dev\""))

        val snapshotStart = src.indexOf("fun snapshot(forceReload: Boolean = false): Snapshot {")
        val snapshotEnd = src.indexOf("fun publisherId()", snapshotStart)
        assertTrue(snapshotStart >= 0 && snapshotEnd > snapshotStart)
        val snapshot = src.substring(snapshotStart, snapshotEnd)
        assertFalse("snapshot() must not fall back to the upstream worker",
            snapshot.contains("DEFAULT_WORKER_URL"))
        // The only resolution path is the user-configured value, and it fails closed to null.
        assertTrue(snapshot.contains("workerUrl = s.optString(K_WORKER_URL, \"\").trim().ifEmpty { null }"))
        assertFalse("no built-in worker URL may be substituted",
            snapshot.contains("?: DEFAULT"))
    }

    private fun count(haystack: String, needle: String): Int {
        var count = 0
        var index = haystack.indexOf(needle)
        while (index >= 0) {
            count++
            index = haystack.indexOf(needle, index + needle.length)
        }
        return count
    }

    private fun read(relativePath: String): String {
        var current: Path? = Paths.get(System.getProperty("user.dir")).toAbsolutePath().normalize()
        while (current != null) {
            val candidate = current.resolve(relativePath)
            if (Files.isRegularFile(candidate)) {
                return String(Files.readAllBytes(candidate), StandardCharsets.UTF_8)
            }
            val fromModule = current.resolve(relativePath.replaceFirst(Regex("^app/"), ""))
            if (Files.isRegularFile(fromModule)) {
                return String(Files.readAllBytes(fromModule), StandardCharsets.UTF_8)
            }
            current = current.parent
        }
        throw AssertionError("Could not locate repository file: $relativePath")
    }
}
