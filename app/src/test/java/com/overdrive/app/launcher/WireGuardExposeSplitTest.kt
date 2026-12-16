package com.overdrive.app.launcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The WireGuard tunnel exposes two independent loopback services: the dashboard (8080) and
 * ADB (5555). Each is its own launch argument so the ADB exposure (an L1 remote-control key)
 * can never ride along with the dashboard opt-in.
 */
class WireGuardExposeSplitTest {

    private val dashboardArg = " -expose 8080=127.0.0.1:8080"
    private val adbArg = " -expose 5555=127.0.0.1:5555"

    @Test
    fun neitherExposeFlagAddsNoExposeArguments() {
        val command = WireGuardLauncher.buildLaunchCommand(false, false, false)
        assertFalse(command.contains("-expose"))
        assertFalse(command.contains("8080"))
        assertFalse(command.contains("5555"))
        assertFalse(command.contains("-upstream"))
    }

    @Test
    fun dashboardOnlyExposesTheDashboardPort() {
        val command = WireGuardLauncher.buildLaunchCommand(false, true, false)
        assertTrue(command.contains(dashboardArg))
        assertFalse(command.contains("5555"))
        assertFalse(command.contains("-expose 5555"))
        assertFalse(command.contains("-upstream"))
    }

    @Test
    fun adbOnlyExposesTheAdbPort() {
        val command = WireGuardLauncher.buildLaunchCommand(false, false, true)
        assertTrue(command.contains(adbArg))
        assertFalse(command.contains("8080"))
        assertFalse(command.contains("-expose 8080"))
        assertFalse(command.contains("-upstream"))
    }

    @Test
    fun allOptionsKeepTheirOrderInsideTheRestartLoop() {
        val command = WireGuardLauncher.buildLaunchCommand(true, true, true)
        assertTrue(command.contains("-upstream 127.0.0.1:8119"))
        assertTrue(command.contains(dashboardArg))
        assertTrue(command.contains(adbArg))

        val upstream = command.indexOf("-upstream 127.0.0.1:8119")
        val dashboard = command.indexOf(dashboardArg)
        val adb = command.indexOf(adbArg)
        val reloadTest = command.indexOf("[ \$? -eq 3 ] || break; done'")
        assertTrue("upstream must come first", upstream in 0 until dashboard)
        assertTrue("the dashboard expose follows the upstream flag", dashboard < adb)
        assertTrue("both exposes must be inside the wgproxy command line", adb < reloadTest)
        assertEquals(2, count(command, "-expose"))
    }

    @Test
    fun twoArgumentOverloadDefaultsToNoAdbExposure() {
        val dashboardOnly = WireGuardLauncher.buildLaunchCommand(false, true)
        assertTrue(dashboardOnly.contains(dashboardArg))
        assertFalse("the 2-arg compatibility signature must never expose ADB",
            dashboardOnly.contains("5555"))
        assertFalse(dashboardOnly.contains("-upstream"))

        val upstreamOnly = WireGuardLauncher.buildLaunchCommand(true, false)
        assertTrue(upstreamOnly.contains("-upstream 127.0.0.1:8119"))
        assertFalse(upstreamOnly.contains("-expose"))
    }

    @Test
    fun singleArgumentOverloadExposesNothing() {
        val command = WireGuardLauncher.buildLaunchCommand(false)
        assertFalse(command.contains("-expose"))
        assertFalse(command.contains("8080"))
        assertFalse(command.contains("5555"))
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
}
