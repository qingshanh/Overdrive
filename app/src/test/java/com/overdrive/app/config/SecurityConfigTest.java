package com.overdrive.app.config;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import org.junit.Test;

/**
 * Fail-closed coverage for the {@code security} section defaults and the HTTP control-plane
 * IP allowlist matching rules.
 *
 * <p>{@link SecurityConfig#isAllowedHttpIp(String)} is a single-argument accessor: the
 * allowlist comes from {@code UnifiedConfigManager}, which is Android-backed
 * ({@code android.os.Process} / {@code android.util.Log}) and therefore unavailable in a
 * plain JVM unit test. The public method is exercised directly for the loopback and
 * blank-address fast paths (they short-circuit before the config read); the allowlist
 * matching itself (exact, {@code 192.168.1.*}, {@code 172.16.}, IPv4 CIDR, malformed
 * entries) is exercised through the same private pure helpers the public method delegates
 * to: {@code normalizeIp}, {@code isLoopback}, {@code matchesEntry} and
 * {@code parseIpv4ToLong}.
 */
public class SecurityConfigTest {

    // ==================== hard-disabled self-update ====================

    @Test
    public void selfUpdateIsHardDisabledInThisBuild() {
        assertTrue(SecurityConfig.SELF_UPDATE_DISABLED);
        assertTrue(SecurityConfig.isSelfUpdateDisabled());
    }

    // ==================== public allowlist entry point (JVM-safe paths) ====================

    @Test
    public void loopbackAddressesAreAlwaysAllowed() {
        String[] allowed = {
                "127.0.0.1",
                "127.0.0.2",
                "127.255.255.254",
                " 127.0.0.1 ",
                "::1",
                "0:0:0:0:0:0:0:1",
                "[::1]",
                "::ffff:127.0.0.1",
                "::FFFF:127.0.0.1",
                "0:0:0:0:0:ffff:127.0.0.1",
                "[::ffff:127.0.0.1]",
        };
        for (String ip : allowed) {
            assertTrue("loopback must always be allowed: " + ip, SecurityConfig.isAllowedHttpIp(ip));
        }
    }

    @Test
    public void blankOrMissingRemoteAddressFailsClosed() {
        assertFalse(SecurityConfig.isAllowedHttpIp(null));
        assertFalse(SecurityConfig.isAllowedHttpIp(""));
        assertFalse(SecurityConfig.isAllowedHttpIp("   "));
    }

    // ==================== normalization ====================

    @Test
    public void normalizesBracketsZoneIdAndIpv4MappedIpv6() throws Exception {
        assertEquals("192.168.1.50", normalizeIp("::ffff:192.168.1.50"));
        assertEquals("192.168.1.50", normalizeIp("::FFFF:192.168.1.50"));
        assertEquals("192.168.1.50", normalizeIp("0:0:0:0:0:ffff:192.168.1.50"));
        assertEquals("192.168.1.5", normalizeIp("[::ffff:192.168.1.5]"));
        assertEquals("fe80::1", normalizeIp("fe80::1%wlan0"));
        assertEquals("fe80::1", normalizeIp("[fe80::1%wlan0]"));
        assertEquals("192.168.1.50", normalizeIp("  192.168.1.50  "));
        assertEquals("", normalizeIp(null));
        assertEquals("", normalizeIp(""));
        assertEquals("", normalizeIp("   "));
    }

    @Test
    public void loopbackDetectionFollowsTheDocumentedRules() throws Exception {
        assertTrue(isLoopback("127.0.0.1"));
        assertTrue(isLoopback("127.0.0.2"));
        assertTrue(isLoopback("127.10.20.30"));
        assertTrue(isLoopback("::1"));
        assertTrue(isLoopback("0:0:0:0:0:0:0:1"));
        assertFalse(isLoopback("192.168.1.50"));
        assertFalse(isLoopback("10.0.0.1"));
        // The mapped prefix is stripped by normalizeIp() before the loopback test runs.
        assertFalse(isLoopback("::ffff:127.0.0.1"));
    }

    // ==================== allowlist entry matching ====================

    @Test
    public void exactWildcardPrefixAndCidrEntriesMatch() throws Exception {
        // exact
        assertTrue(matchesEntry("192.168.1.50", "192.168.1.50"));
        assertTrue(matchesEntry("192.168.1.50", " 192.168.1.50 "));
        assertFalse(matchesEntry("192.168.1.50", "192.168.1.51"));

        // IPv4 CIDR
        assertTrue(matchesEntry("192.168.1.50", "192.168.1.0/24"));
        assertTrue(matchesEntry("10.1.2.3", "10.0.0.0/8"));
        assertFalse(matchesEntry("192.168.2.50", "192.168.1.0/24"));
        assertTrue(matchesEntry("192.168.1.50", "192.168.1.50/32"));
        assertFalse(matchesEntry("192.168.1.51", "192.168.1.50/32"));
        assertTrue(matchesEntry("1.2.3.4", "0.0.0.0/0"));

        // prefix wildcard "192.168.1.*"
        assertTrue(matchesEntry("192.168.1.50", "192.168.1.*"));
        assertTrue(matchesEntry("10.0.0.7", "10.0.0.*"));
        assertFalse(matchesEntry("10.0.1.7", "10.0.0.*"));
        assertFalse(matchesEntry("192.168.2.50", "192.168.1.*"));

        // bare prefix "172.16."
        assertTrue(matchesEntry("172.16.5.5", "172.16."));
        assertFalse(matchesEntry("172.17.5.5", "172.16."));

        // IPv6 exact match is case-insensitive
        assertTrue(matchesEntry("fe80::1", "FE80::1"));
        assertFalse(matchesEntry("fe80::2", "FE80::1"));
    }

    @Test
    public void malformedEntriesNeverMatchAndNeverThrow() throws Exception {
        assertFalse(matchesEntry("192.168.1.50", ""));
        assertFalse(matchesEntry("192.168.1.50", "   "));
        assertFalse(matchesEntry("192.168.1.50", "192.168.1.0/33"));
        assertFalse(matchesEntry("192.168.1.50", "192.168.1.0/-1"));
        assertFalse(matchesEntry("192.168.1.50", "192.168.1.0/abc"));
        assertFalse(matchesEntry("192.168.1.50", "192.168.1.0/"));
        assertFalse(matchesEntry("192.168.1.50", "999.1.1.1"));
        assertFalse(matchesEntry("192.168.1.50", "192.168.1"));
        assertFalse(matchesEntry("192.168.1.50", "192.168.1.50.9"));
        assertFalse(matchesEntry("not-an-ip", "192.168.1.0/24"));
        assertFalse(matchesEntry("not-an-ip", "192.168.1.*"));
        assertFalse(matchesEntry("", "192.168.1.50"));
    }

    @Test
    public void ipv4ParsingRejectsMalformedAndOutOfRangeOctets() throws Exception {
        assertEquals(Long.valueOf(0x01020304L), parseIpv4ToLong("1.2.3.4"));
        assertEquals(Long.valueOf(0xC0A80132L), parseIpv4ToLong("192.168.1.50"));
        assertNull(parseIpv4ToLong("1.2.3"));
        assertNull(parseIpv4ToLong("1.2.3.4.5"));
        assertNull(parseIpv4ToLong("1.2.3.256"));
        assertNull(parseIpv4ToLong("1.2.3."));
        assertNull(parseIpv4ToLong("1.2.3.a"));
        assertNull(parseIpv4ToLong("1.2.3.1234"));
        assertNull(parseIpv4ToLong(""));
    }

    // ==================== source contract for the fail-closed defaults ====================

    @Test
    public void everySecuritySwitchDefaultsFailClosedInSource() throws Exception {
        String src = read("app/src/main/java/com/overdrive/app/config/SecurityConfig.kt");

        assertTrue(src.contains("const val SELF_UPDATE_DISABLED = true"));
        assertTrue("HTTP control plane must default to loopback-only",
                src.contains("httpBindLocalOnly = s.optBoolean(K_HTTP_BIND_LOCAL_ONLY, true)"));

        String[] falseByDefault = {
                "K_ADB_RECOVERY_ENABLED",
                "K_PARKED_KILL_AUTOVOICE",
                "K_PARKED_KILL_MINIKARAOKE",
                "K_PARKED_STATUSBAR_SLIM",
                "K_PARKED_KILL_AMAP_AUTO",
                "K_PARKED_KILL_KUWO_CAR",
                "K_PARKED_KILL_TELENAV",
                "K_REMOTE_CONTROL_MASTER_ENABLED",
                "K_REMOTE_ALLOW_VEHICLE_CONTROL",
                "K_REMOTE_ALLOW_CABIN_AUDIO",
                "K_REMOTE_ALLOW_REMOTE_DEV_VIEW",
                "K_REMOTE_ALLOW_PARKED_KILL_CONFIG",
                "K_REMOTE_ALLOW_PROXY_CONTROL",
        };
        for (String key : falseByDefault) {
            assertTrue(key + " must default to false", src.contains(key + ", false)"));
        }

        // The allowlist gate: blank input and anything not explicitly matched is denied.
        assertTrue(src.contains("val ip = normalizeIp(remoteIp)"));
        assertTrue(src.contains("if (ip.isEmpty()) return false"));
        assertTrue(src.contains("if (isLoopback(ip)) return true"));
    }

    // ==================== reflection into the pure matching helpers ====================

    private static Method method(String name, Class<?>... types) throws Exception {
        Method m = SecurityConfig.class.getDeclaredMethod(name, types);
        m.setAccessible(true);
        return m;
    }

    private static String normalizeIp(String raw) throws Exception {
        return (String) method("normalizeIp", String.class).invoke(SecurityConfig.INSTANCE, raw);
    }

    private static boolean isLoopback(String ip) throws Exception {
        return (Boolean) method("isLoopback", String.class).invoke(SecurityConfig.INSTANCE, ip);
    }

    private static boolean matchesEntry(String ip, String entry) throws Exception {
        return (Boolean) method("matchesEntry", String.class, String.class)
                .invoke(SecurityConfig.INSTANCE, ip, entry);
    }

    private static Long parseIpv4ToLong(String raw) throws Exception {
        return (Long) method("parseIpv4ToLong", String.class).invoke(SecurityConfig.INSTANCE, raw);
    }

    private static String read(String relativePath) throws Exception {
        Path current = Paths.get(System.getProperty("user.dir")).toAbsolutePath().normalize();
        while (current != null) {
            Path candidate = current.resolve(relativePath);
            if (Files.isRegularFile(candidate)) {
                return new String(Files.readAllBytes(candidate), StandardCharsets.UTF_8);
            }
            Path fromModule = current.resolve(relativePath.replaceFirst("^app/", ""));
            if (Files.isRegularFile(fromModule)) {
                return new String(Files.readAllBytes(fromModule), StandardCharsets.UTF_8);
            }
            current = current.getParent();
        }
        throw new AssertionError("Could not locate repository file: " + relativePath);
    }
}
