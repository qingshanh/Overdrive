package com.overdrive.app.telegram;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.overdrive.app.telegram.config.UnifiedTelegramConfig;

import org.junit.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Pure-JVM tests for the Telegram Bot API reverse-proxy base URL support.
 *
 * Covers:
 *   - {@link UnifiedTelegramConfig#normalizeApiBaseUrl(String)} /
 *     {@link UnifiedTelegramConfig#isValidApiBaseUrl(String)} — canonicalisation,
 *     trailing-slash + trailing-/bot stripping, and every rejection rule
 *     (scheme, user-info, query, fragment, whitespace/control chars, loopback
 *     hosts, out-of-range ports).
 *   - Source contracts: the daemon, the HTTP API handler and the token config
 *     must all go through {@code UnifiedTelegramConfig.getEffectiveBotApiPrefix()}
 *     (or the dynamic {@code botApiPrefix} parameter) instead of a hardcoded
 *     {@code https://api.telegram.org/bot} literal.
 */
public class TelegramApiProxyBaseTest {

    private static final String HARDCODED_OFFICIAL_BOT =
            "https://api.telegram.org/bot";

    // ───────────────────────────── normalize: valid ─────────────────────────────

    @Test
    public void nullAndBlankMeanUseTheOfficialDefault() {
        assertEquals("", UnifiedTelegramConfig.normalizeApiBaseUrl(null));
        assertEquals("", UnifiedTelegramConfig.normalizeApiBaseUrl(""));
        assertEquals("", UnifiedTelegramConfig.normalizeApiBaseUrl("   "));
        assertTrue(UnifiedTelegramConfig.isValidApiBaseUrl(null));
        assertTrue(UnifiedTelegramConfig.isValidApiBaseUrl(""));
        assertTrue(UnifiedTelegramConfig.isValidApiBaseUrl("   "));
    }

    @Test
    public void canonicalisesSchemeHostPortAndPath() {
        assertEquals("https://tg.example.com",
                UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com"));
        assertEquals("https://tg.example.com",
                UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com/"));
        assertEquals("https://tg.example.com",
                UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com///"));
        assertEquals("http://tg.example.com",
                UnifiedTelegramConfig.normalizeApiBaseUrl("http://tg.example.com"));
        assertEquals("https://tg.example.com",
                UnifiedTelegramConfig.normalizeApiBaseUrl("HTTPS://tg.example.com"));
        assertEquals("https://tg.example.com:8443",
                UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com:8443"));
        assertEquals("https://tg.example.com/proxy",
                UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com/proxy"));
        assertEquals("https://tg.example.com/proxy",
                UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com/proxy/"));
        assertEquals("https://tg.example.com:8443/proxy",
                UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com:8443/proxy/"));
        assertTrue(UnifiedTelegramConfig.isValidApiBaseUrl("https://tg.example.com/proxy"));
    }

    @Test
    public void stripsTrailingBotSegmentAndSlash() {
        assertEquals("https://tg.example.com",
                UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com/bot"));
        assertEquals("https://tg.example.com",
                UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com/bot/"));
        assertEquals("https://tg.example.com",
                UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com/BOT"));
        assertEquals("https://tg.example.com/proxy",
                UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com/proxy/bot"));
        assertEquals("https://tg.example.com/proxy",
                UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com/proxy/bot/"));
        assertEquals("https://tg.example.com:8443/proxy",
                UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com:8443/proxy/bot/"));
        // "/botx" is a different path segment — must be kept intact.
        assertEquals("https://tg.example.com/botx",
                UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com/botx"));
    }

    // ───────────────────────────── normalize: invalid ─────────────────────────────

    @Test
    public void rejectsNonHttpSchemes() {
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("ftp://tg.example.com"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("file:///etc/passwd"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("ws://tg.example.com"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("tg.example.com"));
        assertFalse(UnifiedTelegramConfig.isValidApiBaseUrl("ftp://tg.example.com"));
    }

    @Test
    public void rejectsUserInfoQueryAndFragment() {
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://user@tg.example.com"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://user:pass@tg.example.com"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com/?a=1"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com/path?x=1"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com/#frag"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com/path#frag"));
        assertFalse(UnifiedTelegramConfig.isValidApiBaseUrl("https://user@tg.example.com"));
    }

    @Test
    public void rejectsWhitespaceAndControlCharacters() {
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com /path"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com\t/path"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com\n/path"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com\r/path"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com\u0000"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl(" https://tg.example.com"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com "));
        assertFalse(UnifiedTelegramConfig.isValidApiBaseUrl("https://tg.example.com /path"));
    }

    @Test
    public void rejectsLoopbackHosts() {
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://localhost"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://localhost:8443"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://LOCALHOST"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("http://127.0.0.1"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("http://127.0.0.1:8080"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("http://127.1.2.3"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("http://0.0.0.0"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("http://0.0.0.0:8080"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("http://[::1]"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("http://[::1]:8080"));
        assertFalse(UnifiedTelegramConfig.isValidApiBaseUrl("http://127.0.0.1"));
    }

    @Test
    public void rejectsMissingHostAndBadPorts() {
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https:///path"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com:0"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com:65536"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com:99999"));
        assertNull(UnifiedTelegramConfig.normalizeApiBaseUrl("https://tg.example.com:abc"));
    }

    @Test
    public void defaultsExposeOfficialOriginAndBotPrefix() {
        assertEquals("https://api.telegram.org", UnifiedTelegramConfig.DEFAULT_API_ORIGIN);
        assertEquals("https://api.telegram.org/bot", UnifiedTelegramConfig.DEFAULT_API_BASE);
        assertEquals("apiBaseUrl", UnifiedTelegramConfig.K_API_BASE_URL);
    }

    // ───────────────────────────── source contracts ─────────────────────────────

    @Test
    public void daemonResolvesBotApiPrefixDynamically() throws Exception {
        String src = stripComments(readRepositoryFile(
                "app/src/main/java/com/overdrive/app/daemon/TelegramBotDaemon.java"));
        assertTrue("TelegramBotDaemon must resolve the prefix from UnifiedTelegramConfig",
                src.contains("getEffectiveBotApiPrefix()"));
        assertFalse("TelegramBotDaemon must not hardcode the official bot URL",
                src.contains(HARDCODED_OFFICIAL_BOT));
        // All 9 send/poll URL builders go through the dynamic helper.
        int calls = countOccurrences(src, "TELEGRAM_API_BASE()");
        assertTrue("Expected at least 9 TELEGRAM_API_BASE() call sites, found " + calls,
                calls >= 9);
    }

    @Test
    public void handlerUsesDynamicPrefixAndExposesApiBaseRoute() throws Exception {
        String src = stripComments(readRepositoryFile(
                "app/src/main/java/com/overdrive/app/server/TelegramApiHandler.java"));
        assertTrue("TelegramApiHandler must expose POST /api/telegram/api-base",
                src.contains("/api/telegram/api-base"));
        assertTrue("TelegramApiHandler must validate with normalizeApiBaseUrl",
                src.contains("normalizeApiBaseUrl("));
        assertTrue("TelegramApiHandler must resolve the effective prefix",
                src.contains("getEffectiveBotApiPrefix()"));
        assertTrue("TelegramApiHandler getMe must take a dynamic botApiPrefix",
                src.contains("botApiPrefix"));
        assertFalse("TelegramApiHandler must not hardcode the official bot URL",
                src.contains(HARDCODED_OFFICIAL_BOT));
    }

    @Test
    public void botTokenConfigUsesUnifiedPrefix() throws Exception {
        String src = stripComments(readRepositoryFile(
                "app/src/main/java/com/overdrive/app/telegram/impl/BotTokenConfig.java"));
        assertTrue("BotTokenConfig must use UnifiedTelegramConfig.getEffectiveBotApiPrefix()",
                src.contains("UnifiedTelegramConfig.getEffectiveBotApiPrefix()"));
        assertFalse("BotTokenConfig must not hardcode the official bot URL",
                src.contains(HARDCODED_OFFICIAL_BOT));
        assertFalse("BotTokenConfig must not keep the old TELEGRAM_API_BASE constant",
                src.contains("String TELEGRAM_API_BASE"));
    }

    // ───────────────────────────── helpers ─────────────────────────────

    private static int countOccurrences(String haystack, String needle) {
        int count = 0;
        int idx = 0;
        while ((idx = haystack.indexOf(needle, idx)) >= 0) {
            count++;
            idx += needle.length();
        }
        return count;
    }

    /** Removes line and block comments while preserving string literals. */
    private static String stripComments(String source) {
        StringBuilder out = new StringBuilder(source.length());
        int i = 0;
        int n = source.length();
        boolean inString = false;
        char quote = 0;
        while (i < n) {
            char c = source.charAt(i);
            if (inString) {
                out.append(c);
                if (c == '\\' && i + 1 < n) {
                    out.append(source.charAt(i + 1));
                    i += 2;
                    continue;
                }
                if (c == quote) inString = false;
                i++;
                continue;
            }
            if (c == '"' || c == '\'') {
                inString = true;
                quote = c;
                out.append(c);
                i++;
            } else if (c == '/' && i + 1 < n && source.charAt(i + 1) == '/') {
                while (i < n && source.charAt(i) != '\n') i++;
            } else if (c == '/' && i + 1 < n && source.charAt(i + 1) == '*') {
                i += 2;
                while (i + 1 < n && !(source.charAt(i) == '*' && source.charAt(i + 1) == '/')) {
                    i++;
                }
                i += 2;
            } else {
                out.append(c);
                i++;
            }
        }
        return out.toString();
    }

    private static String readRepositoryFile(String relativePath) throws IOException {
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
        throw new IOException("Could not locate " + relativePath);
    }
}
