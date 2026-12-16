package com.overdrive.app.daemon;

import com.overdrive.app.mqtt.ProxyHelper;
import com.overdrive.app.proxy.ProxyNodeStore;
import com.overdrive.app.proxy.SingboxConfigBuilder;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/**
 * Global Proxy Daemon - Runs as standalone shell process via app_process.
 *
 * Features:
 * - Runs sing-box with the user's own custom proxy nodes / subscription, built
 *   by {@link SingboxConfigBuilder} from the {@link ProxyNodeStore} state
 * - Starts the proxy only when a usable custom config exists
 * - Survives app death since it runs as independent process
 *
 * There is no hardcoded third-party node anywhere in this class: with no custom
 * nodes configured the daemon keeps sing-box stopped and never falls back to a
 * built-in server.
 */
public class GlobalProxyDaemon {

    private static final String TAG = "GlobalProxyDaemon";
    private static final int PROXY_PORT = 8119;

    // ==================== Paths and process commands (plain constants) ====================
    /** /sys/power/wake_lock */
    private static final String WAKE_LOCK_PATH = "/sys/power/wake_lock";
    /** /sys/power/wake_unlock */
    private static final String WAKE_UNLOCK_PATH = "/sys/power/wake_unlock";
    /** svc power stayon true */
    private static final String SVC_POWER_ON = "svc power stayon true";
    /** svc power stayon false */
    private static final String SVC_POWER_OFF = "svc power stayon false";
    /** /data/local/tmp/singbox_config.json */
    private static final String SINGBOX_CONFIG = "/data/local/tmp/singbox_config.json";
    /** /data/local/tmp/singbox_config.json.tmp */
    private static final String SINGBOX_CONFIG_TMP = SINGBOX_CONFIG + ".tmp";
    /** /data/local/tmp/singbox.log */
    private static final String SINGBOX_LOG = "/data/local/tmp/singbox.log";
    /** /data/local/tmp/sing-box */
    private static final String SINGBOX_BIN = "/data/local/tmp/sing-box";
    /** /data/local/tmp/global_proxy.log */
    private static final String PROXY_LOG = "/data/local/tmp/global_proxy.log";
    /** sing-box */
    private static final String SINGBOX_NAME = "sing-box";
    /**
     * Print the PID of a live sing-box process, or nothing.
     *
     * The wrapper shell's own argv carries the literal "sing-box" (this very
     * command string), so the pid list is filtered by $$ — otherwise the probe
     * would always report "running".
     */
    private static final String PS_GREP_SINGBOX =
            "MY_PID=$$; ps -A -o PID,ARGS 2>/dev/null | grep -F " + SINGBOX_NAME
                    + " | grep -v grep | awk -v me=$MY_PID '$1 != me {print $1}' | head -n 1";

    public static void main(String[] args) {
        log("=== Global Proxy Daemon ===");

        try {
            // Acquire WakeLock to keep CPU running when screen is off
            acquireWakeLock();

            enableProxy();

            log("Proxy daemon ready. Keeping process alive...");

            // Add shutdown hook to release WakeLock
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                releaseWakeLock();
                log("Shutdown hook executed");
            }));

            while (true) {
                Thread.sleep(60000);
                log("Proxy still running...");
            }
        } catch (Exception e) {
            log("FATAL: " + e.getMessage());
            e.printStackTrace();
            releaseWakeLock();
        }
    }

    // ==================== WakeLock ====================

    private static final String WAKELOCK_TAG = "GlobalProxyDaemon";

    /**
     * Acquire a partial WakeLock using shell commands.
     * This keeps the CPU running even when the screen is off.
     */
    private static void acquireWakeLock() {
        try {
            // Use sysfs to acquire a wakelock via shell
            // This works for processes running as shell/root
            execShell("echo " + WAKELOCK_TAG + " > " + WAKE_LOCK_PATH);
            log("WakeLock acquired - CPU will stay awake");
        } catch (Exception e) {
            log("WakeLock acquisition via sysfs failed, trying alternative: " + e.getMessage());
            // Alternative: use svc power command
            execShell(SVC_POWER_ON);
            log("WakeLock alternative: svc power stayon true");
        }
    }

    /**
     * Release the WakeLock.
     */
    private static void releaseWakeLock() {
        try {
            execShell("echo " + WAKELOCK_TAG + " > " + WAKE_UNLOCK_PATH);
            log("WakeLock released");
        } catch (Exception e) {
            log("WakeLock release failed: " + e.getMessage());
        }
        // Also reset svc power if we used the alternative
        execShell(SVC_POWER_OFF);
    }

    /**
     * Enable the proxy: clear stale global proxy settings, then start sing-box
     * from the user's own node store.
     *
     * No custom node / raw config -> sing-box stays stopped (there is no
     * hardcoded third-party fallback node).
     */
    private static void enableProxy() {
        log(">>> PROXY CHECK <<<");

        try {
            stopSingbox();
            setupSystemProxy();
        } catch (Exception e) {
            log("Failed to reset proxy state: " + e.getMessage());
        }

        String config = buildConfig();
        if (config == null) {
            log("No custom proxy nodes configured; sing-box kept stopped");
            invalidateProxyCache();
            return;
        }

        try {
            createSingboxConfig(config);
            startSingbox();
        } catch (Exception e) {
            log("Failed to start sing-box from the custom node store: " + e.getMessage());
        }
        invalidateProxyCache();
    }

    /**
     * sing-box config for the user's own nodes / subscription.
     *
     * The config is built by {@link SingboxConfigBuilder} from the persisted
     * {@link ProxyNodeStore} state: mixed inbound bound to loopback only,
     * loopback destinations blocked before any other rule, private ranges
     * direct.
     *
     * Also used by SingboxLauncher, the ADB fallback start path, so both paths
     * run this one config.
     *
     * @return the config JSON, or null when no usable custom node / raw config
     *   exists. Never falls back to any hardcoded third-party node.
     */
    public static String buildConfig() {
        try {
            return SingboxConfigBuilder.buildConfig(ProxyNodeStore.load());
        } catch (Throwable t) {
            log("buildConfig failed: " + t.getMessage());
            return null;
        }
    }

    /**
     * @return true when the sing-box binary has been extracted to
     *   /data/local/tmp/sing-box and is executable.
     */
    public static boolean hasSingboxBinary() {
        return new File(SINGBOX_BIN).canExecute();
    }

    /**
     * @return true when a sing-box process is alive. The probe excludes its own
     *   wrapper shell so the "sing-box" substring in this command never
     *   self-matches.
     */
    public static boolean isSingboxRunning() {
        Process process = null;
        try {
            process = Runtime.getRuntime().exec(new String[]{"sh", "-c", PS_GREP_SINGBOX});
            StringBuilder found = new StringBuilder();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                int guard = 0;
                while ((line = reader.readLine()) != null && guard++ < 32) {
                    String trimmed = line.trim();
                    if (!trimmed.isEmpty()) {
                        found.append(trimmed).append('\n');
                    }
                }
            }
            try {
                process.waitFor(2, TimeUnit.SECONDS);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
            return found.length() > 0;
        } catch (Throwable t) {
            return false;
        } finally {
            if (process != null) {
                try {
                    process.destroy();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    /**
     * Start (or hot-reload) sing-box from the persisted node store. Used by
     * ProxyApiHandler, which runs in the same UID-2000 daemon side.
     *
     * @return true when sing-box is running after the reload attempt.
     */
    public static synchronized boolean startOrReloadFromStore() {
        try {
            // Keep clearing any stale system-wide proxy: all OverDrive
            // components use the explicit 127.0.0.1:8119 listener instead.
            setupSystemProxy();

            String config = buildConfig();
            if (config == null) {
                log("No custom proxy nodes configured; sing-box kept stopped");
                return false;
            }
            if (!hasSingboxBinary()) {
                log(SINGBOX_NAME + " binary not found at " + SINGBOX_BIN);
                return false;
            }

            stopSingbox();
            createSingboxConfig(config);
            startSingbox();
            invalidateProxyCache();
            return isSingboxRunning();
        } catch (Exception e) {
            log("startOrReloadFromStore failed: " + e.getMessage());
            invalidateProxyCache();
            return false;
        }
    }

    /**
     * Stop sing-box without touching the node store (L2 one-way止血: a remote
     * caller may always shut the proxy down).
     */
    public static synchronized void stopSingboxOnly() {
        stopSingbox();
        invalidateProxyCache();
    }

    /**
     * Drop the cached proxy availability probe so every OverDrive client
     * re-probes 127.0.0.1:8119 on its next connection.
     */
    private static void invalidateProxyCache() {
        try {
            ProxyHelper.invalidateCache();
        } catch (Throwable t) {
            log("ProxyHelper.invalidateCache failed: " + t.getMessage());
        }
    }

    /**
     * Tighten a file to owner-only (0600). Uses android.system.Os so the mode is
     * exact; falls back to java.io.File permissions when Os is unavailable.
     */
    private static void chmod0600(File file) {
        try {
            android.system.Os.chmod(file.getPath(), 0600);
            return;
        } catch (Throwable ignored) {
            // fall through to the java.io fallback
        }
        try {
            file.setReadable(false, false);
            file.setWritable(false, false);
            file.setExecutable(false, false);
            file.setReadable(true, true);
            file.setWritable(true, true);
        } catch (Throwable ignored) {
        }
    }

    /**
     * Write the sing-box config with no shell involved: the JSON goes straight
     * from the JVM to a temp file (so nothing can be injected or truncated by
     * shell quoting), is fsync'd, chmod 0600 and atomically renamed into place.
     */
    private static void createSingboxConfig(String config) throws IOException {
        log("Writing config to " + SINGBOX_CONFIG + "...");

        File dest = new File(SINGBOX_CONFIG);
        File tmp = new File(SINGBOX_CONFIG_TMP);
        File dir = dest.getParentFile();
        if (dir != null && !dir.isDirectory() && !dir.mkdirs() && !dir.isDirectory()) {
            throw new IOException("Cannot create config directory: " + dir.getAbsolutePath());
        }

        try {
            if (tmp.exists() && !tmp.delete()) {
                log("WARNING: stale temp config could not be removed: " + tmp.getAbsolutePath());
            }

            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(config.getBytes(StandardCharsets.UTF_8));
                fos.flush();
                try {
                    fos.getFD().sync();
                } catch (Throwable ignored) {
                    // fsync unsupported on this filesystem: the rename is still atomic
                }
            }
            chmod0600(tmp);

            if (!tmp.renameTo(dest)) {
                // Some filesystems refuse to rename over an existing file.
                if (dest.exists() && dest.delete() && tmp.renameTo(dest)) {
                    log("Config replaced after removing the previous file");
                } else {
                    throw new IOException("Failed to move the temp config into place");
                }
            }
            chmod0600(dest);

            if (dest.length() <= 0) {
                throw new IOException("Config file not written correctly: " + SINGBOX_CONFIG);
            }
            log("Config verified: " + SINGBOX_CONFIG + " (" + dest.length() + " bytes)");
        } catch (IOException e) {
            try {
                if (tmp.exists()) tmp.delete();
            } catch (Throwable ignored) {
            }
            throw e;
        }
    }

    private static void startSingbox() throws Exception {
        // sing-box binary stays in /data/local/tmp/ - it's world-executable
        // Config and logs also go there since UID 1000 can't write to /data/system/ (SELinux)
        if (!hasSingboxBinary()) {
            throw new IOException(SINGBOX_NAME + " binary not found at " + SINGBOX_BIN + "!");
        }

        log("Using " + SINGBOX_NAME + " at: " + SINGBOX_BIN);

        // Run sing-box - it will run as the same UID as this daemon (1000)
        // The binary is world-executable so this should work
        String cmd = "nohup " + SINGBOX_BIN + " run -c " + SINGBOX_CONFIG + " > " + SINGBOX_LOG + " 2>&1 &";
        log("Starting " + SINGBOX_NAME + ": " + cmd);
        execShell(cmd);

        Thread.sleep(1500);

        // Verify sing-box started
        if (isSingboxRunning()) {
            log(SINGBOX_NAME + " started");
        } else {
            log("WARNING: " + SINGBOX_NAME + " may not have started - check " + SINGBOX_LOG);
        }
    }

    private static void stopSingbox() {
        // ps+awk+kill instead of pkill -f. execShell wraps in `sh -c
        // "<cmd>"`, and pkill -f matches the wrapper's argv on the
        // literal "sing-box" substring → SIGKILLs the calling shell.
        // The target still dies (pkill matches it before suiciding),
        // but the wrapper exits 137, the JVM logs it as an error, and
        // the pattern is inconsistent with every other kill site we've
        // converted. ps+awk+kill filters by PID and excludes $$.
        execShell(
            "MY_PID=$$; ps -A -o PID,ARGS | grep -F " + SINGBOX_NAME + " | grep -v grep "
            + "| awk '{print $1}' | while read pid; do "
            + "if [ \"$pid\" != \"$MY_PID\" ]; then kill -9 $pid 2>/dev/null; fi; done"
        );
        try { Thread.sleep(500); } catch (Exception ignored) {}
    }

    private static void setupSystemProxy() {
        // DISABLED: System-wide proxy is no longer needed and is risky.
        // If sing-box dies, stale proxy settings break ALL apps on the device.
        // All OverDrive components use explicit proxy configuration instead:
        // - ABRP/Telegram/Updater: ProxyHelper.getHttpProxy() via OkHttp
        // - MQTT: ProxyHelper.getMqttSocketFactory() via Paho
        // - Zrok/Cloudflared: HTTP_PROXY env var set per-process at launch
        //
        // Clear any stale proxy settings from previous versions
        execShell("settings delete global http_proxy 2>/dev/null");
        execShell("settings delete global global_http_proxy_host 2>/dev/null");
        execShell("settings delete global global_http_proxy_port 2>/dev/null");
        execShell("settings delete global global_http_proxy_exclusion_list 2>/dev/null");
        execShell("settings put global http_proxy :0 2>/dev/null");

        log("System proxy cleared (sing-box available on localhost:" + PROXY_PORT + " for app-scoped use only)");
    }

    private static void execShell(String cmd) {
        try {
            Runtime.getRuntime().exec(new String[]{"sh", "-c", cmd}).waitFor();
        } catch (Exception e) {}
    }

    private static void log(String msg) {
        String timestamp = new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.US).format(new java.util.Date());
        String logLine = "[" + timestamp + "] " + TAG + ": " + msg;
        System.out.println(logLine);
        if (com.overdrive.app.logging.DaemonLogConfig.isFileLoggingEnabled(TAG)) {
            try (FileWriter fw = new FileWriter(PROXY_LOG, true)) {
                fw.write(logLine + "\n");
            } catch (Exception ignored) {}
        }
    }
}
