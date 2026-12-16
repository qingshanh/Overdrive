/**
 * OverDrive - WireGuard setup page.
 * Shows the tunnel status, lets the user upload or paste the config their
 * router exported, and controls the tunnel port exposure switches (Web console
 * 8080 / remote ADB 5555). The private key is write-only: the API never returns
 * it.
 *
 * ES5-only (Chrome 58 / Android 7.1 head-unit floor). No const/let, no arrow
 * functions, no template strings, no async/await, no spread.
 */

var WG = {
    MAX_BYTES: 16 * 1024,
    refreshInterval: null,
    saving: false,
    exposeBusy: false,
    // Set from GET /api/security/state → isRemoteRequest. A remote caller may
    // never enable ADB 5555 (L1 one-way containment) but may always turn it off.
    isRemote: false,

    init: function () {
        var self = this;
        this.loadSecurity();
        this.refresh();
        this.refreshInterval = setInterval(function () { self.refresh(); }, 5000);
        var input = document.getElementById('wgConfig');
        if (input) input.addEventListener('input', function () { self.showError(''); });
    },

    // i18n lookup with an English fallback while the catalog is still loading.
    T: function (key, fallback, vars) {
        var v = (window.BYD && BYD.i18n && BYD.i18n.t) ? BYD.i18n.t(key, vars) : null;
        if (v == null || v === key) {
            v = fallback;
            if (vars) {
                for (var name in vars) {
                    if (vars.hasOwnProperty(name)) v = v.split('{' + name + '}').join(vars[name]);
                }
            }
        }
        return v;
    },

    // ==================== STATUS ====================

    refresh: function () {
        var self = this;
        fetch('/api/wireguard')
            .then(function (resp) { return resp.json(); })
            .then(function (data) { self.render(data); })
            .catch(function () { self.render(null); });
    },

    // Request origin: a tunnel/VPS caller must obey the L1 one-way policy.
    loadSecurity: function () {
        var self = this;
        fetch('/api/security/state')
            .then(function (resp) { return resp.json(); })
            .then(function (data) {
                if (data && typeof data.isRemoteRequest !== 'undefined') {
                    self.isRemote = !!data.isRemoteRequest;
                }
                self.applyExposePolicy();
            })
            .catch(function () { /* keep the conservative default */ });
    },

    render: function (data) {
        var dot = document.getElementById('wgDot');
        var state = document.getElementById('wgState');
        var detail = document.getElementById('wgDetail');
        var delBtn = document.getElementById('wgDeleteBtn');
        if (!dot || !state || !detail) return;

        if (!data) {
            dot.className = 'conn-dot stopped';
            state.textContent = this.T('wireguard.status_unavailable', 'Status unavailable');
            detail.textContent = '';
            this.applyExposePolicy();
            return;
        }

        var configured = !!data.configured;
        var running = !!data.running;
        var summary = data.summary || null;
        var status = running ? (data.status || null) : null;
        if (delBtn) delBtn.style.display = configured ? '' : 'none';

        var cls = 'stopped';
        var text;
        var lines = [];
        if (!configured) {
            text = this.T('wireguard.status_none', 'No configuration yet');
        } else if (!running) {
            text = this.T('wireguard.status_stopped', 'Configured, tunnel not running');
        } else if (!status) {
            cls = 'reconnecting';
            text = this.T('wireguard.status_starting', 'Starting...');
        } else {
            var peer = this.bestPeer(status);
            var endpoint = (peer && peer.endpoint) ||
                (summary && summary.endpoints && summary.endpoints[0]) || '';
            if (status.state === 'connected') {
                cls = 'connected';
                text = this.T('wireguard.status_connected', 'Connected to {endpoint}', { endpoint: endpoint });
                lines.push(this.handshakeText(peer));
            } else if (status.state === 'error') {
                cls = 'disconnected';
                text = this.T('wireguard.status_error', 'Error: {error}', { error: status.error || '?' });
            } else if (status.state === 'reloading') {
                cls = 'reconnecting';
                text = this.T('wireguard.status_reloading', 'Applying the new configuration...');
            } else if (status.state === 'stopped') {
                text = this.T('wireguard.status_stopped', 'Configured, tunnel not running');
            } else {
                cls = 'reconnecting';
                text = this.T('wireguard.status_connecting', 'Connecting to {endpoint}...', { endpoint: endpoint });
            }
        }

        var addresses = (status && status.addresses && status.addresses.length) ? status.addresses
            : (summary && summary.addresses) || [];
        var routes = (status && status.routes && status.routes.length) ? status.routes
            : (summary && summary.routes) || [];
        if (configured && addresses.length) {
            lines.push(this.T('wireguard.detail_address', 'Tunnel address: {value}', { value: addresses.join(', ') }));
        }
        if (configured && routes.length) {
            lines.push(this.T('wireguard.detail_routes', 'Routes: {value}', { value: routes.join(', ') }));
        }

        dot.className = 'conn-dot ' + cls;
        state.textContent = text;
        // textContent with newlines + pre-line keeps user data out of innerHTML.
        detail.textContent = lines.join('\n');

        this.renderExpose(data);
    },

    // ==================== TUNNEL PORT EXPOSURE ====================

    /**
     * Mirror expose_dashboard / expose_adb and the live tunnel addresses into
     * the two switches and the per-port access hints. An address is only shown
     * when its own flag is on AND the running tunnel actually publishes the
     * matching port.
     */
    renderExpose: function (data) {
        var dashBox = document.getElementById('wgExposeDashboard');
        var adbBox = document.getElementById('wgExposeAdb');
        var urlEl = document.getElementById('wgExposeUrl');
        var adbUrlEl = document.getElementById('wgExposeAdbUrl');

        var exposed = !!(data && data.expose_dashboard);
        var adbExposed = !!(data && data.expose_adb);
        if (dashBox) dashBox.checked = exposed;
        if (adbBox) adbBox.checked = adbExposed;

        var status = (data && data.running && data.status) ? data.status : null;
        var hosts = this.tunnelHosts(status);
        var ports = (status && status.expose && status.expose.length) ? status.expose : [];

        // ---- Web console (8080) ----
        var consolePort = this.exposedPort(ports, 8080);
        if (urlEl) {
            if (exposed && consolePort != null && hosts.length) {
                var urls = [];
                for (var i = 0; i < hosts.length; i++) {
                    urls.push('http://' + hosts[i] + (consolePort === 80 ? '' : ':' + consolePort));
                }
                urlEl.textContent = this.T('wireguard.expose_url', 'Console URL: {value}', { value: urls.join(', ') });
                urlEl.style.display = '';
            } else {
                urlEl.textContent = '';
                urlEl.style.display = 'none';
            }
        }

        // ---- Remote ADB (5555) ----
        var adbPort = this.exposedPort(ports, 5555);
        if (adbUrlEl) {
            if (adbExposed && adbPort != null && hosts.length) {
                var cmds = [];
                for (var j = 0; j < hosts.length; j++) {
                    cmds.push(this.T('wireguard.expose_adb_url', 'adb connect {value}:5555', { value: hosts[j] }));
                }
                adbUrlEl.textContent = cmds.join('\n');
                adbUrlEl.style.display = '';
            } else {
                adbUrlEl.textContent = '';
                adbUrlEl.style.display = 'none';
            }
        }

        this.applyExposePolicy();
    },

    /**
     * L1 one-way containment: a remote caller may only turn ADB 5555 OFF. When
     * it is already off, the switch is greyed out with an explanatory hint; when
     * it is on, the switch stays clickable so a remote caller can stop it.
     */
    applyExposePolicy: function () {
        var adbBox = document.getElementById('wgExposeAdb');
        var hint = document.getElementById('wgExposeAdbHint');
        if (!adbBox) return;
        var exposed = !!adbBox.checked;
        if (this.isRemote && !exposed) {
            adbBox.disabled = true;
            adbBox.setAttribute('aria-disabled', 'true');
            if (hint) hint.style.display = 'block';
        } else {
            adbBox.disabled = false;
            adbBox.removeAttribute('aria-disabled');
            if (hint) hint.style.display = 'none';
        }
    },

    tunnelHosts: function (status) {
        var out = [];
        if (!status || !status.addresses || !status.addresses.length) return out;
        for (var i = 0; i < status.addresses.length; i++) {
            var raw = String(status.addresses[i] || '');
            var slash = raw.indexOf('/');
            var ip = slash >= 0 ? raw.substring(0, slash) : raw;
            if (!ip) continue;
            if (ip.indexOf(':') >= 0) ip = '[' + ip + ']';
            out.push(ip);
        }
        return out;
    },

    exposedPort: function (ports, port) {
        if (!ports) return null;
        for (var i = 0; i < ports.length; i++) {
            if (Number(ports[i]) === port) return port;
        }
        return null;
    },

    /**
     * POST a boolean switch. Resolves {ok:true, data} or {ok:false, error} so
     * 403 / 400 responses surface the server message instead of throwing.
     */
    postSwitch: function (url, enabled) {
        return fetch(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ enabled: !!enabled })
        }).then(function (resp) {
            return resp.text().then(function (text) {
                var data = null;
                try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
                if (resp.ok && data && data.success !== false) {
                    return { ok: true, data: data };
                }
                var err = (data && data.error) ? data.error : ('HTTP ' + resp.status);
                return { ok: false, error: err, status: resp.status };
            });
        }).catch(function (e) {
            var msg = (e && e.message) ? e.message : 'network error';
            return { ok: false, error: msg, status: 0 };
        });
    },

    toggleDashboard: function (checked) {
        var self = this;
        var box = document.getElementById('wgExposeDashboard');
        if (this.exposeBusy) {
            if (box) box.checked = !checked;
            return;
        }
        this.exposeBusy = true;
        this.postSwitch('/api/wireguard/expose', checked).then(function (res) {
            self.exposeBusy = false;
            if (res.ok) {
                self.toast(checked
                    ? self.T('wireguard.toast_expose_on', 'Web console exposed through the tunnel')
                    : self.T('wireguard.toast_expose_off', 'Web console exposure disabled'), 'success');
                self.refresh();
            } else {
                if (box) box.checked = !checked;
                self.toast(res.error, 'error');
            }
        });
    },

    toggleAdb: function (checked) {
        var self = this;
        var box = document.getElementById('wgExposeAdb');
        if (this.exposeBusy) {
            if (box) box.checked = !checked;
            return;
        }
        if (checked) {
            // Local enabling is a high-risk action: confirm before asking the daemon.
            var ok = window.confirm(this.T('wireguard.confirm_expose_adb',
                'Expose remote ADB (5555) through the tunnel? Any device that can reach the tunnel address gets a shell on the car.'));
            if (!ok) {
                if (box) box.checked = false;
                this.applyExposePolicy();
                return;
            }
        }
        this.exposeBusy = true;
        this.postSwitch('/api/wireguard/expose-adb', checked).then(function (res) {
            self.exposeBusy = false;
            if (res.ok) {
                var restarted = !!(res.data && res.data.restarted);
                if (!checked && restarted) {
                    self.toast(self.T('wireguard.toast_expose_adb_restarted',
                        'ADB exposure disabled — the tunnel is restarting to apply it'), 'success');
                } else {
                    self.toast(checked
                        ? self.T('wireguard.toast_expose_adb_on', 'Remote ADB (5555) exposed through the tunnel')
                        : self.T('wireguard.toast_expose_adb_off', 'Remote ADB (5555) exposure disabled'), 'success');
                }
                self.refresh();
            } else {
                if (box) box.checked = !checked;
                self.toast(res.error, 'error');
                self.applyExposePolicy();
            }
        });
    },

    bestPeer: function (status) {
        var peers = status.peers || [];
        var best = null;
        for (var i = 0; i < peers.length; i++) {
            if (!best || (peers[i].last_handshake || 0) > (best.last_handshake || 0)) best = peers[i];
        }
        return best;
    },

    handshakeText: function (peer) {
        var at = peer ? (peer.last_handshake || 0) : 0;
        if (at <= 0) return this.T('wireguard.handshake_none', 'No handshake yet');
        var ago = Math.max(0, Math.floor(Date.now() / 1000) - at);
        if (ago < 120) return this.T('wireguard.handshake_seconds', 'Last handshake {n}s ago', { n: ago });
        if (ago < 7200) return this.T('wireguard.handshake_minutes', 'Last handshake {n}m ago', { n: Math.floor(ago / 60) });
        return this.T('wireguard.handshake_hours', 'Last handshake {n}h ago', { n: Math.floor(ago / 3600) });
    },

    // ==================== INPUT ====================

    onFile: function (input) {
        var self = this;
        var file = input.files && input.files[0];
        if (!file) return;
        if (file.size > this.MAX_BYTES) {
            this.showError(this.T('wireguard.file_too_large', 'That file is too large for a WireGuard config'));
            input.value = '';
            return;
        }
        var reader = new FileReader();
        reader.onload = function () {
            document.getElementById('wgConfig').value = String(reader.result || '');
            self.showError('');
            input.value = '';
        };
        reader.onerror = function () {
            self.showError(self.T('wireguard.file_unreadable', 'Could not read that file'));
            input.value = '';
        };
        reader.readAsText(file);
    },

    showError: function (message) {
        var el = document.getElementById('wgError');
        if (!el) return;
        el.textContent = message || '';
        el.style.display = message ? 'block' : 'none';
    },

    toast: function (message, type) {
        if (window.BYD && BYD.utils && BYD.utils.toast) BYD.utils.toast(message, type === 'error' ? 'error' : 'success');
    },

    // ==================== ACTIONS ====================

    save: function () {
        var self = this;
        if (this.saving) return;
        var text = document.getElementById('wgConfig').value;
        if (!text.trim()) {
            this.showError(this.T('wireguard.err_empty', 'Paste or upload a config first'));
            return;
        }
        this.saving = true;
        this.showError('');
        fetch('/api/wireguard/config', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ config: text })
        })
            .then(function (resp) { return resp.json(); })
            .then(function (result) {
                self.saving = false;
                if (result && result.success) {
                    document.getElementById('wgConfig').value = '';
                    self.toast(self.T('wireguard.toast_saved', 'WireGuard config saved'), 'success');
                    self.refresh();
                } else {
                    self.showError((result && result.error) || self.T('errors.save_failed', 'Save failed'));
                }
            })
            .catch(function (e) {
                self.saving = false;
                self.showError(self.T('wireguard.network_error', 'Network error: {message}', { message: e.message }));
            });
    },

    remove: function () {
        var self = this;
        if (!window.confirm(this.T('wireguard.confirm_delete',
                'Delete the WireGuard config? The private key is removed and the tunnel stops.'))) return;
        fetch('/api/wireguard/config', { method: 'DELETE' })
            .then(function (resp) { return resp.json(); })
            .then(function (result) {
                if (result && result.success) {
                    self.toast(self.T('wireguard.toast_deleted', 'WireGuard config deleted'), 'success');
                    self.refresh();
                } else {
                    self.toast((result && result.error) || self.T('errors.delete_failed', 'Delete failed'), 'error');
                }
            })
            .catch(function (e) {
                self.toast(self.T('wireguard.network_error', 'Network error: {message}', { message: e.message }), 'error');
            });
    }
};
