/**
 * OverDrive — Security & Proxy console.
 *
 * Two surfaces on one page:
 *   1. The three-tier remote-control gateway (GET /api/security/state,
 *      POST /api/security/update). A remote (tunnel / VPS) caller may only
 *      turn L1 switches OFF (httpBindLocalOnly may only be set TRUE), may only
 *      revoke L2 grants, and needs the L1 master (+ the parked-kill grant) to
 *      enable a parked force-kill switch. The daemon enforces every rule; this
 *      page mirrors the same one-way policy in the UI so a remote operator sees
 *      why a switch is greyed out.
 *   2. The custom proxy (sing-box on 127.0.0.1:8119): route mode, manual node
 *      import, subscriptions, node list with TCP latency and a raw JSON editor.
 *
 * ES5-only (Chrome 58 / Android 7.1 head-unit floor). No const/let, no arrow
 * functions, no template strings, no async/await, no spread, no for...of.
 * Every user-controlled string (node names, subscription URLs, server errors)
 * is rendered with textContent / createElement — never innerHTML.
 */

var SEC = {
    isRemote: false,
    security: null,
    state: null,
    proxy: null,
    secBusy: false,
    proxyBusy: false,

    init: function () {
        this.refreshSecurity();
        this.refreshProxy();
    },

    refreshAll: function () {
        this.refreshSecurity();
        this.refreshProxy();
    },

    // ==================== Helpers ====================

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

    toast: function (message, type) {
        if (window.BYD && BYD.utils && BYD.utils.toast) {
            BYD.utils.toast(message, type === 'error' ? 'error' : 'success');
        }
    },

    setText: function (id, text) {
        var el = document.getElementById(id);
        if (el) el.textContent = text == null ? '' : String(text);
    },

    /**
     * Fetch + parse without throwing: resolves {ok, status, data, error} so a
     * 403 / 400 response surfaces the daemon message instead of an exception.
     */
    requestJson: function (url, options) {
        var opts = options || {};
        return fetch(url, opts).then(function (resp) {
            return resp.text().then(function (text) {
                var data = null;
                try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
                if (resp.ok && data && data.success !== false) {
                    return { ok: true, status: resp.status, data: data, error: '' };
                }
                var err = (data && data.error) ? data.error : ('HTTP ' + resp.status);
                return { ok: false, status: resp.status, data: data, error: err };
            });
        }).catch(function (e) {
            var msg = (e && e.message) ? e.message : 'network error';
            return { ok: false, status: 0, data: null, error: msg };
        });
    },

    postJson: function (url, payload) {
        return this.requestJson(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload || {})
        });
    },

    deleteJson: function (url, payload) {
        return this.requestJson(url, {
            method: 'DELETE',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload || {})
        });
    },

    formatTime: function (ms) {
        var v = Number(ms);
        if (!v) return '';
        try {
            if (window.BYD && BYD.formatDateTime) return BYD.formatDateTime(v);
            var d = new Date(v);
            if (!isNaN(d.getTime())) return d.toLocaleString();
        } catch (e) { /* fall through */ }
        return String(ms);
    },

    // ==================== Security state ====================

    refreshSecurity: function () {
        var self = this;
        this.requestJson('/api/security/state', { method: 'GET', cache: 'no-store' }).then(function (res) {
            if (!res.ok || !res.data) {
                self.toast(self.T('security_page.toast_load_failed', 'Load failed: {error}', {
                    error: res.error || ('HTTP ' + res.status)
                }), 'error');
                return;
            }
            self.renderSecurity(res.data);
        });
    },

    renderSecurity: function (data) {
        this.state = data || {};
        this.isRemote = !!this.state.isRemoteRequest;
        this.security = this.state.security || {};

        var badge = document.getElementById('secOriginBadge');
        if (badge) {
            badge.removeAttribute('data-i18n');
            badge.className = 'status-badge ' + (this.isRemote ? 'errored' : 'active');
            badge.textContent = this.isRemote
                ? this.T('security_page.origin_remote', 'Remote tunnel / VPS access (protected by three-tier policy)')
                : this.T('security_page.origin_local', 'Vehicle-local access (full permissions)');
        }

        this.renderSwitches();
        this.applyPolicy();
        // The proxy card's remote gate depends on the L1 master + L2 proxy grant.
        if (this.proxy) this.renderProxy(this.proxy);
    },

    /** Field value for a switch key, honouring the state payload's layout. */
    getValue: function (key) {
        var s = this.security || {};
        var st = this.state || {};
        if (key === 'wireguardExposeAdb') return !!(st.wireguard && st.wireguard.exposeAdb);
        if (key === 'tailscaleAdbEnabled') return !!st.tailscaleAdbEnabled;
        if (key === 'analyticsEnabled') return !!st.analyticsEnabled;
        return !!s[key];
    },

    boxes: function () {
        return document.querySelectorAll('input[data-sec-key]');
    },

    boxFor: function (key) {
        return document.querySelector('input[data-sec-key="' + key + '"]');
    },

    renderSwitches: function () {
        var boxes = this.boxes();
        for (var i = 0; i < boxes.length; i++) {
            var box = boxes[i];
            var key = box.getAttribute('data-sec-key');
            box.checked = this.getValue(key);
        }
    },

    isL1Key: function (key) {
        return key === 'remoteControlMasterEnabled'
            || key === 'wireguardExposeAdb'
            || key === 'tailscaleAdbEnabled'
            || key === 'adbRecoveryEnabled';
    },

    isL2AuthKey: function (key) {
        return key === 'remoteAllowVehicleControl'
            || key === 'remoteAllowCabinAudio'
            || key === 'remoteAllowRemoteDevView'
            || key === 'remoteAllowParkedKillConfig'
            || key === 'remoteAllowProxyControl';
    },

    isParkedKey: function (key) {
        return key === 'parkedKillAutovoice'
            || key === 'parkedKillMinikaraoke'
            || key === 'parkedStatusbarSlim'
            || key === 'parkedKillAmapAuto'
            || key === 'parkedKillKuwoCar'
            || key === 'parkedKillTelenav';
    },

    /**
     * Mirror the daemon's one-way policy in the UI. Only a remote request is
     * restricted; a vehicle-local request may change every switch.
     */
    applyPolicy: function () {
        var boxes = this.boxes();
        var master = this.getValue('remoteControlMasterEnabled');
        var parkedGrant = this.getValue('remoteAllowParkedKillConfig');

        for (var i = 0; i < boxes.length; i++) {
            var box = boxes[i];
            var key = box.getAttribute('data-sec-key');
            var value = !!box.checked;
            var disabled = false;
            var lockMsg = '';

            if (this.isRemote) {
                if (key === 'httpBindLocalOnly') {
                    // Remote may only tighten to loopback-only.
                    if (value) {
                        disabled = true;
                        lockMsg = this.T('security_page.lock_remote_on',
                            'L1 policy: a remote caller may only set this to on');
                    }
                } else if (this.isL1Key(key)) {
                    if (!value) {
                        disabled = true;
                        lockMsg = this.T('security_page.lock_remote_off',
                            'L1 policy: a remote caller may only turn this off; enable it on the vehicle');
                    }
                } else if (this.isL2AuthKey(key)) {
                    if (!value) {
                        disabled = true;
                        lockMsg = this.T('security_page.lock_remote_revoke',
                            'L2 policy: a remote caller may only revoke; grant it on the vehicle');
                    }
                } else if (this.isParkedKey(key)) {
                    if (!value && !(master && parkedGrant)) {
                        disabled = true;
                        lockMsg = this.T('security_page.lock_remote_parked',
                            'L2 policy: remote enable needs the master switch and the parked-kill grant');
                    }
                } else if (key === 'analyticsEnabled') {
                    if (!value && !master) {
                        disabled = true;
                        lockMsg = this.T('security_page.lock_remote_analytics',
                            'L3 policy: remote enable needs the master switch');
                    }
                }
            }

            box.disabled = disabled;
            if (disabled) box.setAttribute('aria-disabled', 'true');
            else box.removeAttribute('aria-disabled');
            this.setLock(key, lockMsg);
        }
    },

    /** Insert / update the per-row lock hint under the switch description. */
    setLock: function (key, message) {
        var box = this.boxFor(key);
        if (!box) return;
        var row = box;
        while (row && row.nodeType === 1) {
            if ((' ' + (row.className || '') + ' ').indexOf(' setting-row ') >= 0) break;
            row = row.parentNode;
        }
        if (!row || row.nodeType !== 1) return;
        var info = row.querySelector('.setting-info');
        if (!info) return;
        var el = info.querySelector('.sec-lock[data-lock-for]');
        if (!el) {
            el = document.createElement('div');
            el.className = 'sec-lock';
            el.setAttribute('data-lock-for', key);
            info.appendChild(el);
        }
        el.textContent = message || '';
        el.style.display = message ? '' : 'none';
    },

    onToggle: function (input) {
        var self = this;
        if (!input) return;
        var key = input.getAttribute('data-sec-key');
        if (!key) return;
        if (this.secBusy) {
            input.checked = !input.checked;
            return;
        }
        var value = !!input.checked;
        this.secBusy = true;
        this.postJson('/api/security/update', { key: key, value: value }).then(function (res) {
            self.secBusy = false;
            if (res.ok) {
                self.toast(self.T('security_page.toast_saved', 'Saved'), 'success');
            } else {
                // Roll back immediately, then re-read the authoritative state.
                input.checked = !value;
                self.toast(self.T('security_page.toast_save_failed', 'Save failed: {error}', {
                    error: res.error || ('HTTP ' + res.status)
                }), 'error');
            }
            self.refreshSecurity();
        });
    },

    // ==================== Proxy state ====================

    refreshProxy: function () {
        var self = this;
        this.requestJson('/api/proxy/state', { method: 'GET', cache: 'no-store' }).then(function (res) {
            if (!res.ok || !res.data) {
                self.toast(self.T('security_page.toast_load_failed', 'Load failed: {error}', {
                    error: res.error || ('HTTP ' + res.status)
                }), 'error');
                return;
            }
            self.renderProxy(res.data);
        });
    },

    modeLabel: function (mode) {
        if (mode === 'auto') return this.T('security_page.proxy_mode_auto', 'Auto (urltest failover)');
        if (mode === 'manual') return this.T('security_page.proxy_mode_manual', 'Manual node');
        if (mode === 'raw') return this.T('security_page.proxy_mode_raw', 'Raw JSON');
        return mode ? String(mode) : '--';
    },

    proxyManageAllowed: function () {
        if (!this.isRemote) return true;
        return !!(this.getValue('remoteControlMasterEnabled') && this.getValue('remoteAllowProxyControl'));
    },

    renderProxy: function (data) {
        this.proxy = data || {};
        var st = this.proxy.state || {};

        this.setText('pxRunning', this.proxy.running
            ? this.T('security_page.proxy_running', 'Running')
            : this.T('security_page.proxy_stopped', 'Stopped'));
        this.setText('pxBinary', this.proxy.hasBinary
            ? this.T('security_page.proxy_binary_ready', 'Ready')
            : this.T('security_page.proxy_binary_missing', 'Missing (start the proxy daemon once on the vehicle)'));
        this.setText('pxMode', this.modeLabel(st.mode));
        this.setText('pxNodeCount', String(st.nodeCount != null ? st.nodeCount : 0));
        var host = this.proxy.listenHost || '127.0.0.1';
        var port = this.proxy.listenPort != null ? this.proxy.listenPort : 8119;
        this.setText('pxListen', host + ':' + port);

        // Route-mode buttons: highlight the active one.
        var modes = ['auto', 'manual', 'raw'];
        for (var i = 0; i < modes.length; i++) {
            var btn = document.getElementById('pxMode' + modes[i].charAt(0).toUpperCase() + modes[i].substring(1));
            if (btn) {
                btn.className = 'btn btn-secondary sec-mode-btn' + (st.mode === modes[i] ? ' active' : '');
            }
        }

        // Raw JSON editor only in raw mode.
        var rawWrap = document.getElementById('pxRawWrap');
        if (rawWrap) rawWrap.className = (st.mode === 'raw') ? '' : 'sec-hidden';

        // L2 remote gate: start/reload needs the master + proxy grant; stop is
        // always allowed (one-way containment).
        var allowed = this.proxyManageAllowed();
        var startBtn = document.getElementById('pxStartBtn');
        if (startBtn) startBtn.disabled = !allowed;
        var hint = document.getElementById('pxRemoteHint');
        if (hint) hint.style.display = allowed ? 'none' : '';

        this.renderSubscriptions(st);
        this.renderNodes(st);
    },

    // ---- subscriptions ----

    renderSubscriptions: function (st) {
        var list = document.getElementById('pxSubList');
        if (!list) return;
        while (list.firstChild) list.removeChild(list.firstChild);

        var subs = st.subscriptions || [];
        if (!subs.length) {
            list.appendChild(this.emptyRow(this.T('security_page.proxy_sub_empty', 'No subscriptions yet')));
            return;
        }
        for (var i = 0; i < subs.length; i++) {
            list.appendChild(this.buildSubRow(subs[i]));
        }
    },

    buildSubRow: function (sub) {
        var self = this;
        var row = document.createElement('div');
        row.className = 'sec-row';

        var main = document.createElement('div');
        main.className = 'sec-row-main';

        var nameEl = document.createElement('div');
        nameEl.className = 'sec-row-name';
        nameEl.textContent = sub.name || sub.id || '';
        main.appendChild(nameEl);

        var urlEl = document.createElement('div');
        urlEl.className = 'sec-row-meta';
        urlEl.textContent = sub.urlMasked || '';
        main.appendChild(urlEl);

        var meta = document.createElement('div');
        meta.className = 'sec-row-meta';
        var updated = sub.lastUpdatedMs
            ? this.formatTime(sub.lastUpdatedMs)
            : this.T('security_page.proxy_sub_never', 'Never updated');
        meta.textContent = this.T('security_page.proxy_sub_nodes', 'Nodes: {n}', { n: (sub.nodeCount || 0) })
            + ' · ' + this.T('security_page.proxy_sub_updated', 'Updated {time}', { time: updated });
        main.appendChild(meta);

        if (sub.lastError) {
            var errEl = document.createElement('div');
            errEl.className = 'sec-row-err';
            errEl.textContent = this.T('security_page.proxy_sub_error', 'Last error: {error}', { error: sub.lastError });
            main.appendChild(errEl);
        }
        row.appendChild(main);

        var actions = document.createElement('div');
        actions.className = 'sec-row-actions';

        var refreshBtn = document.createElement('button');
        refreshBtn.type = 'button';
        refreshBtn.className = 'btn btn-secondary';
        refreshBtn.textContent = this.T('security_page.proxy_btn_refresh', 'Refresh');
        refreshBtn.addEventListener('click', function () { self.refreshSubscription(sub.id); });
        actions.appendChild(refreshBtn);

        var delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'btn btn-danger';
        delBtn.textContent = this.T('security_page.proxy_btn_delete', 'Delete');
        delBtn.addEventListener('click', function () { self.deleteSubscription(sub.id); });
        actions.appendChild(delBtn);

        row.appendChild(actions);
        return row;
    },

    // ---- nodes ----

    renderNodes: function (st) {
        var list = document.getElementById('pxNodeList');
        if (!list) return;
        while (list.firstChild) list.removeChild(list.firstChild);

        var manual = st.manualNodes || [];
        var subNodes = st.subscriptionNodes || [];
        var manualIds = {};
        var nodes = [];
        var i;
        for (i = 0; i < manual.length; i++) {
            manualIds[manual[i].id] = true;
            nodes.push(manual[i]);
        }
        for (i = 0; i < subNodes.length; i++) {
            nodes.push(subNodes[i]);
        }

        if (!nodes.length) {
            list.appendChild(this.emptyRow(this.T('security_page.proxy_nodes_empty', 'No nodes yet')));
            return;
        }

        var mode = st.mode || 'auto';
        var selectedId = st.selectedNodeId || '';
        for (i = 0; i < nodes.length; i++) {
            list.appendChild(this.buildNodeRow(nodes[i], mode, selectedId, !!manualIds[nodes[i].id]));
        }
    },

    buildNodeRow: function (node, mode, selectedId, isManual) {
        var self = this;
        var row = document.createElement('div');
        row.className = 'sec-row';

        var main = document.createElement('div');
        main.className = 'sec-row-main';

        var nameEl = document.createElement('div');
        nameEl.className = 'sec-row-name';
        nameEl.textContent = node.name || node.id || '';
        if (node.id && node.id === selectedId) {
            var tag = document.createElement('span');
            tag.className = 'sec-tag';
            tag.textContent = this.T('security_page.proxy_current_node', 'Current node');
            nameEl.appendChild(tag);
        }
        main.appendChild(nameEl);

        var meta = document.createElement('div');
        meta.className = 'sec-row-meta';
        var parts = [];
        if (node.protocol) parts.push(String(node.protocol));
        parts.push(String(node.server || '') + ':' + (node.port != null ? node.port : ''));
        parts.push(this.latencyText(node.lastLatencyMs));
        meta.textContent = parts.join(' · ');
        main.appendChild(meta);
        row.appendChild(main);

        var actions = document.createElement('div');
        actions.className = 'sec-row-actions';

        if (mode === 'manual' && node.id !== selectedId) {
            var useBtn = document.createElement('button');
            useBtn.type = 'button';
            useBtn.className = 'btn btn-secondary';
            useBtn.textContent = this.T('security_page.proxy_btn_select_node', 'Use this node');
            useBtn.addEventListener('click', function () { self.selectNode(node.id); });
            actions.appendChild(useBtn);
        }
        if (isManual) {
            var delBtn = document.createElement('button');
            delBtn.type = 'button';
            delBtn.className = 'btn btn-danger';
            delBtn.textContent = this.T('security_page.proxy_btn_delete_node', 'Delete');
            delBtn.addEventListener('click', function () { self.deleteNode(node.id); });
            actions.appendChild(delBtn);
        }
        if (actions.firstChild) row.appendChild(actions);
        return row;
    },

    latencyText: function (ms) {
        if (ms == null) return this.T('security_page.proxy_latency_none', 'Not tested');
        var v = Number(ms);
        if (isNaN(v) || v === -1) return this.T('security_page.proxy_latency_none', 'Not tested');
        if (v === -2) return this.T('security_page.proxy_latency_timeout', 'Timeout');
        if (v <= 0) return this.T('security_page.proxy_latency_failed', 'Unreachable');
        return this.T('security_page.proxy_latency_ms', '{n} ms', { n: v });
    },

    emptyRow: function (message) {
        var el = document.createElement('div');
        el.className = 'sec-empty';
        el.textContent = message || '';
        return el;
    },

    // ==================== Proxy actions ====================

    startProxy: function () {
        var self = this;
        if (this.proxyBusy) return;
        this.proxyBusy = true;
        this.postJson('/api/proxy/start', {}).then(function (res) {
            self.proxyBusy = false;
            if (res.ok) {
                self.toast(self.T('security_page.proxy_toast_started', 'Proxy started / reloaded'), 'success');
            } else {
                self.toast(self.T('security_page.proxy_toast_start_failed', 'Start failed: {error}', {
                    error: res.error || ('HTTP ' + res.status)
                }), 'error');
            }
            self.refreshProxy();
        });
    },

    stopProxy: function () {
        var self = this;
        if (this.proxyBusy) return;
        this.proxyBusy = true;
        this.postJson('/api/proxy/stop', {}).then(function (res) {
            self.proxyBusy = false;
            if (res.ok) {
                self.toast(self.T('security_page.proxy_toast_stopped', 'Proxy stopped'), 'success');
            } else {
                self.toast(self.T('security_page.proxy_toast_stop_failed', 'Stop failed: {error}', {
                    error: res.error || ('HTTP ' + res.status)
                }), 'error');
            }
            self.refreshProxy();
        });
    },

    setMode: function (mode) {
        var self = this;
        if (this.proxyBusy) return;
        this.proxyBusy = true;
        this.postJson('/api/proxy/select', { mode: mode }).then(function (res) {
            self.proxyBusy = false;
            if (res.ok) {
                self.toast(self.T('security_page.proxy_toast_mode_saved', 'Route mode switched to {mode}', {
                    mode: self.modeLabel(mode)
                }), 'success');
            } else {
                self.toast(self.T('security_page.proxy_toast_mode_failed', 'Switch failed: {error}', {
                    error: res.error || ('HTTP ' + res.status)
                }), 'error');
            }
            self.refreshProxy();
        });
    },

    selectNode: function (nodeId) {
        var self = this;
        if (!nodeId || this.proxyBusy) return;
        this.proxyBusy = true;
        this.postJson('/api/proxy/select', { mode: 'manual', nodeId: nodeId }).then(function (res) {
            self.proxyBusy = false;
            if (res.ok) {
                self.toast(self.T('security_page.proxy_toast_node_selected', 'Current node switched'), 'success');
            } else {
                self.toast(self.T('security_page.proxy_toast_node_failed', 'Node switch failed: {error}', {
                    error: res.error || ('HTTP ' + res.status)
                }), 'error');
            }
            self.refreshProxy();
        });
    },

    importNodes: function () {
        var self = this;
        if (this.proxyBusy) return;
        var el = document.getElementById('pxImportText');
        var text = el ? String(el.value || '') : '';
        if (!text.trim()) {
            this.toast(this.T('security_page.proxy_err_import_empty', 'Paste node content first'), 'error');
            return;
        }
        this.proxyBusy = true;
        this.postJson('/api/proxy/nodes', { text: text }).then(function (res) {
            self.proxyBusy = false;
            if (res.ok) {
                var added = (res.data && res.data.added != null) ? res.data.added : 0;
                self.toast(self.T('security_page.proxy_toast_nodes_added', 'Imported {n} node(s)', { n: added }), 'success');
                if (el) el.value = '';
            } else {
                self.toast(self.T('security_page.proxy_toast_import_failed', 'Import failed: {error}', {
                    error: res.error || ('HTTP ' + res.status)
                }), 'error');
            }
            self.refreshProxy();
        });
    },

    clearManualNodes: function () {
        var self = this;
        if (this.proxyBusy) return;
        if (!window.confirm(this.T('security_page.proxy_confirm_clear_manual',
                'Clear every manually imported node?'))) return;
        this.proxyBusy = true;
        this.deleteJson('/api/proxy/nodes', { clearAll: true }).then(function (res) {
            self.proxyBusy = false;
            if (res.ok) {
                self.toast(self.T('security_page.proxy_toast_manual_cleared', 'Manual nodes cleared'), 'success');
            } else {
                self.toast(self.T('security_page.proxy_toast_delete_failed', 'Delete failed: {error}', {
                    error: res.error || ('HTTP ' + res.status)
                }), 'error');
            }
            self.refreshProxy();
        });
    },

    deleteNode: function (nodeId) {
        var self = this;
        if (!nodeId || this.proxyBusy) return;
        if (!window.confirm(this.T('security_page.proxy_confirm_delete_node',
                'Delete this manual node?'))) return;
        this.proxyBusy = true;
        this.deleteJson('/api/proxy/nodes', { id: nodeId }).then(function (res) {
            self.proxyBusy = false;
            if (res.ok) {
                self.toast(self.T('security_page.proxy_toast_node_deleted', 'Node deleted'), 'success');
            } else {
                self.toast(self.T('security_page.proxy_toast_delete_failed', 'Delete failed: {error}', {
                    error: res.error || ('HTTP ' + res.status)
                }), 'error');
            }
            self.refreshProxy();
        });
    },

    addSubscription: function () {
        var self = this;
        if (this.proxyBusy) return;
        var nameEl = document.getElementById('pxSubName');
        var urlEl = document.getElementById('pxSubUrl');
        var name = nameEl ? String(nameEl.value || '').trim() : '';
        var url = urlEl ? String(urlEl.value || '').trim() : '';
        if (!url || (url.indexOf('http://') !== 0 && url.indexOf('https://') !== 0)) {
            this.toast(this.T('security_page.proxy_err_url_required',
                'Enter a subscription URL starting with http:// or https://'), 'error');
            return;
        }
        this.proxyBusy = true;
        this.postJson('/api/proxy/subscriptions', { name: name, url: url, refreshNow: true }).then(function (res) {
            self.proxyBusy = false;
            if (res.ok) {
                var data = res.data || {};
                if (data.refreshOk) {
                    self.toast(self.T('security_page.proxy_toast_sub_added', 'Subscription saved, fetched {n} node(s)', {
                        n: (data.refreshCount != null ? data.refreshCount : 0)
                    }), 'success');
                } else {
                    self.toast(self.T('security_page.proxy_toast_sub_added_failed',
                        'Subscription saved, but the fetch failed: {error}', {
                        error: data.refreshError || ('HTTP ' + res.status)
                    }), 'error');
                }
                if (nameEl) nameEl.value = '';
                if (urlEl) urlEl.value = '';
            } else {
                self.toast(self.T('security_page.proxy_toast_sub_failed', 'Adding the subscription failed: {error}', {
                    error: res.error || ('HTTP ' + res.status)
                }), 'error');
            }
            self.refreshProxy();
        });
    },

    refreshSubscriptions: function () {
        var self = this;
        if (this.proxyBusy) return;
        this.proxyBusy = true;
        this.postJson('/api/proxy/subscriptions/refresh', {}).then(function (res) {
            self.proxyBusy = false;
            if (res.ok) {
                self.toast(self.T('security_page.proxy_toast_sub_refreshed', 'Subscriptions refreshed'), 'success');
            } else {
                self.toast(self.T('security_page.proxy_toast_sub_refresh_failed', 'Refreshing subscriptions failed: {error}', {
                    error: res.error || ('HTTP ' + res.status)
                }), 'error');
            }
            self.refreshProxy();
        });
    },

    refreshSubscription: function (subId) {
        var self = this;
        if (!subId || this.proxyBusy) return;
        this.proxyBusy = true;
        this.postJson('/api/proxy/subscriptions/refresh', { id: subId }).then(function (res) {
            self.proxyBusy = false;
            if (res.ok) {
                self.toast(self.T('security_page.proxy_toast_sub_refreshed', 'Subscriptions refreshed'), 'success');
            } else {
                self.toast(self.T('security_page.proxy_toast_sub_refresh_failed', 'Refreshing subscriptions failed: {error}', {
                    error: res.error || ('HTTP ' + res.status)
                }), 'error');
            }
            self.refreshProxy();
        });
    },

    deleteSubscription: function (subId) {
        var self = this;
        if (!subId || this.proxyBusy) return;
        if (!window.confirm(this.T('security_page.proxy_confirm_delete_sub',
                'Delete this subscription and its nodes?'))) return;
        this.proxyBusy = true;
        this.deleteJson('/api/proxy/subscriptions', { id: subId }).then(function (res) {
            self.proxyBusy = false;
            if (res.ok) {
                self.toast(self.T('security_page.proxy_toast_sub_deleted', 'Subscription deleted'), 'success');
            } else {
                self.toast(self.T('security_page.proxy_toast_delete_failed', 'Delete failed: {error}', {
                    error: res.error || ('HTTP ' + res.status)
                }), 'error');
            }
            self.refreshProxy();
        });
    },

    testNodes: function () {
        var self = this;
        if (this.proxyBusy) return;
        this.proxyBusy = true;
        this.postJson('/api/proxy/test', { timeoutMs: 3000 }).then(function (res) {
            self.proxyBusy = false;
            if (res.ok) {
                self.toast(self.T('security_page.proxy_toast_test_done', 'Latency test finished'), 'success');
            } else {
                self.toast(self.T('security_page.proxy_toast_test_failed', 'Latency test failed: {error}', {
                    error: res.error || ('HTTP ' + res.status)
                }), 'error');
            }
            self.refreshProxy();
        });
    },

    saveRaw: function () {
        var self = this;
        if (this.proxyBusy) return;
        var el = document.getElementById('pxRawConfig');
        var config = el ? String(el.value || '') : '';
        this.proxyBusy = true;
        this.postJson('/api/proxy/raw', { config: config }).then(function (res) {
            self.proxyBusy = false;
            if (res.ok) {
                self.toast(self.T('security_page.proxy_raw_saved', 'Custom JSON saved'), 'success');
            } else {
                self.toast(self.T('security_page.proxy_toast_raw_failed', 'Save failed: {error}', {
                    error: res.error || ('HTTP ' + res.status)
                }), 'error');
            }
            self.refreshProxy();
        });
    }
};
