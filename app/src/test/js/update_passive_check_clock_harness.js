'use strict';

// Exercise the silent update-flow shim: it must not inject a sidebar entry,
// must not request /api/update/check (or any other endpoint) and every legacy
// entry point must only toast the "disabled in this build" message.
// Run with: node app/src/test/js/update_passive_check_clock_harness.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const source = fs.readFileSync(path.resolve(__dirname, '../../main/assets/web/shared/update-flow.js'), 'utf8');

function browser(requests, toasts) {
    let init;
    const sandbox = {
        document: {
            readyState: 'loading',
            addEventListener(type, callback) { if (type === 'DOMContentLoaded') init = callback; },
            createElement() { return {}; },
            head: { appendChild() {} },
            querySelector() { return null; },
            getElementById() { return null; }
        },
        BYD: {
            utils: {
                toast(message, type) { toasts.push({ message: message, type: type }); }
            },
            i18n: {
                t(key) {
                    return key === 'update.disabled_custom_build' ? 'in-app updates are disabled' : key;
                }
            }
        },
        fetch(url) {
            requests.push(url);
            return Promise.reject(new Error('unexpected request: ' + url));
        }
    };
    sandbox.window = sandbox;
    vm.runInNewContext(source, sandbox, { filename: 'update-flow.js' });
    return { sandbox: sandbox, init: init };
}

const requests = [];
const toasts = [];
const page = browser(requests, toasts);
if (page.init) page.init();

assert.deepStrictEqual(requests, [], 'loading the shim must not request anything');
assert.strictEqual(typeof page.sandbox.OverdriveUpdateFlow, 'object', 'legacy global surface exposed');
assert.strictEqual(typeof page.sandbox.OverdriveUpdateFlow.openUpdateModal, 'function');
assert.strictEqual(typeof page.sandbox.openUpdateModal, 'function');
assert.strictEqual(typeof page.sandbox.checkForUpdates, 'function');

page.sandbox.OverdriveUpdateFlow.checkForUpdates();
assert.deepStrictEqual(requests, [], 'legacy entry point must not request /api/update/check');
assert.strictEqual(toasts.length, 1, 'legacy entry point must toast');
assert.strictEqual(toasts[0].message, 'in-app updates are disabled');

page.sandbox.openUpdateModal();
assert.deepStrictEqual(requests, [], 'openUpdateModal must not request anything');
assert.strictEqual(toasts.length, 2, 'openUpdateModal must toast');

console.log('update_passive_check_clock_harness: all checks passed');
