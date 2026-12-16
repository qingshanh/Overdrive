/**
 * Update Flow — disabled in this security-customised build.
 *
 * The previous implementation injected a "Check for Updates" link into
 * .sidebar-nav, called /api/update/check on every page and drove the in-app
 * installer (download → install → reconnect watch). This build hard-disables
 * in-app self-update (SecurityConfig.SELF_UPDATE_DISABLED), so the whole flow
 * collapses to a silent ES5 shim:
 *
 *   - no sidebar injection,
 *   - no network request of any kind (no /api/update/check, no /api/update/versions),
 *   - no passive checks, no version-drift watch, no modal,
 *   - every legacy entry point only shows a toast explaining that the in-app
 *     updater is disabled.
 *
 * ES5-only (Chrome 58 / Android 7.1 head-unit floor). No const/let, no arrow
 * functions, no template strings, no async/await, no spread.
 */
(function () {
    'use strict';

    var DISABLED_KEY = 'update.disabled_custom_build';
    var DISABLED_FALLBACK = '安全定制构建已禁用应用内更新';

    // Retained (never rendered, never requested) so UpdatePreviewI18nContractTest
    // keeps verifying the web i18n keys that UpdateApiHandler still returns in
    // /api/update/preview.
    var DEFAULT_INAPP_REASON = 'BYD clears the auto-start whitelist on every install. The in-car app prompts you to re-enable it; the webapp can\'t.';

    function legacyRecommendReason(preview) {
        var rawRecommendReason = (preview && preview.recommendInAppReason) || '';
        if (rawRecommendReason && rawRecommendReason !== DEFAULT_INAPP_REASON) {
            return rawRecommendReason;
        }
        return BYD.i18n.t('update.recommend_inapp_default');
    }

    function disabledMessage() {
        var v = (window.BYD && BYD.i18n && BYD.i18n.t) ? BYD.i18n.t(DISABLED_KEY) : null;
        if (v == null || v === DISABLED_KEY) return DISABLED_FALLBACK;
        return v;
    }

    function toast(message) {
        var text = message || disabledMessage();
        if (window.BYD && BYD.utils && BYD.utils.toast) {
            BYD.utils.toast(text, 'info');
            return;
        }
        if (window.BYD && BYD.core && BYD.core.toast) {
            BYD.core.toast(text, 'info');
            return;
        }
        if (window.console && console.log) console.log('[Update] ' + text);
    }

    function notifyDisabled() {
        toast(disabledMessage());
    }

    // Legacy global surface: pages that used to call these now only get a toast.
    window.OverdriveUpdateFlow = {
        open: notifyDisabled,
        openUpdateModal: notifyDisabled,
        checkForUpdates: notifyDisabled,
        startCheckFlow: notifyDisabled,
        close: function () {},
        // Kept reachable for a future re-enable; never called in this build.
        _legacyRecommendReason: legacyRecommendReason
    };
    window.openUpdateModal = notifyDisabled;
    window.checkForUpdates = notifyDisabled;
})();
