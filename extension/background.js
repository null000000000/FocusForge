(function (root) {
  "use strict";

  if (!root.FocusForgeMatcher) {
    if (typeof importScripts === "function") {
      importScripts("matcher.js");
    } else if (typeof require === "function") {
      root.FocusForgeMatcher = require("./matcher.js");
    }
  }

  var API_BASE_URL = "http://127.0.0.1:48921";
  var ALARM_NAME = "focusforge-sync";
  var ALARM_PERIOD_MINUTES = 1;
  var STALE_SYNC_MS = 5000;
  var HEARTBEAT_INTERVAL_MS = 5000;
  var FETCH_TIMEOUT_MS = 1500;
  var STORAGE_KEYS = {
    POLICY: "focusforge_cached_policy",
    LAST_SYNC_MS: "focusforge_last_sync_ms"
  };

  function createDefaultInactivePolicy() {
    return {
      session_active: false,
      web_whitelist_only: false,
      web_rules: []
    };
  }

  function detectBrowser(nav) {
    var navigatorObj =
      nav !== undefined ? nav : typeof navigator !== "undefined" ? navigator : null;
    if (!navigatorObj) {
      return "Chromium";
    }

    if (typeof navigatorObj.brave !== "undefined") {
      return "Brave";
    }

    var brands =
      navigatorObj.userAgentData && Array.isArray(navigatorObj.userAgentData.brands)
        ? navigatorObj.userAgentData.brands
        : [];
    for (var i = 0; i < brands.length; i += 1) {
      var brandName = String(brands[i].brand || "").toLowerCase();
      if (brandName.indexOf("brave") !== -1) {
        return "Brave";
      }
      if (brandName.indexOf("edge") !== -1) {
        return "Edge";
      }
      if (brandName.indexOf("chrome") !== -1) {
        return "Chrome";
      }
    }

    var ua = typeof navigatorObj.userAgent === "string" ? navigatorObj.userAgent : "";
    if (ua.indexOf("Edg/") !== -1 || ua.indexOf("Edge/") !== -1) {
      return "Edge";
    }
    if (ua.indexOf("Brave") !== -1) {
      return "Brave";
    }
    if (ua.indexOf("Chrome/") !== -1) {
      return "Chrome";
    }

    return "Chromium";
  }

  function isPolicyExpired(policy, nowMs, options) {
    if (!policy || policy.session_active !== true) {
      return false;
    }
    var expireOnInvalid = !options || options.expireOnInvalid !== false;
    var referenceMs = typeof nowMs === "number" ? nowMs : Date.now();
    var endMs = Date.parse(policy.session_end_time_utc);
    if (!Number.isFinite(endMs)) {
      return expireOnInvalid;
    }
    return endMs <= referenceMs;
  }

  function pickFresherFallbackPolicy(stored, memPolicy, memSyncMs) {
    var storedPolicy = stored && stored.policy ? stored.policy : null;
    var storedSyncMs = stored && typeof stored.lastSyncMs === "number" ? stored.lastSyncMs : 0;

    if (!storedPolicy) {
      return memPolicy && memPolicy.session_active ? memPolicy : null;
    }
    if (!memPolicy || memSyncMs === 0) {
      return storedPolicy;
    }
    if (memSyncMs > storedSyncMs) {
      return memPolicy;
    }
    if (storedSyncMs > memSyncMs) {
      return storedPolicy;
    }

    var memGen = Date.parse(memPolicy.generated_at_utc);
    var storedGen = Date.parse(storedPolicy.generated_at_utc);
    if (Number.isFinite(memGen) && Number.isFinite(storedGen) && memGen !== storedGen) {
      return memGen > storedGen ? memPolicy : storedPolicy;
    }
    if (memPolicy.session_active && !storedPolicy.session_active) {
      return memPolicy;
    }
    return storedPolicy;
  }

  function resolveEffectivePolicy(cachedPolicy, nowMs) {
    if (cachedPolicy && cachedPolicy.session_active === true) {
      if (!isPolicyExpired(cachedPolicy, nowMs)) {
        return {
          policy: cachedPolicy,
          expired: false,
          fromCache: true
        };
      }
      var expiredPolicy = Object.assign({}, cachedPolicy, { session_active: false });
      return {
        policy: expiredPolicy,
        expired: true,
        fromCache: true
      };
    }

    return {
      policy: createDefaultInactivePolicy(),
      expired: false,
      fromCache: false
    };
  }

  function buildBlockedUrl(blockedPageUrl, targetUrl, decision, policy) {
    var base = blockedPageUrl || "blocked.html";
    var urlObj;
    try {
      urlObj = new URL(base);
    } catch (_err) {
      var params = new URLSearchParams();
      params.set("url", targetUrl || "");
      params.set("reason", (decision && decision.reason) || "WHITELIST_DEFAULT");
      params.set("end", (policy && policy.session_end_time_utc) || "");
      if (decision && decision.matchedRule && decision.matchedRule.pattern) {
        params.set("rule", decision.matchedRule.pattern);
      }
      return base + "?" + params.toString();
    }

    urlObj.searchParams.set("url", targetUrl || "");
    urlObj.searchParams.set("reason", (decision && decision.reason) || "WHITELIST_DEFAULT");
    urlObj.searchParams.set("end", (policy && policy.session_end_time_utc) || "");
    if (decision && decision.matchedRule && decision.matchedRule.pattern) {
      urlObj.searchParams.set("rule", decision.matchedRule.pattern);
    }
    return urlObj.toString();
  }

  function createExtensionController(options) {
    var opts = options || {};
    var chromeApi =
      opts.chromeApi !== undefined
        ? opts.chromeApi
        : typeof chrome !== "undefined"
          ? chrome
          : null;
    var hasAlarms = opts.hasAlarms !== false;
    var fetchFn =
      typeof opts.fetchFn === "function"
        ? opts.fetchFn
        : typeof fetch === "function"
          ? fetch.bind(globalThis)
          : null;
    var nowFn = typeof opts.nowFn === "function" ? opts.nowFn : function () { return Date.now(); };
    var matcher = opts.matcher || root.FocusForgeMatcher;

    var currentPolicy = createDefaultInactivePolicy();
    var lastPolicySource = "default";
    var lastSyncMs = 0;
    var lastAttemptMs = 0;
    var hasAttemptedSync = false;
    var syncInFlight = null;
    var pollTimerId = null;

    function getBlockedPageUrl() {
      if (chromeApi && chromeApi.runtime && typeof chromeApi.runtime.getURL === "function") {
        return chromeApi.runtime.getURL("blocked.html");
      }
      return "blocked.html";
    }

    async function fetchWithTimeout(url, fetchOptions) {
      if (typeof fetchFn !== "function") {
        throw new Error("fetch is unavailable");
      }
      var controller = typeof AbortController === "function" ? new AbortController() : null;
      var timeoutId = null;
      var mergedOptions = Object.assign({}, fetchOptions || {});
      if (controller) {
        mergedOptions.signal = controller.signal;
        timeoutId = setTimeout(function () {
          controller.abort();
        }, FETCH_TIMEOUT_MS);
      }
      try {
        return await fetchFn(url, mergedOptions);
      } finally {
        if (timeoutId !== null) {
          clearTimeout(timeoutId);
        }
      }
    }

    async function loadCachedStorage() {
      if (!chromeApi || !chromeApi.storage || !chromeApi.storage.local) {
        return { policy: null, lastSyncMs: 0 };
      }
      try {
        var result = await chromeApi.storage.local.get([
          STORAGE_KEYS.POLICY,
          STORAGE_KEYS.LAST_SYNC_MS
        ]);
        return {
          policy: (result && result[STORAGE_KEYS.POLICY]) || null,
          lastSyncMs:
            result && typeof result[STORAGE_KEYS.LAST_SYNC_MS] === "number"
              ? result[STORAGE_KEYS.LAST_SYNC_MS]
              : 0
        };
      } catch (_err) {
        return { policy: null, lastSyncMs: 0 };
      }
    }

    async function saveCachedStorage(policy, syncMs) {
      if (!chromeApi || !chromeApi.storage || !chromeApi.storage.local) {
        return;
      }
      try {
        var payload = {};
        payload[STORAGE_KEYS.POLICY] = policy;
        payload[STORAGE_KEYS.LAST_SYNC_MS] = syncMs;
        await chromeApi.storage.local.set(payload);
      } catch (_err) {
        // Ignore transient storage write errors
      }
    }

    async function redirectTabToBlocked(tabId, rawUrl, decision, policy) {
      var blockedUrl = buildBlockedUrl(getBlockedPageUrl(), rawUrl, decision, policy);
      if (chromeApi && chromeApi.tabs && typeof chromeApi.tabs.update === "function") {
        await chromeApi.tabs.update(tabId, { url: blockedUrl });
      }
      return blockedUrl;
    }

    async function sweepOpenTabs(policyToEnforce) {
      var activePolicy = policyToEnforce || currentPolicy;
      if (!activePolicy || !activePolicy.session_active) {
        return [];
      }
      if (!chromeApi || !chromeApi.tabs || typeof chromeApi.tabs.query !== "function") {
        return [];
      }

      var blockedPageUrl = getBlockedPageUrl();
      var tabs = (await chromeApi.tabs.query({})) || [];
      var redirected = [];

      for (var i = 0; i < tabs.length; i += 1) {
        var tab = tabs[i];
        if (!tab || tab.id === undefined || tab.id === null || tab.id < 0) {
          continue;
        }
        var targetUrl = tab.url || tab.pendingUrl;
        if (typeof targetUrl !== "string" || !targetUrl) {
          continue;
        }
        if (targetUrl.startsWith(blockedPageUrl)) {
          continue;
        }
        if (matcher.isExemptUrl(targetUrl).exempt) {
          continue;
        }

        var decision = matcher.evaluateUrl(targetUrl, activePolicy);
        if (!decision.allowed) {
          try {
            var blockedUrl = await redirectTabToBlocked(tab.id, targetUrl, decision, activePolicy);
            redirected.push({ tabId: tab.id, url: targetUrl, blockedUrl: blockedUrl, decision: decision });
          } catch (_err) {
            // Tab may have closed mid-sweep
          }
        }
      }

      return redirected;
    }

    async function syncPolicy(syncOpts) {
      if (syncInFlight) {
        return syncInFlight;
      }

      var shouldSweep = !syncOpts || syncOpts.sweep !== false;
      var forceSync = !syncOpts || syncOpts.force !== false;
      var checkNowMs = nowFn();
      var lastCheckMs = Math.max(lastSyncMs, lastAttemptMs);

      if (!forceSync && hasAttemptedSync && checkNowMs - lastCheckMs <= STALE_SYNC_MS) {
        return {
          ok: lastSyncMs > 0 && lastSyncMs >= lastAttemptMs,
          source: lastPolicySource,
          expired: false,
          throttled: true,
          policy: currentPolicy
        };
      }

      syncInFlight = (async function () {
        var nowMs = nowFn();
        var syncSucceeded = false;
        try {
          var fetchResultPromise = fetchWithTimeout(API_BASE_URL + "/policy", {
            method: "GET",
            cache: "no-store"
          }).then(
            function (res) {
              return { ok: true, res: res };
            },
            function (err) {
              return { ok: false, err: err };
            }
          );

          if (lastPolicySource === "default") {
            var preStored = await loadCachedStorage();
            var preResolved = resolveEffectivePolicy(preStored.policy, nowMs);
            if (preResolved.fromCache && !preResolved.expired) {
              currentPolicy = preResolved.policy;
              lastPolicySource = "cache";
            }
          }

          var fetchOutcome = await fetchResultPromise;
          if (!fetchOutcome.ok) {
            throw fetchOutcome.err;
          }
          var res = fetchOutcome.res;
          if (!res || !res.ok) {
            throw new Error("Policy HTTP error: " + (res ? res.status : "unknown"));
          }
          var fetchedPolicy = await res.json();
          if (!fetchedPolicy || typeof fetchedPolicy !== "object") {
            throw new Error("Invalid policy JSON");
          }

          var evalNowMs = nowFn();
          if (isPolicyExpired(fetchedPolicy, evalNowMs, { expireOnInvalid: false })) {
            fetchedPolicy = Object.assign({}, fetchedPolicy, { session_active: false });
          }

          currentPolicy = fetchedPolicy;
          lastPolicySource = "daemon";
          lastSyncMs = evalNowMs;
          syncSucceeded = true;
          await saveCachedStorage(currentPolicy, lastSyncMs);

          if (shouldSweep && currentPolicy.session_active) {
            await sweepOpenTabs(currentPolicy);
          }

          return {
            ok: true,
            source: "daemon",
            expired: false,
            policy: currentPolicy
          };
        } catch (_err) {
          var fallbackNowMs = nowFn();
          var stored = await loadCachedStorage();
          var candidateCache = pickFresherFallbackPolicy(stored, currentPolicy, lastSyncMs);
          var resolved = resolveEffectivePolicy(candidateCache, fallbackNowMs);
          currentPolicy = resolved.policy;
          lastPolicySource = resolved.fromCache ? "cache" : "default";

          if (resolved.expired && candidateCache) {
            await saveCachedStorage(
              currentPolicy,
              Math.max(stored.lastSyncMs || 0, lastSyncMs)
            );
          } else if (
            candidateCache &&
            resolved.policy.session_active &&
            lastSyncMs > (stored.lastSyncMs || 0)
          ) {
            await saveCachedStorage(currentPolicy, lastSyncMs);
          }

          if (shouldSweep && currentPolicy.session_active) {
            await sweepOpenTabs(currentPolicy);
          }

          return {
            ok: false,
            source: resolved.fromCache ? "cache" : "default",
            expired: resolved.expired,
            policy: currentPolicy
          };
        } finally {
          hasAttemptedSync = true;
          lastAttemptMs = syncSucceeded ? lastSyncMs : nowFn();
          syncInFlight = null;
        }
      })();

      return syncInFlight;
    }

    async function sendHeartbeat() {
      var manifestVersion = "0.1.0";
      if (chromeApi && chromeApi.runtime && typeof chromeApi.runtime.getManifest === "function") {
        var manifest = chromeApi.runtime.getManifest();
        if (manifest && manifest.version) {
          manifestVersion = manifest.version;
        }
      }

      var payload = {
        extension_id:
          (chromeApi && chromeApi.runtime && chromeApi.runtime.id) || "focusforge-extension",
        version: manifestVersion,
        browser: detectBrowser(),
        timestamp_utc: new Date(nowFn()).toISOString()
      };

      try {
        var res = await fetchWithTimeout(API_BASE_URL + "/heartbeat", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload)
        });
        if (!res || !res.ok) {
          return { ok: false, status: res ? res.status : 0 };
        }
        var data = await res.json();
        return { ok: true, data: data };
      } catch (err) {
        return { ok: false, error: err && err.message ? err.message : "network_error" };
      }
    }

    async function handleNavigation(tabId, rawUrl, frameId) {
      var effectiveFrameId = frameId === undefined ? 0 : frameId;
      if (
        effectiveFrameId !== 0 ||
        tabId === undefined ||
        tabId === null ||
        tabId < 0 ||
        typeof rawUrl !== "string" ||
        !rawUrl
      ) {
        return { action: "IGNORED" };
      }

      var blockedPageUrl = getBlockedPageUrl();
      if (rawUrl.startsWith(blockedPageUrl)) {
        return { action: "IGNORED_BLOCKED_PAGE" };
      }

      var exemptCheck = matcher.isExemptUrl(rawUrl);
      if (exemptCheck.exempt) {
        return { action: "ALLOWED", reason: exemptCheck.reason };
      }

      var nowMs = nowFn();
      var lastCheckMs = Math.max(lastSyncMs, lastAttemptMs);
      if (syncInFlight || !hasAttemptedSync || nowMs - lastCheckMs > STALE_SYNC_MS) {
        await syncPolicy({ sweep: false, force: false });
        nowMs = nowFn();
      }

      if (
        isPolicyExpired(currentPolicy, nowMs, {
          expireOnInvalid: lastPolicySource !== "daemon"
        })
      ) {
        currentPolicy = Object.assign({}, currentPolicy, { session_active: false });
        await saveCachedStorage(currentPolicy, lastSyncMs);
      }

      var decision = matcher.evaluateUrl(rawUrl, currentPolicy);
      if (!decision.allowed) {
        try {
          var blockedUrl = await redirectTabToBlocked(tabId, rawUrl, decision, currentPolicy);
          return {
            action: "REDIRECTED",
            blockedUrl: blockedUrl,
            decision: decision
          };
        } catch (err) {
          return {
            action: "IGNORED_TAB_CLOSED",
            decision: decision,
            error: err && err.message ? err.message : "tab_update_failed"
          };
        }
      }

      return {
        action: "ALLOWED",
        decision: decision
      };
    }

    async function ensureAlarm() {
      if (!hasAlarms || !chromeApi || !chromeApi.alarms || typeof chromeApi.alarms.create !== "function") {
        return;
      }
      try {
        if (typeof chromeApi.alarms.get === "function") {
          var existing = await chromeApi.alarms.get(ALARM_NAME);
          if (existing) {
            return;
          }
        }
        chromeApi.alarms.create(ALARM_NAME, { periodInMinutes: ALARM_PERIOD_MINUTES });
      } catch (_err) {
        // Ignore alarm setup errors in restricted test mocks
      }
    }

    async function handleAlarm(alarm) {
      if (!alarm || alarm.name !== ALARM_NAME) {
        return { handled: false };
      }
      var results = await Promise.all([syncPolicy({ sweep: true }), sendHeartbeat()]);
      return {
        handled: true,
        sync: results[0],
        heartbeat: results[1]
      };
    }

    function registerListeners(listenerOpts) {
      var cfg = listenerOpts || {};
      var enableInterval = cfg.enableInterval !== false;

      if (!chromeApi) {
        return;
      }

      if (chromeApi.runtime && chromeApi.runtime.onInstalled && chromeApi.runtime.onInstalled.addListener) {
        chromeApi.runtime.onInstalled.addListener(function () {
          void ensureAlarm();
          void syncPolicy({ sweep: true });
          void sendHeartbeat();
        });
      }

      if (chromeApi.runtime && chromeApi.runtime.onStartup && chromeApi.runtime.onStartup.addListener) {
        chromeApi.runtime.onStartup.addListener(function () {
          void ensureAlarm();
          void syncPolicy({ sweep: true });
          void sendHeartbeat();
        });
      }

      if (chromeApi.alarms && chromeApi.alarms.onAlarm && chromeApi.alarms.onAlarm.addListener) {
        chromeApi.alarms.onAlarm.addListener(function (alarm) {
          void handleAlarm(alarm);
        });
      }

      if (
        chromeApi.webNavigation &&
        chromeApi.webNavigation.onBeforeNavigate &&
        chromeApi.webNavigation.onBeforeNavigate.addListener
      ) {
        chromeApi.webNavigation.onBeforeNavigate.addListener(function (details) {
          if (details && details.frameId === 0) {
            void handleNavigation(details.tabId, details.url, details.frameId);
          }
        });
      }

      if (chromeApi.tabs && chromeApi.tabs.onUpdated && chromeApi.tabs.onUpdated.addListener) {
        chromeApi.tabs.onUpdated.addListener(function (tabId, changeInfo, tab) {
          var candidateUrl =
            (changeInfo && changeInfo.url) ||
            (changeInfo && changeInfo.status === "loading" && tab ? tab.url : null);
          if (candidateUrl) {
            void handleNavigation(tabId, candidateUrl, 0);
          }
        });
      }

      void ensureAlarm();
      void syncPolicy({ sweep: true });
      void sendHeartbeat();

      if (enableInterval && typeof setInterval === "function" && pollTimerId === null) {
        pollTimerId = setInterval(function () {
          void syncPolicy({ sweep: true });
          void sendHeartbeat();
        }, HEARTBEAT_INTERVAL_MS);
      }
    }

    function stopPolling() {
      if (pollTimerId !== null && typeof clearInterval === "function") {
        clearInterval(pollTimerId);
        pollTimerId = null;
      }
    }

    return {
      getCurrentPolicy: function () { return currentPolicy; },
      syncPolicy: syncPolicy,
      sendHeartbeat: sendHeartbeat,
      handleNavigation: handleNavigation,
      sweepOpenTabs: sweepOpenTabs,
      ensureAlarm: ensureAlarm,
      handleAlarm: handleAlarm,
      registerListeners: registerListeners,
      stopPolling: stopPolling
    };
  }

  if (typeof chrome !== "undefined" && chrome && chrome.runtime && chrome.runtime.id) {
    var runtimeController = createExtensionController({
      chromeApi: chrome,
      hasAlarms: Boolean(chrome.alarms)
    });
    runtimeController.registerListeners({ enableInterval: true });
  }

  var api = {
    API_BASE_URL: API_BASE_URL,
    ALARM_NAME: ALARM_NAME,
    ALARM_PERIOD_MINUTES: ALARM_PERIOD_MINUTES,
    STALE_SYNC_MS: STALE_SYNC_MS,
    HEARTBEAT_INTERVAL_MS: HEARTBEAT_INTERVAL_MS,
    FETCH_TIMEOUT_MS: FETCH_TIMEOUT_MS,
    STORAGE_KEYS: STORAGE_KEYS,
    detectBrowser: detectBrowser,
    isPolicyExpired: isPolicyExpired,
    resolveEffectivePolicy: resolveEffectivePolicy,
    buildBlockedUrl: buildBlockedUrl,
    createExtensionController: createExtensionController
  };

  if (root && typeof root === "object") {
    root.FocusForgeBackground = api;
  }

  if (typeof module === "object" && module !== null && typeof module.exports === "object") {
    module.exports = {
      API_BASE_URL,
      ALARM_NAME,
      ALARM_PERIOD_MINUTES,
      STALE_SYNC_MS,
      HEARTBEAT_INTERVAL_MS,
      FETCH_TIMEOUT_MS,
      STORAGE_KEYS,
      detectBrowser,
      isPolicyExpired,
      resolveEffectivePolicy,
      buildBlockedUrl,
      createExtensionController
    };
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
