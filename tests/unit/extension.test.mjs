import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import vm from "node:vm";

import matcherDefault, {
  evaluateUrl,
  normalizeHost,
  isExemptUrl,
  parseRulePattern,
  matchRule
} from "../../extension/matcher.js";

import backgroundDefault, {
  API_BASE_URL,
  ALARM_NAME,
  ALARM_PERIOD_MINUTES,
  STALE_SYNC_MS,
  STORAGE_KEYS,
  detectBrowser,
  isPolicyExpired,
  resolveEffectivePolicy,
  buildBlockedUrl,
  createExtensionController
} from "../../extension/background.js";

import blockedDefault, {
  parseBlockedParams,
  formatCountdown,
  formatReasonText
} from "../../extension/blocked.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, "..", "..");
const EXT_DIR = path.join(ROOT_DIR, "extension");
const require = createRequire(import.meta.url);

// ---------------------------------------------------------------------------
// 1. Cross-environment module interop (UMD + CJS + ESM)
// ---------------------------------------------------------------------------
test("module interop: matcher.js, background.js, blocked.js work via ESM named/default, CJS require, and globalThis", () => {
  const cjsMatcher = require("../../extension/matcher.js");
  const cjsBackground = require("../../extension/background.js");
  const cjsBlocked = require("../../extension/blocked.js");

  assert.equal(typeof evaluateUrl, "function");
  assert.equal(typeof matcherDefault.evaluateUrl, "function");
  assert.equal(typeof cjsMatcher.evaluateUrl, "function");
  assert.equal(typeof globalThis.FocusForgeMatcher.evaluateUrl, "function");

  assert.equal(typeof createExtensionController, "function");
  assert.equal(typeof backgroundDefault.createExtensionController, "function");
  assert.equal(typeof cjsBackground.createExtensionController, "function");
  assert.equal(typeof globalThis.FocusForgeBackground.createExtensionController, "function");

  assert.equal(typeof parseBlockedParams, "function");
  assert.equal(typeof blockedDefault.formatCountdown, "function");
  assert.equal(typeof cjsBlocked.parseBlockedParams, "function");
  assert.equal(typeof globalThis.FocusForgeBlocked.formatCountdown, "function");
});

// ---------------------------------------------------------------------------
// 2. Manifest V3 & CSP / R5 Guardrails
// ---------------------------------------------------------------------------
test("manifest.json: valid MV3 schema compatible with Brave/Chrome/Edge", () => {
  const manifestPath = path.join(EXT_DIR, "manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.name, "FocusForge");
  assert.ok(typeof manifest.version === "string" && manifest.version.length > 0);
  assert.deepEqual(manifest.permissions, ["tabs", "webNavigation", "storage", "alarms"]);
  assert.ok(manifest.host_permissions.includes("<all_urls>"));
  assert.ok(manifest.host_permissions.includes("http://127.0.0.1:48921/*"));
  assert.equal(manifest.background?.service_worker, "background.js");
  assert.equal(manifest.background?.type, undefined);
  assert.equal(manifest.browser_specific_settings, undefined);
  assert.equal(manifest.icons, undefined);
  assert.equal(
    manifest.content_security_policy?.extension_pages,
    "script-src 'self'; object-src 'self';"
  );
  assert.ok(fs.existsSync(path.join(EXT_DIR, manifest.background.service_worker)));
});

test("blocked.html & extension assets: strict MV3 CSP and zero R5 scope violations", () => {
  const html = fs.readFileSync(path.join(EXT_DIR, "blocked.html"), "utf8");
  const css = fs.readFileSync(path.join(EXT_DIR, "blocked.css"), "utf8");
  const jsFiles = ["matcher.js", "background.js", "blocked.js"].map((f) =>
    fs.readFileSync(path.join(EXT_DIR, f), "utf8")
  );

  // Zero inline <script> body
  const scriptTags = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  assert.equal(scriptTags.length, 1);
  assert.match(scriptTags[0][1], /\bsrc="blocked\.js"/i);
  assert.equal(scriptTags[0][2].trim(), "");

  // Zero inline style= or on*= attributes
  assert.equal(/\bon[a-z]+\s*=/i.test(html), false);
  assert.equal(/\bstyle\s*=/i.test(html), false);
  assert.match(html, /<link\s+rel="stylesheet"\s+href="blocked\.css"\s*>/i);
  assert.ok(fs.existsSync(path.join(EXT_DIR, "blocked.css")));
  assert.ok(fs.existsSync(path.join(EXT_DIR, "blocked.js")));

  // FocusForge strict monochrome theme colors
  assert.match(css, /#000000/i);
  assert.match(css, /#111111/i);
  assert.match(css, /#242424/i);
  assert.match(css, /#ffffff/i);

  // Ensure blocked.js uses textContent (no innerHTML XSS sink)
  assert.equal(/\.innerHTML\b/.test(jsFiles[2]), false);

  // R5 Non-Goals check across all extension files
  const combined = [html, css, ...jsFiles].join("\n").toLowerCase();
  const forbiddenTerms = [
    "pomodoro",
    "break interval",
    "calendar",
    "analytics",
    "telemetry",
    "cloud sync",
    "user account",
    "leaderboard",
    "streak"
  ];
  for (const term of forbiddenTerms) {
    assert.equal(combined.includes(term), false, `Unexpected R5 forbidden term: ${term}`);
  }
});

// ---------------------------------------------------------------------------
// 3. blocked.js Pure Helpers
// ---------------------------------------------------------------------------
test("blocked.js: parseBlockedParams & formatCountdown", () => {
  const parsed = parseBlockedParams(
    "?url=https%3A%2F%2Fyoutube.com%2Fwatch%3Fv%3D123&reason=RULE_BLOCK&end=2026-11-30T08%3A00%3A00Z&rule=youtube.com"
  );
  assert.deepEqual(parsed, {
    url: "https://youtube.com/watch?v=123",
    reason: "RULE_BLOCK",
    end: "2026-11-30T08:00:00Z",
    rule: "youtube.com"
  });

  const defaults = parseBlockedParams("");
  assert.deepEqual(defaults, {
    url: "",
    reason: "WHITELIST_DEFAULT",
    end: "",
    rule: ""
  });

  assert.equal(formatCountdown(0), "00:00:00");
  assert.equal(formatCountdown(-5000), "00:00:00");
  assert.equal(formatCountdown(Number.NaN), "00:00:00");
  assert.equal(formatCountdown(65_000), "00:01:05");
  assert.equal(formatCountdown((2 * 3600 + 15 * 60 + 9) * 1000), "02:15:09");
  assert.equal(formatCountdown(26 * 3600 * 1000), "26:00:00");
});

// ---------------------------------------------------------------------------
// 4. matcher.js Full Specification Matrix
// ---------------------------------------------------------------------------
test("matcher.js: inactive or missing session allows all URLs", () => {
  assert.deepEqual(evaluateUrl("https://youtube.com", null), {
    allowed: true,
    reason: "NO_ACTIVE_SESSION",
    matchedRule: null
  });
  assert.deepEqual(
    evaluateUrl("https://reddit.com", {
      session_active: false,
      web_whitelist_only: true,
      web_rules: [{ id: 1, pattern: "*.*", rule_type: "BLOCK" }]
    }),
    {
      allowed: true,
      reason: "NO_ACTIVE_SESSION",
      matchedRule: null
    }
  );
});

test("matcher.js: exempts internal schemes and loopback API port 48921 only, fails closed on invalid URLs and port :0", () => {
  const strictPolicy = {
    session_active: true,
    web_whitelist_only: true,
    web_rules: []
  };

  const exemptUrls = [
    "chrome-extension://abcdefghijklmnop/blocked.html",
    "about:blank",
    "devtools://devtools/bundled/inspector.html",
    "chrome://extensions",
    "brave://extensions",
    "edge://extensions",
    "file:///C:/Users/null/notes.html",
    "view-source:about:blank",
    "view-source:http://127.0.0.1:48921/policy",
    "data:text/html,<h1>Hi</h1>",
    "blob:https://example.com/123",
    "javascript:void(0)",
    "http://127.0.0.1:48921/policy",
    "http://localhost:48921/status",
    "http://localhost.:48921/status"
  ];

  for (const url of exemptUrls) {
    const res = evaluateUrl(url, strictPolicy);
    assert.equal(res.allowed, true, `Expected exempt URL to be allowed: ${String(url)}`);
    assert.match(res.reason, /^EXEMPT_/);
  }

  // Invalid URLs and port :0 MUST fail closed (matching web_matcher.py INVALID_URL)
  const permissiveActivePolicy = {
    session_active: true,
    web_whitelist_only: false,
    web_rules: [{ id: 1, pattern: "*.*", rule_type: "ALLOW" }]
  };
  const invalidUrls = [
    "",
    "   ",
    null,
    "not a valid url",
    "http://",
    "http://[::1",
    "http://github.com:abc/",
    "http://github.com:99999/",
    "http://github.com:/",
    "http://github.com:0/",
    "http://github.com:00/",
    "https://github.com:0/path",
    "http://[::1]:0/",
    "http:///path",
    "http://exa mple.com/",
    "view-source:",
    "view-source:   ",
    "view-source:view-source:",
    "view-source:http://github.com:0/"
  ];
  for (const badUrl of invalidUrls) {
    assert.equal(isExemptUrl(badUrl).exempt, false, `Invalid URL must not be exempt: ${String(badUrl)}`);
    const res = evaluateUrl(badUrl, permissiveActivePolicy);
    assert.equal(res.allowed, false, `Expected invalid URL to fail closed: ${String(badUrl)}`);
    assert.equal(res.reason, "INVALID_URL");
  }

  // Inactive session still allows even empty URL
  assert.deepEqual(evaluateUrl("", { session_active: false, web_whitelist_only: true, web_rules: [] }), {
    allowed: true,
    reason: "NO_ACTIVE_SESSION",
    matchedRule: null
  });

  assert.equal(isExemptUrl("chrome://extensions").isExtensionsPage, true);
  assert.equal(isExemptUrl("brave://extensions").isExtensionsPage, true);
  assert.equal(isExemptUrl("edge://extensions").isExtensionsPage, true);

  // Other loopback ports (e.g. local dev server) MUST NOT be exempt
  const devServer = evaluateUrl("http://localhost:3000/dashboard", strictPolicy);
  assert.equal(devServer.allowed, false);
  assert.equal(devServer.reason, "WHITELIST_DEFAULT");

  const otherPort = evaluateUrl("http://127.0.0.1:8080/", strictPolicy);
  assert.equal(otherPort.allowed, false);
  assert.equal(otherPort.reason, "WHITELIST_DEFAULT");
});

test("matcher.js: host normalization, www. vs www2., and bare trailing slash rule", () => {
  assert.equal(normalizeHost("WWW.GitHub.COM"), "github.com");
  assert.equal(normalizeHost("www2.example.com"), "www2.example.com");
  assert.equal(normalizeHost("www.com"), "www.com");

  const bareSlashRule = parseRulePattern("https://www.github.com/#readme");
  assert.equal(bareSlashRule.kind, "DOMAIN");
  assert.equal(bareSlashRule.host, "github.com");
  assert.equal(bareSlashRule.specificity, 200);

  const policy = {
    session_active: true,
    web_whitelist_only: true,
    web_rules: [
      { id: 1, pattern: "https://www.github.com/", rule_type: "ALLOW" },
      { id: 2, pattern: "gist.github.com", rule_type: "BLOCK" },
      { id: 3, pattern: "www2.example.com", rule_type: "ALLOW" }
    ]
  };

  // Bare trailing slash ALLOW (200) must NOT override gist.github.com BLOCK (300)
  assert.equal(evaluateUrl("HTTPS://WWW.GitHub.COM/user/repo", policy).allowed, true);
  assert.equal(evaluateUrl("https://gist.github.com/abc", policy).allowed, false);
  assert.equal(evaluateUrl("https://evil-github.com/", policy).allowed, false);

  // www2. is preserved, not stripped to example.com
  assert.equal(evaluateUrl("https://www2.example.com/", policy).allowed, true);
  assert.equal(evaluateUrl("https://example.com/", policy).allowed, false);
});

test("matcher.js: specificity hierarchy, wildcard subdomains, path boundaries, and query params", () => {
  const wildcardRule = parseRulePattern("*.example.com");
  assert.equal(wildcardRule.kind, "WILDCARD_SUBDOMAIN");
  assert.equal(wildcardRule.specificity, 290);

  const pathRule = parseRulePattern("example.com/path");
  assert.equal(pathRule.specificity, 1205);

  const queryRule = parseRulePattern("youtube.com/watch?v=123");
  assert.equal(queryRule.specificity, 1212);

  const policy = {
    session_active: true,
    web_whitelist_only: false,
    web_rules: [
      { id: 1, pattern: "*.*", rule_type: "BLOCK" },
      { id: 2, pattern: "example.com", rule_type: "ALLOW" },
      { id: 3, pattern: "*.example.com", rule_type: "BLOCK" },
      { id: 4, pattern: "docs.example.com", rule_type: "ALLOW" },
      { id: 5, pattern: "example.com/docs", rule_type: "BLOCK" },
      { id: 6, pattern: "youtube.com/watch?v=123", rule_type: "ALLOW" }
    ]
  };

  // Bare example.com matches domain ALLOW (200), NOT *.example.com (290)
  assert.equal(evaluateUrl("https://example.com/home", policy).allowed, true);
  // api.example.com matches *.example.com BLOCK (290) > example.com ALLOW (200)
  assert.equal(evaluateUrl("https://api.example.com/", policy).allowed, false);
  // docs.example.com matches exact subdomain ALLOW (300) > *.example.com BLOCK (290)
  assert.equal(evaluateUrl("https://docs.example.com/guide", policy).allowed, true);

  // Path segment boundary: /docs matches /docs and /docs/intro, NOT /docs-other
  assert.equal(evaluateUrl("https://example.com/docs", policy).allowed, false);
  assert.equal(evaluateUrl("https://example.com/docs/intro", policy).allowed, false);
  assert.equal(evaluateUrl("https://example.com/docs-other", policy).allowed, true);
  // Case preservation on path
  assert.equal(evaluateUrl("https://example.com/Docs", policy).allowed, true);

  // Query containment: ?v=123 matches regardless of param order, rejects ?v=1234
  assert.equal(evaluateUrl("https://www.youtube.com/watch?t=45&v=123", policy).allowed, true);
  assert.equal(evaluateUrl("https://youtube.com/watch?v=1234", policy).allowed, false);
  assert.equal(evaluateUrl("https://youtube.com/watch?other_v=123", policy).allowed, false);
});

test("matcher.js: tie-break BLOCK beats ALLOW and whitelist/blacklist fallbacks", () => {
  const tiePolicy = {
    session_active: true,
    web_whitelist_only: false,
    web_rules: [
      { id: 1, pattern: "reddit.com", rule_type: "ALLOW" },
      { id: 2, pattern: "reddit.com", rule_type: "BLOCK" }
    ]
  };
  const tieRes = evaluateUrl("https://www.reddit.com/r/netsec", tiePolicy);
  assert.equal(tieRes.allowed, false);
  assert.equal(tieRes.reason, "RULE_BLOCK");

  const blacklistFallback = evaluateUrl("https://news.ycombinator.com", tiePolicy);
  assert.equal(blacklistFallback.allowed, true);
  assert.equal(blacklistFallback.reason, "BLACKLIST_DEFAULT");

  const whitelistFallback = evaluateUrl("https://news.ycombinator.com", {
    session_active: true,
    web_whitelist_only: true,
    web_rules: [{ id: 1, pattern: "github.com", rule_type: "ALLOW" }]
  });
  assert.equal(whitelistFallback.allowed, false);
  assert.equal(whitelistFallback.reason, "WHITELIST_DEFAULT");
});

test("matcher.js: validates sample PolicySnapshot from PROJECT.md §2", () => {
  const samplePolicySnapshot = {
    schema_version: 1,
    generated_at_utc: "2026-11-30T05:00:05Z",
    session_active: true,
    session_id: 12,
    session_end_time_utc: "2026-11-30T08:00:00Z",
    remaining_seconds: 10795,
    lock_type: "TIMER",
    profile_id: 1,
    profile_name: "Default Deep Work",
    app_enforcement_mode: "MINIMIZE",
    web_whitelist_only: true,
    web_rules: [
      { id: 1, pattern: "github.com", rule_type: "ALLOW" },
      { id: 2, pattern: "docs.github.com", rule_type: "ALLOW" },
      { id: 3, pattern: "developer.mozilla.org", rule_type: "ALLOW" },
      { id: 4, pattern: "stackoverflow.com", rule_type: "ALLOW" },
      { id: 5, pattern: "portswigger.net", rule_type: "ALLOW" },
      { id: 6, pattern: "academy.hackthebox.com", rule_type: "ALLOW" },
      { id: 7, pattern: "tryhackme.com", rule_type: "ALLOW" }
    ]
  };

  assert.equal(evaluateUrl("https://github.com/focusforge", samplePolicySnapshot).allowed, true);
  assert.equal(evaluateUrl("https://academy.hackthebox.com/modules", samplePolicySnapshot).allowed, true);
  assert.equal(evaluateUrl("https://x.com/home", samplePolicySnapshot).allowed, false);
  assert.equal(matchRule("https://portswigger.net/web-security", parseRulePattern("portswigger.net")), true);
});

// ---------------------------------------------------------------------------
// 5. background.js Pure Helpers & Controller (Mocked chrome.* + fetch)
// ---------------------------------------------------------------------------
function createMockChrome({ initialStorage = {}, initialTabs = [] } = {}) {
  const store = { ...initialStorage };
  const tabs = initialTabs.map((t) => ({ ...t }));
  const tabUpdates = [];
  const createdAlarms = [];
  const listeners = {
    onInstalled: [],
    onStartup: [],
    onAlarm: [],
    onBeforeNavigate: [],
    onTabUpdated: []
  };

  const chromeApi = {
    runtime: {
      id: "mock-focusforge-ext-id",
      getManifest: () => ({ version: "0.1.0" }),
      getURL: (rel) => `chrome-extension://mock-focusforge-ext-id/${rel}`,
      onInstalled: { addListener: (fn) => listeners.onInstalled.push(fn) },
      onStartup: { addListener: (fn) => listeners.onStartup.push(fn) }
    },
    storage: {
      local: {
        get: async (keys) => {
          const list = Array.isArray(keys) ? keys : [keys];
          const out = {};
          for (const k of list) {
            if (k in store) out[k] = store[k];
          }
          return out;
        },
        set: async (items) => {
          Object.assign(store, items);
        }
      }
    },
    tabs: {
      query: async () => tabs.map((t) => ({ ...t })),
      update: async (tabId, props) => {
        tabUpdates.push({ tabId, ...props });
        const found = tabs.find((t) => t.id === tabId);
        if (found && props.url) found.url = props.url;
        return found || { id: tabId, ...props };
      },
      onUpdated: { addListener: (fn) => listeners.onTabUpdated.push(fn) }
    },
    webNavigation: {
      onBeforeNavigate: { addListener: (fn) => listeners.onBeforeNavigate.push(fn) }
    },
    alarms: {
      get: async (name) => createdAlarms.find((a) => a.name === name) || null,
      create: (name, info) => {
        createdAlarms.push({ name, ...info });
      },
      onAlarm: { addListener: (fn) => listeners.onAlarm.push(fn) }
    }
  };

  return { chromeApi, store, tabs, tabUpdates, createdAlarms, listeners };
}

test("background.js: pure helpers (detectBrowser, isPolicyExpired, resolveEffectivePolicy, buildBlockedUrl)", () => {
  assert.equal(detectBrowser({ userAgent: "Mozilla/5.0 Chrome/120.0 Edg/120.0" }), "Edge");
  assert.equal(detectBrowser({ brave: {}, userAgent: "Mozilla/5.0 Chrome/120.0" }), "Brave");
  assert.equal(
    detectBrowser({ userAgentData: { brands: [{ brand: "Brave" }] }, userAgent: "" }),
    "Brave"
  );
  assert.equal(detectBrowser({ userAgent: "Mozilla/5.0 Chrome/120.0 Safari/537.36" }), "Chrome");
  assert.equal(detectBrowser(null), "Chromium");

  const now = Date.parse("2026-11-30T06:00:00Z");
  assert.equal(
    isPolicyExpired({ session_active: true, session_end_time_utc: "2026-11-30T07:00:00Z" }, now),
    false
  );
  assert.equal(
    isPolicyExpired({ session_active: true, session_end_time_utc: "2026-11-30T06:00:00Z" }, now),
    true
  );
  assert.equal(
    isPolicyExpired({ session_active: true, session_end_time_utc: "invalid-date" }, now),
    true
  );
  assert.equal(isPolicyExpired({ session_active: false }, now), false);

  const validCached = {
    session_active: true,
    session_end_time_utc: "2026-11-30T08:00:00Z",
    web_whitelist_only: true,
    web_rules: [{ id: 1, pattern: "github.com", rule_type: "ALLOW" }]
  };
  const kept = resolveEffectivePolicy(validCached, now);
  assert.equal(kept.expired, false);
  assert.equal(kept.fromCache, true);
  assert.equal(kept.policy.session_active, true);

  const expiredResolved = resolveEffectivePolicy(
    { ...validCached, session_end_time_utc: "2026-11-30T05:00:00Z" },
    now
  );
  assert.equal(expiredResolved.expired, true);
  assert.equal(expiredResolved.policy.session_active, false);

  const blockedUrl = buildBlockedUrl(
    "chrome-extension://abc/blocked.html",
    "https://youtube.com/watch?v=1",
    { reason: "RULE_BLOCK", matchedRule: { pattern: "youtube.com" } },
    validCached
  );
  const parsedBlocked = new URL(blockedUrl);
  assert.equal(parsedBlocked.searchParams.get("url"), "https://youtube.com/watch?v=1");
  assert.equal(parsedBlocked.searchParams.get("reason"), "RULE_BLOCK");
  assert.equal(parsedBlocked.searchParams.get("end"), "2026-11-30T08:00:00Z");
  assert.equal(parsedBlocked.searchParams.get("rule"), "youtube.com");
});

test("background.js: syncPolicy fetches policy, caches to storage.local, and sweeps open tabs", async () => {
  const nowMs = Date.parse("2026-11-30T06:00:00Z");
  const { chromeApi, store, tabUpdates } = createMockChrome({
    initialTabs: [
      { id: 1, url: "https://github.com/openai" },
      { id: 2, url: "https://youtube.com/watch?v=abc" },
      { id: 3, url: "chrome://extensions" },
      { id: 4, url: "chrome-extension://mock-focusforge-ext-id/blocked.html?url=x" }
    ]
  });

  const activePolicy = {
    schema_version: 1,
    session_active: true,
    session_end_time_utc: "2026-11-30T08:00:00Z",
    web_whitelist_only: true,
    web_rules: [{ id: 1, pattern: "github.com", rule_type: "ALLOW" }]
  };

  const fetchCalls = [];
  const controller = createExtensionController({
    chromeApi,
    nowFn: () => nowMs,
    fetchFn: async (url, opts) => {
      fetchCalls.push({ url, opts });
      return {
        ok: true,
        status: 200,
        json: async () => activePolicy
      };
    }
  });

  const result = await controller.syncPolicy();
  assert.equal(result.ok, true);
  assert.equal(result.source, "daemon");
  assert.equal(fetchCalls[0].url, `${API_BASE_URL}/policy`);
  assert.deepEqual(store[STORAGE_KEYS.POLICY], activePolicy);
  assert.equal(store[STORAGE_KEYS.LAST_SYNC_MS], nowMs);

  // Only tab 2 (youtube.com) should be redirected
  assert.equal(tabUpdates.length, 1);
  assert.equal(tabUpdates[0].tabId, 2);
  assert.ok(
    tabUpdates[0].url.startsWith("chrome-extension://mock-focusforge-ext-id/blocked.html?")
  );
});

test("background.js: sendHeartbeat sends expected payload and tolerates offline daemon", async () => {
  const nowMs = Date.parse("2026-11-30T06:00:00Z");
  const { chromeApi } = createMockChrome();
  const requests = [];

  const onlineController = createExtensionController({
    chromeApi,
    nowFn: () => nowMs,
    fetchFn: async (url, opts) => {
      requests.push({ url, opts });
      return {
        ok: true,
        status: 200,
        json: async () => ({
          ok: true,
          session_active: false,
          server_time_utc: "2026-11-30T06:00:00Z"
        })
      };
    }
  });

  const hbOk = await onlineController.sendHeartbeat();
  assert.equal(hbOk.ok, true);
  assert.equal(requests[0].url, `${API_BASE_URL}/heartbeat`);
  assert.equal(requests[0].opts.method, "POST");
  const body = JSON.parse(requests[0].opts.body);
  assert.equal(body.extension_id, "mock-focusforge-ext-id");
  assert.equal(body.version, "0.1.0");
  assert.equal(typeof body.browser, "string");
  assert.equal(body.timestamp_utc, "2026-11-30T06:00:00.000Z");

  const offlineController = createExtensionController({
    chromeApi,
    nowFn: () => nowMs,
    fetchFn: async () => {
      throw new Error("connect ECONNREFUSED 127.0.0.1:48921");
    }
  });

  const hbFail = await offlineController.sendHeartbeat();
  assert.equal(hbFail.ok, false);
  assert.match(hbFail.error, /ECONNREFUSED/);
});

test("background.js: handleNavigation enforces frameId === 0, anti-loop guard, and stale refresh", async () => {
  let nowMs = Date.parse("2026-11-30T06:00:00Z");
  const { chromeApi, tabUpdates } = createMockChrome();
  let fetchCount = 0;

  const controller = createExtensionController({
    chromeApi,
    nowFn: () => nowMs,
    fetchFn: async () => {
      fetchCount += 1;
      return {
        ok: true,
        status: 200,
        json: async () => ({
          session_active: true,
          session_end_time_utc: "2026-11-30T08:00:00Z",
          web_whitelist_only: true,
          web_rules: [{ id: 1, pattern: "github.com", rule_type: "ALLOW" }]
        })
      };
    }
  });

  // Sub-frame (iframe) must be ignored even if URL is non-whitelisted
  const iframeRes = await controller.handleNavigation(10, "https://youtube.com/embed/xyz", 1);
  assert.equal(iframeRes.action, "IGNORED");
  assert.equal(tabUpdates.length, 0);

  // Blocked page anti-loop guard
  const loopRes = await controller.handleNavigation(
    10,
    "chrome-extension://mock-focusforge-ext-id/blocked.html?url=https://youtube.com",
    0
  );
  assert.equal(loopRes.action, "IGNORED_BLOCKED_PAGE");

  // Main-frame allowed navigation triggers initial sync
  const allowRes = await controller.handleNavigation(10, "https://github.com/org/repo", 0);
  assert.equal(allowRes.action, "ALLOWED");
  assert.equal(fetchCount, 1);

  // Within STALE_SYNC_MS: uses cached policy without refetch
  nowMs += STALE_SYNC_MS - 1000;
  const blockRes = await controller.handleNavigation(10, "https://reddit.com", 0);
  assert.equal(blockRes.action, "REDIRECTED");
  assert.equal(fetchCount, 1);
  assert.equal(tabUpdates.length, 1);
  assert.ok(tabUpdates[0].url.includes("reason=WHITELIST_DEFAULT"));

  // Past STALE_SYNC_MS: refreshes policy
  nowMs += 2000;
  await controller.handleNavigation(10, "https://github.com", 0);
  assert.equal(fetchCount, 2);
});

test("background.js: fail-closed storage.local cache when daemon is unreachable and expires cleanly after end time", async () => {
  let nowMs = Date.parse("2026-11-30T06:00:00Z");
  const cachedPolicy = {
    session_active: true,
    session_end_time_utc: "2026-11-30T07:00:00Z",
    web_whitelist_only: true,
    web_rules: [{ id: 1, pattern: "github.com", rule_type: "ALLOW" }]
  };

  const { chromeApi, store, tabUpdates } = createMockChrome({
    initialStorage: {
      [STORAGE_KEYS.POLICY]: cachedPolicy,
      [STORAGE_KEYS.LAST_SYNC_MS]: nowMs - 10_000
    }
  });

  const controller = createExtensionController({
    chromeApi,
    nowFn: () => nowMs,
    fetchFn: async () => {
      throw new Error("ECONNREFUSED");
    }
  });

  // Before session_end_time_utc: MUST enforce fail-closed from cached policy
  const failClosedRes = await controller.handleNavigation(5, "https://twitter.com", 0);
  assert.equal(failClosedRes.action, "REDIRECTED");
  assert.equal(tabUpdates.length, 1);

  // Advance past session_end_time_utc while daemon remains offline -> MUST expire and allow
  nowMs = Date.parse("2026-11-30T07:00:01Z");
  const expiredRes = await controller.handleNavigation(5, "https://twitter.com", 0);
  assert.equal(expiredRes.action, "ALLOWED");
  assert.equal(expiredRes.decision.reason, "NO_ACTIVE_SESSION");
  assert.equal(store[STORAGE_KEYS.POLICY].session_active, false);
});

test("background.js: alarms.onAlarm triggers sync and heartbeat, registerListeners binds MV3 events", async () => {
  const nowMs = Date.parse("2026-11-30T06:00:00Z");
  const { chromeApi, createdAlarms, listeners } = createMockChrome();
  const endpointsHit = [];

  const controller = createExtensionController({
    chromeApi,
    nowFn: () => nowMs,
    fetchFn: async (url) => {
      endpointsHit.push(url);
      if (url.endsWith("/policy")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ session_active: false, web_whitelist_only: true, web_rules: [] })
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({ ok: true, session_active: false, server_time_utc: "2026-11-30T06:00:00Z" })
      };
    }
  });

  controller.registerListeners({ enableInterval: false });
  await new Promise((r) => setTimeout(r, 10));

  assert.equal(listeners.onInstalled.length, 1);
  assert.equal(listeners.onStartup.length, 1);
  assert.equal(listeners.onAlarm.length, 1);
  assert.equal(listeners.onBeforeNavigate.length, 1);
  assert.equal(listeners.onTabUpdated.length, 1);
  assert.equal(createdAlarms.length, 1);
  assert.equal(createdAlarms[0].name, ALARM_NAME);
  assert.equal(createdAlarms[0].periodInMinutes, ALARM_PERIOD_MINUTES);

  endpointsHit.length = 0;
  const alarmRes = await controller.handleAlarm({ name: ALARM_NAME });
  assert.equal(alarmRes.handled, true);
  assert.ok(endpointsHit.includes(`${API_BASE_URL}/policy`));
  assert.ok(endpointsHit.includes(`${API_BASE_URL}/heartbeat`));

  const ignoredAlarm = await controller.handleAlarm({ name: "other-alarm" });
  assert.equal(ignoredAlarm.handled, false);
});

// ---------------------------------------------------------------------------
// 6. Iteration 2 Remediation Regression Tests
// ---------------------------------------------------------------------------
test("matcher.js regression: unwraps view-source:http(s):// so blocked sites cannot bypass", () => {
  const policy = {
    session_active: true,
    web_whitelist_only: true,
    web_rules: [
      { id: 1, pattern: "github.com", rule_type: "ALLOW" },
      { id: 2, pattern: "github.com/trending", rule_type: "BLOCK" }
    ]
  };

  const ytBlocked = evaluateUrl("view-source:https://youtube.com", policy);
  assert.equal(ytBlocked.allowed, false);
  assert.equal(ytBlocked.reason, "WHITELIST_DEFAULT");

  const ghAllowed = evaluateUrl("VIEW-SOURCE:https://github.com/org", policy);
  assert.equal(ghAllowed.allowed, true);
  assert.equal(ghAllowed.reason, "RULE_ALLOW");

  const ghTrendingBlocked = evaluateUrl("view-source: https://github.com/trending", policy);
  assert.equal(ghTrendingBlocked.allowed, false);
  assert.equal(ghTrendingBlocked.reason, "RULE_BLOCK");
});

test("matcher.js regression: *.www.example.com normalizes base host to example.com (290) and invalid wildcards/schemes return null", () => {
  const wwwWildcard = parseRulePattern("*.www.example.com");
  assert.equal(wwwWildcard.kind, "WILDCARD_SUBDOMAIN");
  assert.equal(wwwWildcard.host, "example.com");
  assert.equal(wwwWildcard.specificity, 290);

  const policy = {
    session_active: true,
    web_whitelist_only: true,
    web_rules: [{ id: 1, pattern: "*.www.example.com", rule_type: "ALLOW" }]
  };
  assert.equal(evaluateUrl("https://docs.example.com/", policy).allowed, true);
  assert.equal(evaluateUrl("https://sub.www.example.com/", policy).allowed, true);
  assert.equal(evaluateUrl("https://www.example.com/", policy).allowed, false);
  assert.equal(evaluateUrl("https://example.com/", policy).allowed, false);

  // Invalid wildcards and non-http(s) schemes must be rejected (null)
  assert.equal(parseRulePattern("*.192.168.1.1"), null);
  assert.equal(parseRulePattern("foo*.com"), null);
  assert.equal(parseRulePattern("sub.*.example.com"), null);
  assert.equal(parseRulePattern("example.*"), null);
  assert.equal(parseRulePattern("ftp://example.com"), null);
  assert.equal(parseRulePattern("chrome://extensions"), null);

  // Path/query containing :// after / or ? remains valid
  const redirRule = parseRulePattern("example.com/redirect?to=https://other.com");
  assert.notEqual(redirRule, null);
  assert.equal(redirRule.host, "example.com");
});

test("matcher.js regression: query param multiplicity, IPv6/IPv4 specificity, and trailing ?", () => {
  // Query param multiplicity (?v=1&v=1 requires two occurrences of v=1)
  const multiQueryPolicy = {
    session_active: true,
    web_whitelist_only: false,
    web_rules: [{ id: 1, pattern: "youtube.com/watch?v=1&v=1", rule_type: "BLOCK" }]
  };
  assert.equal(evaluateUrl("https://youtube.com/watch?v=1", multiQueryPolicy).allowed, true);
  assert.equal(evaluateUrl("https://youtube.com/watch?v=1&v=2", multiQueryPolicy).allowed, true);
  assert.equal(evaluateUrl("https://youtube.com/watch?v=1&v=2&v=1", multiQueryPolicy).allowed, false);

  // IPv6 canonicalization (bracketed and unbracketed) & specificity 100
  const ipv6Bracketed = parseRulePattern("[2001:0db8::1]");
  assert.equal(ipv6Bracketed.kind, "DOMAIN");
  assert.equal(ipv6Bracketed.host, "[2001:db8::1]");
  assert.equal(ipv6Bracketed.specificity, 100);

  const ipv6Unbracketed = parseRulePattern("2001:db8::1");
  assert.equal(ipv6Unbracketed.host, "[2001:db8::1]");
  assert.equal(ipv6Unbracketed.port, "");
  assert.equal(ipv6Unbracketed.specificity, 100);

  const ipv6WithPort = parseRulePattern("[2001:0db8::1]:8080");
  assert.equal(ipv6WithPort.host, "[2001:db8::1]");
  assert.equal(ipv6WithPort.port, "8080");
  assert.equal(ipv6WithPort.specificity, 100);

  const ipPolicy = {
    session_active: true,
    web_whitelist_only: false,
    web_rules: [
      { id: 1, pattern: "[2001:0db8::1]", rule_type: "BLOCK" },
      { id: 2, pattern: "10.0.0.1", rule_type: "BLOCK" }
    ]
  };
  assert.equal(evaluateUrl("http://[2001:db8::1]/", ipPolicy).allowed, false);
  assert.equal(evaluateUrl("http://[2001:db8::2]/", ipPolicy).allowed, true);
  assert.equal(evaluateUrl("http://10.0.0.1/admin", ipPolicy).allowed, false);
  assert.equal(evaluateUrl("http://192.10.0.1/admin", ipPolicy).allowed, true);

  const ipv4Rule = parseRulePattern("10.0.0.1");
  assert.equal(ipv4Rule.specificity, 100);

  // Empty trailing ? does not inflate specificity over path-only rule (both 1205 -> BLOCK wins)
  const emptyQRule = parseRulePattern("example.com/docs?");
  const plainPathRule = parseRulePattern("example.com/docs");
  assert.equal(emptyQRule.specificity, 1205);
  assert.equal(plainPathRule.specificity, 1205);

  const emptyQPolicy = {
    session_active: true,
    web_whitelist_only: false,
    web_rules: [
      { id: 1, pattern: "example.com/docs?", rule_type: "ALLOW" },
      { id: 2, pattern: "example.com/docs", rule_type: "BLOCK" }
    ]
  };
  assert.equal(evaluateUrl("https://example.com/docs", emptyQPolicy).allowed, false);
  assert.equal(evaluateUrl("https://example.com/docs", emptyQPolicy).reason, "RULE_BLOCK");
});

test("background.js regression: stale storage.local never overwrites active in-memory policy on storage.set failure", async () => {
  let nowMs = Date.parse("2026-11-30T06:00:00Z");
  const staleInactive = {
    session_active: false,
    web_whitelist_only: false,
    web_rules: []
  };
  const { chromeApi, tabUpdates } = createMockChrome({
    initialStorage: {
      [STORAGE_KEYS.POLICY]: staleInactive,
      [STORAGE_KEYS.LAST_SYNC_MS]: nowMs - 60_000
    }
  });

  // Simulate transient storage.local.set failure
  chromeApi.storage.local.set = async () => {
    throw new Error("QuotaExceededError");
  };

  let daemonOnline = true;
  const activePolicy = {
    session_active: true,
    session_end_time_utc: "2026-11-30T08:00:00Z",
    web_whitelist_only: true,
    web_rules: [{ id: 1, pattern: "github.com", rule_type: "ALLOW" }]
  };

  const controller = createExtensionController({
    chromeApi,
    nowFn: () => nowMs,
    fetchFn: async () => {
      if (!daemonOnline) {
        throw new Error("ECONNREFUSED");
      }
      return {
        ok: true,
        status: 200,
        json: async () => activePolicy
      };
    }
  });

  // Sync succeeds in memory while storage.set throws
  const onlineSync = await controller.syncPolicy({ sweep: false });
  assert.equal(onlineSync.ok, true);
  assert.equal(onlineSync.policy.session_active, true);

  // Daemon goes offline; navigation after STALE_SYNC_MS MUST keep active in-memory policy fail-closed
  daemonOnline = false;
  nowMs += STALE_SYNC_MS + 1000;
  const navRes = await controller.handleNavigation(1, "https://youtube.com/", 0);
  assert.equal(navRes.action, "REDIRECTED");
  assert.equal(tabUpdates.length, 1);

  // Advance past session_end_time_utc -> in-memory policy still expires cleanly
  nowMs = Date.parse("2026-11-30T08:00:01Z");
  const afterExpiry = await controller.handleNavigation(1, "https://youtube.com/", 0);
  assert.equal(afterExpiry.action, "ALLOWED");
  assert.equal(afterExpiry.decision.reason, "NO_ACTIVE_SESSION");
});

test("background.js regression: handleNavigation catches closed tab rejection, throttles offline sync, and preserves live null end time", async () => {
  let nowMs = Date.parse("2026-11-30T06:00:00Z");
  const { chromeApi } = createMockChrome();

  // Closed-tab rejection test
  chromeApi.tabs.update = async (tabId) => {
    throw new Error(`No tab with id: ${tabId}`);
  };

  let daemonMode = "live_null_end";
  let fetchAttempts = 0;

  const controller = createExtensionController({
    chromeApi,
    nowFn: () => nowMs,
    fetchFn: async (url) => {
      if (url.endsWith("/heartbeat")) {
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      }
      fetchAttempts += 1;
      if (daemonMode === "offline") {
        throw new Error("ECONNREFUSED");
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          session_active: true,
          session_end_time_utc: null,
          web_whitelist_only: true,
          web_rules: [{ id: 1, pattern: "github.com", rule_type: "ALLOW" }]
        })
      };
    }
  });

  // Live daemon policy with session_end_time_utc: null must stay session_active: true
  const liveSync = await controller.syncPolicy({ sweep: false });
  assert.equal(liveSync.ok, true);
  assert.equal(liveSync.policy.session_active, true);

  // Closed tab rejection is caught cleanly without throwing
  const closedRes = await controller.handleNavigation(999, "https://youtube.com/", 0);
  assert.equal(closedRes.action, "IGNORED_TAB_CLOSED");
  assert.match(closedRes.error, /No tab with id: 999/);

  // Offline throttling: 3 rapid handleNavigation calls past initial STALE_SYNC_MS trigger only 1 fetch
  daemonMode = "offline";
  nowMs += STALE_SYNC_MS + 1000;
  fetchAttempts = 0;
  await controller.handleNavigation(1, "https://github.com/1", 0);
  nowMs += 500;
  await controller.handleNavigation(1, "https://github.com/2", 0);
  nowMs += 500;
  await controller.handleNavigation(1, "https://github.com/3", 0);
  assert.equal(fetchAttempts, 1);

  // Explicit alarm bypasses cooldown to detect daemon recovery promptly
  await controller.handleAlarm({ name: ALARM_NAME });
  assert.equal(fetchAttempts, 2);

  // Offline cache without finite session_end_time_utc still expires safely
  const offlineFallback = resolveEffectivePolicy(
    { session_active: true, session_end_time_utc: null, web_whitelist_only: true, web_rules: [] },
    nowMs
  );
  assert.equal(offlineFallback.expired, true);
  assert.equal(offlineFallback.policy.session_active, false);
});

test("background.js regression: genuine chrome.alarms wiring and MV3 vm worker context without require/module", async () => {
  const bgSrc = fs.readFileSync(path.join(EXT_DIR, "background.js"), "utf8");
  assert.ok(bgSrc.includes("chrome.alarms"), "background.js must reference chrome.alarms genuinely");

  const matcherSrc = fs.readFileSync(path.join(EXT_DIR, "matcher.js"), "utf8");
  const { chromeApi, createdAlarms, listeners } = createMockChrome();
  const sandbox = {
    console,
    URL,
    URLSearchParams,
    Date,
    Math,
    Map,
    Number,
    String,
    Boolean,
    Array,
    Object,
    Error,
    Promise,
    AbortController,
    setTimeout,
    clearTimeout,
    setInterval: () => 1,
    clearInterval: () => {},
    chrome: chromeApi,
    fetch: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ session_active: false, web_whitelist_only: true, web_rules: [] })
    }),
    importScripts: (file) => {
      assert.equal(file, "matcher.js");
      vm.runInContext(matcherSrc, sandbox);
    }
  };
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(bgSrc, sandbox);
  await new Promise((r) => setTimeout(r, 10));

  assert.equal(typeof sandbox.FocusForgeMatcher.evaluateUrl, "function");
  assert.equal(typeof sandbox.FocusForgeBackground.createExtensionController, "function");
  assert.equal(listeners.onInstalled.length, 1);
  assert.equal(listeners.onStartup.length, 1);
  assert.equal(listeners.onAlarm.length, 1);
  assert.equal(listeners.onBeforeNavigate.length, 1);
  assert.equal(listeners.onTabUpdated.length, 1);
  assert.equal(createdAlarms.length, 1);
  assert.equal(createdAlarms[0].name, ALARM_NAME);
});

test("blocked.js regression: prototype-safe REASON_LABELS lookup for ?reason=__proto__", () => {
  assert.equal(formatReasonText("__proto__", ""), "__proto__");
  assert.equal(formatReasonText("constructor", ""), "constructor");
  assert.equal(formatReasonText("toString", "youtube.com"), "toString (youtube.com)");
  assert.equal(formatReasonText("RULE_BLOCK", "youtube.com"), "Blocked by Web Rule (youtube.com)");
});

test("matcher.js parity: nested view-source:, rule_path dot-segment normalization, and background.js INVALID_URL handling", async () => {
  const vsPolicy = {
    session_active: true,
    web_whitelist_only: true,
    web_rules: [{ id: 1, pattern: "github.com", rule_type: "ALLOW" }]
  };

  assert.deepEqual(evaluateUrl("view-source:view-source:https://youtube.com/", vsPolicy), {
    allowed: false,
    reason: "WHITELIST_DEFAULT",
    matchedRule: null
  });
  assert.equal(
    evaluateUrl("view-source: view-source: https://github.com/org/repo", vsPolicy).allowed,
    true
  );
  assert.equal(
    evaluateUrl("view-source:view-source:http://127.0.0.1:48921/policy", vsPolicy).reason,
    "EXEMPT_INTERNAL"
  );

  // rule_path dot-segment normalization
  const dotRule = parseRulePattern("github.com/docs/../evil");
  assert.equal(dotRule.kind, "HOST_PATH_QUERY");
  assert.equal(dotRule.path, "/evil");
  assert.equal(dotRule.specificity, 1205);

  const rootCollapseRule = parseRulePattern("github.com/docs/..");
  assert.equal(rootCollapseRule.kind, "DOMAIN");
  assert.equal(rootCollapseRule.specificity, 200);

  const dotPolicy = {
    session_active: true,
    web_whitelist_only: true,
    web_rules: [
      { id: 1, pattern: "github.com", rule_type: "BLOCK" },
      { id: 2, pattern: "github.com/docs/../allowed", rule_type: "ALLOW" },
      { id: 3, pattern: "github.com/docs/./sub/", rule_type: "ALLOW" }
    ]
  };
  assert.equal(evaluateUrl("https://github.com/allowed/page", dotPolicy).allowed, true);
  assert.equal(evaluateUrl("https://github.com/docs/allowed", dotPolicy).allowed, false);
  assert.equal(evaluateUrl("https://github.com/docs/sub/.", dotPolicy).allowed, true);
  assert.equal(evaluateUrl("https://github.com/docs/sub/..", dotPolicy).allowed, false);

  // background.js handles INVALID_URL / port :0 fail-closed while keeping internal pages exempt
  const { chromeApi, tabUpdates } = createMockChrome({
    initialTabs: [
      { id: 1, url: "chrome://extensions" },
      { id: 2, url: "about:blank" },
      { id: 3, url: "http://127.0.0.1:48921/policy" },
      { id: 4, url: "http://github.com:0/" }
    ]
  });
  const controller = createExtensionController({
    chromeApi,
    nowFn: () => Date.parse("2026-11-30T06:00:00Z"),
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        session_active: true,
        session_end_time_utc: "2026-11-30T08:00:00Z",
        web_whitelist_only: true,
        web_rules: [{ id: 1, pattern: "github.com", rule_type: "ALLOW" }]
      })
    })
  });

  await controller.syncPolicy({ sweep: true });
  assert.equal(tabUpdates.length, 1);
  assert.equal(tabUpdates[0].tabId, 4);
  assert.ok(tabUpdates[0].url.includes("reason=INVALID_URL"));

  const extRes = await controller.handleNavigation(1, "chrome://extensions", 0);
  assert.equal(extRes.action, "ALLOWED");
  assert.equal(extRes.reason, "EXEMPT_INTERNAL");

  const portZeroRes = await controller.handleNavigation(5, "http://github.com:0/", 0);
  assert.equal(portZeroRes.action, "REDIRECTED");
  assert.equal(portZeroRes.decision.reason, "INVALID_URL");

  const nestedVsRes = await controller.handleNavigation(
    6,
    "view-source:view-source:https://youtube.com/",
    0
  );
  assert.equal(nestedVsRes.action, "REDIRECTED");
  assert.equal(nestedVsRes.decision.reason, "WHITELIST_DEFAULT");
});

// ---------------------------------------------------------------------------
// 7. Iteration 3 Remediation Regression Tests
// ---------------------------------------------------------------------------
test("background.js regression: concurrent syncPolicy + handleNavigation and MV3 wakeup await syncInFlight without NO_ACTIVE_SESSION fail-open", async () => {
  let nowMs = Date.parse("2026-11-30T06:00:00Z");
  const activeCachedPolicy = {
    session_active: true,
    session_end_time_utc: "2026-11-30T08:00:00Z",
    web_whitelist_only: true,
    web_rules: [{ id: 1, pattern: "github.com", rule_type: "ALLOW" }]
  };

  // (a1) Concurrent Promise.all with pre-populated active cache + delayed failing fetch
  const mock1 = createMockChrome({
    initialStorage: {
      [STORAGE_KEYS.POLICY]: activeCachedPolicy,
      [STORAGE_KEYS.LAST_SYNC_MS]: nowMs - 10_000
    }
  });
  let fetchCount1 = 0;
  const ctrl1 = createExtensionController({
    chromeApi: mock1.chromeApi,
    nowFn: () => nowMs,
    fetchFn: async () => {
      fetchCount1 += 1;
      await new Promise((r) => setTimeout(r, 30));
      throw new Error("ECONNREFUSED");
    }
  });

  const [syncRes1, navRes1] = await Promise.all([
    ctrl1.syncPolicy({ sweep: false }),
    ctrl1.handleNavigation(88, "https://youtube.com/", 0)
  ]);
  assert.equal(syncRes1.source, "cache");
  assert.equal(syncRes1.policy.session_active, true);
  assert.equal(navRes1.action, "REDIRECTED");
  assert.equal(navRes1.decision.reason, "WHITELIST_DEFAULT");
  assert.equal(mock1.tabUpdates.length, 1);
  assert.equal(fetchCount1, 1);

  // Offline throttling: 5 rapid sequential navigations within STALE_SYNC_MS trigger 0 extra fetches
  for (let i = 0; i < 5; i += 1) {
    nowMs += 200;
    const rapidRes = await ctrl1.handleNavigation(88, `https://youtube.com/v${i}`, 0);
    assert.equal(rapidRes.action, "REDIRECTED");
  }
  assert.equal(fetchCount1, 1);

  // (a2) Concurrent Promise.all with empty cache + delayed online daemon response
  const mock2 = createMockChrome();
  const ctrl2 = createExtensionController({
    chromeApi: mock2.chromeApi,
    nowFn: () => nowMs,
    fetchFn: async () => {
      await new Promise((r) => setTimeout(r, 30));
      return {
        ok: true,
        status: 200,
        json: async () => activeCachedPolicy
      };
    }
  });
  const [syncRes2, navRes2] = await Promise.all([
    ctrl2.syncPolicy({ sweep: false }),
    ctrl2.handleNavigation(89, "https://reddit.com/", 0)
  ]);
  assert.equal(syncRes2.source, "daemon");
  assert.equal(navRes2.action, "REDIRECTED");
  assert.equal(navRes2.decision.reason, "WHITELIST_DEFAULT");

  // (b) MV3 wakeup: registerListeners starts syncPolicy while onBeforeNavigate fires immediately
  const mock3 = createMockChrome({
    initialStorage: {
      [STORAGE_KEYS.POLICY]: activeCachedPolicy,
      [STORAGE_KEYS.LAST_SYNC_MS]: nowMs - 10_000
    }
  });
  const ctrl3 = createExtensionController({
    chromeApi: mock3.chromeApi,
    nowFn: () => nowMs,
    fetchFn: async (url) => {
      await new Promise((r) => setTimeout(r, 40));
      if (url.endsWith("/heartbeat")) {
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      }
      throw new Error("ECONNREFUSED");
    }
  });

  ctrl3.registerListeners({ enableInterval: false });
  // Cache hydrates within 1 microtask even while 40ms fetch is still pending
  await new Promise((r) => setTimeout(r, 5));
  assert.equal(ctrl3.getCurrentPolicy().session_active, true);

  // Fire onBeforeNavigate during active syncInFlight
  mock3.listeners.onBeforeNavigate[0]({ tabId: 77, url: "https://youtube.com/watch?v=1", frameId: 0 });
  await new Promise((r) => setTimeout(r, 70));
  assert.equal(mock3.tabUpdates.length, 1);
  assert.equal(mock3.tabUpdates[0].tabId, 77);
  assert.ok(mock3.tabUpdates[0].url.includes("reason=WHITELIST_DEFAULT"));
});

test("matcher.js regression: leading-zero rule ports normalize to canonical integer strings", () => {
  const httpsZeroPort = parseRulePattern("github.com:0443");
  assert.notEqual(httpsZeroPort, null);
  assert.equal(httpsZeroPort.port, "443");

  const httpZeroPort = parseRulePattern("example.com:0080/docs");
  assert.notEqual(httpZeroPort, null);
  assert.equal(httpZeroPort.port, "80");

  const ipv6ZeroPort = parseRulePattern("[2001:0db8::1]:08080");
  assert.notEqual(ipv6ZeroPort, null);
  assert.equal(ipv6ZeroPort.port, "8080");

  const policy = {
    session_active: true,
    web_whitelist_only: true,
    web_rules: [
      { id: 1, pattern: "github.com:0443", rule_type: "ALLOW" },
      { id: 2, pattern: "example.com:0080/docs", rule_type: "ALLOW" },
      { id: 3, pattern: "[2001:0db8::1]:08080", rule_type: "ALLOW" }
    ]
  };

  assert.deepEqual(evaluateUrl("https://github.com/", policy), {
    allowed: true,
    reason: "RULE_ALLOW",
    matchedRule: {
      id: 1,
      pattern: "github.com:0443",
      rule_type: "ALLOW",
      specificity: 200,
      kind: "DOMAIN"
    }
  });
  assert.equal(evaluateUrl("http://github.com/", policy).allowed, false);
  assert.equal(evaluateUrl("http://example.com/docs/intro", policy).allowed, true);
  assert.equal(evaluateUrl("http://[2001:db8::1]:8080/", policy).allowed, true);
  assert.equal(evaluateUrl("http://[2001:db8::1]:9090/", policy).allowed, false);
});
