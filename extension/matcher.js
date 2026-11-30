(function (root) {
  "use strict";

  var API_LOOPBACK_HOSTS = { "127.0.0.1": true, "localhost": true };
  var API_LOOPBACK_PORT = "48921";
  var BROWSER_INTERNAL_SCHEMES = {
    "chrome:": true,
    "brave:": true,
    "edge:": true
  };

  function unwrapCandidateUrl(rawUrl) {
    if (typeof rawUrl !== "string") {
      return { valid: false, url: "" };
    }
    var current = rawUrl.trim();
    if (!current) {
      return { valid: false, url: "" };
    }
    while (current.toLowerCase().startsWith("view-source:")) {
      var inner = current.slice("view-source:".length).trimStart();
      if (!inner) {
        return { valid: false, url: "" };
      }
      var innerLower = inner.toLowerCase();
      if (
        innerLower.startsWith("http://") ||
        innerLower.startsWith("https://") ||
        innerLower.startsWith("view-source:")
      ) {
        current = inner;
      } else {
        break;
      }
    }
    return { valid: true, url: current };
  }

  function normalizePath(path) {
    if (!path) {
      return "/";
    }
    var inp = path.startsWith("/") ? path : "/" + path;
    var out = [];
    while (inp.length > 0) {
      if (inp.startsWith("../")) {
        inp = inp.slice(3);
      } else if (inp.startsWith("./")) {
        inp = inp.slice(2);
      } else if (inp.startsWith("/./")) {
        inp = "/" + inp.slice(3);
      } else if (inp === "/.") {
        inp = "/";
      } else if (inp.startsWith("/../")) {
        inp = "/" + inp.slice(4);
        if (out.length > 0) {
          out.pop();
        }
      } else if (inp === "/..") {
        inp = "/";
        if (out.length > 0) {
          out.pop();
        }
      } else if (inp === "." || inp === "..") {
        inp = "";
      } else {
        var nextSlash = inp.startsWith("/") ? inp.indexOf("/", 1) : inp.indexOf("/");
        if (nextSlash === -1) {
          out.push(inp);
          inp = "";
        } else {
          out.push(inp.slice(0, nextSlash));
          inp = inp.slice(nextSlash);
        }
      }
    }
    var result = out.join("");
    return result || "/";
  }

  function isIpv4Literal(host) {
    var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
    if (!m) {
      return false;
    }
    for (var i = 1; i <= 4; i += 1) {
      var octet = Number(m[i]);
      if (octet < 0 || octet > 255) {
        return false;
      }
    }
    return true;
  }

  function canonicalizeIpv6Bracketed(bracketedHost) {
    try {
      var u = new URL("http://" + bracketedHost + "/");
      var canonical = u.hostname.toLowerCase();
      if (canonical.startsWith("[") && canonical.endsWith("]")) {
        return canonical;
      }
      return null;
    } catch (_err) {
      return null;
    }
  }

  function normalizeHost(host) {
    if (typeof host !== "string") {
      return "";
    }
    var h = host.trim().toLowerCase().replace(/\.+$/, "");
    if (h.startsWith("www.") && h.split(".").length >= 3) {
      return h.slice(4);
    }
    return h;
  }

  function inspectCandidateUrl(rawUrl) {
    var unwrapped = unwrapCandidateUrl(rawUrl);
    if (!unwrapped.valid) {
      return {
        status: "INVALID",
        exempt: false,
        reason: "INVALID_URL",
        isExtensionsPage: false,
        candidate: null
      };
    }

    var parsed;
    try {
      parsed = new URL(unwrapped.url);
    } catch (_err) {
      return {
        status: "INVALID",
        exempt: false,
        reason: "INVALID_URL",
        isExtensionsPage: false,
        candidate: null
      };
    }

    var protocol = parsed.protocol.toLowerCase();
    if (protocol !== "http:" && protocol !== "https:") {
      var isExtPage =
        Boolean(BROWSER_INTERNAL_SCHEMES[protocol]) &&
        parsed.hostname.toLowerCase() === "extensions";
      return {
        status: "EXEMPT",
        exempt: true,
        reason: "EXEMPT_INTERNAL",
        isExtensionsPage: isExtPage,
        candidate: null
      };
    }

    if (parsed.port === "0") {
      return {
        status: "INVALID",
        exempt: false,
        reason: "INVALID_URL",
        isExtensionsPage: false,
        candidate: null
      };
    }

    var afterSchemeMatch = /^https?:\/\/([^/?#]*)/i.exec(unwrapped.url);
    if (!afterSchemeMatch) {
      return {
        status: "INVALID",
        exempt: false,
        reason: "INVALID_URL",
        isExtensionsPage: false,
        candidate: null
      };
    }
    var rawAuthority = afterSchemeMatch[1];
    var atIdx = rawAuthority.lastIndexOf("@");
    var hostPortPart = atIdx === -1 ? rawAuthority : rawAuthority.slice(atIdx + 1);
    if (!hostPortPart || hostPortPart.endsWith(":")) {
      return {
        status: "INVALID",
        exempt: false,
        reason: "INVALID_URL",
        isExtensionsPage: false,
        candidate: null
      };
    }

    var rawHost = (parsed.hostname || "").toLowerCase().replace(/\.+$/, "");
    if (!rawHost || /\s/.test(rawHost)) {
      return {
        status: "INVALID",
        exempt: false,
        reason: "INVALID_URL",
        isExtensionsPage: false,
        candidate: null
      };
    }

    if (
      protocol === "http:" &&
      API_LOOPBACK_HOSTS[rawHost] &&
      parsed.port === API_LOOPBACK_PORT
    ) {
      return {
        status: "EXEMPT",
        exempt: true,
        reason: "EXEMPT_INTERNAL",
        isExtensionsPage: false,
        candidate: null
      };
    }

    var candHost =
      rawHost.startsWith("[") && rawHost.endsWith("]")
        ? rawHost
        : normalizeHost(rawHost);
    if (!candHost) {
      return {
        status: "INVALID",
        exempt: false,
        reason: "INVALID_URL",
        isExtensionsPage: false,
        candidate: null
      };
    }

    return {
      status: "CANDIDATE",
      exempt: false,
      reason: null,
      isExtensionsPage: false,
      candidate: {
        protocol: protocol,
        host: candHost,
        port: parsed.port || "",
        pathname: normalizePath(parsed.pathname || "/"),
        searchParams: parsed.searchParams
      }
    };
  }

  function isExemptUrl(rawUrl) {
    var inspected = inspectCandidateUrl(rawUrl);
    return {
      exempt: inspected.exempt,
      reason: inspected.reason,
      isExtensionsPage: inspected.isExtensionsPage
    };
  }

  function parseRulePattern(pattern) {
    if (typeof pattern !== "string") {
      return null;
    }

    var raw = pattern.trim();
    if (!raw) {
      return null;
    }

    if (raw === "*.*" || raw === "*") {
      return {
        kind: "WILDCARD_ALL",
        rawPattern: raw,
        host: "*",
        isWildcardSubdomain: false,
        isIp: false,
        port: "",
        path: null,
        query: null,
        queryParams: null,
        specificity: 0
      };
    }

    var cleaned = raw;
    if (/^https?:\/\//i.test(cleaned)) {
      cleaned = cleaned.replace(/^https?:\/\//i, "");
    } else {
      var schemeSepIdx = cleaned.indexOf("://");
      if (schemeSepIdx !== -1) {
        var firstDelimiterIdx = cleaned.search(/[/?#]/);
        if (firstDelimiterIdx === -1 || schemeSepIdx < firstDelimiterIdx) {
          return null;
        }
      }
    }

    var hashIdx = cleaned.indexOf("#");
    if (hashIdx !== -1) {
      cleaned = cleaned.slice(0, hashIdx);
    }
    cleaned = cleaned.trim();
    if (!cleaned) {
      return null;
    }

    var qIdx = cleaned.indexOf("?");
    var hostAndPath = qIdx === -1 ? cleaned : cleaned.slice(0, qIdx);
    var rawQuery = qIdx === -1 ? null : cleaned.slice(qIdx + 1);

    var slashIdx = hostAndPath.indexOf("/");
    var rawHostPort = slashIdx === -1 ? hostAndPath : hostAndPath.slice(0, slashIdx);
    var rawPathRemainder = slashIdx === -1 ? null : hostAndPath.slice(slashIdx + 1);

    var atIdx = rawHostPort.lastIndexOf("@");
    if (atIdx !== -1) {
      rawHostPort = rawHostPort.slice(atIdx + 1);
    }
    rawHostPort = rawHostPort.trim();
    if (!rawHostPort) {
      return null;
    }

    var rawHost = rawHostPort;
    var port = "";
    var isIpv6Candidate = false;
    if (rawHostPort.startsWith("[")) {
      var closeBracket = rawHostPort.indexOf("]");
      if (closeBracket === -1) {
        return null;
      }
      rawHost = rawHostPort.slice(0, closeBracket + 1);
      isIpv6Candidate = true;
      var afterBracket = rawHostPort.slice(closeBracket + 1);
      if (afterBracket !== "") {
        if (!afterBracket.startsWith(":")) {
          return null;
        }
        port = afterBracket.slice(1).trim();
        if (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535) {
          return null;
        }
        port = String(Number(port));
      }
    } else {
      var firstColon = rawHostPort.indexOf(":");
      var lastColon = rawHostPort.lastIndexOf(":");
      if (firstColon !== -1) {
        if (firstColon === lastColon) {
          rawHost = rawHostPort.slice(0, firstColon);
          port = rawHostPort.slice(firstColon + 1).trim();
          if (port !== "" && (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535)) {
            return null;
          }
          if (port !== "") {
            port = String(Number(port));
          }
        } else {
          // Unbracketed IPv6 literal (e.g., 2001:db8::1)
          rawHost = "[" + rawHostPort + "]";
          isIpv6Candidate = true;
        }
      }
    }

    var lowerHost = rawHost.trim().toLowerCase();
    if (!lowerHost || /\s/.test(lowerHost)) {
      return null;
    }

    var isWildcardSubdomain = false;
    var isIp = false;
    var normHost = "";
    var baseLabelCount = 0;

    if (isIpv6Candidate) {
      if (lowerHost.indexOf("*") !== -1) {
        return null;
      }
      normHost = canonicalizeIpv6Bracketed(lowerHost);
      if (!normHost) {
        return null;
      }
      isIp = true;
      baseLabelCount = 1;
    } else if (lowerHost.startsWith("*.")) {
      var baseRaw = lowerHost.slice(2).replace(/^\.+|\.+$/g, "");
      if (!baseRaw || baseRaw.indexOf("*") !== -1 || baseRaw.indexOf("[") !== -1 || baseRaw.indexOf("]") !== -1) {
        return null;
      }
      var normalizedBase = normalizeHost(baseRaw);
      if (!normalizedBase || isIpv4Literal(normalizedBase)) {
        return null;
      }
      isWildcardSubdomain = true;
      normHost = normalizedBase;
      var wildcardBaseLabels = normHost.split(".").filter(Boolean);
      if (wildcardBaseLabels.length === 0) {
        return null;
      }
      baseLabelCount = wildcardBaseLabels.length;
    } else {
      if (lowerHost.indexOf("*") !== -1 || lowerHost.indexOf("[") !== -1 || lowerHost.indexOf("]") !== -1) {
        return null;
      }
      normHost = normalizeHost(lowerHost);
      if (!normHost) {
        return null;
      }
      if (isIpv4Literal(normHost)) {
        isIp = true;
        baseLabelCount = 1;
      } else {
        var hostLabels = normHost.split(".").filter(Boolean);
        if (hostLabels.length === 0) {
          return null;
        }
        baseLabelCount = hostLabels.length;
      }
    }

    var hostSpecificity = isWildcardSubdomain
      ? (baseLabelCount + 1) * 100 - 10
      : baseLabelCount * 100;

    var normalizedPath = null;
    if (rawPathRemainder !== null) {
      normalizedPath = normalizePath("/" + rawPathRemainder);
    } else if (rawQuery !== null) {
      normalizedPath = "/";
    }

    var hasPathOrQuery =
      (normalizedPath !== null && normalizedPath !== "/") || rawQuery !== null;

    if (!hasPathOrQuery) {
      return {
        kind: isWildcardSubdomain ? "WILDCARD_SUBDOMAIN" : "DOMAIN",
        rawPattern: raw,
        host: normHost,
        isWildcardSubdomain: isWildcardSubdomain,
        isIp: isIp,
        port: port,
        path: null,
        query: null,
        queryParams: null,
        specificity: hostSpecificity
      };
    }

    var effectivePath = normalizedPath || "/";
    var hasNonEmptyQuery = rawQuery !== null && rawQuery !== "";
    var normPathAndQuery = effectivePath + (hasNonEmptyQuery ? "?" + rawQuery : "");
    var queryParams =
      rawQuery !== null ? Array.from(new URLSearchParams(rawQuery).entries()) : null;

    return {
      kind: "HOST_PATH_QUERY",
      rawPattern: raw,
      host: normHost,
      isWildcardSubdomain: isWildcardSubdomain,
      isIp: isIp,
      port: port,
      path: effectivePath,
      query: rawQuery,
      queryParams: queryParams,
      specificity: 1000 + hostSpecificity + normPathAndQuery.length
    };
  }

  function toCandidateUrl(parsedOrRaw) {
    if (!parsedOrRaw) {
      return null;
    }
    if (typeof parsedOrRaw === "string") {
      return inspectCandidateUrl(parsedOrRaw).candidate;
    }
    if (typeof parsedOrRaw.host === "string" && typeof parsedOrRaw.pathname === "string") {
      return parsedOrRaw;
    }
    if (typeof parsedOrRaw.hostname === "string") {
      var objHostLower = parsedOrRaw.hostname.toLowerCase();
      var objCandHost =
        objHostLower.startsWith("[") && objHostLower.endsWith("]")
          ? canonicalizeIpv6Bracketed(objHostLower) || objHostLower
          : normalizeHost(objHostLower);
      return {
        protocol: (parsedOrRaw.protocol || "https:").toLowerCase(),
        host: objCandHost,
        port: parsedOrRaw.port || "",
        pathname: normalizePath(parsedOrRaw.pathname || "/"),
        searchParams: parsedOrRaw.searchParams || new URLSearchParams(parsedOrRaw.search || "")
      };
    }
    return null;
  }

  function matchRule(parsedUrl, parsedRule) {
    if (!parsedRule) {
      return false;
    }

    if (parsedRule.kind === "WILDCARD_ALL") {
      return true;
    }

    var cand = toCandidateUrl(parsedUrl);
    if (!cand || !cand.host) {
      return false;
    }

    if (parsedRule.port) {
      var candEffectivePort =
        cand.port || (cand.protocol === "https:" ? "443" : cand.protocol === "http:" ? "80" : "");
      if (candEffectivePort !== parsedRule.port) {
        return false;
      }
    }

    if (parsedRule.isWildcardSubdomain) {
      if (cand.host === parsedRule.host || !cand.host.endsWith("." + parsedRule.host)) {
        return false;
      }
    } else if (parsedRule.isIp) {
      if (cand.host !== parsedRule.host) {
        return false;
      }
    } else {
      if (cand.host !== parsedRule.host && !cand.host.endsWith("." + parsedRule.host)) {
        return false;
      }
    }

    if (parsedRule.kind === "HOST_PATH_QUERY") {
      var rulePath = parsedRule.path || "/";
      var candPath = cand.pathname || "/";
      if (rulePath !== "/") {
        if (rulePath.endsWith("/")) {
          if (!candPath.startsWith(rulePath)) {
            return false;
          }
        } else {
          if (candPath !== rulePath && !candPath.startsWith(rulePath + "/")) {
            return false;
          }
        }
      }

      if (parsedRule.queryParams !== null && parsedRule.queryParams.length > 0) {
        var candParams = cand.searchParams || new URLSearchParams();
        var requiredCounts = new Map();
        for (var i = 0; i < parsedRule.queryParams.length; i += 1) {
          var rk = parsedRule.queryParams[i][0];
          var rv = parsedRule.queryParams[i][1];
          var rValMap = requiredCounts.get(rk);
          if (!rValMap) {
            rValMap = new Map();
            requiredCounts.set(rk, rValMap);
          }
          rValMap.set(rv, (rValMap.get(rv) || 0) + 1);
        }

        var allParamsMatched = true;
        requiredCounts.forEach(function (valMap, key) {
          if (!allParamsMatched) {
            return;
          }
          var candValues = candParams.getAll(key);
          var actualCounts = new Map();
          for (var j = 0; j < candValues.length; j += 1) {
            var cv = candValues[j];
            actualCounts.set(cv, (actualCounts.get(cv) || 0) + 1);
          }
          valMap.forEach(function (reqCount, val) {
            if ((actualCounts.get(val) || 0) < reqCount) {
              allParamsMatched = false;
            }
          });
        });

        if (!allParamsMatched) {
          return false;
        }
      }
    }

    return true;
  }

  function evaluateUrl(rawUrl, policy) {
    if (!policy || !policy.session_active) {
      return {
        allowed: true,
        reason: "NO_ACTIVE_SESSION",
        matchedRule: null
      };
    }

    var inspected = inspectCandidateUrl(rawUrl);
    if (inspected.exempt) {
      return {
        allowed: true,
        reason: inspected.reason,
        matchedRule: null
      };
    }

    if (inspected.status !== "CANDIDATE" || !inspected.candidate) {
      return {
        allowed: false,
        reason: "INVALID_URL",
        matchedRule: null
      };
    }

    var cand = inspected.candidate;

    var rules = Array.isArray(policy.web_rules) ? policy.web_rules : [];
    var bestMatch = null;

    for (var i = 0; i < rules.length; i += 1) {
      var rule = rules[i];
      if (!rule || typeof rule.rule_type !== "string") {
        continue;
      }
      var ruleType = rule.rule_type.trim().toUpperCase();
      if (ruleType !== "ALLOW" && ruleType !== "BLOCK") {
        continue;
      }

      var parsedRule = parseRulePattern(rule.pattern);
      if (!parsedRule) {
        continue;
      }

      if (!matchRule(cand, parsedRule)) {
        continue;
      }

      var isBetter =
        !bestMatch ||
        parsedRule.specificity > bestMatch.specificity ||
        (parsedRule.specificity === bestMatch.specificity &&
          ruleType === "BLOCK" &&
          bestMatch.rule_type !== "BLOCK");

      if (isBetter) {
        bestMatch = {
          id: rule.id !== undefined ? rule.id : null,
          pattern: rule.pattern,
          rule_type: ruleType,
          specificity: parsedRule.specificity,
          kind: parsedRule.kind
        };
      }
    }

    if (bestMatch) {
      var allowed = bestMatch.rule_type === "ALLOW";
      return {
        allowed: allowed,
        reason: allowed ? "RULE_ALLOW" : "RULE_BLOCK",
        matchedRule: bestMatch
      };
    }

    var whitelistOnly = policy.web_whitelist_only !== false;
    if (whitelistOnly) {
      return {
        allowed: false,
        reason: "WHITELIST_DEFAULT",
        matchedRule: null
      };
    }

    return {
      allowed: true,
      reason: "BLACKLIST_DEFAULT",
      matchedRule: null
    };
  }

  var api = {
    evaluateUrl: evaluateUrl,
    normalizeHost: normalizeHost,
    isExemptUrl: isExemptUrl,
    parseRulePattern: parseRulePattern,
    matchRule: matchRule
  };

  if (root && typeof root === "object") {
    root.FocusForgeMatcher = api;
  }

  if (typeof module === "object" && module !== null && typeof module.exports === "object") {
    module.exports = {
      evaluateUrl,
      normalizeHost,
      isExemptUrl,
      parseRulePattern,
      matchRule
    };
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
