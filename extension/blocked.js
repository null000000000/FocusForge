(function (root) {
  "use strict";

  var REASON_LABELS = Object.assign(Object.create(null), {
    WHITELIST_DEFAULT: "Blocked (Not in Whitelist)",
    RULE_BLOCK: "Blocked by Web Rule",
    BLACKLIST_DEFAULT: "Allowed"
  });

  function parseBlockedParams(searchString) {
    var raw = typeof searchString === "string" ? searchString : "";
    var params = new URLSearchParams(raw.startsWith("?") ? raw.slice(1) : raw);
    return {
      url: params.get("url") || "",
      reason: params.get("reason") || "WHITELIST_DEFAULT",
      end: params.get("end") || "",
      rule: params.get("rule") || ""
    };
  }

  function formatCountdown(remainingMs) {
    if (!Number.isFinite(remainingMs) || remainingMs <= 0) {
      return "00:00:00";
    }
    var totalSeconds = Math.floor(remainingMs / 1000);
    var hours = Math.floor(totalSeconds / 3600);
    var minutes = Math.floor((totalSeconds % 3600) / 60);
    var seconds = totalSeconds % 60;

    return (
      String(hours).padStart(2, "0") +
      ":" +
      String(minutes).padStart(2, "0") +
      ":" +
      String(seconds).padStart(2, "0")
    );
  }

  function formatReasonText(reason, rule) {
    var base =
      typeof reason === "string" &&
      Object.prototype.hasOwnProperty.call(REASON_LABELS, reason)
        ? REASON_LABELS[reason]
        : reason || "Blocked by FocusForge Policy";
    if (rule) {
      return base + " (" + rule + ")";
    }
    return base;
  }

  function initBlockedPage() {
    if (typeof document === "undefined" || !document.getElementById) {
      return;
    }

    var parsed = parseBlockedParams(
      typeof window !== "undefined" && window.location ? window.location.search : ""
    );

    var urlEl = document.getElementById("blocked-url");
    var reasonEl = document.getElementById("block-reason");
    var timerEl = document.getElementById("countdown-timer");
    var statusEl = document.getElementById("session-status");
    var backBtn = document.getElementById("go-back-btn");

    if (urlEl) {
      urlEl.textContent = parsed.url || "Restricted Destination";
    }
    if (reasonEl) {
      reasonEl.textContent = formatReasonText(parsed.reason, parsed.rule);
    }

    var endMs = parsed.end ? Date.parse(parsed.end) : NaN;
    var intervalId = null;

    function updateTimer() {
      if (!timerEl) {
        return;
      }
      if (!Number.isFinite(endMs)) {
        timerEl.textContent = "--:--:--";
        return;
      }
      var remaining = endMs - Date.now();
      timerEl.textContent = formatCountdown(remaining);
      if (remaining <= 0) {
        if (statusEl) {
          statusEl.textContent = "Session Complete";
        }
        if (intervalId !== null) {
          clearInterval(intervalId);
          intervalId = null;
        }
      }
    }

    updateTimer();
    if (Number.isFinite(endMs) && endMs > Date.now()) {
      intervalId = setInterval(updateTimer, 1000);
    }

    if (backBtn && backBtn.addEventListener) {
      backBtn.addEventListener("click", function () {
        if (typeof window !== "undefined" && window.history && window.history.length > 1) {
          window.history.back();
        } else if (typeof window !== "undefined" && typeof window.close === "function") {
          window.close();
        }
      });
    }
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", initBlockedPage);
    } else {
      initBlockedPage();
    }
  }

  var api = {
    parseBlockedParams: parseBlockedParams,
    formatCountdown: formatCountdown,
    formatReasonText: formatReasonText
  };

  if (root && typeof root === "object") {
    root.FocusForgeBlocked = api;
  }

  if (typeof module === "object" && module !== null && typeof module.exports === "object") {
    module.exports = {
      parseBlockedParams,
      formatCountdown,
      formatReasonText
    };
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
