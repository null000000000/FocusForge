"""Unit tests for focusforge.core.web_matcher."""

from __future__ import annotations

from focusforge.core.models import PolicySnapshot, WebRule
from focusforge.core.web_matcher import evaluate_snapshot, evaluate_url


def _allow(pattern: str, rule_id: int = 1) -> WebRule:
    return WebRule(id=rule_id, profile_id=1, pattern=pattern, rule_type="ALLOW")


def _block(pattern: str, rule_id: int = 2) -> WebRule:
    return WebRule(id=rule_id, profile_id=1, pattern=pattern, rule_type="BLOCK")


def test_inactive_session_allows_everything() -> None:
    res = evaluate_url(
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        session_active=False,
        web_whitelist_only=True,
        rules=[_block("*.*")],
    )
    assert res.allowed is True
    assert res.reason == "NO_ACTIVE_SESSION"

    res_empty = evaluate_url("", session_active=False, web_whitelist_only=True, rules=[])
    assert res_empty.allowed is True
    assert res_empty.reason == "NO_ACTIVE_SESSION"


def test_internal_and_non_http_exemptions() -> None:
    rules = [_block("*.*")]
    for url in (
        "http://127.0.0.1:48921/policy",
        "http://localhost:48921/status",
        "http://LOCALHOST:48921/heartbeat",
        "chrome-extension://abcdefghijklmnop/blocked.html",
        "about:blank",
        "devtools://devtools/bundled/inspector.html",
    ):
        res = evaluate_url(url, session_active=True, web_whitelist_only=True, rules=rules)
        assert res.allowed is True
        assert res.reason == "INTERNAL_EXEMPT"

    for url in (
        "chrome://extensions",
        "brave://extensions",
        "edge://extensions",
        "file:///C:/Users/null/test.html",
        "data:text/plain,hello",
    ):
        res = evaluate_url(url, session_active=True, web_whitelist_only=True, rules=rules)
        assert res.allowed is True
        assert res.reason == "NON_HTTP_SCHEME"


def test_non_api_localhost_ports_are_not_exempt() -> None:
    for url in ("http://localhost:3000/", "http://127.0.0.1:8080/admin"):
        res = evaluate_url(url, session_active=True, web_whitelist_only=True, rules=[])
        assert res.allowed is False
        assert res.reason == "WHITELIST_DEFAULT"


def test_malformed_urls_fail_closed() -> None:
    for bad in (
        "",
        "   ",
        "http://",
        "http://[::1",
        "http://github.com:abc/",
        "http://github.com:99999/",
        "http://github.com:/",
        "http://exa mple.com/",
    ):
        res = evaluate_url(
            bad,
            session_active=True,
            web_whitelist_only=False,
            rules=[_allow("*.*")],
        )
        assert res.allowed is False
        assert res.reason == "INVALID_URL"


def test_normalization_fqdn_trailing_dot_www_and_userinfo() -> None:
    rules = [_allow("github.com")]

    # Trailing FQDN dot + mixed case + www stripping
    res1 = evaluate_url("HTTPS://WWW.GitHub.COM./ahmed", session_active=True, web_whitelist_only=True, rules=rules)
    assert res1.allowed is True
    assert res1.reason == "RULE_ALLOW"

    # Trailing dot on blocked site is caught cleanly
    res2 = evaluate_url("https://youtube.com./watch", session_active=True, web_whitelist_only=True, rules=rules)
    assert res2.allowed is False
    assert res2.reason == "WHITELIST_DEFAULT"

    # Userinfo phishing does not fool host extraction
    res3 = evaluate_url("https://github.com@youtube.com/", session_active=True, web_whitelist_only=True, rules=rules)
    assert res3.allowed is False
    assert res3.reason == "WHITELIST_DEFAULT"

    # view-source unwrap prevents trivial bypass
    res4 = evaluate_url("view-source:https://youtube.com/", session_active=True, web_whitelist_only=True, rules=rules)
    assert res4.allowed is False
    assert res4.reason == "WHITELIST_DEFAULT"


def test_domain_boundary_and_wildcard_subdomain_semantics() -> None:
    rules = [_allow("github.com")]
    assert evaluate_url("https://github.com", session_active=True, web_whitelist_only=True, rules=rules).allowed is True
    assert evaluate_url("https://gist.github.com/a", session_active=True, web_whitelist_only=True, rules=rules).allowed is True
    assert evaluate_url("https://notgithub.com", session_active=True, web_whitelist_only=True, rules=rules).allowed is False

    # Wildcard *.example.com: matches subdomains (spec 290), does NOT match bare example.com
    wc_rules = [_allow("*.example.com")]
    res_sub = evaluate_url("https://a.example.com", session_active=True, web_whitelist_only=True, rules=wc_rules)
    assert res_sub.allowed is True
    assert res_sub.specificity == 290

    res_deep = evaluate_url("https://a.b.example.com", session_active=True, web_whitelist_only=True, rules=wc_rules)
    assert res_deep.allowed is True
    assert res_deep.specificity == 290

    res_bare = evaluate_url("https://example.com", session_active=True, web_whitelist_only=True, rules=wc_rules)
    assert res_bare.allowed is False
    assert res_bare.reason == "WHITELIST_DEFAULT"


def test_specificity_hierarchy_and_block_tiebreak() -> None:
    rules = [
        _allow("*.*"),
        _block("example.com"),
        _allow("*.example.com"),
        _block("bad.example.com"),
    ]
    # *.* (0) < block example.com (200) < allow *.example.com (290) < block bad.example.com (300)
    assert evaluate_url("https://example.com/", session_active=True, web_whitelist_only=True, rules=rules).allowed is False
    assert evaluate_url("https://good.example.com/", session_active=True, web_whitelist_only=True, rules=rules).allowed is True
    assert evaluate_url("https://bad.example.com/", session_active=True, web_whitelist_only=True, rules=rules).allowed is False
    assert evaluate_url("https://other.org/", session_active=True, web_whitelist_only=True, rules=rules).allowed is True

    # Equal specificity tie-break: BLOCK wins over ALLOW
    tie_rules = [_allow("github.com"), _block("www.github.com")]
    res_tie = evaluate_url("https://github.com/org", session_active=True, web_whitelist_only=True, rules=tie_rules)
    assert res_tie.allowed is False
    assert res_tie.reason == "RULE_BLOCK"
    assert res_tie.specificity == 200


def test_path_segment_boundary_and_query_matching() -> None:
    rules = [
        _block("example.com"),
        _allow("example.com/docs"),
        _allow("youtube.com/watch?v=AbC123&mode=study"),
    ]
    # Segment boundary: /docs matches /docs, /docs/, /docs/v1; NOT /docs2
    res_exact = evaluate_url("https://example.com/docs", session_active=True, web_whitelist_only=True, rules=rules)
    assert res_exact.allowed is True
    assert res_exact.specificity == 1205  # 1000 + 200 + len("/docs")

    assert evaluate_url("https://example.com/docs/intro#top", session_active=True, web_whitelist_only=True, rules=rules).allowed is True
    assert evaluate_url("https://example.com/docs2", session_active=True, web_whitelist_only=True, rules=rules).allowed is False

    # Order-independent query matching with extra params & percent decoding
    assert (
        evaluate_url(
            "https://www.youtube.com/watch?list=PL1&mode=study&v=AbC123&t=42",
            session_active=True,
            web_whitelist_only=True,
            rules=rules,
        ).allowed
        is True
    )
    assert (
        evaluate_url(
            "https://youtube.com/watch?v=AbC123",
            session_active=True,
            web_whitelist_only=True,
            rules=rules,
        ).allowed
        is False
    )
    assert (
        evaluate_url(
            "https://youtube.com/watch?v=AbC1234&mode=study",
            session_active=True,
            web_whitelist_only=True,
            rules=rules,
        ).allowed
        is False
    )


def test_ip_literal_matching_and_fallback_modes() -> None:
    rules = [{"id": 1, "pattern": "192.168.1.10", "rule_type": "ALLOW"}]
    assert evaluate_url("http://192.168.1.10/status", session_active=True, web_whitelist_only=True, rules=rules).allowed is True
    assert evaluate_url("http://192.168.1.11/status", session_active=True, web_whitelist_only=True, rules=rules).allowed is False

    # Fallback modes
    assert evaluate_url("https://random.org", session_active=True, web_whitelist_only=True, rules=[]).reason == "WHITELIST_DEFAULT"
    res_bl = evaluate_url("https://random.org", session_active=True, web_whitelist_only=False, rules=[])
    assert res_bl.allowed is True
    assert res_bl.reason == "BLACKLIST_DEFAULT"


def test_evaluate_snapshot_accepts_model_and_dict() -> None:
    snap = PolicySnapshot(
        schema_version=1,
        generated_at_utc="2026-11-30T05:00:00Z",
        session_active=True,
        session_id=1,
        session_end_time_utc="2026-11-30T08:00:00Z",
        remaining_seconds=10800,
        lock_type="TIMER",
        profile_id=1,
        profile_name="Default Deep Work",
        app_enforcement_mode="MINIMIZE",
        web_whitelist_only=True,
        web_rules=[{"id": 1, "pattern": "github.com", "rule_type": "ALLOW"}],
    )
    assert evaluate_snapshot("https://github.com/login", snap).allowed is True
    assert evaluate_snapshot("https://reddit.com", snap.to_dict()).allowed is False


def test_trailing_slash_domain_specificity_does_not_inflate() -> None:
    rules = [_allow("https://example.com/"), _block("evil.example.com")]
    res = evaluate_url(
        "https://evil.example.com/",
        session_active=True,
        web_whitelist_only=True,
        rules=rules,
    )
    assert res.allowed is False
    assert res.reason == "RULE_BLOCK"
    assert res.matched_pattern == "evil.example.com"
    assert res.specificity == 300

    res_bare = evaluate_url(
        "https://example.com/",
        session_active=True,
        web_whitelist_only=True,
        rules=[_allow("example.com/")],
    )
    assert res_bare.allowed is True
    assert res_bare.specificity == 200

    res_wc = evaluate_url(
        "https://a.example.com/",
        session_active=True,
        web_whitelist_only=True,
        rules=[_allow("*.example.com/")],
    )
    assert res_wc.allowed is True
    assert res_wc.specificity == 290

    # Trailing query separator still counts as query rule (>1000)
    res_query = evaluate_url(
        "https://example.com/?a=1",
        session_active=True,
        web_whitelist_only=True,
        rules=[_allow("example.com/?")],
    )
    assert res_query.allowed is True
    assert res_query.specificity is not None and res_query.specificity > 1000


def test_dot_segment_path_traversal_normalization() -> None:
    rules = [_block("github.com"), _allow("github.com/docs")]

    res_traversal = evaluate_url(
        "https://github.com/docs/../evil",
        session_active=True,
        web_whitelist_only=True,
        rules=rules,
    )
    assert res_traversal.allowed is False
    assert res_traversal.reason == "RULE_BLOCK"
    assert res_traversal.matched_pattern == "github.com"

    res_dot = evaluate_url(
        "https://github.com/docs/./sub",
        session_active=True,
        web_whitelist_only=True,
        rules=rules,
    )
    assert res_dot.allowed is True
    assert res_dot.reason == "RULE_ALLOW"
    assert res_dot.matched_pattern == "github.com/docs"

    res_root_escape = evaluate_url(
        "https://github.com/../../docs/guide",
        session_active=True,
        web_whitelist_only=True,
        rules=rules,
    )
    assert res_root_escape.allowed is True
    assert res_root_escape.reason == "RULE_ALLOW"

    # Rule paths with dot segments also normalize cleanly (including trailing slash rules)
    slash_rules = [_block("github.com"), _allow("github.com/docs/sub/")]
    assert (
        evaluate_url(
            "https://github.com/docs/sub/.",
            session_active=True,
            web_whitelist_only=True,
            rules=slash_rules,
        ).allowed
        is True
    )
    assert (
        evaluate_url(
            "https://github.com/docs/sub/..",
            session_active=True,
            web_whitelist_only=True,
            rules=slash_rules,
        ).allowed
        is False
    )


def test_nested_view_source_wildcard_www_and_port_zero() -> None:
    rules = [_allow("github.com")]

    res_nested_block = evaluate_url(
        "view-source:view-source:https://youtube.com/",
        session_active=True,
        web_whitelist_only=True,
        rules=rules,
    )
    assert res_nested_block.allowed is False
    assert res_nested_block.reason == "WHITELIST_DEFAULT"

    res_nested_allow = evaluate_url(
        "view-source: view-source:https://github.com/org/repo",
        session_active=True,
        web_whitelist_only=True,
        rules=rules,
    )
    assert res_nested_allow.allowed is True
    assert res_nested_allow.reason == "RULE_ALLOW"

    res_empty_vs = evaluate_url(
        "view-source:",
        session_active=True,
        web_whitelist_only=False,
        rules=[_allow("*.*")],
    )
    assert res_empty_vs.allowed is False
    assert res_empty_vs.reason == "INVALID_URL"

    # Port 0 rejected consistently with _split_authority_port
    res_port_zero = evaluate_url(
        "http://github.com:0/",
        session_active=True,
        web_whitelist_only=False,
        rules=[_allow("github.com")],
    )
    assert res_port_zero.allowed is False
    assert res_port_zero.reason == "INVALID_URL"

    # Wildcard base host normalization strips www. consistently
    wc_www = evaluate_url(
        "https://docs.example.com/",
        session_active=True,
        web_whitelist_only=True,
        rules=[_allow("*.www.example.com")],
    )
    assert wc_www.allowed is True
    assert wc_www.specificity == 290
