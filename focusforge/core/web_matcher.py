"""Deterministic URL/domain/path rule evaluator matching PROJECT.md §4."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import ipaddress
from typing import Any, Mapping, Sequence
from urllib.parse import parse_qsl, urlparse

from focusforge.core.config import DEFAULT_API_PORT
from focusforge.core.models import PolicySnapshot, WEB_RULE_TYPES, WebRule

INTERNAL_EXEMPT_SCHEMES: frozenset[str] = frozenset(
    {"chrome-extension", "about", "devtools"}
)
LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost"})


@dataclass(frozen=True)
class MatchResult:
    """Result of evaluating a URL against an active FocusForge web policy."""

    allowed: bool
    reason: str
    matched_pattern: str | None = None
    matched_rule_type: str | None = None
    specificity: int | None = None


@dataclass(frozen=True)
class _CompiledRule:
    raw_pattern: str
    rule_type: str
    kind: str  # "GLOBAL", "WILDCARD", "HOST"
    host: str
    port: int | None
    is_ip: bool
    has_path_or_query: bool
    rule_path: str
    has_query: bool
    rule_params: Counter[tuple[str, str]]
    specificity: int


def _is_ip_literal(host: str) -> bool:
    if not host:
        return False
    candidate = host.strip("[]")
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _normalize_path(path: str) -> str:
    """Normalize '.' and '..' path segments per RFC 3986 §5.2.4, preserving trailing '/' and root '/'."""
    if not path:
        return "/"
    inp = path if path.startswith("/") else "/" + path
    out: list[str] = []
    while inp:
        if inp.startswith("../"):
            inp = inp[3:]
        elif inp.startswith("./"):
            inp = inp[2:]
        elif inp.startswith("/./"):
            inp = "/" + inp[3:]
        elif inp == "/.":
            inp = "/"
        elif inp.startswith("/../"):
            inp = "/" + inp[4:]
            if out:
                out.pop()
        elif inp == "/..":
            inp = "/"
            if out:
                out.pop()
        elif inp in (".", ".."):
            inp = ""
        else:
            next_slash = inp.find("/", 1) if inp.startswith("/") else inp.find("/")
            if next_slash == -1:
                out.append(inp)
                inp = ""
            else:
                out.append(inp[:next_slash])
                inp = inp[next_slash:]
    result = "".join(out)
    return result or "/"


def normalize_host(raw_host: str) -> str:
    """Lowercase host, strip trailing FQDN dot, and strip leading 'www.' when >= 2 dots."""
    host = raw_host.strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if host.startswith("www.") and host.count(".") >= 2:
        host = host[4:]
    return host


def _split_authority_port(authority: str) -> tuple[str, int | None] | None:
    """Split userinfo/host/port from an authority string safely."""
    if not authority:
        return None
    if "@" in authority:
        authority = authority.rsplit("@", 1)[-1]
    if not authority:
        return None

    if authority.startswith("["):
        end_bracket = authority.find("]")
        if end_bracket == -1:
            return None
        host_part = authority[1:end_bracket]
        remainder = authority[end_bracket + 1 :]
        if remainder == "":
            return host_part, None
        if remainder.startswith(":"):
            port_str = remainder[1:]
            if not port_str.isdigit():
                return None
            port = int(port_str)
            if not (1 <= port <= 65535):
                return None
            return host_part, port
        return None

    if ":" in authority:
        if authority.count(":") == 1:
            host_part, port_str = authority.split(":", 1)
            if port_str == "":
                return host_part, None
            if not port_str.isdigit():
                return None
            port = int(port_str)
            if not (1 <= port <= 65535):
                return None
            return host_part, port
        # Unbracketed IPv6 literal
        return authority, None

    return authority, None


def _compile_rule(rule: WebRule | Mapping[str, Any]) -> _CompiledRule | None:
    if isinstance(rule, WebRule):
        raw_pattern = rule.pattern
        rule_type = rule.rule_type
    elif isinstance(rule, Mapping):
        raw_pattern = str(rule.get("pattern", ""))
        rule_type = str(rule.get("rule_type", ""))
    else:
        return None

    pat = raw_pattern.strip()
    if not pat or rule_type not in WEB_RULE_TYPES:
        return None

    if pat in ("*", "*.*"):
        return _CompiledRule(
            raw_pattern=pat,
            rule_type=rule_type,
            kind="GLOBAL",
            host="",
            port=None,
            is_ip=False,
            has_path_or_query=False,
            rule_path="/",
            has_query=False,
            rule_params=Counter(),
            specificity=0,
        )

    body = pat
    lower_body = body.lower()
    if lower_body.startswith("http://"):
        body = body[7:]
    elif lower_body.startswith("https://"):
        body = body[8:]
    elif "://" in body:
        # Non-http(s) rule patterns are ignored for http(s) evaluation
        return None

    # Strip any fragment
    if "#" in body:
        body = body.split("#", 1)[0]

    slash_idx = body.find("/")
    q_idx = body.find("?")
    split_indices = [idx for idx in (slash_idx, q_idx) if idx != -1]
    if split_indices:
        split_at = min(split_indices)
        authority = body[:split_at]
        rest = body[split_at:]
        has_path_or_query = True
    else:
        authority = body
        rest = ""
        has_path_or_query = False

    parsed_auth = _split_authority_port(authority)
    if parsed_auth is None:
        return None
    raw_host_part, rule_port = parsed_auth
    if not raw_host_part or any(ch.isspace() for ch in raw_host_part):
        return None

    raw_host_lower = raw_host_part.lower().rstrip(".")
    if raw_host_lower.startswith("*."):
        raw_base = raw_host_lower[2:].strip(".")
        if not raw_base or "*" in raw_base:
            return None
        base_host = normalize_host(raw_base)
        if not base_host or _is_ip_literal(base_host):
            return None
        kind = "WILDCARD"
        host = base_host
        is_ip = False
        label_count = 1 + len(base_host.split("."))
        host_specificity = label_count * 100 - 10
    else:
        if "*" in raw_host_lower:
            return None
        host = normalize_host(raw_host_lower)
        if not host:
            return None
        kind = "HOST"
        is_ip = _is_ip_literal(host)
        label_count = 1 if is_ip else len(host.split("."))
        host_specificity = label_count * 100

    if has_path_or_query:
        try:
            if rest.startswith("?"):
                parsed_rest = urlparse("http://dummy/" + rest)
            else:
                parsed_rest = urlparse("http://dummy" + rest)
        except ValueError:
            return None
        rule_path = _normalize_path(parsed_rest.path or "/")
        has_query = "?" in rest
        if rule_path == "/" and not has_query:
            has_path_or_query = False
            rule_params = Counter()
            specificity = host_specificity
        else:
            rule_params = (
                Counter(parse_qsl(parsed_rest.query, keep_blank_values=True))
                if has_query
                else Counter()
            )
            normalized_path_and_query = rule_path + (
                "?" + parsed_rest.query if parsed_rest.query else ""
            )
            specificity = 1000 + host_specificity + len(normalized_path_and_query)
    else:
        rule_path = "/"
        has_query = False
        rule_params = Counter()
        specificity = host_specificity

    return _CompiledRule(
        raw_pattern=pat,
        rule_type=rule_type,
        kind=kind,
        host=host,
        port=rule_port,
        is_ip=is_ip,
        has_path_or_query=has_path_or_query,
        rule_path=rule_path,
        has_query=has_query,
        rule_params=rule_params,
        specificity=specificity,
    )


def _host_matches(
    compiled: _CompiledRule, cand_host: str, cand_port: int
) -> bool:
    if compiled.kind == "GLOBAL":
        return True
    if compiled.port is not None and cand_port != compiled.port:
        return False
    if compiled.kind == "WILDCARD":
        return cand_host.endswith("." + compiled.host)
    if compiled.is_ip:
        return cand_host == compiled.host
    return cand_host == compiled.host or cand_host.endswith("." + compiled.host)


def _path_matches(rule_path: str, cand_path: str) -> bool:
    if rule_path == "/":
        return True
    if rule_path.endswith("/"):
        return cand_path.startswith(rule_path)
    return cand_path == rule_path or cand_path.startswith(rule_path + "/")


def _query_matches(
    rule_params: Counter[tuple[str, str]],
    cand_param_counts: Counter[tuple[str, str]],
) -> bool:
    for pair, required_count in rule_params.items():
        if cand_param_counts.get(pair, 0) < required_count:
            return False
    return True


def _rule_matches(
    compiled: _CompiledRule,
    cand_host: str,
    cand_port: int,
    cand_path: str,
    cand_param_counts: Counter[tuple[str, str]],
) -> bool:
    if not _host_matches(compiled, cand_host, cand_port):
        return False
    if not compiled.has_path_or_query:
        return True
    if not _path_matches(compiled.rule_path, cand_path):
        return False
    if compiled.has_query and compiled.rule_params:
        return _query_matches(compiled.rule_params, cand_param_counts)
    return True


def evaluate_url(
    url: str,
    *,
    session_active: bool,
    web_whitelist_only: bool,
    rules: Sequence[WebRule | Mapping[str, Any]],
) -> MatchResult:
    """Evaluate whether a candidate URL is allowed under the given session & web rules."""
    if not session_active:
        return MatchResult(allowed=True, reason="NO_ACTIVE_SESSION")

    if not isinstance(url, str) or not url.strip():
        return MatchResult(allowed=False, reason="INVALID_URL")

    raw_url = url.strip()
    while raw_url.lower().startswith("view-source:"):
        inner = raw_url[len("view-source:") :].lstrip()
        if not inner:
            return MatchResult(allowed=False, reason="INVALID_URL")
        if inner.lower().startswith(("http://", "https://", "view-source:")):
            raw_url = inner
        else:
            break

    try:
        parsed = urlparse(raw_url)
    except ValueError:
        return MatchResult(allowed=False, reason="INVALID_URL")

    scheme = parsed.scheme.lower()
    if scheme in INTERNAL_EXEMPT_SCHEMES:
        return MatchResult(allowed=True, reason="INTERNAL_EXEMPT")

    if scheme not in ("http", "https"):
        return MatchResult(allowed=True, reason="NON_HTTP_SCHEME")

    try:
        explicit_port = parsed.port
    except ValueError:
        return MatchResult(allowed=False, reason="INVALID_URL")

    if explicit_port is not None and not (1 <= explicit_port <= 65535):
        return MatchResult(allowed=False, reason="INVALID_URL")

    # Guard against empty port syntax like http://github.com:/path or unparseable netloc
    netloc = parsed.netloc
    if "@" in netloc:
        netloc_hostport = netloc.rsplit("@", 1)[-1]
    else:
        netloc_hostport = netloc
    if netloc_hostport.endswith(":"):
        return MatchResult(allowed=False, reason="INVALID_URL")

    raw_host = (parsed.hostname or "").lower().rstrip(".")
    if not raw_host or any(ch.isspace() for ch in raw_host):
        return MatchResult(allowed=False, reason="INVALID_URL")

    effective_port = (
        explicit_port
        if explicit_port is not None
        else (443 if scheme == "https" else 80)
    )

    # Loopback FocusForge API exemption (exact port 48921 only)
    if (
        scheme == "http"
        and raw_host in LOOPBACK_HOSTS
        and explicit_port == DEFAULT_API_PORT
    ):
        return MatchResult(allowed=True, reason="INTERNAL_EXEMPT")

    cand_host = normalize_host(raw_host)
    if not cand_host:
        return MatchResult(allowed=False, reason="INVALID_URL")

    cand_path = _normalize_path(parsed.path or "/")
    cand_param_counts = Counter(parse_qsl(parsed.query, keep_blank_values=True))

    best_match: _CompiledRule | None = None
    best_rank: tuple[int, int] = (-1, -1)

    for rule in rules:
        compiled = _compile_rule(rule)
        if compiled is None:
            continue
        if _rule_matches(compiled, cand_host, effective_port, cand_path, cand_param_counts):
            rank = (compiled.specificity, 1 if compiled.rule_type == "BLOCK" else 0)
            if rank > best_rank:
                best_rank = rank
                best_match = compiled

    if best_match is not None:
        if best_match.rule_type == "ALLOW":
            return MatchResult(
                allowed=True,
                reason="RULE_ALLOW",
                matched_pattern=best_match.raw_pattern,
                matched_rule_type="ALLOW",
                specificity=best_match.specificity,
            )
        return MatchResult(
            allowed=False,
            reason="RULE_BLOCK",
            matched_pattern=best_match.raw_pattern,
            matched_rule_type="BLOCK",
            specificity=best_match.specificity,
        )

    if web_whitelist_only:
        return MatchResult(allowed=False, reason="WHITELIST_DEFAULT")
    return MatchResult(allowed=True, reason="BLACKLIST_DEFAULT")


def evaluate_snapshot(
    url: str, snapshot: PolicySnapshot | Mapping[str, Any]
) -> MatchResult:
    """Evaluate a URL directly against a PolicySnapshot object or JSON dict."""
    if isinstance(snapshot, PolicySnapshot):
        return evaluate_url(
            url,
            session_active=snapshot.session_active,
            web_whitelist_only=snapshot.web_whitelist_only,
            rules=snapshot.web_rules,
        )
    return evaluate_url(
        url,
        session_active=bool(snapshot["session_active"]),
        web_whitelist_only=bool(snapshot["web_whitelist_only"]),
        rules=snapshot.get("web_rules", ()),
    )
