"""Scope enforcement: confirm once, subdomains allowed, no substring tricks."""
import ipaddress
import re
from urllib.parse import urlparse

import config


class ScopeError(Exception):
    pass


def extract_host(target: str) -> str:
    t = (target or "").strip()
    if "://" in t:
        host = urlparse(t).hostname or ""
    else:
        host = t.split("/")[0].split(":")[0].split("@")[-1]
    return host.strip().lower().rstrip(".")


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def in_scope(target: str, scope=None) -> bool:
    scope = config.ALLOWED_SCOPE if scope is None else scope
    if not scope:
        return False
    host = extract_host(target)
    if not host:
        return False
    for allowed in scope:
        allowed = allowed.strip().lower().lstrip("*.")
        if "/" in allowed:  # CIDR
            try:
                if _is_ip(host) and ipaddress.ip_address(host) in ipaddress.ip_network(allowed, strict=False):
                    return True
            except ValueError:
                continue
        elif _is_ip(allowed):
            if host == allowed:
                return True
        else:
            if host == allowed or host.endswith("." + allowed):
                return True
    return False


def check_scope(target: str, scope=None) -> None:
    """Every target must be inside the confirmed scope. Confirm scope once via
    confirm_scope / ALLOWED_SCOPE / scope.txt, then work flows automatically."""
    scope = config.ALLOWED_SCOPE if scope is None else scope
    if not scope:
        raise ScopeError(
            "Scope not confirmed yet. Confirm once: set ALLOWED_SCOPE=example.com "
            "or call confirm_scope('example.com'). Subdomains are included automatically."
        )
    # Multi-target strings: check every host-like token
    tokens = [t for t in re.split(r"[\s,]+", target or "") if t]
    hosts = [extract_host(t) for t in tokens]
    hosts = [h for h in hosts if h and ("." in h or _is_ip(h))]
    if not hosts:
        hosts = [extract_host(target)]
    for host in hosts:
        if not in_scope(host, scope):
            raise ScopeError(f"Target '{host}' is outside confirmed scope {scope}.")


def confirm_scope(entries) -> list:
    """Persist confirmed scope to scope.txt (one domain/CIDR per line)."""
    if isinstance(entries, str):
        entries = [e.strip() for e in entries.split(",") if e.strip()]
    entries = [e.lower().lstrip("*.") for e in entries]
    config.SCOPE_FILE.write_text("\n".join(entries) + "\n")
    config.ALLOWED_SCOPE = config.load_scope()
    return config.ALLOWED_SCOPE
