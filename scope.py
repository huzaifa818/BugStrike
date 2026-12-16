"""Scope enforcement: confirm once, subdomains/IP/CIDR allowed, no substring tricks."""
import ipaddress
import re
from urllib.parse import urlparse

import config


class ScopeError(Exception):
    pass


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(str(host).strip().strip("[]"))
        return True
    except ValueError:
        return False


def is_cidr(host: str) -> bool:
    try:
        return "/" in str(host) and bool(ipaddress.ip_network(str(host).strip(), strict=False))
    except ValueError:
        return False


def _is_ip(host: str) -> bool:
    return is_ip(host)


def extract_host(target: str) -> str:
    """Domain, IPv4, IPv6 (bare/bracketed), CIDR, host:port ya URL se host nikalo."""
    t = (target or "").strip().strip(",;)")
    if not t:
        return ""
    if "://" in t:
        return (urlparse(t).hostname or "").strip().lower().rstrip(".")
    t = t.split("/")[0] if not is_cidr(t) else t
    if is_cidr(t):
        return str(ipaddress.ip_network(t, strict=False))
    if t.startswith("["):  # [::1]:443
        end = t.find("]")
        host = t[1:end] if end > 0 else t.strip("[]")
        return str(ipaddress.ip_address(host)) if is_ip(host) else host.lower()
    host = t.split("@")[-1]
    if is_ip(host):  # bare IPv4 / IPv6 (colons ke saath)
        return str(ipaddress.ip_address(host))
    host = host.split(":")[0]  # domain:port ya IPv4:port
    if is_ip(host):
        return str(ipaddress.ip_address(host))
    return host.strip().lower().rstrip(".")


def host_url(host: str, scheme: str = "https") -> str:
    """URL banao; IPv6 brackets ke baghair URL ghalat hota hai."""
    h = extract_host(host)
    return f"{scheme}://[{h}]" if ":" in h and is_ip(h) else f"{scheme}://{h}"


def valid_target(target: str) -> bool:
    host = extract_host(target)
    if not host:
        return False
    if is_ip(host) or is_cidr(host):
        return True
    if re.fullmatch(r"[0-9.]+", host):  # 999.1.1.1 jaisi ghalat IP domain nahi
        return False
    return bool(re.fullmatch(r"(?=.{1,253}$)([a-z0-9-]+\.)+[a-z]{2,}", host))


def in_scope(target: str, scope=None) -> bool:
    scope = config.ALLOWED_SCOPE if scope is None else scope
    if not scope:
        return False
    host = extract_host(target)
    if not host:
        return False
    for allowed in scope:
        allowed = extract_host(str(allowed).strip().lstrip("*."))
        if is_cidr(allowed):
            try:
                net = ipaddress.ip_network(allowed, strict=False)
                if is_ip(host) and ipaddress.ip_address(host) in net:
                    return True
                if is_cidr(host) and ipaddress.ip_network(host, strict=False).subnet_of(net):
                    return True
            except ValueError:
                continue
        elif is_ip(allowed):
            if host == allowed:
                return True
        elif host == allowed or host.endswith("." + allowed):
            return True
    return False


def check_scope(target: str, scope=None) -> None:
    """Every target must be inside the confirmed scope (domain/IP/CIDR)."""
    scope = config.ALLOWED_SCOPE if scope is None else scope
    if not scope:
        raise ScopeError(
            "Scope not confirmed yet. Confirm once: set ALLOWED_SCOPE=example.com "
            "or an IP/CIDR, or call confirm_scope('example.com'). "
            "Subdomains are included automatically."
        )
    tokens = [t for t in re.split(r"[\s,]+", target or "") if t]
    hosts = [extract_host(t) for t in tokens]
    hosts = [h for h in hosts if h and ("." in h or ":" in h)]
    if not hosts:
        hosts = [extract_host(target)]
    for host in hosts:
        if not in_scope(host, scope):
            raise ScopeError(f"Target '{host}' is outside confirmed scope {scope}.")


def confirm_scope(entries) -> list:
    """Persist confirmed scope to scope.txt (domain/IP/CIDR per line)."""
    if isinstance(entries, str):
        entries = [e.strip() for e in entries.split(",") if e.strip()]
    cleaned = []
    for e in entries:
        host = extract_host(str(e).strip().lstrip("*."))
        if not valid_target(host):
            raise ScopeError(f"Sahi domain/IP/CIDR likho: {e!r}")
        if host not in cleaned:
            cleaned.append(host)
    config.SCOPE_FILE.write_text("\n".join(cleaned) + "\n")
    config.ALLOWED_SCOPE = config.load_scope()
    return config.ALLOWED_SCOPE
