"""FlareTracePro-style Cloudflare origin discovery (passive-first).

Sources: crt.sh, CertSpotter, HackerTarget, AlienVault OTX passive DNS,
urlscan.io search. Candidates are resolved, Cloudflare ranges filtered out,
and scored by independent source count. Authorized scope required.
"""
import asyncio
import ipaddress
import json
import socket
import urllib.request
import urllib.parse

import config
from scope import check_scope, extract_host

CF_CACHE = config.LOG_DIR / "cloudflare-ranges.txt"


def _get_json(url, timeout=25):
    req = urllib.request.Request(url, headers={"User-Agent": "BugStrike/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode(errors="ignore"))


def _get_text(url, timeout=25):
    req = urllib.request.Request(url, headers={"User-Agent": "BugStrike/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode(errors="ignore")


def cloudflare_networks():
    nets = []
    try:
        if CF_CACHE.exists():
            text = CF_CACHE.read_text()
        else:
            text = _get_text("https://www.cloudflare.com/ips-v4") + "\n" + \
                   _get_text("https://www.cloudflare.com/ips-v6")
            CF_CACHE.write_text(text)
        for line in text.splitlines():
            line = line.strip()
            if line:
                nets.append(ipaddress.ip_network(line, strict=False))
    except Exception:
        pass
    return nets


def is_cloudflare_ip(ip, nets=None):
    nets = cloudflare_networks() if nets is None else nets
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)


def score_candidate(source_count: int, resolves: bool) -> dict:
    score = min(95, 30 + source_count * 20) if resolves else min(50, source_count * 15)
    label = "strong" if score >= 75 else "moderate" if score >= 45 else "weak"
    return {"score": score, "label": label,
            "reasons": [f"{source_count} independent passive source(s)",
                        "resolves to non-Cloudflare IP" if resolves else "does not resolve publicly"]}


def _passive_names(domain):
    """Return {hostname: set(sources)} from passive sources. Best-effort."""
    found = {}

    def add(name, source):
        name = (name or "").strip().lower().lstrip("*.")
        if name == domain or name.endswith("." + domain):
            found.setdefault(name, set()).add(source)

    try:
        for row in _get_json(f"https://crt.sh/?q=%25.{domain}&output=json"):
            for name in str(row.get("name_value", "")).splitlines():
                add(name, "crt.sh")
    except Exception:
        pass
    try:
        for row in _get_json(f"https://api.certspotter.com/v1/issuances?domain={domain}"
                             "&include_subdomains=true&expand=dns_names"):
            for name in row.get("dns_names", []):
                add(name, "certspotter")
    except Exception:
        pass
    try:
        for line in _get_text(f"https://api.hackertarget.com/hostsearch/?q={domain}").splitlines():
            add(line.split(",")[0], "hackertarget")
    except Exception:
        pass
    try:
        data = _get_json(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns")
        for row in data.get("passive_dns", []):
            add(row.get("hostname"), "alienvault-otx")
    except Exception:
        pass
    try:
        data = _get_json("https://urlscan.io/api/v1/search/?q=" +
                         urllib.parse.quote(f"domain:{domain}"))
        for row in data.get("results", []):
            add((row.get("page") or {}).get("domain"), "urlscan")
    except Exception:
        pass
    return found


def _resolve(host):
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(host, None)})
    except Exception:
        return []


async def flare_origin(domain: str, confirm_scope: bool = False) -> dict:
    """Find candidate origin IPs behind Cloudflare. Scope must be confirmed."""
    host = extract_host(domain)
    check_scope(host)
    if not confirm_scope:
        return {"ok": False, "error": "confirm_scope=True required (authorized testing only)"}
    loop = asyncio.get_event_loop()
    names = await loop.run_in_executor(None, _passive_names, host)
    nets = cloudflare_networks()
    candidates = {}
    for name, sources in list(names.items())[:300]:
        ips = await loop.run_in_executor(None, _resolve, name)
        for ip in ips:
            if is_cloudflare_ip(ip, nets):
                continue
            entry = candidates.setdefault(ip, {"ip": ip, "hostnames": set(), "sources": set()})
            entry["hostnames"].add(name)
            entry["sources"].update(sources)
    results = []
    for entry in candidates.values():
        scored = score_candidate(len(entry["sources"]), True)
        results.append({"ip": entry["ip"], "hostnames": sorted(entry["hostnames"])[:20],
                        "sources": sorted(entry["sources"]), **scored})
    results.sort(key=lambda r: -r["score"])
    return {"ok": True, "domain": host, "passive_names": len(names),
            "candidate_count": len(results), "candidates": results[:50],
            "note": "Candidates only. Verify ownership/authorization before any direct testing."}
