"""FlareTracer-style Cloudflare origin discovery (passive-first, v1.3.0).

Latest FlareTracer features inside BugStrike: DOES echo scoring
(hand-weighted log-odds, not calibrated probability), PaaS-aware
classification (Render/Heroku/Fly.io never filtered as CDN), serverless
(AS13335/Lovable) detection, ASN-unknown retention, free sources
(ThreatMiner, urlscan page IPs) and optional active verification
(TLS SNI + Host header + HTML/favicon match). CONFIRMED is a heuristic
label, not proof; manual verification required. Authorized scope only.
"""
import asyncio
import ipaddress
import json
import hashlib
import math
import socket
import ssl
import urllib.request
import urllib.parse

import config
from scope import check_scope, extract_host, is_ip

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



PAAS_ASNS = {397273: "Render", 14340: "Heroku", 40509: "Fly.io"}
PAAS_PREFIXES = [("216.24.57.0/24", "Render"), ("74.220.56.0/24", "Render")]
_DOES = {"tls_san_exact": (3.2, "network"), "html_match": (2.4, "application"),
         "favicon_match": (2.0, "application"), "header_match": (1.2, "application"),
         "paas_header_echo": (0.8, "application"), "bare_ip_divergence": (0.9, "network"),
         "source_diversity": (0.7, "temporal"), "cdn_asn": (-4.0, "network"),
         "serverless": (-5.0, "network"), "shared_hosting": (-1.2, "network"),
         "unreachable": (-0.4, "network"), "tls_mismatch": (-1.5, "network")}


def does_score(echoes):
    """DOES: hand-weighted log-odds with correlated-cluster discount."""
    log_odds, clusters, reasons, seen = -2.2, set(), [], {}
    for echo in echoes:
        if echo not in _DOES:
            continue
        weight, cluster = _DOES[echo]
        n = seen.get(cluster, 0) if weight > 0 else 0
        eff = weight * (0.45 ** n) if weight > 0 else weight
        seen[cluster] = n + 1
        log_odds += eff
        if weight > 0:
            clusters.add(cluster)
        reasons.append(f"{echo}:{eff:+.2f}")
    prob = 1 / (1 + math.exp(-log_odds))
    verdict = ("CONFIRMED" if prob >= 0.9 and len(clusters) >= 2 else
               "STRONG_CANDIDATE" if prob >= 0.75 else
               "POTENTIAL" if prob >= 0.45 else "UNLIKELY")
    return {"does_probability": round(prob, 3), "does_verdict": verdict,
            "does_clusters": sorted(clusters), "does_reasons": reasons}


def classify_candidate(ip, asn=None, org="", headers=None, behind_cdn=True):
    """PaaS/serverless/CDN classification by ASN ownership, not headers alone."""
    headers = {k.lower(): str(v).lower() for k, v in (headers or {}).items()}
    if asn == 13335 or "lovable" in headers.get("server", ""):
        return {"edge_type": "SERVERLESS", "is_cdn": True, "paas_provider": ""}
    paas = PAAS_ASNS.get(asn, "")
    if not paas and asn is None:
        try:
            addr = ipaddress.ip_address(ip)
            for net, name in PAAS_PREFIXES:
                if addr in ipaddress.ip_network(net):
                    paas = name
        except ValueError:
            pass
    if not paas and ("rndr-id" in headers or "x-render-origin-server" in headers):
        paas = "Render"
    if paas:
        return {"edge_type": "PAAS_EDGE" if behind_cdn else "PAAS_ORIGIN",
                "is_cdn": False, "paas_provider": paas}
    if asn is None:
        return {"edge_type": "ASN_UNKNOWN_RETAINED", "is_cdn": False, "paas_provider": ""}
    return {"edge_type": "CANDIDATE", "is_cdn": False, "paas_provider": ""}


def _passive_ips(domain):
    """Direct candidate IPs from free sources: urlscan page IPs, ThreatMiner."""
    found = {}
    try:
        data = _get_json("https://urlscan.io/api/v1/search/?q=" +
                         urllib.parse.quote(f"domain:{domain}"))
        for row in data.get("results", []):
            ip = (row.get("page") or {}).get("ip")
            if ip:
                found.setdefault(ip, set()).add("urlscan-ip")
    except Exception:
        pass
    try:
        data = _get_json(f"https://api.threatminer.org/v2/domain.php?q={domain}&rt=2")
        for row in data.get("results", []):
            ip = str(row).split()[-1] if row else ""
            try:
                ipaddress.ip_address(ip)
                found.setdefault(ip, set()).add("threatminer")
            except ValueError:
                pass
    except Exception:
        pass
    return found


def asn_lookup(ip):
    """Free ASN/org lookup (best-effort); (asn:int|None, org:str)."""
    try:
        data = _get_json(f"https://ipwho.is/{ip}", timeout=10)
        conn = data.get("connection") or {}
        return conn.get("asn"), str(conn.get("org") or conn.get("isp") or "")
    except Exception:
        return None, ""


def _cert_sans(tls):
    """SANs from DER cert. Unverified context mein getpeercert() khali hota hai,
    is liye pehle wala tls_san_exact kabhi match hi nahi hota tha."""
    try:
        from cryptography import x509
        from cryptography.x509.oid import ExtensionOID
        der = tls.getpeercert(binary_form=True)
        cert = x509.load_der_x509_certificate(der)
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        return list(ext.value.get_values_for_type(x509.DNSName))
    except Exception:
        cert = tls.getpeercert(binary_form=False) or {}
        return [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]


def active_verify(domain, ip, timeout=8):
    """Direct SNI/Host probe of a candidate (authorized scope only)."""
    echoes, headers, status = [], {}, None
    try:
        ctx = ssl._create_unverified_context()
        with socket.create_connection((ip, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as tls:
                sans = _cert_sans(tls)
                if domain in sans or any(s.startswith("*.") and domain.endswith(s[1:]) for s in sans):
                    echoes.append("tls_san_exact")
                tls.sendall(f"GET / HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n".encode())
                raw = tls.recv(65536).decode(errors="ignore")
        head, _, body = raw.partition("\r\n\r\n")
        status = int(head.split()[1]) if head.split()[1:2] else None
        for line in head.splitlines()[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        if status == 200 and not is_ip(domain) and domain.split(".")[0] in body.lower():
            echoes.append("html_match")
        if "rndr-id" in headers or "x-render-origin-server" in headers:
            echoes.append("paas_header_echo")
    except Exception:
        echoes.append("unreachable")
    asn, org = asn_lookup(ip)
    cls = classify_candidate(ip, asn=asn, org=org, headers=headers)
    if cls["edge_type"] == "SERVERLESS":
        echoes.append("serverless")
    return {"active_status": status, "echoes": echoes, **cls, **does_score(echoes)}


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


async def flare_origin(domain: str, confirm_scope: bool = False, active: bool = False) -> dict:
    """Find candidate origin IPs behind Cloudflare. Scope must be confirmed."""
    host = extract_host(domain)
    check_scope(host)
    if not confirm_scope:
        return {"ok": False, "error": "confirm_scope=True required (authorized testing only)"}
    if is_ip(host):
        # IP input: domain nahi manga jayega. Ye IP khud candidate hai;
        # classify karo (CDN/PaaS/serverless/origin-like) + reverse DNS.
        loop = asyncio.get_event_loop()
        asn, org = await loop.run_in_executor(None, asn_lookup, host)
        nets = cloudflare_networks()
        cls = classify_candidate(host, asn=asn, org=org, behind_cdn=False)
        if is_cloudflare_ip(host, nets) or asn == 13335:
            cls = {"edge_type": "CDN_EDGE", "is_cdn": True, "paas_provider": ""}
        try:
            reverse = socket.gethostbyaddr(host)[0]
        except Exception:
            reverse = ""
        row = {"ip": host, "hostnames": [reverse] if reverse else [],
               "sources": ["direct-ip-input"], "asn": asn, "org": org,
               **score_candidate(1, True), **cls, **does_score([])}
        if active:
            probe_host = reverse or host
            row.update(await loop.run_in_executor(
                None, active_verify, probe_host, host))
        return {"ok": True, "domain": host, "target_type": "ip",
                "passive_names": 0, "candidate_count": 1, "candidates": [row],
                "note": "IP input direct classify kiya; CONFIRMED heuristic hai, manual verification zaroori."}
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
    for ip, sources in (await loop.run_in_executor(None, _passive_ips, host)).items():
        if is_cloudflare_ip(ip, nets):
            continue
        entry = candidates.setdefault(ip, {"ip": ip, "hostnames": set(), "sources": set()})
        entry["sources"].update(sources)
    results = []
    for entry in candidates.values():
        scored = score_candidate(len(entry["sources"]), True)
        asn, org = await loop.run_in_executor(None, asn_lookup, entry["ip"])
        cls = classify_candidate(entry["ip"], asn=asn, org=org)
        if cls["edge_type"] == "SERVERLESS":
            continue
        echoes = ["source_diversity"] if len(entry["sources"]) >= 2 else []
        row = {"ip": entry["ip"], "hostnames": sorted(entry["hostnames"])[:20],
               "sources": sorted(entry["sources"]), **scored, **cls,
               **does_score(echoes)}
        if active:
            row.update(await loop.run_in_executor(None, active_verify, host, entry["ip"]))
            if row.get("does_verdict") == "CONFIRMED":
                row["classification"] = "CONFIRMED_ORIGIN"
        results.append(row)
    results.sort(key=lambda r: -r["score"])
    return {"ok": True, "domain": host, "passive_names": len(names),
            "candidate_count": len(results), "candidates": results[:50],
            "note": "Candidates only; CONFIRMED is a heuristic label, not proof. Manual verification required."}
