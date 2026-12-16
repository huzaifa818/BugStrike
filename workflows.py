"""Multi-step workflows. Scope confirmed once; subdomains included."""
import json
from typing import Dict, Any

import kali_tools
from reports import save_report, log_history
from scope import check_scope, host_url, is_cidr, is_ip


async def bug_bounty_recon(domain: str, max_nuclei_hosts: int = 50) -> Dict[str, Any]:
    """subfinder + amass -> httpx -> gau/wayback -> nuclei on ALL live hosts (capped)."""
    check_scope(domain)
    if is_ip(domain) or is_cidr(domain):
        # IP target: subdomain/gau domain tools nahi chalenge.
        url = host_url(domain)
        results: Dict[str, Any] = {"domain": domain, "target_type": "ip", "phases": {}}
        results["phases"]["nmap"] = await kali_tools.nmap_scan(domain)
        results["phases"]["httpx"] = await kali_tools.httpx_probe(url)
        results["phases"]["nuclei"] = await kali_tools.nuclei_scan(url, severity="critical,high")
        results["report"] = save_report(f"recon-{domain}", results)
        log_history({"workflow": "ip_recon", "target": domain})
        return results
    results: Dict[str, Any] = {"domain": domain, "phases": {}}
    subdomains = set()
    sub = await kali_tools.subfinder_enum(domain)
    for line in (sub.get("stdout") or "").splitlines():
        if line.strip():
            subdomains.add(line.strip())
    results["phases"]["subfinder"] = {"count": len(subdomains)}
    subdomains = sorted(subdomains)
    results["subdomains"] = subdomains[:1000]

    live = []
    if subdomains:
        probe = await kali_tools.httpx_probe("\n".join(subdomains))
        for line in (probe.get("stdout") or "").splitlines():
            try:
                live.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    results["phases"]["httpx"] = {"count": len(live), "live_hosts": live[:500]}

    gau = await kali_tools.gau_urls(domain)
    urls = [l.strip() for l in (gau.get("stdout") or "").splitlines() if l.strip()]
    results["phases"]["gau"] = {"count": len(urls), "urls": urls[:500]}

    # Nuclei on every live host, capped for safety/time
    findings = []
    hosts = [(h.get("url") or h.get("input")) for h in live if h.get("url") or h.get("input")]
    for host in hosts[:max_nuclei_hosts]:
        url = host if host.startswith("http") else f"https://{host}"
        nuc = await kali_tools.nuclei_scan(url, severity="critical,high")
        findings.extend(nuc.get("findings", []))
    results["phases"]["nuclei"] = {"hosts_scanned": min(len(hosts), max_nuclei_hosts),
                                   "finding_count": len(findings), "findings": findings[:200]}
    results["report"] = save_report(f"recon-{domain}", results)
    log_history({"workflow": "bug_bounty_recon", "target": domain,
                 "findings": len(findings)})
    return results


async def web_vuln_scan(url: str, depth: str = "quick") -> Dict[str, Any]:
    check_scope(url)
    results: Dict[str, Any] = {"url": url, "depth": depth, "phases": {}}
    results["phases"]["whatweb"] = await kali_tools.whatweb_fingerprint(url)
    severity = "critical,high" if depth == "quick" else "critical,high,medium"
    nuc = await kali_tools.nuclei_scan(url, severity=severity)
    results["phases"]["nuclei"] = {"finding_count": nuc.get("finding_count", 0),
                                   "findings": nuc.get("findings", [])[:200]}
    if depth != "quick":
        results["phases"]["dalfox"] = await kali_tools.dalfox_scan(url)
        results["phases"]["nikto"] = await kali_tools.nikto_scan(url)
    results["report"] = save_report("web-vuln-scan", results)
    log_history({"workflow": "web_vuln_scan", "target": url})
    return results
