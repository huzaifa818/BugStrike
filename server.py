#!/usr/bin/env python3
"""BugStrike MCP server. Kali tools (150+ registry) + OmniRoute + FlareTracePro origin finder."""
import json
import logging
import sys
from pathlib import Path
from typing import Optional, Dict

from mcp.server.fastmcp import FastMCP

import config
import kali_tools
import registry
import workflows
from flare import flare_origin as _flare_origin
from omnirouter import OmniRouter
from reports import save_report, read_history
from scope import confirm_scope as _confirm_scope

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
                    stream=sys.stderr)
log = logging.getLogger("bugstrike")
mcp = FastMCP("bugstrike")
router = OmniRouter()


def _j(obj) -> str:
    return json.dumps(obj, indent=2, default=str)


# ===== Scope: confirm once, then automatic work inside scope (subdomains included) =====
@mcp.tool()
async def confirm_scope(scope: str) -> str:
    """Confirm authorized scope once, e.g. 'example.com,10.0.0.0/24'. Subdomains included."""
    return _j({"confirmed_scope": _confirm_scope(scope)})


@mcp.tool()
async def get_scope() -> str:
    """Show currently confirmed scope."""
    return _j({"scope": config.ALLOWED_SCOPE})


# ===== Registry: 150+ tools, auto-install on demand =====
@mcp.tool()
async def list_tools(category: Optional[str] = None) -> str:
    """List registry tools with install status. Optional category filter."""
    tools = [{"name": e["name"], "category": e["category"], "desc": e["desc"],
              "installed": registry.is_installed(e["name"])}
             for e in registry.REGISTRY.values()
             if not category or e["category"] == category]
    return _j({"count": len(tools), "installed": registry.installed_count(), "tools": tools})


@mcp.tool()
async def install_tool(name: str) -> str:
    """Install a missing registry tool on demand."""
    return _j(await registry.install_tool(name))


@mcp.tool()
async def run_tool(name: str, args: str = "", target: str = "", timeout: int = 300) -> str:
    """Run any registry tool with arguments. Auto-installs if missing. Scope-checked."""
    try:
        return _j(await kali_tools.run_tool(name, args, target, timeout))
    except Exception as e:
        return _j({"ok": False, "error": str(e)})


# ===== Core specialized wrappers =====
@mcp.tool()
async def nmap_scan(target: str, ports: Optional[str] = None, scan_type: str = "-sV",
                    scripts: Optional[str] = None, os_detect: bool = False,
                    udp: bool = False, timeout: int = 300) -> str:
    """Nmap scan with scripts/OS/UDP options. Scope-checked."""
    return _j(await kali_tools.nmap_scan(target, ports, scan_type, scripts, os_detect, udp, timeout=timeout))


@mcp.tool()
async def nuclei_scan(target: str, severity: str = "critical,high,medium",
                      tags: Optional[str] = None, templates: Optional[str] = None,
                      timeout: int = 600) -> str:
    """Nuclei template scan, parsed findings."""
    return _j(await kali_tools.nuclei_scan(target, severity, tags, templates, timeout=timeout))


@mcp.tool()
async def httpx_probe(targets: str, timeout: int = 120) -> str:
    """Probe HTTP services (newline-separated)."""
    return _j(await kali_tools.httpx_probe(targets, timeout=timeout))


@mcp.tool()
async def subfinder_enum(domain: str, timeout: int = 180) -> str:
    """Passive subdomain enumeration (all sources)."""
    return _j(await kali_tools.subfinder_enum(domain, timeout=timeout))


@mcp.tool()
async def amass_enum(domain: str, passive: bool = True, timeout: int = 300) -> str:
    """Amass subdomain enumeration."""
    return _j(await kali_tools.amass_enum(domain, passive, timeout))


@mcp.tool()
async def gobuster_dir(url: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt",
                       extensions: str = "php,html,js,txt", threads: int = 20, timeout: int = 300) -> str:
    """Directory brute-force with gobuster."""
    return _j(await kali_tools.gobuster_dir(url, wordlist, extensions, threads, timeout))


@mcp.tool()
async def ffuf_fuzz(url: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt",
                    threads: int = 40, timeout: int = 300) -> str:
    """Fuzz with ffuf (FUZZ keyword in URL)."""
    return _j(await kali_tools.ffuf_fuzz(url, wordlist, threads=threads, timeout=timeout))


@mcp.tool()
async def feroxbuster_scan(url: str, depth: int = 2, timeout: int = 300) -> str:
    """Recursive content discovery."""
    return _j(await kali_tools.feroxbuster_scan(url, depth=depth, timeout=timeout))


@mcp.tool()
async def dirsearch_scan(url: str, timeout: int = 300) -> str:
    """Directory/file discovery with dirsearch."""
    return _j(await kali_tools.dirsearch_scan(url, timeout=timeout))


@mcp.tool()
async def sqlmap_scan(url: str, level: int = 1, risk: int = 1,
                      data: Optional[str] = None, cookie: Optional[str] = None,
                      technique: Optional[str] = None, timeout: int = 600) -> str:
    """SQL injection scan with sqlmap."""
    return _j(await kali_tools.sqlmap_scan(url, level, risk, data, cookie, technique, timeout=timeout))


@mcp.tool()
async def dalfox_scan(url: str, blind: Optional[str] = None, timeout: int = 300) -> str:
    """XSS scan with dalfox."""
    return _j(await kali_tools.dalfox_scan(url, blind, timeout))


@mcp.tool()
async def katana_crawl(url: str, depth: int = 3, timeout: int = 300) -> str:
    """Crawl with katana (JS crawling on)."""
    return _j(await kali_tools.katana_crawl(url, depth, timeout=timeout))


@mcp.tool()
async def gau_urls(domain: str, timeout: int = 180) -> str:
    """Historical URLs with gau."""
    return _j(await kali_tools.gau_urls(domain, timeout))


@mcp.tool()
async def wayback_urls(domain: str, timeout: int = 180) -> str:
    """Wayback Machine URLs."""
    return _j(await kali_tools.wayback_urls(domain, timeout))


@mcp.tool()
async def nikto_scan(url: str, timeout: int = 600) -> str:
    """Web server scan with nikto."""
    return _j(await kali_tools.nikto_scan(url, timeout))


@mcp.tool()
async def whatweb_fingerprint(url: str, timeout: int = 60) -> str:
    """Technology fingerprinting."""
    return _j(await kali_tools.whatweb_fingerprint(url, timeout))


@mcp.tool()
async def whois_lookup(domain: str) -> str:
    """WHOIS lookup."""
    return _j(await kali_tools.whois_lookup(domain))


@mcp.tool()
async def dig_lookup(domain: str, record: str = "A") -> str:
    """DNS lookup."""
    return _j(await kali_tools.dig_lookup(domain, record))


@mcp.tool()
async def curl_request(url: str, method: str = "GET",
                       headers: Optional[Dict[str, str]] = None,
                       data: Optional[str] = None, timeout: int = 30) -> str:
    """Raw HTTP request via curl."""
    return _j(await kali_tools.curl_request(url, method, headers, data, timeout))


# ===== FlareTracePro functionality =====
@mcp.tool()
async def flare_origin(domain: str, confirm_scope_flag: bool = False) -> str:
    """Cloudflare origin candidate IPs via passive sources (FlareTracePro-style).
    Requires confirmed scope + confirm_scope_flag=True."""
    try:
        return _j(await _flare_origin(domain, confirm_scope_flag))
    except Exception as e:
        return _j({"ok": False, "error": str(e)})


# ===== Workflows / reports / history =====
@mcp.tool()
async def bug_bounty_recon(domain: str) -> str:
    """Full recon: subfinder -> httpx -> gau -> nuclei on all live hosts + report."""
    return _j(await workflows.bug_bounty_recon(domain))


@mcp.tool()
async def web_vuln_scan(url: str, depth: str = "quick") -> str:
    """Vuln scan: quick or full (adds dalfox + nikto) + report."""
    return _j(await workflows.web_vuln_scan(url, depth))


@mcp.tool()
async def history(limit: int = 20) -> str:
    """Recent scan history."""
    return _j({"history": read_history(limit)})


# ===== OmniRoute =====
@mcp.tool()
async def list_models() -> str:
    """List models available on local OmniRoute."""
    try:
        return _j({"models": await router.list_models()})
    except Exception as e:
        return _j({"error": str(e), "base_url": config.OMNIROUTER_BASE_URL,
                   "hint": "Start OmniRoute in Kali and set OMNIROUTER_API_KEY in .env"})


@mcp.tool()
async def ask_model(prompt: str, model: Optional[str] = None,
                    system: Optional[str] = None) -> str:
    """Ask OmniRoute model (default auto/best-free)."""
    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    if not system:
        instr = Path(__file__).parent / "AGENT_INSTRUCTIONS.md"
        if instr.exists():
            messages.append({"role": "system", "content": instr.read_text()})
    messages.append({"role": "user", "content": prompt})
    try:
        reply = await router.chat(messages, model=model)
        return _j({"model": model or config.OMNIROUTER_DEFAULT_MODEL, "reply": reply})
    except Exception as e:
        return _j({"error": str(e), "base_url": config.OMNIROUTER_BASE_URL})


# ===== Meta =====
@mcp.tool()
async def check_setup() -> str:
    """Verify environment: registry size, installed count, scope, OmniRoute config."""
    return _j({"registry_tools": len(registry.REGISTRY),
               "installed_tools": registry.installed_count(),
               "scope": config.ALLOWED_SCOPE,
               "auto_install": config.AUTO_INSTALL,
               "omnirouter_base_url": config.OMNIROUTER_BASE_URL,
               "omnirouter_key_set": bool(config.OMNIROUTER_API_KEY),
               "default_model": config.OMNIROUTER_DEFAULT_MODEL,
               "rate_limit_rps": config.RATE_LIMIT_RPS})


@mcp.tool()
async def health() -> str:
    """Quick health check."""
    return _j({"status": "ok", "server": "bugstrike", "version": __import__("version").VERSION,
               "registry_tools": len(registry.REGISTRY)})



@mcp.tool()
async def msf_search(query: str) -> str:
    """Metasploit module search (read-only)."""
    return _j(await kali_tools.msf_search(query))


@mcp.tool()
async def msf_module(module: str, options: Optional[Dict] = None,
                     action: str = "check", target: str = "") -> str:
    """Metasploit module use within confirmed scope. action: check|run|info."""
    return _j(await kali_tools.msf_module(module, options=options,
                                          action=action, target=target))


@mcp.tool()
async def msfvenom_payload(payload: str, lhost: str, lport: int = 4444,
                           fmt: str = "raw") -> str:
    """Payload generation for authorized lab only; saved, never executed."""
    return _j(await kali_tools.msfvenom_payload(payload, lhost, lport, fmt))


@mcp.tool()
async def doctor() -> str:
    """Root/sudo/privileged-tools check with fallbacks."""
    import privileges
    return _j(privileges.doctor(registry))

if __name__ == "__main__":
    log.info("Starting BugStrike MCP server v1.2.0")
    mcp.run()
