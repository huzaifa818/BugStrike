"""Safe Kali tool execution: no shell, scope-checked, auto-install on demand."""
import asyncio
import json
import re
import shlex
import shutil
import time
from typing import List, Dict, Any, Optional

import config
import privileges
import registry
from reports import log_history
from scope import check_scope, ScopeError  # noqa: F401  (re-exported)



def normalize_result(result, tool="", target=""):
    """Structured result: process chala != assessment complete."""
    if not isinstance(result, dict):
        result = {"ok": False, "error": str(result)}
    out = (result.get("stdout") or "") + "\n" + (result.get("stderr") or "")
    low = out.lower()
    err = str(result.get("error") or "")
    if "timeout" in err.lower():
        status, assess = "timed_out", "inconclusive"
    elif "scope" in err.lower() and ("bahir" in err.lower() or "outside" in err.lower() or "lazmi" in err.lower()):
        status, assess = "blocked_scope", "inconclusive"
    elif result.get("ok"):
        status, assess = "completed", "completed"
    else:
        status, assess = "failed", "inconclusive"
    # Semantic failures: exit 0 lekin target reach nahi hua
    if tool == "nikto" and any(x in low for x in ("unable to connect", "cannot connect", "no web server found", "0 host(s) tested", "cannot resolve hostname", "temporary failure in name resolution", "[fail] error")):
        result["ok"] = False; status, assess = "no_response", "inconclusive"
        result["error"] = "nikto target tak nahi pohoncha (connect/resolve fail)"
    if tool == "nmap" and any(x in low for x in ("0 hosts up", "0 ip addresses", "failed to resolve", "no targets were specified")):
        result["ok"] = False; status, assess = "no_response", "inconclusive"
        result["error"] = "nmap: koi host up nahi mila (DNS/host unreachable), ports check nahi hua"
    if tool in ("nuclei", "katana", "subfinder", "gau", "waybackurls") and any(
            x in low for x in ("could not resolve", "cannot resolve", "no such host",
                               "temporary failure in name resolution", "dial tcp: lookup")):
        result["ok"] = False; status, assess = "no_response", "inconclusive"
        result["error"] = f"{tool}: DNS resolve fail, assessment nahi hua"
    if tool == "httpx" and result.get("ok") and not (result.get("stdout") or "").strip():
        result["ok"] = False; status, assess = "no_response", "inconclusive"
        result["error"] = "httpx: koi live HTTP response nahi mila (empty output)"
    if tool == "curl" and any(x in low for x in ("tls handshake", "ssl_connect", "certificate verify failed", "couldn't connect", "could not connect", "connection refused", "timed out")):
        result["ok"] = False; status, assess = "no_response", "inconclusive"
    if tool == "dig" and result.get("returncode") == 0:
        # Empty DNS answer failure nahi: query complete, record nahi mila
        result["ok"] = True; status, assess = "completed", "completed"
        result["dns_records"] = [l for l in (result.get("stdout") or "").splitlines() if l.strip()]
        result["dns_status"] = "records" if result["dns_records"] else "no_records"
    result.setdefault("stdout", ""); result.setdefault("stderr", "")
    result["execution_status"] = status
    result["assessment_status"] = assess
    result["tool"] = tool or result.get("tool", "")
    if target:
        result["target"] = target
    result.setdefault("finding_count", len(result.get("findings") or []))
    result.setdefault("evidence", [])
    return result

async def run_command(cmd: List[str], timeout: int = None,
                      input_data: Optional[str] = None) -> Dict[str, Any]:
    timeout = timeout or config.DEFAULT_TIMEOUT
    proc = None
    _t0 = time.time()
    _tool = cmd[0].rsplit("/",1)[-1] if cmd else ""
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            stdin=asyncio.subprocess.PIPE if input_data else asyncio.subprocess.DEVNULL)
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(input=input_data.encode() if input_data else None),
                timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            return normalize_result({"ok": False, "error": f"timeout after {timeout}s", "command": cmd, "duration_seconds": round(time.time()-_t0,2)}, _tool)
        return normalize_result({"ok": proc.returncode == 0, "returncode": proc.returncode,
                "stdout": stdout.decode(errors="replace")[:config.MAX_OUTPUT_BYTES],
                "stderr": stderr.decode(errors="replace")[:config.MAX_OUTPUT_BYTES],
                "command": cmd, "duration_seconds": round(time.time()-_t0,2),
                "stdin_targets": input_data.splitlines() if input_data else []}, _tool)
    except asyncio.CancelledError:
        if proc and proc.returncode is None:
            proc.kill(); await proc.wait()
        raise
    except FileNotFoundError as e:
        return normalize_result({"ok": False, "error": f"tool not found: {e}", "command": cmd, "duration_seconds": round(time.time()-_t0,2)}, _tool)
    except Exception as e:
        if proc and proc.returncode is None:
            try:
                proc.kill()
            except Exception:
                pass
        return {"ok": False, "error": str(e), "command": cmd}


async def ensure_tool(name: str) -> Optional[Dict[str, Any]]:
    """Return None if ready; auto-install if missing; else blocker dict."""
    if registry.is_installed(name):
        return None
    if config.AUTO_INSTALL:
        result = await registry.install_tool(name)
        if result.get("ok"):
            return None
        return {"ok": False, "error": f"{name} missing and auto-install incomplete",
                "install": result,
                "next": "Run the manual_command, then retry. Other tools remain usable."}
    entry = registry.REGISTRY.get(name, {})
    return {"ok": False, "error": f"{name} not installed",
            "install_hint": f"{entry.get('install_method')} {entry.get('install_package')}"}


def binary(name: str) -> str:
    return registry.find_binary(name) or registry.REGISTRY.get(name, {}).get("binary", name)


async def run_tool(name: str, args: str = "", target: str = "",
                   timeout: int = None, input_data: str = None) -> Dict[str, Any]:
    """Generic runner. Fail-closed: target lazmi hai, scope check hamesha."""
    if not str(target or "").strip():
        raise ScopeError("run_tool ke liye target lazmi hai (scope fail-closed).")
    check_scope(target)
    # args mein chhupa doosra host/IP bhi scope se bahir na jaye
    for tok in shlex.split(args or ""):
        h = tok.strip("=,;")
        if ("://" in h or re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}(:\d+)?(/\S*)?", h)
                or re.fullmatch(r"([a-z0-9-]+\.)+[a-z]{2,}(:\d+)?(/\S*)?", h, re.I)):
            check_scope(h)
    err = await ensure_tool(name)
    if err:
        return err
    cmd = [binary(name)] + (shlex.split(args) if args else [])
    cmd, priv_note, fallback_tool = privileges.adjust_command(name, cmd)
    if fallback_tool and not privileges.can_privileged():
        # Root wala tool nahi chal sakta: fallback tool se kaam jaari rakho,
        # rukna nahi. Asal command note mein hai taake user sudo se chala sake.
        fb = await run_tool(fallback_tool, args=(target or ""), target=target,
                            timeout=timeout, input_data=input_data)
        fb["privilege_note"] = priv_note
        fb["fallback_from"] = name
        fb["fallback_tool"] = fallback_tool
        log_history({"tool": name, "target": target, "ok": fb.get("ok"),
                     "fallback_tool": fallback_tool})
        return fb
    result = await run_command(cmd, timeout=timeout, input_data=input_data)
    if priv_note:
        result["privilege_note"] = priv_note
    log_history({"tool": name, "target": target, "ok": result.get("ok")})
    return result


# ==================== SPECIALIZED WRAPPERS (core tools, full options) ====================

def _csv_arg(value):
    """Model kabhi list bhej deta hai (scripts: ["banner","vuln"]).

    Command list mein har token string hona chahiye, warna aage
    privileges/run_command mein unhashable-list crash hota hai.
    List/tuple/set ko comma-separated string bana do.
    """
    if value is None:
        return None
    if isinstance(value, (list, tuple, set)):
        return ",".join(str(v) for v in value if str(v).strip()) or None
    return str(value)


async def nmap_scan(target, ports=None, scan_type="-sV", scripts=None,
                    os_detect=False, udp=False, additional=None, timeout=300):
    check_scope(target)
    err = await ensure_tool("nmap")
    if err:
        return err
    cmd = [binary("nmap"), _csv_arg(scan_type) or "-sV", "-T4", "--noninteractive"]
    if os_detect:
        cmd.append("-O")
    if udp:
        cmd.append("-sU")
    scripts = _csv_arg(scripts)
    if scripts:
        cmd += ["--script", scripts]
    ports = _csv_arg(ports)
    if ports:
        cmd += ["-p", ports]
    if additional:
        toks = shlex.split(" ".join(map(str, additional))
                           if isinstance(additional, (list, tuple))
                           else str(additional))
        # Scope/file injection rokho: extra target ya file flags nahi
        bad = [t for t in toks if t.startswith(("-iL", "-oN", "-oX", "-oG",
               "-oA", "--script-args-file")) or "://" in t
               or re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}.*", t)
               or re.fullmatch(r"([a-z0-9-]+\.)+[a-z]{2,}.*", t, re.I)]
        if bad:
            return normalize_result(
                {"ok": False, "error": f"nmap flags mein target/file token mana hai: {bad}"},
                "nmap", target)
        cmd += toks
    cmd.append(target)
    cmd, priv_note, _fb = privileges.adjust_command("nmap", cmd)
    result = await run_command(cmd, timeout=timeout)
    if priv_note:
        result["privilege_note"] = priv_note
    return result


async def nuclei_scan(target, severity="critical,high,medium", tags=None,
                      templates=None, rate_limit=None, timeout=600):
    check_scope(target)
    err = await ensure_tool("nuclei")
    if err:
        return err
    cmd = [binary("nuclei"), "-u", target, "-severity", severity, "-jsonl", "-silent", "-nc"]
    if tags:
        cmd += ["-tags", tags]
    if templates:
        cmd += ["-t", templates]
    cmd += ["-rl", str(rate_limit or int(config.RATE_LIMIT_RPS) * 15)]
    result = await run_command(cmd, timeout=timeout)
    findings = []
    for line in (result.get("stdout") or "").splitlines():
        try:
            findings.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    result["findings"] = findings
    result["finding_count"] = len(findings)
    return result


async def httpx_probe(targets, tech_detect=True, status_code=True, title=True, timeout=120):
    check_scope(targets)
    err = await ensure_tool("httpx")
    if err:
        return err
    cmd = [binary("httpx"), "-silent", "-json", "-nc", "-timeout", "10", "-retries", "1"]
    if tech_detect:
        cmd.append("-td")
    if status_code:
        cmd.append("-sc")
    if title:
        cmd.append("-title")
    result = await run_command(cmd, timeout=timeout, input_data=targets)
    result["stdin_targets"] = str(targets).splitlines()
    return normalize_result(result, "httpx", targets)


async def subfinder_enum(domain, all_sources=True, timeout=180):
    check_scope(domain)
    err = await ensure_tool("subfinder")
    if err:
        return err
    cmd = [binary("subfinder"), "-d", domain, "-silent"]
    if all_sources:
        cmd.append("-all")
    return await run_command(cmd, timeout=timeout)


async def amass_enum(domain, passive=True, timeout=300):
    check_scope(domain)
    err = await ensure_tool("amass")
    if err:
        return err
    cmd = [binary("amass"), "enum", "-d", domain]
    if passive:
        cmd.append("-passive")
    return await run_command(cmd, timeout=timeout)


async def gobuster_dir(url, wordlist="/usr/share/wordlists/dirb/common.txt",
                       extensions="php,html,js,txt", threads=20, timeout=300):
    check_scope(url)
    err = await ensure_tool("gobuster")
    if err:
        return err
    return await run_command([binary("gobuster"), "dir", "-u", url, "-w", wordlist,
                              "-x", extensions, "-t", str(threads), "-q"], timeout=timeout)


async def ffuf_fuzz(url, wordlist="/usr/share/wordlists/dirb/common.txt",
                    match_codes="200,204,301,302,307,401,403", threads=40, timeout=300):
    check_scope(url)
    err = await ensure_tool("ffuf")
    if err:
        return err
    return await run_command([binary("ffuf"), "-u", url, "-w", wordlist,
                              "-mc", match_codes, "-t", str(threads), "-s",
                              "-rate", str(int(config.RATE_LIMIT_RPS) * 10)], timeout=timeout)


async def feroxbuster_scan(url, wordlist=None, depth=2, timeout=300):
    check_scope(url)
    err = await ensure_tool("feroxbuster")
    if err:
        return err
    cmd = [binary("feroxbuster"), "-u", url, "-d", str(depth), "--quiet"]
    if wordlist:
        cmd += ["-w", wordlist]
    return await run_command(cmd, timeout=timeout)


async def dirsearch_scan(url, extensions="php,html,js,txt", timeout=300):
    check_scope(url)
    err = await ensure_tool("dirsearch")
    if err:
        return err
    return await run_command([binary("dirsearch"), "-u", url, "-e", extensions,
                              "--format=plain"], timeout=timeout)


async def sqlmap_scan(url, level=1, risk=1, data=None, cookie=None,
                      technique=None, batch=True, timeout=600):
    check_scope(url)
    err = await ensure_tool("sqlmap")
    if err:
        return err
    cmd = [binary("sqlmap"), "-u", url, f"--level={level}", f"--risk={risk}",
           "--output-dir=/tmp/sqlmap"]
    if data:
        cmd += ["--data", data]
    if cookie:
        cmd += ["--cookie", cookie]
    if technique:
        cmd += [f"--technique={technique}"]
    if batch:
        cmd.append("--batch")
    return await run_command(cmd, timeout=timeout)


async def dalfox_scan(url, blind=None, timeout=300):
    check_scope(url)
    err = await ensure_tool("dalfox")
    if err:
        return err
    cmd = [binary("dalfox"), "url", url, "--silence", "--no-spinner"]
    if blind:
        cmd += ["-b", blind]
    return await run_command(cmd, timeout=timeout)


async def katana_crawl(url, depth=3, js_crawl=True, timeout=300):
    check_scope(url)
    err = await ensure_tool("katana")
    if err:
        return err
    cmd = [binary("katana"), "-u", url, "-d", str(depth), "-silent", "-nc"]
    if js_crawl:
        cmd.append("-jc")
    return await run_command(cmd, timeout=timeout)


async def gau_urls(domain, timeout=180):
    check_scope(domain)
    err = await ensure_tool("gau")
    if err:
        return err
    return await run_command([binary("gau"), domain, "--subs"], timeout=timeout)


async def wayback_urls(domain, timeout=180):
    check_scope(domain)
    err = await ensure_tool("waybackurls")
    if err:
        return err
    return await run_command([binary("waybackurls"), domain], timeout=timeout)


async def nikto_scan(url, timeout=600):
    check_scope(url)
    err = await ensure_tool("nikto")
    if err:
        return err
    result = await run_command([binary("nikto"), "-h", url, "-nointeractive"], timeout=timeout)
    return normalize_result(result, "nikto", url)


async def whatweb_fingerprint(url, timeout=45):
    check_scope(url)
    err = await ensure_tool("whatweb")
    if err:
        return err
    result = await run_command(
        [binary("whatweb"), "-a", "3", "--color=never",
         "--open-timeout=10", "--read-timeout=15", url], timeout=timeout)
    # WhatWeb unreachable host par bhi exit 0 deta hai, stderr mein ERROR hota
    # hai. Usay OK mat mano: agent ko passive recon par pivot karna hai.
    if "ERROR Opening" in (result.get("stderr") or ""):
        result["ok"] = False
        result["error"] = ("whatweb host tak nahi pohoncha (timeout/unreachable); "
                           "passive recon par pivot karo: subfinder/amass/gau/"
                           "waybackurls/origin/dig/whois, curl/httpx repeat mat karo")
    return result


async def whois_lookup(domain, timeout=60):
    check_scope(domain)
    err = await ensure_tool("whois")
    if err:
        return err
    return await run_command([binary("whois"), domain], timeout=timeout)


async def dig_lookup(domain, record="A", timeout=60):
    check_scope(domain)
    err = await ensure_tool("dig")
    if err:
        return err
    from scope import is_ip
    if str(record).upper() == "PTR" and is_ip(domain):
        cmd = [binary("dig"), "+short", "+time=5", "+tries=1", "-x", domain]
    else:
        cmd = [binary("dig"), "+short", "+time=5", "+tries=1",
               domain, str(record).upper()]
    result = await run_command(cmd, timeout=timeout)
    out = ((result.get("stdout") or "") + (result.get("stderr") or "")).lower()
    if not result.get("ok") and any(x in out for x in (
            "communications error", "no servers could be reached", "timed out")):
        # System resolver (masalan Tailscale DNS) down ho to public resolver
        # se ek retry: warna har dig 20s timeout par fail hota rehta hai
        retry = await run_command([cmd[0], "@1.1.1.1"] + cmd[1:],
                                  timeout=timeout)
        if retry.get("ok"):
            retry["dns_fallback_resolver"] = "1.1.1.1"
            return normalize_result(retry, "dig", domain)
    return normalize_result(result, "dig", domain)


async def curl_request(url, method="GET", headers=None, data=None, timeout=30, head=False):
    check_scope(url)
    err = await ensure_tool("curl")
    if err:
        return err
    cmd = [binary("curl"), "-sS", "-m", str(timeout), "-k"]
    if head:
        cmd.append("-I")  # sirf headers: Server/X-Powered-By/Set-Cookie fingerprint
    if method != "GET":
        cmd += ["-X", method]
    if headers:
        items = headers.items() if isinstance(headers, dict) else (
            (str(h).split(":", 1) + [""])[:2] if ":" in str(h) else (str(h), "")
            for h in headers)
        for k, v in items:
            cmd += ["-H", f"{str(k).strip()}: {str(v).strip()}"]
    if data is not None:
        cmd += ["-d", data if isinstance(data, str) else json.dumps(data)]
    cmd.append(url)
    result = await run_command(cmd, timeout=timeout + 10)
    # HTTP status line mile to response received hai (403 bhi response hai)
    if re.search(r"HTTP/\d", result.get("stdout") or ""):
        result["http_response_received"] = True
    return normalize_result(result, "curl", url)


# ==================== METASPLOIT (authorized scope / lab only) ====================

async def msf_search(query, timeout=180):
    """Metasploit module search (msfconsole -q -x 'search ...'). Read-only."""
    err = await ensure_tool("msfconsole")
    if err:
        return err
    q = "".join(c for c in str(query) if c.isalnum() or c in " _-/.:")
    cmd = [binary("msfconsole"), "-q", "-x", f"search {q}; exit"]
    result = await run_command(cmd, timeout=timeout)
    log_history({"tool": "msf_search", "target": q, "ok": result.get("ok")})
    return result


async def msf_module(module, options=None, action="check", target="", timeout=600):
    """Metasploit module use within confirmed scope.

    action: check (default, safe) | run | info. RHOSTS/target scope-checked.
    """
    opts = dict(options or {})
    host = target or opts.get("RHOSTS") or opts.get("RHOST") or ""
    if host:
        check_scope(str(host).split()[0])
    if action not in ("check", "run", "info"):
        return {"ok": False, "error": "action check|run|info hona chahiye"}
    err = await ensure_tool("msfconsole")
    if err:
        return err
    mod = "".join(c for c in str(module) if c.isalnum() or c in "_-/")
    lines = [f"use {mod}"]
    for k, v in opts.items():
        key = "".join(c for c in str(k) if c.isalnum() or c == "_")
        val = str(v).replace(";", " ").replace("\n", " ")
        lines.append(f"set {key} {val}")
    lines.append("info" if action == "info" else action)
    lines.append("exit")
    cmd = [binary("msfconsole"), "-q", "-x", "; ".join(lines)]
    result = await run_command(cmd, timeout=timeout)
    log_history({"tool": "msf_module", "target": host, "ok": result.get("ok")})
    return result


async def msfvenom_payload(payload, lhost, lport=4444, fmt="raw",
                           outfile=None, encoder=None, timeout=300):
    """Payload generation for authorized lab only. File reports/payloads mein
    save hoti hai, execute kabhi nahi hoti."""
    err = await ensure_tool("msfvenom")
    if err:
        return err
    from pathlib import Path as _P
    out_dir = config.BASE_DIR / "reports" / "payloads"
    out_dir.mkdir(parents=True, exist_ok=True)
    name = outfile or ("payload." + ("exe" if fmt == "exe" else "bin"))
    out_path = out_dir / _P(name).name
    cmd = [binary("msfvenom"), "-p", str(payload),
           f"LHOST={lhost}", f"LPORT={int(lport)}", "-f", str(fmt),
           "-o", str(out_path)]
    if encoder:
        cmd += ["-e", str(encoder)]
    result = await run_command(cmd, timeout=timeout)
    result["outfile"] = str(out_path)
    result["note"] = "Authorized lab payload hai; sirf apne lab/scope mein test karo."
    log_history({"tool": "msfvenom", "target": str(lhost), "ok": result.get("ok")})
    return result
