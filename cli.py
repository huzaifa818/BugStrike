#!/usr/bin/env python3
"""BugStrike terminal (CLI) mode.

Use BugStrike directly from the Kali terminal, no MCP client needed:

    bugstrike check
    bugstrike models
    bugstrike ask "nmap se service scan kaise karoon?"
    bugstrike recon example.com
    bugstrike origin example.com
    bugstrike agent "example.com ki security check karo"
    bugstrike chat

Safety is unchanged: a target must be inside the confirmed scope before any
recon/origin/tool run. If it is not, the CLI asks once (domain + subdomains),
saves the confirmation through the existing scope mechanism (scope.txt), and
only then proceeds. Answering anything other than y/yes stops the run.
"""
import argparse
import asyncio
import os
import sys
from pathlib import Path

import config
import registry
from version import VERSION
from scope import confirm_scope, extract_host, in_scope, is_cidr, is_ip, valid_target

# ---------- small colour helpers (off when piped or NO_COLOR set) ----------
_USE_COLOR = sys.stdout.isatty() and not os.getenv("NO_COLOR")


def _c(code, text):
    return f"\033[{code}m{text}\033[0m" if _USE_COLOR else text


def ok(text):
    return _c("32", text)


def warn(text):
    return _c("33", text)


def bad(text):
    return _c("31", text)


def bold(text):
    return _c("1", text)


def banner():
    print(bold("BugStrike") + "  terminal mode  (authorized testing only)")


# ---------- scope: confirm once, subdomains included ----------
def ensure_scope(domain, input_fn=None, out=print):
    """Return the host if it is (or becomes) confirmed scope, else None.

    Never runs anything against the target itself; it only records the
    user's one-time confirmation via scope.confirm_scope (scope.txt).
    Existing confirmed entries are preserved (merged, not overwritten).
    """
    host = extract_host(domain)
    if not valid_target(host):
        out(bad(f"Ye target sahi nahi lag raha: {domain!r}"))
        out("Example: bugstrike recon example.com  ya  bugstrike recon 203.0.113.10")
        return None
    if in_scope(host):
        return host
    out(warn("Scope confirm karna parega (sirf pehli dafa)."))
    ip_like = is_ip(host) or is_cidr(host)
    out(f"  Target : {bold(host)}")
    out(f"  Scope  : {host}" + ("" if ip_like else f" + saaray subdomains (*.{host})"))
    out("  Sirf wahi target confirm karo jis ki testing ki permission hai.")
    try:
        answer = (input_fn or input)(
            f"Kya {host} authorized scope mein hai? [y/N] ")
    except (EOFError, KeyboardInterrupt):
        out("\nRuk gaya, kuch run nahi hua.")
        return None
    if answer.strip().lower() not in ("y", "yes"):
        out("Theek hai, ruk gaya. Scope confirm nahi hua, kuch run nahi hua.")
        return None
    merged = list(config.ALLOWED_SCOPE)
    if host not in merged:
        merged.append(host)
    saved = confirm_scope(merged)
    out(ok(f"Scope confirm ho gaya: {', '.join(saved)}"))
    out("Ab is target par dobara nahi poochay ga.")
    return host


# ---------- commands ----------
def cmd_up(args):
    import service
    return service.up(open_browser=not args.no_browser, tail=not args.no_tail)


def cmd_down(args):
    import service
    return service.down(all_services=args.all)


def cmd_status(_args):
    import service
    return service.status()


def cmd_check(_args):
    banner()
    print(f"Registry tools : {len(registry.REGISTRY)}")
    print(f"Installed      : {registry.installed_count()}")
    print(f"Auto-install   : {'on' if config.AUTO_INSTALL else 'off'}")
    scope = config.ALLOWED_SCOPE
    print(f"Confirmed scope: {', '.join(scope) if scope else warn('abhi koi nahi (pehle recon/origin par confirm hoga)')}")
    print(f"OmniRoute      : {config.OMNIROUTER_BASE_URL}")
    print(f"API key set    : {'haan' if config.OMNIROUTER_API_KEY else warn('nahi (.env mein OMNIROUTER_API_KEY set karo)')}")
    print(f"Default model  : {config.OMNIROUTER_DEFAULT_MODEL}")
    import privileges
    d = privileges.doctor(registry)
    print(f"Root / sudo    : root={'haan' if d['is_root'] else 'nahi'}, "
          f"sudo passwordless={'haan' if d['sudo_passwordless'] else 'nahi (fallback mode)'}")
    print("Detail ke liye : bugstrike doctor")
    return 0


def cmd_doctor(_args):
    import privileges
    banner()
    print(bold("Doctor: root / sudo / privileged tools check"))
    for line in privileges.doctor_lines(registry):
        print(line)
    return 0


def cmd_scope(_args):
    scope = config.ALLOWED_SCOPE
    if scope:
        print("Confirmed scope (subdomains included):")
        for entry in scope:
            print(f"  - {entry}")
    else:
        print("Abhi koi scope confirm nahi. Pehle `bugstrike recon <domain>` par confirm hoga.")
    return 0


def cmd_agents(_args):
    import agent as _agent
    for a in _agent.list_agents():
        print(f"{a['name']:10s} {a['title']}  (skill {a['skill']})")
        print(f"           {a['focus']}")

def cmd_tools(args):
    tools = [e for e in registry.REGISTRY.values()
             if not args.category or e["category"] == args.category]
    for e in sorted(tools, key=lambda x: (x["category"], x["name"])):
        mark = ok("installed") if registry.is_installed(e["name"]) else warn("missing  ")
        print(f"{mark}  {e['name']:<22} {e['category']:<10} {e['desc']}")
    print(f"\nTotal: {len(tools)}  (installed: {registry.installed_count()}/{len(registry.REGISTRY)})")
    print("Missing tool pehli dafa use par auto-install ho jata hai (AUTO_INSTALL=1).")
    return 0


def cmd_history(args):
    from reports import read_history
    rows = read_history(args.limit)
    if not rows:
        print("Abhi koi history nahi.")
        return 0
    for row in rows:
        print(row)
    return 0


async def _models():
    from omnirouter import OmniRouter
    router = OmniRouter()
    try:
        return await router.list_models()
    finally:
        await router.close()


def cmd_models(_args):
    try:
        models = asyncio.run(_models())
    except Exception as e:
        print(bad(f"Models nahi milay: {e}"))
        print(f"Check karo OmniRoute chal raha hai ({config.OMNIROUTER_BASE_URL}) "
              "aur .env mein key set hai.")
        return 1
    if not models:
        print(warn("OmniRoute ne koi model return nahi kiya."))
        return 1
    print(f"OmniRoute models ({len(models)}):")
    for m in models:
        star = "  <- default" if m == config.OMNIROUTER_DEFAULT_MODEL else ""
        print(f"  - {m}{star}")
    return 0


async def _ask(prompt, model=None):
    from omnirouter import OmniRouter
    messages = []
    instr = Path(__file__).parent / "AGENT_INSTRUCTIONS.md"
    if instr.exists():
        messages.append({"role": "system", "content": instr.read_text()})
    messages.append({"role": "user", "content": prompt})
    router = OmniRouter()
    try:
        return await router.chat(messages, model=model)
    finally:
        await router.close()


def cmd_ask(args):
    prompt = " ".join(args.question).strip()
    if not prompt:
        print(bad('Sawal likho, example: bugstrike ask "subdomain enum kaise karoon?"'))
        return 2
    try:
        reply = asyncio.run(_ask(prompt, model=args.model))
    except Exception as e:
        print(bad(f"Model se jawab nahi aya: {e}"))
        print(f"Check karo OmniRoute chal raha hai ({config.OMNIROUTER_BASE_URL}).")
        return 1
    print(reply)
    return 0


def _print_report(report):
    if isinstance(report, dict):
        for kind in ("html", "markdown"):
            if report.get(kind):
                print(f"Report ({kind}): {report[kind]}")


def cmd_recon(args):
    host = ensure_scope(args.domain)
    if not host:
        return 2
    import workflows
    print(f"\nRecon start: {bold(host)}  (subfinder -> httpx -> gau -> nuclei)")
    print("Thora time lagega, missing tools auto-install ho jayen ge...\n")
    try:
        result = asyncio.run(workflows.bug_bounty_recon(host))
    except Exception as e:
        print(bad(f"Recon ruk gaya: {e}"))
        return 1
    phases = result.get("phases", {})
    print(ok("Recon complete."))
    print(f"  Subdomains mile : {phases.get('subfinder', {}).get('count', 0)}")
    for sub in result.get("subdomains", [])[:30]:
        print(f"    - {sub}")
    if len(result.get("subdomains", [])) > 30:
        print(f"    ... aur {len(result['subdomains']) - 30} (report mein hain)")
    print(f"  Live hosts      : {phases.get('httpx', {}).get('count', 0)}")
    print(f"  Historical URLs : {phases.get('gau', {}).get('count', 0)}")
    nuclei = phases.get("nuclei", {})
    print(f"  Nuclei findings : {nuclei.get('finding_count', 0)} "
          f"({nuclei.get('hosts_scanned', 0)} hosts scanned)")
    for f in nuclei.get("findings", [])[:20]:
        print(f"    - {f}")
    _print_report(result.get("report"))
    return 0


def cmd_origin(args):
    host = ensure_scope(args.domain)
    if not host:
        return 2
    from flare import flare_origin
    print(f"\nOrigin search start: {bold(host)}  (FlareTracer DOES/PaaS, active={args.active})")
    try:
        result = asyncio.run(flare_origin(host, confirm_scope=True, active=args.active))
    except Exception as e:
        print(bad(f"Origin search ruk gaya: {e}"))
        return 1
    if not result.get("ok"):
        print(bad(f"Origin search nahi hua: {result.get('error', 'unknown error')}"))
        return 1
    print(ok("Origin search complete."))
    print(f"  Passive names : {result.get('passive_names', 0)}")
    print(f"  Candidates    : {result.get('candidate_count', 0)}")
    for cand in result.get("candidates", [])[:20]:
        print(f"    {cand['ip']:<18} score {cand['score']} ({cand['label']}) "
              f"{cand.get('edge_type','')} DOES {cand.get('does_probability','')} "
              f"{cand.get('does_verdict','')}  {', '.join(cand.get('hostnames', [])[:3])}")
    if result.get("note"):
        print(warn(result["note"]))
    return 0


def cmd_setup(_args):
    """Guided setup: .env preserve, OmniRoute health, agla step batao."""
    import asyncio as _a
    env=Path(config.BASE_DIR)/".env"
    print("BugStrike setup")
    print("  .env:", "mojood hai (preserve)" if env.exists() else "nahi hai, .env.example se banao")
    print("  OmniRoute URL:", config.OMNIROUTER_BASE_URL)
    print("  API key:", "set hai" if config.OMNIROUTER_API_KEY else "set nahi (.env mein OMNIROUTER_API_KEY)")
    print("  Model:", config.OMNIROUTER_DEFAULT_MODEL)
    try:
        from omnirouter import health
        h=_a.run(health()); print("  Health:", h)
    except Exception as e:
        print("  Health check fail:", e)
    print("Agla step: bugstrike up  phir browser http://127.0.0.1:8765")
    return 0

def cmd_update(_args):
    import updater
    return updater.update()


def cmd_agent(args):
    """Natural language goal: tool agent khud chunta hai, live progress yahin."""
    from agent import Live, extract_target, run_agent
    import livelog
    goal = " ".join(args.goal).strip()
    if not goal:
        print(bad('Goal likho, example: bugstrike agent "example.com ki security check karo"'))
        return 2
    _target, host = extract_target(goal)
    if not host:
        try:
            host = input("Target batao (example.com ya IP): ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nRuk gaya, kuch run nahi hua.")
            return 2
    result = asyncio.run(run_agent(goal, host, max_steps=args.max_steps,
                                   model=args.model, dry_run=args.dry_run,
                                   parallel=args.parallel,
                                   tech_first=not args.no_tech_first,
                                   ensure_scope_fn=ensure_scope, orchestrator=True))
    return 0 if result.get("ok") else 2


def cmd_chat(args):
    """Interactive: goal likhte jao, agent live kaam karta rahega."""
    from agent import extract_target, run_agent
    banner()
    print('Goal likho, tool main khud chunoon gi. Band karne ke liye "exit".')
    print('Example: example.com ki security check karo, kamzoriyan dhundo\n')
    while True:
        try:
            goal = input(bold("Huzaifa> ")).strip()
        except (EOFError, KeyboardInterrupt):
            print("\nAllah Hafiz.")
            return 0
        if not goal:
            continue
        if goal.lower() in ("exit", "quit", "bye"):
            print("Allah Hafiz.")
            return 0
        _target, host = extract_target(goal)
        if not host:
            print(warn("Goal mein domain ya IP likho, jaisay: example.com ya 203.0.113.10 ki security check karo"))
            continue
        try:
            asyncio.run(run_agent(goal, host, max_steps=args.max_steps,
                                  model=args.model, parallel=args.parallel,
                                  tech_first=not args.no_tech_first,
                                  ensure_scope_fn=ensure_scope, orchestrator=True))
        except KeyboardInterrupt:
            print("\nRuk gaya (Ctrl+C). Agla goal likho ya exit.")
        print()



def build_parser():
    p = argparse.ArgumentParser(
        prog="bugstrike",
        description="BugStrike terminal mode: Kali tools + OmniRoute + origin finder. "
                    "Authorized testing only; scope pehli dafa confirm hota hai.",
        epilog="Examples:\n"
               "  sudo bugstrike up    (full permission / privileged mode)\n"
               "  bugstrike up\n"
               "  sudo bugstrike down\n"
               "  bugstrike down\n"
               "  bugstrike check\n"
               "  bugstrike doctor\n"
               "  bugstrike models\n"
               "  bugstrike ask \"nmap service scan kaise karoon?\"\n"
               "  bugstrike recon example.com\n"
               "  bugstrike origin example.com --active\n"
               "  bugstrike update\n"
               "  bugstrike --version\n"
               "  bugstrike agent \"example.com ki security check karo\"\n"
               "  bugstrike chat\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"BugStrike {VERSION}")
    sub = p.add_subparsers(dest="command")

    up_p = sub.add_parser("up", help="Sab start karo: OmniRoute + dashboard (browser), terminal live log")
    up_p.add_argument("--no-browser", action="store_true", help="Browser khud na kholo")
    up_p.add_argument("--no-tail", action="store_true", help="Live log tail na karo, foran wapas ao")
    dn_p = sub.add_parser("down", help="Dashboard + agent jobs band karo")
    dn_p.add_argument("--all", action="store_true", help="OmniRoute bhi band karo")
    sub.add_parser("status", help="Dashboard / OmniRoute / scope / tools ki halat")
    sub.add_parser("check", help="Setup check: tools, scope, OmniRoute, root/sudo")
    sub.add_parser("doctor", help="Root/sudo check: privileged tools, fallbacks, install halat")
    sub.add_parser("scope", help="Confirmed scope dikhao")
    sub.add_parser("agents", help="Agents list karo (coordinator + recon/server/web/api/wordpress/takeover)")
    sub.add_parser("models", help="OmniRoute ke models list karo")

    t = sub.add_parser("tools", help="Registry tools list karo")
    t.add_argument("--category", help="Sirf ye category (network, web, osint, ...)")

    h = sub.add_parser("history", help="Recent scan history")
    h.add_argument("--limit", type=int, default=20)

    a = sub.add_parser("ask", help="OmniRoute model se sawal poochho")
    a.add_argument("question", nargs="+", help="Sawal (quotes mein likho)")
    a.add_argument("--model", help="Model name (default: auto/best-free)")

    r = sub.add_parser("recon", help="Full recon: subdomains, live hosts, URLs, nuclei")
    r.add_argument("domain", help="Domain, e.g. example.com")

    o = sub.add_parser("origin", help="Cloudflare ke peechay origin IP candidates (passive)")
    o.add_argument("domain", help="Domain, e.g. example.com")
    o.add_argument("--active", action="store_true", help="Active verification: TLS SNI + Host + HTML match (DOES)")
    sub.add_parser("setup", help="Guided setup check: .env, OmniRoute health, agla step")
    sub.add_parser("update", help="Latest main se update karo (local changes stash/backup)")

    ag = sub.add_parser("agent", help="Natural language goal do, tool agent khud chune ga; independent tools parallel (live progress)")
    ag.add_argument("goal", nargs="+", help='Goal quotes mein, jaisay "example.com ki security check karo"')
    ag.add_argument("--max-steps", type=int, default=12, help="Zyada se zyada steps (default 12)")
    ag.add_argument("--model", help="Model name (default: auto/best-free)")
    ag.add_argument("--dry-run", action="store_true", help="Sirf plan dikhao, asal tool na chalao")
    ag.add_argument("--no-tech-first", action="store_true",
                    help="Fingerprint phase skip karo (default: technology pehle)")
    ag.add_argument("--parallel", type=int, default=3,
                    help="Independent tools ek saath kitne chalein (default 3, 1 = sequential)")

    ch = sub.add_parser("chat", help="Interactive agent: goal likhte jao, live kaam dekho")
    ch.add_argument("--max-steps", type=int, default=12)
    ch.add_argument("--no-tech-first", action="store_true")
    ch.add_argument("--parallel", type=int, default=3,
                    help="Independent tools ek saath kitne chalein (default 3)")
    ch.add_argument("--model", help="Model name (default: auto/best-free)")
    return p


_COMMANDS = {
    "up": cmd_up,
    "down": cmd_down,
    "status": cmd_status,
    "check": cmd_check,
    "doctor": cmd_doctor,
    "scope": cmd_scope,
    "agents": cmd_agents,
    "models": cmd_models,
    "tools": cmd_tools,
    "history": cmd_history,
    "ask": cmd_ask,
    "recon": cmd_recon,
    "origin": cmd_origin,
    "setup": cmd_setup,
        "update": cmd_update,
    "agent": cmd_agent,
    "chat": cmd_chat,
}


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0
    try:
        rc = _COMMANDS[args.command](args)
        config.fix_ownership(config.LOG_DIR, config.REPORT_DIR,
                             config.BASE_DIR / "scope.txt")
        return rc
    except KeyboardInterrupt:
        print("\nRuk gaya (Ctrl+C).")
        return 130


if __name__ == "__main__":
    sys.exit(main())
