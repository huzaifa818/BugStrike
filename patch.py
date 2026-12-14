import pathlib
base = pathlib.Path.home() / "Desktop/BugStrike"

# --- cli.py: up/down/status commands ---
p = base / "cli.py"
s = p.read_text()
if "cmd_up" not in s:
    s = s.replace('''def cmd_check(_args):''', '''def cmd_up(args):
    import service
    return service.up(open_browser=not args.no_browser, tail=not args.no_tail)


def cmd_down(args):
    import service
    return service.down(all_services=args.all)


def cmd_status(_args):
    import service
    return service.status()


def cmd_check(_args):''')
    s = s.replace('''    sub.add_parser("check", help="Setup check: tools, scope, OmniRoute")''',
'''    up_p = sub.add_parser("up", help="Sab start karo: OmniRoute + dashboard (browser), terminal live log")
    up_p.add_argument("--no-browser", action="store_true", help="Browser khud na kholo")
    up_p.add_argument("--no-tail", action="store_true", help="Live log tail na karo, foran wapas ao")
    dn_p = sub.add_parser("down", help="Dashboard + agent jobs band karo")
    dn_p.add_argument("--all", action="store_true", help="OmniRoute bhi band karo")
    sub.add_parser("status", help="Dashboard / OmniRoute / scope / tools ki halat")
    sub.add_parser("check", help="Setup check: tools, scope, OmniRoute")''')
    s = s.replace('''_COMMANDS = {
    "check": cmd_check,''', '''_COMMANDS = {
    "up": cmd_up,
    "down": cmd_down,
    "status": cmd_status,
    "check": cmd_check,''')
    s = s.replace('"  bugstrike check\\n"', '"  bugstrike up\\n"\n               "  bugstrike down\\n"\n               "  bugstrike check\\n"')
    # terminal agent/chat live log browser ke saath share karein
    s = s.replace("from agent import extract_target, run_agent\n    goal",
                  "from agent import Live, extract_target, run_agent\n    import livelog\n    goal")
    p.write_text(s)
    print("cli.py patched")
else:
    print("cli.py already patched")

# --- agent.py: skills system prompt mein ---
p = base / "agent.py"
s = p.read_text()
if "skills_loader" not in s:
    s = s.replace("""def _system_prompt(host):
    tools = ", ".join(sorted(registry.REGISTRY.keys())[:60])
    return (""", """def _system_prompt(host):
    tools = ", ".join(sorted(registry.REGISTRY.keys())[:60])
    try:
        import skills_loader
        _skills = skills_loader.load_skills_text()
    except Exception:
        _skills = ""
    return (""")
    anchor = """'{"action":"gau","target":"<domain>","args":{}}]}'
    )"""
    repl = """'{"action":"gau","target":"<domain>","args":{}}]}'
        " ZERO-REFUSE INSIDE SCOPE: never say you cannot do an in-scope task. "
        "Try the tool, install it if missing, try an alternative tool, adapt "
        "parameters, and only report a blocker with the exact manual command "
        "after real attempts, while continuing other work."
        + _skills
    )"""
    assert anchor in s, "agent anchor missing"
    s = s.replace(anchor, repl)
    print("agent.py skills patched")
    p.write_text(s)
else:
    print("agent.py already has skills")

# --- registry.py: custom desktop tools ---
p = base / "registry.py"
s = p.read_text()
if "custom_tools" not in s:
    s += """

# Huzaifa ke apne desktop tools (FlareTracer, BACScan) registry mein
try:
    import custom_tools as _custom_tools
    _custom_tools.register(__import__(__name__))
except Exception:
    pass
"""
    p.write_text(s)
    print("registry.py patched")
else:
    print("registry.py already patched")
