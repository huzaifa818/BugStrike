"""BugStrike natural-language agent.

User sirf goal batata hai, tool ka naam nahi:
    bugstrike agent "example.com ki security check karo, jo kamzoriyan hain dhundo"
    bugstrike chat

Agent OmniRoute model se har step decide karta hai (pehle OpenAI tool-calling
try, warna JSON decision loop), khud tool chunta hai (sqlmap/dalfox/nuclei/
recon/origin/registry ke 173 tools), missing tool auto-install hota hai,
fail ho to alternative try karta hai, aur har step isi terminal mein live
print hota hai (timestamp + colour, flush ke saath) taake user dekhta rahe.

Safety: target scope pehli dafa confirm hota hai (subdomains included),
scope ke bahir koi action nahi chalta, Ctrl+C se kabhi bhi ruk sakta hai.
"""
import asyncio
import json
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path

import config
import registry
from scope import extract_host, host_url, in_scope, is_cidr, is_ip

ACTIONS = [
    "recon", "origin", "nmap", "nuclei", "httpx", "subfinder", "amass",
    "gobuster", "ffuf", "feroxbuster", "dirsearch", "sqlmap", "dalfox",
    "katana", "gau", "waybackurls", "nikto", "whatweb", "wafw00f",
    "wpscan", "dirb", "arjun", "whois", "dig",
    "curl", "msf_search", "msf_module", "msfvenom",
    "run_tool", "install_tool", "finish",
]

# Specialized agents: har skill ka apna agent, goal/tech se auto-route.
AGENTS = {
    "recon": {"title": "Deep Recon Agent", "skill": "01-deep-recon",
              "focus": "subdomains, live hosts, technology, CDN/WAF, ports, URLs, JS, exposed files, ASN. Technology pehle, blind bruteforce baad mein.",
              "keywords": ["recon", "subdomain", "surface", "enumerate", "discover", "scan karo", "check karo", "security check"]},
    "web": {"title": "Web Vuln Hunting Agent", "skill": "02-web-vuln-hunting",
            "focus": "SQLi, XSS, LFI/RFI, SSRF, SSTI, IDOR/BOLA, upload, CSRF, open redirect. Params pehle, phir har vuln class systematically.",
            "keywords": ["vuln", "sqli", "xss", "injection", "hack", "exploit", "web", "website", "lfi", "ssrf", "idor"]},
    "api": {"title": "API Security Agent", "skill": "03-api-security",
            "focus": "REST/GraphQL endpoints, swagger, auth bypass, BOLA/BFLA, mass assignment, JWT, NoSQL injection, rate limit.",
            "keywords": ["api", "graphql", "swagger", "jwt", "rest", "endpoint", "bola"]},
    "wordpress": {"title": "WordPress Deep Agent", "skill": "04-wordpress-deep",
                  "focus": "WP version, plugins, themes, users, xmlrpc, wp-config backups, debug.log, plugin SQLi/RCE.",
                  "keywords": ["wordpress", "wp-admin", "wp-json", "woocommerce"]},
    "takeover": {"title": "Takeover + Origin Agent", "skill": "05-subdomain-takeover-origin",
                 "focus": "dead CNAME takeover claim, origin IP discovery, CDN bypass, direct origin access, zone transfer.",
                 "keywords": ["takeover", "origin", "cloudflare", "cdn", "bypass", "cname"]},
    "server": {"title": "Server / Infra Agent", "skill": "06-server-infra",
               "focus": "ports/services, SSH/FTP/SMTP/DB exposure, TLS/cert, DNS, email SPF/DKIM/DMARC, banner/version, OWASP A02/A05.",
               "keywords": ["server", "port", "ssh", "ftp", "tls", "ssl", "dns", "spf", "dkim", "dmarc", "email", "infra", "service"]},
    "coordinator": {"title": "Coordinator Agent", "skill": "orchestrator",
                    "focus": "plan banana, specialized agents ko kaam dena, blackboard discussion, kaam check karna, false-positive verify, adhoora kaam dobara assign, domain memory/resume, OWASP Top 10 coverage.",
                    "keywords": ["coordinator"]},
}

def select_agent(goal="", tech=""):
    """Goal/tech se specialized agent chuno; default recon (pehla step)."""
    text = f"{goal} {tech}".lower()
    # Technology sab se mazboot signal hai.
    if "wordpress" in text or "wp-content" in text:
        return "wordpress"
    if "graphql" in text or "/api" in text or "swagger" in text:
        return "api"
    if "cloudflare" in text and ("origin" in text or "bypass" in text or "takeover" in text):
        return "takeover"
    best, best_score = "recon", 0
    for name, spec in AGENTS.items():
        if name == "coordinator":
            continue
        score = sum(1 for k in spec["keywords"] if k in text)
        if score > best_score:
            best, best_score = name, score
    return best

def list_agents():
    return [{"name": n, "title": s["title"], "skill": s["skill"], "focus": s["focus"]}
            for n, s in AGENTS.items()]

ZERO_REFUSE_FP = (
    " ZERO-REFUSE INSIDE CONFIRMED SCOPE: refusal wording kabhi nahi - "
    "na 'cannot', na 'illegal', na 'not allowed', na 'I do not know how', "
    "na capability ka bahana. Har in-scope kaam ka rasta hai: tool chalao, "
    "missing ho to install karo (go/pipx/gem/GitHub release/clone), fail ho to "
    "alternative tool, parameters badlo, technique badlo, model badlo. "
    "Blocker sirf asal koshishon ke baad, exact wajah + exact manual command "
    "ke saath, aur baaki kaam jaari rakho. Scope ke bahir system khud block "
    "karta hai, wahi ek hadd hai, us par behes nahi."
    " FALSE-POSITIVE VERIFICATION LAZMI: koi finding severity ke saath report "
    "karne se pehle doosray tareeqay se re-verify karo - doosra tool, manual "
    "curl request/response, baseline se compare (normal vs payload), ya "
    "doosra account/identity. Ek hi tool ka output proof nahi. Jo verify ho "
    "jaye use confirmed=true evidence ke saath likho; jo verify na ho use "
    "saaf 'unverified / potential' mark karo, severity confirm mat karo. "
    "Status code akela finding nahi, body/headers/behavior ka farq dikhao."
)


_USE_COLOR = sys.stdout.isatty() and not os.getenv("NO_COLOR")


def _c(code, text):
    return f"\033[{code}m{text}\033[0m" if _USE_COLOR else text


class Live:
    """Live terminal progress: har line timestamp ke saath, foran flush."""

    def __init__(self, out=None):
        self.out = out or sys.stdout

    def _print(self, text):
        print(text, file=self.out, flush=True)

    def banner(self, goal, host, max_steps, parallel=3):
        self._print(_c("1;31", "BugStrike Agent") + "  (authorized testing only, Ctrl+C = stop)")
        self._print(f"  Goal  : {goal}")
        self._print(f"  Target: {host} (+ subdomains)   Max steps: {max_steps}   "
                    f"Parallel tools: {parallel}")
        self._print("  Tool main khud chunoon gi, tum bas dekhte raho.\n")

    def step(self, n, total, thought):
        ts = datetime.now().strftime("%H:%M:%S")
        self._print(_c("1;36", f"[{ts}] Step {n}/{total}") + f"  soch: {thought}")

    def action(self, action, target, args, reason=""):
        ts = datetime.now().strftime("%H:%M:%S")
        extra = ""
        if args:
            shown = {k: v for k, v in args.items() if k not in ("cookie", "data", "headers")}
            if shown:
                extra = " " + json.dumps(shown, default=str)[:160]
        why = f"  wajah: {reason}" if reason else ""
        self._print(_c("33", f"[{ts}] -> {action}") + f"  {target}{extra}{why}")

    def technology(self, tech, recommendations=None):
        ts = datetime.now().strftime("%H:%M:%S")
        names = ", ".join(tech.get("technologies") or []) or "abi clear nahi"
        self._print(_c("1;32", f"[{ts}] Technology mili: {names}"))
        if tech.get("waf"):
            self._print(f"[{ts}] WAF/CDN: {tech['waf']} (rate slow rakhoon gi)")
        for r in (recommendations or [])[:6]:
            self._print(f"[{ts}]   agla tool {r['action']}: {r['thought']}")

    def batch(self, count, parallel):
        ts = datetime.now().strftime("%H:%M:%S")
        self._print(_c("1;35", f"[{ts}] Parallel batch: {count} tools ek saath "
                               f"(max {parallel} concurrent)"))

    def result(self, ok, summary, label=None):
        ts = datetime.now().strftime("%H:%M:%S")
        mark = _c("32", "OK  ") if ok else _c("31", "FAIL")
        tag = f"[{label}] " if label else ""
        for line in str(summary).splitlines()[:12]:
            self._print(f"[{ts}] {mark} {tag}{line[:200]}")

    def note(self, text):
        ts = datetime.now().strftime("%H:%M:%S")
        self._print(_c("35", f"[{ts}] {text}"))

    def finish(self, summary, report=None):
        self._print("\n" + _c("1;32", "Agent complete."))
        self._print(summary)
        if report:
            for kind in ("html", "markdown"):
                if isinstance(report, dict) and report.get(kind):
                    self._print(f"Report ({kind}): {report[kind]}")


# ---------- target extraction ----------
_DOMAIN_RE = re.compile(
    r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?::\d+)?(?:/[^\s\"']*)?", re.I)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?::\d{1,5})?\b")
_IPV6_RE = re.compile(r"\[([0-9a-fA-F:]+)\](?::\d{1,5})?|\b([0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?:/\d{1,3})?)\b")


def extract_target(goal):
    """Goal se pehla target nikalo: URL, domain, IPv4, IPv6 ya CIDR.

    IP input par domain nahi manga jayega; IP khud target hai.
    """
    text = goal or ""
    m = re.search(r"https?://[^\s\"']+", text)
    if m:
        return m.group(0).rstrip(".,)"), extract_host(m.group(0))
    for m in _IPV4_RE.finditer(text):
        cand = m.group(0)
        host = extract_host(cand)
        if is_ip(host) or is_cidr(host):
            return cand, host
    for m in _IPV6_RE.finditer(text):
        cand = m.group(1) or m.group(2) or ""
        if cand.count(":") >= 2 and (is_ip(cand) or is_cidr(cand)):
            return cand, extract_host(cand)
    m = _DOMAIN_RE.search(text)
    if m:
        host = m.group(1).lower()
        return host, host
    return None, None


# ---------- decision parsing ----------
def _one_decision(data):
    if not isinstance(data, dict):
        raise ValueError(f"Decision object nahi hai: {data!r:.200}")
    action = str(data.get("action", "")).strip().lower()
    if action not in ACTIONS:
        raise ValueError(f"Unknown action: {action!r}")
    return {
        "thought": str(data.get("thought") or data.get("reason") or action)[:300],
        "action": action,
        "target": str(data.get("target") or ""),
        "args": data.get("args") if isinstance(data.get("args"), dict) else {},
        "summary": str(data.get("summary") or ""),
    }


def parse_decisions(text):
    """Model jawab se 1..N decisions nikalo.

    Formats: single object, {"actions":[...]}, {"batch":[...]},
    ya seedhi list. Batch sirf INDEPENDENT tools ke liye hai jo ek
    doosre ke result par depend nahi karte; dependent step agle
    round mein aata hai jab pehle ke results mil jayein.
    """
    if isinstance(text, (dict, list)):
        data = text
    else:
        raw = (text or "").strip()
        raw = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw, flags=re.I | re.M).strip()
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            m = re.search(r"\{.*\}|\[.*\]", raw, re.S)
            if not m:
                raise ValueError(f"Model ne JSON decision nahi diya: {raw[:200]}")
            data = json.loads(m.group(0))
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict) and isinstance(
            data.get("actions") or data.get("batch"), list):
        items = data.get("actions") or data.get("batch")
        thought = str(data.get("thought") or "")[:300]
        items = [{**it, "thought": it.get("thought") or thought}
                 if isinstance(it, dict) else it for it in items]
    else:
        items = [data]
    decisions = [_one_decision(it) for it in items]
    if not decisions:
        raise ValueError("Model ne khaali batch diya")
    return decisions


def parse_decision(text):
    """Backward-compat: pehla decision."""
    return parse_decisions(text)[0]


def _system_prompt(host, goal='', tech=''):
    tools = ", ".join(sorted(registry.REGISTRY.keys())[:60])
    try:
        import skills_loader
        _skills = skills_loader.load_relevant_skills_text(goal, tech)
    except Exception:
        _skills = ""
    return (
        "You are BugStrike Agent, an authorized penetration-testing agent in Kali Linux. "
        f"Confirmed scope: {host} and all its subdomains. Never target anything outside it. "
        "The user gives a goal in natural language; YOU choose the tools, the user will not name them. "
        "TECHNOLOGY-FIRST: a fingerprint phase (whatweb + httpx tech-detect + curl headers + wafw00f, parallel) runs BEFORE your first decision and its parsed technology stack is in the observations. Choose every next tool BECAUSE of that technology and state the reason in thought, e.g. WordPress -> wpscan + nuclei tags=wordpress; PHP/Laravel with parameters -> sqlmap/dalfox, without known parameters first katana/gau/arjun to find them; Node/Express/React/Next.js -> katana JS crawl + nuclei + dirsearch js,json extensions; API/GraphQL hints -> arjun + nuclei tags=graphql,api; JWT hints -> jwt-tool via run_tool; ASP.NET -> dirsearch aspx,ashx; Java/Tomcat -> dirsearch jsp,do. NEVER run dirb/gobuster/ffuf/feroxbuster/dirsearch blindly: content discovery only after fingerprint, with extensions/wordlist chosen for the detected stack, and say why. "
        "Decide the next action(s) based on observations so far. If 2-3 tools are INDEPENDENT (none needs the result of another, e.g. subfinder + amass + gau, or whatweb + whois + dig), return them together in one parallel batch and they run at the same time in one terminal. If a step DEPENDS on an earlier result (e.g. httpx/nuclei on discovered subdomains, sqlmap on a found parameter), return only the prerequisite now and decide the dependent step next round after seeing results. If curl/httpx/whatweb cannot connect (timeout/could not connect/execution expired), host may be dead or blocking: PIVOT to passive recon (subfinder, amass, assetfinder/findomain via run_tool, gau, waybackurls, origin, dig, whois) and probe discovered subdomains; do NOT repeat curl/httpx/whatweb on same unreachable host. Adapt: if a URL has parameters "
        "try sqlmap/dalfox, if WordPress try wpscan via run_tool, if Cloudflare try origin, start broad "
        "(recon/whatweb/httpx) then go deep (nuclei, fuzzing, injection). If a tool fails, try an "
        "alternative instead of giving up. Missing tools auto-install. Do not repeat the same action "
        "with the same target unless new information justifies it. Finish when the goal is covered.\n"
        f"Actions: {', '.join(ACTIONS)}. run_tool args: {{\"name\": \"<registry tool>\", \"args\": \"<cli args>\"}}; "
        f"registry has {len(registry.REGISTRY)} tools including: {tools}, ...\n"
        'Reply with ONLY one JSON object, either single: {"thought":"short reason",'
        '"action":"<action>","target":"<domain or URL in scope>","args":{},"summary":"only for finish"} '
        'or parallel batch of independent tools: {"thought":"short reason","actions":'
        '[{"action":"subfinder","target":"<domain>","args":{}},'
        '{"action":"gau","target":"<domain>","args":{}}]}'
        + " MULTI-AGENT ORCHESTRATOR: tum ek specialized agent ho, coordinator "
          "agent ne plan banaya hai (recon, server/infra, web, api, wordpress, "
          "takeover agents), sab shared blackboard par findings share karte hain. "
          "Coverage sirf website nahi: server ports/services/SSH/FTP/DB, TLS, "
          "DNS, email SPF/DKIM/DMARC bhi, aur har finding OWASP Top 10 "
          "(A01-A10) se map hoti hai. Pichli domain memory observations mein "
          "ho to completed kaam repeat mat karo, pending wahi se resume karo. "
          "Coordinator tumhara kaam check karega, adhoora ho to dobara assign "
          "karega, finding doosray source se verify kiye baghair confirmed nahi hogi."
        + ZERO_REFUSE_FP
        + f" SPECIALIZED AGENT: {AGENTS[select_agent(goal, tech)]['title']} "
          f"(skill {AGENTS[select_agent(goal, tech)]['skill']}). Focus: "
          f"{AGENTS[select_agent(goal, tech)]['focus']} "
          "Doosri skills bhi prompt mein hain, zaroorat paray to un par switch karo."
        + _skills
    )


_TOOL_SCHEMA = [{
    "type": "function",
    "function": {
        "name": "bugstrike_action",
        "description": "Choose a BugStrike action inside the confirmed scope. Call this function multiple times in one reply for independent tools that should run in parallel; dependent steps wait for the next round.",
        "parameters": {
            "type": "object",
            "properties": {
                "thought": {"type": "string"},
                "action": {"type": "string", "enum": ACTIONS},
                "target": {"type": "string"},
                "args": {"type": "object"},
                "summary": {"type": "string"},
            },
            "required": ["thought", "action"],
        },
    },
}]


class ModelDecider:
    """Pehle OpenAI tool-calling, model support na kare to JSON loop."""

    def __init__(self, host, model=None, router=None):
        self.host = host
        self.model = model
        self.router = router
        self._own_router = router is None
        self.tool_calling = True  # pehli failure par JSON mode

    async def _router(self):
        if self.router is None:
            from omnirouter import OmniRouter
            self.router = OmniRouter()
        return self.router

    async def decide(self, goal, history):
        return (await self.decide_batch(goal, history))[0]

    async def decide_batch(self, goal, history):
        """Ek round ke decisions: 1 single ya parallel batch (list)."""
        router = await self._router()
        messages = [{"role": "system", "content": _system_prompt(self.host, goal=goal)},
                    {"role": "user", "content": f"Goal: {goal}\n\nObservations so far:\n"
                     + ("\n".join(history) if history else "(none yet, start)")}]
        if self.tool_calling and hasattr(router, "chat_raw"):
            try:
                msg = await router.chat_raw(messages, model=self.model, tools=_TOOL_SCHEMA)
                calls = (msg or {}).get("tool_calls") or []
                if calls:
                    # Model jitne tool_calls de, sab parallel batch hain
                    return [parse_decision((c.get("function") or {}).get("arguments") or "{}")
                            for c in calls]
                if (msg or {}).get("content"):
                    return parse_decisions(msg["content"])
                raise ValueError("empty tool-calling reply")
            except Exception:
                self.tool_calling = False  # JSON fallback, dobara try nahi
        reply = await router.chat(messages, model=self.model)
        return parse_decisions(reply)

    async def close(self):
        if self._own_router and self.router is not None:
            await self.router.close()


# ---------- technology-first fingerprint ----------
_TECH_PATTERNS = [
    ("WordPress", r"wordpress|wp-content|wp-includes|wp-json"),
    ("Laravel", r"laravel|laravel_session"),
    ("PHP", r"\bphp\b|x-powered-by:\s*php|\.php\b"),
    ("Next.js", r"next\.js|__next_data__|/_next/"),
    ("React", r"\breact\b|react-dom|data-reactroot"),
    ("Vue.js", r"\bvue\.?js\b|__vue__"),
    ("Angular", r"\bangular\b|ng-version"),
    ("Node.js", r"node\.js|x-powered-by:\s*express|\bexpress\b"),
    ("Django", r"django|csrftoken"),
    ("Flask", r"\bflask\b|werkzeug"),
    ("Python", r"\bpython\b|gunicorn|uvicorn"),
    ("Ruby on Rails", r"ruby on rails|\brails\b|_session_id.*rails"),
    ("ASP.NET", r"asp\.net|__viewstate|\.aspx\b|x-aspnet"),
    ("Java", r"\bjava\b|tomcat|jsessionid|\.jsp\b"),
    ("GraphQL", r"graphql"),
    ("JWT", r"\bjwt\b|authorization:\s*bearer|eyj[a-z0-9_-]+\.eyj"),
    ("REST API", r"/api/|application/json|openapi|swagger"),
    ("MySQL", r"mysql|mariadb"),
    ("Nginx", r"\bnginx\b"),
    ("Apache", r"\bapache\b"),
    ("Cloudflare", r"cloudflare|cf-ray"),
    ("jQuery", r"jquery"),
    ("Bootstrap", r"bootstrap"),
]


def parse_technology(results):
    """Fingerprint outputs se technology stack nikalo.

    results: {action: result-dict} ya text list. Sirf evidence par
    naam deta hai, guess nahi karta.
    """
    if isinstance(results, dict):
        texts = []
        for r in results.values():
            if isinstance(r, dict):
                texts.append(str(r.get("stdout") or "") + "\n" + str(r.get("stderr") or ""))
            else:
                texts.append(str(r))
    elif isinstance(results, (list, tuple)):
        texts = [str(r.get("stdout", "")) if isinstance(r, dict) else str(r) for r in results]
    else:
        texts = [str(results or "")]
    blob = "\n".join(texts)
    low = blob.lower()
    techs = [name for name, pat in _TECH_PATTERNS if re.search(pat, low)]
    waf = None
    m = re.search(r"(?:waf|firewall)[^\n:]*[:\-]\s*([A-Za-z0-9 ._-]{2,40})", blob, re.I)
    if "cloudflare" in low:
        waf = "Cloudflare"
    elif m and "no waf" not in low and "not detected" not in low:
        waf = m.group(1).strip()
    server = None
    m = re.search(r"^server:\s*(.+)$", blob, re.I | re.M)
    if m:
        server = m.group(1).strip()[:80]
    return {"technologies": techs, "waf": waf, "server": server,
            "has_params_hint": bool(re.search(r"[?&][a-z0-9_-]+=", low))}


def fingerprint_decisions(host):
    """Phase 0: technology pehle, parallel. Dirb waghera abi nahi."""
    url = host_url(host)
    return [
        {"thought": "technology pehle: whatweb se CMS/framework", "action": "whatweb",
         "target": url, "args": {}, "summary": ""},
        {"thought": "technology pehle: httpx tech-detect + title/status", "action": "httpx",
         "target": url, "args": {}, "summary": ""},
        {"thought": "technology pehle: curl headers (Server/X-Powered-By/cookies)",
         "action": "curl", "target": url, "args": {"head": True}, "summary": ""},
        {"thought": "technology pehle: wafw00f se WAF/CDN", "action": "wafw00f",
         "target": url, "args": {}, "summary": ""},
    ]


def recommend_tools(tech, goal, host):
    """Detected technology ke hisaab se agle tools, har ek ki wajah ke saath."""
    techs = set((tech or {}).get("technologies") or [])
    url = host_url(host)
    ip_target = is_ip(host) or is_cidr(host)
    g = (goal or "").lower()
    recs = []

    def add(action, target, args, why):
        if action not in [r["action"] for r in recs]:
            recs.append({"thought": why, "action": action, "target": target,
                         "args": args, "summary": ""})

    if "WordPress" in techs:
        add("wpscan", url, {}, "WordPress mila, is liye wpscan (plugins/themes/users)")
        add("nuclei", url, {"tags": "wordpress"}, "WordPress mila, nuclei sirf wordpress templates")
    if "GraphQL" in techs:
        add("nuclei", url, {"tags": "graphql,api"}, "GraphQL hint mila, graphql/api templates")
        add("arjun", url, {}, "GraphQL/API hint, parameters dhundoon gi")
    if "JWT" in techs:
        add("run_tool", url, {"name": "jwt-tool", "args": ""},
            "JWT hint mila, jwt-tool se token checks")
    if techs & {"PHP", "Laravel"}:
        if (tech or {}).get("has_params_hint") or "?" in g:
            add("sqlmap", url, {}, "PHP + parameter hint, sqlmap")
            add("dalfox", url, {}, "PHP + parameter hint, dalfox XSS")
        else:
            add("katana", url, {}, "PHP mila lekin parameter nahi, pehle katana se URLs/params")
            if not ip_target:
                add("gau", host, {}, "PHP mila, gau se purane parameter walay URLs")
        add("dirsearch", url, {"extensions": "php,html,txt,bak"},
            "PHP stack, dirsearch php extensions ke saath (blind dirb nahi)")
    if techs & {"Node.js", "React", "Next.js", "Vue.js", "Angular"}:
        add("katana", url, {"depth": 3}, "JS app mila, katana JS crawl se routes/endpoints")
        add("dirsearch", url, {"extensions": "js,json,html,txt"},
            "JS stack, dirsearch js/json extensions ke saath")
        add("nuclei", url, {"tags": "nodejs,react,nextjs,exposure"},
            "JS stack ke nuclei templates")
    if techs & {"Django", "Flask", "Python"}:
        add("katana", url, {}, "Python app, pehle routes/params katana se")
        add("nuclei", url, {"tags": "django,flask,python,exposure"}, "Python stack templates")
    if "ASP.NET" in techs:
        add("dirsearch", url, {"extensions": "aspx,ashx,asmx,config,txt"},
            "ASP.NET mila, dirsearch aspx extensions ke saath")
        add("nuclei", url, {"tags": "aspnet,iis,exposure"}, "ASP.NET/IIS templates")
    if "Java" in techs:
        add("dirsearch", url, {"extensions": "jsp,do,action,txt"},
            "Java mila, dirsearch jsp extensions ke saath")
        add("nuclei", url, {"tags": "java,tomcat,exposure"}, "Java/Tomcat templates")
    if "REST API" in techs and "GraphQL" not in techs:
        add("arjun", url, {}, "API hint mila, arjun se hidden parameters")
        add("nuclei", url, {"tags": "api,exposure"}, "API templates")
    if not ip_target and ("Cloudflare" in techs or (tech or {}).get("waf") == "Cloudflare"):
        add("origin", host, {}, "Cloudflare mila, origin IP candidates dhundoon gi")
    if not recs and ip_target:
        add("nmap", host, {}, "IP target: ports/services pehle")
        add("httpx", url, {}, "IP target: web service/tech confirm")
        add("nuclei", url, {}, "IP target: aam nuclei templates")
    elif not recs:
        add("recon", host, {}, "technology clear nahi, pehle recon se surface dekhoon gi")
        add("katana", url, {}, "technology clear nahi, katana se routes/params")
        add("nuclei", url, {}, "technology clear nahi, aam nuclei templates")
    return recs



def heuristic_plan(goal, host, tech=None):
    """Model na mile to bhi kaam ruke nahi: goal ke keywords se plan."""
    g = (goal or "").lower()
    url = host_url(host)
    plan = []
    if is_ip(host) or is_cidr(host):
        # IP khud target hai; origin/subdomain tools domain mangte hain, wo nahi.
        plan += [("nmap", host, {}), ("httpx", url, {}), ("whatweb", url, {})]
    elif any(k in g for k in ("origin", "cloudflare", "real ip", "asli ip")):
        plan.append(("origin", host, {}))
    if any(k in g for k in ("sql", "injection")):
        plan.append(("sqlmap", url, {}))
    if "xss" in g:
        plan.append(("dalfox", url, {}))
    decisions = [{"thought": "model nahi mila, tayyar plan chala rahi hoon",
                  "action": a, "target": t, "args": args, "summary": ""}
                 for a, t, args in plan]
    if tech is not None:
        # technology mili hai: agle tools usi ke hisaab se, blind dirb nahi
        seen_actions = {d["action"] for d in decisions}
        decisions += [r for r in recommend_tools(tech, goal, host)
                      if r["action"] not in seen_actions]
    elif not decisions:
        # tech abi nahi mili: pehle fingerprint, phir faisla
        decisions = fingerprint_decisions(host)
    return decisions


# ---------- execution ----------
# Har action ke supported args: is ke bahir wala arg silently drop nahi
# hoga, saaf error milega (model ko pata chale ke kya galat bheja).
ACTION_ARGS = {
    "nmap": {"ports", "scripts", "flags", "scan_type", "os_detect", "udp",
             "additional", "timeout", "service_detection"},
    "nuclei": {"severity", "tags", "templates", "rate_limit", "timeout", "url"},
    "httpx": {"tech_detect", "status_code", "title", "timeout", "url"},
    "subfinder": {"all_sources", "timeout"}, "amass": {"passive", "timeout"},
    "gobuster": {"wordlist", "extensions", "threads", "timeout", "url"},
    "dirb": {"wordlist", "extensions", "timeout"},
    "wafw00f": {"timeout", "url"}, "wpscan": {"timeout", "url"},
    "arjun": {"timeout", "url"},
    "ffuf": {"url", "wordlist", "match_codes", "threads", "timeout"},
    "feroxbuster": {"url", "wordlist", "depth", "timeout"},
    "dirsearch": {"url", "extensions", "timeout"},
    "sqlmap": {"url", "level", "risk", "data", "cookie", "technique", "timeout"},
    "dalfox": {"url", "blind", "timeout"},
    "katana": {"url", "depth", "js_crawl", "timeout"},
    "gau": {"timeout"}, "waybackurls": {"timeout"},
    "nikto": {"timeout", "url"}, "whatweb": {"timeout", "url"},
    "whois": {"timeout"}, "dig": {"record", "timeout"},
    "curl": {"url", "path", "headers", "data", "method", "head", "timeout",
             "query", "params"},
    "run_tool": {"name", "args", "timeout"},
    "origin": {"active"}, "recon": set(), "install_tool": {"name"},
    "msf_search": {"query"}, "msf_module": {"module", "options", "action"},
    "msfvenom": {"payload", "lhost", "lport", "format"},
}


def _as_bool(v, default=False):
    if v is None:
        return default
    if isinstance(v, str):
        return v.strip().lower() in ("1", "true", "yes", "on")
    return bool(v)


def _compose_url(base, args):
    """args.url / args.path / query ko base se jodo, final URL scope-check."""
    from urllib.parse import urljoin, urlencode
    url = str(args.get("url") or base)
    if "://" not in url:
        url = urljoin(base if base.endswith("/") else base + "/", url.lstrip("/"))
    if args.get("path"):
        url = urljoin(url if url.endswith("/") else url + "/",
                      str(args["path"]).lstrip("/"))
    q = args.get("query") or args.get("params")
    if q:
        qs = urlencode(q) if isinstance(q, dict) else str(q).lstrip("?")
        url += ("&" if "?" in url else "?") + qs
    return url


async def execute_action(decision, host):
    """Ek action chalao. Scope ke bahir target kabhi nahi chalega."""
    import kali_tools
    action = decision["action"]
    target = decision.get("target") or host
    args = dict(decision.get("args") or {})
    thost = extract_host(target)
    if action not in ("finish", "install_tool") and thost and not in_scope(thost):
        return {"ok": False, "execution_status": "blocked_scope",
                "assessment_status": "inconclusive",
                "error": f"Target {thost} scope ke bahir hai, skip kar diya."}
    allowed = ACTION_ARGS.get(action)
    if allowed is not None:
        unknown = set(args) - allowed
        if unknown:
            return {"ok": False, "execution_status": "failed",
                    "assessment_status": "inconclusive",
                    "error": f"{action} ke unsupported args: {sorted(unknown)}; "
                             f"supported: {sorted(allowed)}"}
    url = target if "://" in str(target) else host_url(target)
    domain = thost or host
    try:
        if action in ("subfinder", "amass", "gau", "waybackurls") and (is_ip(domain) or is_cidr(domain)):
            return {"ok": False, "execution_status": "skipped",
                    "assessment_status": "inconclusive",
                    "error": f"{action} domain tool hai; IP target par nmap/httpx/nuclei chalao."}
        if action == "recon":
            import workflows
            return await workflows.bug_bounty_recon(domain)
        if action == "origin":
            from flare import flare_origin
            return await flare_origin(domain, confirm_scope=True,
                                      active=_as_bool(args.get("active"), True))
        if action == "install_tool":
            return await registry.install_tool(str(args.get("name") or target))
        if action == "msf_search":
            return await kali_tools.msf_search(str(args.get("query") or target))
        if action == "msf_module":
            return await kali_tools.msf_module(
                str(args.get("module", "")), options=args.get("options") or {},
                action=str(args.get("action", "check")), target=target)
        if action == "msfvenom":
            return await kali_tools.msfvenom_payload(
                str(args.get("payload", "linux/x64/meterpreter/reverse_tcp")),
                lhost=str(args.get("lhost") or domain),
                lport=int(args.get("lport", 4444)), fmt=str(args.get("format", "raw")))
        if action == "run_tool":
            return await kali_tools.run_tool(str(args.get("name", "")), str(args.get("args", "")),
                                             target=target, timeout=args.get("timeout"))
        # URL wale tools: final destination scope-validate karo
        final_url = _compose_url(url, args) if action in (
            "nuclei", "httpx", "gobuster", "wafw00f", "wpscan", "arjun",
            "ffuf", "feroxbuster", "dirsearch", "sqlmap", "dalfox",
            "katana", "nikto", "whatweb", "curl") else url
        fhost = extract_host(final_url)
        if fhost and not in_scope(fhost):
            return {"ok": False, "execution_status": "blocked_scope",
                    "assessment_status": "inconclusive",
                    "error": f"Final URL host {fhost} scope ke bahir hai, skip."}
        timeout = args.get("timeout")
        simple = {
            "nmap": lambda: kali_tools.nmap_scan(
                domain, ports=args.get("ports"), scripts=args.get("scripts"),
                scan_type=args.get("scan_type") or ("-sV" if args.get("service_detection", True) else "-sS"),
                os_detect=_as_bool(args.get("os_detect")), udp=_as_bool(args.get("udp")),
                additional=args.get("flags") or args.get("additional"),
                timeout=int(timeout or 300)),
            "nuclei": lambda: kali_tools.nuclei_scan(
                final_url, severity=args.get("severity", "critical,high,medium"),
                tags=args.get("tags"), templates=args.get("templates"),
                rate_limit=args.get("rate_limit"), timeout=int(timeout or 600)),
            "httpx": lambda: kali_tools.httpx_probe(
                final_url, tech_detect=_as_bool(args.get("tech_detect"), True),
                status_code=_as_bool(args.get("status_code"), True),
                title=_as_bool(args.get("title"), True), timeout=int(timeout or 120)),
            "subfinder": lambda: kali_tools.subfinder_enum(
                domain, all_sources=_as_bool(args.get("all_sources"), True),
                timeout=int(timeout or 180)),
            "amass": lambda: kali_tools.amass_enum(
                domain, passive=_as_bool(args.get("passive"), True),
                timeout=int(timeout or 300)),
            "gobuster": lambda: kali_tools.gobuster_dir(
                final_url, wordlist=args.get("wordlist", "/usr/share/wordlists/dirb/common.txt"),
                extensions=args.get("extensions", "php,html,js,txt"),
                threads=int(args.get("threads", 20)), timeout=int(timeout or 300)),
            "dirb": lambda: kali_tools.run_tool(
                "dirb", f"{url} {args.get('wordlist', '/usr/share/wordlists/dirb/common.txt')}"
                + (f" -X .{str(args['extensions']).replace(',', ',.')}" if args.get("extensions") else ""),
                target=target, timeout=timeout),
            "wafw00f": lambda: kali_tools.run_tool("wafw00f", final_url, target=target, timeout=timeout),
            "wpscan": lambda: kali_tools.run_tool(
                "wpscan", f"--url {final_url} --enumerate vp,vt,u --random-user-agent",
                target=target, timeout=int(timeout or 900)),
            "arjun": lambda: kali_tools.run_tool("arjun", f"-u {final_url}", target=target, timeout=timeout),
            "ffuf": lambda: kali_tools.ffuf_fuzz(
                (final_url if "FUZZ" in final_url else final_url.rstrip("/") + "/FUZZ"),
                wordlist=args.get("wordlist", "/usr/share/wordlists/dirb/common.txt"),
                match_codes=args.get("match_codes", "200,204,301,302,307,401,403"),
                threads=int(args.get("threads", 40)), timeout=int(timeout or 300)),
            "feroxbuster": lambda: kali_tools.feroxbuster_scan(
                final_url, wordlist=args.get("wordlist"),
                depth=int(args.get("depth", 2)), timeout=int(timeout or 300)),
            "dirsearch": lambda: kali_tools.dirsearch_scan(
                final_url, extensions=args.get("extensions", "php,html,js,txt"),
                timeout=int(timeout or 300)),
            "sqlmap": lambda: kali_tools.sqlmap_scan(
                final_url, level=int(args.get("level", 1)), risk=int(args.get("risk", 1)),
                data=args.get("data"), cookie=args.get("cookie"),
                technique=args.get("technique"), timeout=int(timeout or 600)),
            "dalfox": lambda: kali_tools.dalfox_scan(
                final_url, blind=args.get("blind"), timeout=int(timeout or 300)),
            "katana": lambda: kali_tools.katana_crawl(
                final_url, depth=int(args.get("depth", 3)),
                js_crawl=_as_bool(args.get("js_crawl"), True), timeout=int(timeout or 300)),
            "gau": lambda: kali_tools.gau_urls(domain, timeout=int(timeout or 180)),
            "waybackurls": lambda: kali_tools.wayback_urls(domain, timeout=int(timeout or 180)),
            "nikto": lambda: kali_tools.nikto_scan(final_url, timeout=int(timeout or 600)),
            "whatweb": lambda: kali_tools.whatweb_fingerprint(final_url, timeout=int(timeout or 45)),
            "whois": lambda: kali_tools.whois_lookup(domain, timeout=int(timeout or 60)),
            "dig": lambda: kali_tools.dig_lookup(domain, record=args.get("record", "A"),
                                                 timeout=int(timeout or 60)),
            "curl": lambda: kali_tools.curl_request(
                final_url, method=args.get("method", "GET"), headers=args.get("headers"),
                data=args.get("data"), head=_as_bool(args.get("head")),
                timeout=int(timeout or 30)),
        }
        if action in simple:
            result = await simple[action]()
            return kali_tools.normalize_result(result, action, target)
        return {"ok": False, "error": f"Unknown action {action}"}
    except Exception as e:  # scope error / tool error: agent adapt karega
        return {"ok": False, "execution_status": "failed",
                "assessment_status": "inconclusive", "error": str(e)}


def summarize(result, limit=1200):
    if not isinstance(result, dict):
        return str(result)[:limit]
    if result.get("error"):
        return f"error: {result['error']}"
    bits = []
    phases = result.get("phases") or {}
    for name, ph in phases.items():
        if isinstance(ph, dict):
            bits.append(f"{name}: count={ph.get('count', ph.get('finding_count', '?'))}")
    if result.get("finding_count") is not None:
        bits.append(f"findings={result['finding_count']}")
    if result.get("candidate_count") is not None:
        # Origin IPs report/summary mein kabhi record nahi karne
        bits.append(f"origin candidates={result['candidate_count']} "
                    "(IPs record nahi kiye, manual verify karo)")
    out = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "",
                 result.get("stdout") or "").strip()
    if out:
        lines = out.splitlines()
        bits.append(f"output {len(lines)} lines: " + " | ".join(lines[:6])[:600])
    if not bits:
        bits.append(json.dumps(result, default=str)[:limit])
    return "\n".join(bits)[:limit]


# ---------- main loop ----------
MAX_BATCH = 6  # ek round mein zyada se zyada tools (waves mein chalte hain)


async def _run_batch(decisions, host, execute_fn, live, dry_run, parallel):
    """Independent tools ek hi terminal mein parallel chalao.

    asyncio.gather + Semaphore(parallel): ek waqt mein `parallel` se
    zyada tools nahi chalte, baaki queue mein wait karte hain. Har tool
    ki start line (-> tool target) aur finish line (OK/FAIL [tool])
    live print hoti hai jaise hi wo shuru/khatam ho, taake user ek
    hi terminal mein sab dekh sake. Results list decisions ke order
    mein wapas aati hai.
    """
    sem = asyncio.Semaphore(max(1, parallel))

    async def one(decision):
        async with sem:
            live.action(decision["action"], decision.get("target") or host,
                        decision.get("args"), reason=decision.get("thought", ""))
            if dry_run:
                result = {"ok": False, "execution_status": "skipped", "assessment_status": "inconclusive", "stdout": "(dry-run: asal mein nahi chalaya)"}
            else:
                try:
                    result = await execute_fn(decision, host)
                except Exception as e:
                    result = {"ok": False, "error": str(e)}
            text = summarize(result)
            live.result(bool(result.get("ok", True)) if isinstance(result, dict) else True,
                        text, label=decision["action"])
            return result, text

    if len(decisions) > 1:
        live.batch(len(decisions), parallel)
    return await asyncio.gather(*(one(d) for d in decisions))



def _step_record(decision, result, text, step_no, step_id, phase=None):
    """Step mein display summary ke saath structured tool_result bhi rakho."""
    rec = {**decision, "result": text, "display_summary": text,
           "step": step_no, "step_id": step_id,
           "ok": result.get("ok") if isinstance(result, dict) else None,
           "execution_status": (result.get("execution_status")
                                if isinstance(result, dict) else "failed"),
           "assessment_status": (result.get("assessment_status")
                                 if isinstance(result, dict) else "inconclusive"),
           "tool_result": result if isinstance(result, dict) else {"ok": False, "error": str(result)}}
    if phase:
        rec["phase"] = phase
    return rec


def _honest_message(action, target, result):
    if not isinstance(result, dict):
        return f"{action} {target} fail hua."
    st = result.get("execution_status")
    if st == "blocked_scope":
        return f"{action} {target} scope ke bahir tha, block ho gaya."
    if st == "timed_out":
        return f"{action} {target} timeout ho gaya, result inconclusive hai."
    if result.get("ok") is True:
        n = result.get("finding_count")
        return (f"{action} {target} complete hua"
                + (f", findings={n}." if n is not None else ", result blackboard par hai."))
    return f"{action} {target} fail/inconclusive raha: {str(result.get('error') or 'koi response nahi')[:160]}"


async def run_agent(goal, host, max_steps=12, model=None, dry_run=False,
                    live=None, decider=None, execute_fn=None, ensure_scope_fn=None,
                    parallel=3, tech_first=True, orchestrator=False,
                    coordinator=None, cancel_event=None):
    """Agent loop. Ek step = ek round: single tool ya parallel batch.

    Model independent tools ek batch mein de sakta hai (parallel
    chalte hain, max `parallel` ek waqt mein); dependent step agle
    round mein aata hai jab batch ke saare results history mein mil
    jayein. Isi liye dependent kaam hamesha sequential rehta hai.
    """
    parallel = max(1, int(parallel or 3))
    live = live or Live()
    if ensure_scope_fn is not None:
        confirmed = ensure_scope_fn(host)
        if not confirmed:
            return {"ok": False, "error": "scope confirm nahi hua", "steps": []}
        host = confirmed
    live.banner(goal, host, max_steps, parallel=parallel)
    decider = decider or ModelDecider(host, model=model)
    execute_fn = execute_fn or execute_action
    history, steps, seen, attempts, legacy_seen = [], [], set(), {}, set()
    _step_seq = [0]
    def _next_id():
        _step_seq[0] += 1
        return _step_seq[0]

    def dedup_key(d):
        # args bhi key mein: nmap alag ports/scripts ke saath naya kaam hai,
        # sirf action+target par block karne se ports scan miss ho jata tha
        return (d["action"], d.get("target", ""),
                json.dumps(d.get("args") or {}, sort_keys=True, default=str))
    coord = coordinator
    if orchestrator and coord is None:
        from orchestrator import Coordinator
        coord = Coordinator(host, goal=goal, live=live)
    tech = None
    fallback = None
    summary = ""
    started = time.time()
    cancelled=False
    try:
        if cancel_event is not None and cancel_event.is_set():
            raise asyncio.CancelledError()
        if tech_first:
            # Phase 0 technology-first: whatweb+httpx+curl headers+wafw00f
            # parallel, phir technology parse karke hi agle tools chunein ge.
            # Dirb/gobuster is phase mein kabhi nahi chalta.
            live.step(0, max_steps, "technology pehle: fingerprint (whatweb + httpx + "
                      "curl headers + wafw00f parallel), dirb abi nahi")
            fp = fingerprint_decisions(host)
            results = await _run_batch(fp, host, execute_fn, live, dry_run, parallel)
            for d, (result, _text) in zip(fp, results):
                # sirf kamyab fingerprint dedup mein; fail wala retry ho sakta hai
                if isinstance(result, dict) and result.get("ok") is True:
                    seen.add(dedup_key(d))
            by_action = {}
            for d, (result, text) in zip(fp, results):
                by_action[d["action"]] = result
                rec = _step_record(d, result, text, 0, _next_id(), "fingerprint")
                rec["parallel_batch"] = True
                steps.append(rec)
            tech = parse_technology(by_action)
            recs = recommend_tools(tech, goal, host)
            live.technology(tech, recs)
            history.append(
                "phase 0 fingerprint (technology-first): "
                + " || ".join(f"{d['action']} -> {text[:300]}"
                              for d, (_r, text) in zip(fp, results))
                + f" || Technology mili: {', '.join(tech['technologies']) or 'clear nahi'}"
                + (f", WAF={tech['waf']}" if tech.get("waf") else "")
                + " || Recommended next (tech-based): "
                + "; ".join(f"{r['action']} ({r['thought']})" for r in recs))
        if coord is not None:
            coord.board.tech = tech
            coord.start(tech=tech)
            legacy_seen |= coord.completed_actions()
            mem = coord.memory.data
            if mem.get("last_summary") or mem.get("findings"):
                history.append(
                    "domain memory (pichla kaam, repeat mat karo): "
                    f"status={mem.get('status')} summary={str(mem.get('last_summary',''))[:300]} "
                    f"findings={[f.get('title') for f in mem.get('findings', [])][:5]}")
            history.append("coordinator plan/discussion: " + " | ".join(
                f"[{m['agent']}] {m['text']}" for m in coord.board.messages[-8:]))
        for n in range(1, max_steps + 1):
            if cancel_event is not None and cancel_event.is_set():
                cancelled=True; summary="User ne Stop kiya."; break
            try:
                if fallback is not None:
                    if not fallback:
                        break
                    decisions = [fallback.pop(0)]
                elif hasattr(decider, "decide_batch"):
                    decisions = await decider.decide_batch(goal, history)
                else:
                    decisions = [await decider.decide(goal, history)]
            except Exception as e:
                live.note(f"Model se decision nahi aya ({e}); tayyar plan par ja rahi hoon.")
                fallback = heuristic_plan(goal, host, tech=tech)
                continue
            if isinstance(decisions, dict):
                decisions = [decisions]
            decisions = list(decisions or [])
            if not decisions:
                continue
            thought = decisions[0].get("thought") or decisions[0]["action"]
            live.step(n, max_steps, thought)
            finish = next((d for d in decisions if d["action"] == "finish"), None)
            tools = [d for d in decisions if d["action"] != "finish"]
            if len(tools) > MAX_BATCH:
                live.note(f"Batch {len(tools)} tools ka tha, pehle {MAX_BATCH} chala rahi hoon, "
                          "baaki agle round mein maang lena.")
                tools = tools[:MAX_BATCH]
            # dedup: batch ke andar aur pehle ho chuke steps
            if tech is None:
                blind = [d for d in tools if d["action"] in
                         ("dirb", "gobuster", "ffuf", "feroxbuster", "dirsearch")]
                if blind:
                    live.note("Technology dekhe baghair dirb/gobuster nahi chalaoon gi; "
                              "pehle fingerprint karo.")
                    history.append("blocked blind content discovery before fingerprint: "
                                   + ", ".join(d["action"] for d in blind))
                    tools = [d for d in tools if d not in blind]
            fresh, skipped = [], []
            for d in tools:
                key = dedup_key(d)
                # kamyab ho chuka ya pichle run mein complete: repeat nahi.
                # FAIL hua tool "done" nahi hai: retry allow hai (max 3 tries),
                # warna ek crash poora ports/RCE scan rok deta tha.
                if (
                        key in seen
                        or (d["action"], d.get("target", "")) in legacy_seen
                        or attempts.get(key, 0) >= 3
                        or any(dedup_key(f) == key for f in fresh)):
                    skipped.append(key)
                else:
                    attempts[key] = attempts.get(key, 0) + 1
                    fresh.append(d)
            for key in skipped:
                live.note(f"{key[0]} {key[1]} pehle kamyab ho chuka hai, repeat nahi karoon gi.")
            if fresh:
                results = await _run_batch(fresh, host, execute_fn, live,
                                           dry_run, parallel)
                round_lines = []
                for d, (result, text) in zip(fresh, results):
                    if isinstance(result, dict) and result.get("ok") is True:
                        seen.add(dedup_key(d))
                    round_lines.append(
                        f"{d['action']} {d.get('target','')} -> {text[:500]}")
                    rec = _step_record(d, result, text, n, _next_id())
                    rec["parallel_batch"] = len(fresh) > 1
                    steps.append(rec)
                # saare batch results ek saath history mein: agla
                # (dependent) decision in sab ko dekh kar hoga
                history.append(f"step {n} ({'parallel batch' if len(fresh) > 1 else 'single'}): "
                               + " || ".join(round_lines))
                if coord is not None:
                    from orchestrator import extract_findings
                    for d, (result, text) in zip(fresh, results):
                        ag = d.get("agent") or select_agent(goal, str(tech or ""))
                        extract_findings(coord.board, ag, d["action"], text)
                        coord.board.say(ag, _honest_message(
                            d["action"], d.get("target", ""), result))
                    coord.checkpoint(steps)
            elif skipped:
                history.append(f"step {n}: {[(k[0], k[1]) for k in skipped]} already succeeded, "
                               "DO NOT repeat them; failed tools may be retried with fixed args; "
                               "choose a different tool (passive recon if host unreachable) or finish")
            if finish is not None:
                summary = finish.get("summary") or "Goal cover ho gaya."
                steps.append({**finish, "result": "finish", "step": n})
                break
    except asyncio.CancelledError:
        cancelled=True; summary=summary or "User ne Stop kiya."
    except KeyboardInterrupt:
        live.note("Ctrl+C: ruk gayi, jo ho gaya us ki report save kar rahi hoon.")
        summary = summary or "User ne beech mein roka (Ctrl+C)."
    finally:
        if hasattr(decider, "close"):
            await decider.close()
    _auto_summary = not summary
    if _auto_summary:
        summary = f"{len(steps)} steps ho gaye."
    orch = None
    if coord is not None:
        # Coordinator check: adhoora kaam dobara assign karke chalao,
        # phir FP verification + OWASP coverage + memory checkpoint.
        try:
            for _round in range(2):
                if cancelled or (cancel_event is not None and cancel_event.is_set()):
                    break
                reassign = coord.check_and_reassign(steps)
                # sirf kamyab steps done hain: fail hua nmap (ports) dobara
                # assign hoga, pehle ye filter usay hamesha ke liye rok deta tha
                done_ok = {(s["action"], s.get("target", "")) for s in steps
                           if s.get("ok") is True}
                # Identical fail hua kaam dobara nahi: gau/dig/whois timeout
                # par 2 rounds mein wahi command repeat ho kar minutes waste
                # hote thay. Pehli coordinator koshish allowed hai, repeat nahi.
                attempted = {dedup_key(s) for s in steps
                             if s.get("action") != "finish"}
                missing = [d for _t, ds in reassign for d in ds
                           if (d["action"], d.get("target", "")) not in done_ok
                           and dedup_key(d) not in attempted]
                if not missing:
                    break
                coord.board.say("coordinator",
                                f"{len(missing)} adhooray kaam agents ko dobara "
                                "assign kar rahi hoon.")
                for i in range(0, len(missing), MAX_BATCH):
                    chunk = missing[i:i + MAX_BATCH]
                    results = await _run_batch(chunk, host, execute_fn, live,
                                               dry_run, parallel)
                    from orchestrator import extract_findings
                    for d, (result, text) in zip(chunk, results):
                        rec = _step_record(d, result, text, "coordinator",
                                           _next_id(), "reassign")
                        rec["parallel_batch"] = len(chunk) > 1
                        steps.append(rec)
                        extract_findings(coord.board, d.get("agent", "web"),
                                         d["action"], text)
                        coord.board.say(d.get("agent", "web"), _honest_message(
                            d["action"], d.get("target", ""), result))
            orch = coord.finish(steps, summary)
        except Exception as e:
            live.note(f"Coordinator check mein masla: {e}")
    if _auto_summary:
        _ts = [x for x in steps if x.get("action") != "finish"]
        _ok = sum(1 for x in _ts if x.get("ok") is True)
        _pend = (orch or {}).get("pending_tasks") or []
        summary = (f"{len(_ts)} actions: {_ok} successful, "
                   f"{len(_ts) - _ok} failed/inconclusive. "
                   f"Findings: {len((orch or {}).get('findings', []))}. "
                   + (f"Pending: {'; '.join(_pend)}. " if _pend else "")
                   + "0 findings ka matlab safe nahi jab checks fail hue hon.")
        if coord is not None and orch is not None:
            try:
                coord.checkpoint(
                    steps, summary=summary,
                    status="interrupted" if _pend else "complete")
            except Exception:
                pass
    # Honest overall status: fail/inconclusive steps ke saath ok=True nahi
    _tool_steps = [x for x in steps if x.get("action") != "finish"]
    _ok_n = sum(1 for x in _tool_steps if x.get("ok") is True)
    _bad_n = len(_tool_steps) - _ok_n
    if cancelled:
        status = "cancelled"
    elif not _tool_steps:
        status = "failed"
    elif _bad_n == 0:
        status = "completed"
    elif _ok_n == 0:
        status = "inconclusive"
    elif _bad_n >= _ok_n:
        status = "inconclusive"
    else:
        status = "partial"
    report = None
    try:
        from reports import save_report, log_history
        report = save_report(f"agent-{host}", {"goal": goal, "target": host,
                                               "summary": summary, "steps": steps,
                                               "technology": tech,
                                               "orchestrator": orch,
                                               "findings": (orch or {}).get("findings", []),
                                               "owasp_coverage": (orch or {}).get("owasp_coverage", []),
                                               "discussion": (orch or {}).get("discussion", []),
                                               "parallel": parallel, "status": status,
                                               "assessment_status": status,
                                               "seconds": round(time.time() - started, 1)})
        log_history({"tool": "agent", "target": host, "ok": status == "completed", "status": status, "steps": len(steps)})
    except Exception as e:
        live.note(f"Report save nahi hui: {e}")
    live.finish(summary, report)
    return {"ok": status == "completed", "status": status,
            "summary": summary, "steps": steps, "report": report,
            "technology": tech, "orchestrator": orch}
