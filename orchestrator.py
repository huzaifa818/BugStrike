"""BugStrike multi-agent orchestrator.

Coordinator (main agent) specialized agents ko kaam deta hai, sab ek
shared blackboard par findings/discussion share karte hain, coordinator
kaam check karta hai, adhoora kaam dobara assign karta hai, aur har
domain ki memory reports/<domain>/memory.json mein rehti hai taake
beech mein ruka kaam wahi se resume ho.

Coverage sirf website nahi: server/infra (ports, services, SSH/FTP/DB,
TLS, DNS, email SPF/DKIM/DMARC) + OWASP Top 10 mapping har finding par.
Zero-refuse confirmed scope ke andar; scope block system mein rehta hai.
"""
import json
import re
import time
from pathlib import Path

import config
from scope import host_url, is_cidr, is_ip

# ---------- OWASP Top 10 (2021) ----------
OWASP_TOP10 = [
    ("A01", "Broken Access Control",
     r"idor|bola|bfla|access control|unauthori[sz]ed access|privilege escalation|directory traversal|lfi|path traversal|force browsing|admin panel exposed"),
    ("A02", "Cryptographic Failures",
     r"tls|ssl|weak cipher|expired cert|self-signed|plaintext|cleartext|weak hash|md5|sha1\b|http without redirect|missing hsts|insecure cookie"),
    ("A03", "Injection",
     r"sql ?injection|sqli|xss|cross.site scripting|command injection|ssti|template injection|nosql|ldap injection|xxe|header injection"),
    ("A04", "Insecure Design",
     r"rate limit|brute force|business logic|mass assignment|no captcha|account enumeration|password reset"),
    ("A05", "Security Misconfiguration",
     r"misconfig|default cred|directory listing|exposed \.env|exposed \.git|debug\.log|backup file|wp-config|phpinfo|verbose error|missing security header|cors|open redirect|xmlrpc|zone transfer|spf|dkim|dmarc|dns"),
    ("A06", "Vulnerable and Outdated Components",
     r"outdated|vulnerable (plugin|theme|component|version)|known cve|cve-\d{4}|end of life|eol\b|old version"),
    ("A07", "Identification and Authentication Failures",
     r"auth bypass|authentication bypass|weak password|credential stuffing|session fixation|jwt|alg:none|broken auth|default password|user enumeration"),
    ("A08", "Software and Data Integrity Failures",
     r"deserialization|unsigned|supply chain|ci/cd|dependency confusion|file upload|webshell|unrestricted upload"),
    ("A09", "Security Logging and Monitoring Failures",
     r"logging|monitoring|audit log|no alert|log injection"),
    ("A10", "Server-Side Request Forgery (SSRF)",
     r"ssrf|server.side request|169\.254\.169\.254|cloud metadata|internal network access"),
]


def owasp_map(text):
    """Finding text -> OWASP Top 10 categories (evidence keywords par)."""
    low = str(text or "").lower()
    return [{"id": oid, "name": name} for oid, name, pat in OWASP_TOP10
            if re.search(pat, low)]


def owasp_coverage(findings, checked_areas=None):
    """Har OWASP category ki halat: finding / checked-clean / not-checked."""
    hit = {}
    for f in findings or []:
        for o in f.get("owasp") or []:
            hit.setdefault(o["id"], []).append(f.get("title", "")[:80])
    checked = set(checked_areas or [])
    out = []
    for oid, name, _pat in OWASP_TOP10:
        if oid in hit:
            status = "finding"
        elif oid in checked:
            status = "checked"
        else:
            status = "not-checked"
        out.append({"id": oid, "name": name, "status": status,
                    "findings": hit.get(oid, [])})
    return out


# ---------- shared blackboard: agents ki discussion ----------
class Blackboard:
    """Sab agents ki shared state: messages, findings, tasks, tech."""

    def __init__(self, host, live=None):
        self.host = host
        self.live = live
        self.messages = []      # {agent, text, time} discussion
        self.findings = []      # {title, agent, evidence, owasp, verified, severity}
        self.tasks = []         # {id, agent, title, status, actions}
        self.tech = None
        self.checked_owasp = set()

    def say(self, agent, text):
        msg = {"agent": agent, "text": str(text)[:400],
               "time": time.strftime("%H:%M:%S")}
        self.messages.append(msg)
        if self.live is not None:
            self.live.note(f"[{agent}] {msg['text']}")
        return msg

    def add_finding(self, title, agent, evidence="", severity="potential",
                    independent_evidence=""):
        title = str(title)[:200]
        for f in self.findings:
            if f["title"].lower() == title.lower():
                # Doosra agent wahi baat dohra de to ye verification NAHI hai.
                # Verified sirf independent evidence se hoga.
                if agent not in f["sources"]:
                    f["sources"].append(agent)
                if independent_evidence:
                    f["independent_evidence"] = str(independent_evidence)[:500]
                    f["verified"] = True
                    f["confidence"] = "high"
                    self.say("coordinator",
                             f"Finding independent evidence se verify hui: {title}")
                return f
        finding = {"title": title, "agent": agent, "sources": [agent],
                   "evidence": str(evidence)[:500], "severity": severity,
                   "verified": bool(independent_evidence),
                   "confidence": "high" if independent_evidence else "low",
                   "independent_evidence": str(independent_evidence)[:500],
                   "owasp": owasp_map(title + " " + str(evidence))}
        self.findings.append(finding)
        ow = ", ".join(o["id"] for o in finding["owasp"]) or "OWASP map nahi"
        self.say(agent, f"Finding (unverified, verify karna hai) [{ow}]: {title}")
        return finding

    def verify_findings(self):
        """Coordinator check: verified vs unverified alag karo."""
        verified = [f for f in self.findings if f["verified"]]
        unverified = [f for f in self.findings if not f["verified"]]
        for f in unverified:
            f["severity"] = "potential (unverified)"
        self.say("coordinator",
                 f"FP check: {len(verified)} verified, {len(unverified)} "
                 "unverified/potential mark kiye, severity confirm nahi ki.")
        return {"verified": verified, "unverified": unverified}

    def to_dict(self):
        return {"messages": self.messages, "findings": self.findings,
                "tasks": self.tasks, "technology": self.tech,
                "owasp_coverage": owasp_coverage(self.findings,
                                                 self.checked_owasp)}


# ---------- per-domain memory + resume ----------
class DomainMemory:
    """reports/<domain>/memory.json + notes.md. Ruka kaam resume hota hai."""

    def __init__(self, host, report_dir=None):
        from reports import domain_of, report_dir as _rd
        self.domain = domain_of(host)
        self.dir = Path(report_dir) if report_dir else _rd(self.domain)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "memory.json"
        self.notes_path = self.dir / "notes.md"
        self.data = self._load()

    def _load(self):
        if self.path.exists():
            try:
                return json.loads(self.path.read_text())
            except Exception:
                pass
        return {"domain": self.domain, "status": "new", "goal": "",
                "completed_actions": [], "pending_tasks": [],
                "findings": [], "technology": None, "runs": 0,
                "last_summary": "", "updated": ""}

    @property
    def unfinished(self):
        return self.data.get("status") in ("in-progress", "interrupted") \
            or bool(self.data.get("pending_tasks"))

    def save(self, **updates):
        self.data.update(updates)
        self.data["updated"] = time.strftime("%Y-%m-%d %H:%M:%S")
        self.path.write_text(json.dumps(self.data, indent=2, default=str))
        lines = [f"# BugStrike memory: {self.domain}", "",
                 f"- Status: {self.data.get('status')}",
                 f"- Goal: {self.data.get('goal', '')}",
                 f"- Runs: {self.data.get('runs', 0)}",
                 f"- Updated: {self.data['updated']}", "",
                 "## Pending tasks (resume yahi se hoga)"]
        lines += [f"- [{t.get('agent')}] {t.get('title')}"
                  for t in self.data.get("pending_tasks", [])] or ["- (koi nahi)"]
        lines += ["", "## Findings"]
        for f in self.data.get("findings", []):
            ow = ",".join(o["id"] for o in f.get("owasp", []))
            lines.append(f"- [{'verified' if f.get('verified') else 'unverified'}]"
                         f"[{ow}] {f.get('title')}")
        lines += ["", "## Last summary", str(self.data.get("last_summary", ""))]
        self.notes_path.write_text("\n".join(lines) + "\n")
        try:
            config.fix_ownership(self.dir)
        except Exception:
            pass
        return self.data


# ---------- coordinator planning ----------
def _d(action, target, args, thought, agent):
    return {"thought": thought, "action": action, "target": target,
            "args": args, "summary": "", "agent": agent}


def plan_tasks(host, goal="", tech=None, memory=None):
    """Coordinator ka plan: har specialized agent ko us ka kaam.

    Hamesha: recon + server/infra + web (OWASP). Tech/goal par:
    wordpress, api, takeover. Memory mein pending task ho to wahi
    pehle (resume), completed action repeat nahi hota.
    """
    url = host_url(host)
    ip_target = is_ip(host) or is_cidr(host)
    techs = set((tech or {}).get("technologies") or [])
    g = (goal or "").lower()
    tasks = []

    def task(agent, title, decisions, owasp_areas=()):
        tasks.append({"id": f"{agent}-{len(tasks)+1}", "agent": agent,
                      "title": title, "status": "pending",
                      "decisions": decisions, "owasp_areas": list(owasp_areas)})

    if ip_target:
        task("recon", "IP recon: live service + technology", [
            _d("httpx", url, {}, "recon agent: IP par web service/tech confirm", "recon"),
            _d("whatweb", url, {}, "recon agent: IP par technology fingerprint", "recon"),
        ])
    else:
        task("recon", "Surface recon: subdomains, live hosts, URLs", [
            _d("subfinder", host, {}, "recon agent: subdomains surface ke liye", "recon"),
            _d("gau", host, {}, "recon agent: purane URLs/params", "recon"),
            _d("httpx", url, {}, "recon agent: live host + tech confirm", "recon"),
        ])
    task("server", "Server/infra: ports, services, SSH/FTP/DB exposure", [
        _d("nmap", host, {"ports": "21,22,23,25,53,80,110,143,443,445,993,995,"
                                  "3306,3389,5432,6379,8080,8443,27017"},
           "server agent: ports/services, SSH/FTP/DB khula hai ya nahi", "server"),
    ], owasp_areas=("A05",))
    if ip_target:
        task("server", "Reverse DNS + ASN/whois", [
            _d("dig", host, {"record": "PTR"}, "server agent: IP ka reverse hostname", "server"),
            _d("whois", host, {}, "server agent: ASN/owner/range", "server"),
        ], owasp_areas=("A05",))
    else:
      task("server", "DNS + email security: SPF, DKIM, DMARC, MX, zone", [
          _d("dig", host, {"record": "TXT"}, "server agent: SPF record check", "server"),
          _d("dig", f"_dmarc.{host}", {"record": "TXT"},
             "server agent: DMARC policy check", "server"),
          _d("dig", host, {"record": "MX"}, "server agent: mail servers", "server"),
          _d("dig", f"default._domainkey.{host}", {"record": "TXT"},
             "server agent: DKIM selector check", "server"),
          _d("whois", host, {}, "server agent: registrar/ASN/expiry", "server"),
      ], owasp_areas=("A05",))
    task("server", "TLS/certificate check", [
        _d("run_tool", url, {"name": "sslscan", "args": f"{host}:443"},
           "server agent: TLS version/cipher/cert expiry", "server"),
    ], owasp_areas=("A02",))
    task("web", "OWASP web scan: nuclei + nikto + crawl", [
        _d("nuclei", url, {"severity": "critical,high,medium"},
           "web agent: OWASP templates (injection, misconfig, exposure)", "web"),
        _d("nikto", url, {}, "web agent: server/web misconfig doosra source", "web"),
        _d("katana", url, {"depth": 3}, "web agent: routes/params crawl", "web"),
    ], owasp_areas=("A03", "A05", "A06"))
    if "WordPress" in techs or "wordpress" in g:
        task("wordpress", "WordPress deep: plugins/themes/users", [
            _d("wpscan", url, {}, "wordpress agent: vp/vt/users", "wordpress"),
            _d("nuclei", url, {"tags": "wordpress"},
               "wordpress agent: WP templates doosra source", "wordpress"),
        ], owasp_areas=("A06", "A07"))
    if techs & {"GraphQL", "REST API", "JWT"} or any(
            k in g for k in ("api", "graphql", "jwt")):
        task("api", "API security: endpoints, auth, BOLA/JWT", [
            _d("arjun", url, {}, "api agent: hidden parameters", "api"),
            _d("nuclei", url, {"tags": "graphql,api,exposure"},
               "api agent: GraphQL/API templates", "api"),
        ], owasp_areas=("A01", "A04", "A07"))
    if not ip_target and ("Cloudflare" in techs or any(k in g for k in ("origin", "takeover", "cloudflare"))):
        task("takeover", "Origin IP + takeover surface", [
            _d("origin", host, {}, "takeover agent: origin candidates", "takeover"),
        ], owasp_areas=("A05",))
    if memory is not None and memory.data.get("pending_tasks"):
        done_titles = {t["title"] for t in tasks}
        resumed = [t for t in memory.data["pending_tasks"]
                   if t.get("title") not in done_titles]
        tasks = resumed + tasks
    return tasks


_FINDING_RE = re.compile(
    r"(sql ?injection|xss|cross.site|ssrf|ssti|lfi|idor|bola|auth bypass|"
    r"exposed|misconfig|outdated|vulnerab|cve-\d{4}-\d+|default cred|"
    r"directory listing|open redirect|zone transfer|weak (tls|ssl|cipher)|"
    r"expired cert|missing (spf|dmarc|dkim|hsts)|no (spf|dmarc|dkim))",
    re.I)


def extract_findings(board, agent_name, action, text):
    """Tool output se finding lines blackboard par (unverified pehle)."""
    found = []
    for line in str(text or "").splitlines():
        if _FINDING_RE.search(line) and len(line.strip()) > 12:
            found.append(board.add_finding(
                line.strip()[:180], agent_name,
                evidence=f"{action}: {line.strip()[:300]}"))
            if len(found) >= 5:
                break
    return found


class Coordinator:
    """Main agent: plan, assign, check, FP verify, reassign, memory."""

    def __init__(self, host, goal="", live=None, memory=None):
        self.host, self.goal, self.live = host, goal, live
        self.board = Blackboard(host, live=live)
        self.memory = memory or DomainMemory(host)
        self.tasks = []

    def start(self, tech=None):
        resumed = self.memory.unfinished
        self.tasks = plan_tasks(self.host, self.goal, tech=tech,
                                memory=self.memory)
        self.board.tasks = [{k: t[k] for k in ("id", "agent", "title", "status")}
                            for t in self.tasks]
        if resumed:
            self.board.say("coordinator",
                           f"Memory mili {self.host} ki: pichla kaam adhoora tha, "
                           "wahi se resume kar rahi hoon, completed repeat nahi hoga.")
        self.board.say("coordinator",
                       "Plan tayyar: " + "; ".join(
                           f"{t['agent']} agent -> {t['title']}" for t in self.tasks))
        self.memory.save(status="in-progress", goal=self.goal,
                         runs=int(self.memory.data.get("runs", 0)) + 1,
                         pending_tasks=[{k: t[k] for k in
                                         ("id", "agent", "title", "decisions",
                                          "owasp_areas")} for t in self.tasks])
        return self.tasks

    def completed_actions(self):
        return {tuple(x) for x in self.memory.data.get("completed_actions", [])
                if isinstance(x, (list, tuple)) and len(x) == 2}

    def checkpoint(self, steps, status="in-progress", summary=""):
        # fail hua kaam completed nahi: memory mein done likhne se resume
        # par wo hamesha skip ho jata tha (ports scan miss wali wajah)
        done = {(s["action"], s.get("target", "")) for s in steps
                if s["action"] != "finish" and s.get("ok") is True}
        done |= self.completed_actions()
        pending = [t for t in self.tasks if t["status"] != "done"]
        self.memory.save(
            status=status, last_summary=summary,
            completed_actions=sorted(done),
            pending_tasks=[{k: t[k] for k in ("id", "agent", "title",
                                              "decisions", "owasp_areas")}
                           for t in pending],
            findings=self.board.findings, technology=self.board.tech)
        return pending

    def check_and_reassign(self, steps):
        """Coordinator check: kaun sa task adhoora hai, dobara assign karo."""
        done_actions = {(s["action"], s.get("target", "")) for s in steps
                        if s.get("ok") is True}
        done_actions |= self.completed_actions()
        reassign = []
        for t in self.tasks:
            def _done(d):
                # Same action/target lekin alag args = alag kaam
                for st in steps:
                    if st.get("ok") is not True:
                        continue
                    if st["action"] == d["action"] and st.get("target", "") == d.get("target", ""):
                        if not d.get("args") or st.get("args") == d.get("args"):
                            return True
                return (d["action"], d.get("target", "")) in self.completed_actions() and not d.get("args")
            if all(_done(d) for d in t["decisions"]):
                t["status"] = "done"
                self.board.checked_owasp.update(t.get("owasp_areas") or [])
            else:
                t["status"] = "pending"
                missing = [d for d in t["decisions"] if not _done(d)]
                if missing:
                    reassign.append((t, missing))
                    self.board.say(
                        "coordinator",
                        f"Check: {t['agent']} agent ka '{t['title']}' adhoora hai, "
                        f"{len(missing)} kaam dobara assign kar rahi hoon.")
        self.board.tasks = [{k: t[k] for k in ("id", "agent", "title", "status")}
                            for t in self.tasks]
        return reassign

    def finish(self, steps, summary):
        self.check_and_reassign(steps)
        pending = [t for t in self.tasks if t["status"] != "done"]
        fp = self.board.verify_findings()
        cov = owasp_coverage(self.board.findings, self.board.checked_owasp)
        checked = [c["id"] for c in cov if c["status"] != "not-checked"]
        self.board.say("coordinator",
                       f"OWASP Top 10 coverage: {len(checked)}/10 checked "
                       f"({', '.join(checked) or 'koi nahi'}); "
                       f"pending tasks: {len(pending)}")
        self.checkpoint(steps,
                        status="interrupted" if pending else "complete",
                        summary=summary)
        return {"findings": self.board.findings, "verified": fp["verified"],
                "unverified": fp["unverified"], "owasp_coverage": cov,
                "discussion": self.board.messages, "tasks": self.board.tasks,
                "pending_tasks": [t["title"] for t in pending],
                "memory": str(self.memory.path)}
