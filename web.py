"""BugStrike web dashboard + API (stdlib only, koi nayi dependency nahi).

    bugstrike up    -> ye server localhost:8765 par chalta hai
    Browser         -> http://localhost:8765

Dashboard se: goal likho, scope ek dafa confirm, live log stream (SSE),
tools/status/models/history/reports, stop button. Terminal aur browser
ek hi shared live log (logs/live.log) dekhte hain.

Safety: server sirf 127.0.0.1 par bind hota hai. Scope ke bahir target
kabhi run nahi hota; pehli dafa scope confirm lazmi hai.
"""
import asyncio
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

import config
import livelog
import registry
from scope import confirm_scope, extract_host, in_scope, is_cidr, is_ip, valid_target

HOST = os.getenv("BUGSTRIKE_HOST", "127.0.0.1")
PORT = int(os.getenv("BUGSTRIKE_PORT", "8765"))
WEB_DIR = config.BASE_DIR / "web"

# ---------- job manager: ek waqt mein ek agent job ----------
_job_lock = threading.Lock()
_job = {"running": False, "goal": "", "host": "", "started": None,
        "thread": None, "cancel": threading.Event(), "result": None}


def job_status():
    return {"running": _job["running"], "goal": _job["goal"],
            "host": _job["host"], "started": _job["started"],
            "started_ts": _job.get("started_ts"),
            "cancel_requested": _job["cancel"].is_set(),
            "result_ok": (_job["result"] or {}).get("ok") if _job["result"] else None,
            "result_status": (_job["result"] or {}).get("status") if _job["result"] else None,
            "result_error": (_job["result"] or {}).get("error", "") if _job["result"] else ""}


def _run_job(goal, host, max_steps, parallel):
    from agent import Live, run_agent
    livelog.init_seq()
    tee = livelog.Tee(stream=None)  # browser + shared log; terminal tail karega
    live = Live(out=tee)
    try:
        result = asyncio.run(run_agent(
            goal, host, max_steps=max_steps, parallel=parallel,
            live=live, orchestrator=True, cancel_event=_job["cancel"],
            ensure_scope_fn=lambda h: h if in_scope(h) else None))
        _job["result"] = {"ok": bool(result.get("ok")), "status": result.get("status", ""),
                          "error": result.get("error", "")}
    except Exception as e:  # agent crash bhi dashboard par nazar aaye
        livelog.log_line(f"Agent ruk gaya: {e}")
        _job["result"] = {"ok": False, "error": str(e)}
    finally:
        _job["running"] = False
        livelog.log_line("Job khatam. Naya goal likh sakte ho.")


def start_job(goal, max_steps=12, parallel=3):
    from agent import extract_target
    _target, host = extract_target(goal)
    if not host:
        return {"ok": False, "error": "Goal mein domain ya IP likho, jaisay: example.com ya 203.0.113.10 ki security check karo"}
    if not in_scope(host):
        return {"ok": False, "need_scope": True, "host": host,
                "error": f"Scope confirm karo pehle: {host}" + ("" if is_ip(host) or is_cidr(host) else " + subdomains")}
    with _job_lock:
        if _job["running"]:
            return {"ok": False, "error": "Ek job pehle se chal raha hai. Pehle Stop karo."}
        _job.update(running=True, goal=goal, host=host,
                    started=time.strftime("%H:%M:%S"), started_ts=time.time(), result=None)
        _job["cancel"] = threading.Event()
        t = threading.Thread(target=_run_job, args=(goal, host, max_steps, parallel),
                             daemon=True, name="bugstrike-agent")
        _job["thread"] = t
        t.start()
    livelog.log_line(f"Browser se job start: {goal}")
    return {"ok": True, "host": host}


def stop_job():
    # Agent loop cooperative hai; process level stop service.down karta hai.
    # Yahan flag + note: current step ke baad rukne ki koshish, warna down.
    _job["cancel"].set()
    livelog.log_line("Stop manga gaya hai. Agent agle check par rukega, "
                     "chal raha tool cancel hoga.")
    return {"ok": True, "running": _job["running"]}


# ---------- status helpers ----------
def omniroute_ok():
    import urllib.request
    url = config.OMNIROUTER_BASE_URL.rstrip("/") + "/models"
    req = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {config.OMNIROUTER_API_KEY}"})
    try:
        with urllib.request.urlopen(req, timeout=4) as r:
            data = json.loads(r.read().decode(errors="ignore"))
        return True, len(data.get("data", []))
    except Exception:
        return False, 0


def status_payload():
    ok, models = omniroute_ok()
    try:
        import skills_loader
        skills = skills_loader.list_skills()
    except Exception:
        skills = []
    try:
        from agent import list_agents
        agents = list_agents()
    except Exception:
        agents = []
    return {
        "ok": True, "service": "bugstrike", "version": __import__("version").VERSION,
        "omniroute": {"url": config.OMNIROUTER_BASE_URL, "up": ok, "models": models,
                      "default_model": config.OMNIROUTER_DEFAULT_MODEL},
        "tools": {"registry": len(registry.REGISTRY),
                  "installed": registry.installed_count(),
                  "auto_install": config.AUTO_INSTALL},
        "scope": config.load_scope(),
        "privileges": _privileges_payload(),
        "skills": skills, "agents": agents,
        "orchestrator": True,
        "job": job_status(),
        "log_seq": livelog.last_seq(),
    }


def _privileges_payload():
    try:
        import privileges
        d = privileges.doctor(registry)
        return {"user": d["user"], "is_root": d["is_root"],
                "sudo_passwordless": d["sudo_passwordless"],
                "can_privileged": d["can_privileged"],
                "mode": "privileged" if d["can_privileged"] else "fallback",
                "root_tools": d["root_tools"],
                "install_note": d["install_note"]}
    except Exception as e:
        return {"error": str(e)}


class Handler(BaseHTTPRequestHandler):
    server_version = "BugStrike/1.3.0"

    def log_message(self, fmt, *args):  # dashboard log saaf rakho
        pass

    def _json(self, obj, code=200):
        body = json.dumps(obj, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _file(self, path, ctype):
        p = WEB_DIR / path
        if not p.exists():
            return self._json({"ok": False, "error": "not found"}, 404)
        body = p.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode(errors="ignore") or "{}")
        except json.JSONDecodeError:
            return {}

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path in ("/", "/index.html"):
            return self._file("dashboard.html", "text/html; charset=utf-8")
        if u.path == "/dashboard.css":
            return self._file("dashboard.css", "text/css")
        if u.path == "/dashboard.js":
            return self._file("dashboard.js", "application/javascript")
        if u.path == "/api/job":
            return self._json({"ok": True, "job": job_status(),
                               "log_seq": livelog.last_seq()})
        if u.path == "/api/report":
            rel = q.get("path", [""])[0]
            base = config.REPORT_DIR.resolve()
            target = (base / rel).resolve()
            if base not in target.parents or not target.is_file() \
                    or target.suffix.lower() not in (".html", ".md"):
                return self._json({"ok": False, "error": "report not found"}, 404)
            body = target.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type",
                             "text/html; charset=utf-8" if target.suffix == ".html"
                             else "text/plain; charset=utf-8")
            # Report HTML dashboard origin mein script na chala sake
            self.send_header("Content-Security-Policy", "sandbox")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body); return
        if u.path == "/api/health":
            return self._json({"ok": True, "service": "bugstrike"})
        if u.path == "/api/status":
            return self._json(status_payload())
        if u.path == "/api/doctor":
            return self._json({"ok": True, "doctor": _privileges_payload()})
        if u.path == "/api/tools":
            tools = [{"name": e["name"], "category": e["category"], "desc": e["desc"],
                      "installed": registry.is_installed(e["name"])}
                     for e in sorted(registry.REGISTRY.values(),
                                     key=lambda x: (x["category"], x["name"]))]
            return self._json({"ok": True, "tools": tools})
        if u.path == "/api/models":
            ok, count = omniroute_ok()
            return self._json({"ok": ok, "count": count,
                               "default": config.OMNIROUTER_DEFAULT_MODEL})
        if u.path == "/api/history":
            from reports import read_history
            return self._json({"ok": True, "history": read_history(30)})
        if u.path == "/api/reports":
            files = sorted((p for p in config.REPORT_DIR.rglob("*") if p.is_file()),
                           key=lambda p: p.stat().st_mtime, reverse=True)[:30]
            from urllib.parse import quote
            return self._json({"ok": True, "reports": [
                {"name": str(p.relative_to(config.REPORT_DIR)),
                 "size": p.stat().st_size, "mtime": p.stat().st_mtime,
                 "url": "/api/report?path=" + quote(str(p.relative_to(config.REPORT_DIR)))}
                for p in files]})
        if u.path == "/api/logs":
            since = int(q.get("since", ["0"])[0] or 0)
            return self._json({"ok": True, "lines": livelog.read_since(since),
                               "seq": livelog.last_seq()})
        if u.path == "/api/stream":
            return self._stream(int(q.get("since", ["0"])[0] or 0))
        return self._json({"ok": False, "error": "not found"}, 404)

    def _stream(self, since):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        try:
            while True:
                rows = livelog.read_since(since)
                for row in rows:
                    since = row["seq"]
                    self.wfile.write(f"data: {json.dumps(row)}\n\n".encode())
                self.wfile.write(b": ping\n\n")
                self.wfile.flush()
                time.sleep(1)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def do_POST(self):
        u = urlparse(self.path)
        data = self._body()
        if u.path == "/api/scope":
            host = extract_host(str(data.get("host", "")))
            if not valid_target(host):
                return self._json({"ok": False, "error": "Sahi domain/IP/CIDR likho"}, 400)
            merged = list(config.load_scope())
            if host not in merged:
                merged.append(host)
            saved = confirm_scope(merged)
            livelog.log_line(f"Scope confirm ho gaya: {host}")
            return self._json({"ok": True, "scope": saved})
        if u.path == "/api/run":
            goal = str(data.get("goal", "")).strip()
            if not goal:
                return self._json({"ok": False, "error": "Goal likho"}, 400)
            try:
                steps = max(1, min(50, int(data.get("max_steps", 12))))
                parallel = max(1, min(6, int(data.get("parallel", 3))))
            except (TypeError, ValueError):
                return self._json({"ok": False, "error": "max_steps/parallel number hona chahiye"}, 400)
            res = start_job(goal, steps, parallel)
            return self._json(res, 200 if res.get("ok") else 409)
        if u.path == "/api/stop":
            return self._json(stop_job())
        return self._json({"ok": False, "error": "not found"}, 404)


def serve(host=HOST, port=PORT):
    livelog.init_seq()
    httpd = ThreadingHTTPServer((host, port), Handler)
    livelog.log_line(f"BugStrike dashboard up: http://{host}:{port}")
    print(f"BugStrike dashboard: http://{host}:{port}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    serve()
