"""BugStrike service control: up / down / status.

    bugstrike up          OmniRoute (agar band ho) + dashboard start,
                          browser URL print, terminal live log tail
    bugstrike down        dashboard + agent jobs band (OmniRoute chalta rahe)
    bugstrike down --all  OmniRoute bhi band
    bugstrike status      sab ki halat

PID files logs/*.pid, logs logs/*.log. Health check ke baghair "up"
nahi kehte: dashboard /api/health aur OmniRoute /models dono check hote hain.
"""
import json
import os
import signal
import subprocess
import sys
import time
import socket
import urllib.request
from urllib.parse import urlparse
from pathlib import Path

import config
import livelog

DASH_PID = config.LOG_DIR / "dashboard.pid"
DASH_LOG = config.LOG_DIR / "dashboard.log"
OMNI_PID = config.LOG_DIR / "omniroute.pid"
OMNI_LOG = config.LOG_DIR / "omniroute.log"
PORT = int(os.getenv("BUGSTRIKE_PORT", "8765"))
OMNI_PORT = urlparse(config.OMNIROUTER_BASE_URL).port or 20128
OMNI_LOCAL = urlparse(config.OMNIROUTER_BASE_URL).hostname in ("localhost","127.0.0.1","::1")
URL = f"http://127.0.0.1:{PORT}"


def _pid(path):
    try:
        return int(Path(path).read_text().strip())
    except Exception:
        return None


def _alive(pid):
    if not pid:
        return False
    try:
        # Zombie mar chuka hai, sirf parent ne reap nahi kiya.
        stat = Path(f"/proc/{pid}/stat").read_text()
        if stat.rsplit(")", 1)[-1].split()[0] == "Z":
            return False
    except OSError:
        pass
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        # Process hai, bas doosre user (root) ka hai: dead nahi hai.
        return True
    except OSError:
        return False


def _dashboard_pids():
    """Dashboard (web.py) processes kisi bhi owner ke, /proc se.

    PID file gum/stale ho sakti hai (masalan pehle down ne file delete kar
    di lekin root process zinda reh gaya). Sirf PID file par bharosa karne
    se `sudo bugstrike down` root dashboard ko kabhi kill hi nahi karta tha,
    is liye OmniRoute ki tarah asal process scan karo.
    """
    target = str(config.BASE_DIR / "web.py")
    pids = []
    for proc in Path("/proc").glob("[0-9]*"):
        pid = int(proc.name)
        if pid == os.getpid():
            continue
        try:
            args = [a for a in proc.joinpath("cmdline").read_bytes()
                    .decode(errors="ignore").split("\0") if a]
        except OSError:
            continue
        if target in args:
            pids.append(pid)
            continue
        # Relative `python web.py` launch: cwd project dir ho to wahi hai.
        if args and Path(args[-1]).name == "web.py":
            try:
                if os.readlink(proc / "cwd") == str(config.BASE_DIR):
                    pids.append(pid)
            except OSError:
                pass
    return sorted(pids)


def _http_ok(url, timeout=3, headers=None):
    try:
        req = urllib.request.Request(url, headers=headers or {})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status == 200, r.read().decode(errors="ignore")
    except Exception:
        return False, ""



def _port_open(port, host="127.0.0.1"):
    try:
        with socket.create_connection((host, port), timeout=1):
            return True
    except OSError:
        return False

def _omni_pids():
    """OmniRoute processes kisi bhi owner ke (root/user), /proc se."""
    pids=[]
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            cmd=(proc/"cmdline").read_bytes().replace(b"\0",b" ").decode(errors="ignore")
        except OSError:
            continue
        if ("/omniroute" in cmd or cmd.strip().startswith("omniroute")) and "service.py" not in cmd and "python3 -c" not in cmd:
            pids.append(int(proc.name))
    return sorted(pids)

def _kill_tree(pid):
    try:
        os.killpg(os.getpgid(pid), signal.SIGTERM)
    except OSError:
        _kill(pid)

def dashboard_up():
    ok, _ = _http_ok(f"{URL}/api/health", timeout=2)
    return ok


def omniroute_up():
    ok, body = _http_ok(config.OMNIROUTER_BASE_URL.rstrip("/") + "/models",
                        timeout=3,
                        headers={"Authorization": f"Bearer {config.OMNIROUTER_API_KEY}"})
    count = 0
    if ok:
        try:
            count = len(json.loads(body).get("data", []))
        except Exception:
            pass
    if not ok and OMNI_LOCAL and _port_open(OMNI_PORT):
        return True, count
    return ok, count


def _spawn(cmd, log_path, pid_path, cwd=None):
    log = open(log_path, "ab")
    proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL, cwd=cwd or config.BASE_DIR,
                            start_new_session=True,
                            env={**os.environ,
                                 "HOME": str(config.USER_HOME),
                                 "BUGSTRIKE_USER_HOME": str(config.USER_HOME),
                                 "BUGSTRIKE_PRIVILEGED": "1" if config.IS_ROOT else os.environ.get("BUGSTRIKE_PRIVILEGED", ""),
                                 "PATH": os.pathsep.join(config.EXTRA_PATHS) +
                                 os.pathsep + os.environ.get("PATH", "")})
    Path(pid_path).write_text(str(proc.pid))
    config.fix_ownership(log_path, pid_path, config.LOG_DIR)
    return proc.pid


def start_omniroute(out=print):
    ok, count = omniroute_up()
    if ok:
        out(f"OmniRoute pehle se chal raha hai ({count} models).")
        return True
    import shutil
    exe = shutil.which("omniroute") or str(config.USER_HOME / ".npm-global/bin/omniroute")
    if not Path(exe).exists():
        out("OmniRoute nahi mila. Install: npm install -g --prefix ~/.npm-global omniroute")
        return False
    out("OmniRoute start kar rahi hoon...")
    _spawn([exe], OMNI_LOG, OMNI_PID)
    for _ in range(30):
        time.sleep(1)
        ok, count = omniroute_up()
        if ok:
            out(f"OmniRoute up hai ({count} models): {config.OMNIROUTER_BASE_URL}")
            return True
    out(f"OmniRoute abi up nahi hua, log dekho: {OMNI_LOG}")
    return False


def start_dashboard(out=print):
    if dashboard_up():
        out(f"Dashboard pehle se chal raha hai: {URL}")
        return True
    pid = _pid(DASH_PID)
    if _alive(pid):
        out("Dashboard process hai lekin jawab nahi de raha, restart kar rahi hoon...")
        _kill(pid)
    out("BugStrike dashboard start kar rahi hoon...")
    _spawn([sys.executable, str(config.BASE_DIR / "web.py")], DASH_LOG, DASH_PID)
    for _ in range(20):
        time.sleep(0.5)
        if dashboard_up():
            out(f"Dashboard up hai: {URL}")
            return True
    out(f"Dashboard up nahi hua, log dekho: {DASH_LOG}")
    return False


def _kill(pid, timeout=8):
    if not _alive(pid):
        return True
    try:
        os.killpg(os.getpgid(pid), signal.SIGTERM)
    except PermissionError:
        return False  # root process hai, sudo chahiye; dead mat samjho
    except OSError:
        try:
            os.kill(pid, signal.SIGTERM)
        except PermissionError:
            return False
        except OSError:
            return not _alive(pid)
    for _ in range(timeout * 2):
        if not _alive(pid):
            return True
        time.sleep(0.5)
    try:
        os.killpg(os.getpgid(pid), signal.SIGKILL)
    except OSError:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    for _ in range(10):
        if not _alive(pid):
            return True
        time.sleep(0.5)
    return not _alive(pid)


def _proc_uid(pid):
    try:
        return Path(f"/proc/{pid}/status").read_text().split("Uid:")[1].split()[0]
    except Exception:
        return None

def up(open_browser=True, tail=True, out=print):
    out("BugStrike up kar rahi hoon..." + (" (PRIVILEGED / sudo mode, full permission)" if config.IS_ROOT else ""))
    omni = start_omniroute(out=out)
    dash = start_dashboard(out=out)
    if not dash:
        return 1
    livelog.log_line("BugStrike up hai. Browser ya terminal, dono se goal do.")
    out("")
    out(f"  Browser mein kholo : {URL}")
    out(f"  OmniRoute          : {'up' if omni else 'DOWN (dashboard chalega, model nahi)'}")
    out("  Band karna ho to doosre terminal mein: bugstrike down")
    if open_browser:
        try:
            cmd = ["xdg-open", URL]
            sudo_user = os.getenv("SUDO_USER")
            if config.IS_ROOT and sudo_user and sudo_user != "root":
                # Browser asal user ke session mein kholo, root ke nahi
                cmd = ["sudo", "-u", sudo_user, "xdg-open", URL]
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL,
                             env={**os.environ, "HOME": str(config.USER_HOME)})
        except Exception:
            pass
    if tail:
        out("\nLive log (Ctrl+C se sirf tail band hoga, service chalti rahegi):\n")
        tail_live(out=out)
    return 0


def tail_live(out=print):
    since = livelog.last_seq()
    try:
        while True:
            for row in livelog.read_since(since):
                since = row["seq"]
                out(f"[{row['time']}] {row['text']}")
            time.sleep(1)
    except KeyboardInterrupt:
        out("\nTail band. Service abi bhi up hai: " + URL)
        out("Poora band karna ho to: bugstrike down")


def down(all_services=False, out=print):
    pid = _pid(DASH_PID)
    if _alive(pid) or dashboard_up():
        out("Dashboard + agent jobs band kar rahi hoon...")
        # PID file ke saath /proc scan bhi: file gum ho to bhi root
        # dashboard process mil jaye aur sudo down usay kill kar sake.
        pids = set(_dashboard_pids())
        if _alive(pid):
            pids.add(pid)
        for p in sorted(pids):
            _kill(p)
        for _ in range(10):
            if not dashboard_up():
                break
            time.sleep(0.5)
        if dashboard_up():
            # Jo bhi bacha hai us par SIGKILL ki aakhri koshish.
            for p in _dashboard_pids():
                try:
                    os.kill(p, signal.SIGKILL)
                except OSError:
                    pass
            for _ in range(10):
                if not dashboard_up():
                    break
                time.sleep(0.5)
        out("Dashboard band ho gaya." if not dashboard_up()
            else "Dashboard abi bhi jawab de raha hai, PID check karo.")
    else:
        out("Dashboard pehle se band hai.")
    if dashboard_up():
        # Band nahi hua to PID file delete mat karo; asal PID likh do
        # taake agli (sudo) down ko process mil jaye.
        remaining = _dashboard_pids()
        if remaining:
            try:
                DASH_PID.write_text(str(remaining[0]))
            except OSError:
                pass
    else:
        try:
            DASH_PID.unlink()
        except OSError:
            pass
    if all_services:
        pids = set(_omni_pids())
        pid = _pid(OMNI_PID)
        if _alive(pid):
            pids.add(pid)
        if pids or _port_open(OMNI_PORT):
            out("OmniRoute bhi band kar rahi hoon...")
            for p in sorted(pids):
                _kill_tree(p)
            for _ in range(10):
                if not _port_open(OMNI_PORT):
                    break
                time.sleep(0.5)
            if _port_open(OMNI_PORT):
                for p in _omni_pids():
                    try: os.kill(p, signal.SIGKILL)
                    except OSError: pass
                time.sleep(1)
            out("OmniRoute band ho gaya." if not _port_open(OMNI_PORT)
                else "OmniRoute abi bhi port par hai, process check karo.")
        else:
            out("OmniRoute pehle se band hai.")
        try:
            OMNI_PID.unlink()
        except OSError:
            pass
    else:
        out("OmniRoute chalta rahega (band karna ho to: bugstrike down --all)")
    if dashboard_up() and not config.IS_ROOT:
        out("Note: dashboard privileged (root) mode mein chal raha hai, band karne ke liye: sudo bugstrike down")
    config.fix_ownership(config.LOG_DIR, config.REPORT_DIR)
    return 0


def status(out=print):
    dash = dashboard_up()
    omni, count = omniroute_up()
    dash_pid = _pid(DASH_PID)
    if not _alive(dash_pid):
        scanned = _dashboard_pids()
        dash_pid = scanned[0] if scanned else dash_pid
    dash_priv = dash and _proc_uid(dash_pid) == "0"
    out(f"Dashboard : {'UP  ' + URL + (' (PRIVILEGED/root)' if dash_priv else '') if dash else 'DOWN'}")
    out(f"Mode      : {'PRIVILEGED (sudo, full permission)' if config.IS_ROOT else 'normal user (full permission ke liye: sudo bugstrike up)'}")
    out(f"OmniRoute : {'UP  ' + config.OMNIROUTER_BASE_URL + f' ({count} models)' if omni else 'DOWN'}")
    scope = config.load_scope()
    out(f"Scope     : {', '.join(scope) if scope else 'abi confirm nahi'}")
    try:
        import registry
        out(f"Tools     : {registry.installed_count()}/{len(registry.REGISTRY)} installed")
    except Exception:
        pass
    try:
        import privileges
        d = privileges.doctor()
        out(f"Root/sudo : root={'haan' if d['is_root'] else 'nahi'}, "
            f"sudo passwordless={'haan' if d['sudo_passwordless'] else 'nahi (privileged tools fallback mode mein)'}")
        out("Detail    : bugstrike doctor")
    except Exception:
        pass
    if dash:
        ok, body = _http_ok(f"{URL}/api/status", timeout=3)
        if ok:
            try:
                job = json.loads(body).get("job", {})
                out(f"Job       : {'chal raha hai: ' + job.get('goal','') if job.get('running') else 'koi nahi'}")
            except Exception:
                pass
    return 0
