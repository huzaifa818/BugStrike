"""BugStrike self-update: sync latest main, never lose local work.

Git clone: fetch, stash local changes (incl. untracked), backup branch for
diverged commits, reset --hard origin/main. Plain copy: download main
archive, back up differing files, overwrite. Reports version before/after.
"""
import io
import shutil
import subprocess
import time
import urllib.request
import zipfile
from pathlib import Path

REPO = "https://github.com/huzaifa818/BugStrike"
ARCHIVE = REPO + "/archive/refs/heads/main.zip"
BASE = Path(__file__).resolve().parent


def _run(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=180)


def _version(base):
    try:
        for line in (Path(base) / "version.py").read_text().splitlines():
            if "VERSION" in line and "=" in line:
                return line.split("=", 1)[1].strip().strip('"\'')
    except Exception:
        pass
    return "unknown"


def update(base=None, out=print):
    base = Path(base or BASE)
    before = _version(base)
    out(f"BugStrike {before} -> updating from {REPO} (main branch)")
    if (base / ".git").exists():
        r = _run(["git", "remote", "get-url", "origin"], base)
        if "huzaifa818/BugStrike" not in r.stdout:
            out(f"Update ruk gaya: origin remote BugStrike ka nahi ({r.stdout.strip()})")
            return 1
        if _run(["git", "fetch", "origin", "main"], base).returncode:
            out("Update ruk gaya: git fetch fail, kuch change nahi hua.")
            return 1
        dirty = _run(["git", "status", "--porcelain"], base).stdout.strip()
        if dirty:
            stamp = time.strftime("%Y%m%d-%H%M%S")
            r = _run(["git", "stash", "push", "-u", "-m", f"bugstrike-update-{stamp}"], base)
            if r.returncode:
                out("Update ruk gaya: local changes stash nahi hue, kuch change nahi hua.")
                return 1
            out(f"Local changes stash ho gaye (bugstrike-update-{stamp}); wapas: git stash pop")
        ahead = _run(["git", "rev-list", "--count", "origin/main..HEAD"], base).stdout.strip()
        if ahead.isdigit() and int(ahead):
            branch = "bugstrike-backup-" + time.strftime("%Y%m%d-%H%M%S")
            _run(["git", "branch", branch], base)
            out(f"Local commits backup branch par hain: {branch}")
        if _run(["git", "reset", "--hard", "origin/main"], base).returncode:
            out("Update fail: reset nahi hua.")
            return 1
        commit = _run(["git", "rev-parse", "--short", "HEAD"], base).stdout.strip()
        out(f"Update ho gaya: {before} -> {_version(base)} (commit {commit})")
        return 0
    # plain copy / ZIP install
    try:
        data = urllib.request.urlopen(ARCHIVE, timeout=60).read()
        zf = zipfile.ZipFile(io.BytesIO(data))
    except Exception as e:
        out(f"Update ruk gaya: archive download fail ({e}), kuch change nahi hua.")
        return 1
    backup = base / (".bugstrike-backup-" + time.strftime("%Y%m%d-%H%M%S"))
    changed = 0
    for name in zf.namelist():
        rel = name.split("/", 1)[1] if "/" in name else ""
        if not rel or name.endswith("/"):
            continue
        target = base / rel
        new = zf.read(name)
        if target.exists() and target.read_bytes() != new:
            (backup / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(target, backup / rel)
            changed += 1
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(new)
    out(f"Update ho gaya: {before} -> {_version(base)}")
    if changed:
        out(f"Badli hui purani files backup mein hain: {backup}")
    return 0
