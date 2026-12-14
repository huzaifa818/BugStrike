"""BugStrike config. Overrides via .env file or environment variables."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).parent

def _user_home():
    """Asal user ka home, sudo mein bhi (HOME=/root ho jata hai).
    BUGSTRIKE_USER_HOME > SUDO_USER ka home > Path.home()."""
    import pwd
    explicit = os.getenv("BUGSTRIKE_USER_HOME")
    if explicit:
        return Path(explicit)
    sudo_user = os.getenv("SUDO_USER")
    if sudo_user and sudo_user != "root":
        try:
            return Path(pwd.getpwnam(sudo_user).pw_dir)
        except Exception:
            return Path("/home") / sudo_user
    return Path.home()

USER_HOME = _user_home()
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
# sudo mein HOME asal user ka rakho taake tools/config user ke hi milein
if IS_ROOT and os.getenv("SUDO_USER") and os.getenv("SUDO_USER") != "root":
    os.environ["HOME"] = str(USER_HOME)
    os.environ.setdefault("BUGSTRIKE_USER_HOME", str(USER_HOME))
    os.environ["BUGSTRIKE_PRIVILEGED"] = "1"

def fix_ownership(*paths):
    """Root se bani files asal user ko wapas do (ownership na toote)."""
    if not IS_ROOT:
        return
    import pwd
    sudo_user = os.getenv("SUDO_USER")
    if not sudo_user or sudo_user == "root":
        return
    try:
        pw = pwd.getpwnam(sudo_user)
    except Exception:
        return
    for base in paths:
        base = Path(base)
        targets = [base] + (list(base.rglob("*")) if base.is_dir() else [])
        for t in targets:
            try:
                if t.stat().st_uid == 0:
                    os.chown(t, pw.pw_uid, pw.pw_gid)
            except OSError:
                pass

LOG_DIR = BASE_DIR / "logs"
REPORT_DIR = BASE_DIR / "reports"
LOG_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)


def _load_dotenv():
    env_file = BASE_DIR / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


_load_dotenv()

# --- OmniRoute (local gateway in Kali) ---
OMNIROUTER_BASE_URL = os.getenv("OMNIROUTER_BASE_URL", "http://localhost:20128/v1")
OMNIROUTER_API_KEY = os.getenv("OMNIROUTER_API_KEY", "")
OMNIROUTER_DEFAULT_MODEL = os.getenv("OMNIROUTER_DEFAULT_MODEL", "auto/best-free")

# --- Safety / behaviour ---
DEFAULT_TIMEOUT = int(os.getenv("TOOL_TIMEOUT", "300"))
MAX_OUTPUT_BYTES = int(os.getenv("MAX_OUTPUT_BYTES", str(1024 * 1024)))
RATE_LIMIT_RPS = float(os.getenv("RATE_LIMIT_RPS", "10"))
AUTO_INSTALL = os.getenv("AUTO_INSTALL", "1").lower() not in ("0", "false", "no")
INSTALL_TIMEOUT = int(os.getenv("INSTALL_TIMEOUT", "900"))

# --- Scope: confirm once, then work automatically inside it (subdomains included) ---
SCOPE_FILE = Path(os.getenv("SCOPE_FILE", str(BASE_DIR / "scope.txt")))


def load_scope():
    scope = [s.strip().lower() for s in os.getenv("ALLOWED_SCOPE", "").split(",") if s.strip()]
    if SCOPE_FILE.exists():
        for line in SCOPE_FILE.read_text(errors="ignore").splitlines():
            line = line.strip().lower()
            if line and not line.startswith("#") and line not in scope:
                scope.append(line)
    return scope


ALLOWED_SCOPE = load_scope()

# Extra PATH locations for user-level installs
EXTRA_PATHS = [str(USER_HOME / "go" / "bin"), str(USER_HOME / ".local" / "bin"),
               str(USER_HOME / ".npm-global" / "bin"),
               "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"]
_old_path = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p]
os.environ["PATH"] = os.pathsep.join(
    EXTRA_PATHS + [p for p in _old_path if p not in EXTRA_PATHS])
