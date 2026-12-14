"""Desktop par pare Huzaifa ke apne tools BugStrike registry mein.

Sirf wohi tools jo authorized testing mein kaam ke hain aur saaf taur par
usi ke apne hain: FlareTracer (origin), BACScan (access control).
Baaki desktop folders (phishing, keylogger, exploit packs waghera) jaan
boojh kar NAHI joray: woh BugStrike ke authorized scope model se bahir hain.
Ye tools sirf registry mein nazar aate hain; chalte scope confirm ke baad
hi hain, generic runner se.
"""
from pathlib import Path

import config as _cfg
DESKTOP = _cfg.USER_HOME / "Desktop"

CUSTOM_TOOLS = [
    ("flaretracer", "custom", "osint", "manual", "",
     "Huzaifa ka FlareTracer: Cloudflare origin IP discovery (passive-first)"),
    ("bacscan", "custom", "web", "manual", "",
     "Huzaifa ka BACScan: Broken Access Control scanner (BOLA/IDOR + BFLA)"),
]

_PATHS = {
    "flaretracer": DESKTOP / "FlareTracer" / "flaretracer.py",
    "bacscan": DESKTOP / "BACScan",
}


def custom_path(name):
    p = _PATHS.get(name)
    return str(p) if p and p.exists() else None


def register(registry_module):
    """Registry dict mein custom tools add karo (agar folder mojood ho)."""
    added = []
    for name, binary, cat, method, pkg, desc in CUSTOM_TOOLS:
        if name in registry_module.REGISTRY:
            continue
        if not custom_path(name):
            continue
        registry_module.REGISTRY[name] = {
            "name": name, "binary": binary, "category": cat,
            "install_method": method, "install_package": pkg, "desc": desc,
            "custom_path": custom_path(name),
        }
        added.append(name)
    return added
