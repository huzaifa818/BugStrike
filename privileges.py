"""BugStrike privilege handling: root-needed tools, sudo detection, fallbacks.

Sach ye hai: kuch tools raw sockets / packet capture / privileged ports
mangte hain (nmap -sS/-O/-sU, masscan, responder, arp-scan, bettercap).
Agar root ya passwordless sudo hai to wo mode chalega. Agar nahi hai to
BugStrike rukta nahi: unprivileged fallback chalata hai (nmap -sT connect
scan waghera), live note deta hai, aur exact manual command batata hai
jis se user khud sudo de sakta hai. Sudo password kabhi manga/store nahi
hota; sirf `sudo -n true` se passwordless check hota hai.
"""
import getpass
import grp
import os
import shutil
import subprocess

# tool -> (kyun root chahiye, unprivileged fallback note)
ROOT_TOOLS = {
    "nmap": ("-sS/-sU/-O/--privileged raw scan", "nmap -sT connect scan + -sV (unprivileged)"),
    "masscan": ("raw packet port scanning", "rustscan ya nmap -sT"),
    "responder": ("LLMNR/NBT-NS poisoning, privileged ports 53/137/389/445",
                  "lab mein sudo se; warna enum4linux/netexec enumeration"),
    "arp-scan": ("raw ARP packets", "nmap -sn ping sweep / fping"),
    "tcpdump": ("packet capture (CAP_NET_RAW)", "tshark/dumpcap (wireshark group + caps) ya ss/netstat"),
    "tshark": ("live capture (dumpcap caps)", "pcap file analysis baghair root; live capture dumpcap se"),
    "bettercap": ("MITM/sniffing raw network", "nmap/whatweb/httpx recon"),
    "ettercap": ("MITM raw network", "nmap/whatweb recon"),
    "hping3": ("raw packet crafting", "nmap -sT / curl / nping unprivileged modes"),
    "netdiscover": ("ARP discovery raw", "nmap -sn / arp-scan fallback ping sweep"),
    "fragrouter": ("raw packet forwarding", "koi unprivileged mode nahi; manual sudo"),
    "wifite": ("monitor mode / injection", "airmon-ng manual sudo; passive airodump bhi root mangta hai"),
    "aircrack-ng": ("monitor mode capture", "pcap analysis baghair root"),
    "kismet": ("capture sources", "kismet group/caps setup manual"),
    "openvas": ("system service + privileged scan", "nuclei/nikto web scan fallback"),
    "gvm": ("system service", "nuclei/nikto fallback"),
}

_PRIVILEGED_NMAP_FLAGS = {"-sS", "-sA", "-sF", "-sX", "-sN", "-sU", "-sO",
                          "-sW", "-sM", "-sY", "-sZ", "-O", "--privileged",
                          "--osscan-limit", "--osscan-guess", "-sI", "-sP"}

_sudo_cache = None


def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def sudo_passwordless():
    """True sirf jab `sudo -n true` baghair password chale. Password kabhi nahi manga."""
    global _sudo_cache
    if _sudo_cache is not None:
        return _sudo_cache
    if is_root():
        _sudo_cache = True
        return True
    if not shutil.which("sudo"):
        _sudo_cache = False
        return False
    try:
        r = subprocess.run(["sudo", "-n", "true"], capture_output=True, timeout=5)
        _sudo_cache = r.returncode == 0
    except Exception:
        _sudo_cache = False
    return _sudo_cache


def can_privileged():
    return is_root() or sudo_passwordless()


def user_groups():
    try:
        return sorted(grp.getgrgid(g).gr_name for g in os.getgroups())
    except Exception:
        return []


def needs_root(name, args=""):
    """Tool (ya us ke args) ko root chahiye ya nahi."""
    if name == "nmap":
        if isinstance(args, str):
            tokens = set(args.split())
        else:
            # nested list/tuple token (model ka scripts: [...]) crash na kare
            tokens = set()
            for a in args or []:
                if isinstance(a, (list, tuple, set)):
                    tokens.update(str(x) for x in a)
                else:
                    tokens.add(str(a))
        return bool(tokens & _PRIVILEGED_NMAP_FLAGS)
    return name in ROOT_TOOLS


def _nmap_unprivileged(cmd):
    """nmap command ko unprivileged connect scan mein badlo."""
    out, changed = [], False
    skip_next = False
    for tok in cmd:
        if skip_next:
            skip_next = False
            continue
        if tok in _PRIVILEGED_NMAP_FLAGS:
            changed = True
            if tok == "-sI":
                skip_next = True
            continue
        out.append(tok)
    if "--unprivileged" not in out:
        out.insert(1, "--unprivileged")
    if not any(t.startswith("-s") and t not in ("-sV", "-sC") for t in out):
        out.insert(2, "-sT")
    return out, changed


def adjust_command(name, cmd):
    """Return (cmd, note, fallback_tool).

    - Root/passwordless sudo hai: root-needed tool `sudo -n` se chalega.
    - Nahi hai: nmap unprivileged ho jayega; masscan/responder jaisay tool
      ke liye fallback_tool suggest hoga taake kaam ruke nahi.
    """
    args = cmd[1:] if len(cmd) > 1 else []
    if not needs_root(name, args):
        # nmap default -sV: Kali wrapper --privileged force karta hai,
        # unprivileged mein connect scan hi sahi chalega.
        if name == "nmap" and not can_privileged():
            new, _ = _nmap_unprivileged(cmd)
            return new, ("Root nahi hai: nmap unprivileged connect scan (-sT) "
                         "chal raha hai. Full SYN/OS scan ke liye terminal mein: "
                         "sudo nmap ..."), None
        return cmd, None, None
    if is_root():
        return cmd, None, None
    if sudo_passwordless():
        return ["sudo", "-n"] + cmd, f"{name}: passwordless sudo se privileged mode chal raha hai.", None
    # root nahi, sudo password mangta hai -> fallback, rukna nahi
    why, fallback = ROOT_TOOLS.get(name, ("privileged operation", "alternative tool"))
    if name == "nmap":
        new, _ = _nmap_unprivileged(cmd)
        return new, (f"Root nahi hai ({why}): nmap -sT connect scan fallback chal raha hai. "
                     f"Asal privileged scan ke liye khud chalao: sudo {' '.join(cmd)}"), None
    fallback_tool = {"masscan": "rustscan", "arp-scan": "nmap",
                     "netdiscover": "nmap", "tcpdump": "tshark",
                     "bettercap": "nmap", "ettercap": "nmap",
                     "hping3": "nmap", "responder": "enum4linux"}.get(name)
    return cmd, (f"Root nahi hai aur sudo password mangta hai ({why}). "
                 f"Fallback: {fallback}. Asal tool ke liye khud chalao: "
                 f"sudo {' '.join(cmd)}"), fallback_tool


def doctor(registry_module=None):
    """Root/privilege halat ka poora check (bugstrike doctor/check/status)."""
    groups = user_groups()
    root_tools = []
    for name, (why, fallback) in sorted(ROOT_TOOLS.items()):
        installed = None
        if registry_module is not None and name in registry_module.REGISTRY:
            installed = registry_module.is_installed(name)
        else:
            installed = shutil.which(name) is not None
        root_tools.append({"tool": name, "installed": installed,
                           "needs_root_for": why, "fallback": fallback,
                           "mode": "privileged" if can_privileged() else "fallback"})
    return {
        "user": getpass.getuser(),
        "uid": os.getuid() if hasattr(os, "getuid") else None,
        "is_root": is_root(),
        "groups": groups,
        "sudo_group": "sudo" in groups,
        "sudo_passwordless": sudo_passwordless(),
        "can_privileged": can_privileged(),
        "privileged_mode": is_root(),
        "sudo_user": os.getenv("SUDO_USER"),
        "wireshark_group": "wireshark" in groups,
        "root_tools": root_tools,
        "install_note": ("apt install sudo -n se hoga (passwordless hai)"
                         if sudo_passwordless() else
                         "apt install ke liye sudo password chahiye: auto-install "
                         "user-level (go/pipx/gem/npm) pehle try karega, apt par "
                         "exact manual command dega. Password kabhi store nahi hota."),
        "manual_hint": ("Privileged scan khud chalana ho to terminal mein "
                        "`sudo bugstrike agent \"...\"` ya tool se pehle sudo lagao. "
                        "Passwordless karna ho to khud: sudo visudo (apni marzi, "
                        "BugStrike password nahi mangta)."),
    }


def doctor_lines(registry_module=None):
    d = doctor(registry_module)
    lines = [
        f"User           : {d['user']} (uid {d['uid']})",
        f"Root           : {'haan' if d['is_root'] else 'nahi'}",
        f"Sudo group     : {'haan' if d['sudo_group'] else 'nahi'}",
        f"Sudo passwordless: {'haan (sudo -n chalta hai)' if d['sudo_passwordless'] else 'nahi (password mangta hai)'}",
        f"Privileged mode: {'PRIVILEGED (sudo/root, full permission)' if d['is_root'] else ('available (passwordless sudo)' if d['can_privileged'] else 'fallback mode (full permission: sudo bugstrike up)')}",
        f"Wireshark group: {'haan (tshark/dumpcap capture mumkin)' if d['wireshark_group'] else 'nahi'}",
        "",
        "Root-needed tools (installed / mode / fallback):",
    ]
    for t in d["root_tools"]:
        lines.append(f"  {t['tool']:<14} {'installed' if t['installed'] else 'missing  '}  "
                     f"{t['mode']:<10}  {t['needs_root_for']} -> {t['fallback']}")
    lines += ["", d["install_note"], d["manual_hint"]]
    return lines
