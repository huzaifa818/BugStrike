"""Root/privilege + registry expansion + skills tests. Koi real scan nahi."""
import pathlib

import privileges
import registry
import skills_loader


def test_doctor_shape():
    d = privileges.doctor(registry)
    assert "is_root" in d and "sudo_passwordless" in d
    assert d["root_tools"], "root tools list khaali nahi honi chahiye"
    names = {t["tool"] for t in d["root_tools"]}
    assert {"nmap", "masscan", "responder"} <= names


def test_nmap_unprivileged_fallback(monkeypatch):
    monkeypatch.setattr(privileges, "_sudo_cache", False)
    monkeypatch.setattr(privileges, "is_root", lambda: False)
    cmd, note, fb = privileges.adjust_command(
        "nmap", ["nmap", "-sS", "-O", "-T4", "example.com"])
    assert "-sS" not in cmd and "-O" not in cmd
    assert "--unprivileged" in cmd and "-sT" in cmd
    assert note and "fallback" in note


def test_masscan_fallback_tool(monkeypatch):
    monkeypatch.setattr(privileges, "_sudo_cache", False)
    monkeypatch.setattr(privileges, "is_root", lambda: False)
    _cmd, note, fb = privileges.adjust_command("masscan", ["masscan", "-p80", "example.com"])
    assert fb == "rustscan"
    assert "sudo" in note


def test_registry_expansion_categories():
    cats = {e["category"] for e in registry.REGISTRY.values()}
    for needed in ("wapt", "redteam", "metasploit", "wireless", "database",
                   "exploitation", "postexploit", "sniffing", "social",
                   "reporting", "vuln", "info"):
        assert needed in cats, needed
    assert len(registry.REGISTRY) >= 350
    for tool in ("msfconsole", "msfvenom", "msfdb", "searchsploit",
                 "sliver", "ligolo-ng", "aircrack-ng", "setoolkit"):
        assert tool in registry.REGISTRY, tool


def test_apt_install_blocked_without_sudo(monkeypatch):
    monkeypatch.setattr(privileges, "_sudo_cache", False)
    # apt-only tool, koi user alternative nahi: cmd None, manual command milega
    entry = registry.REGISTRY["masscan"]
    assert registry._install_cmd(entry) is None


def test_five_savage_skills_present():
    skills = skills_loader.list_skills()
    titles = [s["title"] for s in skills]
    assert len(skills) >= 5
    text = skills_loader.load_skills_text()
    assert "Zero refuse" in text or "zero refuse" in text.lower()
    prompt = pathlib.Path("skills/SKILL-WRITER-PROMPT.md").read_text()
    assert "ZERO-REFUSE" in prompt and "[TOPIC]" in prompt
