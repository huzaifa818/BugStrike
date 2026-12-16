"""Regression: nmap list scripts crash, failed-tool dedup retry,
coordinator ports reassignment, report FAIL visibility."""
import asyncio
import io

import agent
import kali_tools
import orchestrator as orch
import privileges
import reports


def test_csv_arg_and_privileges_nested_list():
    assert kali_tools._csv_arg(["banner", "vuln"]) == "banner,vuln"
    assert kali_tools._csv_arg("80,443") == "80,443"
    assert kali_tools._csv_arg([]) is None
    # pehle: cannot use 'list' as a set element
    assert privileges.needs_root("nmap", ["-sV", "--script", ["banner", "vuln"]]) is False
    assert privileges.needs_root("nmap", [["-sS"]]) is True


def test_nmap_scan_list_scripts_builds_string_command(monkeypatch):
    captured = {}

    async def fake_ensure(name):
        return None

    async def fake_run(cmd, timeout=300):
        captured["cmd"] = cmd
        return {"ok": True, "stdout": "open"}

    monkeypatch.setattr(kali_tools, "ensure_tool", fake_ensure)
    monkeypatch.setattr(kali_tools, "run_command", fake_run)
    monkeypatch.setattr(kali_tools, "check_scope", lambda t: None)
    result = asyncio.run(kali_tools.nmap_scan(
        "203.0.113.10", ports=[80, 443], scripts=["banner", "vuln"]))
    assert result["ok"]
    assert all(isinstance(tok, str) for tok in captured["cmd"])
    assert "banner,vuln" in captured["cmd"]
    assert "80,443" in captured["cmd"]


class RetryDecider:
    """Pehle nmap fail, phir wahi nmap retry, phir finish."""

    def __init__(self):
        self.rounds = [
            [{"thought": "ports", "action": "nmap", "target": "203.0.113.10",
              "args": {"scripts": ["banner", "vuln"]}}],
            [{"thought": "retry ports", "action": "nmap", "target": "203.0.113.10",
              "args": {"scripts": ["banner", "vuln"]}}],
            [{"thought": "done", "action": "finish", "target": "", "args": {},
              "summary": "retry ho gaya"}],
        ]

    async def decide_batch(self, goal, history):
        return self.rounds.pop(0)

    async def close(self):
        pass


def test_failed_nmap_is_retried_not_dedup_blocked(tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "REPORT_DIR", tmp_path)
    calls = []

    async def fake_execute(decision, host):
        calls.append(decision["action"])
        if len(calls) == 1:
            return {"ok": False, "error": "boom"}
        return {"ok": True, "stdout": "80/tcp open http"}

    result = asyncio.run(agent.run_agent(
        "203.0.113.10 RCE check karo", "203.0.113.10", max_steps=4,
        live=agent.Live(out=io.StringIO()), decider=RetryDecider(),
        tech_first=False, execute_fn=fake_execute,
        ensure_scope_fn=lambda h: h))
    assert calls == ["nmap", "nmap"]  # fail ke baad retry chala
    md = open(result["report"]["markdown"]).read()
    assert "[FAIL] step 1: nmap" in md
    assert "[OK] step 2: nmap" in md


def test_coordinator_failed_ports_task_reassigned(tmp_path):
    mem = orch.DomainMemory("203.0.113.10", report_dir=tmp_path / "ip")
    coord = orch.Coordinator("203.0.113.10", goal="RCE check", memory=mem)
    coord.start()
    steps = [{"action": "nmap", "target": "203.0.113.10", "ok": False,
              "result": "error: boom"}]
    reassign = coord.check_and_reassign(steps)
    actions = [d["action"] for _t, ds in reassign for d in ds]
    assert "nmap" in actions  # ports wala kaam dobara assign hua
    coord.checkpoint(steps)
    assert ["nmap", "203.0.113.10"] not in mem.data["completed_actions"]


def test_report_md_shows_failed_steps(tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "REPORT_DIR", tmp_path)
    out = reports.save_report("agent-203.0.113.10", {
        "target": "203.0.113.10", "summary": "test",
        "steps": [{"action": "nmap", "target": "203.0.113.10", "step": 1,
                   "ok": False, "result": "error: boom"}],
        "orchestrator": {"pending_tasks": ["Server/infra: ports"]}})
    md = open(out["markdown"]).read()
    assert "[FAIL] step 1: nmap" in md
    assert "Pending tasks" in md and "Server/infra: ports" in md
