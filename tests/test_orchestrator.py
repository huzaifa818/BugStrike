"""Multi-agent orchestrator tests: coordinator, blackboard, memory/resume,
server/infra coverage, OWASP mapping, FP verification. Mock/dry only."""
import asyncio
import io
import json

import agent
import orchestrator as orch


def test_owasp_mapping():
    assert orch.owasp_map("SQL injection in id param")[0]["id"] == "A03"
    assert orch.owasp_map("IDOR bola user data")[0]["id"] == "A01"
    assert orch.owasp_map("expired cert weak TLS")[0]["id"] == "A02"
    assert orch.owasp_map("missing DMARC record")[0]["id"] == "A05"
    assert orch.owasp_map("SSRF to 169.254.169.254")[0]["id"] == "A10"
    cov = orch.owasp_coverage([], checked_areas={"A02", "A05"})
    assert len(cov) == 10
    assert [c["status"] for c in cov if c["id"] == "A02"] == ["checked"]


def test_plan_has_server_and_owasp_coverage():
    tasks = orch.plan_tasks("example.com", goal="security check karo")
    agents = {t["agent"] for t in tasks}
    assert {"recon", "server", "web"} <= agents
    actions = [d["action"] for t in tasks for d in t["decisions"]]
    assert "nmap" in actions and "dig" in actions  # ports + DNS/email
    targets = [d["target"] for t in tasks for d in t["decisions"]]
    assert "_dmarc.example.com" in targets  # DMARC
    areas = {a for t in tasks for a in t["owasp_areas"]}
    assert {"A02", "A05", "A03"} <= areas
    wp = orch.plan_tasks("example.com", tech={"technologies": ["WordPress"]})
    assert "wordpress" in {t["agent"] for t in wp}


def test_blackboard_discussion_and_fp_verification():
    board = orch.Blackboard("example.com")
    board.say("coordinator", "plan tayyar")
    f = board.add_finding("SQL injection possible", "web", evidence="sqlmap")
    assert not f["verified"] and f["owasp"][0]["id"] == "A03"
    board.add_finding("SQL injection possible", "coordinator",
                      evidence="manual curl verify",
                      independent_evidence="manual curl replay diff")
    assert f["verified"] and len(f["sources"]) == 2
    board.add_finding("Missing DMARC record", "server")
    fp = board.verify_findings()
    assert len(fp["verified"]) == 1 and len(fp["unverified"]) == 1
    assert "unverified" in fp["unverified"][0]["severity"]
    assert board.messages  # discussion recorded


def test_domain_memory_resume(tmp_path):
    mem = orch.DomainMemory("example.com", report_dir=tmp_path / "example.com")
    assert not mem.unfinished
    mem.save(status="interrupted", goal="check",
             pending_tasks=[{"id": "server-1", "agent": "server",
                             "title": "TLS check", "decisions": [],
                             "owasp_areas": ["A02"]}],
             completed_actions=[["subfinder", "example.com"]])
    mem2 = orch.DomainMemory("example.com", report_dir=tmp_path / "example.com")
    assert mem2.unfinished
    assert mem2.data["pending_tasks"][0]["title"] == "TLS check"
    assert (tmp_path / "example.com" / "memory.json").exists()
    assert (tmp_path / "example.com" / "notes.md").exists()
    tasks = orch.plan_tasks("example.com", memory=mem2)
    assert tasks[0]["title"] == "TLS check"  # resume pehle


def test_server_agent_registered():
    names = [a["name"] for a in agent.list_agents()]
    assert "server" in names and "coordinator" in names
    assert agent.select_agent("server ports ssh tls check karo") == "server"


class FinishDecider:
    async def decide_batch(self, goal, history):
        return [{"thought": "ho gaya", "action": "finish", "target": "",
                 "args": {}, "summary": "mock complete"}]

    async def close(self):
        pass


def test_run_agent_orchestrator_reassigns_and_reports(tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "REPORT_DIR", tmp_path)
    ran = []

    async def fake_execute(decision, host):
        ran.append((decision["action"], decision.get("target", "")))
        out = "mock ok"
        if decision["action"] == "nuclei":
            out = "SQL injection vulnerability found in parameter id"
        if decision["action"] == "nikto":
            out = "SQL injection vulnerability found in parameter id"
        return {"ok": True, "stdout": out}

    out = io.StringIO()
    result = asyncio.run(agent.run_agent(
        "example.com ki security check karo", "example.com", max_steps=3,
        live=agent.Live(out=out), decider=FinishDecider(), tech_first=False,
        execute_fn=fake_execute, ensure_scope_fn=lambda h: h,
        orchestrator=True))
    text = out.getvalue()
    # coordinator ne adhoora kaam agents ko assign kiya (server bhi)
    assert ("nmap", "example.com") in ran
    assert any(t == "_dmarc.example.com" for _a, t in ran)
    assert "[coordinator]" in text and "[server]" in text
    orch_data = result["orchestrator"]
    assert orch_data["owasp_coverage"] and len(orch_data["owasp_coverage"]) == 10
    assert orch_data["discussion"]
    # memory file domain folder mein
    mem = json.loads((tmp_path / "example.com" / "memory.json").read_text())
    assert mem["status"] == "complete" and mem["pending_tasks"] == []
    # report markdown mein OWASP + discussion
    md = open(result["report"]["markdown"]).read()
    assert "OWASP Top 10 coverage" in md and "Agent discussion" in md
