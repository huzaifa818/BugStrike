"""Agent mode tests: mock model, koi real target scan nahi."""
import asyncio
import io
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
os.environ.setdefault("ALLOWED_SCOPE", "example.com,10.0.0.0/24")

import agent


def test_extract_target():
    assert agent.extract_target("example.com ki security check karo")[1] == "example.com"
    t, h = agent.extract_target("https://sub.example.com/login?id=1 check karo")
    assert h == "sub.example.com" and "id=1" in t
    assert agent.extract_target("koi domain nahi")[1] is None


def test_parse_decision_fenced():
    d = agent.parse_decision('```json\n{"thought":"x","action":"sqlmap","target":"https://example.com/?id=1","args":{}}\n```')
    assert d["action"] == "sqlmap"


def test_parse_decision_rejects_unknown():
    try:
        agent.parse_decision('{"action":"rm_rf"}')
        assert False
    except ValueError:
        pass


class FakeDecider:
    def __init__(self, decisions):
        self.decisions = list(decisions)

    async def decide(self, goal, history):
        return self.decisions.pop(0)

    async def close(self):
        pass


def test_agent_loop_mock_live_output():
    decisions = [
        {"thought": "pehle tech dekhoon", "action": "whatweb",
         "target": "https://example.com", "args": {}, "summary": ""},
        {"thought": "parameter mila, sqlmap chalaoon", "action": "sqlmap",
         "target": "https://example.com/?id=1", "args": {}, "summary": ""},
        {"thought": "ho gaya", "action": "finish", "target": "", "args": {},
         "summary": "Check complete, koi finding nahi."},
    ]
    ran = []

    async def fake_execute(decision, host):
        ran.append(decision["action"])
        return {"ok": True, "stdout": "mock output line"}

    out = io.StringIO()
    result = asyncio.run(agent.run_agent(
        "example.com ki security check karo", "example.com", max_steps=5,
        live=agent.Live(out=out), decider=FakeDecider(decisions), tech_first=False,
        execute_fn=fake_execute, ensure_scope_fn=lambda h: h))
    text = out.getvalue()
    assert result["ok"] and ran == ["whatweb", "sqlmap"]
    assert "Step 1/5" in text and "-> sqlmap" in text and "Agent complete" in text


def test_agent_scope_declined_runs_nothing():
    out = io.StringIO()
    result = asyncio.run(agent.run_agent(
        "example.com check karo", "example.com",
        live=agent.Live(out=out), decider=FakeDecider([]),
        ensure_scope_fn=lambda h: None))
    assert not result["ok"] and result["steps"] == []


def test_heuristic_plan_keywords():
    actions = [d["action"] for d in agent.heuristic_plan("example.com ka origin ip dhundo", "example.com")]
    assert "origin" in actions
    actions = [d["action"] for d in agent.heuristic_plan("xss check karo", "example.com")]
    assert "dalfox" in actions


# ---------- parallel batch ----------
import time


def test_parse_decisions_batch_formats():
    batch = agent.parse_decisions(
        '{"thought":"teen independent","actions":['
        '{"action":"subfinder","target":"example.com","args":{}},'
        '{"action":"amass","target":"example.com","args":{}},'
        '{"action":"gau","target":"example.com","args":{}}]}')
    assert [d["action"] for d in batch] == ["subfinder", "amass", "gau"]
    assert all(d["thought"] == "teen independent" for d in batch)
    lst = agent.parse_decisions('[{"action":"whois","target":"example.com"},'
                                '{"action":"dig","target":"example.com"}]')
    assert [d["action"] for d in lst] == ["whois", "dig"]
    single = agent.parse_decisions('{"action":"whatweb","target":"https://example.com"}')
    assert len(single) == 1 and single[0]["action"] == "whatweb"


class BatchDecider:
    """Pehle round parallel batch, doosre round dependent step."""

    def __init__(self):
        self.histories = []

    async def decide_batch(self, goal, history):
        self.histories.append(list(history))
        if len(self.histories) == 1:
            return [
                {"thought": "teen independent ek saath", "action": a,
                 "target": "example.com", "args": {}, "summary": ""}
                for a in ("subfinder", "amass", "gau")]
        if len(self.histories) == 2:
            # dependent: batch ke results history mein milne chahiyein
            joined = " ".join(history)
            assert "subfinder" in joined and "amass" in joined and "gau" in joined
            return [{"thought": "ab live hosts par nuclei", "action": "nuclei",
                     "target": "https://example.com", "args": {}, "summary": ""}]
        return [{"thought": "ho gaya", "action": "finish", "target": "",
                 "args": {}, "summary": "Parallel + dependent complete."}]

    async def close(self):
        pass


def test_parallel_batch_timing_and_live_lines():
    state = {"now": 0, "peak": 0}

    async def fake_execute(decision, host):
        state["now"] += 1
        state["peak"] = max(state["peak"], state["now"])
        await asyncio.sleep(0.3)
        state["now"] -= 1
        return {"ok": True, "stdout": f"{decision['action']} done"}

    out = io.StringIO()
    t0 = time.time()
    result = asyncio.run(agent.run_agent(
        "example.com ki security check karo", "example.com", max_steps=5,
        parallel=3, tech_first=False, live=agent.Live(out=out), decider=BatchDecider(),
        execute_fn=fake_execute, ensure_scope_fn=lambda h: h))
    elapsed = time.time() - t0
    text = out.getvalue()
    # 3 tools x 0.3s parallel + 1 dependent 0.3s ~= 0.6s, sequential hota to 1.2s
    assert elapsed < 0.95, f"parallel nahi chala: {elapsed:.2f}s"
    assert state["peak"] == 3, f"ek saath 3 nahi chale, peak={state['peak']}"
    assert result["ok"]
    assert "Parallel batch: 3 tools" in text
    for a in ("subfinder", "amass", "gau", "nuclei"):
        assert f"-> {a}" in text and f"[{a}]" in text  # start + finish line per tool
    batch_steps = [s for s in result["steps"] if s.get("parallel_batch")]
    assert len(batch_steps) == 3


def test_parallel_semaphore_limit():
    state = {"now": 0, "peak": 0}

    async def fake_execute(decision, host):
        state["now"] += 1
        state["peak"] = max(state["peak"], state["now"])
        await asyncio.sleep(0.2)
        state["now"] -= 1
        return {"ok": True, "stdout": "done"}

    class FourDecider:
        def __init__(self):
            self.calls = 0

        async def decide_batch(self, goal, history):
            self.calls += 1
            if self.calls == 1:
                return [{"thought": "chaar tools", "action": a,
                         "target": "example.com", "args": {}, "summary": ""}
                        for a in ("whois", "dig", "gau", "amass")]
            return [{"thought": "done", "action": "finish", "target": "",
                     "args": {}, "summary": "ok"}]

        async def close(self):
            pass

    out = io.StringIO()
    t0 = time.time()
    result = asyncio.run(agent.run_agent(
        "example.com check karo", "example.com", max_steps=3, parallel=2, tech_first=False,
        live=agent.Live(out=out), decider=FourDecider(),
        execute_fn=fake_execute, ensure_scope_fn=lambda h: h))
    elapsed = time.time() - t0
    assert result["ok"] and len(result["steps"]) == 5  # 4 tools + finish
    assert state["peak"] == 2, f"semaphore limit tooti, peak={state['peak']}"
    # 4 tools, 2 concurrent, 0.2s each ~= 0.4s (waves), sequential 0.8s
    assert elapsed < 0.7, f"waves slow: {elapsed:.2f}s"


# ---------- technology-first ----------
def test_parse_technology_wordpress_php():
    tech = agent.parse_technology({
        "whatweb": {"stdout": "WordPress 6.5, PHP 8.2, Apache, wp-content/themes/x"},
        "curl": {"stdout": "HTTP/2 200\nServer: Apache\nX-Powered-By: PHP/8.2"},
        "wafw00f": {"stdout": "The site is behind Cloudflare WAF"},
    })
    assert "WordPress" in tech["technologies"] and "PHP" in tech["technologies"]
    assert tech["waf"] == "Cloudflare" and tech["server"] == "Apache"


def test_parse_technology_node_react():
    tech = agent.parse_technology(
        "httpx tech: React, Next.js, Node.js, Express, /_next/static/app.js")
    assert {"React", "Next.js", "Node.js"} <= set(tech["technologies"])


def test_recommend_tools_by_tech():
    wp = [r["action"] for r in agent.recommend_tools(
        {"technologies": ["WordPress", "PHP"]}, "security check", "example.com")]
    assert wp[0] == "wpscan" and "nuclei" in wp
    php = agent.recommend_tools({"technologies": ["PHP"], "has_params_hint": True},
                                "check", "example.com")
    assert [r["action"] for r in php][:2] == ["sqlmap", "dalfox"]
    php_no_param = [r["action"] for r in agent.recommend_tools(
        {"technologies": ["PHP"]}, "check", "example.com")]
    assert "katana" in php_no_param and "sqlmap" not in php_no_param
    js = agent.recommend_tools({"technologies": ["React", "Node.js"]},
                               "check", "example.com")
    assert js[0]["action"] == "katana"
    assert any(r["action"] == "dirsearch" and "js" in r["args"]["extensions"]
               for r in js)
    gql = [r["action"] for r in agent.recommend_tools(
        {"technologies": ["GraphQL", "JWT"]}, "check", "example.com")]
    assert "arjun" in gql and "run_tool" in gql
    # har recommendation ki wajah lazmi hai, blind dirb kabhi nahi
    for tech in ({"technologies": ["WordPress"]}, {"technologies": []}):
        recs = agent.recommend_tools(tech, "check", "example.com")
        assert all(r["thought"] for r in recs)
        assert "dirb" not in [r["action"] for r in recs]


def test_heuristic_plan_tech_first():
    # tech nahi mili to pehle fingerprint, dirb/gobuster nahi
    actions = [d["action"] for d in agent.heuristic_plan("security check karo", "example.com")]
    assert actions == ["whatweb", "httpx", "curl", "wafw00f"]
    # tech mili to usi ke hisaab se
    actions = [d["action"] for d in agent.heuristic_plan(
        "security check karo", "example.com",
        tech={"technologies": ["WordPress", "PHP"]})]
    assert "wpscan" in actions and "dirb" not in actions


def test_agent_technology_first_live_and_history():
    fp_outputs = {
        "whatweb": "WordPress 6.5, PHP 8.2, wp-content",
        "httpx": '{"tech":["WordPress","PHP"],"title":"Example"}',
        "curl": "HTTP/2 200\nServer: nginx\nX-Powered-By: PHP/8.2",
        "wafw00f": "No WAF detected",
    }
    ran = []

    async def fake_execute(decision, host):
        ran.append(decision["action"])
        return {"ok": True, "stdout": fp_outputs.get(decision["action"], "mock done")}

    class TechDecider:
        def __init__(self):
            self.histories = []

        async def decide_batch(self, goal, history):
            self.histories.append(list(history))
            if len(self.histories) == 1:
                joined = " ".join(history)
                assert "Technology mili" in joined and "WordPress" in joined
                assert "wpscan" in joined  # recommendation history mein
                return [{"thought": "WordPress mila, is liye wpscan",
                         "action": "wpscan", "target": "https://example.com",
                         "args": {}, "summary": ""}]
            return [{"thought": "ho gaya", "action": "finish", "target": "",
                     "args": {}, "summary": "WP check complete."}]

        async def close(self):
            pass

    out = io.StringIO()
    result = asyncio.run(agent.run_agent(
        "example.com ki security check karo", "example.com", max_steps=4,
        live=agent.Live(out=out), decider=TechDecider(),
        execute_fn=fake_execute, ensure_scope_fn=lambda h: h))
    text = out.getvalue()
    assert result["ok"]
    # fingerprint pehle (parallel), phir tech-based tool; dirb kabhi nahi
    assert set(ran[:4]) == {"whatweb", "httpx", "curl", "wafw00f"}
    assert ran[4] == "wpscan" and "dirb" not in ran and "gobuster" not in ran
    assert "Technology mili:" in text and "WordPress" in text
    assert "wajah: WordPress mila, is liye wpscan" in text
    assert result["technology"]["technologies"]


def test_agent_blocks_blind_dirb_without_fingerprint():
    ran = []

    async def fake_execute(decision, host):
        ran.append(decision["action"])
        return {"ok": True, "stdout": "mock"}

    decisions = [
        {"thought": "seedha dirb", "action": "dirb",
         "target": "https://example.com", "args": {}, "summary": ""},
        {"thought": "done", "action": "finish", "target": "", "args": {},
         "summary": "ok"},
    ]
    out = io.StringIO()
    result = asyncio.run(agent.run_agent(
        "example.com check karo", "example.com", max_steps=3, tech_first=False,
        live=agent.Live(out=out), decider=FakeDecider(decisions),
        execute_fn=fake_execute, ensure_scope_fn=lambda h: h))
    assert ran == [] and result["status"] in ("failed", "inconclusive")  # blind dirb block, koi check complete nahi
    assert "baghair dirb" in out.getvalue()
