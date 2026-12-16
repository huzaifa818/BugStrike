"""Regression tests: argument forwarding, honest status, report INCONCLUSIVE."""
import asyncio
from unittest import mock

import agent
import kali_tools
import orchestrator
import reports


def _run(coro):
    return asyncio.get_event_loop_policy().new_event_loop().run_until_complete(coro)


def test_curl_args_forwarded():
    captured = {}

    async def fake_curl(url, method="GET", headers=None, data=None,
                        timeout=30, head=False):
        captured.update(url=url, method=method, headers=headers, data=data)
        return {"ok": True, "stdout": "HTTP/1.1 403 Forbidden"}

    with mock.patch.object(agent, "in_scope", return_value=True), \
            mock.patch.object(kali_tools, "curl_request", fake_curl):
        out = _run(agent.execute_action(
            {"action": "curl", "target": "example.com",
             "args": {"path": "/admin", "method": "POST",
                      "headers": {"X-Test": "1"}, "data": "a=b",
                      "query": {"q": "2"}}}, "example.com"))
    assert out["ok"] is True
    assert captured["url"].endswith("/admin?q=2")
    assert captured["method"] == "POST"
    assert captured["headers"] == {"X-Test": "1"}
    assert captured["data"] == "a=b"


def test_nmap_flags_forwarded_and_unknown_arg_rejected():
    captured = {}

    async def fake_nmap(target, **kw):
        captured.update(target=target, **kw)
        return {"ok": True, "stdout": "80/tcp open"}

    with mock.patch.object(agent, "in_scope", return_value=True), \
            mock.patch.object(kali_tools, "nmap_scan", fake_nmap):
        _run(agent.execute_action(
            {"action": "nmap", "target": "example.com",
             "args": {"ports": "80,443", "flags": "-sV --version-all",
                      "os_detect": True, "udp": True}}, "example.com"))
        bad = _run(agent.execute_action(
            {"action": "nmap", "target": "example.com",
             "args": {"bogus": 1}}, "example.com"))
    assert captured["additional"] == "-sV --version-all"
    assert captured["os_detect"] is True and captured["udp"] is True
    assert bad["ok"] is False and "unsupported" in bad["error"]


def test_semantic_failures_not_success():
    nikto = kali_tools.normalize_result(
        {"ok": True, "returncode": 0, "stdout": "Unable to connect"}, "nikto")
    httpx = kali_tools.normalize_result(
        {"ok": True, "returncode": 0, "stdout": ""}, "httpx")
    dig = kali_tools.normalize_result(
        {"ok": True, "returncode": 0, "stdout": ""}, "dig")
    assert nikto["ok"] is False and nikto["assessment_status"] == "inconclusive"
    assert httpx["ok"] is False and httpx["execution_status"] == "no_response"
    assert dig["ok"] is True and dig["dns_status"] == "no_records"


def test_second_agent_repeat_not_verified():
    board = orchestrator.Blackboard("example.com")
    board.add_finding("SQL injection in id", "web", evidence="nuclei line")
    f = board.add_finding("SQL injection in id", "api", evidence="same line")
    assert f["verified"] is False
    f = board.add_finding("SQL injection in id", "api",
                          independent_evidence="manual replay: boolean diff")
    assert f["verified"] is True


def test_failed_report_is_inconclusive_and_redacted():
    steps = [{"step_id": i, "action": "curl", "target": "example.com",
              "ok": False, "result": "TLS fail"} for i in range(1, 26)]
    data = {"target": "example.com", "findings": [], "steps": steps,
            "summary": "Authorization: Bearer SECRETVALUE123"}
    assert reports.assessment_status(data) == "INCONCLUSIVE"
    html = reports.render_html("agent-example.com", data, "20261216")
    assert "INCONCLUSIVE" in html
    assert "SECRETVALUE123" not in html
    assert "0 findings ka matlab" in html


def test_owasp_a10_not_checked_by_generic_plan():
    tasks = orchestrator.plan_tasks("example.com", "full check")
    areas = {a for t in tasks for a in t["owasp_areas"]}
    assert "A10" not in areas and "A01" not in areas
