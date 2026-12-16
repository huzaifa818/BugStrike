"""16 Dec report ke bugs: DNS fail par galat OK, repeat reassign, raw JSON."""
import json

import kali_tools
import reports
from agent import summarize
from orchestrator import plan_tasks


def test_nikto_cannot_resolve_is_no_response():
    r = kali_tools.normalize_result(
        {"ok": True, "returncode": 0,
         "stdout": "+ [FAIL] ERROR: Cannot resolve hostname 'x' because "
                   "'Temporary failure in name resolution'"},
        "nikto", "https://example.com")
    assert r["ok"] is False
    assert r["execution_status"] == "no_response"


def test_nmap_zero_hosts_up_is_no_response():
    r = kali_tools.normalize_result(
        {"ok": True, "returncode": 0,
         "stdout": "Nmap done: 0 IP addresses (0 hosts up) scanned"},
        "nmap", "example.com")
    assert r["ok"] is False
    assert r["assessment_status"] == "inconclusive"


def test_origin_summary_never_records_ips():
    text = summarize({"candidate_count": 1,
                      "candidates": [{"ip": "203.0.113.9"}]})
    assert "203.0.113.9" not in text


def test_raw_report_is_valid_json_when_large():
    data = {"target": "example.com", "steps": [
        {"step_id": i, "action": "curl", "target": "https://example.com",
         "ok": True, "result": "x" * 5000} for i in range(30)]}
    parsed = json.loads(reports._raw_for_report(data))
    assert parsed["_raw_truncated"]


def test_origin_and_dns_tasks_do_not_claim_owasp_a05():
    tasks = plan_tasks("example.com", tech={"technologies": ["Cloudflare"]})
    for t in tasks:
        if t["title"].startswith(("Origin", "DNS", "Server/infra")):
            assert "A05" not in t["owasp_areas"]
    gau = [d for t in tasks for d in t["decisions"] if d["action"] == "gau"]
    assert gau and gau[0]["args"]["timeout"] == 60


def test_report_redacts_origin_ips():
    out = reports.redact({"host_ip": "203.0.113.9",
                          "candidates": [{"ip": "203.0.113.10"}]})
    assert "203.0.113" not in json.dumps(out)
