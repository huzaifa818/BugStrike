import config
import reports


def test_html_is_default_report(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "REPORT_DIR", tmp_path)
    out = reports.save_report("agent-203.0.113.10", {
        "target": "203.0.113.10", "summary": "s <script>",
        "findings": [{"severity": "high", "title": "RCE", "verified": False,
                      "owasp": [{"id": "A03", "name": "Injection"}],
                      "sources": ["nuclei"]}],
        "steps": [{"step": 1, "action": "nmap", "ok": False, "result": "x"}]})
    assert out["html"].endswith(".html") and "json" not in out
    html = open(out["html"]).read()
    assert "RCE" in html and "HIGH" in html and "FAIL" in html
    assert "&lt;script&gt;" in html  # escaped, no injection
    assert not list(tmp_path.rglob("*.json"))
