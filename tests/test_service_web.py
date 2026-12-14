"""Up/down + dashboard + skills tests. Koi real target scan nahi."""
import json
import threading
import urllib.request

import livelog
import service
import skills_loader
import web


def test_livelog_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(livelog, "LIVE_LOG", tmp_path / "live.log")
    livelog._seq[0] = 0
    livelog.log_line("\033[32mhello\033[0m world")
    livelog.log_line("doosri line")
    rows = livelog.read_since(0)
    assert [r["text"] for r in rows] == ["hello world", "doosri line"]
    assert livelog.read_since(rows[0]["seq"])[0]["text"] == "doosri line"
    assert livelog.last_seq() == 2


def test_tee_writes_log(tmp_path, monkeypatch):
    monkeypatch.setattr(livelog, "LIVE_LOG", tmp_path / "live.log")
    livelog._seq[0] = 0
    tee = livelog.Tee(stream=None)
    tee.write("line ek\nline do\n")
    assert [r["text"] for r in livelog.read_since(0)] == ["line ek", "line do"]


def test_skills_loader(tmp_path, monkeypatch):
    skills = tmp_path / "skills"
    skills.mkdir()
    (skills / "wp.md").write_text("# WordPress Deep\nsteps yahan")
    (skills / "README.md").write_text("# readme ignore")
    monkeypatch.setattr(skills_loader, "SKILLS_DIR", skills)
    monkeypatch.setattr(skills_loader.config, "BASE_DIR", tmp_path)
    listed = skills_loader.list_skills()
    assert [s["title"] for s in listed] == ["WordPress Deep"]
    assert "steps yahan" in skills_loader.load_skills_text()


def test_dashboard_http(tmp_path, monkeypatch):
    monkeypatch.setattr(livelog, "LIVE_LOG", tmp_path / "live.log")
    livelog._seq[0] = 0
    from http.server import ThreadingHTTPServer
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), web.Handler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        def get(path):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as r:
                return r.status, r.read().decode(errors="ignore")
        code, body = get("/api/health")
        assert code == 200 and json.loads(body)["ok"]
        code, body = get("/")
        assert code == 200 and "BugStrike" in body
        code, body = get("/api/status")
        data = json.loads(body)
        assert data["tools"]["registry"] >= 150
        # scope ke bahir goal run nahi hona chahiye
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/run",
            data=json.dumps({"goal": "notinscope-example.org check karo"}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            urllib.request.urlopen(req, timeout=5)
            assert False, "scope ke bahir run ho gaya"
        except urllib.error.HTTPError as e:
            assert e.code == 409
            assert json.loads(e.read().decode())["need_scope"]
    finally:
        httpd.shutdown()


def test_service_status_and_down_safe(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(service, "DASH_PID", tmp_path / "dashboard.pid")
    monkeypatch.setattr(service, "OMNI_PID", tmp_path / "omniroute.pid")
    monkeypatch.setattr(service, "dashboard_up", lambda: False)
    monkeypatch.setattr(service, "omniroute_up", lambda: (False, 0))
    assert service.down(all_services=True, out=lambda *a: None) == 0
    assert service.status(out=lambda *a: None) == 0
