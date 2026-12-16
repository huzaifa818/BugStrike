import service

def test_omni_pids_list():
    assert isinstance(service._omni_pids(), list)

def test_port_open_closed():
    assert service._port_open(59999) is False


def test_alive_permission_error_means_alive(monkeypatch):
    def deny(pid, sig):
        raise PermissionError
    monkeypatch.setattr(service.os, "kill", deny)
    assert service._alive(252451) is True


def test_down_kills_scanned_dashboard_without_pid_file(monkeypatch, tmp_path):
    # Asal bug: PID file gum, root dashboard zinda, down kuch kill nahi karta tha.
    monkeypatch.setattr(service, "DASH_PID", tmp_path / "dashboard.pid")
    monkeypatch.setattr(service, "OMNI_PID", tmp_path / "omniroute.pid")
    state = {"up": True, "killed": []}
    monkeypatch.setattr(service, "dashboard_up", lambda: state["up"])
    monkeypatch.setattr(service, "_dashboard_pids",
                        lambda: [] if state["killed"] else [252451])
    monkeypatch.setattr(service, "_alive", lambda pid: pid == 252451 and not state["killed"])
    def fake_kill(pid):
        state["killed"].append(pid)
        state["up"] = False
        return True
    monkeypatch.setattr(service, "_kill", fake_kill)
    lines = []
    assert service.down(out=lines.append) == 0
    assert state["killed"] == [252451]
    assert any("band ho gaya" in line for line in lines)
    assert not (tmp_path / "dashboard.pid").exists()


def test_down_keeps_pid_file_when_dashboard_survives(monkeypatch, tmp_path):
    monkeypatch.setattr(service, "DASH_PID", tmp_path / "dashboard.pid")
    monkeypatch.setattr(service, "OMNI_PID", tmp_path / "omniroute.pid")
    monkeypatch.setattr(service, "dashboard_up", lambda: True)
    monkeypatch.setattr(service, "_dashboard_pids", lambda: [252451])
    monkeypatch.setattr(service, "_alive", lambda pid: pid == 252451)
    monkeypatch.setattr(service, "_kill", lambda pid: False)
    monkeypatch.setattr(service.os, "kill", lambda pid, sig: (_ for _ in ()).throw(PermissionError))
    monkeypatch.setattr(service.time, "sleep", lambda s: None)
    lines = []
    assert service.down(out=lines.append) == 0
    # Agli sudo down ke liye asal PID file mein rehna chahiye.
    assert (tmp_path / "dashboard.pid").read_text() == "252451"
