import service

def test_omni_pids_list():
    assert isinstance(service._omni_pids(), list)

def test_port_open_closed():
    assert service._port_open(59999) is False
