import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config, registry

def test_path_order_go_bin_first():
    parts = os.environ["PATH"].split(os.pathsep)
    assert parts[0].endswith("go/bin"), parts[:4]
    assert parts.index(os.path.expanduser("~/go/bin")) < parts.index("/usr/bin")

def test_httpx_wrong_binary_not_installed():
    # Python httpx /usr/bin mein hai; PD httpx sirf ~/go/bin se mana jayega
    found = registry.find_binary("httpx")
    assert found is None or "go/bin" in found or found != "/usr/bin/httpx", found

def test_findomain_recipe():
    e = registry.REGISTRY["findomain"]
    assert e["install_method"] == "github"
    assert "findomain-linux.zip" in e["install_package"]
    # CI par binary installed nahi hota; recipe hi check hai
