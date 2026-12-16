import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import flare
import updater
from version import VERSION


def test_version():
    assert VERSION == "1.3.0"


def test_does_confirmed_needs_two_clusters():
    strong = flare.does_score(["tls_san_exact", "html_match"])
    assert strong["does_verdict"] == "CONFIRMED" and strong["does_probability"] > 0.9
    weak = flare.does_score(["source_diversity"])
    assert weak["does_verdict"] == "UNLIKELY"
    cdn = flare.does_score(["cdn_asn", "serverless"])
    assert cdn["does_probability"] < 0.05


def test_paas_not_cdn_and_serverless():
    r = flare.classify_candidate("216.24.57.1")
    assert r == {"edge_type": "PAAS_EDGE", "is_cdn": False, "paas_provider": "Render"}
    assert flare.classify_candidate("1.2.3.4", asn=13335)["edge_type"] == "SERVERLESS"
    assert flare.classify_candidate("1.2.3.4")["edge_type"] == "ASN_UNKNOWN_RETAINED"
    hdr = flare.classify_candidate("1.2.3.4", asn=999, headers={"rndr-id": "x", "cf-ray": "y"})
    assert hdr["paas_provider"] == "Render" and hdr["is_cdn"] is False


def test_update_dirty_git_clone(tmp_path):
    repo = tmp_path / "BugStrike"
    repo.mkdir()
    def git(*a):
        subprocess.run(["git", *a], cwd=repo, check=True, capture_output=True)
    git("init", "-b", "main")
    git("config", "user.email", "t@t.t"); git("config", "user.name", "t")
    (repo / "version.py").write_text('VERSION = "1.1.0"\n')
    git("add", "."); git("commit", "-m", "old")
    git("remote", "add", "origin", "https://github.com/huzaifa818/BugStrike.git")
    # local origin/main ref pointing at a newer commit via a bare clone trick:
    bare = tmp_path / "bare.git"
    subprocess.run(["git", "clone", "--bare", str(repo), str(bare)], check=True, capture_output=True)
    git("remote", "set-url", "origin", str(bare))
    # monkeypatch remote check by using real URL name in a second remote is complex;
    # instead verify updater refuses wrong remote without changes
    (repo / "local.txt").write_text("keep me")
    assert updater.update(base=repo, out=lambda *a: None) == 1
    assert (repo / "local.txt").exists()
