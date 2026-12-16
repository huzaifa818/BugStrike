import asyncio, pytest
import kali_tools
from scope import ScopeError
def test_run_tool_no_target_fail_closed():
    with pytest.raises(ScopeError):
        asyncio.run(kali_tools.run_tool("nmap","-sV",""))
def test_relevant_skills_limited():
    import skills_loader
    txt=skills_loader.load_relevant_skills_text("wordpress scan","WordPress")
    assert txt.count("## Skill:")<=4
def test_setup_parser():
    import cli
    assert cli.build_parser().parse_args(["setup"]).command=="setup"
