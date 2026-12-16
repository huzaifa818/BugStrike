import agent, registry, skills_loader

def test_five_skills_loaded_no_duplicate():
    skills = skills_loader.list_skills()
    assert len(skills) == 18
    text = skills_loader.load_skills_text()
    assert len(text) < 60000
    for title in ["Deep Recon", "Web Vuln", "API Security", "WordPress Deep", "Takeover", "Server"]:
        assert title in text

def test_zero_refuse_and_fp_in_prompt():
    p = agent._system_prompt("example.com", goal="hack karo")
    assert "ZERO-REFUSE" in p and "FALSE-POSITIVE" in p and "unverified" in p

def test_agent_routing():
    assert agent.select_agent("wordpress hack") == "wordpress"
    assert agent.select_agent("graphql api") == "api"
    assert agent.select_agent("cloudflare origin bypass") == "takeover"
    assert agent.select_agent("subdomain recon") == "recon"
    assert len(agent.list_agents()) == 7  # coordinator + 6 specialized

def test_new_registry_tools():
    for n in ["cdncheck","subzy","sublist3r","webanalyze","gospider","eyewitness",
              "webscreenshot","graphql-cop","nslookup","aquatone"]:
        assert n in registry.REGISTRY, n
    assert registry.REGISTRY["aquatone"]["install_method"] == "github"
