"""IP input support: agent/dashboard/CLI IP par domain nahi mangenge."""
import asyncio
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent))
os.environ.setdefault("ALLOWED_SCOPE", "example.com,203.0.113.0/24")

import agent
import cli
import config
import flare
import orchestrator
import scope
import web


class ExtractTargetIPTests(unittest.TestCase):
    def test_ipv4_goal(self):
        self.assertEqual(agent.extract_target("203.0.113.10 ki security check karo")[1],
                         "203.0.113.10")

    def test_ipv4_with_port_and_path(self):
        self.assertEqual(agent.extract_target("203.0.113.10:8080/admin check karo")[1],
                         "203.0.113.10")

    def test_ip_url(self):
        t, h = agent.extract_target("https://203.0.113.10/login check karo")
        self.assertEqual(h, "203.0.113.10")

    def test_ipv6_bracket_and_bare(self):
        self.assertEqual(agent.extract_target("[2001:db8::1]:443 check karo")[1],
                         "2001:db8::1")
        self.assertEqual(agent.extract_target("2001:db8::5 scan karo")[1],
                         "2001:db8::5")

    def test_cidr_goal(self):
        self.assertEqual(agent.extract_target("203.0.113.0/24 scan karo")[1],
                         "203.0.113.0/24")

    def test_invalid_ip_not_target(self):
        self.assertIsNone(agent.extract_target("999.999.999.999 check karo")[1])

    def test_domain_still_works(self):
        self.assertEqual(agent.extract_target("example.com check karo")[1], "example.com")


class ScopeIPTests(unittest.TestCase):
    def test_extract_host_ipv6(self):
        self.assertEqual(scope.extract_host("[2001:db8::1]:443"), "2001:db8::1")
        self.assertEqual(scope.extract_host("2001:db8::1"), "2001:db8::1")
        self.assertEqual(scope.extract_host("https://203.0.113.10:8443/x"), "203.0.113.10")

    def test_in_scope_cidr_and_exact(self):
        self.assertTrue(scope.in_scope("203.0.113.10", ["203.0.113.0/24"]))
        self.assertTrue(scope.in_scope("203.0.113.10", ["203.0.113.10"]))
        self.assertFalse(scope.in_scope("203.0.114.10", ["203.0.113.0/24"]))

    def test_valid_target(self):
        self.assertTrue(scope.valid_target("203.0.113.10"))
        self.assertTrue(scope.valid_target("2001:db8::1"))
        self.assertFalse(scope.valid_target("999.1.1.1"))

    def test_host_url_ipv6_brackets(self):
        self.assertEqual(scope.host_url("2001:db8::1"), "https://[2001:db8::1]")


class CliWebIPTests(unittest.TestCase):
    def test_ensure_scope_ip_no_subdomain_wording(self):
        lines = []
        with mock.patch.object(config, "ALLOWED_SCOPE", []), \
                mock.patch.object(cli, "confirm_scope", side_effect=lambda e: e):
            host = cli.ensure_scope("203.0.113.10", input_fn=lambda p: "y",
                                    out=lines.append)
        self.assertEqual(host, "203.0.113.10")
        self.assertNotIn("subdomains (*.", "\n".join(lines))

    def test_dashboard_ip_goal_needs_scope_not_domain(self):
        with mock.patch.object(web, "in_scope", return_value=False):
            res = web.start_job("203.0.113.10 ki security check karo")
        self.assertTrue(res.get("need_scope"))
        self.assertEqual(res.get("host"), "203.0.113.10")


class AgentPlanIPTests(unittest.TestCase):
    def test_heuristic_plan_ip_no_origin_or_domain_tools(self):
        actions = [d["action"] for d in agent.heuristic_plan(
            "203.0.113.10 ka origin ip check karo", "203.0.113.10")]
        self.assertIn("nmap", actions)
        self.assertNotIn("origin", actions)
        self.assertNotIn("subfinder", actions)
        self.assertNotIn("gau", actions)

    def test_orchestrator_ip_plan(self):
        tasks = orchestrator.plan_tasks("203.0.113.10", "full check karo")
        actions = [d["action"] for t in tasks for d in t["decisions"]]
        self.assertIn("nmap", actions)
        for bad in ("subfinder", "gau", "origin"):
            self.assertNotIn(bad, actions)
        targets = [d["target"] for t in tasks for d in t["decisions"]]
        self.assertFalse(any("_dmarc" in t for t in targets))


class FlareIPInputTests(unittest.TestCase):
    def test_origin_ip_input_classifies_without_domain(self):
        with mock.patch.object(config, "ALLOWED_SCOPE", ["203.0.113.0/24"]), \
                mock.patch.object(flare, "asn_lookup", return_value=(397273, "Render")), \
                mock.patch.object(flare, "cloudflare_networks", return_value=[]):
            res = asyncio.run(flare.flare_origin("203.0.113.10", confirm_scope=True))
        self.assertTrue(res["ok"])
        self.assertEqual(res["target_type"], "ip")
        self.assertEqual(res["candidates"][0]["edge_type"], "PAAS_ORIGIN")


if __name__ == "__main__":
    unittest.main()
