import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
os.environ["ALLOWED_SCOPE"] = "example.com,10.0.0.0/24"

import config
import registry
import scope
import flare
import reports


class ScopeTests(unittest.TestCase):
    def test_exact_and_subdomain(self):
        self.assertTrue(scope.in_scope("example.com"))
        self.assertTrue(scope.in_scope("https://api.example.com/login"))
        self.assertTrue(scope.in_scope("deep.api.example.com"))

    def test_substring_trick_rejected(self):
        self.assertFalse(scope.in_scope("example.com.evil.com"))
        self.assertFalse(scope.in_scope("notexample.com"))
        self.assertFalse(scope.in_scope("evil-example.com"))

    def test_cidr(self):
        self.assertTrue(scope.in_scope("10.0.0.5"))
        self.assertFalse(scope.in_scope("10.0.1.5"))

    def test_check_scope_raises_outside(self):
        with self.assertRaises(scope.ScopeError):
            scope.check_scope("https://other.com/")
        scope.check_scope("https://sub.example.com/")  # no raise


class RegistryTests(unittest.TestCase):
    def test_150_plus_tools(self):
        self.assertGreaterEqual(len(registry.REGISTRY), 150)

    def test_categories(self):
        cats = {e["category"] for e in registry.REGISTRY.values()}
        for c in ("network", "web", "auth", "binary", "cloud", "ctf", "osint"):
            self.assertIn(c, cats)

    def test_core_tools_present(self):
        for t in ("nmap", "nuclei", "subfinder", "katana", "dalfox", "gau",
                  "waybackurls", "dirsearch", "amass", "nikto", "feroxbuster"):
            self.assertIn(t, registry.REGISTRY)


class ConfigTests(unittest.TestCase):
    def test_omniroute_defaults(self):
        self.assertIn("20128", config.OMNIROUTER_BASE_URL)
        self.assertTrue(config.AUTO_INSTALL)


class FlareTests(unittest.TestCase):
    def test_cloudflare_filter(self):
        import ipaddress
        nets = [ipaddress.ip_network("104.16.0.0/13")]
        self.assertTrue(flare.is_cloudflare_ip("104.16.1.1", nets))
        self.assertFalse(flare.is_cloudflare_ip("8.8.8.8", nets))

    def test_scoring(self):
        self.assertGreater(flare.score_candidate(3, True)["score"],
                           flare.score_candidate(1, True)["score"])


class ReportTests(unittest.TestCase):
    def test_save_report(self):
        out = reports.save_report("test-report", {"a": 1})
        self.assertTrue(Path(out["json"]).exists())
        self.assertTrue(Path(out["markdown"]).exists())


if __name__ == "__main__":
    unittest.main()
