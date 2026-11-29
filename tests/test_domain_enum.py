"""Offline tests for domain enumeration logic.

Run from the repository root:
    python3 -m unittest discover -s tests -v

Real dangling CNAMEs are rare, so these tests feed the takeover logic
fake DNS/HTTP results to show each detection path works without network.
"""

import os
import sys
import unittest
from unittest import mock

import dns.resolver

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import domain_enum  # noqa: E402  (import after the path tweak above)


class FakeAnswer(list):
    """Stands in for a dnspython answer: a list of record objects."""


def fake_record(**fields):
    return mock.Mock(**fields)


class CleanNameTests(unittest.TestCase):
    def test_rejects_non_hostnames_from_crt_sh(self):
        for raw in ["user@example.com", "as207960 test intermediate - example.com",
                    "m.testexample.com", "example.com", "a..example.com"]:
            self.assertIsNone(domain_enum.clean_name(raw, "example.com"), raw)

    def test_normalises_wildcards_case_and_trailing_dot(self):
        self.assertEqual(domain_enum.clean_name("*.Dev.Example.com.", "example.com"),
                         "dev.example.com")

    def test_ip_is_not_a_domain(self):
        self.assertFalse(domain_enum.is_valid_domain("8.8.8.8"))
        self.assertTrue(domain_enum.is_valid_domain("example.com"))


class DanglingCnameTests(unittest.TestCase):
    def test_cname_to_missing_target_is_flagged_dangling(self):
        """test.example.com -> gone-bucket.s3.amazonaws.com, which is NXDOMAIN."""

        def resolve(name, record_type):
            if record_type == "CNAME":
                target = fake_record()
                target.target.to_text.return_value = "gone-bucket.s3.amazonaws.com."
                return FakeAnswer([target])
            raise dns.resolver.NXDOMAIN()

        with mock.patch.object(domain_enum.RESOLVER, "resolve", side_effect=resolve):
            info = domain_enum.resolve_host("test.example.com")

        self.assertTrue(info["dangling"])
        self.assertEqual(info["cname"], "gone-bucket.s3.amazonaws.com")

        info.update(name="test.example.com")
        risk = domain_enum.check_takeover(info)
        self.assertIn("non-existent AWS S3 bucket", risk)

    def test_missing_name_without_cname_is_not_dangling(self):
        with mock.patch.object(domain_enum.RESOLVER, "resolve",
                               side_effect=dns.resolver.NXDOMAIN()):
            info = domain_enum.resolve_host("nothing.example.com")
        self.assertFalse(info["dangling"])
        self.assertIn("NXDOMAIN", info["error"])


class FingerprintTests(unittest.TestCase):
    def base_info(self, cname):
        return {"name": "docs.example.com", "cname": cname, "ips": ["185.199.108.153"],
                "dangling": False}

    def test_unclaimed_service_page_is_flagged(self):
        page = mock.Mock(text="<h1>404</h1> There isn't a GitHub Pages site here.")
        with mock.patch.object(domain_enum, "fetch", return_value=(page, None)):
            risk = domain_enum.check_takeover(self.base_info("someone.github.io"))
        self.assertIn("unclaimed GitHub Pages site", risk)

    def test_claimed_service_page_is_not_flagged(self):
        page = mock.Mock(text="<h1>Welcome to our docs</h1>")
        with mock.patch.object(domain_enum, "fetch", return_value=(page, None)):
            self.assertIsNone(domain_enum.check_takeover(self.base_info("someone.github.io")))

    def test_unreachable_probe_is_not_flagged(self):
        with mock.patch.object(domain_enum, "fetch", return_value=(None, "timeout")):
            self.assertIsNone(domain_enum.check_takeover(self.base_info("someone.github.io")))

    def test_cname_to_unknown_service_is_ignored(self):
        self.assertIsNone(domain_enum.check_takeover(self.base_info("cdn.example.net")))


if __name__ == "__main__":
    unittest.main()
