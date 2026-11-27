import io
import json
import unittest

import iocx

SAMPLE = """
Phishing wave reported 12 Nov. Sender: billing[at]contoso-invoices[.]com
Payload hosted at hxxps://cdn.evil-updates[.]net/payload/stage2.ps1 and
hxxp://203.0.113[.]10/drop.exe . Beacon to 198.51.100.23:443 and 10.0.0.5 (internal, ignore).
IPv6 C2: 2001:db8:0:0:0:0:0:1 and loopback ::1.
Hashes: SHA256 2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae
MD5 5d41402abc4b2a76b9719d911017c592 SHA1 aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d
Files dropped: invoice.pdf.exe, config.json, Microsoft.Windows.Shell
Exploits CVE-2024-3400 and cve-2023-23397. Techniques T1566.001, T1059.001.
"""


class ExtractTests(unittest.TestCase):
    def setUp(self):
        self.r = iocx.extract(SAMPLE)

    def test_refang_and_urls(self):
        self.assertIn("https://cdn.evil-updates.net/payload/stage2.ps1", self.r["url"])
        self.assertIn("http://203.0.113.10/drop.exe", self.r["url"])

    def test_email(self):
        self.assertEqual(self.r["email"], ["billing@contoso-invoices.com"])

    def test_domains_skip_filenames(self):
        self.assertIn("cdn.evil-updates.net", self.r["domain"])
        self.assertIn("contoso-invoices.com", self.r["domain"])
        for noise in ("invoice.pdf.exe", "config.json", "microsoft.windows.shell"):
            self.assertNotIn(noise, self.r["domain"])

    def test_ips_drop_private(self):
        self.assertIn("198.51.100.23", self.r["ipv4"])
        self.assertIn("203.0.113.10", self.r["ipv4"])
        self.assertNotIn("10.0.0.5", self.r["ipv4"])
        self.assertEqual(self.r["ipv6"], ["2001:db8::1"])

    def test_private_kept_on_request(self):
        r = iocx.extract(SAMPLE, include_private=True)
        self.assertIn("10.0.0.5", r["ipv4"])
        self.assertIn("::1", r["ipv6"])

    def test_hashes_not_cross_matched(self):
        self.assertEqual(len(self.r["sha256"]), 1)
        self.assertEqual(len(self.r["sha1"]), 1)
        self.assertEqual(len(self.r["md5"]), 1)

    def test_cve_and_mitre(self):
        self.assertEqual(self.r["cve"], ["CVE-2024-3400", "CVE-2023-23397"])
        self.assertEqual(self.r["mitre"], ["T1566.001", "T1059.001"])


class OutputTests(unittest.TestCase):
    def test_defang_roundtrip(self):
        for kind, v in [("url", "https://a.example.com/x"), ("domain", "evil.com"),
                        ("ipv4", "1.2.3.4"), ("email", "a@b.com")]:
            self.assertEqual(iocx.extract(iocx.defang(v, kind))[kind][0], v)

    def test_json(self):
        buf = io.StringIO()
        iocx.render(iocx.extract(SAMPLE), "json", buf)
        data = json.loads(buf.getvalue())
        self.assertIn("sha256", data)
        self.assertNotIn("ipv6", [k for k, v in data.items() if not v])

    def test_kql_mentions_tables(self):
        q = iocx.to_kql(iocx.extract(SAMPLE))
        for table in ("DeviceNetworkEvents", "EmailEvents", "DeviceFileEvents",
                      "DeviceProcessEvents", "DeviceTvmSoftwareVulnerabilities"):
            self.assertIn(table, q)
        self.assertIn('"198.51.100.23"', q)


if __name__ == "__main__":
    unittest.main()
