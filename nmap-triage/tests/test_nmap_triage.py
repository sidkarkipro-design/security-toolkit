import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import nmap_triage as nt  # noqa: E402

FX = os.path.join(HERE, "fixtures")
SCAN0 = os.path.join(FX, "scan0.xml")
SCAN1 = os.path.join(FX, "scan1.xml")


def by_port(ports):
    return {(p.host, p.port): p for p in ports}


class ParseTests(unittest.TestCase):
    def setUp(self):
        self.ports = by_port(nt.load([SCAN1]))

    def test_only_open_ports_on_up_hosts(self):
        self.assertEqual(len(self.ports), 6)
        self.assertNotIn(("10.0.0.5", 8081), self.ports)
        self.assertFalse(any(h == "10.0.0.99" for h, _ in self.ports))

    def test_hostname_and_version(self):
        p = self.ports[("10.0.0.5", 22)]
        self.assertEqual(p.hostname, "files.lab.local")
        self.assertEqual(p.product, "OpenSSH 8.9p1")

    def test_anonymous_ftp_is_high(self):
        p = self.ports[("10.0.0.5", 21)]
        self.assertEqual(p.severity, "HIGH")
        self.assertIn("anonymous FTP login allowed", p.notes)

    def test_hostscript_smb_signing_applies_to_445(self):
        p = self.ports[("10.0.0.5", 445)]
        self.assertEqual(p.severity, "HIGH")
        self.assertIn("SMB signing not required", p.notes)

    def test_port_rules(self):
        self.assertEqual(self.ports[("10.0.0.12", 6379)].severity, "HIGH")
        self.assertEqual(self.ports[("10.0.0.12", 443)].severity, "INFO")
        self.assertEqual(self.ports[("10.0.0.12", 9999)].severity, "")

    def test_sorted_by_severity(self):
        sevs = [p.severity for p in nt.load([SCAN1])]
        self.assertEqual(sevs, sorted(sevs, key=nt.SEV_ORDER.get))

    def test_bad_input(self):
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as f:
            f.write("<html></html>")
        try:
            with self.assertRaises(ValueError):
                nt.parse_file(f.name)
        finally:
            os.unlink(f.name)


class OutputTests(unittest.TestCase):
    def run_cli(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = nt.main(list(args) + ["--no-color"])
        return code, buf.getvalue()

    def test_text_exit_code_and_filter(self):
        code, out = self.run_cli(SCAN1, "-s", "HIGH")
        self.assertEqual(code, 1)
        self.assertIn("10.0.0.12:6379/tcp redis", out)
        self.assertNotIn(":22/tcp", out)
        self.assertNotIn("9999", out)

    def test_all_shows_unmatched(self):
        _, out = self.run_cli(SCAN1, "--all")
        self.assertIn("9999", out)

    def test_markdown(self):
        _, out = self.run_cli(SCAN1, "-f", "md")
        self.assertIn("| Severity | Host |", out)
        self.assertIn("2 hosts, 6 open ports", out)

    def test_csv_and_json(self):
        _, out = self.run_cli(SCAN1, "-f", "csv")
        self.assertTrue(out.startswith("severity,host,"))
        _, out = self.run_cli(SCAN1, "-f", "json")
        self.assertEqual(len(out.strip().splitlines()), 5)

    def test_diff(self):
        opened, closed = nt.diff(nt.load([SCAN0]), nt.load([SCAN1]))
        self.assertIn(("10.0.0.12", 6379), by_port(opened))
        self.assertNotIn(("10.0.0.5", 22), by_port(opened))
        self.assertEqual([p.port for p in closed], [23])
        _, out = self.run_cli(SCAN1, "--diff", SCAN0)
        self.assertIn("  - [HIGH] 10.0.0.5:23/tcp telnet", out)

    def test_merge_keeps_richer_record(self):
        merged = by_port(nt.load([SCAN0, SCAN1]))
        self.assertEqual(merged[("10.0.0.5", 22)].product, "OpenSSH 8.9p1")
        self.assertIn(("10.0.0.5", 23), merged)

    def test_missing_file(self):
        import contextlib
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(nt.main(["/nonexistent.xml"]), 2)


if __name__ == "__main__":
    unittest.main()
