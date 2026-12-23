import io
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import compose_lint as cl  # noqa: E402

SAFE = {"image": "nginx:1.27", "security_opt": ["no-new-privileges:true"]}


def lint(**extra):
    return [s for s, _ in cl.lint_service({**SAFE, **extra})]


def bind(source, **extra):
    return [{"type": "bind", "source": source, "target": "/x", **extra}]


class ComposeTests(unittest.TestCase):
    def test_safe_service(self):
        self.assertEqual(lint(), [])

    def test_host_access(self):
        self.assertEqual(lint(privileged=True), ["HIGH"])
        self.assertEqual(lint(cap_add=["CAP_SYS_ADMIN"]), ["HIGH"])
        self.assertEqual(lint(cap_add=["NET_BIND_SERVICE"]), [])
        self.assertEqual(lint(network_mode="host"), ["MEDIUM"])

    def test_mounts(self):
        self.assertEqual(lint(volumes=bind("/var/run/docker.sock", read_only=True)), ["HIGH"])
        self.assertEqual(lint(volumes=bind("/etc")), ["HIGH"])
        self.assertEqual(lint(volumes=bind("/etc/ssl", read_only=True)), ["MEDIUM"])
        self.assertEqual(lint(volumes=bind("/etcetera")), [])
        self.assertEqual(lint(volumes=[{"type": "volume", "source": "db"}]), [])

    def test_ports(self):
        db = {"target": 5432, "published": "5432"}
        self.assertEqual(lint(ports=[db]), ["HIGH"])
        self.assertEqual(lint(ports=[{**db, "host_ip": "127.0.0.1"}]), [])
        self.assertEqual(lint(ports=[{"target": 443, "published": "443"}]), [])

    def test_environment(self):
        self.assertEqual(lint(environment={"DB_PASSWORD": "x"}), ["MEDIUM"])
        self.assertEqual(lint(environment={"DB_PASSWORD_FILE": "/run/secrets/db", "MODE": "a"}), [])

    def test_missing_hardening(self):
        self.assertEqual([s for s, _ in cl.lint_service({"image": "nginx"})], ["LOW", "LOW"])

    def test_cli(self):
        with redirect_stdout(io.StringIO()) as out:
            with mock.patch("sys.stdin", io.StringIO('{"services": {"web": {"privileged": true}}}')):
                self.assertEqual(cl.main([]), 1)
        self.assertIn("[HIGH] web", out.getvalue())
        with mock.patch("sys.stdin", io.StringIO("services:")), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                cl.main([])


if __name__ == "__main__":
    unittest.main()
