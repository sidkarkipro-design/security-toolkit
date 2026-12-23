import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import file_integrity as fi  # noqa: E402


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        self.write("a.txt", "one")
        self.write("sub/b.txt", "two")

    def write(self, name, text):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def run_cli(self, *args):
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
            code = fi.main([*args, "-b", os.path.join(self.root, "baseline.json")])
        return code, out.getvalue()

    def test_unchanged(self):
        self.assertEqual(self.run_cli("init", self.root)[0], 0)
        self.assertEqual(self.run_cli("check", self.root), (0, ""))

    def test_all_changes(self):
        self.run_cli("init", self.root)
        self.write("a.txt", "eno")  # same size, different content
        self.write("new.txt", "")
        os.remove(os.path.join(self.root, "sub", "b.txt"))
        code, out = self.run_cli("check", self.root)
        self.assertEqual(code, 1)
        self.assertEqual(out.splitlines(),
                         ["[modified] a.txt", "[added] new.txt", "[removed] sub/b.txt"])

    @unittest.skipIf(os.name == "nt", "POSIX modes")
    def test_mode_change(self):
        path = os.path.join(self.root, "a.txt")
        os.chmod(path, 0o644)
        before = fi.snapshot(self.root)
        os.chmod(path, 0o755)
        self.assertEqual(fi.compare(before, fi.snapshot(self.root)),
                         [("a.txt", "mode 0o644 -> 0o755")])

    @unittest.skipIf(os.name == "nt", "symlinks need privileges")
    def test_symlinks_are_not_followed(self):
        os.symlink("/", os.path.join(self.root, "link"))
        self.assertEqual(fi.snapshot(self.root)["link"]["hash"], "/")

    def test_exclude_is_remembered(self):
        self.run_cli("init", self.root, "-x", "sub")
        self.write("sub/c.txt", "x")
        self.assertEqual(self.run_cli("check", self.root)[0], 0)

    def test_baseline_is_not_overwritten(self):
        self.run_cli("init", self.root)
        with self.assertRaises(SystemExit):
            self.run_cli("init", self.root)
        self.assertEqual(self.run_cli("init", self.root, "--force")[0], 0)


if __name__ == "__main__":
    unittest.main()
