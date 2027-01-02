import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import evidence_log as el


class EvidenceLogTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.log = os.path.join(self.dir, "log.jsonl")
        self.proof = os.path.join(self.dir, "proof.txt")
        with open(self.proof, "w") as handle:
            handle.write("HTTP/1.1 200 OK")

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = el.main(["-l", self.log, *args])
        return code, out.getvalue(), err.getvalue()

    def fill(self):
        self.cli("add", "started", "-t", "app.example.com")
        self.cli("add", "IDOR on orders", "-k", "finding", "-t", "api.example.com",
                 "-f", self.proof)
        self.cli("add", "removed test user", "-k", "cleanup")

    def lines(self):
        with open(self.log) as handle:
            return handle.read().splitlines()

    def write(self, lines):
        with open(self.log, "w") as handle:
            handle.write("".join(line + "\n" for line in lines))

    def test_clean_log_verifies(self):
        self.fill()
        code, out, _ = self.cli("verify")
        self.assertEqual((code, out), (0, "OK: 3 entries, 1 files\n"))

    def test_edited_entry(self):
        self.fill()
        lines = self.lines()
        lines[0] = lines[0].replace("started", "changed")
        self.write(lines)
        code, out, _ = self.cli("verify")
        self.assertEqual(code, 1)
        self.assertIn("entry 1: content was changed", out)

    def test_rehashed_entry_breaks_the_next_one(self):
        self.fill()
        lines = self.lines()
        entry = json.loads(lines[0])
        entry["text"] = "changed"
        entry["hash"] = el.hash_entry(entry)
        lines[0] = json.dumps(entry)
        self.write(lines)
        self.assertIn("entry 2: does not follow", self.cli("verify")[1])

    def test_removed_and_reordered_entries(self):
        self.fill()
        lines = self.lines()
        self.write([lines[0], lines[2]])
        self.assertEqual(self.cli("verify")[0], 1)
        self.write([lines[1], lines[0], lines[2]])
        self.assertEqual(self.cli("verify")[0], 1)

    def test_head_catches_removed_tail(self):
        self.fill()
        lines = self.lines()
        head = json.loads(lines[-1])["hash"]
        self.assertEqual(self.cli("verify", "--head", head)[0], 0)
        self.write(lines[:-1])
        self.assertEqual(self.cli("verify")[0], 0)
        self.assertEqual(self.cli("verify", "--head", head)[0], 1)

    def test_changed_and_missing_evidence(self):
        self.fill()
        with open(self.proof, "a") as handle:
            handle.write("x")
        self.assertIn("proof.txt was modified", self.cli("verify")[1])
        os.remove(self.proof)
        self.assertIn("proof.txt is missing", self.cli("verify")[1])

    def test_folder_can_be_moved(self):
        self.fill()
        moved = self.dir + "-moved"
        self.addCleanup(shutil.rmtree, moved, True)
        shutil.copytree(self.dir, moved)
        shutil.rmtree(self.dir)
        self.log = os.path.join(moved, "log.jsonl")
        self.assertEqual(self.cli("verify")[0], 0)

    def test_missing_evidence_adds_nothing(self):
        code, _, err = self.cli("add", "x", "-f", os.path.join(self.dir, "nope"))
        self.assertEqual(code, 2)
        self.assertIn("error:", err)
        self.assertFalse(os.path.exists(self.log))

    def test_add_and_export_refuse_broken_log(self):
        self.fill()
        self.write(self.lines()[1:])
        self.assertEqual(self.cli("add", "more")[0], 2)
        self.assertEqual(self.cli("export")[0], 2)
        self.write(["not json"])
        self.assertEqual(self.cli("verify")[0], 2)

    def test_export_filters_and_escapes(self):
        self.fill()
        self.cli("add", "a | b\n<script>", "-t", "api.example.com")
        out = self.cli("export", "-t", "API.example")[1]
        self.assertIn("IDOR on orders", out)
        self.assertIn("proof.txt", out)
        self.assertNotIn("started", out)
        self.assertIn("a \\| b &lt;script>", out)
        self.assertNotIn("a \\|", self.cli("export", "-k", "finding")[1])

    def test_unicode(self):
        self.cli("add", "naïve ✓")
        self.assertEqual(self.cli("verify")[0], 0)


if __name__ == "__main__":
    unittest.main()
