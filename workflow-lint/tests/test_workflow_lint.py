import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import workflow_lint as wl  # noqa: E402

HEAD = "on: push\npermissions:\n  contents: read\njobs:\n  a:\n    steps:\n"


def lint(steps, head=HEAD):
    return [s for _, s, _ in wl.lint(head + steps)]


class WorkflowTests(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(lint("      - uses: actions/checkout@" + "a" * 40 + " # v4\n"
                              "      - run: make test\n"), [])

    def test_unpinned_actions(self):
        self.assertEqual(lint("      - uses: someone/thing@v1\n"), ["MEDIUM"])
        self.assertEqual(lint("      - uses: actions/checkout@v4\n"), ["LOW"])
        self.assertEqual(lint("      - uses: ./local\n"), [])

    def test_script_injection(self):
        self.assertEqual(lint('      - run: echo "${{ github.event.issue.title }}"\n'), ["HIGH"])
        self.assertEqual(lint("      - run: |\n          echo hi\n"
                              "          echo ${{ github.head_ref }}\n"), ["HIGH"])

    def test_env_is_the_safe_way(self):
        self.assertEqual(lint("      - run: |\n          echo \"$TITLE\"\n"
                              "        env:\n          TITLE: ${{ github.event.issue.title }}\n"), [])

    def test_trusted_values_are_fine(self):
        self.assertEqual(lint("      - run: echo ${{ github.sha }} ${{ github.event.number }}\n"), [])

    def test_pull_request_target(self):
        head = HEAD.replace("on: push", "on: pull_request_target")
        self.assertEqual(lint("", head), ["MEDIUM"])
        self.assertEqual(lint("        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n",
                              head), ["HIGH", "MEDIUM"])

    def test_permissions(self):
        self.assertEqual(lint("", "on: push\n"), ["MEDIUM"])
        self.assertEqual(lint("", "on: push\npermissions: write-all\n"), ["HIGH"])

    def test_finds_workflows_in_a_repository(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp, ".github", "workflows")
            folder.mkdir(parents=True)
            (folder / "ci.yml").write_text(HEAD, encoding="utf-8")
            self.assertEqual([p.name for p in wl.collect([tmp])], ["ci.yml"])


if __name__ == "__main__":
    unittest.main()
