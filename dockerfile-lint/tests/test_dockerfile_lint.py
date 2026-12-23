import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import dockerfile_lint as dl  # noqa: E402

BASE = "FROM python:3.13-slim\n{}\nUSER app\n"


def lint(body):
    return [(s, n) for n, s, _ in dl.lint(BASE.format(body))]


class DockerfileTests(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(lint("RUN pip install flask==3.0.0"), [])

    def test_unpinned_images(self):
        for image, bad in (("nginx", True), ("nginx:latest", True), ("reg:5000/nginx", True),
                           ("nginx:1.27", False), ("nginx@sha256:abc", False), ("scratch", False)):
            self.assertEqual(bool(dl.lint(f"FROM {image}\nUSER app")), bad, image)

    def test_stage_names_are_not_images(self):
        self.assertEqual(dl.lint("FROM go:1.23 AS build\nFROM build\nUSER app"), [])

    def test_root_in_final_stage(self):
        self.assertEqual([f[0] for f in dl.lint("FROM a:1 AS b\nUSER app\nFROM c:1")], [3])
        self.assertEqual(len(dl.lint("FROM a:1\nUSER app\nUSER root")), 1)

    def test_secrets(self):
        self.assertEqual(lint("ENV MODE=prod DB_PASSWORD=x"), [("HIGH", 2)])
        self.assertEqual(lint("ENV API_KEY x"), [("HIGH", 2)])
        self.assertEqual(lint("ARG AUTH_TOKEN"), [("HIGH", 2)])
        self.assertEqual(lint("ENV APP_PASSWORD="), [])

    def test_pipe_to_shell_across_lines(self):
        self.assertEqual(lint("RUN curl -s https://example.com/i.sh \\\n  | bash"), [("HIGH", 2)])
        self.assertEqual(lint("RUN curl -s https://example.com/a | tar x"), [])

    def test_other_checks(self):
        self.assertEqual(lint("RUN chmod -R 777 /app"), [("MEDIUM", 2)])
        self.assertEqual(lint("ADD https://example.com/a.tgz /a"), [("MEDIUM", 2)])
        self.assertEqual(lint("EXPOSE 22"), [("LOW", 2)])
        self.assertEqual(lint("EXPOSE 2222"), [])


if __name__ == "__main__":
    unittest.main()
