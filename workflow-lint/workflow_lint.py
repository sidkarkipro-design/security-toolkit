#!/usr/bin/env python3
"""workflow-lint: find risky patterns in GitHub Actions workflows.

Reads the YAML line by line, so it needs no YAML library. Reads files only.
"""
import argparse
import json
import re
import sys
from pathlib import Path

ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
USES = re.compile(r"^\s*(?:-\s+)?uses:\s*['\"]?([^\s'\"#]+)")
RUN = re.compile(r"^(\s*(?:-\s+)?)run:\s*(.*)$")
# Values that anyone opening an issue or pull request can choose.
UNTRUSTED = re.compile(
    r"\$\{\{[^}]*(github\.head_ref|github\.event\.[\w.*\[\]]*"
    r"(title|body|message|head\.ref|head\.label|head_branch|email|name))\b[^}]*\}\}")


def lint(text):
    """Return [(line, severity, message)]."""
    out = []
    run_indent = None
    lines = text.splitlines()
    code = [re.sub(r"(^|\s)#.*$", "", line) for line in lines]
    joined = "\n".join(code)
    risky_trigger = re.search(r"\bpull_request_target\b", joined)
    for number, line in enumerate(code, 1):
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        if run_indent is not None and indent <= run_indent:
            run_indent = None
        started = RUN.match(line)
        if started:
            run_indent = len(started.group(1))
        if run_indent is not None:
            # '#' may be part of a script, so look at the original line here
            found = UNTRUSTED.search(lines[number - 1])
            if found:
                out.append((number, "HIGH", f"{found.group(1)} is pasted into a script, "
                                            "pass it through env: instead"))
            continue
        uses = USES.match(line)
        if uses:
            action = uses.group(1)
            name, _, ref = action.partition("@")
            if not action.startswith(("./", "docker://")) and not re.fullmatch(r"[0-9a-f]{40}", ref):
                own = name.startswith(("actions/", "github/"))
                out.append((number, "LOW" if own else "MEDIUM",
                            f"{action} is not pinned to a commit SHA"))
        if re.search(r"\bpull_request_target\b", line):
            out.append((number, "MEDIUM", "pull_request_target runs with secrets, "
                                          "never check out the pull request code in it"))
        if risky_trigger and re.search(r"\bref:.*(head\.(sha|ref)|head_ref)", line):
            out.append((number, "HIGH", "checks out untrusted pull request code with secrets available"))
        if re.match(r"\s*permissions:\s*write-all\b", line):
            out.append((number, "HIGH", "write-all gives the token every permission"))
        if re.search(r"\bruns-on:.*self-hosted", line):
            out.append((number, "LOW", "self-hosted runner, avoid it on public repositories"))
    if not re.search(r"^\s*permissions:", joined, re.M):
        out.append((1, "MEDIUM", "no permissions: block, the token gets the repository default"))
    return sorted(out, key=lambda f: (ORDER[f[1]], f[0]))


def collect(paths):
    for path in map(Path, paths):
        if path.is_dir():
            folder = path / ".github" / "workflows"
            folder = folder if folder.is_dir() else path
            yield from sorted(p for p in folder.iterdir() if p.suffix in (".yml", ".yaml"))
        else:
            yield path


def main(argv=None):
    ap = argparse.ArgumentParser(description="Find risky patterns in GitHub Actions workflows.")
    ap.add_argument("paths", nargs="*", default=["."], help="workflow files or repository folders")
    ap.add_argument("--json", action="store_true", help="JSON lines output")
    args = ap.parse_args(argv)
    high, count = False, 0
    for path in collect(args.paths):
        try:
            found = lint(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError) as err:
            ap.error(str(err))
        count += 1
        for line, severity, message in found:
            high |= severity == "HIGH"
            print(json.dumps({"file": str(path), "line": line, "severity": severity, "message": message})
                  if args.json else f"[{severity}] {path}:{line}  {message}")
    print(f"{count} workflow(s) checked", file=sys.stderr)
    return 1 if high else 0


if __name__ == "__main__":
    sys.exit(main())
