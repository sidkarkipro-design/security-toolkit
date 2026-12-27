#!/usr/bin/env python3
"""report-lint: check a Markdown bug report before you submit it (offline)."""
import argparse
import json
import math
import os
import re
import sys
from urllib.parse import unquote

LEVELS = ["HIGH", "MEDIUM", "LOW"]
COLORS = {"HIGH": "\033[31m", "MEDIUM": "\033[33m", "LOW": "\033[36m"}

# section -> (words that identify its heading, level if missing)
SECTIONS = {
    "steps to reproduce": (r"steps|reproduc|proof of concept|\bpoc\b", "MEDIUM"),
    "impact": (r"impact", "MEDIUM"),
    "affected asset": (r"affected|asset|target|endpoint|scope|location", "LOW"),
    "remediation": (r"remediat|recommend|mitigat|\bfix\b", "LOW"),
}

SECRETS = [
    ("JWT", re.compile(r"\b(eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{10,})")),
    ("AWS access key ID", re.compile(r"\b((?:AKIA|ASIA)[A-Z0-9]{16})\b")),
    ("GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})")),
    ("private key", re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----)")),
    ("Authorization header", re.compile(r"\bAuthorization:\s*(?:Bearer|Basic)\s+([^\s'\"]{8,})", re.I)),
    ("password", re.compile(r"\bpass(?:word|wd)?[\"']?\s*[=:]\s*[\"']?([^\s\"'&,;`]{4,})", re.I)),
]
COOKIE = re.compile(r"\b(?:Set-)?Cookie:\s*([^'\"]+)", re.I)
REDACTED = re.compile(r"redact|remov|\*{3}|x{4}|\.{3}|…|^[<\[{$]|^your|example|placeholder", re.I)
PLACEHOLDER = re.compile(r"\b(TODO|FIXME|TBD|lorem ipsum)\b|\[(?:insert|add|your)\b[^\]]*\](?!\()", re.I)
IMAGE = re.compile(r"!\[([^\]]*)\]\(\s*(?:<([^>]+)>|([^)\s]+))[^)]*\)")
VECTOR = re.compile(r"CVSS:(\d\.\d)((?:/[A-Za-z]+:[A-Za-z]+)+)")
SEVERITY = re.compile(r"^\W*severity\b[^A-Za-z]*(none|informational|info|low|medium|high|critical)\b", re.I)
SCORE = re.compile(r"\bcvss\b.*?\b(10\.0|\d\.\d)\b", re.I)

METRICS = {
    "AV": {"N": .85, "A": .62, "L": .55, "P": .2},
    "AC": {"L": .77, "H": .44},
    "PR": {"N": .85, "L": .62, "H": .27},
    "UI": {"N": .85, "R": .62},
    "S": {"U": 0, "C": 1},
    "C": {"H": .56, "L": .22, "N": 0},
    "I": {"H": .56, "L": .22, "N": 0},
    "A": {"H": .56, "L": .22, "N": 0},
}


def base_score(metrics):
    """CVSS v3.x base score from {'AV': 'N', ...}. Raises ValueError if incomplete."""
    for name, values in METRICS.items():
        if metrics.get(name) not in values:
            raise ValueError(f"{name} is {'missing' if name not in metrics else 'invalid'}")
    value = {name: METRICS[name][metrics[name]] for name in METRICS}
    changed = metrics["S"] == "C"
    if changed:
        value["PR"] = {"N": .85, "L": .68, "H": .5}[metrics["PR"]]
    iss = 1 - (1 - value["C"]) * (1 - value["I"]) * (1 - value["A"])
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * value["AV"] * value["AC"] * value["PR"] * value["UI"]
    total = min((impact + exploitability) * (1.08 if changed else 1), 10)
    # round up to one decimal, as defined in the CVSS 3.1 specification
    scaled = round(total * 100000)
    return scaled / 100000 if scaled % 10000 == 0 else (math.floor(scaled / 10000) + 1) / 10


def rating(score):
    for limit, name in ((9, "critical"), (7, "high"), (4, "medium"), (.1, "low")):
        if score >= limit:
            return name
    return "none"


def parse(text):
    """Split into (number, line, in_code), headings and the line of an unclosed fence."""
    lines, headings, fence, opened = [], [], None, None
    for number, line in enumerate(text.splitlines(), 1):
        mark = re.match(r" {0,3}(`{3,}|~{3,})(.*)", line)
        if mark and fence is None:
            fence, opened = mark[1], number
            lines.append((number, line, True))
            continue
        lines.append((number, line, fence is not None))
        if fence:
            if mark and mark[1][0] == fence[0] and len(mark[1]) >= len(fence) and not mark[2].strip():
                fence = None
            continue
        title = re.match(r" {0,3}#{1,6}\s+(.+)", line) or re.match(r"\s*\*\*([^*]+)\*\*:?\s*$", line)
        if title:
            headings.append((number, title[1].strip(" #:")))
    return lines, headings, opened if fence else None


def check_sections(lines, headings):
    for name, (pattern, level) in SECTIONS.items():
        matches = [i for i, (_, title) in enumerate(headings) if re.search(pattern, title, re.I)]
        if not matches:
            yield level, None, f"no '{name}' section"
            continue
        bodies = []
        for i in matches:
            start = headings[i][0]
            end = headings[i + 1][0] if i + 1 < len(headings) else len(lines) + 1
            bodies.append([line for number, line, _ in lines if start < number < end and line.strip()])
        # a parent heading followed directly by a sub-heading is not empty
        if not any(bodies) and matches[-1] + 1 == len(headings):
            yield level, headings[matches[0]][0], f"'{name}' section is empty"
        elif name == "steps to reproduce":
            if not any(re.match(r"\s*(\d+[.)]|step \d+)", line, re.I) for body in bodies for line in body):
                yield "LOW", headings[matches[0]][0], "steps are not numbered"


def mask(value):
    return value[:4] + "..." if len(value) >= 12 else "..."


def check_secrets(lines):
    for number, line, _ in lines:
        spans = []
        for name, pattern in SECRETS:
            for match in pattern.finditer(line):
                overlaps = any(match.start(1) < end and start < match.end(1) for start, end in spans)
                if overlaps or REDACTED.search(match[1]):
                    continue
                spans.append(match.span(1))
                yield "HIGH", number, f"{name} is not redacted ({mask(match[1])})"
        cookie = COOKIE.search(line)
        if cookie:
            for pair in cookie[1].split(";"):
                name, _, value = pair.strip().partition("=")
                if len(value) >= 16 and not REDACTED.search(value):
                    yield "HIGH", number, f"value of cookie {name} is not redacted"


def check_cvss(lines):
    prose = [(number, line) for number, line, code in lines if not code]
    score = None
    for number, line, _ in lines:
        for version, body in VECTOR.findall(line):
            if version not in ("3.0", "3.1"):
                continue
            pairs = [part.split(":") for part in body.strip("/").split("/")]
            if len({key for key, _ in pairs}) != len(pairs):
                yield "MEDIUM", number, "CVSS vector repeats a metric"
                continue
            try:
                score = base_score(dict(pairs))
            except ValueError as error:
                yield "MEDIUM", number, f"CVSS vector is not valid: {error}"
    if score is None:
        return
    for number, line in prose:
        plain = VECTOR.sub("", line)
        claimed = SEVERITY.search(plain)
        if claimed:
            word = claimed[1].lower().replace("informational", "none")
            word = "none" if word == "info" else word
            if word != rating(score):
                yield "MEDIUM", number, f"severity says {claimed[1]}, the vector gives {score} ({rating(score)})"
        stated = SCORE.search(re.sub(r"\bv?(?:3\.[01]|4\.0)\b(?=.*\d\.\d)", "", plain))
        if stated and float(stated[1]) != score:
            yield "MEDIUM", number, f"score says {stated[1]}, the vector gives {score}"


def check_text(lines, folder):
    for number, line, code in lines:
        if code:
            continue
        line = re.sub(r"`[^`]*`", "", line)
        found = PLACEHOLDER.search(line)
        if found:
            yield "MEDIUM", number, f"leftover placeholder: {found[0]}"
        for _, bracketed, bare in IMAGE.findall(line):
            path = bracketed or bare
            if re.match(r"[a-z][a-z0-9+.-]+:|//|\{", path, re.I):
                continue
            if folder is not None and not os.path.exists(os.path.join(folder, unquote(path))):
                yield "MEDIUM", number, f"image not found: {path}"


def lint(text, folder=None):
    lines, headings, unclosed = parse(text)
    findings = [*check_sections(lines, headings), *check_secrets(lines),
                *check_cvss(lines), *check_text(lines, folder)]
    if unclosed:
        findings.append(("MEDIUM", unclosed, "code block is never closed"))
    findings.sort(key=lambda f: (LEVELS.index(f[0]), f[1] or 0))
    return [{"level": level, "line": line, "message": message} for level, line, message in findings]


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check Markdown bug reports before submitting (offline).")
    parser.add_argument("files", nargs="+", help="Markdown files, - for stdin")
    parser.add_argument("--json", action="store_true", help="print JSON lines")
    parser.add_argument("--no-color", action="store_true")
    args = parser.parse_args(argv)
    color = sys.stdout.isatty() and not args.no_color

    high = failed = False
    for name in args.files:
        try:
            if name == "-":
                text, folder = sys.stdin.read(), None
            else:
                with open(name, encoding="utf-8-sig", errors="replace") as handle:
                    text = handle.read()
                folder = os.path.dirname(os.path.abspath(name))
        except OSError as error:
            print(f"[!] {error}", file=sys.stderr)
            failed = True
            continue
        findings = lint(text, folder)
        high = high or any(f["level"] == "HIGH" for f in findings)
        if args.json:
            for finding in findings:
                print(json.dumps({"file": name, **finding}))
            continue
        print(name)
        for f in findings:
            level = f"{f['level']:<6}"
            if color:
                level = f"{COLORS[f['level']]}{level}\033[0m"
            where = f"line {f['line']}: " if f["line"] else ""
            print(f"  {level} {where}{f['message']}")
        if not findings:
            print("  nothing to fix")
    return 1 if high else 2 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
