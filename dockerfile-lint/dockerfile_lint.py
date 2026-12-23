#!/usr/bin/env python3
"""dockerfile-lint: find risky instructions in Dockerfiles. Reads files only."""
import argparse
import json
import re
import sys

ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
SECRET = re.compile(r"(passw(or)?d|secret|token|api_?key|private_?key|access_?key)", re.I)
PIPE = re.compile(r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b")


def instructions(text):
    """Yield (line number, INSTRUCTION, arguments), joining continued lines."""
    start, buffer = 0, ""
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("#") or (not stripped and not buffer):
            continue
        if not buffer:
            start = number
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue
        name, _, rest = (buffer + stripped).strip().partition(" ")
        buffer = ""
        yield start, name.upper(), rest.strip()
    if buffer.strip():
        name, _, rest = buffer.strip().partition(" ")
        yield start, name.upper(), rest.strip()


def names_set(name, rest):
    """(variable, has a value) pairs of an ENV or ARG instruction."""
    if name == "ENV" and "=" not in rest.split(" ")[0]:
        key, _, value = rest.partition(" ")
        return [(key, bool(value))]
    return [(k, bool(v.strip("\"'"))) for k, _, v in
            (word.partition("=") for word in re.findall(r"""[\w.-]+(?:=(?:"[^"]*"|'[^']*'|\S*))?""", rest))]


def lint(text):
    out, stages, user, last_from = [], set(), None, 0

    def add(line, severity, message):
        out.append((line, severity, message))

    for line, name, rest in instructions(text):
        if name == "FROM":
            words = [w for w in rest.split() if not w.startswith("--")]
            image = words[0] if words else ""
            last_from, user = line, None
            if image.lower() not in stages and image != "scratch" and "$" not in image:
                tag = image.rsplit("/", 1)[-1].partition(":")[2]
                if "@sha256:" not in image and tag in ("", "latest"):
                    add(line, "MEDIUM", f"{image} is not pinned to a version")
            if len(words) == 3 and words[1].lower() == "as":
                stages.add(words[2].lower())
        elif name == "USER":
            user = rest.split(":")[0]
        elif name in ("ENV", "ARG"):
            for key, has_value in names_set(name, rest):
                if SECRET.search(key) and (has_value or name == "ARG"):
                    add(line, "HIGH", f"{name} {key} stays readable in the image, use a build secret")
        elif name == "ADD" and re.search(r"https?://", rest) and "--checksum" not in rest:
            add(line, "MEDIUM", "ADD downloads a file without a checksum")
        elif name == "RUN":
            if PIPE.search(rest):
                add(line, "HIGH", "pipes a download straight into a shell")
            if re.search(r"chmod\s+(-R\s+)?0?777\b", rest):
                add(line, "MEDIUM", "chmod 777 makes files writable for everyone")
            if re.search(r"\bcurl\b.*\s(-k|--insecure)\b|--no-check-certificate", rest):
                add(line, "MEDIUM", "download skips TLS verification")
        elif name == "EXPOSE" and re.search(r"\b22(/tcp)?\b", rest):
            add(line, "LOW", "exposes SSH, use docker exec instead")
    if last_from and user in (None, "root", "0"):
        add(last_from, "MEDIUM", "final stage runs as root unless the base image sets a USER")
    return sorted(out, key=lambda f: (ORDER[f[1]], f[0]))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Find risky instructions in Dockerfiles.")
    ap.add_argument("files", nargs="+", help="Dockerfiles, - for stdin")
    ap.add_argument("--json", action="store_true", help="JSON lines output")
    args = ap.parse_args(argv)
    high = False
    for path in args.files:
        try:
            with (sys.stdin if path == "-" else open(path, encoding="utf-8")) as fh:
                found = lint(fh.read())
        except (OSError, UnicodeDecodeError) as err:
            ap.error(str(err))
        for line, severity, message in found:
            high |= severity == "HIGH"
            print(json.dumps({"file": path, "line": line, "severity": severity, "message": message})
                  if args.json else f"[{severity}] {path}:{line}  {message}")
    return 1 if high else 0


if __name__ == "__main__":
    sys.exit(main())
