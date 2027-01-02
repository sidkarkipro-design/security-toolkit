#!/usr/bin/env python3
"""evidence-log: keep a tamper-evident log of what you tested, when, and the proof."""

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

GENESIS = "0" * 64
KINDS = ("note", "action", "finding", "cleanup")


class LogError(Exception):
    """The log can't be read or used."""


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def hash_entry(entry):
    """Hash every field except the hash itself, in a fixed order."""
    body = {key: value for key, value in entry.items() if key != "hash"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


def log_dir(log_path):
    return os.path.dirname(os.path.abspath(log_path))


def stored_path(path, log_path):
    """Store paths relative to the log, so the whole folder can be moved."""
    try:
        path = os.path.relpath(os.path.abspath(path), log_dir(log_path))
    except ValueError:  # different drive on Windows
        path = os.path.abspath(path)
    return path.replace(os.sep, "/")


def read_log(log_path):
    entries = []
    with open(log_path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                raise LogError(f"line {number} is not valid JSON")
            if not isinstance(entry, dict) or not isinstance(entry.get("files", []), list):
                raise LogError(f"line {number} is not a log entry")
            entries.append(entry)
    return entries


def check_chain(entries):
    """Return a list of problems with the entries themselves."""
    problems = []
    previous = GENESIS
    for position, entry in enumerate(entries, 1):
        if entry.get("seq") != position:
            problems.append(f"entry {position}: expected seq {position}, found {entry.get('seq')}")
        if entry.get("prev") != previous:
            problems.append(f"entry {position}: does not follow the entry before it")
        if entry.get("hash") != hash_entry(entry):
            problems.append(f"entry {position}: content was changed")
        previous = entry.get("hash")
    return problems


def check_files(entries, log_path):
    """Return a list of problems with the attached evidence files."""
    problems = []
    for position, entry in enumerate(entries, 1):
        for item in entry.get("files", []):
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                problems.append(f"entry {position}: bad file record")
                continue
            path = os.path.join(log_dir(log_path), item["path"])
            try:
                if hash_file(path) != item.get("sha256"):
                    problems.append(f"entry {position}: {item['path']} was modified")
            except OSError:
                problems.append(f"entry {position}: {item['path']} is missing or unreadable")
    return problems


def add_entry(log_path, text, kind="note", target="", files=(), when=None):
    entries = read_log(log_path) if os.path.exists(log_path) else []
    if check_chain(entries):
        raise LogError("the log is already broken, run verify first")
    entry = {
        "seq": len(entries) + 1,
        "time": when or now(),
        "kind": kind,
        "target": target,
        "text": text,
        "files": [
            {"path": stored_path(path, log_path), "sha256": hash_file(path),
             "size": os.path.getsize(path)}
            for path in files
        ],
        "prev": entries[-1]["hash"] if entries else GENESIS,
    }
    entry["hash"] = hash_entry(entry)
    with open(log_path, "a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry


def cell(value):
    """Make a value safe inside a Markdown table cell."""
    text = str(value).replace("&", "&amp;").replace("<", "&lt;").replace("|", "\\|")
    return " ".join(text.split())


def to_markdown(entries):
    lines = ["# Testing timeline", "", "| # | Time (UTC) | Kind | Target | Details |",
             "|---|---|---|---|---|"]
    for entry in entries:
        lines.append("| " + " | ".join(
            cell(entry.get(key, "")) for key in ("seq", "time", "kind", "target", "text")) + " |")
    files = [(entry.get("seq"), item) for entry in entries for item in entry.get("files", [])]
    if files:
        lines += ["", "## Evidence files", "", "| Entry | File | Size | SHA-256 |",
                  "|---|---|---|---|"]
        for seq, item in files:
            lines.append(f"| {cell(seq)} | {cell(item.get('path'))} | {cell(item.get('size'))} "
                         f"| `{cell(item.get('sha256'))}` |")
    if entries:
        lines += ["", f"Last entry hash: `{cell(entries[-1].get('hash'))}`"]
    return "\n".join(lines)


def build_parser():
    parser = argparse.ArgumentParser(
        description="Keep a tamper-evident log of authorized testing work.")
    parser.add_argument("-l", "--log", default="evidence.jsonl",
                        help="log file (default: evidence.jsonl)")
    commands = parser.add_subparsers(dest="command", required=True)

    add = commands.add_parser("add", help="add an entry")
    add.add_argument("text", help="what you did or saw")
    add.add_argument("-t", "--target", default="", help="host, URL or account")
    add.add_argument("-k", "--kind", choices=KINDS, default="note")
    add.add_argument("-f", "--file", action="append", default=[],
                     help="evidence file to hash (repeatable)")

    verify = commands.add_parser("verify", help="check the log and the evidence files")
    verify.add_argument("--head", help="last entry hash you saved elsewhere")

    export = commands.add_parser("export", help="print a Markdown timeline")
    export.add_argument("-t", "--target", help="only entries whose target contains this")
    export.add_argument("-k", "--kind", choices=KINDS)
    return parser


def run(args):
    if args.command == "add":
        entry = add_entry(args.log, args.text, args.kind, args.target, args.file)
        print(f"[{entry['seq']}] {entry['time']} {entry['kind']} {entry['hash']}")
        return 0

    entries = read_log(args.log)
    problems = check_chain(entries)
    if args.command == "verify":
        problems += check_files(entries, args.log)
        if args.head and (not entries or entries[-1].get("hash") != args.head.strip().lower()):
            problems.append("last entry hash does not match --head")
        for problem in problems:
            print(f"[problem] {problem}")
        if not problems:
            print(f"OK: {len(entries)} entries, "
                  f"{sum(len(e.get('files', [])) for e in entries)} files")
        return 1 if problems else 0

    if problems:
        raise LogError("the log is broken, run verify first")
    if args.target:
        entries = [e for e in entries if args.target.lower() in e.get("target", "").lower()]
    if args.kind:
        entries = [e for e in entries if e.get("kind") == args.kind]
    print(to_markdown(entries))
    return 0


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except (LogError, OSError, UnicodeDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
