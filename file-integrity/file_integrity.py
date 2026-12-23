#!/usr/bin/env python3
"""file-integrity: record SHA-256 hashes of a folder and report what changed."""
import argparse
import hashlib
import json
import os
import stat
import sys


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def snapshot(root, skip=(), ignore=None):
    """Return {relative path: {type, mode, hash}}. Symlinks are never followed."""
    entries = {}

    def fail(err):
        raise err

    for folder, dirs, files in os.walk(root, onerror=fail):
        links = [d for d in dirs if os.path.islink(os.path.join(folder, d))]
        dirs[:] = sorted(d for d in dirs if d not in skip and d not in links)
        for name in sorted(files + links):
            path = os.path.join(folder, name)
            if name in skip or (ignore and os.path.abspath(path) == ignore):
                continue
            info = os.lstat(path)
            entry = {"mode": oct(stat.S_IMODE(info.st_mode))}
            if stat.S_ISLNK(info.st_mode):
                entry.update(type="link", hash=os.readlink(path))
            elif stat.S_ISREG(info.st_mode):
                entry.update(type="file", hash=digest(path))
            else:
                entry.update(type="other", hash="")
            entries[os.path.relpath(path, root).replace(os.sep, "/")] = entry
    return entries


def compare(old, new):
    """Return sorted (path, change) pairs."""
    out = [(p, "removed") for p in old.keys() - new.keys()]
    out += [(p, "added") for p in new.keys() - old.keys()]
    for path in old.keys() & new.keys():
        a, b = old[path], new[path]
        if (a["type"], a["hash"]) != (b["type"], b["hash"]):
            out.append((path, "modified"))
        elif a["mode"] != b["mode"]:
            out.append((path, f"mode {a['mode']} -> {b['mode']}"))
    return sorted(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Record file hashes and report what changed.")
    ap.add_argument("action", choices=["init", "check"])
    ap.add_argument("folder")
    ap.add_argument("-b", "--baseline", default="baseline.json", help="default: baseline.json")
    ap.add_argument("-x", "--exclude", action="append", default=[],
                    help="file or folder name to skip (repeatable, stored by init)")
    ap.add_argument("--force", action="store_true", help="let init replace a baseline")
    ap.add_argument("--json", action="store_true", help="JSON lines output")
    args = ap.parse_args(argv)
    if not os.path.isdir(args.folder):
        ap.error(f"not a folder: {args.folder}")
    ignore = os.path.abspath(args.baseline)
    try:
        if args.action == "init":
            data = {"exclude": args.exclude, "files": snapshot(args.folder, args.exclude, ignore)}
            with open(args.baseline, "w" if args.force else "x", encoding="utf-8") as fh:
                json.dump(data, fh, indent=1, sort_keys=True)
            print(f"{len(data['files'])} file(s) recorded in {args.baseline}")
            return 0
        with open(args.baseline, encoding="utf-8") as fh:
            data = json.load(fh)
        skip = data["exclude"] + args.exclude
        changes = compare(data["files"], snapshot(args.folder, skip, ignore))
    except FileExistsError:
        ap.error(f"{args.baseline} exists, use --force to replace it")
    except (OSError, ValueError, KeyError, TypeError) as err:
        ap.error(f"{type(err).__name__}: {err}")
    for path, change in changes:
        print(json.dumps({"path": path, "change": change}) if args.json else f"[{change}] {path}")
    if not args.json:
        print(f"{len(changes)} change(s)", file=sys.stderr)
    return 1 if changes else 0


if __name__ == "__main__":
    sys.exit(main())
