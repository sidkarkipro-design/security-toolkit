#!/usr/bin/env python3
"""url-sift: shrink huge recon URL lists into unique, testable patterns.

Feed it the output of gau / waybackurls / katana / hakrawler and it will:
  * normalise URLs and collapse ones that only differ by IDs, UUIDs, hashes
    or parameter values into a single pattern (keeping one real example),
  * drop static noise (images, fonts, css...) unless told otherwise,
  * keep only in-scope hosts,
  * tag parameters that are worth a closer look (open redirect / SSRF,
    file inclusion, IDOR, XSS reflection, command exec, debug flags),
  * export parameter and path wordlists for fuzzing.

Pure standard library. Reads files or stdin, never touches the network.
"""

import argparse
import json
import re
import sys
from collections import Counter, OrderedDict
from urllib.parse import parse_qsl, urlsplit

STATIC_EXT = {
    "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "tif", "tiff",
    "css", "woff", "woff2", "ttf", "eot", "otf",
    "mp3", "mp4", "avi", "mov", "webm", "wav", "flac", "ogg",
}

# param name (lowercased) -> tags. Matched exactly or via the regex fallbacks below.
TAG_RULES = OrderedDict([
    ("redirect", re.compile(
        r"^(url|uri|redirect(_?ur[il])?|redir|return(_?to|_?url)?|returnurl|next|"
        r"dest(ination)?|continue|goto|target|out|view|callback(_?url)?|forward|"
        r"rurl|r_url|success_url|fallback|link|domain|host|site|feed|proxy|image_?url)$")),
    ("file", re.compile(
        r"^(file(name)?|path|filepath|dir|folder|document|doc|page|template|tpl|"
        r"include|inc|load|read|lang|locale|conf(ig)?|layout|style|download|attachment)$")),
    ("idor", re.compile(
        r"^(id|ids|uid|uuid|guid|pid|oid|account(_?id)?|user(_?id)?|userid|"
        r"customer(_?id)?|order(_?id)?|invoice(_?id)?|profile(_?id)?|member(_?id)?|"
        r"org(_?id)?|team(_?id)?|doc(_?id)?|number|no|ref)$|_id$")),
    ("xss", re.compile(
        r"^(q|s|query|search|keyword|keywords|term|message|msg|comment|text|title|"
        r"name|lang|error|err|callback|jsonp|html|content|preview|ref|label)$")),
    ("cmd", re.compile(
        r"^(cmd|exec|execute|command|run|ping|ip|cli|shell|process|daemon|func|"
        r"function|arg|args|option|payload|code|eval|query_exec)$")),
    ("debug", re.compile(
        r"^(debug|test|testing|dev|admin|is_?admin|role|access|mode|env|trace|"
        r"verbose|internal|beta|preview_mode|show_?errors|stacktrace|config_mode)$")),
])

INT_RE = re.compile(r"^\d+$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
HASH_RE = re.compile(r"^[0-9a-f]{16,}$", re.I)
EMAIL_RE = re.compile(r"^[^@/\s]+@[^@/\s]+\.[a-z]{2,}$", re.I)
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# long mixed tokens like base64-ish slugs / session ids
TOKEN_RE = re.compile(r"^(?=.*\d)(?=.*[a-zA-Z])[A-Za-z0-9_\-]{24,}$")


def tag_param(name):
    n = name.lower().strip("[]")
    return [tag for tag, rx in TAG_RULES.items() if rx.search(n)]


def normalize_segment(seg):
    if not seg:
        return seg
    if INT_RE.match(seg):
        return "{int}"
    if UUID_RE.match(seg):
        return "{uuid}"
    if DATE_RE.match(seg):
        return "{date}"
    if HASH_RE.match(seg):
        return "{hash}"
    if EMAIL_RE.match(seg):
        return "{email}"
    if TOKEN_RE.match(seg):
        return "{token}"
    return seg


def extension(path):
    last = path.rsplit("/", 1)[-1]
    if "." not in last:
        return ""
    return last.rsplit(".", 1)[-1].lower()


def in_scope(host, scopes):
    if not scopes:
        return True
    return any(host == s or host.endswith("." + s) for s in scopes)


class Entry:
    __slots__ = ("pattern", "example", "host", "path", "params", "tags", "count")

    def __init__(self, pattern, example, host, path, params, tags):
        self.pattern = pattern
        self.example = example
        self.host = host
        self.path = path
        self.params = params
        self.tags = tags
        self.count = 1

    def to_dict(self):
        return {
            "pattern": self.pattern,
            "example": self.example,
            "host": self.host,
            "params": self.params,
            "tags": self.tags,
            "count": self.count,
        }


def parse_url(raw):
    """Return (scheme, host, port, path, params) or None if unusable."""
    raw = raw.strip()
    if not raw or raw.startswith("#"):
        return None
    if "://" not in raw:
        return None
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not host:
        return None
    params = [k for k, _ in parse_qsl(parts.query, keep_blank_values=True) if k]
    return parts.scheme.lower(), host, port, parts.path or "/", params


def sift(lines, scopes=None, keep_static=False, extra_static=None, params_only=False):
    """Collapse URLs into unique patterns. Returns (entries, stats)."""
    static = STATIC_EXT | set(extra_static or ())
    scopes = [s.lower().lstrip("*.").rstrip(".") for s in (scopes or [])]
    entries = OrderedDict()
    stats = Counter()

    for raw in lines:
        parsed = parse_url(raw)
        if parsed is None:
            if raw.strip() and not raw.lstrip().startswith("#"):
                stats["invalid"] += 1
            continue
        stats["input"] += 1
        scheme, host, port, path, params = parsed
        if not in_scope(host, scopes):
            stats["out_of_scope"] += 1
            continue
        if not keep_static and extension(path) in static:
            stats["static"] += 1
            continue
        if params_only and not params:
            stats["no_params"] += 1
            continue

        norm_path = "/".join(normalize_segment(s) for s in path.split("/"))
        uniq_params = sorted(set(params))
        netloc = host if port in (None, 80, 443) else "%s:%d" % (host, port)
        # http and https variants of the same thing are one pattern
        pattern = "%s%s" % (netloc, norm_path)
        if uniq_params:
            pattern += "?" + "&".join(p + "=" for p in uniq_params)

        if pattern in entries:
            entries[pattern].count += 1
            stats["duplicate"] += 1
            continue

        tags = sorted({t for p in uniq_params for t in tag_param(p)})
        example = raw.strip()
        entries[pattern] = Entry("%s://%s" % (scheme, pattern), example, host,
                                 norm_path, uniq_params, tags)

    stats["unique"] = len(entries)
    return list(entries.values()), stats


def param_wordlist(entries):
    c = Counter(p for e in entries for p in e.params)
    return [p for p, _ in c.most_common()]


def path_wordlist(entries):
    c = Counter()
    for e in entries:
        for seg in e.path.split("/"):
            if seg and not seg.startswith("{"):
                c[seg] += 1
    return [s for s, _ in c.most_common()]


def read_inputs(paths):
    if not paths or paths == ["-"]:
        for line in sys.stdin:
            yield line
        return
    for p in paths:
        if p == "-":
            for line in sys.stdin:
                yield line
            continue
        with open(p, encoding="utf-8", errors="replace") as f:
            for line in f:
                yield line


def write_list(path, items):
    with open(path, "w", encoding="utf-8") as f:
        for it in items:
            f.write(it + "\n")


def print_summary(entries, stats, out):
    out.write("[*] input URLs: %d  unique patterns: %d  duplicates: %d  static dropped: %d  "
              "out of scope: %d  invalid: %d\n" % (
                  stats["input"], stats["unique"], stats["duplicate"], stats["static"],
                  stats["out_of_scope"], stats["invalid"]))
    tag_counts = Counter(t for e in entries for t in e.tags)
    if tag_counts:
        out.write("[*] tagged patterns: " + ", ".join(
            "%s=%d" % (t, n) for t, n in tag_counts.most_common()) + "\n")
    hosts = Counter(e.host for e in entries)
    out.write("[*] hosts: %d (top: %s)\n" % (
        len(hosts), ", ".join("%s=%d" % h for h in hosts.most_common(5))))


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Collapse recon URL lists into unique patterns and tag interesting params.")
    ap.add_argument("inputs", nargs="*", help="files with one URL per line (default: stdin)")
    ap.add_argument("-s", "--scope", action="append", default=[],
                    help="keep only this domain and its subdomains (repeatable)")
    ap.add_argument("-p", "--params-only", action="store_true",
                    help="keep only URLs that have query parameters")
    ap.add_argument("-t", "--tag", action="append", choices=list(TAG_RULES),
                    help="only output patterns with this tag (repeatable)")
    ap.add_argument("--keep-static", action="store_true", help="do not drop static assets")
    ap.add_argument("--static-ext", default="",
                    help="extra comma-separated extensions to treat as static (e.g. pdf,js)")
    ap.add_argument("-o", "--output", choices=["urls", "patterns", "json", "tagged"],
                    default="urls",
                    help="urls: one real example per pattern (default); patterns: normalised "
                         "patterns; json: JSON lines; tagged: tag column + example")
    ap.add_argument("--params-out", metavar="FILE", help="write parameter wordlist (by frequency)")
    ap.add_argument("--paths-out", metavar="FILE", help="write path segment wordlist")
    ap.add_argument("-q", "--quiet", action="store_true", help="no summary on stderr")
    args = ap.parse_args(argv)

    extra = [e.strip().lstrip(".").lower() for e in args.static_ext.split(",") if e.strip()]
    entries, stats = sift(read_inputs(args.inputs), scopes=args.scope,
                          keep_static=args.keep_static, extra_static=extra,
                          params_only=args.params_only)

    shown = entries
    if args.tag:
        wanted = set(args.tag)
        shown = [e for e in entries if wanted & set(e.tags)]

    out = sys.stdout
    for e in shown:
        if args.output == "urls":
            out.write(e.example + "\n")
        elif args.output == "patterns":
            out.write(e.pattern + "\n")
        elif args.output == "json":
            out.write(json.dumps(e.to_dict()) + "\n")
        else:
            out.write("%-22s %s\n" % (",".join(e.tags) or "-", e.example))

    if args.params_out:
        write_list(args.params_out, param_wordlist(entries))
    if args.paths_out:
        write_list(args.paths_out, path_wordlist(entries))
    if not args.quiet:
        print_summary(entries, stats, sys.stderr)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except BrokenPipeError:
        sys.exit(0)
