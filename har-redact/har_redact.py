#!/usr/bin/env python3
"""
har-redact - remove session secrets from HAR files before sharing them.

Replaces cookies, auth headers, tokens and passwords with numbered placeholders.
The same value always gets the same placeholder, so a reader can still follow
a session through the capture. Works offline on the file.
"""
import argparse
import base64
import binascii
import html
import json
import os
import re
import sys
from collections import Counter
from urllib.parse import quote, unquote, urlsplit

PREFIX = "REDACTED_"
PLACEHOLDER = PREFIX + r"[A-Za-z0-9_]*?_\d+"
MIN_GLOBAL = 8      # shorter values are only replaced where they were found

NAME_PARTS = ("token", "password", "passwd", "passphrase", "secret", "apikey",
              "accesskey", "privatekey", "sessionid", "sessid", "csrf", "xsrf",
              "jwt", "credential", "signature", "samlresponse", "clientassertion")
NAME_EXACT = {"pwd", "pass", "sid", "otp", "pin", "auth", "authorization", "session",
              "sig", "cvv", "ssn", "cookie", "setcookie", "codeverifier"}
URL_ONLY = {"code", "state", "key"}     # OAuth and API keys, too generic for bodies
NOT_SECRET = {"tokentype", "tokenexpires", "tokenexpiry", "maxtokens",
              "tokenendpoint", "signaturemethod", "signaturealgorithm"}
AUTH_HEADERS = {"authorization", "proxyauthorization"}

JWT = re.compile(r"\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*")
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
USERINFO = re.compile(r"(://[^/\s:@\"']*:)([^/\s@\"']+)(?=@)")
PARAM = re.compile(r"([?&#])([\w.\-\[\]%]+)=([^&#\s\"'<>\\]+)")
FORM = re.compile(r"(^|&)([^=&\s]+)=([^&\r\n]*)")
JSON_STRING = re.compile(r'("([^"\\]{1,80})"\s*:\s*")((?:[^"\\]|\\.)*)(?=")')
JSON_NUMBER = re.compile(r'("([^"\\]{1,80})"\s*:\s*)(-?\d[\d.]*)')
JSON_ESCAPED = re.compile(r'(\\"([^"\\]{1,80})\\"\s*:\s*\\")([^"\\]*)(?=\\")')
MULTIPART = re.compile(r'(name="([^"]+)"[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n)(.*?)(?=\r?\n--)', re.S)
HTML_TAG = re.compile(r"<(?:input|meta)\b[^>]*>", re.I)
HTML_NAME = re.compile(r"\bname\s*=\s*[\"']?([^\"'\s>]+)", re.I)
HTML_VALUE = re.compile(r"(\b(?:value|content)\s*=\s*([\"']))(.*?)(?=\2)", re.I | re.S)


def squash(name):
    return re.sub(r"[^a-z0-9]", "", unquote(name).lower())


def json_unescape(raw):
    try:
        return json.loads(f'"{raw}"')
    except ValueError:
        return raw


class Redactor:
    def __init__(self, extra_names=(), keep=(), values=(), emails=False):
        self.extra = {squash(n) for n in extra_names}
        self.keep = {squash(n) for n in keep}
        self.emails = emails
        self.labels = {}            # real value -> placeholder
        self.counts = Counter()     # kind -> replacements
        self.warnings = []
        self.pattern = None
        self.variants = {}
        self.forced = set(values)
        for value in values:
            self.label(value, "custom")

    # -- naming ---------------------------------------------------------

    def sensitive(self, name, in_url=False):
        key = squash(name)
        if key in self.keep:
            return False
        if key in self.extra:
            return True
        if key in NOT_SECRET:
            return False
        return (key in NAME_EXACT or (in_url and key in URL_ONLY)
                or any(part in key for part in NAME_PARTS))

    def label(self, value, name):
        if value not in self.labels:
            safe = re.sub(r"[^A-Za-z0-9]+", "_", unquote(name)).strip("_")[:30] or "value"
            self.labels[value] = f"{PREFIX}{safe}_{len(self.labels) + 1}"
        return self.labels[value]

    def swap(self, raw, name, kind, decode=lambda v: v):
        if not raw or raw.startswith(PREFIX):
            return raw
        self.counts[kind] += 1
        return self.label(decode(raw), name)

    # -- structured parts -----------------------------------------------

    def cookie_pair(self, pair):
        name, eq, value = pair.partition("=")
        if not eq or squash(name) in self.keep:
            return pair
        return f"{name}={self.swap(value.strip(), name.strip(), 'cookie', unquote)}"

    def auth_value(self, value):
        scheme, space, rest = value.partition(" ")
        if not space:
            return self.swap(value, "authorization", "auth header")
        if scheme.lower() == "basic":
            try:
                password = base64.b64decode(rest).decode().partition(":")[2]
                if password:
                    self.label(password, "basic_password")
            except (binascii.Error, UnicodeDecodeError):
                pass
        return f"{scheme} {self.swap(rest, scheme, 'auth header')}"

    def header(self, item):
        name, value = item.get("name", ""), item.get("value")
        if not isinstance(value, str):
            return
        key = squash(name)
        if key in self.keep:
            return
        if key == "cookie":
            item["value"] = ";".join(self.cookie_pair(p) for p in value.split(";"))
        elif key == "setcookie":
            lines = []
            for line in value.split("\n"):      # browsers join several with newlines
                pair, semi, attrs = line.partition(";")
                lines.append(self.cookie_pair(pair) + semi + attrs)
            item["value"] = "\n".join(lines)
        elif key in AUTH_HEADERS:
            item["value"] = self.auth_value(value)
        elif self.sensitive(name):
            item["value"] = self.swap(value, name, "header")

    def message(self, msg):
        for item in msg.get("headers") or []:
            self.header(item)
        for item in msg.get("cookies") or []:
            if isinstance(item.get("value"), str) and squash(item.get("name", "")) not in self.keep:
                item["value"] = self.swap(item["value"], item.get("name", ""), "cookie", unquote)
        for item in msg.get("queryString") or []:
            if isinstance(item.get("value"), str) and self.sensitive(item.get("name", ""), True):
                item["value"] = self.swap(item["value"], item["name"], "url parameter", unquote)

        post = msg.get("postData") or {}
        for item in post.get("params") or []:
            if isinstance(item.get("value"), str) and self.sensitive(item.get("name", "")):
                item["value"] = self.swap(item["value"], item["name"], "body", unquote)
        if isinstance(post.get("text"), str) and "urlencoded" in (post.get("mimeType") or ""):
            post["text"] = FORM.sub(
                lambda m: self.named(m, "body", lambda v: unquote(v.replace("+", " "))), post["text"])

    # -- free text ------------------------------------------------------

    def named(self, match, kind, decode=lambda v: v, in_url=False):
        """Redact group 3 when group 2 is a sensitive name. Group 1 may hold both."""
        head, name, value = match.group(1), match.group(2), match.group(3)
        rest = match.group(0)[:len(match.group(0)) - len(value)]
        if not self.sensitive(name, in_url):
            return match.group(0)
        return (rest or head) + self.swap(value, name, kind, decode)

    def html_tag(self, match):
        tag = match.group(0)
        name = HTML_NAME.search(tag)
        if not name or not self.sensitive(name.group(1)):
            return tag
        return HTML_VALUE.sub(
            lambda m: m.group(1) + self.swap(m.group(3), name.group(1), "body", html.unescape), tag)

    def number(self, match):
        if not self.sensitive(match.group(2)):
            return match.group(0)
        self.counts["body"] += 1
        # quoted, so that the body stays valid JSON
        return f'{match.group(1)}"{self.label(match.group(3), match.group(2))}"'

    def scrub(self, text):
        text = USERINFO.sub(
            lambda m: m.group(1) + self.swap(m.group(2), "url_password", "url password", unquote), text)
        text = PARAM.sub(lambda m: self.named(m, "url parameter", unquote, True), text)
        if '"' in text:
            text = JSON_STRING.sub(lambda m: self.named(m, "body", json_unescape), text)
            text = JSON_NUMBER.sub(self.number, text)
            text = JSON_ESCAPED.sub(lambda m: self.named(m, "body"), text)
            text = MULTIPART.sub(lambda m: self.named(m, "body"), text)
        if "<" in text:
            text = HTML_TAG.sub(self.html_tag, text)
        text = JWT.sub(lambda m: self.swap(m.group(0), "jwt", "jwt"), text)
        if self.emails:
            text = EMAIL.sub(lambda m: self.swap(m.group(0), "email", "email"), text)
        return text

    def build_pattern(self):
        for value, label in self.labels.items():
            if len(value) < MIN_GLOBAL and value not in self.forced:
                continue
            for form in (value, quote(value, safe=""), quote(value),
                         json.dumps(value)[1:-1], html.escape(value)):
                self.variants.setdefault(form, label)
        if self.variants:
            ordered = sorted(self.variants, key=len, reverse=True)
            # placeholders match first, so a value like "password" can't break them
            self.pattern = re.compile("|".join([PLACEHOLDER] + [re.escape(v) for v in ordered]))

    def replace_known(self, text):
        def swap(match):
            if match.group(0) not in self.variants:
                return match.group(0)
            self.counts["repeated value"] += 1
            return self.variants[match.group(0)]
        return self.pattern.sub(swap, text) if self.pattern else text

    # -- whole file -----------------------------------------------------

    def walk(self, node, change):
        if isinstance(node, dict):
            return {k: self.walk(v, change) for k, v in node.items()}
        if isinstance(node, list):
            return [self.walk(v, change) for v in node]
        return change(node) if isinstance(node, str) else node

    def decode_bodies(self, entries):
        """Open base64 bodies that are text, so they get scanned too."""
        opened, binary = [], 0
        for entry in entries:
            content = (entry.get("response") or {}).get("content") or {}
            if content.get("encoding") != "base64" or not content.get("text"):
                continue
            try:
                content["text"] = base64.b64decode(content["text"]).decode("utf-8")
                opened.append(entry)
            except (binascii.Error, UnicodeDecodeError):
                binary += 1
        if binary:
            self.warnings.append(f"{binary} binary response bodies were not scanned, "
                                 "use --drop-bodies to remove them")
        return {id(e) for e in opened}

    def run(self, har):
        entries = har["log"]["entries"]
        opened = self.decode_bodies(entries)
        reencode = [i for i, e in enumerate(entries) if id(e) in opened]
        for entry in entries:
            self.message(entry.get("request") or {})
            self.message(entry.get("response") or {})
        har = self.walk(har, self.scrub)
        self.build_pattern()
        har = self.walk(har, self.replace_known)
        for i in reencode:
            content = har["log"]["entries"][i]["response"]["content"]
            content["text"] = base64.b64encode(content["text"].encode()).decode()
        return har


def host_matches(url, hosts):
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    return any(host == h or host.endswith("." + h) for h in hosts)


def filter_entries(har, hosts):
    log = har["log"]
    hosts = [h.lower().strip(".") for h in hosts]
    log["entries"] = [e for e in log["entries"]
                      if host_matches((e.get("request") or {}).get("url", ""), hosts)]
    used = {e.get("pageref") for e in log["entries"]}
    if "pages" in log:
        log["pages"] = [p for p in log["pages"] if p.get("id") in used]


def drop_bodies(har):
    for entry in har["log"]["entries"]:
        content = (entry.get("response") or {}).get("content") or {}
        content.pop("text", None)
        content.pop("encoding", None)


def load(path):
    with (sys.stdin if path == "-" else open(path, encoding="utf-8-sig")) as fh:
        har = json.load(fh)
    log = har.get("log") if isinstance(har, dict) else None
    if not isinstance(log, dict) or not isinstance(log.get("entries"), list):
        raise ValueError("not a HAR file (no log.entries list)")
    return har


def default_output(path):
    if path == "-":
        return "-"
    base, ext = os.path.splitext(path)
    return f"{base}.redacted{ext or '.har'}"


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Remove session secrets from a HAR file before sharing it.")
    ap.add_argument("har", help="HAR file, or - for stdin")
    ap.add_argument("-o", "--output", help="output file, or - for stdout (default: NAME.redacted.har)")
    ap.add_argument("-f", "--force", action="store_true", help="overwrite the output file")
    ap.add_argument("--host", action="append", default=[], metavar="HOST",
                    help="keep only requests to this host and its subdomains (repeatable)")
    ap.add_argument("-n", "--name", action="append", default=[], metavar="NAME",
                    help="also redact this header, parameter or JSON key (repeatable)")
    ap.add_argument("--keep", action="append", default=[], metavar="NAME",
                    help="never redact by this name (repeatable)")
    ap.add_argument("--values-file", metavar="FILE",
                    help="also redact these exact values, one per line")
    ap.add_argument("--emails", action="store_true", help="also redact email addresses")
    ap.add_argument("--drop-bodies", action="store_true", help="remove all response bodies")
    ap.add_argument("--check", action="store_true",
                    help="write nothing, exit 1 if the file still holds secrets")
    args = ap.parse_args(argv)

    try:
        values = []
        if args.values_file:
            with open(args.values_file, encoding="utf-8") as fh:
                values = [line.strip() for line in fh if line.strip()]
        har = load(args.har)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    output = args.output or default_output(args.har)
    if not args.check and output != "-" and os.path.exists(output):
        if args.har != "-" and os.path.samefile(output, args.har):
            print("error: refusing to overwrite the original HAR", file=sys.stderr)
            return 2
        if not args.force:
            print(f"error: {output} exists, use -f to overwrite", file=sys.stderr)
            return 2

    if args.host:
        filter_entries(har, args.host)
    if args.drop_bodies:
        drop_bodies(har)
    redactor = Redactor(args.name, args.keep, values, args.emails)
    har = redactor.run(har)
    total = sum(redactor.counts.values())

    if not args.check:
        text = json.dumps(har, indent=2, ensure_ascii=False) + "\n"
        try:
            if output == "-":
                sys.stdout.write(text)
            else:
                with open(output, "w", encoding="utf-8") as fh:
                    fh.write(text)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    verb = "found" if args.check else "redacted"
    print(f"{len(har['log']['entries'])} requests, {total} values {verb}", file=sys.stderr)
    for kind, count in redactor.counts.most_common():
        print(f"  {kind:<15} {count}", file=sys.stderr)
    for warning in redactor.warnings:
        print(f"note: {warning}", file=sys.stderr)
    if not args.check and output != "-":
        print(f"saved to {output}", file=sys.stderr)
    return 1 if args.check and total else 0


if __name__ == "__main__":
    sys.exit(main())
