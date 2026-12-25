#!/usr/bin/env python3
"""id-triage: work out how guessable the object IDs in an application are.

Fully offline. Reads IDs (or URLs containing them), names the format, decodes
whatever is embedded (time, MAC address, counter) and rates how predictable
the next one is.

For authorized security testing only.
"""
import argparse
import base64
import binascii
import functools
import hashlib
import json
import re
import statistics
import sys
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, unquote, urlsplit

LEVELS = ["HIGH", "MEDIUM", "LOW", "UNKNOWN"]
COLORS = {"HIGH": "\033[31m", "MEDIUM": "\033[33m", "LOW": "\033[32m", "UNKNOWN": "\033[90m"}

UUID_EPOCH_OFFSET = 0x01B21DD213814000  # 100ns ticks from 1582-10-15 to 1970-01-01
SNOWFLAKE_EPOCHS = {"Twitter/X": 1288834974657, "Discord": 1420070400000}
KSUID_EPOCH = 1400000000
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
HASH_NAMES = {32: "md5", 40: "sha1", 64: "sha256"}
NAMESPACES = {
    "DNS": uuid.NAMESPACE_DNS,
    "URL": uuid.NAMESPACE_URL,
    "OID": uuid.NAMESPACE_OID,
    "X500": uuid.NAMESPACE_X500,
}
UUID_RE = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
MAX_DEPTH = 3


def result(fmt, level, note, **details):
    return {"format": fmt, "level": level, "note": note, "details": details}


def plausible_time(seconds, start_year=2005):
    """Return an ISO time if it is a believable creation date, else None."""
    try:
        when = datetime.fromtimestamp(seconds, timezone.utc)
    except (OverflowError, ValueError, OSError):
        return None
    if when.year < start_year or when > datetime.now(timezone.utc) + timedelta(days=366):
        return None
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def decode_digits(value, alphabet):
    number = 0
    for char in value:
        number = number * len(alphabet) + alphabet.index(char)
    return number


# --- hashes and name-based UUIDs of small integers ---------------------------

@functools.lru_cache(maxsize=None)
def hashed_ints(algorithm, limit):
    return {hashlib.new(algorithm, str(n).encode()).hexdigest(): n for n in range(limit + 1)}


@functools.lru_cache(maxsize=None)
def named_uuid_ints(version, limit):
    algorithm = {3: "md5", 5: "sha1"}[version]
    table = {}
    for label, namespace in NAMESPACES.items():
        for n in range(limit + 1):
            digest = hashlib.new(algorithm, namespace.bytes + str(n).encode()).digest()[:16]
            table[uuid.UUID(bytes=digest, version=version).int] = (label, n)
    return table


# --- one function per family -------------------------------------------------

def check_integer(value):
    number = int(value)
    length = len(value)
    if length == 10 and number >= 10**9 and plausible_time(number, 2001):
        return result("unix timestamp (s)", "HIGH", "Creation time used as an ID, trivial to enumerate.",
                      time=plausible_time(number, 2001), value=number)
    if length == 13 and plausible_time(number / 1000, 2001):
        return result("unix timestamp (ms)", "HIGH",
                      "Creation time used as an ID, 1000 candidates per second.",
                      time=plausible_time(number / 1000, 2001), value=number)
    if 17 <= length <= 19 and number < 2**63:
        times = {}
        for name, epoch in SNOWFLAKE_EPOCHS.items():
            when = plausible_time(((number >> 22) + epoch) / 1000)
            if when:
                times[name] = when
        if times:
            return result("snowflake", "MEDIUM",
                          "Probably a snowflake: time, worker and sequence, no secret randomness. "
                          "The date depends on which epoch the app uses.",
                          time_by_epoch=times, worker=(number >> 12) & 0x3FF,
                          sequence=number & 0xFFF, value=number)
    if length <= 9:
        return result("integer", "HIGH", "Small number, try the neighbours with a second test account.",
                      value=number)
    return result("large integer", "UNKNOWN",
                  "Could be random or a counter. Create a few objects in a row and compare.",
                  value=number)


def check_uuid(value, limit):
    parsed = uuid.UUID(value)
    if parsed.int in (0, 2**128 - 1):
        return result("UUID nil/max", "HIGH", "Constant placeholder UUID, try it as a default object ID.")
    if parsed.variant != uuid.RFC_4122:
        return result("UUID (non-standard)", "UNKNOWN", "Not an RFC 9562 variant, may be custom built.")
    version = parsed.version

    if version in (1, 6):
        if version == 1:
            ticks = parsed.time
        else:
            ticks = ((parsed.int >> 80) << 12) | ((parsed.int >> 64) & 0xFFF)
        when = plausible_time((ticks - UUID_EPOCH_OFFSET) / 1e7, 1990)
        node = parsed.node
        mac = ":".join(f"{node:012x}"[i:i + 2] for i in range(0, 12, 2))
        random_node = bool((node >> 40) & 1)
        return result(f"UUIDv{version}", "MEDIUM",
                      "Time based. IDs made just before and after a target narrow it to a "
                      "countable range (sandwich attack).",
                      time=when or "implausible", node=mac,
                      node_type="random" if random_node else "looks like a real MAC address",
                      clock_seq=parsed.clock_seq, ticks=ticks)
    if version in (3, 5):
        hit = named_uuid_ints(version, limit).get(parsed.int)
        if hit:
            return result(f"UUIDv{version}", "HIGH",
                          f"This is just the number {hit[1]} hashed in the {hit[0]} namespace. "
                          "Every other ID can be computed.", namespace=hit[0], value=hit[1])
        return result(f"UUIDv{version}", "MEDIUM",
                      "Hash of a name, not random. Same input gives the same ID, so look for the "
                      "namespace and the input (email, username, number).")
    if version == 7:
        return result("UUIDv7", "LOW", "Leaks the creation time, the rest should be random.",
                      time=plausible_time((parsed.int >> 80) / 1000) or "implausible")
    if version == 4:
        return result("UUIDv4", "LOW", "Random. Look for places where the app leaks other users' IDs.")
    return result(f"UUIDv{version}", "UNKNOWN", "Vendor-specific or unusual version.")


def check_hex(value, limit):
    value = value.lower()
    if len(value) == 24:
        seconds = int(value[:8], 16)
        when = plausible_time(seconds)
        if when:
            return result("MongoDB ObjectId", "MEDIUM",
                          "Time + per-process value + counter. From one known ID, nearby ones "
                          "need only a time and counter guess.",
                          time=when, process=value[8:18], counter=int(value[18:], 16))
        return None
    if len(value) not in HASH_NAMES:
        return None
    algorithm = HASH_NAMES[len(value)]
    number = hashed_ints(algorithm, limit).get(value)
    if number is not None:
        return result(f"{algorithm} of an integer", "HIGH",
                      f"This is just {algorithm}({number}). Every other ID can be computed.",
                      value=number)
    if len(value) == 32:
        found = check_uuid(value, limit)
        timed = found["details"].get("time", "implausible") != "implausible"
        if found["format"] in ("UUIDv4", "UUID nil/max") or timed or found["level"] == "HIGH":
            return found
    return result(f"{algorithm}-length hex", "UNKNOWN",
                  f"Not {algorithm} of a number up to {limit}. Try your own email, username "
                  "and user ID as the input.")


def check_ulid(value):
    number = decode_digits(value.upper(), CROCKFORD)
    when = plausible_time((number >> 80) / 1000, 2015)
    if when:
        return result("ULID", "LOW", "Leaks the creation time. Some libraries only add 1 to the random "
                      "part within the same millisecond, so compare IDs made in a burst.", time=when)
    return None


def check_ksuid(value):
    number = decode_digits(value, BASE62)
    if number >= 2**160:
        return None
    when = plausible_time((number >> 128) + KSUID_EPOCH, 2014)
    if when:
        return result("KSUID", "LOW", "Leaks the creation time, the rest should be random.", time=when)
    return None


def unwrap_base64(value):
    """Decode base64/base64url to printable ASCII text, or return None."""
    body = value.rstrip("=")
    if len(body) < 4 or not re.fullmatch(r"[A-Za-z0-9+/_-]+", body):
        return None
    body = body.replace("-", "+").replace("_", "/")
    try:
        text = base64.b64decode(body + "=" * (-len(body) % 4), validate=True).decode("ascii")
    except (binascii.Error, ValueError):
        return None
    return text if text.isprintable() else None


def classify(value, limit=100000, separators=":/_-=#", depth=0):
    """Return a result dict for a single ID, or None if nothing matches."""
    value = value.strip()
    if not value or len(value) > 512:
        return None
    if re.fullmatch(r"[0-9]{1,40}", value):
        return check_integer(value)
    if UUID_RE.fullmatch(value):
        return check_uuid(value, limit)
    found = None
    if re.fullmatch(r"[0-9a-fA-F]+", value):
        found = check_hex(value, limit)
    if not found and re.fullmatch(rf"[0-7][{CROCKFORD}]{{25}}", value, re.I | re.A):
        found = check_ulid(value)
    if not found and re.fullmatch(r"[0-9A-Za-z]{27}", value):
        found = check_ksuid(value)
    if found or depth >= MAX_DEPTH:
        return found

    text = unwrap_base64(value)
    if text:
        inner = classify(text, limit, depth=depth + 1)
        if inner:
            inner["details"].setdefault("decoded", text)
            inner["format"] = f"base64 > {inner['format']}"
            return inner

    # prefixed IDs such as usr_123, INV-00042 or User:7
    if value[0].isalpha():
        for match in re.finditer(f"[{re.escape(separators)}]", value):
            inner = classify(value[match.end():], limit, separators, MAX_DEPTH)
            if inner:
                inner["details"].setdefault("prefix", value[:match.end()])
                return inner
    return None


# --- input -------------------------------------------------------------------

def ids_from_url(url, limit):
    """Yield (id, location, result) for path segments and query values that look like IDs."""
    parts = urlsplit(url)
    candidates = [(unquote(seg), "path") for seg in parts.path.split("/") if seg]
    candidates += [(val, f"?{key}=") for key, val in parse_qsl(parts.query)]
    for value, where in candidates:
        # only "_" and ":" prefixes here, or every "top-10" slug becomes a finding
        found = classify(value, limit, separators="_:")
        if found:
            yield value, where, found


def analyse(lines, limit=100000):
    """Classify every line once, keeping input order."""
    seen, findings = set(), []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if re.match(r"https?://", line, re.I):
            try:
                items = list(ids_from_url(line, limit))
            except ValueError:
                print(f"[!] skipping malformed URL: {line}", file=sys.stderr)
                continue
        else:
            found = classify(line, limit) or result("unrecognised", "UNKNOWN", "No known ID format matched.")
            items = [(line, None, found)]
        for value, where, found in items:
            if (value, where) in seen:
                continue
            seen.add((value, where))
            findings.append({"id": value, "where": where, **found})
    return findings


# --- comparing several IDs ---------------------------------------------------

def compare(findings):
    """Look at IDs of the same format together and describe the pattern between them."""
    groups = {}
    for item in findings:
        key = (item["format"], item["details"].get("prefix"), item["where"])
        groups.setdefault(key, []).append(item)

    notes = []
    for (fmt, prefix, where), items in groups.items():
        label = " ".join(filter(None, [fmt, prefix, where]))
        details = [item["details"] for item in items]
        if all("value" in d for d in details):
            numbers = sorted({d["value"] for d in details})
            if len(numbers) > 1:
                gaps = [b - a for a, b in zip(numbers, numbers[1:])]
                notes.append(f"{label}: {len(numbers)} IDs from {numbers[0]} to {numbers[-1]}, "
                             f"smallest gap {min(gaps)}, median gap {statistics.median(gaps):g}")
        elif all("ticks" in d for d in details):
            sources = {}
            for d in details:
                sources.setdefault((d["node"], d["clock_seq"]), set()).add(d["ticks"])
            for (node, _), ticks in sources.items():
                if len(ticks) > 1:
                    span = max(ticks) - min(ticks)
                    notes.append(f"{label}: {len(ticks)} IDs from the same generator ({node}), "
                                 f"{span} possible values between first and last")
        elif all("counter" in d for d in details):
            processes = {}
            for d in details:
                processes.setdefault(d["process"], set()).add(d["counter"])
            for process, counters in processes.items():
                if len(counters) > 1:
                    notes.append(f"{label}: {len(counters)} IDs from the same process ({process}), "
                                 f"counter moved by {max(counters) - min(counters)}")
    return notes


# --- output ------------------------------------------------------------------

def print_text(findings, notes, color):
    for item in sorted(findings, key=lambda f: LEVELS.index(f["level"])):
        tag = f"[{item['level']}]"
        if color:
            tag = f"{COLORS[item['level']]}{tag}\033[0m"
        where = f"  (in {item['where']})" if item["where"] else ""
        print(f"{tag} {item['id']}{where}")
        print(f"    {item['format']}: {item['note']}")
        shown = {k: v for k, v in item["details"].items() if k != "ticks"}
        if shown:
            print("    " + ", ".join(f"{k}={v}" for k, v in shown.items()))
    if notes:
        print("\nPatterns between IDs:")
        for note in notes:
            print(f"  - {note}")
    counts = ", ".join(f"{sum(f['level'] == lv for f in findings)} {lv.lower()}" for lv in LEVELS)
    print(f"\n{len(findings)} IDs: {counts}")


def non_negative(text):
    number = int(text)
    if number < 0:
        raise argparse.ArgumentTypeError("must be 0 or more")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description="Rate how guessable object IDs are (offline).")
    parser.add_argument("ids", nargs="*", help="IDs or http(s) URLs")
    parser.add_argument("-l", "--list", metavar="FILE", help="file with one ID or URL per line, - for stdin")
    parser.add_argument("--max-int", type=non_negative, default=100000, metavar="N",
                        help="largest number to try behind hashes and UUIDv3/v5 (default 100000)")
    parser.add_argument("--json", action="store_true", help="print one JSON document")
    parser.add_argument("--no-color", action="store_true")
    args = parser.parse_args(argv)

    lines = list(args.ids)
    if args.list == "-":
        lines += sys.stdin.read().splitlines()
    elif args.list:
        try:
            with open(args.list, encoding="utf-8", errors="replace") as handle:
                lines += handle.read().splitlines()
        except OSError as error:
            parser.error(str(error))
    if not lines:
        parser.error("give at least one ID or URL, or use -l")

    findings = analyse(lines, args.max_int)
    notes = compare(findings)
    if args.json:
        print(json.dumps({"findings": findings, "patterns": notes}, indent=2))
    else:
        print_text(findings, notes, sys.stdout.isatty() and not args.no_color)
    return 1 if any(f["level"] == "HIGH" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
