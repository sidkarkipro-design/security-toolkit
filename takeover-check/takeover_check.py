#!/usr/bin/env python3
"""
takeover-check - find subdomain takeover candidates.

For each subdomain it asks a DNS resolver for the full CNAME chain (raw DNS
over UDP, so a dangling CNAME is still visible even when the target is
NXDOMAIN), matches the chain against known third-party services and, where
needed, grabs the HTTP response and looks for the service's "unclaimed"
fingerprint.

It only reads DNS and fetches one page per host. It never claims anything.
Only point this at targets you are authorized to test.
"""

import argparse
import concurrent.futures as cf
import json
import random
import re
import socket
import ssl
import struct
import sys
import urllib.error
import urllib.request

UA = "takeover-check/1.0 (+authorized security testing)"

RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
QTYPE_A, QTYPE_CNAME = 1, 5

# (service, cname regex, body fingerprint or None, nxdomain_is_takeover, note)
# Sources: my own testing + the community list at github.com/EdOverflow/can-i-take-over-xyz.
# Services marked "edge" in that list are reported as MEDIUM, not HIGH.
FINGERPRINTS = [
    ("GitHub Pages", r"\.github\.io$", r"There isn't a GitHub Pages site here", False, "claim the repo/org name"),
    ("Heroku", r"\.(herokuapp|herokudns)\.com$", r"No such app|herokucdn\.com/error-pages/no-such-app", False, "edge"),
    ("AWS S3", r"\.s3[.-]([a-z0-9-]+\.)?amazonaws\.com$|\.s3-website[.-]", r"NoSuchBucket|The specified bucket does not exist", False, "create the bucket with the same name"),
    ("AWS Elastic Beanstalk", r"\.elasticbeanstalk\.com$", None, True, "the env name may be free"),
    ("Azure", r"\.(cloudapp\.net|cloudapp\.azure\.com|azurewebsites\.net|trafficmanager\.net|blob\.core\.windows\.net|azure-api\.net|azureedge\.net|azurefd\.net|azurecontainer\.io|azurehdinsight\.net|database\.windows\.net|servicebus\.windows\.net|search\.windows\.net|redis\.cache\.windows\.net)$", None, True, "the resource name may be free to register"),
    ("Bitbucket", r"\.bitbucket\.io$", r"Repository not found", False, ""),
    ("Ghost", r"\.ghost\.io$", r"Site unavailable\.|Failed to resolve DNS path for this host", False, ""),
    ("Help Scout", r"\.helpscoutdocs\.com$", r"No settings were found for this company", False, ""),
    ("Pantheon", r"\.pantheonsite\.io$", r"404 error unknown site!", False, ""),
    ("Readme.io", r"\.readme\.io$", r"The creators of this project are still working on making everything perfect", False, ""),
    ("Shopify", r"\.myshopify\.com$", r"Sorry, this shop is currently unavailable", False, "edge"),
    ("Strikingly", r"\.strikinglydns\.com$", r"PAGE NOT FOUND\.", False, ""),
    ("Surge.sh", r"\.surge\.sh$", r"project not found", False, ""),
    ("Tumblr", r"domains\.tumblr\.com$", r"Whatever you were looking for doesn't currently exist at this address", False, "edge"),
    ("Agile CRM", r"\.agilecrm\.com$", r"Sorry, this page is no longer available\.", False, ""),
    ("Cargo", r"\.cargocollective\.com$", r"If you're moving your domain away from Cargo", False, ""),
    ("Netlify", r"\.netlify\.(app|com)$", r"Not Found - Request ID", False, "edge"),
    ("Fastly", r"\.fastly\.net$", r"Fastly error: unknown domain", False, "edge"),
    ("Webflow", r"proxy(-ssl)?\.webflow\.com$", r"The page you are looking for doesn't exist or has been moved", False, "edge"),
    ("WordPress.com", r"\.wordpress\.com$", r"Do you want to register", False, ""),
    ("Unbounce", r"\.unbouncepages\.com$", r"The requested URL was not found on this server", False, "edge"),
]
FINGERPRINTS = [(n, re.compile(c, re.I), re.compile(b, re.I) if b else None, nx, note)
                for n, c, b, nx, note in FINGERPRINTS]

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3, "OK": 4}


# ---------------------------------------------------------------- DNS (stdlib)

def build_query(name, qtype, qid):
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # RD set
    qname = b"".join(bytes([len(p)]) + p.encode("idna") for p in name.strip(".").split(".") if p)
    return header + qname + b"\x00" + struct.pack(">HH", qtype, 1)


def _read_name(data, off):
    labels, jumped, end, hops = [], False, off, 0
    while True:
        if off >= len(data) or hops > 50:
            raise ValueError("bad name in DNS response")
        ln = data[off]
        if ln & 0xC0 == 0xC0:                      # compression pointer
            ptr = struct.unpack(">H", data[off:off + 2])[0] & 0x3FFF
            if not jumped:
                end = off + 2
            off, jumped, hops = ptr, True, hops + 1
            continue
        if ln == 0:
            if not jumped:
                end = off + 1
            return ".".join(labels).lower(), end
        labels.append(data[off + 1:off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln


def parse_response(data, qid=None):
    """Return {'rcode': str, 'answers': [(owner, type, value)]}."""
    if len(data) < 12:
        raise ValueError("short DNS response")
    rid, flags, qd, an, _, _ = struct.unpack(">HHHHHH", data[:12])
    if qid is not None and rid != qid:
        raise ValueError("DNS id mismatch")
    off = 12
    for _ in range(qd):
        _, off = _read_name(data, off)
        off += 4
    answers = []
    for _ in range(an):
        owner, off = _read_name(data, off)
        rtype, _, _, rdlen = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        if rtype == QTYPE_A and rdlen == 4:
            answers.append((owner, "A", socket.inet_ntoa(rdata)))
        elif rtype == QTYPE_CNAME:
            answers.append((owner, "CNAME", _read_name(data, off)[0]))
        off += rdlen
    return {"rcode": RCODES.get(flags & 0x000F, str(flags & 0x000F)), "answers": answers}


def dns_query(name, server, port=53, timeout=3.0, qtype=QTYPE_A, retries=1):
    qid = random.randint(0, 0xFFFF)
    pkt = build_query(name, qtype, qid)
    last = None
    for _ in range(retries + 1):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            try:
                s.sendto(pkt, (server, port))
                data, _ = s.recvfrom(4096)
                return parse_response(data, qid)
            except (socket.timeout, OSError, ValueError) as e:
                last = e
    raise TimeoutError(f"no DNS answer for {name} from {server}: {last}")


def system_resolver():
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver" and ":" not in parts[1]:
                    return parts[1]
    except OSError:
        pass
    return "1.1.1.1"


def resolve_chain(host, server, port=53, timeout=3.0):
    """Follow the CNAME chain for host. Returns (rcode, [cnames], [ips])."""
    resp = dns_query(host, server, port, timeout)
    cmap = {o: v for o, t, v in resp["answers"] if t == "CNAME"}
    chain, cur = [], host.lower().strip(".")
    while cur in cmap and len(chain) < 15:
        cur = cmap[cur]
        chain.append(cur)
    ips = [v for o, t, v in resp["answers"] if t == "A"]
    return resp["rcode"], chain, ips


# ---------------------------------------------------------------- HTTP

def fetch_body(url, timeout=8.0, max_bytes=200_000):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    ctx = ssl._create_unverified_context()  # takeover pages rarely have a valid cert for the host
    try:
        resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        return resp.status, resp.read(max_bytes).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(max_bytes).decode("utf-8", "replace")


def default_fetch(host, timeout):
    for scheme in ("https", "http"):
        try:
            return fetch_body(f"{scheme}://{host}/", timeout)
        except Exception:
            continue
    return None, ""


# ---------------------------------------------------------------- logic

def match_service(chain):
    for target in chain:
        for name, cre, body, nx, note in FINGERPRINTS:
            if cre.search(target):
                return {"service": name, "target": target, "body": body, "nx": nx, "note": note}
    return None


def check_host(host, server, port=53, timeout=3.0, http_timeout=8.0, fetch=default_fetch):
    host = host.strip().lower().strip(".")
    res = {"host": host, "severity": "OK", "reason": "", "cnames": [], "ips": [], "service": None}
    try:
        rcode, chain, ips = resolve_chain(host, server, port, timeout)
    except Exception as e:
        res.update(severity="INFO", reason=f"dns error: {e}")
        return res
    res.update(rcode=rcode, cnames=chain, ips=ips)

    if rcode in ("SERVFAIL", "REFUSED") and not chain:
        res.update(severity="LOW", reason=f"{rcode} on lookup: check NS delegation for a dangling zone")
        return res

    svc = match_service(chain)
    dangling = bool(chain) and rcode == "NXDOMAIN"

    if svc:
        res["service"] = svc["service"]
        edge = svc["note"] == "edge"
        if dangling and svc["nx"]:
            res.update(severity="HIGH", reason=f"CNAME to {svc['target']} is NXDOMAIN ({svc['note']})")
            return res
        if svc["body"] and not dangling:
            status, body = fetch(host, http_timeout)
            res["http_status"] = status
            if body and svc["body"].search(body):
                res.update(severity="MEDIUM" if edge else "HIGH",
                           reason=f"{svc['service']} unclaimed fingerprint matched"
                                  + (" (edge case, verify manually)" if edge else ""))
                return res
        if dangling:
            res.update(severity="MEDIUM", reason=f"CNAME to {svc['target']} is NXDOMAIN")
            return res
        res.update(severity="INFO", reason=f"points at {svc['service']}, no takeover fingerprint")
        return res

    if dangling:
        res.update(severity="MEDIUM",
                   reason=f"dangling CNAME -> {chain[-1]} (NXDOMAIN): check if that domain is registrable")
    return res


# ---------------------------------------------------------------- CLI

COLORS = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[94m", "INFO": "\033[90m", "OK": "\033[92m"}


def fmt(r, color):
    sev = r["severity"]
    tag = f"{COLORS[sev]}[{sev}]\033[0m" if color else f"[{sev}]"
    chain = " -> ".join([r["host"]] + r["cnames"])
    extra = f"  ({r['reason']})" if r["reason"] else ""
    return f"{tag} {chain}{extra}"


def read_targets(args):
    hosts = list(args.host)
    if args.list:
        fh = sys.stdin if args.list == "-" else open(args.list)
        hosts += [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    # accept URLs too (httpx output etc.)
    clean = []
    for h in hosts:
        h = re.sub(r"^[a-z]+://", "", h, flags=re.I).split("/")[0].split(":")[0].lower().strip(".")
        if h and h not in clean:
            clean.append(h)
    return clean


def main(argv=None):
    ap = argparse.ArgumentParser(description="Find subdomain takeover candidates (dangling CNAMEs + service fingerprints).")
    ap.add_argument("host", nargs="*", help="subdomain(s) to check")
    ap.add_argument("-l", "--list", help="file with one host per line ('-' for stdin)")
    ap.add_argument("-r", "--resolver", default=None, help="DNS server IP (default: from /etc/resolv.conf)")
    ap.add_argument("--resolver-port", type=int, default=53)
    ap.add_argument("-t", "--threads", type=int, default=10)
    ap.add_argument("--timeout", type=float, default=3, help="DNS timeout (s)")
    ap.add_argument("--http-timeout", type=float, default=8)
    ap.add_argument("--all", action="store_true", help="also print OK/INFO results")
    ap.add_argument("--json", action="store_true", help="output JSON lines")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args(argv)

    hosts = read_targets(args)
    if not hosts:
        ap.error("give at least one host or -l file")
    server = args.resolver or system_resolver()
    color = sys.stdout.isatty() and not args.no_color

    worst = 4
    with cf.ThreadPoolExecutor(max_workers=max(1, min(args.threads, 50))) as ex:
        futs = [ex.submit(check_host, h, server, args.resolver_port, args.timeout, args.http_timeout) for h in hosts]
        for f in cf.as_completed(futs):
            r = f.result()
            worst = min(worst, SEVERITY_ORDER[r["severity"]])
            if not args.all and r["severity"] in ("OK", "INFO"):
                continue
            print(json.dumps(r) if args.json else fmt(r, color), flush=True)
    return 1 if worst == 0 else 0


if __name__ == "__main__":
    sys.exit(main())
