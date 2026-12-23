#!/usr/bin/env python3
"""cert-watch: warn about TLS certificates before they expire.

Makes one normal TLS handshake per host and reads the certificate.
"""
import argparse
import json
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor


def parse_target(text):
    """'host', 'host:port', '[v6]:port' or a URL -> (host, port)."""
    text = text.strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port = rest.lstrip(":")
    elif text.count(":") == 1:
        host, port = text.split(":")
    else:
        host, port = text, ""
    if not host:
        raise ValueError("empty host")
    number = int(port) if port else 443
    if not 0 < number < 65536:
        raise ValueError("port out of range")
    return host, number


def grade(cert, now=None, warn=30, crit=7):
    """Turn the dict from getpeercert() into (severity, days_left, message)."""
    now = time.time() if now is None else now
    days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - now) // 86400)
    if days < 0:
        return "HIGH", days, f"expired {-days} day(s) ago"
    message = f"expires in {days} day(s)"
    if days <= crit:
        return "HIGH", days, message
    if days <= warn:
        return "MEDIUM", days, message
    return "OK", days, message


def issuer_name(cert):
    fields = {k: v for rdn in cert.get("issuer", ()) for k, v in rdn}
    return fields.get("organizationName") or fields.get("commonName") or "unknown"


def check(target, timeout=8, warn=30, crit=7):
    result = {"target": target}
    try:
        host, port = parse_target(target)
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                cert, version = tls.getpeercert(), tls.version()
    except ssl.SSLCertVerificationError as err:
        # Python hides the details of a rejected certificate, but not the reason.
        result.update(severity="HIGH", message=f"certificate rejected: {err.verify_message}")
        return result
    except (OSError, ValueError) as err:
        result.update(severity="ERROR", message=str(err))
        return result
    severity, days, message = grade(cert, warn=warn, crit=crit)
    result.update(severity=severity, message=message, days_left=days, tls=version,
                  not_after=cert["notAfter"], issuer=issuer_name(cert),
                  names=[v for k, v in cert.get("subjectAltName", ()) if k == "DNS"])
    return result


def main(argv=None):
    ap = argparse.ArgumentParser(description="Warn about TLS certificates before they expire.")
    ap.add_argument("targets", nargs="*", help="host, host:port or URL")
    ap.add_argument("-l", "--list", help="file with one target per line, - for stdin")
    ap.add_argument("-w", "--warn", type=int, default=30, help="MEDIUM at this many days (default 30)")
    ap.add_argument("-c", "--crit", type=int, default=7, help="HIGH at this many days (default 7)")
    ap.add_argument("-t", "--threads", type=int, default=5)
    ap.add_argument("--timeout", type=float, default=8)
    ap.add_argument("--json", action="store_true", help="JSON lines output")
    args = ap.parse_args(argv)
    targets = list(args.targets)
    if args.list:
        try:
            with (sys.stdin if args.list == "-" else open(args.list, encoding="utf-8")) as fh:
                targets += [x.strip() for x in fh if x.strip() and not x.startswith("#")]
        except OSError as err:
            ap.error(str(err))
    if not targets:
        ap.error("give a host or -l FILE")
    with ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
        results = list(pool.map(lambda t: check(t, args.timeout, args.warn, args.crit),
                                dict.fromkeys(targets)))
    results.sort(key=lambda r: r.get("days_left", -1))
    for r in results:
        if args.json:
            print(json.dumps(r))
        else:
            extra = f"  ({r['issuer']}, {r['tls']})" if "issuer" in r else ""
            print(f"[{r['severity']}] {r['target']}  {r['message']}{extra}")
    return 1 if any(r["severity"] in ("HIGH", "ERROR") for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
