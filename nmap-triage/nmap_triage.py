#!/usr/bin/env python3
"""nmap-triage: turn Nmap XML output into a prioritized, readable report.

Parses one or more `nmap -oX` files, merges them per host, flags services that
are usually worth a closer look, and prints a terminal summary, Markdown, CSV or
JSON lines. Can also diff two scans to show what opened or closed.

Offline only: it reads files, it never sends a packet.
"""
import argparse
import csv
import json
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field, asdict

# (port or None, service-name substring or None, severity, note)
# Matched in order; first hit wins per open port.
RULES = [
    (None, "telnet", "HIGH", "cleartext remote login"),
    (23, None, "HIGH", "telnet port open"),
    (6379, None, "HIGH", "Redis, often unauthenticated"),
    (11211, None, "HIGH", "Memcached exposed"),
    (9200, None, "HIGH", "Elasticsearch HTTP API"),
    (27017, None, "HIGH", "MongoDB, check for no-auth"),
    (2375, None, "HIGH", "Docker API without TLS"),
    (5984, None, "HIGH", "CouchDB, check /_all_dbs"),
    (10250, None, "HIGH", "Kubelet API"),
    (2379, None, "HIGH", "etcd client API"),
    (None, "vnc", "HIGH", "VNC, check for no-auth"),
    (3389, None, "MEDIUM", "RDP exposed"),
    (445, None, "MEDIUM", "SMB, check signing and null sessions"),
    (139, None, "MEDIUM", "NetBIOS session service"),
    (None, "ldap", "MEDIUM", "LDAP, check anonymous bind"),
    (1433, None, "MEDIUM", "MSSQL exposed"),
    (3306, None, "MEDIUM", "MySQL exposed"),
    (5432, None, "MEDIUM", "PostgreSQL exposed"),
    (1521, None, "MEDIUM", "Oracle TNS listener"),
    (5985, None, "MEDIUM", "WinRM over HTTP"),
    (5986, None, "MEDIUM", "WinRM over HTTPS"),
    (161, None, "MEDIUM", "SNMP, try default communities"),
    (None, "snmp", "MEDIUM", "SNMP, try default communities"),
    (None, "rpcbind", "MEDIUM", "RPC portmapper, look for NFS"),
    (2049, None, "MEDIUM", "NFS, check showmount -e"),
    (None, "ftp", "LOW", "FTP, check anonymous login"),
    (None, "http-proxy", "LOW", "HTTP proxy, check for open proxy"),
    (None, "http", "INFO", "web service"),
    (None, "ssh", "INFO", "SSH"),
]

# Script output substrings that bump a port to HIGH regardless of the rule above.
SCRIPT_FLAGS = [
    ("ftp-anon", "Anonymous FTP login allowed", "anonymous FTP login allowed"),
    ("smb2-security-mode", "not required", "SMB signing not required"),
    ("smb-security-mode", "message_signing: disabled", "SMB signing disabled"),
    ("http-title", "Index of /", "directory listing"),
    ("sslv2", "SSLv2 supported", "SSLv2 enabled"),
    ("ssl-enum-ciphers", "SSLv3", "SSLv3 enabled"),
    ("ssl-enum-ciphers", "TLSv1.0", "TLS 1.0 enabled"),
    ("mysql-empty-password", "has empty password", "MySQL account with empty password"),
    ("redis-info", "Version", "Redis answers INFO without auth"),
    ("mongodb-databases", "databases", "MongoDB lists databases without auth"),
]

SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3, "": 4}
COLORS = {"HIGH": "\033[31m", "MEDIUM": "\033[33m", "LOW": "\033[36m", "INFO": "\033[2m"}
RESET = "\033[0m"


@dataclass
class Port:
    host: str
    hostname: str
    port: int
    proto: str
    service: str = ""
    product: str = ""
    tunnel: str = ""
    severity: str = ""
    notes: list = field(default_factory=list)

    @property
    def key(self):
        return (self.host, self.port, self.proto)


def parse_file(path):
    """Return a list of open Port objects from one Nmap XML file."""
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        raise ValueError(f"{path}: not valid XML ({exc})") from None
    if root.tag != "nmaprun":
        raise ValueError(f"{path}: not an Nmap XML file (root is <{root.tag}>)")

    ports = []
    for h in root.iter("host"):
        status = h.find("status")
        if status is not None and status.get("state") != "up":
            continue
        addr = ""
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr", "")
                break
        hn = h.find("hostnames/hostname")
        hostname = hn.get("name", "") if hn is not None else ""
        for p in h.findall("ports/port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = p.find("service")
            name = product = tunnel = ""
            if svc is not None:
                name = svc.get("name", "")
                tunnel = svc.get("tunnel", "")
                product = " ".join(
                    x for x in (svc.get("product"), svc.get("version"), svc.get("extrainfo")) if x
                )
            port = Port(addr, hostname, int(p.get("portid", "0")), p.get("protocol", "tcp"),
                        name, product, tunnel)
            scripts = {s.get("id", ""): s.get("output", "") for s in p.findall("script")}
            # host-level scripts (smb2-security-mode etc.) apply to SMB ports
            if port.port in (139, 445):
                for s in h.findall("hostscript/script"):
                    scripts.setdefault(s.get("id", ""), s.get("output", ""))
            classify(port, scripts)
            ports.append(port)
    return ports


def classify(port, scripts=None):
    name = port.service.lower()
    for rport, rname, sev, note in RULES:
        if (rport is not None and rport == port.port) or (rname and rname in name):
            port.severity, port.notes = sev, [note]
            break
    for sid, needle, note in SCRIPT_FLAGS:
        if sid in (scripts or {}) and needle in scripts[sid]:
            port.severity = "HIGH"
            if note not in port.notes:
                port.notes.append(note)
    if "http" in name and port.tunnel != "ssl" and port.severity in ("", "INFO"):
        port.notes = ["web service (plain HTTP)"]
        port.severity = "INFO"
    return port


def merge(file_ports):
    """Merge ports from several scans, keeping the richest record per host/port."""
    merged = {}
    for p in file_ports:
        old = merged.get(p.key)
        if old is None or (len(p.product) + len(p.notes)) > (len(old.product) + len(old.notes)):
            if old is not None and not p.hostname:
                p.hostname = old.hostname
            merged[p.key] = p
    return sorted(merged.values(), key=lambda p: (SEV_ORDER[p.severity], _ip_key(p.host), p.port))


def _ip_key(ip):
    try:
        return (0, tuple(int(x) for x in ip.split(".")))
    except ValueError:
        return (1, ip)


def diff(old, new):
    """Return (opened, closed) lists of Port between two scans."""
    o = {p.key: p for p in old}
    n = {p.key: p for p in new}
    opened = [n[k] for k in n if k not in o]
    closed = [o[k] for k in o if k not in n]
    return merge(opened), merge(closed)


def filter_ports(ports, min_sev):
    limit = SEV_ORDER[min_sev]
    return [p for p in ports if SEV_ORDER[p.severity] <= limit]


def _label(p):
    return f"{p.host} ({p.hostname})" if p.hostname else p.host


def render_text(ports, color=True, prefix=""):
    lines = []
    for p in ports:
        sev = p.severity or "-"
        tag = f"[{sev}]"
        if color and p.severity in COLORS:
            tag = f"{COLORS[p.severity]}{tag}{RESET}"
        svc = p.service + ("/ssl" if p.tunnel == "ssl" else "")
        ver = f" {p.product}" if p.product else ""
        note = f"  -> {'; '.join(p.notes)}" if p.notes else ""
        lines.append(f"{prefix}{tag} {_label(p)}:{p.port}/{p.proto} {svc}{ver}{note}")
    return "\n".join(lines)


def _md_escape(s):
    return s.replace("|", "\\|")


def render_markdown(ports, all_ports=None, title="Nmap triage"):
    """Findings table for `ports`; the summary line counts `all_ports` (default: same)."""
    all_ports = ports if all_ports is None else all_ports
    hosts = sorted({p.host for p in ports}, key=_ip_key)
    counts = {s: sum(1 for p in all_ports if p.severity == s) for s in ("HIGH", "MEDIUM", "LOW", "INFO")}
    out = [f"# {title}", "",
           f"{len({p.host for p in all_ports})} hosts, {len(all_ports)} open ports. "
           + ", ".join(f"{v} {k}" for k, v in counts.items() if v), "",
           "## Findings", "",
           "| Severity | Host | Port | Service | Version | Notes |",
           "|---|---|---|---|---|---|"]
    for p in ports:
        out.append("| {} | {} | {}/{} | {} | {} | {} |".format(
            p.severity or "-", _md_escape(_label(p)), p.port, p.proto,
            _md_escape(p.service + ("/ssl" if p.tunnel == "ssl" else "")),
            _md_escape(p.product), _md_escape("; ".join(p.notes))))
    out += ["", "## Hosts", ""]
    for h in hosts:
        hp = sorted((p for p in ports if p.host == h), key=lambda p: p.port)
        out.append(f"- **{_md_escape(_label(hp[0]))}**: " + ", ".join(f"{p.port}/{p.proto}" for p in hp))
    return "\n".join(out) + "\n"


def render_csv(ports, fh):
    w = csv.writer(fh)
    w.writerow(["severity", "host", "hostname", "port", "proto", "service", "tunnel", "version", "notes"])
    for p in ports:
        w.writerow([p.severity, p.host, p.hostname, p.port, p.proto, p.service, p.tunnel,
                    p.product, "; ".join(p.notes)])


def render_json(ports, fh, extra=None):
    for p in ports:
        d = asdict(p)
        if extra:
            d.update(extra)
        fh.write(json.dumps(d) + "\n")


def load(paths):
    allp = []
    for path in paths:
        allp.extend(parse_file(path))
    return merge(allp)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Prioritize and summarize Nmap XML output (offline).")
    ap.add_argument("files", nargs="+", help="Nmap XML files (-oX). Several are merged.")
    ap.add_argument("-f", "--format", choices=["text", "md", "csv", "json"], default="text")
    ap.add_argument("-o", "--output", help="write to file instead of stdout")
    ap.add_argument("-s", "--min-severity", choices=["HIGH", "MEDIUM", "LOW", "INFO"],
                    default="INFO", help="hide ports below this severity (unflagged ports"
                    " are only shown with --all)")
    ap.add_argument("--all", action="store_true", help="also show ports no rule matched")
    ap.add_argument("--diff", metavar="OLD_XML",
                    help="compare against an older scan and show opened/closed ports")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args(argv)

    try:
        ports = load(args.files)
        old = parse_file(args.diff) if args.diff else None
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    def view(ps):
        return ps if args.all else filter_ports(ps, args.min_severity)

    fh = open(args.output, "w", newline="") if args.output else sys.stdout
    color = not args.no_color and not args.output and sys.stdout.isatty()
    try:
        if old is not None:
            opened, closed = diff(merge(old), ports)
            opened = opened if args.all else filter_ports(opened, args.min_severity)
            closed = closed if args.all else filter_ports(closed, args.min_severity)
            if args.format == "json":
                render_json(opened, fh, {"change": "opened"})
                render_json(closed, fh, {"change": "closed"})
            elif args.format == "csv":
                render_csv(opened, fh)
            else:
                fh.write(f"Opened ({len(opened)}):\n{render_text(opened, color, '  + ')}\n")
                fh.write(f"Closed ({len(closed)}):\n{render_text(closed, color, '  - ')}\n")
        else:
            shown = view(ports)
            if args.format == "md":
                fh.write(render_markdown(shown, ports))
            elif args.format == "csv":
                render_csv(shown, fh)
            elif args.format == "json":
                render_json(shown, fh)
            else:
                if shown:
                    fh.write(render_text(shown, color) + "\n")
                hosts = len({p.host for p in ports})
                fh.write(f"\n{hosts} hosts, {len(ports)} open ports, "
                         f"{sum(p.severity == 'HIGH' for p in ports)} HIGH\n")
    finally:
        if args.output:
            fh.close()
    return 1 if any(p.severity == "HIGH" for p in ports) else 0


if __name__ == "__main__":
    sys.exit(main())
