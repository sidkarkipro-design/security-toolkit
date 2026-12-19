# nmap-triage

On an internal test or a wide external scope, Nmap is never the slow part. The slow
part is me scrolling through a pile of `-oN` output afterwards, trying to spot the
Redis on 6379 or the anonymous FTP between hundreds of SSH and HTTPS ports. And when
I rescan a week later, I want to know what changed, not read everything again.

So `nmap-triage` reads the XML (`-oX`) output, merges as many scans as you give it,
tags every open port with a severity and a short "what to try next" note, and prints
it sorted with the interesting stuff on top. It can also write Markdown for the
report, CSV for a spreadsheet, JSON lines for piping, or diff two scans.

It only reads files. It never sends a packet.

## What it flags

| Severity | Examples |
|---|---|
| **HIGH** | Telnet, VNC, Redis, Memcached, Elasticsearch, MongoDB, CouchDB, etcd, Kubelet, Docker API on 2375 |
| **HIGH** (from NSE output) | `ftp-anon` login allowed, SMB signing not required/disabled, SSLv2/SSLv3/TLS 1.0, MySQL empty password, `Index of /` titles, Redis/MongoDB answering without auth |
| **MEDIUM** | RDP, SMB/NetBIOS, LDAP, MSSQL/MySQL/PostgreSQL/Oracle, WinRM, SNMP, rpcbind, NFS |
| **LOW** | FTP (no anon result), HTTP proxies |
| **INFO** | Web services, SSH |
| unflagged | Anything no rule matched. Hidden unless you pass `--all` |

The script-based checks only fire if you ran Nmap with `-sC` (or the specific
scripts), since they read the NSE output. Host scripts like `smb2-security-mode`
are attached to ports 139/445. The rule lists are at the top of `nmap_triage.py`,
easy to extend.

## Usage

No dependencies, just Python 3.8+.

```bash
# scan the way you normally would, just keep the XML
nmap -sV -sC -oX scan.xml 10.10.10.0/24

# sorted summary, HIGH first
python3 nmap_triage.py scan.xml

# only what deserves attention right now
python3 nmap_triage.py scan.xml -s MEDIUM

# merge a TCP full-port scan and a UDP scan into one Markdown report
python3 nmap_triage.py tcp-all.xml udp-top.xml -f md -o triage.md

# what opened or closed since last week?
python3 nmap_triage.py scan-new.xml --diff scan-old.xml

# JSON lines, e.g. to feed a list of Redis hosts into the next step
python3 nmap_triage.py scan.xml -f json | jq -r 'select(.port==6379) | .host'
```

Options: `-f text|md|csv|json`, `-o` output file, `-s` minimum severity,
`--all` include unflagged ports, `--diff OLD_XML`, `--no-color`.
Exit code is `1` if anything HIGH is found (handy in a cron job), `2` on a bad file.

Example output:

```
[HIGH] 10.0.0.5 (files.lab.local):21/tcp ftp vsftpd 3.0.3  -> FTP, check anonymous login; anonymous FTP login allowed
[HIGH] 10.0.0.5 (files.lab.local):445/tcp microsoft-ds  -> SMB, check signing and null sessions; SMB signing not required
[HIGH] 10.0.0.12:6379/tcp redis Redis key-value store 6.0.16  -> Redis, often unauthenticated
[INFO] 10.0.0.5 (files.lab.local):22/tcp ssh OpenSSH 8.9p1  -> SSH
[INFO] 10.0.0.12:443/tcp http/ssl nginx  -> web service

2 hosts, 6 open ports, 3 HIGH
```

## Tips

- Always add `-oX` (or `-oA`) to your scans, even quick ones. XML is the only Nmap
  format that keeps service versions and script output in a parseable shape.
- When merging, the record with the most detail wins, so a fast `-p-` sweep plus a
  targeted `-sV -sC` on the open ports merges into one clean view.
- The severities are a starting point for *where to look first*, not findings. An
  exposed MySQL that rejects everything is still just an open port in the report.
- `--diff` is great on long engagements: new ports showing up mid-test are often a
  dev spinning something up, and those are usually the weakest boxes.
- The unflagged ports (`--all`) are worth a skim. Odd high ports with no service
  name are where custom admin panels and debug servers live.

## Tests

The tests use small Nmap XML fixtures in `tests/fixtures`, no network needed:

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized security testing only: your own systems, or targets in scope of a
bug bounty program / pentest engagement you have written permission for. Only scan
what you're allowed to scan.
