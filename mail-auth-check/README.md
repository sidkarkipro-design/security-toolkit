# mail-auth-check

SPF and DMARC decide whether someone can send mail that looks like it came from
your domain. Both are short DNS records that are easy to get slightly wrong.
`mail-auth-check` reads them and says in plain words what is weak.

## What it checks

| Check | Severity |
|---|---|
| No DMARC record, invalid policy, duplicate records | HIGH |
| SPF with `+all`, or more than 10 DNS lookups | HIGH |
| No SPF, `?all` or no `all`, DMARC `p=none` or `sp=none` | MEDIUM |
| `pct` below 100, no report address, `ptr` in SPF | LOW |
| `~all` | INFO |

## Usage

Python 3.8+. Live lookups use `dig` (package `dnsutils` or `bind-utils`).

```bash
python3 mail_auth_check.py example.com

# paste records, no network and no dig needed
python3 mail_auth_check.py --spf "v=spf1 mx ~all" --dmarc "v=DMARC1; p=none"
```

Example output:

```
== record
  [MEDIUM] DMARC: p=none only monitors, nothing is blocked
  [LOW] DMARC: no rua= address, you get no reports
  [INFO] SPF: ~all is a soft fail, fine together with DMARC enforcement
```

`--json` prints JSON lines. Exit code is `1` on any HIGH.

## Notes

- The lookup count covers the top-level record, not lookups inside each `include`.
- Check the organisational domain. A subdomain without its own DMARC record
  inherits the parent policy, which this tool does not follow.
- DKIM is not checked, because the selector name can't be found from DNS alone.

## Tests

They run fully offline:

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized use only: your own systems, or systems you have explicit written
permission to test. Don't use it on anything else.
