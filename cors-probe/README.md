# cors-probe

I kept running into the same thing on bug bounty programs: an API that happily
reflects whatever `Origin` you send, with `Access-Control-Allow-Credentials: true`
on top. Checking it by hand with curl gets old fast, especially when you have a
list of 200 endpoints from recon. So I wrote this.

`cors-probe` sends a set of crafted `Origin` headers to each URL and tells you
which ones the server trusts.

## What it checks

| Test | Origin sent | Why it matters |
|---|---|---|
| arbitrary origin | `https://evil-cors-probe.com` | Full reflection, the classic bug |
| null origin | `null` | Exploitable from sandboxed iframes |
| prefix match bypass | `https://target.com.evil-cors-probe.com` | Regex like `^https://target.com` |
| suffix match bypass | `https://eviltarget.com` | Regex like `target.com$` |
| unescaped dot | `https://wwwxtarget.com` | `.` not escaped in the regex |
| subdomain | `https://cors-probe-test.target.com` | Any subdomain trusted (XSS on one = all) |
| http downgrade | `http://target.com` | HTTPS site trusting plain HTTP |
| underscore trick | `https://target.com_.evil-cors-probe.com` | Some parsers treat `_` oddly |

Severity: **HIGH** = reflected + credentials, **MEDIUM** = reflected without
credentials (or trusted subdomain/http with credentials), **LOW/INFO** = wildcards.

## Usage

No dependencies, just Python 3.8+.

```bash
# single target
python3 cors_probe.py https://api.example.com/v1/me

# list of URLs (e.g. from httpx / your recon output)
python3 cors_probe.py -l urls.txt -t 10

# pipe it
cat live.txt | python3 cors_probe.py -l - --json > cors.jsonl

# preflight instead of GET
python3 cors_probe.py -m OPTIONS https://api.example.com/v1/me
```

Options: `-a` custom attacker domain, `-k` skip TLS verification, `--timeout`,
`--json` for JSON lines, `--no-color`. Exit code is `1` if anything HIGH is found,
handy in scripts.

## Tips

- Authenticated endpoints (`/me`, `/account`, `/api/user`) are where this actually pays.
  A reflected origin on a static page with no cookies is usually not a valid report.
- Check `Vary: Origin` in the JSON output. If it's missing on a reflecting endpoint,
  cache poisoning might be on the table too.
- Always build a working PoC before reporting. Triagers want to see data being read cross-origin.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized security testing only: your own systems, or targets in scope of a
bug bounty program / pentest engagement you have written permission for.
Don't use it on anything else.
