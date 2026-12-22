# csp-lint

A lot of sites have a Content-Security-Policy these days, and a lot of those
policies don't do much. One `'unsafe-inline'` in the wrong place and the whole
thing is decoration. I got tired of reading long headers by eye, so this tool
reads them for me and says in plain words what is weak.

It sends one normal GET per URL, or no traffic at all if you paste a policy in.

## What it checks

| Check | Severity |
|---|---|
| No `script-src` or `default-src` | HIGH |
| `'unsafe-inline'`, `*`, `https:` or `data:` for scripts | HIGH |
| `'unsafe-eval'`, scripts over `http://` | MEDIUM |
| Nonce or hash policy without `base-uri` | MEDIUM |
| `object-src` not restricted | MEDIUM |
| `frame-ancestors` open to any site | MEDIUM |
| Directives that browsers ignore in a `<meta>` policy | MEDIUM |
| Missing `form-action`, `frame-ancestors`, `base-uri` | LOW |
| No violation reporting | INFO |

It knows the exceptions too: `'unsafe-inline'` next to a nonce or hash is ignored
by modern browsers, and `'strict-dynamic'` makes host entries irrelevant, so
neither gets reported as HIGH.

## Usage

No dependencies, just Python 3.8+.

```bash
# one site
python3 csp_lint.py https://app.example.com

# a list of URLs, or stdin with -l -
python3 csp_lint.py -l urls.txt --json > csp.jsonl

# a policy you already have, no network
python3 csp_lint.py -p "default-src 'self'; script-src 'self' 'unsafe-inline'"
```

Options: `-t` threads (default 5), `--timeout`, `-k` skip TLS verification,
`--json` for JSON lines, `--no-color`. Exit code is `1` if an enforced policy has
a HIGH finding, so it also works as a CI check on your own site.

## Tips

- Check more than the homepage. Login, error and older pages often send a
  different policy, or none.
- `Report-Only` blocks nothing. The tool labels it so you don't mistake it for
  real protection.
- A weak CSP alone is usually informational on bug bounty programs. It matters
  as context for how serious another finding is.
- It doesn't know which allowed hosts are risky to trust, so review the
  allowlist yourself.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

They run offline against a small local server.

## Disclaimer

For authorized security testing only: your own systems, or targets in scope of a
bug bounty program / pentest engagement you have written permission for.
Don't use it on anything else.
