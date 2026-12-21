# url-sift

Every recon run I do ends the same way: `gau` and `waybackurls` hand me 300k
URLs, and 95% of them are the same handful of endpoints with a different
product ID, a different UUID, or the same params in a different order. Plus a
mountain of `.png` and `.woff2`. I was piping through `sort -u`, `grep -v` and
`unfurl` chains that never quite did what I wanted, so I wrote this.

`url-sift` collapses a URL list into unique *patterns*, keeps one real example
URL per pattern so you can hit it straight away, and tags the parameters that
are worth testing first. No network traffic at all, it only reads what you give it.

## What it does

| Step | Example |
|---|---|
| Collapse IDs in paths | `/product/1001`, `/product/1002` → `/product/{int}` |
| Collapse UUIDs, hashes, dates, emails, long tokens | `/users/3f2b…9a11/orders` → `/users/{uuid}/orders` |
| Ignore param values and order | `?next=/a&lang=en` and `?lang=de&next=/b` → one pattern |
| Merge http/https | same pattern, first seen example kept |
| Drop static noise | images, fonts, css, media (add more with `--static-ext pdf,js`) |
| Scope filter | `-s example.com` keeps `example.com` + subdomains, not `notexample.com` |
| Tag interesting params | see below |
| Export wordlists | `--params-out` / `--paths-out`, sorted by frequency |

Tags:

| Tag | Params like | Try |
|---|---|---|
| `redirect` | `url`, `next`, `redirect_uri`, `returnUrl`, `callback`, `dest` | open redirect, SSRF |
| `file` | `file`, `path`, `page`, `template`, `include`, `lang` | LFI / path traversal |
| `idor` | `id`, `uid`, `account_id`, anything ending in `_id` | IDOR / BOLA |
| `xss` | `q`, `search`, `message`, `name`, `error` | reflected XSS |
| `cmd` | `cmd`, `exec`, `ip`, `ping`, `code` | command injection |
| `debug` | `debug`, `test`, `admin`, `role`, `env` | hidden debug / privilege flags |

Tags are hints, not findings. They tell you where to look first.

## Usage

No dependencies, just Python 3.8+.

```bash
# dedupe a gau dump, one real URL per pattern
gau example.com | python3 url_sift.py -s example.com > unique.txt

# only parameterised URLs, with tags, for manual triage
python3 url_sift.py wayback.txt -s example.com -p -o tagged

# feed open-redirect / SSRF candidates to your next tool
python3 url_sift.py urls.txt -s example.com -t redirect -q | httpx -silent

# build wordlists from the target's own history
python3 url_sift.py urls.txt -s example.com -q -o patterns \
    --params-out params.txt --paths-out paths.txt
```

Output modes (`-o`): `urls` (default, one real example per pattern),
`patterns` (normalised), `tagged` (tags + example), `json` (JSON lines with
pattern, example, params, tags and how many raw URLs collapsed into it).
A summary goes to stderr; silence it with `-q`.

Sample:

```
$ python3 url_sift.py tests/fixtures/urls.txt -s example.com -o tagged
idor,xss               https://shop.example.com/product/1001?ref=home
file,redirect,xss      https://shop.example.com/login?next=/account&lang=en
file                   https://api.example.com/v1/files?path=report.pdf
cmd,debug              https://api.example.com/admin/ping?ip=127.0.0.1&debug=1
idor                   https://shop.example.com:8443/internal/report/2024-01-31?account_id=55
...
[*] input URLs: 18  unique patterns: 9  duplicates: 5  static dropped: 2  out of scope: 2  invalid: 2
```

## Tips

- Run it *before* any active tool. Turning 300k URLs into 4k patterns means your
  scanners send 75x fewer requests, which keeps you well inside program rate limits.
- The `--params-out` list is gold for parameter fuzzing (Arjun, ffuf, x8). Params the
  target used years ago in Wayback often still work on today's endpoints.
- Old Wayback URLs are frequently dead. Pipe the output through `httpx` to keep
  live ones before you start testing.
- Look at the `count` field in JSON mode: a pattern seen thousands of times is a
  core endpoint; one seen once might be a forgotten feature.
- `.js` files are kept by default on purpose. Pass them to `js-endpoint-miner`.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized security testing only: your own systems, or targets in scope of a
bug bounty program / pentest engagement you have written permission for.
Don't use it on anything else.
