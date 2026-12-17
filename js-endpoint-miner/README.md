# js-endpoint-miner

Half the attack surface of a modern web app lives in its JavaScript bundles.
Hidden admin routes, internal API hosts, forgotten source maps, the occasional
API key someone shipped to production. I used to open every bundle in the
browser and Ctrl+F for `/api/`, which is slow and easy to get bored of halfway
through. So I wrote this.

`js-endpoint-miner` takes JS files (or an HTML page, and follows its
`<script src>` tags plus inline scripts) and pulls out everything worth a
second look.

## What it extracts

| Section | What | Why it matters |
|---|---|---|
| paths | Quoted relative paths like `"/api/v1/admin/reset"` | Endpoints that never show up in the UI or in your crawler |
| urls | Absolute `http(s)://` URLs, filterable by `--scope` | Internal API hosts, staging domains, third-party services |
| source maps | `sourceMappingURL=` references, resolved to full URLs | A public `.map` file often gives you the original, unminified source |
| secrets | AWS / Google / GitHub / Slack / Stripe / Twilio / SendGrid / Mailgun keys, JWTs, private key blocks, Firebase URLs, S3 buckets, `apiKey = "..."` style assignments | Keys in client JS are sometimes live and over-privileged |

Static assets (`.png`, `.svg`, fonts, ...) and well-known noise hosts like
`w3.org` are filtered out so the list stays readable. Each secret comes with the
file and line number it was found on.

## Usage

No dependencies, just Python 3.8+.

```bash
# a page: grabs inline scripts + every <script src>
python3 js_endpoint_miner.py https://app.example.com/

# a single bundle, only keep absolute URLs on the target's domain
python3 js_endpoint_miner.py https://app.example.com/static/main.3f9a.js -s example.com

# list of JS URLs (e.g. from katana / gau / waybackurls | grep '\.js$')
cat js.txt | python3 js_endpoint_miner.py -l - -t 5 --json > js-findings.jsonl

# just a clean wordlist of paths + in-scope URLs, ready for ffuf or Burp
python3 js_endpoint_miner.py -l js.txt -s example.com --paths-only > endpoints.txt

# local files you already downloaded
python3 js_endpoint_miner.py dump/*.js
```

Options: `-s/--scope` (repeatable), `-t` threads (default 5), `--timeout`,
`--max-bytes` per file (default 5 MB), `-k` skip TLS verification, `--json`,
`--paths-only`, `--no-color`. Exit code is `1` if any secret pattern matched,
so you can use it in a pipeline.

## Tips

- Run it on old bundles too. `waybackurls target.com | grep '\.js$'` regularly
  turns up endpoints that were removed from the frontend but still work on the backend.
- If a source map is listed, fetch it. Tools like `sourcemapper` or
  `unwebpack-sourcemap` rebuild the original tree, and comments in there are gold.
- A matched key is not a finding until you've confirmed it's valid and what it
  can access. Google Maps keys and Stripe `pk_live_` keys are public by design;
  check the program's policy before reporting those.
- Paths with `{id}` or a trailing `/` usually mean string concatenation in the
  code. Look at the surrounding JS to see which parameters get appended.
- Feed `--paths-only` output into your fuzzer against the API host, both with
  and without auth. Admin routes that only check auth in the UI are common.

## Tests

The tests run fully offline (fixture JS + a local HTTP server):

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized security testing only: your own systems, or targets in scope of a
bug bounty program / pentest engagement you have written permission for.
Don't use it on anything else.
