# takeover-check

After every subdomain enumeration run I end up with a few thousand hosts and the
same question: which of these still point at a GitHub Pages site, an S3 bucket or
an Azure app that nobody owns anymore? The usual way to check is `dig` plus
`curl` per host, which is slow and easy to get wrong. The annoying part is that a
plain `getaddrinfo` lookup hides the most interesting case: when the CNAME target
is gone you just get NXDOMAIN and never see the CNAME at all.

So `takeover-check` talks DNS itself (raw UDP, stdlib only), keeps the full CNAME
chain even when the end of it is NXDOMAIN, and then matches that chain against
services where an unclaimed name can be taken over.

## What it checks

| Finding | How | Severity |
|---|---|---|
| CNAME to a service where the name can be re-registered (Azure, Elastic Beanstalk) and the target is NXDOMAIN | DNS only | **HIGH** |
| CNAME to a known service and the page shows its "unclaimed" fingerprint (GitHub Pages, S3, Bitbucket, Ghost, Pantheon, Surge, Readme.io, Help Scout...) | DNS + one HTTP GET | **HIGH** |
| Same, but for services the community marks as "edge case" (Heroku, Shopify, Netlify, Fastly, Webflow, Tumblr, Unbounce) | DNS + one HTTP GET | **MEDIUM** |
| Any CNAME whose target is NXDOMAIN, service unknown | DNS only | **MEDIUM**, check if the target's domain is registrable |
| SERVFAIL / REFUSED on the subdomain itself | DNS only | **LOW**, often a delegation to dead nameservers |
| Points at a known service, nothing unclaimed | | INFO |

Fingerprints are based on my own testing plus the community list at
[can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz). The
list is at the top of `takeover_check.py`, easy to extend.

## Usage

No dependencies, just Python 3.8+.

```bash
# single host
python3 takeover_check.py docs.example.com

# output of subfinder / amass / httpx (URLs are fine, they get cleaned)
subfinder -d example.com -silent | python3 takeover_check.py -l -

# use a specific resolver, more threads, JSON lines out
python3 takeover_check.py -l subs.txt -r 1.1.1.1 -t 20 --json > takeover.jsonl

# show everything, including OK and INFO hosts
python3 takeover_check.py -l subs.txt --all
```

Options: `-r` resolver IP (default: first one in `/etc/resolv.conf`),
`--timeout` DNS timeout, `--http-timeout`, `-t` threads (default 10, capped at 50),
`--json`, `--no-color`. Exit code is `1` if anything HIGH is found.

Example output:

```
[HIGH] app.example.com -> old-app.azurewebsites.net  (CNAME to old-app.azurewebsites.net is NXDOMAIN (the resource name may be free to register))
[MEDIUM] cdn.example.com -> assets.some-old-vendor.com  (dangling CNAME -> assets.some-old-vendor.com (NXDOMAIN): check if that domain is registrable)
[LOW] legacy.example.com  (SERVFAIL on lookup: check NS delegation for a dangling zone)
```

## Tips

- A fingerprint match is a lead, not a finding. Confirm it by claiming the name
  (create the bucket, the repo, the Azure app) and serving a harmless page with
  your handle on it. Never put anything else there, and release it after reporting.
- The MEDIUM "dangling CNAME" results are worth a look: if the target's apex domain
  has expired, registering it gives you the subdomain. Check with `whois` first.
- For LOW SERVFAIL results, run `dig NS sub.example.com +trace`. NS records pointing
  at a deleted Route 53 / DigitalOcean zone can be a full zone takeover.
- Use a resolver you trust. Some ISP resolvers rewrite NXDOMAIN into an ad page,
  which hides exactly the thing this tool looks for.

## Tests

The tests run a fake DNS server and a local HTTP server, so they work offline:

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized security testing only: your own systems, or targets in scope of a
bug bounty program / pentest engagement you have written permission for.
Don't use it on anything else, and don't keep a claimed resource longer than you
need to prove the issue.
