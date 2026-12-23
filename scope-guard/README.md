# scope-guard

The easiest way to get in trouble on a bug bounty program is to test something
that was never in scope. `scope-guard` sits between your target list and your
tools, and only lets through what the scope file allows.

It never touches the network.

## Scope file

```
*.example.com          # any subdomain, but not example.com itself
example.com
10.0.0.0/24
!admin.example.com     # excluded, always wins
!10.0.0.128/25
```

Rules with a URL path are refused with an error, because silently ignoring the
path would allow more than the program does.

## Usage

No dependencies, just Python 3.8+.

```bash
# filter a list, in-scope targets go to stdout
python3 scope_guard.py -s scope.txt -l targets.txt > allowed.txt

# in a pipeline, with the reason for each rejection on stderr
cat targets.txt | python3 scope_guard.py -s scope.txt -v
```

Example output with `-v`:

```
api.example.com
[skip] admin.example.com  excluded by !admin.example.com
```

`--json` prints a decision and reason for every target. Exit code is `1` if
anything was rejected.

## Notes

- Hosts, URLs, IPs and CIDR ranges all work. A range is only allowed if all of
  it is in scope and none of it is excluded.
- Names are not resolved, so a host name never matches an IP rule.
- Anything it can't parse is rejected.

## Tests

They run fully offline:

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized use only: your own systems, or systems you have explicit written
permission to test. Don't use it on anything else.
