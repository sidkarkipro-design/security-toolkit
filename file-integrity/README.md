# file-integrity

After an incident the first question is usually "what changed on this box?".
`file-integrity` answers it for a folder: record the hashes while things are
fine, then compare later. A tiny version of what Tripwire and AIDE do.

## What it reports

| Change | Meaning |
|---|---|
| `added` | New file, for example an uploaded web shell |
| `modified` | Different content, even if size and date look the same |
| `removed` | File is gone |
| `mode` | Permissions changed |

Symlinks are recorded but never followed.

## Usage

No dependencies, just Python 3.8+.

```bash
# record the known good state
python3 file_integrity.py init /var/www/html -b site.json -x cache

# compare later
python3 file_integrity.py check /var/www/html -b site.json
```

Example output:

```
[modified] index.php
[added] uploads/new.php
```

`--json` prints JSON lines. Exit code is `1` if anything changed, so it works
from cron. `init` refuses to replace a baseline unless you add `--force`.

## Notes

- Keep the baseline on another machine or read-only storage. Someone who can
  change the files can also change a baseline stored next to them.
- It only sees changes between two runs. It is not real-time monitoring.

## Tests

They run fully offline:

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized use only: your own systems, or systems you have explicit written
permission to test. Don't use it on anything else.
