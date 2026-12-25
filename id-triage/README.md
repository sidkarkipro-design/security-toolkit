# id-triage

When I test for IDOR, the first question is always the same: can I guess someone
else's ID? A UUID in the URL looks safe until you notice it's a v1 with the
creation time inside, and a random-looking hash sometimes turns out to be
`md5(1)`. I got tired of checking that by hand with three different decoders, so
I wrote this.

`id-triage` names the ID format, decodes what is embedded in it and rates how
predictable it is. It works fully offline and never sends a request.

## What it checks

| Format | Rating | Why it matters |
|---|---|---|
| Small integers, Unix timestamps | HIGH | Neighbours are trivial to try |
| MD5 / SHA-1 / SHA-256 of a number | HIGH | Looks random, but every ID can be computed |
| UUIDv3 / v5 of a number | HIGH | Same problem, checked against the four standard namespaces |
| Nil / max UUID | HIGH | Placeholder value, sometimes a real default object |
| UUIDv1 / v6 | MEDIUM | Time based, and may contain the server's MAC address |
| Other UUIDv3 / v5 | MEDIUM | Hash of a name, so the same input gives the same ID |
| MongoDB ObjectId | MEDIUM | Time, a per-process value and a counter |
| Snowflake | MEDIUM | Time, worker and sequence number |
| UUIDv7, ULID, KSUID | LOW | Leak the creation time, the rest should be random |
| UUIDv4 | LOW | Random, so you need a leak instead of a guess |

Large numbers and hashes it can't explain are marked UNKNOWN.

It also unwraps base64 (`VXNlcjoxMjM=` is `User:123`, common in GraphQL) and
prefixes like `usr_123` or `INV-00042`.

Give it several IDs and it compares them: gaps between integers, the number of
possible values between two UUIDv1s from the same generator, and how far an
ObjectId counter moved.

## Usage

No dependencies, just Python 3.8+.

```bash
# single IDs
python3 id_triage.py 507f1f77bcf86cd799439011 VXNlcjoxMjM=

# URLs work too, it pulls IDs from the path and query string
python3 id_triage.py 'https://shop.example.com/api/orders/1001?user=VXNlcjoxMjM='

# a whole URL list from recon or proxy history
python3 id_triage.py -l urls.txt --json > ids.json

# try bigger numbers behind hashes
python3 id_triage.py --max-int 1000000 <hash>
```

Options: `-l` file or `-` for stdin, `--max-int` largest number to try behind
hashes and UUIDv3/v5 (default 100000), `--json`, `--no-color`. Exit code is `1`
if anything HIGH is found.

## Tips

- Create three or four objects in a row with your own account and pass all the IDs
  at once. The pattern between them tells you more than any single ID.
- A guessable ID is not a bug by itself. The bug is missing authorization. Prove it
  with two accounts you own, not with real users' data.
- UUIDv1 in password reset or invite links is worth a close look.
- The rating is about the format. A UUIDv4 made with a weak random generator still
  shows as LOW, because one ID can't prove that.
- Formats are recognised by shape and by a believable date, so a random value can
  occasionally be mislabelled. Check a second ID before you rely on it.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized security testing only: your own systems, or targets in scope of a
bug bounty program / pentest engagement you have written permission for.
Don't use it on anything else.
