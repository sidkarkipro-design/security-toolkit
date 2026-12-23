# ldif-triage

The first thing I do with a domain account on an internal test is dump LDAP.
Then I end up with a huge LDIF file and a pile of greps, trying to remember
which `userAccountControl` bit means what. So I wrote this.

`ldif-triage` reads `ldapsearch` output and lists the accounts and settings
worth looking at first. It works offline on the file and never talks to a
domain controller.

## What it checks

| Check | Severity | What it means |
|---|---|---|
| `asrep-roast` | HIGH | Kerberos pre-authentication is off |
| `kerberoast` | HIGH / MEDIUM | User account with an SPN, HIGH if `adminCount=1` |
| `unconstrained-delegation` | HIGH | Trusted for any delegation and not a DC |
| `constrained-delegation` | HIGH / MEDIUM | Can delegate to listed services, HIGH with protocol transition |
| `rbcd` | MEDIUM | Resource-based delegation is configured |
| `readable-secret` | HIGH | LAPS, gMSA or `userPassword` values your account could read |
| `password-in-text` | HIGH / LOW | Password in `description`, `info` or `comment`, LOW if only mentioned |
| `password-not-required` | MEDIUM | `PASSWD_NOTREQD` is set |
| `reversible-encryption`, `des-only` | MEDIUM | Weak password or key storage |
| `old-admin-password` | MEDIUM | `adminCount=1` and password older than a year |
| `krbtgt-age` | LOW | krbtgt password older than 180 days |
| `old-os` | MEDIUM | Computer runs Windows Server 2012 R2, Windows 8.1 or older |
| `machine-quota` | MEDIUM | Normal users can join computers to the domain |
| `password-policy` | HIGH to LOW | No lockout, short minimum length, no complexity, reversible storage |

Disabled accounts are skipped, except for readable secrets, passwords in text
and krbtgt. Computers and gMSAs are not listed as Kerberoastable, their
passwords are long and random.

## Usage

No dependencies, just Python 3.8+.

```bash
# take the dump (asks for the password)
ldapsearch -H ldaps://dc01.lab.local -D 'user@lab.local' -W -E pr=1000/noprompt \
  -b 'DC=lab,DC=local' '(|(objectClass=domainDNS)(objectClass=user)(objectClass=group))' > lab.ldif

# review it
python3 ldif_triage.py lab.ldif

# only the serious ones, as JSON lines
python3 ldif_triage.py lab.ldif -s high --json

# just the account names of one check
python3 ldif_triage.py lab.ldif -c kerberoast --names

# older dump: count password ages from the day it was taken
python3 ldif_triage.py lab.ldif --as-of 2026-06-30
```

You can try it without a domain on `tests/fixtures/lab.ldif`, a made-up lab.

Options: `-s` minimum severity, `-c` one check (repeatable), `--names`, `--json`,
`--show-secrets`, `--max-age` days for privileged passwords, `--no-color`.
Several files are merged per DN. Exit code is `1` if anything HIGH is shown.

## Tips

- Keep `-E pr=1000/noprompt`. Active Directory returns 1000 objects per search by
  default, so without paging you quietly miss the rest. The tool warns when the
  dump contains a size limit error. `-LLL` drops that line, so I leave it out.
- Read the `note:` lines. If an attribute is not in the dump, its check can't
  fire, and no finding is not the same as no problem.
- Password values are hidden by default so the output is safer to paste into
  notes. The LDIF file still has them, so store it like any other client secret.
- `adminCount=1` can be left over from an old group membership. Confirm the
  account is still privileged before you write it up.
- The password policy comes from the domain object. Fine-grained policies can
  override it, so check those before you call lockout missing.
- These are leads, not proof. Trust accounts, ACLs and certificate templates are
  not covered.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized security testing only: your own domain or lab, or an engagement
you have written permission for. Don't use it on anything else.
