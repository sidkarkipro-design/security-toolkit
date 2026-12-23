# sshd-lint

SSH is often the only door to a server, and its config file grows over the
years. `sshd-lint` reads it and points out the settings that weaken that door.

It only reads a file and never connects to anything.

## What it checks

| Check | Severity |
|---|---|
| Root login with a password, empty passwords allowed | HIGH |
| Password login enabled, which is the OpenSSH default | MEDIUM |
| Weak ciphers, MACs or key exchange | MEDIUM |
| `StrictModes no`, `.rhosts`, host-based login, user environment, silent logging | MEDIUM |
| X11 forwarding, high `MaxAuthTries` | LOW |

Two details that are easy to miss by eye: sshd uses the *first* value when an
option appears twice, and `Match` blocks can turn something back on. Both are
handled.

## Usage

No dependencies, just Python 3.8+.

```bash
# best: the settings sshd really uses, includes and defaults resolved
sudo sshd -T | python3 sshd_lint.py -

# or a config file
python3 sshd_lint.py /etc/ssh/sshd_config
```

Example output:

```
[HIGH] PermitRootLogin: root can log in with a password
[MEDIUM] PasswordAuthentication: passwords can be brute forced, prefer keys  (Match User backup)
```

`--json` prints JSON lines. Exit code is `1` on any HIGH.

## Notes

- `Include` files are not read, the tool tells you when there are any.
- `sshd -T` does not show `Match` blocks, so check the file as well.
- Test changes with `sshd -t` and keep a session open while you restart SSH.

## Tests

They run fully offline:

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized use only: your own systems, or systems you have explicit written
permission to test. Don't use it on anything else.
