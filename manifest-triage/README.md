# manifest-triage

The manifest is the first file I open in an Android target, and in a big app it's
a few thousand lines of XML. The question is always the same: what can another
app, or a link on a web page, reach from outside? Searching for `exported="true"`
misses the components that are exported without saying so, and the ones behind a
permission that any app can request. So I wrote this.

`manifest-triage` reads a decoded `AndroidManifest.xml`, works out what is really
reachable, and prints the adb command to test each component. It's fully offline
and never runs the commands itself.

## What it checks

| Check | Why it matters |
|---|---|
| Exported components, explicit or by default | An intent filter exports a component if `exported` is not set. Old providers are exported too |
| Permission strength | A `normal` or `dangerous` permission doesn't keep other apps out |
| Undefined permissions | Often a typo. If no installed app defines it, a malicious app can |
| Providers | Read and write permissions are rated separately. HIGH if any app gets in |
| `activity-alias` | It doesn't inherit the target's permission, so it can open a protected activity |
| Deep links | Every scheme, host and path combination, plus custom schemes and missing `autoVerify` |
| App flags | `debuggable`, `testOnly`, cleartext HTTP, `allowBackup` |
| API keys in `meta-data` | Google, AWS and Stripe patterns, printed shortened |

## Usage

No dependencies, just Python 3.8+. Decode the APK with apktool first.

```bash
apktool d app.apk -o app

# apktool folder: also picks up the target SDK, strings and bools
python3 manifest_triage.py app/

# single manifest
python3 manifest_triage.py AndroidManifest.xml --target-sdk 34

# only the deep links
python3 manifest_triage.py app/ --links

# everything as JSON
python3 manifest_triage.py app/ --json > app.json
```

Example output (made-up app):

```
com.example.shop  target SDK 34, 3 of 4 components exported

provider com.example.shop.OrdersProvider  (exported=true)
  HIGH   any app can read from it, no permission needed
  HIGH   any app can write to it, no permission needed
  $ adb shell 'content query --uri content://com.example.shop.orders/'

activity-alias com.example.shop.AdminShortcut  (exported=true)
  MEDIUM any app can start it, no permission needed
  MEDIUM opens com.example.shop.AdminActivity, which is protected when called directly
  $ adb shell 'am start -n com.example.shop/com.example.shop.AdminShortcut'
```

Other options: `--min-severity` (use `info` to also see well-protected components),
`--package` for source trees without a package name, `--no-color`. Exit code is `1`
if anything HIGH is found, `2` if the file can't be read, otherwise `0`.

## Tips

- Use the apktool folder, not just the manifest. apktool moves the target SDK into
  `apktool.yml`, and the defaults depend on it.
- The adb shell has permissions a normal app doesn't have. If something only works
  through adb, confirm it with a small test app before you report it.
- Exported is not a bug by itself. Open the class in jadx and look at what it does
  with `getIntent()`: URLs loaded in a WebView, file paths, nested intents.
- Provider paths are not in the manifest. Search the code for `addURI` and add them
  to the printed `content query` command.
- It only sees the manifest. Receivers registered in code don't show up here, so
  search for `registerReceiver` too.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

They run offline on small manifests built in the tests.

## Disclaimer

For authorized security testing only: your own apps, or targets in scope of a
bug bounty program / pentest engagement you have written permission for.
Don't use it on anything else.
