#!/usr/bin/env python3
"""manifest-triage: list what an Android app exposes to other apps and the browser.

Reads a decoded AndroidManifest.xml (apktool or source), works out which
components are really reachable, and prints adb commands to test them.
Fully offline. The adb commands are printed, never run.
"""
import argparse
import json
import os
import re
import shlex
import sys
import xml.etree.ElementTree as ET

ANDROID = "{http://schemas.android.com/apk/res/android}"
ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
COLORS = {"HIGH": "\033[31m", "MEDIUM": "\033[33m", "LOW": "\033[36m", "INFO": "\033[90m"}
KINDS = ("activity", "activity-alias", "service", "receiver", "provider")
VIEW = "android.intent.action.VIEW"
MAIN = "android.intent.action.MAIN"
LAUNCHER = "android.intent.category.LAUNCHER"
BROWSABLE = "android.intent.category.BROWSABLE"
# protectionLevel base values, apktool writes them as hex numbers.
LEVELS = {0: "normal", 1: "dangerous", 2: "signature", 3: "signature"}
# Framework permissions any app can request, so they don't really guard anything.
WEAK_FRAMEWORK = {
    "android.permission." + name for name in (
        "INTERNET", "ACCESS_NETWORK_STATE", "ACCESS_WIFI_STATE", "BLUETOOTH", "NFC",
        "RECEIVE_BOOT_COMPLETED", "VIBRATE", "WAKE_LOCK", "FOREGROUND_SERVICE",
        "READ_CONTACTS", "WRITE_CONTACTS", "READ_EXTERNAL_STORAGE",
        "WRITE_EXTERNAL_STORAGE", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
        "CAMERA", "RECORD_AUDIO", "READ_PHONE_STATE", "READ_SMS", "RECEIVE_SMS",
        "SEND_SMS", "CALL_PHONE", "GET_ACCOUNTS", "POST_NOTIFICATIONS")
}
KEY_PATTERNS = (
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("AWS access key ID", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("Stripe live secret key", re.compile(r"[sr]k_live_[0-9A-Za-z]{16,}")),
)


class ManifestError(Exception):
    """The input is not a manifest this tool can read."""


def parse_xml(path):
    with open(path, "rb") as handle:
        raw = handle.read()
    if raw[:2] == b"PK":
        raise ManifestError("this is an APK or zip, decode it first: apktool d app.apk")
    if b"\0" in raw:
        raise ManifestError("this is a binary manifest, decode it first: apktool d app.apk")
    # Manifests never need a DTD, and refusing it rules out entity expansion bombs.
    if b"<!DOCTYPE" in raw:
        raise ManifestError("DOCTYPE found, refusing to parse")
    try:
        return ET.fromstring(raw)
    except ET.ParseError as err:
        raise ManifestError(f"not valid XML: {err}") from err


def load_values(folder):
    """Read res/values so that @string/x and @bool/x can be resolved."""
    values = {}
    for kind in ("string", "bool"):
        path = os.path.join(folder, "res", "values", kind + "s.xml")
        try:
            root = parse_xml(path)
        except (OSError, ManifestError):
            continue
        for item in root.iter(kind):
            values[f"@{kind}/{item.get('name')}"] = "".join(item.itertext()).strip()
    return values


def sdk_from_apktool(folder):
    """apktool moves uses-sdk out of the manifest and into apktool.yml."""
    try:
        with open(os.path.join(folder, "apktool.yml"), encoding="utf-8", errors="replace") as handle:
            match = re.search(r"^\s*targetSdkVersion:\s*['\"]?(\d+)", handle.read(), re.M)
    except OSError:
        return None
    return int(match.group(1)) if match else None


def finding(severity, text):
    return {"severity": severity, "text": text}


class Manifest:
    def __init__(self, root, values=None, target_sdk=None, package=None):
        if root.tag != "manifest":
            raise ManifestError(f"root element is <{root.tag}>, expected <manifest>")
        self.root = root
        self.values = values or {}
        self.package = package or root.get("package")
        app = root.find("application")
        self.app = app if app is not None else ET.Element("application")
        self.target_sdk = target_sdk or self._manifest_sdk()
        self.permissions = {self.attr(p, "name"): self._level(p) for p in root.findall("permission")}

    def attr(self, node, name, default=None):
        value = node.get(ANDROID + name)
        return default if value is None else self.values.get(value, value)

    def flag(self, node, name, default=None):
        """True, False, the default when absent, or None for an unresolved reference."""
        value = self.attr(node, name)
        if value is None:
            return default
        return {"true": True, "false": False}.get(value.lower())

    def _manifest_sdk(self):
        node = self.root.find("uses-sdk")
        if node is None:
            return None
        # targetSdkVersion defaults to minSdkVersion, which itself defaults to 1.
        value = self.attr(node, "targetSdkVersion") or self.attr(node, "minSdkVersion") or "1"
        return int(value) if value.isdigit() else None

    def _level(self, node):
        value = self.attr(node, "protectionLevel", "normal")
        try:
            return LEVELS.get(int(value, 0) & 0xF, "unknown")
        except ValueError:
            base = value.split("|")[0]
            return "signature" if base.startswith("signature") else base

    def full_name(self, name):
        """Expand .Name and Name the way Android does."""
        if name.startswith("."):
            return (self.package or "") + name
        if "." not in name and self.package:
            return f"{self.package}.{name}"
        return name

    def level(self, permission):
        """How well a permission guards a component: none, weak, undefined, strong or unknown."""
        if not permission:
            return "none"
        if permission in self.permissions:
            level = self.permissions[permission]
            return {"signature": "strong", "normal": "weak", "dangerous": "weak"}.get(level, "unknown")
        if permission in WEAK_FRAMEWORK:
            return "weak"
        if permission.startswith("android.permission.BIND_"):
            return "strong"
        if permission.startswith(("android.", "com.android.", "com.google.android.")):
            return "unknown"
        return "undefined"

    def links(self, node):
        """Deep links of a component. Data tags in one filter combine with each other."""
        found = []
        for flt in node.findall("intent-filter"):
            actions = {self.attr(a, "name") for a in flt.findall("action")}
            cats = {self.attr(c, "name") for c in flt.findall("category")}
            data = flt.findall("data")
            schemes = sorted({self.attr(d, "scheme") for d in data} - {None})
            if VIEW not in actions or not schemes:
                continue
            hosts = sorted({
                self.attr(d, "host") + (":" + self.attr(d, "port") if self.attr(d, "port") else "")
                for d in data if self.attr(d, "host")}) or [""]
            paths = sorted({
                self.attr(d, key) + ("*" if key == "pathPrefix" else "")
                for d in data for key in ("path", "pathPrefix", "pathPattern", "pathAdvancedPattern")
                if self.attr(d, key)}) or [""]
            for scheme in schemes:
                for host in hosts:
                    # Without a host Android ignores the paths.
                    for path in paths if host else [""]:
                        found.append({
                            "uri": f"{scheme}://{host}{path}",
                            "scheme": scheme,
                            "browsable": BROWSABLE in cats,
                            "verified": bool(self.flag(flt, "autoVerify", False)),
                        })
        return found

    def exported(self, node):
        """Return (is exported, reason). Unclear cases count as exported."""
        explicit = self.flag(node, "exported", "absent")
        if explicit is None:
            return True, f"exported={self.attr(node, 'exported')} could not be resolved, check it"
        if explicit != "absent":
            return explicit, "exported=true" if explicit else "exported=false"
        if node.tag == "provider":
            if self.target_sdk is None:
                return False, "exported not set"
            return self.target_sdk < 17, "exported not set, defaults to true below target SDK 17"
        if node.find("intent-filter") is not None:
            return True, "exported not set, but an intent filter makes it exported"
        return False, "exported not set"

    def component(self, node):
        kind = node.tag
        is_exported, reason = self.exported(node)
        raw_name = self.attr(node, "name", "")
        own = self.attr(node, "permission")
        # An alias needs its own permission, nothing is inherited.
        fallback = None if kind == "activity-alias" else self.attr(self.app, "permission")
        item = {
            "kind": kind, "name": self.full_name(raw_name), "exported": is_exported,
            "reason": reason, "permission": own or fallback, "links": self.links(node),
            "actions": sorted({self.attr(a, "name", "") for a in node.findall("intent-filter/action")}),
            "findings": [], "test": [],
        }
        enabled = self.flag(node, "enabled", True) is not False
        app_enabled = self.flag(self.app, "enabled", True) is not False
        if is_exported and not (enabled and app_enabled):
            item["findings"].append(finding(
                "INFO", "exported but disabled, the app may still enable it at runtime"))
        elif is_exported and kind == "provider":
            self._review_provider(node, item)
        elif is_exported:
            self._review_component(node, item)
        elif kind == "provider" and self.flag(node, "grantUriPermissions", False):
            item["findings"].append(finding(
                "INFO", "not exported, but can grant URI access. Look for intents that return its URIs"))
        if is_exported:
            item["test"] = self.commands(item, node)
        return item

    def _guard(self, item, permission, base, what):
        """Add the finding for one permission check. base is the severity when unguarded."""
        lower = {"HIGH": "MEDIUM", "MEDIUM": "LOW", "LOW": "LOW"}[base]
        level = self.level(permission)
        severity, text = {
            "none": (base, f"any app can {what}, no permission needed"),
            "weak": (lower, f"any app can {what} after requesting {permission}"),
            "undefined": (lower, f"to {what} needs {permission}, which this manifest does not define. "
                                 "If no installed app defines it, a malicious app can"),
            "unknown": ("INFO", f"to {what} needs {permission}, look up its protection level"),
            "strong": ("INFO", f"to {what} needs {permission} (signature or system only)"),
        }[level]
        item["findings"].append(finding(severity, text))
        return level

    def _review_component(self, node, item):
        kind = item["kind"]
        launcher = any(
            MAIN in {self.attr(a, "name") for a in f.findall("action")}
            and LAUNCHER in {self.attr(c, "name") for c in f.findall("category")}
            for f in node.findall("intent-filter"))
        if launcher and not item["permission"]:
            item["findings"].append(finding("INFO", "launcher entry, exported on purpose. Still check its extras"))
        else:
            verb = {"service": "start or bind it", "receiver": "send it broadcasts"}.get(kind, "start it")
            level = self._guard(item, item["permission"], "LOW" if kind == "receiver" else "MEDIUM", verb)
            if kind == "activity-alias":
                self._review_alias(node, item, level)

        browsable = [link for link in item["links"] if link["browsable"]]
        if browsable and self.level(item["permission"]) == "none":
            item["findings"].append(finding("MEDIUM", "a web page can open it through its deep links"))
        custom = sorted({link["scheme"] for link in browsable} - {"http", "https"})
        if custom:
            item["findings"].append(finding(
                "LOW", f"custom scheme {', '.join(custom)} can be claimed by another app, "
                       "check for tokens or OAuth codes in the link"))
        if any(link["scheme"] in ("http", "https") and not link["verified"] for link in browsable):
            item["findings"].append(finding(
                "LOW", "web links without autoVerify=true are not verified App Links"))

    def _review_alias(self, node, item, level):
        target = self.full_name(self.attr(node, "targetActivity", ""))
        for activity in self.app.findall("activity"):
            if self.full_name(self.attr(activity, "name", "")) != target:
                continue
            guard = self.level(self.attr(activity, "permission") or self.attr(self.app, "permission"))
            if level in ("none", "weak") and (not self.exported(activity)[0] or guard == "strong"):
                item["findings"].append(finding(
                    "MEDIUM", f"opens {target}, which is protected when called directly"))

    def _review_provider(self, node, item):
        # readPermission and writePermission win over permission.
        read = self.attr(node, "readPermission") or item["permission"]
        write = self.attr(node, "writePermission") or item["permission"]
        self._guard(item, read, "HIGH", "read from it")
        self._guard(item, write, "HIGH", "write to it")
        if node.find("path-permission") is not None:
            item["findings"].append(finding("INFO", "has path-permission rules, try path variations around them"))

    def commands(self, item, node):
        """adb commands for a component, quoted for the local and the device shell."""
        def adb(*words):
            return "adb shell " + shlex.quote(" ".join(shlex.quote(w) for w in words))

        if item["kind"] == "provider":
            names = [a.strip() for a in self.attr(node, "authorities", "").split(";") if a.strip()]
            return [adb("content", "query", "--uri", f"content://{name}/") for name in names]
        target = f"{self.package or 'PACKAGE'}/{item['name']}"
        if item["kind"] == "service":
            return [adb("am", "start-service", "-n", target)]
        if item["kind"] == "receiver":
            action = ["-a", item["actions"][0]] if item["actions"] else []
            return [adb("am", "broadcast", *action, "-n", target)]
        out = [adb("am", "start", "-n", target)]
        uris = dict.fromkeys(link["uri"] for link in item["links"])
        return out + [adb("am", "start", "-a", VIEW, "-d", uri, "-n", target) for uri in list(uris)[:3]]

    def app_findings(self):
        out, app, sdk = [], self.app, self.target_sdk
        if self.flag(app, "debuggable", False):
            out.append(finding("HIGH", "debuggable=true, anyone with adb access can run code as the app"))
        if self.flag(app, "testOnly", False):
            out.append(finding("LOW", "testOnly=true, this looks like a test build"))
        if app.get(ANDROID + "networkSecurityConfig"):
            out.append(finding("INFO", "uses a network security config, read that file for cleartext "
                                       "domains and user CAs"))
        elif self.flag(app, "usesCleartextTraffic", sdk is not None and sdk < 28):
            out.append(finding("MEDIUM", "cleartext HTTP is allowed for the whole app"))
        if self.flag(app, "allowBackup", True):
            out.append(finding("LOW", "allowBackup is on, check whether tokens end up in backups"))
        for name, level in self.permissions.items():
            if level in ("normal", "dangerous"):
                out.append(finding("LOW", f"defines permission {name} as {level}, so any app can request it"))
        for node in self.root.iter("meta-data"):
            for label, pattern in KEY_PATTERNS:
                match = pattern.search(self.attr(node, "value", ""))
                if match:
                    out.append(finding("LOW", f"{label} in meta-data {self.attr(node, 'name')}: "
                                              f"{match.group()[:8]}... check its restrictions"))
        if sdk is None:
            out.append(finding("INFO", "target SDK unknown, pass --target-sdk for exact defaults"))
        return out

    def review(self):
        components = [self.component(n) for n in self.app if n.tag in KINDS]
        for item in components:
            item["findings"].sort(key=lambda f: ORDER[f["severity"]])
        components.sort(key=lambda c: (top(c), KINDS.index(c["kind"]), c["name"]))
        return {
            "package": self.package, "target_sdk": self.target_sdk,
            "app": sorted(self.app_findings(), key=lambda f: ORDER[f["severity"]]),
            "components": components,
        }


def top(item):
    return min((ORDER[f["severity"]] for f in item["findings"]), default=len(ORDER))


def load(path, target_sdk=None, package=None):
    """Accept a manifest file or an apktool output folder."""
    if os.path.isdir(path):
        path = os.path.join(path, "AndroidManifest.xml")
    folder = os.path.dirname(os.path.abspath(path))
    return Manifest(parse_xml(path), load_values(folder), target_sdk or sdk_from_apktool(folder), package)


def show(report, limit, color):
    def line(item):
        sev = item["severity"]
        label = f"{COLORS[sev]}{sev:<6}\033[0m" if color else f"{sev:<6}"
        print(f"  {label} {item['text']}")

    exported = sum(c["exported"] for c in report["components"])
    print(f"{report['package'] or '(no package name)'}  target SDK {report['target_sdk'] or 'unknown'}, "
          f"{exported} of {len(report['components'])} components exported")
    app = [f for f in report["app"] if ORDER[f["severity"]] <= limit]
    if app:
        print("\napplication")
        for item in app:
            line(item)
    for comp in report["components"]:
        if top(comp) > limit:
            continue
        print(f"\n{comp['kind']} {comp['name']}  ({comp['reason']})")
        for item in comp["findings"]:
            if ORDER[item["severity"]] <= limit:
                line(item)
        for link in comp["links"]:
            print(f"  link   {link['uri']}")
        for command in comp["test"]:
            print(f"  $ {command}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="List what an Android app exposes, from its decoded manifest.")
    ap.add_argument("path", help="AndroidManifest.xml or an apktool output folder")
    ap.add_argument("--target-sdk", type=int, help="override the target SDK version")
    ap.add_argument("--package", help="package name, if the manifest has none (Gradle source trees)")
    ap.add_argument("--min-severity", choices=[s.lower() for s in ORDER], default="low",
                    help="hide findings below this level (default: low)")
    ap.add_argument("--links", action="store_true", help="only print the deep links of exported activities")
    ap.add_argument("--json", action="store_true", help="JSON output with everything, ignores --min-severity")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args(argv)

    try:
        report = load(args.path, args.target_sdk, args.package).review()
    except (OSError, ManifestError) as err:
        print(f"[!] {args.path}: {err}", file=sys.stderr)
        return 2

    if args.links:
        uris = {link["uri"] for c in report["components"] if c["exported"] for link in c["links"]}
        for uri in sorted(uris):
            print(uri)
    elif args.json:
        print(json.dumps(report, indent=2))
    else:
        show(report, ORDER[args.min_severity.upper()], sys.stdout.isatty() and not args.no_color)
    found = report["app"] + [f for c in report["components"] for f in c["findings"]]
    return 1 if any(f["severity"] == "HIGH" for f in found) else 0


if __name__ == "__main__":
    sys.exit(main())
