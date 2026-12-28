import contextlib
import io
import json
import os
import shlex
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import manifest_triage as mt  # noqa: E402

HEAD = '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.shop">'
VIEW = ('<action android:name="android.intent.action.VIEW"/>'
        '<category android:name="android.intent.category.BROWSABLE"/>')


def review(app, before="", attrs="", sdk=33, values=None):
    text = f"{HEAD}{before}<application {attrs}>{app}</application></manifest>"
    return mt.Manifest(mt.ET.fromstring(text), values, sdk).review()


def one(app, **kwargs):
    return review(app, **kwargs)["components"][0]


def severities(item):
    return [f["severity"] for f in item["findings"]]


def texts(findings):
    return " | ".join(f["text"] for f in findings)


class ExportedRules(unittest.TestCase):
    def test_intent_filter_exports_by_default(self):
        self.assertTrue(one('<service android:name=".S"><intent-filter/></service>')["exported"])
        self.assertFalse(one('<service android:name=".S"/>')["exported"])

    def test_explicit_false_wins(self):
        item = one('<service android:name=".S" android:exported="false"><intent-filter/></service>')
        self.assertFalse(item["exported"])
        self.assertEqual(item["test"], [])

    def test_provider_default_depends_on_target_sdk(self):
        xml = '<provider android:name=".P" android:authorities="a.b"/>'
        self.assertTrue(one(xml, sdk=16)["exported"])
        self.assertFalse(one(xml, sdk=17)["exported"])

    def test_bool_reference(self):
        xml = '<service android:name=".S" android:exported="@bool/exp"/>'
        self.assertFalse(one(xml, values={"@bool/exp": "false"})["exported"])
        unresolved = one(xml)
        self.assertTrue(unresolved["exported"])
        self.assertIn("could not be resolved", unresolved["reason"])

    def test_disabled_is_only_info(self):
        item = one('<service android:name=".S" android:exported="true" android:enabled="false"/>')
        self.assertEqual(severities(item), ["INFO"])


class Permissions(unittest.TestCase):
    def service(self, permission, before=""):
        return one(f'<service android:name=".S" android:exported="true" android:permission="{permission}"/>',
                   before=before)

    def test_levels(self):
        for level, expected in (("0x0", "LOW"), ("0x1", "LOW"), ("0x2", "INFO"), ("0x12", "INFO"),
                                ("signature|privileged", "INFO"), ("signatureOrSystem", "INFO"),
                                ("normal", "LOW")):
            with self.subTest(level=level):
                before = f'<permission android:name="x.P" android:protectionLevel="{level}"/>'
                self.assertEqual(severities(self.service("x.P", before)), [expected])

    def test_missing_level_means_normal(self):
        self.assertEqual(severities(self.service("x.P", '<permission android:name="x.P"/>')), ["LOW"])

    def test_undefined_permission(self):
        self.assertIn("does not define", texts(self.service("x.TYPO")["findings"]))

    def test_framework_permissions(self):
        self.assertEqual(severities(self.service("android.permission.BIND_JOB_SERVICE")), ["INFO"])
        self.assertEqual(severities(self.service("android.permission.INTERNET")), ["LOW"])

    def test_application_permission_is_the_fallback(self):
        item = one('<service android:name=".S" android:exported="true"/>',
                   attrs='android:permission="android.permission.BIND_X"')
        self.assertEqual(severities(item), ["INFO"])

    def test_provider_read_and_write_are_separate(self):
        item = one('<provider android:name=".P" android:authorities="a.b;c.d" android:exported="true" '
                   'android:writePermission="android.permission.BIND_X"/>')
        self.assertEqual(severities(item), ["HIGH", "INFO"])
        self.assertEqual(len(item["test"]), 2)


class Aliases(unittest.TestCase):
    ALIAS = ('<activity-alias android:name=".A" android:exported="true" {} android:targetActivity=".T"/>')

    def alias(self, target, extra="", attrs=""):
        report = review(target + self.ALIAS.format(extra), attrs=attrs)
        return next(c for c in report["components"] if c["kind"] == "activity-alias")

    def test_alias_bypasses_protected_target(self):
        for target in ('<activity android:name=".T" android:exported="false"/>',
                       '<activity android:name="com.example.shop.T" android:exported="true" '
                       'android:permission="android.permission.BIND_X"/>'):
            self.assertIn("protected when called directly", texts(self.alias(target)["findings"]))

    def test_alias_does_not_inherit_application_permission(self):
        item = self.alias('<activity android:name=".T" android:exported="true"/>',
                          attrs='android:permission="android.permission.BIND_X"')
        self.assertIsNone(item["permission"])
        self.assertIn("protected when called directly", texts(item["findings"]))

    def test_guarded_alias_is_fine(self):
        item = self.alias('<activity android:name=".T"/>', 'android:permission="android.permission.BIND_X"')
        self.assertEqual(severities(item), ["INFO"])


class DeepLinks(unittest.TestCase):
    def activity(self, data, attrs=""):
        return one(f'<activity android:name=".D" android:exported="true"><intent-filter {attrs}>'
                   f'{VIEW}{data}</intent-filter></activity>')

    def test_data_tags_combine(self):
        item = self.activity('<data android:scheme="https" android:host="a.test"/>'
                             '<data android:scheme="shop" android:host="pay"/>')
        self.assertEqual({link["uri"] for link in item["links"]},
                         {"https://a.test", "https://pay", "shop://a.test", "shop://pay"})

    def test_autoverify(self):
        data = '<data android:scheme="https" android:host="a.test" android:pathPrefix="/p"/>'
        self.assertIn("autoVerify", texts(self.activity(data)["findings"]))
        verified = self.activity(data, 'android:autoVerify="true"')
        self.assertNotIn("autoVerify", texts(verified["findings"]))
        self.assertEqual(verified["links"][0]["uri"], "https://a.test/p*")

    def test_custom_scheme(self):
        self.assertIn("custom scheme shop", texts(self.activity('<data android:scheme="shop"/>')["findings"]))

    def test_launcher_is_info(self):
        item = one('<activity android:name=".M" android:exported="true"><intent-filter>'
                   '<action android:name="android.intent.action.MAIN"/>'
                   '<category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity>')
        self.assertEqual(severities(item), ["INFO"])


class Commands(unittest.TestCase):
    def test_quoting_survives_both_shells(self):
        item = one('<service android:name=".Outer$In;id" android:exported="true"/>')
        local = shlex.split(item["test"][0])
        self.assertEqual(local[:2], ["adb", "shell"])
        self.assertEqual(shlex.split(local[2]),
                         ["am", "start-service", "-n", "com.example.shop/com.example.shop.Outer$In;id"])


class AppFlags(unittest.TestCase):
    def test_debuggable(self):
        self.assertIn("HIGH", [f["severity"] for f in review("", attrs='android:debuggable="true"')["app"]])

    def test_cleartext_default(self):
        self.assertIn("cleartext HTTP", texts(review("", sdk=27)["app"]))
        self.assertNotIn("cleartext HTTP", texts(review("", sdk=28)["app"]))
        config = 'android:usesCleartextTraffic="true" android:networkSecurityConfig="@xml/n"'
        self.assertNotIn("cleartext HTTP", texts(review("", attrs=config)["app"]))

    def test_backup(self):
        self.assertIn("allowBackup", texts(review("")["app"]))
        self.assertNotIn("allowBackup", texts(review("", attrs='android:allowBackup="false"')["app"]))

    def test_api_key_is_cut(self):
        key = "AIza" + "B" * 35
        out = texts(review(f'<meta-data android:name="k" android:value="{key}"/>')["app"])
        self.assertIn("Google API key", out)
        self.assertNotIn(key, out)


class Files(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name

    def write(self, name, data):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(data.encode() if isinstance(data, str) else data)
        return path

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = mt.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_apktool_folder(self):
        self.write("AndroidManifest.xml", HEAD + '<application><activity android:name=".D" android:exported="true">'
                   f'<intent-filter>{VIEW}<data android:scheme="@string/scheme" android:host="pay"/>'
                   '</intent-filter></activity></application></manifest>')
        self.write("apktool.yml", "sdkInfo:\n  minSdkVersion: '21'\n  targetSdkVersion: '26'\n")
        self.write("res/values/strings.xml", '<resources><string name="scheme">shop</string></resources>')
        self.assertEqual(self.run_cli(self.dir, "--links"), (0, "shop://pay\n", ""))
        code, out, _ = self.run_cli(self.dir, "--json")
        self.assertEqual((code, json.loads(out)["target_sdk"]), (0, 26))

    def test_exit_code_and_severity_filter(self):
        path = self.write("AndroidManifest.xml", HEAD + '<application android:debuggable="true"/></manifest>')
        code, out, _ = self.run_cli(path, "--min-severity", "high")
        self.assertEqual(code, 1)
        self.assertIn("debuggable", out)
        self.assertNotIn("allowBackup", out)

    def test_rejected_input(self):
        for data, hint in ((b"PK\x03\x04", "apktool"), (b"\x03\x00\x08\x00", "apktool"),
                           ('<!DOCTYPE a [<!ENTITY b "c">]><manifest/>', "DOCTYPE"),
                           ("<manifest>", "not valid XML"), ("<resources/>", "expected <manifest>")):
            with self.subTest(data=data):
                code, _, err = self.run_cli(self.write("bad.xml", data))
                self.assertEqual(code, 2)
                self.assertIn(hint, err)


if __name__ == "__main__":
    unittest.main()
