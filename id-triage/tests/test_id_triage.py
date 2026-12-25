import base64
import contextlib
import hashlib
import io
import json
import os
import sys
import unittest
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import id_triage as t

LIMIT = 500


def classify(value):
    return t.classify(value, LIMIT)


class Formats(unittest.TestCase):
    def check(self, value, fmt, level):
        found = classify(value)
        self.assertIsNotNone(found, value)
        self.assertEqual((found["format"], found["level"]), (fmt, level))
        return found["details"]

    def test_integers_and_timestamps(self):
        self.check("1042", "integer", "HIGH")
        d = self.check("1700000000", "unix timestamp (s)", "HIGH")
        self.assertEqual(d["time"], "2023-11-14T22:13:20Z")
        self.check("1700000000000", "unix timestamp (ms)", "HIGH")
        self.check("99999999999", "large integer", "UNKNOWN")

    def test_snowflake_documented_example(self):
        # example from Discord's API reference
        d = self.check("175928847299117063", "snowflake", "MEDIUM")
        self.assertEqual(d["time_by_epoch"]["Discord"], "2016-04-30T11:18:25Z")
        self.assertEqual((d["worker"], d["sequence"]), (32, 7))

    def test_rfc9562_vectors(self):
        for value, fmt in [("C232AB00-9414-11EC-B3C8-9F6BDECED846", "UUIDv1"),
                           ("1EC9414C-232A-6B00-B3C8-9F6BDECED846", "UUIDv6")]:
            d = self.check(value, fmt, "MEDIUM")
            self.assertEqual(d["time"], "2022-02-22T19:22:22Z")
            self.assertEqual(d["node_type"], "random")
        d = self.check("017F22E2-79B0-7CC3-98C4-DC0C0C07398F", "UUIDv7", "LOW")
        self.assertEqual(d["time"], "2022-02-22T19:22:22Z")
        self.check("919108f7-52d1-4320-9bac-f847db4148a8", "UUIDv4", "LOW")
        self.check("919108f752d143209bacf847db4148a8", "UUIDv4", "LOW")
        self.check("2ed6657d-e927-568b-95e1-2665a8aea6a2", "UUIDv5", "MEDIUM")
        self.check(str(uuid.UUID(int=0)), "UUID nil/max", "HIGH")

    def test_real_mac_is_reported(self):
        value = str(uuid.uuid1(node=0x001122334455, clock_seq=9))
        d = self.check(value, "UUIDv1", "MEDIUM")
        self.assertEqual(d["node"], "00:11:22:33:44:55")
        self.assertIn("real MAC", d["node_type"])

    def test_name_based_uuid_of_integer(self):
        for value, version in [(uuid.uuid5(uuid.NAMESPACE_OID, "77"), 5), (uuid.uuid3(uuid.NAMESPACE_DNS, "77"), 3)]:
            self.assertEqual(self.check(str(value), f"UUIDv{version}", "HIGH")["value"], 77)

    def test_hashes(self):
        for name in ("md5", "sha1", "sha256"):
            digest = hashlib.new(name, b"321").hexdigest()
            self.assertEqual(self.check(digest, f"{name} of an integer", "HIGH")["value"], 321)
        self.check(hashlib.sha1(b"hello").hexdigest(), "sha1-length hex", "UNKNOWN")
        self.check(hashlib.sha256(b"501").hexdigest(), "sha256-length hex", "UNKNOWN")

    def test_objectid(self):
        d = self.check("507f1f77bcf86cd799439011", "MongoDB ObjectId", "MEDIUM")
        self.assertEqual(d["time"], "2012-10-17T21:13:27Z")
        self.assertEqual(d["counter"], 0x439011)

    def test_ulid_and_ksuid(self):
        self.assertEqual(self.check("01ARZ3NDEKTSV4RRFFQ69G5FAV", "ULID", "LOW")["time"], "2016-07-30T23:54:10Z")
        self.assertEqual(self.check("0ujtsYcgvSTl8PAuAdqWYSMnLOv", "KSUID", "LOW")["time"], "2017-10-10T04:00:47Z")

    def test_wrapped_ids(self):
        d = self.check(base64.b64encode(b"User:123").decode(), "base64 > integer", "HIGH")
        self.assertEqual((d["decoded"], d["value"]), ("User:123", 123))
        value = base64.urlsafe_b64encode(b"gid://shop/Order/88").decode().rstrip("=")
        self.assertEqual(self.check(value, "base64 > integer", "HIGH")["value"], 88)
        self.assertEqual(self.check("INV-00042", "integer", "HIGH")["prefix"], "INV-")
        self.check("user-919108f7-52d1-4320-9bac-f847db4148a8", "UUIDv4", "LOW")

    def test_plain_words_do_not_match(self):
        for value in ("", "settings", "users", "api", "hello-world", "v1", "\u0663\u0664", "a" * 600):
            self.assertIsNone(classify(value), value)


class InputAndPatterns(unittest.TestCase):
    def test_urls(self):
        out = t.analyse(["https://x.test/api/v1/orders/1001/top-10?user=VXNlcjox&tab=info",
                         "https://x.test/api/v1/orders/1001"], LIMIT)
        self.assertEqual([(f["id"], f["where"]) for f in out], [("1001", "path"), ("VXNlcjox", "?user=")])

    def test_bad_url_is_skipped(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(t.analyse(["http://[bad/1"], LIMIT), [])
        self.assertIn("malformed", err.getvalue())

    def test_integer_gaps(self):
        notes = t.compare(t.analyse(["100", "103", "101"], LIMIT))
        self.assertEqual(len(notes), 1)
        self.assertIn("smallest gap 1, median gap 1.5", notes[0])

    def test_uuid1_window(self):
        a = uuid.UUID("c232ab00-9414-11ec-b3c8-9f6bdeced846")
        b = uuid.UUID(int=a.int + (5000 << 96))
        self.assertIn("5000 possible values", t.compare(t.analyse([str(a), str(b)], LIMIT))[0])

    def test_objectid_counter(self):
        notes = t.compare(t.analyse(["507f1f77bcf86cd799439011", "507f1f79bcf86cd799439014"], LIMIT))
        self.assertIn("counter moved by 3", notes[0])

    def test_unrelated_generators_are_not_compared(self):
        self.assertEqual(t.compare(t.analyse(["507f1f77bcf86cd799439011", "507f1f77aaaaaaaaaa439014"], LIMIT)), [])


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = t.main(list(args))
        return code, out.getvalue()

    def test_json_and_exit_codes(self):
        code, out = self.run_cli("--json", "--max-int", "10", "42")
        self.assertEqual((code, json.loads(out)["findings"][0]["level"]), (1, "HIGH"))
        code, out = self.run_cli("919108f7-52d1-4320-9bac-f847db4148a8")
        self.assertEqual(code, 0)
        self.assertIn("1 IDs: 0 high, 0 medium, 1 low", out)


if __name__ == "__main__":
    unittest.main()
