import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
import zlib
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import saml_triage as st

EXAMPLES = os.path.join(HERE, "..", "examples")
with open(os.path.join(EXAMPLES, "response.xml"), encoding="utf-8") as handle:
    SAMPLE = handle.read()

XMLNS = " ".join(f'xmlns:{p}="{u}"' for p, u in st.NS.items())
ACS = "https://sp.example.com/acs"
SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
LOGIN = f'<samlp:AuthnRequest {XMLNS} ID="_q" AssertionConsumerServiceURL="{ACS}"/>'


def signature(target, method=SHA256, extra="", transform="http://www.w3.org/2001/10/xml-exc-c14n#"):
    return (f'<ds:Signature><ds:SignedInfo><ds:SignatureMethod Algorithm="{method}"/>'
            f'<ds:Reference URI="{target}"><ds:Transforms><ds:Transform Algorithm="{transform}"/>'
            f'</ds:Transforms><ds:DigestMethod Algorithm="{st.NS["xenc"]}sha256"/></ds:Reference>'
            f'</ds:SignedInfo>{extra}</ds:Signature>')


def assertion(sig="", aid="_a", name="bob"):
    """An assertion with nothing wrong in it, apart from the signature you pass."""
    return (f'<saml:Assertion ID="{aid}">{sig}<saml:Subject><saml:NameID>{name}</saml:NameID>'
            f'<saml:SubjectConfirmation Method="{st.BEARER}"><saml:SubjectConfirmationData '
            f'Recipient="{ACS}" NotOnOrAfter="2026-01-01T00:05:00.123Z"/></saml:SubjectConfirmation>'
            '</saml:Subject><saml:Conditions NotBefore="2026-01-01T00:00:00Z" '
            'NotOnOrAfter="2026-01-01T00:05:00Z"><saml:AudienceRestriction><saml:Audience>sp'
            '</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion>')


def response(body, attrs=f'Destination="{ACS}" InResponseTo="_q"'):
    return f'<samlp:Response {XMLNS} ID="_r" {attrs}>{body}</samlp:Response>'


def check(text):
    return [(f["severity"], f["message"]) for f in st.triage(text)[0]["findings"]]


def severity(findings, fragment):
    return next((s for s, m in findings if fragment in m), None)


def b64(text):
    return base64.b64encode(text.encode()).decode()


def deflated(text):
    packer = zlib.compressobj(wbits=-15)
    return base64.b64encode(packer.compress(text.encode()) + packer.flush()).decode()


class InputTests(unittest.TestCase):
    def kind(self, text):
        return [r["type"] for r in st.triage(text)]

    def test_encodings(self):
        code = b64(SAMPLE)
        wrapped = "\n".join(code[i:i + 76] for i in range(0, len(code), 76))
        urlsafe = code.replace("+", "-").replace("/", "_").rstrip("=")
        declared = '<?xml version="1.0" encoding="UTF-16"?>\n' + SAMPLE
        for text in (SAMPLE, declared, code, wrapped, urlsafe, quote(code, safe="")):
            self.assertEqual(self.kind(text), ["Response"])

    def test_raw_request_and_form(self):
        body = f"POST /acs HTTP/1.1\nHost: sp\n\nSAMLResponse={quote(b64(SAMPLE), safe='')}&RelayState=x"
        self.assertEqual(self.kind(body), ["Response"])
        form = f'<html><form><input value="{b64(SAMPLE)}" type="hidden" name="SAMLResponse"/></form>'
        self.assertEqual(self.kind(form), ["Response"])

    def test_redirect_urls(self):
        url = "https://idp/sso?SAMLRequest=" + quote(deflated(LOGIN), safe="")
        self.assertEqual(self.kind(url + "\n" + url), ["AuthnRequest", "AuthnRequest"])
        self.assertEqual(severity(check(url), "different one"), "LOW")
        signed = check(url + "&SigAlg=" + quote(st.NS["ds"] + "rsa-sha1", safe="") + "&Signature=AAAA")
        self.assertIsNone(severity(signed, "different one"))
        self.assertEqual(severity(signed, "query string signature uses rsa-sha1"), "MEDIUM")

    def test_rejects(self):
        dtd = '<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>'
        bomb = deflated("<a>" + " " * (st.MAX_XML + 10) + "</a>")
        for text in ("hello there!", "<a/>", "<a>", dtd, b64(dtd), b64("plain"), bomb, ""):
            with self.assertRaises(ValueError):
                st.triage(text)


class SignatureTests(unittest.TestCase):
    def test_signed_assertion_is_quiet(self):
        found = check(response(assertion(signature("#_a"))))
        self.assertEqual([s for s, _ in found], ["INFO"])

    def test_fully_signed_is_clean(self):
        self.assertEqual(check(response(signature("#_r") + assertion(signature("#_a")))), [])

    def test_unsigned(self):
        self.assertEqual(severity(check(response(assertion())), "no signature covers"), "HIGH")

    def test_outer_signature_covers_assertion(self):
        for uri in ("#_r", "", "#xpointer(id('_r'))"):
            found = check(response(signature(uri) + assertion()))
            self.assertIsNone(severity(found, "no signature covers"))
            self.assertEqual(severity(found, "only the outer Response"), "INFO")

    def test_wrapping_shapes(self):
        evil = check(response(assertion(aid="_evil") + assertion(signature("#_a"))))
        self.assertEqual(severity(evil, "only 1 of 2"), "HIGH")
        moved = check(response(assertion(signature("#_a"), aid="_evil") + assertion()))
        self.assertEqual(severity(moved, "not at the element"), "HIGH")
        hidden = check(response(assertion(signature("#_a", extra=f"<ds:Object>{assertion(aid='_b')}</ds:Object>"))))
        self.assertEqual(severity(hidden, "hidden inside <Object>"), "HIGH")
        same = check(response(assertion(signature("#_a")) + assertion()))
        self.assertEqual(severity(same, "used more than once"), "HIGH")

    def test_algorithms(self):
        old = check(response(assertion(signature("#_a", st.NS["ds"] + "rsa-sha1"))))
        self.assertEqual(severity(old, "rsa-sha1"), "MEDIUM")
        mac = check(response(assertion(signature("#_a", "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"))))
        self.assertEqual(severity(mac, "shared key"), "MEDIUM")
        xslt = check(response(assertion(signature("#_a", transform="http://www.w3.org/TR/1999/REC-xslt-19991116"))))
        self.assertEqual(severity(xslt, "does not allow"), "MEDIUM")


class ContentTests(unittest.TestCase):
    def test_missing_restrictions(self):
        bare = (f'<saml:Assertion ID="_a">{signature("#_a")}<saml:Subject>'
                f'<saml:SubjectConfirmation Method="{st.BEARER}"/></saml:Subject></saml:Assertion>')
        found = check(response(bare, attrs=""))
        for text, level in (("no Audience", "MEDIUM"), ("no Recipient", "MEDIUM"), ("test replay", "MEDIUM"),
                            ("no Destination", "LOW"), ("no InResponseTo", "INFO")):
            self.assertEqual(severity(found, text), level, text)

    def test_comment_in_name(self):
        text = response(assertion(signature("#_a"), name="admin@x.com<!-- c -->.evil.com"))
        self.assertEqual(severity(check(text), "XML comment inside NameID"), "MEDIUM")
        summary = st.triage(text, show_values=True)[0]["summary"]
        self.assertTrue(any("admin@x.com.evil.com" in i["value"] for i in summary))

    def test_encrypted(self):
        item = (f'<saml:EncryptedAssertion><xenc:EncryptionMethod Algorithm="{st.NS["xenc"]}aes128-cbc"/>'
                f'<xenc:EncryptionMethod Algorithm="{st.NS["xenc"]}rsa-1_5"/></saml:EncryptedAssertion>')
        found = check(response(item))
        self.assertEqual(severity(found, "rsa-1_5"), "MEDIUM")
        self.assertEqual(severity(found, "padding oracle"), "LOW")
        self.assertEqual(severity(found, "no visible signature"), "LOW")
        self.assertIsNone(severity(found, "no signature covers"))

    def test_logout_and_metadata(self):
        self.assertEqual(severity(check(f'<samlp:LogoutRequest {XMLNS} ID="_l"/>'), "forced logout"), "LOW")
        with open(os.path.join(EXAMPLES, "sp-metadata.xml"), encoding="utf-8") as handle:
            text = handle.read()
        self.assertEqual(severity(check(text), "plain HTTP"), "MEDIUM")
        self.assertEqual(severity(check(text), "WantAssertionsSigned"), "LOW")
        signed = text.replace("<md:SPSSODescriptor", '<md:SPSSODescriptor WantAssertionsSigned="true"')
        self.assertIsNone(severity(check(signed), "WantAssertionsSigned"))


class CliTests(unittest.TestCase):
    def run_cli(self, text, *flags):
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "message.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text)
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = st.main([path, *flags])
        return code, out.getvalue(), err.getvalue()

    def test_values_hidden_by_default(self):
        for flags in ([], ["--json"]):
            code, out, _ = self.run_cli(SAMPLE, *flags)
            self.assertEqual(code, 0)
            self.assertNotIn("alice", out)
            self.assertNotIn("viewer", out)
        self.assertIn("role = viewer", self.run_cli(SAMPLE, "--show-values")[1])

    def test_json_and_xml(self):
        data = json.loads(self.run_cli(SAMPLE, "--json")[1])
        self.assertEqual(data["type"], "Response")
        self.assertEqual(self.run_cli(b64(SAMPLE), "--xml")[1].strip(), SAMPLE.strip())

    def test_exit_codes(self):
        self.assertEqual(self.run_cli(response(assertion()))[0], 1)
        code, _, err = self.run_cli("hello there!")
        self.assertEqual(code, 2)
        self.assertIn("not XML", err)


if __name__ == "__main__":
    unittest.main()
