#!/usr/bin/env python3
"""saml-triage: decode SAML messages and metadata and point out what to test.

Fully offline. It reads what is signed and what is missing, but it does not
verify signatures. Names and attribute values are hidden unless you ask.
"""
import argparse
import base64
import binascii
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
import zlib
from collections import Counter
from datetime import datetime
from html.parser import HTMLParser
from urllib.parse import unquote
from xml.parsers import expat

MAX_XML = 5 * 1024 * 1024
LONG_LIFETIME_MIN = 60
ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
COLORS = {"HIGH": "\033[31m", "MEDIUM": "\033[33m", "LOW": "\033[36m", "INFO": "\033[90m"}

NS = {
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
    "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
    "md": "urn:oasis:names:tc:SAML:2.0:metadata",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
    "xenc": "http://www.w3.org/2001/04/xmlenc#",
}
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
# The only transforms that SAML allows (Core, section 5.4.4).
SAFE_TRANSFORMS = {
    NS["ds"] + "enveloped-signature",
    "http://www.w3.org/2001/10/xml-exc-c14n#",
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
}
ROLE_NAME = re.compile(r"role|group|admin|memberof|entitlement|permission|privilege", re.I)
PARAM = re.compile(r"\bSAML(?:Response|Request)=([^&\s\"'<>]+)([^\s\"'<>]*)")


def q(name):
    """Turn 'saml:Assertion' into the name ElementTree uses."""
    prefix, _, local = name.partition(":")
    return "{%s}%s" % (NS[prefix], local)


def local(tag):
    return tag.rpartition("}")[2]


def algorithm(uri):
    """Short algorithm name, such as rsa-sha1."""
    return re.split(r"[#/]", uri)[-1] if uri else "none"


# --- input ---------------------------------------------------------------

class FormInputs(HTMLParser):
    """Collect SAMLResponse and SAMLRequest fields from a self-submitting form."""

    def __init__(self):
        super().__init__()
        self.values = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and attrs.get("name") in ("SAMLResponse", "SAMLRequest"):
            self.values.append(attrs.get("value") or "")


def decode(value):
    """Decode one parameter value: URL encoding, base64 and optional DEFLATE."""
    text = re.sub(r"\s+", "", unquote(value)).replace("-", "+").replace("_", "/")
    text = text.rstrip("=")
    try:
        raw = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("not XML, base64 or a SAML parameter") from None
    if raw.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"<"):
        return raw
    inflater = zlib.decompressobj(-15)
    try:
        xml = inflater.decompress(raw, MAX_XML)
    except zlib.error:
        raise ValueError("base64 decoded, but the content is not XML or DEFLATE") from None
    if inflater.unconsumed_tail:
        raise ValueError("message is larger than 5 MB once inflated")
    return xml


def extract(text):
    """Return [(xml_bytes, detached_sigalg or None)] found in a file or a paste."""
    text = text.lstrip("\ufeff").strip()
    form = FormInputs()
    if "SAMLRe" in text:
        form.feed(text)
    if form.values:
        return [(decode(v), None) for v in form.values]
    if text.startswith("<"):
        # The text is already decoded, so an encoding declaration would be wrong now.
        return [(re.sub(r"^<\?xml.*?\?>", "", text, flags=re.S).encode("utf-8"), None)]
    found = []
    for value, tail in PARAM.findall(text):
        # The redirect binding signs the query string instead of the XML.
        alg = None
        if re.search(r"&Signature=[^&]", tail):
            match = re.search(r"&SigAlg=([^&]+)", tail)
            alg = unquote(match.group(1)) if match else "unknown"
        found.append((decode(value), alg))
    return found or [(decode(text), None)]


def parse(xml):
    """Parse XML with comments kept. A DTD is refused, SAML never needs one."""
    def refuse(*_):
        raise ValueError("contains a DTD, refusing to parse it")

    guard = expat.ParserCreate()
    guard.StartDoctypeDeclHandler = refuse
    try:
        guard.Parse(xml, True)
        parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True))
        return ET.fromstring(xml, parser)
    except (expat.ExpatError, ET.ParseError) as err:
        raise ValueError(f"invalid XML: {err}") from None


# --- checks --------------------------------------------------------------

def when(text):
    """Parse a SAML UTC timestamp, or return None."""
    match = re.match(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", text or "")
    try:
        return datetime.strptime(match.group(), "%Y-%m-%dT%H:%M:%S") if match else None
    except ValueError:
        return None


def reference_id(uri):
    match = re.fullmatch(r"#xpointer\(id\(['\"](.+)['\"]\)\)", uri)
    return match.group(1) if match else uri.lstrip("#")


class Review:
    def __init__(self, root, detached=None, show_values=False):
        self.root = root
        self.detached = detached
        self.show_values = show_values
        self.findings = []
        self.summary = []
        self.parents = {child: parent for parent in root.iter() for child in parent}

    def add(self, severity, message):
        if (severity, message) not in self.findings:
            self.findings.append((severity, message))

    def note(self, key, value):
        if value:
            self.summary.append((key, value))

    def ancestors(self, el):
        while el is not None:
            yield el
            el = self.parents.get(el)

    def text(self, el):
        """Full text of an element, without the text of any comments in it."""
        return (el.text or "") + "".join(
            ("" if child.tag is ET.Comment else self.text(child)) + (child.tail or "") for child in el)

    def run(self):
        kind = local(self.root.tag)
        if self.root.tag in (q("md:EntityDescriptor"), q("md:EntitiesDescriptor")):
            self.metadata()
        elif self.root.tag in (q("samlp:Response"), q("saml:Assertion")):
            self.signatures()
            self.response()
        elif self.root.tag in (q("samlp:AuthnRequest"), q("samlp:LogoutRequest"),
                               q("samlp:LogoutResponse")):
            self.signatures()
            self.request(kind)
        else:
            raise ValueError(f"<{kind}> is not a SAML 2.0 message or metadata")
        self.findings.sort(key=lambda f: ORDER[f[0]])
        return kind

    def signatures(self):
        """Work out which elements are signed. Sets self.signed."""
        self.signed = set()
        ids = Counter(el.get("ID") for el in self.root.iter() if el.get("ID"))
        for dup in (i for i, n in ids.items() if n > 1):
            self.add("HIGH", f"ID {dup} is used more than once, the signature may point at the wrong element")
        if self.detached:
            self.signed.add(self.root)
            self.weak(self.detached, "query string signature")

        for sig in self.root.iter(q("ds:Signature")):
            parent = self.parents.get(sig)
            name = local(parent.tag) if parent is not None else "nothing"
            method = sig.find("ds:SignedInfo/ds:SignatureMethod", NS)
            self.weak(method.get("Algorithm") if method is not None else "", f"{name} signature")
            refs = sig.findall("ds:SignedInfo/ds:Reference", NS)
            if len(refs) != 1:
                self.add("MEDIUM", f"{name} signature has {len(refs)} references, SAML allows exactly one")
            for ref in refs:
                self.reference(ref, parent, name)
            if sig.find("ds:Object", NS) is not None:
                self.add("MEDIUM", f"{name} signature contains ds:Object, a hiding place in signature wrapping")
            cert = sig.find(".//ds:X509Certificate", NS)
            if cert is not None:
                self.note("signing cert", self.fingerprint(cert))
                self.add("INFO", "the certificate travels in the message, test if a self-signed one is accepted too")

    def reference(self, ref, parent, name):
        uri = ref.get("URI")
        if uri is None:
            self.add("MEDIUM", f"{name} signature reference has no URI, so the target is ambiguous")
        elif uri == "":
            self.signed.add(self.root)
        else:
            target = reference_id(uri)
            self.signed.update(el for el in self.root.iter() if el.get("ID") == target)
            if parent is None or parent.get("ID") != target:
                self.add("HIGH", f"{name} signature points at {uri}, not at the element it sits in (wrapping shape)")
        digest = ref.find("ds:DigestMethod", NS)
        self.weak(digest.get("Algorithm") if digest is not None else "", f"{name} digest")
        for transform in ref.findall("ds:Transforms/ds:Transform", NS):
            alg = transform.get("Algorithm", "")
            if alg not in SAFE_TRANSFORMS:
                risky = re.search(r"xslt|xpath", alg, re.I)
                self.add("MEDIUM" if risky else "LOW",
                         f"{name} signature uses transform {alg or '(none)'}, which SAML does not allow")

    def weak(self, uri, label):
        name = algorithm(uri)
        if re.search(r"sha1$|md5$", name, re.I):
            self.add("MEDIUM", f"{label} uses {name}, which is broken for signatures")
        elif re.search(r"hmac", name, re.I):
            self.add("MEDIUM", f"{label} uses {name}, a shared key, test key confusion with the public cert")

    def fingerprint(self, cert):
        try:
            der = base64.b64decode("".join((cert.text or "").split()), validate=True)
        except (binascii.Error, ValueError):
            return "not valid base64"
        return "sha256 " + hashlib.sha256(der).hexdigest()

    def plain_http(self, label, url):
        if (url or "").lower().startswith("http://"):
            self.add("MEDIUM", f"{label} uses plain HTTP: {url}")

    def response(self):
        root = self.root
        is_response = root.tag == q("samlp:Response")
        assertions = list(root.iter(q("saml:Assertion")))
        encrypted = list(root.iter(q("saml:EncryptedAssertion")))
        covered = {a for a in assertions if any(el in self.signed for el in self.ancestors(a))}

        self.note("issuer", root.findtext("saml:Issuer", None, NS))
        self.note("destination", root.get("Destination"))
        status = root.find("samlp:Status/samlp:StatusCode", NS)
        if status is not None:
            self.note("status", status.get("Value", "").rpartition(":")[2])

        if assertions and not covered:
            self.add("HIGH", "no signature covers the assertion, try changing the NameID")
        elif len(covered) < len(assertions):
            self.add("HIGH", f"only {len(covered)} of {len(assertions)} assertions are signed (wrapping shape)")
        if len(assertions) + len(encrypted) > 1:
            self.add("LOW", "more than one assertion, check which one the application uses")
        if is_response and root not in self.signed:
            if covered:
                self.add("INFO", "only the assertion is signed, Destination and Status can be changed. "
                                 "Test signature wrapping")
            elif encrypted and not assertions:
                self.add("LOW", "no visible signature, it can still be inside the encrypted assertion")
        elif is_response and any(a not in self.signed for a in assertions):
            self.add("INFO", "only the outer Response is signed, test if a bare unsigned assertion is accepted")
        if is_response:
            self.plain_http("Destination", root.get("Destination"))
            if not root.get("Destination"):
                self.add("LOW", "no Destination, the message is not tied to one endpoint")
            if not root.get("InResponseTo"):
                self.add("INFO", "no InResponseTo, so login may start at the IdP. Test login CSRF and replay")

        for item in encrypted:
            self.encrypted(item)
        for assertion in assertions:
            self.assertion(assertion)

    def encrypted(self, item):
        self.add("INFO", "encrypted assertion, its content could not be checked")
        for method in item.iter(q("xenc:EncryptionMethod")):
            name = algorithm(method.get("Algorithm"))
            if name == "rsa-1_5":
                self.add("MEDIUM", "key transport uses rsa-1_5, test for a Bleichenbacher oracle")
            elif name.endswith("-cbc"):
                self.add("LOW", f"{name} encryption has no integrity check, test for a padding oracle")

    def assertion(self, assertion):
        parent = self.parents.get(assertion)
        if parent is not None and parent.tag not in (
                q("samlp:Response"), q("saml:Advice"), q("saml:Evidence")):
            self.add("HIGH", f"assertion hidden inside <{local(parent.tag)}> (wrapping shape)")

        name_id = assertion.find("saml:Subject/saml:NameID", NS)
        if name_id is not None:
            fmt = algorithm(name_id.get("Format", "").replace(":", "/"))
            value = self.text(name_id) if self.show_values else "hidden"
            self.note("NameID", f"{value} ({fmt})")
        attributes = [a for a in assertion.iter(q("saml:Attribute")) if a.get("Name")]
        for attr in attributes:
            if self.show_values:
                values = ", ".join(self.text(v) for v in attr.findall("saml:AttributeValue", NS))
                self.note("attribute", f"{attr.get('Name')} = {values}")
        if attributes and not self.show_values:
            self.note("attributes", ", ".join(a.get("Name") for a in attributes))
        roles = [a.get("Name") for a in attributes if ROLE_NAME.search(algorithm(a.get("Name")))]
        if roles:
            self.add("INFO", "attributes that may control access: " + ", ".join(roles))
        for el in ([name_id] if name_id is not None else []) + list(assertion.iter(q("saml:AttributeValue"))):
            if any(child.tag is ET.Comment for child in el):
                self.add("MEDIUM", f"XML comment inside {local(el.tag)}, some parsers cut the value there")

        self.conditions(assertion)
        for confirm in assertion.findall("saml:Subject/saml:SubjectConfirmation", NS):
            if confirm.get("Method") == BEARER:
                self.bearer(confirm.find("saml:SubjectConfirmationData", NS))

    def conditions(self, assertion):
        conditions = assertion.find("saml:Conditions", NS)
        audiences = [] if conditions is None else [
            (a.text or "").strip() for a in conditions.iter(q("saml:Audience"))]
        self.note("audience", ", ".join(filter(None, audiences)))
        if not any(audiences):
            self.add("MEDIUM", "no Audience, an assertion made for another application may work here")
        end = when(conditions.get("NotOnOrAfter")) if conditions is not None else None
        if end is None:
            self.add("LOW", "Conditions has no NotOnOrAfter")
            return
        start = when(conditions.get("NotBefore")) or when(assertion.get("IssueInstant"))
        if start:
            minutes = (end - start).total_seconds() / 60
            self.note("valid for", f"{minutes:.0f} minutes, until {end} UTC")
            if minutes > LONG_LIFETIME_MIN:
                self.add("LOW", f"assertion is valid for {minutes:.0f} minutes, which helps replay")

    def bearer(self, data):
        data = data if data is not None else ET.Element("none")
        recipient = data.get("Recipient")
        self.note("recipient", recipient)
        if not recipient:
            self.add("MEDIUM", "bearer confirmation has no Recipient, the assertion is not tied to one endpoint")
        self.plain_http("Recipient", recipient)
        if not when(data.get("NotOnOrAfter")):
            self.add("MEDIUM", "bearer confirmation has no NotOnOrAfter, test replay")
        destination = self.root.get("Destination")
        if recipient and destination and recipient != destination:
            self.add("LOW", "Recipient and Destination are different URLs")

    def request(self, kind):
        root = self.root
        self.note("issuer", root.findtext("saml:Issuer", None, NS))
        self.note("destination", root.get("Destination"))
        self.plain_http("Destination", root.get("Destination"))
        signed = root in self.signed
        if kind == "AuthnRequest":
            acs = root.get("AssertionConsumerServiceURL")
            self.note("ACS URL", acs)
            self.plain_http("ACS URL", acs)
            if acs and not signed:
                self.add("LOW", "unsigned request with an ACS URL, test if the IdP accepts a different one")
            elif not signed:
                self.add("INFO", "request is not signed, which is common")
        elif not signed:
            self.add("LOW", f"{kind} is not signed, test forced logout")

    def metadata(self):
        for entity in self.root.iter(q("md:EntityDescriptor")):
            self.note("entity", entity.get("entityID"))
            for sp in entity.findall("md:SPSSODescriptor", NS):
                if sp.get("WantAssertionsSigned", "").strip() not in ("true", "1"):
                    self.add("LOW", "SP does not ask for signed assertions (WantAssertionsSigned), "
                                    "test an unsigned one")
            for idp in entity.findall("md:IDPSSODescriptor", NS):
                if idp.get("WantAuthnRequestsSigned", "").strip() not in ("true", "1"):
                    self.add("INFO", "IdP accepts unsigned login requests, test the ACS URL check")
            for el in entity.iter():
                if isinstance(el.tag, str) and el.get("Location"):
                    binding = el.get("Binding", "").rpartition(":")[2]
                    self.note(local(el.tag), f"{el.get('Location')} ({binding})")
                    self.plain_http(local(el.tag), el.get("Location"))
            for cert in entity.iter(q("ds:X509Certificate")):
                self.note("cert", self.fingerprint(cert))


# --- output --------------------------------------------------------------

def triage(text, show_values=False):
    """Review everything found in a file and return a list of result dicts."""
    results = []
    for xml, detached in extract(text):
        root = parse(xml)
        review = Review(root, detached, show_values)
        kind = review.run()
        results.append({
            "type": kind,
            "summary": [{"field": k, "value": v} for k, v in review.summary],
            "findings": [{"severity": s, "message": m} for s, m in review.findings],
            "xml": xml.decode("utf-8", "replace"),
        })
    return results


def clean(text):
    """Keep control characters from the message out of the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text).strip())


def show(source, result, color):
    print(f"\n{source}  ({result['type']})")
    for item in result["summary"]:
        print(f"  {item['field']}: {clean(item['value'])}")
    for f in result["findings"]:
        label = f"{f['severity']:<6}"
        if color:
            label = COLORS[f["severity"]] + label + "\033[0m"
        print(f"  {label} {clean(f['message'])}")
    if not result["findings"]:
        print("  nothing to report")


def read(path):
    if path == "-":
        data = sys.stdin.buffer.read()
    else:
        with open(path, "rb") as handle:
            data = handle.read()
    utf16 = data.startswith((b"\xff\xfe", b"\xfe\xff"))
    return data.decode("utf-16" if utf16 else "utf-8", "replace")


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Decode SAML messages and metadata and point out what to test. Offline.")
    ap.add_argument("files", nargs="+",
                    help="XML, base64, a SAML URL, a raw request or an HTML form, - for stdin")
    ap.add_argument("--xml", action="store_true",
                    help="only print the decoded XML (contains the real values)")
    ap.add_argument("--show-values", action="store_true", help="show the NameID and attribute values")
    ap.add_argument("--json", action="store_true", help="JSON lines output")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args(argv)

    color = sys.stdout.isatty() and not args.no_color
    high = failed = False
    for path in args.files:
        try:
            results = triage(read(path), args.show_values)
        except (OSError, ValueError) as err:
            print(f"[!] {path}: {err}", file=sys.stderr)
            failed = True
            continue
        for result in results:
            xml = result.pop("xml")
            high = high or any(f["severity"] == "HIGH" for f in result["findings"])
            if args.xml:
                print(xml)
            elif args.json:
                print(json.dumps({"source": path, **result}))
            else:
                show("stdin" if path == "-" else path, result, color)
    if high:
        return 1
    return 2 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
