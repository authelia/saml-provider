"""Makes and checks the messages of the interop fixtures that generate.py doesn't: those of pysaml2 as the identity
provider of the service provider of this module, and those of single logout in both roles. See README.md.

Usage, in the container from testdata/interop, by generate.sh:

    messages.py metadata        writes messages/idp.xml, the metadata of pysaml2 as an identity provider
    messages.py generate        writes the messages of pysaml2, and messages/manifest.json
    messages.py verify <dir>    checks what this module sent, as TestInteropMessages wrote it to dir
"""

import base64
import contextlib
import hashlib
import html.parser
import json
import os
import random
import re
import shutil
import sys
import tempfile
import urllib.parse

import freezegun
import saml2.sigver
from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT
from saml2.config import IdPConfig
from saml2.metadata import create_metadata_string
from saml2.saml import (
    NAMEID_FORMAT_EMAILADDRESS,
    NAMEID_FORMAT_PERSISTENT,
    NAMEID_FORMAT_TRANSIENT,
    Issuer,
    NameID,
)
from saml2.samlp import STATUS_NO_PASSIVE, STATUS_RESPONDER, LogoutRequest, Status, StatusCode
from saml2.server import Server
from saml2.xmldsig import DIGEST_SHA256, DIGEST_SHA512, SIG_RSA_SHA256, SIG_RSA_SHA512

import config

DIRECTORY = "messages"
IDP = "https://pysaml2-idp.example.com/saml2/metadata"
SP = "https://sp.example.com/saml2/metadata"
SP_ACS = "https://sp.example.com/saml2/acs"
OUR_IDP = "https://idp.example.com/saml/metadata"
LOGOUT_SP = "sp-rsa-logout"
REQUEST_ID = "id-request"
RELAY_STATE = "/deep?a=b c&d=é"
BINDINGS = {"redirect": BINDING_HTTP_REDIRECT, "post": BINDING_HTTP_POST}
FORMATS = {"email": NAMEID_FORMAT_EMAILADDRESS, "persistent": NAMEID_FORMAT_PERSISTENT, "transient": NAMEID_FORMAT_TRANSIENT}

# Each case is a message of pysaml2: role is that of pysaml2, and message what it makes. error is what this module must
# refuse it with.
CASES = [
    {"id": "idp-response-signed", "role": "idp", "message": "response", "sign_response": True},
    {"id": "idp-assertion-signed", "role": "idp", "message": "response", "sign_assertion": True},
    {"id": "idp-both-signed", "role": "idp", "message": "response", "sign_response": True, "sign_assertion": True},
    {"id": "idp-rsa-sha512", "role": "idp", "message": "response", "sign_response": True, "sha512": True},
    {"id": "idp-email", "role": "idp", "message": "response", "sign_response": True, "format": "email"},
    {"id": "idp-persistent", "role": "idp", "message": "response", "sign_response": True, "format": "persistent"},
    {"id": "idp-initiated", "role": "idp", "message": "response", "sign_response": True, "unsolicited": True},
    {"id": "idp-unsigned", "role": "idp", "message": "response", "error": "signature element not present"},
    {"id": "idp-encrypted", "role": "idp", "message": "response", "sign_response": True, "encrypt": True,
     "error": "http://www.w3.org/2001/04/xmlenc#tripledes-cbc"},
    {"id": "idp-no-passive", "role": "idp", "message": "error", "sign_response": True},
    {"id": "idp-logout-request-redirect", "role": "idp", "message": "logout-request", "binding": "redirect"},
    {"id": "idp-logout-request-post", "role": "idp", "message": "logout-request", "binding": "post"},
    {"id": "idp-logout-response-redirect", "role": "idp", "message": "logout-response", "binding": "redirect"},
    {"id": "idp-logout-response-post", "role": "idp", "message": "logout-response", "binding": "post"},
    {"id": "sp-logout-request-redirect", "role": "sp", "message": "logout-request", "binding": "redirect"},
    {"id": "sp-logout-request-post", "role": "sp", "message": "logout-request", "binding": "post"},
    {"id": "sp-logout-response-redirect", "role": "sp", "message": "logout-response", "binding": "redirect"},
]


def identity_provider(with_metadata=True):
    """Returns pysaml2 as an identity provider, for the service provider in messages/sp.xml."""
    base = "https://pysaml2-idp.example.com/saml2"
    settings = {
        "entityid": IDP,
        "key_file": "keys/idp-signing-rsa.key",
        "cert_file": "keys/idp-signing-rsa.crt",
        "xmlsec_binary": shutil.which("xmlsec1"),
        "accepted_time_diff": 180,
        "service": {
            "idp": {
                "endpoints": {
                    "single_sign_on_service": [(f"{base}/sso", b) for b in BINDINGS.values()],
                    "single_logout_service": [(f"{base}/slo", b) for b in BINDINGS.values()],
                },
                # Without this pysaml2 checks no signature that is in a query, and requires none, in a LogoutRequest too.
                "want_authn_requests_signed": True,
                "signing_algorithm": SIG_RSA_SHA256,
                "digest_algorithm": DIGEST_SHA256,
                "name_id_format": list(FORMATS.values()),
                "policy": {"default": {"lifetime": {"minutes": 5}, "attribute_restrictions": None}},
            }
        },
    }
    if with_metadata:
        settings["metadata"] = {"local": [f"{DIRECTORY}/sp.xml"]}

    loaded = IdPConfig()
    loaded.load(settings)

    return Server(config=loaded)


class _FormInputs(html.parser.HTMLParser):
    def __init__(self, data):
        super().__init__()
        self.inputs = {}
        self.feed(data)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and "name" in attrs:
            self.inputs[attrs["name"]] = attrs.get("value", "")


def sent(info, binding):
    """Returns what the browser sends for a message that pysaml2 put on a binding: a query string or a form body."""
    if binding == BINDING_HTTP_REDIRECT:
        return urllib.parse.urlsplit(dict(info["headers"])["Location"]).query

    return urllib.parse.urlencode(_FormInputs(info["data"]).inputs)


@contextlib.contextmanager
def naming_the_key():
    """Has xmlsec1 1.3.13 encrypt with the template of pysaml2, while it is entered. xmlsec1 1.2 does, but this version
    doesn't find the key for the ds:X509Data that pysaml2 writes, so it is given a ds:KeyName in its place. First it
    checks that pysaml2 as it is still fails, so that this can't outlive its reason."""
    backend = saml2.sigver.CryptoBackendXmlSec1
    original = backend._run_xmlsec

    def run(self, command, extra):
        if "--encrypt" not in command:
            return original(self, command, extra)
        try:
            original(self, list(command), list(extra))
        except saml2.sigver.XmlsecError:
            pass
        else:
            raise RuntimeError("pysaml2 encrypts with this xmlsec1: remove naming_the_key")

        with open(extra[0]) as f:
            template = f.read()
        named = re.sub(r"<(\w+):X509Data>.*?</\1:X509Data>", r"<\1:KeyName>sp</\1:KeyName>", template, flags=re.S)
        with tempfile.NamedTemporaryFile("w", suffix=".xml") as f:
            f.write(named)
            f.flush()
            return original(self, ["--pubkey-cert-pem:sp" if a == "--pubkey-cert-pem" else a for a in command], [f.name])

    backend._run_xmlsec = run
    try:
        yield
    finally:
        backend._run_xmlsec = original


def response(case):
    idp = identity_provider()
    signing = {"sign_alg": SIG_RSA_SHA512, "digest_alg": DIGEST_SHA512} if case.get("sha512") else {}
    in_response_to = None if case.get("unsolicited") else REQUEST_ID

    if case["message"] == "error":
        status = (STATUS_NO_PASSIVE, "no session")
        message = idp.create_error_response(in_response_to, SP_ACS, status, sign=True)
    else:
        message = idp.create_authn_response(
            {"mail": ["alice@example.com"], "givenName": ["Alice"]},
            in_response_to,
            SP_ACS,
            SP,
            name_id=NameID(format=FORMATS[case.get("format", "transient")], text="alice@example.com"),
            authn={"class_ref": "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"},
            sign_response=case.get("sign_response"),
            sign_assertion=case.get("sign_assertion"),
            encrypt_assertion=case.get("encrypt", False),
            **signing,
        )

    return sent(idp.apply_binding(BINDING_HTTP_POST, str(message), SP_ACS, "relay", response=True), BINDING_HTTP_POST)


def logout_request(case):
    binding = BINDINGS[case["binding"]]
    name_id = NameID(format=NAMEID_FORMAT_EMAILADDRESS, text="alice@example.com")
    entity, peer = (identity_provider(), SP) if case["role"] == "idp" else (config.client(LOGOUT_SP), OUR_IDP)
    role = "spsso" if case["role"] == "idp" else "idpsso"
    destination = entity.metadata.single_logout_service(peer, binding, role)[0]["location"]
    post = binding == BINDING_HTTP_POST

    _, message = entity.create_logout_request(
        destination, peer, name_id=name_id, message_id="id-" + case["id"], session_indexes=["index-one"], sign=post
    )

    return sent(entity.apply_binding(binding, str(message), destination, RELAY_STATE, sign=not post), binding)


def idp_logout_response(case):
    """Returns the answer of the identity provider to a LogoutRequest of the service provider in messages/sp.xml."""
    binding = BINDINGS[case["binding"]]
    idp = identity_provider()
    request = LogoutRequest(id=REQUEST_ID, issuer=Issuer(text=SP))
    post = binding == BINDING_HTTP_POST
    message = idp.create_logout_response(request, [binding], sign=post)
    destination = idp.response_args(request, [binding])["destination"]

    return sent(idp.apply_binding(binding, str(message), destination, RELAY_STATE, response=True, sign=not post), binding)


def sp_logout_response(case):
    """Has the service provider of pysaml2 handle the LogoutRequest of the identity provider of this module that
    TestInteropLogoutRequest recorded, and returns its answer."""
    with open(f"{DIRECTORY}/our-logout-request.query") as f:
        query = dict(urllib.parse.parse_qsl(f.read(), strict_parsing=True))

    client = config.client(LOGOUT_SP)
    name_id = NameID(format=NAMEID_FORMAT_EMAILADDRESS, text="alice@example.com")
    name_id.name_qualifier, name_id.sp_name_qualifier = None, None
    client.users.add_information_about_person(
        {"name_id": name_id, "issuer": OUR_IDP, "ava": {}, "not_on_or_after": 0, "session_index": "index-one"}
    )
    info = client.handle_logout_request(query["SAMLRequest"], name_id, BINDING_HTTP_REDIRECT, relay_state=query["RelayState"],
                                        sigalg=query["SigAlg"], signature=query["Signature"])

    return sent(info, BINDING_HTTP_REDIRECT)


def make(case):
    if case["message"] in ("response", "error"):
        return response(case)
    if case["message"] == "logout-request":
        return logout_request(case)

    return idp_logout_response(case) if case["role"] == "idp" else sp_logout_response(case)


def seed(name):
    """Makes the IDs that pysaml2 draws the same on every run, as saml2.s_utils.rndstr draws them from SystemRandom."""
    generator = random.Random(name)
    random.SystemRandom = lambda: generator


def generate():
    """Writes the messages. xmlsec1 encrypts with a random key, so an encrypted message is kept unless what it is made
    from has changed."""
    manifest = f"{DIRECTORY}/manifest.json"
    previous = {}
    if os.path.exists(manifest):
        with open(manifest) as f:
            previous = {case["id"]: case for case in json.load(f)}

    with open(__file__, "rb") as f, open(f"{DIRECTORY}/sp.xml", "rb") as g, open(f"{DIRECTORY}/idp.xml", "rb") as h:
        source = hashlib.sha256(f.read() + g.read() + h.read()).hexdigest()

    cases = []
    for case in CASES:
        extension = "query" if case.get("binding") == "redirect" else "form"
        path = f"{DIRECTORY}/{case['id']}.{extension}"
        entry = dict(case, file=os.path.basename(path))
        if "format" in case:
            entry["format"] = FORMATS[case["format"]]
        cases.append(entry)

        if case.get("encrypt"):
            entry["source"] = source
            if previous.get(case["id"], {}).get("source") == source and os.path.exists(path):
                continue

        seed(case["id"])
        with naming_the_key() if case.get("encrypt") else contextlib.nullcontext():
            data = make(case)
        with open(path, "w") as f:
            f.write(data)

    with open(manifest, "w") as f:
        json.dump(cases, f, indent=2, sort_keys=True)
        f.write("\n")


class Failure(Exception):
    pass


def check(condition, message):
    if not condition:
        raise Failure(message)


def altered(encoded):
    return base64.b64encode(base64.b64decode(encoded).replace(b'IssueInstant="2026-01-01T00:00:00', b'IssueInstant="2026-01-01T00:00:01')).decode()


def refuses(parse, *args, **kwargs):
    try:
        got = parse(*args, **kwargs)
    except Exception:  # noqa: BLE001 - any refusal will do.
        return True

    return got is None


def verify_request(entity, parse, name, parameters):
    """Checks a request to pysaml2, and that pysaml2 refuses it once it is changed."""
    if name.endswith("redirect"):
        args = {"relay_state": parameters.get("RelayState"), "sigalg": parameters["SigAlg"], "signature": parameters["Signature"]}
        got = parse(parameters["SAMLRequest"], binding=BINDING_HTTP_REDIRECT, **args)
        check(got is not None, "pysaml2 refused the request")
        args["relay_state"] = "other"
        check(refuses(parse, parameters["SAMLRequest"], binding=BINDING_HTTP_REDIRECT, **args), "pysaml2 accepted a changed request")
    else:
        got = parse(parameters["SAMLRequest"], binding=BINDING_HTTP_POST)
        check(got is not None, "pysaml2 refused the request")
        check(refuses(parse, altered(parameters["SAMLRequest"]), binding=BINDING_HTTP_POST), "pysaml2 accepted a changed request")

    return got.message


def verify_logout_response(entity, name, parameters, in_response_to):
    binding = BINDING_HTTP_REDIRECT if name.endswith("redirect") else BINDING_HTTP_POST
    got = entity.parse_logout_request_response(parameters["SAMLResponse"], binding)
    check(got is not None and got.status_ok(), "pysaml2 refused the response")
    check(got.in_response_to == in_response_to, f"InResponseTo is {got.in_response_to!r}")

    # pysaml2 doesn't look at the signature of a LogoutResponse in a query.
    if binding == BINDING_HTTP_POST:
        check(refuses(entity.parse_logout_request_response, altered(parameters["SAMLResponse"]), binding), "pysaml2 accepted a changed response")


def verify_unauthenticated(client):
    """Checks that pysaml2 as a service provider still accepts what docs/interop/pysaml2.md says it does: a LogoutRequest
    on the HTTP-Redirect binding with no signature, or with a wrong one. Once it refuses them, change that page."""
    with open(f"{DIRECTORY}/our-logout-request.query") as f:
        request = dict(urllib.parse.parse_qsl(f.read(), strict_parsing=True))["SAMLRequest"]
    check(client.parse_logout_request(request, BINDING_HTTP_REDIRECT) is not None, "pysaml2 refused an unsigned request")
    check(
        client.parse_logout_request(request, BINDING_HTTP_REDIRECT, sigalg=SIG_RSA_SHA256, signature="AAAA") is not None,
        "pysaml2 refused a wrong signature",
    )

    # What the page says to set. It is a setting of an identity provider, but pysaml2 reads it in both roles.
    strict = config.client(LOGOUT_SP)
    strict.config.setattr("idp", "want_authn_requests_signed", True)
    check(refuses(strict.parse_logout_request, request, BINDING_HTTP_REDIRECT), "pysaml2 accepted an unsigned request")


def verify(directory):
    idp, client = identity_provider(), config.client(LOGOUT_SP)
    checks = {
        "authn-request-redirect": lambda n, p: verify_request(idp, idp.parse_authn_request, n, p),
        "authn-request-post": lambda n, p: verify_request(idp, idp.parse_authn_request, n, p),
        "logout-request-redirect": lambda n, p: verify_request(idp, idp.parse_logout_request, n, p),
        "logout-request-post": lambda n, p: verify_request(idp, idp.parse_logout_request, n, p),
        "idp-logout-request-redirect": lambda n, p: verify_logout_response(idp, n, p, "id-idp-logout-request-redirect"),
        "idp-logout-request-post": lambda n, p: verify_logout_response(idp, n, p, "id-idp-logout-request-post"),
        "sp-logout-request-redirect": lambda n, p: verify_logout_response(client, n, p, "id-sp-logout-request-redirect"),
        "sp-logout-request-post": lambda n, p: verify_logout_response(client, n, p, "id-sp-logout-request-post"),
    }
    failed = False
    try:
        verify_unauthenticated(client)
    except Exception as e:  # noqa: BLE001 - as below.
        failed = True
        print(f"unauthenticated-logout: FAIL: {type(e).__name__}: {e}")
    else:
        print("unauthenticated-logout: pass")

    for name, run in checks.items():
        try:
            with open(os.path.join(directory, name)) as f:
                run(name, dict(urllib.parse.parse_qsl(f.read(), strict_parsing=True)))
        except Exception as e:  # noqa: BLE001 - any error fails the case, and the rest still run.
            failed = True
            print(f"{name}: FAIL: {type(e).__name__}: {e}")
        else:
            print(f"{name}: pass")

    return failed


def main():
    os.makedirs(DIRECTORY, exist_ok=True)
    with freezegun.freeze_time(config.INSTANT):
        if sys.argv[1] == "metadata":
            seed("metadata")
            data = create_metadata_string(None, config=identity_provider(with_metadata=False).config)
            with open(f"{DIRECTORY}/idp.xml", "wb") as f:
                f.write(data)
        elif sys.argv[1] == "generate":
            generate()
        elif verify(sys.argv[2]):
            sys.exit(1)


if __name__ == "__main__":
    main()
