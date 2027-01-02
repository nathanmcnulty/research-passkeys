import base64
import json
import sys
import unittest
import warnings
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import cbor2
import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


ROOT = Path(__file__).resolve().parents[2]
with patch.object(sys, "path", [str(ROOT / "python/libraries/passkey/src"), str(ROOT / "python/samples/okta"), *sys.path]):
    import okta_common
    import passkey
    from passkey import entra_login, entra_registration, okta

CASES = [(True, True, 0x05), (True, False, 0x01), (False, True, 0x04), (False, False, 0x00)]
CALLBACK = "https://login.microsoftonline.com/common/oauth2/nativeclient"
AUTH_URL = f"https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize?response_type=code&redirect_uri={CALLBACK}&client_id=x"


def reply(url, status=200, content="{}", location=None):
    response = requests.Response()
    response.status_code, response.url, response._content = status, url, content.encode()
    if location:
        response.headers["Location"] = location
    return response


class FakeSession(requests.Session):
    def __init__(self, location, page=None):
        super().__init__()
        self.location, self.page, self.gets, self.posts = location, page, [], []

    def get(self, url, **kwargs):
        self.gets.append(url)
        keys = "sFT urlPost urlPostAad urlPostMsa urlRefresh urlResume correlationId sCtx canary".split()
        page = {key: "x" for key in keys}
        page |= {"sFidoChallenge": "offline", "oGetCredTypeResult": {"Credentials": {"HasFido": True}}}
        return reply(url, content=json.dumps(page) if len(self.gets) == 1 else "{}")

    def post(self, url, data=None, **kwargs):
        self.posts.append((url, dict(data)))
        if "/fido/get" in url:
            return reply(url, content=json.dumps({key: "x" for key in "sCrossDomainCanary sessionId sCtx canary sFT".split()}))
        if self.page and url.endswith("/common/login"):
            return reply(url, content=json.dumps(self.page))
        self.cookies.set("ESTSAUTH", "offline", domain="login.microsoftonline.com")
        return reply(url, 302, location=self.location)


class AuthenticatorFlagTests(unittest.TestCase):
    def test_synthetic_flags_warning(self):
        from passkey.common import authenticator_flags

        for present, verified, _expected in CASES:
            with self.subTest(present=present, verified=verified):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter("always")
                    authenticator_flags(user_present=present, user_verified=verified)
                    okta_common.authenticator_flags(user_present=present, user_verified=verified)
                if present or verified:
                    self.assertEqual(len(caught), 2)
                    for item in caught:
                        self.assertIs(item.category, UserWarning)
                        self.assertIn("synthetic", str(item.message))
                else:
                    self.assertEqual(len(caught), 0)

    def test_registration(self):
        key = SimpleNamespace(public_key_x=bytes(32), public_key_y=bytes(32))
        for present, verified, expected in CASES:
            with self.subTest(present=present, verified=verified):
                result = entra_registration._build_attestation(
                    public_key=key, server_challenge="x", user_handle="x", user_present=present, user_verified=verified
                )
                encoded = result.attestation_object_b64url
                attestation = cbor2.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
                self.assertEqual(attestation["authData"][32], 0x40 | expected)

    def test_registration_redirect_origin(self):
        def check(url):
            return entra_registration._require_allowed_service_url(
                url, allowed_origins={"https://mysignins.microsoft.com"}, field_name="redirectUrl"
            )

        for url in ("https://mysignins.microsoft.com/security-info", "https://mysignins.microsoft.com:443/security-info"):
            self.assertEqual(check(url), url)
        for url in (
            "http://mysignins.microsoft.com:443/",
            "https://mysignins.microsoft.com:444/",
            "https://mysignins.microsoft.com.example.test:443/",
            "https://user@mysignins.microsoft.com:443/",
        ):
            with self.subTest(url=url), self.assertRaises(passkey.PasskeySecurityError):
                check(url)

    def test_okta_assertions(self):
        values = dict(origin="https://example.okta.com", relying_party="example.okta.com", challenge="x", sign_count=1)
        with patch.object(okta, "_sign_digest", return_value=b"x"), patch.object(okta_common, "sign_digest", return_value=b"x"):
            for present, verified, expected in CASES:
                with self.subTest(present=present, verified=verified):
                    flags = dict(user_present=present, user_verified=verified)
                    library = okta._assertion(session=None, key_vault_name="v", key_name="k", key_id=None, token="t", **values, **flags)
                    sample, _ = okta_common.build_assertion(
                        key_values=("c", "v", "k", None, ""), session=None, access_token="t", **values, **flags
                    )
                    for assertion in (library, sample):
                        data = base64.b64decode(assertion["authenticatorData"])
                        self.assertEqual((len(data), data[32], data[36]), (37, expected, 1))


class EntraSignInTests(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        pem = self.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ).decode()
        self.credential = {"userName": "user@example.test", "userHandle": "AQID", "credentialId": "BAUG", "privateKey": pem}

    def sign_in(self, location, **kwargs):
        session = FakeSession(location)
        result = passkey.authenticate_with_passkey(credential=self.credential, auth_url=AUTH_URL, session=session, **kwargs)
        return session, result, [data for url, data in session.posts if "/common/login" in url]

    def test_flags_are_signed(self):
        for present, verified, expected in CASES:
            with self.subTest(present=present, verified=verified):
                _, _, posts = self.sign_in(f"{CALLBACK}?code=SYNTHETIC", user_present=present, user_verified=verified)
                assertion = {
                    name: base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
                    for name, value in json.loads(posts[0]["assertion"]).items()
                }
                data = assertion["authenticatorData"]
                self.assertEqual(data[32], expected)
                digest = hashes.Hash(hashes.SHA256())
                digest.update(assertion["clientDataJSON"])
                self.key.public_key().verify(assertion["signature"], data + digest.finalize(), ec.ECDSA(hashes.SHA256()))

    def test_finished_authorization_is_not_posted_again(self):
        for location, count in (
            (f"{CALLBACK}?state=x&code=SYNTHETIC", 1),
            (f"{CALLBACK}?code=", 2),
            (f"{CALLBACK}?code=x&code=y", 2),
            (f"{CALLBACK}?state=x", 2),
            (f"{CALLBACK}/other?code=SYNTHETIC", 2),
            ("https://login.microsoft.com/common/oauth2/nativeclient?code=SYNTHETIC", 2),
        ):
            with self.subTest(location=location):
                session, result, posts = self.sign_in(location)
                self.assertEqual(len(posts), count)
                self.assertTrue(result.success)
                self.assertNotIn("SYNTHETIC", repr(result))
                if count == 1:
                    self.assertEqual(len(session.gets), 1)

    def test_page_after_the_first_post_is_answered(self):
        session = FakeSession("msauth.example://auth/?code=SYNTHETIC", {"pgid": "CmsiInterrupt"})
        result = passkey.authenticate_with_passkey(credential=self.credential, auth_url=AUTH_URL, session=session)
        self.assertTrue(result.success)
        self.assertEqual([url.rsplit("/", 1)[1] for url, _ in session.posts], ["get?uiflavor=Web", "login", "appverify"])

    def test_custom_scheme_callback(self):
        response = reply("https://login.microsoftonline.com/common/login", 302, location="msauth.example://auth/?code=x")
        self.assertTrue(entra_login._is_authorization_complete(response, "msauth.example://auth"))


if __name__ == "__main__":
    unittest.main()
