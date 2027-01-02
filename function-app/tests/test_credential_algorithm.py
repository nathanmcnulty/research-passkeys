import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
with patch.object(sys, "path", [str(ROOT / "python/libraries/passkey/src"), str(ROOT / "python/samples/okta"), *sys.path]):
    import okta_common
    import passkey


class CredentialAlgorithmTests(unittest.TestCase):
    def test_stored_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "credential.json"
            for record in ({}, {"signatureAlgorithm": "ES256"}):
                path.write_text(json.dumps(record), encoding="utf-8")
                self.assertEqual(passkey.load_credential_record(credential_path=str(path)), record)
                self.assertEqual(okta_common.load_record(str(path)), record)
            for algorithm in ("RS256", "es256", "", None, -7):
                with self.subTest(algorithm=algorithm):
                    path.write_text(json.dumps({"signatureAlgorithm": algorithm}), encoding="utf-8")
                    with self.assertRaisesRegex(passkey.PasskeyValidationError, "ES256"):
                        passkey.load_credential_record(credential_path=str(path))
                    with self.assertRaisesRegex(ValueError, "ES256"):
                        okta_common.load_record(str(path))

    @patch("requests.Session")
    def test_login_rejects_unsupported_algorithm_before_requests(self, session):
        okta = {"config": None, "okta_domain": "example.invalid"}
        for login, kwargs in (
            (passkey.authenticate_with_passkey, {}),
            (passkey.login_okta_passkey, dict(okta, user_name="user")),
            (passkey.login_okta_idx_session, dict(okta, cookie_header="", state_handle="", challenge="")),
        ):
            with self.subTest(login=login.__name__):
                with self.assertRaisesRegex(passkey.PasskeyValidationError, "ES256"):
                    login(credential={"signatureAlgorithm": "RS256"}, **kwargs)
                session.assert_not_called()
