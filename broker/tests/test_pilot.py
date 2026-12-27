import concurrent.futures
import json
import tempfile
import unittest
import uuid
from unittest.mock import patch
from state import Store, Conflict
from service import Handler, authenticator, whois
from types import SimpleNamespace

KID = "https://example.vault.azure.net/keys/pilot/" + "a" * 32


class Pilot(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now = 100
        self.db = Store(tmp.name + "/pilot.db", lambda: self.now)
        self.db.assign("worker", "developer")
        self.db.credential("developer", "activate", KID)
        self.db.operator("phone", True)
        self.verify("enroll")

    def create(self):
        return self.db.request("worker", "Entra", str(uuid.uuid4()))

    @staticmethod
    def dummy(op, challenge, response):
        if response is None:
            return challenge
        if response != challenge:
            raise PermissionError()
        return "01", "02", 0

    def verify(self, subject):
        challenge = self.db.confirm("phone", subject, self.dummy)
        return self.db.confirm("phone", subject, self.dummy, challenge)

    def test_pilot_without_key(self):
        self.db.assign("new", "lab")
        with self.assertRaises(PermissionError):
            self.db.request("new", "Entra", str(uuid.uuid4()))
        rid = self.db.request("new", "Pilot", str(uuid.uuid4()))
        self.verify(rid + ":approved")
        self.assertEqual(self.db.get("new", rid)["version"], 0)
        self.db.assign("new")
        self.assertEqual(self.db.get("new", rid)["status"], "revoked")

    def test_duplicate_and_concurrent(self):
        nonce = str(uuid.uuid4())
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            ids = list(pool.map(lambda _: self.db.request("worker", "Azure", nonce), range(12)))
        self.assertEqual(len(set(ids)), 1)
        with self.assertRaises(Conflict):
            self.db.request("worker", "Entra", nonce)

    def test_approval_race_and_restart(self):
        rid = self.create()
        def decide(action):
            try:
                self.verify(rid + ":" + action)
                return True
            except Conflict:
                return False
        with concurrent.futures.ThreadPoolExecutor() as pool:
            self.assertEqual(sum(pool.map(decide, ["approved", "denied"])), 1)
        restored = Store(self.db.path, self.db.clock)
        self.assertIn(restored.get("worker", rid)["status"], ["approved", "denied"])
        with self.assertRaises(Conflict):
            self.verify(rid + ":approved")

    def test_expiration_and_revocation(self):
        rid = self.create()
        self.verify(rid + ":approved")
        self.assertEqual(self.db.get("worker", rid)["verified"], 1)
        self.verify(rid + ":revoked")
        self.assertEqual(self.db.get("worker", rid)["status"], "revoked")
        rid = self.create()
        self.now += 120
        self.assertEqual(self.db.get("worker", rid)["status"], "expired")
        with self.assertRaises(Conflict):
            self.verify(rid + ":approved")

    def test_worker_separation(self):
        rid = self.create()
        with self.assertRaises(PermissionError):
            self.db.get("other", rid)
        with self.assertRaises(PermissionError):
            self.db.confirm("worker", rid + ":approved", self.dummy)
        with self.assertRaises(Conflict):
            self.db.operator("worker", True)
        self.db.assign("worker")
        self.assertEqual(self.db.get("worker", rid)["status"], "revoked")
        with self.assertRaises(PermissionError):
            self.create()

    def test_credential_and_audit(self):
        with self.assertRaises(ValueError):
            self.db.credential("other", "activate", KID[:-32])
        rid = self.create()
        self.db.credential("developer", "activate", KID)
        self.assertEqual(self.db.get("worker", rid)["status"], "pending")
        self.db.credential("developer", "activate", KID[:-1] + "b")
        self.assertEqual(self.db.get("worker", rid)["status"], "revoked")
        self.db.credential("developer", "suspended")
        self.db.credential("developer", "retired")
        with self.assertRaises(PermissionError):
            self.create()
        self.assertNotIn("vault.azure.net", json.dumps(self.db.dashboard()))

    def test_real_webauthn_options(self):
        subject = self.create() + ":approved"
        verify = authenticator("kvpp.lab.ts.net")
        opts = self.db.confirm("phone", subject, verify)
        self.assertEqual(opts["rpId"], "kvpp.lab.ts.net")
        self.assertEqual(opts["userVerification"], "required")
        from webauthn.helpers.exceptions import WebAuthnException
        with self.assertRaises(WebAuthnException):
            self.db.confirm("phone", subject, verify, {"approved": True})
        self.assertEqual(len(self.db.dashboard()["requests"]), 1)

    def test_proof_bound_and_short_lived(self):
        rid = self.create()
        subject = rid + ":approved"
        challenge = self.db.confirm("phone", subject, self.dummy)
        with self.assertRaises(Conflict):
            self.db.confirm("phone", rid + ":denied", self.dummy, challenge)
        self.now += 61
        with self.assertRaises(Conflict):
            self.db.confirm("phone", subject, self.dummy, challenge)

    def test_inbox_is_director_only(self):
        handler = SimpleNamespace(command="GET", path="/v1/inbox",
                                  server=SimpleNamespace(store=self.db, director="director"))
        with self.assertRaises(PermissionError):
            Handler.route(handler, "worker", {})
        self.assertIn("activity", Handler.route(handler, "director", {}))

    def test_tailnet_device_identity(self):
        with patch("service.subprocess.check_output", return_value=b'{"Node":{"StableID":"test"}}'):
            self.assertEqual(whois("100.80.1.1"), "test")
        with patch("service.subprocess.check_output", return_value=b'{"Node":{"Expired":true,"StableID":"test"}}'):
            with self.assertRaises(PermissionError):
                whois("100.80.1.1")
