from unittest.mock import patch
from azure.core.exceptions import ResourceNotFoundError, ServiceRequestError
from azure_sync import reconcile
import unittest, test_pilot


class Sync(unittest.TestCase):
    setUp = test_pilot.Pilot.setUp
    verify = test_pilot.Pilot.verify
    dummy = staticmethod(test_pilot.Pilot.dummy)
    create = test_pilot.Pilot.create
    def test_no_suspend_on_transient_error(self):
        with patch("azure_sync.check_key", side_effect=ServiceRequestError("network")):
            with self.assertRaises(ServiceRequestError):
                reconcile(self.db)
        self.assertEqual(self.db.dashboard()["workers"][0]["status"], "active")

    def test_missing_key_suspends(self):
        rid = self.create()
        with patch("azure_sync.check_key", side_effect=ResourceNotFoundError()), \
                patch("azure_sync.ManagedIdentityCredential"), patch("azure_sync.TableClient"), \
                patch.dict("os.environ", KVPP_TABLES="https://example.table.core.windows.net"):
            reconcile(self.db)
        self.assertEqual(self.db.get("worker",rid)["status"], "revoked")
