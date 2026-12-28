import json
import os
import sys
import uuid
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from datetime import datetime, timezone
from azure.core.exceptions import ResourceNotFoundError
from azure.data.tables import TableEntity

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "function"))
import kvpp_catalog as catalog

def uid():
    return str(uuid.uuid4())

VAULT = "https://unit-test.vault.azure.net/"
KEY = VAULT + "keys/example/" + "a"*32
NOW = 1798414000

class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.storage = Mock()
        self.user, self.actor, self.tenant = uid(), uid(), uid()
        self.state = None
        self.events = []
        self.health = Mock(return_value="available")
        self.model = catalog.Catalog(self.storage, self.tenant, self.user, VAULT, self.health)
        self.storage.get_entity.side_effect = self.read
        self.storage.submit_transaction.side_effect = self.apply

    def read(self, partition, key):
        if self.state is None:
            raise ResourceNotFoundError()
        return self.state

    def apply(self, ops):
        if self.state is not None:
            self.assertEqual(ops[-2][2]["etag"], self.state.metadata["etag"])
        self.state = TableEntity(ops[-2][1])
        self.state.metadata["etag"] = uid()
        self.events.append(ops[-1][1])

    def new(self, **change):
        data = dict(action="import", account=self.user, revision=0, recordId=uid(),
                    keyId=KEY, observedSignCount=0xffffffff)
        data.update(change)
        return data

    def run_op(self, data):
        return self.model.mutate(data, self.actor, NOW)

    def step(self, action, rev):
        return self.run_op(dict(account=self.user, action=action, revision=rev))

    def test_lifecycle_and_redaction(self):
        self.assertEqual(self.model.inspect()["status"], "empty")
        initial = self.run_op(self.new())
        self.assertEqual(initial["observedSignCount"], 0xffffffff)
        self.assertNotIn("keyId", self.model.inspect())
        self.assertEqual(self.step("suspend", 1)["status"], "disabled")
        self.assertEqual(self.step("resume", 2)["status"], "active")
        newer = self.run_op(self.new(action="replace", revision=3, keyId=KEY.replace("a"*32,"b"*32)))
        self.assertNotEqual(newer["recordId"], initial["recordId"])
        self.assertEqual(self.step("retire", 4)["status"], "deleted")
        with self.assertRaises(catalog.Conflict):
            self.step("resume", 5)
        self.storage.query_entities.return_value = self.events
        self.assertEqual([x["revision"] for x in self.model.history()], list(range(1,6)))
        self.assertTrue(all("keyId" not in x for x in self.model.history()))

    def test_reject_untrusted_data(self):
        for override in (dict(account=uid()),dict(password="invalid"),dict(observedSignCount=True),
                         dict(observedSignCount=-1),dict(observedSignCount=2**32),dict(revision=False),
                         dict(keyId=KEY+"?query"),dict(keyId=KEY.replace("unit-test","wrong")),
                         dict(keyId=KEY[:-32]),dict(recordId="unknown")):
            with self.assertRaises(ValueError):
                self.run_op(self.new(**override))
        self.health.assert_not_called()
        self.storage.submit_transaction.assert_not_called()

    def test_reconcile_is_fail_closed(self):
        self.run_op(self.new())
        self.assertEqual(self.step("reconcile",1)["revision"],1)
        self.health.return_value = "disabled"
        self.assertEqual(self.step("reconcile",1)["status"],"disabled")
        with self.assertRaises(catalog.Conflict):
            self.step("resume",2)
        self.health.return_value = "available"
        self.assertEqual(self.step("reconcile",2)["status"],"disabled")
        self.assertEqual(len(self.events),2)

    def test_bad_key_and_stale_revision(self):
        self.health.return_value = "missing"
        with self.assertRaises(catalog.Conflict):
            self.run_op(self.new())
        self.health.return_value = "available"
        self.run_op(self.new())
        with self.assertRaises(catalog.Conflict):
            self.step("retire",0)
        self.assertEqual(len(self.events),1)

    def test_version_lookup(self):
        client=Mock()
        prop = SimpleNamespace(version="a"*32,enabled=True,not_before=None,expires_on=None)
        client.list_properties_of_key_versions.return_value=[prop]
        def status():
            return catalog.key_status(client,VAULT,KEY,NOW)
        self.assertEqual(status(),"available")
        prop.enabled=False
        self.assertEqual(status(),"disabled")
        prop.enabled=True
        prop.expires_on=datetime.fromtimestamp(NOW,timezone.utc)
        self.assertEqual(status(),"expired")
        prop.version="b"*32
        self.assertEqual(status(),"missing")
        client.list_properties_of_key_versions.side_effect=ResourceNotFoundError()
        self.assertEqual(status(),"missing")
        client.get_key.assert_not_called()

@unittest.skipUnless(os.environ.get("KVPP_AZURITE_TABLE"), "optional local Azurite executable")
class AzuriteTests(unittest.TestCase):
    def test_atomic_lifecycle(self):
        import base64
        import secrets
        import socket
        import subprocess
        import tempfile
        import time
        from azure.core.credentials import AzureNamedKeyCredential
        from azure.data.tables import TableClient

        with socket.socket() as probe:
            probe.bind(("127.0.0.1",0))
            port = probe.getsockname()[1]
        secret = base64.b64encode(secrets.token_bytes(32)).decode()
        with tempfile.TemporaryDirectory() as root:
            proc = subprocess.Popen([os.environ["KVPP_AZURITE_TABLE"], "--tableHost","127.0.0.1",
                                     "--tablePort",str(port),"--silent","--location",root,"--disableTelemetry"],
                                    cwd=root,env={"PATH":os.environ["PATH"],"HOME":root,
                                                  "AZURITE_ACCOUNTS":"localtest:"+secret})
            try:
                for _ in range(80):
                    if proc.poll() is not None:
                        self.fail("Emulator exited")
                    try:
                        with socket.create_connection(("127.0.0.1",port),timeout=.1):
                            break
                    except OSError:
                        time.sleep(.1)
                else:
                    self.fail("Emulator did not start")
                with TableClient(f"http://127.0.0.1:{port}/localtest", "kvppfixture",
                                 credential=AzureNamedKeyCredential("localtest",secret)) as table:
                    table.create_table()
                    self.catalog_lifecycle(table)
                    self.worker_lifecycle(table)
            finally:
                proc.terminate()
                proc.wait(timeout=10)

    def catalog_lifecycle(self, table):
        import concurrent.futures
        from azure.data.tables import TableTransactionError
        tenant, user, actor = uid(), uid(), uid()
        model = catalog.Catalog(table, tenant, user, VAULT, lambda _: "available")
        def submit(action, revision, **kwargs):
            return model.mutate(dict(account=user,action=action,revision=revision,**kwargs), actor, NOW)
        original=dict(recordId=uid(),keyId=KEY,observedSignCount=0xffffffff)
        submit("import",0,**original)
        def compete(action):
            try:
                submit(action, 1)
                return True
            except (catalog.Conflict, TableTransactionError):
                return False
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            self.assertEqual(sum(pool.map(compete,["suspend","suspend"])),1)
        self.assertEqual(model.inspect()["status"],"disabled")
        with self.assertRaises(TableTransactionError):
            submit("replace",2,**dict(original,recordId=uid()))
        self.assertEqual(model.inspect()["revision"],2)
        submit("resume",2)
        submit("replace",3,recordId=uid(),keyId=KEY.replace("a"*32,"b"*32),observedSignCount=0)
        submit("retire",4)
        restored=catalog.Catalog(table,tenant,user,VAULT,lambda _: "available")
        self.assertEqual(restored.inspect()["status"],"deleted")
        self.assertEqual([r["revision"] for r in restored.history()],[1,2,3,4,5])
        self.assertEqual(restored.history()[0]["observedSignCount"],0xffffffff)
        with self.assertRaises(TableTransactionError):
            submit("import",5,**original)
        self.assertEqual(len(restored.history()),5)

    def worker_lifecycle(self, table):
        import function_app as api
        from test_flex import FlexTests
        from azure.data.tables import TableTransactionError
        owner, reviewer, a, b = uid(), uid(), uid(), uid()
        client = FlexTests()
        def call(code, path, actor, payload=None):
            self.assertEqual(client.call(path,actor,payload),code, path)
            return json.loads(client.response.get_body())

        with patch.dict(os.environ, KVPP_REQUESTER=owner, KVPP_REVIEWER=reviewer,
                        KVPP_LXC_USER=a, KVPP_WINDOWS_USER=b, KVPP_API_ID="app",
                        KVPP_TENANT="tenant"), patch.object(api,"table",return_value=table):
            one = dict(target="Pilot",nonce=uid())
            first = call(200,"requests",a,one)
            self.assertEqual(call(200,"requests",a,one),first)
            call(409,"requests",b,one)
            path = "requests/"+first["id"]
            call(403,path,b)
            call(403,path+"/cancel",b,{})
            call(403,path+"/decision",a,{"decision":"approved"})
            call(200,path+"/decision",reviewer,{"decision":"approved"})
            pending = call(200,"requests",a,dict(one,nonce=uid()))
            other = call(200,"requests",b,dict(one,nonce=uid()))
            self.assertEqual(other["node"],"paseo-windows")
            self.assertEqual(len(call(200,"inbox",owner)["requests"]),2)
            route = "workers/"+a
            call(403,route+"/revoke",owner,{"confirm":a})
            call(403,route+"/revoke",a,{"confirm":a})
            stale = api.worker_write(table,owner,a,"paseo-lxc")
            receipt = call(200,route+"/revoke",reviewer,{"confirm":a})
            self.assertEqual(receipt["revokedBy"],reviewer)
            self.assertEqual(call(200,route,reviewer)["status"],"revoked")
            with self.assertRaises(TableTransactionError):
                table.submit_transaction([stale])
            call(403,path,a)
            call(403,"requests",a,one)
            call(403,"requests",a,dict(one,nonce=uid()))
            call(403,"health",a)
            call(403,route+"/revoke",reviewer,{"confirm":a})
            call(409,"requests/"+pending["id"]+"/decision",reviewer,{"decision":"approved"})
            result=call(200,path,reviewer)
            self.assertEqual((result["status"],result["authorization"]),("revoked","approved"))
            state=call(200,"inbox",owner)
            self.assertEqual([r["id"] for r in state["requests"]],[other["id"]])
            self.assertEqual(len([e for e in state["activity"] if e["subject"]==first["id"]]),2)
            call(200,"requests/"+other["id"]+"/cancel",b,{})
            call(200,"requests",b,dict(one,nonce=uid()))
            with patch.dict(os.environ,KVPP_LXC_USER=uid()):
                call(403,"requests",a,one)
                call(200,"requests",os.environ["KVPP_LXC_USER"],dict(one,nonce=uid()))
            call(403,"requests",a,one)

            # Revocation before first submission also wins over a concurrent stale create.
            c = uid()
            with patch.dict(os.environ, KVPP_LXC_USER=c):
                unused = api.worker_write(table,owner,c,"paseo-lxc")
                call(200,"workers/"+c+"/revoke",reviewer,{"confirm":c})
                with self.assertRaises(TableTransactionError):
                    table.submit_transaction([unused])
                call(403,"requests",c,dict(one,nonce=uid()))
