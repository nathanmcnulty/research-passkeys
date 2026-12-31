import os, sys, json, unittest, base64, uuid
from pathlib import Path
from unittest.mock import patch, MagicMock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'function'))
import function_app as api
from azure.functions import HttpRequest
from azure.data.tables import TableEntity

class FlexTests(unittest.TestCase):
    def setUp(self):
        context = patch.dict(os.environ, KVPP_LXC_USER='', KVPP_WINDOWS_USER='', KVPP_REQUESTER='worker', KVPP_REVIEWER='human',
            KVPP_TENANT='tenant', KVPP_API_ID='app', WEBSITE_HOSTNAME='pilot.azurewebsites.net')
        context.start()
        self.addCleanup(context.stop)
        self.table = MagicMock()
        self.item = TableEntity(PartitionKey="worker",RowKey="r-"+uuid.uuid4().hex,expires=9999999999,
                                target="Pilot",decision="none",status="pending")
        self.item.metadata["etag"] = "v1"
        self.table.get_entity.return_value = self.item
        ctx = patch.object(api,'table',return_value=self.table)
        ctx.start()
        self.addCleanup(ctx.stop)
        self.path = 'requests/'+self.item["RowKey"][2:]

    def call(self, path, oid='worker', data=None, browser_headers=None, **overrides):
        claims = dict(tid="tenant",oid=oid,azp=api.CLI,scp="Pilot.Access")
        claims.update(overrides)
        principal = {"auth_typ":"aad","claims":[{"typ":k,"val":v} for k,v in claims.items()]}
        headers = {"Content-Type":"application/json","X-MS-CLIENT-PRINCIPAL-ID":oid,
                   "X-MS-CLIENT-PRINCIPAL":base64.b64encode(json.dumps(principal).encode()).decode()}
        headers.update(browser_headers or {})
        req=HttpRequest("POST" if data is not None else "GET","https://pilot.azurewebsites.net/v1/"+path,
                        headers=headers,route_params={'path':path},body=json.dumps(data).encode())
        self.response = api.kvpp(req)
        return self.response.status_code

    def test_scope(self):
        for kw in (dict(oid='stranger'),dict(tid='other'),dict(azp='other'),dict(scp='wrong')):
            self.assertEqual(self.call('inbox',**kw),403)
        self.table.query_entities.assert_not_called()

    def test_separation(self):
        data=dict(nonce=str(uuid.uuid4()),target="Pilot")
        self.assertEqual(self.call("requests",data=data),200)
        self.assertEqual(self.call("requests","human",data),403)
        self.assertEqual(self.call(self.path+"/decision",data={"decision":"approved"}),403)
        self.assertEqual(self.call(self.path+"/decision","human",{"decision":"approved"}),200)
        self.assertEqual(self.call(self.path+"/decision","human",{"decision":"denied"}),409)
        self.assertEqual(self.call(self.path+"/cancel",data={}),200)

    def test_expiry(self):
        self.item['expires']=1
        self.assertEqual(self.call(self.path+"/decision","human",{"decision":"approved"}),409)
        self.table.submit_transaction.assert_not_called()

    def test_reviewer(self):
        self.assertEqual(self.call('review', 'human', azp='app',aud='app'),200)
        self.assertEqual(self.call('review', 'worker', azp='app',aud='app'),403)

    def test_anonymous(self):
        req=HttpRequest("GET","https://example/v1/health",body=b'')
        self.assertEqual(api.kvpp(req).status_code,403)

    def test_timestamp_and_inbox(self):
        record = api.event(self.item, "worker", "pending", 1234)
        self.assertIsInstance(record["seq"], str)
        self.table.query_entities.side_effect = [[self.item], [record]]
        snapshot = json.loads(api.inbox(self.table, "worker", 1234).get_body())
        self.assertIsInstance(snapshot["activity"][0]["seq"], int)
        self.assertEqual(snapshot["requests"][0]["id"], self.path.split("/")[1])

    def test_conflicting_transaction(self):
        collision = api.TableTransactionError(message="conflict")
        collision.status_code = 412
        self.table.submit_transaction.side_effect = collision
        self.assertEqual(self.call(self.path+"/decision","human",{"decision":"approved"}),409)
        changes = self.table.submit_transaction.call_args.args[0]
        self.assertEqual(changes[0][2]["etag"], "v1")
        self.assertEqual(changes[1][1]["event"], "approved")

    def test_retry(self):
        collision = api.TableTransactionError(message="duplicate")
        collision.status_code = 409
        self.table.submit_transaction.side_effect = collision
        data = dict(nonce=self.item["RowKey"][2:], target="Pilot")
        self.assertEqual(self.call("requests", data=data), 200)
        self.assertEqual(self.call("requests", data={**data, "target":"Azure"}), 409)

    def test_denial(self):
        self.assertEqual(self.call(self.path+"/decision","human",{"decision":"denied"}),200)
        self.assertEqual(self.call(self.path+"/decision","human",{"decision":"approved"}),409)
        self.table.submit_transaction.assert_called_once()

    def test_requester_cannot_administer_inventory(self):
        for path in ("catalog","catalog/history"):
            self.assertEqual(self.call(path),403)
            self.assertEqual(self.call(path,data={"action":"retire"}),403)
        self.table.get_entity.assert_not_called()
        self.table.submit_transaction.assert_not_called()

    def test_missing_assignment(self):
        with patch.dict(os.environ,KVPP_CATALOG_ACCOUNT=""):
            self.assertEqual(self.call("catalog","human"),503)

    def test_reviewer_inventory(self):
        with patch.dict(os.environ,KVPP_TENANT=str(uuid.uuid4()),KVPP_CATALOG_ACCOUNT=str(uuid.uuid4()),
                        KVPP_VAULT="https://unit-test.vault.azure.net/"), patch.object(api,'identity'), patch.object(api,'KeyClient'):
            self.table.get_entity.side_effect=api.ResourceNotFoundError()
            self.assertEqual(self.call("catalog","human",tid=os.environ["KVPP_TENANT"]),200)
            self.assertEqual(self.call("catalog","human",{"action":"import","token":"invalid"},
                                       tid=os.environ["KVPP_TENANT"]),400)
            self.table.submit_transaction.assert_not_called()

    def test_browser_decision_origin(self):
        url = self.path + "/decision"
        origin = "https://pilot.azurewebsites.net"
        request = {"decision": "approved"}
        for headers in ({"Origin":"https://wrong.invalid"}, {"Sec-Fetch-Site":"cross-site"}):
            self.assertEqual(self.call(url, "human", request, browser_headers=headers), 403)
        self.table.submit_transaction.assert_not_called()
        headers = {"Origin":origin, "Referer":origin+"/", "Sec-Fetch-Site":"same-origin"}
        self.assertEqual(self.call(url, "human", request, browser_headers=headers), 200)
        self.table.submit_transaction.assert_called_once()

    def test_result_marker(self):
        self.assertEqual(api.reply({},403).headers["X-KVPP-Result"], "handled")

    def test_invalid_worker_assignments_fail_closed(self):
        oid = str(uuid.uuid4())
        for config in (dict(KVPP_WINDOWS_USER=oid),dict(KVPP_REVIEWER=oid),
                       dict(KVPP_REQUESTER=oid),dict(KVPP_CATALOG_ACCOUNT=oid),
                       dict(KVPP_WINDOWS_USER="invalid"),dict(KVPP_WINDOWS_USER=str(uuid.UUID(int=0)))):
            with self.subTest(config=config), patch.dict(os.environ, KVPP_LXC_USER=oid, **config):
                self.assertEqual(self.call("inbox"),403)
        self.table.query_entities.assert_not_called()

    def test_worker_scope_and_source(self):
        a, b = str(uuid.uuid4()), str(uuid.uuid4())
        with patch.dict(os.environ, KVPP_LXC_USER=a, KVPP_WINDOWS_USER=b):
            self.table.get_entity.side_effect = api.ResourceNotFoundError()
            data = dict(nonce=str(uuid.uuid4()), target="Pilot")
            for path in ("inbox", "catalog", "review", "workers/"+b):
                self.assertEqual(self.call(path,a),403)
            self.assertEqual(self.call("requests",a,data,scp="wrong"),403)
            self.assertEqual(self.call("requests",a,data,tid="other"),403)
            self.assertEqual(self.call("requests",a,data,azp="other"),403)
            self.assertEqual(self.call("requests",a,dict(data,node="paseo-windows")),400)
            self.assertEqual(self.call("requests","worker",data),403)
            self.assertEqual(self.call("workers/"+a+"/revoke","human",{"confirm":b}),400)
            self.table.submit_transaction.assert_not_called()
            self.assertEqual(self.call("requests",a,data),200)
            result=json.loads(self.response.get_body())
            self.assertEqual((result["node"],result["account"]),("paseo-lxc",a))
            self.assertFalse(result["presence"] or result["verified"])
            self.assertEqual(self.table.submit_transaction.call_args.args[0][-1][1]["actor"],a)
