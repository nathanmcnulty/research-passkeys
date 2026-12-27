"""Check only public key metadata. Mirror sanitized inventory using the VM identity."""
import os
from azure.identity import ManagedIdentityCredential
from azure.keyvault.keys import KeyClient
from azure.data.tables import TableClient
from azure.core.exceptions import ResourceNotFoundError
from state import KEY


def check_key(kid):
    url = os.environ["KVPP_VAULT"]
    if not KEY.fullmatch(kid) or not kid.startswith(url + "/keys/"):
        raise ValueError("Unexpected vault or key version")
    name, version = kid.split("/")[-2:]
    with ManagedIdentityCredential() as identity, KeyClient(url, identity) as vault:
        key = vault.get_key(name, version)
        if key.id != kid or not key.properties.enabled or "sign" not in (key.key_operations or []):
            raise ValueError("Key unavailable")


def reconcile(store):
    with store.tx() as db:
        rows = [dict(r) for r in db.execute("SELECT * FROM catalog")]
    for r in rows:
        if r["status"] == "active":
            try:
                check_key(r["kid"])
            except (ResourceNotFoundError, ValueError):
                with store.tx() as db:
                    if db.execute("UPDATE catalog SET status='suspended' WHERE kid=? AND status='active'",
                                  (r["kid"],)).rowcount:
                        store.transition(db, "revoked", "reconcile",
                                         "account=? AND version=? AND status IN ('pending','approved')",
                                         (r["account"], r["version"]))
                        store.audit(db, "suspended", "reconcile", r["account"])
    with ManagedIdentityCredential() as identity, TableClient(
            os.environ["KVPP_TABLES"], "kvpp", credential=identity) as table:
        with store.tx() as db:
            catalog = [dict(r) for r in db.execute("SELECT account,version,status FROM catalog")]
            events = [dict(r) for r in db.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT 100")]
        for r in catalog:
            table.upsert_entity({"PartitionKey": "catalog", "RowKey": f"{r['account']}.{r['version']}", **r})
        for r in events:
            table.upsert_entity({"PartitionKey": "events", "RowKey": str(r["seq"]), **r})
