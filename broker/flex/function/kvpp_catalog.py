"""Reviewer-owned, nonsecret Entra credential inventory. No enrollment or signing authority."""
import hashlib
import re
import uuid

from azure.core import MatchConditions
from azure.core.exceptions import ResourceNotFoundError
from azure.data.tables import UpdateMode


class Conflict(Exception):
    """Stale revision, unsupported transition, or key not ready."""


def identifier(value):
    if not isinstance(value, str):
        raise ValueError()
    parsed = uuid.UUID(value)
    if not parsed.int or str(parsed) != value:
        raise ValueError()
    return value


def key_parts(vault, key_id):
    # Match a pinned version in the configured vault. Never connect to a caller URL.
    if not isinstance(key_id, str):
        raise ValueError()
    match = re.fullmatch(re.escape(vault.rstrip("/")) + r"/keys/([a-zA-Z0-9-]{1,127})/([0-9a-f]{32})", key_id)
    if not match:
        raise ValueError()
    return match.groups()


def key_status(client, vault, key_id, now):
    name, version = key_parts(vault, key_id)
    try:
        for prop in client.list_properties_of_key_versions(name):
            if prop.version != version:
                continue
            if prop.enabled is not True:
                return "disabled"
            if prop.not_before and prop.not_before.timestamp() > now:
                return "future"
            if prop.expires_on and prop.expires_on.timestamp() <= now:
                return "expired"
            return "available"
    except ResourceNotFoundError:
        pass
    return "missing"


def summary(row):
    if not row:
        return {"revision": 0, "status": "empty"}
    result = {k: row[k] for k in ("recordId", "status", "revision", "updatedAt")}
    result["observedSignCount"] = int(row["observedSignCount"])
    return result


class Catalog:
    def __init__(self, storage, tenant, account, vault, check):
        self.table = storage
        self.partition = "catalog-v1-" + identifier(tenant)
        self.account = identifier(account)
        self.head = "account-" + self.account
        self.vault = vault
        self.check = check

    def read(self):
        try:
            return self.table.get_entity(self.partition, self.head)
        except ResourceNotFoundError:
            return None

    def inspect(self):
        row = self.read()
        result = summary(row)
        if row and row["status"] != "deleted":
            result["keyStatus"] = self.check(row["keyId"])
        result.update(account=self.account, provider="entra", schemaVersion="1")
        return result

    def history(self):
        start = "history-" + self.account + "-"
        entries = self.table.query_entities(
            "PartitionKey eq @p and RowKey ge @start and RowKey lt @end",
            parameters={"p": self.partition, "start": start, "end": start + ":"})
        return [dict(summary(r), action=r["action"], actor=r["actor"]) for r in entries]

    def mutate(self, data, actor, now):
        action = data.get("action")
        additions = action in ("import", "replace")
        keys = {"account", "action", "revision"}
        if additions:
            keys |= {"recordId", "keyId", "observedSignCount"}
        if set(data) != keys or identifier(data["account"]) != self.account:
            raise ValueError()
        rev = data["revision"]
        if type(rev) is not int or not 0 <= rev < 2147483647:
            raise ValueError()
        current = self.read()
        if rev != summary(current)["revision"]:
            raise Conflict()
        state = summary(current)["status"]
        allowed = {"import": ("empty", "deleted"), "replace": ("active", "disabled"),
                   "suspend": ("active",), "resume": ("disabled",), "retire": ("active", "disabled"),
                   "reconcile": ("active", "disabled")}
        if action not in allowed:
            raise ValueError()
        if state not in allowed[action]:
            raise Conflict()
        row = dict(current or {}, PartitionKey=self.partition, RowKey=self.head,
                   revision=rev + 1, updatedAt=now, actor=identifier(actor), action=action)
        ops = []
        if additions:
            record = identifier(data["recordId"])
            kid, count = data["keyId"], data["observedSignCount"]
            key_parts(self.vault, kid)
            if type(count) is not int or not 0 <= count <= 0xffffffff:
                raise ValueError()
            if self.check(kid) != "available":
                raise Conflict()
            row.update(recordId=record, keyId=kid, status="active", observedSignCount=str(count))
            # Permanent reservations prevent cross-account reuse, even after retirement.
            for unique in ("id-" + record, "key-" + hashlib.sha256(kid.lower().encode()).hexdigest()):
                ops.append(("create", dict(PartitionKey=self.partition, RowKey=unique, account=self.account)))
        elif action == "resume":
            if self.check(row["keyId"]) != "available":
                raise Conflict()
            row["status"] = "active"
        elif action == "reconcile":
            if state != "active" or self.check(row["keyId"]) == "available":
                return summary(current)
            row["status"] = "disabled"
        else:
            row["status"] = "disabled" if action == "suspend" else "deleted"
        if current:
            ops.append(("update", row, {"mode": UpdateMode.REPLACE, "etag": current.metadata["etag"],
                                        "match_condition": MatchConditions.IfNotModified}))
        else:
            ops.append(("create", row))
        history_key = f"history-{self.account}-{rev + 1:010d}"
        ops.append(("create", dict(row, RowKey=history_key)))
        self.table.submit_transaction(ops)
        return summary(row)
