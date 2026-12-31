"""ShareMyLabs approvals. Requires Easy Auth on every route, including the reviewer UI."""
import base64
import json
import logging
import os
import time
import uuid
from functools import lru_cache
from pathlib import Path

import azure.functions as func
import kvpp_catalog as catalog
from azure.core import MatchConditions
from azure.core.exceptions import (ResourceExistsError, ResourceModifiedError,
                                   ResourceNotFoundError, HttpResponseError)
from azure.data.tables import TableClient, UpdateMode, TableTransactionError
from azure.identity import ManagedIdentityCredential
from azure.keyvault.keys import KeyClient

app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)
CLI = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
TARGETS = {"Entra", "Azure", "Defender", "Microsoft365", "Pilot"}
TTL = 300
HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
           "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
           "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"}


@lru_cache
def identity():
    return ManagedIdentityCredential(client_id=os.environ["AZURE_CLIENT_ID"])


@lru_cache
def table():
    return TableClient(os.environ["KVPP_TABLES"], "kvppflex", credential=identity())


def reply(data, status=200):
    return func.HttpResponse(json.dumps(data), status_code=status, mimetype="application/json",
                             headers={**HEADERS, "X-KVPP-Result": "handled"})


def assignments():
    """The deployment assigns dedicated Entra users. A label is never proof of the host."""
    reserved = {os.environ["KVPP_REQUESTER"], os.environ["KVPP_REVIEWER"],
                os.environ.get("KVPP_CATALOG_ACCOUNT", "")}
    workers = {}
    for setting, label in (("KVPP_LXC_USER", "paseo-lxc"), ("KVPP_WINDOWS_USER", "paseo-windows")):
        oid = os.environ.get(setting, "")
        if not oid:
            continue
        try:
            parsed = uuid.UUID(oid)
        except ValueError:
            raise PermissionError() from None
        if str(parsed) != oid or not parsed.int or oid in reserved or oid in workers:
            raise PermissionError()
        workers[oid] = label
    return workers


def caller(req):
    """App Service supplies authenticated claims. Never deploy outside Easy Auth."""
    if os.environ.get("WEBSITE_AUTH_ENABLED", "").lower() == "false":
        raise PermissionError()
    principal = json.loads(base64.b64decode(req.headers["X-MS-CLIENT-PRINCIPAL"], validate=True))
    if principal.get("auth_typ") != "aad":
        raise PermissionError()
    claims = {c["typ"].rsplit("/", 1)[-1]: c["val"] for c in principal["claims"]}
    oid = claims.get("oid") or claims.get("objectidentifier")
    tenant = claims.get("tid") or claims.get("tenantid")
    client = claims.get("azp") or claims.get("appid")
    owner, reviewer = os.environ["KVPP_REQUESTER"], os.environ["KVPP_REVIEWER"]
    if not owner or not reviewer or owner == reviewer or tenant != os.environ["KVPP_TENANT"]:
        raise PermissionError()
    if not oid or oid != req.headers["X-MS-CLIENT-PRINCIPAL-ID"]:
        raise PermissionError()
    if client == CLI and "Pilot.Access" in (claims.get("scp") or claims.get("scope", "")).split():
        if oid in (owner, reviewer) or oid in assignments():
            return oid, oid == reviewer
    # An Easy Auth browser sign-in can have an ID token without an azp claim.
    if oid == reviewer and client in (None, os.environ["KVPP_API_ID"]) and claims.get("aud") == os.environ["KVPP_API_ID"]:
        return oid, True
    raise PermissionError()


def effective(row, now):
    if row["status"] in ("pending", "approved") and row["expires"] <= now:
        return "expired"
    return row["status"]


def public(row, now, blocked=False):
    status = effective(row, now)
    if blocked and status in ("pending", "approved"):
        status = "revoked"
    return dict(id=row["RowKey"][2:], node=row.get("node", "entra-user"),
                account=row.get("worker", row["PartitionKey"]), status=status, expires=row["expires"], target=row["target"],
                presence=False, verified=False, authorization=row["decision"])


def event(item, actor, action, now):
    return {"PartitionKey": item["PartitionKey"], "RowKey": "e-" + uuid.uuid4().hex,
            "subject": item["RowKey"][2:], "at": now, "event": action, "actor": actor,
            "seq": str(time.time_ns() // 1000)}


def worker_record(t, owner, oid):
    try:
        return t.get_entity(owner, "w-" + oid)
    except ResourceNotFoundError:
        return None


def worker_write(t, owner, oid, node, *, reviewer=None, now=None):
    # Serialize each submission/decision against revocation in the same partition.
    # Concurrent first use and revocation both try create. Only one can commit.
    previous = worker_record(t, owner, oid)
    if previous and (previous["state"] != "enabled" or previous["node"] != node):
        raise PermissionError()
    row = dict(PartitionKey=owner, RowKey="w-" + oid, node=node, state="enabled")
    if reviewer:
        row.update(state="revoked", revokedBy=reviewer, revokedAt=now)
    if previous is None:
        return ("create", row)
    return ("update", row, {"mode": UpdateMode.REPLACE, "etag": previous.metadata["etag"],
                            "match_condition": MatchConditions.IfNotModified})


def disabled(t, owner, oid, node):
    row = worker_record(t, owner, oid)
    return row is not None and (row["state"] != "enabled" or row["node"] != node)


def blocked(t, row, workers):
    oid = row.get("worker")
    if not oid:
        return bool(workers)
    return workers.get(oid) != row["node"] or disabled(t, row["PartitionKey"], oid, row["node"])


def create(t, owner, data, now, worker=None, node=None):
    if set(data) != {"nonce", "target"} or data["target"] not in TARGETS:
        raise ValueError()
    key = "r-" + uuid.UUID(data["nonce"]).hex
    item = dict(PartitionKey=owner, RowKey=key, status="pending", expires=now + TTL,
                target=data["target"], decision="none")
    ops = []
    if worker:
        item.update(worker=worker, node=node)
        ops.append(worker_write(t, owner, worker, node))
    try:
        t.submit_transaction(ops + [("create", item), ("create", event(item, worker or owner, "pending", now))])
    except (TableTransactionError, ResourceExistsError) as exc:
        if exc.status_code != 409:
            raise
        try:
            item = t.get_entity(owner, key)
        except ResourceNotFoundError:
            return reply({"error": "conflict"}, 409)
        if worker and disabled(t, owner, worker, node):
            raise PermissionError()
        if item.get("worker") != worker or item["target"] != data["target"]:
            return reply({"error": "conflict"}, 409)
    return reply(public(item, now))


def change(t, item, actor, decision, now):
    current = effective(item, now)
    if (decision in ("approved", "denied") and current != "pending") or (
            decision == "revoked" and current not in ("approved", "pending")):
        return reply({"error": "stale"}, 409)
    if decision not in ("approved", "denied", "revoked"):
        raise ValueError()
    ops = []
    if item.get("worker"):
        ops.append(worker_write(t, item["PartitionKey"], item["worker"], item["node"]))
    item.update(status=decision, decision=decision, decidedAt=now)
    t.submit_transaction(ops + [("update", item, {"mode": UpdateMode.REPLACE, "etag": item.metadata["etag"],
                                            "match_condition": MatchConditions.IfNotModified}),
                          ("create", event(item, actor, decision, now))])
    return reply(public(item, now))


def inbox(t, owner, now):
    recent = list(t.query_entities("PartitionKey eq @user and expires gt @now",
                                   parameters={"user": owner, "now": now}))
    events = list(t.query_entities("PartitionKey eq @user and at ge @cutoff",
                                   parameters={"user": owner, "cutoff": now - 86400}))
    for entry in events:
        entry["seq"] = int(entry["seq"])
    events.sort(key=lambda e: e["seq"], reverse=True)
    workers = assignments()
    roster = [{"node": label, "account": oid, "status": "revoked" if disabled(t, owner, oid, label)
               else "approval-only"} for oid, label in workers.items()]
    if not workers:
        roster.append({"node": "entra-user", "account": owner, "status": "approval-only"})
    active = {w["account"] for w in roster if w["status"] == "approval-only"}
    return reply({"requests": [public(r, now) for r in recent if r["status"] == "pending"
                               and r.get("worker", owner) in active
                               and r.get("node") == workers.get(r.get("worker"))],
                  "workers": roster,
                  "activity": [{k: r[k] for k in ("seq", "at", "actor", "event", "subject")} for r in events[:100]]})


def dispatch(req):
    actor, reviewer = caller(req)
    owner = os.environ["KVPP_REQUESTER"]
    now = int(time.time())
    path = req.route_params.get("path", "").strip("/").split("/")
    post = req.method == "POST"
    if post:
        if len(req.get_body()) > 2048 or req.headers.get("Content-Type", "").split(";")[0] != "application/json":
            raise ValueError()
        origin = req.headers.get("Origin")
        if origin and origin != "https://" + os.environ["WEBSITE_HOSTNAME"]:
            raise PermissionError()
        data = req.get_json()
        # Keep all browser mutations same-origin, including reviewer decisions.
        if req.headers.get("Sec-Fetch-Site") not in (None, "same-origin"):
            raise PermissionError()
        if not isinstance(data, dict):
            raise ValueError()
    account = os.environ.get("KVPP_CATALOG_ACCOUNT", "")
    workers = assignments()
    worker = actor if actor in workers else None
    if worker and (path[0] not in ("health", "requests") or disabled(table(), owner, worker, workers[worker])):
        raise PermissionError()
    if path[0] == "workers" and reviewer and len(path) in (2, 3):
        oid = path[1]
        if oid not in workers:
            raise PermissionError()
        t = table()
        if post:
            if path[2:] != ["revoke"] or data != {"confirm": oid}:
                raise ValueError()
            op = worker_write(t, owner, oid, workers[oid], reviewer=actor, now=now)
            t.submit_transaction([op])
        elif len(path) != 2:
            raise PermissionError()
        record = worker_record(t, owner, oid)
        result = dict(account=oid, node=workers[oid], status="enabled")
        if record:
            result.update(status=record["state"] if record["node"] == workers[oid] else "blocked")
            if record["state"] == "revoked":
                result.update(revokedAt=record["revokedAt"], revokedBy=record["revokedBy"])
        return reply(result)
    if path[0] == "catalog":
        if not reviewer:
            raise PermissionError()
        if not account or account in (owner, actor):
            return reply({"error": "unconfigured"}, 503)
        vault = os.environ["KVPP_VAULT"]
        with KeyClient(vault, identity()) as client:
            inventory = catalog.Catalog(table(), os.environ["KVPP_TENANT"], account, vault,
                                        lambda kid: catalog.key_status(client, vault, kid, now))
            if path == ["catalog"]:
                return reply(inventory.mutate(data, actor, now) if post else inventory.inspect())
            if path == ["catalog", "history"] and not post:
                return reply({"history": inventory.history()})
        raise PermissionError()
    if path == ["health"] and not post:
        next(iter(table().query_entities("PartitionKey eq @p", parameters={"p":owner},
                                         select=["RowKey"], results_per_page=1)), None)
        readiness = "unconfigured"
        if account and account not in (owner, os.environ["KVPP_REVIEWER"]):
            probe = catalog.Catalog(table(), os.environ["KVPP_TENANT"], account, os.environ["KVPP_VAULT"], None)
            probe.read()
            readiness = "ready"
        with KeyClient(os.environ["KVPP_VAULT"], identity()) as vault:
            next(iter(vault.list_properties_of_keys()), None)
        return reply({"table": "ok", "catalog": readiness, "vaultMetadata": "ok", "role": "reviewer" if reviewer else "worker" if worker else "requester"})
    if path == ["inbox"] and not post:
        return inbox(table(), owner, now)
    if path == ["requests"] and post and not reviewer:
        if workers and not worker:
            raise PermissionError()
        return create(table(), owner, data, now, worker, workers.get(worker))
    assets = {"review": ("review.html","text/html"), "review.js": ("review.js","text/javascript"),
              "review.css": ("review.css","text/css")}
    if len(path) == 1 and path[0] in assets and not post and reviewer:
        name, mime = assets[path[0]]
        return func.HttpResponse(Path(__file__).with_name(name).read_bytes(), headers=HEADERS, mimetype=mime)
    if path[0] == "requests" and len(path) in (2, 3):
        key = "r-" + uuid.UUID(path[1]).hex
        t = table()
        item = t.get_entity(owner, key)
        if not reviewer and item.get("worker") != worker:
            raise PermissionError()
        inactive = blocked(t, item, workers)
        if worker and inactive:
            raise PermissionError()
        if len(path) == 2 and not post:
            return reply(public(item, now, inactive))
        if inactive:
            return reply({"error": "stale"}, 409)
        if post and path[2:] == ["cancel"] and not reviewer and not data:
            return change(t, item, actor, "revoked", now)
        if post and path[2:] == ["decision"] and reviewer and set(data) == {"decision"}:
            return change(t, item, actor, data["decision"], now)
    raise PermissionError()


@app.route(route="v1/{*path}", methods=["GET", "POST"])
def kvpp(req: func.HttpRequest) -> func.HttpResponse:
    try:
        return dispatch(req)
    except (PermissionError, KeyError):
        logging.warning("KVPP authorization or configuration check failed on %s", req.method)
        return reply({"error": "denied"}, 403)
    except (TypeError, ValueError, AttributeError):
        return reply({"error": "invalid"}, 400)
    except (catalog.Conflict, ResourceExistsError):
        return reply({"error": "conflict"}, 409)
    except ResourceNotFoundError:
        return reply({"error": "missing"}, 404)
    except (ResourceModifiedError, TableTransactionError) as exc:
        return reply({"error": "conflict"}, 409) if exc.status_code in (409, 412) else reply({"error": "storage"}, 503)
    except HttpResponseError:
        return reply({"error": "dependency"}, 503)
    except Exception:
        return reply({"error": "unavailable"}, 503)
