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
        if oid in (owner, reviewer):
            return oid, oid == reviewer
    # An Easy Auth browser sign-in can have an ID token without an azp claim.
    if oid == reviewer and client in (None, os.environ["KVPP_API_ID"]) and claims.get("aud") == os.environ["KVPP_API_ID"]:
        return oid, True
    raise PermissionError()


def effective(row, now):
    if row["status"] in ("pending", "approved") and row["expires"] <= now:
        return "expired"
    return row["status"]


def public(row, now):
    return dict(id=row["RowKey"][2:], node="entra-user", account=row["PartitionKey"],
                status=effective(row, now), expires=row["expires"], target=row["target"],
                presence=False, verified=False, authorization=row["decision"])


def event(item, actor, action, now):
    return {"PartitionKey": item["PartitionKey"], "RowKey": "e-" + uuid.uuid4().hex,
            "subject": item["RowKey"][2:], "at": now, "event": action, "actor": actor,
            "seq": str(time.time_ns() // 1000)}


def create(t, owner, data, now):
    if set(data) != {"nonce", "target"} or data["target"] not in TARGETS:
        raise ValueError()
    key = "r-" + uuid.UUID(data["nonce"]).hex
    item = dict(PartitionKey=owner, RowKey=key, status="pending", expires=now + TTL,
                target=data["target"], decision="none")
    try:
        t.submit_transaction([("create", item), ("create", event(item, owner, "pending", now))])
    except (TableTransactionError, ResourceExistsError) as exc:
        if exc.status_code != 409:
            raise
        item = t.get_entity(owner, key)
        if item["target"] != data["target"]:
            return reply({"error": "conflict"}, 409)
    return reply(public(item, now))


def change(t, item, actor, decision, now):
    current = effective(item, now)
    if (decision in ("approved", "denied") and current != "pending") or (
            decision == "revoked" and current not in ("approved", "pending")):
        return reply({"error": "stale"}, 409)
    if decision not in ("approved", "denied", "revoked"):
        raise ValueError()
    item.update(status=decision, decision=decision, decidedAt=now)
    t.submit_transaction([("update", item, {"mode": UpdateMode.REPLACE, "etag": item.metadata["etag"],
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
    return reply({"requests": [public(r, now) for r in recent if r["status"] == "pending"],
                  "workers": [{"node": "entra-user", "account": owner, "status": "approval-only"}],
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
        return reply({"table": "ok", "catalog": readiness, "vaultMetadata": "ok", "role": "reviewer" if reviewer else "requester"})
    if path == ["inbox"] and not post:
        return inbox(table(), owner, now)
    if path == ["requests"] and post and not reviewer:
        return create(table(), owner, data, now)
    assets = {"review": ("review.html","text/html"), "review.js": ("review.js","text/javascript"),
              "review.css": ("review.css","text/css")}
    if len(path) == 1 and path[0] in assets and not post and reviewer:
        name, mime = assets[path[0]]
        return func.HttpResponse(Path(__file__).with_name(name).read_bytes(), headers=HEADERS, mimetype=mime)
    if path[0] == "requests" and len(path) in (2, 3):
        key = "r-" + uuid.UUID(path[1]).hex
        t = table()
        item = t.get_entity(owner, key)
        if len(path) == 2 and not post:
            return reply(public(item, now))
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
