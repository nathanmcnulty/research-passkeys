# KVPP lab approval service

This is the ShareMyLabs pilot's independent **operator approval** service. An
approved request records the operator's decision. It has no bearer value and
cannot sign in to a target application. There is no general signing API, token
delivery, or target passkey registration route. The proposed [authenticator
contract](../contracts/broker-proof-lifecycle-v1.md) remains gated.

## Test locally

Run these commands here with Python 3.12 or 3.13 in a clean virtual environment.

```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

Use the private azd-kvpp package for installation. Run one instance on a
dedicated VM. Tailscale identifies a direct TLS peer by stable node ID. No
reverse proxy or client-supplied identity headers are supported. Keep the
operator node separate from all workers and the director. Restrict access in
tailnet policy. Trust applies to every local process with the same node identity.

## Interfaces

| Interface | Caller and result |
|---|---|
| POST /v1/requests | Assigned worker sends a UUID nonce and a display target. Reuse the nonce for a retry. |
| GET /v1/requests/{id} | Originating worker reads the status. |
| POST /v1/requests/{id}/cancel | Originating worker cancels a pending or approved request with an empty JSON object. |
| GET /v1/inbox | Director reads pending requests, worker aliases and recent events. |
| /review/enroll and /review/{id} | Enrolled operator node uses the system browser and an RP-specific passkey. |

The decision expires two minutes after creation. A fresh 60-second WebAuthn
challenge is stored against the operator, request and decision. Only one
decision can win. An operator can revoke approval while still current. The
native authenticator owns its counter. The service tracks only the operator
credential's observed counter. It never allocates a Microsoft passkey counter.
A synchronized passkey can have a zero counter. This service does not establish
hardware attestation. The target field is a worker-reported label.

The operator device ID is pinned by an administrator before first enrollment.
Complete enrollment promptly from that device. A device awaiting enrollment
is trusted for first use. Revoke it if enrollment is interrupted. The director
is read-only and must never be the operator. The database holds public metadata
and approvals on the host's encrypted managed disk. A redacted projection goes
to Table Storage. It is not an authority or recovery source. Preserve the DB
when upgrading. Never run two replicas or restore stale approval state.

## Clients

Import `ApprovalClient` from `passkey.kvpp` or import the adjacent
`powershell/modules/Passkey.Kvpp/Passkey.Kvpp.psm1` and use `Invoke-KvppRequest`.
These adapters leave the existing research authentication libraries untouched.
They send no target credentials. A status of approved covers just the named
request. Re-check live status before displaying a decision.

The display target `Pilot` is a dry run for any assigned node, independent of
key enrollment. It uses version 0 and produces only a local decision. Other
labels require an active reference, and still provide no cloud authorization.
