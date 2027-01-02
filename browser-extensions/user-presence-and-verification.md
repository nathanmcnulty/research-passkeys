# User Presence and Verification

## The flags are the caller's choice

These tools set the user present (UP) and user verified (UV) bits in software. Nothing checks that a
person was present or verified. The bits can be left out to test how a relying party reacts.

| Tool | Sent by default | To change it |
| --- | --- | --- |
| PowerShell, Entra and Okta | UP and UV (with warning) | `-OmitUserPresence`, `-OmitUserVerification` |
| Python library | UP and UV (with warning) | `user_present=False`, `user_verified=False` |
| Python samples | UP and UV (with warning) | `--omit-user-presence`, `--omit-user-verification` |
| Function App `POST /api/passkeys/{recordId}/assert` | UP and UV (with warning) | JSON body `"userPresent": false`, `"userVerified": false` |
| Maintained browser extension, after the pinned snapshot | UP and UV (with warning) | two checkboxes in Configuration |

Entra refuses a passkey registration or sign-in unless both bits are set. PowerShell login results report
`UserPresenceVerified=false` and `UserVerificationVerified=false` whichever bits are sent.

The extension still asks for approval on every create and get, shows which bits it will send, and warns
whenever UV is sent without a separate local verifier.

## Rules for a shared broker

For research and side-by-side demonstrations, the Function App `AssertWithStoredPasskey` route
(`POST /api/passkeys/{recordId}/assert`) defaults to UP and UV with a warning and allows an integrating
caller (such as a browser extension or test agent) to pass explicit `userPresent` and `userVerified`
booleans.

For a production multi-caller broker, these rules still apply:

- it must not trust client-supplied `userPresent` or `userVerified` booleans.
- the component that authorizes the operation builds the authenticator data and sets the bits from verified internal state.

## Reusable work

Historical commit `ea260da` contains a useful extension-owned dialog, short-lived random session IDs, RP/origin display, and a constrained broker assertion prototype. The page/content relay and dialog interaction informed the canonical provider implementation.

The historical implementation must not be copied unchanged because it:

- set UP unconditionally in authenticator data.
- prompted only for `userVerification=required`.
- described the browser PIN as real UV.
- allowed the broker prototype to consume a client-supplied `userVerified` Boolean.

## Pinned extension

The [pinned snapshot](upstream-provider.lock.json) of `key-vault-passkey-provider/src/browser-extension` behaves as follows.

- a fresh extension-owned approval is required before UP is set.
- approval state is short-lived, one-time, and bound in the background worker to the ceremony, RP, origin, top origin, and selected account.
- `userVerification=required` fails closed.
- attestation is `none`; the implementation makes no synthetic hardware, AAGUID, attachment, or transport claim.

## Future native proof contract

A future companion proof should cover a canonical transcript containing at least:

- protocol version and operation identifier
- create/get operation type
- RP ID, origin, and top origin
- credential ID or registration reservation ID
- hash of the exact client data and challenge
- broker nonce, issue time, expiry, and single-use identifier

The proof must be produced only after local verification, signed by an enrolled device-bound key, checked for freshness and replay at the broker, and consumed atomically with authorization and signing.
