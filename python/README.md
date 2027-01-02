# python

See [`docs/examples-matrix.md`](../docs/examples-matrix.md) for the cross-language/provider
parity matrix and provider-explicit naming map.

This folder contains canonical Python libraries and samples that align to the contracts in `contracts/`.

Python supports ES256 only. Stored credentials may omit `signatureAlgorithm` or set it
to `ES256`. The Entra and Okta helpers reject other values before making a request.

Registration and sign-in send the UP and UV bits by default and emit a `UserWarning`
whenever synthetic UP or UV flags are sent. Pass `user_present=False` or
`user_verified=False` (samples: `--omit-user-presence`, `--omit-user-verification`) to leave one out.
Nothing checks presence or verification. See
[user presence and verification](../browser-extensions/user-presence-and-verification.md).

Current Python assets:

- `libraries\passkey`: canonical Python passkey registration and login helpers
- `function-app\python\keyvault-passkey-http`
- `samples\entra`: Entra registration and login examples; the device-code example is historical and unsupported
- `samples\okta`: Okta IDX and MyAccount examples

Python should follow the same rules as the other tracks:

- use shared contract definitions
- keep host-specific glue local to the track
- promote cross-track logic only when it is genuinely reusable
