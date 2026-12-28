# Azure Functions approval adapter

This pilot uses Entra Easy Auth with a single tenant, a requester and a separate reviewer. Its only output is a time-limited lab decision. It never generates a WebAuthn assertion, marks a user present or verified, enrolls a credential, or distributes a session. Target sign-in remains independent.

Deploy only behind enforced Easy Auth with no route exclusions, HTTPS, a restricted network and the exact Azure CLI and app audiences. The Functions trigger uses anonymous **host** authorization because the platform performs authentication first. The app trusts platform-injected headers. Serving it directly would invalidate this trust boundary. Set KVPP_TENANT, KVPP_API_ID, KVPP_REQUESTER, KVPP_REVIEWER, KVPP_TABLES, KVPP_VAULT and AZURE_CLIENT_ID. Use separate host storage. Give the app Table Data Contributor on the kvppflex table and Key Vault Reader for metadata.

Use Python 3.13 in a virtual environment. Install with `python -m pip install -r function/requirements.txt` and run `python -m unittest discover -s tests`. Include the contents of function/ at the package root. The clients under scripts/ require a signed-in Azure CLI with delegated Pilot.Access. A request has a UUID idempotency key, a target and a five-minute lifetime. Retry with the same UUID. The service records decisions and events together with optimistic concurrency. Expiration is computed on read. Reusing a nonce never reopens a request.

The requester can create, inspect and revoke requests. Reviewers can approve, deny or revoke. Both can inspect the inbox and recent events in single-user mode. The browser review page is limited to the reviewer. Identity is account-based. Sharing a user across hosts prevents independent host revocation. Use different identities before fleet onboarding. Approval state has no authority over native cloud commands.

## Reviewer catalog

Set KVPP_CATALOG_ACCOUNT to the canonical object ID of a separate test user. Empty configuration disables the catalog. This ID grants no access to Easy Auth. The reviewer can inspect the current record and history through GET /v1/catalog and /v1/catalog/history. The browser page /v1/review?view=catalog supports explicit confirmation for suspension, reconciliation, resumption and retirement. The director has no catalog access.

POST /v1/catalog takes an action, the account and the expected integer revision. A new import starts at revision 0. Import and replacement additionally require only recordId (a UUID), keyId (a versioned key URL in this deployment's vault) and observedSignCount (the unsigned registration counter). Use Invoke-KvppCatalog.ps1 or KvppClient from scripts as the reviewer. Pass only those fields from an independently verified registration. Never send a complete registration export. No secrets, authentication responses, device sessions or arbitrary metadata are accepted.

The lifecycle inventory is a limited projection of the existing v2 model. Its internal version is 1. It does not store the credential ID or claim to validate its binding to the subject. Independent account and relying-party verification remains an operator responsibility. Key lookup uses only version metadata. Activation requires a present, enabled, time-valid version. Reconciliation suspends a missing or unavailable version. Transient service errors fail the operation. Recovery always requires explicit resume. Replacement supersedes the prior revision. Retirement tombstones the head. Previous record IDs and key versions stay reserved across accounts in the same tenant.

Each update submits a conditional head write, a new history row and any reservations in one tenant-partition Table transaction. Reload after conflicts before deciding again. History is append-only at the application layer. Storage administrators can change it. The counter is a read-only observation. Only an authenticator can own the live signature counter. No catalog change modifies a vault key, issues a signature, signs a user in or revokes a method in Entra.

For the optional storage integration test set KVPP_AZURITE_TABLE to an absolute path to a trusted azurite-table executable. The suite starts a disposable loopback-only emulator and uses isolated synthetic data. It never accepts an external storage URL.

## Browser review checks

With playwright-core 1.66.1 available in a local test checkout, run `CHROMIUM_PATH=/usr/bin/chromium node tests/review-browser.mjs`. The test intercepts requests for a local fixture, applies the page referrer policy and checks desktop and phone widths. Keep this test out of the deployed package.

The HTML defaults to no referrer. Reviewer writes use same-origin fetch with redirects disabled and an origin-only referrer for [App Service request forgery protection](https://learn.microsoft.com/en-us/azure/app-service/overview-authentication-authorization#mitigation-of-cross-site-request-forgery). A matching decision response confirms the committed state. On a lost response refresh the request before deciding again. An expired request must be replaced with a fresh request.

## Dedicated worker accounts

The default deployment preserves the single delegated requester. Optionally set KVPP_LXC_USER and KVPP_WINDOWS_USER to separate, canonical Entra user object IDs for paseo-lxc and paseo-windows. Add only the configured IDs to the existing Easy Auth principal list. Keep the same tenant, CLI client, delegated scope, audience and network restrictions. The deployment assigns the labels. A delegated sign-in proves account identity only. Using that account from another machine carries the same authority.

With either assignment present the original requester serves as the director and loses request creation. Each assigned user can read health and submit, read and cancel its own requests. Only the director and reviewer can see the aggregate inbox. The worker ID in the response is the assigned user. The approval still grants no access to the target. An empty configuration restores single-user mode, so revoke assigned users before removing either ID. Do not move the director partition without preserving its revocation records.

A reviewer can inspect GET /v1/workers/{oid}. POST /v1/workers/{oid}/revoke requires a JSON object with the sole field confirm equal to that object ID. The browser view at /v1/review?view=worker&account={oid} requires explicit confirmation. Upon success the record stores reviewer and time. A replacement needs a new user ID. Existing pending and approved requests become ineffective. Historical authorization stays visible separately from current status. Revocation cannot close cloud sessions or change provider credentials.

Each dedicated submission or decision writes the worker row with an ETag check in the same [Table transaction](https://learn.microsoft.com/en-us/rest/api/storageservices/performing-entity-group-transactions) as the request and event. A first use conditionally creates the row. A conflicting operation may return 409. Re-read state before retrying and keep the same request nonce. A failed revocation must be retried if the reviewer still sees an enabled record. Protect storage and the deployment operator from worker administration. The checks assume a trusted Easy Auth front end and administration plane.
