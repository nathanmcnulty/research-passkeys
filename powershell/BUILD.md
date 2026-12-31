# Entra PowerShell: one source, two distributions

Requires PowerShell 7.6. The reviewed local runtime is 7.6.6 with Pester 6.2.0.
Hosted CI uses the runner's installed PowerShell, prints its version/path, and requires
major 7/minor 6 without pinning a patch or downloading another runtime. The reviewed
[Ubuntu image 20261004.327.1](https://github.com/actions/runner-images/blob/ubuntu24/20261004.327/images/ubuntu/Ubuntu2404-Readme.md#powershell-tools)
includes PowerShell 7.6.6 and Pester 5.9.0, so CI still installs Pester 6.2.0 from PSGallery.
The scripts and module are experimental research tools; offline tests do not establish
live service acceptance or security certification.

## Use it

Download an individual script from `powershell/scripts/entra/reference` and run it.
Each file contains all required functions. There are no module dependencies or runtime
downloads of implementation code. SDKs are needed only by commands that explicitly use them.

```powershell
./powershell/scripts/entra/reference/Invoke-EntraPasskeyLogin.ps1 -KeyFilePath ./passkey.json -PassThru

Import-Module ./powershell/modules/Passkey/Passkey.psd1
Invoke-EntraPasskeyLogin -KeyFilePath ./passkey.json -PassThru
Get-Command -Module Passkey
```

Module import declares functions only. It does not authenticate, contact a service,
change caller defaults or leave credentials in global variables.

The public commands are:

- `Invoke-EntraPasskeyLogin`: local or versioned Key Vault signing (ES256 or RS256)
- `Get-EntraPasskeyAccessToken`: passkey authentication followed by OAuth2 PKCE access-token exchange
- `Get-EntraPasskeyAccessTokenViaDeviceCode`: passkey authentication completing an Entra device code flow to acquire an access token
- `Get-AzureResourcePimEligibility`: discovers and validates eligible Azure resource roles and schedule IDs via ARM Authorization APIs (`2020-10-01`)
- `Get-AzureResourcePimPolicy`: checks effective Azure resource-role PIM activation policy at an exact requested ARM scope
- `Request-AzureResourcePimActivation`: validates and submits an ARM PIM `SelfActivate` request with caller-selected scope, duration, and justification (refuses unapproved scopes by default, checks token authentication age against a 5-minute default window for required authentication contexts, and supports `-ValidateOnly` and `-WhatIf`)
- `Get-AzureResourcePimRequestStatus`: reads back Azure resource-role PIM request status and active assignment instances without credentials
- `Register-EntraSoftwarePasskey`: Graph application-permission registration
- `Register-EntraSoftwarePasskeyViaTap` / `ViaEstsAuth`: native session registration
- `Register-EntraKeyVaultPasskey`, `ViaTap` / `ViaEstsAuth`: Key Vault native registration
- `Initialize-EntraPasskeyKeyVault`: explicit provisioning, including permission/secret creation
- `Register-GitHubPasskeyViaTAP`: durable private recovery record, verified enrollment, then secret export
- `Export-PasskeyToGitHubSecret`: separate GitHub secret transport
- `Get-EntraEstsCookieViaTap`: secure TAP session-cookie retrieval
- `Get-EntraPasskeyMetadata`: informational, unverified metadata and connected Graph reads

Use `Get-Help <command> -Full` or `Get-Help <script-path> -Full` for inputs.
Registration/provisioning/export commands support `-WhatIf`, with no authentication,
network, enrollment, file or secret writes.

## Security and migration notes

- Legacy software login synthesizes UP/UV bits for compatibility. Neither a local key nor
  Key Vault signing proves fresh authenticator-bound user presence or verification.
  Results explicitly report `UserPresenceVerified=false` and `UserVerificationVerified=false`.
  Entra/Conditional Access policies may reject this flow. There is no automatic OAuth consent.
- `-OmitUserPresence` and `-OmitUserVerification` on the login, token and registration commands leave out
  the UP or UV bit for testing. Both are sent by default, and Entra refuses registration and sign-in without them.
- Key Vault registration uses `none` attestation and synthetic UP/UV flags, which Entra requires. Native software enrollment
  retains packed attestation with a synthetic self-signed batch certificate. Graph software registration
  uses `none` attestation and documents its software-generated flags. None of these is a
  hardware-authenticator compliance claim. Premium vault capability does not make `kty=EC` HSM-backed.
  These unattended implementations do not perform authenticator user presence or verification
  and are not FIDO-certified authenticators. One limitations warning is emitted per actual public login
  or registration; genuine failure diagnostics retain warning severity. There is no attestation-acceptance
  switch. None and packed remain distinct
  wire formats. The native software `cross-platform`/`usb` metadata and certificate subject
  `O=Chromium` are inherited wire values, not observed device provenance or certification.
- Login returns bearer cookies only with `-IncludeAuthenticationCookie`; module sessions only
  with `-IncludeAuthenticationSession`. The standalone-only `-PersistSessionToGlobalScope`
  replaces the named authentication globals, clearing stale identity before an attempt.
  Normal calls leave caller globals unchanged. The original named login aliases are retained;
  the two personal login URLs now share identical bytes, so use named arguments for portability.
- Provisioning can create persistent access and grant permissions. Read its help/confirmation
  before running. Creating a client secret requires `-PassThru` to return its unrecoverable
  value; otherwise use `-SkipSecret` or `-SkipServicePrincipal`. This guard runs before
  provisioning I/O. Default `-WhatIf` still previews without I/O. Secrets are not printed.
  Registration pipeline configuration retains SecureString secrets, not plaintext diagnostics.
- Software credential files are created without overwriting an existing file. Unix output is
  restricted to user read/write. On Windows, use a directory with a private inherited ACL.
  Graph and native software credentials are flushed to stable storage before credential submission and
  retained after any write attempt, including a partial write or uncertain enrollment. Persistence failure stops before submission.
  Relative output paths follow the caller’s PowerShell filesystem location, not the process working directory.
- GitHub export warns callers to pause consumers themselves. The four secret writes are non-atomic, with the
  private key written last. Combined enrollment requires `RecoveryOutputPath`; that private file is durably
  written before enrollment and retained on success or partial failure. Reconcile the saved credential ID
  with My Sign-ins before another enrollment and use the file to resume export.
  Key Vault failure never falls back to a local signer. Metadata is informational and unverified.
- TAP helper credentials no longer have embedded defaults. Its default result contains a
  SecureString cookie; `-AsPlainText` explicitly restores the raw cookie-string output.

## Maintain and review

`powershell/src` contains complete functions and coherent protocol units:

- `Common`, `WebAuthn`: encoding, value/cookie boundaries and assertion construction
- `Local`, `KeyVault`: separate signing and provisioning responsibilities
- `Entra`: explicit registration/login request and state transitions
- `Azure`: Azure Resource Manager Authorization PIM transport, scope/policy validation, and request mapping
- `GitHub`: bounded CLI and secret transport
- `Public`: thin command orchestration with explicit inputs and returned context

`powershell/entrypoints` contains standalone help, parameters and invocation.
`build/targets.psd1` is the ordered, explicit source/file list and module export list.
Existing `Passkey.Common`, `Passkey.EntraAuth` and `Passkey.Broker` remain available for
unrelated callers; their shared browser-header/encoding behavior is covered by tests.

```powershell
./build/build.ps1
./build/build.ps1 -Check
./build/check-version.ps1 -BaseRef origin/main
Invoke-Pester .
```

Change maintained source, deliberately bump `build/VERSION`, build, and commit both source
and generated artifacts in the same PR. Version `0.1.0` is the first dual-build package;
it is independent of the Broker module and historical Action release versions. No tags or releases are changed. Later public source/build changes
require a strictly newer three-component version compared with the Git merge base.
Builds never increment versions or insert timestamps. Repeated unchanged builds are byte-identical.
If the package-introduction branch has not merged and the base has no `build/VERSION`, the gate
accepts a later deliberate version only when committed branch history first introduced exactly
`0.1.0`, every committed version is nondecreasing, and the working version does not regress.
A branch with no committed `0.1.0` history cannot introduce the package at a later version.
Merge the initial package branch with a history-preserving merge, not squash, so this
introduction remains reachable. Version `0.3.0` removes the implicit consuming repository
from the OIDC setup helper: callers must explicitly select their repository and subject context.
For that unmerged history, the most recent commit that strictly increased the parsed version
becomes the comparison baseline. Formatting-only and same-semantic version edits do not move
that baseline: behavior included in a real version-increase commit is covered, while later
source, build, or generated-artifact changes require another version increase.

`-Check` is read-only and rejects missing, stale and extra outputs, including untracked files,
plus orphan source/entrypoint files. Generated headers identify version and source paths.
CI uses credential-free mocks, installed PowerShell 7.6 and pinned Pester 6.2.0, read-only repository access
and an always-running `passkey-ci` aggregate gate. It includes unrelated research tests.
A repository ruleset must separately require that check to enforce merge blocking.

## Exact downstream copies

Research owns source and generated output. Copy the reviewed bytes, never rebuild downstream.
Record the research commit and `build/VERSION` in each downstream PR/release description.
There is no automatic writer, second bot PR, compatibility tree or transformation renderer.

Personal repository paths under `Entra/passkeys/` map to these generated research files:

| Personal path | Research artifact |
| --- | --- |
| `PasskeyLogin.ps1` and `keyvault/PasskeyLogin.ps1` | `powershell/scripts/entra/reference/Invoke-EntraPasskeyLogin.ps1` |
| `Register-PasskeyViaTAP.ps1` | `powershell/scripts/entra/reference/Register-EntraSoftwarePasskeyViaTap.ps1` |
| `Register-PasskeyViaESTSAuth.ps1` | `powershell/scripts/entra/reference/Register-EntraSoftwarePasskeyViaEstsAuth.ps1` |
| `Get-ESTSAuthCookieViaTAP.ps1` | `powershell/scripts/entra/reference/Get-EntraEstsCookieViaTap.ps1` |
| `get-passkey-metadata.ps1` | `powershell/scripts/entra/reference/Get-EntraPasskeyMetadata.ps1` |
| `keyvault/Initialize-PasskeyKeyVault.ps1` | `powershell/scripts/entra/reference/Initialize-EntraPasskeyKeyVault.ps1` |
| `keyvault/New-KeyVaultPasskey.ps1` | `powershell/scripts/entra/reference/Register-EntraSoftwarePasskey.ps1` |
| `keyvault/Register-KeyVaultPasskeyViaTAP.ps1` | `powershell/scripts/entra/reference/Register-EntraKeyVaultPasskeyViaTap.ps1` |
| `keyvault/Register-KeyVaultPasskeyViaESTSAuth.ps1` | `powershell/scripts/entra/reference/Register-EntraKeyVaultPasskeyViaEstsAuth.ps1` |

`github/action-passkey-login` maps directly to the Action repository with that prefix removed.
Its `PasskeyLogin.ps1` is byte-identical to the generated research login. Action inputs/output
masking and runner delivery stay in `action.yml`; GitHub is transport/CI, not a signer.
The exact-copy distribution inventory is 30 files: the 10 personal scripts above and all
20 Action package files. Unit tests stay in research; the Action retains its four offline
distribution suites. Do not copy any test files to the personal samples repository. The
personal login named-parameter, alias and pipeline checks are maintained in
`powershell/tests/EntraScriptCompatibility.Tests.ps1`.

For local tests, set `POWERSHELL_TELEMETRY_OPTOUT=1` and `DOTNET_CLI_TELEMETRY_OPTOUT=1` in the launching shell before
starting PowerShell; CI also asserts that engine telemetry is disabled.

The existing personal DOCX and unrelated public files remain unchanged. The three notification
assets map directly from `samples/notifications` to `Entra/passkeys/notifications`; they are
outside this passkey package's generated inventory.

## Tenant and display-name selection

UPN-based PowerShell TAP commands (`Register-EntraSoftwarePasskeyViaTap`,
`Register-GitHubPasskeyViaTAP`, `Get-EntraEstsCookieViaTap`,
`Register-EntraKeyVaultPasskeyViaTap` and its curated wrapper) use one bounded public
Microsoft OIDC resolver when `TenantId` is omitted. Existing Graph UPN discovery reuses it.
An explicit nonempty GUID overrides discovery, including guest/resource-tenant use. The
resolved tenant still must match the returned token's client, tenant and user binding.
Cookie-based registration derives the identity from its authenticated token.

UPN discovery does not select a Key Vault service-principal or provisioning tenant.
`KeyVaultTenantId`, application authentication overrides and provisioning context remain
separate. Disabled Function mutation routes, broker/Easy Auth owner configuration and
Python host configuration still require their explicit security/resource tenant; changing
those authorities is outside this PowerShell usability update.

Use a short name such as `TokenForge 261011`. Blank or longer-than-30-character names are
rejected locally before enrollment. The 30-character bound is verified against the current
public My Sign-ins frontend; no claim is made about a Graph-specific server maximum or the
cause of a previous live failure. See the [adapter guide](../github/adapters/README.md).
