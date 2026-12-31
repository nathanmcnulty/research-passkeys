# Passkey login credential contract

PowerShell and Python login now share a documented credential contract at `contracts\passkey-login-credential.schema.json`.

## Purpose

This contract defines the stored credential shape consumed by:

- `powershell\scripts\entra\reference\Invoke-EntraPasskeyLogin.ps1`
- `python\libraries\passkey\src\passkey\entra_login.py`
- `python\samples\entra\invoke_entra_passkey_login.py`

Use ES256 for records shared with Python. RS256 is supported by PowerShell only.

## Canonical fields

New writers should prefer these names:

| Field | Required | Notes |
| --- | --- | --- |
| `credentialId` | Yes | Base64url credential ID is preferred; UUID input is still accepted by readers. |
| `userHandle` | Yes | Base64url-encoded FIDO2 user handle. |
| `userName` | Yes | Canonical sign-in name for the user. |
| `relyingParty` | Yes | RP ID, usually `login.microsoft.com`. |
| `url` | Recommended | Origin URL used to derive `clientDataJSON` origin. |
| `signCount` | Recommended | Signature counter. Readers default to `0` when omitted. |
| `signatureAlgorithm` | No | Case-sensitive `ES256` (P-256, default) or `RS256` (RSA with SHA-256 and PKCS#1 v1.5). |
| `keyVault` or `privateKey` | Yes | Choose Key Vault-backed or local-key signing material. |

## Backward-compatible aliases

The current readers still accept these aliases to avoid breaking older records:

| Canonical field | Accepted aliases |
| --- | --- |
| `userName` | `username`, `userPrincipalName` |
| `relyingParty` | `rpId` |
| `signCount` | `counter` |
| `privateKey` | `keyValue` |

## Key Vault-backed example

```json
{
  "credentialId": "AbCd1234EfGh5678IjKl",
  "userHandle": "ExAmPlE_UsErHaNdLe",
  "userName": "user@tenant.onmicrosoft.com",
  "relyingParty": "login.microsoft.com",
  "url": "https://login.microsoft.com",
  "signCount": 0,
  "keyVault": {
    "vaultName": "kv-sml-passkeys",
    "keyName": "passkey-user-20260630-120000",
    "keyId": "https://kv-sml-passkeys.vault.azure.net/keys/passkey-user-20260630-120000/version"
  }
}
```

## Local-key example

```json
{
  "credentialId": "AbCd1234EfGh5678IjKl",
  "userHandle": "ExAmPlE_UsErHaNdLe",
  "userName": "user@example.com",
  "relyingParty": "login.microsoft.com",
  "url": "https://login.microsoft.com",
  "signCount": 0,
  "privateKey": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----"
}
```

## Current writer behavior

PowerShell registration omits `signatureAlgorithm` for ES256. With `-SignatureAlgorithm RS256`
it creates a 3072-bit RSA key locally or in Key Vault and writes `"signatureAlgorithm": "RS256"`.
The key must match the algorithm. PowerShell rejects invalid values before requesting a token or signing.
