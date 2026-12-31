function Register-EntraKeyVaultPasskey {
<#
.SYNOPSIS
    Registers a FIDO2 passkey using a Temporary Access Pass, with the credential
    private key stored in Azure Key Vault.
.DESCRIPTION
    Explicit research command. Supports WhatIf without authentication, network or output writes.
    Generates none attestation with synthetic UP/UV flags. It does not establish authenticator-bound UP/UV.
    Unattended software implementation, not a FIDO-certified authenticator or evidence of hardware assurance.
    Returns the confirmed credential record after writing its public Key Vault reference.
.PARAMETER SignatureAlgorithm
    ES256 (P-256, default) or RS256 (RSA-4096).
.PARAMETER OmitUserPresence
    Leaves out the UP bit (0x01). Entra refuses registration without it.
.PARAMETER OmitUserVerification
    Leaves out the UV bit (0x04). Entra refuses registration without it.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [object]$TAP,

    [Parameter(Mandatory)]
    [string]$UserPrincipalName,

    [Parameter()]
    [string]$TenantId,

    [Parameter(Mandatory)]
    [string]$KeyVaultName,

    [Parameter()]
    [string]$KeyVaultKeyName,

    [Parameter()]
    [string]$DisplayName = "",

    [Parameter()]
    [string]$OutputPath,

    [Parameter()]
    [string]$KeyVaultAccessToken,

    [Parameter()]
    [string]$UserAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36 Edg/149.0.0.0',

    [Parameter()]
    [string]$RedirectUri = 'https://mysignins.microsoft.com',

    [ValidateSet('ES256','RS256')][string]$SignatureAlgorithm = 'ES256',

    [switch]$OmitUserPresence,

    [switch]$OmitUserVerification
)
    $arguments = @{} + $PSBoundParameters
    # Forward this curated command's defaults, which differ from the reference TAP command.
    $arguments.DisplayName = $DisplayName
    $arguments.UserAgent = $UserAgent
    $arguments.RedirectUri = $RedirectUri
    Register-EntraKeyVaultPasskeyViaTap @arguments
}
