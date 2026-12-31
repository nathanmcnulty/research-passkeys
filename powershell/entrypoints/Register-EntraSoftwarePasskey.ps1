#Requires -Version 7.6

<# .SYNOPSIS
Register a research Entra software passkey with Graph application authentication and none attestation.
.DESCRIPTION
Unattended software implementation, not a FIDO-certified authenticator. Synthetic UP/UV claims do not establish authenticator presence, verification or hardware assurance. Output files are never silently overwritten. Explicit PassThru forwards application configuration with ClientSecret kept as SecureString, never plaintext. Unix files use 0600; Windows requires a private directory because directory ACLs are inherited. WhatIf performs no I/O.
.PARAMETER SignatureAlgorithm
ES256 (P-256, default) or RS256 (RSA-4096).
.PARAMETER OmitUserPresence
Leaves out the UP bit (0x01). Entra refuses registration without it.
.PARAMETER OmitUserVerification
Leaves out the UV bit (0x04). Entra refuses registration without it.
#>
[CmdletBinding(DefaultParameterSetName = 'ClientSecret', SupportsShouldProcess, ConfirmImpact = 'High')]
param([Parameter(ValueFromPipeline)][pscustomobject]$ConfigFromPipeline,
        [Parameter(Mandatory)][string]$UserUpn, [ValidateLength(1,30)][string]$DisplayName = 'Software Passkey',
        [Parameter(ParameterSetName = 'ClientSecret')][Parameter(ParameterSetName = 'Certificate')][string]$ClientId,
        [Parameter(ParameterSetName = 'ClientSecret')][securestring]$ClientSecret,
        [Parameter(ParameterSetName = 'Certificate')][string]$ClientCertificatePath,
        [Parameter(ParameterSetName = 'Certificate')][securestring]$ClientCertificatePassword,
        [Parameter(ParameterSetName = 'ManagedIdentity')][switch]$UseManagedIdentity,
        [string]$OutputPath, [switch]$UseKeyVault, [string]$KeyVaultName, [string]$TenantId, [switch]$PassThru,
        [ValidateSet('ES256','RS256')][string]$SignatureAlgorithm = 'ES256',
        [switch]$OmitUserPresence, [switch]$OmitUserVerification)
# Invoke public command
Register-EntraSoftwarePasskey @PSBoundParameters
