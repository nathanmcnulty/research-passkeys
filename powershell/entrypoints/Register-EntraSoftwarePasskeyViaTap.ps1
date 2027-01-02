#Requires -Version 7.6

<# .SYNOPSIS
Experimentally enroll a legacy software passkey through native My Sign-ins endpoints.
.DESCRIPTION
Unattended software implementation, not a FIDO-certified authenticator. Native packed attestation uses a synthetic self-signed batch certificate; any UP/UV claims are synthetic and provide no authenticator presence, verification or hardware assurance. Tenant policy may reject this flow. TenantId is optional: omitted values use validated UPN-suffix OIDC discovery; use an explicit GUID for a guest/resource tenant. Names must be nonblank and at most 30 characters. The exact generated private credential is durably written to OutputPath before credential submission. The file is retained after confirmed or uncertain enrollment and its path and credential ID are reported on failure for reconciliation before another enrollment. WhatIf performs no I/O. Unix output uses 0600; Windows requires a private output directory because directory ACLs are inherited.
.PARAMETER OutputPath
New private credential file or an existing output directory. Existing files are refused. If omitted, a new file is created in the current directory.
.PARAMETER SignatureAlgorithm
ES256 (P-256, default) or RS256 (RSA-4096).
.PARAMETER OmitUserPresence
Leaves out the UP bit (0x01). Entra refuses registration without it.
.PARAMETER OmitUserVerification
Leaves out the UV bit (0x04). Entra refuses registration without it.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param([Parameter(Mandatory)][object]$TAP,
        [Parameter(Mandatory)][ValidatePattern('^[^\s@]+@[^\s@]+$')][string]$UserPrincipalName,
        [string]$TenantId, [ValidateLength(1,30)][string]$DisplayName = 'Software Passkey',
        [string]$OutputPath,
        [ValidateSet('ES256','RS256')][string]$SignatureAlgorithm = 'ES256',
        [switch]$OmitUserPresence, [switch]$OmitUserVerification)
# Invoke public command
Register-EntraSoftwarePasskeyViaTap @PSBoundParameters
