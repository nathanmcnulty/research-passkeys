function Register-EntraSoftwarePasskeyViaEstsAuth {
    <# .SYNOPSIS
    Register a software passkey using an existing MFA ESTS session and packed attestation.
    .DESCRIPTION
    Resolves tenant and UPN from the transport-returned My Sign-ins token, checks OAuth state/client binding,
    and refuses consent interruptions. Unattended software implementation, not a FIDO-certified
    authenticator. Packed uses a synthetic self-signed batch certificate; UP/UV claims do not
    prove authenticator presence, verification or hardware assurance. The private credential is
    durably written before submission and retained for reconciliation after uncertain enrollment.
    .PARAMETER SignatureAlgorithm
    ES256 (P-256, default) or RS256 (RSA-4096).
    .PARAMETER OmitUserPresence
    Leaves out the UP bit (0x01). Entra refuses registration without it.
    .PARAMETER OmitUserVerification
    Leaves out the UV bit (0x04). Entra refuses registration without it.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][object]$ESTSAuthCookie, [string]$TenantId,
        [Alias('DisplayName')][ValidateLength(1,30)][string]$PasskeyDisplayName = 'Software Passkey',
        [string]$OutputPath,
        [ValidateSet('ES256','RS256')][string]$SignatureAlgorithm = 'ES256',
        [switch]$OmitUserPresence, [switch]$OmitUserVerification)
    if ($null -eq $ESTSAuthCookie -or ($ESTSAuthCookie -is [securestring] -and $ESTSAuthCookie.Length -eq 0) -or
        ($ESTSAuthCookie -is [string] -and [string]::IsNullOrWhiteSpace($ESTSAuthCookie))) { throw 'ESTSAuthCookie cannot be empty.' }
    if ($TenantId) {
        $tenant = [guid]::Empty
        if (-not [guid]::TryParse($TenantId, [ref]$tenant) -or $tenant -eq [guid]::Empty) { throw 'TenantId must be a nonempty GUID.' }
    }
    Assert-EntraPasskeyDisplayName $PasskeyDisplayName
    if (-not $PSCmdlet.ShouldProcess("ESTS session tenant $TenantId", "Enroll software passkey '$PasskeyDisplayName' and save its private credential")) { return }
    Write-PasskeySoftwareWarning -OmitUserPresence:$OmitUserPresence -OmitUserVerification:$OmitUserVerification
    $context = $null; $stream = $null; $result = $null; $saved = $false; $stage = 'CookieAuthentication'
    try {
        $context = New-EntraRegistrationContext
        $stage = 'CookieAuthentication'
        $context = Invoke-EntraRegistrationCookieAuthentication -Context $context -ESTSAuthCookie $ESTSAuthCookie -TenantId $TenantId
        $path = Resolve-EntraSoftwareOutputPath -OutputPath $OutputPath -UserPrincipalName $context.UserPrincipalName -DisplayName $PasskeyDisplayName
        $stage = 'OutputReservation'
        $stream = Open-EntraSoftwareCredentialOutput $path
        $result = Invoke-EntraSoftwareNativeRegistration -Context $context -DisplayName $PasskeyDisplayName -SignatureAlgorithm $SignatureAlgorithm `
            -OmitUserPresence:$OmitUserPresence -OmitUserVerification:$OmitUserVerification `
            -CredentialOutputStream $stream -CredentialOutputPath $path
        $saved = $true
        [pscustomobject]@{ CredentialFilePath = $path; CredentialId = $result.Credential.credentialId; Success = $true }
    } catch {
        $enrollment = if ($null -ne $result) { 'Verified' } elseif ($context -and $context.EnrollmentStatus) { $context.EnrollmentStatus } else { 'NotStarted' }
        if ($stage -ne 'CredentialPersistence' -and $context -and $context.Stage -and $context.Stage -ne 'NotStarted') { $stage = $context.Stage }
        $hasRecovery = $context -and $context.PSObject.Properties['RecoveryOutputState'] -and
            $context.RecoveryOutputState -in @('WriteAttempted','Durable')
        $recovery = if ($hasRecovery) { $context.RecoveryOutputPath } else { $null }
        $credentialId = if ($hasRecovery) { $context.RecoveryCredentialId } else { $null }
        $PSCmdlet.ThrowTerminatingError((New-PasskeyOperationError -Stage $stage -EnrollmentStatus $enrollment `
            -RecoveryOutputPath $recovery -CredentialId $credentialId -AuthorizationFailure $(if ($context) { $context.AuthorizationFailure })))
    }
    finally {
        if ($null -ne $stream) { $stream.Dispose() }
        $retain = $context -and $context.PSObject.Properties['RecoveryOutputState'] -and
            $context.RecoveryOutputState -in @('WriteAttempted','Durable')
        if (-not $saved -and $null -ne $stream -and -not $retain) { [IO.File]::Delete($path) }
        if ($null -ne $result) { $result.Credential.privateKey = $null }
        Clear-EntraRegistrationContext $context
    }
}
