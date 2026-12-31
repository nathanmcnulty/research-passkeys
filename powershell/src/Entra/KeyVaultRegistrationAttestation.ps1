function New-EntraKeyVaultAttestation {
    [CmdletBinding()]
    param(
        [byte[]]$PublicX,
        [byte[]]$PublicY,
        [Parameter(Mandatory)][string]$ServerChallenge,
        [byte[]]$CredentialIdBytes,
        [string]$RelyingParty = 'login.microsoft.com',
        [byte[]]$Modulus,
        [switch]$OmitUserPresence,
        [switch]$OmitUserVerification
    )
    $coseKey = New-PasskeyCoseKey -PublicX $PublicX -PublicY $PublicY -Modulus $Modulus
    if (-not $CredentialIdBytes) {
        $CredentialIdBytes = [byte[]]::new(32)
        [System.Security.Cryptography.RandomNumberGenerator]::Fill($CredentialIdBytes)
    }
    if ($CredentialIdBytes.Length -gt [uint16]::MaxValue) { throw 'Credential ID is too long.' }
    $coseBytes = [byte[]](New-CBOREncoded -Value $coseKey)
    $rpHash = [System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($RelyingParty))
    $lengthBytes = [byte[]]@(($CredentialIdBytes.Length -shr 8), ($CredentialIdBytes.Length -band 255))
    # Entra refuses registration unless UP, UV and AT are all set. The UP and UV bits are
    # synthetic: a Key Vault key is not evidence of authenticator-bound UP or UV.
    $flags = 0x45
    if ($OmitUserPresence) { $flags = $flags -band -bnot 0x01 }
    if ($OmitUserVerification) { $flags = $flags -band -bnot 0x04 }
    $authData = [byte[]]($rpHash + [byte[]]@($flags, 0, 0, 0, 0) + [byte[]]::new(16) + $lengthBytes + $CredentialIdBytes + $coseBytes)
    $clientData = [ordered]@{
        type = 'webauthn.create'
        challenge = ConvertTo-Base64Url -Bytes ([System.Text.Encoding]::UTF8.GetBytes($ServerChallenge))
        origin = "https://$RelyingParty"
        crossOrigin = $false
    } | ConvertTo-Json -Compress
    $attestation = [ordered]@{ fmt = 'none'; attStmt = [ordered]@{}; authData = $authData }
    [pscustomobject]@{
        CredentialId = ConvertTo-Base64Url -Bytes $CredentialIdBytes
        ClientDataJson = ConvertTo-Base64Url -Bytes ([System.Text.Encoding]::UTF8.GetBytes($clientData))
        AttestationObject = ConvertTo-Base64Url -Bytes ([byte[]](New-CBOREncoded -Value $attestation))
        ClientExtensionResults = ConvertTo-Base64Url -Bytes ([System.Text.Encoding]::UTF8.GetBytes('{"hmacCreateSecret":false}'))
        AuthenticatorData = $authData
        RelyingParty = $RelyingParty
    }
}
