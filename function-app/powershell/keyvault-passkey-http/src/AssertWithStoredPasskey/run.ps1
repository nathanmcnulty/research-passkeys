using namespace System.Net

param($Request, $TriggerMetadata)

. (Join-Path $PSScriptRoot '..\shared\PasskeyFunctionHelpers.ps1')

try {
    $recordId = [string]$Request.Params['recordId']
    $body = if ($Request.Body -is [System.Collections.IDictionary]) { [hashtable]$Request.Body } else { @{} }
    $rpId = [string]$body.rpId
    if ([string]::IsNullOrWhiteSpace($recordId) -or [string]::IsNullOrWhiteSpace($rpId) -or [string]::IsNullOrWhiteSpace([string]$body.clientDataHash)) {
        throw [System.ArgumentException]::new('recordId, rpId, and clientDataHash are required.')
    }
    $userPresent = $true
    if ($body.ContainsKey('userPresent')) {
        if ($body.userPresent -isnot [bool]) { throw [System.ArgumentException]::new('userPresent must be a boolean.') }
        $userPresent = [bool]$body.userPresent
    }
    $userVerified = $true
    if ($body.ContainsKey('userVerified')) {
        if ($body.userVerified -isnot [bool]) { throw [System.ArgumentException]::new('userVerified must be a boolean.') }
        $userVerified = [bool]$body.userVerified
    }
    $clientDataHash = ConvertFrom-PasskeyBase64Url -Value ([string]$body.clientDataHash)
    if ($clientDataHash.Length -ne 32) { throw [System.ArgumentException]::new('clientDataHash must contain exactly 32 bytes.') }

    $configuration = Get-PasskeyFunctionConfiguration
    $entity = Get-PasskeyCatalogRecord -Configuration $configuration -RecordId $recordId -IncludeETag
    if ($null -eq $entity) {
        Push-OutputBinding -Name Response -Value (New-JsonHttpResponse -StatusCode ([HttpStatusCode]::NotFound) -NoStore -Body @{success=$false;error='Passkey was not found.'})
        return
    }
    $record = $entity.Record
    $etag = [string]$entity.ETag
    Assert-PasskeyRecordOwner -Record $record -Caller (Get-PasskeyCallerIdentity -Request $Request)
    if ([string]$record.status -ne 'active') { throw [System.ArgumentException]::new('Passkey is not active.') }
    if ([string]$record.rpId -cne $rpId) { throw [System.UnauthorizedAccessException]::new('The requested RP ID does not match this passkey.') }
    $algorithm = if ($record.ContainsKey('signatureAlgorithm') -and -not [string]::IsNullOrWhiteSpace([string]$record.signatureAlgorithm)) { [string]$record.signatureAlgorithm } else { 'ES256' }
    if (-not ('ES256'.Equals($algorithm) -or 'RS256'.Equals($algorithm))) {
        throw [System.ArgumentException]::new('Unsupported signatureAlgorithm on stored passkey.')
    }
    $expectedKeyPrefix = "https://$($configuration.KeyVaultName).vault.azure.net/keys/"
    $keyId = [string]$record.keyVault.keyId
    if (-not $keyId.StartsWith($expectedKeyPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw [System.UnauthorizedAccessException]::new('Passkey signing key is outside the configured Key Vault.')
    }

    $warningText = $null
    if ($userPresent -or $userVerified) {
        $flagNames = @()
        if ($userPresent) { $flagNames += 'UP' }
        if ($userVerified) { $flagNames += 'UV' }
        $warningText = "Research automation only: not a FIDO-certified authenticator. These flows do not perform authenticator user presence or verification; any UP/UV flags are synthetic. Tenant policy may reject them. (sending $($flagNames -join '/'); caller-supplied or default flags)"
        Write-Warning $warningText
    }

    $signCount = [int]$record.signCount + 1
    $rpHash = [System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($rpId))
    $counter = [BitConverter]::GetBytes([uint32]$signCount)
    if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($counter) }
    [byte]$flags = 0x00
    if ($userPresent) { $flags = $flags -bor 0x01 }
    if ($userVerified) { $flags = $flags -bor 0x04 }
    $authenticatorData = [byte[]]::new(37)
    [Array]::Copy($rpHash, 0, $authenticatorData, 0, 32)
    $authenticatorData[32] = $flags
    [Array]::Copy($counter, 0, $authenticatorData, 33, 4)
    $signedBytes = [byte[]]::new(69)
    [Array]::Copy($authenticatorData, 0, $signedBytes, 0, 37)
    [Array]::Copy($clientDataHash, 0, $signedBytes, 37, 32)
    $digest = [System.Security.Cryptography.SHA256]::HashData($signedBytes)
    $signResponse = Invoke-RestMethod -Method POST -Uri "$keyId/sign?api-version=7.4" `
        -Headers @{Authorization="Bearer $(Get-KeyVaultAccessToken -Configuration $configuration)"} `
        -ContentType 'application/json' -Body (@{alg=$algorithm;value=(ConvertTo-PasskeyBase64Url -Bytes $digest)} | ConvertTo-Json -Compress)
    $signatureBytes = ConvertFrom-PasskeyBase64Url -Value ([string]$signResponse.value)
    $signatureFormat = if ($algorithm -eq 'RS256') {
        if ($signatureBytes.Length -notin 256, 384, 512) { throw 'Key Vault returned an invalid RS256 signature.' }
        'rsassa-pkcs1-v1_5'
    } else {
        if ($signatureBytes.Length -ne 64) { throw 'Key Vault returned an invalid ES256 signature.' }
        'ieee-p1363'
    }

    $record.signCount = $signCount
    $record.updatedAt = [DateTimeOffset]::UtcNow.ToString('o')
    Update-PasskeyCatalogRecord -Record $record -Configuration $configuration -ETag $etag
    $responseBody = [ordered]@{
        success=$true;recordId=$recordId;signCount=$signCount
        userPresent=$userPresent;userVerified=$userVerified
        authenticatorData=(ConvertTo-PasskeyBase64Url -Bytes $authenticatorData)
        signature=[string]$signResponse.value;signatureFormat=$signatureFormat
    }
    if ($warningText) { $responseBody.warning = $warningText }
    Push-OutputBinding -Name Response -Value (New-JsonHttpResponse -StatusCode ([HttpStatusCode]::OK) -NoStore -Body $responseBody)
} catch [System.ArgumentException] {
    Push-OutputBinding -Name Response -Value (New-JsonHttpResponse -StatusCode ([HttpStatusCode]::BadRequest) -NoStore -Body @{success=$false;error=$_.Exception.Message})
} catch [System.UnauthorizedAccessException] {
    Push-OutputBinding -Name Response -Value (New-JsonHttpResponse -StatusCode ([HttpStatusCode]::Forbidden) -NoStore -Body @{success=$false;error=$_.Exception.Message})
} catch {
    Push-OutputBinding -Name Response -Value (New-JsonHttpResponse -StatusCode ([HttpStatusCode]::InternalServerError) -NoStore -Body @{success=$false;error=$_.Exception.Message})
}
