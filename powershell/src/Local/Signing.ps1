function Invoke-LocalPasskeySignHash {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$PrivateKeyPem,
        [Parameter(Mandatory)][byte[]]$Digest,
        [ValidateSet('ES256','RS256', IgnoreCase=$false)][string]$SignatureAlgorithm='ES256'
    )
    if ($Digest.Length -ne 32) { throw "$SignatureAlgorithm signing requires a SHA-256 digest." }
    if ($SignatureAlgorithm -eq 'RS256') {
        $key = [Security.Cryptography.RSA]::Create()
        try {
            $key.ImportFromPem($PrivateKeyPem)
            if ($key.KeySize -lt 2048) { throw 'RS256 requires an RSA key of at least 2048 bits.' }
            return ,$key.SignHash($Digest, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        } finally { $key.Dispose() }
    }
    $key = [System.Security.Cryptography.ECDsa]::Create()
    try {
        $key.ImportFromPem($PrivateKeyPem)
        $parameters = $key.ExportParameters($false)
        if ($key.KeySize -ne 256 -or $parameters.Curve.Oid.Value -ne '1.2.840.10045.3.1.7') {
            throw 'The software passkey must use P-256/ES256.'
        }
        return ,$key.SignHash($Digest, [System.Security.Cryptography.DSASignatureFormat]::Rfc3279DerSequence)
    } finally { $key.Dispose() }
}
