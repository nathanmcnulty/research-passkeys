#!/usr/bin/env pwsh
#Requires -Version 7.6

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$EstsCookieValue,

    [Parameter()]
    [string]$EstsCookieName = 'ESTSAUTH',

    [Parameter()]
    [string]$TenantId,

    [Parameter()]
    [string]$UserAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0'
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($EstsCookieValue)) {
    throw 'EstsCookieValue cannot be empty.'
}

if ([string]::IsNullOrWhiteSpace($EstsCookieName)) {
    throw 'EstsCookieName cannot be empty.'
}

$EstsCookieName = $EstsCookieName.Trim()
$EstsCookieValue = $EstsCookieValue.Trim()
$TenantId = if ([string]::IsNullOrWhiteSpace($TenantId)) { $null } else { $TenantId.Trim() }

$session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$session.UserAgent = $UserAgent

# Bootstrap the Microsoft login cookie container before adding the ESTS cookie.
$null = Invoke-WebRequest `
    -UseBasicParsing `
    -MaximumRedirection 99 `
    -ErrorAction SilentlyContinue `
    -WebSession $session `
    -Method Get `
    -Uri 'https://login.microsoftonline.com/error' `
    -Verbose:$false

$cookie = [System.Net.Cookie]::new($EstsCookieName, $EstsCookieValue)
$session.Cookies.Add('https://login.microsoftonline.com/', $cookie)

$securityPortalUri = if ($TenantId) {
    "https://security.microsoft.com/?tid=$TenantId"
} else {
    'https://security.microsoft.com/'
}

$securityPortal = Invoke-WebRequest `
    -UseBasicParsing `
    -ErrorAction SilentlyContinue `
    -WebSession $session `
    -Method Get `
    -Uri $securityPortalUri `
    -Verbose:$false

# The hidden 'code' belongs to the Defender SSO form returned after Entra sign-in.
$portalInputFields = @($securityPortal.InputFields | Where-Object { $null -ne $_ })
if (@($portalInputFields | Where-Object { [string]$_.name -ieq 'code' }).Count -eq 0) {
    $errorCode = $null
    $config = [regex]::Match([string]$securityPortal.Content, '{(.*)}')
    if ($config.Success) {
        try {
            $sessionInformation = $config.Value | ConvertFrom-Json -AsHashtable -ErrorAction Stop
            $errorCode = [string]$sessionInformation.sErrorCode
        } catch {
            $Error.Remove($_)
        }
    }

    if ($errorCode -eq '50058') {
        throw "Session information is not sufficient for XDR single sign-on using cookie '$EstsCookieName'. Acquire a fresh ESTSAUTH cookie and try again."
    }

    if ($errorCode -cmatch '\A[0-9]{5,8}\z') {
        throw "XDR authentication flow failed with error code $errorCode using cookie '$EstsCookieName'."
    }

    throw "Required field 'code' is missing from the XDR response when using cookie '$EstsCookieName'; the portal form was not submitted."
}

# Validate every required field before any POST: exactly one occurrence, non-blank string.
$requiredFields = @('code', 'id_token', 'state', 'session_state', 'correlation_id')
$body = [ordered]@{}
foreach ($field in $requiredFields) {
    $candidates = @($portalInputFields | Where-Object { [string]$_.name -ieq $field })
    if ($candidates.Count -eq 0) {
        throw "Required field '$field' is missing from the XDR response when using cookie '$EstsCookieName'; the portal form was not submitted."
    }
    if ($candidates.Count -gt 1) {
        throw "Required field '$field' is duplicated in the XDR response when using cookie '$EstsCookieName'; the portal form was not submitted."
    }
    if ($candidates[0].type -isnot [string] -or $candidates[0].type -ine 'hidden') {
        throw "Required field '$field' is not hidden in the XDR response when using cookie '$EstsCookieName'; the portal form was not submitted."
    }
    $value = $candidates[0].value
    if ($value -isnot [string] -or [string]::IsNullOrWhiteSpace($value)) {
        throw "Required field '$field' is blank in the XDR response when using cookie '$EstsCookieName'; the portal form was not submitted."
    }
    $body[$field] = $value
}

$destination = [uri]$securityPortalUri
$method = 'Post'
try {
    for ($redirects = 0; $redirects -le 5; $redirects++) {
        $request = @{
            UseBasicParsing = $true
            MaximumRedirection = 0
            SkipHttpErrorCheck = $true
            WebSession = $session
            Method = $method
            Uri = $destination.AbsoluteUri
            Verbose = $false
            Debug = $false
        }
        if ($method -eq 'Post') { $request.Body = $body }
        $transportErrors = @()
        try {
            $responses = @(Invoke-WebRequest @request -ErrorAction SilentlyContinue -ErrorVariable transportErrors)
            if ($responses.Count -ne 1) { throw 'Ambiguous portal response.' }
            $response = $responses[0]
            $status = [int]$response.StatusCode
            foreach ($record in $transportErrors) {
                if ($record.FullyQualifiedErrorId -cne 'MaximumRedirectExceeded,Microsoft.PowerShell.Commands.InvokeWebRequestCommand' -or
                    $status -notin @(301, 302, 303)) { throw 'Unexpected portal transport error.' }
            }
        } finally {
            foreach ($record in $transportErrors) { $Error.Remove($record) }
        }
        if ($status -ge 200 -and $status -lt 300) { break }
        if ($status -notin @(301, 302, 303) -or $redirects -eq 5) { throw 'Unsuccessful portal response.' }

        # Resolve each hop against the last validated URI. The form is sent only once.
        $locations = @($response.Headers.Location)
        if ($locations.Count -ne 1 -or [string]::IsNullOrWhiteSpace([string]$locations[0])) { throw 'Invalid portal redirect.' }
        $destination = [uri]::new($destination, [string]$locations[0])
        if ($destination.Scheme -cne 'https' -or $destination.Host -ine 'security.microsoft.com' -or
            $destination.Port -ne 443 -or $destination.UserInfo) { throw 'Untrusted portal redirect.' }
        $method = 'Get'
    }
} catch {
    $Error.Remove($_)
    throw 'XDR portal bootstrap form exchange failed; authenticated access remains unverified.'
}

$xdrCookies = $session.Cookies.GetCookies('https://security.microsoft.com')
if (-not $xdrCookies -or $xdrCookies.Count -eq 0) {
    throw "XDR session cookies were not established using cookie '$EstsCookieName'."
}

[PSCustomObject]@{
    # Compatibility field deliberately stays false: portal cookies are not proof of authentication.
    Success = $false
    BootstrapCompleted = $true
    AuthenticationVerified = $false
    ValidationScope = 'PortalBootstrapOnly'
    EstsCookieName = $EstsCookieName
    SecurityPortalUri = $securityPortalUri
    XdrCookieNames = @($xdrCookies | Select-Object -ExpandProperty Name | Sort-Object -Unique)
}
