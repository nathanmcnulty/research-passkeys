#Requires -Version 7.6
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^kvpp-api-[a-z0-9]+$')][string]$FunctionName,
    [Parameter(Mandatory)][guid]$Audience,
    [ValidateSet('show','history','import','replace','suspend','resume','retire','reconcile')][string]$Action='show',
    [guid]$Account,
    [ValidateRange(0,2147483646)][int]$Revision,
    [guid]$RecordId,
    [ValidatePattern('^https://[a-z0-9-]+\.vault\.azure\.net/keys/[a-zA-Z0-9-]{1,127}/[a-f0-9]{32}$')][string]$KeyId,
    [uint32]$ObservedSignCount
)
$ErrorActionPreference='Stop'
$uri = "https://$FunctionName.azurewebsites.net/v1/catalog"
$arguments = @('rest','--resource',"api://$Audience",'--only-show-errors','-o','json')
if ($Action -eq 'history') { $uri += '/history' }
if ($Action -notin 'show','history') {
    if (!$PSBoundParameters.ContainsKey('Revision') -or !$Account -or $Account -eq [guid]::Empty) {
        throw 'Use the account and revision returned by show.'
    }
    $body = @{ account=$Account.ToString(); revision=$Revision; action=$Action.ToLowerInvariant() }
    if ($Action -in 'import','replace') {
        if (!$RecordId -or !$KeyId -or !$PSBoundParameters.ContainsKey('ObservedSignCount')) {
            throw 'Specify a record ID, versioned Key Vault identifier and registration counter snapshot.'
        }
        $body.recordId=$RecordId.ToString()
        $body.keyId=$KeyId
        $body.observedSignCount=$ObservedSignCount
    } elseif ($RecordId -or $KeyId -or $PSBoundParameters.ContainsKey('ObservedSignCount')) {
        throw 'Only new records accept metadata.'
    }
    $arguments += @('--method','post','--headers','Content-Type=application/json','--body',($body | ConvertTo-Json -Compress))
}
$result=az @arguments --url $uri
if ($LASTEXITCODE) {throw 'Catalog request failed. Verify reviewer sign-in and reload the current revision.'}
$result | ConvertFrom-Json
