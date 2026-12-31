#Requires -Version 7.6
[CmdletBinding(DefaultParameterSetName='Read')]
param(
    [Parameter(Mandatory)][ValidatePattern('^kvpp-api-[a-z0-9]+$')][string]$FunctionName,
    [Parameter(Mandatory)][guid]$Audience,
    [Parameter(ParameterSetName='Read')][ValidateSet('health','inbox')][string]$View='health',
    [Parameter(Mandatory,ParameterSetName='Request')][ValidateSet('Pilot','Azure','Entra','Microsoft365','Defender', IgnoreCase=$false)][string]$Target,
    [Parameter(ParameterSetName='Request')][guid]$Nonce=[guid]::NewGuid(),
    [Parameter(Mandatory,ParameterSetName='Status')][guid]$RequestId,
    [Parameter(ParameterSetName='Status')][switch]$Cancel
)
$ErrorActionPreference='Stop'
$path = $View
$method='GET'
$payload=@()
if ($PSCmdlet.ParameterSetName -eq 'Request') {
    $path='requests'
    $method='POST'
    $payload=@('--body',(@{nonce=$Nonce.ToString();target=$Target} | ConvertTo-Json -Compress))
}
if ($PSCmdlet.ParameterSetName -eq 'Status') {
    $path='requests/'+$RequestId.ToString('N')
    if ($Cancel) { $path+='/cancel'; $method='POST'; $payload=@('--body','{}') }
}
$uri="https://$FunctionName.azurewebsites.net/v1/$path"
$result=az rest --resource "api://$Audience" --url $uri --method $method --headers 'Content-Type=application/json' @payload --only-show-errors -o json
if ($LASTEXITCODE) {throw 'KVPP request failed. Check the IP boundary, CLI sign-in and application configuration.'}
$result | ConvertFrom-Json
