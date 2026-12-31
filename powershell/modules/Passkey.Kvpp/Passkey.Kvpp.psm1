#Requires -Version 7.6
function Invoke-KvppRequest {
    [CmdletBinding(DefaultParameterSetName='Create')]
    param(
        [Parameter(Mandatory)][ValidatePattern('^https://[a-z0-9-]+\.[a-z0-9-]+\.ts\.net$')][string]$Origin,
        [Parameter(Mandatory, ParameterSetName='Create')][ValidateSet('Entra','Azure','Defender','Microsoft365','Pilot',IgnoreCase=$false)][string]$Target,
        [Parameter(ParameterSetName='Create')][guid]$Nonce = [guid]::NewGuid(),
        [Parameter(Mandatory, ParameterSetName='Status')][guid]$RequestId,
        [Parameter(ParameterSetName='Status')][switch]$Cancel
    )
    $params = @{ Uri="$Origin/v1/requests"; Method='GET'; MaximumRedirection=0; OperationTimeoutSeconds=10; NoProxy=$true }
    if ($PSCmdlet.ParameterSetName -eq 'Create') {
        $params.Method = 'POST'
        $params.Body = @{nonce=$Nonce.ToString();target=$Target} | ConvertTo-Json -Compress
    } else {
        $params.Uri += '/' + $RequestId.ToString('N')
        if ($Cancel) {
            $params.Uri += '/cancel'
            $params.Method = 'POST'
            $params.Body = '{}'
        }
    }
    Invoke-RestMethod @params -ContentType 'application/json' -ErrorAction Stop
}
Export-ModuleMember -Function Invoke-KvppRequest
