BeforeAll {
    $root = "$PSScriptRoot/../.."
    $targets = Import-PowerShellDataFile "$root/build/targets.psd1"
    $login = $targets.Scripts | Where-Object Path -eq 'powershell/scripts/entra/reference/Invoke-EntraPasskeyLogin.ps1'
    foreach ($source in $login.Sources) { . "$root/$source" }
}
Describe 'Stored credential signing' {
    BeforeAll {
        $rsa = [Security.Cryptography.RSA]::Create(4096)
        $public = [Security.Cryptography.RSA]::Create()
        $public.ImportParameters($rsa.ExportParameters($false))
        $ec = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $sha = [Security.Cryptography.HashAlgorithmName]::SHA256
        $padding = [Security.Cryptography.RSASignaturePadding]::Pkcs1
    }
    AfterAll { $rsa.Dispose(); $public.Dispose(); $ec.Dispose() }
    BeforeEach {
        $file = Join-Path $TestDrive 'credential.json'
        $vault = @{ vaultName='offline-vault'; keyName='offline-key' }
        $record = @{ userName='user@example.test'; userHandle='AQID'; credentialId='BAUG'; relyingParty='login.microsoft.com'; keyVault=$vault }
        $parameters = @{ KeyFilePath=$file; ExpectedClientId=[guid]::Empty; AuthUrl='https://login.microsoftonline.com/authorize?client_id=test&response_type=code&redirect_uri=https://login.microsoftonline.com/callback' }
        Mock Get-KeyVaultToken { 'offline-token' }
        Mock Invoke-WebRequest { throw 'Unexpected request' }
        Mock Invoke-RestMethod { throw 'Unexpected request' }
    }
    It 'refuses invalid algorithms before token acquisition or transport' {
        foreach ($value in @('ES384','rs256','',' ',42,$null,@('RS256'))) {
            $record.signatureAlgorithm = $value
            $record | ConvertTo-Json | Set-Content $file
            { Invoke-EntraPasskeyLogin -KeyFilePath $file } | Should -Throw '*Invalid credential file*'
        }
        Should -Invoke Get-KeyVaultToken -Exactly -Times 0
        Should -Invoke Invoke-WebRequest -Exactly -Times 0
        Should -Invoke Invoke-RestMethod -Exactly -Times 0
    }
    It 'defaults an absent algorithm to ES256' {
        $record | ConvertTo-Json | Set-Content $file
        (Resolve-EntraLoginContext $parameters).SignatureAlgorithm | Should -BeExactly ES256
    }
    It 'verifies a stored <_> RS256 assertion with the public key' -ForEach @('Local','KeyVault') {
        $record.signatureAlgorithm = 'RS256'
        if ($_ -eq 'Local') {
            $record.Remove('keyVault')
            $record.privateKey = $rsa.ExportPkcs8PrivateKeyPem()
        }
        Mock Invoke-RestMethod {
            $request = $Body | ConvertFrom-Json
            $digest = [byte[]](ConvertFrom-Base64Url $request.value)
            @{ value = ConvertTo-Base64Url $rsa.SignHash($digest,$sha,$padding) }
        }
        $record | ConvertTo-Json | Set-Content $file
        $ctx = Resolve-EntraLoginContext $parameters
        $ctx.InitialState = @{ sFidoChallenge='offline' }
        New-EntraPasskeyAssertion $ctx
        $auth = [byte[]](ConvertFrom-Base64Url $ctx.Assertion.authenticatorData)
        $client = [byte[]](ConvertFrom-Base64Url $ctx.Assertion.clientDataJSON)
        $signature = [byte[]](ConvertFrom-Base64Url $ctx.Assertion.signature)
        $signed = [byte[]]($auth + [Security.Cryptography.SHA256]::HashData($client))
        $public.VerifyData($signed,$signature,$sha,$padding) | Should -BeTrue
        if ($_ -eq 'KeyVault') {
            Should -Invoke Invoke-RestMethod -Exactly -Times 1 -ParameterFilter { ($Body | ConvertFrom-Json).alg -ceq 'RS256' }
        }
    }
    It 'finishes a PKCS#1 PEM login on the requested callback without returning the code' {
        $record.Remove('keyVault')
        $record.signatureAlgorithm = 'RS256'
        $record.privateKey = $rsa.ExportRSAPrivateKeyPem()
        $record | ConvertTo-Json | Set-Content $file
        Mock Invoke-WebRequest {
            if ($Uri -match '/authorize\?') { return @{StatusCode=200;Content='{"sFidoChallenge":"offline","oGetCredTypeResult":{"Credentials":{"HasFido":true}}}'} }
            if ($Uri -match '/fido/get') { return @{StatusCode=200;Content='{}'} }
            if ($Uri -match '/common/login$') {
                $cookie = [Net.Cookie]::new('ESTSAUTH','offline','/','login.microsoftonline.com')
                $cookie.Secure = $true
                $WebSession.Cookies.Add($cookie)
                return @{StatusCode=302;Headers=@{Location='https://login.microsoftonline.com/callback?code=SYNTHETIC'}}
            }
            throw 'Unexpected request'
        }
        $result = Invoke-EntraPasskeyLogin @parameters -PassThru
        $result.Success | Should -BeTrue
        $result | ConvertTo-Json | Should -Not -Match 'SYNTHETIC'
        Should -Invoke Invoke-WebRequest -Exactly -Times 3
    }
    It 'clears only the omitted flags <Cleared>' -ForEach @(
        @{ Omit=@{}; Cleared=0x00 }
        @{ Omit=@{OmitUserPresence=$true}; Cleared=0x01 }
        @{ Omit=@{OmitUserVerification=$true}; Cleared=0x04 }
        @{ Omit=@{OmitUserPresence=$true;OmitUserVerification=$true}; Cleared=0x05 }
    ) {
        $record.Remove('keyVault')
        $record.privateKey = $ec.ExportPkcs8PrivateKeyPem()
        $record | ConvertTo-Json | Set-Content $file
        $ctx = Resolve-EntraLoginContext ($parameters + $Omit)
        $ctx.InitialState = @{ sFidoChallenge='offline' }
        New-EntraPasskeyAssertion $ctx
        (ConvertFrom-Base64Url $ctx.Assertion.authenticatorData)[32] | Should -Be (0x05 - $Cleared)
    }
    It 'accepts only RSA signature sizes from Key Vault' {
        foreach ($size in 64,255,256,384,385,512) {
            Mock Invoke-RestMethod { @{ value = ConvertTo-Base64Url ([byte[]]::new($size)) } }
            $sign = { Invoke-KeyVaultPasskeySignHash $vault offline ([byte[]]::new(32)) -SignatureAlgorithm RS256 }
            if ($size -in 256,384,512) { (& $sign).Length | Should -Be $size }
            else { $sign | Should -Throw '*signature length*' }
        }
    }
    It 'rejects mismatched and undersized local keys' {
        $digest = [byte[]]::new(32)
        { Invoke-LocalPasskeySignHash $ec.ExportPkcs8PrivateKeyPem() $digest -SignatureAlgorithm RS256 } | Should -Throw
        { Invoke-LocalPasskeySignHash $rsa.ExportPkcs8PrivateKeyPem() $digest } | Should -Throw
        $small = [Security.Cryptography.RSA]::Create(1024)
        try { { Invoke-LocalPasskeySignHash $small.ExportPkcs8PrivateKeyPem() $digest -SignatureAlgorithm RS256 } | Should -Throw '*2048*' }
        finally { $small.Dispose() }
    }
}
Describe 'First assertion redirect' {
    It 'posts <Posts> time(s) for <Location>' -ForEach @(
        @{ Location='/callback?state=x&code=SYNTHETIC'; Posts=1 }
        @{ Location='/callback?code='; Posts=2 }
        @{ Location='/callback?code=x&code=y'; Posts=2 }
        @{ Location='/callback?state=x'; Posts=2 }
        @{ Location='/callback/other?code=SYNTHETIC'; Posts=2 }
        @{ Location='https://login.microsoft.com/callback?code=SYNTHETIC'; Posts=2 }
    ) {
        Mock Invoke-WebRequest {
            if ($Uri -eq 'https://login.microsoftonline.com/common/login') { return @{StatusCode=302;Headers=@{Location=$Location}} }
            @{StatusCode=200;Content='{}'}
        }
        $ctx = @{Session=[Microsoft.PowerShell.Commands.WebRequestSession]::new();RedirectUri='https://login.microsoftonline.com/callback';InitialState=@{};Assertion=@{}}
        Submit-EntraPasskeyAssertion $ctx
        Should -Invoke Invoke-WebRequest -Exactly -Times $Posts -ParameterFilter { $Method -eq 'Post' -and ([uri]$Uri).AbsolutePath -eq '/common/login' }
        if ($Posts -eq 1) { Should -Invoke Invoke-WebRequest -Exactly -Times 0 -ParameterFilter { $Method -eq 'Get' } }
        $ctx.PageState.Count | Should -Be 0
        $ctx | ConvertTo-Json -Depth 5 | Should -Not -Match 'SYNTHETIC'
    }
}
Describe 'Login redirect diagnostics do not expose server text' {
    It 'rejects multiple, malformed and untrusted Location values' -ForEach @(
        @{Locations=@('/one','/two')}, @{Locations=@('https://[SYNTHETIC-BAD')}, @{Locations=@('https://SYNTHETIC-SECRET.example.invalid/')}
    ) {
        Mock Invoke-WebRequest { @{StatusCode=302;Headers=@{Location=$Locations}} }
        $caught=$null
        try {Invoke-EntraLoginWebRequest -Context @{Session=[Microsoft.PowerShell.Commands.WebRequestSession]::new()} -Uri 'https://login.microsoftonline.com/start'} catch {$caught=$_}
        $caught.Exception.Message | Should -Match 'redirect'
        $caught.Exception.Message | Should -Not -Match 'SYNTHETIC'
    }
}
Describe 'Initial no-session response is a bounded FIDO sign-in start' {
    BeforeEach {
        $state = @{pgid='ConvergedSignIn';sErrorCode='50058';sFT='SYNTHETIC-FLOW';sCtx='SYNTHETIC-CONTEXT';sFidoChallenge='SYNTHETIC-CHALLENGE';oGetCredTypeResult=@{Credentials=@{HasFido=$true}}}
    }
    It 'allows the initial FIDO offer but refuses the same error after assertion submission' {
        $response=@{Content=('$Config=' + ($state | ConvertTo-Json -Depth 5 -Compress) + ';')}
        (Read-EntraLoginPage -Response $response -RequireConfig -AllowNoSession).pgid | Should -Be ConvergedSignIn
        { Read-EntraLoginPage -Response $response -RequireConfig } | Should -Throw '*denied*'
    }
    It 'does not allow conflicts, missing FIDO fields or another service error' -ForEach @('error','sErrTxt','strServiceExceptionMessage','errorCode','sFT','sCtx','sFidoChallenge','HasFido','sErrorCode','pgid') {
        switch ($_) {
            HasFido { $state.oGetCredTypeResult.Credentials.HasFido=$false }
            sErrorCode { $state.sErrorCode='50126' }
            pgid { $state.pgid='ConvergedError' }
            {$_ -in @('sFT','sCtx','sFidoChallenge')} { $state[$_]='' }
            default { $state[$_]='SYNTHETIC-DENIAL' }
        }
        $response=@{Content=('$Config=' + ($state | ConvertTo-Json -Depth 5 -Compress) + ';')}
        { Read-EntraLoginPage -Response $response -RequireConfig -AllowNoSession } | Should -Throw '*denied*'
    }
    It 'requests the no-session exception only at initial authorization' {
        Mock Invoke-EntraLoginWebRequest { @{Content=('$Config=' + ($state | ConvertTo-Json -Depth 5 -Compress) + ';')} }
        $ctx=@{AuthUrl='https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize'}
        Start-EntraPasskeyLogin -Context $ctx
        $ctx.InitialState.sErrorCode | Should -Be 50058
    }
}
