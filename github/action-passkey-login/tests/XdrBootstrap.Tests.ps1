# Synthetic portal fixtures only. Never send a real cookie or contact Microsoft.
# Phase 2 (portal SSO form handoff) only; phase 1 assertion-response fixtures live in WholeLogin.Tests.ps1.
BeforeAll {
    $script:helper = Join-Path $PSScriptRoot '../scripts/Test-XdrConnectionByEstsCookie.ps1'
    $script:workflow = Get-Content (Join-Path $PSScriptRoot '../.github/workflows/test-xdr-key-vault.yml') -Raw
    $script:requiredFields = @('code','id_token','state','session_state','correlation_id')
    function New-PlaceholderFields {
        # Distinct placeholder values prove exact submission and are easy to detect if leaked.
        $fields = [Collections.Generic.List[object]]::new()
        foreach ($name in $script:requiredFields) { $fields.Add(@{name=$name;value="SYNTHETIC-$($name.ToUpperInvariant())-VALUE"}) }
        return ,$fields
    }
    function New-SyntheticPortalResponse([object[]]$Fields, [string]$Extra = '') {
        # Build a real BasicHtmlWebResponseObject so the production InputFields parser reads the synthetic HTML.
        $inputs = foreach ($field in $Fields) {
            $nameAttribute = [Net.WebUtility]::HtmlEncode([string]$field.name)
            $type = if ($field.type) { $field.type } else { 'hidden' }
            if ($field.ContainsKey('value') -and $null -ne $field.value) {
                '<input type="{0}" name="{1}" value="{2}" />' -f $type, $nameAttribute, [Net.WebUtility]::HtmlEncode([string]$field.value)
            } else {
                '<input type="{0}" name="{1}" />' -f $type, $nameAttribute
            }
        }
        $html = "<html><body><form method=`"POST`" name=`"hiddenform`" action=`"https://security.microsoft.com/`">$($inputs -join '')</form>$Extra</body></html>"
        $message = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
        $message.Content = [Net.Http.StringContent]::new($html, [Text.Encoding]::UTF8, 'text/html')
        return [Microsoft.PowerShell.Commands.BasicHtmlWebResponseObject]::new($message, [TimeSpan]::FromSeconds(5), [Threading.CancellationToken]::None)
    }
    function Get-FixtureFailure([hashtable]$Arguments = @{}) {
        $caught = $null
        try { $null = & $script:helper -EstsCookieValue 'SYNTHETIC-ESTS' @Arguments } catch { $caught = $_ }
        $caught | Should -Not -BeNullOrEmpty
        $caught.Exception.Message | Should -Not -Match 'SYNTHETIC'
        return $caught.Exception.Message
    }
}
Describe 'XDR portal bootstrap evidence boundary' {
    BeforeEach {
        $global:XdrBootstrapFixture = @{}
        $global:XdrBootstrapFixture.addPortalCookie = $true
        $global:XdrBootstrapFixture.fields = New-PlaceholderFields
        $global:XdrBootstrapFixture.extraContent = ''
        $global:XdrBootstrapFixture.expectedPortalUri = 'https://security.microsoft.com/'
        $global:XdrBootstrapFixture.postFailure = $false
        $global:XdrBootstrapFixture.postStatus = 200
        $global:XdrBootstrapFixture.redirect = $null
        $global:XdrBootstrapFixture.redirectRequests = [Collections.Generic.List[object]]::new()
        $global:XdrBootstrapFixture.redirectResponses = @{ 'https://security.microsoft.com/landing' = @{StatusCode=200} }
        $global:XdrBootstrapFixture.postShape = 'single'
        $global:XdrBootstrapFixture.cookieName = 'anonymous-tracking'
        $global:XdrBootstrapFixture.getSessions = [Collections.Generic.List[object]]::new()
        $global:XdrBootstrapFixture.posts = [Collections.Generic.List[object]]::new()
        Mock Invoke-RestMethod { throw 'Unexpected REST request in offline fixture.' }
        Mock Invoke-WebRequest {
            if ($Uri -eq 'https://login.microsoftonline.com/error') { return @{Content='';InputFields=@()} }
            if ($global:XdrBootstrapFixture.redirectResponses.ContainsKey([string]$Uri)) {
                $global:XdrBootstrapFixture.redirectRequests.Add(@{Uri=[string]$Uri;Method=$Method;Session=$WebSession;Body=$Body;Limit=$MaximumRedirection})
                return $global:XdrBootstrapFixture.redirectResponses[[string]$Uri]
            }
            if ($Uri -ne $global:XdrBootstrapFixture.expectedPortalUri) { throw 'Unexpected fixture destination.' }
            if ($Method -eq 'Get') {
                $global:XdrBootstrapFixture.getSessions.Add($WebSession)
                if ($global:XdrBootstrapFixture.addPortalCookie) {
                    $cookie = [Net.Cookie]::new($global:XdrBootstrapFixture.cookieName,'SYNTHETIC','/','security.microsoft.com')
                    $cookie.Secure = $true
                    $WebSession.Cookies.Add($cookie)
                }
                return New-SyntheticPortalResponse $global:XdrBootstrapFixture.fields $global:XdrBootstrapFixture.extraContent
            }
            if ($Method -eq 'Post') {
                $copy = [ordered]@{}
                foreach ($entry in $Body.GetEnumerator()) { $copy[[string]$entry.Key] = $entry.Value }
                $global:XdrBootstrapFixture.posts.Add([pscustomobject]@{Uri=[string]$Uri;Session=$WebSession;Body=$copy})
                if ($global:XdrBootstrapFixture.postFailure) { throw 'SYNTHETIC-SECRET-SERVICE-ERROR' }
                if ($global:XdrBootstrapFixture.postShape -eq 'null') { return $null }
                if ($global:XdrBootstrapFixture.postShape -eq 'multiple') { return @(@{StatusCode=200},@{StatusCode=200}) }
                return @{StatusCode=$global:XdrBootstrapFixture.postStatus;Headers=@{Location=$global:XdrBootstrapFixture.redirect}}
            }
            throw 'Unexpected fixture method.'
        }
    }
    AfterEach { Remove-Variable XdrBootstrapFixture -Scope Global -ErrorAction SilentlyContinue }
    It 'reports only bootstrap evidence even when portal cookies exist: <Name>' -ForEach @(
        @{Name='anonymous-tracking'}, @{Name='apparently-authenticated-cookie'}
    ) {
        $global:XdrBootstrapFixture.cookieName = $Name
        $result = & $script:helper -EstsCookieValue 'SYNTHETIC-ESTS'
        $result.BootstrapCompleted | Should -BeTrue
        $result.ValidationScope | Should -BeExactly 'PortalBootstrapOnly'
        $result.AuthenticationVerified | Should -BeFalse
        $result.Success | Should -BeFalse
        $result.XdrCookieNames | Should -Contain $Name
        ($result | ConvertTo-Json) | Should -Not -Match 'SYNTHETIC'
        Should -Invoke Invoke-WebRequest -Times 3 -Exactly
        Should -Invoke Invoke-RestMethod -Times 0
    }
    It 'submits the exact captured placeholder fields once to the same portal URL and session: <Label>' -ForEach @(
        @{Label='default portal'; TenantId=$null; Expected='https://security.microsoft.com/'},
        @{Label='tenant-scoped portal'; TenantId='00000000-0000-0000-0000-000000000001'; Expected='https://security.microsoft.com/?tid=00000000-0000-0000-0000-000000000001'}
    ) {
        $global:XdrBootstrapFixture.expectedPortalUri = $Expected
        # Unrelated hidden inputs must not be forwarded.
        $global:XdrBootstrapFixture.fields.Add(@{name='unrelated_field';value='SYNTHETIC-UNRELATED-VALUE'})
        $arguments = @{EstsCookieValue='SYNTHETIC-ESTS'}
        if ($TenantId) { $arguments.TenantId = $TenantId }
        $result = & $script:helper @arguments
        $global:XdrBootstrapFixture.posts.Count | Should -Be 1
        $post = $global:XdrBootstrapFixture.posts[0]
        $post.Uri | Should -BeExactly $Expected
        $global:XdrBootstrapFixture.getSessions.Count | Should -Be 1
        [object]::ReferenceEquals($post.Session, $global:XdrBootstrapFixture.getSessions[0]) | Should -BeTrue
        (@($post.Body.Keys) -join ',') | Should -BeExactly ($script:requiredFields -join ',')
        foreach ($name in $script:requiredFields) { $post.Body[$name] | Should -BeExactly "SYNTHETIC-$($name.ToUpperInvariant())-VALUE" }
        Should -Invoke Invoke-WebRequest -Times 1 -Exactly -ParameterFilter { $Method -eq 'Post' }
        Should -Invoke Invoke-WebRequest -Times 1 -Exactly -ParameterFilter { $Method -eq 'Post' -and $MaximumRedirection -eq 0 }
        $result.ValidationScope | Should -BeExactly 'PortalBootstrapOnly'
        $result.AuthenticationVerified | Should -BeFalse
        $result.SecurityPortalUri | Should -BeExactly $Expected
        ($result | ConvertTo-Json) | Should -Not -Match 'SYNTHETIC'
    }
    It 'rejects a missing required field before POST without exposing values: <_>' -ForEach @('code','id_token','state','session_state','correlation_id') {
        $name = $_
        $global:XdrBootstrapFixture.fields.RemoveAll({ param($field) $field.name -eq $name }) | Out-Null
        Get-FixtureFailure | Should -BeLike "*'$name' is missing*not submitted*"
        $global:XdrBootstrapFixture.posts.Count | Should -Be 0
        Should -Invoke Invoke-WebRequest -Times 0 -ParameterFilter { $Method -eq 'Post' }
    }
    It 'rejects a required field supplied as a visible input' {
        ($global:XdrBootstrapFixture.fields | Where-Object name -eq 'code').type = 'text'
        Get-FixtureFailure | Should -BeLike "*'code' is not hidden*"
        $global:XdrBootstrapFixture.posts.Count | Should -Be 0
    }
    It 'reports a value-free sign-in error code when the portal returns an error page instead of the form' {
        $global:XdrBootstrapFixture.fields = @()
        $global:XdrBootstrapFixture.extraContent = '<script>{"sErrorCode":"50058","sErrTxt":"SYNTHETIC-ERROR-TEXT"}</script>'
        Get-FixtureFailure | Should -BeLike '*not sufficient for XDR single sign-on*'
        $global:XdrBootstrapFixture.posts.Count | Should -Be 0
    }
    It 'redacts a nonnumeric error code when the portal returns an error page' {
        $global:XdrBootstrapFixture.fields = @()
        $global:XdrBootstrapFixture.extraContent = '<script>{"sErrorCode":"SYNTHETIC-SECRET"}</script>'
        Get-FixtureFailure | Should -BeLike "*'code' is missing*"
        $global:XdrBootstrapFixture.posts.Count | Should -Be 0
    }
    It 'rejects a blank required field before POST: <Name> <Shape>' -ForEach @(
        foreach ($fieldName in @('code','id_token','state','session_state','correlation_id')) {
            @{Name=$fieldName;Shape='empty';Value=''}
            @{Name=$fieldName;Shape='whitespace';Value='   '}
            @{Name=$fieldName;Shape='no-value-attribute';Value=$null}
        }
    ) {
        $field = $global:XdrBootstrapFixture.fields | Where-Object { $_.name -eq $Name }
        $field.value = $Value
        Get-FixtureFailure | Should -BeLike "*'$Name' is blank*not submitted*"
        $global:XdrBootstrapFixture.posts.Count | Should -Be 0
        Should -Invoke Invoke-WebRequest -Times 0 -ParameterFilter { $Method -eq 'Post' }
    }
    It 'rejects a duplicated required field before POST: <Name> as <DuplicateName>' -ForEach @(
        foreach ($fieldName in @('code','id_token','state','session_state','correlation_id')) {
            @{Name=$fieldName;DuplicateName=$fieldName}
            @{Name=$fieldName;DuplicateName=$fieldName.ToUpperInvariant()}
        }
    ) {
        $global:XdrBootstrapFixture.fields.Add(@{name=$DuplicateName;value='SYNTHETIC-DUPLICATE-VALUE'})
        Get-FixtureFailure | Should -BeLike "*'$Name' is duplicated*not submitted*"
        $global:XdrBootstrapFixture.posts.Count | Should -Be 0
        Should -Invoke Invoke-WebRequest -Times 0 -ParameterFilter { $Method -eq 'Post' }
    }
    It 'rejects failed form exchange even when GET already set a portal cookie' {
        $global:XdrBootstrapFixture.postFailure = $true
        Get-FixtureFailure | Should -BeExactly 'XDR portal bootstrap form exchange failed; authenticated access remains unverified.'
        $global:XdrBootstrapFixture.posts.Count | Should -Be 1
    }
    It 'follows a same-origin post-login redirect as a GET without resending the form: <_>' -ForEach @(301,302,303) {
        $global:XdrBootstrapFixture.postStatus = $_
        $global:XdrBootstrapFixture.redirect = '/landing'
        $result = & $script:helper -EstsCookieValue 'SYNTHETIC-ESTS'
        $result.BootstrapCompleted | Should -BeTrue
        $result.AuthenticationVerified | Should -BeFalse
        $global:XdrBootstrapFixture.posts.Count | Should -Be 1
        $get = $global:XdrBootstrapFixture.redirectRequests[0]
        $get.Limit | Should -Be 0
        $get.Method | Should -Be 'Get'
        $get.Body | Should -BeNullOrEmpty
        [object]::ReferenceEquals($get.Session, $global:XdrBootstrapFixture.posts[0].Session) | Should -BeTrue
    }
    It 'follows each same-origin hop as a GET in the original session' {
        $global:XdrBootstrapFixture.postStatus = 302
        $global:XdrBootstrapFixture.redirect = '/landing'
        $global:XdrBootstrapFixture.redirectResponses['https://security.microsoft.com/landing'] = @{StatusCode=303;Headers=@{Location='next'}}
        $global:XdrBootstrapFixture.redirectResponses['https://security.microsoft.com/next'] = @{StatusCode=200}

        $result = & $script:helper -EstsCookieValue 'SYNTHETIC-ESTS'
        $result.ValidationScope | Should -BeExactly 'PortalBootstrapOnly'
        $result.AuthenticationVerified | Should -BeFalse
        $global:XdrBootstrapFixture.posts.Count | Should -Be 1
        $global:XdrBootstrapFixture.redirectRequests.Count | Should -Be 2
        $global:XdrBootstrapFixture.redirectRequests[1].Uri | Should -BeExactly 'https://security.microsoft.com/next'
        foreach ($get in $global:XdrBootstrapFixture.redirectRequests) {
            $get.Method | Should -Be 'Get'
            $get.Limit | Should -Be 0
            $get.Body | Should -BeNullOrEmpty
            [object]::ReferenceEquals($get.Session, $global:XdrBootstrapFixture.posts[0].Session) | Should -BeTrue
        }
    }
    It 'rejects a second-hop <Kind> before following it' -ForEach @(
        @{Kind='off-origin bounce'; Location='https://login.microsoftonline.com/SYNTHETIC-HOP'},
        @{Kind='downgrade'; Location='http://security.microsoft.com/SYNTHETIC-HOP'},
        @{Kind='nonstandard port'; Location='https://security.microsoft.com:444/SYNTHETIC-HOP'},
        @{Kind='user information'; Location='https://SYNTHETIC-USER@security.microsoft.com/hop'}
    ) {
        $global:XdrBootstrapFixture.postStatus = 302
        $global:XdrBootstrapFixture.redirect = '/landing'
        $global:XdrBootstrapFixture.redirectResponses['https://security.microsoft.com/landing'] = @{StatusCode=302;Headers=@{Location=$Location}}
        Get-FixtureFailure | Should -BeLike '*form exchange failed*'
        $global:XdrBootstrapFixture.posts.Count | Should -Be 1
        $global:XdrBootstrapFixture.redirectRequests.Count | Should -Be 1
        Should -Invoke Invoke-WebRequest -Times 4 -Exactly
    }
    It 'stops after five validated redirect GETs' {
        $global:XdrBootstrapFixture.postStatus = 302
        $global:XdrBootstrapFixture.redirect = '/landing'
        $global:XdrBootstrapFixture.redirectResponses['https://security.microsoft.com/landing'] = @{StatusCode=302;Headers=@{Location='/landing'}}
        Get-FixtureFailure | Should -BeLike '*form exchange failed*'
        $global:XdrBootstrapFixture.posts.Count | Should -Be 1
        $global:XdrBootstrapFixture.redirectRequests.Count | Should -Be 5
    }
    It 'rejects an off-origin post-login redirect without exposing its URL' {
        $global:XdrBootstrapFixture.postStatus = 302
        $global:XdrBootstrapFixture.redirect = 'https://other.invalid/SYNTHETIC-LOCATION'
        Get-FixtureFailure | Should -BeLike '*form exchange failed*'
        $global:XdrBootstrapFixture.posts.Count | Should -Be 1
        Should -Invoke Invoke-WebRequest -Times 3 -Exactly
    }
    It 'rejects unsuccessful or POST-preserving status even with a portal cookie: <_>' -ForEach @(302,307,308,400,500) {
        $global:XdrBootstrapFixture.postStatus = $_
        if ($_ -in 307,308) { $global:XdrBootstrapFixture.redirect = '/landing' }
        { & $script:helper -EstsCookieValue 'SYNTHETIC-ESTS' } | Should -Throw '*form exchange failed*'
        $global:XdrBootstrapFixture.posts.Count | Should -Be 1
        Should -Invoke Invoke-WebRequest -Times 3 -Exactly
    }
    It 'rejects absent or ambiguous form responses despite existing cookies: <_>' -ForEach @('null','multiple') {
        $global:XdrBootstrapFixture.postShape = $_
        { & $script:helper -EstsCookieValue 'SYNTHETIC-ESTS' } | Should -Throw '*form exchange failed*'
    }
    It 'fails without a portal cookie instead of declaring bootstrap complete' {
        $global:XdrBootstrapFixture.addPortalCookie = $false
        Get-FixtureFailure | Should -BeLike '*cookies were not established*'
    }
    It 'keeps the workflow manual and explicitly scoped to bootstrap rather than authenticated readback' {
        $script:workflow | Should -Match 'workflow_dispatch:'
        $script:workflow | Should -Not -Match '(?m)^\s*(push|pull_request|pull_request_target|schedule):'
        $script:workflow | Should -Not -Match '(?m)^          (if|Write-Host).*\$\{\{'
        $script:workflow | Should -Match 'PortalBootstrapOnly'
        $script:workflow | Should -Match 'Authenticated XDR readback remains unverified'
        $script:workflow | Should -Not -Match 'XDR validation succeeded|Expected the XDR validation script to return Success = true'
    }
}
