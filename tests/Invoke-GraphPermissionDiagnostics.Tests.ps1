[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Stand-ins keep the real parameter names so mocks can filter on them')]
param()

BeforeAll {
    # Test-Connectivity opens real TCP connections and has no seam, so run a copy
    # of the script with that one function emptied.
    $source = Get-Content -Path "$PSScriptRoot/../Invoke-GraphPermissionDiagnostics.ps1" -Raw
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$null, [ref]$null)
    $network = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Test-Connectivity' }, $true)
    $script = Join-Path $TestDrive 'diagnostics.ps1'
    Set-Content -Path $script -Value $source.Replace($network.Extent.Text, 'function Test-Connectivity { }')

    # The two functions that clean text, for the tests that call them directly.
    foreach ($name in 'Hide-UrlUserInfo', 'Get-FailureKind') {
        $function = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $name }, $true)
        . ([scriptblock]::Create($function.Extent.Text))
    }

    # Stand-ins for Microsoft.Graph.Authentication.
    function Get-MgContext { }
    function Invoke-MgGraphRequest { param([string]$Method, [string]$Uri) }
    function Find-MgGraphCommand { param([string]$Command, [string]$Uri, [string]$Method, [string]$ApiVersion) }

    function Get-FakeContext {
        param([string[]]$Scope = @('User.Read'), [string]$AuthType = 'Delegated')
        [pscustomobject]@{ Account = 'me@contoso.com'; TenantId = 't-1'; AppName = 'App'; ClientId = 'app-1'; AuthType = $AuthType; Scopes = $Scope }
    }

    function Get-FakeModule {
        param([string]$Name, [version]$Version)
        [pscustomobject]@{ Name = "Microsoft.Graph.$Name"; Version = $Version }
    }

    # A made-up proxy address with user info, joined here so that no file holds one.
    function Get-FakeProxyUrl {
        param([string]$Word = ('example-' + 'password'))
        'http://{0}:{1}@proxy.example.com:8080' -f 'user', $Word
    }

    # Runs the script and returns the report it writes.
    function Get-Report {
        param([hashtable]$Option = @{}, [string]$Copy = $script)
        $path = Join-Path $TestDrive "$([guid]::NewGuid()).txt"
        & $Copy -ReportPath $path @Option 6> $null
        Get-Content -Path $path -Raw
    }
}

Describe 'Invoke-GraphPermissionDiagnostics' {
    BeforeEach {
        Mock Get-Module { Get-FakeModule 'Authentication' '2.30.0'; Get-FakeModule 'Users' '2.30.0' }
        Mock Get-MgContext { Get-FakeContext }
        Mock Invoke-MgGraphRequest { @{ userPrincipalName = 'me@contoso.com' } }
    }

    It 'refuses -Cmdlet and -Uri together' {
        { Get-Report @{ Cmdlet = 'Get-MgUser'; Uri = '/users' } } | Should -Throw 'Use either -Cmdlet or -Uri, not both.'
    }

    It 'only ever sends GET requests' {
        $null = Get-Report

        Should -Invoke Invoke-MgGraphRequest -ParameterFilter { $Method -eq 'GET' }
        Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly -ParameterFilter { $Method -ne 'GET' }
    }

    Context 'URLs in the output' {
        It 'shows a proxy as scheme, host and port' {
            # The system proxy is read once per process, so give a copy its own.
            $copy = Join-Path $TestDrive 'diagnostics-proxy.ps1'
            $source = Get-Content -Path $script -Raw
            Set-Content -Path $copy -Value $source.Replace('[System.Net.WebRequest]::GetSystemWebProxy()', "[System.Net.WebProxy]::new('$(Get-FakeProxyUrl)')")

            $report = Get-Report @{ SkipProbes = $true } -Copy $copy
            $report | Should -Match '\[WARN\] Proxy: Traffic to graph\.microsoft\.com routes via proxy http://proxy\.example\.com:8080\r?\n'
            $report | Should -Match 'WARN  Proxy: Traffic to graph\.microsoft\.com routes via proxy http://proxy\.example\.com:8080\r?\n'
            $report | Should -Not -Match 'example-password'
        }

        It 'prints an error text without user info, on the console and in the report' {
            $message = "Proxy '$(Get-FakeProxyUrl)/' refused someone@contoso.com"
            Mock Invoke-MgGraphRequest { throw $message }
            $expected = [regex]::Escape("GET /me failed: Proxy 'http://proxy.example.com:8080/' refused someone@contoso.com")

            Get-Report @{ SkipProbes = $true } | Should -Match $expected
            (& $script -SkipProbes 6>&1) -join "`n" | Should -Match $expected
        }

        It 'returns failure text without user info' {
            try { throw "First $(Get-FakeProxyUrl)" } catch { $record = $_ }
            $record.ErrorDetails = [System.Management.Automation.ErrorDetails]::new("second $(Get-FakeProxyUrl)/")

            (Get-FailureKind $record).Text | Should -Be 'First http://proxy.example.com:8080 second http://proxy.example.com:8080/'
        }

        It 'removes user info that contains <Word>' -ForEach @(
            @{ Word = '2026-example' }
            @{ Word = 'two words' }
            @{ Word = 'a/b' }
            @{ Word = 'a#b' }
            @{ Word = 'a@b' }
            @{ Word = "it's" }
        ) {
            $text = "Proxy '{0}/' refused someone@contoso.com, then {0} did"

            Hide-UrlUserInfo ($text -f (Get-FakeProxyUrl $Word)) | Should -Be ($text -f 'http://proxy.example.com:8080')
        }

        It 'does not change <Text>' -ForEach @(
            @{ Text = 'Account   : someone@contoso.com' }
            @{ Text = 'Sign in as user@host first' }
            @{ Text = 'GET https://graph.microsoft.com/v1.0/users/someone@contoso.com failed' }
            @{ Text = 'GET https://graph.microsoft.com:443/v1.0/users/someone@contoso.com failed' }
            @{ Text = 'https://graph.microsoft.com?user=someone@contoso.com' }
            @{ Text = 'Cannot reach https://proxy.example.com:8080 as someone@contoso.com' }
            @{ Text = 'Cannot reach https://proxy.example.com:8080. Ask someone@contoso.com' }
            @{ Text = '{"url":"https://graph.microsoft.com","user":"someone@contoso.com"}' }
        ) {
            Hide-UrlUserInfo $Text | Should -Be $Text
        }
    }

    Context 'Modules' {
        It 'fails when the authentication module is missing' {
            Mock Get-Module { }

            Get-Report | Should -Match '\[FAIL\] Modules: Microsoft.Graph.Authentication is not installed'
        }

        It 'warns about sub-modules on another major version' {
            Mock Get-Module { Get-FakeModule 'Authentication' '2.30.0'; Get-FakeModule 'Users' '1.28.0' }

            Get-Report | Should -Match '\[WARN\] Modules: .*Authentication 2\.30\.0: Microsoft\.Graph\.Users'
        }

        It 'warns about two versions of the authentication module' {
            Mock Get-Module { Get-FakeModule 'Authentication' '2.30.0'; Get-FakeModule 'Authentication' '2.9.0' }

            $report = Get-Report
            $report | Should -Match 'Authentication 2\.30\.0, 2\.9\.0 installed'
            $report | Should -Match '\[WARN\] Modules: Multiple versions'
        }
    }

    Context 'Session' {
        It 'stops before the Graph checks when there is no session' {
            Mock Get-MgContext { }

            $report = Get-Report
            $report | Should -Match '\[FAIL\] Context: No Graph session'
            $report | Should -Match 'Skipping layers 4-6'
            Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly
        }

        It 'warns that an app-only session ignores scopes' {
            Mock Get-MgContext { Get-FakeContext -AuthType 'AppOnly' }

            Get-Report | Should -Match '\[WARN\] Context: Auth type is AppOnly'
        }
    }

    Context 'Failure of the /me call' {
        It 'reads <Text> as <Expected>' -ForEach @(
            @{ Text = '401 (Unauthorized)'; Expected = 'GET /me returned 401' }
            @{ Text = 'InvalidAuthenticationToken: Lifetime validation failed'; Expected = 'GET /me returned 401' }
            @{ Text = '403 (Forbidden)'; Expected = 'GET /me returned 403' }
            @{ Text = 'Insufficient privileges to complete the operation.'; Expected = 'GET /me returned 403' }
            @{ Text = 'No such host is known'; Expected = 'GET /me failed: No such host is known' }
        ) {
            Mock Invoke-MgGraphRequest { throw $Text }

            Get-Report @{ SkipProbes = $true } | Should -Match ([regex]::Escape("[FAIL] Token: $Expected"))
        }

        It 'explains <Text>' -ForEach @(
            @{ Text = 'AADSTS65001: x'; Expected = 'AADSTS65001: Consent has not been granted' }
            @{ Text = 'AADSTS530003: x'; Expected = 'AADSTS530003: Conditional Access requires a managed' }
            @{ Text = 'AADSTS99999: x'; Expected = 'look it up at https://login.microsoftonline.com/error?code=99999' }
        ) {
            Mock Invoke-MgGraphRequest { throw $Text }

            Get-Report @{ SkipProbes = $true } | Should -Match "Decoded: .*$([regex]::Escape($Expected))"
        }
    }

    Context 'Probes' {
        It 'passes when every probe succeeds' {
            Get-Report | Should -Match '\[PASS\] Probes: 12/12 probes succeeded'
        }

        It 'does not pass when probes failed with something other than 403' {
            Mock Invoke-MgGraphRequest -ParameterFilter { $Uri -like '*/groups*' } { throw '401 (Unauthorized)' }
            Mock Invoke-MgGraphRequest -ParameterFilter { $Uri -like '*signIns*' } { throw 'No such host is known' }

            $report = Get-Report
            $report | Should -Match '\[WARN\] Probes: 2 probe\(s\) failed for another reason: List groups, Sign-in logs'
            $report | Should -Not -Match '\[PASS\] Probes'
        }

        It 'still passes when a resource is only not found' {
            Mock Invoke-MgGraphRequest -ParameterFilter { $Uri -like '*signIns*' } { throw '404 (Not Found)' }

            Get-Report | Should -Match '\[PASS\] Probes: 11/12 probes succeeded'
        }

        It 'suggests the scopes that are missing, and not one that is already in the token' {
            Mock Get-MgContext { Get-FakeContext -Scope 'User.Read', 'AuditLog.Read.All' }
            Mock Invoke-MgGraphRequest -ParameterFilter { $Uri -match 'users\?|groups\?|signIns' } { throw '403 (Forbidden)' }

            $report = Get-Report
            $report | Should -Match '\[FAIL\] Probes: 3 probe\(s\) denied with 403: List users, List groups, Sign-in logs'
            $report | Should -Match 'Connect-MgGraph -Scopes "Group\.Read\.All", "User\.Read\.All"'
        }

        It 'sends none of them with -SkipProbes' {
            $null = Get-Report @{ SkipProbes = $true }

            Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly -ParameterFilter { $Uri -like '*/applications*' }
        }
    }

    Context 'Targeted lookup' {
        BeforeEach {
            Mock Find-MgGraphCommand {
                [pscustomobject]@{
                    Command = 'Get-MgUser'; Method = 'GET'; URI = '/users'
                    Permissions = @([pscustomobject]@{ Name = 'User.Read.All'; IsAdmin = $true }, [pscustomobject]@{ Name = 'User.ReadBasic.All'; IsAdmin = $false })
                }
            }
        }

        It 'passes when one accepted scope is in the token' {
            Mock Get-MgContext { Get-FakeContext -Scope 'User.ReadBasic.All' }

            Get-Report @{ Cmdlet = 'Get-MgUser'; SkipProbes = $true } |
                Should -Match '\[PASS\] Targeted: Your token already contains a satisfying scope: User\.ReadBasic\.All'
        }

        It 'fails and suggests a scope when none is' {
            $report = Get-Report @{ Uri = '/users'; Method = 'GET'; SkipProbes = $true }

            $report | Should -Match 'User\.Read\.All \(admin consent\), User\.ReadBasic\.All'
            $report | Should -Match '\[FAIL\] Targeted: None of the accepted scopes'
            $report | Should -Match 'Suggested reconnect command'
        }

        It 'carries on when the lookup fails' {
            Mock Find-MgGraphCommand { throw 'not a valid command' }

            $report = Get-Report @{ Cmdlet = 'Get-Nothing'; SkipProbes = $true }
            $report | Should -Match '\[WARN\] Targeted: Lookup failed: not a valid command'
            $report | Should -Match '=== Summary ==='
        }
    }

    Context 'Consent' {
        It 'lists who each grant covers' {
            Mock Invoke-MgGraphRequest -ParameterFilter { $Uri -like "*servicePrincipals*appId eq 'app-1'*" } { @{ value = @(@{ id = 'sp-1'; displayName = 'App' }) } }
            Mock Invoke-MgGraphRequest -ParameterFilter { $Uri -like "*oauth2PermissionGrants*clientId eq 'sp-1'*" } {
                @{ value = @(@{ consentType = 'AllPrincipals'; scope = ' User.Read Mail.Read ' }, @{ consentType = 'Principal'; scope = 'openid' }) }
            }

            $report = Get-Report @{ SkipProbes = $true }
            $report | Should -Match 'Granted for ALL users \(admin consent\): Mail\.Read, User\.Read'
            $report | Should -Match 'Granted for a single user: openid'
        }

        It 'warns when the app was never consented in this tenant' {
            Mock Invoke-MgGraphRequest -ParameterFilter { $Uri -like '*servicePrincipals*' } { @{ value = @() } }

            Get-Report @{ SkipProbes = $true } | Should -Match '\[WARN\] Consent: No service principal found'
        }

        It 'does not count a denied consent check as a failure' {
            Mock Invoke-MgGraphRequest -ParameterFilter { $Uri -like '*servicePrincipals*' } { throw '403 (Forbidden)' }

            $report = Get-Report @{ SkipProbes = $true }
            $report | Should -Match '\[INFO\] Consent: Could not read consent grants \(Forbidden\)'
            $report | Should -Not -Match '\[FAIL\]'
        }
    }
}
