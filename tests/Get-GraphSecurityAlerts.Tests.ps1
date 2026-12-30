[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Stand-ins keep the real parameter names so mocks can filter on them')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Pester shares BeforeAll variables with the tests')]
param()

BeforeAll {
    $script = "$PSScriptRoot/../Get-GraphSecurityAlerts.ps1"

    # Stand-ins for Microsoft.Graph.Authentication, so nothing leaves the machine.
    function Get-MgContext { }
    function Invoke-MgGraphRequest { param([string]$Method, [string]$Uri) }

    function Get-FakeAlert {
        param([string]$Id, [string]$Severity = 'high', [object[]]$Evidence = @())
        @{ id = $Id; createdDateTime = "2026-01-01T00:00:0$($Id.Length)Z"; severity = $Severity; title = "Alert $Id"; evidence = $Evidence }
    }

    function Invoke-AlertScript {
        param([hashtable]$Option = @{})
        & $script @Option 3>&1 6>&1 | Out-String -Width 300
    }
}

Describe 'Get-GraphSecurityAlerts' {
    BeforeEach {
        Mock Get-MgContext { [pscustomobject]@{ Scopes = @('SecurityAlert.Read.All', 'SecurityIncident.Read.All') } }
        Mock Write-Host { $Object }
        $csv = Join-Path $TestDrive "$([guid]::NewGuid()).csv"
    }

    It 'stops without calling Graph when there is no session' {
        Mock Get-MgContext { }
        Mock Invoke-MgGraphRequest { }

        { Invoke-AlertScript } | Should -Throw 'No Graph session*'
        Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly
    }

    It 'warns when the scope is missing from the token' {
        Mock Get-MgContext { [pscustomobject]@{ Scopes = @('User.Read') } }
        Mock Invoke-MgGraphRequest { @{ value = @() } }

        Invoke-AlertScript | Should -Match 'SecurityAlert.Read.All is not in your token'
    }

    Context 'Request' {
        It 'asks only for the days and severities given, newest first' {
            Mock Invoke-MgGraphRequest { @{ value = @() } }
            $null = Invoke-AlertScript @{ Days = 14; Severity = 'high', 'medium'; Top = 5 }

            Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly -ParameterFilter {
                $null = $Uri -match 'createdDateTime ge (?<since>\S+) and'
                $age = [datetime]::UtcNow - [datetimeoffset]::Parse($Matches.since, [cultureinfo]::InvariantCulture).UtcDateTime
                $Method -eq 'GET' -and
                $Uri -like "/v1.0/security/alerts_v2?*and (severity eq 'high' or severity eq 'medium')&*" -and
                $Uri -like '*&$orderby=createdDateTime desc&$top=5' -and
                [math]::Abs($age.TotalDays - 14) -lt 0.01
            }
        }

        It 'writes the date the way Graph reads it, whatever the regional format' {
            Mock Invoke-MgGraphRequest { @{ value = @() } }
            $before = [cultureinfo]::CurrentCulture
            try {
                # Danish writes 14.30.00 and Thai counts years from another era.
                foreach ($name in 'da-DK', 'th-TH') {
                    [cultureinfo]::CurrentCulture = $name
                    $null = Invoke-AlertScript
                }
            }
            finally { [cultureinfo]::CurrentCulture = $before }

            Should -Invoke Invoke-MgGraphRequest -Times 2 -Exactly -ParameterFilter {
                $Uri -match 'createdDateTime ge 20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ&'
            }
        }

        It 'never asks for more than 100 in one page' {
            Mock Invoke-MgGraphRequest { @{ value = @() } }
            $null = Invoke-AlertScript @{ Top = 500 }

            Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly -ParameterFilter { $Uri.EndsWith('$top=100') }
        }
    }

    Context 'Paging' {
        BeforeEach {
            Mock Invoke-MgGraphRequest { @{ value = @((Get-FakeAlert 'a'), (Get-FakeAlert 'bb')); '@odata.nextLink' = 'https://next/2' } }
            Mock Invoke-MgGraphRequest -ParameterFilter { $Uri -eq 'https://next/2' } { @{ value = @((Get-FakeAlert 'ccc'), (Get-FakeAlert 'dddd')) } }
        }

        It 'follows the next link until there is none' {
            $null = Invoke-AlertScript @{ CsvPath = $csv }

            (Import-Csv $csv).AlertId | Should -Be @('a', 'bb', 'ccc', 'dddd')
        }

        It 'stops at -Top in the middle of a page' {
            $null = Invoke-AlertScript @{ CsvPath = $csv; Top = 3 }

            (Import-Csv $csv).AlertId | Should -Be @('a', 'bb', 'ccc')
        }

        It 'does not fetch a page it does not need' {
            $null = Invoke-AlertScript @{ Top = 2 }

            Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly -ParameterFilter { $Uri -eq 'https://next/2' }
        }
    }

    Context 'Repeated pages' {
        BeforeEach {
            # Page 1 links to page 2, and page 2 links to $Link. Page 3 links back to page 2.
            function Use-FakePage {
                param([int]$Rows, [string]$Link)
                $first = @{ value = @('a', 'bb' | Select-Object -First $Rows | ForEach-Object { Get-FakeAlert $_ }); '@odata.nextLink' = 'https://next/2' }
                $second = @{ value = @('ccc', 'dddd' | Select-Object -First $Rows | ForEach-Object { Get-FakeAlert $_ }); '@odata.nextLink' = $Link }
                $third = @{ value = @(Get-FakeAlert 'eeeee'); '@odata.nextLink' = 'https://next/2' }
                Mock Invoke-MgGraphRequest { $first }.GetNewClosure()
                Mock Invoke-MgGraphRequest -ParameterFilter { $Uri -eq 'https://next/2' } { $second }.GetNewClosure()
                Mock Invoke-MgGraphRequest -ParameterFilter { $Uri -eq 'https://next/3' } { $third }.GetNewClosure()
            }
        }

        It 'stops when <Case>, with <Rows> rows a page' -ForEach @(
            @{ Case = 'a page links to itself'; Rows = 0; Link = 'https://next/2'; Third = 0 }
            @{ Case = 'a page links to itself'; Rows = 2; Link = 'https://next/2'; Third = 0 }
            @{ Case = 'two pages link to each other'; Rows = 0; Link = 'https://next/3'; Third = 1 }
            @{ Case = 'two pages link to each other'; Rows = 2; Link = 'https://next/3'; Third = 1 }
        ) {
            Use-FakePage -Rows $Rows -Link $Link

            { Invoke-AlertScript @{ CsvPath = $csv; Top = 20 } } | Should -Throw 'The list is incomplete*'
            Test-Path $csv | Should -BeFalse
            Should -Invoke Invoke-MgGraphRequest -Times (2 + $Third) -Exactly
            Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly -ParameterFilter { $Uri -eq 'https://next/2' }
        }

        It 'does not follow a repeated link once -Top is reached' {
            Use-FakePage -Rows 2 -Link 'https://next/2'
            $null = Invoke-AlertScript @{ CsvPath = $csv; Top = 4 }

            (Import-Csv $csv).AlertId | Should -Be @('a', 'bb', 'ccc', 'dddd')
        }

        It 'accepts an empty page that links to a new page' {
            Use-FakePage -Rows 0 -Link 'https://next/3'
            $null = Invoke-AlertScript @{ CsvPath = $csv; Top = 1 }

            (Import-Csv $csv).AlertId | Should -Be 'eeeee'
        }

        It 'stops for incidents too' {
            Mock Invoke-MgGraphRequest { @{ value = @() } }
            Mock Invoke-MgGraphRequest -ParameterFilter { $Uri -like '*incidents*' } { @{ value = @(); '@odata.nextLink' = 'https://incidents/2' } }

            { Invoke-AlertScript @{ IncludeIncidents = $true } } | Should -Throw 'The list is incomplete*'
            Should -Invoke Invoke-MgGraphRequest -Times 2 -Exactly -ParameterFilter { $Uri -like '*incidents*' }
        }
    }

    Context 'Output' {
        It 'reports the first user named in the evidence' {
            $evidence = @(
                @{ deviceDnsName = 'pc-1' }
                @{ userAccount = $null }
                @{ userAccount = @{ userPrincipalName = 'first@contoso.com' } }
                @{ userAccount = @{ userPrincipalName = 'second@contoso.com' } }
            )
            Mock Invoke-MgGraphRequest { @{ value = @(Get-FakeAlert 'a' -Evidence $evidence) } }
            $null = Invoke-AlertScript @{ CsvPath = $csv }

            (Import-Csv $csv).User | Should -Be 'first@contoso.com'
        }

        It 'copes with an alert that has no evidence' {
            Mock Invoke-MgGraphRequest { $alert = Get-FakeAlert 'a'; $alert.evidence = $null; @{ value = @($alert) } }
            $null = Invoke-AlertScript @{ CsvPath = $csv }

            (Import-Csv $csv).AlertId | Should -Be 'a'
        }

        It 'counts alerts by severity' {
            Mock Invoke-MgGraphRequest { @{ value = @((Get-FakeAlert 'a' 'low'), (Get-FakeAlert 'b' 'high'), (Get-FakeAlert 'c' 'high')) } }

            Invoke-AlertScript | Should -Match 'By severity: high=2, low=1'
        }

        It 'says so, and writes no file, when there are no alerts' {
            Mock Invoke-MgGraphRequest { @{ value = @() } }

            Invoke-AlertScript @{ CsvPath = $csv } | Should -Match 'No alerts found in the last 7 day'
            Test-Path $csv | Should -BeFalse
        }
    }

    Context 'Incidents' {
        It 'writes incidents to a second file beside the alerts' {
            Mock Invoke-MgGraphRequest { @{ value = @(Get-FakeAlert 'a') } }
            Mock Invoke-MgGraphRequest -ParameterFilter { $Uri -like '/v1.0/security/incidents*' } {
                @{ value = @(@{ id = '29'; displayName = 'Multi-stage'; createdDateTime = '2026-01-01T00:00:00Z' }) }
            }
            $null = Invoke-AlertScript @{ CsvPath = $csv; IncludeIncidents = $true }

            (Import-Csv ($csv -replace '\.csv$', '-incidents.csv')).IncidentId | Should -Be '29'
        }

        It 'does not ask for incidents unless told to' {
            Mock Invoke-MgGraphRequest { @{ value = @() } }
            $null = Invoke-AlertScript

            Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly -ParameterFilter { $Uri -like '*incidents*' }
        }
    }

    Context 'Errors' {
        It 'blames a missing role when the scope is in the token but Graph says 403' {
            Mock Invoke-MgGraphRequest { throw 'Response status code does not indicate success: Forbidden.' }

            { Invoke-AlertScript } | Should -Throw '*this is a ROLE problem*'
        }

        It 'asks for the scope when it is not in the token' {
            Mock Get-MgContext { [pscustomobject]@{ Scopes = @('User.Read') } }
            Mock Invoke-MgGraphRequest { throw '403 (Forbidden)' }

            { Invoke-AlertScript } | Should -Throw 'Graph returned 403 and SecurityAlert.Read.All is not in your token*'
        }

        It 'passes any other error through' {
            Mock Invoke-MgGraphRequest { throw 'name resolution failed' }

            { Invoke-AlertScript } | Should -Throw 'name resolution failed'
        }
    }
}
