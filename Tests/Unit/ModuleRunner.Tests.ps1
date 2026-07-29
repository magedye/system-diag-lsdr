#requires -Version 5.1
<#
.SYNOPSIS
    Unit tests for ModuleRunner's Diagnostic-kind-only safety boundary.
.DESCRIPTION
    A diagnostic scan (Quick/Standard/Full/Custom/Scenario) must never
    execute a Remediation-kind package, even if -Profile Custom -ModuleIds
    is pointed at one - remediations may only run through
    Invoke-LsdrRemediation, which enforces preview/approval/audit. This
    boundary is enforced in Invoke-LsdrModuleSet itself (defense in depth),
    so it protects every caller regardless of how the module ID list was
    constructed.
#>
BeforeAll {
    $corePath = Join-Path $PSScriptRoot '..\..\Core'
    Import-Module (Join-Path $corePath 'Contracts.psm1') -Force
    Import-Module (Join-Path $corePath 'ModuleRegistry.psm1') -Force
    Import-Module (Join-Path $corePath 'ModuleRunner.psm1') -Force
}

Describe 'Invoke-LsdrModuleSet Diagnostic-kind boundary' {
    It 'Refuses to execute a Remediation-kind module ID and reports it as a Failed result' {
        $context = [PSCustomObject]@{ RunId = 'test-run-1' }
        $config = [PSCustomObject]@{}

        $results = Invoke-LsdrModuleSet -RuntimeContext $context -ModuleIds @('LSDR.REM.ClearDnsCache') -Config $config

        $results.Count | Should -Be 1
        $results[0].moduleId | Should -Be 'LSDR.REM.ClearDnsCache'
        $results[0].executionStatus | Should -Be 'Failed'
        $results[0].errors[0].code | Should -Be 'NotADiagnosticModule'
    }

    It 'Does not run any real Diagnostic modules when the whole set is Remediation IDs' {
        $context = [PSCustomObject]@{ RunId = 'test-run-2' }
        $config = [PSCustomObject]@{}

        $results = Invoke-LsdrModuleSet -RuntimeContext $context -ModuleIds @('LSDR.REM.ClearDnsCache', 'LSDR.REM.RestartAllowedService') -Config $config

        $results.Count | Should -Be 2
        foreach ($r in $results) {
            $r.executionStatus | Should -Be 'Failed'
            $r.errors[0].code | Should -Be 'NotADiagnosticModule'
        }
    }

    It 'Reports ModuleNotFound (not a crash) for an unknown module ID' {
        $context = [PSCustomObject]@{ RunId = 'test-run-3' }
        $config = [PSCustomObject]@{}

        $results = Invoke-LsdrModuleSet -RuntimeContext $context -ModuleIds @('LSDR.DIAG.DoesNotExist') -Config $config

        $results.Count | Should -Be 1
        $results[0].executionStatus | Should -Be 'Failed'
        $results[0].errors[0].code | Should -Be 'ModuleNotFound'
    }

    It 'Confirms real diagnostic module IDs resolve with Kind Diagnostic (sanity check for the boundary above)' {
        $registration = Get-LsdrModuleById -ModuleId 'LSDR.DIAG.Snapshot'
        $registration.Kind | Should -Be 'Diagnostic'
    }
}
