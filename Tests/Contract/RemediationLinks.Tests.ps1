#requires -Version 5.1
<#
.SYNOPSIS
    Contract tests for the diagnosis/remediation link policy and target gates.
#>
BeforeAll {
    $script:repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $corePath = Join-Path $script:repoRoot 'Core'
    Import-Module (Join-Path $corePath 'ModuleRegistry.psm1') -Force
    Import-Module (Join-Path $corePath 'DiagnosticsEngine.psm1') -Force
    $script:policy = Get-LsdrRemediationLinkPolicy
}

Describe 'Remediation link policy contract' {
    It 'Uses the supported contract and has unique recommendation/rule pairs' {
        $script:policy.schemaVersion | Should -Be '1.0'
        $keys = @($script:policy.links | ForEach-Object { "$($_.recommendationId)|$($_.findingRuleId)" })
        @($keys | Select-Object -Unique).Count | Should -Be $keys.Count
    }

    It 'Links only trusted remediation and diagnostic module IDs' {
        $trustedRemediations = @(Get-LsdrTrustedModuleIds -Kind Remediation)
        $trustedDiagnostics = @(Get-LsdrTrustedModuleIds -Kind Diagnostic)

        foreach ($link in $script:policy.links) {
            $trustedRemediations | Should -Contain $link.remediationId
            foreach ($moduleId in @($link.verificationModuleIds)) {
                $trustedDiagnostics | Should -Contain $moduleId
            }
        }
        foreach ($map in $script:policy.remediationVerification) {
            $trustedRemediations | Should -Contain $map.remediationId
            foreach ($moduleId in @($map.moduleIds)) {
                $trustedDiagnostics | Should -Contain $moduleId
            }
        }
    }

    It 'Has one targeted verification map for each trusted remediation' {
        $trustedRemediations = @(Get-LsdrTrustedModuleIds -Kind Remediation)
        @($script:policy.remediationVerification).Count | Should -Be $trustedRemediations.Count
        foreach ($remediationId in $trustedRemediations) {
            @($script:policy.remediationVerification | Where-Object { $_.remediationId -eq $remediationId }).Count | Should -Be 1
        }
    }

    It 'Contains no execution policy bypass in production launchers' {
        foreach ($path in @(
                (Join-Path $script:repoRoot 'Core\ModuleRunner.psm1'),
                (Join-Path $script:repoRoot 'Core\RemediationEngine.psm1'),
                (Join-Path $script:repoRoot 'lsdr.ps1')
            )) {
            (Get-Content -LiteralPath $path -Raw -Encoding UTF8) | Should -Not -Match 'ExecutionPolicy\s+Bypass'
        }
    }

    It 'Requires exact SettingID matching for DHCP and never wildcard-selects an adapter' {
        $invokePath = Join-Path $script:repoRoot 'Modules\Remediations\RenewDhcpLease\Invoke.ps1'
        $content = Get-Content -LiteralPath $invokePath -Raw -Encoding UTF8
        $content | Should -Match '\$_\.SettingID\s+-eq\s+\$target'
        $content | Should -Not -Match 'Description\s+-like'
        $content | Should -Match 'NoTargetSpecified'
    }

    It 'Contains no stale remediation IDs in diagnostic packages' {
        $diagnosticScripts = Get-ChildItem -LiteralPath (Join-Path $script:repoRoot 'Modules\Diagnostics') -Filter '*.ps1' -Recurse
        foreach ($scriptFile in $diagnosticScripts) {
            $content = Get-Content -LiteralPath $scriptFile.FullName -Raw -Encoding UTF8
            $content | Should -Not -Match 'LSDR\.REM\.(ResetUpdateCache|RestartService)'
        }
    }
}
