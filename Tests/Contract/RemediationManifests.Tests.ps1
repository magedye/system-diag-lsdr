#requires -Version 5.1
<#
.SYNOPSIS
    Contract and structure tests for all remediation modules (R01-R07).
.DESCRIPTION
    Mirrors Tests/Unit/DiagnosticModules.Tests.ps1 for the remediation side:
    validates manifests, script structure, and contract compliance without
    actually executing any remediation (which would change system state).
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'BeforeAll variables are used inside Describe/It script blocks.')]
param()

BeforeAll {
    $repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $remRoot = Join-Path $repoRoot 'Modules\Remediations'
    $corePath = Join-Path $repoRoot 'Core'
    Import-Module (Join-Path $corePath 'ModuleRegistry.psm1') -Force
    Import-Module (Join-Path $corePath 'Security.psm1') -Force

    $expectedModules = @(
        @{ Id = 'LSDR.REM.ClearDnsCache'; Dir = 'ClearDnsCache'; HasRollback = $false }
        @{ Id = 'LSDR.REM.RenewDhcpLease'; Dir = 'RenewDhcpLease'; HasRollback = $false }
        @{ Id = 'LSDR.REM.RestartAllowedService'; Dir = 'RestartAllowedService'; HasRollback = $false }
        @{ Id = 'LSDR.REM.ClearSafeTempFiles'; Dir = 'ClearSafeTempFiles'; HasRollback = $false }
        @{ Id = 'LSDR.REM.RepairWindowsUpdateServices'; Dir = 'RepairWindowsUpdateServices'; HasRollback = $false }
        @{ Id = 'LSDR.REM.ClearWindowsUpdateDownloadCache'; Dir = 'ClearWindowsUpdateDownloadCache'; HasRollback = $false }
        @{ Id = 'LSDR.REM.RepairSystemFiles'; Dir = 'RepairSystemFiles'; HasRollback = $false }
    )
}

Describe 'Remediation Module Manifests' {
    It 'All 7 trusted remediation IDs have a corresponding module directory' {
        $trusted = Get-LsdrTrustedModuleIds -Kind 'Remediation'
        $trusted.Count | Should -Be 7
        foreach ($mod in $expectedModules) {
            $trusted | Should -Contain $mod.Id
            (Join-Path $remRoot $mod.Dir) | Should -Exist
        }
    }

    It 'Each remediation has a valid module.json manifest' {
        foreach ($mod in $expectedModules) {
            $manifestPath = Join-Path $remRoot $mod.Dir 'module.json'
            $manifestPath | Should -Exist

            $json = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $json.remediationId | Should -Be $mod.Id
            $json.kind | Should -Be 'Remediation'
            $json.schemaVersion | Should -Be '1.0'
            $json.entryPoint | Should -Be 'Invoke.ps1'
            $json.verificationEntryPoint | Should -Be 'Verify.ps1'

            $validation = Test-LsdrModuleManifest -Manifest $json -Kind 'Remediation'
            $validation.IsValid | Should -BeTrue -Because ($validation.Errors -join '; ')
        }
    }

    It 'riskLevel is Low or Medium (no High-risk remediations in the MVP)' {
        foreach ($mod in $expectedModules) {
            $manifestPath = Join-Path $remRoot $mod.Dir 'module.json'
            $json = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $json.riskLevel | Should -BeIn @('Low', 'Medium')
        }
    }

    It 'Only explicitly authorized remediations may declare a standalone rollback entry point' {
        foreach ($mod in $expectedModules) {
            $manifestPath = Join-Path $remRoot $mod.Dir 'module.json'
            $json = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($mod.HasRollback) {
                $json.rollbackEntryPoint | Should -Be 'Rollback.ps1'
                (Join-Path $remRoot $mod.Dir 'Rollback.ps1') | Should -Exist
            }
            else {
                $json.rollbackEntryPoint | Should -BeNullOrEmpty
            }
        }
    }

    It 'timeoutSeconds is within the remediation manifest range [5,7200]' {
        foreach ($mod in $expectedModules) {
            $manifestPath = Join-Path $remRoot $mod.Dir 'module.json'
            $json = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $json.timeoutSeconds | Should -BeGreaterOrEqual 5
            $json.timeoutSeconds | Should -BeLessOrEqual 7200
        }
    }
}

Describe 'Remediation Module Scripts' {
    It 'Each remediation has Invoke.ps1 and Verify.ps1' {
        foreach ($mod in $expectedModules) {
            (Join-Path $remRoot $mod.Dir 'Invoke.ps1') | Should -Exist
            (Join-Path $remRoot $mod.Dir 'Verify.ps1') | Should -Exist
        }
    }

    It 'Each script requires PowerShell 5.1 and uses Set-StrictMode' {
        foreach ($mod in $expectedModules) {
            $scripts = @('Invoke.ps1', 'Verify.ps1')
            if ($mod.HasRollback) { $scripts += 'Rollback.ps1' }
            foreach ($scriptName in $scripts) {
                $content = Get-Content -LiteralPath (Join-Path $remRoot $mod.Dir $scriptName) -Raw -Encoding UTF8
                $content | Should -Match '#requires -Version 5\.1'
                $content | Should -Match 'Set-StrictMode -Version Latest'
            }
        }
    }

    It 'Each Invoke.ps1 produces contract-compliant output structure' {
        foreach ($mod in $expectedModules) {
            $content = Get-Content -LiteralPath (Join-Path $remRoot $mod.Dir 'Invoke.ps1') -Raw -Encoding UTF8
            foreach ($field in @('contractVersion', 'executionId', 'runId', 'remediationId', 'remediationVersion', 'startedAtUtc', 'completedAtUtc', 'executionStatus', 'riskLevel', 'simulationMode', 'previewShown', 'approvalMethod', 'preconditions', 'changes', 'verification', 'warnings', 'errors', 'restartRequired', 'rollbackAvailability')) {
                $content | Should -Match $field -Because "Invoke.ps1 for $($mod.Id) must emit '$field'"
            }
        }
    }

    It 'No remediation script contains prohibited commands' {
        foreach ($mod in $expectedModules) {
            $scripts = @('Invoke.ps1', 'Verify.ps1')
            if ($mod.HasRollback) { $scripts += 'Rollback.ps1' }
            foreach ($scriptName in $scripts) {
                $content = Get-Content -LiteralPath (Join-Path $remRoot $mod.Dir $scriptName) -Raw -Encoding UTF8
                $result = Test-LsdrProhibitedCommand -Content $content
                $result.IsClean | Should -BeTrue -Because "$($mod.Id)/$scriptName must not contain: $($result.Violations -join ', ')"
            }
        }
    }

    It 'No remediation script references Legacy directory' {
        foreach ($mod in $expectedModules) {
            $scripts = @('Invoke.ps1', 'Verify.ps1')
            if ($mod.HasRollback) { $scripts += 'Rollback.ps1' }
            foreach ($scriptName in $scripts) {
                $content = Get-Content -LiteralPath (Join-Path $remRoot $mod.Dir $scriptName) -Raw -Encoding UTF8
                $content | Should -Not -Match 'Legacy[/\\]'
            }
        }
    }

    It 'No remediation script uses Write-Host for data output' {
        foreach ($mod in $expectedModules) {
            $scripts = @('Invoke.ps1', 'Verify.ps1')
            if ($mod.HasRollback) { $scripts += 'Rollback.ps1' }
            foreach ($scriptName in $scripts) {
                $content = Get-Content -LiteralPath (Join-Path $remRoot $mod.Dir $scriptName) -Raw -Encoding UTF8
                $content | Should -Not -Match 'Write-Host'
            }
        }
    }
}

Describe 'Safety: RestartAllowedService allowlist gate' {
    It 'Never calls Restart-Service before checking the allowlist' {
        $content = Get-Content -LiteralPath (Join-Path $remRoot 'RestartAllowedService\Invoke.ps1') -Raw -Encoding UTF8
        $gateIndex = $content.IndexOf('$isAllowed = [bool](')
        $restartIndex = $content.IndexOf('Restart-Service')
        $gateIndex | Should -BeGreaterThan -1
        $restartIndex | Should -BeGreaterThan $gateIndex
    }

    It 'RepairWindowsUpdateServices gates on the allowlist' {
        $content = Get-Content -LiteralPath (Join-Path $remRoot 'RepairWindowsUpdateServices/Invoke.ps1') -Raw -Encoding UTF8
        $content | Should -Match 'allowedServices'
        $content | Should -Match 'ServiceNotAllowlisted'
        $content | Should -Not -Match '\bRestart-Service[^\r\n]*-Force'
    }

    It 'The unavailable update cache action and standalone rollback contain no mutation commands' {
        $folder = Join-Path $remRoot 'ClearWindowsUpdateDownloadCache'
        $manifest = Get-Content -LiteralPath (Join-Path $folder 'module.json') -Raw | ConvertFrom-Json
        $manifest.enabled | Should -BeFalse
        foreach ($scriptFile in @('Invoke.ps1', 'Rollback.ps1')) {
            $content = Get-Content -LiteralPath (Join-Path $folder $scriptFile) -Raw -Encoding UTF8
            $content | Should -Not -Match '\b(?:Stop-Service|Restart-Service|Start-Service|Remove-Item|Rename-Item)\b'
        }
    }
}

Describe 'Safety: ClearSafeTempFiles never uses -Target as a path' {
    It 'Ignores target and always resolves the deletion root from $env:TEMP' {
        $content = Get-Content -LiteralPath (Join-Path $remRoot 'ClearSafeTempFiles\Invoke.ps1') -Raw -Encoding UTF8
        $content | Should -Not -Match '\$inputData\.target'
        $content | Should -Match '\$env:TEMP'
    }

    It 'Skips reparse points instead of trusting Get-ChildItem -Recurse' {
        $content = Get-Content -LiteralPath (Join-Path $remRoot 'ClearSafeTempFiles\Invoke.ps1') -Raw -Encoding UTF8
        $content | Should -Match 'ReparsePoint'
    }
}

Describe 'Safety: Prohibited features are not reintroduced by remediations' {
    It 'No remediation stops, disables, or changes the startup type of a non-restart service action' {
        $remDirs = Get-ChildItem -Path $remRoot -Directory
        foreach ($dir in $remDirs) {
            $invokePath = Join-Path $dir.FullName 'Invoke.ps1'
            if (-not (Test-Path -LiteralPath $invokePath)) { continue }
            $content = Get-Content -LiteralPath $invokePath -Raw -Encoding UTF8
            $content | Should -Not -Match 'Set-Service .*-StartupType\s+Disabled'
            $content | Should -Not -Match 'Disable-ScheduledTask'
            $content | Should -Not -Match 'Stop-Process'
        }
    }
}
