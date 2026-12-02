#requires -Version 5.1
<#
.SYNOPSIS
    End-to-end integration tests for the LSDR CLI entry point.
.DESCRIPTION
    Exercises the public actions of lsdr.ps1 (Doctor, Modules, Scan, Scenario,
    Baseline, Compare, Report, Remediate, Maintenance) against a disposable
    temporary data root. All scans are bounded to keep execution time reasonable.
#>

BeforeAll {
    $repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:lsdr = Join-Path $repoRoot 'lsdr.ps1'

    $auditModule = Join-Path $repoRoot 'Core\Audit.psm1'
    Import-Module -Name $auditModule -Force

    $script:allDiagnosticIds = @(
        'LSDR.DIAG.Snapshot'
        'LSDR.DIAG.CpuKernel'
        'LSDR.DIAG.MemoryPressure'
        'LSDR.DIAG.DiskHealth'
        'LSDR.DIAG.NetworkDns'
        'LSDR.DIAG.ProcessService'
        'LSDR.DIAG.PortsConnections'
        'LSDR.DIAG.EventCrash'
        'LSDR.DIAG.DriverPnp'
        'LSDR.DIAG.SecurityPosture'
        'LSDR.DIAG.WindowsUpdate'
    )

    function script:Invoke-LsdrCli {
        # Reset the automatic exit-code variable so that successful actions that
        # do not explicitly call exit are reported as 0.
        $global:LASTEXITCODE = 0
        $output = & $script:lsdr @args *>&1 | Out-String
        return @{
            ExitCode = $global:LASTEXITCODE
            Output   = $output
        }
    }

    function script:Get-LatestRunDirectory {
        param([string]$Root)
        $runFile = Get-ChildItem -Path (Join-Path $Root 'Runs') -Filter 'run.json' -Recurse -File -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTimeUtc -Descending |
            Select-Object -First 1
        if ($null -eq $runFile) { return $null }
        return $runFile.DirectoryName
    }

    function script:Get-LatestRunManifest {
        param([string]$Root)
        $runDir = Get-LatestRunDirectory -Root $Root
        if ($null -eq $runDir) { return $null }
        $runPath = Join-Path $runDir 'run.json'
        return (Get-Content -LiteralPath $runPath -Raw | ConvertFrom-Json)
    }

    function script:Test-CurrentProcessElevated {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
        return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    }
}

Describe 'LSDR CLI end-to-end integration' {
    BeforeEach {
        $script:dataRoot = Join-Path $env:TEMP "LSDR_Integration_$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory -Path $script:dataRoot -Force
    }

    AfterEach {
        if (Test-Path -LiteralPath $script:dataRoot) {
            Remove-Item -LiteralPath $script:dataRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    Describe 'Doctor action' {
    It 'returns exit 0 and reports readiness' {
        $response = Invoke-LsdrCli -Action Doctor -DataPath $script:dataRoot
        $response.ExitCode | Should -Be 0
        $hasAllPassed = $response.Output -match 'All checks passed'
        $hasPlatformAndPowerShell = ($response.Output -match 'Platform') -and ($response.Output -match 'PowerShell')
        ($hasAllPassed -or $hasPlatformAndPowerShell) | Should -BeTrue
    }
}

Describe 'Modules action' {
    It 'lists 12 diagnostics and 7 remediations' {
        $response = Invoke-LsdrCli -Action Modules -DataPath $script:dataRoot
        $response.ExitCode | Should -Be 0
        $diagnosticCount = ($response.Output -split '\[Diagnostic\]').Count - 1
        $remediationCount = ($response.Output -split '\[Remediation\]').Count - 1
        $diagnosticCount | Should -Be 12
        $remediationCount | Should -Be 7
    }
}

Describe 'Scan action' {
    It 'Quick scan ReadOnly exits 0 and persists expected files' {
        $response = Invoke-LsdrCli -Action Scan -Profile Quick -Mode ReadOnly -DataPath $script:dataRoot -ReportFormat Json
        $response.ExitCode | Should -Be 0

        $runDir = Get-LatestRunDirectory -Root $script:dataRoot
        $runDir | Should -Not -BeNullOrEmpty
        Join-Path $runDir 'run.json' | Should -Exist
        Join-Path $runDir 'findings.json' | Should -Exist
        Join-Path $runDir 'metrics.json' | Should -Exist

        $manifest = Get-LatestRunManifest -Root $script:dataRoot
        $reportPath = Join-Path $script:dataRoot "Reports\report-$($manifest.runId).json"
        $reportPath | Should -Exist
    }

    It 'Custom scan all diagnostics exits 0 and includes all IDs' {
        $response = Invoke-LsdrCli -Action Scan -Profile Custom -ModuleIds $script:allDiagnosticIds -Mode ReadOnly -DataPath $script:dataRoot -ReportFormat Json
        $response.ExitCode | Should -Be 0

        $manifest = Get-LatestRunManifest -Root $script:dataRoot
        $manifest | Should -Not -BeNullOrEmpty
        $selected = @($manifest.selectedModules)
        $selected.Count | Should -Be $script:allDiagnosticIds.Count
        foreach ($id in $script:allDiagnosticIds) {
            $selected | Should -Contain $id
        }
    }
}

Describe 'Scenario action' {
    It 'HighCpu scenario exits 0 and records the scenario' {
        $response = Invoke-LsdrCli -Action Scenario -Scenario HighCpu -Mode ReadOnly -DataPath $script:dataRoot
        $response.ExitCode | Should -Be 0

        $manifest = Get-LatestRunManifest -Root $script:dataRoot
        $manifest.scenario | Should -Be 'HighCpu'
    }
}

Describe 'Baseline and Compare actions' {
    It 'saves a baseline and compares against it' {
        $scan1 = Invoke-LsdrCli -Action Scan -Profile Quick -Mode ReadOnly -DataPath $script:dataRoot -ReportFormat Json
        $scan1.ExitCode | Should -Be 0

        $baselineResponse = Invoke-LsdrCli -Action Baseline -BaselineName testbaseline -DataPath $script:dataRoot
        $baselineResponse.ExitCode | Should -Be 0
        $baselineResponse.Output | Should -Match "Baseline 'testbaseline' saved"

        $baselineDirs = Get-ChildItem -Path (Join-Path $script:dataRoot 'Baselines') -Directory -Filter 'testbaseline-*' -ErrorAction SilentlyContinue
        $baselineDirs.Count | Should -BeGreaterThan 0

        $scan2 = Invoke-LsdrCli -Action Scan -Profile Quick -Mode ReadOnly -DataPath $script:dataRoot -ReportFormat Json
        $scan2.ExitCode | Should -Be 0

        $compareResponse = Invoke-LsdrCli -Action Compare -BaselineName testbaseline -DataPath $script:dataRoot
        $compareResponse.ExitCode | Should -Be 0
        $compareResponse.Output | Should -Match 'Persistent findings'
    }
}

Describe 'Report action' {
    It 'exports a JSON report after a scan' {
        $scanResponse = Invoke-LsdrCli -Action Scan -Profile Quick -Mode ReadOnly -DataPath $script:dataRoot -ReportFormat Json
        $scanResponse.ExitCode | Should -Be 0

        $manifest = Get-LatestRunManifest -Root $script:dataRoot
        $reportResponse = Invoke-LsdrCli -Action Report -ReportFormat Json -DataPath $script:dataRoot
        $reportResponse.ExitCode | Should -Be 0
        $reportResponse.Output | Should -Match 'Report saved'

        $reportPath = Join-Path $script:dataRoot "Reports\report-$($manifest.runId).json"
        $reportPath | Should -Exist
    }
}

Describe 'Remediate refusal paths' {
    It 'blocks remediation in ReadOnly mode' {
        $response = Invoke-LsdrCli -Action Remediate -RemediationId LSDR.REM.ClearDnsCache -Mode ReadOnly -NonInteractive -DataPath $script:dataRoot
        $response.ExitCode | Should -Not -Be 0
        $response.Output | Should -Match 'ReadOnly|blocked|Remediation is blocked'
    }

    It 'requires -ApproveRisk for non-interactive execution' {
        $response = Invoke-LsdrCli -Action Remediate -RemediationId LSDR.REM.ClearDnsCache -Mode Operator -NonInteractive -DataPath $script:dataRoot
        $response.ExitCode | Should -Not -Be 0
        $response.Output | Should -Match 'ApproveRisk|approval|blocked'
    }

    It 'rejects risk level mismatch' {
        $response = Invoke-LsdrCli -Action Remediate -RemediationId LSDR.REM.ClearDnsCache -ApproveRisk Medium -Mode Operator -NonInteractive -DataPath $script:dataRoot
        $response.ExitCode | Should -Not -Be 0
        $response.Output | Should -Match 'mismatch|blocked|risk'
    }

    It 'refuses Medium-risk execution without an explicit -Target' {
        $response = Invoke-LsdrCli -Action Remediate -RemediationId LSDR.REM.RestartAllowedService -ApproveRisk Medium -Mode Operator -NonInteractive -DataPath $script:dataRoot
        $response.ExitCode | Should -Not -Be 0

        if (Test-CurrentProcessElevated) {
            $response.Output | Should -Match 'explicit -Target|Target'
        }
        else {
            # When non-elevated, the elevation gate fires first; the action is
            # still refused, which is the safety invariant under test.
            $response.Output | Should -Match 'elevation|blocked|requires|Target'
        }
    }
}

Describe 'Remediate WhatIf safety' {
    It 'previews a remediation without executing' {
        $response = Invoke-LsdrCli -Action Remediate -RemediationId LSDR.REM.ClearDnsCache -WhatIf -Mode ReadOnly -DataPath $script:dataRoot
        $response.ExitCode | Should -Be 0
        $response.Output | Should -Match 'Previewed|WhatIf|preview'
    }
}

Describe 'Audit integrity' {
    It 'validates the audit chain after a scan' {
        $scanResponse = Invoke-LsdrCli -Action Scan -Profile Quick -Mode ReadOnly -DataPath $script:dataRoot -ReportFormat Json
        $scanResponse.ExitCode | Should -Be 0

        $auditDir = Join-Path $script:dataRoot 'Audit'
        $validation = Test-LsdrAuditChain -AuditPath $auditDir
        $validation.IsValid | Should -BeTrue -Because ($validation.Errors -join '; ')
        $validation.EntriesChecked | Should -BeGreaterThan 0
    }
}

Describe 'Maintenance action' {
    It 'prunes old runs and audit files' {
        # Create a run directory that appears to be 365 days old.
        $oldRunDir = Join-Path $script:dataRoot 'Runs\2025\01\oldrun'
        $null = New-Item -ItemType Directory -Path $oldRunDir -Force
        $runManifest = @{
            runId        = '00000000-0000-0000-0000-000000000000'
            startedAtUtc = '2025-01-01T00:00:00.000Z'
            action       = 'Scan'
            profile      = 'Quick'
            status       = 'Completed'
        } | ConvertTo-Json
        $runJsonPath = Join-Path $oldRunDir 'run.json'
        Set-Content -LiteralPath $runJsonPath -Value $runManifest -Encoding UTF8
        (Get-Item -LiteralPath $runJsonPath).LastWriteTimeUtc = [System.DateTime]::UtcNow.AddDays(-365)

        # Create an audit file for a month well beyond the 180-day retention.
        $auditDir = Join-Path $script:dataRoot 'Audit'
        $null = New-Item -ItemType Directory -Path $auditDir -Force
        $oldAuditFile = Join-Path $auditDir 'audit-2025-01.jsonl'
        Set-Content -LiteralPath $oldAuditFile -Value '' -Encoding UTF8

        $response = Invoke-LsdrCli -Action Maintenance -DataPath $script:dataRoot
        $response.ExitCode | Should -Be 0

        $runsPruned = if ($response.Output -match 'Runs pruned:\s+(\d+)') { [int]$matches[1] } else { 0 }
        $auditFilesPruned = if ($response.Output -match 'Audit files pruned:\s+(\d+)') { [int]$matches[1] } else { 0 }

        $runsPruned | Should -BeGreaterOrEqual 1
        $auditFilesPruned | Should -BeGreaterOrEqual 1
        $oldRunDir | Should -Not -Exist
        $oldAuditFile | Should -Not -Exist
    }
}
}
