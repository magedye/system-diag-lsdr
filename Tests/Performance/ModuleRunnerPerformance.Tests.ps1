#requires -Version 5.1
<#
.SYNOPSIS
    Performance, isolation, timeout, audit-integrity, and failure-handling
    verification tests for LSDR ModuleRunner and supporting Core modules.
.DESCRIPTION
    Exercises the child-process module runner under adverse conditions,
    validates the audit hash chain, and gates end-to-end scan performance.
#>
BeforeAll {
    $script:repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
    $script:corePath = Join-Path $script:repoRoot 'Core'

    Import-Module (Join-Path $script:corePath 'Contracts.psm1') -Force
    Import-Module (Join-Path $script:corePath 'Config.psm1') -Force
    Import-Module (Join-Path $script:corePath 'Storage.psm1') -Force
    Import-Module (Join-Path $script:corePath 'Audit.psm1') -Force
    Import-Module (Join-Path $script:corePath 'ModuleRunner.psm1') -Force

    function Get-TestRuntimeContext {
        <#
        .SYNOPSIS
            Builds a minimal runtime context for isolated module-runner tests.
        #>
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test factory returns an in-memory object; no system state is changed.')]
        param(
            [string]$TempPath
        )

        if (-not (Test-Path -LiteralPath $TempPath)) {
            $null = New-Item -ItemType Directory -Path $TempPath -Force
        }

        return [PSCustomObject]@{
            RunId      = [guid]::NewGuid().ToString()
            Mode       = 'ReadOnly'
            IsElevated = $false
            TempPath   = $TempPath
            Platform   = [PSCustomObject]@{
                OSFamily     = 'Windows11'
                Build        = 22631
                Architecture = 'x64'
            }
        }
    }

    function Get-TestConfig {
        <#
        .SYNOPSIS
            Builds a minimal effective configuration sufficient for module input.
        #>
        return [PSCustomObject]@{
            thresholds = [PSCustomObject]@{
                cpu    = [PSCustomObject]@{ mediumPercent = 80; highPercent = 90 }
                memory = [PSCustomObject]@{ mediumAvailablePercent = 15; highAvailablePercent = 8 }
                disk   = [PSCustomObject]@{ mediumFreePercent = 15; highFreePercent = 8 }
            }
            privacy = [PSCustomObject]@{
                defaultExportMode = 'ShareSafe'
            }
        }
    }

    function Get-TestModuleRegistration {
        <#
        .SYNOPSIS
            Builds a fake module registration for direct Invoke-LsdrModule tests.
        #>
        param(
            [Parameter(Mandatory)]
            [string]$ModuleId,

            [Parameter(Mandatory)]
            [string]$EntryPoint,

            [string]$Version = '1.0.0',

            [int]$Timeout = 30
        )

        return [PSCustomObject]@{
            ModuleId   = $ModuleId
            Version    = $Version
            EntryPoint = $EntryPoint
            Timeout    = $Timeout
        }
    }
}

Describe 'ModuleRunner timeout enforcement' {
    BeforeEach {
        $script:testTemp = Join-Path $TestDrive "timeout-$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory -Path $script:testTemp -Force

        $script:sleepModulePath = Join-Path $script:testTemp 'Invoke.ps1'
        @'
param([string]$InputPath, [string]$OutputPath)
Set-StrictMode -Version Latest
$inputPayload = Get-Content -LiteralPath $InputPath -Raw | ConvertFrom-Json
$pidPath = Join-Path $inputPayload.tempPath 'sleep-module-pid.txt'
$PID | Set-Content -LiteralPath $pidPath -Encoding UTF8
Start-Sleep -Seconds 30
'@ | Set-Content -LiteralPath $script:sleepModulePath -Encoding UTF8
    }

    AfterEach {
        if (Test-Path -LiteralPath $script:testTemp) {
            Remove-Item -LiteralPath $script:testTemp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Kills a long-running module after the configured timeout' {
        $reg = Get-TestModuleRegistration -ModuleId 'TEST.DIAG.Sleep' -EntryPoint $script:sleepModulePath -Timeout 2
        $ctx = Get-TestRuntimeContext -TempPath $script:testTemp
        $config = Get-TestConfig

        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $result = Invoke-LsdrModule -RuntimeContext $ctx -ModuleRegistration $reg -Config $config
        $sw.Stop()

        $result.executionStatus | Should -Be 'TimedOut'
        $result.durationMs | Should -BeGreaterOrEqual 1500
        $sw.ElapsedMilliseconds | Should -BeLessThan 5000

        $pidPath = Join-Path $script:testTemp 'sleep-module-pid.txt'
        $pidPath | Should -Exist
        $childPid = [int](Get-Content -LiteralPath $pidPath -Raw)

        $childProcess = $null
        try {
            $childProcess = Get-Process -Id $childPid -ErrorAction SilentlyContinue
        }
        catch {
            $childProcess = $null
        }

        if ($null -ne $childProcess) {
            # Allow a brief grace period for the kill to take effect
            Start-Sleep -Milliseconds 500
            try {
                $childProcess.Refresh()
                if (-not $childProcess.HasExited) {
                    throw "Child process $childPid is still running after timeout"
                }
            }
            catch {
                # Refresh/HasExited can throw for an already-reaped process
                $null = $_.Exception
            }
        }

        $childProcess | Should -BeNullOrEmpty
    }
}

Describe 'ModuleRunner process isolation' {
    BeforeEach {
        $script:testTemp = Join-Path $TestDrive "isolation-$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory -Path $script:testTemp -Force

        $script:pidModulePath = Join-Path $script:testTemp 'Invoke.ps1'
        @'
param([string]$InputPath, [string]$OutputPath)
Set-StrictMode -Version Latest
$inputPayload = Get-Content -LiteralPath $InputPath -Raw | ConvertFrom-Json
$now = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
$result = [PSCustomObject]@{
    contractVersion = '1.0'
    executionId     = $inputPayload.executionId
    runId           = $inputPayload.runId
    moduleId        = $inputPayload.moduleId
    moduleVersion   = '1.0.0'
    startedAtUtc    = $now
    completedAtUtc  = $now
    durationMs      = 0
    executionStatus = 'Completed'
    dataQuality     = 'Complete'
    metrics         = @()
    findings        = @()
    warnings        = @()
    errors          = @()
    childPid        = $PID
}
$result | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
'@ | Set-Content -LiteralPath $script:pidModulePath -Encoding UTF8
    }

    AfterEach {
        if (Test-Path -LiteralPath $script:testTemp) {
            Remove-Item -LiteralPath $script:testTemp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Runs the module in a child process with a different PID' {
        $reg = Get-TestModuleRegistration -ModuleId 'TEST.DIAG.PidEcho' -EntryPoint $script:pidModulePath -Timeout 10
        $ctx = Get-TestRuntimeContext -TempPath $script:testTemp
        $config = Get-TestConfig

        $result = Invoke-LsdrModule -RuntimeContext $ctx -ModuleRegistration $reg -Config $config

        $result.executionStatus | Should -Be 'Completed'
        $result.PSObject.Properties['childPid'] | Should -Not -BeNullOrEmpty
        $result.childPid | Should -Not -Be $PID
    }
}

Describe 'ModuleRunner failure containment' {
    BeforeEach {
        $script:testTemp = Join-Path $TestDrive "failure-$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory -Path $script:testTemp -Force
    }

    AfterEach {
        if (Test-Path -LiteralPath $script:testTemp) {
            Remove-Item -LiteralPath $script:testTemp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Returns a Failed result for a non-existent module entry point' {
        $missingPath = Join-Path $script:testTemp 'DefinitelyMissingModule.ps1'
        $reg = Get-TestModuleRegistration -ModuleId 'TEST.DIAG.Missing' -EntryPoint $missingPath -Timeout 5
        $ctx = Get-TestRuntimeContext -TempPath $script:testTemp
        $config = Get-TestConfig

        $result = Invoke-LsdrModule -RuntimeContext $ctx -ModuleRegistration $reg -Config $config

        $result.executionStatus | Should -Be 'Failed'
        $errorCodes = @($result.errors | Select-Object -ExpandProperty code)
        $errorCodes | Should -Not -BeNullOrEmpty
        ($errorCodes -join ',') | Should -Match 'ModuleException|NoValidOutput'
    }
}

Describe 'Audit hash-chain integrity' {
    BeforeEach {
        $script:auditPath = Join-Path $TestDrive "audit-$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory -Path $script:auditPath -Force
    }

    AfterEach {
        if (Test-Path -LiteralPath $script:auditPath) {
            Remove-Item -LiteralPath $script:auditPath -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Validates an intact chain and detects a tampered entry' {
        1..5 | ForEach-Object {
            Write-LsdrAuditEntry `
                -AuditPath $script:auditPath `
                -Action "TestAction$_" `
                -Target "TestTarget$_" `
                -RiskLevel 'None' `
                -Result 'OK' `
                -Mode 'ReadOnly' | Out-Null
        }

        $valid = Test-LsdrAuditChain -AuditPath $script:auditPath
        $valid.IsValid | Should -BeTrue -Because ($valid.Errors -join '; ')
        $valid.EntriesChecked | Should -Be 5

        $auditFile = Get-LsdrAuditFilePath -AuditPath $script:auditPath
        '{"entryId":"tampered","timestampUtc":"2020-01-01T00:00:00.000Z","sequence":99,"previousHash":"GENESIS","entryHash":"0000000000000000000000000000000000000000000000000000000000000000","userId":"x","processId":0,"mode":"ReadOnly","isElevated":false,"action":"Tamper","target":"T","riskLevel":"None","previewShown":false,"approvalState":null,"result":"BAD","runId":null,"executionId":null,"details":null}' |
            Add-Content -LiteralPath $auditFile -Encoding UTF8

        $invalid = Test-LsdrAuditChain -AuditPath $script:auditPath
        $invalid.IsValid | Should -BeFalse
    }
}

Describe 'Quick scan performance gate' {
    It 'Completes a Quick scan in under 180 seconds' {
        if ($env:OS -ne 'Windows_NT') {
            Set-ItResult -Skipped -Because 'End-to-end scan requires a Windows environment'
            return
        }

        $dataPath = Join-Path $TestDrive "perf-scan-$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory -Path $dataPath -Force

        try {
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            & (Join-Path $script:repoRoot 'lsdr.ps1') -Action Scan -Profile Quick -Mode ReadOnly -DataPath $dataPath -ReportFormat Json
            $sw.Stop()

            $sw.Elapsed.TotalSeconds | Should -BeLessThan 180
        }
        finally {
            if (Test-Path -LiteralPath $dataPath) {
                Remove-Item -LiteralPath $dataPath -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

Describe 'Maintenance retention pruning' {
    BeforeEach {
        $script:dataRoot = Join-Path $TestDrive "maintenance-$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory -Path $script:dataRoot -Force
    }

    AfterEach {
        if (Test-Path -LiteralPath $script:dataRoot) {
            Remove-Item -LiteralPath $script:dataRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Prunes old run directories and orphan temp directories' {
        $runDir = Join-Path $script:dataRoot 'Runs\2020\01\old-run'
        $tempDir = Join-Path $script:dataRoot 'Temp\old-temp'
        $null = New-Item -ItemType Directory -Path $runDir -Force
        $null = New-Item -ItemType Directory -Path $tempDir -Force

        '{"runId":"old-run","status":"Completed"}' | Set-Content -LiteralPath (Join-Path $runDir 'run.json') -Encoding UTF8
        'temp file' | Set-Content -LiteralPath (Join-Path $tempDir 'file.txt') -Encoding UTF8

        $oldDate = [System.DateTime]::UtcNow.AddDays(-5)
        (Get-Item -LiteralPath $runDir).LastWriteTimeUtc = $oldDate
        (Get-Item -LiteralPath (Join-Path $runDir 'run.json')).LastWriteTimeUtc = $oldDate
        (Get-Item -LiteralPath $tempDir).LastWriteTimeUtc = $oldDate

        $config = [PSCustomObject]@{
            retention = [PSCustomObject]@{
                runDays   = 1
                auditDays = 1
            }
        }

        $result = Invoke-LsdrMaintenance -DataRoot $script:dataRoot -Config $config

        $result.prunedRuns | Should -Be 1
        $result.prunedTempDirs | Should -Be 1
        $result.prunedAuditFiles | Should -Be 0
        $result.errors.Count | Should -Be 0

        $runDir | Should -Not -Exist
        $tempDir | Should -Not -Exist
    }
}
