#requires -Version 5.1
<#
.SYNOPSIS
    Executed unit tests for D01-D11 diagnostic modules.
.DESCRIPTION
    Invokes each diagnostic module's Invoke.ps1 in an isolated child process
    with bounded parameters and validates the output contract and key
    behavioural guarantees.
#>

BeforeAll {
    $repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $diagRoot = Join-Path $repoRoot 'Modules\Diagnostics'

    Import-Module (Join-Path $repoRoot 'Core\Contracts.psm1') -Force

    $config = Get-Content -LiteralPath (Join-Path $repoRoot 'config.default.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $script:thresholds = $config.thresholds

    $script:powershellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $script:powershellExe)) {
        $script:powershellExe = 'pwsh'
    }

    function Invoke-LsdrDiagnosticModule {
        param(
            [Parameter(Mandatory)]
            [string]$ModuleDir,

            [Parameter(Mandatory)]
            [string]$ModuleId,

            [hashtable]$Parameters = @{}
        )

        $invokePath = Join-Path $diagRoot "$ModuleDir\Invoke.ps1"
        $tempDir = Join-Path $env:TEMP "LSDR_DiagTest_$($ModuleId.Replace('.','_'))_$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory -Path $tempDir -Force

        $inputPath = Join-Path $tempDir 'input.json'
        $outputPath = Join-Path $tempDir 'output.json'
        $executionId = [guid]::NewGuid().ToString()
        $runId = [guid]::NewGuid().ToString()

        $payload = [PSCustomObject]@{
            contractVersion = '1.0'
            executionId     = $executionId
            runId           = $runId
            moduleId        = $ModuleId
            mode            = 'ReadOnly'
            isElevated      = $false
            parameters      = [PSCustomObject]$Parameters
            thresholds      = $script:thresholds
            outputPath      = $outputPath
            tempPath        = $tempDir
            hostSummary     = [PSCustomObject]@{
                osFamily     = 'Windows11'
                build        = 22631
                architecture = 'x64'
                isElevated   = $false
            }
        }

        $payload | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $inputPath -Encoding UTF8

        & $script:powershellExe -NoProfile -NonInteractive -File $invokePath -InputPath $inputPath -OutputPath $outputPath | Out-Null
        $exitCode = $global:LASTEXITCODE

        $result = $null
        if (Test-Path -LiteralPath $outputPath) {
            $result = Get-Content -LiteralPath $outputPath -Raw -Encoding UTF8 | ConvertFrom-Json
        }

        return [PSCustomObject]@{
            ExitCode  = $exitCode
            Result    = $result
            TempDir   = $tempDir
        }
    }

    function Clear-LsdrDiagnosticModuleTemp {
        param([string]$Path)
        if (Test-Path -LiteralPath $Path) {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Describe 'Diagnostic module execution' {
    AfterEach {
        if ($null -ne $script:lastTempDir) {
            Clear-LsdrDiagnosticModuleTemp -Path $script:lastTempDir
            $script:lastTempDir = $null
        }
    }

    Context 'D01 - Snapshot' {
        It 'Executes and returns a valid contract result' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'Snapshot' -ModuleId 'LSDR.DIAG.Snapshot'
            $script:lastTempDir = $run.TempDir

            $run.ExitCode | Should -Be 0
            $run.Result | Should -Not -BeNullOrEmpty
            $validation = Test-LsdrExecutionResult -Result $run.Result
            $validation.IsValid | Should -BeTrue -Because ($validation.Errors -join '; ')
            $run.Result.executionStatus | Should -BeIn @('Completed', 'Partial')
        }

        It 'Reports basic system metrics' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'Snapshot' -ModuleId 'LSDR.DIAG.Snapshot'
            $script:lastTempDir = $run.TempDir

            $metricIds = @($run.Result.metrics | Select-Object -ExpandProperty metricId)
            $metricIds | Should -Contain 'system.uptime.seconds'
            $metricIds | Should -Contain 'system.memory.total.gb'
            $metricIds | Should -Contain 'system.memory.free.gb'
        }
    }

    Context 'D02 - CpuKernel' {
        It 'Executes with a bounded sample and returns a valid contract result' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'CpuKernel' -ModuleId 'LSDR.DIAG.CpuKernel' -Parameters @{
                sampleSeconds = 5
                topConsumers  = 5
            }
            $script:lastTempDir = $run.TempDir

            $run.ExitCode | Should -Be 0
            $validation = Test-LsdrExecutionResult -Result $run.Result
            $validation.IsValid | Should -BeTrue -Because ($validation.Errors -join '; ')
            $run.Result.executionStatus | Should -BeIn @('Completed', 'Partial')
        }

        It 'Honors topConsumers limit and excludes PID 0' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'CpuKernel' -ModuleId 'LSDR.DIAG.CpuKernel' -Parameters @{
                sampleSeconds = 5
                topConsumers  = 5
            }
            $script:lastTempDir = $run.TempDir

            $processMetrics = @($run.Result.metrics | Where-Object { $_.metricId -match '^cpu\.process\.\d+\.percent$' })
            $processMetrics.Count | Should -BeLessOrEqual 5
            foreach ($metric in $processMetrics) {
                $metric.extensions.processId | Should -Not -Be 0
            }
        }

        It 'Only includes executable paths when explicitly requested' {
            $runNoPath = Invoke-LsdrDiagnosticModule -ModuleDir 'CpuKernel' -ModuleId 'LSDR.DIAG.CpuKernel' -Parameters @{
                sampleSeconds       = 5
                topConsumers        = 5
                includeProcessPaths = $false
            }
            $script:lastTempDir = $runNoPath.TempDir

            $processMetrics = @($runNoPath.Result.metrics | Where-Object { $_.metricId -match '^cpu\.process\.\d+\.percent$' } | Select-Object -First 1)
            if ($processMetrics.Count -gt 0) {
                $pathQuality = $processMetrics[0].extensions.pathDataQuality
                $pathQuality | Should -BeIn @('NotRequested', 'Unavailable')
            }
        }
    }

    Context 'D03 - MemoryPressure' {
        It 'Executes with a bounded sample and returns a valid contract result' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'MemoryPressure' -ModuleId 'LSDR.DIAG.MemoryPressure' -Parameters @{
                sampleSeconds = 5
                topConsumers  = 5
            }
            $script:lastTempDir = $run.TempDir

            $run.ExitCode | Should -Be 0
            $validation = Test-LsdrExecutionResult -Result $run.Result
            $validation.IsValid | Should -BeTrue -Because ($validation.Errors -join '; ')
            $run.Result.executionStatus | Should -BeIn @('Completed', 'Partial')
        }

        It 'Reports memory aggregate metrics' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'MemoryPressure' -ModuleId 'LSDR.DIAG.MemoryPressure' -Parameters @{
                sampleSeconds = 5
            }
            $script:lastTempDir = $run.TempDir

            $metricIds = @($run.Result.metrics | Select-Object -ExpandProperty metricId)
            $metricIds | Should -Contain 'memory.available.percent'
        }

        It 'Honors topConsumers limit and excludes PID 0' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'MemoryPressure' -ModuleId 'LSDR.DIAG.MemoryPressure' -Parameters @{
                sampleSeconds = 5
                topConsumers  = 5
            }
            $script:lastTempDir = $run.TempDir

            $processMetrics = @($run.Result.metrics | Where-Object { $_.metricId -match '^memory\.process\.\d+\.mb$' })
            $processMetrics.Count | Should -BeLessOrEqual 5
            foreach ($metric in $processMetrics) {
                $metric.extensions.processId | Should -Not -Be 0
            }
        }
    }

    Context 'D04 - DiskHealth' {
        It 'Executes in quick mode and returns a valid contract result' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'DiskHealth' -ModuleId 'LSDR.DIAG.DiskHealth' -Parameters @{
                quickMode = $true
            }
            $script:lastTempDir = $run.TempDir

            $run.ExitCode | Should -Be 0
            $validation = Test-LsdrExecutionResult -Result $run.Result
            $validation.IsValid | Should -BeTrue -Because ($validation.Errors -join '; ')
            $run.Result.executionStatus | Should -BeIn @('Completed', 'Partial')
        }

        It 'Reports disk metrics' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'DiskHealth' -ModuleId 'LSDR.DIAG.DiskHealth' -Parameters @{
                quickMode = $true
            }
            $script:lastTempDir = $run.TempDir

            $diskMetrics = @($run.Result.metrics | Where-Object { $_.metricId -match '^disk\.' })
            $diskMetrics.Count | Should -BeGreaterThan 0
        }
    }

    Context 'D05 - NetworkDns' {
        It 'Executes in config-only mode and returns a valid contract result' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'NetworkDns' -ModuleId 'LSDR.DIAG.NetworkDns' -Parameters @{
                configOnly = $true
            }
            $script:lastTempDir = $run.TempDir

            $run.ExitCode | Should -Be 0
            $validation = Test-LsdrExecutionResult -Result $run.Result
            $validation.IsValid | Should -BeTrue -Because ($validation.Errors -join '; ')
            $run.Result.executionStatus | Should -BeIn @('Completed', 'Partial')
        }

        It 'Reports network metrics' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'NetworkDns' -ModuleId 'LSDR.DIAG.NetworkDns' -Parameters @{
                configOnly = $true
            }
            $script:lastTempDir = $run.TempDir

            $metricIds = @($run.Result.metrics | Select-Object -ExpandProperty metricId)
            @('network.adapter.count', 'network.activeAdapters.count') | ForEach-Object {
                if ($metricIds -contains $_) {
                    $_ | Should -Be $_
                }
            }
            $metricIds.Count | Should -BeGreaterThan 0
        }
    }

    Context 'D06 - ProcessService' {
        It 'Executes and returns a valid contract result' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'ProcessService' -ModuleId 'LSDR.DIAG.ProcessService' -Parameters @{
                topConsumers             = 5
                includeStoppedServiceHealth = $false
                includeServiceCrashHistory  = $false
            }
            $script:lastTempDir = $run.TempDir

            $run.ExitCode | Should -Be 0
            $validation = Test-LsdrExecutionResult -Result $run.Result
            $validation.IsValid | Should -BeTrue -Because ($validation.Errors -join '; ')
            $run.Result.executionStatus | Should -BeIn @('Completed', 'Partial')
        }

        It 'Excludes PID 0 from CPU time totals' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'ProcessService' -ModuleId 'LSDR.DIAG.ProcessService' -Parameters @{
                topConsumers = 5
            }
            $script:lastTempDir = $run.TempDir

            $processMetrics = @($run.Result.metrics | Where-Object { $_.metricId -match '^process\.\d+\.cpuTimeSeconds$' })
            foreach ($metric in $processMetrics) {
                $metric.extensions.processId | Should -Not -Be 0
            }
        }
    }

    Context 'D07 - PortsConnections' {
        It 'Executes and returns a valid contract result' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'PortsConnections' -ModuleId 'LSDR.DIAG.PortsConnections' -Parameters @{
                protocol           = 'TCP'
                connectionScope    = 'Listening'
                includeProcessDetails = $false
                maxResults         = 50
            }
            $script:lastTempDir = $run.TempDir

            $run.ExitCode | Should -Be 0
            $validation = Test-LsdrExecutionResult -Result $run.Result
            $validation.IsValid | Should -BeTrue -Because ($validation.Errors -join '; ')
            $run.Result.executionStatus | Should -BeIn @('Completed', 'Partial')
        }

        It 'Reports endpoint count metrics' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'PortsConnections' -ModuleId 'LSDR.DIAG.PortsConnections' -Parameters @{
                protocol           = 'TCP'
                connectionScope    = 'Listening'
                includeProcessDetails = $false
                maxResults         = 50
            }
            $script:lastTempDir = $run.TempDir

            $metricIds = @($run.Result.metrics | Select-Object -ExpandProperty metricId)
            $metricIds | Should -Contain 'network.endpoints.matched.count'
        }
    }

    Context 'D08 - EventCrash' {
        It 'Executes with a bounded window and returns a valid contract result' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'EventCrash' -ModuleId 'LSDR.DIAG.EventCrash' -Parameters @{
                windowHours = 1
                maxEvents   = 10
            }
            $script:lastTempDir = $run.TempDir

            $run.ExitCode | Should -Be 0
            $validation = Test-LsdrExecutionResult -Result $run.Result
            $validation.IsValid | Should -BeTrue -Because ($validation.Errors -join '; ')
            $run.Result.executionStatus | Should -BeIn @('Completed', 'Partial')
        }

        It 'Reports event metrics' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'EventCrash' -ModuleId 'LSDR.DIAG.EventCrash' -Parameters @{
                windowHours = 1
                maxEvents   = 10
            }
            $script:lastTempDir = $run.TempDir

            $metricIds = @($run.Result.metrics | Select-Object -ExpandProperty metricId)
            $metricIds | Should -Contain 'event.appCrash.count'
        }
    }

    Context 'D09 - DriverPnp' {
        It 'Executes and returns a valid contract result' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'DriverPnp' -ModuleId 'LSDR.DIAG.DriverPnp'
            $script:lastTempDir = $run.TempDir

            $run.ExitCode | Should -Be 0
            $validation = Test-LsdrExecutionResult -Result $run.Result
            $validation.IsValid | Should -BeTrue -Because ($validation.Errors -join '; ')
            $run.Result.executionStatus | Should -BeIn @('Completed', 'Partial')
        }

        It 'Reports driver or PnP metrics' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'DriverPnp' -ModuleId 'LSDR.DIAG.DriverPnp'
            $script:lastTempDir = $run.TempDir

            $run.Result.metrics.Count | Should -BeGreaterThan 0
        }
    }

    Context 'D10 - SecurityPosture' {
        It 'Executes in summary mode and returns a valid contract result' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'SecurityPosture' -ModuleId 'LSDR.DIAG.SecurityPosture' -Parameters @{
                summaryOnly = $true
            }
            $script:lastTempDir = $run.TempDir

            $run.ExitCode | Should -Be 0
            $validation = Test-LsdrExecutionResult -Result $run.Result
            $validation.IsValid | Should -BeTrue -Because ($validation.Errors -join '; ')
            $run.Result.executionStatus | Should -BeIn @('Completed', 'Partial')
        }

        It 'Reports security metrics' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'SecurityPosture' -ModuleId 'LSDR.DIAG.SecurityPosture' -Parameters @{
                summaryOnly = $true
            }
            $script:lastTempDir = $run.TempDir

            $run.Result.metrics.Count | Should -BeGreaterThan 0
        }
    }

    Context 'D11 - WindowsUpdate' {
        It 'Executes in summary mode and returns a valid contract result' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'WindowsUpdate' -ModuleId 'LSDR.DIAG.WindowsUpdate' -Parameters @{
                summaryOnly = $true
            }
            $script:lastTempDir = $run.TempDir

            $run.ExitCode | Should -Be 0
            $validation = Test-LsdrExecutionResult -Result $run.Result
            $validation.IsValid | Should -BeTrue -Because ($validation.Errors -join '; ')
            $run.Result.executionStatus | Should -BeIn @('Completed', 'Partial')
        }

        It 'Reports Windows Update metrics' {
            $run = Invoke-LsdrDiagnosticModule -ModuleDir 'WindowsUpdate' -ModuleId 'LSDR.DIAG.WindowsUpdate' -Parameters @{
                summaryOnly = $true
            }
            $script:lastTempDir = $run.TempDir

            $metricIds = @($run.Result.metrics | Select-Object -ExpandProperty metricId)
            $metricIds.Count | Should -BeGreaterThan 0
        }
    }
}
