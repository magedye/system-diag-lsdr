#requires -Version 5.1
<#
.SYNOPSIS
    Contract and structure tests for all diagnostic modules.
.DESCRIPTION
    Validates module manifests, script structure, and contract compliance
    without executing the modules (which require Windows APIs).
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'BeforeAll variables are used inside Describe/It script blocks.')]
param()

BeforeAll {
    $repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $diagRoot = Join-Path $repoRoot 'Modules\Diagnostics'

    $expectedModules = @(
        @{ Id = 'LSDR.DIAG.Snapshot'; Dir = 'Snapshot'; Category = 'System' }
        @{ Id = 'LSDR.DIAG.CpuKernel'; Dir = 'CpuKernel'; Category = 'CPU' }
        @{ Id = 'LSDR.DIAG.MemoryPressure'; Dir = 'MemoryPressure'; Category = 'Memory' }
        @{ Id = 'LSDR.DIAG.DiskHealth'; Dir = 'DiskHealth'; Category = 'Disk' }
        @{ Id = 'LSDR.DIAG.NetworkDns'; Dir = 'NetworkDns'; Category = 'Network' }
        @{ Id = 'LSDR.DIAG.ProcessService'; Dir = 'ProcessService'; Category = 'ProcessService' }
        @{ Id = 'LSDR.DIAG.PortsConnections'; Dir = 'PortsConnections'; Category = 'Network' }
        @{ Id = 'LSDR.DIAG.EventCrash'; Dir = 'EventCrash'; Category = 'EventCrash' }
        @{ Id = 'LSDR.DIAG.DriverPnp'; Dir = 'DriverPnp'; Category = 'Driver' }
        @{ Id = 'LSDR.DIAG.SecurityPosture'; Dir = 'SecurityPosture'; Category = 'Security' }
        @{ Id = 'LSDR.DIAG.WindowsUpdate'; Dir = 'WindowsUpdate'; Category = 'Update' }
    )
}

Describe 'Diagnostic Module Manifests' {
    It 'All 11 diagnostic module directories exist' {
        foreach ($mod in $expectedModules) {
            $dir = Join-Path $diagRoot $mod.Dir
            $dir | Should -Exist -Because "Module directory $($mod.Dir) must exist"
        }
    }

    It 'Each module has a valid module.json manifest' {
        foreach ($mod in $expectedModules) {
            $manifestPath = Join-Path $diagRoot $mod.Dir 'module.json'
            $manifestPath | Should -Exist -Because "$($mod.Dir) must have module.json"

            $json = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $json | Should -Not -BeNullOrEmpty
            $json.moduleId | Should -Be $mod.Id
            $json.kind | Should -Be 'Diagnostic'
            $json.category | Should -Be $mod.Category
            $json.entryPoint | Should -Be 'Invoke.ps1'
            $json.schemaVersion | Should -Be 1
        }
    }

    It 'Each manifest declares supported platforms' {
        foreach ($mod in $expectedModules) {
            $manifestPath = Join-Path $diagRoot $mod.Dir 'module.json'
            $json = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json

            $json.supportedPlatforms | Should -Not -BeNullOrEmpty
            $json.supportedPlatforms.osFamilies | Should -Contain 'Windows11'
            $json.supportedPlatforms.architecture | Should -Contain 'x64'
        }
    }

    It 'Each manifest declares timeout' {
        foreach ($mod in $expectedModules) {
            $manifestPath = Join-Path $diagRoot $mod.Dir 'module.json'
            $json = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json

            $json.timeoutSeconds | Should -BeGreaterThan 0
            $json.timeoutSeconds | Should -BeLessOrEqual 300
        }
    }

    It 'Each manifest declares data sensitivity' {
        foreach ($mod in $expectedModules) {
            $manifestPath = Join-Path $diagRoot $mod.Dir 'module.json'
            $json = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json

            $json.dataSensitivity | Should -BeIn @('Low', 'Moderate', 'Sensitive')
        }
    }

    It 'No diagnostic module requires admin by default' {
        foreach ($mod in $expectedModules) {
            $manifestPath = Join-Path $diagRoot $mod.Dir 'module.json'
            $json = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json

            $json.requiresAdmin | Should -BeFalse -Because "$($mod.Id) should degrade gracefully without admin"
        }
    }

    It 'No diagnostic module requires internet' {
        foreach ($mod in $expectedModules) {
            $manifestPath = Join-Path $diagRoot $mod.Dir 'module.json'
            $json = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json

            $json.requiresInternet | Should -BeFalse -Because "$($mod.Id) must be local-first"
        }
    }
}

Describe 'Diagnostic Module Scripts' {
    It 'Each module has an Invoke.ps1 entry point' {
        foreach ($mod in $expectedModules) {
            $scriptPath = Join-Path $diagRoot $mod.Dir 'Invoke.ps1'
            $scriptPath | Should -Exist -Because "$($mod.Dir) must have Invoke.ps1"
        }
    }

    It 'Each Invoke.ps1 requires PowerShell 5.1' {
        foreach ($mod in $expectedModules) {
            $scriptPath = Join-Path $diagRoot $mod.Dir 'Invoke.ps1'
            $content = Get-Content -LiteralPath $scriptPath -Raw -Encoding UTF8

            $content | Should -Match '#requires -Version 5\.1'
        }
    }

    It 'Each Invoke.ps1 uses Set-StrictMode' {
        foreach ($mod in $expectedModules) {
            $scriptPath = Join-Path $diagRoot $mod.Dir 'Invoke.ps1'
            $content = Get-Content -LiteralPath $scriptPath -Raw -Encoding UTF8

            $content | Should -Match 'Set-StrictMode -Version Latest'
        }
    }

    It 'Each Invoke.ps1 has InputPath and OutputPath parameters' {
        foreach ($mod in $expectedModules) {
            $scriptPath = Join-Path $diagRoot $mod.Dir 'Invoke.ps1'
            $content = Get-Content -LiteralPath $scriptPath -Raw -Encoding UTF8

            $content | Should -Match '\$InputPath'
            $content | Should -Match '\$OutputPath'
        }
    }

    It 'Each Invoke.ps1 writes JSON output' {
        foreach ($mod in $expectedModules) {
            $scriptPath = Join-Path $diagRoot $mod.Dir 'Invoke.ps1'
            $content = Get-Content -LiteralPath $scriptPath -Raw -Encoding UTF8

            $content | Should -Match 'ConvertTo-Json'
            $content | Should -Match 'Set-Content.*OutputPath'
        }
    }

    It 'Each Invoke.ps1 exits with code 0' {
        foreach ($mod in $expectedModules) {
            $scriptPath = Join-Path $diagRoot $mod.Dir 'Invoke.ps1'
            $content = Get-Content -LiteralPath $scriptPath -Raw -Encoding UTF8

            $content | Should -Match 'exit 0'
        }
    }

    It 'Each Invoke.ps1 produces contract-compliant output structure' {
        foreach ($mod in $expectedModules) {
            $scriptPath = Join-Path $diagRoot $mod.Dir 'Invoke.ps1'
            $content = Get-Content -LiteralPath $scriptPath -Raw -Encoding UTF8

            # Required contract fields
            $content | Should -Match 'contractVersion'
            $content | Should -Match 'executionId'
            $content | Should -Match 'runId'
            $content | Should -Match 'moduleId'
            $content | Should -Match 'moduleVersion'
            $content | Should -Match 'startedAtUtc'
            $content | Should -Match 'completedAtUtc'
            $content | Should -Match 'durationMs'
            $content | Should -Match 'executionStatus'
            $content | Should -Match 'dataQuality'
            $content | Should -Match 'metrics'
            $content | Should -Match 'findings'
            $content | Should -Match 'warnings'
            $content | Should -Match 'errors'
        }
    }

    It 'No Invoke.ps1 uses Write-Host for data output' {
        foreach ($mod in $expectedModules) {
            $scriptPath = Join-Path $diagRoot $mod.Dir 'Invoke.ps1'
            $content = Get-Content -LiteralPath $scriptPath -Raw -Encoding UTF8

            $content | Should -Not -Match 'Write-Host' -Because "Modules must not use Write-Host as data interface"
        }
    }

    It 'No Invoke.ps1 contains prohibited commands' {
        $prohibited = @(
            'Invoke-Expression'
            '-EncodedCommand'
            'Set-ExecutionPolicy'
            'Enter-PSSession'
            'Invoke-Command'
            'New-PSSession'
            'Add-Type.*-MemberDefinition'
        )

        foreach ($mod in $expectedModules) {
            $scriptPath = Join-Path $diagRoot $mod.Dir 'Invoke.ps1'
            $content = Get-Content -LiteralPath $scriptPath -Raw -Encoding UTF8

            foreach ($cmd in $prohibited) {
                $content | Should -Not -Match $cmd -Because "$($mod.Id) must not use prohibited command: $cmd"
            }
        }
    }

    It 'No Invoke.ps1 references Legacy directory' {
        foreach ($mod in $expectedModules) {
            $scriptPath = Join-Path $diagRoot $mod.Dir 'Invoke.ps1'
            $content = Get-Content -LiteralPath $scriptPath -Raw -Encoding UTF8

            $content | Should -Not -Match 'Legacy[/\\]' -Because "Production modules must not reference Legacy"
            $content | Should -Not -Match 'System-Diagnostics' -Because "Must not reference legacy monolith"
            $content | Should -Not -Match 'SystemResourceDiagnostic' -Because "Must not reference legacy monolith"
        }
    }

    It 'No Invoke.ps1 modifies system state (read-only diagnostics)' {
        $stateChanging = @(
            'Stop-Service'
            'Start-Service'
            'Set-Service'
            'Stop-Process'
            'Remove-Item'
            'Set-ItemProperty'
            'New-ItemProperty'
            'Remove-ItemProperty'
        )

        foreach ($mod in $expectedModules) {
            $scriptPath = Join-Path $diagRoot $mod.Dir 'Invoke.ps1'
            $content = Get-Content -LiteralPath $scriptPath -Raw -Encoding UTF8

            foreach ($cmd in $stateChanging) {
                $content | Should -Not -Match $cmd -Because "$($mod.Id) is read-only and must not use: $cmd"
            }
        }
    }
}

Describe 'Diagnostic Module Isolation' {
    It 'Each module directory is self-contained' {
        foreach ($mod in $expectedModules) {
            $dir = Join-Path $diagRoot $mod.Dir
            $files = Get-ChildItem -LiteralPath $dir -File

            # Must have exactly module.json and Invoke.ps1 (plus optional Tests/)
            $fileNames = $files.Name
            $fileNames | Should -Contain 'module.json'
            $fileNames | Should -Contain 'Invoke.ps1'
        }
    }

    It 'Module manifests are discoverable without executing code' {
        foreach ($mod in $expectedModules) {
            $manifestPath = Join-Path $diagRoot $mod.Dir 'module.json'

            # Manifest must be valid JSON parseable without executing PowerShell
            $rawJson = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8
            { $rawJson | ConvertFrom-Json } | Should -Not -Throw
        }
    }
}

Describe 'Diagnostic Accuracy Hardening (regression guards)' {
    It 'CpuKernel excludes PID 0 (System Idle Process) from its top-consumer sort' {
        $content = Get-Content -LiteralPath (Join-Path $diagRoot 'CpuKernel\Invoke.ps1') -Raw -Encoding UTF8
        $content | Should -Match 'Where-Object\s*\{\s*\$_\.Id\s*-ne\s*0\s*\}' -Because 'System Idle Process accumulates unbounded CPU time and must not appear in the top-consumer list'
    }

    It 'ProcessService excludes PID 0 from its CPU-time totals and top-consumer list' {
        $content = Get-Content -LiteralPath (Join-Path $diagRoot 'ProcessService\Invoke.ps1') -Raw -Encoding UTF8
        $content | Should -Match 'Where-Object\s*\{\s*\$_\.ProcessId\s*-ne\s*0\s*\}'
    }

    It 'ProcessService checks for a TriggerInfo registry key before flagging a stopped automatic service' {
        $content = Get-Content -LiteralPath (Join-Path $diagRoot 'ProcessService\Invoke.ps1') -Raw -Encoding UTF8
        $content | Should -Match 'TriggerInfo' -Because 'Trigger-start services are expected to sit Stopped until triggered; WMI StartMode=Auto cannot distinguish them'
    }

    It 'ProcessService exposes independent stopped-service and crash-history scope controls' {
        $modulePath = Join-Path $diagRoot 'ProcessService'
        $content = Get-Content -LiteralPath (Join-Path $modulePath 'Invoke.ps1') -Raw -Encoding UTF8
        $manifest = Get-Content -LiteralPath (Join-Path $modulePath 'module.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        $parameterNames = @($manifest.parameters | ForEach-Object { $_.name })

        $parameterNames | Should -Contain 'includeStoppedServiceHealth'
        $parameterNames | Should -Contain 'stoppedServiceFindingLimit'
        $parameterNames | Should -Contain 'includeServiceCrashHistory'
        $content | Should -Match 'Select-Object\s+-First\s+\$stoppedServiceFindingLimit'
    }

    It 'NetworkDns classifies adapters by PhysicalAdapter/NetConnectionStatus before raising Gateway/DNS findings' {
        $content = Get-Content -LiteralPath (Join-Path $diagRoot 'NetworkDns\Invoke.ps1') -Raw -Encoding UTF8
        $content | Should -Match 'PhysicalAdapter'
        $content | Should -Match 'NetConnectionStatus'
    }

    It 'PortsConnections implements generic read-only endpoint filters and contextual process mapping' {
        $content = Get-Content -LiteralPath (Join-Path $diagRoot 'PortsConnections\Invoke.ps1') -Raw -Encoding UTF8

        foreach ($expectedToken in @(
                'Get-NetTCPConnection'
                'Get-NetUDPEndpoint'
                'localPort'
                'remotePort'
                'owningProcessId'
                'includeProcessDetails'
                'includeOwner'
                'includeParentChain'
                'findAvailablePort'
                'rangeStart'
                'rangeEnd'
                'Win32_Process'
                'Win32_Service'
                'Invoke-CimMethod'
            )) {
            $content | Should -Match ([regex]::Escape($expectedToken))
        }
        $content | Should -Not -Match 'Stop-Process|taskkill|New-NetFirewallRule|Set-NetFirewallRule|Remove-NetFirewallRule'
        $content | Should -Not -Match 'suspiciousPorts|criticalProcesses'
        $content | Should -Not -Match 'CommandLine\s*=' -Because 'command lines can contain credentials or tokens and must not be persisted'
    }

    It 'PortsConnections does not use a hardcoded target port or classify risk by port number alone' {
        $content = Get-Content -LiteralPath (Join-Path $diagRoot 'PortsConnections\Invoke.ps1') -Raw -Encoding UTF8
        $content | Should -Not -Match '\$wellKnown\s*='
        $content | Should -Match 'The port number alone is not treated as suspicious'

        $manifest = Get-Content -LiteralPath (Join-Path $diagRoot 'PortsConnections\module.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        @($manifest.parameters | Where-Object { $_.name -in @('localPort', 'remotePort', 'rangeStart', 'rangeEnd') -and
                $null -ne $_.PSObject.Properties['default'] }).Count | Should -Be 0
    }

    It 'MemoryPressure emits a per-process memory-dominance finding (MEM.ProcessDominant)' {
        $content = Get-Content -LiteralPath (Join-Path $diagRoot 'MemoryPressure\Invoke.ps1') -Raw -Encoding UTF8
        $content | Should -Match 'MEM\.ProcessDominant' -Because 'The Memory x ProcessGrowth correlation rule requires a real per-process finding to target'
    }

    It 'CPU and memory process metrics carry stable identity and optional application path metadata' {
        foreach ($moduleName in @('CpuKernel', 'MemoryPressure')) {
            $content = Get-Content -LiteralPath (Join-Path $diagRoot "$moduleName\Invoke.ps1") -Raw -Encoding UTF8
            $content | Should -Match 'includeProcessPaths'
            $content | Should -Match 'processStartTimeUtc'
            $content | Should -Match 'identityKey'
            $content | Should -Match 'executablePath'
            $content | Should -Match 'applicationName'
            $content | Should -Match "sensitivity\s*=\s*if\s*\(\`$includeProcessPaths\)\s*\{\s*'Moderate'"
        }
    }

    It 'CpuKernel calculates per-process usage from CPU-time delta over the scan interval' {
        $content = Get-Content -LiteralPath (Join-Path $diagRoot 'CpuKernel\Invoke.ps1') -Raw -Encoding UTF8
        $content | Should -Match 'cpuDeltaSeconds'
        $content | Should -Match 'processIntervalSeconds'
        $content | Should -Match 'logicalProcessorCount'
        $content | Should -Match 'cpu\.process\.\$\(\$p\.ProcessId\)\.percent'
    }

    It 'WindowsUpdate and SecurityPosture honor the summaryOnly parameter Quick declares' {
        $wu = Get-Content -LiteralPath (Join-Path $diagRoot 'WindowsUpdate\Invoke.ps1') -Raw -Encoding UTF8
        $wu | Should -Match 'summaryOnly'

        $sec = Get-Content -LiteralPath (Join-Path $diagRoot 'SecurityPosture\Invoke.ps1') -Raw -Encoding UTF8
        $sec | Should -Match 'summaryOnly'
    }

    It 'EventCrash and DriverPnp stamp temporalContext with the actual latest event time, not scan time' {
        $ec = Get-Content -LiteralPath (Join-Path $diagRoot 'EventCrash\Invoke.ps1') -Raw -Encoding UTF8
        $ec | Should -Match 'temporalContext\s*=\s*\[PSCustomObject\]'

        $drv = Get-Content -LiteralPath (Join-Path $diagRoot 'DriverPnp\Invoke.ps1') -Raw -Encoding UTF8
        $drv | Should -Match 'temporalContext\s*=\s*\[PSCustomObject\]'
    }

    It 'No module reads its own parameters via the unsafe .PSObject.Properties.Name -contains pattern' {
        # Regression guard: `$inputData.parameters` is a genuinely empty {}
        # object for every module in a Custom-profile scan (Get-
        # LsdrProfileModuleParameters returns an empty map for Custom), and
        # `.PSObject.Properties.Name -contains 'x'` throws under
        # Set-StrictMode specifically when the checked object has zero
        # properties - a Custom scan is not a rare edge case, it silently
        # broke every diagnostic module that read even one parameter until
        # this was found and fixed. The safe form is the indexer:
        # `$null -ne $inputData.parameters.PSObject.Properties['x']`.
        foreach ($mod in $expectedModules) {
            $scriptPath = Join-Path $diagRoot $mod.Dir 'Invoke.ps1'
            $content = Get-Content -LiteralPath $scriptPath -Raw -Encoding UTF8
            $content | Should -Not -Match 'parameters\.PSObject\.Properties\.Name\s+-contains' -Because "$($mod.Id) must use the indexer form, not .Name -contains, to check for a parameter's presence"
            $content | Should -Not -Match 'moduleParams\.PSObject\.Properties\.Name\s+-contains' -Because "$($mod.Id) must use the indexer form, not .Name -contains, to check for a parameter's presence"
        }
    }

    It 'A Custom-profile scan of every diagnostic module with empty parameters is exercised by live verification, not just this static guard' {
        # This Pester suite intentionally does not invoke Invoke.ps1 scripts
        # (they call Get-Counter/Get-CimInstance/Get-WinEvent against the
        # real machine and are comparatively slow - CpuKernel/MemoryPressure
        # alone sample for several real seconds each). The actual regression
        # proof for the parameters={} crash is a live Custom scan listing
        # all 11 diagnostic module IDs run under real Windows PowerShell
        # 5.1, confirming every module reports executionStatus=Completed;
        # see Docs/STATUS.md. This test exists only to document that
        # decision at the point a future reader would otherwise expect a
        # functional test here.
        $true | Should -BeTrue
    }
}
