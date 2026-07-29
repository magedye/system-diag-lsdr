#requires -Version 5.1
<#
.SYNOPSIS
    Unit tests for DiagnosticsEngine profile/scenario resolution and correlation.
.DESCRIPTION
    Verifies that Profiles/*.json and Scenarios/scenarios.json are the actual
    source of truth (not hardcoded lists), that per-module parameters are
    resolved correctly per profile, and that correlation rules behave.
#>
BeforeAll {
    $corePath = Join-Path $PSScriptRoot '..\..\Core'
    Import-Module (Join-Path $corePath 'DiagnosticsEngine.psm1') -Force
}

Describe 'DiagnosticsEngine Profile Resolution' {
    Context 'Get-LsdrProfileDefinition' {
        It 'Loads Quick, Standard, and Full from Profiles/*.json' {
            foreach ($p in @('Quick', 'Standard', 'Full')) {
                $def = Get-LsdrProfileDefinition -Profile $p
                $def.profileId | Should -Be $p.ToLowerInvariant()
                $def.modules.Count | Should -BeGreaterThan 0
            }
        }
    }

    Context 'Get-LsdrProfileModules' {
        It 'Quick profile excludes PortsConnections and DriverPnp' {
            $modules = Get-LsdrProfileModules -Profile 'Quick'
            $modules | Should -Not -Contain 'LSDR.DIAG.PortsConnections'
            $modules | Should -Not -Contain 'LSDR.DIAG.DriverPnp'
            $modules | Should -Contain 'LSDR.DIAG.CpuKernel'
        }

        It 'Standard and Full both include PortsConnections and DriverPnp' {
            foreach ($p in @('Standard', 'Full')) {
                $modules = Get-LsdrProfileModules -Profile $p
                $modules | Should -Contain 'LSDR.DIAG.PortsConnections'
                $modules | Should -Contain 'LSDR.DIAG.DriverPnp'
            }
        }

        It 'Custom profile returns the caller-supplied module list' {
            $modules = Get-LsdrProfileModules -Profile 'Custom' -CustomModuleIds @('LSDR.DIAG.Snapshot', 'LSDR.DIAG.CpuKernel')
            $modules | Should -Be @('LSDR.DIAG.Snapshot', 'LSDR.DIAG.CpuKernel')
        }

        It 'Custom profile de-duplicates and drops blank module IDs' {
            $modules = Get-LsdrProfileModules -Profile 'Custom' -CustomModuleIds @('LSDR.DIAG.Snapshot', '', 'LSDR.DIAG.CpuKernel', 'LSDR.DIAG.Snapshot', '   ')
            $modules | Should -Be @('LSDR.DIAG.Snapshot', 'LSDR.DIAG.CpuKernel')
        }

        It 'Custom profile with no module IDs returns an empty list rather than throwing' {
            $modules = Get-LsdrProfileModules -Profile 'Custom' -CustomModuleIds @()
            $modules.Count | Should -Be 0
        }

        It 'A scenario overrides the profile module list' {
            $modules = Get-LsdrProfileModules -Profile 'Quick' -Scenario 'HighCpu'
            $modules | Should -Be @('LSDR.DIAG.CpuKernel', 'LSDR.DIAG.ProcessService', 'LSDR.DIAG.EventCrash', 'LSDR.DIAG.DriverPnp')
        }
    }

    Context 'Get-LsdrProfileModuleParameters' {
        It 'Full profile samples CPU for 120 seconds, Quick for 8' {
            $fullParams = Get-LsdrProfileModuleParameters -Profile 'Full'
            $fullParams['LSDR.DIAG.CpuKernel']['sampleSeconds'] | Should -Be 120

            $quickParams = Get-LsdrProfileModuleParameters -Profile 'Quick'
            $quickParams['LSDR.DIAG.CpuKernel']['sampleSeconds'] | Should -Be 8
        }

        It 'Full profile widens the EventCrash window to 30 days, Quick to 24 hours' {
            $fullParams = Get-LsdrProfileModuleParameters -Profile 'Full'
            $fullParams['LSDR.DIAG.EventCrash']['windowDays'] | Should -Be 30

            $quickParams = Get-LsdrProfileModuleParameters -Profile 'Quick'
            $quickParams['LSDR.DIAG.EventCrash']['windowHours'] | Should -Be 24
        }

        It 'Standard and Full differ in CPU/Memory sample duration' {
            $standardParams = Get-LsdrProfileModuleParameters -Profile 'Standard'
            $fullParams = Get-LsdrProfileModuleParameters -Profile 'Full'
            $standardParams['LSDR.DIAG.CpuKernel']['sampleSeconds'] | Should -Be 60
            $fullParams['LSDR.DIAG.CpuKernel']['sampleSeconds'] | Should -Be 120
            $standardParams['LSDR.DIAG.CpuKernel']['sampleSeconds'] | Should -Not -Be $fullParams['LSDR.DIAG.CpuKernel']['sampleSeconds']
        }

        It 'Custom profile returns an empty parameter map' {
            $params = Get-LsdrProfileModuleParameters -Profile 'Custom'
            $params.Count | Should -Be 0
        }

        It 'A scenario borrows Standard per-module parameters' {
            $params = Get-LsdrProfileModuleParameters -Profile 'Quick' -Scenario 'HighCpu'
            $params['LSDR.DIAG.CpuKernel']['sampleSeconds'] | Should -Be 60
        }

        It 'HighCpu suppresses unrelated stopped-service health while retaining service crash history' {
            $params = Get-LsdrProfileModuleParameters -Profile 'Quick' -Scenario 'HighCpu'

            $params['LSDR.DIAG.ProcessService']['includeStoppedServiceHealth'] | Should -BeFalse
            $params['LSDR.DIAG.ProcessService']['includeServiceCrashHistory'] | Should -BeTrue
            $params['LSDR.DIAG.ProcessService']['topConsumers'] | Should -Be 20
        }

        It 'HighMemory suppresses stopped-service health and service crash history' {
            $params = Get-LsdrProfileModuleParameters -Profile 'Quick' -Scenario 'HighMemory'

            $params['LSDR.DIAG.ProcessService']['includeStoppedServiceHealth'] | Should -BeFalse
            $params['LSDR.DIAG.ProcessService']['includeServiceCrashHistory'] | Should -BeFalse
        }

        It 'Merges bounded resource investigation overrides after profile parameters' {
            $overrides = @{
                'LSDR.DIAG.CpuKernel' = @{
                    sampleSeconds       = 17
                    includeProcessPaths = $true
                    topConsumers        = 7
                }
                'LSDR.DIAG.ProcessService' = @{
                    includeProcessPaths         = $true
                    includeStoppedServiceHealth = $true
                }
            }

            $params = Get-LsdrProfileModuleParameters -Profile 'Quick' -Scenario 'HighCpu' `
                -ModuleParameterOverrides $overrides

            $params['LSDR.DIAG.CpuKernel']['sampleSeconds'] | Should -Be 17
            $params['LSDR.DIAG.CpuKernel']['includeProcessPaths'] | Should -BeTrue
            $params['LSDR.DIAG.CpuKernel']['topConsumers'] | Should -Be 7
            $params['LSDR.DIAG.ProcessService']['includeProcessPaths'] | Should -BeTrue
            $params['LSDR.DIAG.ProcessService']['topConsumers'] | Should -Be 20
            $params['LSDR.DIAG.ProcessService']['includeStoppedServiceHealth'] | Should -BeTrue
        }

        It 'Merges parameterized port filters without a default target port' {
            $overrides = @{
                'LSDR.DIAG.PortsConnections' = @{
                    protocol              = 'TCP'
                    connectionScope       = 'All'
                    localPort             = 43210
                    includeProcessDetails = $true
                }
            }

            $params = Get-LsdrProfileModuleParameters -Profile 'Standard' `
                -ModuleParameterOverrides $overrides

            $params['LSDR.DIAG.PortsConnections']['protocol'] | Should -Be 'TCP'
            $params['LSDR.DIAG.PortsConnections']['connectionScope'] | Should -Be 'All'
            $params['LSDR.DIAG.PortsConnections']['localPort'] | Should -Be 43210
            $params['LSDR.DIAG.PortsConnections']['includeProcessDetails'] | Should -BeTrue
        }
    }

    Context 'ConvertTo-LsdrParameterHashtable' {
        It 'Converts a PSCustomObject to a hashtable' {
            $obj = [PSCustomObject]@{ a = 1; b = 'two' }
            $result = ConvertTo-LsdrParameterHashtable -InputObject $obj
            $result | Should -BeOfType [hashtable]
            $result['a'] | Should -Be 1
            $result['b'] | Should -Be 'two'
        }

        It 'Returns an empty hashtable for null input' {
            $result = ConvertTo-LsdrParameterHashtable -InputObject $null
            $result.Count | Should -Be 0
        }
    }
}

Describe 'DiagnosticsEngine Scenario Resolution' {
    Context 'Get-LsdrScenarioDefinitions' {
        It 'Loads all 10 scenarios from Scenarios/scenarios.json' {
            $scenarios = Get-LsdrScenarioDefinitions
            $scenarios.Count | Should -Be 10
        }
    }

    Context 'Get-LsdrScenarioModules' {
        It 'Returns the module list for a known scenario' {
            $modules = Get-LsdrScenarioModules -ScenarioId 'NetworkOrDns'
            $modules | Should -Contain 'LSDR.DIAG.NetworkDns'
            $modules | Should -Contain 'LSDR.DIAG.PortsConnections'
        }

        It 'Returns an empty array for an unknown scenario' {
            $modules = Get-LsdrScenarioModules -ScenarioId 'NotARealScenario'
            $modules.Count | Should -Be 0
        }
    }
}

Describe 'DiagnosticsEngine Correlation Rules' {
    Context 'Invoke-LsdrCorrelation' {
        It 'Does not correlate when fewer than two categories have findings' {
            $findings = @(
                [PSCustomObject]@{ status = 'Finding'; category = 'CPU'; ruleId = 'CPU.High'; moduleId = 'LSDR.DIAG.CpuKernel'; title = 't'; summary = 's'; severity = 'Medium'; targetKey = 'Host' }
            )
            $result = Invoke-LsdrCorrelation -Findings $findings -Metrics @()
            $result.Count | Should -Be 0
        }

        It 'Raises C001 when CPU and a real per-process CPU-dominance finding coexist without kernel evidence' {
            $findings = @(
                [PSCustomObject]@{ status = 'Finding'; category = 'CPU'; ruleId = 'CPU.Total.High'; moduleId = 'LSDR.DIAG.CpuKernel'; title = 'CPU high'; summary = 's'; severity = 'Medium'; targetKey = 'Host' }
                [PSCustomObject]@{ status = 'Finding'; category = 'ProcessService'; ruleId = 'PROC.HighCpu'; moduleId = 'LSDR.DIAG.ProcessService'; title = 'Process heavy'; summary = 's'; severity = 'Medium'; targetKey = 'Host' }
            )
            $result = Invoke-LsdrCorrelation -Findings $findings -Metrics @()
            ($result | Where-Object { $_.ruleId -eq 'C001' }).Count | Should -Be 1
        }

        It 'Does NOT raise C001 when the only ProcessService finding is unrelated to CPU (target-aware)' {
            $findings = @(
                [PSCustomObject]@{ status = 'Finding'; category = 'CPU'; ruleId = 'CPU.Total.High'; moduleId = 'LSDR.DIAG.CpuKernel'; title = 'CPU high'; summary = 's'; severity = 'Medium'; targetKey = 'Host' }
                [PSCustomObject]@{ status = 'Finding'; category = 'ProcessService'; ruleId = 'SVC.AutoStopped'; moduleId = 'LSDR.DIAG.ProcessService'; title = 'Stopped service'; summary = 's'; severity = 'Medium'; targetKey = 'Host' }
            )
            $result = Invoke-LsdrCorrelation -Findings $findings -Metrics @()
            ($result | Where-Object { $_.ruleId -eq 'C001' }).Count | Should -Be 0
        }

        It 'Raises C003 only against a real per-process memory-dominance finding (target-aware)' {
            $unrelated = @(
                [PSCustomObject]@{ status = 'Finding'; category = 'Memory'; ruleId = 'MEM.Pressure.High'; moduleId = 'LSDR.DIAG.MemoryPressure'; title = 'Mem high'; summary = 's'; severity = 'High'; targetKey = 'Host' }
                [PSCustomObject]@{ status = 'Finding'; category = 'ProcessService'; ruleId = 'SVC.CrashLoop'; moduleId = 'LSDR.DIAG.ProcessService'; title = 'Crash loop'; summary = 's'; severity = 'High'; targetKey = 'Host' }
            )
            (Invoke-LsdrCorrelation -Findings $unrelated -Metrics @() | Where-Object { $_.ruleId -eq 'C003' }).Count | Should -Be 0

            $related = @(
                [PSCustomObject]@{ status = 'Finding'; category = 'Memory'; ruleId = 'MEM.Pressure.High'; moduleId = 'LSDR.DIAG.MemoryPressure'; title = 'Mem high'; summary = 's'; severity = 'High'; targetKey = 'Host' }
                [PSCustomObject]@{ status = 'Finding'; category = 'Memory'; ruleId = 'MEM.ProcessDominant'; moduleId = 'LSDR.DIAG.MemoryPressure'; title = 'Process dominant'; summary = 's'; severity = 'Medium'; targetKey = 'proc:1' }
            )
            (Invoke-LsdrCorrelation -Findings $related -Metrics @() | Where-Object { $_.ruleId -eq 'C003' }).Count | Should -Be 1
        }

        It 'Raises C004 only against disk latency, not disk capacity (target-aware)' {
            $capacityOnly = @(
                [PSCustomObject]@{ status = 'Finding'; category = 'Memory'; ruleId = 'MEM.Pressure.High'; moduleId = 'LSDR.DIAG.MemoryPressure'; title = 'Mem high'; summary = 's'; severity = 'High'; targetKey = 'Host' }
                [PSCustomObject]@{ status = 'Finding'; category = 'Disk'; ruleId = 'DISK.Capacity.Medium'; moduleId = 'LSDR.DIAG.DiskHealth'; title = 'Low space'; summary = 's'; severity = 'Medium'; targetKey = 'C:' }
            )
            (Invoke-LsdrCorrelation -Findings $capacityOnly -Metrics @() | Where-Object { $_.ruleId -eq 'C004' }).Count | Should -Be 0

            $latency = @(
                [PSCustomObject]@{ status = 'Finding'; category = 'Memory'; ruleId = 'MEM.Pressure.High'; moduleId = 'LSDR.DIAG.MemoryPressure'; title = 'Mem high'; summary = 's'; severity = 'High'; targetKey = 'Host' }
                [PSCustomObject]@{ status = 'Finding'; category = 'Disk'; ruleId = 'DISK.Latency.High'; moduleId = 'LSDR.DIAG.DiskHealth'; title = 'High latency'; summary = 's'; severity = 'High'; targetKey = 'Host' }
            )
            (Invoke-LsdrCorrelation -Findings $latency -Metrics @() | Where-Object { $_.ruleId -eq 'C004' }).Count | Should -Be 1
        }

        It 'Raises C009 for stopped/crash-looping services but not for an unrelated CPU-hog process finding' {
            $cpuHogOnly = @(
                [PSCustomObject]@{ status = 'Finding'; category = 'Update'; ruleId = 'UPD.FailureCluster'; moduleId = 'LSDR.DIAG.WindowsUpdate'; title = 'Update fail'; summary = 's'; severity = 'Medium'; targetKey = 'Host' }
                [PSCustomObject]@{ status = 'Finding'; category = 'ProcessService'; ruleId = 'PROC.HighCpu'; moduleId = 'LSDR.DIAG.ProcessService'; title = 'CPU hog'; summary = 's'; severity = 'Medium'; targetKey = 'proc:1' }
            )
            (Invoke-LsdrCorrelation -Findings $cpuHogOnly -Metrics @() | Where-Object { $_.ruleId -eq 'C009' }).Count | Should -Be 0

            $serviceFailure = @(
                [PSCustomObject]@{ status = 'Finding'; category = 'Update'; ruleId = 'UPD.FailureCluster'; moduleId = 'LSDR.DIAG.WindowsUpdate'; title = 'Update fail'; summary = 's'; severity = 'Medium'; targetKey = 'Host' }
                [PSCustomObject]@{ status = 'Finding'; category = 'ProcessService'; ruleId = 'SVC.AutoStopped'; moduleId = 'LSDR.DIAG.ProcessService'; title = 'Stopped'; summary = 's'; severity = 'Medium'; targetKey = 'Host' }
            )
            (Invoke-LsdrCorrelation -Findings $serviceFailure -Metrics @() | Where-Object { $_.ruleId -eq 'C009' }).Count | Should -Be 1
        }

        It 'Raises C006 only when network findings span at least two distinct layers' {
            $sameLayer = @(
                [PSCustomObject]@{ status = 'Finding'; category = 'Network'; ruleId = 'NET.DNS.ResolutionFailed'; moduleId = 'LSDR.DIAG.NetworkDns'; title = 'DNS fail 1'; summary = 's'; severity = 'Medium'; targetKey = 'host1' }
                [PSCustomObject]@{ status = 'Finding'; category = 'Network'; ruleId = 'NET.DNS.ResolutionFailed'; moduleId = 'LSDR.DIAG.NetworkDns'; title = 'DNS fail 2'; summary = 's'; severity = 'Medium'; targetKey = 'host2' }
            )
            (Invoke-LsdrCorrelation -Findings $sameLayer -Metrics @() | Where-Object { $_.ruleId -eq 'C006' }).Count | Should -Be 0

            $twoLayers = @(
                [PSCustomObject]@{ status = 'Finding'; category = 'Network'; ruleId = 'NET.Gateway.Missing'; moduleId = 'LSDR.DIAG.NetworkDns'; title = 'No gateway'; summary = 's'; severity = 'Medium'; targetKey = 'nic1' }
                [PSCustomObject]@{ status = 'Finding'; category = 'Network'; ruleId = 'NET.DNS.Missing'; moduleId = 'LSDR.DIAG.NetworkDns'; title = 'No DNS'; summary = 's'; severity = 'Medium'; targetKey = 'nic1' }
            )
            (Invoke-LsdrCorrelation -Findings $twoLayers -Metrics @() | Where-Object { $_.ruleId -eq 'C006' }).Count | Should -Be 1
        }

        It 'Never produces a Confirmed-confidence finding from a single threshold' {
            $findings = @(
                [PSCustomObject]@{ status = 'Finding'; category = 'CPU'; ruleId = 'CPU.High'; moduleId = 'LSDR.DIAG.CpuKernel'; title = 'CPU high'; summary = 's'; severity = 'Medium'; targetKey = 'Host' }
            )
            $result = Invoke-LsdrCorrelation -Findings $findings -Metrics @()
            foreach ($r in $result) {
                $r.confidence | Should -Not -Be 'Confirmed'
            }
        }
    }

    Context 'Time-aware correlation (C007/C008)' {
        It 'Does NOT correlate a crash finding older than the recency window with live CPU pressure' {
            $staleTimestamp = [System.DateTime]::UtcNow.AddDays(-29).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
            $findings = @(
                [PSCustomObject]@{ status = 'Finding'; category = 'EventCrash'; ruleId = 'EVT.BugCheck'; moduleId = 'LSDR.DIAG.EventCrash'; title = 'BSOD'; summary = 's'; severity = 'High'; targetKey = 'Host'; evidence = @(); temporalContext = [PSCustomObject]@{ observedAtUtc = $staleTimestamp } }
                [PSCustomObject]@{ status = 'Finding'; category = 'CPU'; ruleId = 'CPU.Total.High'; moduleId = 'LSDR.DIAG.CpuKernel'; title = 'CPU high'; summary = 's'; severity = 'Medium'; targetKey = 'Host'; evidence = @() }
            )
            $result = Invoke-LsdrCorrelation -Findings $findings -Metrics @()
            ($result | Where-Object { $_.ruleId -eq 'C007' }).Count | Should -Be 0
        }

        It 'Does correlate a recent crash finding with live CPU pressure' {
            $recentTimestamp = [System.DateTime]::UtcNow.AddHours(-2).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
            $findings = @(
                [PSCustomObject]@{ status = 'Finding'; category = 'EventCrash'; ruleId = 'EVT.BugCheck'; moduleId = 'LSDR.DIAG.EventCrash'; title = 'BSOD'; summary = 's'; severity = 'High'; targetKey = 'Host'; evidence = @(); temporalContext = [PSCustomObject]@{ observedAtUtc = $recentTimestamp } }
                [PSCustomObject]@{ status = 'Finding'; category = 'CPU'; ruleId = 'CPU.Total.High'; moduleId = 'LSDR.DIAG.CpuKernel'; title = 'CPU high'; summary = 's'; severity = 'Medium'; targetKey = 'Host'; evidence = @() }
            )
            $result = Invoke-LsdrCorrelation -Findings $findings -Metrics @()
            ($result | Where-Object { $_.ruleId -eq 'C007' }).Count | Should -Be 1
        }

        It 'Fails open (treats as recent) when a finding has no resolvable timestamp' {
            $findings = @(
                [PSCustomObject]@{ status = 'Finding'; category = 'EventCrash'; ruleId = 'EVT.AppCrashCluster'; moduleId = 'LSDR.DIAG.EventCrash'; title = 'Crashes'; summary = 's'; severity = 'Medium'; targetKey = 'Host'; evidence = @() }
                [PSCustomObject]@{ status = 'Finding'; category = 'Driver'; ruleId = 'DRV.ProblemDevice'; moduleId = 'LSDR.DIAG.DriverPnp'; title = 'Bad device'; summary = 's'; severity = 'Medium'; targetKey = 'Host'; evidence = @() }
            )
            $result = Invoke-LsdrCorrelation -Findings $findings -Metrics @()
            ($result | Where-Object { $_.ruleId -eq 'C008' }).Count | Should -Be 1
        }
    }

    Context 'Get-LsdrFindingObservedUtc / Test-LsdrFindingIsRecent' {
        It 'Prefers temporalContext.observedAtUtc over evidence timestamps' {
            $finding = [PSCustomObject]@{
                temporalContext = [PSCustomObject]@{ observedAtUtc = '2026-01-01T00:00:00.000Z' }
                evidence        = @([PSCustomObject]@{ observedAtUtc = '2026-06-01T00:00:00.000Z' })
            }
            $observed = Get-LsdrFindingObservedUtc -Finding $finding
            $observed.ToString('yyyy-MM-dd') | Should -Be '2026-01-01'
        }

        It 'Falls back to the most recent evidence timestamp when temporalContext is absent' {
            $finding = [PSCustomObject]@{
                evidence = @(
                    [PSCustomObject]@{ observedAtUtc = '2026-01-01T00:00:00.000Z' }
                    [PSCustomObject]@{ observedAtUtc = '2026-03-01T00:00:00.000Z' }
                )
            }
            $observed = Get-LsdrFindingObservedUtc -Finding $finding
            $observed.ToString('yyyy-MM-dd') | Should -Be '2026-03-01'
        }

        It 'Returns $null when no timestamp is resolvable' {
            $finding = [PSCustomObject]@{ evidence = @() }
            Get-LsdrFindingObservedUtc -Finding $finding | Should -BeNullOrEmpty
        }

        It 'Does not throw when temporalContext is a completely empty object' {
            # Regression test: `.PSObject.Properties.Name -contains 'x'`
            # throws under Set-StrictMode when the object has zero
            # properties. temporalContext is schema-unconstrained (object or
            # null), so a bare {} is a legitimate value to defend against.
            $finding = [PSCustomObject]@{ temporalContext = [PSCustomObject]@{}; evidence = @() }
            { Get-LsdrFindingObservedUtc -Finding $finding } | Should -Not -Throw
            Get-LsdrFindingObservedUtc -Finding $finding | Should -BeNullOrEmpty
        }
    }
}

Describe 'DiagnosticsEngine Run Status' {
    Context 'Get-LsdrRunStatus' {
        It 'Reports Completed when every module completed cleanly' {
            $results = @(
                [PSCustomObject]@{ executionStatus = 'Completed' }
                [PSCustomObject]@{ executionStatus = 'Completed' }
            )
            Get-LsdrRunStatus -ModuleResults $results | Should -Be 'Completed'
        }

        It 'Reports Partial when some modules failed but not all' {
            $results = @(
                [PSCustomObject]@{ executionStatus = 'Completed' }
                [PSCustomObject]@{ executionStatus = 'Failed' }
            )
            Get-LsdrRunStatus -ModuleResults $results | Should -Be 'Partial'
        }

        It 'Reports Partial when a module timed out' {
            $results = @(
                [PSCustomObject]@{ executionStatus = 'Completed' }
                [PSCustomObject]@{ executionStatus = 'TimedOut' }
            )
            Get-LsdrRunStatus -ModuleResults $results | Should -Be 'Partial'
        }

        It 'Reports Partial when a module is degraded (Partial) even with no outright failures' {
            $results = @(
                [PSCustomObject]@{ executionStatus = 'Completed' }
                [PSCustomObject]@{ executionStatus = 'Partial' }
            )
            Get-LsdrRunStatus -ModuleResults $results | Should -Be 'Partial'
        }

        It 'Reports Failed when every module failed' {
            $results = @(
                [PSCustomObject]@{ executionStatus = 'Failed' }
                [PSCustomObject]@{ executionStatus = 'TimedOut' }
            )
            Get-LsdrRunStatus -ModuleResults $results | Should -Be 'Failed'
        }

        It 'Reports Failed when zero modules ran (never a vacuous Completed)' {
            Get-LsdrRunStatus -ModuleResults @() | Should -Be 'Failed'
        }
    }
}
