#requires -Version 5.1
<#
.SYNOPSIS
    LSDR DiagnosticsEngine - Scan orchestration and correlation.
.DESCRIPTION
    Orchestrates diagnostic scans, normalizes findings, applies the fixed
    correlation rules C001-C010, and computes run status.
#>
Set-StrictMode -Version Latest

function Invoke-LsdrScan {
    <#
    .SYNOPSIS
        Executes a full diagnostic scan with the given profile.
    .PARAMETER RuntimeContext
        The runtime context.
    .PARAMETER Config
        The effective configuration.
    .PARAMETER Profile
        Scan profile: Quick, Standard, Full, or Custom.
    .PARAMETER CustomModuleIds
        Module IDs for Custom profile.
    .PARAMETER Scenario
        Optional scenario ID.
    .PARAMETER ModuleParameterOverrides
        Trusted caller-supplied per-module parameter overrides. The CLI uses
        this only for bounded resource-investigation options such as sample
        duration and optional executable-path collection.
    .OUTPUTS
        PSCustomObject with RunManifest, Findings, Metrics, and ModuleResults.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$RuntimeContext,

        [Parameter(Mandatory)]
        [PSCustomObject]$Config,

        [Parameter(Mandatory)]
        [ValidateSet('Quick', 'Standard', 'Full', 'Custom')]
        [string]$Profile,

        [string[]]$CustomModuleIds = @(),

        [string]$Scenario = $null,

        [hashtable]$ModuleParameterOverrides = @{}
    )

    # Resolve module list from profile
    $moduleIds = Get-LsdrProfileModules -Profile $Profile -CustomModuleIds $CustomModuleIds -Scenario $Scenario
    $moduleParameters = Get-LsdrProfileModuleParameters -Profile $Profile -Scenario $Scenario `
        -ModuleParameterOverrides $ModuleParameterOverrides

    # Hash the effective configuration and the trusted module registry for tamper evidence
    $configurationHash = Get-LsdrConfigHash -Config $Config
    $trustedRegistryHash = Get-LsdrTrustedRegistryHash

    # Create run manifest
    $runManifest = [PSCustomObject]@{
        contractVersion     = '1.0'
        runId               = $RuntimeContext.RunId
        parentRunId         = $null
        productVersion      = $RuntimeContext.ProductVersion
        hostId              = $RuntimeContext.MachineName
        startedAtUtc        = $RuntimeContext.StartedAtUtc
        completedAtUtc      = $null
        mode                = $RuntimeContext.Mode
        isElevated          = $RuntimeContext.IsElevated
        action              = 'Scan'
        profile             = $Profile
        scenario            = $Scenario
        status              = 'Running'
        selectedModules     = $moduleIds
        skippedModules      = @()
        configurationHash   = $configurationHash
        trustedRegistryHash = $trustedRegistryHash
        moduleResultReferences = @()
        summary             = $null
        reportReferences    = @()
    }

    # Execute modules serially with failure containment. @()-wrapped because a
    # single-element array returned through the pipeline unwraps to a bare
    # scalar (e.g. a one-module Custom scan) - and a scalar has no .Count.
    $moduleResults = @(Invoke-LsdrModuleSet -RuntimeContext $RuntimeContext -ModuleIds $moduleIds -Config $Config -ModuleParameters $moduleParameters)

    # Collect all findings and metrics
    $allFindings = [System.Collections.Generic.List[object]]::new()
    $allMetrics = [System.Collections.Generic.List[object]]::new()

    foreach ($result in $moduleResults) {
        if ($result.findings -and $result.findings.Count -gt 0) {
            foreach ($f in $result.findings) {
                $allFindings.Add($f)
            }
        }
        if ($result.metrics -and $result.metrics.Count -gt 0) {
            foreach ($m in $result.metrics) {
                $allMetrics.Add($m)
            }
        }
    }

    # Apply correlation rules
    $correlationFindings = @(Invoke-LsdrCorrelation -Findings $allFindings.ToArray() -Metrics $allMetrics.ToArray())
    foreach ($cf in $correlationFindings) {
        $allFindings.Add($cf)
    }

    # Compute summary
    $severityCounts = @{ Informational = 0; Low = 0; Medium = 0; High = 0; Critical = 0 }
    foreach ($f in $allFindings) {
        if ($f.status -eq 'Finding') {
            $severityCounts[$f.severity]++
        }
    }

    $highestSeverity = 'Informational'
    $severityOrder = @('Informational', 'Low', 'Medium', 'High', 'Critical')
    foreach ($sev in $severityOrder) {
        if ($severityCounts[$sev] -gt 0) { $highestSeverity = $sev }
    }

    $modulesRun = $moduleResults.Count
    $modulesFailed = @($moduleResults | Where-Object { $_.executionStatus -in @('Failed', 'TimedOut') }).Count

    $completedAtUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $runManifest.completedAtUtc = $completedAtUtc
    $runManifest.status = Get-LsdrRunStatus -ModuleResults $moduleResults

    $runManifest.summary = [PSCustomObject]@{
        totalFindings   = @($allFindings | Where-Object { $_.status -eq 'Finding' }).Count
        severityCounts  = $severityCounts
        highestSeverity = $highestSeverity
        modulesRun      = $modulesRun
        modulesFailed   = $modulesFailed
    }

    $recommendedActions = @(Get-LsdrRecommendedActions -Findings $allFindings.ToArray() -RuntimeContext $RuntimeContext -Config $Config)

    return [PSCustomObject]@{
        RunManifest       = $runManifest
        Findings          = $allFindings.ToArray()
        Metrics           = $allMetrics.ToArray()
        ModuleResults     = $moduleResults
        RecommendedActions = $recommendedActions
    }
}

function Get-LsdrRunStatus {
    <#
    .SYNOPSIS
        Computes a run's overall status from its module execution results.
    .DESCRIPTION
        A run must never be reported Completed while it contains errors: zero
        executed modules (e.g. an empty Custom module list) or every module
        failing/timing out makes the run Failed; any failure, timeout, or
        degraded (Partial) module short of that makes the run Partial. Only a
        run where every module completed cleanly is Completed. Matches the
        status enum in Schemas/run-manifest.schema.json.
    .PARAMETER ModuleResults
        Array of module execution result objects (each with an executionStatus).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [object[]]$ModuleResults = @()
    )

    $modulesRun = $ModuleResults.Count
    $modulesFailed = @($ModuleResults | Where-Object { $_.executionStatus -in @('Failed', 'TimedOut') }).Count
    $modulesDegraded = @($ModuleResults | Where-Object { $_.executionStatus -eq 'Partial' }).Count

    if ($modulesRun -eq 0 -or $modulesFailed -ge $modulesRun) {
        return 'Failed'
    }
    if ($modulesFailed -gt 0 -or $modulesDegraded -gt 0) {
        return 'Partial'
    }
    return 'Completed'
}

function Get-LsdrProfileDefinitionPath {
    <#
    .SYNOPSIS
        Returns the path to a profile definition file under Profiles/.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Quick', 'Standard', 'Full')]
        [string]$Profile
    )

    $root = Split-Path $PSScriptRoot -Parent
    return Join-Path $root "Profiles\$($Profile.ToLowerInvariant()).json"
}

function Get-LsdrProfileDefinition {
    <#
    .SYNOPSIS
        Loads and parses a profile definition from Profiles/<profile>.json.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Quick', 'Standard', 'Full')]
        [string]$Profile
    )

    $path = Get-LsdrProfileDefinitionPath -Profile $Profile
    $content = Get-Content -LiteralPath $path -Raw -Encoding UTF8
    return $content | ConvertFrom-Json
}

function Get-LsdrScenarioDefinitionPath {
    <#
    .SYNOPSIS
        Returns the path to the scenario catalog file.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $root = Split-Path $PSScriptRoot -Parent
    return Join-Path $root 'Scenarios\scenarios.json'
}

function Get-LsdrScenarioDefinitions {
    <#
    .SYNOPSIS
        Loads and parses the scenario catalog from Scenarios/scenarios.json.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param()

    $path = Get-LsdrScenarioDefinitionPath
    $content = Get-Content -LiteralPath $path -Raw -Encoding UTF8
    $data = $content | ConvertFrom-Json
    return @($data.scenarios)
}

function ConvertTo-LsdrParameterHashtable {
    <#
    .SYNOPSIS
        Converts a deserialized JSON parameters object into a hashtable.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()]
        [object]$InputObject
    )

    $result = @{}
    if ($null -eq $InputObject) {
        return $result
    }

    foreach ($prop in $InputObject.PSObject.Properties) {
        $result[$prop.Name] = $prop.Value
    }

    return $result
}

function Get-LsdrProfileModules {
    <#
    .SYNOPSIS
        Resolves the module list for a given profile and optional scenario.
    .DESCRIPTION
        Scenario module lists take precedence when a scenario is specified;
        otherwise the module list is read from Profiles/<profile>.json, the
        single source of truth (never hardcoded here).
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Quick', 'Standard', 'Full', 'Custom')]
        [string]$Profile,

        [string[]]$CustomModuleIds = @(),

        [string]$Scenario = $null
    )

    # If scenario is specified, use scenario module list
    if ($Scenario) {
        $scenarioModules = Get-LsdrScenarioModules -ScenarioId $Scenario
        if ($scenarioModules.Count -gt 0) {
            return $scenarioModules
        }
    }

    if ($Profile -eq 'Custom') {
        return @($CustomModuleIds | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    }

    $definition = Get-LsdrProfileDefinition -Profile $Profile
    return @($definition.modules | ForEach-Object { $_.moduleId })
}

function Get-LsdrProfileModuleParameters {
    <#
    .SYNOPSIS
        Resolves the per-module parameter overrides declared by a profile.
    .DESCRIPTION
        A scenario-driven scan borrows Standard's per-module parameters to
        keep sampling windows sensible, then applies any scenario-specific
        module parameters that narrow collection to the selected symptom.
        Trusted caller overrides are merged last. Returns a hashtable keyed
        by moduleId, each value itself a hashtable suitable for
        Invoke-LsdrModule -Parameters.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Quick', 'Standard', 'Full', 'Custom')]
        [string]$Profile,

        [string]$Scenario = $null,

        [hashtable]$ModuleParameterOverrides = @{}
    )

    $paramsByModule = @{}
    $sourceProfile = if ($Scenario) { 'Standard' } else { $Profile }

    if ($sourceProfile -ne 'Custom') {
        $definition = Get-LsdrProfileDefinition -Profile $sourceProfile
        foreach ($entry in $definition.modules) {
            $paramsByModule[$entry.moduleId] = ConvertTo-LsdrParameterHashtable -InputObject $entry.parameters
        }
    }

    if ($Scenario) {
        $scenarioDefinition = Get-LsdrScenarioDefinitions |
            Where-Object { $_.scenarioId -eq $Scenario } |
            Select-Object -First 1
        if ($null -ne $scenarioDefinition -and
            $null -ne $scenarioDefinition.PSObject.Properties['moduleParameters'] -and
            $null -ne $scenarioDefinition.moduleParameters) {
            foreach ($moduleProperty in $scenarioDefinition.moduleParameters.PSObject.Properties) {
                $moduleId = [string]$moduleProperty.Name
                if (-not $paramsByModule.ContainsKey($moduleId)) {
                    $paramsByModule[$moduleId] = @{}
                }
                $scenarioParameters = ConvertTo-LsdrParameterHashtable -InputObject $moduleProperty.Value
                foreach ($parameterName in $scenarioParameters.Keys) {
                    $paramsByModule[$moduleId][$parameterName] = $scenarioParameters[$parameterName]
                }
            }
        }
    }

    foreach ($moduleId in $ModuleParameterOverrides.Keys) {
        if (-not $paramsByModule.ContainsKey($moduleId)) {
            $paramsByModule[$moduleId] = @{}
        }
        foreach ($parameterName in $ModuleParameterOverrides[$moduleId].Keys) {
            $paramsByModule[$moduleId][$parameterName] = $ModuleParameterOverrides[$moduleId][$parameterName]
        }
    }

    return $paramsByModule
}

function Get-LsdrScenarioModules {
    <#
    .SYNOPSIS
        Returns the module list for a symptom scenario, read from Scenarios/scenarios.json.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [string]$ScenarioId
    )

    $scenarios = Get-LsdrScenarioDefinitions
    $match = $scenarios | Where-Object { $_.scenarioId -eq $ScenarioId } | Select-Object -First 1

    if ($null -eq $match) {
        return @()
    }

    return @($match.modules)
}

function Get-LsdrFindingObservedUtc {
    <#
    .SYNOPSIS
        Resolves the timestamp a finding's evidence actually happened at.
    .DESCRIPTION
        Prefers temporalContext.observedAtUtc, then falls back to the most
        recent evidence[].observedAtUtc. Returns $null when neither is
        present/parseable so callers can fail open instead of silently
        excluding findings from modules that only report live/instantaneous
        state (which is most of them).
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [object]$Finding
    )

    $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    $candidates = [System.Collections.Generic.List[datetime]]::new()

    # Indexer access (.Properties[x]), not `.PSObject.Properties.Name
    # -contains` - the latter throws under Set-StrictMode when the object
    # has zero properties (e.g. a bare temporalContext = {}), which the
    # schema permits since temporalContext is unconstrained object|null.
    if (($Finding.PSObject.Properties.Name -contains 'temporalContext') -and $null -ne $Finding.temporalContext) {
        $tc = $Finding.temporalContext
        if (($null -ne $tc.PSObject.Properties['observedAtUtc']) -and $tc.observedAtUtc) {
            $parsed = [datetime]::MinValue
            if ([datetime]::TryParse($tc.observedAtUtc, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
                $candidates.Add($parsed)
            }
        }
    }

    if ($candidates.Count -eq 0 -and $Finding.evidence) {
        foreach ($ev in $Finding.evidence) {
            if (($null -ne $ev.PSObject.Properties['observedAtUtc']) -and $ev.observedAtUtc) {
                $parsed = [datetime]::MinValue
                if ([datetime]::TryParse($ev.observedAtUtc, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
                    $candidates.Add($parsed)
                }
            }
        }
    }

    if ($candidates.Count -eq 0) {
        return $null
    }

    return ($candidates | Measure-Object -Maximum).Maximum
}

function Test-LsdrFindingIsRecent {
    <#
    .SYNOPSIS
        Determines whether a finding's evidence is recent enough to be
        meaningfully correlated with live, in-this-scan evidence.
    .DESCRIPTION
        Findings with no resolvable timestamp fail open (treated as recent),
        since most modules report live state and were never retrofitted with
        temporalContext. This exists specifically to stop wide event-log
        windows (e.g. a 30-day Full-profile crash search) from being paired
        with an unrelated pressure reading captured only just now.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object]$Finding,

        [Parameter(Mandatory)]
        [datetime]$ReferenceUtc,

        [Parameter(Mandatory)]
        [double]$WindowHours
    )

    $observed = Get-LsdrFindingObservedUtc -Finding $Finding
    if ($null -eq $observed) {
        return $true
    }

    return ([Math]::Abs(($ReferenceUtc - $observed).TotalHours) -le $WindowHours)
}

function Invoke-LsdrCorrelation {
    <#
    .SYNOPSIS
        Applies fixed correlation rules C001-C010 to findings and metrics.
    .DESCRIPTION
        A single threshold can never produce a Confirmed conclusion.
        Correlation requires corroborating evidence from multiple sources,
        and that evidence must be target-aware (a specific, causally-plausible
        ruleId - not merely "some finding in the same category exists") and
        time-aware (event-log-sourced findings must fall within
        RecentEvidenceWindowHours of ReferenceUtc to be paired with live
        pressure readings).
    .PARAMETER Findings
        Array of findings from all modules.
    .PARAMETER Metrics
        Array of metrics from all modules.
    .PARAMETER ReferenceUtc
        The "now" instant correlation is evaluated against. Defaults to the
        current UTC time; exposed as a parameter for deterministic testing.
    .PARAMETER RecentEvidenceWindowHours
        How recent an event-log-sourced finding's evidence must be to be
        eligible for crash/driver correlation (C007, C008). Default 72h.
    .OUTPUTS
        Array of correlation findings.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [object[]]$Findings = @(),
        [object[]]$Metrics = @(),
        [datetime]$ReferenceUtc = [System.DateTime]::MinValue,
        [double]$RecentEvidenceWindowHours = 72
    )

    if ($ReferenceUtc -eq [System.DateTime]::MinValue) {
        $ReferenceUtc = [System.DateTime]::UtcNow
    }

    $correlationFindings = [System.Collections.Generic.List[object]]::new()
    $activeFindings = @($Findings | Where-Object { $_.status -eq 'Finding' })

    $cpuFindings = @($activeFindings | Where-Object { $_.category -eq 'CPU' })
    $memoryFindings = @($activeFindings | Where-Object { $_.category -eq 'Memory' })
    $diskFindings = @($activeFindings | Where-Object { $_.category -eq 'Disk' })
    $networkFindings = @($activeFindings | Where-Object { $_.category -eq 'Network' })
    $driverFindings = @($activeFindings | Where-Object { $_.category -eq 'Driver' })
    $updateFindings = @($activeFindings | Where-Object { $_.category -eq 'Update' })
    $securityFindings = @($activeFindings | Where-Object { $_.category -eq 'Security' })
    $crashFindings = @($activeFindings | Where-Object { $_.category -eq 'EventCrash' })
    $recentCrashFindings = @($crashFindings | Where-Object { Test-LsdrFindingIsRecent -Finding $_ -ReferenceUtc $ReferenceUtc -WindowHours $RecentEvidenceWindowHours })

    # Target-aware ProcessService slices: category alone does not imply a
    # causal link (a stopped Spooler service says nothing about a CPU spike).
    $cpuDominantProcessFindings = @($activeFindings | Where-Object { $_.category -eq 'ProcessService' -and $_.ruleId -eq 'PROC.HighCpu' })
    $serviceFailureFindings = @($activeFindings | Where-Object { $_.category -eq 'ProcessService' -and $_.ruleId -in @('SVC.AutoStopped', 'SVC.CrashLoop') })

    # C001: CPU.ProcessSaturation - requires an actual per-process CPU-dominance
    # finding, not merely "some ProcessService finding exists".
    if ($cpuFindings.Count -gt 0 -and $cpuDominantProcessFindings.Count -gt 0) {
        $hasKernel = @($cpuFindings | Where-Object { $_.ruleId -match 'Kernel|DPC|Interrupt' }).Count -gt 0
        if (-not $hasKernel) {
            $correlationFindings.Add((New-LsdrCorrelationFinding `
                    -RuleId 'C001' `
                    -Title 'CPU saturation correlated with process workload' `
                    -Summary 'Sustained CPU pressure correlates with a specific process-level CPU-dominance finding. Kernel/driver time is not the dominant contributor.' `
                    -Severity 'Medium' `
                    -Confidence 'High' `
                    -SourceFindings ($cpuFindings + $cpuDominantProcessFindings)))
        }
    }

    # C002: CPU.KernelDriverPressure
    $kernelCpu = @($cpuFindings | Where-Object { $_.ruleId -match 'Kernel|DPC|Interrupt' })
    if ($kernelCpu.Count -gt 0 -and $driverFindings.Count -gt 0) {
        $correlationFindings.Add((New-LsdrCorrelationFinding `
                -RuleId 'C002' `
                -Title 'Kernel/driver CPU pressure with driver events' `
                -Summary 'Elevated DPC/interrupt time correlates with driver or PnP events, suggesting a driver-related CPU contribution.' `
                -Severity 'High' `
                -Confidence 'High' `
                -SourceFindings ($kernelCpu + $driverFindings)))
    }

    # C003: Memory.ProcessGrowth - requires an actual per-process memory-dominance
    # finding (MEM.ProcessDominant), not any unrelated ProcessService finding.
    $memoryDominantProcessFindings = @($memoryFindings | Where-Object { $_.ruleId -eq 'MEM.ProcessDominant' })
    $otherMemoryPressureFindings = @($memoryFindings | Where-Object { $_.ruleId -ne 'MEM.ProcessDominant' })
    if ($otherMemoryPressureFindings.Count -gt 0 -and $memoryDominantProcessFindings.Count -gt 0) {
        $correlationFindings.Add((New-LsdrCorrelationFinding `
                -RuleId 'C003' `
                -Title 'Memory pressure correlated with process growth' `
                -Summary 'Memory pressure correlates with a specific process dominating working set, suggesting a growing consumer.' `
                -Severity 'Medium' `
                -Confidence 'Medium' `
                -SourceFindings ($otherMemoryPressureFindings + $memoryDominantProcessFindings)))
    }

    # C004: Memory.PagingDiskAmplification - specifically disk latency; low free
    # space does not amplify paging the way I/O latency does.
    $diskLatencyFindings = @($diskFindings | Where-Object { $_.ruleId -match 'Latency' })
    if ($memoryFindings.Count -gt 0 -and $diskLatencyFindings.Count -gt 0) {
        $correlationFindings.Add((New-LsdrCorrelationFinding `
                -RuleId 'C004' `
                -Title 'Memory paging amplified by disk latency' `
                -Summary 'Memory pressure combined with disk latency suggests paging is amplifying performance impact.' `
                -Severity 'High' `
                -Confidence 'High' `
                -SourceFindings ($memoryFindings + $diskLatencyFindings)))
    }

    # C005: Disk.CapacityUpdateImpact
    $diskCapacity = @($diskFindings | Where-Object { $_.ruleId -match 'Capacity|FreeSpace' })
    if ($diskCapacity.Count -gt 0 -and $updateFindings.Count -gt 0) {
        $correlationFindings.Add((New-LsdrCorrelationFinding `
                -RuleId 'C005' `
                -Title 'Low disk capacity impacting Windows Update' `
                -Summary 'Low OS-drive free space correlates with Windows Update failures or pending content.' `
                -Severity 'Medium' `
                -Confidence 'High' `
                -SourceFindings ($diskCapacity + $updateFindings)))
    }

    # C006: Network.LocalVsDnsVsExternal - requires at least two distinct
    # network layers (gateway / DNS / adapter presence), not just two findings
    # that could both be the same layer (e.g. two separate failed DNS lookups).
    $networkLayers = @($networkFindings | ForEach-Object {
            switch -Regex ($_.ruleId) {
                'Gateway' { 'Gateway'; break }
                'DNS' { 'DNS'; break }
                'NoActiveAdapter' { 'Adapter'; break }
                default { 'Other' }
            }
        } | Select-Object -Unique)
    if ($networkLayers.Count -ge 2) {
        $correlationFindings.Add((New-LsdrCorrelationFinding `
                -RuleId 'C006' `
                -Title 'Multiple network layer issues detected' `
                -Summary 'Network findings span multiple layers (interface, DNS, external path). Review each layer independently.' `
                -Severity 'Medium' `
                -Confidence 'Medium' `
                -SourceFindings $networkFindings))
    }

    # C007: Crash.ResourceCorrelation - only recent crash/hang evidence is
    # correlated with live resource pressure; a month-old BSOD is not
    # meaningfully "correlated" with a CPU spike happening right now.
    $resourceFindings = @($activeFindings | Where-Object { $_.category -in @('CPU', 'Memory', 'Disk') })
    if ($recentCrashFindings.Count -gt 0 -and $resourceFindings.Count -gt 0) {
        $correlationFindings.Add((New-LsdrCorrelationFinding `
                -RuleId 'C007' `
                -Title 'Crash/hang events correlate with resource pressure' `
                -Summary "Application crash or hang events within the last $RecentEvidenceWindowHours hours overlap with CPU, memory, or disk pressure evidence." `
                -Severity 'High' `
                -Confidence 'High' `
                -SourceFindings ($recentCrashFindings + $resourceFindings)))
    }

    # C008: Crash.DriverCorrelation - same recency requirement as C007.
    if ($recentCrashFindings.Count -gt 0 -and $driverFindings.Count -gt 0) {
        $correlationFindings.Add((New-LsdrCorrelationFinding `
                -RuleId 'C008' `
                -Title 'Crash/restart events correlate with driver issues' `
                -Summary "Restart or bugcheck events within the last $RecentEvidenceWindowHours hours overlap with driver or PnP events, suggesting a driver-related cause." `
                -Severity 'High' `
                -Confidence 'High' `
                -SourceFindings ($recentCrashFindings + $driverFindings)))
    }

    # C009: Update.ServiceCacheCorrelation - stopped/crash-looping services
    # only; a CPU-dominant process finding has no bearing on Update health.
    if ($updateFindings.Count -gt 0 -and ($serviceFailureFindings.Count -gt 0 -or $diskCapacity.Count -gt 0)) {
        $correlationFindings.Add((New-LsdrCorrelationFinding `
                -RuleId 'C009' `
                -Title 'Update failures correlate with service or capacity issues' `
                -Summary 'Windows Update failures overlap with stopped/crash-looping services or low disk capacity.' `
                -Severity 'Medium' `
                -Confidence 'High' `
                -SourceFindings ($updateFindings + $serviceFailureFindings + $diskCapacity)))
    }

    # C010: Security.ExposureContext - stopped/crash-looping services only
    # (see C009); a busy-but-healthy process is not an "exposure" signal.
    $portFindings = @($networkFindings | Where-Object { $_.ruleId -match 'Port|Listener' })
    if ($securityFindings.Count -gt 0 -and ($portFindings.Count -gt 0 -or $serviceFailureFindings.Count -gt 0)) {
        $correlationFindings.Add((New-LsdrCorrelationFinding `
                -RuleId 'C010' `
                -Title 'Security posture gap with active exposure' `
                -Summary 'A security posture gap is prioritized because an associated listener, service failure, or relevant event exists.' `
                -Severity 'High' `
                -Confidence 'High' `
                -SourceFindings ($securityFindings + $portFindings + $serviceFailureFindings)))
    }

    return $correlationFindings.ToArray()
}

function New-LsdrCorrelationFinding {
    <#
    .SYNOPSIS
        Creates a correlation finding from the LSDR.CORRELATION module.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Factory function returns an in-memory finding object; no system state is changed.')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$RuleId,

        [Parameter(Mandatory)]
        [string]$Title,

        [Parameter(Mandatory)]
        [string]$Summary,

        [Parameter(Mandatory)]
        [ValidateSet('Informational', 'Low', 'Medium', 'High', 'Critical')]
        [string]$Severity,

        [Parameter(Mandatory)]
        [ValidateSet('Low', 'Medium', 'High', 'Confirmed')]
        [string]$Confidence,

        [object[]]$SourceFindings = @()
    )

    $evidence = @()
    foreach ($sf in $SourceFindings) {
        $evidence += [PSCustomObject]@{
            evidenceType = 'CorrelatedFinding'
            source       = $sf.moduleId
            label        = $sf.title
            value        = $sf.ruleId
            unit         = $null
            targetKey    = $sf.targetKey
            observedAtUtc = $null
            summary      = $sf.summary
            sensitivity  = 'Low'
        }
    }

    return [PSCustomObject]@{
        findingId               = [guid]::NewGuid().ToString()
        ruleId                  = $RuleId
        moduleId                = 'LSDR.CORRELATION'
        category                = 'System'
        targetKey               = 'Host'
        status                  = 'Finding'
        severity                = $Severity
        confidence              = $Confidence
        dataQuality             = 'Complete'
        title                   = $Title
        summary                 = $Summary
        evidence                = $evidence
        possibleCauses          = @()
        likelyCause             = $null
        temporalContext         = $null
        recommendation          = 'Review correlated findings for combined impact assessment.'
        suggestedRemediationIds = @()
        references              = @()
    }
}

function Get-LsdrRemediationLinkPath {
    <#
    .SYNOPSIS
        Returns the canonical path to the diagnosis-to-remediation policy.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    return [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\Rules\remediation-links.json'))
}

function Get-LsdrRemediationLinkPolicy {
    <#
    .SYNOPSIS
        Loads the declarative diagnosis-to-remediation link policy.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param()

    $policyPath = Get-LsdrRemediationLinkPath
    if (-not (Test-Path -LiteralPath $policyPath)) {
        throw "Remediation link policy was not found: $policyPath"
    }

    $content = Get-Content -LiteralPath $policyPath -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($content)) {
        throw "Remediation link policy is empty: $policyPath"
    }

    $policy = $content | ConvertFrom-Json
    if ($policy.schemaVersion -ne '1.0' -or $null -eq $policy.links -or $null -eq $policy.remediationVerification) {
        throw "Remediation link policy has an unsupported or incomplete contract: $policyPath"
    }

    return $policy
}

function Resolve-LsdrRecommendationTarget {
    <#
    .SYNOPSIS
        Resolves and validates the exact target declared by a remediation link.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$Link,

        [Parameter(Mandatory)]
        [PSCustomObject]$Finding,

        [Parameter(Mandatory)]
        [PSCustomObject]$Config
    )

    $target = $null
    switch ($Link.targetStrategy) {
        'FindingTarget' { $target = [string]$Finding.targetKey }
        'Fixed' { $target = [string]$Link.fixedTarget }
        'None' { $target = $null }
        default {
            return [PSCustomObject]@{
                IsValid = $false
                Target  = $null
                Reason  = "Unsupported target strategy '$($Link.targetStrategy)'."
            }
        }
    }

    switch ($Link.targetValidation) {
        'Guid' {
            $parsedGuid = [guid]::Empty
            if ([string]::IsNullOrWhiteSpace($target) -or -not [guid]::TryParse($target, [ref]$parsedGuid)) {
                return [PSCustomObject]@{
                    IsValid = $false
                    Target  = $target
                    Reason  = 'The diagnostic result does not contain an exact interface GUID. Rerun the current Network Path and DNS module before remediation.'
                }
            }
        }
        'AllowlistedService' {
            $allowedServices = @($Config.remediation.allowedServices)
            if ([string]::IsNullOrWhiteSpace($target) -or $target -notin $allowedServices) {
                return [PSCustomObject]@{
                    IsValid = $false
                    Target  = $target
                    Reason  = "The affected service is not an exact member of the configured allowlist ($($allowedServices -join ', '))."
                }
            }
        }
        'None' {
            # No target validation is required for this fixed-scope action.
        }
        default {
            return [PSCustomObject]@{
                IsValid = $false
                Target  = $target
                Reason  = "Unsupported target validation '$($Link.targetValidation)'."
            }
        }
    }

    return [PSCustomObject]@{
        IsValid = $true
        Target  = $target
        Reason  = ''
    }
}

function Get-LsdrRecommendedActions {
    <#
    .SYNOPSIS
        Converts active findings into safe remediation choices or guidance.
    .DESCRIPTION
        Only links declared in Rules/remediation-links.json can become
        executable recommendations. Each remediation is resolved through the
        trusted module registry and receives an explicit availability state.
        Findings without an approved atomic remediation remain guidance.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [object[]]$Findings = @(),

        [Parameter(Mandatory)]
        [PSCustomObject]$RuntimeContext,

        [Parameter(Mandatory)]
        [PSCustomObject]$Config
    )

    $policy = Get-LsdrRemediationLinkPolicy
    $recommendations = [System.Collections.Generic.List[object]]::new()
    $activeFindings = @($Findings | Where-Object { $_.status -eq 'Finding' })

    foreach ($finding in $activeFindings) {
        $links = @($policy.links | Where-Object { $_.findingRuleId -eq $finding.ruleId } | Sort-Object priority)

        if ($links.Count -eq 0) {
            if (-not [string]::IsNullOrWhiteSpace([string]$finding.recommendation)) {
                $recommendations.Add([PSCustomObject]@{
                        recommendationId     = "GUIDANCE.$($finding.findingId)"
                        kind                 = 'Guidance'
                        priority             = 100
                        findingId            = $finding.findingId
                        findingRuleId        = $finding.ruleId
                        findingTitle         = $finding.title
                        findingSummary       = $finding.summary
                        remediationId        = $null
                        remediationName      = $null
                        target               = $finding.targetKey
                        riskLevel            = 'None'
                        requiresAdmin         = $false
                        estimatedDurationSeconds = 0
                        restartRequired      = 'Never'
                        reversibility        = 'None'
                        simulationMode       = 'Described'
                        availability         = 'Guidance'
                        canPreview           = $false
                        canExecute           = $false
                        blockedReason        = ''
                        rationale            = $finding.recommendation
                        declaredChanges      = @()
                        verification         = 'Rerun the relevant diagnostic module after taking the manual action.'
                        verificationModuleIds = @($finding.moduleId | Where-Object { $_ -ne 'LSDR.CORRELATION' })
                    })
            }
            continue
        }

        foreach ($link in $links) {
            $registration = $null
            try {
                $registration = Get-LsdrModuleById -ModuleId $link.remediationId
            }
            catch {
                $recommendations.Add([PSCustomObject]@{
                        recommendationId     = $link.recommendationId
                        kind                 = 'Remediation'
                        priority             = [int]$link.priority
                        findingId            = $finding.findingId
                        findingRuleId        = $finding.ruleId
                        findingTitle         = $finding.title
                        findingSummary       = $finding.summary
                        remediationId        = $link.remediationId
                        remediationName      = $link.remediationId
                        target               = $null
                        riskLevel            = 'Unknown'
                        requiresAdmin         = $false
                        estimatedDurationSeconds = 0
                        restartRequired      = 'Unknown'
                        reversibility        = 'Unknown'
                        simulationMode       = 'Unknown'
                        availability         = 'Unavailable'
                        canPreview           = $false
                        canExecute           = $false
                        blockedReason        = 'The linked remediation is not present in the trusted module registry.'
                        rationale            = $link.rationale
                        declaredChanges      = @()
                        verification         = $link.verification
                        verificationModuleIds = @($link.verificationModuleIds)
                    })
                continue
            }

            if ($registration.Kind -ne 'Remediation') {
                continue
            }

            $manifest = $registration.Manifest
            $targetResult = Resolve-LsdrRecommendationTarget -Link $link -Finding $finding -Config $Config
            $availability = 'Available'
            $blockedReason = ''

            if (-not $targetResult.IsValid) {
                $availability = 'Unavailable'
                $blockedReason = $targetResult.Reason
            }
            elseif ($RuntimeContext.Mode -eq 'ReadOnly') {
                $availability = 'PreviewOnly'
                $blockedReason = 'Switch to Operator or Developer mode after reviewing the preview to execute this action.'
            }
            elseif ($manifest.requiresAdmin -and -not $RuntimeContext.IsElevated) {
                $availability = 'RequiresElevation'
                $blockedReason = 'Administrator elevation is required at the execution boundary.'
            }

            $declaredChanges = @($manifest.declaredChanges | ForEach-Object { $_.description })
            $recommendations.Add([PSCustomObject]@{
                    recommendationId     = $link.recommendationId
                    kind                 = 'Remediation'
                    priority             = [int]$link.priority
                    findingId            = $finding.findingId
                    findingRuleId        = $finding.ruleId
                    findingTitle         = $finding.title
                    findingSummary       = $finding.summary
                    remediationId        = $manifest.remediationId
                    remediationName      = $manifest.displayName
                    target               = $targetResult.Target
                    riskLevel            = $manifest.riskLevel
                    requiresAdmin         = [bool]$manifest.requiresAdmin
                    estimatedDurationSeconds = [int]$manifest.estimatedDurationSeconds
                    restartRequired      = $manifest.requiresRestart
                    reversibility        = $manifest.reversibility
                    simulationMode       = $manifest.simulationMode
                    availability         = $availability
                    canPreview           = $true
                    canExecute           = ($availability -eq 'Available')
                    blockedReason        = $blockedReason
                    rationale            = $link.rationale
                    declaredChanges      = $declaredChanges
                    verification         = $link.verification
                    verificationModuleIds = @($link.verificationModuleIds)
                })
        }
    }

    return $recommendations.ToArray()
}

function Get-LsdrRemediationVerificationModuleIds {
    <#
    .SYNOPSIS
        Returns the diagnostic modules used for post-remediation verification.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [string]$RemediationId
    )

    $policy = Get-LsdrRemediationLinkPolicy
    $moduleIds = @($policy.remediationVerification |
        Where-Object { $_.remediationId -eq $RemediationId } |
        ForEach-Object { $_.moduleIds } |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        Select-Object -Unique)

    return @($moduleIds | Select-Object -Unique)
}

Export-ModuleMember -Function @(
    'Invoke-LsdrScan'
    'Get-LsdrRunStatus'
    'Get-LsdrProfileDefinitionPath'
    'Get-LsdrProfileDefinition'
    'Get-LsdrScenarioDefinitionPath'
    'Get-LsdrScenarioDefinitions'
    'ConvertTo-LsdrParameterHashtable'
    'Get-LsdrProfileModules'
    'Get-LsdrProfileModuleParameters'
    'Get-LsdrScenarioModules'
    'Get-LsdrFindingObservedUtc'
    'Test-LsdrFindingIsRecent'
    'Invoke-LsdrCorrelation'
    'Get-LsdrRemediationLinkPath'
    'Get-LsdrRemediationLinkPolicy'
    'Resolve-LsdrRecommendationTarget'
    'Get-LsdrRecommendedActions'
    'Get-LsdrRemediationVerificationModuleIds'
)
