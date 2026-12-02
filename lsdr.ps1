#requires -Version 5.1
<#
.SYNOPSIS
    LSDR Toolkit - Local System Diagnostic and Remediation.
.DESCRIPTION
    Thin entry point that parses parameters, imports trusted Core modules,
    creates the runtime context, and dispatches the selected action.
    Contains no diagnostic or remediation logic.
.PARAMETER Action
    The action to perform.
.PARAMETER Profile
    Scan profile: Quick, Standard, Full, or Custom.
.PARAMETER Scenario
    Symptom scenario ID.
.PARAMETER Mode
    Operating mode: ReadOnly, Operator, or Developer.
.PARAMETER DataPath
    Override for the data root path.
.PARAMETER ModuleIds
    Module IDs for Custom scan.
.PARAMETER IncludeProcessPaths
    Includes executable paths and application metadata in CPU, memory, and
    process diagnostics. Paths are stored locally as Moderate-sensitivity data.
.PARAMETER ResourceSampleSeconds
    Overrides the CPU and memory sampling duration for a bounded resource
    investigation. Valid range is 5 through 120 seconds.
.PARAMETER ResourceTopConsumers
    Controls how many CPU or memory process rows are collected and displayed.
    Valid range is 5 through 30.
.PARAMETER StoppedServiceFindingLimit
    Controls the maximum number of individual stopped-service findings. A
    value of 0 keeps only the aggregate service metric.
.PARAMETER IncludeStoppedServiceHealth
    Explicitly includes stopped automatic service health in a scenario that
    normally suppresses it, such as HighCpu or HighMemory.
.PARAMETER PortProtocol
    Protocol included in a parameterized local endpoint query: TCP, UDP, or Both.
.PARAMETER PortConnectionScope
    TCP connection scope: Listening, Established, or All.
.PARAMETER LocalPortFilter
    Optional user-supplied local port filter. No default target port is used.
.PARAMETER RemotePortFilter
    Optional user-supplied remote TCP port filter.
.PARAMETER PortProcessId
    Optional owning-process ID filter.
.PARAMETER IncludePortProcessDetails
    Includes application names, executable paths, services, and process identity.
.PARAMETER IncludePortOwner
    Includes the process owner where Windows permits access.
.PARAMETER IncludePortParentChain
    Includes a bounded parent-process chain.
.PARAMETER FindAvailablePort
    Finds the first currently unused local port inside the explicit range
    supplied by PortRangeStart and PortRangeEnd. Does not reserve the port.
.PARAMETER RemediationId
    Remediation module ID for Remediate action.
.PARAMETER Target
    Explicit target for remediation.
.PARAMETER ApproveRisk
    Risk level approval for non-interactive remediation.
.PARAMETER ReportFormat
    Report format: Console, Json, Text, Html.
.PARAMETER ConsoleView
    Console report shape: Summary or Detailed. This changes display only;
    complete findings and recommendations remain stored.
.PARAMETER ConsoleFindingLimit
    Optional number of findings displayed in a Detailed console report.
.PARAMETER ConsoleRecommendationLimit
    Optional number of recommendations displayed in a Detailed console report.
.PARAMETER WhatIf
    Preview remediation without executing.
.PARAMETER Force
    Legacy alias for non-interactive remediation execution.
.PARAMETER NonInteractive
    Disables prompts. A non-interactive remediation requires the exact
    remediation ID, matching -ApproveRisk, and an explicit target for
    Medium-risk actions.
.PARAMETER Guided
    For -Action Scan: interactively walk through profile/scenario and mode
    selection instead of requiring -Profile/-Scenario/-Mode up front.
.PARAMETER RunId
    Selects a specific run for Baseline/Report (default: most recent run).
.PARAMETER BaselineName
    Name for Baseline action, or the baseline to compare against for Compare.
.PARAMETER SourceRunId
    Diagnostic run that produced the finding associated with a remediation.
.PARAMETER FindingId
    Exact source finding occurrence used for targeted post-remediation
    verification.
.EXAMPLE
    .\lsdr.ps1 -Action Doctor
.EXAMPLE
    .\lsdr.ps1 -Action Scan -Profile Quick -Mode ReadOnly
.EXAMPLE
    .\lsdr.ps1 -Action Scan -Guided
.EXAMPLE
    .\lsdr.ps1 -Action Scenario -Scenario SlowComputer
.EXAMPLE
    .\lsdr.ps1 -Action Remediate -RemediationId LSDR.REM.ClearDnsCache -WhatIf
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'lsdr.ps1 is the CLI entry point / interaction layer, not business logic')]
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Doctor', 'Scan', 'Scenario', 'Remediate', 'Compare', 'Baseline', 'Report', 'Modules', 'History', 'Maintenance')]
    [string]$Action = $null,

    [ValidateSet('Quick', 'Standard', 'Full', 'Custom')]
    [string]$Profile = 'Quick',

    [string]$Scenario = $null,

    [ValidateSet('ReadOnly', 'Operator', 'Developer')]
    [string]$Mode = 'ReadOnly',

    [string]$DataPath = $null,

    [string[]]$ModuleIds = @(),

    [switch]$IncludeProcessPaths,

    [ValidateRange(5, 120)]
    [Nullable[int]]$ResourceSampleSeconds = $null,

    [ValidateRange(5, 30)]
    [Nullable[int]]$ResourceTopConsumers = $null,

    [ValidateRange(0, 100)]
    [Nullable[int]]$StoppedServiceFindingLimit = $null,

    [switch]$IncludeStoppedServiceHealth,

    [ValidateSet('TCP', 'UDP', 'Both')]
    [string]$PortProtocol = 'Both',

    [ValidateSet('Listening', 'Established', 'All')]
    [string]$PortConnectionScope = 'Listening',

    [ValidateRange(1, 65535)]
    [Nullable[int]]$LocalPortFilter = $null,

    [ValidateRange(1, 65535)]
    [Nullable[int]]$RemotePortFilter = $null,

    [ValidateRange(0, 2147483647)]
    [Nullable[int]]$PortProcessId = $null,

    [switch]$IncludePortProcessDetails,

    [switch]$IncludePortOwner,

    [switch]$IncludePortParentChain,

    [ValidateRange(1, 8)]
    [int]$PortParentDepth = 3,

    [ValidateRange(1, 2000)]
    [int]$PortMaxResults = 500,

    [switch]$FindAvailablePort,

    [ValidateRange(1, 65535)]
    [Nullable[int]]$PortRangeStart = $null,

    [ValidateRange(1, 65535)]
    [Nullable[int]]$PortRangeEnd = $null,

    [string]$RemediationId = $null,

    [string]$Target = $null,

    [ValidateSet('Low', 'Medium')]
    [string]$ApproveRisk = $null,

    [ValidateSet('Console', 'Json', 'Text', 'Html')]
    [string]$ReportFormat = 'Console',

    [ValidateSet('Summary', 'Detailed')]
    [string]$ConsoleView = 'Detailed',

    [ValidateRange(1, 500)]
    [Nullable[int]]$ConsoleFindingLimit = $null,

    [ValidateRange(1, 500)]
    [Nullable[int]]$ConsoleRecommendationLimit = $null,

    [switch]$Force,

    [switch]$NonInteractive,

    [switch]$Guided,

    [string]$RunId = $null,

    [string]$BaselineName = $null,

    [string]$SourceRunId = $null,

    [string]$FindingId = $null
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The entry point uses -WhatIf specifically as the remediation-preview signal.
# Capture it, then clear the ambient preference so Core can still create the
# runtime/audit/result files that prove a preview occurred. The preference is
# reintroduced only on Invoke-LsdrRemediation below.
$lsdrPreviewRequested = [bool]$WhatIfPreference
$WhatIfPreference = $false

# Import Core modules
$corePath = Join-Path $PSScriptRoot 'Core'
$coreModules = @('Contracts', 'Bootstrap', 'Config', 'Security', 'Storage', 'Audit', 'ModuleRegistry', 'ModuleRunner', 'DiagnosticsEngine', 'RemediationEngine', 'Reporting', 'Comparison', 'UI')

foreach ($mod in $coreModules) {
    $modPath = Join-Path $corePath "$mod.psm1"
    if (Test-Path -LiteralPath $modPath) {
        Import-Module -Name $modPath -Force -DisableNameChecking
    }
    else {
        Write-Error "Core module not found: $modPath"
        exit 1
    }
}

function Get-LsdrCliDataRoot {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [string]$OverridePath = $null
    )

    if (-not [string]::IsNullOrWhiteSpace($OverridePath)) {
        return [System.IO.Path]::GetFullPath([System.Environment]::ExpandEnvironmentVariables($OverridePath))
    }
    return [System.IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'LSDR'))
}

function Select-LsdrStoredRun {
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [string]$DataRoot,

        [string]$Title = 'Select a stored diagnostic run'
    )

    $runs = @(Get-LsdrRunHistory -DataRoot $DataRoot -MaxResults 20)
    if ($runs.Count -eq 0) {
        Write-Host '  No stored diagnostic runs were found. Run a scan first.' -ForegroundColor Yellow
        return $null
    }

    $labels = @($runs | ForEach-Object {
            "$($_.startedAtUtc) | $($_.profile) | $($_.status) | $($_.runId)"
        })
    $selection = Show-LsdrMenu -Title $Title -Options $labels
    if ($selection -eq -1) {
        return $null
    }
    return $runs[$selection]
}

function Get-LsdrStoredScanResult {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$StoredRun,

        [Parameter(Mandatory)]
        [string]$DataRoot,

        [Parameter(Mandatory)]
        [ValidateSet('ReadOnly', 'Operator', 'Developer')]
        [string]$ViewMode
    )

    $findings = @(Read-LsdrJsonFile -Path (Join-Path $StoredRun.runDirectory 'findings.json'))
    $metrics = @(Read-LsdrJsonFile -Path (Join-Path $StoredRun.runDirectory 'metrics.json'))
    $config = Get-LsdrEffectiveConfig -DataRoot $DataRoot
    $viewContext = [PSCustomObject]@{
        Mode       = $ViewMode
        IsElevated = (Test-LsdrElevation)
    }
    $recommendations = @(Get-LsdrRecommendedActions -Findings $findings -RuntimeContext $viewContext -Config $config)

    return [PSCustomObject]@{
        RunManifest       = $StoredRun
        Findings          = $findings
        Metrics           = $metrics
        RecommendedActions = $recommendations
    }
}

function Invoke-LsdrRemediationCenter {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('ReadOnly', 'Operator', 'Developer')]
        [string]$CenterMode,

        [Parameter(Mandatory)]
        [string]$DataRoot,

        [AllowNull()]
        [PSCustomObject]$StoredRun = $null
    )

    $storedRun = $StoredRun
    if ($null -eq $storedRun) {
        $storedRun = Select-LsdrStoredRun -DataRoot $DataRoot -Title 'Select the diagnostic run that contains the finding'
    }
    if ($null -eq $storedRun) {
        return
    }

    $scanResult = Get-LsdrStoredScanResult -StoredRun $storedRun -DataRoot $DataRoot -ViewMode $CenterMode
    Show-LsdrFindings -Findings $scanResult.Findings
    Show-LsdrRecommendations -Recommendations $scanResult.RecommendedActions

    $selected = Select-LsdrRemediationRecommendation -Recommendations $scanResult.RecommendedActions
    if ($null -eq $selected) {
        Write-Host '  No remediation selected.' -ForegroundColor Yellow
        return
    }

    Show-LsdrRecommendationDetails -Recommendation $selected
    $previewParams = @{
        Action        = 'Remediate'
        Mode          = $CenterMode
        DataPath      = $DataRoot
        RemediationId = $selected.remediationId
        SourceRunId   = $storedRun.runId
        FindingId     = $selected.findingId
        WhatIf        = $true
    }
    if (-not [string]::IsNullOrWhiteSpace([string]$selected.target)) {
        $previewParams.Target = $selected.target
    }
    & $PSCommandPath @previewParams

    if (-not $selected.canExecute) {
        Write-Host "  Execution is not currently available: $($selected.blockedReason)" -ForegroundColor Yellow
        if ($selected.availability -eq 'PreviewOnly') {
            Write-Host '  Relaunch the TUI with -Mode Operator after reviewing the action.' -ForegroundColor DarkCyan
        }
        return
    }

    if (-not (Confirm-LsdrAction -Message 'Continue to the exact approval screen for this one remediation?')) {
        return
    }

    $executeParams = @{
        Action        = 'Remediate'
        Mode          = $CenterMode
        DataPath      = $DataRoot
        RemediationId = $selected.remediationId
        SourceRunId   = $storedRun.runId
        FindingId     = $selected.findingId
    }
    if (-not [string]::IsNullOrWhiteSpace([string]$selected.target)) {
        $executeParams.Target = $selected.target
    }
    & $PSCommandPath @executeParams
}

function Show-LsdrResourceProcessResults {
    <#
    .SYNOPSIS
        Displays the process/application/path detail captured by a resource scan.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$ScanResult,

        [Parameter(Mandatory)]
        [ValidateSet('CPU', 'Memory')]
        [string]$Resource
    )

    $metrics = @($ScanResult.Metrics)
    Write-Host ''
    Write-Host "  $Resource Resource Summary" -ForegroundColor Cyan
    Write-Host '  -----------------------' -ForegroundColor DarkGray

    if ($Resource -eq 'CPU') {
        $averageMetric = @($metrics | Where-Object { $_.metricId -eq 'cpu.total.avg.percent' } | Select-Object -First 1)
        $maximumMetric = @($metrics | Where-Object { $_.metricId -eq 'cpu.total.max.percent' } | Select-Object -First 1)
        if ($averageMetric.Count -gt 0) {
            Write-Host "  Average total CPU: $($averageMetric[0].value)%"
        }
        if ($maximumMetric.Count -gt 0) {
            Write-Host "  Maximum total CPU: $($maximumMetric[0].value)%"
        }
        $processMetrics = @($metrics |
            Where-Object { $_.metricId -match '^cpu\.process\.\d+\.percent$' } |
            Sort-Object { [double]$_.value } -Descending)
        $usageLabel = 'CPU'
    }
    else {
        $availableMetric = @($metrics | Where-Object { $_.metricId -eq 'memory.available.percent' } | Select-Object -First 1)
        $commitMetric = @($metrics | Where-Object { $_.metricId -eq 'memory.commit.percent' } | Select-Object -First 1)
        if ($availableMetric.Count -gt 0) {
            Write-Host "  Available memory: $($availableMetric[0].value)%"
        }
        if ($commitMetric.Count -gt 0) {
            Write-Host "  Commit charge: $($commitMetric[0].value)%"
        }
        $processMetrics = @($metrics |
            Where-Object { $_.metricId -match '^memory\.process\.\d+\.mb$' } |
            Sort-Object { [double]$_.value } -Descending)
        $usageLabel = 'RAM'
    }

    Write-Host ''
    Write-Host "  Top $usageLabel Consumers" -ForegroundColor Yellow
    if ($processMetrics.Count -eq 0) {
        Write-Host '  Process detail is unavailable for this run. Review the module warnings/errors in the report.' -ForegroundColor Yellow
        return
    }

    $rank = 1
    foreach ($metric in $processMetrics) {
        if ($null -eq $metric.PSObject.Properties['extensions']) {
            continue
        }
        $details = $metric.extensions
        $processId = if ($null -ne $details.PSObject.Properties['processId']) { [string]$details.processId } else { 'Unavailable' }
        $processName = if ($null -ne $details.PSObject.Properties['processName']) { [string]$details.processName } else { 'Unavailable' }
        $applicationName = if ($null -ne $details.PSObject.Properties['applicationName']) { [string]$details.applicationName } else { $processName }
        $processStartTimeUtc = if ($null -ne $details.PSObject.Properties['processStartTimeUtc']) { [string]$details.processStartTimeUtc } else { 'Unavailable' }
        $executablePath = if ($null -ne $details.PSObject.Properties['executablePath'] -and
            -not [string]::IsNullOrWhiteSpace([string]$details.executablePath)) {
            [string]$details.executablePath
        }
        else {
            'Unavailable (protected, exited, or access denied)'
        }

        Write-Host ''
        Write-Host "  [$rank] $applicationName" -ForegroundColor White
        Write-Host "      Usage: $($metric.value) $($metric.unit) | Process: $processName | PID: $processId"
        Write-Host "      Started (UTC): $processStartTimeUtc" -ForegroundColor DarkGray
        Write-Host "      Path: $executablePath" -ForegroundColor DarkGray
        $rank++
    }

    Write-Host ''
    Write-Host '  Safe Manual Handling Options' -ForegroundColor Yellow
    if ($Resource -eq 'CPU') {
        Write-Host '    - Confirm persistence with a longer sample before acting.'
        Write-Host '    - For a known user application, save work and close or restart it from its own UI.'
        Write-Host '    - Review that application''s background/startup settings and use its approved update or repair path.'
        Write-Host '    - For kernel, driver, protected, or unknown processes, keep the process running and review correlated driver/security evidence.'
    }
    else {
        Write-Host '    - Repeat the same-duration scan to distinguish sustained growth from a temporary workload.'
        Write-Host '    - For a known user application, save work and close unused documents, tabs, or the application from its own UI.'
        Write-Host '    - Use the application''s approved update or repair path if memory use continues to grow.'
        Write-Host '    - Do not terminate protected or unknown processes; review correlated paging, disk, event, and security evidence.'
    }
    Write-Host '    - Rerun this investigation after any manual action to verify the result.' -ForegroundColor DarkCyan
}

function Invoke-LsdrResourceInvestigationWorkflow {
    <#
    .SYNOPSIS
        Runs the CPU or memory favorite with bounded depth and follow-up choices.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('CPU', 'Memory')]
        [string]$Resource,

        [Parameter(Mandatory)]
        [ValidateSet('ReadOnly', 'Operator', 'Developer')]
        [string]$InvestigationMode,

        [Parameter(Mandatory)]
        [string]$DataRoot
    )

    $scenarioId = if ($Resource -eq 'CPU') { 'HighCpu' } else { 'HighMemory' }
    while ($true) {
        $selection = Show-LsdrMenu -Title "$Resource Usage, Applications, and Paths" -Options @(
            'Quick investigation - 8-second sample, top 10 consumers'
            'Standard investigation - 60-second sample, top 20 consumers'
            'Deep investigation - 120-second sample, top 30 consumers'
            'Custom investigation - choose duration and 5 to 30 results'
            'Review the latest stored investigation for this resource'
        )
        if ($selection -eq -1) {
            return
        }

        $storedRun = $null
        if ($selection -eq 4) {
            $matchingRuns = @(Get-LsdrRunHistory -DataRoot $DataRoot -MaxResults 50 |
                Where-Object { $_.scenario -eq $scenarioId })
            if ($matchingRuns.Count -eq 0) {
                Write-Host "  No stored $Resource investigation was found." -ForegroundColor Yellow
                continue
            }
            $storedRun = $matchingRuns[0]
        }
        else {
            $profileName = @('Quick', 'Standard', 'Full', 'Standard')[$selection]
            $sampleDuration = @(8, 60, 120, 60)[$selection]
            $topConsumerCount = @(10, 20, 30, 20)[$selection]
            if ($selection -eq 3) {
                while ($true) {
                    $durationInput = Read-Host '  Sample duration in seconds (5-120, or 0 to cancel)'
                    if ($durationInput -eq '0') {
                        break
                    }
                    $parsedDuration = 0
                    if ([int]::TryParse($durationInput, [ref]$parsedDuration) -and
                        $parsedDuration -ge 5 -and $parsedDuration -le 120) {
                        $sampleDuration = $parsedDuration
                        break
                    }
                    Write-Host '  Enter a whole number from 5 through 120.' -ForegroundColor Red
                }
                if ($durationInput -eq '0') {
                    continue
                }
                $customResultCount = Read-LsdrBoundedInteger `
                    -Prompt '  Number of process results to display' -Minimum 5 -Maximum 30
                if ($null -eq $customResultCount) {
                    continue
                }
                $topConsumerCount = [int]$customResultCount
            }

            Write-Host ''
            Write-Host '  This investigation stores executable paths locally as Moderate-sensitivity data.' -ForegroundColor Yellow
            $scanParams = @{
                Action                = 'Scan'
                Profile               = $profileName
                Scenario              = $scenarioId
                Mode                  = $InvestigationMode
                DataPath              = $DataRoot
                IncludeProcessPaths   = $true
                ResourceSampleSeconds = $sampleDuration
                ResourceTopConsumers  = $topConsumerCount
                ConsoleView           = 'Summary'
            }
            & $PSCommandPath @scanParams

            $matchingRuns = @(Get-LsdrRunHistory -DataRoot $DataRoot -MaxResults 20 |
                Where-Object { $_.scenario -eq $scenarioId })
            if ($matchingRuns.Count -eq 0) {
                Write-Host '  The scan did not produce a stored result.' -ForegroundColor Red
                continue
            }
            $storedRun = $matchingRuns[0]
        }

        $storedScanResult = Get-LsdrStoredScanResult -StoredRun $storedRun -DataRoot $DataRoot -ViewMode $InvestigationMode
        Show-LsdrResourceProcessResults -ScanResult $storedScanResult -Resource $Resource
        Show-LsdrRecommendations -Recommendations $storedScanResult.RecommendedActions

        $nextSelection = Show-LsdrMenu -Title "$Resource Diagnosis Follow-up" -Options @(
            'Open diagnosis-linked remediation previews and available atomic actions'
            'Export this investigation as a detailed JSON report'
            'Run another investigation'
        )
        switch ($nextSelection) {
            0 {
                Invoke-LsdrRemediationCenter -CenterMode $InvestigationMode -DataRoot $DataRoot -StoredRun $storedRun
                return
            }
            1 {
                & $PSCommandPath -Action Report -RunId $storedRun.runId -ReportFormat Json -Mode $InvestigationMode -DataPath $DataRoot
                return
            }
            2 {
                continue
            }
            default {
                return
            }
        }
    }
}

function Read-LsdrBoundedInteger {
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [string]$Prompt,

        [Parameter(Mandatory)]
        [int]$Minimum,

        [Parameter(Mandatory)]
        [int]$Maximum
    )

    while ($true) {
        $inputValue = Read-Host "$Prompt (blank to cancel)"
        if ([string]::IsNullOrWhiteSpace($inputValue)) {
            return $null
        }
        $parsedValue = 0
        if ([int]::TryParse($inputValue, [ref]$parsedValue) -and
            $parsedValue -ge $Minimum -and $parsedValue -le $Maximum) {
            return $parsedValue
        }
        Write-Host "  Enter a whole number from $Minimum through $Maximum." -ForegroundColor Red
    }
}

function Show-LsdrPortInvestigationResults {
    <#
    .SYNOPSIS
        Displays structured endpoint/process results from D07.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$ScanResult
    )

    $metrics = @($ScanResult.Metrics)
    $availableMetric = @($metrics | Where-Object {
            $_.metricId -eq 'network.availablePort'
        } | Select-Object -First 1)
    if ($availableMetric.Count -gt 0) {
        Write-Host ''
        Write-Host '  Available Port Range Result' -ForegroundColor Cyan
        if ($null -eq $availableMetric[0].value) {
            Write-Host '  No unused local port was found in the requested range.' -ForegroundColor Yellow
        }
        else {
            Write-Host "  First unused local port in the requested range: $($availableMetric[0].value)" -ForegroundColor Green
        }
        Write-Host "  Protocol scope: $($availableMetric[0].extensions.protocol)"
        Write-Host "  Requested range: $($availableMetric[0].extensions.rangeStart)-$($availableMetric[0].extensions.rangeEnd)"
        Write-Host '  This is a local snapshot, not a reservation; availability may change immediately.' -ForegroundColor Yellow
        return
    }

    $matchedMetric = @($metrics | Where-Object {
            $_.metricId -eq 'network.endpoints.matched.count'
        } | Select-Object -First 1)
    $detailMetric = @($metrics | Where-Object {
            $_.metricId -eq 'network.endpoints.detail'
        } | Select-Object -First 1)

    Write-Host ''
    Write-Host '  Port and Connection Results' -ForegroundColor Cyan
    Write-Host '  ---------------------------' -ForegroundColor DarkGray
    if ($matchedMetric.Count -gt 0) {
        Write-Host "  Matched endpoints: $($matchedMetric[0].value)"
        Write-Host "  Query: protocol=$($matchedMetric[0].extensions.protocol), scope=$($matchedMetric[0].extensions.connectionScope)"
    }

    if ($detailMetric.Count -eq 0 -or
        [string]::IsNullOrWhiteSpace([string]$detailMetric[0].value)) {
        Write-Host '  Endpoint details are unavailable for this run.' -ForegroundColor Yellow
        return
    }

    # Windows PowerShell 5.1 returns a JSON array as one Object[] pipeline
    # item, whereas newer PowerShell versions enumerate it. Assign first,
    # then array-wrap the value so both runtimes produce one row per endpoint.
    $parsedEndpointValue = $detailMetric[0].value | ConvertFrom-Json
    $endpoints = @($parsedEndpointValue)
    if ($endpoints.Count -eq 0) {
        Write-Host '  No endpoint matched the supplied filters.' -ForegroundColor Green
        return
    }

    $displayLimit = 50
    $index = 1
    foreach ($endpoint in @($endpoints | Select-Object -First $displayLimit)) {
        $localEndpoint = "$($endpoint.localAddress):$($endpoint.localPort)"
        $remoteEndpoint = if ([string]::IsNullOrWhiteSpace([string]$endpoint.remoteAddress)) {
            'None'
        }
        else {
            "$($endpoint.remoteAddress):$($endpoint.remotePort)"
        }
        $owner = if ([string]::IsNullOrWhiteSpace([string]$endpoint.owner)) {
            "Unavailable ($($endpoint.ownerDataQuality))"
        }
        else {
            [string]$endpoint.owner
        }
        $path = if ([string]::IsNullOrWhiteSpace([string]$endpoint.executablePath)) {
            "Unavailable ($($endpoint.pathDataQuality))"
        }
        else {
            [string]$endpoint.executablePath
        }
        $serviceNames = @($endpoint.services | ForEach-Object { $_.name })
        $parentNames = @($endpoint.parentChain | ForEach-Object {
                "$($_.processName) (PID $($_.processId))"
            })

        Write-Host ''
        Write-Host "  [$index] $($endpoint.protocol) $localEndpoint [$($endpoint.state)]" -ForegroundColor White
        Write-Host "      Remote: $remoteEndpoint"
        Write-Host "      Application: $($endpoint.applicationName) | Process: $($endpoint.processName) | PID: $($endpoint.owningPid)"
        Write-Host "      Owner: $owner | Started (UTC): $($endpoint.processStartTimeUtc)" -ForegroundColor DarkGray
        Write-Host "      Path: $path" -ForegroundColor DarkGray
        if ($serviceNames.Count -gt 0) {
            Write-Host "      Windows services: $($serviceNames -join ', ')" -ForegroundColor DarkGray
        }
        if ($parentNames.Count -gt 0) {
            Write-Host "      Parent chain: $($parentNames -join ' <- ')" -ForegroundColor DarkGray
        }
        $index++
    }
    if ($endpoints.Count -gt $displayLimit) {
        Write-Host ''
        Write-Host "  Showing the first $displayLimit of $($endpoints.Count) stored rows. Export JSON for the complete bounded result." -ForegroundColor Yellow
    }

    Write-Host ''
    Write-Host '  Safe Handling Options' -ForegroundColor Yellow
    Write-Host '    - Confirm the owning application, owner, service, path, and parent chain before acting.'
    Write-Host '    - If exposure is unintended, save work and change the bind address or listener setting through the application''s supported configuration.'
    Write-Host '    - Rerun this diagnostic with the same filter to verify the result.'
    Write-Host '    - For unknown or unexpected ownership, run the Security Concern scenario and escalate for review.'
    Write-Host '    - LSDR does not stop processes, close ports, or change firewall rules.' -ForegroundColor DarkCyan
}

function Invoke-LsdrPortInvestigationWorkflow {
    <#
    .SYNOPSIS
        Runs parameterized D07 port discovery without a fixed target port.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('ReadOnly', 'Operator', 'Developer')]
        [string]$InvestigationMode,

        [Parameter(Mandatory)]
        [string]$DataRoot
    )

    $moduleId = 'LSDR.DIAG.PortsConnections'
    while ($true) {
        $selection = Show-LsdrMenu -Title 'Port Detection and Process Mapping' -Options @(
            'List listening TCP and UDP endpoints with process details'
            'List established TCP connections with process details'
            'List all TCP connection states with process details'
            'Filter by a local port supplied now'
            'Filter by a remote TCP port supplied now'
            'Filter by an owning process ID supplied now'
            'Find the first unused local port in a range supplied now'
            'Review the latest stored port investigation'
        )
        if ($selection -eq -1) {
            return
        }

        $storedRun = $null
        if ($selection -eq 7) {
            $matchingRuns = @(Get-LsdrRunHistory -DataRoot $DataRoot -MaxResults 50 |
                Where-Object { $_.selectedModules -contains $moduleId })
            if ($matchingRuns.Count -eq 0) {
                Write-Host '  No stored port investigation was found.' -ForegroundColor Yellow
                continue
            }
            $storedRun = $matchingRuns[0]
        }
        else {
            $queryParams = @{
                Action                        = 'Scan'
                Profile                       = 'Custom'
                ModuleIds                     = $moduleId
                Mode                          = $InvestigationMode
                DataPath                      = $DataRoot
                PortProtocol                  = 'Both'
                PortConnectionScope           = 'Listening'
                IncludePortProcessDetails     = $true
                IncludePortOwner              = $true
                IncludePortParentChain        = $true
                PortParentDepth               = 3
                PortMaxResults                = 250
            }

            $cancelQuery = $false
            switch ($selection) {
                0 {
                    # Defaults already describe this query.
                }
                1 {
                    $queryParams.PortProtocol = 'TCP'
                    $queryParams.PortConnectionScope = 'Established'
                }
                2 {
                    $queryParams.PortProtocol = 'TCP'
                    $queryParams.PortConnectionScope = 'All'
                }
                3 {
                    $requestedPort = Read-LsdrBoundedInteger -Prompt '  Local port' -Minimum 1 -Maximum 65535
                    if ($null -eq $requestedPort) {
                        $cancelQuery = $true
                        break
                    }
                    $queryParams.PortConnectionScope = 'All'
                    $queryParams.LocalPortFilter = $requestedPort
                }
                4 {
                    $requestedPort = Read-LsdrBoundedInteger -Prompt '  Remote TCP port' -Minimum 1 -Maximum 65535
                    if ($null -eq $requestedPort) {
                        $cancelQuery = $true
                        break
                    }
                    $queryParams.PortProtocol = 'TCP'
                    $queryParams.PortConnectionScope = 'All'
                    $queryParams.RemotePortFilter = $requestedPort
                }
                5 {
                    $requestedPid = Read-LsdrBoundedInteger -Prompt '  Owning process ID' -Minimum 0 -Maximum 2147483647
                    if ($null -eq $requestedPid) {
                        $cancelQuery = $true
                        break
                    }
                    $queryParams.PortConnectionScope = 'All'
                    $queryParams.PortProcessId = $requestedPid
                }
                6 {
                    $protocolSelection = Show-LsdrMenu -Title 'Available-port protocol scope' -Options @('TCP', 'UDP', 'Both')
                    if ($protocolSelection -eq -1) {
                        $cancelQuery = $true
                        break
                    }
                    $rangeStartValue = Read-LsdrBoundedInteger -Prompt '  Range start' -Minimum 1 -Maximum 65535
                    if ($null -eq $rangeStartValue) {
                        $cancelQuery = $true
                        break
                    }
                    $rangeEndValue = Read-LsdrBoundedInteger -Prompt '  Range end' -Minimum 1 -Maximum 65535
                    if ($null -eq $rangeEndValue) {
                        $cancelQuery = $true
                        break
                    }
                    if ($rangeStartValue -gt $rangeEndValue) {
                        Write-Host '  Range start must not be greater than range end.' -ForegroundColor Red
                        $cancelQuery = $true
                        break
                    }
                    $queryParams.PortProtocol = @('TCP', 'UDP', 'Both')[$protocolSelection]
                    $queryParams.FindAvailablePort = $true
                    $queryParams.PortRangeStart = $rangeStartValue
                    $queryParams.PortRangeEnd = $rangeEndValue
                    $queryParams.IncludePortProcessDetails = $false
                    $queryParams.IncludePortOwner = $false
                    $queryParams.IncludePortParentChain = $false
                    $queryParams.PortMaxResults = 1
                }
            }
            if ($cancelQuery) {
                continue
            }

            if ($selection -ne 6) {
                Write-Host ''
                Write-Host '  This investigation stores process owners and executable paths locally as Moderate-sensitivity data.' -ForegroundColor Yellow
            }
            & $PSCommandPath @queryParams

            $matchingRuns = @(Get-LsdrRunHistory -DataRoot $DataRoot -MaxResults 20 |
                Where-Object { $_.selectedModules -contains $moduleId })
            if ($matchingRuns.Count -eq 0) {
                Write-Host '  The port investigation did not produce a stored result.' -ForegroundColor Red
                continue
            }
            $storedRun = $matchingRuns[0]
        }

        $storedScanResult = Get-LsdrStoredScanResult -StoredRun $storedRun -DataRoot $DataRoot -ViewMode $InvestigationMode
        Show-LsdrPortInvestigationResults -ScanResult $storedScanResult
        Show-LsdrRecommendations -Recommendations $storedScanResult.RecommendedActions

        $nextSelection = Show-LsdrMenu -Title 'Port Diagnosis Follow-up' -Options @(
            'Export this investigation as a detailed JSON report'
            'Run the broader Security Concern diagnostic scenario'
            'Run another port investigation'
        )
        switch ($nextSelection) {
            0 {
                & $PSCommandPath -Action Report -RunId $storedRun.runId -ReportFormat Json -Mode $InvestigationMode -DataPath $DataRoot
                return
            }
            1 {
                & $PSCommandPath -Action Scenario -Scenario SecurityConcern -Mode $InvestigationMode -DataPath $DataRoot
                return
            }
            2 {
                continue
            }
            default {
                return
            }
        }
    }
}

function Get-LsdrFavoriteWorkflowCatalog {
    <#
    .SYNOPSIS
        Builds the allowlisted catalog from which TUI favorites may be chosen.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param()

    $catalog = [System.Collections.Generic.List[object]]::new()

    $catalog.Add([PSCustomObject]@{
            FavoriteId = 'preset:CpuApplications'
            Kind       = 'Preset'
            Target     = 'CPU'
            DisplayName = 'CPU usage, processes, applications, and paths'
            Description = 'Choose scan depth, identify interval CPU consumers and executable paths, then review diagnosis-linked actions.'
        })
    $catalog.Add([PSCustomObject]@{
            FavoriteId = 'preset:MemoryApplications'
            Kind       = 'Preset'
            Target     = 'Memory'
            DisplayName = 'RAM usage, processes, applications, and paths'
            Description = 'Choose scan depth, identify memory consumers and executable paths, then review diagnosis-linked actions.'
        })
    $catalog.Add([PSCustomObject]@{
            FavoriteId = 'preset:PortConnections'
            Kind       = 'Preset'
            Target     = 'Ports'
            DisplayName = 'Port detection, connections, applications, and paths'
            Description = 'Query TCP/UDP endpoints by scope, local/remote port, or PID without a fixed target; map process, owner, service, and parent context.'
        })

    foreach ($profileName in @('Quick', 'Standard', 'Full')) {
        $catalog.Add([PSCustomObject]@{
                FavoriteId = "profile:$profileName"
                Kind       = 'Profile'
                Target     = $profileName
                DisplayName = "$profileName scan"
                Description = "Run the trusted $profileName diagnostic profile."
            })
    }

    foreach ($scenarioDefinition in @(Get-LsdrScenarioDefinitions)) {
        $catalog.Add([PSCustomObject]@{
                FavoriteId = "scenario:$($scenarioDefinition.scenarioId)"
                Kind       = 'Scenario'
                Target     = $scenarioDefinition.scenarioId
                DisplayName = $scenarioDefinition.displayName
                Description = $scenarioDefinition.description
            })
    }

    foreach ($diagnosticModule in @(Get-LsdrModuleRegistry -Kind Diagnostic)) {
        $catalog.Add([PSCustomObject]@{
                FavoriteId = "module:$($diagnosticModule.ModuleId)"
                Kind       = 'Module'
                Target     = $diagnosticModule.ModuleId
                DisplayName = $diagnosticModule.DisplayName
                Description = "Run only $($diagnosticModule.ModuleId) as a Custom diagnostic scan."
            })
    }

    foreach ($actionDefinition in @(
            [PSCustomObject]@{ Id = 'ReviewLatest'; Name = 'Review latest findings'; Description = 'Open the latest stored run with current recommendations.' }
            [PSCustomObject]@{ Id = 'RemediationCenter'; Name = 'Recommended remediation center'; Description = 'Review diagnosis-linked previews and available atomic actions.' }
            [PSCustomObject]@{ Id = 'Compare'; Name = 'Compare latest runs'; Description = 'Compare the latest two stored diagnostic runs.' }
            [PSCustomObject]@{ Id = 'Report'; Name = 'Export a stored report'; Description = 'Select a run and output format.' }
            [PSCustomObject]@{ Id = 'Modules'; Name = 'Module catalog'; Description = 'List trusted diagnostic and remediation packages.' }
            [PSCustomObject]@{ Id = 'Doctor'; Name = 'Doctor'; Description = 'Validate the current environment and data path.' }
        )) {
        $catalog.Add([PSCustomObject]@{
                FavoriteId = "action:$($actionDefinition.Id)"
                Kind       = 'Action'
                Target     = $actionDefinition.Id
                DisplayName = $actionDefinition.Name
                Description = $actionDefinition.Description
            })
    }

    return $catalog.ToArray()
}

function Invoke-LsdrFavoriteWorkflow {
    <#
    .SYNOPSIS
        Launches one already-validated favorite workflow.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$Favorite,

        [Parameter(Mandatory)]
        [ValidateSet('ReadOnly', 'Operator', 'Developer')]
        [string]$FavoriteMode,

        [Parameter(Mandatory)]
        [string]$DataRoot
    )

    $sharedParams = @{ DataPath = $DataRoot }
    switch ($Favorite.Kind) {
        'Preset' {
            if ($Favorite.Target -eq 'Ports') {
                Invoke-LsdrPortInvestigationWorkflow -InvestigationMode $FavoriteMode -DataRoot $DataRoot
            }
            else {
                Invoke-LsdrResourceInvestigationWorkflow -Resource $Favorite.Target -InvestigationMode $FavoriteMode -DataRoot $DataRoot
            }
        }
        'Profile' {
            & $PSCommandPath -Action Scan -Profile $Favorite.Target -Mode $FavoriteMode @sharedParams
        }
        'Scenario' {
            & $PSCommandPath -Action Scenario -Scenario $Favorite.Target -Mode $FavoriteMode @sharedParams
        }
        'Module' {
            & $PSCommandPath -Action Scan -Profile Custom -ModuleIds $Favorite.Target -Mode $FavoriteMode @sharedParams
        }
        'Action' {
            switch ($Favorite.Target) {
                'ReviewLatest' {
                    $runs = @(Get-LsdrRunHistory -DataRoot $DataRoot -MaxResults 1)
                    if ($runs.Count -eq 0) {
                        Write-Host '  No stored diagnostic runs were found. Run a scan first.' -ForegroundColor Yellow
                    }
                    else {
                        & $PSCommandPath -Action Report -RunId $runs[0].runId -ReportFormat Console -Mode $FavoriteMode @sharedParams
                    }
                }
                'RemediationCenter' {
                    Invoke-LsdrRemediationCenter -CenterMode $FavoriteMode -DataRoot $DataRoot
                }
                'Compare' {
                    & $PSCommandPath -Action Compare -Mode $FavoriteMode @sharedParams
                }
                'Report' {
                    $selectedRun = Select-LsdrStoredRun -DataRoot $DataRoot -Title 'Select a run to export'
                    if ($null -ne $selectedRun) {
                        $formatChoice = Show-LsdrMenu -Title 'Select report format' -Options @('Console', 'Json', 'Text', 'Html')
                        if ($formatChoice -ne -1) {
                            $format = @('Console', 'Json', 'Text', 'Html')[$formatChoice]
                            & $PSCommandPath -Action Report -RunId $selectedRun.runId -ReportFormat $format -Mode $FavoriteMode @sharedParams
                        }
                    }
                }
                'Modules' {
                    & $PSCommandPath -Action Modules -Mode $FavoriteMode @sharedParams
                }
                'Doctor' {
                    & $PSCommandPath -Action Doctor -Mode $FavoriteMode @sharedParams
                }
            }
        }
    }
}

function Invoke-LsdrFavoritesManager {
    <#
    .SYNOPSIS
        Displays, launches, adds, and removes safe favorite workflows.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('ReadOnly', 'Operator', 'Developer')]
        [string]$FavoritesMode,

        [Parameter(Mandatory)]
        [string]$DataRoot
    )

    $catalog = @(Get-LsdrFavoriteWorkflowCatalog)
    while ($true) {
        $favoriteIds = @(Get-LsdrFavoriteIds -DataRoot $DataRoot)
        $favorites = [System.Collections.Generic.List[object]]::new()
        foreach ($favoriteId in $favoriteIds) {
            $match = @($catalog | Where-Object { $_.FavoriteId -eq $favoriteId } | Select-Object -First 1)
            if ($match.Count -gt 0) {
                $favorites.Add($match[0])
            }
        }

        $options = [System.Collections.Generic.List[string]]::new()
        foreach ($favorite in $favorites) {
            $options.Add("$($favorite.DisplayName) [$($favorite.Kind)] - $($favorite.Description)")
        }
        $addIndex = $options.Count
        $options.Add('Add an item to favorites')
        $removeIndex = $options.Count
        $options.Add('Remove an item from favorites')

        $selection = Show-LsdrMenu -Title 'Favorites and Commonly Used' -Options $options.ToArray()
        if ($selection -eq -1) {
            return
        }
        if ($selection -lt $favorites.Count) {
            Invoke-LsdrFavoriteWorkflow -Favorite $favorites[$selection] -FavoriteMode $FavoritesMode -DataRoot $DataRoot
            return
        }
        if ($selection -eq $addIndex) {
            $available = @($catalog |
                Where-Object { $_.FavoriteId -notin $favoriteIds } |
                Sort-Object Kind, DisplayName)
            if ($available.Count -eq 0) {
                Write-Host '  Every catalog item is already in favorites.' -ForegroundColor Yellow
                continue
            }

            $availableLabels = @($available | ForEach-Object { "$($_.DisplayName) [$($_.Kind)] - $($_.Description)" })
            $addSelection = Show-LsdrMenu -Title 'Add to favorites' -Options $availableLabels
            if ($addSelection -ne -1) {
                $updatedIds = @($favoriteIds + $available[$addSelection].FavoriteId | Select-Object -Unique)
                Save-LsdrFavoriteIds -DataRoot $DataRoot -FavoriteIds $updatedIds
                Write-Host "  Added: $($available[$addSelection].DisplayName)" -ForegroundColor Green
            }
            continue
        }
        if ($selection -eq $removeIndex) {
            if ($favorites.Count -eq 0) {
                Write-Host '  The favorites list is already empty.' -ForegroundColor Yellow
                continue
            }

            $removeLabels = @($favorites | ForEach-Object { "$($_.DisplayName) [$($_.Kind)]" })
            $removeSelection = Show-LsdrMenu -Title 'Remove from favorites' -Options $removeLabels
            if ($removeSelection -ne -1) {
                $removeId = $favorites[$removeSelection].FavoriteId
                $updatedIds = @($favoriteIds | Where-Object { $_ -ne $removeId })
                Save-LsdrFavoriteIds -DataRoot $DataRoot -FavoriteIds $updatedIds
                Write-Host "  Removed: $($favorites[$removeSelection].DisplayName)" -ForegroundColor Green
            }
        }
    }
}

if (-not $Action) {
    if ($NonInteractive -or $Force) {
        Write-Error 'Non-interactive use requires -Action.'
        exit 2
    }

    $menuDataRoot = Get-LsdrCliDataRoot -OverridePath $DataPath
    $leaveMenu = $false
    while (-not $leaveMenu) {
        $workflow = Show-LsdrMainMenu -Mode $Mode -IsElevated (Test-LsdrElevation)
        $childParams = @{ DataPath = $menuDataRoot }

        switch ($workflow) {
            'Favorites' {
                Invoke-LsdrFavoritesManager -FavoritesMode $Mode -DataRoot $menuDataRoot
            }
            'Quick' {
                & $PSCommandPath -Action Scan -Profile Quick -Mode $Mode @childParams
            }
            'Standard' {
                & $PSCommandPath -Action Scan -Profile Standard -Mode $Mode @childParams
            }
            'Full' {
                & $PSCommandPath -Action Scan -Profile Full -Mode $Mode @childParams
            }
            'Scenario' {
                $scenarios = @(Get-LsdrScenarioDefinitions)
                $scenarioLabels = @($scenarios | ForEach-Object { "$($_.displayName) - $($_.description)" })
                $selectedScenario = Show-LsdrMenu -Title 'Diagnose a symptom' -Options $scenarioLabels
                if ($selectedScenario -ne -1) {
                    & $PSCommandPath -Action Scenario -Scenario $scenarios[$selectedScenario].scenarioId -Mode $Mode @childParams
                }
            }
            'Custom' {
                $diagnosticModules = @(Get-LsdrModuleRegistry -Kind Diagnostic)
                $selectedModuleIds = @(Select-LsdrDiagnosticModules -Modules $diagnosticModules)
                if ($selectedModuleIds.Count -gt 0) {
                    & $PSCommandPath -Action Scan -Profile Custom -ModuleIds $selectedModuleIds -Mode $Mode @childParams
                }
            }
            'Review' {
                $selectedRun = Select-LsdrStoredRun -DataRoot $menuDataRoot
                if ($null -ne $selectedRun) {
                    & $PSCommandPath -Action Report -RunId $selectedRun.runId -ReportFormat Console -Mode $Mode @childParams
                }
            }
            'Remediation' {
                Invoke-LsdrRemediationCenter -CenterMode $Mode -DataRoot $menuDataRoot
            }
            'Compare' {
                $compareChoice = Show-LsdrMenu -Title 'Comparison and baseline' -Options @(
                    'Compare the latest two runs'
                    'Save the latest run as the default baseline'
                    'Compare the latest run with the default baseline'
                )
                switch ($compareChoice) {
                    0 { & $PSCommandPath -Action Compare -Mode $Mode @childParams }
                    1 { & $PSCommandPath -Action Baseline -BaselineName default -Mode $Mode @childParams }
                    2 { & $PSCommandPath -Action Compare -BaselineName default -Mode $Mode @childParams }
                }
            }
            'Report' {
                $selectedRun = Select-LsdrStoredRun -DataRoot $menuDataRoot -Title 'Select a run to export'
                if ($null -ne $selectedRun) {
                    $formatChoice = Show-LsdrMenu -Title 'Select report format' -Options @('Console', 'Json', 'Text', 'Html')
                    if ($formatChoice -ne -1) {
                        $format = @('Console', 'Json', 'Text', 'Html')[$formatChoice]
                        & $PSCommandPath -Action Report -RunId $selectedRun.runId -ReportFormat $format -Mode $Mode @childParams
                    }
                }
            }
            'Modules' {
                & $PSCommandPath -Action Modules -Mode $Mode @childParams
            }
            'Doctor' {
                & $PSCommandPath -Action Doctor -Mode $Mode @childParams
            }
            'Exit' {
                $leaveMenu = $true
            }
        }

        if (-not $leaveMenu) {
            $null = Read-Host '  Press Enter to return to the main menu'
        }
    }
    exit 0
}

# Dispatch action
switch ($Action) {
    'Doctor' {
        Show-LsdrBanner
        Write-Host '  Running environment checks...' -ForegroundColor Cyan
        $checks = Invoke-LsdrDoctor -DataPath $DataPath
        foreach ($check in $checks) {
            $color = switch ($check.Status) {
                'Pass' { 'Green' }
                'Fail' { 'Red' }
                default { 'Yellow' }
            }
            Write-Host "  [$($check.Status)] " -ForegroundColor $color -NoNewline
            Write-Host "$($check.Check): $($check.Detail)"
        }
        $failed = @($checks | Where-Object { $_.Status -eq 'Fail' })
        if ($failed.Count -eq 0) {
            Write-Host "`n  All checks passed. LSDR is ready." -ForegroundColor Green
        }
        else {
            Write-Host "`n  $($failed.Count) check(s) failed. Review above." -ForegroundColor Red
        }
    }

    'Scan' {
        Show-LsdrBanner

        if ($Guided) {
            $scenarios = Get-LsdrScenarioDefinitions
            $wizardResult = Show-LsdrGuidedScanWizard -Scenarios $scenarios
            if ($null -eq $wizardResult) {
                Write-Host '  Guided scan cancelled.' -ForegroundColor Yellow
                exit 0
            }
            $Profile = $wizardResult.Profile
            $Scenario = $wizardResult.Scenario
            $Mode = $wizardResult.Mode
        }

        $customModuleIds = @($ModuleIds | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
        if ($Profile -eq 'Custom' -and -not $Scenario -and $customModuleIds.Count -eq 0) {
            Write-Error "Profile Custom requires -ModuleIds <one or more module IDs> (see -Action Modules for the catalog)."
            exit 1
        }

        $context = Initialize-LsdrRuntime -Mode $Mode -DataPath $DataPath -Action 'Scan'
        $config = Get-LsdrEffectiveConfig -DataRoot $context.DataRoot

        if (-not $context.IsSupported) {
            Write-Host "  Platform not supported: $($context.Platform.Reason)" -ForegroundColor Red
            exit 1
        }

        $scanLabel = if ($Scenario) { "$Profile scan (Scenario: $Scenario)" } else { "$Profile scan" }
        Write-Host "  Starting $scanLabel (Mode: $Mode)..." -ForegroundColor Cyan
        Write-Host "  Run ID: $($context.RunId)" -ForegroundColor DarkGray

        $moduleParameterOverrides = @{}
        $resolvedResourceTopConsumers = if ($null -ne $ResourceTopConsumers) {
            [int]$ResourceTopConsumers
        }
        else {
            switch ($Profile) {
                'Quick' { 10 }
                'Full' { 30 }
                default { 20 }
            }
        }
        foreach ($resourceModuleId in @(
                'LSDR.DIAG.CpuKernel'
                'LSDR.DIAG.MemoryPressure'
                'LSDR.DIAG.ProcessService'
            )) {
            $resourceOverrides = @{}
            if ($IncludeProcessPaths) {
                $resourceOverrides['includeProcessPaths'] = $true
            }
            if ($IncludeProcessPaths -or $null -ne $ResourceTopConsumers) {
                $resourceOverrides['topConsumers'] = $resolvedResourceTopConsumers
            }
            if ($null -ne $ResourceSampleSeconds -and
                $resourceModuleId -in @('LSDR.DIAG.CpuKernel', 'LSDR.DIAG.MemoryPressure')) {
                $resourceOverrides['sampleSeconds'] = [int]$ResourceSampleSeconds
            }
            if ($resourceOverrides.Count -gt 0) {
                $moduleParameterOverrides[$resourceModuleId] = $resourceOverrides
            }
        }

        if ($null -ne $StoppedServiceFindingLimit -or
            $PSBoundParameters.ContainsKey('IncludeStoppedServiceHealth')) {
            $processServiceModuleId = 'LSDR.DIAG.ProcessService'
            if (-not $moduleParameterOverrides.ContainsKey($processServiceModuleId)) {
                $moduleParameterOverrides[$processServiceModuleId] = @{}
            }
            if ($null -ne $StoppedServiceFindingLimit) {
                $moduleParameterOverrides[$processServiceModuleId]['stoppedServiceFindingLimit'] =
                    [int]$StoppedServiceFindingLimit
            }
            if ($PSBoundParameters.ContainsKey('IncludeStoppedServiceHealth')) {
                $moduleParameterOverrides[$processServiceModuleId]['includeStoppedServiceHealth'] =
                    [bool]$IncludeStoppedServiceHealth
            }
        }

        $portOptionNames = @(
            'PortProtocol'
            'PortConnectionScope'
            'LocalPortFilter'
            'RemotePortFilter'
            'PortProcessId'
            'IncludePortProcessDetails'
            'IncludePortOwner'
            'IncludePortParentChain'
            'PortParentDepth'
            'PortMaxResults'
            'FindAvailablePort'
            'PortRangeStart'
            'PortRangeEnd'
        )
        $portOptionsRequested = @($portOptionNames | Where-Object {
                $PSBoundParameters.ContainsKey($_)
            }).Count -gt 0
        if ($portOptionsRequested) {
            if ($FindAvailablePort -and
                ($null -eq $PortRangeStart -or $null -eq $PortRangeEnd -or
                    [int]$PortRangeStart -gt [int]$PortRangeEnd)) {
                Write-Error 'FindAvailablePort requires a valid explicit -PortRangeStart and -PortRangeEnd.'
                exit 2
            }

            $portOverrides = @{
                protocol              = $PortProtocol
                connectionScope       = $PortConnectionScope
                includeProcessDetails = [bool]$IncludePortProcessDetails
                includeOwner          = [bool]$IncludePortOwner
                includeParentChain    = [bool]$IncludePortParentChain
                maxParentDepth        = $PortParentDepth
                maxResults            = $PortMaxResults
                findAvailablePort     = [bool]$FindAvailablePort
            }
            if ($null -ne $LocalPortFilter) {
                $portOverrides['localPort'] = [int]$LocalPortFilter
            }
            if ($null -ne $RemotePortFilter) {
                $portOverrides['remotePort'] = [int]$RemotePortFilter
            }
            if ($null -ne $PortProcessId) {
                $portOverrides['owningProcessId'] = [int]$PortProcessId
            }
            if ($null -ne $PortRangeStart) {
                $portOverrides['rangeStart'] = [int]$PortRangeStart
            }
            if ($null -ne $PortRangeEnd) {
                $portOverrides['rangeEnd'] = [int]$PortRangeEnd
            }
            $moduleParameterOverrides['LSDR.DIAG.PortsConnections'] = $portOverrides
        }

        $scanResult = Invoke-LsdrScan -RuntimeContext $context -Config $config -Profile $Profile `
            -CustomModuleIds $customModuleIds -Scenario $Scenario `
            -ModuleParameterOverrides $moduleParameterOverrides

        # Save results
        Save-LsdrRun -RuntimeContext $context -RunManifest $scanResult.RunManifest -Findings $scanResult.Findings -Metrics $scanResult.Metrics
        foreach ($moduleResult in $scanResult.ModuleResults) {
            Save-LsdrModuleResult -RuntimeContext $context -ModuleId $moduleResult.moduleId -Result $moduleResult
        }

        # Display report
        if ($ReportFormat -eq 'Console') {
            $consoleReportParams = @{
                ScanResult  = $scanResult
                Format      = $ReportFormat
                ConsoleView = $ConsoleView
            }
            if ($null -ne $ConsoleFindingLimit) {
                $consoleReportParams['MaxConsoleFindings'] = [int]$ConsoleFindingLimit
            }
            if ($null -ne $ConsoleRecommendationLimit) {
                $consoleReportParams['MaxConsoleRecommendations'] = [int]$ConsoleRecommendationLimit
            }
            $report = Export-LsdrReport @consoleReportParams
            Write-Host $report
        }
        else {
            $reportFile = Join-Path $context.ReportPath "report-$($context.RunId).$($ReportFormat.ToLower())"
            Export-LsdrReport -ScanResult $scanResult -Format $ReportFormat -OutputPath $reportFile | Out-Null
            Write-Host "  Report saved: $reportFile" -ForegroundColor Green
        }

        # Audit
        $auditAction = if ($Scenario) { "Scan:${Profile}:${Scenario}" } else { "Scan:$Profile" }
        Write-LsdrAuditEntry -AuditPath $context.AuditPath -Action $auditAction -Target 'Host' -RiskLevel 'None' -Result $scanResult.RunManifest.status -Mode $Mode -IsElevated $context.IsElevated -RunId $context.RunId | Out-Null

        # Cleanup temp
        Remove-LsdrTempData -RuntimeContext $context
    }

    'Scenario' {
        if (-not $Scenario) {
            Write-Error "Scenario action requires -Scenario parameter."
            exit 1
        }

        Show-LsdrBanner
        $context = Initialize-LsdrRuntime -Mode $Mode -DataPath $DataPath -Action 'Scenario'
        $config = Get-LsdrEffectiveConfig -DataRoot $context.DataRoot

        Write-Host "  Starting scenario: $Scenario (Mode: $Mode)..." -ForegroundColor Cyan
        Write-Host "  Run ID: $($context.RunId)" -ForegroundColor DarkGray

        $scanResult = Invoke-LsdrScan -RuntimeContext $context -Config $config -Profile 'Standard' -Scenario $Scenario

        Save-LsdrRun -RuntimeContext $context -RunManifest $scanResult.RunManifest -Findings $scanResult.Findings -Metrics $scanResult.Metrics
        foreach ($moduleResult in $scanResult.ModuleResults) {
            Save-LsdrModuleResult -RuntimeContext $context -ModuleId $moduleResult.moduleId -Result $moduleResult
        }
        Show-LsdrFindings -Findings $scanResult.Findings
        Show-LsdrRecommendations -Recommendations $scanResult.RecommendedActions

        Write-LsdrAuditEntry -AuditPath $context.AuditPath -Action "Scenario:$Scenario" -Target 'Host' -RiskLevel 'None' -Result $scanResult.RunManifest.status -Mode $Mode -IsElevated $context.IsElevated -RunId $context.RunId | Out-Null
        Remove-LsdrTempData -RuntimeContext $context
    }

    'Remediate' {
        if (-not $RemediationId) {
            Write-Error "Remediate action requires -RemediationId parameter."
            exit 1
        }

        $dataRoot = Get-LsdrCliDataRoot -OverridePath $DataPath
        $sourceRun = $null
        $sourceFinding = $null
        if (-not [string]::IsNullOrWhiteSpace($SourceRunId)) {
            $sourceRun = @(Get-LsdrRunHistory -DataRoot $dataRoot -MaxResults 100 |
                Where-Object { $_.runId -eq $SourceRunId } |
                Select-Object -First 1)
            if ($sourceRun.Count -eq 0) {
                Write-Error "Source diagnostic run was not found: $SourceRunId"
                exit 2
            }
            $sourceRun = $sourceRun[0]

            if (-not [string]::IsNullOrWhiteSpace($FindingId)) {
                $sourceFindings = @(Read-LsdrJsonFile -Path (Join-Path $sourceRun.runDirectory 'findings.json'))
                $matchingSourceFindings = @($sourceFindings | Where-Object { $_.findingId -eq $FindingId })
                if ($matchingSourceFindings.Count -eq 0) {
                    Write-Error "Finding '$FindingId' was not found in source run '$SourceRunId'."
                    exit 2
                }
                $sourceFinding = $matchingSourceFindings[0]
            }
        }

        Show-LsdrBanner
        $context = Initialize-LsdrRuntime -Mode $Mode -DataPath $DataPath -Action 'Remediate'
        $config = Get-LsdrEffectiveConfig -DataRoot $context.DataRoot

        $runWithoutPrompts = [bool]($Force -or $NonInteractive)
        $result = Invoke-LsdrRemediation -RuntimeContext $context -RemediationId $RemediationId -Config $config -Target $Target -ApproveRisk $ApproveRisk -Force:$runWithoutPrompts -WhatIf:$lsdrPreviewRequested

        $destinationRunPath = if ($null -ne $sourceRun) { $sourceRun.runDirectory } else { $context.RunPath }
        Save-LsdrRemediationResult -RuntimeContext $context -Result $result -DestinationRunPath $destinationRunPath

        Write-Host ''
        Write-Host "  Remediation Result: $($result.executionStatus)" -ForegroundColor $(if ($result.executionStatus -eq 'Completed') { 'Green' } else { 'Yellow' })
        # Indexer access, not `.PSObject.Properties.Name -contains` - the latter
        # throws under Set-StrictMode when .verification has zero properties
        # (its default value when a remediation never reaches verification,
        # e.g. blocked/previewed/cancelled), which is not the usual "missing
        # property" case StrictMode is normally guarding against.
        if ($result.PSObject.Properties.Name -contains 'verification') {
            $verificationStatusProperty = $result.verification.PSObject.Properties['status']
            if ($null -ne $verificationStatusProperty) {
                Write-Host "  Verification: $($verificationStatusProperty.Value)" -ForegroundColor DarkCyan
            }
        }
        foreach ($resultError in @($result.errors)) {
            Write-Host "  Error [$($resultError.code)]: $($resultError.message)" -ForegroundColor Red
        }

        if ($result.executionStatus -in @('Completed', 'VerificationFailed')) {
            $verificationModuleIds = @(Get-LsdrRemediationVerificationModuleIds -RemediationId $RemediationId)
            if ($verificationModuleIds.Count -gt 0) {
                Write-Host ''
                Write-Host "  Running targeted diagnostic verification: $($verificationModuleIds -join ', ')" -ForegroundColor Cyan

                $verificationContext = Initialize-LsdrRuntime -Mode 'ReadOnly' -DataPath $context.DataRoot -Action 'Scan'
                $verificationConfig = Get-LsdrEffectiveConfig -DataRoot $verificationContext.DataRoot
                $verificationScan = Invoke-LsdrScan -RuntimeContext $verificationContext -Config $verificationConfig `
                    -Profile 'Custom' -CustomModuleIds $verificationModuleIds
                if ($null -ne $sourceRun) {
                    $verificationScan.RunManifest.parentRunId = $sourceRun.runId
                }

                Save-LsdrRun -RuntimeContext $verificationContext -RunManifest $verificationScan.RunManifest `
                    -Findings $verificationScan.Findings -Metrics $verificationScan.Metrics
                foreach ($moduleResult in $verificationScan.ModuleResults) {
                    Save-LsdrModuleResult -RuntimeContext $verificationContext -ModuleId $moduleResult.moduleId -Result $moduleResult
                }
                Write-LsdrAuditEntry -AuditPath $verificationContext.AuditPath `
                    -Action "PostRemediationVerification:$RemediationId" -Target $(if ($Target) { $Target } else { 'Host' }) `
                    -RiskLevel 'None' -Result $verificationScan.RunManifest.status -Mode 'ReadOnly' `
                    -IsElevated $verificationContext.IsElevated -RunId $verificationContext.RunId `
                    -ExecutionId $result.executionId -Details @{ sourceRunId = $SourceRunId; findingId = $FindingId } | Out-Null

                if ($null -ne $sourceFinding) {
                    $sourceModuleResult = @($verificationScan.ModuleResults |
                        Where-Object { $_.moduleId -eq $sourceFinding.moduleId } |
                        Select-Object -First 1)
                    $verificationState = 'Unknown'
                    if ($sourceModuleResult.Count -gt 0 -and $sourceModuleResult[0].executionStatus -in @('Completed', 'Partial')) {
                        $stillPresent = @($verificationScan.Findings | Where-Object {
                                $_.status -eq 'Finding' -and
                                $_.ruleId -eq $sourceFinding.ruleId -and
                                $_.targetKey -eq $sourceFinding.targetKey
                            })
                        $verificationState = if ($stillPresent.Count -gt 0) { 'Persistent' } else { 'Resolved' }
                    }
                    Show-LsdrVerificationComparison -Status $verificationState -RuleId $sourceFinding.ruleId `
                        -Target $sourceFinding.targetKey -VerificationRunId $verificationContext.RunId
                }
                else {
                    Write-Host "  Verification run saved: $($verificationContext.RunId)" -ForegroundColor Green
                    Show-LsdrFindings -Findings $verificationScan.Findings
                }

                Remove-LsdrTempData -RuntimeContext $verificationContext
            }
        }

        Remove-LsdrTempData -RuntimeContext $context

        $isPolicyBlock = @($result.errors | Where-Object { $_.code -eq 'RemediationBlocked' }).Count -gt 0
        if ($isPolicyBlock) {
            exit 4
        }
        if ($result.executionStatus -in @('Failed', 'TimedOut', 'VerificationFailed')) {
            exit 6
        }
        if ($result.executionStatus -eq 'Cancelled') {
            exit 130
        }
    }

    'Modules' {
        Show-LsdrBanner
        $registry = Get-LsdrModuleRegistry
        Write-Host "  Registered Modules ($($registry.Count)):" -ForegroundColor Cyan
        Write-Host ''
        foreach ($mod in $registry) {
            Write-Host "  [$($mod.Kind)] " -ForegroundColor DarkCyan -NoNewline
            Write-Host "$($mod.ModuleId) " -ForegroundColor White -NoNewline
            Write-Host "v$($mod.Version) - $($mod.DisplayName)" -ForegroundColor DarkGray
        }
    }

    'History' {
        Show-LsdrBanner
        $dataRoot = if ($DataPath) { $DataPath } else { Join-Path $env:LOCALAPPDATA 'LSDR' }
        $runs = Get-LsdrRunHistory -DataRoot $dataRoot
        if ($runs.Count -eq 0) {
            Write-Host '  No scan history found.' -ForegroundColor Yellow
        }
        else {
            Write-Host "  Scan History ($($runs.Count) runs):" -ForegroundColor Cyan
            foreach ($run in $runs) {
                Write-Host "  $($run.startedAtUtc) | $($run.action) | $($run.profile) | $($run.status) | $($run.runId)" -ForegroundColor White
            }
        }
    }

    'Compare' {
        Show-LsdrBanner
        $dataRoot = if ($DataPath) { $DataPath } else { Join-Path $env:LOCALAPPDATA 'LSDR' }
        $runs = Get-LsdrRunHistory -DataRoot $dataRoot -MaxResults 50

        if ($runs.Count -eq 0) {
            Write-Host '  No runs available. Run a scan first.' -ForegroundColor Yellow
            exit 1
        }

        $currentRun = if ($RunId) { $runs | Where-Object { $_.runId -eq $RunId } | Select-Object -First 1 } else { $runs[0] }
        if (-not $currentRun) {
            Write-Host "  Run not found: $RunId" -ForegroundColor Red
            exit 1
        }

        $baselineRunPath = $null
        if ($BaselineName) {
            $baselineRoot = Join-Path $dataRoot 'Baselines'
            $matchingBaselines = @(Get-ChildItem -Path $baselineRoot -Directory -Filter "$BaselineName-*" -ErrorAction SilentlyContinue | Sort-Object Name -Descending)
            if ($matchingBaselines.Count -eq 0) {
                Write-Host "  No baseline found matching '$BaselineName'." -ForegroundColor Red
                exit 1
            }
            $baselineRunPath = $matchingBaselines[0].FullName
        }
        else {
            $olderRuns = @($runs | Where-Object { $_.runId -ne $currentRun.runId })
            if ($olderRuns.Count -eq 0) {
                Write-Host '  Need at least 2 runs (or -BaselineName) to compare.' -ForegroundColor Yellow
                exit 1
            }
            $baselineRunPath = $olderRuns[0].runDirectory
        }

        $comparison = Compare-LsdrRun -BaselineRunPath $baselineRunPath -CurrentRunPath $currentRun.runDirectory

        Write-Host "  Comparing $($currentRun.runId) against $baselineRunPath" -ForegroundColor Cyan
        Write-Host "  New findings:        $($comparison.summary.newCount)" -ForegroundColor $(if ($comparison.summary.newCount -gt 0) { 'Yellow' } else { 'Green' })
        Write-Host "  Resolved findings:   $($comparison.summary.resolvedCount)" -ForegroundColor Green
        Write-Host "  Persistent findings: $($comparison.summary.persistentCount)" -ForegroundColor DarkYellow
        Write-Host "  Metrics compared:    $($comparison.summary.metricsCompared)" -ForegroundColor DarkGray

        if ($ReportFormat -eq 'Json') {
            $reportFile = Join-Path $dataRoot "Reports\compare-$($currentRun.runId).json"
            Write-LsdrJsonAtomic -InputObject $comparison -Path $reportFile
            Write-Host "  Comparison saved: $reportFile" -ForegroundColor Green
        }
    }

    'Baseline' {
        Show-LsdrBanner
        $dataRoot = if ($DataPath) { $DataPath } else { Join-Path $env:LOCALAPPDATA 'LSDR' }
        $runs = Get-LsdrRunHistory -DataRoot $dataRoot -MaxResults 50

        if ($runs.Count -eq 0) {
            Write-Host '  No runs available. Run a scan first, then use -Action Baseline to save it.' -ForegroundColor Yellow
            exit 1
        }

        $selectedRun = if ($RunId) { $runs | Where-Object { $_.runId -eq $RunId } | Select-Object -First 1 } else { $runs[0] }
        if (-not $selectedRun) {
            Write-Host "  Run not found: $RunId" -ForegroundColor Red
            exit 1
        }

        $name = if ($BaselineName) { $BaselineName } else { 'default' }
        $baselinePath = Join-Path $dataRoot 'Baselines'
        $savedPath = Save-LsdrBaseline -RunPath $selectedRun.runDirectory -BaselinePath $baselinePath -BaselineName $name

        Write-Host "  Baseline '$name' saved from run $($selectedRun.runId)" -ForegroundColor Green
        Write-Host "  Path: $savedPath" -ForegroundColor DarkGray

        $auditPath = Join-Path $dataRoot 'Audit'
        Write-LsdrAuditEntry -AuditPath $auditPath -Action "Baseline:$name" -Target $selectedRun.runId -RiskLevel 'None' -Result 'Completed' -Mode $Mode -IsElevated (Test-LsdrElevation) | Out-Null
    }

    'Report' {
        Show-LsdrBanner
        $dataRoot = if ($DataPath) { $DataPath } else { Join-Path $env:LOCALAPPDATA 'LSDR' }
        $runs = Get-LsdrRunHistory -DataRoot $dataRoot -MaxResults 50

        if ($runs.Count -eq 0) {
            Write-Host '  No runs available for reporting.' -ForegroundColor Yellow
            exit 1
        }

        $selectedRun = if ($RunId) { $runs | Where-Object { $_.runId -eq $RunId } | Select-Object -First 1 } else { $runs[0] }
        if (-not $selectedRun) {
            Write-Host "  Run not found: $RunId" -ForegroundColor Red
            exit 1
        }

        $scanResult = Get-LsdrStoredScanResult -StoredRun $selectedRun -DataRoot $dataRoot -ViewMode $Mode

        if ($ReportFormat -eq 'Console') {
            $consoleReportParams = @{
                ScanResult  = $scanResult
                Format      = $ReportFormat
                ConsoleView = $ConsoleView
            }
            if ($null -ne $ConsoleFindingLimit) {
                $consoleReportParams['MaxConsoleFindings'] = [int]$ConsoleFindingLimit
            }
            if ($null -ne $ConsoleRecommendationLimit) {
                $consoleReportParams['MaxConsoleRecommendations'] = [int]$ConsoleRecommendationLimit
            }
            $report = Export-LsdrReport @consoleReportParams
            Write-Host $report
        }
        else {
            $reportFile = Join-Path $dataRoot "Reports\report-$($selectedRun.runId).$($ReportFormat.ToLower())"
            Export-LsdrReport -ScanResult $scanResult -Format $ReportFormat -OutputPath $reportFile | Out-Null
            Write-Host "  Report saved: $reportFile" -ForegroundColor Green
        }
    }

    'Maintenance' {
        Show-LsdrBanner
        $dataRoot = Get-LsdrCliDataRoot -OverridePath $DataPath
        $config = Get-LsdrEffectiveConfig -DataRoot $dataRoot

        Write-Host '  Running retention maintenance...' -ForegroundColor Cyan
        $maintenanceResult = Invoke-LsdrMaintenance -DataRoot $dataRoot -Config $config -WhatIf:$lsdrPreviewRequested

        Write-Host "  Runs pruned:        $($maintenanceResult.prunedRuns)" -ForegroundColor DarkGray
        Write-Host "  Audit files pruned: $($maintenanceResult.prunedAuditFiles)" -ForegroundColor DarkGray
        Write-Host "  Temp dirs pruned:   $($maintenanceResult.prunedTempDirs)" -ForegroundColor DarkGray
        Write-Host "  Bytes reclaimed:    $($maintenanceResult.bytesReclaimed)" -ForegroundColor DarkGray
        if ($maintenanceResult.errors.Count -gt 0) {
            Write-Host "  Errors:             $($maintenanceResult.errors.Count)" -ForegroundColor Yellow
            foreach ($err in @($maintenanceResult.errors)) {
                Write-Host "    [$($err.code)] $($err.path): $($err.message)" -ForegroundColor Yellow
            }
        }
        Write-Host '  Maintenance complete.' -ForegroundColor Green

        $auditPath = Join-Path $dataRoot 'Audit'
        Write-LsdrAuditEntry -AuditPath $auditPath -Action 'Maintenance' -Target $dataRoot -RiskLevel 'None' `
            -Result 'Completed' -Mode $Mode -IsElevated (Test-LsdrElevation) -Details @{
                prunedRuns       = $maintenanceResult.prunedRuns
                prunedAuditFiles = $maintenanceResult.prunedAuditFiles
                prunedTempDirs   = $maintenanceResult.prunedTempDirs
                bytesReclaimed   = $maintenanceResult.bytesReclaimed
                errorCount       = $maintenanceResult.errors.Count
            } | Out-Null
    }
}
