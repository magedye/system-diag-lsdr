#requires -Version 5.1
<#
.SYNOPSIS
    LSDR Comparison - Two-run comparison and baseline management.
.DESCRIPTION
    Compares findings and metrics between two runs or against a saved baseline.
#>
Set-StrictMode -Version Latest

function Compare-LsdrRun {
    <#
    .SYNOPSIS
        Compares two run results by findings and metrics.
    .PARAMETER BaselineRunPath
        Path to the baseline run directory.
    .PARAMETER CurrentRunPath
        Path to the current run directory.
    .OUTPUTS
        PSCustomObject with comparison results.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$BaselineRunPath,

        [Parameter(Mandatory)]
        [string]$CurrentRunPath
    )

    $baselineFindings = @()
    $currentFindings = @()
    $baselineMetrics = @()
    $currentMetrics = @()

    $baselineFindingsPath = Join-Path $BaselineRunPath 'findings.json'
    $currentFindingsPath = Join-Path $CurrentRunPath 'findings.json'
    $baselineMetricsPath = Join-Path $BaselineRunPath 'metrics.json'
    $currentMetricsPath = Join-Path $CurrentRunPath 'metrics.json'

    if (Test-Path -LiteralPath $baselineFindingsPath) {
        $baselineFindings = @(Get-Content -LiteralPath $baselineFindingsPath -Raw | ConvertFrom-Json)
    }
    if (Test-Path -LiteralPath $currentFindingsPath) {
        $currentFindings = @(Get-Content -LiteralPath $currentFindingsPath -Raw | ConvertFrom-Json)
    }
    if (Test-Path -LiteralPath $baselineMetricsPath) {
        $baselineMetrics = @(Get-Content -LiteralPath $baselineMetricsPath -Raw | ConvertFrom-Json)
    }
    if (Test-Path -LiteralPath $currentMetricsPath) {
        $currentMetrics = @(Get-Content -LiteralPath $currentMetricsPath -Raw | ConvertFrom-Json)
    }

    # Compare findings by ruleId
    $newFindings = [System.Collections.Generic.List[object]]::new()
    $resolvedFindings = [System.Collections.Generic.List[object]]::new()
    $persistentFindings = [System.Collections.Generic.List[object]]::new()

    $baselineRuleIds = @($baselineFindings | Where-Object { $_.status -eq 'Finding' } | ForEach-Object { $_.ruleId })
    $currentRuleIds = @($currentFindings | Where-Object { $_.status -eq 'Finding' } | ForEach-Object { $_.ruleId })

    foreach ($f in $currentFindings) {
        if ($f.status -ne 'Finding') { continue }
        if ($baselineRuleIds -notcontains $f.ruleId) {
            $newFindings.Add($f)
        }
        else {
            $persistentFindings.Add($f)
        }
    }

    foreach ($f in $baselineFindings) {
        if ($f.status -ne 'Finding') { continue }
        if ($currentRuleIds -notcontains $f.ruleId) {
            $resolvedFindings.Add($f)
        }
    }

    # Compare metrics by metricId + targetKey
    $metricComparisons = [System.Collections.Generic.List[object]]::new()
    foreach ($cm in $currentMetrics) {
        $key = "$($cm.metricId)|$($cm.targetKey)"
        $bm = $baselineMetrics | Where-Object { "$($_.metricId)|$($_.targetKey)" -eq $key } | Select-Object -First 1
        if ($null -ne $bm) {
            $delta = $null
            if ($cm.value -is [System.ValueType] -and $bm.value -is [System.ValueType]) {
                try { $delta = [double]$cm.value - [double]$bm.value } catch { $delta = $null }
            }
            $metricComparisons.Add([PSCustomObject]@{
                    metricId     = $cm.metricId
                    targetKey    = $cm.targetKey
                    name         = $cm.name
                    unit         = $cm.unit
                    baselineValue = $bm.value
                    currentValue  = $cm.value
                    delta         = $delta
                    status        = 'Compatible'
                })
        }
        else {
            $metricComparisons.Add([PSCustomObject]@{
                    metricId     = $cm.metricId
                    targetKey    = $cm.targetKey
                    name         = $cm.name
                    unit         = $cm.unit
                    baselineValue = $null
                    currentValue  = $cm.value
                    delta         = $null
                    status        = 'New'
                })
        }
    }

    return [PSCustomObject]@{
        comparedAtUtc      = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        baselineRunPath    = $BaselineRunPath
        currentRunPath     = $CurrentRunPath
        newFindings        = $newFindings.ToArray()
        resolvedFindings   = $resolvedFindings.ToArray()
        persistentFindings = $persistentFindings.ToArray()
        metricComparisons  = $metricComparisons.ToArray()
        summary            = [PSCustomObject]@{
            newCount        = $newFindings.Count
            resolvedCount   = $resolvedFindings.Count
            persistentCount = $persistentFindings.Count
            metricsCompared = $metricComparisons.Count
        }
    }
}

function Save-LsdrBaseline {
    <#
    .SYNOPSIS
        Saves the current run as a named baseline.
    .PARAMETER RunPath
        Path to the run directory.
    .PARAMETER BaselinePath
        Path to the baselines directory.
    .PARAMETER BaselineName
        Name for the baseline.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$RunPath,

        [Parameter(Mandatory)]
        [string]$BaselinePath,

        [Parameter(Mandatory)]
        [ValidatePattern('^[A-Za-z0-9_-]+$')]
        [string]$BaselineName
    )

    $baselineId = "$BaselineName-$([System.DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss'))"
    $targetDir = Join-Path $BaselinePath $baselineId

    if (-not (Test-Path -LiteralPath $targetDir)) {
        $null = New-Item -ItemType Directory -Path $targetDir -Force
    }

    # Copy findings and metrics
    foreach ($file in @('findings.json', 'metrics.json', 'run.json')) {
        $src = Join-Path $RunPath $file
        if (Test-Path -LiteralPath $src) {
            Copy-Item -LiteralPath $src -Destination (Join-Path $targetDir $file) -Force
        }
    }

    return $targetDir
}

Export-ModuleMember -Function @(
    'Compare-LsdrRun'
    'Save-LsdrBaseline'
)
