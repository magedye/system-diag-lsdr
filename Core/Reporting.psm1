#requires -Version 5.1
<#
.SYNOPSIS
    LSDR Reporting - Report generation in multiple formats.
.DESCRIPTION
    Generates Console, JSON, Text, and HTML reports from scan results.
#>
Set-StrictMode -Version Latest

function Export-LsdrReport {
    <#
    .SYNOPSIS
        Generates a report from scan results in the specified format.
    .PARAMETER ScanResult
        The scan result object from Invoke-LsdrScan.
    .PARAMETER Format
        Report format: Console, Json, Text, Html.
    .PARAMETER OutputPath
        File path for file-based formats.
    .PARAMETER PrivacyConfig
        Privacy configuration for masking.
    .PARAMETER ConsoleView
        Detailed includes finding and recommendation bodies. Summary includes
        only run metadata and aggregate counts.
    .PARAMETER MaxConsoleFindings
        Optional display-only limit for detailed console findings.
    .PARAMETER MaxConsoleRecommendations
        Optional display-only limit for detailed console recommendations.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$ScanResult,

        [Parameter(Mandatory)]
        [ValidateSet('Console', 'Json', 'Text', 'Html')]
        [string]$Format,

        [string]$OutputPath = $null,

        [PSCustomObject]$PrivacyConfig = $null,

        [ValidateSet('Summary', 'Detailed')]
        [string]$ConsoleView = 'Detailed',

        [ValidateRange(1, 500)]
        [Nullable[int]]$MaxConsoleFindings = $null,

        [ValidateRange(1, 500)]
        [Nullable[int]]$MaxConsoleRecommendations = $null
    )

    switch ($Format) {
        'Console' {
            $consoleParams = @{
                ScanResult = $ScanResult
                View       = $ConsoleView
            }
            if ($null -ne $MaxConsoleFindings) {
                $consoleParams['MaxFindings'] = [int]$MaxConsoleFindings
            }
            if ($null -ne $MaxConsoleRecommendations) {
                $consoleParams['MaxRecommendations'] = [int]$MaxConsoleRecommendations
            }
            return Format-LsdrConsoleReport @consoleParams
        }
        'Json'    { return Export-LsdrJsonReport -ScanResult $ScanResult -OutputPath $OutputPath }
        'Text'    { return Export-LsdrTextReport -ScanResult $ScanResult -OutputPath $OutputPath }
        'Html'    { return Export-LsdrHtmlReport -ScanResult $ScanResult -OutputPath $OutputPath }
    }
}

function Format-LsdrConsoleReport {
    <#
    .SYNOPSIS
        Formats scan results for console display.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$ScanResult,

        [ValidateSet('Summary', 'Detailed')]
        [string]$View = 'Detailed',

        [ValidateRange(1, 500)]
        [Nullable[int]]$MaxFindings = $null,

        [ValidateRange(1, 500)]
        [Nullable[int]]$MaxRecommendations = $null
    )

    $sb = [System.Text.StringBuilder]::new()
    $manifest = $ScanResult.RunManifest
    $findings = $ScanResult.Findings
    $recommendations = @()
    if ($null -ne $ScanResult.PSObject.Properties['RecommendedActions']) {
        $recommendations = @($ScanResult.RecommendedActions)
    }

    $null = $sb.AppendLine("=== LSDR Scan Report ===")
    $null = $sb.AppendLine("Run ID:    $($manifest.runId)")
    $null = $sb.AppendLine("Profile:   $($manifest.profile)")
    $null = $sb.AppendLine("Mode:      $($manifest.mode)")
    $null = $sb.AppendLine("Started:   $($manifest.startedAtUtc)")
    $null = $sb.AppendLine("Completed: $($manifest.completedAtUtc)")
    $null = $sb.AppendLine("Status:    $($manifest.status)")
    $null = $sb.AppendLine("")

    # Summary
    if ($manifest.summary) {
        $null = $sb.AppendLine("--- Summary ---")
        $null = $sb.AppendLine("Total Findings:   $($manifest.summary.totalFindings)")
        $null = $sb.AppendLine("Highest Severity: $($manifest.summary.highestSeverity)")
        $null = $sb.AppendLine("Modules Run:      $($manifest.summary.modulesRun)")
        $null = $sb.AppendLine("Modules Failed:   $($manifest.summary.modulesFailed)")
        $null = $sb.AppendLine("")
    }

    if ($View -eq 'Summary') {
        $null = $sb.AppendLine("Detailed findings and recommendations remain stored with this run.")
        return $sb.ToString()
    }

    # Findings grouped by severity
    $activeFindings = @($findings | Where-Object { $_.status -eq 'Finding' })
    if ($activeFindings.Count -gt 0) {
        $null = $sb.AppendLine("--- Findings ---")
        $orderedFindings = [System.Collections.Generic.List[object]]::new()
        foreach ($severity in @('Critical', 'High', 'Medium', 'Low', 'Informational')) {
            $sevFindings = @($activeFindings | Where-Object { $_.severity -eq $severity })
            foreach ($f in $sevFindings) {
                $orderedFindings.Add($f)
            }
        }
        $displayFindings = @($orderedFindings)
        if ($null -ne $MaxFindings) {
            $displayFindings = @($displayFindings | Select-Object -First ([int]$MaxFindings))
        }
        foreach ($f in $displayFindings) {
            $null = $sb.AppendLine("[$($f.severity)] $($f.title)")
            $null = $sb.AppendLine("  Rule: $($f.ruleId) | Module: $($f.moduleId) | Confidence: $($f.confidence)")
            $null = $sb.AppendLine("  $($f.summary)")
            if ($f.recommendation) {
                $null = $sb.AppendLine("  Recommendation: $($f.recommendation)")
            }
            $null = $sb.AppendLine("")
        }
        if ($displayFindings.Count -lt $activeFindings.Count) {
            $null = $sb.AppendLine("Showing $($displayFindings.Count) of $($activeFindings.Count) findings. The complete result remains stored.")
            $null = $sb.AppendLine("")
        }
    }
    else {
        $null = $sb.AppendLine("No active findings detected.")
    }

    if ($recommendations.Count -gt 0) {
        $null = $sb.AppendLine("--- Recommended Next Actions ---")
        $sortedRecommendations = @($recommendations | Sort-Object priority, findingTitle)
        $displayRecommendations = $sortedRecommendations
        if ($null -ne $MaxRecommendations) {
            $displayRecommendations = @($sortedRecommendations | Select-Object -First ([int]$MaxRecommendations))
        }
        foreach ($item in $displayRecommendations) {
            if ($item.kind -eq 'Remediation') {
                $null = $sb.AppendLine("[$($item.availability)] $($item.remediationName) [$($item.riskLevel)]")
                $null = $sb.AppendLine("  For: $($item.findingTitle)")
                if (-not [string]::IsNullOrWhiteSpace([string]$item.target)) {
                    $null = $sb.AppendLine("  Target: $($item.target)")
                }
                $null = $sb.AppendLine("  Why: $($item.rationale)")
                $null = $sb.AppendLine("  Verification: $($item.verification)")
                if (-not [string]::IsNullOrWhiteSpace([string]$item.blockedReason)) {
                    $null = $sb.AppendLine("  Note: $($item.blockedReason)")
                }
            }
            else {
                $null = $sb.AppendLine("[Guidance] $($item.findingTitle)")
                $null = $sb.AppendLine("  $($item.rationale)")
            }
            $null = $sb.AppendLine("")
        }
        if ($displayRecommendations.Count -lt $recommendations.Count) {
            $null = $sb.AppendLine("Showing $($displayRecommendations.Count) of $($recommendations.Count) recommendations. The complete result remains stored.")
            $null = $sb.AppendLine("")
        }
    }

    return $sb.ToString()
}

function Export-LsdrJsonReport {
    <#
    .SYNOPSIS
        Exports scan results as a JSON report file.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$ScanResult,

        [string]$OutputPath = $null
    )

    $report = [PSCustomObject]@{
        reportVersion = '1.0'
        generatedAtUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        run           = $ScanResult.RunManifest
        findings      = $ScanResult.Findings
        metrics       = $ScanResult.Metrics
        recommendedActions = if ($null -ne $ScanResult.PSObject.Properties['RecommendedActions']) { @($ScanResult.RecommendedActions) } else { @() }
    }

    $json = $report | ConvertTo-Json -Depth 20

    if ($OutputPath) {
        $directory = Split-Path $OutputPath -Parent
        if (-not (Test-Path -LiteralPath $directory)) {
            $null = New-Item -ItemType Directory -Path $directory -Force
        }
        [System.IO.File]::WriteAllText($OutputPath, $json, [System.Text.Encoding]::UTF8)
    }

    return $json
}

function Export-LsdrTextReport {
    <#
    .SYNOPSIS
        Exports scan results as a plain text report.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$ScanResult,

        [string]$OutputPath = $null
    )

    $text = Format-LsdrConsoleReport -ScanResult $ScanResult

    if ($OutputPath) {
        $directory = Split-Path $OutputPath -Parent
        if (-not (Test-Path -LiteralPath $directory)) {
            $null = New-Item -ItemType Directory -Path $directory -Force
        }
        [System.IO.File]::WriteAllText($OutputPath, $text, [System.Text.Encoding]::UTF8)
    }

    return $text
}

function Export-LsdrHtmlReport {
    <#
    .SYNOPSIS
        Exports scan results as a simple static HTML report (no active content).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$ScanResult,

        [string]$OutputPath = $null
    )

    $manifest = $ScanResult.RunManifest
    $findings = @($ScanResult.Findings | Where-Object { $_.status -eq 'Finding' })
    $recommendations = @()
    if ($null -ne $ScanResult.PSObject.Properties['RecommendedActions']) {
        $recommendations = @($ScanResult.RecommendedActions)
    }

    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.AppendLine('<!DOCTYPE html>')
    $null = $sb.AppendLine('<html><head><meta charset="utf-8"><title>LSDR Report</title>')
    $null = $sb.AppendLine('<style>body{font-family:Segoe UI,sans-serif;margin:2em}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:8px;text-align:left}th{background:#f5f5f5}.Critical{color:#d32f2f}.High{color:#e64a19}.Medium{color:#f57c00}.Low{color:#388e3c}.Informational{color:#1976d2}</style>')
    $null = $sb.AppendLine('</head><body>')
    $runIdEncoded = [System.Net.WebUtility]::HtmlEncode([string]$manifest.runId)
    $profileEncoded = [System.Net.WebUtility]::HtmlEncode([string]$manifest.profile)
    $statusEncoded = [System.Net.WebUtility]::HtmlEncode([string]$manifest.status)
    $startedEncoded = [System.Net.WebUtility]::HtmlEncode([string]$manifest.startedAtUtc)
    $completedEncoded = [System.Net.WebUtility]::HtmlEncode([string]$manifest.completedAtUtc)
    $null = $sb.AppendLine("<h1>LSDR Scan Report</h1>")
    $null = $sb.AppendLine("<p>Run: $runIdEncoded | Profile: $profileEncoded | Status: $statusEncoded</p>")
    $null = $sb.AppendLine("<p>Started: $startedEncoded | Completed: $completedEncoded</p>")

    if ($findings.Count -gt 0) {
        $null = $sb.AppendLine('<h2>Findings</h2>')
        $null = $sb.AppendLine('<table><tr><th>Severity</th><th>Title</th><th>Module</th><th>Confidence</th><th>Summary</th></tr>')
        foreach ($f in $findings) {
            $severity = [System.Net.WebUtility]::HtmlEncode([string]$f.severity)
            $title = [System.Net.WebUtility]::HtmlEncode([string]$f.title)
            $moduleId = [System.Net.WebUtility]::HtmlEncode([string]$f.moduleId)
            $confidence = [System.Net.WebUtility]::HtmlEncode([string]$f.confidence)
            $summary = [System.Net.WebUtility]::HtmlEncode([string]$f.summary)
            $null = $sb.AppendLine("<tr><td class=`"$severity`">$severity</td><td>$title</td><td>$moduleId</td><td>$confidence</td><td>$summary</td></tr>")
        }
        $null = $sb.AppendLine('</table>')
    }
    else {
        $null = $sb.AppendLine('<p>No active findings detected.</p>')
    }

    if ($recommendations.Count -gt 0) {
        $null = $sb.AppendLine('<h2>Recommended Next Actions</h2>')
        $null = $sb.AppendLine('<table><tr><th>Status</th><th>Finding</th><th>Action</th><th>Risk</th><th>Target</th><th>Verification</th></tr>')
        foreach ($item in ($recommendations | Sort-Object priority, findingTitle)) {
            $availability = [System.Net.WebUtility]::HtmlEncode([string]$item.availability)
            $findingTitle = [System.Net.WebUtility]::HtmlEncode([string]$item.findingTitle)
            $actionName = if ($item.kind -eq 'Remediation') { $item.remediationName } else { $item.rationale }
            $actionEncoded = [System.Net.WebUtility]::HtmlEncode([string]$actionName)
            $risk = [System.Net.WebUtility]::HtmlEncode([string]$item.riskLevel)
            $target = [System.Net.WebUtility]::HtmlEncode([string]$item.target)
            $verification = [System.Net.WebUtility]::HtmlEncode([string]$item.verification)
            $null = $sb.AppendLine("<tr><td>$availability</td><td>$findingTitle</td><td>$actionEncoded</td><td>$risk</td><td>$target</td><td>$verification</td></tr>")
        }
        $null = $sb.AppendLine('</table>')
    }

    $null = $sb.AppendLine('</body></html>')
    $html = $sb.ToString()

    if ($OutputPath) {
        $directory = Split-Path $OutputPath -Parent
        if (-not (Test-Path -LiteralPath $directory)) {
            $null = New-Item -ItemType Directory -Path $directory -Force
        }
        [System.IO.File]::WriteAllText($OutputPath, $html, [System.Text.Encoding]::UTF8)
    }

    return $html
}

Export-ModuleMember -Function @(
    'Export-LsdrReport'
    'Format-LsdrConsoleReport'
    'Export-LsdrJsonReport'
    'Export-LsdrTextReport'
    'Export-LsdrHtmlReport'
)
