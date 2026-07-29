#requires -Version 5.1
<#
.SYNOPSIS
    LSDR UI - Lightweight interactive TUI and display helpers.
.DESCRIPTION
    Provides console-based interactive selection, progress display, and
    formatted output for the LSDR toolkit. UI-only; no business logic.
#>
Set-StrictMode -Version Latest

function Show-LsdrBanner {
    <#
    .SYNOPSIS
        Displays the LSDR toolkit banner.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'UI.psm1 is the interaction layer, not business logic')]
    [CmdletBinding()]
    param()

    Write-Host ''
    Write-Host '  LSDR Toolkit v0.1.0 - Local System Diagnostic and Remediation' -ForegroundColor Cyan
    Write-Host '  Local-first | No telemetry | No network dependency' -ForegroundColor DarkGray
    Write-Host ''
}

function Show-LsdrSessionHeader {
    <#
    .SYNOPSIS
        Displays the current operating mode and elevation state.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'UI.psm1 is the interaction layer, not business logic')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('ReadOnly', 'Operator', 'Developer')]
        [string]$Mode,

        [Parameter(Mandatory)]
        [bool]$IsElevated
    )

    $elevationLabel = if ($IsElevated) { 'Administrator' } else { 'Standard user' }
    Write-Host "  Mode: $Mode | Privilege: $elevationLabel" -ForegroundColor DarkCyan
    if ($Mode -eq 'ReadOnly') {
        Write-Host '  Diagnostics and previews are available; system changes are blocked.' -ForegroundColor DarkGray
    }
    Write-Host ''
}

function Show-LsdrMainMenu {
    <#
    .SYNOPSIS
        Displays the compact thirteen-item LSDR main menu.
    .OUTPUTS
        A stable workflow key selected by the user.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'UI.psm1 is the interaction layer, not business logic')]
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('ReadOnly', 'Operator', 'Developer')]
        [string]$Mode,

        [Parameter(Mandatory)]
        [bool]$IsElevated
    )

    Show-LsdrBanner
    Show-LsdrSessionHeader -Mode $Mode -IsElevated $IsElevated

    $items = @(
        [PSCustomObject]@{ Key = 'Favorites'; Label = 'Favorites and commonly used - launch, add, or remove' }
        [PSCustomObject]@{ Key = 'Quick'; Label = 'Quick scan - fast general triage' }
        [PSCustomObject]@{ Key = 'Standard'; Label = 'Standard scan - normal investigation' }
        [PSCustomObject]@{ Key = 'Full'; Label = 'Full scan - deep local analysis' }
        [PSCustomObject]@{ Key = 'Scenario'; Label = 'Diagnose a symptom - choose one of 10 scenarios' }
        [PSCustomObject]@{ Key = 'Custom'; Label = 'Custom scan - select diagnostic modules' }
        [PSCustomObject]@{ Key = 'Review'; Label = 'Review findings and history' }
        [PSCustomObject]@{ Key = 'Remediation'; Label = 'Preview or run one recommended remediation' }
        [PSCustomObject]@{ Key = 'Compare'; Label = 'Compare runs or manage a baseline' }
        [PSCustomObject]@{ Key = 'Report'; Label = 'Export a stored report' }
        [PSCustomObject]@{ Key = 'Modules'; Label = 'Module catalog and developer tools' }
        [PSCustomObject]@{ Key = 'Doctor'; Label = 'Settings and Doctor' }
        [PSCustomObject]@{ Key = 'Exit'; Label = 'Exit' }
    )

    Write-Host '  Main Menu' -ForegroundColor Yellow
    Write-Host '  ---------' -ForegroundColor DarkGray
    for ($i = 0; $i -lt $items.Count; $i++) {
        Write-Host "  [$($i + 1)] $($items[$i].Label)"
    }
    Write-Host ''

    while ($true) {
        $inputValue = Read-Host '  Select option'
        $number = 0
        if ([int]::TryParse($inputValue, [ref]$number) -and $number -ge 1 -and $number -le $items.Count) {
            return $items[$number - 1].Key
        }
        Write-Host '  Invalid selection. Try again.' -ForegroundColor Red
    }
}

function Show-LsdrMenu {
    <#
    .SYNOPSIS
        Displays a numbered menu and returns the selected option.
    .PARAMETER Title
        Menu title.
    .PARAMETER Options
        Array of option strings.
    .OUTPUTS
        Selected index (0-based) or -1 for quit.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'UI.psm1 is the interaction layer, not business logic')]
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)]
        [string]$Title,

        [Parameter(Mandatory)]
        [string[]]$Options
    )

    Write-Host ''
    Write-Host "  $Title" -ForegroundColor Yellow
    Write-Host "  $('-' * $Title.Length)" -ForegroundColor DarkGray

    for ($i = 0; $i -lt $Options.Count; $i++) {
        Write-Host "  [$($i + 1)] $($Options[$i])"
    }
    Write-Host "  [0] Exit"
    Write-Host ''

    while ($true) {
        $input = Read-Host '  Select option'
        if ($input -eq '0') { return -1 }
        $num = 0
        if ([int]::TryParse($input, [ref]$num) -and $num -ge 1 -and $num -le $Options.Count) {
            return ($num - 1)
        }
        Write-Host '  Invalid selection. Try again.' -ForegroundColor Red
    }
}

function Show-LsdrProgress {
    <#
    .SYNOPSIS
        Displays a progress message for module execution.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'UI.psm1 is the interaction layer, not business logic')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ModuleId,

        [Parameter(Mandatory)]
        [int]$Index,

        [Parameter(Mandatory)]
        [int]$Total
    )

    $percent = [int](($Index / $Total) * 100)
    Write-Host "  [$Index/$Total] ($percent%) Running: $ModuleId" -ForegroundColor DarkCyan
}

function Show-LsdrFindings {
    <#
    .SYNOPSIS
        Displays findings in a formatted console table.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'UI.psm1 is the interaction layer, not business logic')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object[]]$Findings
    )

    $active = @($Findings | Where-Object { $_.status -eq 'Finding' })

    if ($active.Count -eq 0) {
        Write-Host ''
        Write-Host '  No active findings.' -ForegroundColor Green
        return
    }

    Write-Host ''
    Write-Host "  Found $($active.Count) finding(s):" -ForegroundColor Yellow
    Write-Host ''

    foreach ($f in ($active | Sort-Object @{Expression = {
                    switch ($_.severity) {
                        'Critical' { 0 }
                        'High' { 1 }
                        'Medium' { 2 }
                        'Low' { 3 }
                        default { 4 }
                    }
                }})) {
        $color = switch ($f.severity) {
            'Critical' { 'Red' }
            'High' { 'Red' }
            'Medium' { 'Yellow' }
            'Low' { 'Green' }
            default { 'Gray' }
        }
        Write-Host "  [$($f.severity)] " -ForegroundColor $color -NoNewline
        Write-Host "$($f.title)" -ForegroundColor White
        Write-Host "         $($f.summary)" -ForegroundColor DarkGray
        if ($f.suggestedRemediationIds -and $f.suggestedRemediationIds.Count -gt 0) {
            Write-Host "         Remediation: $($f.suggestedRemediationIds -join ', ')" -ForegroundColor DarkCyan
        }
        Write-Host ''
    }
}

function Show-LsdrRecommendations {
    <#
    .SYNOPSIS
        Displays executable remediation choices separately from guidance.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'UI.psm1 is the interaction layer, not business logic')]
    [CmdletBinding()]
    param(
        [object[]]$Recommendations = @()
    )

    $remediations = @($Recommendations | Where-Object { $_.kind -eq 'Remediation' })
    $guidance = @($Recommendations | Where-Object { $_.kind -eq 'Guidance' })

    Write-Host ''
    Write-Host '  Recommended Next Actions' -ForegroundColor Cyan
    Write-Host '  ------------------------' -ForegroundColor DarkGray

    if ($remediations.Count -eq 0) {
        Write-Host '  No registered atomic remediation is directly applicable to the current findings.' -ForegroundColor Yellow
    }
    else {
        $index = 1
        foreach ($item in ($remediations | Sort-Object priority, findingTitle, remediationName)) {
            $availabilityColor = switch ($item.availability) {
                'Available' { 'Green' }
                'PreviewOnly' { 'Cyan' }
                'RequiresElevation' { 'Yellow' }
                default { 'DarkYellow' }
            }

            Write-Host "  [$index] $($item.remediationName)" -ForegroundColor White
            Write-Host "      Status: $($item.availability)" -ForegroundColor $availabilityColor
            Write-Host "      Detected: $($item.findingTitle)" -ForegroundColor DarkGray
            Write-Host "      Risk: $($item.riskLevel) | Admin: $($item.requiresAdmin) | Duration: ~$($item.estimatedDurationSeconds)s"
            if (-not [string]::IsNullOrWhiteSpace([string]$item.target)) {
                Write-Host "      Target: $($item.target)"
            }
            Write-Host "      Why: $($item.rationale)" -ForegroundColor DarkGray
            if (-not [string]::IsNullOrWhiteSpace([string]$item.blockedReason)) {
                Write-Host "      Note: $($item.blockedReason)" -ForegroundColor Yellow
            }
            Write-Host ''
            $index++
        }
    }

    if ($guidance.Count -gt 0) {
        Write-Host '  Diagnostic or Manual Guidance' -ForegroundColor Yellow
        foreach ($item in ($guidance | Sort-Object findingTitle)) {
            Write-Host "    - $($item.findingTitle): $($item.rationale)"
        }
        Write-Host ''
    }
}

function Select-LsdrRemediationRecommendation {
    <#
    .SYNOPSIS
        Lets the user select one remediation recommendation.
    .OUTPUTS
        The selected recommendation object, or $null.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [object[]]$Recommendations
    )

    $remediations = @($Recommendations |
        Where-Object { $_.kind -eq 'Remediation' -and $_.canPreview } |
        Sort-Object priority, findingTitle, remediationName)
    if ($remediations.Count -eq 0) {
        return $null
    }

    $labels = @($remediations | ForEach-Object {
            "$($_.remediationName) [$($_.availability), $($_.riskLevel)] - $($_.findingTitle)"
        })
    $selection = Show-LsdrMenu -Title 'Select one action to inspect or preview' -Options $labels
    if ($selection -eq -1) {
        return $null
    }

    return $remediations[$selection]
}

function Select-LsdrDiagnosticModules {
    <#
    .SYNOPSIS
        Lets the user select one or more diagnostic modules by number.
    .OUTPUTS
        Array of selected module IDs, or an empty array when cancelled.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'UI.psm1 is the interaction layer, not business logic')]
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [object[]]$Modules
    )

    Write-Host ''
    Write-Host '  Custom Diagnostic Modules' -ForegroundColor Yellow
    Write-Host '  -------------------------' -ForegroundColor DarkGray
    for ($i = 0; $i -lt $Modules.Count; $i++) {
        Write-Host "  [$($i + 1)] $($Modules[$i].ModuleId) - $($Modules[$i].DisplayName)"
    }
    Write-Host '  [0] Cancel'
    Write-Host ''

    while ($true) {
        $inputValue = Read-Host '  Select one or more numbers separated by commas'
        if ($inputValue.Trim() -eq '0') {
            return @()
        }

        $selected = [System.Collections.Generic.List[string]]::new()
        $valid = $true
        foreach ($token in @($inputValue -split ',')) {
            $number = 0
            if (-not [int]::TryParse($token.Trim(), [ref]$number) -or $number -lt 1 -or $number -gt $Modules.Count) {
                $valid = $false
                break
            }
            $moduleId = [string]$Modules[$number - 1].ModuleId
            if (-not $selected.Contains($moduleId)) {
                $selected.Add($moduleId)
            }
        }

        if ($valid -and $selected.Count -gt 0) {
            return $selected.ToArray()
        }
        Write-Host '  Invalid selection. Use module numbers separated by commas.' -ForegroundColor Red
    }
}

function Show-LsdrRecommendationDetails {
    <#
    .SYNOPSIS
        Displays the complete diagnosis-to-remediation decision card.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'UI.psm1 is the interaction layer, not business logic')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$Recommendation
    )

    Write-Host ''
    Write-Host '  === Diagnosis to Remediation ===' -ForegroundColor Cyan
    Write-Host "  Detected:       $($Recommendation.findingTitle)"
    Write-Host "  Evidence key:   $($Recommendation.findingRuleId)"
    Write-Host "  Action:         $($Recommendation.remediationName)"
    Write-Host "  Availability:   $($Recommendation.availability)"
    if (-not [string]::IsNullOrWhiteSpace([string]$Recommendation.target)) {
        Write-Host "  Exact target:   $($Recommendation.target)"
    }
    Write-Host "  Rationale:      $($Recommendation.rationale)"
    Write-Host "  Risk:           $($Recommendation.riskLevel)"
    Write-Host "  Administrator:  $($Recommendation.requiresAdmin)"
    Write-Host "  Duration:       ~$($Recommendation.estimatedDurationSeconds) seconds"
    Write-Host "  Restart:        $($Recommendation.restartRequired)"
    Write-Host "  Reversibility:  $($Recommendation.reversibility)"
    Write-Host "  Simulation:     $($Recommendation.simulationMode)"
    Write-Host '  Changes:' -ForegroundColor DarkYellow
    foreach ($change in $Recommendation.declaredChanges) {
        Write-Host "    - $change"
    }
    Write-Host "  Verification:   $($Recommendation.verification)" -ForegroundColor DarkCyan
    if (-not [string]::IsNullOrWhiteSpace([string]$Recommendation.blockedReason)) {
        Write-Host "  Note:           $($Recommendation.blockedReason)" -ForegroundColor Yellow
    }
    Write-Host ''
}

function Show-LsdrVerificationComparison {
    <#
    .SYNOPSIS
        Displays whether the source finding resolved after targeted rescan.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'UI.psm1 is the interaction layer, not business logic')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Resolved', 'Persistent', 'Unknown')]
        [string]$Status,

        [Parameter(Mandatory)]
        [string]$RuleId,

        [string]$Target = $null,

        [Parameter(Mandatory)]
        [string]$VerificationRunId
    )

    $color = switch ($Status) {
        'Resolved' { 'Green' }
        'Persistent' { 'Yellow' }
        default { 'DarkYellow' }
    }
    Write-Host ''
    Write-Host '  === Targeted Diagnostic Verification ===' -ForegroundColor Cyan
    Write-Host "  Result: $Status" -ForegroundColor $color
    Write-Host "  Finding key: $RuleId + $Target"
    Write-Host "  Verification run: $VerificationRunId" -ForegroundColor DarkGray
    Write-Host ''
}

function Show-LsdrRemediationPreview {
    <#
    .SYNOPSIS
        Displays a remediation preview for user approval.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'UI.psm1 is the interaction layer, not business logic')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$Manifest,

        [PSCustomObject]$Recommendation = $null
    )

    Write-Host ''
    Write-Host '  === Remediation Preview ===' -ForegroundColor Yellow
    if ($null -ne $Recommendation) {
        Write-Host "  Detected:      $($Recommendation.findingTitle)"
        Write-Host "  Rationale:     $($Recommendation.rationale)"
        if (-not [string]::IsNullOrWhiteSpace([string]$Recommendation.target)) {
            Write-Host "  Exact Target:  $($Recommendation.target)"
        }
    }
    Write-Host "  Name:          $($Manifest.displayName)"
    Write-Host "  Risk Level:    $($Manifest.riskLevel)"
    Write-Host "  Administrator: $($Manifest.requiresAdmin)"
    Write-Host "  Duration:      ~$($Manifest.estimatedDurationSeconds) seconds"
    Write-Host "  Restart:       $($Manifest.requiresRestart)"
    Write-Host "  Reversibility: $($Manifest.reversibility)"
    Write-Host "  Simulation:    $($Manifest.simulationMode)"
    Write-Host "  Description:   $($Manifest.description)"
    Write-Host ''
    Write-Host '  Declared Changes:' -ForegroundColor DarkYellow
    foreach ($change in $Manifest.declaredChanges) {
        $desc = if ($change.PSObject.Properties.Name -contains 'description') { $change.description } else { $change | ConvertTo-Json -Compress }
        Write-Host "    - $desc"
    }
    if ($null -ne $Recommendation) {
        Write-Host ''
        Write-Host "  Verification: $($Recommendation.verification)" -ForegroundColor DarkCyan
    }
    Write-Host ''
    Write-Host "  Exact approval required: type Yes for this one remediation ($($Manifest.remediationId))." -ForegroundColor Yellow
    Write-Host ''
}

function Show-LsdrGuidedScanWizard {
    <#
    .SYNOPSIS
        Interactively walks the user through choosing a scan profile or a
        symptom-based scenario, and an operating mode.
    .PARAMETER Scenarios
        Scenario definition objects (scenarioId, displayName, description),
        as returned by Get-LsdrScenarioDefinitions.
    .OUTPUTS
        PSCustomObject with Profile, Scenario, and Mode, or $null if the
        user exited the wizard.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [object[]]$Scenarios
    )

    $topChoice = Show-LsdrMenu -Title 'Guided Scan - what would you like to do?' -Options @(
        'Quick Scan (~60s) - general health triage'
        'Standard Scan (~5 min) - normal investigation'
        'Full Scan (~10 min) - deep local analysis'
        'I have a specific symptom (pick a scenario)'
    )

    if ($topChoice -eq -1) {
        return $null
    }

    $selectedProfile = $null
    $selectedScenario = $null

    switch ($topChoice) {
        0 { $selectedProfile = 'Quick' }
        1 { $selectedProfile = 'Standard' }
        2 { $selectedProfile = 'Full' }
        3 {
            $scenarioLabels = @($Scenarios | ForEach-Object { "$($_.displayName) - $($_.description)" })
            $scenarioChoice = Show-LsdrMenu -Title 'Which best describes the symptom?' -Options $scenarioLabels
            if ($scenarioChoice -eq -1) {
                return $null
            }
            $selectedScenario = $Scenarios[$scenarioChoice].scenarioId
            $selectedProfile = 'Standard'
        }
    }

    $modeChoice = Show-LsdrMenu -Title 'Select operating mode' -Options @(
        'ReadOnly - diagnostics only, no changes possible'
        'Operator - diagnostics plus approved remediations'
        'Developer - diagnostics plus remediations and extra detail'
    )
    if ($modeChoice -eq -1) {
        return $null
    }
    $selectedMode = switch ($modeChoice) {
        1 { 'Operator' }
        2 { 'Developer' }
        default { 'ReadOnly' }
    }

    return [PSCustomObject]@{
        Profile  = $selectedProfile
        Scenario = $selectedScenario
        Mode     = $selectedMode
    }
}

function Confirm-LsdrAction {
    <#
    .SYNOPSIS
        Asks the user for confirmation.
    .OUTPUTS
        Boolean indicating user choice.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'UI.psm1 is the interaction layer, not business logic')]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [string]$Message
    )

    Write-Host ''
    $response = Read-Host "  $Message (Yes/No)"
    return ($response -eq 'Yes')
}

Export-ModuleMember -Function @(
    'Show-LsdrBanner'
    'Show-LsdrSessionHeader'
    'Show-LsdrMainMenu'
    'Show-LsdrMenu'
    'Show-LsdrProgress'
    'Show-LsdrFindings'
    'Show-LsdrRecommendations'
    'Select-LsdrRemediationRecommendation'
    'Select-LsdrDiagnosticModules'
    'Show-LsdrRecommendationDetails'
    'Show-LsdrVerificationComparison'
    'Show-LsdrRemediationPreview'
    'Show-LsdrGuidedScanWizard'
    'Confirm-LsdrAction'
)
