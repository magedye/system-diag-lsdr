#requires -Version 5.1
<#
.SYNOPSIS
    Unit tests for diagnosis-to-remediation recommendation policy.
#>
BeforeAll {
    $script:repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $corePath = Join-Path $script:repoRoot 'Core'
    Import-Module (Join-Path $corePath 'ModuleRegistry.psm1') -Force
    Import-Module (Join-Path $corePath 'DiagnosticsEngine.psm1') -Force
    $script:config = Get-Content -LiteralPath (Join-Path $script:repoRoot 'config.default.json') -Raw -Encoding UTF8 | ConvertFrom-Json

        function New-TestFinding {
            [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test helper builds an in-memory object; no system state is changed.')]
            param(
                [string]$RuleId,
                [string]$ModuleId,
                [string]$TargetKey,
                [string]$Recommendation = 'Review the finding.'
            )

        return [PSCustomObject]@{
            findingId       = [guid]::NewGuid().ToString()
            status          = 'Finding'
            ruleId          = $RuleId
            moduleId        = $ModuleId
            targetKey       = $TargetKey
            title           = "Finding $RuleId"
            summary         = 'Test finding summary.'
            recommendation  = $Recommendation
        }
    }
}

Describe 'Diagnosis-to-remediation recommendation policy' {
    It 'Maps a DNS resolution failure to the registered DNS cache remediation' {
        $context = [PSCustomObject]@{ Mode = 'Operator'; IsElevated = $false }
        $finding = New-TestFinding -RuleId 'NET.DNS.ResolutionFailed' -ModuleId 'LSDR.DIAG.NetworkDns' -TargetKey 'example.test'

        $actions = @(Get-LsdrRecommendedActions -Findings @($finding) -RuntimeContext $context -Config $script:config)

        $actions.Count | Should -Be 1
        $actions[0].remediationId | Should -Be 'LSDR.REM.ClearDnsCache'
        $actions[0].availability | Should -Be 'Available'
        $actions[0].verificationModuleIds | Should -Contain 'LSDR.DIAG.NetworkDns'
    }

    It 'Allows preview but blocks execution in ReadOnly mode' {
        $context = [PSCustomObject]@{ Mode = 'ReadOnly'; IsElevated = $false }
        $finding = New-TestFinding -RuleId 'DISK.Capacity.High' -ModuleId 'LSDR.DIAG.DiskHealth' -TargetKey 'C:'

        $action = @(Get-LsdrRecommendedActions -Findings @($finding) -RuntimeContext $context -Config $script:config)[0]

        $action.availability | Should -Be 'PreviewOnly'
        $action.canPreview | Should -BeTrue
        $action.canExecute | Should -BeFalse
    }

    It 'Requires an exact interface GUID before offering DHCP renewal' {
        $context = [PSCustomObject]@{ Mode = 'Operator'; IsElevated = $true }
        $validGuid = [guid]::NewGuid().ToString()
        $validFinding = New-TestFinding -RuleId 'NET.Gateway.Missing' -ModuleId 'LSDR.DIAG.NetworkDns' -TargetKey $validGuid
        $legacyFinding = New-TestFinding -RuleId 'NET.Gateway.Missing' -ModuleId 'LSDR.DIAG.NetworkDns' -TargetKey 'Intel Ethernet'

        $validAction = @(Get-LsdrRecommendedActions -Findings @($validFinding) -RuntimeContext $context -Config $script:config)[0]
        $legacyAction = @(Get-LsdrRecommendedActions -Findings @($legacyFinding) -RuntimeContext $context -Config $script:config)[0]

        $validAction.availability | Should -Be 'Available'
        $validAction.target | Should -Be $validGuid
        $legacyAction.availability | Should -Be 'Unavailable'
        $legacyAction.blockedReason | Should -Match 'interface GUID'
    }

    It 'Only makes an exact allowlisted service executable' {
        $context = [PSCustomObject]@{ Mode = 'Operator'; IsElevated = $true }
        $allowed = New-TestFinding -RuleId 'SVC.AutoStopped' -ModuleId 'LSDR.DIAG.ProcessService' -TargetKey 'BITS'
        $notAllowed = New-TestFinding -RuleId 'SVC.AutoStopped' -ModuleId 'LSDR.DIAG.ProcessService' -TargetKey 'UnapprovedService'

        $allowedAction = @(Get-LsdrRecommendedActions -Findings @($allowed) -RuntimeContext $context -Config $script:config)[0]
        $blockedAction = @(Get-LsdrRecommendedActions -Findings @($notAllowed) -RuntimeContext $context -Config $script:config)[0]

        $allowedAction.availability | Should -Be 'Available'
        $allowedAction.target | Should -Be 'BITS'
        $blockedAction.availability | Should -Be 'Unavailable'
        $blockedAction.blockedReason | Should -Match 'allowlist'
    }

    It 'Presents Windows Update service repair before cache recreation' {
        $context = [PSCustomObject]@{ Mode = 'Operator'; IsElevated = $true }
        $finding = New-TestFinding -RuleId 'UPD.FailureCluster' -ModuleId 'LSDR.DIAG.WindowsUpdate' -TargetKey 'Host'

        $actions = @(Get-LsdrRecommendedActions -Findings @($finding) -RuntimeContext $context -Config $script:config)

        $actions.Count | Should -Be 2
        $actions[0].remediationId | Should -Be 'LSDR.REM.RepairWindowsUpdateServices'
        $actions[1].remediationId | Should -Be 'LSDR.REM.ClearWindowsUpdateDownloadCache'
        $actions[0].priority | Should -BeLessThan $actions[1].priority
    }

    It 'Keeps prohibited security changes as guidance only' {
        $context = [PSCustomObject]@{ Mode = 'Developer'; IsElevated = $true }
        $finding = New-TestFinding -RuleId 'SEC.FirewallDisabled' -ModuleId 'LSDR.DIAG.SecurityPosture' -TargetKey 'Domain' -Recommendation 'Review firewall configuration manually.'

        $action = @(Get-LsdrRecommendedActions -Findings @($finding) -RuntimeContext $context -Config $script:config)[0]

        $action.kind | Should -Be 'Guidance'
        $action.remediationId | Should -BeNullOrEmpty
        $action.canExecute | Should -BeFalse
    }

    It 'Defines targeted verification modules for every trusted remediation' {
        foreach ($remediationId in @(Get-LsdrTrustedModuleIds -Kind Remediation)) {
            $moduleIds = @(Get-LsdrRemediationVerificationModuleIds -RemediationId $remediationId)
            $moduleIds.Count | Should -BeGreaterThan 0 -Because "$remediationId needs a targeted post-remediation scan"
            foreach ($moduleId in $moduleIds) {
                (Get-LsdrTrustedModuleIds -Kind Diagnostic) | Should -Contain $moduleId
            }
        }
    }
}
