#requires -Version 5.1
<#
.SYNOPSIS
    Unit tests for interactive and non-interactive remediation approval gates.
#>
BeforeAll {
    $corePath = Join-Path $PSScriptRoot '..\..\Core'
    Import-Module (Join-Path $corePath 'RemediationEngine.psm1') -Force
}

Describe 'Remediation approval policy' {
    BeforeEach {
        $script:operatorContext = [PSCustomObject]@{
            Mode       = 'Operator'
            IsElevated = $true
        }
        $script:mediumManifest = [PSCustomObject]@{
            remediationId = 'LSDR.REM.RenewDhcpLease'
            riskLevel      = 'Medium'
            requiresAdmin  = $true
        }
        $script:lowManifest = [PSCustomObject]@{
            remediationId = 'LSDR.REM.ClearDnsCache'
            riskLevel      = 'Low'
            requiresAdmin  = $false
        }
    }

    It 'Allows interactive Operator execution to continue to explicit confirmation' {
        $result = Test-LsdrRemediationAllowed -RuntimeContext $script:operatorContext -RemediationManifest $script:mediumManifest -Target ([guid]::NewGuid().ToString())
        $result.IsAllowed | Should -BeTrue
    }

    It 'Rejects non-interactive execution without exact risk approval' {
        $result = Test-LsdrRemediationAllowed -RuntimeContext $script:operatorContext -RemediationManifest $script:lowManifest -NonInteractive
        $result.IsAllowed | Should -BeFalse
        $result.Reason | Should -Match 'ApproveRisk Low'
    }

    It 'Rejects a non-interactive risk mismatch' {
        $result = Test-LsdrRemediationAllowed -RuntimeContext $script:operatorContext -RemediationManifest $script:mediumManifest -ApproveRisk Low -Target 'Adapter' -NonInteractive
        $result.IsAllowed | Should -BeFalse
        $result.Reason | Should -Match 'Risk level mismatch'
    }

    It 'Rejects non-interactive Medium risk without an explicit target' {
        $result = Test-LsdrRemediationAllowed -RuntimeContext $script:operatorContext -RemediationManifest $script:mediumManifest -ApproveRisk Medium -NonInteractive
        $result.IsAllowed | Should -BeFalse
        $result.Reason | Should -Match 'explicit -Target'
    }

    It 'Allows non-interactive Medium risk with exact approval and target' {
        $result = Test-LsdrRemediationAllowed -RuntimeContext $script:operatorContext -RemediationManifest $script:mediumManifest -ApproveRisk Medium -Target ([guid]::NewGuid().ToString()) -NonInteractive
        $result.IsAllowed | Should -BeTrue
    }

    It 'Always blocks actual remediation in ReadOnly mode' {
        $readOnly = [PSCustomObject]@{ Mode = 'ReadOnly'; IsElevated = $true }
        $result = Test-LsdrRemediationAllowed -RuntimeContext $readOnly -RemediationManifest $script:lowManifest
        $result.IsAllowed | Should -BeFalse
        $result.Reason | Should -Match 'ReadOnly'
    }
}
