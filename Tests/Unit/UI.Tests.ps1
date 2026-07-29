#requires -Version 5.1
<#
.SYNOPSIS
    Unit tests for non-visual TUI selection behavior.
#>
BeforeAll {
    $corePath = Join-Path $PSScriptRoot '..\..\Core'
    Import-Module (Join-Path $corePath 'UI.psm1') -Force
}

Describe 'LSDR console TUI selection' {
    It 'Maps main-menu option 1 to Favorites' {
        Mock Read-Host -ModuleName UI { '1' }
        Show-LsdrMainMenu -Mode ReadOnly -IsElevated $false | Should -Be 'Favorites'
    }

    It 'Maps main-menu option 13 to Exit' {
        Mock Read-Host -ModuleName UI { '13' }
        Show-LsdrMainMenu -Mode ReadOnly -IsElevated $false | Should -Be 'Exit'
    }

    It 'Returns de-duplicated module IDs from comma-separated custom selection' {
        Mock Read-Host -ModuleName UI { '1,2,1' }
        $modules = @(
            [PSCustomObject]@{ ModuleId = 'LSDR.DIAG.Snapshot'; DisplayName = 'Snapshot' }
            [PSCustomObject]@{ ModuleId = 'LSDR.DIAG.NetworkDns'; DisplayName = 'Network' }
        )

        $selected = @(Select-LsdrDiagnosticModules -Modules $modules)
        $selected | Should -Be @('LSDR.DIAG.Snapshot', 'LSDR.DIAG.NetworkDns')
    }
}
