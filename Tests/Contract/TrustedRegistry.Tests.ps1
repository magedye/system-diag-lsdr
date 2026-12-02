#requires -Version 5.1
<#
.SYNOPSIS
    Contract tests for the trusted module registry.
.DESCRIPTION
    Verifies that Core/TrustedModules.psd1 is the actual enforcement point for
    module discovery: only listed IDs are trusted, and the live registry
    (Modules/Diagnostics + Modules/Remediations) exactly matches the allowlist
    for every module that is actually discoverable on disk.
#>
BeforeAll {
    $corePath = Join-Path $PSScriptRoot '..\..\Core'
    Import-Module (Join-Path $corePath 'ModuleRegistry.psm1') -Force
    Import-Module (Join-Path $corePath 'Config.psm1') -Force
}

Describe 'Contract: Trusted Module Registry' {
    Context 'Get-LsdrTrustedModuleIds' {
        It 'Lists exactly the 12 trusted diagnostic module IDs' {
            $ids = Get-LsdrTrustedModuleIds -Kind 'Diagnostic'
            $ids.Count | Should -Be 12
            $ids | Should -Contain 'LSDR.DIAG.Snapshot'
            $ids | Should -Contain 'LSDR.DIAG.WindowsUpdate'
            $ids | Should -Contain 'LSDR.DIAG.RuntimeInspector'
        }

        It 'Lists exactly the 7 trusted remediation module IDs' {
            $ids = Get-LsdrTrustedModuleIds -Kind 'Remediation'
            $ids.Count | Should -Be 7
            $ids | Should -Contain 'LSDR.REM.ClearDnsCache'
            $ids | Should -Contain 'LSDR.REM.RepairSystemFiles'
        }
    }

    Context 'Test-LsdrModuleTrusted' {
        It 'Accepts a trusted diagnostic module ID' {
            Test-LsdrModuleTrusted -ModuleId 'LSDR.DIAG.CpuKernel' -Kind 'Diagnostic' | Should -BeTrue
        }

        It 'Rejects an unknown diagnostic module ID' {
            Test-LsdrModuleTrusted -ModuleId 'LSDR.DIAG.NotARealModule' -Kind 'Diagnostic' | Should -BeFalse
        }

        It 'Rejects a diagnostic ID when checked against the Remediation allowlist' {
            Test-LsdrModuleTrusted -ModuleId 'LSDR.DIAG.CpuKernel' -Kind 'Remediation' | Should -BeFalse
        }

        It 'Rejects an unlisted remediation ID such as a hypothetical ClearEventLog' {
            Test-LsdrModuleTrusted -ModuleId 'LSDR.REM.ClearEventLog' -Kind 'Remediation' | Should -BeFalse
        }
    }

    Context 'Get-LsdrModuleRegistry only returns trusted modules' {
        It 'Every discovered diagnostic module is in the trusted allowlist' {
            $registry = Get-LsdrModuleRegistry -Kind 'Diagnostic'
            $trusted = Get-LsdrTrustedModuleIds -Kind 'Diagnostic'
            foreach ($mod in $registry) {
                $trusted | Should -Contain $mod.ModuleId
                $mod.IsTrusted | Should -BeTrue
            }
        }

        It 'Every discovered remediation module is in the trusted allowlist' {
            $registry = Get-LsdrModuleRegistry -Kind 'Remediation'
            $trusted = Get-LsdrTrustedModuleIds -Kind 'Remediation'
            foreach ($mod in $registry) {
                $trusted | Should -Contain $mod.ModuleId
                $mod.IsTrusted | Should -BeTrue
            }
        }
    }

    Context 'Get-LsdrTrustedRegistryHash' {
        It 'Returns a 64-character hex string' {
            $hash = Get-LsdrTrustedRegistryHash
            $hash | Should -Match '^[0-9a-f]{64}$'
        }

        It 'Is stable across repeated calls when the registry has not changed' {
            $hash1 = Get-LsdrTrustedRegistryHash
            $hash2 = Get-LsdrTrustedRegistryHash
            $hash1 | Should -Be $hash2
        }
    }

    Context 'Configuration hash is not a placeholder' {
        It 'Get-LsdrConfigHash produces a real hash for the default config' {
            $defaultConfig = Read-LsdrJsonFile -Path (Get-LsdrDefaultConfigPath)
            $hash = Get-LsdrConfigHash -Config $defaultConfig
            $hash | Should -Match '^[0-9a-f]{64}$'
        }
    }
}
