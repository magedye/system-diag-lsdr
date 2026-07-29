#requires -Version 5.1
BeforeAll {
    $corePath = Join-Path $PSScriptRoot '..\..\Core'
    Import-Module (Join-Path $corePath 'ModuleRegistry.psm1') -Force
}

Describe 'ModuleRegistry Module' {
    Context 'Test-LsdrLegacyPath' {
        It 'Rejects paths under Legacy directory' {
            $root = Split-Path $corePath -Parent
            $legacyPath = Join-Path $root 'Legacy\Incoming\2026-07-24\Aggregate\System-Diagnostics(1).ps1'
            Test-LsdrLegacyPath -Path $legacyPath | Should -BeTrue
        }

        It 'Accepts paths outside Legacy directory' {
            $root = Split-Path $corePath -Parent
            $modulePath = Join-Path $root 'Modules\Diagnostics\Snapshot\Invoke.ps1'
            Test-LsdrLegacyPath -Path $modulePath | Should -BeFalse
        }
    }

    Context 'Test-LsdrModuleManifest' {
        It 'Validates a correct diagnostic manifest' {
            $manifest = [PSCustomObject]@{
                schemaVersion          = '1.0'
                moduleId               = 'LSDR.DIAG.Snapshot'
                displayName            = 'Instant System Snapshot'
                version                = '1.0.0'
                kind                   = 'Diagnostic'
                category               = 'System'
                description            = 'Collects OS and hardware inventory.'
                entryPoint             = 'Invoke.ps1'
                minimumPowerShell      = '5.1'
                supportedPlatforms     = [PSCustomObject]@{ architecture = @('x64'); osFamilies = @('Windows11') }
                requiresAdmin          = $false
                requiresInternet       = $false
                timeoutSeconds         = 60
                estimatedDurationSeconds = 10
                retryPolicy            = 'None'
                dataSensitivity        = 'Low'
                publisher              = 'LSDR'
                license                = 'MIT'
            }
            $result = Test-LsdrModuleManifest -Manifest $manifest -Kind 'Diagnostic'
            $result.IsValid | Should -BeTrue
        }

        It 'Rejects manifest with invalid moduleId pattern' {
            $manifest = [PSCustomObject]@{
                schemaVersion          = '1.0'
                moduleId               = 'INVALID.ID'
                displayName            = 'Test'
                version                = '1.0.0'
                kind                   = 'Diagnostic'
                category               = 'System'
                description            = 'Test'
                entryPoint             = 'Invoke.ps1'
                minimumPowerShell      = '5.1'
                supportedPlatforms     = [PSCustomObject]@{ architecture = @('x64'); osFamilies = @('Windows11') }
                requiresAdmin          = $false
                requiresInternet       = $false
                timeoutSeconds         = 60
                estimatedDurationSeconds = 10
                retryPolicy            = 'None'
                dataSensitivity        = 'Low'
                publisher              = 'LSDR'
                license                = 'MIT'
            }
            $result = Test-LsdrModuleManifest -Manifest $manifest -Kind 'Diagnostic'
            $result.IsValid | Should -BeFalse
        }

        It 'Rejects null manifest' {
            $result = Test-LsdrModuleManifest -Manifest $null -Kind 'Diagnostic'
            $result.IsValid | Should -BeFalse
        }

        It 'Does not throw on a completely empty manifest object (a corrupted/truncated module.json)' {
            # Regression test: `.PSObject.Properties.Name -contains $field`
            # throws under Set-StrictMode when the object has zero
            # properties, unlike a manifest merely missing one field.
            { Test-LsdrModuleManifest -Manifest ([PSCustomObject]@{}) -Kind 'Diagnostic' } | Should -Not -Throw
            $result = Test-LsdrModuleManifest -Manifest ([PSCustomObject]@{}) -Kind 'Diagnostic'
            $result.IsValid | Should -BeFalse
            $result.Errors.Count | Should -BeGreaterThan 0
        }
    }

    Context 'Get-LsdrModuleBasePath' {
        It 'Returns Diagnostics path for Diagnostic kind' {
            $path = Get-LsdrModuleBasePath -Kind 'Diagnostic'
            $path | Should -Match 'Modules\\Diagnostics$'
        }

        It 'Returns Remediations path for Remediation kind' {
            $path = Get-LsdrModuleBasePath -Kind 'Remediation'
            $path | Should -Match 'Modules\\Remediations$'
        }
    }
}
