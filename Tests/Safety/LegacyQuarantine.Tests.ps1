#requires -Version 5.1
<#
.SYNOPSIS
    Safety tests - verifies legacy quarantine and prohibited command enforcement.
#>
BeforeAll {
    $rootPath = Join-Path $PSScriptRoot '..\..'
    $corePath = Join-Path $rootPath 'Core'
    Import-Module (Join-Path $corePath 'ModuleRegistry.psm1') -Force
    Import-Module (Join-Path $corePath 'Security.psm1') -Force
}

Describe 'Safety: Legacy Quarantine' {
    It 'Legacy directory exists with quarantine manifest' {
        $manifestPath = Join-Path $rootPath 'Legacy\Incoming\2026-07-24\Aggregate\quarantine-manifest.json'
        Test-Path -LiteralPath $manifestPath | Should -BeTrue
    }

    It 'Quarantine manifest contains correct SHA-256 hashes' {
        $manifestPath = Join-Path $rootPath 'Legacy\Incoming\2026-07-24\Aggregate\quarantine-manifest.json'
        $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json

        $manifest.files[0].sha256 | Should -Be '67833a5498fdaea62ce563225b8c6d8800587200ce2d1c7a45d20a10f5273267'
        $manifest.files[1].sha256 | Should -Be 'afd0a716a3e1baff8c3214c1d6adb5c705dbe95a6608bde0f90ab5132799556b'
    }

    It 'Legacy scripts exist byte-for-byte with verified hashes' {
        $diagScript = Join-Path $rootPath 'Legacy\Incoming\2026-07-24\Aggregate\System-Diagnostics(1).ps1'
        $resScript = Join-Path $rootPath 'Legacy\Incoming\2026-07-24\Aggregate\SystemResourceDiagnostic_v6.ps1'

        (Get-FileHash -LiteralPath $diagScript -Algorithm SHA256).Hash.ToLower() | Should -Be '67833a5498fdaea62ce563225b8c6d8800587200ce2d1c7a45d20a10f5273267'
        (Get-FileHash -LiteralPath $resScript -Algorithm SHA256).Hash.ToLower() | Should -Be 'afd0a716a3e1baff8c3214c1d6adb5c705dbe95a6608bde0f90ab5132799556b'
    }

    It 'Module discovery rejects Legacy paths' {
        $legacyPath = Join-Path $rootPath 'Legacy\Incoming\2026-07-24\Aggregate'
        Test-LsdrLegacyPath -Path $legacyPath | Should -BeTrue
    }

    It 'No production file references Legacy directory' {
        $coreFiles = Get-ChildItem -Path $corePath -Filter '*.psm1' -File
        foreach ($file in $coreFiles) {
            $content = Get-Content -LiteralPath $file.FullName -Raw
            # ModuleRegistry legitimately references Legacy for rejection logic
            if ($file.Name -eq 'ModuleRegistry.psm1') { continue }
            $content | Should -Not -Match 'Legacy[/\\]Incoming' -Because "$($file.Name) must not reference Legacy/Incoming"
        }
    }
}

Describe 'Safety: Prohibited Commands' {
    It 'No production module contains Invoke-Expression' {
        $coreFiles = Get-ChildItem -Path $corePath -Filter '*.psm1' -File
        foreach ($file in $coreFiles) {
            # Security.psm1 contains prohibited strings as detection patterns, not usage
            if ($file.Name -eq 'Security.psm1') { continue }
            $content = Get-Content -LiteralPath $file.FullName -Raw
            $result = Test-LsdrProhibitedCommand -Content $content
            $result.IsClean | Should -BeTrue -Because "$($file.Name) must not contain prohibited commands: $($result.Violations -join ', ')"
        }
    }

    It 'Entry point does not contain prohibited commands' {
        $entryPoint = Join-Path $rootPath 'lsdr.ps1'
        $content = Get-Content -LiteralPath $entryPoint -Raw
        $result = Test-LsdrProhibitedCommand -Content $content
        $result.IsClean | Should -BeTrue
    }
}
