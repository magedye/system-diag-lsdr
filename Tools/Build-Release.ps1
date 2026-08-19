#requires -Version 5.1
<#
.SYNOPSIS
    Packages the LSDR Toolkit product (not the dev workspace) into a
    distributable ZIP and records its SHA-256 hash.
.DESCRIPTION
    Includes only the files needed to run the product: Core/, Modules/,
    Profiles/, Rules/, Schemas/, Scenarios/, Templates/ (if populated),
    lsdr.ps1, and config.default.json. Excludes Legacy/, Tests/, Tools/,
    the quarantined reference scripts, the source ZIPs, and repository/dev
    documentation - none of that ships with the product.
.PARAMETER OutputDirectory
    Where to write the release ZIP and manifest (default: .\dist).
.PARAMETER AllowDirtyTree
    Skip the default check that requires a clean Git working tree. Not
    recommended for release builds.
.EXAMPLE
    .\Tools\Build-Release.ps1
#>
[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '..\dist'),

    [switch]$AllowDirtyTree
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path $PSScriptRoot -Parent
$corePath = Join-Path $repoRoot 'Core'
Import-Module (Join-Path $corePath 'Contracts.psm1') -Force

$productVersion = Get-LsdrProductVersion
$buildTimestampUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')

# Require a clean source tree for reproducible release builds.
$gitStatus = git -C $repoRoot status --porcelain 2>$null
if (-not $AllowDirtyTree -and -not [string]::IsNullOrWhiteSpace($gitStatus)) {
    throw "The working tree is not clean. Commit or stash changes before building a release, or use -AllowDirtyTree. Dirty files:`n$gitStatus"
}
$commitSha = (git -C $repoRoot rev-parse HEAD 2>$null).Trim()
if ([string]::IsNullOrWhiteSpace($commitSha)) {
    throw 'Unable to determine the current Git commit SHA.'
}

$includePaths = @('Core', 'Modules', 'Profiles', 'Rules', 'Schemas', 'Scenarios', 'Templates', 'lsdr.ps1', 'config.default.json') |
    ForEach-Object { Join-Path $repoRoot $_ } |
    Where-Object { Test-Path -LiteralPath $_ }

$stagingDir = Join-Path $OutputDirectory "staging-$productVersion"
if (Test-Path -LiteralPath $stagingDir) {
    Remove-Item -LiteralPath $stagingDir -Recurse -Force
}
$null = New-Item -ItemType Directory -Path $stagingDir -Force
if (-not (Test-Path -LiteralPath $OutputDirectory)) {
    $null = New-Item -ItemType Directory -Path $OutputDirectory -Force
}

$fileCount = 0
foreach ($path in $includePaths) {
    $item = Get-Item -LiteralPath $path
    if ($item.PSIsContainer) {
        $files = @(Get-ChildItem -LiteralPath $path -Recurse -File -ErrorAction SilentlyContinue)
        if ($files.Count -eq 0) {
            continue
        }
        $destRoot = Join-Path $stagingDir $item.Name
        foreach ($file in $files) {
            if ($file.Name -eq '.gitkeep') {
                continue
            }
            $relative = $file.FullName.Substring($item.FullName.Length).TrimStart('\', '/')
            $destPath = Join-Path $destRoot $relative
            $destDir = Split-Path $destPath -Parent
            if (-not (Test-Path -LiteralPath $destDir)) {
                $null = New-Item -ItemType Directory -Path $destDir -Force
            }
            Copy-Item -LiteralPath $file.FullName -Destination $destPath -Force
            $fileCount++
        }
    }
    else {
        Copy-Item -LiteralPath $item.FullName -Destination (Join-Path $stagingDir $item.Name) -Force
        $fileCount++
    }
}

# Two required static safety checks, re-verified at package time (see AGENTS.md):
# (1) no staged file references Legacy/**, (2) no prohibited commands are present.
Import-Module (Join-Path $corePath 'Security.psm1') -Force
$stagedFiles = Get-ChildItem -LiteralPath $stagingDir -Recurse -File -Include '*.ps1', '*.psm1', '*.psd1'
$violations = [System.Collections.Generic.List[string]]::new()
foreach ($file in $stagedFiles) {
    $content = Get-Content -LiteralPath $file.FullName -Raw

    # TrustedModules.psd1 legitimately declares 'Legacy/**' as its own ExcludedPaths value
    if ($content -match 'Legacy[/\\]' -and $file.Name -ne 'TrustedModules.psd1') {
        $violations.Add("Legacy reference in $($file.FullName)")
    }

    # Security.psm1 legitimately contains these strings as detection patterns, not usage
    if ($file.Name -ne 'Security.psm1') {
        $prohibited = Test-LsdrProhibitedCommand -Content $content
        if (-not $prohibited.IsClean) {
            $violations.Add("Prohibited command in $($file.FullName): $($prohibited.Violations -join ', ')")
        }
    }
}
if ($violations.Count -gt 0) {
    Remove-Item -LiteralPath $stagingDir -Recurse -Force
    throw "Release packaging safety check failed:`n$($violations -join "`n")"
}

$zipName = "LSDR-$productVersion.zip"
$zipPath = Join-Path $OutputDirectory $zipName
if (Test-Path -LiteralPath $zipPath) {
    Remove-Item -LiteralPath $zipPath -Force
}
Compress-Archive -Path (Join-Path $stagingDir '*') -DestinationPath $zipPath -CompressionLevel Optimal

$zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$zipInfo = Get-Item -LiteralPath $zipPath

$manifest = [PSCustomObject]@{
    productVersion    = $productVersion
    commitSha         = $commitSha
    sourceTreeDirty   = [bool]$AllowDirtyTree
    buildTimestampUtc = $buildTimestampUtc
    zipFileName       = $zipName
    sha256            = $zipHash
    sizeBytes         = $zipInfo.Length
    fileCount         = $fileCount
    includedTopLevel  = @($includePaths | ForEach-Object { Split-Path $_ -Leaf })
}

$manifestPath = Join-Path $OutputDirectory "LSDR-$productVersion.manifest.json"
$manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $manifestPath -Encoding UTF8

Remove-Item -LiteralPath $stagingDir -Recurse -Force

Write-Output "Release built: $zipPath"
Write-Output "SHA-256: $zipHash"
Write-Output "Manifest: $manifestPath"

return $manifest
