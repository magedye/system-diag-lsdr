#requires -Version 5.1
<#
.SYNOPSIS
    Packages the LSDR Toolkit product (not the dev workspace) into a
    distributable ZIP and records its SHA-256 hash.
.DESCRIPTION
    Packages the shared LSDR core, Inspector, and controlled verification tools.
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
    [string]$OutputDirectory,

    [ValidatePattern('^\d+\.\d+\.\d+-rc\.\d+$')][string]$ReleaseCandidate,

    [switch]$AllowDirtyTree,

    [string]$QualificationEvidencePath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path $PSScriptRoot -Parent
$corePath = Join-Path $repoRoot 'Core'
Import-Module (Join-Path $corePath 'Contracts.psm1') -Force

$productVersion = Get-LsdrProductVersion
if ($ReleaseCandidate -and -not $ReleaseCandidate.StartsWith($productVersion+'-rc.',[StringComparison]::Ordinal)) { throw 'Release candidate does not match the product version.' }
$releaseLeaf = if ($ReleaseCandidate) { "LSDR-$ReleaseCandidate-Standard" } else { "LSDR-$productVersion" }
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $repoRoot 'dist' }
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

$includePaths = @(
    'Core', 'Modules', 'Profiles', 'Rules', 'Schemas', 'Scenarios', 'Templates',
    'Config/inspector.json', 'lsdr.ps1', 'Inspect-Windows.ps1', 'config.default.json',
    'README-AR.html', 'LICENSE', 'NOTICE.md', 'Docs/Inspector', 'Docs/Post-MVP-Integration.md',
    'Tests/Inspector', 'Tools/Sign-WindowsInspector.ps1', 'Tools/Test-WindowsInspectorPackage.ps1',
    'Tools/Test-WindowsInspectorOnWindows.ps1'
)

Import-Module (Join-Path $corePath 'Security.psm1') -Force
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
if (-not (Test-LsdrPathSafe -Path $OutputDirectory)) { throw 'Output must be a safe local directory.' }
$null = [IO.Directory]::CreateDirectory($OutputDirectory)
$zipPath = Join-Path $OutputDirectory "$releaseLeaf.zip"
$manifestPath = Join-Path $OutputDirectory "$releaseLeaf.manifest.json"
if ((Test-Path -LiteralPath $zipPath) -or (Test-Path -LiteralPath $manifestPath)) {
    throw 'The release already exists in this output directory. Select a new directory.'
}
$stagingDir = Join-Path $OutputDirectory ('staging-' + [guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($stagingDir)
try {
    $fileCount = 0
    $tracked = @(git --literal-pathspecs -C $repoRoot ls-files --stage -- @includePaths)
    if ($LASTEXITCODE -ne 0 -or $tracked.Count -eq 0) { throw 'Could not read the tracked release file inventory.' }
    foreach ($record in $tracked) {
        if ($record -notmatch '^100(?:644|755) [a-f0-9]+ 0\t([A-Za-z0-9_. /-]+)$') {
            throw 'Unsupported file type, path, or unresolved index entry in the release inventory.'
        }
        $relativePath = $Matches[1]
        if ([IO.Path]::GetFileName($relativePath) -eq '.gitkeep') { continue }
        $source = Join-Path $repoRoot $relativePath
        $destination = Join-Path $stagingDir $relativePath
        if (-not (Test-LsdrPathSafe -Path $source -ApprovedRoot $repoRoot -MustExist) -or
            -not (Test-Path -LiteralPath $source -PathType Leaf)) {
            throw "Release source is missing or unsafe: $relativePath"
        }
        $null = [IO.Directory]::CreateDirectory((Split-Path $destination -Parent))
        Copy-Item -LiteralPath $source -Destination $destination -ErrorAction Stop
        $fileCount++
    }

    # Two required static safety checks, re-verified at package time (see AGENTS.md):
    # (1) no staged file references Legacy/**, (2) no prohibited commands are present.
    $stagedFiles = Get-ChildItem -LiteralPath $stagingDir -Recurse -File -Include '*.ps1', '*.psm1', '*.psd1' |
        Where-Object { -not $_.FullName.StartsWith((Join-Path $stagingDir 'Tests') + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) }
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
        throw "Release packaging safety check failed:`n$($violations -join "`n")"
    }

    if ($QualificationEvidencePath) {
        $evidence = [IO.Path]::GetFullPath($QualificationEvidencePath)
        if (-not (Test-LsdrPathSafe -Path $evidence -MustExist) -or -not (Test-Path -LiteralPath $evidence -PathType Leaf)) {
            throw 'Qualification evidence must be a safe local JSON file.'
        }
        $null = Get-Content -LiteralPath $evidence -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        Copy-Item -LiteralPath $evidence -Destination (Join-Path $stagingDir 'QUALIFICATION.json')
        $fileCount++
    }
    $records = @(
        Get-ChildItem -LiteralPath $stagingDir -Recurse -File | Sort-Object FullName | ForEach-Object {
            [pscustomobject]@{
                path = $_.FullName.Substring($stagingDir.Length + 1).Replace('\', '/')
                sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                sizeBytes = $_.Length
            }
        }
    )
    $packageManifest = [pscustomobject]@{
        schemaVersion = '1.0'; productVersion = $productVersion; commitSha = $commitSha
        releaseCandidate = $ReleaseCandidate; signingState = 'UnsignedBuild'; builtAtUtc = $buildTimestampUtc; files = $records
    }
    $packageManifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $stagingDir 'PACKAGE-MANIFEST.json') -Encoding UTF8
    $fileCount++
    $zipName = [IO.Path]::GetFileName($zipPath)
    Compress-Archive -Path (Join-Path $stagingDir '*') -DestinationPath $zipPath -CompressionLevel Optimal
    $zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $zipInfo = Get-Item -LiteralPath $zipPath

    $manifest = [PSCustomObject]@{
        productVersion    = $productVersion
        releaseCandidate  = $ReleaseCandidate
        profile           = 'Standard'
        commitSha         = $commitSha
        sourceTreeDirty   = -not [string]::IsNullOrWhiteSpace($gitStatus)
        buildTimestampUtc = $buildTimestampUtc
        zipFileName       = $zipName
        sha256            = $zipHash
        sizeBytes         = $zipInfo.Length
        fileCount         = $fileCount
        includedPaths     = @($includePaths)
    }

    $manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $manifestPath -Encoding UTF8

}
finally {
    if (Test-LsdrPathSafe -Path $stagingDir -ApprovedRoot $OutputDirectory -MustExist) {
        [IO.Directory]::Delete($stagingDir, $true)
    }
}

Write-Output "Release built: $zipPath"
Write-Output "SHA-256: $zipHash"
Write-Output "Manifest: $manifestPath"

return $manifest
