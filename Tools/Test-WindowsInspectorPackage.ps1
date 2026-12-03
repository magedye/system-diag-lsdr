#requires -Version 5.1
<#
.SYNOPSIS
    Verifies the exact file inventory, hashes, and optional Windows signatures.
.DESCRIPTION
    Read-only verification. A local manifest proves byte consistency, not
    publisher trust. Authenticode verification requires Windows. The optional
    AllowSigningChanges mode is for the signing workflow: a valid signature
    from the explicitly selected certificate may have been appended, but the
    original unsigned code must still match the original build hash exactly.
#>
[CmdletBinding()]
param(
    [string]$PackageRoot = (Split-Path $PSScriptRoot -Parent),
    [string]$ManifestPath,
    [switch]$RequireSignatures,
    [switch]$RequireTimestamp,
    [ValidatePattern('^[A-Fa-f0-9]{40}$')][string]$ExpectedThumbprint,
    [switch]$AllowSigningChanges
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-PackagePath {
    param([string]$Path)
    if (-not [IO.Path]::IsPathRooted($Path) -or $Path -match '^[\\/]{2}') { return $false }
    try {
        $windows = -not $PSVersionTable.ContainsKey('Platform') -or $PSVersionTable.Platform -eq 'Win32NT'
        if ($windows -and $Path -notmatch '^[A-Za-z]:[\\/]') { return $false }
        $full=[IO.Path]::GetFullPath($Path)
        $driveRoot=[IO.Path]::GetPathRoot($full)
        if ($windows) {
            $drive=New-Object IO.DriveInfo($driveRoot)
            if ($drive.DriveType -eq [IO.DriveType]::Network) { return $false }
        }
        # Check each ancestor before touching the next component. Looking up
        # the leaf first can already traverse a junction or remote mapping.
        $cursor=$driveRoot
        $rootItem=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
        if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
        foreach ($segment in $full.Substring($driveRoot.Length).Split([char[]]@('\','/'),[StringSplitOptions]::RemoveEmptyEntries)) {
            $cursor=Join-Path $cursor $segment
            try { $item=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop }
            catch {
                if ($_.CategoryInfo.Category -eq [Management.Automation.ErrorCategory]::ObjectNotFound) { return $true }
                return $false
            }
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
        }
        return $true
    } catch { return $false }
}

function Get-PackageBytesHash {
    param([byte[]]$Bytes)
    $hash = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($hash.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant() }
    finally { $hash.Dispose() }
}

function Test-OriginalCodeHash {
    param([string]$Path,[string]$ExpectedHash)
    if (-not (Test-PackagePath -Path $Path)) { return $false }
    if ((Get-Item -LiteralPath $Path -Force).Length -gt 16777216) { return $false }
    $bytes = [IO.File]::ReadAllBytes($Path)
    # Package sources are UTF-8. Work with byte offsets so BOM and newlines
    # remain intact. Only an Authenticode suffix may be removed.
    $marker = [Text.Encoding]::ASCII.GetBytes('# SIG # Begin signature block')
    $index = -1
    for ($i=0; $i -le $bytes.Length-$marker.Length; $i++) {
        if ($i -gt 0 -and $bytes[$i-1] -ne 10) { continue }
        $match = $true
        for ($j=0; $j -lt $marker.Length; $j++) { if ($bytes[$i+$j] -ne $marker[$j]) { $match=$false; break } }
        if ($match) { $index=$i; break }
    }
    if ($index -lt 0) { return $false }
    # Windows signing may add one newline separator before its signature.
    $lengths = @($index)
    if ($index -ge 2 -and $bytes[$index-2] -eq 13 -and $bytes[$index-1] -eq 10) { $lengths += ($index-2) }
    if ($index -ge 1 -and $bytes[$index-1] -eq 10) { $lengths += ($index-1) }
    foreach ($length in $lengths) {
        $prefix = New-Object byte[] $length
        if ($length -gt 0) { [Array]::Copy($bytes,0,$prefix,0,$length) }
        if ((Get-PackageBytesHash -Bytes $prefix) -eq $ExpectedHash.ToLowerInvariant()) { return $true }
    }
    return $false
}

$rows = New-Object 'Collections.Generic.List[object]'
$errors = New-Object 'Collections.Generic.List[string]'
$warnings = New-Object 'Collections.Generic.List[string]'
$signatureAvailable = $false
$signaturesRequired = [bool]($RequireSignatures -or $RequireTimestamp)
$signatureCheckRequested = $signaturesRequired -or [bool]$AllowSigningChanges
$trustedPublishers = @{}
$manifestHash = $null
$selectedManifest = $null
$signingState = 'Unknown'
$baseIndex = @{}
try {
    $root = [IO.Path]::GetFullPath($PackageRoot).TrimEnd([char[]]@('/','\'))
    if (-not (Test-PackagePath -Path $root) -or -not (Test-Path -LiteralPath $root -PathType Container)) { throw 'Package root is not a safe local directory.' }
    if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
        $signed = Join-Path $root 'SIGNED-MANIFEST.json'
        if (-not (Test-PackagePath -Path $signed)) { throw 'Preferred signed manifest is not a safe local path.' }
        $ManifestPath = if (Test-Path -LiteralPath $signed -PathType Leaf) { $signed } else { Join-Path $root 'PACKAGE-MANIFEST.json' }
    }
    $selectedManifest = [IO.Path]::GetFullPath($ManifestPath)
    if (-not (Test-PackagePath -Path $selectedManifest) -or -not (Test-Path -LiteralPath $selectedManifest -PathType Leaf)) { throw 'Manifest is not a safe local file.' }
    if ((Get-Item -LiteralPath $selectedManifest).Length -gt 4194304) { throw 'Manifest exceeds the 4 MiB limit.' }
    $manifestHash = (Get-FileHash -LiteralPath $selectedManifest -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifest = [IO.File]::ReadAllText($selectedManifest,[Text.Encoding]::UTF8) | ConvertFrom-Json
    if ($manifest.schemaVersion -isnot [string] -or $manifest.schemaVersion -ne '1.0' -or $null -eq $manifest.PSObject.Properties['files'] -or $manifest.files -isnot [System.Array] -or $manifest.files.Count -eq 0 -or $manifest.files.Count -gt 5000) { throw 'Unsupported or empty package manifest.' }
    $signingState = if ($null -ne $manifest.PSObject.Properties['signingState']) { [string]$manifest.signingState } else { 'Unknown' }
    $signedProfile = $signingState -in @('SignedLocally','PartiallySigned')
    if ([IO.Path]::GetFileName($selectedManifest) -eq 'SIGNED-MANIFEST.json' -and -not $signedProfile) { throw 'The signed manifest does not declare a signed profile.' }
    if ($signedProfile) {
        $signaturesRequired = $true
        $signatureCheckRequested = $true
        $baseManifestPath=Join-Path $root 'PACKAGE-MANIFEST.json'
        if ($null -eq $manifest.PSObject.Properties['baseManifestSha256'] -or -not (Test-PackagePath -Path $baseManifestPath) -or -not (Test-Path -LiteralPath $baseManifestPath -PathType Leaf) -or (Get-FileHash -LiteralPath $baseManifestPath -Algorithm SHA256).Hash -ne $manifest.baseManifestSha256) { throw 'The signed manifest does not match the preserved original build manifest.' }
        if ((Get-Item -LiteralPath $baseManifestPath).Length -gt 4194304) { throw 'The base manifest exceeds 4 MiB.' }
        $baseManifest = [IO.File]::ReadAllText($baseManifestPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
        if ($baseManifest.signingState -ne 'UnsignedBuild' -or $baseManifest.productVersion -ne $manifest.productVersion -or
            $baseManifest.files -isnot [array] -or $baseManifest.files.Count -ne $manifest.files.Count) {
            throw 'The signed manifest version or inventory differs from the base build.'
        }
        $baseCandidate = $baseManifest.PSObject.Properties['releaseCandidate']
        $signedCandidate = $manifest.PSObject.Properties['releaseCandidate']
        if (($null -eq $baseCandidate) -ne ($null -eq $signedCandidate) -or
            ($null -ne $baseCandidate -and $baseCandidate.Value -ne $signedCandidate.Value)) {
            throw 'The signed manifest identifies a different release candidate.'
        }
        $baseCommit = $baseManifest.PSObject.Properties['commitSha']
        $signedCommit = $manifest.PSObject.Properties['commitSha']
        if (($null -eq $baseCommit) -ne ($null -eq $signedCommit) -or ($null -ne $baseCommit -and $baseCommit.Value -ne $signedCommit.Value)) {
            throw 'The signed manifest identifies a different source commit.'
        }
        foreach ($entry in $baseManifest.files) {
            $key = [string]$entry.path
            if (-not $key -or $baseIndex.ContainsKey($key)) { throw 'The base build inventory is malformed.' }
            $baseIndex[$key] = $entry
        }
        $declaredSigner = [string]$manifest.signerThumbprint
        if ($declaredSigner -notmatch '^[A-Fa-f0-9]{40}$') { throw 'The signed manifest requires a valid signer thumbprint.' }
        if ($ExpectedThumbprint -and $ExpectedThumbprint -ne $declaredSigner) { throw 'The signed manifest declares an unexpected signer.' }
        if (-not $ExpectedThumbprint) { $ExpectedThumbprint = $declaredSigner }
    }
    $isWindowsHost = -not $PSVersionTable.ContainsKey('Platform') -or $PSVersionTable.Platform -eq 'Win32NT'
    if ($signatureCheckRequested -and $isWindowsHost) {
        $null = Get-Command Get-AuthenticodeSignature -ErrorAction Stop; $signatureAvailable=$true
        foreach ($store in @('Cert:\CurrentUser\TrustedPublisher','Cert:\LocalMachine\TrustedPublisher')) {
            try { foreach ($certificate in @(Get-ChildItem -LiteralPath $store -ErrorAction Stop)) { $trustedPublishers[$certificate.Thumbprint]=$true } }
            catch { $warnings.Add('A TrustedPublisher store could not be read; unattended AllSigned readiness cannot be established for that store.') }
        }
    }
    if ($AllowSigningChanges -and [string]::IsNullOrWhiteSpace($ExpectedThumbprint)) { throw 'AllowSigningChanges requires the expected certificate thumbprint.' }
    $seen = @{}
    foreach ($file in @($manifest.files)) {
        $relative = [string]$file.path
        if ([string]::IsNullOrWhiteSpace($relative) -or $relative -match '(^/|\\|:|(^|/)\.\.?(/|$))' -or $relative -match '^(Legacy|Reference|\.git)(/|$)' -or $relative -match '^(PACKAGE-MANIFEST|SIGNED-MANIFEST)\.json$') { throw 'Manifest contains an unsafe or excluded relative path.' }
        if ($seen.ContainsKey($relative.ToLowerInvariant())) { throw 'Manifest contains duplicate paths.' }
        $seen[$relative.ToLowerInvariant()] = $true
        if ([string]$file.sha256 -notmatch '^[A-Fa-f0-9]{64}$' -or ($file.sizeBytes -isnot [int] -and $file.sizeBytes -isnot [long]) -or [long]$file.sizeBytes -lt 0) { throw 'Manifest contains an invalid hash or size.' }
        $path = [IO.Path]::GetFullPath((Join-Path $root $relative))
        if (-not $path.StartsWith($root+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) -or -not (Test-PackagePath -Path $path)) { throw 'Manifest path escapes the package or traverses a reparse point.' }
        $executable = [IO.Path]::GetExtension($relative) -in @('.ps1','.psm1','.psd1')
        if ($baseIndex.Count -gt 0 -and -not $baseIndex.ContainsKey($relative)) { throw 'Signed payload membership differs from the base build.' }
        if ($baseIndex.Count -gt 0 -and -not $executable -and
            ($file.sha256 -ne $baseIndex[$relative].sha256 -or $file.sizeBytes -ne $baseIndex[$relative].sizeBytes)) {
            throw 'An unsigned payload file changed after the base build.'
        }
        $row = [ordered]@{path=$relative; hashStatus='Missing'; actualSha256=$null; signatureStatus=if(-not $executable){'NotApplicable'}elseif($signatureCheckRequested){'NotExecuted'}else{'NotRequired'}; signerThumbprint=$null; publisherTrusted=$null; timestampPresent=$null; executable=$executable}
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
            $row.actualSha256=$actual.ToLowerInvariant()
            $size = (Get-Item -LiteralPath $path).Length
            $row.hashStatus = if ($actual -eq $file.sha256 -and $size -eq [long]$file.sizeBytes) { 'Matched' } else { 'Mismatch' }
            if ($executable -and $signatureAvailable) {
                $signature = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
                $row.signatureStatus = [string]$signature.Status
                if ($null -ne $signature.SignerCertificate) { $row.signerThumbprint = $signature.SignerCertificate.Thumbprint; $row.publisherTrusted=$trustedPublishers.ContainsKey($row.signerThumbprint) }
                $row.timestampPresent = $null -ne $signature.TimeStamperCertificate
                if ($row.signatureStatus -eq 'Valid' -and $ExpectedThumbprint -and $row.signerThumbprint -ne $ExpectedThumbprint) { $row.signatureStatus='UnexpectedSigner' }
                if ($row.signatureStatus -eq 'Valid' -and $RequireTimestamp -and -not $row.timestampPresent) { $row.signatureStatus='TimestampMissing' }
                if ($row.hashStatus -eq 'Mismatch' -and $AllowSigningChanges -and $row.signatureStatus -eq 'Valid' -and (Test-OriginalCodeHash -Path $path -ExpectedHash ([string]$file.sha256))) { $row.hashStatus='OriginalCodeMatched'; $warnings.Add("Verified signature suffix changes the build bytes: $relative") }
            }
        }
        if ($baseIndex.Count -gt 0 -and $executable -and $row.actualSha256 -and
            $row.actualSha256 -ne $baseIndex[$relative].sha256 -and
            -not (Test-OriginalCodeHash -Path $path -ExpectedHash ([string]$baseIndex[$relative].sha256))) {
            $errors.Add("Signed file does not retain the original code: $relative")
        }
        if ($row.hashStatus -notin @('Matched','OriginalCodeMatched')) { $errors.Add("File integrity check failed: $relative") }
        $rows.Add([PSCustomObject]$row)
    }
    # Reject an executable added outside the signed/hash inventory. Never follow
    # directory junctions; excluded reference inputs are not runtime code.
    $queue = New-Object 'Collections.Generic.Queue[string]'
    $queue.Enqueue($root); $visited=0
    while ($queue.Count -gt 0) {
        $directory = $queue.Dequeue()
        if (-not (Test-PackagePath -Path $directory)) { throw 'An inventory directory became an unsafe local path.' }
        foreach ($entry in @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop)) {
            $visited++
            if ($visited -gt 10000) { throw 'Package inventory exceeds its 10000-entry limit.' }
            $relative = $entry.FullName.Substring($root.Length+1).Replace('\','/')
            if ($relative -in @('PACKAGE-MANIFEST.json', 'SIGNED-MANIFEST.json')) { continue }
            if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { $errors.Add("Package contains a reparse point: $relative"); continue }
            if ($entry.PSIsContainer) { $queue.Enqueue($entry.FullName); continue }
            if (-not $seen.ContainsKey($relative.ToLowerInvariant())) { $errors.Add("File is absent from the package manifest: $relative") }
        }
    }
    if ($signatureCheckRequested -and -not $signatureAvailable) { $warnings.Add('Authenticode and AllSigned verification were not executed: they require Windows.') }
} catch { $errors.Add($_.Exception.Message) }
$hashesValid = $rows.Count -gt 0 -and @($rows | Where-Object { $_.hashStatus -notin @('Matched','OriginalCodeMatched') }).Count -eq 0 -and $errors.Count -eq 0
$executableRows = @($rows | Where-Object { $_.executable })
$signaturesValid = if ($signatureAvailable) { $executableRows.Count -gt 0 -and @($executableRows | Where-Object { $_.signatureStatus -ne 'Valid' }).Count -eq 0 } else { $null }
if ($signatureAvailable -and @($executableRows | Where-Object { $_.signatureStatus -eq 'Valid' -and $_.publisherTrusted -ne $true }).Count -gt 0) { $warnings.Add('A valid signer is absent from the readable TrustedPublisher stores. Non-interactive AllSigned execution may be blocked; this tool makes no trust-store changes.') }
if ($signaturesRequired -and $signaturesValid -ne $true) {
    $errors.Add('Required Authenticode verification did not pass.')
    foreach ($row in @($executableRows | Where-Object { $_.signatureStatus -ne 'Valid' })) { $errors.Add("Required signature check failed: $($row.path)") }
}
$warnings.Add('Manifest hashes establish local byte consistency; they do not establish publisher trust or behavioral safety.')
[PSCustomObject]@{
    schemaVersion='1.0'; checkedAtUtc=[DateTime]::UtcNow.ToString('o'); manifest=$selectedManifest
    manifestSha256=$manifestHash; signingState=$signingState
    isValid=($errors.Count -eq 0 -and $hashesValid)
    hashStatus=if($hashesValid){'Passed'}else{'Failed'}
    signaturesRequired=$signaturesRequired
    signatureStatus=if(-not $signatureCheckRequested){'NotRequired'}elseif(-not $signatureAvailable){'NotExecuted'}elseif($signaturesValid){'Passed'}else{'Incomplete'}
    allSignedReady=if(-not $signatureAvailable){$null}else{[bool]($hashesValid -and $signaturesValid -and @($executableRows | Where-Object { $_.publisherTrusted -ne $true }).Count -eq 0)}
    files=$rows.ToArray(); warnings=$warnings.ToArray(); errors=$errors.ToArray()
}
