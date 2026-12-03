#requires -Version 5.1
<#
.SYNOPSIS
    Signs a verified package with an explicitly selected local certificate.
.DESCRIPTION
    Preview/WhatIf writes nothing. The original PACKAGE-MANIFEST.json remains
    unchanged; SIGNED-MANIFEST.json records the byte hashes after signing.
    No certificate is created/imported and no execution policy is changed.
    On AllSigned, first sign these reviewed signing/verification tools using
    your existing approved interactive signing procedure. The verifier accepts
    only a valid expected-signer signature suffix over unchanged build content.
#>
[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='Medium')]
param(
    [string]$PackageRoot = (Split-Path $PSScriptRoot -Parent),
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{40}$')][string]$Thumbprint,
    [ValidateSet('CurrentUser\My','LocalMachine\My')][string]$CertificateStore='CurrentUser\My',
    [string]$TimestampServer,
    [switch]$Preview
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-SigningLocalPath {
    param([Parameter(Mandatory)][string]$Path,[switch]$AllowMissing)
    if (-not [IO.Path]::IsPathRooted($Path) -or $Path -match '^[\\/]{2}') { throw 'Signing requires an absolute local path.' }
    $windows = -not $PSVersionTable.ContainsKey('Platform') -or $PSVersionTable.Platform -eq 'Win32NT'
    if ($windows -and $Path -notmatch '^[A-Za-z]:[\\/]') { throw 'Signing requires an absolute local drive path.' }
    $full=[IO.Path]::GetFullPath($Path)
    $driveRoot=[IO.Path]::GetPathRoot($full)
    if ($windows) {
        $drive=New-Object IO.DriveInfo($driveRoot)
        if ($drive.DriveType -eq [IO.DriveType]::Network) { throw 'Mapped network drives are outside the signing scope.' }
    }
    $cursor=$driveRoot
    $rootItem=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
    if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Signing root is a reparse point.' }
    foreach ($segment in $full.Substring($driveRoot.Length).Split([char[]]@('\','/'),[StringSplitOptions]::RemoveEmptyEntries)) {
        $cursor=Join-Path $cursor $segment
        try { $item=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop }
        catch {
            if ($AllowMissing -and $_.CategoryInfo.Category -eq [Management.Automation.ErrorCategory]::ObjectNotFound) { return }
            throw
        }
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'A signing path contains a reparse point.' }
    }
}

$root = [IO.Path]::GetFullPath($PackageRoot).TrimEnd([char[]]@('/','\'))
$null=Assert-SigningLocalPath -Path $root
$buildManifestPath = Join-Path $root 'PACKAGE-MANIFEST.json'
$verifierPath = Join-Path $PSScriptRoot 'Test-WindowsInspectorPackage.ps1'
$null=Assert-SigningLocalPath -Path $verifierPath
$preflight = & $verifierPath -PackageRoot $root -ManifestPath $buildManifestPath -ExpectedThumbprint $Thumbprint -AllowSigningChanges
if (-not $preflight.isValid) { throw ('Package preflight failed: ' + ($preflight.errors -join '; ')) }
$null=Assert-SigningLocalPath -Path $buildManifestPath
$buildManifest = [IO.File]::ReadAllText($buildManifestPath,[Text.Encoding]::UTF8) | ConvertFrom-Json
$sourceHash = (Get-FileHash -LiteralPath $buildManifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
$files = @($buildManifest.files | Where-Object { [IO.Path]::GetExtension([string]$_.path) -in @('.ps1','.psm1','.psd1') })
if ($files.Count -eq 0) { throw 'The package contains no executable signing targets.' }
if ($TimestampServer) {
    $timestampUri = $null
    if (-not [uri]::TryCreate($TimestampServer,[UriKind]::Absolute,[ref]$timestampUri) -or $timestampUri.Scheme -ne 'http' -or $timestampUri.UserInfo) { throw 'Windows PowerShell Authenticode requires an explicit http:// timestamp endpoint without embedded credentials.' }
}
$plan = [PSCustomObject]@{
    status='Preview'; packageRoot=$root; sourceManifestSha256=$sourceHash
    certificateThumbprint=$Thumbprint.ToUpperInvariant(); certificateStore=$CertificateStore
    timestampServer=$TimestampServer; fileCount=$files.Count; files=@($files | ForEach-Object { [string]$_.path })
    changes=@('Append or replace Authenticode signatures on manifest-listed PowerShell files.','Write SIGNED-MANIFEST.json with post-signing byte hashes.')
    certificateValidation='NotExecuted'; warnings=$preflight.warnings
}
if ($Preview) { return $plan }
if (-not $PSCmdlet.ShouldProcess($root,"Sign $($files.Count) verified files using certificate $Thumbprint and write a local signed manifest")) { return $plan }
if ($PSVersionTable.ContainsKey('Platform') -and $PSVersionTable.Platform -ne 'Win32NT') { throw 'Signing requires Windows; use -Preview for portable package planning.' }
$null = Get-Command Set-AuthenticodeSignature -ErrorAction Stop
$certificatePath = 'Cert:\' + $CertificateStore + '\' + $Thumbprint
$certificate = Get-Item -LiteralPath $certificatePath -ErrorAction Stop
$now = [DateTime]::Now
if (-not $certificate.HasPrivateKey -or $certificate.NotBefore -gt $now -or $certificate.NotAfter -le $now) { throw 'The selected certificate must have an accessible private key and be currently valid.' }
$codeSigning = $false
foreach ($extension in $certificate.Extensions) {
    if ($extension -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
        foreach ($usage in $extension.EnhancedKeyUsages) { if ($usage.Value -eq '1.3.6.1.5.5.7.3.3') { $codeSigning=$true } }
    }
}
if (-not $codeSigning) { throw 'The selected certificate does not explicitly permit Code Signing.' }
$results = New-Object 'Collections.Generic.List[object]'
$errors = New-Object 'Collections.Generic.List[string]'
foreach ($file in $files) {
    $path = Join-Path $root ([string]$file.path)
    $status='Failed'; $hasTimestamp=$false
    try {
        $null=Assert-SigningLocalPath -Path $path
        $verifiedFile=@($preflight.files | Where-Object { $_.path -eq $file.path })
        if ($verifiedFile.Count -ne 1 -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $verifiedFile[0].actualSha256) { throw 'The file changed after signing preflight.' }
        $parameters = @{LiteralPath=$path; Certificate=$certificate; HashAlgorithm='SHA256'; IncludeChain='NotRoot'; ErrorAction='Stop'}
        if ($TimestampServer) { $parameters['TimestampServer']=$TimestampServer }
        $null = Set-AuthenticodeSignature @parameters
        $signature = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
        if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or $signature.SignerCertificate.Thumbprint -ne $Thumbprint) { throw 'Signature validity or signer check failed.' }
        $hasTimestamp = $null -ne $signature.TimeStamperCertificate
        if ($TimestampServer -and -not $hasTimestamp) { throw 'The requested timestamp was not attached.' }
        $status='Valid'
    } catch { $errors.Add("Signing or verification failed for $($file.path). Restore unchanged build files or resolve the local certificate/timestamp issue before retrying.") }
    $results.Add([PSCustomObject]@{path=[string]$file.path; status=$status; timestampPresent=$hasTimestamp})
}
# Build byte hashes only after every signing attempt. The original manifest is
# retained, including when signing was partial; there is no silent success.
$signedFiles = @($buildManifest.files | ForEach-Object {
    $path = Join-Path $root ([string]$_.path)
    $null=Assert-SigningLocalPath -Path $path
    [PSCustomObject]@{path=[string]$_.path; sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant(); sizeBytes=[long](Get-Item -LiteralPath $path).Length}
})
$signedManifest = [ordered]@{
    schemaVersion='1.0'; productVersion=[string]$buildManifest.productVersion
    signingState=if($errors.Count -eq 0){'SignedLocally'}else{'PartiallySigned'}
    signedAtUtc=[DateTime]::UtcNow.ToString('o'); baseManifestSha256=$sourceHash
    signerThumbprint=$Thumbprint.ToUpperInvariant(); timestampServer=$TimestampServer
    files=$signedFiles
}
if ($null -ne $buildManifest.PSObject.Properties['releaseCandidate']) { $signedManifest['releaseCandidate'] = $buildManifest.releaseCandidate }
if ($null -ne $buildManifest.PSObject.Properties['commitSha']) { $signedManifest['commitSha'] = [string]$buildManifest.commitSha }
$signedPath = Join-Path $root 'SIGNED-MANIFEST.json'
$temporary = Join-Path $root ('SIGNED-MANIFEST.'+[guid]::NewGuid().ToString('N')+'.tmp')
try {
    $null=Assert-SigningLocalPath -Path $signedPath -AllowMissing
    $null=Assert-SigningLocalPath -Path $temporary -AllowMissing
    [IO.File]::WriteAllText($temporary,($signedManifest | ConvertTo-Json -Depth 8),(New-Object Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $temporary -Destination $signedPath -Force -ErrorAction Stop
} finally {
    $null=Assert-SigningLocalPath -Path $temporary -AllowMissing
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force -ErrorAction Stop }
}
$verifyParameters = @{PackageRoot=$root; ManifestPath=$signedPath; RequireSignatures=$true; ExpectedThumbprint=$Thumbprint}
if ($TimestampServer) { $verifyParameters['RequireTimestamp']=$true }
$verification = & $verifierPath @verifyParameters
[PSCustomObject]@{
    schemaVersion='1.0'; status=if($errors.Count -eq 0 -and $verification.isValid){'SignedAndVerified'}else{'Incomplete'}
    signedManifest=$signedPath; baseManifestSha256=$sourceHash; signerThumbprint=$Thumbprint.ToUpperInvariant()
    fileCount=$files.Count; files=$results.ToArray(); errors=$errors.ToArray(); verification=$verification
}
