# Priority rank: 34 of 36
# Ranking basis: High-impact Defender exclusion management for narrow cases.
# Extracted from: Reference\all-scripts-one-one-v2.md (Manage-WindowsDefenderExclusions.ps1)
<#
.SYNOPSIS
    Manage-WindowsDefenderExclusions - Defender Health & Exclusions Manager.
.DESCRIPTION
    Manages Windows Defender real-time protection and project exclusions safely.
.NOTES
    Version: 1.0.0 | Requires: Administrator
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$ProjectPath = $null,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\defender_config.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$status = $null; $preference = $null
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $status = [PSCustomObject]@{
            AMServiceEnabled = $(try { $mp.AMServiceEnabled } catch { $null })
            RealTimeProtectionEnabled = $(try { $mp.RealTimeProtectionEnabled } catch { $null })
            AntivirusSignatureAge = $(try { $mp.AntivirusSignatureAge } catch { $null })
            IsTamperProtected = $(try { $mp.IsTamperProtected } catch { $null })
        }
    } catch {}
    try {
        $pref = Get-MpPreference -ErrorAction Stop
        $preference = [PSCustomObject]@{
            ExclusionPath = @($pref.ExclusionPath)
            ExclusionProcess = @($pref.ExclusionProcess)
            ExclusionExtension = @($pref.ExclusionExtension)
            ScanScheduleDay = $(try { $pref.ScanScheduleDay } catch { $null })
            ScanScheduleTime = $(try { $pref.ScanScheduleTime } catch { $null })
        }
    } catch {}
}

# Validate project path if provided
if ($ProjectPath) {
    try {
        $resolved = Get-Item -LiteralPath $ProjectPath -Force -ErrorAction Stop
        if (-not $resolved.PSIsContainer) { throw 'Not a directory' }
        if ($resolved.FullName.StartsWith('\\')) { throw 'UNC paths not accepted' }
        $root = [IO.Path]::GetPathRoot($resolved.FullName).TrimEnd('\')
        if ($resolved.FullName -ieq $root) { throw 'Drive root not accepted' }
        
        $protectedTrees = @($env:SystemRoot, $env:ProgramFiles, [Environment]::GetEnvironmentVariable('ProgramFiles(x86)'), $env:ProgramData) | Where-Object { $_ }
        foreach ($protected in $protectedTrees) {
            $protectedPath = ([IO.Path]::GetFullPath($protected)).TrimEnd('\')
            if ($resolved.FullName -ieq $protectedPath -or $resolved.FullName.StartsWith($protectedPath + '\', [StringComparison]::OrdinalIgnoreCase)) {
                throw "Path contains protected tree: $protectedPath"
            }
        }
        
        $current = Get-MpPreference -ErrorAction Stop
        if (@($current.ExclusionPath) -contains $resolved.FullName) {
            Write-Host "Exclusion already exists for: $($resolved.FullName)" -ForegroundColor Yellow
        } else {
            Add-MpPreference -ExclusionPath $resolved.FullName -ErrorAction Stop
            Write-Host "Added Defender exclusion: $($resolved.FullName)" -ForegroundColor Green
        }
    } catch {
        Write-Host "Validation failed: $($_.Exception.Message)" -ForegroundColor Red
    }
}

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date
    Status = $status
    Preference = $preference
}

Write-Host "Windows Defender Configuration:" -ForegroundColor Cyan
if ($status) {
    Write-Host "  Real-time Protection: $($status.RealTimeProtectionEnabled)"
    Write-Host "  Signature Age: $($status.AntivirusSignatureAge) days"
    Write-Host "  Tamper Protection: $($status.IsTamperProtected)"
}
if ($preference) {
    Write-Host "`nFolder Exclusions: $($preference.ExclusionPath.Count)"
    foreach ($p in $preference.ExclusionPath) { Write-Host "  - $p" }
    Write-Host "`nProcess Exclusions: $($preference.ExclusionProcess.Count)"
    foreach ($p in $preference.ExclusionProcess) { Write-Host "  - $p" }
}

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "`nReport saved to: $OutputPath" -ForegroundColor Green
