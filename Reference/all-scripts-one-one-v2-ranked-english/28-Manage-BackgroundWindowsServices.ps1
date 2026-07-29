# Priority rank: 28 of 36
# Ranking basis: Elevated service review used for selected support cases.
# Extracted from: Reference\all-scripts-one-one-v2.md (Manage-BackgroundWindowsServices.ps1)
<#
.SYNOPSIS
    Manage-BackgroundWindowsServices - Background Windows Services Manager.
.DESCRIPTION
    Lists running services grouped by startup type, identifies non-essential
    third-party services, and allows safe stopping/reconfiguration.
.NOTES
    Version: 1.0.0 | Requires: Administrator
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [switch]$IncludeWindows,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\services_inventory.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$winDir = ''
try { $winDir = ([string]$env:WinDir).ToLowerInvariant() } catch {}

$services = try { Get-CimInstance Win32_Service -ErrorAction Stop } catch { @() }
$items = @()

foreach ($svc in $services) {
    $path = [string]$svc.PathName
    $exe = ''
    if ($path -match '^\s*"([^"]+)"') { $exe = $matches[1] }
    else { $exe = (($path.Trim() -split '\s+') | Select-Object -First 1) }
    
    $isOsService = $false
    if ([string]::IsNullOrWhiteSpace($exe)) { $isOsService = $true }
    elseif ($winDir -and $exe.ToLowerInvariant().StartsWith($winDir)) { $isOsService = $true }
    if (-not $IncludeWindows -and $isOsService) { continue }
    
    $vendor = ''
    try {
        if ($exe -and (Test-Path -LiteralPath $exe)) {
            $vendor = [string](Get-Item -LiteralPath $exe -ErrorAction Stop).VersionInfo.CompanyName
        }
    } catch {}
    
    $items += [PSCustomObject]@{
        Name = [string]$svc.Name; DisplayName = [string]$svc.DisplayName
        State = [string]$svc.State; StartMode = [string]$svc.StartMode
        ProcessId = [int](try{$svc.ProcessId}catch{0})
        Path = $path; Executable = $exe
        Account = [string]$svc.StartName; Vendor = $vendor
        IsWindows = $isOsService
    }
}

$items = @($items | Sort-Object @{Expression={if($_.State -eq 'Running'){0}else{1}}}, DisplayName)

Write-Host "Background Services Inventory:" -ForegroundColor Cyan
Write-Host "Scope: $(if($IncludeWindows){'ALL services'}else{'Third-party only'}) | Count: $($items.Count)"

$items | Select-Object -First 40 | Format-Table State, StartMode, ProcessId, @{N='Service';E={$_.DisplayName.Substring(0,[math]::Min(40,$_.DisplayName.Length))}}, Vendor -AutoSize | Out-Host

$items | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
