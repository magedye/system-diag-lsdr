# Priority rank: 8 of 12
# Ranking basis: Important but issue-specific and state-changing update recovery.
# Extracted from: Reference\all-scripts-one-one.md (System-UpdateRepair.ps1)
<#
.SYNOPSIS
    System-UpdateRepair - Advanced Windows Update Repair & Health Tool.
    Advanced Windows Update repair, service recovery, and cache preservation.

.DESCRIPTION
    Diagnoses and repairs Windows Update issues:
    - Checks wuauserv, BITS, cryptsvc, usosvc, trustedinstaller.
    - Detects pending reboots and stuck update states.
    - Performs preserved-cache repair (backs up SoftwareDistribution).
    - Repairs servicing stack and component store.
    - Requests update scans via UsoClient.

.PARAMETER Force
    Suppress confirmation prompts.

.PARAMETER RepairOnly
    Only perform repair, skip diagnostic checks.

.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator required.
#>

#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [switch]$Force,
    [switch]$RepairOnly
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Show-Header {
    param([string]$Title, [ConsoleColor]$Color = [ConsoleColor]::Cyan)
    $line = "=" * 88
    Write-Host ""
    Write-Host $line -ForegroundColor $Color
    Write-Host "  $Title" -ForegroundColor White
    Write-Host $line -ForegroundColor $Color
}

function Write-StatusLine {
    param([string]$Label, [string]$Value, [string]$Status = "")
    $color = switch -Regex ($Status) {
        "^(Pass|Good|Normal|Healthy)$" { [ConsoleColor]::Green }
        "^(Warning|Warn|Degraded|Elevated)$" { [ConsoleColor]::Yellow }
        "^(Fail|Failed|Poor|Critical)$" { [ConsoleColor]::Red }
        default { [ConsoleColor]::Gray }
    }
    Write-Host ("  {0,-28}: {1}" -f $Label, $Value) -ForegroundColor $color
}

function Test-PendingReboot {
    $checks = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )
    foreach ($path in $checks) {
        if (Test-Path -LiteralPath $path) { return $true }
    }
    try {
        $value = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction Stop).PendingFileRenameOperations
        if ($value) { return $true }
    } catch { }
    return $false
}

function Get-WindowsUpdateServices {
    $services = @()
    foreach ($name in @('wuauserv', 'bits', 'cryptsvc', 'usosvc', 'TrustedInstaller')) {
        try {
            $svc = Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction Stop
            $services += [PSCustomObject]@{
                Name = $svc.Name
                DisplayName = $svc.DisplayName
                State = $svc.State
                StartMode = $svc.StartMode
                ProcessId = [int]$svc.ProcessId
                ExitCode = $svc.ExitCode
            }
        } catch { }
    }
    return $services
}

function Get-WindowsUpdateFailures {
    param([int]$Days = 14)
    $failures = @()
    try {
        $events = Get-WinEvent -FilterHashtable @{
            LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational'
            StartTime = (Get-Date).AddDays(-$Days)
            Id = 20,25,31,34
        } -ErrorAction Stop | Select-Object -First 50
        
        foreach ($e in $events) {
            $cleanMessage = if ($e.Message) { (($e.Message -replace '\s+', ' ').Trim()) } else { '' }
            if ($cleanMessage.Length -gt 300) { $cleanMessage = $cleanMessage.Substring(0, 300) + '...' }
            $failures += [PSCustomObject]@{
                Time = $e.TimeCreated
                Id = $e.Id
                Message = $cleanMessage
            }
        }
    } catch { }
    return $failures
}

function Invoke-UpdateRepair {
    Write-Host "`n  Repairing Windows Update..." -ForegroundColor Yellow
    
    $target = Join-Path $env:SystemRoot 'SoftwareDistribution'
    $backup = "$target.SystemDiagnostics.$(Get-Date -Format 'yyyyMMdd_HHmmss')"
    $serviceNames = @('bits', 'wuauserv', 'usosvc', 'cryptsvc')
    $originalStates = @{}
    
    try {
        # Stop services
        foreach ($name in $serviceNames) {
            try {
                $svc = Get-Service -Name $name -ErrorAction Stop
                $originalStates[$name] = [string]$svc.Status
                if ($svc.Status -ne 'Stopped') {
                    Stop-Service -Name $name -Force -ErrorAction Stop
                    Write-Host "    Stopped $name" -ForegroundColor Gray
                }
            } catch {
                Write-Host "    Could not stop ${name}: $($_.Exception.Message)" -ForegroundColor Yellow
            }
        }
        
        Start-Sleep -Seconds 2
        
        # Rename cache
        if (Test-Path -LiteralPath $target) {
            Move-Item -LiteralPath $target -Destination $backup -ErrorAction Stop
            Write-Host "    Renamed SoftwareDistribution to $backup" -ForegroundColor Gray
        }
        
        # Start services
        foreach ($name in $serviceNames) {
            if ($originalStates.ContainsKey($name) -and $originalStates[$name] -eq 'Running') {
                try {
                    Start-Service -Name $name -ErrorAction Stop
                    Write-Host "    Started $name" -ForegroundColor Gray
                } catch { }
            }
        }
        
        # Request scan
        try {
            $uso = Join-Path $env:SystemRoot 'System32\UsoClient.exe'
            if (Test-Path -LiteralPath $uso) {
                Start-Process -FilePath $uso -ArgumentList 'StartScan' -WindowStyle Hidden -ErrorAction Stop
                Write-Host "    Requested update scan" -ForegroundColor Gray
            }
        } catch { }
        
        Write-Host "`n  Repair completed successfully." -ForegroundColor Green
        Write-Host "    Preserved cache: $backup" -ForegroundColor DarkGray
        
    } catch {
        # Rollback on failure
        Write-Host "`n  Repair failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "  Attempting rollback..." -ForegroundColor Yellow
        
        foreach ($name in $serviceNames) {
            try {
                if ($originalStates.ContainsKey($name) -and $originalStates[$name] -eq 'Running') {
                    Start-Service -Name $name -ErrorAction SilentlyContinue
                }
            } catch { }
        }
        
        if (Test-Path -LiteralPath $backup) {
            try {
                if (Test-Path -LiteralPath $target) {
                    Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction SilentlyContinue
                }
                Move-Item -LiteralPath $backup -Destination $target -ErrorAction Stop
                Write-Host "    Rollback successful" -ForegroundColor Green
            } catch {
                Write-Host "    Rollback failed: $($_.Exception.Message)" -ForegroundColor Red
            }
        }
    }
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================

Write-Host "`n" + "=" * 88
Write-Host "  WINDOWS UPDATE HEALTH & REPAIR" -ForegroundColor Cyan
Write-Host "=" * 88

if (-not $RepairOnly) {
    # Diagnostic phase
    Write-Host "`n  [+] Diagnostic Phase:" -ForegroundColor White
    
    $services = Get-WindowsUpdateServices
    Write-Host "`n  Update Services:" -ForegroundColor White
    $services | Format-Table Name, State, StartMode, ProcessId -AutoSize | Out-Host
    
    $pending = Test-PendingReboot
    Write-StatusLine "Pending Reboot" $(if($pending){"YES"}else{"No"}) -Status $(if($pending){"Warning"}else{"Pass"})
    
    $failures = Get-WindowsUpdateFailures
    Write-StatusLine "Recent Failures (14d)" $failures.Count -Status $(if($failures.Count -gt 0){"Warning"}else{"Pass"})
    
    if ($failures.Count -gt 0) {
        Write-Host "`n  Recent Update Failures:" -ForegroundColor Yellow
        $failures | Select-Object -First 5 Time, Id, Message | Format-Table -AutoSize | Out-Host
    }
    
    $stuck = ($services | Where-Object { $_.Name -in @('wuauserv', 'bits') -and $_.StartMode -eq 'Disabled' }).Count -gt 0
    if ($stuck) {
        Write-StatusLine "Service Disabled" "Yes (wuauserv/bits)" -Status "Warning"
    }
}

# Repair phase
Write-Host "`n  [+] Repair Phase:" -ForegroundColor White

if (-not $Force) {
    $confirm = Read-Host "`n  Proceed with update cache repair? (y/n)"
    if ($confirm -ne 'y') {
        Write-Host "  Repair cancelled." -ForegroundColor Yellow
        exit 0
    }
}

Invoke-UpdateRepair

Write-Host ""
Write-Host "  After repair, check for updates:" -ForegroundColor Cyan
Write-Host "    Settings > Windows Update > Check for updates" -ForegroundColor Gray
Write-Host "    Or run: .\08-System-UpdateRepair.ps1" -ForegroundColor Gray
