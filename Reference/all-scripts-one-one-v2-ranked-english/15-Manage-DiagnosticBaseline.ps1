# Priority rank: 15 of 36
# Ranking basis: Useful recurring baseline creation and drift comparison.
# Extracted from: Reference\all-scripts-one-one-v2.md (Manage-DiagnosticBaseline.ps1)
<#
.SYNOPSIS
    Manage-DiagnosticBaseline - Baseline Manager.
.DESCRIPTION
    Creates and compares system performance baselines.
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Create', 'Compare')][string]$Action = 'Create',
    [string]$BaselinePath = "$env:USERPROFILE\Desktop\system_baseline.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ($Action -eq 'Create') {
    Write-Host "Creating system baseline..." -ForegroundColor Cyan
    $os = Get-CimInstance Win32_OperatingSystem
    $memUsed = [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1)
    
    $baseline = [PSCustomObject]@{
        CreatedAt = Get-Date
        ComputerName = $env:COMPUTERNAME
        MemoryUsagePercent = $memUsed
        FreeMemoryGB = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
        TopProcesses = @(Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 20 ProcessName, Id, WorkingSet64)
    }
    
    $baseline | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $BaselinePath -Encoding UTF8
    Write-Host "Baseline created at: $BaselinePath" -ForegroundColor Green
}
else {
    if (-not (Test-Path $BaselinePath)) {
        Write-Error "Baseline not found. Create one first."
        return
    }
    
    Write-Host "Comparing to baseline..." -ForegroundColor Cyan
    $bl = Get-Content $BaselinePath -Raw | ConvertFrom-Json
    $os = Get-CimInstance Win32_OperatingSystem
    $currentMem = [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1)
    
    Write-Host "`nComparison Results:" -ForegroundColor White
    Write-Host "  Baseline Memory: $($bl.MemoryUsagePercent)%"
    Write-Host "  Current Memory: $currentMem%"
    Write-Host "  Delta: $([math]::Round($currentMem - $bl.MemoryUsagePercent, 1))%"
}
