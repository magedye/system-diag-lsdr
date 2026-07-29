# Priority rank: 30 of 36
# Ranking basis: Application-specific Chrome monitoring and cache operations.
# Extracted from: Reference\all-scripts-one-one-v2.md (Monitor-ChromePerformanceAndCache.ps1)
<#
.SYNOPSIS
    Monitor-ChromePerformanceAndCache - Chrome Performance Monitor.
.DESCRIPTION
    Continuously monitors Google Chrome process tree and memory consumption.
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(1, 60)][int]$DurationMinutes = 5,
    [ValidateRange(100, 5000)][int]$WarningLimitMB = 800
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$BrowserName = "chrome"
$RefreshRateSeconds = 3
$endTime = (Get-Date).AddMinutes($DurationMinutes)

Write-Host "Chrome Performance Monitor - Duration: $DurationMinutes minutes" -ForegroundColor Cyan
Write-Host "Hotkeys: [K]ill PID  [C]lear cache  [R]estart  [Q]uit" -ForegroundColor Cyan

while ((Get-Date) -lt $endTime) {
    $allProcesses = Get-Process -Name $BrowserName -ErrorAction SilentlyContinue
    
    if (-not $allProcesses) {
        Clear-Host
        Write-Host "==============================================================================" -ForegroundColor Cyan
        Write-Host "  CHROME PERFORMANCE MONITOR" -ForegroundColor White
        Write-Host "==============================================================================" -ForegroundColor Cyan
        Write-Host "`nChrome is not running." -ForegroundColor Green
        Write-Host "Hotkeys: [C]lear cache  [R]estart  [Q]uit" -ForegroundColor Cyan
    } else {
        $mainPids = @($allProcesses | Where-Object { ![string]::IsNullOrWhiteSpace($_.MainWindowTitle) } | Select-Object -ExpandProperty Id)
        $totalMemMB = [math]::Round(($allProcesses | Measure-Object WorkingSet64 -Sum).Sum / 1MB, 2)
        $processCount = $allProcesses.Count
        
        $topProcesses = $allProcesses |
            Select-Object Id,
            @{Name="RAM(MB)"; Expression={[math]::Round($_.WorkingSet64/1MB,2)}},
            @{Name="CPU"; Expression={[math]::Round($_.CPU,2)}} |
            Sort-Object "RAM(MB)" -Descending | Select-Object -First 10
        
        Clear-Host
        Write-Host "==============================================================================" -ForegroundColor Cyan
        Write-Host "  CHROME PERFORMANCE MONITOR" -ForegroundColor White
        Write-Host "==============================================================================" -ForegroundColor Cyan
        Write-Host ("Total Chrome RAM: {0} MB  |  Processes: {1}" -f $totalMemMB, $processCount) -ForegroundColor White
        Write-Host ("Warning limit: {0} MB" -f $WarningLimitMB) -ForegroundColor DarkYellow
        Write-Host "Top 10 memory consumers:" -ForegroundColor White
        Write-Host "PID        RAM(MB)   CPU      TYPE" -ForegroundColor Gray
        Write-Host "------     -------   ----     ----" -ForegroundColor Gray
        
        foreach ($proc in $topProcesses) {
            $typeTag = if ($proc.Id -in $mainPids) { "[MAIN PROTECTED]" } else { "" }
            $line = "{0,-10} {1,8} {2,8}    {3}" -f $proc.Id, $proc.'RAM(MB)', $proc.CPU, $typeTag
            if ($proc.'RAM(MB)' -gt $WarningLimitMB) { Write-Host $line -ForegroundColor Red }
            else { Write-Host $line -ForegroundColor Gray }
        }
    }
    
    Write-Host ("`nLast refresh: {0:HH:mm:ss} | Remaining: {1:mm\:ss}" -f (Get-Date), ($endTime - (Get-Date))) -ForegroundColor DarkGray
    
    $startTime = Get-Date
    do {
        if ([Console]::KeyAvailable) {
            $key = [Console]::ReadKey($true)
            switch ($key.Key) {
                'K' {
                    $pidInput = Read-Host "`nEnter Process ID to kill"
                    try {
                        $pidInt = [int]$pidInput
                        if ($pidInt -in $mainPids) {
                            Write-Host "ACTION BLOCKED: Process $pidInt is a MAIN Chrome process." -ForegroundColor Red
                        } else {
                            $procToKill = Get-Process -Id $pidInt -ErrorAction Stop
                            if ($procToKill.ProcessName -eq $BrowserName) {
                                $procToKill | Stop-Process -Force
                                Write-Host "Process $pidInt killed." -ForegroundColor Green
                            }
                        }
                    } catch { Write-Host "Invalid PID or could not kill process: $_" -ForegroundColor Red }
                    break
                }
                'C' {
                    $confirmation = Read-Host "Clear Chrome cache? (y/n)"
                    if ($confirmation -eq 'y') {
                        try {
                            Get-Process -Name $BrowserName -ErrorAction SilentlyContinue | Stop-Process -Force
                            Start-Sleep -Seconds 2
                            $cachePaths = @("$env:LOCALAPPDATA\Google\Chrome\User Data\*\Cache", "$env:LOCALAPPDATA\Google\Chrome\User Data\*\Code Cache", "$env:LOCALAPPDATA\Google\Chrome\User Data\*\GPUCache")
                            foreach ($pattern in $cachePaths) {
                                Get-ChildItem -Path $pattern -Directory -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
                            }
                            Start-Process "chrome.exe"
                            Write-Host "Cache cleared." -ForegroundColor Green
                        } catch { Write-Host "Error clearing cache: $_" -ForegroundColor Red }
                    }
                    break
                }
                'R' {
                    try {
                        Get-Process -Name $BrowserName -ErrorAction Stop | Stop-Process -Force
                        Start-Sleep -Seconds 2
                        Start-Process "chrome.exe"
                        Write-Host "Chrome restarted." -ForegroundColor Green
                    } catch { Write-Host "Failed to restart Chrome: $_" -ForegroundColor Red }
                    break
                }
                'Q' { Write-Host "`nExiting monitor..." -ForegroundColor Cyan; return }
            }
            break
        }
        Start-Sleep -Milliseconds 100
    } while ((Get-Date) - $startTime).TotalSeconds -lt $RefreshRateSeconds
}

Write-Host "`nMonitoring complete." -ForegroundColor Green
