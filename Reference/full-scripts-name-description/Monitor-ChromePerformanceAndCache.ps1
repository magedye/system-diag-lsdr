<#
.SYNOPSIS
    Monitor-ChromePerformanceAndCache - Real-Time Chrome Performance & Protected Process Monitor.
    أداة مراقبة أداء متصفح جوجل كروم، إنهاء التبويبات المتضخمة آمنياً، وتنظيف الـ Cache.

.DESCRIPTION
    Continuously monitors Google Chrome process tree and memory consumption:
    - Ranks top 10 memory-consuming Chrome processes (Renderers, GPU, Extensions).
    - Detects and tags the main Chrome browser window process as [MAIN PROTECTED] to prevent accidental browser crashes.
    - Provides interactive hotkeys to kill specific high-RAM tab PIDs without closing main browser window.
    - Performs automatic cache cleanup (Code Cache, GPUCache) and safe browser restarts.

    تُتيح لك تحسين أداء متصفح كروم وإغلاق الإضافات والتبويبات المسببة للبطء دون فقدان جلسة التصفح أو إغلاق المتصفح كاملاً.

.NOTES
    Engine: Specialized Standalone Diagnostic Module
#>

#Requires -Version 5.1

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

function Invoke-ChromeMonitor {
    Clear-Host
    Write-Host "==============================================================================" -ForegroundColor Cyan
    Write-Host "  CHROME PERFORMANCE MONITOR" -ForegroundColor White
    Write-Host "==============================================================================" -ForegroundColor Cyan

    $BrowserName = "chrome"
    $RefreshRateSeconds = 3
    $WarningLimitMB = 800

    function Local-Restart-Chrome {
        Write-Host "`nRestarting Chrome..." -ForegroundColor Yellow
        try {
            Get-Process -Name $BrowserName -ErrorAction Stop | Stop-Process -Force
            Start-Sleep -Seconds 2
            Start-Process "chrome.exe"
            Write-Host "Chrome restarted successfully." -ForegroundColor Green
        }
        catch {
            Write-Host "Failed to restart Chrome: $_" -ForegroundColor Red
        }
    }

    function Local-Clear-ChromeCache {
        Write-Host "`nClearing Chrome cache..." -ForegroundColor Yellow
        $confirmation = Read-Host "This will close all Chrome windows and delete the cache. Continue? (y/n)"
        if ($confirmation -ne 'y') {
            Write-Host "Cache clear aborted." -ForegroundColor Gray
            return
        }

        try {
            Get-Process -Name $BrowserName -ErrorAction SilentlyContinue | Stop-Process -Force
            Start-Sleep -Seconds 2

            $cachePaths = @(
                "$env:LOCALAPPDATA\Google\Chrome\User Data\*\Cache",
                "$env:LOCALAPPDATA\Google\Chrome\User Data\*\Code Cache",
                "$env:LOCALAPPDATA\Google\Chrome\User Data\*\GPUCache"
            )

            foreach ($pattern in $cachePaths) {
                Get-ChildItem -Path $pattern -Directory -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
            }

            Write-Host "Cache cleared. Starting Chrome..." -ForegroundColor Green
            Start-Process "chrome.exe"
        }
        catch {
            Write-Host "Error clearing cache: $_" -ForegroundColor Red
        }
    }

    Write-Host "Chrome Performance Monitor - Hotkeys: [K]ill PID  [A]uto-kill over limit  [C]lear cache  [R]estart  [Q]uit" -ForegroundColor Cyan
    Write-Host "Press a key during refresh...`n" -ForegroundColor Yellow

    while ($true) {
        $allProcesses = Get-Process -Name $BrowserName -ErrorAction SilentlyContinue

        if (-not $allProcesses) {
            Clear-Host
            Write-Host "==============================================================================" -ForegroundColor Cyan
            Write-Host "  CHROME PERFORMANCE MONITOR" -ForegroundColor White
            Write-Host "==============================================================================" -ForegroundColor Cyan
            Write-Host "`nChrome is not running." -ForegroundColor Green
            Write-Host "Hotkeys: [C]lear cache  [R]estart  [Q]uit" -ForegroundColor Cyan
            Write-Host "Press a key during refresh...`n" -ForegroundColor Yellow
            $processCount = 0
            $totalMemMB = 0
        } else {
            $mainPids = @($allProcesses | Where-Object { ![string]::IsNullOrWhiteSpace($_.MainWindowTitle) } | Select-Object -ExpandProperty Id)
            $totalMemMB = [math]::Round(($allProcesses | Measure-Object WorkingSet -Sum).Sum / 1MB, 2)
            $processCount = $allProcesses.Count

            $topProcesses = $allProcesses |
            Select-Object Id,
            @{Name = "RAM(MB)"; Expression = { [math]::Round($_.WorkingSet / 1MB, 2) } },
            @{Name = "CPU"; Expression = { [math]::Round($_.CPU, 2) } } |
            Sort-Object "RAM(MB)" -Descending |
            Select-Object -First 10

            Clear-Host
            Write-Host "==============================================================================" -ForegroundColor Cyan
            Write-Host "  CHROME PERFORMANCE MONITOR" -ForegroundColor White
            Write-Host "==============================================================================" -ForegroundColor Cyan
            Write-Host "Hotkeys: [K]ill PID  [A]uto-kill over limit  [C]lear cache  [R]estart  [Q]uit" -ForegroundColor Cyan
            Write-Host ("Total Chrome RAM: {0} MB  |  Processes: {1}" -f $totalMemMB, $processCount) -ForegroundColor White
            Write-Host ("Warning limit: {0} MB`n" -f $WarningLimitMB) -ForegroundColor DarkYellow
            Write-Host "Top 10 memory consumers:" -ForegroundColor White
            Write-Host "PID        RAM(MB)   CPU      TYPE" -ForegroundColor Gray
            Write-Host "------     -------   ----     ----" -ForegroundColor Gray

            foreach ($proc in $topProcesses) {
                $typeTag = if ($proc.Id -in $mainPids) { "[MAIN PROTECTED]" } else { "" }
                $line = "{0,-10} {1,8} {2,8}    {3}" -f $proc.Id, $proc.'RAM(MB)', $proc.CPU, $typeTag
                
                if ($proc.'RAM(MB)' -gt $WarningLimitMB) {
                    Write-Host $line -ForegroundColor Red
                }
                else {
                    Write-Host $line -ForegroundColor Gray
                }
            }
        }

        Write-Host ("`nLast refresh: {0:HH:mm:ss}" -f (Get-Date)) -ForegroundColor DarkGray

        $startTime = Get-Date
        do {
            if ([Console]::KeyAvailable) {
                $key = [Console]::ReadKey($true)

                switch ($key.Key) {
                    'K' {
                        if ($processCount -gt 0) {
                            $pidInput = Read-Host "`nEnter Process ID to kill"
                            try {
                                $pidInt = [int]$pidInput
                                if ($pidInt -in $mainPids) {
                                    Write-Host "ACTION BLOCKED: Process $pidInt is a MAIN Chrome process. Cannot kill." -ForegroundColor Red
                                    break
                                }

                                $procToKill = Get-Process -Id $pidInt -ErrorAction Stop
                                if ($procToKill.ProcessName -eq $BrowserName) {
                                    $procToKill | Stop-Process -Force
                                    Write-Host "Process $pidInt killed." -ForegroundColor Green
                                }
                                else {
                                    Write-Host "Process $pidInt is not a Chrome process." -ForegroundColor Red
                                }
                            }
                            catch {
                                Write-Host "Invalid PID or could not kill process: $_" -ForegroundColor Red
                            }
                        }
                        break
                    }
                    'A' {
                        if ($processCount -gt 0) {
                            $confirm = Read-Host "`nKill ALL Chrome child processes using more than $WarningLimitMB MB? (y/n)"
                            if ($confirm -eq 'y') {
                                $overLimit = $allProcesses | Where-Object { ($_.WorkingSet / 1MB) -gt $WarningLimitMB -and $_.Id -notin $mainPids }
                                if ($overLimit) {
                                    $overLimit | Stop-Process -Force
                                    Write-Host "Killed $($overLimit.Count) child process(es) over limit." -ForegroundColor Green
                                }
                                else {
                                    Write-Host "No child processes exceed the limit." -ForegroundColor Yellow
                                }
                            }
                            else {
                                Write-Host "Auto-kill aborted." -ForegroundColor Gray
                            }
                        }
                        break
                    }
                    'C' {
                        Local-Clear-ChromeCache
                        break
                    }
                    'R' {
                        Local-Restart-Chrome
                        break
                    }
                    'Q' {
                        Write-Host "`nExiting monitor..." -ForegroundColor Cyan
                        return
                    }
                    default {
                        break
                    }
                }
                break
            }
            Start-Sleep -Milliseconds 100
        } while ((Get-Date) - $startTime).TotalSeconds -lt $RefreshRateSeconds
    }
}

Invoke-ChromeMonitor
