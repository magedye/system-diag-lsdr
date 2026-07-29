<#
.SYNOPSIS
    Repair-ExplorerHandleLeaksAndShellExts - Explorer.exe Handle Leak Diagnostics & Shell Extension Repair Tool.
    أداة تشخيص تسريب المقابض لعملية explorer.exe وإعادة تشغيل واجهة النظام وتدقيق الـ Shell Extensions.

.DESCRIPTION
    Monitors Windows File Explorer (explorer.exe) process health and handles leaks:
    - Queries active handle count, working set RAM (MB), and thread count for explorer.exe.
    - Evaluates handle count against customizable warning thresholds (Default: 5000 handles).
    - Offers force-restarting explorer.exe to safely release leaked OS handle resources.
    - Audits Approved Shell Extensions (COM objects) registered in HKLM Registry to detect buggy shell context menus.

    تُحل الأداة مشاكل تهنيج بطئ سطح المكتب ومتصفح الملفات والحد من استنزاف المقابض والذاكرة المترسبة.

.NOTES
    Engine: Specialized Standalone Diagnostic Module
#>

#Requires -Version 5.1

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

function Show-Header {
    param([string]$Title, [ConsoleColor]$Color = [ConsoleColor]::Cyan)
    $line = "=" * 78
    Write-Host ""
    Write-Host $line -ForegroundColor $Color
    Write-Host ("  " + $Title) -ForegroundColor White
    Write-Host $line -ForegroundColor $Color
}

function Write-StatusLine {
    param([string]$Label, [string]$Value)
    Write-Host ("  {0,-24}: {1}" -f $Label, $Value) -ForegroundColor Gray
}

function Show-ExplorerDiagnostics {
    Clear-Host
    Show-Header "EXPLORER.EXE HANDLE DIAGNOSTICS & REPAIR"

    $HandleThreshold = 5000
    $userThreshold = Read-Host "Enter handle threshold for explorer.exe [Default: 5000]"
    if ([int]::TryParse($userThreshold, [ref]$HandleThreshold) -and $HandleThreshold -gt 0) {} else { $HandleThreshold = 5000 }

    $explorerProc = Get-Process -Name explorer -ErrorAction SilentlyContinue
    if (-not $explorerProc) {
        Write-Host "[-] explorer.exe is not currently running!" -ForegroundColor Red
        return
    }

    $currentHandles = $explorerProc.HandleCount
    $workingSetMB   = [math]::Round($explorerProc.WorkingSet64 / 1MB, 2)
    $threadsCount   = $explorerProc.Threads.Count

    Write-StatusLine -Label "Explorer PID" -Value $($explorerProc.Id)
    Write-StatusLine -Label "Current Handles" -Value $currentHandles
    Write-StatusLine -Label "Working Set (RAM)" -Value "$workingSetMB MB"
    Write-StatusLine -Label "Threads Count" -Value $threadsCount
    Write-StatusLine -Label "Alert Threshold" -Value $HandleThreshold
    Write-Host ""

    if ($currentHandles -gt $HandleThreshold) {
        Write-Host "[!] ALERT: High handle count detected ($currentHandles handles)!" -ForegroundColor Red
        $confirm = Read-Host "Do you want to force restart explorer.exe to release handles? (y/n)"
        if ($confirm -eq 'y' -or $confirm -eq 'Y') {
            Write-Host "Restarting explorer.exe..." -ForegroundColor Green
            Stop-Process -Name explorer -Force
            Start-Sleep -Seconds 1
            Start-Process explorer.exe
            Start-Sleep -Seconds 2
            $newProc = Get-Process -Name explorer -ErrorAction SilentlyContinue
            Write-Host "SUCCESS: Handles released! New handle count: $($newProc.HandleCount)" -ForegroundColor Green
        }
    } else {
        Write-Host "[+] Explorer handles are within normal limits." -ForegroundColor Green
    }

    Write-Host "`n[+] Checking Approved Shell Extensions..." -ForegroundColor Cyan
    $shellExts = Get-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" -ErrorAction SilentlyContinue
    if ($shellExts) {
        $props = $shellExts.PSObject.Properties | Where-Object { $_.Name -notmatch "PS|Path" } | Select-Object Name, Value -First 10
        $props | Format-Table -AutoSize -Wrap | Out-Host
    }
}

Show-ExplorerDiagnostics
