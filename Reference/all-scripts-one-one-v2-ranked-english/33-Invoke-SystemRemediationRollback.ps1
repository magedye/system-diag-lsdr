# Priority rank: 33 of 36
# Ranking basis: Recovery tool tied to prior remediation records.
# Extracted from: Reference\all-scripts-one-one-v2.md (Invoke-SystemRemediationRollback.ps1)
<#
.SYNOPSIS
    Invoke-SystemRemediationRollback - Remediation Action Rollback Tool.
.DESCRIPTION
    Rolls back recorded system remediation changes using saved rollback metadata.
.NOTES
    Version: 1.0.0 | Requires: Administrator
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [switch]$Force,
    [string]$RollbackPath = "$env:USERPROFILE\Desktop\system_diagnostic_rollback.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $RollbackPath)) {
    Write-Host "Rollback manifest not found: $RollbackPath" -ForegroundColor Red
    Write-Host "No remediation has been recorded yet." -ForegroundColor Yellow
    return
}

try {
    $manifest = Get-Content -LiteralPath $RollbackPath -Raw -ErrorAction Stop | ConvertFrom-Json
    $records = @($manifest.Records)
    if ($records.Count -eq 0) {
        Write-Host "No rollback records found." -ForegroundColor Yellow
        return
    }
    
    [array]::Reverse($records)
    Write-Host "Found $($records.Count) rollback record(s). Processing in reverse order..." -ForegroundColor Cyan
    
    foreach ($record in $records) {
        Write-Host "`nRolling back: $($record.Type) on $($record.Target)" -ForegroundColor White
        if (-not $Force) {
            $confirm = Read-Host "  Type YES to proceed (or Enter to skip)"
            if ($confirm -cne 'YES') { Write-Host "  Skipped." -ForegroundColor Yellow; continue }
        }
        
        try {
            switch ([string]$record.Type) {
                'ServiceStartup' {
                    $startup = [string]$record.OriginalValue
                    if ($startup -eq 'Auto') { $startup = 'Automatic' }
                    Set-Service -Name ([string]$record.Target) -StartupType $startup -ErrorAction Stop
                    Write-Host "  Restored startup type to $startup" -ForegroundColor Green
                }
                'RegistryValue' {
                    $parts = ([string]$record.Target) -split '\|', 2
                    if ($parts.Count -ne 2) { throw 'Invalid registry target' }
                    if ([string]::IsNullOrEmpty([string]$record.OriginalValue)) {
                        Remove-ItemProperty -LiteralPath $parts[0] -Name $parts[1] -ErrorAction SilentlyContinue
                    } else {
                        Set-ItemProperty -LiteralPath $parts[0] -Name $parts[1] -Value $record.OriginalValue -ErrorAction Stop
                    }
                    Write-Host "  Restored registry value" -ForegroundColor Green
                }
                'PowerPlan' {
                    & powercfg.exe /SetActive ([string]$record.OriginalValue) | Out-Null
                    Write-Host "  Restored power plan" -ForegroundColor Green
                }
                'DefenderExclusionPath' {
                    Remove-MpPreference -ExclusionPath ([string]$record.Target) -ErrorAction Stop
                    Write-Host "  Removed Defender path exclusion" -ForegroundColor Green
                }
                'DefenderExclusionProcess' {
                    Remove-MpPreference -ExclusionProcess ([string]$record.Target) -ErrorAction Stop
                    Write-Host "  Removed Defender process exclusion" -ForegroundColor Green
                }
                'ProcessPriority' {
                    $parts = ([string]$record.Target) -split '\|'
                    if ($parts.Count -ge 2) {
                        $process = Get-Process -Id ([int]$parts[1]) -ErrorAction Stop
                        if ($process.ProcessName -eq $parts[0]) {
                            $process.PriorityClass = [Diagnostics.ProcessPriorityClass]([string]$record.OriginalValue)
                            Write-Host "  Restored process priority" -ForegroundColor Green
                        }
                    }
                }
                'ScheduledRestart' {
                    & shutdown.exe /a | Out-Null
                    Write-Host "  Cancelled scheduled restart" -ForegroundColor Green
                }
                default {
                    Write-Host "  No automatic rollback handler for type: $($record.Type)" -ForegroundColor Yellow
                }
            }
        } catch {
            Write-Host "  Failed: $($_.Exception.Message)" -ForegroundColor Red
        }
    }
    
    Write-Host "`nRollback completed." -ForegroundColor Green
} catch {
    Write-Host "Rollback failed: $($_.Exception.Message)" -ForegroundColor Red
}
