# Priority rank: 9 of 12
# Ranking basis: General state-changing remediation used only after diagnosis.
# Extracted from: Reference\all-scripts-one-one.md (System-Repair.ps1)
#requires -Version 5.1
<#
.SYNOPSIS
    Guarded System Repair - performs safe remediation actions with rollback support.
.DESCRIPTION
    Cleans temporary files, flushes DNS cache, restarts essential services,
    and logs all actions for potential rollback.
.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator recommended.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [switch]$CleanTemp,
    [switch]$FlushDns,
    [switch]$RestartServices,
    [switch]$All,
    [switch]$Force,
    [string]$LogPath = "$env:USERPROFILE\Desktop\repair_log.txt"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $entry = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$Level] $Message"
    Add-Content -LiteralPath $LogPath -Value $entry -Encoding UTF8
    Write-Host $entry -ForegroundColor $(if($Level -eq "ERROR"){"Red"}elseif($Level -eq "WARNING"){"Yellow"}else{"Gray"})
}

function Add-Rollback {
    param([string]$Type, [string]$Target, $OriginalValue, $AppliedValue)
    $script:RollbackRecords += [PSCustomObject]@{
        Timestamp = Get-Date -Format "o"
        Type = $Type
        Target = $Target
        OriginalValue = $OriginalValue
        AppliedValue = $AppliedValue
    }
}

function Save-RollbackManifest {
    $path = Join-Path (Split-Path $LogPath -Parent) "rollback_manifest.json"
    [PSCustomObject]@{
        GeneratedAt = Get-Date -Format "o"
        Records = $script:RollbackRecords
    } | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $path -Encoding UTF8
    Write-Log "Rollback manifest saved to: $path" "INFO"
}

function Clean-TemporaryFiles {
    Write-Log "Cleaning temporary files older than 7 days..." "INFO"
    $tempPaths = @($env:TEMP, "$env:SystemRoot\Temp")
    $removed = 0; $bytes = 0.0
    foreach ($p in $tempPaths) {
        if (Test-Path $p) {
            Get-ChildItem $p -Recurse -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-7) } |
                ForEach-Object {
                    if ($PSCmdlet.ShouldProcess($_.FullName, "Delete temporary file")) {
                        try {
                            $bytes += $_.Length
                            Remove-Item $_.FullName -Force -ErrorAction Stop
                            $removed++
                        } catch { Write-Log "Failed to delete $($_.FullName): $($_.Exception.Message)" "WARNING" }
                    }
                }
        }
    }
    Write-Log "Removed $removed files ($([math]::Round($bytes/1MB,2)) MB)" "INFO"
    Add-Rollback -Type "TempCleanup" -Target "Temporary files" -OriginalValue "Before cleanup" -AppliedValue "$removed files, $([math]::Round($bytes/1MB,2)) MB"
}

function Flush-DnsCache {
    Write-Log "Flushing DNS resolver cache..." "INFO"
    if ($PSCmdlet.ShouldProcess("DNS cache", "Flush")) {
        try {
            if (Get-Command Clear-DnsClientCache -ErrorAction SilentlyContinue) {
                Clear-DnsClientCache -ErrorAction Stop
            } else {
                & ipconfig.exe /flushdns | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "ipconfig exited with code $LASTEXITCODE" }
            }
            Write-Log "DNS cache flushed." "INFO"
            Add-Rollback -Type "DnsFlush" -Target "DNS Resolver Cache" -OriginalValue "Cache present" -AppliedValue "Flushed"
        } catch {
            Write-Log "Failed to flush DNS: $($_.Exception.Message)" "ERROR"
        }
    }
}

function Restart-EssentialServices {
    Write-Log "Restarting essential services (wuauserv, bits)..." "INFO"
    if (-not $script:IsAdmin) {
        Write-Log "Administrator rights required to restart services." "WARNING"
        return
    }
    $services = @('wuauserv', 'bits')
    foreach ($s in $services) {
        try {
            $svc = Get-Service -Name $s -ErrorAction Stop
            $originalState = $svc.Status
            if ($PSCmdlet.ShouldProcess($s, "Start service")) {
                if ($svc.Status -eq 'Stopped') {
                    Start-Service -Name $s -ErrorAction Stop
                    Write-Log "Started service: $s" "INFO"
                } else {
                    Write-Log "Service $s is already running." "INFO"
                }
                Add-Rollback -Type "ServiceStart" -Target $s -OriginalValue $originalState -AppliedValue "Started"
            }
        } catch {
            Write-Log "Failed to start ${s}: $($_.Exception.Message)" "ERROR"
        }
    }
}

# -------------------------------------------------------------------
# MAIN EXECUTION
# -------------------------------------------------------------------
Write-Host "`n" + "=" * 88
Write-Host "  GUARDED SYSTEM REPAIR" -ForegroundColor Cyan
Write-Host "=" * 88
Write-Host "  Log: $LogPath"
Write-Host "  Admin: $script:IsAdmin`n"

$script:RollbackRecords = New-Object System.Collections.Generic.List[object]

if ($CleanTemp -or $All) { Clean-TemporaryFiles }
if ($FlushDns -or $All) { Flush-DnsCache }
if ($RestartServices -or $All) { Restart-EssentialServices }

Save-RollbackManifest

Write-Host "`n  Repair completed." -ForegroundColor Green
