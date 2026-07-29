#requires -Version 5.1
<#
.SYNOPSIS
    Rollback for R06 - Clear Windows Update Download Cache.
.DESCRIPTION
    Restores the most recent Download.old-* backup created by Invoke.ps1.
    Runs standalone (it is not auto-chained by RemediationEngine), so it
    discovers the newest backup itself rather than relying on passed-in
    state from a specific prior run. Stops wuauserv/BITS, removes whatever
    Download folder exists now, renames the newest backup back to Download,
    then restarts the services.
#>
param(
    [Parameter(Mandatory)][string]$InputPath,
    [Parameter(Mandatory)][string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$targetServices = @('wuauserv', 'BITS')
$checks = [System.Collections.Generic.List[object]]::new()
$status = 'RolledBack'
$message = ''

$softwareDistributionRoot = [System.IO.Path]::GetFullPath((Join-Path $env:WINDIR 'SoftwareDistribution'))
$downloadPath = Join-Path $softwareDistributionRoot 'Download'

try {
    $backups = @(Get-ChildItem -LiteralPath $softwareDistributionRoot -Directory -Filter 'Download.old-*' -ErrorAction Stop |
            Sort-Object Name -Descending)

    if ($backups.Count -eq 0) {
        $status = 'RollbackFailed'
        $message = 'No Download.old-* backup was found to restore.'
    }
    else {
        $newestBackup = $backups[0]
        $checks.Add([PSCustomObject]@{ description = "Selected backup '$($newestBackup.Name)'"; passed = $true })

        foreach ($svcName in $targetServices) {
            Stop-Service -Name $svcName -Force -ErrorAction Stop
        }

        if (Test-Path -LiteralPath $downloadPath) {
            Remove-Item -LiteralPath $downloadPath -Recurse -Force -ErrorAction Stop
        }

        Rename-Item -LiteralPath $newestBackup.FullName -NewName 'Download' -ErrorAction Stop

        foreach ($svcName in $targetServices) {
            Start-Service -Name $svcName -ErrorAction Stop
        }

        $checks.Add([PSCustomObject]@{ description = 'Backup restored to Download and services restarted'; passed = $true })
        $message = "Restored backup '$($newestBackup.Name)' to $downloadPath."
    }
}
catch {
    $status = 'RollbackFailed'
    $message = "Rollback failed: $($_.Exception.Message)"

    # Best-effort: leave services running even if the rollback itself failed
    foreach ($svcName in $targetServices) {
        try {
            $svc = Get-Service -Name $svcName -ErrorAction Stop
            if ($svc.Status -ne 'Running') {
                Start-Service -Name $svcName -ErrorAction Stop
            }
        }
        catch {
            Write-Verbose "Could not confirm/restart '$svcName' during rollback recovery: $($_.Exception.Message)"
        }
    }
}

$result = [PSCustomObject]@{
    status         = $status
    message        = $message
    rolledBackAtUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    checks         = $checks.ToArray()
}

$result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
exit 0
