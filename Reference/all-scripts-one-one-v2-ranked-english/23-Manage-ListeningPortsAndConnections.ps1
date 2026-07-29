# Priority rank: 23 of 36
# Ranking basis: Specialized local port and connection ownership review.
# Extracted from: Reference\all-scripts-one-one-v2.md (Manage-ListeningPortsAndConnections.ps1)
<#
.SYNOPSIS
    Manage-ListeningPortsAndConnections - Listening Ports Manager.
.DESCRIPTION
    Maps active TCP/UDP listening ports to owning processes and services.
.NOTES
    Version: 1.0.0 | Requires: Administrator
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$OutputPath = "$env:USERPROFILE\Desktop\listening_ports.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# Service PID map
$serviceMap = @{}
try {
    foreach ($svc in (Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.ProcessId -gt 0 })) {
        $pid = [int]$svc.ProcessId
        if (-not $serviceMap.ContainsKey($pid)) { $serviceMap[$pid] = New-Object System.Collections.Generic.List[object] }
        $serviceMap[$pid].Add([PSCustomObject]@{ Name=[string]$svc.Name; DisplayName=[string]$svc.DisplayName })
    }
} catch {}

$raw = New-Object System.Collections.Generic.List[object]
$usedNative = $false

if ((Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) -and (Get-Command Get-NetUDPEndpoint -ErrorAction SilentlyContinue)) {
    try {
        foreach ($c in (Get-NetTCPConnection -State Listen -ErrorAction Stop)) {
            $raw.Add([PSCustomObject]@{ Protocol='TCP'; LocalAddress=[string]$c.LocalAddress; LocalPort=[int]$c.LocalPort; PID=[int]$c.OwningProcess })
        }
        foreach ($u in (Get-NetUDPEndpoint -ErrorAction Stop)) {
            $raw.Add([PSCustomObject]@{ Protocol='UDP'; LocalAddress=[string]$u.LocalAddress; LocalPort=[int]$u.LocalPort; PID=[int]$u.OwningProcess })
        }
        $usedNative = $true
    } catch { $usedNative = $false }
}

if (-not $usedNative) {
    $raw.Clear()
    $lines = try { @(& netstat.exe -ano 2>$null) } catch { @() }
    foreach ($line in $lines) {
        $parts = @(($line.Trim() -split '\s+') | Where-Object { $_ })
        if ($parts.Count -lt 4) { continue }
        $proto = $parts[0]; $local = $null; $ownerPid = 0
        if ($proto -eq 'TCP') {
            if ($parts.Count -lt 5 -or $parts[3] -ne 'LISTENING') { continue }
            $local = $parts[1]; $ownerPid = [int]$parts[4]
        } elseif ($proto -eq 'UDP') {
            $local = $parts[1]; $ownerPid = [int]$parts[$parts.Count-1]
        } else { continue }
        $split = $local.LastIndexOf(':')
        if ($split -lt 0) { continue }
        $port = 0; [void][int]::TryParse($local.Substring($split+1), [ref]$port)
        $raw.Add([PSCustomObject]@{ Protocol=$proto; LocalAddress=$local.Substring(0,$split).Trim('[',']'); LocalPort=$port; PID=$ownerPid })
    }
}

$procCache = @{}
$rows = @()
foreach ($ep in $raw) {
    $ownerPid = [int]$ep.PID
    if (-not $procCache.ContainsKey($ownerPid)) {
        $pName = ''; $pPath = ''
        try {
            $proc = Get-Process -Id $ownerPid -ErrorAction Stop
            $pName = [string]$proc.ProcessName
            try { $pPath = [string]$proc.Path } catch {}
        } catch {}
        $procCache[$ownerPid] = [PSCustomObject]@{ Name=$pName; Path=$pPath }
    }
    $pc = $procCache[$ownerPid]
    $svcText = ''
    if ($serviceMap.ContainsKey($ownerPid)) {
        $svcText = (($serviceMap[$ownerPid] | ForEach-Object { "$($_.Name) [$($_.DisplayName)]" }) -join '; ')
    }
    $rows += [PSCustomObject]@{
        Protocol=$ep.Protocol; LocalAddress=$ep.LocalAddress; LocalPort=$ep.LocalPort
        PID=$ownerPid; ProcessName=$(if($pc.Name){$pc.Name}else{'Unknown'})
        Path=$pc.Path; Services=$svcText
    }
}

$rows = @($rows | Sort-Object Protocol, LocalPort, PID)

Write-Host "Listening Ports Inventory:" -ForegroundColor Cyan
Write-Host "Total listening endpoints: $($rows.Count)"
$rows | Format-Table Protocol, @{N='Local';E={"$($_.LocalAddress):$($_.LocalPort)"}}, PID, ProcessName, Services -AutoSize | Out-Host

$rows | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
