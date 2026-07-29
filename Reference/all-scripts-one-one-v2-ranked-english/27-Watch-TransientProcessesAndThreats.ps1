# Priority rank: 27 of 36
# Ranking basis: Specialist real-time threat and transient-process monitoring.
# Extracted from: Reference\all-scripts-one-one-v2.md (Watch-TransientProcessesAndThreats.ps1)
<#
.SYNOPSIS
    Watch-TransientProcessesAndThreats - Threat Hunting & Transient Process Watcher.
.DESCRIPTION
    Monitors short-lived background processes and transient network sockets
    using kernel ETW (when elevated) or polling fallback.
.NOTES
    Version: 1.0.0 | Requires: Administrator
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidateRange(10, 300)][int]$Seconds = 30,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\ephemeral_watch.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Write-Host "Watching for ephemeral processes and connections for $Seconds seconds..." -ForegroundColor Cyan

$startSid = 'PerfDiagProcStart'; $stopSid = 'PerfDiagProcStop'
$useEtw = $false

try {
    Get-Event -SourceIdentifier $startSid -ErrorAction SilentlyContinue | Remove-Event -ErrorAction SilentlyContinue
    Get-Event -SourceIdentifier $stopSid -ErrorAction SilentlyContinue | Remove-Event -ErrorAction SilentlyContinue
    Unregister-Event -SourceIdentifier $startSid -ErrorAction SilentlyContinue
    Unregister-Event -SourceIdentifier $stopSid -ErrorAction SilentlyContinue
    Register-CimIndicationEvent -ClassName Win32_ProcessStartTrace -SourceIdentifier $startSid -ErrorAction Stop
    Register-CimIndicationEvent -ClassName Win32_ProcessStopTrace -SourceIdentifier $stopSid -ErrorAction Stop
    $useEtw = $true
} catch {
    try { Unregister-Event -SourceIdentifier $startSid -ErrorAction SilentlyContinue } catch {}
    try { Unregister-Event -SourceIdentifier $stopSid -ErrorAction SilentlyContinue } catch {}
}

$method = if ($useEtw) { 'kernel process trace (ETW)' } else { "polling every 700ms" }
Write-Host "Method: $method" -ForegroundColor Gray

$connState = @{}; $procPoll = @{}
$intervalMs = 700; $tick = 0; $lastTick = 0
$deadline = (Get-Date).AddSeconds($Seconds)

while ((Get-Date) -lt $deadline) {
    try {
        foreach ($conn in (Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)) {
            $ownerPid = [int]$conn.OwningProcess
            $remote = [string]$conn.RemoteAddress
            $key = "$remote|$($conn.RemotePort)|$ownerPid"
            if ($connState.ContainsKey($key)) { $connState[$key].Last = $tick }
            else {
                $pname = try { [string](Get-Process -Id $ownerPid -ErrorAction Stop).ProcessName } catch { '' }
                $connState[$key] = [PSCustomObject]@{
                    First=$tick; Last=$tick; PID=$ownerPid; ProcessName=$pname
                    RemoteAddress=$remote; RemotePort=[int]$conn.RemotePort
                }
            }
        }
    } catch {}
    
    if (-not $useEtw) {
        try {
            foreach ($proc in (Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
                $id = [int]$proc.ProcessId
                if ($procPoll.ContainsKey($id)) { $procPoll[$id].Last = $tick }
                else {
                    $procPoll[$id] = [PSCustomObject]@{
                        First=$tick; Last=$tick; PID=$id; Name=[string]$proc.Name
                        Path=[string](try{$proc.ExecutablePath}catch{''})
                        CommandLine=[string](try{$proc.CommandLine}catch{''})
                        ParentId=[int](try{$proc.ParentProcessId}catch{0})
                    }
                }
            }
        } catch {}
    }
    
    $lastTick = $tick; $tick++
    Start-Sleep -Milliseconds $intervalMs
}

$ephemeralProcs = New-Object System.Collections.Generic.List[object]
if ($useEtw) {
    $startEvents = @(Get-Event -SourceIdentifier $startSid -ErrorAction SilentlyContinue)
    $stopEvents = @(Get-Event -SourceIdentifier $stopSid -ErrorAction SilentlyContinue)
    $starts = @{}; $startNames = @{}
    foreach ($evt in $startEvents) {
        $inst = try { $evt.SourceEventArgs.NewEvent } catch { $null }
        if (-not $inst) { continue }
        $id = [int](try{$inst.ProcessID}catch{0})
        if ($id -le 0) { continue }
        $starts[$id] = [PSCustomObject]@{
            Name=[string](try{$inst.ProcessName}catch{''})
            ParentId=[int](try{$inst.ParentProcessID}catch{0})
            Time=$evt.TimeGenerated
        }
        $startNames[$id] = [string](try{$inst.ProcessName}catch{''})
    }
    $stops = @{}
    foreach ($evt in $stopEvents) {
        $inst = try { $evt.SourceEventArgs.NewEvent } catch { $null }
        if (-not $inst) { continue }
        $id = [int](try{$inst.ProcessID}catch{0})
        if ($id -le 0) { continue }
        if (-not $stops.ContainsKey($id)) { $stops[$id] = $evt.TimeGenerated }
    }
    foreach ($id in $starts.Keys) {
        if (-not $stops.ContainsKey($id)) { continue }
        $s = $starts[$id]
        $lifeMs = try { [math]::Max(0, [math]::Round(($stops[$id] - $s.Time).TotalMilliseconds, 0)) } catch { $null }
        $parentName = if ($startNames.ContainsKey($s.ParentId)) { $startNames[$s.ParentId] } else { try { [string](Get-Process -Id $s.ParentId -ErrorAction Stop).ProcessName } catch { 'unknown' } }
        $ephemeralProcs.Add([PSCustomObject]@{
            Name=$s.Name; PID=$id; ParentId=$s.ParentId; ParentName=$parentName
            LifetimeMs=$lifeMs; StartTime=$s.Time
        })
    }
    try { Get-Event -SourceIdentifier $startSid -ErrorAction SilentlyContinue | Remove-Event -ErrorAction SilentlyContinue } catch {}
    try { Get-Event -SourceIdentifier $stopSid -ErrorAction SilentlyContinue | Remove-Event -ErrorAction SilentlyContinue } catch {}
    try { Unregister-Event -SourceIdentifier $startSid -ErrorAction SilentlyContinue } catch {}
    try { Unregister-Event -SourceIdentifier $stopSid -ErrorAction SilentlyContinue } catch {}
} else {
    $finalTick = $lastTick
    foreach ($rec in $procPoll.Values) {
        if ($rec.First -ge 1 -and $rec.Last -le ($finalTick - 1)) {
            $parentName = if ($procPoll.ContainsKey($rec.ParentId)) { $procPoll[$rec.ParentId].Name } else { try { [string](Get-Process -Id $rec.ParentId -ErrorAction Stop).ProcessName } catch { 'unknown' } }
            $ephemeralProcs.Add([PSCustomObject]@{
                Name=$rec.Name; PID=$rec.PID; ParentId=$rec.ParentId; ParentName=$parentName
                LifetimeMs=$null; StartTime=$null; Path=$rec.Path; CommandLine=$rec.CommandLine
            })
        }
    }
}

$finalTick = $lastTick
$ephemeralConns = New-Object System.Collections.Generic.List[object]
foreach ($rec in $connState.Values) {
    if ($rec.First -ge 1 -and $rec.Last -le ($finalTick - 1)) { $ephemeralConns.Add($rec) }
}

$procsOut = @($ephemeralProcs | Sort-Object Name, PID)
$connsOut = @($ephemeralConns | Sort-Object RemoteAddress)

Write-Host "`nProcesses that appeared then disappeared: $($procsOut.Count)" -ForegroundColor White
$procsOut | Select-Object -First 20 | Format-Table Name, PID, ParentName, LifetimeMs, StartTime -AutoSize | Out-Host

Write-Host "`nExternal endpoints that appeared then disappeared: $($connsOut.Count)" -ForegroundColor White
$connsOut | Select-Object -First 20 | Format-Table RemoteAddress, RemotePort, ProcessName, PID -AutoSize | Out-Host

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date; Method = $method; DurationSeconds = $Seconds
    Processes = $procsOut; Connections = $connsOut
}

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
