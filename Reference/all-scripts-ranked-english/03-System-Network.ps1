# Priority rank: 3 of 12
# Ranking basis: Frequent connectivity, DNS, latency, MTU, and throughput diagnostics.
# Extracted from: Reference\all-scripts-one-one.md (System-Network.ps1)
#requires -Version 5.1
<#
.SYNOPSIS
    Advanced Network Diagnostics - ping, DNS, HTTPS, throughput, Wi-Fi, MTU, bufferbloat.
.DESCRIPTION
    Tests internet connectivity, measures latency/jitter/packet loss,
    analyzes Wi-Fi signal/channel, detects MTU issues, and measures bufferbloat.
.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator not required.
#>
[CmdletBinding()]
param(
    [switch]$SkipSpeedTest,
    [switch]$Quiet,
    [ValidateRange(1,60)][int]$PingCount = 6
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Invoke-PingTest {
    param([string]$Target, [int]$Count = 4)
    $latencies = @(); $errors = @()
    $ping = New-Object System.Net.NetworkInformation.Ping
    try {
        for ($i = 0; $i -lt $Count; $i++) {
            try {
                $reply = $ping.Send($Target, 2000)
                if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    $latencies += [double]$reply.RoundtripTime
                } else {
                    $errors += [string]$reply.Status
                }
            } catch { $errors += $_.Exception.Message }
            if ($i -lt ($Count - 1)) { Start-Sleep -Milliseconds 250 }
        }
    } finally { $ping.Dispose() }

    $received = $latencies.Count
    $lost = $Count - $received
    $lossPct = if ($Count -gt 0) { [math]::Round(($lost / $Count) * 100, 2) } else { 100 }
    $avg = if ($received -gt 0) { [math]::Round(($latencies | Measure-Object -Average).Average, 2) } else { $null }
    $min = if ($received -gt 0) { [math]::Round(($latencies | Measure-Object -Minimum).Minimum, 2) } else { $null }
    $max = if ($received -gt 0) { [math]::Round(($latencies | Measure-Object -Maximum).Maximum, 2) } else { $null }

    # Jitter calculation
    $jitter = 0.0
    if ($latencies.Count -gt 1) {
        $diffs = @()
        for ($i = 1; $i -lt $latencies.Count; $i++) { $diffs += [math]::Abs($latencies[$i] - $latencies[$i-1]) }
        $jitter = [math]::Round(($diffs | Measure-Object -Average).Average, 2)
    }

    [PSCustomObject]@{
        Target = $Target
        Sent = $Count
        Received = $received
        Lost = $lost
        PacketLossPct = $lossPct
        AvgMs = $avg
        MinMs = $min
        MaxMs = $max
        JitterMs = $jitter
        Status = if ($received -gt 0) { "Success" } else { "Failed" }
        Errors = ($errors -join "; ")
    }
}

function Get-WiFiInfo {
    $wifiAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
        $_.InterfaceDescription -match "Wireless|Wi-Fi|802\.11|WLAN" -or $_.Name -match "Wi-Fi|Wireless|WLAN"
    })
    $results = @()
    $netshOutput = @(& netsh.exe wlan show interfaces 2>$null)
    $ssid = ""; $signal = 0; $radio = ""; $channel = ""; $band = ""

    foreach ($line in $netshOutput) {
        if ($line -match "^\s*SSID\s*:\s*(.+)$" -and $line -notmatch "BSSID") { $ssid = $Matches[1].Trim() }
        elseif ($line -match "^\s*Signal\s*:\s*(\d+)%") { $signal = [int]$Matches[1] }
        elseif ($line -match "^\s*Radio type\s*:\s*(.+)$") { $radio = $Matches[1].Trim() }
        elseif ($line -match "^\s*Channel\s*:\s*(.+)$") { $channel = $Matches[1].Trim() }
        elseif ($line -match "^\s*Band\s*:\s*(.+)$") { $band = $Matches[1].Trim() }
    }

    foreach ($adapter in $wifiAdapters) {
        $results += [PSCustomObject]@{
            Name = $adapter.Name
            Description = $adapter.InterfaceDescription
            Status = [string]$adapter.Status
            LinkSpeed = [string]$adapter.LinkSpeed
            SSID = if ($ssid) { $ssid } else { "N/A" }
            SignalPct = $signal
            RadioType = if ($radio) { $radio } else { "N/A" }
            Band = if ($band) { $band } else { "N/A" }
            Channel = if ($channel) { $channel } else { "N/A" }
        }
    }
    return $results
}

function Test-MTU {
    param([string]$Target = "8.8.8.8")
    $result = [PSCustomObject]@{ Full1500 = $null; Pppoe1492 = $null; Detail = "" }
    try {
        $out1500 = & ping.exe -n 2 -f -l 1472 $Target 2>$null
        if (($out1500 -join ' ') -match 'TTL=') {
            $result.Full1500 = $true
            $result.Detail = "1500-byte packet passes without fragmentation."
        } else {
            $result.Full1500 = $false
            $out1492 = & ping.exe -n 2 -f -l 1464 $Target 2>$null
            if (($out1492 -join ' ') -match 'TTL=') {
                $result.Pppoe1492 = $true
                $result.Detail = "1500 fails but 1492 passes - PPPoE/ADSL MTU detected."
            } else {
                $result.Pppoe1492 = $false
                $result.Detail = "Both probes failed - ICMP may be filtered or MTU is lower."
            }
        }
    } catch { $result.Detail = "MTU probe failed: $($_.Exception.Message)" }
    return $result
}

function Measure-Bufferbloat {
    param([string]$Gateway, [string]$DownloadUrl = "https://speed.cloudflare.com/__down?bytes=10000000")
    $baseline = Invoke-PingTest -Target $Gateway -Count 6
    if ($null -eq $baseline.AvgMs) { return [PSCustomObject]@{ Supported = $false; Reason = "Gateway did not respond to idle pings." } }

    $tempFile = [System.IO.Path]::GetTempFileName()
    try {
        $job = Start-Job -ScriptBlock { param($u, $f) try { Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 30 -OutFile $f } catch {} } -ArgumentList $DownloadUrl, $tempFile
        Start-Sleep -Seconds 2
        $loaded = Invoke-PingTest -Target $Gateway -Count 12
        Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue
        Remove-Item $tempFile -Force -ErrorAction SilentlyContinue
    } catch {
        Remove-Item $tempFile -Force -ErrorAction SilentlyContinue
        return [PSCustomObject]@{ Supported = $false; Reason = "Bufferbloat test failed: $($_.Exception.Message)" }
    }

    if ($null -eq $loaded.AvgMs) { return [PSCustomObject]@{ Supported = $false; Reason = "Gateway stopped responding under load." } }

    $increase = [math]::Round($loaded.AvgMs - $baseline.AvgMs, 1)
    $grade = if ($increase -lt 30) { "A (good)" } elseif ($increase -lt 60) { "B (mild)" } elseif ($increase -lt 100) { "C (moderate)" } elseif ($increase -lt 200) { "D (bad)" } else { "F (severe)" }
    [PSCustomObject]@{
        Supported = $true
        IdleMs = $baseline.AvgMs
        LoadedMs = $loaded.AvgMs
        IncreaseMs = $increase
        MaxMs = $loaded.MaxMs
        Grade = $grade
        Reason = ""
    }
}

function Get-TraceRoute {
    param([string]$Target = "8.8.8.8", [int]$MaxHops = 5)
    $hops = @()
    try {
        $out = & tracert.exe -d -h $MaxHops -w 400 $Target 2>$null
        foreach ($line in $out) {
            if ($line -match '^\s*(\d+)\s+(.*)$') {
                $hopNum = [int]$matches[1]
                $rest = $matches[2]
                $times = @([regex]::Matches($rest, '(\d+)\s*ms') | ForEach-Object { [int]$_.Groups[1].Value })
                $timeoutCount = ([regex]::Matches($rest, '\*')).Count
                $ipMatch = [regex]::Match($rest, '\d{1,3}(\.\d{1,3}){3}')
                $address = if ($ipMatch.Success) { $ipMatch.Value } elseif ($timeoutCount -ge 3) { "request timed out" } else { $rest.Trim() }
                $avg = if ($times.Count) { [math]::Round(($times | Measure-Object -Average).Average, 0) } else { $null }
                $hops += [PSCustomObject]@{ Hop = $hopNum; Address = $address; AvgMs = $avg }
            }
        }
    } catch { }
    return $hops
}

# -------------------------------------------------------------------
# MAIN EXECUTION
# -------------------------------------------------------------------
Write-Host "`n" + "=" * 88
Write-Host "  ADVANCED NETWORK DIAGNOSTICS" -ForegroundColor Cyan
Write-Host "=" * 88

# Wi-Fi Info
$wifi = Get-WiFiInfo
if ($wifi) {
    Write-Host "`n  Wi-Fi Connection:" -ForegroundColor White
    $wifi | Select-Object SSID, SignalPct, LinkSpeed, Band, Channel | Format-Table -AutoSize | Out-Host
}

# Gateway
$gateway = (Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1).NextHop
if ($gateway) { Write-Host "  Default Gateway: $gateway" -ForegroundColor Gray }

# Ping tests
$targets = @()
if ($gateway) { $targets += $gateway }
$targets += @("1.1.1.1", "8.8.8.8", "www.microsoft.com")
$targets = @($targets | Select-Object -Unique)

Write-Host "`n  Ping Tests (${PingCount} pings each):" -ForegroundColor White
foreach ($t in $targets) {
    $result = Invoke-PingTest -Target $t -Count $PingCount
    if ($result.Status -eq "Success") {
        $status = if ($result.AvgMs -gt 150 -or $result.PacketLossPct -gt 5) { "Warning" } else { "Pass" }
        Write-Host "    $t : Avg ${result.AvgMs}ms | Loss ${result.PacketLossPct}% | Jitter ${result.JitterMs}ms" -ForegroundColor $(if($status -eq "Pass"){"Green"}else{"Yellow"})
    } else {
        Write-Host "    $t : FAILED ($($result.Errors))" -ForegroundColor Red
    }
}

# DNS
try {
    $dns = [System.Net.Dns]::GetHostAddresses("www.microsoft.com")
    Write-Host "`n  DNS Resolution (www.microsoft.com): SUCCESS ($($dns.Count) IPs)" -ForegroundColor Green
} catch {
    Write-Host "`n  DNS Resolution (www.microsoft.com): FAILED ($($_.Exception.Message))" -ForegroundColor Red
}

# HTTPS
try {
    $resp = Invoke-WebRequest -Uri "https://www.msftconnecttest.com/connecttest.txt" -UseBasicParsing -TimeoutSec 5
    Write-Host "  HTTPS Connectivity: SUCCESS" -ForegroundColor Green
} catch {
    Write-Host "  HTTPS Connectivity: FAILED ($($_.Exception.Message))" -ForegroundColor Red
}

# MTU
$mtu = Test-MTU
Write-Host "`n  Path MTU:" -ForegroundColor White
Write-Host "    $($mtu.Detail)" -ForegroundColor Gray

# Bufferbloat
if ($gateway) {
    Write-Host "`n  Bufferbloat (latency under load):" -ForegroundColor White
    $bb = Measure-Bufferbloat -Gateway $gateway
    if ($bb.Supported) {
        Write-Host "    Idle: ${bb.IdleMs}ms -> Loaded: ${bb.LoadedMs}ms (+${bb.IncreaseMs}ms)  Grade: $($bb.Grade)" -ForegroundColor $(if($bb.IncreaseMs -ge 100){"Yellow"}else{"Green"})
    } else {
        Write-Host "    $($bb.Reason)" -ForegroundColor DarkGray
    }
}

# Traceroute
Write-Host "`n  First hops (traceroute):" -ForegroundColor White
$hops = Get-TraceRoute -MaxHops 6
foreach ($h in $hops) { Write-Host "    $($h.Hop). $($h.Address) $(if($h.AvgMs){"[$($h.AvgMs)ms]"}else{"[*]"})" -ForegroundColor Gray }

# Speed Test
if (-not $SkipSpeedTest) {
    Write-Host "`n  Download Speed Test:" -ForegroundColor White
    try {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $data = Invoke-WebRequest -Uri "https://speed.cloudflare.com/__down?bytes=10000000" -UseBasicParsing -TimeoutSec 30
        $sw.Stop()
        $mbps = [math]::Round(($data.Content.Length * 8 / $sw.Elapsed.TotalSeconds) / 1MB, 2)
        Write-Host "    $mbps Mbps" -ForegroundColor $(if($mbps -lt 5){"Yellow"}else{"Green"})
    } catch {
        Write-Host "    Speed test failed: $($_.Exception.Message)" -ForegroundColor Red
    }
}
