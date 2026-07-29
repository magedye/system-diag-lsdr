# Priority rank: 9 of 36
# Ranking basis: Common latency, loss, Wi-Fi, MTU, and bufferbloat analysis.
# Extracted from: Reference\all-scripts-one-one-v2.md (Diagnose-NetworkQualityAndBufferbloat.ps1)
<#
.SYNOPSIS
    Diagnose-NetworkQualityAndBufferbloat - Network Quality & Bufferbloat.
.DESCRIPTION
    Wi-Fi signal, packet loss, jitter, bufferbloat latency testing, and MTU discovery.
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(4, 30)][int]$PingCount = 10,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\network_quality.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# Gateway
$gateway = $null
try {
    $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Sort-Object RouteMetric | Select-Object -First 1
    if ($route -and $route.NextHop) { $gateway = [string]$route.NextHop }
} catch {}

# Ping function
function Test-PingQuality {
    param([string]$Target, [int]$Count)
    $samples = New-Object System.Collections.Generic.List[double]
    for ($i = 0; $i -lt $Count; $i++) {
        try {
            $reply = Test-Connection -ComputerName $Target -Count 1 -ErrorAction Stop
            $ms = try { [double]$reply.ResponseTime } catch { try { [double]$reply.Latency } catch { $null } }
            if ($null -ne $ms) { $samples.Add($ms) }
        } catch {}
    }
    $arr = $samples.ToArray(); $recv = $arr.Count
    $loss = if ($Count -gt 0) { [math]::Round((($Count - $recv) / $Count) * 100, 1) } else { 0 }
    $avg = $min = $max = $jitter = $null; $spikes = 0
    if ($recv -gt 0) {
        $m = $arr | Measure-Object -Average -Minimum -Maximum
        $avg = [math]::Round($m.Average, 1); $min = [math]::Round($m.Minimum, 1); $max = [math]::Round($m.Maximum, 1)
        $mean = $m.Average
        $var = ($arr | ForEach-Object { [math]::Pow($_ - $mean, 2) } | Measure-Object -Average).Average
        $jitter = [math]::Round([math]::Sqrt($var), 2)
        $spikes = @($arr | Where-Object { $_ -ge 150 -or ($avg -gt 0 -and $_ -ge ($avg * 3)) }).Count
    }
    [PSCustomObject]@{ Target=$Target; Sent=$Count; Received=$recv; LossPercent=$loss; AvgMs=$avg; MinMs=$min; MaxMs=$max; JitterMs=$jitter; Spikes=$spikes }
}

# Wi-Fi info
$wifi = $null
try {
    $lines = @(& netsh.exe wlan show interfaces 2>$null)
    if ($lines -and $lines.Count -gt 0) {
        $map = @{}
        foreach ($line in $lines) {
            $idx = $line.IndexOf(':')
            if ($idx -gt 0) {
                $key = $line.Substring(0, $idx).Trim()
                $val = $line.Substring($idx + 1).Trim()
                if ($key -and -not $map.ContainsKey($key)) { $map[$key] = $val }
            }
        }
        $pick = { param([string[]]$Keys); foreach ($k in $Keys) { if ($map.ContainsKey($k) -and $map[$k]) { return [string]$map[$k] } }; return '' }
        $signal = $null; if ((& $pick @('Signal')) -match '(\d+)') { $signal = [int]$matches[1] }
        $channel = $null; if ((& $pick @('Channel')) -match '(\d+)') { $channel = [int]$matches[1] }
        $wifi = [PSCustomObject]@{
            SSID = (& $pick @('SSID')); SignalPercent = $signal; Channel = $channel
            RadioType = (& $pick @('Radio type')); Band = (& $pick @('Band'))
        }
    }
} catch {}

# Bufferbloat test
$bufferbloat = $null
if ($gateway) {
    $baseline = Test-PingQuality -Target $gateway -Count 6
    if ($baseline.AvgMs) {
        # Simulate load
        $job = Start-Job -ScriptBlock {
            param($u, $f)
            try { Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 30 -OutFile $f } catch {}
        } -ArgumentList "https://speed.cloudflare.com/__down?bytes=100000000", ([System.IO.Path]::GetTempFileName())
        Start-Sleep -Milliseconds 900
        $loaded = Test-PingQuality -Target $gateway -Count 12
        try { Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue } catch {}
        if ($loaded.AvgMs) {
            $increase = [math]::Round($loaded.AvgMs - $baseline.AvgMs, 1)
            $grade = if ($increase -lt 30) { 'A (good)' } elseif ($increase -lt 60) { 'B (mild)' } elseif ($increase -lt 100) { 'C (moderate)' } elseif ($increase -lt 200) { 'D (bad)' } else { 'F (severe)' }
            $bufferbloat = [PSCustomObject]@{ IdleMs=$baseline.AvgMs; LoadedMs=$loaded.AvgMs; IncreaseMs=$increase; Grade=$grade }
        }
    }
}

# MTU test
$mtu = [PSCustomObject]@{ Full1500=$null; Pppoe1492=$null; Detail='' }
try {
    $out1500 = & ping.exe -n 2 -f -l 1472 "8.8.8.8" 2>$null
    if (($out1500 -join ' ') -match 'TTL=') {
        $mtu.Full1500 = $true; $mtu.Detail = 'Full 1500-byte packet passes without fragmentation.'
    } else {
        $mtu.Full1500 = $false
        $out1492 = & ping.exe -n 2 -f -l 1464 "8.8.8.8" 2>$null
        if (($out1492 -join ' ') -match 'TTL=') {
            $mtu.Pppoe1492 = $true; $mtu.Detail = '1500 fails but 1492 passes (PPPoE/ADSL MTU).'
        } else { $mtu.Detail = 'Both 1500 and 1492 DF probes failed.' }
    }
} catch {}

# Main tests
$gwQuality = if ($gateway) { Test-PingQuality -Target $gateway -Count $PingCount } else { $null }
$inetQuality = Test-PingQuality -Target "8.8.8.8" -Count $PingCount

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date
    Gateway = $gateway
    WiFi = $wifi
    GatewayQuality = $gwQuality
    InternetQuality = $inetQuality
    Bufferbloat = $bufferbloat
    MTU = $mtu
    Alerts = @()
}

if ($wifi -and $wifi.SignalPercent -and $wifi.SignalPercent -lt 40) {
    $report.Alerts += "Weak Wi-Fi signal: $($wifi.SignalPercent)%"
}
if ($gwQuality -and ($gwQuality.LossPercent -gt 1 -or $gwQuality.JitterMs -gt 20)) {
    $report.Alerts += "Unstable local link to router"
}
if ($inetQuality.LossPercent -gt 0 -and -not ($gwQuality -and $gwQuality.LossPercent -gt 1)) {
    $report.Alerts += "Internet path shows packet loss (ADSL/ISP issue likely)"
}
if ($bufferbloat -and $bufferbloat.IncreaseMs -ge 100) {
    $report.Alerts += "Bufferbloat detected: +$($bufferbloat.IncreaseMs)ms latency under load"
}

Write-Host "Network Quality Analysis:" -ForegroundColor Cyan
if ($wifi) {
    Write-Host "  Wi-Fi: SSID=$($wifi.SSID) | Signal=$($wifi.SignalPercent)% | Channel=$($wifi.Channel) | Band=$($wifi.Band)"
}
if ($gwQuality) {
    Write-Host "`nGateway ($gateway): Loss=$($gwQuality.LossPercent)% Avg=$($gwQuality.AvgMs)ms Jitter=$($gwQuality.JitterMs)ms"
}
Write-Host "Internet (8.8.8.8): Loss=$($inetQuality.LossPercent)% Avg=$($inetQuality.AvgMs)ms Jitter=$($inetQuality.JitterMs)ms"
if ($bufferbloat) {
    Write-Host "`nBufferbloat: Idle=$($bufferbloat.IdleMs)ms -> Loaded=$($bufferbloat.LoadedMs)ms (+$($bufferbloat.IncreaseMs)ms) Grade: $($bufferbloat.Grade)"
}
Write-Host "MTU: $($mtu.Detail)"

if ($report.Alerts.Count -gt 0) {
    Write-Host "`nAlerts:" -ForegroundColor Yellow
    foreach ($a in $report.Alerts) { Write-Host "  - $a" -ForegroundColor Yellow }
}

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
