# Priority rank: 11 of 12
# Ranking basis: Specialized wireless diagnostics beyond common network triage.
# Extracted from: Reference\all-scripts-one-one.md (System-WiFiAdvanced.ps1)
#requires -Version 5.1
<#
.SYNOPSIS
    System-WiFiAdvanced - Advanced Wi-Fi, Channel Scan, Interference & MTU Analysis.
    Advanced wireless analysis covering channel scans, interference, MTU, and bufferbloat.

.DESCRIPTION
    Performs in-depth Wi-Fi diagnostics:
    - Wi-Fi signal strength, radio type, band, and channel.
    - Channel congestion scan (co-channel and adjacent interference).
    - Power saving mode detection (causes micro-disconnects).
    - Path MTU discovery (PPPoE/ADSL fragmentation).
    - Bufferbloat latency spike testing under load.
    - Traceroute to localize latency.

.PARAMETER PingCount
    Number of pings for quality tests. Default is 20.

.PARAMETER SkipBufferbloat
    Skip the bufferbloat download test.

.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator recommended for ETW capture.
#>

[CmdletBinding()]
param(
    [ValidateRange(4,60)] [int]$PingCount = 20,
    [switch]$SkipBufferbloat
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Show-Header {
    param([string]$Title, [ConsoleColor]$Color = [ConsoleColor]::Cyan)
    $line = "=" * 88
    Write-Host ""
    Write-Host $line -ForegroundColor $Color
    Write-Host "  $Title" -ForegroundColor White
    Write-Host $line -ForegroundColor $Color
}

function Write-StatusLine {
    param([string]$Label, [string]$Value, [string]$Status = "")
    $color = switch -Regex ($Status) {
        "^(Pass|Good|Normal|Healthy)$" { [ConsoleColor]::Green }
        "^(Warning|Warn|Degraded|Elevated)$" { [ConsoleColor]::Yellow }
        "^(Fail|Failed|Poor|Critical)$" { [ConsoleColor]::Red }
        default { [ConsoleColor]::Gray }
    }
    Write-Host ("  {0,-28}: {1}" -f $Label, $Value) -ForegroundColor $color
}

function Get-WlanRadioInfo {
    # Parses netsh wlan show interfaces for live metrics
    $lines = @()
    try { $lines = @(& netsh.exe wlan show interfaces 2>$null) } catch { return $null }
    if (-not $lines -or $lines.Count -eq 0) { return $null }
    
    $map = @{}
    foreach ($line in $lines) {
        $idx = $line.IndexOf(':')
        if ($idx -gt 0) {
            $key = $line.Substring(0, $idx).Trim()
            $val = $line.Substring($idx + 1).Trim()
            if ($key -and -not $map.ContainsKey($key)) { $map[$key] = $val }
        }
    }
    
    $pick = {
        param([string[]]$Keys)
        foreach ($k in $Keys) {
            if ($map.ContainsKey($k) -and $map[$k]) { return [string]$map[$k] }
        }
        return ''
    }
    
    $state = & $pick @('State')
    if ([string]::IsNullOrWhiteSpace($state)) { return $null }
    
    $signalText = & $pick @('Signal')
    $signal = $null
    if ($signalText -match '(\d+)') { $signal = [int]$matches[1] }
    
    $channelText = & $pick @('Channel')
    $channel = $null
    if ($channelText -match '(\d+)') { $channel = [int]$matches[1] }
    
    $band = & $pick @('Band')
    if ([string]::IsNullOrWhiteSpace($band) -and $channel) {
        $band = if ($channel -le 14) { '2.4 GHz' } else { '5 GHz' }
    }
    
    $rxText = & $pick @('Receive rate (Mbps)')
    $txText = & $pick @('Transmit rate (Mbps)')
    $rx = $null
    if ($rxText -match '([\d\.]+)') { $rx = [double]$matches[1] }
    $tx = $null
    if ($txText -match '([\d\.]+)') { $tx = [double]$matches[1] }
    
    [PSCustomObject]@{
        Present = $true
        State = $state
        Ssid = (& $pick @('SSID'))
        Bssid = (& $pick @('BSSID'))
        RadioType = (& $pick @('Radio type'))
        Authentication = (& $pick @('Authentication'))
        Band = $band
        Channel = $channel
        SignalPercent = $signal
        ReceiveMbps = $rx
        TransmitMbps = $tx
    }
}

function Get-WlanChannelScan {
    # Parses netsh wlan show networks mode=bssid for congestion
    param([int]$CurrentChannel = 0, [string]$Band = '')
    
    $lines = @()
    try { $lines = @(& netsh.exe wlan show networks mode=bssid 2>$null) } catch { return $null }
    if (-not $lines -or $lines.Count -eq 0) { return $null }
    
    $aps = New-Object System.Collections.Generic.List[object]
    $currentSsid = ''
    $pendingSignal = $null
    
    foreach ($line in $lines) {
        $trim = $line.Trim()
        if ($trim -match '^SSID\s+\d+\s*:\s*(.*)$') {
            $currentSsid = $matches[1].Trim()
            continue
        }
        if ($trim -match '^Signal\s*:\s*(\d+)%') {
            $pendingSignal = [int]$matches[1]
            continue
        }
        if ($trim -match '^Channel\s*:\s*(\d+)') {
            $aps.Add([PSCustomObject]@{
                Ssid = $currentSsid
                Channel = [int]$matches[1]
                SignalPercent = $pendingSignal
            })
            $pendingSignal = $null
        }
    }
    
    if ($aps.Count -eq 0) { return $null }
    
    $is24 = ($Band -match '2\.4') -or ($CurrentChannel -gt 0 -and $CurrentChannel -le 14)
    $sameChannel = @($aps | Where-Object { $_.Channel -eq $CurrentChannel })
    $overlapping = @(if ($is24) {
        $aps | Where-Object { $_.Channel -ne $CurrentChannel -and [math]::Abs($_.Channel - $CurrentChannel) -le 4 }
    })
    
    $byChannel = @($aps | Group-Object Channel | Sort-Object Count -Descending |
        ForEach-Object {
            [PSCustomObject]@{ Channel = [int]$_.Name; Count = $_.Count }
        })
    
    [PSCustomObject]@{
        TotalNetworks = $aps.Count
        CurrentChannel = $CurrentChannel
        Is24GHz = $is24
        SameChannelCount = $sameChannel.Count
        OverlapCount = $overlapping.Count
        BusiestChannels = @($byChannel | Select-Object -First 6)
        Networks = $aps.ToArray()
    }
}

function Get-WifiPowerSaving {
    param([string]$AdapterName)
    try {
        $adapters = @(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' })
        $wifi = if ($AdapterName) { $adapters | Where-Object { $_.Name -like "*$AdapterName*" } | Select-Object -First 1 } else { $null }
        if (-not $wifi) {
            $wifi = $adapters | Where-Object { $_.InterfaceDescription -match '(?i)wi-?fi|wireless|802\.11|WLAN' } | Select-Object -First 1
        }
        if (-not $wifi) {
            return [PSCustomObject]@{ Supported = $false; AllowPowerDown = $null; Adapter = '' }
        }
        $pm = Get-NetAdapterPowerManagement -Name $wifi.Name -ErrorAction Stop
        $allow = ([string]$pm.AllowComputerToTurnOffDevice -match '(?i)enabled')
        return [PSCustomObject]@{ Supported = $true; AllowPowerDown = $allow; Adapter = $wifi.Name }
    } catch {
        return [PSCustomObject]@{ Supported = $false; AllowPowerDown = $null; Adapter = '' }
    }
}

function Test-PathMtu {
    param([string]$HostName = '8.8.8.8')
    $result = [PSCustomObject]@{ Full1500 = $null; Pppoe1492 = $null; Detail = '' }
    try {
        $out1500 = & ping.exe -n 2 -f -l 1472 $HostName 2>$null
        if (($out1500 -join ' ') -match 'TTL=') {
            $result.Full1500 = $true
            $result.Detail = 'A full 1500-byte packet passes without fragmentation.'
            return $result
        }
        $result.Full1500 = $false
        $out1492 = & ping.exe -n 2 -f -l 1464 $HostName 2>$null
        if (($out1492 -join ' ') -match 'TTL=') {
            $result.Pppoe1492 = $true
            $result.Detail = '1500 fails but 1492 passes: classic PPPoE/ADSL MTU.'
        } else {
            $result.Pppoe1492 = $false
            $result.Detail = 'Both 1500 and 1492 DF probes failed. ICMP may be filtered.'
        }
    } catch {
        $result.Detail = "MTU probe unavailable: $($_.Exception.Message)"
    }
    return $result
}

function Get-PathHops {
    param([string]$HostName = '8.8.8.8', [int]$MaxHops = 8)
    $hops = New-Object System.Collections.Generic.List[object]
    try {
        $out = & tracert.exe -d -h $MaxHops -w 400 $HostName 2>$null
        foreach ($line in $out) {
            if ($line -match '^\s*(\d+)\s+(.*)$') {
                $hopNum = [int]$matches[1]
                $rest = $matches[2]
                $times = @([regex]::Matches($rest, '(\d+)\s*ms') | ForEach-Object { [int]$_.Groups[1].Value })
                $timeoutCount = ([regex]::Matches($rest, '\*')).Count
                $ipMatch = [regex]::Match($rest, '\d{1,3}(\.\d{1,3}){3}')
                $address = if ($ipMatch.Success) { $ipMatch.Value } elseif ($timeoutCount -ge 3) { 'request timed out' } else { $rest.Trim() }
                $avg = if ($times.Count) { [math]::Round(($times | Measure-Object -Average).Average, 0) } else { $null }
                $hops.Add([PSCustomObject]@{ Hop = $hopNum; Address = $address; AvgMs = $avg; Timeouts = $timeoutCount })
            }
        }
    } catch { }
    return @($hops.ToArray())
}

function Invoke-PingQuality {
    param([string]$HostName, [int]$Count = 20)
    $samples = New-Object System.Collections.Generic.List[double]
    for ($i = 0; $i -lt $Count; $i++) {
        try {
            $reply = Test-Connection -ComputerName $HostName -Count 1 -ErrorAction Stop
            $obj = @($reply)[0]
            $ms = $null
            $p = $obj.PSObject.Properties['ResponseTime']
            if ($p -and $null -ne $p.Value) { $ms = [double]$p.Value }
            if ($null -eq $ms) {
                $p = $obj.PSObject.Properties['Latency']
                if ($p -and $null -ne $p.Value) { $ms = [double]$p.Value }
            }
            if ($null -ne $ms) { $samples.Add($ms) }
        } catch { }
    }
    
    $arr = $samples.ToArray()
    $received = $arr.Count
    $loss = if ($Count -gt 0) { [math]::Round((($Count - $received) / $Count) * 100, 1) } else { 0 }
    $avg = $null; $min = $null; $max = $null; $jitter = $null; $spikes = 0
    
    if ($received -gt 0) {
        $stats = $arr | Measure-Object -Average -Minimum -Maximum
        $avg = [math]::Round($stats.Average, 1)
        $min = [math]::Round($stats.Minimum, 1)
        $max = [math]::Round($stats.Maximum, 1)
        
        # Jitter: average of absolute differences
        if ($received -gt 1) {
            $diffs = @()
            for ($i = 1; $i -lt $received; $i++) {
                $diffs += [math]::Abs($arr[$i] - $arr[$i-1])
            }
            $jitter = [math]::Round(($diffs | Measure-Object -Average).Average, 2)
        }
        
        $spikes = @($arr | Where-Object { $_ -ge 150 -or ($avg -gt 0 -and $_ -ge ($avg * 3)) }).Count
    }
    
    [PSCustomObject]@{
        Target = $HostName
        Sent = $Count
        Received = $received
        LossPercent = $loss
        AvgMs = $avg
        MinMs = $min
        MaxMs = $max
        JitterMs = $jitter
        Spikes = $spikes
        Grade = if ($loss -gt 10 -or ($avg -gt 150)) { 'Poor' } elseif ($loss -gt 2 -or ($avg -gt 80)) { 'Degraded' } else { 'Good' }
    }
}

function Measure-Bufferbloat {
    param([string]$HostName, [string]$DownloadUrl = 'https://speed.cloudflare.com/__down?bytes=15000000')
    
    if ([string]::IsNullOrWhiteSpace($HostName)) {
        return [PSCustomObject]@{ Supported = $false; Reason = 'No gateway to measure against.' }
    }
    
    $baseline = Invoke-PingQuality -HostName $HostName -Count 6
    if ($null -eq $baseline.AvgMs) {
        return [PSCustomObject]@{ Supported = $false; Reason = 'Gateway did not answer idle pings.' }
    }
    
    $tempFile = $null
    $job = $null
    try {
        $tempFile = [System.IO.Path]::GetTempFileName()
        $job = Start-Job -ScriptBlock {
            param($u, $f)
            try { Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 30 -OutFile $f } catch { }
        } -ArgumentList $DownloadUrl, $tempFile
    } catch {
        $job = $null
    }
    
    Start-Sleep -Milliseconds 900
    $loaded = Invoke-PingQuality -HostName $HostName -Count 12
    
    if ($job) {
        try { Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue } catch { }
    }
    if ($tempFile) {
        try { Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue } catch { }
    }
    
    if ($null -eq $loaded.AvgMs) {
        return [PSCustomObject]@{ Supported = $false; Reason = 'Gateway stopped answering during load.' }
    }
    
    $increase = [math]::Round($loaded.AvgMs - $baseline.AvgMs, 1)
    $grade = if ($increase -lt 30) { 'A (good)' } elseif ($increase -lt 60) { 'B (mild)' } elseif ($increase -lt 100) { 'C (moderate)' } elseif ($increase -lt 200) { 'D (bad)' } else { 'F (severe)' }
    
    [PSCustomObject]@{
        Supported = $true
        IdleMs = $baseline.AvgMs
        LoadedMs = $loaded.AvgMs
        IncreaseMs = $increase
        LoadedMaxMs = $loaded.MaxMs
        Grade = $grade
        Reason = ''
    }
}

function Get-DefaultGateway {
    try {
        $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Sort-Object RouteMetric | Select-Object -First 1
        if ($route -and $route.NextHop) { return [string]$route.NextHop }
    } catch { }
    return $null
}

function Show-WiFiAdvanced {
    param($Wlan, $ChannelScan, $PowerSaving, $GatewayQuality, $InternetQuality, $Bufferbloat, $Mtu, $Hops)
    
    Show-Header "ADVANCED WI-FI & NETWORK QUALITY ANALYSIS"
    
    # Wi-Fi Radio
    if ($Wlan -and $Wlan.Present) {
        Write-Host "  Wi-Fi Radio:" -ForegroundColor White
        Write-StatusLine "SSID" $Wlan.Ssid
        Write-StatusLine "BSSID" $Wlan.Bssid
        Write-StatusLine "Band / Channel" "$($Wlan.Band) / Ch $($Wlan.Channel)"
        Write-StatusLine "Radio Type" $Wlan.RadioType
        Write-StatusLine "Authentication" $Wlan.Authentication
        $sigColor = if ($Wlan.SignalPercent -ge 70) { "Pass" } elseif ($Wlan.SignalPercent -ge 40) { "Warning" } else { "Fail" }
        Write-StatusLine "Signal Strength" "$($Wlan.SignalPercent)%" -Status $sigColor
        Write-StatusLine "Link Rate" "Rx: $($Wlan.ReceiveMbps) Mbps / Tx: $($Wlan.TransmitMbps) Mbps"
        Write-Host ""
    }
    
    # Channel Scan
    if ($ChannelScan) {
        Write-Host "  Channel Congestion:" -ForegroundColor White
        Write-StatusLine "Total Networks" $ChannelScan.TotalNetworks
        Write-StatusLine "Same Channel" $ChannelScan.SameChannelCount
        Write-StatusLine "Overlapping" $ChannelScan.OverlapCount
        if ($ChannelScan.BusiestChannels) {
            $busy = ($ChannelScan.BusiestChannels | ForEach-Object { "Ch $($_.Channel): $($_.Count)" }) -join ', '
            Write-StatusLine "Busiest Channels" $busy
        }
        if ($ChannelScan.Is24GHz -and ($ChannelScan.SameChannelCount + $ChannelScan.OverlapCount) -ge 4) {
            $clear = @(1, 6, 11 | Where-Object { $c = $_; -not ($ChannelScan.Networks | Where-Object { [math]::Abs($_.Channel - $c) -le 2 }) })
            $suggest = if ($clear.Count) { "Try channel $($clear[0])." } else { 'Channels 1/6/11 are all busy; prefer 5 GHz.' }
            Write-StatusLine "Recommendation" $suggest -Status "Warning"
        }
        Write-Host ""
    }
    
    # Power Saving
    if ($PowerSaving -and $PowerSaving.Supported) {
        $status = if ($PowerSaving.AllowPowerDown) { "Warning" } else { "Pass" }
        Write-StatusLine "Power Saving" "$($PowerSaving.Adapter): $(if($PowerSaving.AllowPowerDown){'ON (can cause micro-disconnects)'}else{'OFF'})" -Status $status
        if ($PowerSaving.AllowPowerDown) {
            Write-Host "    -> Disable: Device Manager > Wi-Fi adapter > Power Management > uncheck 'Allow computer to turn off'" -ForegroundColor Gray
        }
        Write-Host ""
    }
    
    # Gateway Quality
    if ($GatewayQuality) {
        Write-Host "  Router Link (Gateway):" -ForegroundColor White
        Write-StatusLine "Loss" "$($GatewayQuality.LossPercent)%" -Status $(if($GatewayQuality.LossPercent -gt 2){"Warning"}else{"Pass"})
        Write-StatusLine "Avg Latency" "$($GatewayQuality.AvgMs) ms" -Status $(if($GatewayQuality.AvgMs -gt 80){"Warning"}else{"Pass"})
        Write-StatusLine "Max Latency" "$($GatewayQuality.MaxMs) ms"
        Write-StatusLine "Jitter" "$($GatewayQuality.JitterMs) ms" -Status $(if($GatewayQuality.JitterMs -gt 30){"Warning"}else{"Pass"})
        Write-StatusLine "Spikes" $GatewayQuality.Spikes
        Write-StatusLine "Grade" $GatewayQuality.Grade -Status $(if($GatewayQuality.Grade -eq 'Poor'){"Fail"}elseif($GatewayQuality.Grade -eq 'Degraded'){"Warning"}else{"Pass"})
        Write-Host ""
    }
    
    # Internet Quality
    if ($InternetQuality) {
        Write-Host "  Internet Path:" -ForegroundColor White
        Write-StatusLine "Loss" "$($InternetQuality.LossPercent)%" -Status $(if($InternetQuality.LossPercent -gt 5){"Warning"}else{"Pass"})
        Write-StatusLine "Avg Latency" "$($InternetQuality.AvgMs) ms" -Status $(if($InternetQuality.AvgMs -gt 150){"Warning"}else{"Pass"})
        Write-StatusLine "Max Latency" "$($InternetQuality.MaxMs) ms"
        Write-StatusLine "Jitter" "$($InternetQuality.JitterMs) ms" -Status $(if($InternetQuality.JitterMs -gt 50){"Warning"}else{"Pass"})
        Write-StatusLine "Spikes" $InternetQuality.Spikes
        Write-StatusLine "Grade" $InternetQuality.Grade -Status $(if($InternetQuality.Grade -eq 'Poor'){"Fail"}elseif($InternetQuality.Grade -eq 'Degraded'){"Warning"}else{"Pass"})
        Write-Host ""
    }
    
    # Bufferbloat
    if ($Bufferbloat -and $Bufferbloat.Supported) {
        Write-Host "  Bufferbloat (Latency Under Load):" -ForegroundColor White
        Write-StatusLine "Idle Latency" "$($Bufferbloat.IdleMs) ms"
        Write-StatusLine "Loaded Latency" "$($Bufferbloat.LoadedMs) ms"
        Write-StatusLine "Increase" "+$($Bufferbloat.IncreaseMs) ms" -Status $(if($Bufferbloat.IncreaseMs -ge 100){"Warning"}else{"Pass"})
        Write-StatusLine "Grade" $Bufferbloat.Grade -Status $(if($Bufferbloat.Grade -match 'D|F'){"Warning"}else{"Pass"})
        if ($Bufferbloat.IncreaseMs -ge 100) {
            Write-Host "    -> Enable Smart Queue Management (SQM) or QoS on the router." -ForegroundColor Gray
        }
        Write-Host ""
    }
    
    # MTU
    if ($Mtu) {
        Write-Host "  Path MTU:" -ForegroundColor White
        Write-StatusLine "1500 MTU" $(if($Mtu.Full1500){"Pass"}else{"Fail"}) -Status $(if($Mtu.Full1500){"Pass"}else{"Warning"})
        Write-StatusLine "1492 MTU" $(if($Mtu.Pppoe1492){"Pass"}else{"Fail"}) -Status $(if($Mtu.Pppoe1492){"Pass"}else{"Info"})
        Write-Host "  $($Mtu.Detail)" -ForegroundColor Gray
        if (-not $Mtu.Full1500 -and $Mtu.Pppoe1492) {
            Write-Host "    -> Set router/PPPoE MTU to 1492 and enable MSS clamping." -ForegroundColor Gray
        }
        Write-Host ""
    }
    
    # Traceroute
    if ($Hops -and $Hops.Count) {
        Write-Host "  Path Hops (first $($Hops.Count)):" -ForegroundColor White
        foreach ($hop in $Hops) {
            $ms = if ($null -ne $hop.AvgMs) { "$($hop.AvgMs)ms" } else { '*' }
            $color = if ($hop.AvgMs -gt 100) { [ConsoleColor]::Yellow } else { [ConsoleColor]::Gray }
            Write-Host ("    {0,2}. {1,-24} {2}" -f $hop.Hop, $hop.Address, $ms) -ForegroundColor $color
        }
        Write-Host ""
    }
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================

Write-Host "`n" + "=" * 88
Write-Host "  ADVANCED WI-FI & NETWORK QUALITY ANALYSIS" -ForegroundColor Cyan
Write-Host "=" * 88

# Get Wi-Fi info
Write-Host "  Scanning Wi-Fi radio..." -ForegroundColor Yellow
$wlan = Get-WlanRadioInfo

# Channel scan
$channelScan = $null
if ($wlan -and $wlan.Present) {
    Write-Host "  Scanning channel congestion..." -ForegroundColor Yellow
    $channelScan = Get-WlanChannelScan -CurrentChannel ([int](Get-SafeProperty $wlan 'Channel' 0)) -Band ([string](Get-SafeProperty $wlan 'Band' ''))
}

# Power saving
$powerSaving = Get-WifiPowerSaving -AdapterName 'Wi-Fi'

# Get gateway
$gateway = Get-DefaultGateway
if (-not $gateway) {
    Write-Host "  No default gateway found." -ForegroundColor Red
    exit 1
}

Write-Host "  Testing gateway: $gateway" -ForegroundColor Yellow
$gatewayQuality = Invoke-PingQuality -HostName $gateway -Count $PingCount

Write-Host "  Testing internet path: 8.8.8.8" -ForegroundColor Yellow
$internetQuality = Invoke-PingQuality -HostName '8.8.8.8' -Count $PingCount

# Bufferbloat
$bufferbloat = $null
if (-not $SkipBufferbloat) {
    Write-Host "  Testing bufferbloat (downloading test file)..." -ForegroundColor Yellow
    $bufferbloat = Measure-Bufferbloat -HostName $gateway
}

# MTU
Write-Host "  Testing path MTU..." -ForegroundColor Yellow
$mtu = Test-PathMtu

# Traceroute
Write-Host "  Tracing path..." -ForegroundColor Yellow
$hops = Get-PathHops -MaxHops 8

# Display results
Show-WiFiAdvanced -Wlan $wlan -ChannelScan $channelScan -PowerSaving $powerSaving `
    -GatewayQuality $gatewayQuality -InternetQuality $internetQuality `
    -Bufferbloat $bufferbloat -Mtu $mtu -Hops $hops

Write-Host ""
Write-Host "  Summary Grade: " -NoNewline -ForegroundColor White
if ($gatewayQuality.Grade -eq 'Poor' -or $internetQuality.Grade -eq 'Poor' -or ($bufferbloat -and $bufferbloat.IncreaseMs -ge 200)) {
    Write-Host "POOR" -ForegroundColor Red
} elseif ($gatewayQuality.Grade -eq 'Degraded' -or $internetQuality.Grade -eq 'Degraded' -or ($bufferbloat -and $bufferbloat.IncreaseMs -ge 100)) {
    Write-Host "DEGRADED" -ForegroundColor Yellow
} else {
    Write-Host "GOOD" -ForegroundColor Green
}
