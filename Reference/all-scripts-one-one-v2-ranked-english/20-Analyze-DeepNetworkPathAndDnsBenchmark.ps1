# Priority rank: 20 of 36
# Ranking basis: Advanced path, DNS, HTTP timing, and adapter analysis.
# Extracted from: Reference\all-scripts-one-one-v2.md (Analyze-DeepNetworkPathAndDnsBenchmark.ps1)
<#
.SYNOPSIS
    Analyze-DeepNetworkPathAndDnsBenchmark - Deep Network Path & DNS Benchmark.
.DESCRIPTION
    HTTP timing breakdown (DNS/TCP/TLS/TTFB), DNS resolver benchmarking,
    NIC offload configuration, and hop-by-hop traceroute analysis.
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$TargetUrl = "https://www.msftconnecttest.com/connecttest.txt",
    [string]$OutputPath = "$env:USERPROFILE\Desktop\deep_network.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# HTTP timing breakdown using curl.exe
function Get-HttpTiming {
    param([string]$Url, [int]$MaxSeconds = 20)
    $empty = [PSCustomObject]@{ Supported=$false; Url=$Url; DnsMs=$null; TcpMs=$null; TlsMs=$null; TtfbMs=$null; TotalMs=$null }
    if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) { return $empty }
    $fmt = 'nl=%{time_namelookup};cn=%{time_connect};ac=%{time_appconnect};st=%{time_starttransfer};tt=%{time_total};ip=%{remote_ip};hc=%{http_code}'
    $text = ''
    try { $text = ((& curl.exe -s -L -o NUL --max-time $MaxSeconds -w $fmt $Url 2>$null) -join ' ') } catch {}
    if ([string]::IsNullOrWhiteSpace($text) -or $text -notmatch 'tt=([\d.]+)') { return $empty }
    $num = @{}
    foreach ($k in @('nl','cn','ac','st','tt')) {
        $num[$k] = if ($text -match "$k=([\d.]+)") { [double]$matches[1] } else { 0.0 }
    }
    $tlsBase = if ($num['ac'] -gt 0) { $num['ac'] } else { $num['cn'] }
    [PSCustomObject]@{
        Supported = $true; Url = $Url
        DnsMs = [math]::Round($num['nl'] * 1000, 0)
        TcpMs = [math]::Round(([math]::Max(0, $num['cn'] - $num['nl'])) * 1000, 0)
        TlsMs = [math]::Round(([math]::Max(0, $num['ac'] - $num['cn'])) * 1000, 0)
        TtfbMs = [math]::Round(([math]::Max(0, $num['st'] - $tlsBase)) * 1000, 0)
        TotalMs = [math]::Round($num['tt'] * 1000, 0)
    }
}

# DNS benchmark
function Get-DnsBenchmark {
    param([string[]]$Names = @('www.microsoft.com','www.cloudflare.com','www.wikipedia.org'))
    $servers = @(
        @{ Label='System default'; Ip=$null },
        @{ Label='Cloudflare 1.1.1.1'; Ip='1.1.1.1' },
        @{ Label='Google 8.8.8.8'; Ip='8.8.8.8' },
        @{ Label='Quad9 9.9.9.9'; Ip='9.9.9.9' }
    )
    $rows = @()
    foreach ($s in $servers) {
        $times = New-Object System.Collections.Generic.List[double]; $fail = 0
        foreach ($n in $Names) {
            try {
                $clock = [Diagnostics.Stopwatch]::StartNew()
                if ($s.Ip) { $null = Resolve-DnsName -Name $n -Server $s.Ip -Type A -DnsOnly -QuickTimeout -ErrorAction Stop }
                else { $null = Resolve-DnsName -Name $n -Type A -DnsOnly -QuickTimeout -ErrorAction Stop }
                $clock.Stop(); $times.Add($clock.Elapsed.TotalMilliseconds)
            } catch { $fail++ }
        }
        $avg = if ($times.Count) { [math]::Round(($times | Measure-Object -Average).Average, 0) } else { $null }
        $rows += [PSCustomObject]@{ Resolver=$s.Label; Server=$(if($s.Ip){$s.Ip}else{'(system)'}); AvgMs=$avg; Ok=$times.Count; Fail=$fail }
    }
    return @($rows | Sort-Object @{Expression={if($null -eq $_.AvgMs){[double]::MaxValue}else{$_.AvgMs}}})
}

# TCP global settings
$tcpGlobal = @{}
try {
    foreach ($line in (& netsh.exe int tcp show global 2>$null)) {
        $idx = $line.IndexOf(':')
        if ($idx -gt 0) {
            $key = $line.Substring(0, $idx).Trim()
            $val = $line.Substring($idx + 1).Trim()
            if ($key -and $val) { $tcpGlobal[$key] = $val }
        }
    }
} catch {}

# NIC offload
$nicOffload = [PSCustomObject]@{ Rss=''; Rsc=''; Settings=@() }
try {
    $g = Get-NetOffloadGlobalSetting -ErrorAction Stop
    $nicOffload.Rss = [string](try { $g.ReceiveSideScaling } catch { '' })
    $nicOffload.Rsc = [string](try { $g.ReceiveSegmentCoalescing } catch { '' })
} catch {}

# Traceroute
$hops = @()
try {
    $out = & tracert.exe -d -h 5 -w 400 "8.8.8.8" 2>$null
    foreach ($line in $out) {
        if ($line -match '^\s*(\d+)\s+(.*)$') {
            $hopNum = [int]$matches[1]; $rest = $matches[2]
            $times = @([regex]::Matches($rest, '(\d+)\s*ms') | ForEach-Object { [int]$_.Groups[1].Value })
            $ipMatch = [regex]::Match($rest, '\d{1,3}(\.\d{1,3}){3}')
            $address = if ($ipMatch.Success) { $ipMatch.Value } else { $rest.Trim() }
            $avg = if ($times.Count) { [math]::Round(($times | Measure-Object -Average).Average, 0) } else { $null }
            $hops += [PSCustomObject]@{ Hop=$hopNum; Address=$address; AvgMs=$avg }
        }
    }
} catch {}

$httpTiming = Get-HttpTiming -Url $TargetUrl
$dnsBench = Get-DnsBenchmark

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date
    HttpTiming = $httpTiming
    DnsBenchmark = $dnsBench
    TcpGlobal = $tcpGlobal
    NicOffload = $nicOffload
    Hops = $hops
}

Write-Host "Deep Network Path Analysis:" -ForegroundColor Cyan
if ($httpTiming.Supported) {
    Write-Host "`nHTTP Timing Breakdown (ms):" -ForegroundColor White
    Write-Host "  DNS: $($httpTiming.DnsMs) | TCP: $($httpTiming.TcpMs) | TLS: $($httpTiming.TlsMs) | TTFB: $($httpTiming.TtfbMs) | Total: $($httpTiming.TotalMs)"
}
Write-Host "`nDNS Resolver Benchmark:" -ForegroundColor White
$dnsBench | Format-Table Resolver, Server, AvgMs, Ok, Fail -AutoSize | Out-Host

Write-Host "`nTCP Global Settings:" -ForegroundColor White
foreach ($key in @('Receive Window Auto-Tuning Level','ECN Capability','RSS')) {
    if ($tcpGlobal.ContainsKey($key)) { Write-Host "  $key : $($tcpGlobal[$key])" }
}

if ($hops.Count -gt 0) {
    Write-Host "`nFirst Hops:" -ForegroundColor White
    $hops | Format-Table Hop, Address, AvgMs -AutoSize | Out-Host
}

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
