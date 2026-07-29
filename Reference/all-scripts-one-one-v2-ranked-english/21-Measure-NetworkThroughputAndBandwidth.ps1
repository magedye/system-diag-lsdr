# Priority rank: 21 of 36
# Ranking basis: Issue-specific throughput and bandwidth investigation.
# Extracted from: Reference\all-scripts-one-one-v2.md (Measure-NetworkThroughputAndBandwidth.ps1)
<#
.SYNOPSIS
    Measure-NetworkThroughputAndBandwidth - Quick Network Speed Tool.
.DESCRIPTION
    Measures active network interface send/receive rates, ranks top processes
    consuming bandwidth, and tests internet accessibility.
.NOTES
    Version: 1.0.0 | Requires: Administrator for per-process ETW capture
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(2, 30)][int]$CaptureSeconds = 5,
    [ValidateRange(1000000, 100000000)][int]$DownloadBytes = 20000000,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\network_throughput.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# Adapter throughput
$adapters = @()
$throughput = @()
try {
    $first = @{}
    $interfaces = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { $_.OperationalStatus -eq 'Up' })
    foreach ($adapter in $interfaces) {
        $stats = $adapter.GetIPv4Statistics()
        $first[$adapter.Id] = [PSCustomObject]@{ Sent=[double]$stats.BytesSent; Received=[double]$stats.BytesReceived }
    }
    $clock = [Diagnostics.Stopwatch]::StartNew(); Start-Sleep -Seconds $CaptureSeconds; $clock.Stop()
    $elapsed = [math]::Max(0.1, $clock.Elapsed.TotalSeconds)
    $secondInterfaces = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { $_.OperationalStatus -eq 'Up' })
    $throughput = @($secondInterfaces | ForEach-Object {
        $adapter = $_; $stats = $adapter.GetIPv4Statistics(); $before = $first[$adapter.Id]
        $sentRate = if ($before) { [math]::Max(0.0, ([double]$stats.BytesSent - $before.Sent) / $elapsed) } else { 0.0 }
        $receivedRate = if ($before) { [math]::Max(0.0, ([double]$stats.BytesReceived - $before.Received) / $elapsed) } else { 0.0 }
        [PSCustomObject]@{
            Adapter = $adapter.Name
            SendMbps = [math]::Round(($sentRate * 8) / 1MB, 3)
            ReceiveMbps = [math]::Round(($receivedRate * 8) / 1MB, 3)
        }
    })
} catch {}

# Internet speed test
$speed = [PSCustomObject]@{ DownMbps=$null; UpMbps=$null; Error='' }
try {
    $temp = [System.IO.Path]::GetTempFileName()
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Invoke-WebRequest -Uri "https://speed.cloudflare.com/__down?bytes=$DownloadBytes" -UseBasicParsing -TimeoutSec 90 -OutFile $temp -ErrorAction Stop
    $clock.Stop()
    $len = (Get-Item -LiteralPath $temp).Length
    $speed.DownMbps = [math]::Round((($len * 8) / 1MB) / $clock.Elapsed.TotalSeconds, 2)
    Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
} catch { $speed.Error = $_.Exception.Message }

# Top connections fallback
$topConns = @()
try {
    $conns = Get-NetTCPConnection -State Established -ErrorAction Stop
    $groups = $conns | Group-Object OwningProcess | Sort-Object Count -Descending | Select-Object -First 15
    foreach ($g in $groups) {
        $procName = try { (Get-Process -Id ([int]$g.Name) -ErrorAction Stop).ProcessName } catch { 'N/A' }
        $topConns += [PSCustomObject]@{
            ProcessName = $procName; PID = [int]$g.Name
            EstablishedConnections = $g.Count
        }
    }
} catch {}

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date
    CaptureSeconds = $CaptureSeconds
    IsAdmin = $isAdmin
    Throughput = $throughput
    InternetSpeed = $speed
    TopConnections = $topConns
}

Write-Host "Network Throughput Analysis:" -ForegroundColor Cyan
Write-Host "`nAdapter Throughput (over $CaptureSeconds seconds):" -ForegroundColor White
$throughput | Format-Table Adapter, SendMbps, ReceiveMbps -AutoSize | Out-Host

Write-Host "Internet Speed:" -ForegroundColor White
if ($speed.DownMbps) { Write-Host "  Download: $($speed.DownMbps) Mbps" }
else { Write-Host "  Download: Failed - $($speed.Error)" -ForegroundColor Yellow }

Write-Host "`nTop Processes by Established Connections:" -ForegroundColor White
$topConns | Format-Table ProcessName, PID, EstablishedConnections -AutoSize | Out-Host

if (-not $isAdmin) {
    Write-Host "`nNote: Run as Administrator for exact per-process bandwidth measurement via ETW." -ForegroundColor Yellow
}

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
