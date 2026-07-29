# Priority rank: 8 of 36
# Ranking basis: Common first-line connectivity and DNS validation.
# Extracted from: Reference\all-scripts-one-one-v2.md (Test-NetworkConnectivity.ps1)
<#
.SYNOPSIS
    Test-NetworkConnectivity - Network Diagnostics Tool.
.DESCRIPTION
    Tests network connectivity, DNS, and measures latency/jitter.
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string[]]$Targets = @("8.8.8.8", "1.1.1.1", "www.microsoft.com"),
    [ValidateRange(1, 20)][int]$PingCount = 4,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\network_report.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Test-PingQuality {
    param([string]$Target, [int]$Count)
    $latencies = @()
    for ($i = 0; $i -lt $Count; $i++) {
        try {
            $reply = Test-Connection -ComputerName $Target -Count 1 -ErrorAction Stop
            $latencies += [double]$reply.ResponseTime
        } catch {}
        Start-Sleep -Milliseconds 200
    }
    if ($latencies.Count -eq 0) {
        return [PSCustomObject]@{ Target = $Target; Status = 'Failed'; AvgMs = $null; JitterMs = $null; LossPercent = 100 }
    }
    $avg = [math]::Round(($latencies | Measure-Object -Average).Average, 2)
    $jitter = if ($latencies.Count -gt 1) {
        $diffs = for ($i = 1; $i -lt $latencies.Count; $i++) { [math]::Abs($latencies[$i] - $latencies[$i-1]) }
        [math]::Round(($diffs | Measure-Object -Average).Average, 2)
    } else { 0 }
    $loss = [math]::Round((($Count - $latencies.Count) / $Count) * 100, 1)
    [PSCustomObject]@{ Target = $Target; Status = 'Success'; AvgMs = $avg; JitterMs = $jitter; LossPercent = $loss }
}

Write-Host "Testing network connectivity..." -ForegroundColor Cyan
$results = foreach ($t in $Targets) {
    Test-PingQuality -Target $t -Count $PingCount
}

Write-Host "`nNetwork Test Results:" -ForegroundColor White
$results | Format-Table Target, Status, AvgMs, JitterMs, LossPercent -AutoSize | Out-Host

$results | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
