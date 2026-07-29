# Priority rank: 12 of 36
# Ranking basis: High-value historical event and failure review.
# Extracted from: Reference\all-scripts-one-one-v2.md (Analyze-HistoricalSystemEventsAndCrashes.ps1)
<#
.SYNOPSIS
    Analyze-HistoricalSystemEventsAndCrashes - Historical Events Analyzer.
.DESCRIPTION
    Scans Windows Event Logs over a customizable period for crashes, hangs,
    disk errors, network incidents, and slow boot/shutdown events.
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(1, 365)][int]$Days = 14,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\historical_events.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$since = (Get-Date).AddDays(-$Days)
$incidents = New-Object System.Collections.Generic.List[object]

$queries = @(
    @{ LogName='System'; Id=41,55,129,153,2004,6008; StartTime=$since },
    @{ LogName='Application'; Id=1000,1001,1002; StartTime=$since },
    @{ LogName='Microsoft-Windows-Diagnostics-Performance/Operational'; Id=100,101,102,103,109,110,200,201,202,203; StartTime=$since },
    @{ LogName='System'; ProviderName='Microsoft-Windows-DNS-Client'; StartTime=$since },
    @{ LogName='System'; ProviderName='Microsoft-Windows-Dhcp-Client'; StartTime=$since },
    @{ LogName='Microsoft-Windows-WLAN-AutoConfig/Operational'; Id=8001,8002,8003,10000,10001,11000,11001,11004,12011,12012,12013; StartTime=$since }
)

foreach ($query in $queries) {
    try {
        foreach ($evt in (Get-WinEvent -FilterHashtable $query -ErrorAction Stop | Select-Object -First 500)) {
            $rawMsg = if ($evt.Message) { [string]$evt.Message } else { 'Message unavailable' }
            $msg = ($rawMsg -replace '\s+', ' ').Trim()
            if ($msg.Length -gt 500) { $msg = $msg.Substring(0,500) + '...' }
            
            $category = switch ([int]$evt.Id) {
                41 { 'Unexpected shutdown' }; 55 { 'File system' }
                129 { 'Storage timeout/reset' }; 153 { 'Storage I/O retry' }
                2004 { 'Resource exhaustion' }; 6008 { 'Unexpected shutdown' }
                1000 { 'Application crash' }; 1001 { 'Windows error report' }
                1002 { 'Application hang' }
                { $_ -ge 100 -and $_ -le 110 } { 'Slow boot/startup'; break }
                { $_ -ge 200 -and $_ -le 203 } { 'Slow shutdown'; break }
                default { 'Reliability' }
            }
            if ($evt.ProviderName -match 'DNS') { $category='Network DNS' }
            elseif ($evt.ProviderName -match 'Dhcp') { $category='Network DHCP' }
            elseif ($evt.LogName -match 'WLAN-AutoConfig') {
                $category = if ($evt.Id -in 8001,11000) {'Network Wi-Fi connected'}
                elseif ($evt.Id -in 8003,11001) {'Network Wi-Fi disconnected'}
                else {'Network Wi-Fi issue'}
            }
            
            $subject = [string]$evt.ProviderName
            if ($rawMsg -match '(?im)Faulting application name:\s*([^,\r\n]+)') { $subject = $matches[1].Trim() }
            elseif ($rawMsg -match '(?im)The program\s+([^\s]+)') { $subject = $matches[1].Trim() }
            
            $incidents.Add([PSCustomObject]@{
                Time=$evt.TimeCreated; Category=$category; Subject=$subject
                EventId=[int]$evt.Id; Provider=$evt.ProviderName; Log=$evt.LogName
                Message=$msg
            })
        }
    } catch {}
}

$deduplicated = @($incidents | Sort-Object Time -Descending | Group-Object {
    '{0:yyyyMMddHHmmss}|{1}|{2}' -f $_.Time,$_.Category,$_.Subject
} | ForEach-Object { $_.Group | Select-Object -First 1 })

$byCategory = $deduplicated | Group-Object Category | Sort-Object Count -Descending

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date
    DaysAnalyzed = $Days
    TotalIncidents = $deduplicated.Count
    ByCategory = $byCategory | ForEach-Object { [PSCustomObject]@{ Category=$_.Name; Count=$_.Count } }
    Incidents = $deduplicated | Select-Object -First 100
}

Write-Host "Historical Events Analysis (Last $Days Days):" -ForegroundColor Cyan
Write-Host "  Total incidents: $($deduplicated.Count)"
Write-Host "`nBy Category:" -ForegroundColor White
$byCategory | Format-Table Count, Name -AutoSize | Out-Host

Write-Host "Most Recent Incidents:" -ForegroundColor White
$deduplicated | Select-Object -First 15 | Format-Table Time, Category, Subject, EventId, Provider -AutoSize -Wrap | Out-Host

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
