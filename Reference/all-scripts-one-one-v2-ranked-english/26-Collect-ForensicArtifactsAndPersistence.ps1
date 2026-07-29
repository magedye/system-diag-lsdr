# Priority rank: 26 of 36
# Ranking basis: Deep persistence and forensic artifact collection.
# Extracted from: Reference\all-scripts-one-one-v2.md (Collect-ForensicArtifactsAndPersistence.ps1)
<#
.SYNOPSIS
    Collect-ForensicArtifactsAndPersistence - Forensic Artifacts Collector.
.DESCRIPTION
    Collects download origins (MOTW), DNS cache, hosts file, and autostart persistence.
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(10, 1000)][int]$MaxFiles = 400,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\forensic_artifacts.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# Mark of the Web
function Get-MarkOfTheWeb {
    param([int]$MaxFiles)
    $roots = @((Join-Path $env:USERPROFILE 'Downloads'), (Join-Path $env:USERPROFILE 'Desktop')) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
    $execExt = @('.exe','.dll','.msi','.ps1','.bat','.cmd','.scr','.js','.vbs','.hta','.sys')
    $items = New-Object System.Collections.Generic.List[object]
    $matched = 0; $scanned = 0
    foreach ($root in $roots) {
        $files = try { Get-ChildItem -LiteralPath $root -File -Recurse -Depth 2 -ErrorAction SilentlyContinue } catch { @() }
        foreach ($f in $files) {
            if ($matched -ge $MaxFiles -or $scanned -ge 3000) { break }
            $scanned++
            $zone = try { Get-Content -LiteralPath $f.FullName -Stream 'Zone.Identifier' -ErrorAction Stop } catch { continue }
            if (-not $zone) { continue }
            $matched++
            $text = ($zone -join "`n")
            $zoneId = ''; $hostUrl = ''
            if ($text -match 'ZoneId=(\d+)') { $zoneId = $matches[1] }
            if ($text -match 'HostUrl=(.+)') { $hostUrl = $matches[1].Trim() }
            $isExec = ($execExt -contains $f.Extension.ToLowerInvariant())
            $signed = $null; $signer = ''
            if ($isExec) {
                try {
                    $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction Stop
                    $signed = ($sig.Status -eq 'Valid')
                    if ($sig.SignerCertificate) { $signer = $sig.SignerCertificate.Subject }
                } catch {}
            }
            $items.Add([PSCustomObject]@{
                File=$f.FullName; SizeKB=[math]::Round($f.Length/1KB,1); Modified=$f.LastWriteTime
                ZoneId=$zoneId; HostUrl=$hostUrl; Signed=$signed; Signer=$signer
            })
        }
        if ($matched -ge $MaxFiles -or $scanned -ge 3000) { break }
    }
    return @($items | Sort-Object Modified -Descending)
}

# DNS cache
function Get-DnsCacheEntries {
    $items = New-Object System.Collections.Generic.List[object]
    if (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue) {
        try {
            foreach ($e in (Get-DnsClientCache -ErrorAction Stop)) {
                $name = ([string]$e.Entry).TrimEnd('.')
                if ([string]::IsNullOrWhiteSpace($name)) { continue }
                $type = [string]$e.Type
                if ($type -notin @('A','AAAA','CNAME','1','28','5')) { continue }
                $items.Add([PSCustomObject]@{ Name=$name; Type=$type; Data=[string]$e.Data; TTL=[int](try{$e.TimeToLive}catch{0}) })
            }
        } catch {}
    }
    return @($items | Sort-Object Name -Unique)
}

# Hosts file
function Get-HostsFileEntries {
    $path = Join-Path $env:WinDir 'System32\drivers\etc\hosts'
    $items = New-Object System.Collections.Generic.List[object]
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    try {
        foreach ($line in (Get-Content -LiteralPath $path -ErrorAction Stop)) {
            $t = $line.Trim()
            if ($t -eq '' -or $t.StartsWith('#')) { continue }
            $parts = @(($t -split '\s+') | Where-Object { $_ })
            if ($parts.Count -lt 2) { continue }
            $ip = $parts[0]
            foreach ($h in ($parts[1..($parts.Count-1)])) {
                if ($h.StartsWith('#')) { break }
                $blackhole = ($ip -eq '127.0.0.1' -or $ip -eq '::1' -or $ip -eq '0.0.0.0')
                $items.Add([PSCustomObject]@{ IP=$ip; HostName=$h; Kind=$(if($blackhole){'block'}else{'redirect'}) })
            }
        }
    } catch {}
    return @($items)
}

# Autostart entries
function Get-AutostartEntries {
    $locations = @(
        @{ Path='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Label='HKLM Run' },
        @{ Path='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; Label='HKLM RunOnce' },
        @{ Path='HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Label='HKCU Run' },
        @{ Path='HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; Label='HKCU RunOnce' }
    )
    $items = New-Object System.Collections.Generic.List[object]
    $skip = @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')
    foreach ($loc in $locations) {
        try {
            $props = Get-ItemProperty -LiteralPath $loc.Path -ErrorAction Stop
            foreach ($p in $props.PSObject.Properties) {
                if ($skip -contains $p.Name) { continue }
                $cmd = [string]$p.Value
                $items.Add([PSCustomObject]@{ Location=$loc.Label; Name=$p.Name; Command=$cmd })
            }
        } catch {}
    }
    return @($items)
}

Write-Host "Collecting Forensic Artifacts..." -ForegroundColor Cyan
$motw = Get-MarkOfTheWeb -MaxFiles $MaxFiles
$dns = Get-DnsCacheEntries
$hosts = Get-HostsFileEntries
$autostart = Get-AutostartEntries

Write-Host "`nDownload Origins (Mark-of-the-Web): $($motw.Count) files" -ForegroundColor White
$motw | Select-Object -First 15 | Format-Table @{N='File';E={Split-Path $_.File -Leaf}}, ZoneId, HostUrl, Signed -AutoSize | Out-Host

Write-Host "`nDNS Cache: $($dns.Count) entries" -ForegroundColor White
$dns | Select-Object -First 20 | Format-Table Name, Type, Data -AutoSize | Out-Host

Write-Host "`nHosts File Entries: $($hosts.Count)" -ForegroundColor White
if ($hosts.Count -gt 0) { $hosts | Format-Table IP, HostName, Kind -AutoSize | Out-Host }

Write-Host "`nAutostart Entries: $($autostart.Count)" -ForegroundColor White
$autostart | Select-Object -First 15 | Format-Table Location, Name, Command -AutoSize -Wrap | Out-Host

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date
    MarkOfTheWeb = $motw
    DnsCache = $dns
    HostsFile = $hosts
    Autostart = $autostart
}

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
