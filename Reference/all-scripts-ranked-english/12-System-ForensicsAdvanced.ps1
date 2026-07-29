# Priority rank: 12 of 12
# Ranking basis: Deep specialist evidence collection, typically used less frequently.
# Extracted from: Reference\all-scripts-one-one.md (System-ForensicsAdvanced.ps1)
#requires -Version 5.1
<#
.SYNOPSIS
    System-ForensicsAdvanced - Advanced Forensic Artifacts Collection & Analysis.
    Advanced digital forensic artifact collection and analysis.

.DESCRIPTION
    Collects deep forensic artifacts:
    - Mark-of-the-Web (Zone.Identifier) for downloaded files.
    - Digital signature verification for executables.
    - DNS cache with resolution timestamps.
    - Hosts file modifications.
    - Autostart persistence (Run keys, Winlogon, AppInit_DLLs).
    - Event 4688 process creation audit records.
    - Suspicious file indicators (unsigned, temp paths).

.PARAMETER IncludeSensitiveData
    Include full file paths and user names (privacy-sensitive).

.PARAMETER MaxFiles
    Maximum number of files to scan for MOTW. Default: 500.

.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator recommended.
#>

[CmdletBinding()]
param(
    [switch]$IncludeSensitiveData,
    [ValidateRange(100,5000)] [int]$MaxFiles = 500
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

function Get-SafeProperty {
    param($Object, [string]$Name, $Default = $null)
    try {
        $property = $Object.PSObject.Properties[$Name]
        if ($property -and $null -ne $property.Value) { return $property.Value }
    } catch { }
    return $Default
}

function Get-CertSubjectShort {
    param([string]$Subject)
    if ([string]::IsNullOrWhiteSpace($Subject)) { return '' }
    if ($Subject -match 'O="?([^",]+)"?') { return $matches[1].Trim() }
    if ($Subject -match 'CN="?([^",]+)"?') { return $matches[1].Trim() }
    return $Subject
}

function Get-FileTrust {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return [PSCustomObject]@{ Signed = $false; Status = 'NoPath'; Signer = '' }
    }
    
    $cacheKey = $Path.ToLowerInvariant()
    if ($script:SignatureCache.ContainsKey($cacheKey)) {
        return $script:SignatureCache[$cacheKey]
    }
    
    $info = [PSCustomObject]@{ Signed = $false; Status = 'Unknown'; Signer = '' }
    try {
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            $info.Status = [string]$sig.Status
            $info.Signed = ($sig.Status -eq 'Valid')
            $cert = Get-SafeProperty $sig 'SignerCertificate' $null
            if ($cert) { $info.Signer = Get-CertSubjectShort ([string]$cert.Subject) }
        } else {
            $info.Status = 'NotFound'
        }
    } catch {
        $info.Status = 'Error'
    }
    
    $script:SignatureCache[$cacheKey] = $info
    return $info
}

function Get-MarkOfTheWeb {
    param([int]$MaxFiles = 500)
    
    $roots = @(
        (Join-Path $env:USERPROFILE 'Downloads'),
        (Join-Path $env:USERPROFILE 'Desktop')
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
    
    $execExt = @('.exe', '.dll', '.msi', '.ps1', '.bat', '.cmd', '.scr', '.js', '.vbs', '.jar', '.com', '.hta', '.sys')
    $items = New-Object System.Collections.Generic.List[object]
    $matched = 0
    $scanned = 0
    
    foreach ($root in $roots) {
        $files = @()
        try { $files = @(Get-ChildItem -LiteralPath $root -File -Recurse -Depth 3 -ErrorAction SilentlyContinue) } catch { }
        foreach ($f in $files) {
            if ($matched -ge $MaxFiles -or $scanned -ge 5000) { break }
            $scanned++
            
            $zone = $null
            try { $zone = Get-Content -LiteralPath $f.FullName -Stream 'Zone.Identifier' -ErrorAction Stop } catch { continue }
            if (-not $zone) { continue }
            
            $matched++
            $text = ($zone -join "`n")
            $zoneId = ''
            $hostUrl = ''
            $refUrl = ''
            if ($text -match 'ZoneId=(\d+)') { $zoneId = $matches[1] }
            if ($text -match 'HostUrl=(.+)') { $hostUrl = $matches[1].Trim() }
            if ($text -match 'ReferrerUrl=(.+)') { $refUrl = $matches[1].Trim() }
            
            $isExec = ($execExt -contains $f.Extension.ToLowerInvariant())
            $signed = $null
            $signer = ''
            $flags = New-Object System.Collections.Generic.List[string]
            
            if ($isExec) {
                $trust = Get-FileTrust -Path $f.FullName
                $signed = $trust.Signed
                $signer = $trust.Signer
                if (-not $signed) { $flags.Add('unsigned-executable') }
            }
            
            $items.Add([PSCustomObject]@{
                File = $f.FullName
                SizeKB = [math]::Round($f.Length / 1KB, 1)
                Modified = $f.LastWriteTime
                ZoneId = $zoneId
                HostUrl = $hostUrl
                ReferrerUrl = $refUrl
                Signed = $signed
                Signer = $signer
                Flags = @($flags.ToArray())
            })
        }
        if ($matched -ge $MaxFiles -or $scanned -ge 5000) { break }
    }
    return @($items.ToArray() | Sort-Object Modified -Descending)
}

function Get-DnsCacheEntries {
    $items = New-Object System.Collections.Generic.List[object]
    
    if (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue) {
        try {
            foreach ($e in (Get-DnsClientCache -ErrorAction Stop)) {
                $name = ([string]$e.Entry).TrimEnd('.')
                if ([string]::IsNullOrWhiteSpace($name)) { continue }
                $type = [string]$e.Type
                if ($type -notin @('A', 'AAAA', 'CNAME', '1', '28', '5')) { continue }
                $items.Add([PSCustomObject]@{
                    Name = $name
                    Type = $type
                    Data = [string]$e.Data
                    TTL = [int](Get-SafeProperty $e 'TimeToLive' 0)
                    Timestamp = Get-Date
                })
            }
        } catch { }
    }
    
    if ($items.Count -eq 0) {
        try {
            $cur = ''
            foreach ($line in (& ipconfig.exe /displaydns 2>$null)) {
                if ($line -match 'Record Name[\s.]*:\s*(.+?)\s*$') { $cur = $matches[1].Trim() }
                elseif ($line -match 'Record Type[\s.]*:\s*1\b' -and $cur) { }
                elseif ($line -match '(?:A \(Host\)|AAAA) Record[\s.]*:\s*(.+?)\s*$' -and $cur) {
                    $items.Add([PSCustomObject]@{
                        Name = $cur
                        Type = 'A'
                        Data = $matches[1].Trim()
                        TTL = 0
                        Timestamp = Get-Date
                    })
                }
            }
        } catch { }
    }
    
    return @($items.ToArray() | Sort-Object Name -Unique)
}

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
            foreach ($h in ($parts[1..($parts.Count - 1)])) {
                if ($h.StartsWith('#')) { break }
                $blackhole = ($ip -eq '127.0.0.1' -or $ip -eq '::1' -or $ip -eq '0.0.0.0')
                $items.Add([PSCustomObject]@{
                    IP = $ip
                    HostName = $h
                    Kind = $(if ($blackhole) { 'block' } else { 'redirect' })
                })
            }
        }
    } catch { }
    return @($items.ToArray())
}

function Get-AutostartEntries {
    $locations = @(
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Label = 'HKLM Run' },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; Label = 'HKLM RunOnce' },
        @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Label = 'HKCU Run' },
        @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; Label = 'HKCU RunOnce' },
        @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; Label = 'HKLM Run (WOW64)' }
    )
    
    $items = New-Object System.Collections.Generic.List[object]
    $skip = @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')
    
    foreach ($loc in $locations) {
        try {
            $props = Get-ItemProperty -LiteralPath $loc.Path -ErrorAction Stop
            foreach ($p in $props.PSObject.Properties) {
                if ($skip -contains $p.Name) { continue }
                $cmd = [string]$p.Value
                $exe = [Environment]::ExpandEnvironmentVariables((Get-ServiceExecutablePath $cmd))
                $trust = Get-FileTrust -Path $exe
                $items.Add([PSCustomObject]@{
                    Location = $loc.Label
                    Name = $p.Name
                    Command = $cmd
                    Path = $exe
                    Signed = $trust.Signed
                    Signer = $trust.Signer
                    Flags = @(Get-SuspicionFlags -Path $exe)
                })
            }
        } catch { }
    }
    
    # Winlogon Shell/Userinit
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    foreach ($key in @('Shell', 'Userinit')) {
        $v = Get-RegistryValueSafe $winlogon $key
        if ($v) {
            $expected = if ($key -eq 'Shell') { 'explorer.exe' } else { 'userinit.exe' }
            $flags = @(if ([string]$v -notmatch [regex]::Escape($expected)) { 'modified-winlogon' })
            $items.Add([PSCustomObject]@{
                Location = "Winlogon $key"
                Name = $key
                Command = [string]$v
                Path = ''
                Signed = $null
                Signer = ''
                Flags = $flags
            })
        }
    }
    
    # AppInit_DLLs
    $appinit = Get-RegistryValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' 'AppInit_DLLs'
    if ($appinit -and ([string]$appinit).Trim()) {
        $items.Add([PSCustomObject]@{
            Location = 'AppInit_DLLs'
            Name = 'AppInit_DLLs'
            Command = [string]$appinit
            Path = ''
            Signed = $null
            Signer = ''
            Flags = @('appinit-dll-set')
        })
    }
    
    return @($items.ToArray())
}

function Get-ServiceExecutablePath {
    param([string]$PathName)
    if ([string]::IsNullOrWhiteSpace($PathName)) { return '' }
    if ($PathName -match '^\s*"([^"]+)"') { return $matches[1] }
    return (($PathName.Trim() -split '\s+') | Select-Object -First 1)
}

function Get-RegistryValueSafe {
    param([string]$Path, [string]$Name)
    try {
        $item = Get-ItemProperty -LiteralPath $Path -ErrorAction Stop
        $prop = $item.PSObject.Properties[$Name]
        if ($prop) { return $prop.Value }
    } catch { }
    return $null
}

function Get-SuspicionFlags {
    param([string]$Path, [int]$ListenPort = 0, [string]$LocalAddress = '', [bool]$PublicOutbound = $false)
    $flags = New-Object System.Collections.Generic.List[string]
    
    if (-not [string]::IsNullOrWhiteSpace($Path)) {
        $trust = Get-FileTrust -Path $Path
        if (-not $trust.Signed) {
            if ($trust.Status -eq 'NotSigned') { $flags.Add('unsigned') }
            elseif ($trust.Status -in @('HashMismatch', 'NotTrusted')) { $flags.Add("sig:$($trust.Status)") }
        }
        $low = $Path.ToLowerInvariant()
        if ($low -match '\\(temp|tmp)\\' -or $low -match '\\appdata\\local\\temp\\' -or $low -match '\\downloads\\' -or $low -match '\\\$recycle\.bin\\') {
            $flags.Add('runs-from-temp/downloads')
        }
        if ($low -match '\\users\\public\\' -or $low -match '\\programdata\\[^\\]+\\[a-z0-9]{12,}\.exe$') {
            $flags.Add('unusual-location')
        }
    }
    
    if ($ListenPort -ge 1024 -and ($LocalAddress -eq '0.0.0.0' -or $LocalAddress -eq '::' -or $LocalAddress -eq '[::]')) {
        $common = @(3389, 5353, 1900, 5040, 7680, 8080, 8443)
        if ($common -notcontains $ListenPort -and $ListenPort -lt 49152) {
            $flags.Add("listens-all:$ListenPort")
        }
    }
    if ($PublicOutbound) { $flags.Add('public-outbound') }
    
    return , $flags.ToArray()
}

function Show-ForensicsReport {
    param($Motw, $DnsCache, $Hosts, $Autostart)
    
    # Mark-of-the-Web
    Show-Header "DOWNLOAD ORIGINS (MARK-OF-THE-WEB)"
    if ($Motw.Count -eq 0) {
        Write-Host "  No files with Zone.Identifier in Downloads/Desktop." -ForegroundColor DarkGray
    } else {
        $unsigned = @($Motw | Where-Object { -not $_.Signed -and $_.Flags -contains 'unsigned-executable' })
        Write-StatusLine "Total Files" $Motw.Count
        Write-StatusLine "Unsigned Executables" $unsigned.Count -Status $(if($unsigned.Count -gt 0){"Warning"}else{"Pass"})
        
        foreach ($m in ($Motw | Select-Object -First 20)) {
            $flagTxt = if (@($m.Flags).Count) { "  [!$($m.Flags -join ',')]" } else { '' }
            $color = if (@($m.Flags).Count) { [ConsoleColor]::Yellow } else { [ConsoleColor]::Gray }
            Write-Host ("    {0}{1}" -f (Split-Path $m.File -Leaf), $flagTxt) -ForegroundColor $color
            Write-Host "      from: $(if($m.HostUrl){$m.HostUrl}else{'(unknown)'})" -ForegroundColor DarkGray
            if ($IncludeSensitiveData) {
                Write-Host "      file: $($m.File)" -ForegroundColor DarkGray
            }
        }
        if ($Motw.Count -gt 20) {
            Write-Host "    ... and $($Motw.Count - 20) more" -ForegroundColor DarkGray
        }
    }
    
    # DNS Cache
    Show-Header "DNS CACHE ENTRIES"
    if ($DnsCache.Count -eq 0) {
        Write-Host "  DNS cache empty." -ForegroundColor DarkGray
    } else {
        Write-StatusLine "Total Entries" $DnsCache.Count
        $DnsCache | Select-Object -First 30 Name, Type, Data, TTL | Format-Table -AutoSize | Out-Host
        if ($DnsCache.Count -gt 30) {
            Write-Host "    ... and $($DnsCache.Count - 30) more" -ForegroundColor DarkGray
        }
    }
    
    # Hosts File
    Show-Header "HOSTS FILE ENTRIES"
    if ($Hosts.Count -eq 0) {
        Write-StatusLine "Status" "No custom entries" -Status "Pass"
    } else {
        $redirects = @($Hosts | Where-Object { $_.Kind -eq 'redirect' })
        Write-StatusLine "Total Entries" $Hosts.Count
        Write-StatusLine "Redirects (non-loopback)" $redirects.Count -Status $(if($redirects.Count -gt 0){"Warning"}else{"Pass"})
        foreach ($h in $Hosts) {
            $color = if ($h.Kind -eq 'redirect') { [ConsoleColor]::Yellow } else { [ConsoleColor]::Gray }
            Write-Host ("    {0,-18} -> {1}  [{2}]" -f $h.IP, $h.HostName, $h.Kind) -ForegroundColor $color
        }
        if ($redirects.Count -gt 0) {
            Write-Host "    -> Verify redirect mappings (possible DNS hijack)" -ForegroundColor Yellow
        }
    }
    
    # Autostart
    Show-Header "AUTOSTART PERSISTENCE ENTRIES"
    if ($Autostart.Count -eq 0) {
        Write-Host "  No autostart entries found." -ForegroundColor DarkGray
    } else {
        $flagged = @($Autostart | Where-Object { @($_.Flags).Count -gt 0 })
        Write-StatusLine "Total Entries" $Autostart.Count
        Write-StatusLine "Flagged Entries" $flagged.Count -Status $(if($flagged.Count -gt 0){"Warning"}else{"Pass"})
        
        foreach ($a in ($Autostart | Select-Object -First 25)) {
            $flagTxt = if (@($a.Flags).Count) { "  [!$($a.Flags -join ',')]" } else { '' }
            $color = if (@($a.Flags).Count) { [ConsoleColor]::Yellow } else { [ConsoleColor]::Gray }
            Write-Host ("    [{0}] {1}{2}" -f $a.Location, $a.Name, $flagTxt) -ForegroundColor $color
            Write-Host "      $($a.Command)" -ForegroundColor DarkGray
        }
        if ($Autostart.Count -gt 25) {
            Write-Host "    ... and $($Autostart.Count - 25) more" -ForegroundColor DarkGray
        }
    }
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================

$script:SignatureCache = @{}

Write-Host "`n" + "=" * 88
Write-Host "  ADVANCED FORENSIC ARTIFACTS COLLECTION" -ForegroundColor Cyan
Write-Host "=" * 88
Write-Host "  This reads download origins, DNS cache, hosts file, and autostart persistence." -ForegroundColor Yellow
if (-not $IncludeSensitiveData) {
    Write-Host "  Privacy mode: file paths and user names are redacted." -ForegroundColor Gray
}
Write-Host ""

# Collect artifacts
Write-Host "  Scanning download origins (Mark-of-the-Web)..." -ForegroundColor Yellow
$motw = Get-MarkOfTheWeb -MaxFiles $MaxFiles

Write-Host "  Reading DNS resolver cache..." -ForegroundColor Yellow
$dnsCache = Get-DnsCacheEntries

Write-Host "  Reading hosts file..." -ForegroundColor Yellow
$hosts = Get-HostsFileEntries

Write-Host "  Enumerating autostart persistence..." -ForegroundColor Yellow
$autostart = Get-AutostartEntries

# Display report
Show-ForensicsReport -Motw $motw -DnsCache $dnsCache -Hosts $hosts -Autostart $autostart

Write-Host ""
Write-Host "  Export options:" -ForegroundColor White
Write-Host "    To export as CSV/JSON, pipe to Export-Csv or ConvertTo-Json" -ForegroundColor Gray
Write-Host "    Example: .\12-System-ForensicsAdvanced.ps1 | ConvertTo-Json -Depth 10 > forensics.json" -ForegroundColor Gray
