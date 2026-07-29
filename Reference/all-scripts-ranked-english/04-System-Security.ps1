# Priority rank: 4 of 12
# Ranking basis: Routine security posture and local forensic triage.
# Extracted from: Reference\all-scripts-one-one.md (System-Security.ps1)
#requires -Version 5.1
<#
.SYNOPSIS
    Security Posture & Forensics Toolkit.
.DESCRIPTION
    Audits Defender, Firewall, BitLocker, UAC, SMB, and logging policies.
    Also performs forensic artifact collection: DNS cache, transient processes,
    autostart entries, and hosts file.
.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator recommended for full coverage.
#>
[CmdletBinding()]
param(
    [ValidateSet('Posture','Forensics','All')][string]$Mode = 'All',
    [string[]]$ProcessKeywords = @('Phone','Broker','Chrome','Edge','WebView'),
    [string[]]$DomainKeywords = @('godaddy','microsoft','login','live','auth'),
    [int]$TimeWindowMinutes = 60,
    [switch]$Quiet
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-SafeProperty {
    param($Object, [string]$Name, $Default = $null)
    try {
        $property = $Object.PSObject.Properties[$Name]
        if ($property -and $null -ne $property.Value) { return $property.Value }
    } catch { }
    return $Default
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

function New-Check {
    param([string]$Category, [string]$Name, [string]$Level, [string]$Detail, [string]$Recommendation = '')
    [PSCustomObject]@{ Category = $Category; Name = $Name; Level = $Level; Detail = $Detail; Recommendation = $Recommendation }
}

function Get-SecurityPosture {
    $checks = New-Object System.Collections.Generic.List[object]

    # Defender
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        try {
            $mp = Get-MpComputerStatus -ErrorAction Stop
            $rtp = [bool](Get-SafeProperty $mp 'RealTimeProtectionEnabled' $false)
            $checks.Add((New-Check 'Antivirus' 'Defender Real-Time Protection' $(if($rtp){'Good'}else{'Critical'}) "Enabled=$rtp" $(if(-not $rtp){'Enable Defender or confirm third-party AV is active.'})))
            $age = [int](Get-SafeProperty $mp 'AntivirusSignatureAge' -1)
            if ($age -ge 0) {
                $lvl = if ($age -le 3) { 'Good' } elseif ($age -le 7) { 'Info' } else { 'Warning' }
                $checks.Add((New-Check 'Antivirus' 'Signature Age' $lvl "$age day(s) old" $(if($age -gt 7){'Update definitions.'})))
            }
        } catch { $checks.Add((New-Check 'Antivirus' 'Defender Status' 'Unknown' "Error: $($_.Exception.Message)")) }
    } else {
        try {
            $av = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop)
            $names = ($av | ForEach-Object { [string]$_.displayName }) -join ', '
            $checks.Add((New-Check 'Antivirus' 'Registered AV' 'Info' $names ''))
        } catch { $checks.Add((New-Check 'Antivirus' 'AV Status' 'Unknown' 'Could not query Defender or Security Center.')) }
    }

    # Firewall
    if (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue) {
        try {
            foreach ($p in (Get-NetFirewallProfile -ErrorAction Stop)) {
                $on = [bool]$p.Enabled
                $checks.Add((New-Check 'Firewall' "Profile: $($p.Name)" $(if($on){'Good'}else{'Critical'}) "Enabled=$on | DefaultInbound=$($p.DefaultInboundAction)" $(if(-not $on){"Enable $($p.Name) profile."})))
            }
        } catch { $checks.Add((New-Check 'Firewall' 'Firewall Status' 'Unknown' $_.Exception.Message)) }
    }

    # BitLocker
    if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
        try {
            $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
            $status = [string]$bl.ProtectionStatus
            $checks.Add((New-Check 'Encryption' "BitLocker ($env:SystemDrive)" $(if($status -eq 'On'){'Good'}else{'Warning'}) "ProtectionStatus=$status" $(if($status -ne 'On'){'Enable BitLocker to protect data at rest.'})))
        } catch { $checks.Add((New-Check 'Encryption' 'BitLocker' 'Unknown' 'Could not query BitLocker.')) }
    }

    # UAC
    $enableLua = Get-RegistryValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
    if ($null -ne $enableLua) {
        $on = ([int]$enableLua -eq 1)
        $checks.Add((New-Check 'Hardening' 'UAC' $(if($on){'Good'}else{'Critical'}) "EnableLUA=$enableLua" $(if(-not $on){'Re-enable UAC (EnableLUA=1).'})))
    }

    # RDP
    $denyRdp = Get-RegistryValueSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
    if ($null -ne $denyRdp) {
        $rdpOn = ([int]$denyRdp -eq 0)
        if ($rdpOn) {
            $nla = Get-RegistryValueSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
            $nlaOn = ($null -ne $nla -and [int]$nla -eq 1)
            $checks.Add((New-Check 'Hardening' 'Remote Desktop (RDP)' $(if($nlaOn){'Warning'}else{'Critical'}) "RDP enabled, NLA=$nlaOn" $(if($nlaOn){'RDP is on with NLA. Restrict by firewall/VPN if not needed.'}else{'Enable NLA or disable RDP.'})))
        } else {
            $checks.Add((New-Check 'Hardening' 'Remote Desktop (RDP)' 'Good' 'RDP disabled' ''))
        }
    }

    # SMBv1
    if (Get-Command Get-SmbServerConfiguration -ErrorAction SilentlyContinue) {
        try {
            $smb = Get-SmbServerConfiguration -ErrorAction Stop
            $smb1 = [bool](Get-SafeProperty $smb 'EnableSMB1Protocol' $false)
            $checks.Add((New-Check 'Hardening' 'SMBv1' $(if($smb1){'Warning'}else{'Good'}) "Enabled=$smb1" $(if($smb1){'Disable legacy SMBv1.'})))
        } catch { }
    }

    # LSA Protection
    $ppl = Get-RegistryValueSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
    $pplOn = ($null -ne $ppl -and [int]$ppl -ge 1)
    $checks.Add((New-Check 'Hardening' 'LSA Protection (RunAsPPL)' $(if($pplOn){'Good'}else{'Info'}) "RunAsPPL=$(if($null -ne $ppl){$ppl}else{'not set'})" $(if(-not $pplOn){'Enable LSA protection to harden LSASS.'})))

    # PowerShell Logging
    $sbl = Get-RegistryValueSafe 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
    $sblOn = ($null -ne $sbl -and [int]$sbl -eq 1)
    $checks.Add((New-Check 'Logging' 'PowerShell Script Block Logging' $(if($sblOn){'Good'}else{'Info'}) "Enabled=$sblOn" $(if(-not $sblOn){'Enable to record malicious script activity.'})))

    # Process Command-line Auditing
    $cmdline = Get-RegistryValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
    $cmdOn = ($null -ne $cmdline -and [int]$cmdline -eq 1)
    $checks.Add((New-Check 'Logging' 'Process Command-line Auditing' $(if($cmdOn){'Good'}else{'Info'}) "Enabled=$cmdOn" $(if(-not $cmdOn){'Enable command-line in 4688 events.'})))

    # Sysmon
    try {
        $sysmon = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'Sysmon*' })
        if ($sysmon.Count) {
            $running = @($sysmon | Where-Object { $_.Status -eq 'Running' }).Count -gt 0
            $checks.Add((New-Check 'Logging' 'Sysmon' $(if($running){'Good'}else{'Info'}) "Installed, running=$running" ''))
        } else {
            $checks.Add((New-Check 'Logging' 'Sysmon' 'Info' 'Not installed' 'Optional: Sysmon adds deep telemetry.'))
        }
    } catch { }

    return $checks.ToArray()
}

function Get-ForensicArtifacts {
    $artifacts = [ordered]@{}

    # DNS Cache
    $dnsCache = @()
    try {
        $dnsCache = @(Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object -First 50)
    } catch { }
    $artifacts.DnsCache = $dnsCache

    # Hosts file
    $hostsFile = @()
    $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (Test-Path $hostsPath) {
        try {
            foreach ($line in (Get-Content $hostsPath -ErrorAction Stop)) {
                $t = $line.Trim()
                if ($t -eq '' -or $t.StartsWith('#')) { continue }
                $parts = @(($t -split '\s+') | Where-Object { $_ })
                if ($parts.Count -ge 2) {
                    $ip = $parts[0]
                    foreach ($h in ($parts[1..($parts.Count-1)])) {
                        if ($h.StartsWith('#')) { break }
                        $hostsFile += [PSCustomObject]@{ IP = $ip; HostName = $h; Kind = if($ip -in @('127.0.0.1','::1','0.0.0.0')){'block'}else{'redirect'} }
                    }
                }
            }
        } catch { }
    }
    $artifacts.HostsFile = $hostsFile

    # Autostart entries
    $autostart = @()
    $runPaths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    foreach ($path in $runPaths) {
        try {
            $props = Get-ItemProperty -LiteralPath $path -ErrorAction Stop
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
                $autostart += [PSCustomObject]@{ Location = $path; Name = $p.Name; Command = [string]$p.Value }
            }
        } catch { }
    }
    $artifacts.Autostart = $autostart

    # Active processes matching keywords
    $procPattern = ($ProcessKeywords | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $matchingProcs = @()
    try {
        $procs = Get-CimInstance Win32_Process -ErrorAction Stop
        foreach ($p in $procs) {
            if ($p.Name -match $procPattern -or $p.CommandLine -match $procPattern) {
                $matchingProcs += [PSCustomObject]@{ PID = $p.ProcessId; Name = $p.Name; CommandLine = $p.CommandLine; Path = $p.ExecutablePath }
            }
        }
    } catch { }
    $artifacts.MatchingProcesses = $matchingProcs

    # Ghost processes (Event 4688)
    $ghostProcs = @()
    $domainPattern = ($DomainKeywords | ForEach-Object { [regex]::Escape($_) }) -join '|'
    try {
        $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=(Get-Date).AddMinutes(-$TimeWindowMinutes)} -ErrorAction Stop
        foreach ($e in $events) {
            $procName = if ($e.Properties.Count -gt 5) { $e.Properties[5].Value } else { '' }
            $cmdLine = if ($e.Properties.Count -gt 8) { $e.Properties[8].Value } else { '' }
            if ($procName -match $procPattern -or $cmdLine -match $procPattern -or $cmdLine -match $domainPattern) {
                $ghostProcs += [PSCustomObject]@{ TimeCreated = $e.TimeCreated; ProcessName = $procName; CommandLine = $cmdLine }
            }
        }
    } catch { }
    $artifacts.GhostProcesses = $ghostProcs

    return $artifacts
}

function Show-ChecksTable {
    param($Checks)
    $order = @{ 'Critical'=0; 'Warning'=1; 'Info'=2; 'Good'=3; 'Unknown'=4 }
    $colorOf = @{ 'Critical'='Red'; 'Warning'='Yellow'; 'Info'='Gray'; 'Good'='Green'; 'Unknown'='DarkGray' }

    Write-Host "`n" + "=" * 88
    Write-Host "  SECURITY POSTURE AUDIT" -ForegroundColor Cyan
    Write-Host "=" * 88

    $crit = @($Checks | Where-Object Level -eq 'Critical').Count
    $warn = @($Checks | Where-Object Level -eq 'Warning').Count
    $good = @($Checks | Where-Object Level -eq 'Good').Count
    Write-Host "  Checks: $($Checks.Count) | Critical: $crit | Warning: $warn | Good: $good`n"

    foreach ($group in ($Checks | Group-Object Category)) {
        Write-Host "  --- $($group.Name) ---" -ForegroundColor Cyan
        foreach ($c in ($group.Group | Sort-Object @{Expression={ $order[$_.Level] } })) {
            Write-Color "    [$($c.Level)] $($c.Name): $($c.Detail)" $colorOf[$c.Level]
            if ($c.Recommendation) { Write-Host "             -> $($c.Recommendation)" -ForegroundColor Gray }
        }
        Write-Host ""
    }
}

function Write-Color {
    param([string]$Text, [ConsoleColor]$Color = [ConsoleColor]::Gray)
    Write-Host $Text -ForegroundColor $Color
}

# -------------------------------------------------------------------
# MAIN EXECUTION
# -------------------------------------------------------------------
if ($Mode -in @('Posture','All')) {
    $checks = Get-SecurityPosture
    Show-ChecksTable $checks
}

if ($Mode -in @('Forensics','All')) {
    Write-Host "`n" + "=" * 88
    Write-Host "  FORENSIC ARTIFACTS" -ForegroundColor Cyan
    Write-Host "=" * 88

    $artifacts = Get-ForensicArtifacts

    Write-Host "`n  DNS Cache (first 30):" -ForegroundColor White
    $artifacts.DnsCache | Select-Object -First 30 Entry, Data, TimeToLive | Format-Table -AutoSize | Out-Host

    Write-Host "`n  Hosts File Entries:" -ForegroundColor White
    if ($artifacts.HostsFile.Count -eq 0) {
        Write-Host "    No active hosts file entries." -ForegroundColor DarkGray
    } else {
        $artifacts.HostsFile | Format-Table -AutoSize | Out-Host
    }

    Write-Host "`n  Autostart Entries:" -ForegroundColor White
    $artifacts.Autostart | Select-Object -First 20 Location, Name, Command | Format-Table -AutoSize | Out-Host

    Write-Host "`n  Matching Active Processes:" -ForegroundColor White
    if ($artifacts.MatchingProcesses.Count -eq 0) {
        Write-Host "    No matching processes found." -ForegroundColor DarkGray
    } else {
        $artifacts.MatchingProcesses | Select-Object -First 15 PID, Name, Path | Format-Table -AutoSize | Out-Host
    }

    Write-Host "`n  Ghost Processes (Event 4688):" -ForegroundColor White
    if ($artifacts.GhostProcesses.Count -eq 0) {
        Write-Host "    No ghost process events found in the last $TimeWindowMinutes minutes." -ForegroundColor DarkGray
    } else {
        $artifacts.GhostProcesses | Select-Object -First 20 TimeCreated, ProcessName, CommandLine | Format-Table -AutoSize | Out-Host
    }
}
