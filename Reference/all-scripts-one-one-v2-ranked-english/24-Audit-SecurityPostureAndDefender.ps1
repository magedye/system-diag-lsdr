# Priority rank: 24 of 36
# Ranking basis: Expanded elevated security and Defender posture audit.
# Extracted from: Reference\all-scripts-one-one-v2.md (Audit-SecurityPostureAndDefender.ps1)
<#
.SYNOPSIS
    Audit-SecurityPostureAndDefender - Comprehensive Security Posture Audit.
.DESCRIPTION
    Evaluates Defender, Firewall, BitLocker, UAC, SMBv1, LSA protection,
    audit policies, and logging posture against best-practice baselines.
.NOTES
    Version: 1.0.0 | Requires: Administrator (for full coverage)
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$OutputPath = "$env:USERPROFILE\Desktop\security_posture.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$checks = New-Object System.Collections.Generic.List[object]

function Add-Check {
    param([string]$Category, [string]$Name, [string]$Level, [string]$Detail, [string]$Recommendation = '')
    $checks.Add([PSCustomObject]@{ Category=$Category; Name=$Name; Level=$Level; Detail=$Detail; Recommendation=$Recommendation })
}

# Defender
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $rtp = [bool](try { $mp.RealTimeProtectionEnabled } catch { $false })
        Add-Check 'Antivirus' 'Defender real-time protection' $(if($rtp){'Good'}else{'Critical'}) "RealTimeProtection = $rtp" $(if(-not $rtp){'Enable Microsoft Defender real-time protection.'}else{''})
        $age = [int](try { $mp.AntivirusSignatureAge } catch { -1 })
        if ($age -ge 0) {
            $lvl = if ($age -le 3) { 'Good' } elseif ($age -le 7) { 'Info' } else { 'Warning' }
            Add-Check 'Antivirus' 'AV signature age' $lvl "$age day(s) old" $(if($age -gt 7){'Update antivirus definitions.'}else{''})
        }
    } catch { Add-Check 'Antivirus' 'Defender status' 'Unknown' $_.Exception.Message '' }
}

# Firewall
if (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue) {
    try {
        foreach ($p in (Get-NetFirewallProfile -ErrorAction Stop)) {
            $on = [bool]$p.Enabled
            Add-Check 'Firewall' "Firewall: $($p.Name) profile" $(if($on){'Good'}else{'Critical'}) "Enabled = $on" $(if(-not $on){"Turn the $($p.Name) firewall profile back on."}else{''})
        }
    } catch {}
}

# BitLocker
if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
    try {
        $sys = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
        $on = ([string]$sys.ProtectionStatus -eq 'On')
        Add-Check 'Encryption' "BitLocker ($env:SystemDrive)" $(if($on){'Good'}else{'Warning'}) "ProtectionStatus = $($sys.ProtectionStatus)" $(if(-not $on){'Enable BitLocker on the system drive.'}else{''})
    } catch {}
}

# UAC
try {
    $enableLua = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop).EnableLUA
    $on = ([int]$enableLua -eq 1)
    Add-Check 'Hardening' 'UAC (User Account Control)' $(if($on){'Good'}else{'Critical'}) "EnableLUA = $enableLua" $(if(-not $on){'Re-enable UAC (EnableLUA=1).'}else{''})
} catch {}

# SMBv1
if (Get-Command Get-SmbServerConfiguration -ErrorAction SilentlyContinue) {
    try {
        $smb = Get-SmbServerConfiguration -ErrorAction Stop
        $smb1 = [bool](try { $smb.EnableSMB1Protocol } catch { $false })
        Add-Check 'Hardening' 'SMBv1 protocol' $(if($smb1){'Warning'}else{'Good'}) "EnableSMB1Protocol = $smb1" $(if($smb1){'Disable the legacy SMBv1 protocol.'}else{''})
    } catch {}
}

# LSA protection (RunAsPPL)
try {
    $ppl = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction Stop).RunAsPPL
    $pplOn = ($null -ne $ppl -and [int]$ppl -ge 1)
    Add-Check 'Hardening' 'LSA protection (RunAsPPL)' $(if($pplOn){'Good'}else{'Info'}) "RunAsPPL = $(if($null -ne $ppl){$ppl}else{'not set'})" $(if(-not $pplOn){'Enable LSA protection.'}else{''})
} catch {}

# Last hotfix
try {
    $last = Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if ($last -and $last.InstalledOn) {
        $days = [int]((Get-Date) - $last.InstalledOn).TotalDays
        $lvl = if ($days -le 35) { 'Good' } elseif ($days -le 60) { 'Info' } else { 'Warning' }
        Add-Check 'Updates' 'Last hotfix installed' $lvl "$($last.HotFixID) on $($last.InstalledOn.ToString('yyyy-MM-dd')) ($days days ago)" $(if($days -gt 60){'Check Windows Update.'}else{''})
    }
} catch {}

# Audit policy
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) {
    foreach ($sub in @('Process Creation','Logon','Credential Validation')) {
        try {
            $row = & auditpol.exe /get /subcategory:"$sub" /r 2>$null | ConvertFrom-Csv | Select-Object -First 1
            $setting = if ($row) { [string](try { $row.'Inclusion Setting' } catch { '' }) } else { '' }
            if ($setting) {
                $none = ($setting -match '(?i)No Auditing')
                Add-Check 'Logging' "Audit policy: $sub" $(if($none){'Warning'}else{'Good'}) $setting $(if($none){"Enable auditing for '$sub'."}else{''})
            }
        } catch {}
    }
}

$crit = @($checks | Where-Object Level -eq 'Critical').Count
$warn = @($checks | Where-Object Level -eq 'Warning').Count
$good = @($checks | Where-Object Level -eq 'Good').Count

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date
    Summary = [PSCustomObject]@{ Total=$checks.Count; Critical=$crit; Warning=$warn; Good=$good }
    Checks = $checks
}

Write-Host "Security & Logging Posture Audit:" -ForegroundColor Cyan
Write-Host "Checks: $($checks.Count) | Critical: $crit | Warning: $warn | Good: $good"

foreach ($group in ($checks | Group-Object Category)) {
    Write-Host "`n--- $($group.Name) ---" -ForegroundColor White
    foreach ($c in $group.Group) {
        $color = switch ($c.Level) { 'Critical'{'Red'} 'Warning'{'Yellow'} 'Good'{'Green'} default{'Gray'} }
        Write-Host "  [$($c.Level)] $($c.Name): $($c.Detail)" -ForegroundColor $color
        if (-not [string]::IsNullOrWhiteSpace($c.Recommendation)) { Write-Host "    -> $($c.Recommendation)" -ForegroundColor DarkGray }
    }
}

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "`nReport saved to: $OutputPath" -ForegroundColor Green
