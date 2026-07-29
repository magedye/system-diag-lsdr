# Priority rank: 11 of 36
# Ranking basis: Routine local security posture review.
# Extracted from: Reference\all-scripts-one-one-v2.md (Audit-SecurityPosture.ps1)
<#
.SYNOPSIS
    Audit-SecurityPosture - Security Posture Auditor.
.DESCRIPTION
    Audits Defender, Firewall, BitLocker, and security settings.
.NOTES
    Version: 1.0.0
    Requires: Administrator (for full coverage)
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutputPath = "$env:USERPROFILE\Desktop\security_audit.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$checks = @()

# Defender
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    $checks += [PSCustomObject]@{
        Category = 'Antivirus'
        Check = 'Real-time Protection'
        Status = if ($mp.RealTimeProtectionEnabled) { 'Good' } else { 'Critical' }
        Details = "Enabled: $($mp.RealTimeProtectionEnabled)"
    }
    $checks += [PSCustomObject]@{
        Category = 'Antivirus'
        Check = 'Signature Age'
        Status = if ($mp.AntivirusSignatureAge -le 7) { 'Good' } else { 'Warning' }
        Details = "$($mp.AntivirusSignatureAge) days old"
    }
} catch {
    $checks += [PSCustomObject]@{ Category = 'Antivirus'; Check = 'Defender Status'; Status = 'Unknown'; Details = $_.Exception.Message }
}

# Firewall
try {
    $fw = Get-NetFirewallProfile -ErrorAction Stop
    foreach ($p in $fw) {
        $checks += [PSCustomObject]@{
            Category = 'Firewall'
            Check = "$($p.Name) Profile"
            Status = if ($p.Enabled) { 'Good' } else { 'Critical' }
            Details = "Enabled: $($p.Enabled)"
        }
    }
} catch {}

# BitLocker
try {
    $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    $checks += [PSCustomObject]@{
        Category = 'Encryption'
        Check = "BitLocker ($env:SystemDrive)"
        Status = if ($bl.ProtectionStatus -eq 'On') { 'Good' } else { 'Warning' }
        Details = "Protection: $($bl.ProtectionStatus)"
    }
} catch {}

Write-Host "`nSecurity Posture Audit:" -ForegroundColor Cyan
$checks | Format-Table Category, Check, Status, Details -AutoSize | Out-Host

$checks | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
