<#
.SYNOPSIS
    Audit-SecurityPostureAndDefender - Comprehensive Security Posture Audit Tool.
    أداة تدقيق الأمان، فحص حماية Defender، الجدار الناري، والتشفير وسياسات الحماية.

.DESCRIPTION
    Evaluates system security controls against security best-practice baselines:
    - Windows Defender real-time protection, signature status, and engine version.
    - Windows Firewall profile state (Domain, Private, Public).
    - BitLocker volume encryption status across fixed drives.
    - User Account Control (UAC) enforcement level and Secure Desktop setting.
    - SMBv1 legacy protocol presence and Security Event Audit Logging settings.

    تُمكّنك الأداة من تقييم الأمان العام للجهاز والتأكد من إغلاق المنافذ الثغرات وتفعيل خيارات الحماية الأساسية.

.NOTES
    Engine: System-Diagnostics Master Engine
    Permissions: Administrator privileges recommended.
#>

#Requires -Version 5.1

[CmdletBinding()]
param()

$scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) "System-Diagnostics.ps1"
if (-not (Test-Path $scriptPath)) {
    throw "Main System-Diagnostics.ps1 script not found at: $scriptPath"
}

& $scriptPath -Mode Posture
