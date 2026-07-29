<#
.SYNOPSIS
    Collect-ForensicArtifactsAndPersistence - Forensic Artifacts & Persistence Collection Tool.
    أداة جمع الأدلة الجنائية الرقمية وفحص ملفات التنزيلات والـ DNS وبرامج البداية المترسخة.

.DESCRIPTION
    Collects forensic privacy and security persistence artifacts:
    - Download file Zone.Identifier origins (MOTW / Mark of the Web).
    - Client DNS cache entries and active resolution records.
    - Windows hosts file modifications and custom domain overrides.
    - Registry Run keys, Startup folders, and persistence mechanisms.

    تُستخدم الأداة في التحقيق الجنائي الرقمي لكشف أصول الملفات المُنَزَّلة من الإنترنت وكشف التعديلات الخبيثة على مسارات النظام.

.NOTES
    Engine: System-Diagnostics Master Engine
#>

#Requires -Version 5.1

[CmdletBinding()]
param()

$scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) "System-Diagnostics.ps1"
if (-not (Test-Path $scriptPath)) {
    throw "Main System-Diagnostics.ps1 script not found at: $scriptPath"
}

& $scriptPath -Mode Forensics
