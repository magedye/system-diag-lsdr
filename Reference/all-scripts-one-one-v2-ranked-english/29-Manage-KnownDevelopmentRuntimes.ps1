# Priority rank: 29 of 36
# Ranking basis: Environment-specific development runtime inspection.
# Extracted from: Reference\all-scripts-one-one-v2.md (Manage-KnownDevelopmentRuntimes.ps1)
<#
.SYNOPSIS
    Manage-KnownDevelopmentRuntimes - Development Runtimes Manager.
.DESCRIPTION
    Groups and manages heavy developer application stacks (VS Code, browsers,
    emulators, Cloudflare WARP, .NET/Python runtimes).
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutputPath = "$env:USERPROFILE\Desktop\dev_runtimes.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$procs = Get-Process -ErrorAction SilentlyContinue
$definitions = [ordered]@{
    'VS Code'          = @('code','code-insiders','code-tunnel')
    'Browsers'         = @('msedge','chrome','firefox','brave','opera','vivaldi')
    'Android Emulator' = @('emulator','qemu-system-x86_64','qemu-system-aarch64','qemu-system-i386','adb','studio64')
    'Development Runtimes' = @('node','python','pythonw','java','javaw','dotnet','php','ruby','perl','go')
    'Cloudflare WARP'  = @('warp-svc','warp-cli')
}

$groups = @()
foreach ($name in $definitions.Keys) {
    $names = $definitions[$name]
    $matches = @($procs | Where-Object {
        $processName = ([string]$_.ProcessName).ToLowerInvariant()
        $processPath = ([string](try{$_.Path}catch{''})).ToLowerInvariant()
        ($names -contains $processName) -or
        ($name -eq 'VS Code' -and $processPath -match '\microsoft vs code\') -or
        ($name -eq 'Cloudflare WARP' -and $processPath -match '\cloudflare\cloudflare warp\')
    })
    if ($matches.Count -gt 0) {
        $groups += [PSCustomObject]@{
            Group = $name; Count = $matches.Count
            TotalCPUMs = [math]::Round(($matches | Measure-Object CPU -Sum).Sum, 1)
            TotalMemoryMB = [math]::Round(($matches | Measure-Object WorkingSet64 -Sum).Sum / 1MB, 1)
            ProcessIds = @($matches | Select-Object -ExpandProperty Id)
        }
    }
}

# Cloudflare WARP service
$warpService = $null
try {
    $warpService = Get-CimInstance Win32_Service -ErrorAction Stop |
        Where-Object { $_.Name -match '(?i)warp|cloudflare' -or $_.DisplayName -match '(?i)Cloudflare WARP' } |
        Select-Object -First 1 Name, DisplayName, State, StartMode, ProcessId
} catch {}

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date
    Groups = $groups
    CloudflareService = $warpService
}

Write-Host "Known Development Runtimes:" -ForegroundColor Cyan
if ($groups.Count -eq 0) {
    Write-Host "  No development runtimes detected." -ForegroundColor Yellow
} else {
    $groups | Format-Table Group, Count, TotalMemoryMB, TotalCPUMs -AutoSize | Out-Host
}

if ($warpService) {
    Write-Host "`nCloudflare WARP Service:" -ForegroundColor White
    Write-Host "  Name: $($warpService.Name) | State: $($warpService.State) | PID: $($warpService.ProcessId)"
}

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
