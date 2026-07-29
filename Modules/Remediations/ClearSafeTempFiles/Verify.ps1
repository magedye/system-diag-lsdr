#requires -Version 5.1
<#
.SYNOPSIS
    Verification for R04 - Clear Safe Temp Files.
.DESCRIPTION
    Confirms the temp directory is still accessible and reports how many
    files older than the age threshold remain (expected to be at or near
    zero for files that were not locked).
#>
param(
    [Parameter(Mandatory)][string]$InputPath,
    [Parameter(Mandatory)][string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$inputData = Get-Content -LiteralPath $InputPath -Raw -Encoding UTF8 | ConvertFrom-Json
$minAgeHours = 24
if ($inputData.PSObject.Properties.Name -contains 'safeTempMinimumAgeHours' -and $inputData.safeTempMinimumAgeHours) {
    $minAgeHours = [int]$inputData.safeTempMinimumAgeHours
}

$checks = [System.Collections.Generic.List[object]]::new()
$status = 'Verified'
$message = 'Temp directory is accessible.'

try {
    $tempRoot = [System.IO.Path]::GetFullPath($env:TEMP)
    $exists = Test-Path -LiteralPath $tempRoot
    $checks.Add([PSCustomObject]@{ description = 'Temp directory still exists'; passed = $exists })

    if (-not $exists) {
        $status = 'VerificationFailed'
        $message = "Temp directory not found: $tempRoot"
    }
    else {
        $cutoffUtc = [System.DateTime]::UtcNow.AddHours(-$minAgeHours)
        $remaining = @(Get-ChildItem -LiteralPath $tempRoot -File -Recurse -Force -ErrorAction SilentlyContinue |
                Where-Object { -not ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -and $_.LastWriteTimeUtc -lt $cutoffUtc })
        $checks.Add([PSCustomObject]@{ description = 'Old files remaining after cleanup'; passed = $true; remainingCount = $remaining.Count })
        $message = "$($remaining.Count) file(s) older than $minAgeHours hour(s) remain (likely in use)."
    }
}
catch {
    $status = 'Unavailable'
    $message = "Could not verify temp directory state: $($_.Exception.Message)"
}

$result = [PSCustomObject]@{
    status       = $status
    message      = $message
    checkedAtUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    checks       = $checks.ToArray()
}

$result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
exit 0
