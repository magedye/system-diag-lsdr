#requires -Version 5.1
<#
.SYNOPSIS
    Verification for R04 - Restart Allowlisted Service.
.DESCRIPTION
    Confirms the target service is Running. Re-applies the same allowlist
    gate as Invoke.ps1 so verification can never be used to probe the status
    of a non-allowlisted service.
#>
param(
    [Parameter(Mandatory)][string]$InputPath,
    [Parameter(Mandatory)][string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$inputData = Get-Content -LiteralPath $InputPath -Raw -Encoding UTF8 | ConvertFrom-Json
$target = $null
if ($inputData.PSObject.Properties.Name -contains 'target' -and $inputData.target) {
    $target = [string]$inputData.target
}
$allowedServices = @()
if ($inputData.PSObject.Properties.Name -contains 'allowedServices' -and $inputData.allowedServices) {
    $allowedServices = @($inputData.allowedServices)
}

$checks = [System.Collections.Generic.List[object]]::new()
$status = 'Verified'
$message = "Service '$target' is Running."

$isAllowed = [bool]($target -and ($allowedServices | Where-Object { $_ -eq $target }))
if (-not $isAllowed) {
    $status = 'Unavailable'
    $message = "Target '$target' is not allowlisted; verification refused."
}
else {
    try {
        if ([Management.Automation.WildcardPattern]::ContainsWildcardCharacters($target)) { throw 'Service identity must be exact.' }
        $matches = @(Get-Service -Name $target -ErrorAction Stop | Where-Object Name -IEQ $target)
        if ($matches.Count -ne 1) { throw 'Service identity is ambiguous or unavailable.' }
        $service = $matches[0]
        $running = ($service.Status -eq 'Running')
        $checks.Add([PSCustomObject]@{ description = "Service '$target' is Running"; passed = $running })
        if (-not $running) {
            $status = 'VerificationFailed'
            $message = "Service '$target' status is '$($service.Status)', expected 'Running'."
        }
    }
    catch {
        $status = 'Unavailable'
        $message = "Could not query service '$target': $($_.Exception.Message)"
    }
}

$result = [PSCustomObject]@{
    status       = $status
    message      = $message
    checkedAtUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    checks       = $checks.ToArray()
}

$result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
exit 0
