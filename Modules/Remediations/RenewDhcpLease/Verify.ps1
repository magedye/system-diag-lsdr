#requires -Version 5.1
<#
.SYNOPSIS
    Verification for R03 - Renew DHCP Lease.
.DESCRIPTION
    Confirms DHCP-enabled adapters now hold a valid, non-APIPA IPv4 address.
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

$checks = [System.Collections.Generic.List[object]]::new()
$status = 'Verified'
$message = 'DHCP-enabled adapters hold a valid address.'

try {
    $adapters = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True AND DHCPEnabled=True' -ErrorAction Stop)
    if ($target) {
        $adapters = @($adapters | Where-Object { $_.SettingID -eq $target })
    }
    else {
        $adapters = @()
    }

    if ($adapters.Count -eq 0) {
        $status = 'Unavailable'
        $message = 'No matching DHCP-enabled adapter found to verify.'
    }
    else {
        $anyInvalid = $false
        foreach ($adapter in $adapters) {
            $ip = @($adapter.IPAddress) | Where-Object { $_ -match '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$' } | Select-Object -First 1
            $isValid = ($null -ne $ip) -and (-not $ip.StartsWith('169.254.'))
            $checks.Add([PSCustomObject]@{ description = "Adapter '$($adapter.Description)' has a valid non-APIPA address"; passed = $isValid; address = $ip })
            if (-not $isValid) { $anyInvalid = $true }
        }

        if ($anyInvalid) {
            $status = 'VerificationFailed'
            $message = 'One or more adapters do not have a valid DHCP-assigned address after renewal.'
        }
    }
}
catch {
    $status = 'Unavailable'
    $message = "Could not verify adapter state: $($_.Exception.Message)"
}

$result = [PSCustomObject]@{
    status       = $status
    message      = $message
    checkedAtUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    checks       = $checks.ToArray()
}

$result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
exit 0
