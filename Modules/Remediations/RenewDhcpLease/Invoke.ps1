#requires -Version 5.1
<#
.SYNOPSIS
    R03 - Renew DHCP Lease remediation module.
.DESCRIPTION
    Releases and renews the DHCP lease on one exact DHCP-enabled interface
    GUID using the structured Win32_NetworkAdapterConfiguration CIM class
    (no text parsing of ipconfig output).
#>
param(
    [Parameter(Mandatory)][string]$InputPath,
    [Parameter(Mandatory)][string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$startedAtUtc = [System.DateTime]::UtcNow
$startedAtStr = $startedAtUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')

$inputData = Get-Content -LiteralPath $InputPath -Raw -Encoding UTF8 | ConvertFrom-Json
$executionId = $inputData.executionId
$runId = $inputData.runId
$remediationId = 'LSDR.REM.RenewDhcpLease'
$remediationVersion = '1.0.0'
$target = $null
if ($inputData.PSObject.Properties.Name -contains 'target' -and $inputData.target) {
    $target = [string]$inputData.target
}

$changes = [System.Collections.Generic.List[object]]::new()
$warnings = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[object]]::new()
$preconditions = [System.Collections.Generic.List[object]]::new()
$executionStatus = 'Completed'

try {
    $adapters = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True AND DHCPEnabled=True' -ErrorAction Stop)

    if ($target) {
        # Exact interface GUID only. Descriptions and wildcard matching are
        # intentionally rejected because they can select multiple adapters.
        $filtered = @($adapters | Where-Object { $_.SettingID -eq $target })
        if ($filtered.Count -eq 0) {
            $preconditions.Add([PSCustomObject]@{ description = "Target adapter '$target' is DHCP-enabled"; met = $false })
            $executionStatus = 'Failed'
            $errors.Add([PSCustomObject]@{ code = 'TargetAdapterNotFound'; message = "No DHCP-enabled adapter matched target '$target'." })
            $adapters = @()
        }
        else {
            $preconditions.Add([PSCustomObject]@{ description = "Target adapter '$target' is DHCP-enabled"; met = $true })
            $adapters = $filtered
        }
    }
    else {
        $preconditions.Add([PSCustomObject]@{ description = 'An exact DHCP-enabled interface GUID was supplied'; met = $false })
        $executionStatus = 'Failed'
        $errors.Add([PSCustomObject]@{ code = 'NoTargetSpecified'; message = 'RenewDhcpLease requires the exact interface GUID as -Target. It never renews all interfaces by default.' })
        $adapters = @()
    }

    $successCount = 0
    foreach ($adapter in $adapters) {
        $beforeIp = @($adapter.IPAddress) -join ', '
        $releaseResult = Invoke-CimMethod -InputObject $adapter -MethodName ReleaseDHCPLease -ErrorAction Stop
        $renewResult = Invoke-CimMethod -InputObject $adapter -MethodName RenewDHCPLease -ErrorAction Stop

        Start-Sleep -Seconds 1
        $refreshed = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "SettingID='$($adapter.SettingID)'" -ErrorAction SilentlyContinue
        $afterIp = if ($refreshed) { @($refreshed.IPAddress) -join ', ' } else { $null }

        if ($renewResult.ReturnValue -eq 0) {
            $successCount++
            $changes.Add([PSCustomObject]@{
                    type          = 'NetworkConfigChange'
                    description   = "Renewed DHCP lease on '$($adapter.Description)'"
                    adapter       = $adapter.Description
                    releaseReturn = $releaseResult.ReturnValue
                    renewReturn   = $renewResult.ReturnValue
                    ipBefore      = $beforeIp
                    ipAfter       = $afterIp
                })
        }
        else {
            $warnings.Add([PSCustomObject]@{ code = 'RenewReturnedNonZero'; message = "RenewDHCPLease on '$($adapter.Description)' returned code $($renewResult.ReturnValue)." })
        }
    }

    if ($adapters.Count -gt 0 -and $successCount -eq 0) {
        $executionStatus = 'Failed'
        $errors.Add([PSCustomObject]@{ code = 'NoAdapterRenewed'; message = 'DHCP renewal did not succeed on any matched adapter.' })
    }
    elseif ($adapters.Count -gt 0 -and $successCount -lt $adapters.Count) {
        $executionStatus = 'Completed'
    }
}
catch {
    $executionStatus = 'Failed'
    $errors.Add([PSCustomObject]@{ code = 'DhcpRenewError'; message = $_.Exception.Message })
}

$completedAtUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')

$result = [PSCustomObject]@{
    contractVersion      = '1.0'
    executionId          = $executionId
    runId                = $runId
    remediationId        = $remediationId
    remediationVersion   = $remediationVersion
    startedAtUtc         = $startedAtStr
    completedAtUtc       = $completedAtUtc
    executionStatus      = $executionStatus
    riskLevel            = $inputData.riskLevel
    simulationMode       = $inputData.simulationMode
    previewShown         = $inputData.previewShown
    approvalMethod       = $inputData.approvalMethod
    preconditions        = $preconditions.ToArray()
    changes              = $changes.ToArray()
    verification         = [PSCustomObject]@{}
    warnings             = $warnings.ToArray()
    errors               = $errors.ToArray()
    restartRequired      = $inputData.restartRequired
    rollbackAvailability = $inputData.rollbackAvailability
}

$result | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
exit 0
