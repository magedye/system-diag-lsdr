#requires -Version 5.1
<#
.SYNOPSIS
    D05 - Network Path and DNS diagnostic module.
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
$moduleId = 'LSDR.DIAG.NetworkDns'
$moduleVersion = '1.0.0'

$metrics = [System.Collections.Generic.List[object]]::new()
$findings = [System.Collections.Generic.List[object]]::new()
$warnings = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[object]]::new()
$dataQuality = 'Complete'

try {
    # Interface configuration
    $adapters = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled=TRUE"

    # Win32_NetworkAdapterConfiguration alone cannot distinguish a real,
    # user-facing NIC from a virtual/tunnel adapter (Hyper-V vSwitch, VPN,
    # WSL, VMware/VirtualBox host-only, Bluetooth PAN, TAP, Teredo/ISATAP),
    # many of which are IPEnabled=TRUE yet legitimately have no gateway or DNS
    # server configured. Classify via Win32_NetworkAdapter (PhysicalAdapter,
    # NetConnectionStatus), joined by Index, plus a name-pattern fallback for
    # common virtual families, so Gateway/DNS findings are only raised for
    # adapters a user would actually expect to provide connectivity.
    $adapterInfoByIndex = @{}
    try {
        Get-CimInstance -ClassName Win32_NetworkAdapter -ErrorAction Stop | ForEach-Object {
            $adapterInfoByIndex[[int]$_.Index] = $_
        }
    }
    catch {
        $warnings.Add([PSCustomObject]@{ code = 'AdapterClassInfoUnavailable'; message = "Could not enumerate Win32_NetworkAdapter for classification: $($_.Exception.Message)" })
    }

    $ProgressPreference = 'SilentlyContinue'
    $virtualNamePattern = 'Virtual|VPN|Hyper-V|VMware|VirtualBox|TAP-Windows|TAP Adapter|OpenVPN|DCO|Wintun|WireGuard|Tailscale|ZeroTier|CloudflareWARP|WARP|Loopback|WSL|Tunnel|Teredo|ISATAP|Bluetooth|WAN Miniport'

    $activeCount = 0
    $relevantCount = 0
    foreach ($adapter in $adapters) {
        $activeCount++

        $adapterInfo = $adapterInfoByIndex[[int]$adapter.Index]
        # Missing classification info fails open (assume physical/connected)
        # so an adapter we cannot classify is still evaluated, same as before.
        $isPhysical = if ($null -ne $adapterInfo -and ($adapterInfo.PSObject.Properties.Name -contains 'PhysicalAdapter')) { [bool]$adapterInfo.PhysicalAdapter } else { $true }
        $isConnected = if ($null -ne $adapterInfo -and ($adapterInfo.PSObject.Properties.Name -contains 'NetConnectionStatus')) { $adapterInfo.NetConnectionStatus -eq 2 } else { $true }
        $looksVirtual = ($null -ne $adapter.Description -and $adapter.Description -match $virtualNamePattern)
        $isRelevant = $isPhysical -and $isConnected -and -not $looksVirtual

        $adapterType = if ($looksVirtual -or -not $isPhysical) { 'Virtual' } elseif (-not $isConnected) { 'Disconnected' } else { 'Physical' }
        $metrics.Add([PSCustomObject]@{ metricId = "network.adapter.$($adapter.Index).type"; name = "Adapter Type: $($adapter.Description)"; value = $adapterType; unit = 'State'; aggregation = 'State'; targetKey = $adapter.Description; dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null; referenceRange = $null; sensitivity = 'Low' })

        if (-not $isRelevant) {
            continue
        }
        $relevantCount++

        $hasGateway = ($null -ne $adapter.DefaultIPGateway -and $adapter.DefaultIPGateway.Count -gt 0)
        $hasDns = ($null -ne $adapter.DNSServerSearchOrder -and $adapter.DNSServerSearchOrder.Count -gt 0)
        $adapterTarget = [string]$adapter.SettingID

        if (-not $hasGateway) {
            $findings.Add([PSCustomObject]@{
                    findingId = [guid]::NewGuid().ToString(); ruleId = 'NET.Gateway.Missing'
                    moduleId = $moduleId; category = 'Network'; targetKey = $adapterTarget
                    status = 'Finding'; severity = 'Medium'; confidence = 'High'
                    dataQuality = 'Complete'; title = "No default gateway on $($adapter.Description)"
                    summary = "Network adapter '$($adapter.Description)' has no default gateway configured. External connectivity is unavailable through this interface."
                    evidence = @([PSCustomObject]@{ evidenceType = 'Configuration'; source = $moduleId; label = 'Gateway'; value = 'None'; unit = $null; targetKey = $adapterTarget; observedAtUtc = $startedAtStr; summary = "No default gateway on '$($adapter.Description)'"; sensitivity = 'Low' })
                    possibleCauses = @('DHCP failure', 'Manual misconfiguration', 'Disconnected upstream'); likelyCause = $null
                    temporalContext = $null; recommendation = 'Verify DHCP or manual gateway configuration.'
                    suggestedRemediationIds = @('LSDR.REM.RenewDhcpLease'); references = @()
                })
        }

        if (-not $hasDns) {
            $findings.Add([PSCustomObject]@{
                    findingId = [guid]::NewGuid().ToString(); ruleId = 'NET.DNS.Missing'
                    moduleId = $moduleId; category = 'Network'; targetKey = $adapterTarget
                    status = 'Finding'; severity = 'Medium'; confidence = 'High'
                    dataQuality = 'Complete'; title = "No DNS servers on $($adapter.Description)"
                    summary = "Network adapter '$($adapter.Description)' has no DNS servers configured. Name resolution will fail."
                    evidence = @([PSCustomObject]@{ evidenceType = 'Configuration'; source = $moduleId; label = 'DNS'; value = 'None'; unit = $null; targetKey = $adapterTarget; observedAtUtc = $startedAtStr; summary = "No DNS servers on '$($adapter.Description)'"; sensitivity = 'Low' })
                    possibleCauses = @('DHCP failure', 'Manual misconfiguration'); likelyCause = $null
                    temporalContext = $null; recommendation = 'Verify DNS configuration or renew DHCP lease.'
                    suggestedRemediationIds = @('LSDR.REM.RenewDhcpLease'); references = @()
                })
        }
    }

    $metrics.Add([PSCustomObject]@{ metricId = 'network.activeAdapters.count'; name = 'Active IP Adapters'; value = $activeCount; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'; dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null; referenceRange = $null; sensitivity = 'Low' })
    $metrics.Add([PSCustomObject]@{ metricId = 'network.relevantAdapters.count'; name = 'Physical Connected Adapters'; value = $relevantCount; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'; dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null; referenceRange = $null; sensitivity = 'Low' })

    if (Get-Command -Name Get-NetRoute -ErrorAction SilentlyContinue) {
        try {
            $defaultRoutes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore -ErrorAction Stop)
            $metrics.Add([PSCustomObject]@{ metricId = 'network.defaultRoutes.count'; name = 'Active IPv4 Default Routes'; value = $defaultRoutes.Count; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'; dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null; referenceRange = $null; sensitivity = 'Low' })
        }
        catch {
            $warnings.Add([PSCustomObject]@{ code = 'DefaultRoutesUnavailable'; message = "Could not query active default IPv4 routes: $($_.Exception.Message)" })
        }
    }

    if ($relevantCount -eq 0) {
        $findings.Add([PSCustomObject]@{
                findingId = [guid]::NewGuid().ToString(); ruleId = 'NET.NoActiveAdapter'
                moduleId = $moduleId; category = 'Network'; targetKey = 'Host'
                status = 'Finding'; severity = 'High'; confidence = 'High'
                dataQuality = 'Complete'; title = 'No active network adapters found'
                summary = 'No physical, connected IP-enabled network adapters were detected. The system has no network connectivity through real hardware (virtual/tunnel adapters, if any, do not count).'
                evidence = @([PSCustomObject]@{ evidenceType = 'Configuration'; source = $moduleId; label = 'Adapters'; value = 0; unit = 'Count'; targetKey = 'Host'; observedAtUtc = $startedAtStr; summary = 'No physical connected adapters'; sensitivity = 'Low' })
                possibleCauses = @('Adapter disabled', 'Driver failure', 'Hardware issue', 'Airplane mode'); likelyCause = $null
                temporalContext = $null; recommendation = 'Check adapter status in Device Manager and network settings.'
                suggestedRemediationIds = @(); references = @()
            })
    }

    # DNS resolution test (only if targets configured)
    $dnsTestNames = @()
    if ($inputData.PSObject.Properties.Name -contains 'parameters' -and $inputData.parameters -and $null -ne $inputData.parameters.PSObject.Properties['dnsTestNames']) {
        $dnsTestNames = $inputData.parameters.dnsTestNames
    }
    foreach ($name in $dnsTestNames) {
        try {
            [void][System.Net.Dns]::GetHostAddresses($name)
            $metrics.Add([PSCustomObject]@{ metricId = "dns.resolve.$name"; name = "DNS Resolution: $name"; value = 'Resolved'; unit = 'State'; aggregation = 'State'; targetKey = $name; dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null; referenceRange = $null; sensitivity = 'Low' })
        }
        catch {
            $findings.Add([PSCustomObject]@{
                    findingId = [guid]::NewGuid().ToString(); ruleId = 'NET.DNS.ResolutionFailed'
                    moduleId = $moduleId; category = 'Network'; targetKey = $name
                    status = 'Finding'; severity = 'Medium'; confidence = 'Medium'
                    dataQuality = 'Complete'; title = "DNS resolution failed for $name"
                    summary = "Could not resolve '$name'. DNS server may be unreachable or misconfigured."
                    evidence = @([PSCustomObject]@{ evidenceType = 'Test'; source = $moduleId; label = 'DNS Query'; value = 'Failed'; unit = $null; targetKey = $name; observedAtUtc = $startedAtStr; summary = "Resolution failed: $($_.Exception.Message)"; sensitivity = 'Low' })
                    possibleCauses = @('DNS server unreachable', 'DNS cache corruption', 'Network path failure'); likelyCause = $null
                    temporalContext = $null; recommendation = 'Try clearing DNS cache (R02) or verify DNS server configuration.'
                    suggestedRemediationIds = @('LSDR.REM.ClearDnsCache'); references = @()
                })
        }
    }
}
catch {
    $dataQuality = 'Partial'
    $errors.Add([PSCustomObject]@{ code = 'NetworkError'; message = $_.Exception.Message })
}

$completedAtUtc = [System.DateTime]::UtcNow
$completedAtStr = $completedAtUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
$durationMs = [int]($completedAtUtc - $startedAtUtc).TotalMilliseconds

$result = [PSCustomObject]@{
    contractVersion = '1.0'; executionId = $executionId; runId = $runId
    moduleId = $moduleId; moduleVersion = $moduleVersion
    startedAtUtc = $startedAtStr; completedAtUtc = $completedAtStr; durationMs = $durationMs
    executionStatus = if ($errors.Count -eq 0) { 'Completed' } else { 'Partial' }
    dataQuality = $dataQuality; metrics = $metrics.ToArray(); findings = $findings.ToArray()
    warnings = $warnings.ToArray(); errors = $errors.ToArray(); rawOutputReference = $null
}

$result | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
exit 0
