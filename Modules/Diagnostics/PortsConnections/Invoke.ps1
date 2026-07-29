#requires -Version 5.1
<#
.SYNOPSIS
    D07 - Listening Ports and Connections diagnostic module.
.DESCRIPTION
    Enumerates local TCP/UDP endpoints and maps them to process, owner,
    application, service, and bounded parent-process context. Optional filters
    are supplied at runtime; no target port is hardcoded. Read-only: does not
    stop processes, close ports, probe remote services, or alter firewall rules.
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
$moduleId = 'LSDR.DIAG.PortsConnections'
$moduleVersion = '1.0.0'

$metrics = [System.Collections.Generic.List[object]]::new()
$findings = [System.Collections.Generic.List[object]]::new()
$warnings = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[object]]::new()
$dataQuality = 'Complete'

$protocol = 'Both'
$connectionScope = 'Listening'
$localPort = $null
$remotePort = $null
$owningProcessId = $null
$includeProcessDetails = $false
$includeOwner = $false
$includeParentChain = $false
$maxParentDepth = 3
$maxResults = 500
$findAvailablePort = $false
$rangeStart = $null
$rangeEnd = $null

if ($inputData.PSObject.Properties.Name -contains 'parameters' -and $null -ne $inputData.parameters) {
    $moduleParams = $inputData.parameters
    if ($null -ne $moduleParams.PSObject.Properties['protocol']) {
        $protocol = [string]$moduleParams.protocol
    }
    if ($null -ne $moduleParams.PSObject.Properties['connectionScope']) {
        $connectionScope = [string]$moduleParams.connectionScope
    }
    if ($null -ne $moduleParams.PSObject.Properties['includeEstablished'] -and [bool]$moduleParams.includeEstablished) {
        $connectionScope = 'All'
    }
    if ($null -ne $moduleParams.PSObject.Properties['includeConnections'] -and [bool]$moduleParams.includeConnections) {
        $connectionScope = 'All'
    }
    if ($null -ne $moduleParams.PSObject.Properties['localPort']) {
        $localPort = [int]$moduleParams.localPort
    }
    if ($null -ne $moduleParams.PSObject.Properties['remotePort']) {
        $remotePort = [int]$moduleParams.remotePort
    }
    if ($null -ne $moduleParams.PSObject.Properties['owningProcessId']) {
        $owningProcessId = [int]$moduleParams.owningProcessId
    }
    if ($null -ne $moduleParams.PSObject.Properties['includeProcessDetails']) {
        $includeProcessDetails = [bool]$moduleParams.includeProcessDetails
    }
    if ($null -ne $moduleParams.PSObject.Properties['includeOwner']) {
        $includeOwner = [bool]$moduleParams.includeOwner
    }
    if ($null -ne $moduleParams.PSObject.Properties['includeParentChain']) {
        $includeParentChain = [bool]$moduleParams.includeParentChain
    }
    if ($null -ne $moduleParams.PSObject.Properties['maxParentDepth']) {
        $maxParentDepth = [int]$moduleParams.maxParentDepth
    }
    if ($null -ne $moduleParams.PSObject.Properties['maxResults']) {
        $maxResults = [int]$moduleParams.maxResults
    }
    if ($null -ne $moduleParams.PSObject.Properties['findAvailablePort']) {
        $findAvailablePort = [bool]$moduleParams.findAvailablePort
    }
    if ($null -ne $moduleParams.PSObject.Properties['rangeStart']) {
        $rangeStart = [int]$moduleParams.rangeStart
    }
    if ($null -ne $moduleParams.PSObject.Properties['rangeEnd']) {
        $rangeEnd = [int]$moduleParams.rangeEnd
    }
}

function ConvertTo-LsdrPortUtcString {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object]$Value
    )

    if ($null -eq $Value) {
        return $null
    }
    try {
        return ([datetime]$Value).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    }
    catch {
        return $null
    }
}

function Get-LsdrPortApplicationName {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$ProcessName,

        [AllowNull()]
        [string]$ExecutablePath
    )

    if ([string]::IsNullOrWhiteSpace($ExecutablePath)) {
        return $ProcessName
    }
    try {
        $description = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($ExecutablePath).FileDescription
        if (-not [string]::IsNullOrWhiteSpace($description)) {
            return $description
        }
    }
    catch {
        $null = $_.Exception
    }
    return $ProcessName
}

function Get-LsdrPortProcessOwner {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [object]$Process,

        [Parameter(Mandatory)]
        [hashtable]$OwnerCache
    )

    $processId = [int]$Process.ProcessId
    if ($OwnerCache.ContainsKey($processId)) {
        return $OwnerCache[$processId]
    }

    $ownerResult = [PSCustomObject]@{
        Account     = $null
        User        = $null
        Domain      = $null
        DataQuality = 'Unavailable'
        IsSystem    = $false
    }
    try {
        $cimOwner = Invoke-CimMethod -InputObject $Process -MethodName GetOwner -ErrorAction Stop
        if ($cimOwner.ReturnValue -eq 0 -and -not [string]::IsNullOrWhiteSpace([string]$cimOwner.User)) {
            $account = if ([string]::IsNullOrWhiteSpace([string]$cimOwner.Domain)) {
                [string]$cimOwner.User
            }
            else {
                "$($cimOwner.Domain)\$($cimOwner.User)"
            }
            $systemAccounts = @('SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE')
            $ownerResult = [PSCustomObject]@{
                Account     = $account
                User        = [string]$cimOwner.User
                Domain      = [string]$cimOwner.Domain
                DataQuality = 'Complete'
                IsSystem    = ([string]$cimOwner.User).ToUpperInvariant() -in $systemAccounts
            }
        }
    }
    catch {
        $null = $_.Exception
    }

    $OwnerCache[$processId] = $ownerResult
    return $ownerResult
}

function Get-LsdrPortParentChain {
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object]$Process,

        [Parameter(Mandatory)]
        [hashtable]$ProcessMap,

        [Parameter(Mandatory)]
        [ValidateRange(1, 8)]
        [int]$Depth,

        [bool]$IncludePaths
    )

    $chain = [System.Collections.Generic.List[object]]::new()
    $visited = @{}
    $parentId = [int]$Process.ParentProcessId

    for ($level = 1; $level -le $Depth -and $parentId -gt 0; $level++) {
        if ($visited.ContainsKey($parentId) -or -not $ProcessMap.ContainsKey($parentId)) {
            break
        }
        $visited[$parentId] = $true
        $parent = $ProcessMap[$parentId]
        $parentPath = $null
        $pathDataQuality = 'NotRequested'
        if ($IncludePaths) {
            $pathDataQuality = 'Unavailable'
            if (-not [string]::IsNullOrWhiteSpace([string]$parent.ExecutablePath)) {
                $parentPath = [string]$parent.ExecutablePath
                $pathDataQuality = 'Complete'
            }
        }
        $parentStartedAtUtc = ConvertTo-LsdrPortUtcString -Value $parent.CreationDate
        $chain.Add([PSCustomObject]@{
                level               = $level
                processId           = [int]$parent.ProcessId
                parentProcessId     = [int]$parent.ParentProcessId
                processName         = [string]$parent.Name
                executablePath      = $parentPath
                pathDataQuality     = $pathDataQuality
                processStartTimeUtc = $parentStartedAtUtc
                identityKey         = if ($parentStartedAtUtc) { "$($parent.ProcessId)|$parentStartedAtUtc" } else { "$($parent.ProcessId)|Unavailable" }
            })
        $parentId = [int]$parent.ParentProcessId
    }

    return $chain.ToArray()
}

try {
    if ($protocol -notin @('TCP', 'UDP', 'Both')) {
        throw "Unsupported protocol '$protocol'."
    }
    if ($connectionScope -notin @('Listening', 'Established', 'All')) {
        throw "Unsupported connection scope '$connectionScope'."
    }
    foreach ($portValue in @($localPort, $remotePort, $rangeStart, $rangeEnd)) {
        if ($null -ne $portValue -and ($portValue -lt 1 -or $portValue -gt 65535)) {
            throw "Port values must be between 1 and 65535."
        }
    }
    if ($null -ne $owningProcessId -and $owningProcessId -lt 0) {
        throw 'Owning process ID cannot be negative.'
    }
    if ($maxParentDepth -lt 1 -or $maxParentDepth -gt 8) {
        throw 'Parent process depth must be between 1 and 8.'
    }
    if ($maxResults -lt 1 -or $maxResults -gt 2000) {
        throw 'Maximum results must be between 1 and 2000.'
    }
    if ($findAvailablePort -and
        ($null -eq $rangeStart -or $null -eq $rangeEnd -or $rangeStart -gt $rangeEnd)) {
        throw 'Available-port discovery requires a valid user-supplied rangeStart and rangeEnd.'
    }

    $allTcp = @()
    $allUdp = @()
    if ($protocol -in @('TCP', 'Both')) {
        $allTcp = @(Get-NetTCPConnection -ErrorAction Stop)
    }
    if ($protocol -in @('UDP', 'Both')) {
        try {
            $allUdp = @(Get-NetUDPEndpoint -ErrorAction Stop)
        }
        catch {
            $dataQuality = 'Partial'
            $warnings.Add([PSCustomObject]@{
                    code = 'UdpUnavailable'
                    message = "Could not enumerate UDP endpoints: $($_.Exception.Message)"
                })
        }
    }

    $selectedEndpoints = [System.Collections.Generic.List[object]]::new()
    foreach ($tcp in $allTcp) {
        $tcpState = [string]$tcp.State
        if ($connectionScope -eq 'Listening' -and $tcpState -ne 'Listen') {
            continue
        }
        if ($connectionScope -eq 'Established' -and $tcpState -ne 'Established') {
            continue
        }
        if ($null -ne $localPort -and [int]$tcp.LocalPort -ne $localPort) {
            continue
        }
        if ($null -ne $remotePort -and [int]$tcp.RemotePort -ne $remotePort) {
            continue
        }
        if ($null -ne $owningProcessId -and [int]$tcp.OwningProcess -ne $owningProcessId) {
            continue
        }
        $selectedEndpoints.Add([PSCustomObject]@{
                Protocol      = 'TCP'
                State         = $tcpState
                LocalAddress  = [string]$tcp.LocalAddress
                LocalPort     = [int]$tcp.LocalPort
                RemoteAddress = [string]$tcp.RemoteAddress
                RemotePort    = [int]$tcp.RemotePort
                OwningProcess = [int]$tcp.OwningProcess
            })
    }

    if ($connectionScope -ne 'Established' -and $null -eq $remotePort) {
        foreach ($udp in $allUdp) {
            if ($null -ne $localPort -and [int]$udp.LocalPort -ne $localPort) {
                continue
            }
            if ($null -ne $owningProcessId -and [int]$udp.OwningProcess -ne $owningProcessId) {
                continue
            }
            $selectedEndpoints.Add([PSCustomObject]@{
                    Protocol      = 'UDP'
                    State         = 'Listen'
                    LocalAddress  = [string]$udp.LocalAddress
                    LocalPort     = [int]$udp.LocalPort
                    RemoteAddress = $null
                    RemotePort    = $null
                    OwningProcess = [int]$udp.OwningProcess
                })
        }
    }

    $matchedCount = $selectedEndpoints.Count
    $boundedEndpoints = @($selectedEndpoints |
        Sort-Object LocalPort, Protocol, LocalAddress |
        Select-Object -First $maxResults)
    if ($matchedCount -gt $maxResults) {
        $dataQuality = 'Partial'
        $warnings.Add([PSCustomObject]@{
                code = 'EndpointResultsTruncated'
                message = "Matched $matchedCount endpoints; output was bounded to $maxResults."
            })
    }

    $processMap = @{}
    foreach ($process in @(Get-CimInstance -ClassName Win32_Process -Property ProcessId, ParentProcessId, Name, ExecutablePath, CreationDate, SessionId -ErrorAction Stop)) {
        $processMap[[int]$process.ProcessId] = $process
    }
    $serviceMap = @{}
    foreach ($service in @(Get-CimInstance -ClassName Win32_Service -Property ProcessId, Name, DisplayName, StartName, State -ErrorAction Stop)) {
        $servicePid = [int]$service.ProcessId
        if ($servicePid -le 0) {
            continue
        }
        if (-not $serviceMap.ContainsKey($servicePid)) {
            $serviceMap[$servicePid] = [System.Collections.Generic.List[object]]::new()
        }
        $serviceMap[$servicePid].Add([PSCustomObject]@{
                name        = [string]$service.Name
                displayName = [string]$service.DisplayName
                account     = [string]$service.StartName
                state       = [string]$service.State
            })
    }

    $ownerCache = @{}
    $endpointDetails = [System.Collections.Generic.List[object]]::new()
    foreach ($endpoint in $boundedEndpoints) {
        $processId = [int]$endpoint.OwningProcess
        $processName = "PID:$processId"
        $applicationName = $processName
        $executablePath = $null
        $pathDataQuality = if ($includeProcessDetails) { 'Unavailable' } else { 'NotRequested' }
        $processStartTimeUtc = $null
        $parentProcessId = $null
        $processSessionId = $null
        $parentChain = @()
        $owner = [PSCustomObject]@{
            Account = $null; User = $null; Domain = $null
            DataQuality = 'Unavailable'; IsSystem = ($processId -in @(0, 4))
        }
        $services = @()
        $process = $null

        if ($processMap.ContainsKey($processId)) {
            $process = $processMap[$processId]
            $processName = [string]$process.Name
            $processStartTimeUtc = ConvertTo-LsdrPortUtcString -Value $process.CreationDate
            $parentProcessId = [int]$process.ParentProcessId
            $processSessionId = [int]$process.SessionId
            if ($includeProcessDetails -and -not [string]::IsNullOrWhiteSpace([string]$process.ExecutablePath)) {
                $executablePath = [string]$process.ExecutablePath
                $pathDataQuality = 'Complete'
            }
            $applicationName = Get-LsdrPortApplicationName -ProcessName $processName -ExecutablePath $executablePath
            if ($includeOwner -or
                ($endpoint.State -eq 'Listen' -and $endpoint.LocalAddress -in @('0.0.0.0', '::'))) {
                $owner = Get-LsdrPortProcessOwner -Process $process -OwnerCache $ownerCache
            }
            if ($includeParentChain) {
                $parentChain = @(Get-LsdrPortParentChain -Process $process -ProcessMap $processMap -Depth $maxParentDepth -IncludePaths $includeProcessDetails)
            }
        }
        if ($serviceMap.ContainsKey($processId)) {
            $services = @($serviceMap[$processId].ToArray())
        }

        $serviceUsesSystemAccount = @($services | Where-Object {
                $_.account -match '^(LocalSystem|NT AUTHORITY\\(SYSTEM|LOCAL ?SERVICE|NETWORK ?SERVICE))$'
            }).Count -gt 0
        $isSystemContext = ($processId -in @(0, 4)) -or
            ($null -ne $processSessionId -and $processSessionId -eq 0) -or
            $owner.IsSystem -or
            $serviceUsesSystemAccount
        $identityKey = if ($processStartTimeUtc) {
            "$processId|$processStartTimeUtc"
        }
        else {
            "$processId|Unavailable"
        }

        $endpointDetails.Add([PSCustomObject]@{
                protocol            = $endpoint.Protocol
                state               = $endpoint.State
                localAddress        = $endpoint.LocalAddress
                localPort           = $endpoint.LocalPort
                remoteAddress       = $endpoint.RemoteAddress
                remotePort          = $endpoint.RemotePort
                owningPid           = $processId
                processName         = $processName
                applicationName     = $applicationName
                executablePath      = $executablePath
                pathDataQuality     = $pathDataQuality
                processStartTimeUtc = $processStartTimeUtc
                processIdentityKey  = $identityKey
                parentProcessId     = $parentProcessId
                processSessionId    = $processSessionId
                parentChain         = $parentChain
                owner               = if ($includeOwner) { $owner.Account } else { $null }
                ownerDataQuality    = if ($includeOwner) { $owner.DataQuality } else { 'NotRequested' }
                services            = $services
                isSystemContext     = $isSystemContext
            })

        # Risk is based on exposure and process context, never on a hardcoded
        # port-number list. System/service-owned wildcard listeners are not
        # automatically findings.
        if ($endpoint.State -eq 'Listen' -and
            $endpoint.LocalAddress -in @('0.0.0.0', '::') -and
            -not $isSystemContext) {
            $confidence = if ($owner.DataQuality -eq 'Complete') { 'Medium' } else { 'Low' }
            $findings.Add([PSCustomObject]@{
                    findingId = [guid]::NewGuid().ToString(); ruleId = 'NET.WildcardListener'
                    moduleId = $moduleId; category = 'Network'
                    targetKey = "$($endpoint.Protocol)|$($endpoint.LocalAddress):$($endpoint.LocalPort)|$identityKey"
                    status = 'Finding'; severity = 'Low'; confidence = $confidence
                    dataQuality = 'Complete'
                    title = "Non-system wildcard listener: $($endpoint.Protocol) $($endpoint.LocalPort) ($processName)"
                    summary = "Process '$processName' (PID $processId) listens on all interfaces at $($endpoint.LocalAddress):$($endpoint.LocalPort). The port number alone is not treated as suspicious; review whether this application should accept network traffic."
                    evidence = @([PSCustomObject]@{
                            evidenceType = 'Network'; source = $moduleId; label = 'Wildcard Listener'
                            value = "$($endpoint.Protocol) $($endpoint.LocalAddress):$($endpoint.LocalPort)"
                            unit = $null
                            targetKey = "$($endpoint.Protocol)|$($endpoint.LocalAddress):$($endpoint.LocalPort)|$identityKey"
                            observedAtUtc = $startedAtStr
                            summary = "Process: $processName (PID $processId); system context: $isSystemContext"
                            sensitivity = 'Moderate'
                        })
                    possibleCauses = @('Development server bound to all interfaces', 'Application service configured for network access', 'Unintended bind address')
                    likelyCause = $null
                    temporalContext = $null
                    recommendation = 'Confirm the application and owner. If network exposure is unintended, save work and change the application binding through its own supported configuration, then rerun this diagnostic. LSDR does not terminate the process or change firewall rules.'
                    suggestedRemediationIds = @()
                    references = @()
                })
        }
    }

    $tcpListenerCount = @($selectedEndpoints | Where-Object { $_.Protocol -eq 'TCP' -and $_.State -eq 'Listen' }).Count
    $udpListenerCount = @($selectedEndpoints | Where-Object { $_.Protocol -eq 'UDP' }).Count
    $establishedCount = @($selectedEndpoints | Where-Object { $_.Protocol -eq 'TCP' -and $_.State -eq 'Established' }).Count

    $metrics.Add([PSCustomObject]@{
            metricId = 'network.endpoints.matched.count'; name = 'Matched Network Endpoints'
            value = $matchedCount; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
            dataQuality = $dataQuality; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
            extensions = [PSCustomObject]@{
                protocol = $protocol; connectionScope = $connectionScope
                localPort = $localPort; remotePort = $remotePort
                owningProcessId = $owningProcessId; maxResults = $maxResults
            }
        })
    $metrics.Add([PSCustomObject]@{
            metricId = 'network.listeners.count'; name = 'Listening Ports'
            value = ($tcpListenerCount + $udpListenerCount); unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
            dataQuality = $dataQuality; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
        })
    $metrics.Add([PSCustomObject]@{
            metricId = 'network.tcpListeners.count'; name = 'TCP Listening Ports'
            value = $tcpListenerCount; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
            dataQuality = $dataQuality; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
        })
    $metrics.Add([PSCustomObject]@{
            metricId = 'network.udpListeners.count'; name = 'UDP Endpoints'
            value = $udpListenerCount; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
            dataQuality = $dataQuality; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
        })
    $metrics.Add([PSCustomObject]@{
            metricId = 'network.established.count'; name = 'Established TCP Connections'
            value = $establishedCount; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
            dataQuality = $dataQuality; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
        })

    $detailJson = ConvertTo-Json -InputObject @($endpointDetails.ToArray()) -Depth 12 -Compress
    $metrics.Add([PSCustomObject]@{
            metricId = 'network.endpoints.detail'; name = 'Network Endpoint Details'
            value = $detailJson; unit = 'List'; aggregation = 'State'
            targetKey = 'Host'; dataQuality = $dataQuality
            sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Moderate'
        })
    if ($connectionScope -eq 'Listening') {
        $metrics.Add([PSCustomObject]@{
                metricId = 'network.listeners.detail'; name = 'Listener Details'
                value = $detailJson; unit = 'List'; aggregation = 'State'
                targetKey = 'Host'; dataQuality = $dataQuality
                sampleStartUtc = $null; sampleEndUtc = $null
                referenceRange = $null; sensitivity = 'Moderate'
            })
    }

    if ($findAvailablePort) {
        $usedPorts = @{}
        if ($protocol -in @('TCP', 'Both')) {
            foreach ($tcp in $allTcp) {
                $usedPorts[[int]$tcp.LocalPort] = $true
            }
        }
        if ($protocol -in @('UDP', 'Both')) {
            foreach ($udp in $allUdp) {
                $usedPorts[[int]$udp.LocalPort] = $true
            }
        }
        $availablePort = $null
        for ($candidatePort = $rangeStart; $candidatePort -le $rangeEnd; $candidatePort++) {
            if (-not $usedPorts.ContainsKey($candidatePort)) {
                $availablePort = $candidatePort
                break
            }
        }
        $metrics.Add([PSCustomObject]@{
                metricId = 'network.availablePort'; name = 'First Unused Local Port in Requested Range'
                value = $availablePort; unit = 'Port'; aggregation = 'State'; targetKey = 'Host'
                dataQuality = if ($null -ne $availablePort) { 'Complete' } else { 'Unavailable' }
                sampleStartUtc = $null; sampleEndUtc = $null; referenceRange = $null
                sensitivity = 'Low'
                extensions = [PSCustomObject]@{
                    protocol = $protocol; rangeStart = $rangeStart; rangeEnd = $rangeEnd
                    note = 'A local snapshot cannot reserve the port; availability may change immediately after the scan.'
                }
            })
    }
}
catch {
    $dataQuality = 'Partial'
    $errors.Add([PSCustomObject]@{ code = 'PortsError'; message = $_.Exception.Message })
}

$completedAtUtc = [System.DateTime]::UtcNow
$completedAtStr = $completedAtUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
$durationMs = [int]($completedAtUtc - $startedAtUtc).TotalMilliseconds

$result = [PSCustomObject]@{
    contractVersion = '1.0'; executionId = $executionId; runId = $runId
    moduleId = $moduleId; moduleVersion = $moduleVersion
    startedAtUtc = $startedAtStr; completedAtUtc = $completedAtStr; durationMs = $durationMs
    executionStatus = if ($errors.Count -eq 0 -and $dataQuality -eq 'Complete') { 'Completed' } else { 'Partial' }
    dataQuality = $dataQuality; metrics = $metrics.ToArray(); findings = $findings.ToArray()
    warnings = $warnings.ToArray(); errors = $errors.ToArray(); rawOutputReference = $null
}

$result | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
exit 0
