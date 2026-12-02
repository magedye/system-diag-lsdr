#requires -Version 5.1
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'InspectorCommon.psm1') -DisableNameChecking -ErrorAction Stop

function ConvertTo-WINetworkCoverage {
    param([string]$Source,[string]$Status,[int]$Count,[string]$Message,[string]$Reason='',[object[]]$Errors=@())
    [pscustomobject]@{Source=$Source;Status=$Status;Count=$Count;Message=$Message;Reason=$Reason;Errors=$Errors;Limitations=@()}
}

function Get-WINetworkContext {
    [CmdletBinding()]
    param([string]$ProbeHost,[ValidateRange(1,65535)][int]$ProbePort=443,[ValidateRange(250,5000)][int]$TimeoutMilliseconds=2000)
    $records=[System.Collections.Generic.List[object]]::new()
    $coverage=[System.Collections.Generic.List[object]]::new()
    $observed=[datetime]::UtcNow.ToString('o')
    if(-not(Test-WIWindows)){
        $coverage.Add((ConvertTo-WINetworkCoverage 'WindowsNetwork' 'Unsupported' 0 'Windows network adapters are unavailable on this platform.' 'UnsupportedPlatform'))
        return [pscustomobject]@{Records=@();Coverage=$coverage.ToArray();CollectedAt=$observed;ProbeRequested=[bool]$ProbeHost}
    }
    foreach($collector in @('Adapters','Interfaces','Routes','DNS','InterfaceCounters')){
        $beforeCount=$records.Count
        try{
            switch($collector){
                'Adapters'{
                    foreach($adapter in @(Get-NetAdapter -IncludeHidden -ErrorAction Stop)){
                        $records.Add([pscustomobject]@{Kind='NetworkAdapter';Id=('adapter|'+[string]$adapter.InterfaceGuid);Name=[string]$adapter.Name;Source='Network.Adapters';ObservedAt=$observed;State=[string]$adapter.Status;InterfaceIndex=[int]$adapter.ifIndex;InterfaceGuid=[string]$adapter.InterfaceGuid;Description=[string]$adapter.InterfaceDescription;LinkSpeed=[string]$adapter.LinkSpeed})
                    }
                }
                'Interfaces'{
                    foreach($iface in @(Get-NetIPInterface -ErrorAction Stop)){
                        $records.Add([pscustomobject]@{Kind='NetworkInterface';Id=('interface|'+$iface.InterfaceIndex+'|'+$iface.AddressFamily);Name=[string]$iface.InterfaceAlias;Source='Network.Interfaces';ObservedAt=$observed;State=[string]$iface.ConnectionState;InterfaceIndex=[int]$iface.InterfaceIndex;AddressFamily=[string]$iface.AddressFamily;InterfaceMetric=[int]$iface.InterfaceMetric;AutomaticMetric=[string]$iface.AutomaticMetric;Dhcp=[string]$iface.Dhcp})
                    }
                }
                'Routes'{
                    foreach($route in @(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Select-Object -First 5000)){
                        $records.Add([pscustomobject]@{Kind='Route';Id=('route|'+$route.InterfaceIndex+'|'+$route.DestinationPrefix+'|'+$route.NextHop);Name=[string]$route.DestinationPrefix;Source='Network.Routes';ObservedAt=$observed;State=[string]$route.State;InterfaceIndex=[int]$route.InterfaceIndex;InterfaceAlias=[string]$route.InterfaceAlias;DestinationPrefix=[string]$route.DestinationPrefix;NextHop=[string]$route.NextHop;RouteMetric=[int]$route.RouteMetric;Protocol=[string]$route.Protocol})
                    }
                }
                'InterfaceCounters' {
                    $statistics = @(Get-NetAdapterStatistics -IncludeHidden -ErrorAction Stop | Select-Object -First 513)
                    foreach ($adapter in ($statistics | Select-Object -First 512)) {
                        $sent = Get-WIProperty $adapter SentBytes $null
                        $received = Get-WIProperty $adapter ReceivedBytes $null
                        $records.Add([pscustomobject]@{
                            Kind = 'InterfaceCounters'
                            Id = 'interface-counters|' + $adapter.Name
                            Name = [string]$adapter.Name
                            Source = 'Network.InterfaceCounters'
                            ObservedAt = [datetime]::UtcNow.ToString('o')
                            State = if ($null -ne $sent -and $null -ne $received) { 'Observed' } else { 'Partial' }
                            SentBytes = if ($null -ne $sent) { [string]$sent } else { $null }
                            ReceivedBytes = if ($null -ne $received) { [string]$received } else { $null }
                            MeasurementScope = 'CumulativeAdapterCounters'
                            Limitation = 'Counters are cumulative for this adapter. Do not sum adapters or attribute their bytes to a process, connection, or destination.'
                        })
                    }
                }
                'DNS'{
                    foreach($server in @(Get-DnsClientServerAddress -ErrorAction Stop)){
                        $records.Add([pscustomobject]@{Kind='DNS';Id=('dns|'+$server.InterfaceIndex+'|'+$server.AddressFamily);Name=[string]$server.InterfaceAlias;Source='Network.DNS';ObservedAt=$observed;State='Observed';InterfaceIndex=[int]$server.InterfaceIndex;AddressFamily=[string]$server.AddressFamily;ServerAddresses=@($server.ServerAddresses)})
                    }
                }
            }
            $status=if(($collector -eq 'Routes' -and ($records.Count-$beforeCount) -ge 5000) -or ($collector -eq 'InterfaceCounters' -and $statistics.Count -gt 512)){'Partial'}else{'Complete'}
            $message=if($status -eq 'Partial'){'Network enumeration reached its limit.'}else{if ($collector -eq 'InterfaceCounters') { 'Cumulative counters per adapter. Measurements are neither deltas nor per-process totals.' } else { 'Passive local configuration observation.' }}
            $coverage.Add((ConvertTo-WINetworkCoverage ('Network.'+$collector) $status ($records.Count-$beforeCount) $message))
        }catch{
            $coverage.Add((ConvertTo-WINetworkCoverage ('Network.'+$collector) 'Unavailable' ($records.Count-$beforeCount) 'Provider query failed; unavailable values do not mean no configuration exists.' 'ProviderFailure' @([string]$_.Exception.Message)))
        }
    }
    if($ProbeHost){
        if($ProbeHost.Length -gt 253 -or $ProbeHost -match '[\s/\\@?#]' -or $ProbeHost.StartsWith('-')){throw 'ProbeHost must be one DNS hostname or IP address, not a URL or command.'}
        $client=$null;$waitHandle=$null;$probeStart=[Diagnostics.Stopwatch]::StartNew();$probeState='Unknown';$probeError=$null;$remoteIp=$null;$dnsStatus='NotNeeded'
        try{
            $address=$null
            if(-not [Net.IPAddress]::TryParse($ProbeHost,[ref]$address)){
                $dnsStatus='Requested'
                $lookup=[Net.Dns]::GetHostAddressesAsync($ProbeHost)
                if(-not $lookup.Wait($TimeoutMilliseconds)){throw 'DNS resolution timed out.'}
                $addresses=@($lookup.Result | Select-Object -First 8)
                if($addresses.Count -eq 0){throw 'DNS returned no addresses.'}
                $address=$addresses[0];$dnsStatus='Resolved'
            }
            $remoteIp=$address.ToString()
            $client=New-Object Net.Sockets.TcpClient($address.AddressFamily)
            $asyncResult=$client.BeginConnect($address,$ProbePort,$null,$null)
            $waitHandle=$asyncResult.AsyncWaitHandle
            if(-not $waitHandle.WaitOne($TimeoutMilliseconds)){throw 'TCP connection timed out.'}
            $client.EndConnect($asyncResult);$probeState='Connected'
        }catch{
            $probeState='Failed';$probeError=[string]$_.Exception.Message
        }finally{
            if($waitHandle){$waitHandle.Dispose()}
            if($client){$client.Close()}
            $probeStart.Stop()
        }
        $records.Add([pscustomobject]@{Kind='ConnectivityProbe';Id=('probe|'+$ProbeHost+'|'+$ProbePort+'|'+$observed);Name=$ProbeHost;Source='Network.Probe';ObservedAt=$observed;State=$probeState;RemoteAddress=$remoteIp;RemotePort=$ProbePort;DurationMilliseconds=[int]$probeStart.Elapsed.TotalMilliseconds;DNSStatus=$dnsStatus;Error=$probeError;Confidence='Confirmed';Reason='A requested TCP connection attempt using the OS-selected route; this does not test HTTPS, application readiness, bandwidth, or every adapter.';EvidenceIds=@()})
        $coverage.Add((ConvertTo-WINetworkCoverage 'Network.Probe' 'Complete' 1 'Explicitly requested active probe. No route, DNS, metric or firewall settings were changed.'))
    }
    return [pscustomobject]@{Records=$records.ToArray();Coverage=$coverage.ToArray();CollectedAt=$observed;ProbeRequested=[bool]$ProbeHost}
}

function Get-WIResourceIdentity {
    param([object]$Record)
    $created=Get-WIProperty $Record CreationDate $null
    $processNumber=Get-WIProperty $Record ProcessId $null
    if($null -eq $created -or $null -eq $processNumber){return $null}
    try{return ('{0}|{1}' -f $processNumber,([datetimeoffset]$created).UtcDateTime.Ticks)}catch{return $null}
}

function Measure-WIProcessDelta {
    [CmdletBinding()]
    param([object[]]$Before,[object[]]$After,[double]$ElapsedSeconds,[int]$LogicalProcessors)
    if($ElapsedSeconds -le 0 -or $LogicalProcessors -lt 1){throw 'A positive measured interval and logical-processor count are required.'}
    $index=@{}
    foreach($sample in $Before){$identity=Get-WIResourceIdentity $sample;if($identity){$index[$identity]=$sample}}
    $rows=[System.Collections.Generic.List[object]]::new()
    foreach($sample in $After){
        $identity=Get-WIResourceIdentity $sample;$cpu=$null;$cpuSeconds=$null;$quality='Unavailable';$reason='No matching process identity exists in both samples.'
        if($identity -and $index.ContainsKey($identity)){
            $earlier=$index[$identity]
            $values=@((Get-WIProperty $sample KernelModeTime $null),(Get-WIProperty $sample UserModeTime $null),(Get-WIProperty $earlier KernelModeTime $null),(Get-WIProperty $earlier UserModeTime $null))
            $hasAllCounters=$true
            foreach($counterValue in $values){if($null -eq $counterValue){$hasAllCounters=$false;break}}
            if($hasAllCounters){
                $cpuSeconds=([double]$values[0]+[double]$values[1]-[double]$values[2]-[double]$values[3])/10000000.0
                if($cpuSeconds -ge 0){
                    $cpu=[Math]::Round(($cpuSeconds/$ElapsedSeconds/$LogicalProcessors)*100.0,3)
                    $quality='Complete';$reason='CPU-time delta over the measured interval, divided by the reported logical-processor count.'
                    if($cpu -gt 100.5){$quality='Partial';$reason='Observed delta exceeds the expected normalized range; sampling/processor-topology uncertainty remains.'}
                }else{$cpuSeconds=$null;$reason='CPU counter decreased; no rate calculated.'}
            }else{$reason='CPU counter is unavailable in one or both samples.'}
        }
        $workingSet=Get-WIProperty $sample WorkingSetSize $null
        $rows.Add([pscustomobject]@{Kind='ProcessResource';Id=('resource|'+$identity);Name=[string](Get-WIProperty $sample Name '');ProcessId=(Get-WIProperty $sample ProcessId $null);CreationDate=(Get-WIProperty $sample CreationDate $null);CPUPercent=$cpu;CPUDeltaSeconds=$cpuSeconds;SampleSeconds=$ElapsedSeconds;LogicalProcessors=$LogicalProcessors;WorkingSetBytes=$workingSet;MemoryMeaning='Resident working set; shared pages can be counted in several processes.';DataQuality=$quality;Confidence=if($quality -eq 'Complete'){'Confirmed'}else{'Unknown'};Reason=$reason;EvidenceIds=@();Source='Process.ResourceSamples';ObservedAt=[datetime]::UtcNow.ToString('o');MainWindowObservation='Unavailable'})
    }
    return $rows.ToArray()
}

function Get-WIProcessResources {
    [CmdletBinding()]
    param([ValidateRange(1,30)][int]$Seconds=2)
    $start=[datetime]::UtcNow.ToString('o');$coverage=[System.Collections.Generic.List[object]]::new()
    if(-not(Test-WIWindows)){return [pscustomobject]@{Records=@();Coverage=@((ConvertTo-WINetworkCoverage 'Process.ResourceSamples' 'Unsupported' 0 'Windows process sampling is unavailable on this platform.' 'UnsupportedPlatform'));CollectedAt=$start;SampleSeconds=$null}}
    try{
        $properties=@('ProcessId','Name','CreationDate','KernelModeTime','UserModeTime','WorkingSetSize')
        $before=@(Get-CimInstance -ClassName Win32_Process -Property $properties -ErrorAction Stop | Where-Object {$_.ProcessId -gt 0})
        $timer=[Diagnostics.Stopwatch]::StartNew()
        Start-Sleep -Seconds $Seconds
        $after=@(Get-CimInstance -ClassName Win32_Process -Property $properties -ErrorAction Stop | Where-Object {$_.ProcessId -gt 0})
        $timer.Stop()
        $logical=[Environment]::ProcessorCount
        try{$computer=Get-CimInstance -ClassName Win32_ComputerSystem -Property NumberOfLogicalProcessors -ErrorAction Stop;if($computer.NumberOfLogicalProcessors -gt 0){$logical=[int]$computer.NumberOfLogicalProcessors}}catch{
            $coverage.Add((ConvertTo-WINetworkCoverage 'Process.ProcessorTopology' 'Partial' 0 'Using the processor count visible to this runtime; full topology could not be read.' 'ProviderFailure' @([string]$_.Exception.Message)))
        }
        $rows=@(Measure-WIProcessDelta -Before $before -After $after -ElapsedSeconds $timer.Elapsed.TotalSeconds -LogicalProcessors $logical)
        $observedWindows=0
        foreach($row in $rows){
            $process=$null
            try{
                $process=Get-Process -Id $row.ProcessId -ErrorAction Stop
                $observedStart=$process.StartTime.ToUniversalTime().Ticks
                $sampleStart=([datetimeoffset]$row.CreationDate).UtcDateTime.Ticks
                if(($observedStart-($observedStart%10)) -eq ($sampleStart-($sampleStart%10))){
                    $row.MainWindowObservation=if($process.MainWindowHandle -eq [IntPtr]::Zero){'NoMainWindowHandleObserved'}else{'MainWindowHandleObserved'}
                    $observedWindows++
                }
            }catch{$row.MainWindowObservation='Unavailable'}finally{if($process){$process.Dispose()}}
        }
        $quality=if(@($rows | Where-Object {$_.DataQuality -ne 'Complete'}).Count -gt 0){'Partial'}else{'Complete'}
        $coverage.Add((ConvertTo-WINetworkCoverage 'Process.ResourceSamples' $quality $rows.Count 'Two bounded live samples. New/exited/reused or inaccessible processes have unknown rates.'))
        $coverage.Add((ConvertTo-WINetworkCoverage 'Process.MainWindow' $(if($observedWindows -eq $rows.Count){'Complete'}else{'Partial'}) $observedWindows 'Managed MainWindowHandle observation only; it does not establish visibility, notification-area presence, or all windows.'))
        return [pscustomobject]@{Records=$rows;Coverage=$coverage.ToArray();CollectedAt=[datetime]::UtcNow.ToString('o');SampleStartUtc=$start;SampleSeconds=$timer.Elapsed.TotalSeconds}
    }catch{
        $coverage.Add((ConvertTo-WINetworkCoverage 'Process.ResourceSamples' 'Unavailable' 0 'Process sampling failed; no rate inferred.' 'ProviderFailure' @([string]$_.Exception.Message)))
        return [pscustomobject]@{Records=@();Coverage=$coverage.ToArray();CollectedAt=$start;SampleSeconds=$null}
    }
}

function ConvertTo-WIStableComparisonValue {
    param([AllowNull()][object]$Value,[int]$Depth=0)
    if($Depth -gt 12){return '[depth limit]'}
    if($null -eq $Value){return $null}
    if($Value -is [datetime] -or $Value -is [datetimeoffset]){return ([datetimeoffset]$Value).UtcDateTime.ToString('o')}
    if($Value -is [string] -or $Value -is [ValueType]){return $Value}
    if($Value -is [System.Collections.IEnumerable] -and $Value -isnot [System.Collections.IDictionary] -and $Value -isnot [pscustomobject]){
        $items=@(foreach($entry in $Value){ConvertTo-WIStableComparisonValue -Value $entry -Depth ($Depth+1)});return ,$items
    }
    $result=[ordered]@{}
    $keys=if($Value -is [System.Collections.IDictionary]){@($Value.Keys)}else{@($Value.PSObject.Properties.Name)}
    foreach($key in @($keys | Sort-Object)){
        if($key -in @('ObservedAt','CollectedAt','SampleAt','LastSeen','Diagnostics','EvidenceIds','QueryDurationMs','CreationDate')){continue}
        $result[$key]=ConvertTo-WIStableComparisonValue -Value (Get-WIProperty $Value $key $null) -Depth ($Depth+1)
    }
    return [pscustomobject]$result
}

function Get-WIComparisonKey {
    param([object]$Record)
    $kind=[string](Get-WIProperty $Record Kind '')
    if($kind -in @('Process','ProcessStart','ProcessResource')){
        $identity=Get-WIResourceIdentity $Record
        if(-not $identity){return $null}
        return $kind+'|'+$identity
    }
    $identity=[string](Get-WIProperty $Record Id '')
    if(-not $kind -or -not $identity){return $null}
    return $kind+'|'+$identity
}

function Get-WIComparisonScopeKey {
    param([AllowNull()][object]$Scope)
    if($null -eq $Scope){return $null}
    if($Scope -is [string]){return $Scope}
    if ((Get-WIProperty $Scope dataSource '') -eq 'ImportedSnapshot' -and -not (Get-WIProperty $Scope sourceScopeId '')) { return $null }
    $explicit=[string](Get-WIProperty $Scope ScopeId '')
    if($explicit){return $explicit}
    $normalized=[ordered]@{}
    foreach($name in @('View','Profile','Sources','Filter','ProjectRoots','Query','Kinds')){
        $value=Get-WIProperty $Scope $name $null
        if($null -ne $value){$normalized[$name]=ConvertTo-WIStableComparisonValue $value}
    }
    if($normalized.Count -eq 0){return $null}
    # Historical windows define the actual event population and are comparable
    # only when identical. Current inventory collection times do not define scope.
    $view=[string](Get-WIProperty $Scope View '')
    if($view -match 'History|Timeline|Repeated|TerminalHistory'){
        $normalized['StartUtc']=Get-WIProperty $Scope StartUtc $null
        $normalized['EndUtc']=Get-WIProperty $Scope EndUtc $null
    }
    return ([pscustomobject]$normalized | ConvertTo-Json -Depth 16 -Compress)
}

function Get-WIComparisonCoverageSource {
    param([object]$Record,[hashtable]$BeforeCoverage,[hashtable]$AfterCoverage)
    $source=[string](Get-WIProperty $Record Source '')
    if($BeforeCoverage.ContainsKey($source) -or $AfterCoverage.ContainsKey($source)){return $source}
    $kind=[string](Get-WIProperty $Record Kind '')
    $mapping=@{Process='Processes';Startup='Startup';Task='ScheduledTasks';Service='Services';Application='Applications';TCP='TCP';UDP='UDP';DNS='DNS';DoH='DoH';NetworkAdapter='Network.Adapters';NetworkInterface='Network.Interfaces';Route='Network.Routes';ProcessResource='Process.ResourceSamples'}
    if($mapping.ContainsKey($kind)){return $mapping[$kind]}
    $channel=[string](Get-WIProperty $Record Channel '')
    if($channel -eq 'Security' -or $source -match 'Security-Auditing'){return 'Security'}
    if($channel -match 'Sysmon' -or $source -match 'Sysmon'){return 'Sysmon'}
    if($channel -match 'TaskScheduler' -or $source -match 'TaskScheduler'){return 'TaskScheduler'}
    if($source -eq 'Service Control Manager'){return 'ServiceControlManager'}
    return $source
}

function Compare-WIInventory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Before,[Parameter(Mandatory)][object]$After)
    $changes=[System.Collections.Generic.List[object]]::new()
    $hostBefore=[string](Get-WIProperty $Before ComputerName '')
    $hostAfter=[string](Get-WIProperty $After ComputerName '')
    $scopeBefore=Get-WIProperty $Before Scope $null
    $scopeAfter=Get-WIProperty $After Scope $null
    $beforeAt=Get-WIProperty $Before CollectedAt $null;$afterAt=Get-WIProperty $After CollectedAt $null
    $scopeKeyBefore=Get-WIComparisonScopeKey $scopeBefore
    $scopeKeyAfter=Get-WIComparisonScopeKey $scopeAfter
    $comparable=$hostBefore -and $hostAfter -and $hostBefore -eq $hostAfter -and $scopeKeyBefore -and $scopeKeyBefore -eq $scopeKeyAfter
    if(-not $comparable){
        return [pscustomobject]@{Comparable=$false;Reason='Host identity or explicit collection scope is missing/different; additions and removals cannot be established.';Changes=@();Coverage=@();BeforeAt=$beforeAt;AfterAt=$afterAt}
    }
    $beforeCoverage=@{};$afterCoverage=@{}
    foreach($item in @(Get-WIProperty $Before Coverage @())){$beforeCoverage[[string](Get-WIProperty $item Source '')]=[string](Get-WIProperty $item Status 'Unavailable')}
    foreach($item in @(Get-WIProperty $After Coverage @())){$afterCoverage[[string](Get-WIProperty $item Source '')]=[string](Get-WIProperty $item Status 'Unavailable')}
    $beforeRecords=@{};$afterRecords=@{};$duplicates=@{}
    foreach($side in @('Before','After')){
        $snapshot=if($side -eq 'Before'){$Before}else{$After};$target=if($side -eq 'Before'){$beforeRecords}else{$afterRecords}
        foreach($record in @(Get-WIProperty $snapshot Records @())){
            $key=Get-WIComparisonKey $record
            $isProcess=(Get-WIProperty $record Kind '') -in @('Process','ProcessStart','ProcessResource')
            $bootMissing=$isProcess -and (-not [string](Get-WIProperty $Before BootId '') -or -not [string](Get-WIProperty $After BootId ''))
            if(-not $key -or $bootMissing){
                $changes.Add([pscustomobject]@{ChangeType='Incomparable';RecordId=(Get-WIProperty $record Id $null);Kind=(Get-WIProperty $record Kind $null);Name=(Get-WIProperty $record Name $null);Reason='Stable record/process creation identity is missing.';Confidence='Unknown';EvidenceIds=@();Before=$null;After=$null})
                continue
            }
            if($target.ContainsKey($key)){$duplicates[$key]=$true}else{$target[$key]=$record}
        }
    }
    foreach($key in @(@($beforeRecords.Keys)+@($afterRecords.Keys) | Sort-Object -Unique)){
        $old=if($beforeRecords.ContainsKey($key)){$beforeRecords[$key]}else{$null}
        $new=if($afterRecords.ContainsKey($key)){$afterRecords[$key]}else{$null}
        $chosen=if($new){$new}else{$old}
        $source=Get-WIComparisonCoverageSource -Record $chosen -BeforeCoverage $beforeCoverage -AfterCoverage $afterCoverage
        $coverageComplete=$beforeCoverage.ContainsKey($source) -and $afterCoverage.ContainsKey($source) -and $beforeCoverage[$source] -eq 'Complete' -and $afterCoverage[$source] -eq 'Complete'
        $change=$null;$reason='';$confidence='Unknown'
        if($duplicates.ContainsKey($key)){$change='Incomparable';$reason='Duplicate record identities require disambiguation.'}
        elseif(-not $coverageComplete){$change='Incomparable';$reason='Matching complete source coverage is absent; missing/changed data is not a proven removal or addition.'}
        elseif($null -eq $old){$change='Added';$reason='Present only in the later comparable snapshot; this does not identify the actor or cause.';$confidence='Confirmed'}
        elseif($null -eq $new){$change='Removed';$reason='Absent from the later complete comparable snapshot; a process may simply have exited.';$confidence='Confirmed'}
        else{
            $oldJson=ConvertTo-WIStableComparisonValue $old | ConvertTo-Json -Depth 16 -Compress
            $newJson=ConvertTo-WIStableComparisonValue $new | ConvertTo-Json -Depth 16 -Compress
            if($oldJson -ne $newJson){
                $oldProperties=if($old -is [System.Collections.IDictionary]){@($old.Keys)}else{@($old.PSObject.Properties.Name)}
                $newProperties=if($new -is [System.Collections.IDictionary]){@($new.Keys)}else{@($new.PSObject.Properties.Name)}
                $missingValue=$false
                foreach($property in @(@($oldProperties)+@($newProperties) | Sort-Object -Unique)){
                    if($property -in @('ObservedAt','CollectedAt','SampleAt','LastSeen','Diagnostics','EvidenceIds','QueryDurationMs','CreationDate')){continue}
                    $oldValue=Get-WIProperty $old $property $null;$newValue=Get-WIProperty $new $property $null
                    if(($null -eq $oldValue) -ne ($null -eq $newValue)){$missingValue=$true;break}
                }
                if($missingValue){$change='Incomparable';$reason='A formerly known property is unavailable (or newly available); no configuration change is inferred.'}
                else{$change='Modified';$reason='Observed serialized properties differ; masked/omitted values and causal attribution are outside comparison coverage.';$confidence='Confirmed'}
            }
        }
        if($change){$changes.Add([pscustomobject]@{ChangeType=$change;RecordId=(Get-WIProperty $chosen Id $key);Kind=(Get-WIProperty $chosen Kind '');Name=(Get-WIProperty $chosen Name '');Reason=$reason;Confidence=$confidence;EvidenceIds=@((Get-WIProperty $old Id ''),(Get-WIProperty $new Id '') | Where-Object {$_} | Sort-Object -Unique);Before=$old;After=$new})}
    }
    return [pscustomobject]@{Comparable=$true;Reason='Same host and explicit scope. Each change is also gated on complete source coverage; observations do not identify cause.';Changes=$changes.ToArray();Coverage=@((ConvertTo-WINetworkCoverage 'SnapshotComparison' $(if(@($changes.ToArray() | Where-Object {$_.ChangeType -eq 'Incomparable'}).Count){'Partial'}else{'Complete'}) $changes.Count 'Comparison of manually selected snapshots.'));BeforeAt=$beforeAt;AfterAt=$afterAt}
}

Export-ModuleMember -Function Get-WINetworkContext,Get-WIProcessResources,Compare-WIInventory,Get-WIComparisonScopeKey
