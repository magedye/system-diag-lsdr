#requires -Version 5.1
Set-StrictMode -Version Latest
foreach($name in @('InspectorCommon','InspectorRedaction','InspectorContracts','InspectorInventory','InspectorAnalysis','InspectorHistory','InspectorServiceAnalysis','InspectorProjects','InspectorNetwork')) {
    Import-Module (Join-Path $PSScriptRoot ($name+'.psm1')) -DisableNameChecking -ErrorAction Stop
}

function Get-WIHostContext {
    [CmdletBinding()]
    param()
    $boot=$null;$reason=$null
    if(Test-WIWindows) {
        try {$boot=([datetime](Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime).ToUniversalTime().ToString('o')}
        catch {$reason=Protect-WIText $_.Exception.Message}
    } else {$reason='Windows boot provider is unavailable on this platform.'}
    [pscustomobject]@{computerName=[Environment]::MachineName;bootId=$boot;bootEvidence='Win32_OperatingSystem.LastBootUpTime';bootGap=$reason;isAdministrator=(Test-WIAdministrator);powerShell=$PSVersionTable.PSVersion.ToString();platform=[Environment]::OSVersion.Platform.ToString()}
}

function Resolve-WIWindow {
    [CmdletBinding()]
    param([ValidateSet('Last5Minutes','Last30Minutes','LastHour','Last24Hours','Last7Days','Boot','Logon','Custom')][string]$Window='Last30Minutes',
        [Nullable[datetime]]$StartUtc=$null,[Nullable[datetime]]$EndUtc=$null,[object]$HostInfo=$null)
    $end=[datetime]::UtcNow;if($null -ne $EndUtc){$end=([datetime]$EndUtc).ToUniversalTime()}
    $start=$end.AddMinutes(-30);$gap=$null;$basis='Requested interval'
    switch($Window) {
        Last5Minutes {$start=$end.AddMinutes(-5)} Last30Minutes {$start=$end.AddMinutes(-30)} LastHour {$start=$end.AddHours(-1)}
        Last24Hours {$start=$end.AddHours(-24)} Last7Days {$start=$end.AddDays(-7)}
        Boot {if(Get-WIProperty $HostInfo bootId ''){$start=[datetime](Get-WIProperty $HostInfo bootId '')}else{$gap='BootTimeUnavailable';$basis='Last 30 minutes fallback; not since boot'}}
        Logon {$gap='CurrentInteractiveLogonNotEstablished';$basis='Last 30 minutes fallback; use a known logon timestamp with Custom. The oldest Explorer or last 4624 is not assumed to be the current logon.'}
        Custom {if($null -eq $StartUtc){throw 'Custom history requires StartUtc.'};$start=([datetime]$StartUtc).ToUniversalTime()}
    }
    if($null -ne $StartUtc -and $Window -ne 'Custom'){$start=([datetime]$StartUtc).ToUniversalTime()}
    if($start -ge $end){throw 'StartUtc must precede EndUtc.'}
    if(($end-$start).TotalDays -gt 31){throw 'A single bounded query may cover at most 31 days; split a larger investigation.'}
    [pscustomobject]@{StartUtc=$start;EndUtc=$end;Window=$Window;Basis=$basis;Gap=$gap}
}

function Get-WICommandInspection {
    [CmdletBinding()]
    param([string]$ScriptPath,[AllowNull()][object]$Record)
    $command=[string](Get-WIProperty $Record CommandLine '')
    if((Get-WIProperty $Record Kind '') -eq 'Task') {
        $command=(@(Get-WIProperty $Record Actions @()) | ForEach-Object {('"{0}" {1}' -f (Get-WIProperty $_ Execute ''),(Get-WIProperty $_ Arguments ''))}) -join "`n"
    }
    $source='Collected command';$payload=$command;$readStatus='Available'
    if($ScriptPath) {$payload=Read-WIScript -Path $ScriptPath;$source=$ScriptPath}
    if(-not $payload) {$readStatus='Unavailable'}
    $decoded=ConvertFrom-WIEncodedCommand -CommandLine $payload
    [pscustomobject]@{
        Source = if ($ScriptPath) { 'LocalScript' } else { $source }
        ReadStatus = $readStatus
        EncodedPayloadDetected = $decoded.Found
        DecodeSucceeded = $decoded.Success
        DecodedCharacterCount = if ($decoded.Success) { $decoded.Text.Length } else { $null }
        LastTaskResult = Get-WIProperty $Record LastTaskResult $null
        TaskDetails = Get-WIProperty $Record ExecutionDetails $null
        Executed = $false
        Warning = 'Command and script text is omitted from standard output.'
    }
}

function Get-WIInspectorResult {
    [CmdletBinding()]
    param(
        [ValidateSet('Dashboard','Scan','Search','Port','History','Projects','Readiness','Resources','Network','Compare','Watch','Inspect','Srum')][string]$View='Scan',
        [ValidateSet('Quick','Standard','Full','Deep','Custom')][string]$Profile='Quick',[string]$Query,[ValidateRange(1,65535)][int]$Port=1234,
        [ValidateSet('Processes','Startup','ScheduledTasks','Services','TCP','UDP','DNS','DoH','Applications')][string[]]$Sources = @(),
        [string[]]$ProjectRoots=@(),[string]$Window='Last30Minutes',[Nullable[datetime]]$StartUtc=$null,[Nullable[datetime]]$EndUtc=$null,
        [string]$SrumCsvPath,[ValidateSet('Unspecified','UTC')][string]$SrumTimeBasis='Unspecified',[string]$InputSnapshot,[string]$BeforePath,[string]$AfterPath,[string]$ProbeHost,[ValidateRange(1,65535)][int]$ProbePort=443,
        [ValidateRange(1,240)][int]$Seconds=2,[string]$RecordId,[string]$ScriptPath,
        [ValidateRange(100,10000)][int]$MaxEvents=2000,[switch]$IncludePowerShell,
        [string]$RunId=([guid]::NewGuid().ToString()),[string]$ExecutionId=([guid]::NewGuid().ToString())
    )
    $start=[datetime]::UtcNow
    if ($View -eq 'Srum') {
        Import-Module (Join-Path $PSScriptRoot 'InspectorSrum.psm1') -DisableNameChecking -ErrorAction Stop
        return Get-WISrumResult -Path $SrumCsvPath -TimeBasis $SrumTimeBasis -StartUtc $StartUtc -EndUtc $EndUtc -RunId $RunId -ExecutionId $ExecutionId
    }
    $ProgressPreference='SilentlyContinue'
    $hostInfo=Get-WIHostContext
    $range=Resolve-WIWindow -Window $Window -StartUtc $StartUtc -EndUtc $EndUtc -HostInfo $hostInfo
    $coverage=New-Object 'System.Collections.Generic.List[object]'
    $records=@();$relations=@();$projects=@();$groups=@();$repetitions=@();$terminals=@();$serviceRestarts=@();$network=@();$comparison=$null;$inspection=$null;$resources=$null
    $scopeText=$View+'|'+$Profile+'|'+$Query+'|'+$Port+'|'+(($ProjectRoots | Sort-Object)-join '|')
    if ($Sources.Count) {
        if ($View -notin @('Scan', 'Inspect') -or $InputSnapshot -or ($View -eq 'Inspect' -and -not $RecordId)) {
            throw 'Source selection is available for current discovery and exact-record inspection.'
        }
        $Sources = @($Sources | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object -Unique)
        $scopeText += '|Sources=' + ($Sources -join ',')
    }
    if($View -eq 'History'){$scopeText+='|'+$range.StartUtc.ToString('o')+'|'+$range.EndUtc.ToString('o')}
    $scopeId=Get-WIHash -Text $scopeText
    $queryInfo=[pscustomobject]@{view=$View;profile=$Profile;filterApplied=[bool]$Query;scopeId=$scopeId;startUtc=$range.StartUtc.ToString('o');endUtc=$range.EndUtc.ToString('o');window=$range.Window;windowBasis=$range.Basis;maxEvents=$MaxEvents;maxSeconds=if($Profile -in @('Full','Deep')){180}else{60};projectRootCount=$ProjectRoots.Count;onlineProbeRequested=[bool]$ProbeHost}
    if($range.Gap -and $View -eq 'History') {$coverage.Add([pscustomobject]@{Source='RequestedTimeWindow';Status='Partial';Count=0;Reason=$range.Gap;Message=$range.Basis})}
    if ($Sources.Count) { $queryInfo | Add-Member -NotePropertyName sources -NotePropertyValue @($Sources | Sort-Object -Unique) }
    $snapshot=$null
    if($InputSnapshot) {
        $snapshot=ConvertTo-WISnapshot -InputObject (Read-WIJsonDocument -Path $InputSnapshot)
        $hostInfo.computerName=[string](Get-WIProperty $snapshot ComputerName '')
        $hostInfo.bootId=Get-WIProperty $snapshot BootId $null
        $hostInfo.bootGap='Imported observation; current host is not the evidence source.'
        $sourceQuery=Get-WIProperty $snapshot Query (Get-WIProperty $snapshot Scope $null)
        if ($null -eq $sourceQuery) { $sourceQuery = Get-WIProperty $snapshot Scope $null }
        $sourceScope = Get-WIComparisonScopeKey -Scope $sourceQuery
        if ($sourceScope) {
            $sourceScopeId = Get-WIHash -Text $sourceScope
            $queryInfo | Add-Member -NotePropertyName sourceScopeId -NotePropertyValue $sourceScopeId
            $scopeText += '|ImportedScope=' + $sourceScopeId
            $queryInfo.scopeId = Get-WIHash -Text $scopeText
        }
        $queryInfo | Add-Member -NotePropertyName sourceCollectedAt -NotePropertyValue (Get-WIProperty $snapshot CollectedAt $null) -Force
        $queryInfo | Add-Member -NotePropertyName dataSource -NotePropertyValue 'ImportedSnapshot' -Force
        if($View -eq 'History' -and $null -eq $StartUtc -and $null -eq $EndUtc -and $Window -eq 'Last30Minutes'){
            $originalStart=Get-WIProperty $sourceQuery startUtc $null
            $originalEnd=Get-WIProperty $sourceQuery endUtc $null
            if($originalStart -and $originalEnd){
                $range=Resolve-WIWindow -Window Custom -StartUtc ([datetime]$originalStart) -EndUtc ([datetime]$originalEnd) -HostInfo $hostInfo
                $queryInfo.startUtc=$range.StartUtc.ToString('o');$queryInfo.endUtc=$range.EndUtc.ToString('o');$queryInfo.window='Custom';$queryInfo.windowBasis='Preserved imported historical query interval'
                $queryInfo.scopeId=Get-WIHash -Text ($scopeText+'|import|'+$queryInfo.startUtc+'|'+$queryInfo.endUtc)
            }else{
                $times=@($snapshot.Records | Where-Object {(Get-WIProperty $_ Kind '') -in @('ProcessStart','ProcessExit','ServiceEvent','TaskEvent','Logon')} | ForEach-Object {try{[datetime](Get-WIProperty $_ ObservedAt (Get-WIProperty $_ CreationDate ''))}catch { Write-Verbose 'A source timestamp could not be normalized.' }} | Sort-Object)
                if($times.Count){$range=Resolve-WIWindow -Window Custom -StartUtc $times[0] -EndUtc $times[-1].AddTicks(1) -HostInfo $hostInfo;$queryInfo.startUtc=$range.StartUtc.ToString('o');$queryInfo.endUtc=$range.EndUtc.ToString('o');$queryInfo.windowBasis='Bounds of imported records; original requested query was unavailable';$queryInfo.scopeId=Get-WIHash -Text ($scopeText+'|import|'+$queryInfo.startUtc+'|'+$queryInfo.endUtc)}
                $coverage.Add([pscustomobject]@{Source='ImportedQuery';Status='Partial';Count=0;Reason='OriginalQueryUnavailable';Message='The original historical query boundaries were not included; observed record bounds do not establish retention coverage.'})
            }
        }
        if (-not $sourceScope) { $queryInfo.scopeId = $null }
        $records=@($snapshot.Records)
        if(Get-WIProperty $snapshot WasRedacted $false){
            foreach($record in $records){foreach($field in @('CommandLine','ParentCommandLine','Arguments','CommandPattern')){$value=Get-WIProperty $record $field $null;if($value -is [string] -and $value -match '^\[(OMITTED|REDACTED|UNAVAILABLE)'){$record | Add-Member -NotePropertyName $field -NotePropertyValue $null -Force}}}
            $coverage.Add([pscustomobject]@{Source='ImportedRedaction';Status='Partial';Count=0;Reason='RawEvidenceOmitted';Message='The source report omits raw commands. Re-analysis cannot reconstruct exact command patterns or decode omitted payloads.'})
        }
        foreach($row in @(Get-WIProperty $snapshot Coverage @())){$coverage.Add($row)}
    }
    elseif($View -in @('Scan','Dashboard','Search','Projects','Port') -or ($View -eq 'Inspect' -and $RecordId)) {
        $sourceList=@($Sources);if($View -eq 'Port'){$sourceList=@('Processes','Services','TCP','UDP')}
        if ($View -eq 'Projects') { $sourceList = @('Processes') }
        $snapshot=Get-WISnapshot -Sources $sourceList -TaskDetailQuery $Query -TaskRecordId $RecordId -MaxRecords $(if($Profile -in @('Full','Deep')){50000}else{15000}) -MaxSeconds $queryInfo.maxSeconds
        $records=@($snapshot.Records)
        foreach($row in @($snapshot.Coverage)){$coverage.Add($row)}
        foreach($record in $records) {
            $record | Add-Member -NotePropertyName ComputerName -NotePropertyValue $hostInfo.computerName -Force
            $record | Add-Member -NotePropertyName BootId -NotePropertyValue $hostInfo.bootId -Force
            if((Get-WIProperty $record Kind '') -eq 'Process') {
                $key=Get-WIProcessKey -ProcessId ([int]$record.ProcessId) -CreationDate (Get-WIProperty $record CreationDate $null) -ComputerName $hostInfo.computerName -BootId $hostInfo.bootId
                $record | Add-Member -NotePropertyName ProcessKey -NotePropertyValue $key -Force
                $record | Add-Member -NotePropertyName ComputerName -NotePropertyValue $hostInfo.computerName -Force
                $record | Add-Member -NotePropertyName BootId -NotePropertyValue $hostInfo.bootId -Force
            }
        }
    }
    if($View -eq 'Readiness') {
        foreach($row in @(Get-WITelemetryReadiness -StartUtc $range.StartUtc -EndUtc $range.EndUtc)){$coverage.Add($row)}
        $policies=@();if(Test-WIWindows){$policies=@(Get-ExecutionPolicy -List | Select-Object Scope,ExecutionPolicy)}
        $records=@([pscustomobject]@{Kind='Capability';Id='LocalExecutionPolicy';Name='Execution policy';Source='Get-ExecutionPolicy';ObservedAt=[datetime]::UtcNow.ToString('o');Policies=$policies;Changed=$false},[pscustomobject]@{Kind='Capability';Id='HistoryLimits';Name='Historical evidence';Source='Inspector';ObservedAt=[datetime]::UtcNow.ToString('o');Detail='Existing logs only. No audit policy is enabled automatically. A denied channel does not establish whether process auditing was enabled.'})
    }
    elseif($View -eq 'History' -and -not $InputSnapshot) {
        $history=Get-WIProcessHistory -StartUtc $range.StartUtc -EndUtc $range.EndUtc -MaxEvents $MaxEvents -MaxSeconds $queryInfo.maxSeconds -IncludePowerShell:$IncludePowerShell
        $records=@($history.Records);foreach($row in @($history.Coverage)){$coverage.Add($row)}
    }
    elseif($View -eq 'Network') {
        $context=Get-WINetworkContext -ProbeHost $ProbeHost -ProbePort $ProbePort
        $records=@($context.Records);$network=$records;foreach($row in @($context.Coverage)){$coverage.Add($row)}
    }
    elseif($View -eq 'Resources') {
        $resources=Get-WIProcessResources -Seconds ([Math]::Min($Seconds,30))
        $records=@($resources.Records);foreach($row in @($resources.Coverage)){$coverage.Add($row)}
    }
    elseif($View -eq 'Watch') {
        $records=@(Watch-WIProcess -Seconds $Seconds)
        $coverage.Add([pscustomobject]@{Source='Win32_ProcessStartTrace';Status='Partial';Count=$records.Count;Message='Only future events during this on-demand window. Command lines and exited process details can be unavailable. No persistent subscription is retained.';Reason='OnDemandObservationOnly'})
    }
    elseif($View -eq 'Compare') {
        if(-not $BeforePath -or -not $AfterPath){throw 'Compare requires BeforePath and AfterPath.'}
        $before=ConvertTo-WISnapshot -InputObject (Read-WIJsonDocument -Path $BeforePath)
        $after=ConvertTo-WISnapshot -InputObject (Read-WIJsonDocument -Path $AfterPath)
        $comparison=Compare-WIInventory -Before $before -After $after
        foreach($row in @($comparison.Coverage)){$coverage.Add($row)}
        $hostInfo.computerName=[string](Get-WIProperty $after ComputerName '')
        $hostInfo.bootId=Get-WIProperty $after BootId $null
        if(-not $comparison.Comparable){$coverage.Add([pscustomobject]@{Source='SnapshotComparison';Status='Partial';Count=0;Reason='Incomparable';Message=$comparison.Reason})}
    }
    if($View -eq 'Inspect') {
        $selected=$null
        if($RecordId){$matches=@($records | Where-Object { (Get-WIProperty $_ Id '') -ceq $RecordId });if($matches.Count -ne 1){throw 'The exact record is unavailable or ambiguous; refresh before inspecting.'};$selected=$matches[0]}
        if(-not $ScriptPath -and -not $selected){throw 'Inspect requires ScriptPath or an exact RecordId.'}
        $inspection=Get-WICommandInspection -ScriptPath $ScriptPath -Record $selected
        $records=@();if($null -ne $selected){$records=@($selected)}
    }
    $analysisRecords=@($records)
    $contextRecords=@()
    if($View -eq 'Search' -and -not $Query){throw 'Search requires Query.'}
    if($Query -and $View -ne 'Compare') {
        $records=@(Find-WIRecords -Snapshot ([pscustomobject]@{Records=$records}) -Query $Query)
    }
    if($View -eq 'Port') {
        $portRows=@($records | Where-Object {(Get-WIProperty $_ Kind '') -in @('TCP','UDP') -and (Get-WIProperty $_ LocalPort 0) -eq $Port})
        $ownerIds=@($portRows | ForEach-Object {Get-WIProperty $_ OwningProcess -1} | Select-Object -Unique)
        $records=@($records | Where-Object {$_.Id -in @($portRows | ForEach-Object {$_.Id}) -or ((Get-WIProperty $_ Kind '') -in @('Process','Service') -and (Get-WIProperty $_ ProcessId -1) -in $ownerIds)})
    }
    if($records.Count -gt 0 -and $View -in @('Scan','Dashboard','Search','Projects','History','Port')) {
        $allRelations=@(Get-WIHistoricalTree -Records $analysisRecords)
        $keys=@{};$byKey=@{};$selected=@{}
        $selectionIds = @{}
        foreach ($selectedRecord in $records) { $selectionIds[[string]$selectedRecord.Id] = $true }
        foreach($record in $analysisRecords) {
            if((Get-WIProperty $record Kind '') -notin @('Process','ProcessStart','ProcessStartEvent')){continue}
            $key=Get-WIProcessKey -ProcessId (Get-WIProperty $record ProcessId $null) -CreationDate (Get-WIProperty $record CreationDate $null) -ComputerName ([string](Get-WIProperty $record ComputerName '')) -BootId ([string](Get-WIProperty $record BootId '')) -ProcessGuid (Get-WIProperty $record ProcessGuid $null)
            if(-not $key){$key=[string](Get-WIProperty $record Id '')}
            $byKey[$key]=$record
            if($selectionIds.ContainsKey([string]$record.Id)){$keys[$key]=$true;$selected[$key]=$true}
        }
        for($depth=0;$depth -lt 32;$depth++){
            $changed=$false
            foreach($edge in $allRelations){
                if($keys.ContainsKey([string]$edge.ChildId) -and $edge.ParentId -and $edge.Confidence -in @('Confirmed','Probable') -and -not $keys.ContainsKey([string]$edge.ParentId)){$keys[[string]$edge.ParentId]=$true;$changed=$true}
            }
            if(-not $changed){break}
        }
        $contextRecords=@(foreach($key in $keys.Keys){if(-not $selected.ContainsKey($key) -and $byKey.ContainsKey($key)){$byKey[$key]}})
        $relations=@($allRelations | Where-Object {$keys.ContainsKey([string]$_.ChildId)})
        $visibleRecords=@($records)+@($contextRecords)
        $allProjects=@(Get-WIProjectAttribution -Records $analysisRecords -ProjectRoots $ProjectRoots)
        $visibleIds=@($visibleRecords | ForEach-Object {$_.Id})
        $projects=@($allProjects | Where-Object {(Get-WIProperty $_ RecordId '') -in $visibleIds})
        $groups=@(Get-WIApplicationGroups -Records $visibleRecords -Attributions $projects)
        if($View -eq 'History') {$repetitions=@(Get-WIRepeatedExecution -Records $records -StartUtc $range.StartUtc -EndUtc $range.EndUtc);$serviceRestarts=@(Get-WIServiceRestartAnalysis -Records $records)}
        $terminals=@(Get-WITerminalInvestigation -Records $visibleRecords -Relationships $relations)
    }
    if($View -eq 'Port'){
        foreach($endpoint in @($records | Where-Object {(Get-WIProperty $_ Kind '') -in @('TCP','UDP')})){
            $owners=@($records | Where-Object {(Get-WIProperty $_ Kind '') -eq 'Process' -and (Get-WIProperty $_ ProcessId -1) -eq (Get-WIProperty $endpoint OwningProcess -2)})
            $owner=$null;$confidence='Unknown';$reason='Endpoint PID was recorded, but a unique process instance was not established.'
            if($owners.Count -eq 1){try{if([datetimeoffset]$owners[0].CreationDate -le [datetimeoffset]$endpoint.ObservedAt){$owner=$owners[0];$confidence='Probable';$reason='Endpoint PID matches a process created before observation. Collection is sequential; reuse during collection remains possible.'}}catch { Write-Verbose 'A source timestamp could not be normalized.' }}
            $relations += [pscustomobject]@{Relation='EndpointOwnerCandidate';EndpointId=$endpoint.Id;RecordId=if($owner){$owner.Id}else{$null};ProcessId=(Get-WIProperty $endpoint OwningProcess $null);Confidence=$confidence;Reason=$reason;EvidenceIds=@($endpoint.Id)+@(if($owner){$owner.Id});ActionEligible=$false}
        }
    }
    $evidence=@((@($records)+@($contextRecords)) | ForEach-Object {ConvertTo-WIEvidence -Record $_})
    $findings=New-Object 'System.Collections.Generic.List[object]'
    foreach($gap in $coverage) {
        if((Get-WIProperty $gap Status '') -ne 'Complete'){
            $findings.Add((ConvertTo-WIFinding -RuleId 'Inspector.EvidenceGap' -TargetKey ([string](Get-WIProperty $gap Source 'Unknown')) -Title 'Evidence coverage is limited' -Summary ([string](Get-WIProperty $gap Message 'Unavailable evidence')) -Status Inconclusive))
        }
    }
    if($records.Count -gt 0 -and $View -notin @('Readiness','Compare','Resources','Network')) {
        $evidenceByTarget = @{}
        foreach ($item in $evidence) {
            $key = $item.targetKey
            if (-not $evidenceByTarget.ContainsKey($key)) { $evidenceByTarget[$key] = [Collections.Generic.List[object]]::new() }
            $evidenceByTarget[$key].Add($item)
        }
        foreach($diagnostic in @(Get-WIDiagnostics -Snapshot ([pscustomobject]@{Records=$records;Coverage=@()}))) {
            $target=[string](Get-WIProperty $diagnostic RecordId 'Host');if(-not $target){$target='Host'}
            $sourceEvidence=if($evidenceByTarget.ContainsKey($target)){ $evidenceByTarget[$target].ToArray() }
            $findings.Add((ConvertTo-WIFinding -RuleId ('Inspector.'+$diagnostic.Code) -TargetKey $target -Title $diagnostic.Title -Summary $diagnostic.Detail -Evidence @($sourceEvidence) -Status Finding -Severity $(if($diagnostic.Severity -eq 'Warning'){'Low'}else{'Informational'}) -Confidence Medium))
        }
    }
    foreach($repeat in $repetitions) {
        $count=Get-WIProperty $repeat ExecutionCount (Get-WIProperty $repeat Count 0)
        if([int]$count -ge 3) {
            $findings.Add((ConvertTo-WIFinding -RuleId 'Inspector.RepeatedExecution' -TargetKey ([string](Get-WIProperty $repeat Id 'Pattern')) -Title 'Repeated execution was observed' -Summary 'The measured time window contains repeated executions. Repetition alone does not establish a malfunction, continued activity, a successful service restart or the root cause.' -Status Inconclusive -Confidence Medium))
        }
    }
    $metrics=@([pscustomobject]@{metricId='inspector.returned.records';name='Returned records';value=$records.Count;unit='Count';aggregation='Count';targetKey='Query';dataQuality=if($coverage.Count -gt 0 -and @($coverage | Where-Object {$_.Status -ne 'Complete'}).Count -gt 0){'Partial'}else{'Complete'};sensitivity='Low'})
    $dashboard=[pscustomobject]@{
        records=$records.Count;processes=@($records | Where-Object {(Get-WIProperty $_ Kind '') -eq 'Process'}).Count
        projectAssignments=@($projects | Where-Object {(Get-WIProperty $_ Attribution '') -in @('Direct','ScopedInheritance')}).Count
        uncertainAssignments=@($projects | Where-Object {(Get-WIProperty $_ Attribution '') -notin @('Direct','ScopedInheritance')}).Count
        reviewItems=$findings.Count;coverageGaps=@($coverage | Where-Object {$_.Status -ne 'Complete'}).Count
        groups=@($groups);resourceMeaning='Working sets may share pages; cumulative CPU time is not current CPU percentage. Use the explicit Resources view for interval samples.'
    }
    $data=[pscustomobject][ordered]@{records=@($records);contextRecords=@($contextRecords);relationships=@($relations);projects=@($projects);applications=@($groups);repetitions=@($repetitions);serviceRestarts=@($serviceRestarts);terminals=@($terminals);network=@($network);comparison=$comparison;inspection=$inspection;resources=$resources;dashboard=$dashboard}
    ConvertTo-WIResult -View $View -Data $data -Coverage $coverage.ToArray() -Findings $findings.ToArray() -Metrics $metrics -Evidence $evidence -Query $queryInfo -HostInfo $hostInfo -RunId $RunId -ExecutionId $ExecutionId -StartedAtUtc $start
}
Export-ModuleMember -Function @('Get-WIInspectorResult','Get-WIHostContext','Resolve-WIWindow','Get-WICommandInspection')
