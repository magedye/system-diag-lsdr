#requires -Version 5.1
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'InspectorCommon.psm1') -ErrorAction Stop

function ConvertTo-WIServiceTime {
    param([object]$Record)
    $value=Get-WIProperty $Record ObservedAt (Get-WIProperty $Record CreationDate)
    if ($null -eq $value -or [string]::IsNullOrWhiteSpace([string]$value)) { return $null }
    if ($value -is [DateTime]) { if ($value.Kind -eq [DateTimeKind]::Unspecified) { return [DateTime]::SpecifyKind($value,[DateTimeKind]::Utc) }; return $value.ToUniversalTime() }
    try { return [DateTime]::Parse([string]$value,[Globalization.CultureInfo]::InvariantCulture,([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal)) }
    catch { return $null }
}

function Get-WIServiceEvidenceIds {
    param([object]$Record)
    $ids=@(Get-WIProperty $Record EvidenceIds @())
    if ($ids.Count -eq 0) { $id=[string](Get-WIProperty $Record Id ''); if ($id) { $ids=@($id) } }
    return @($ids | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique)
}

function Get-WIServiceScope {
    param([object]$Record)
    return (([string](Get-WIProperty $Record ComputerName '')).ToLowerInvariant()+'|'+([string](Get-WIProperty $Record BootId '')).ToLowerInvariant())
}

function Get-WINetRestartTokens {
    param([object]$Record)
    $image=[string](Get-WIProperty $Record Path (Get-WIProperty $Record Name ''))
    if (($image -split '[\\/]')[-1] -ine 'cmd.exe') { return @() }
    $command=[string](Get-WIProperty $Record CommandLine '')
    if (-not $command -or $command.Length -gt 32768) { return @() }
    # Accept the normal cmd /c or /k wrapper only. Strings inside PowerShell,
    # echo, scripts or arbitrary process arguments are not execution evidence.
    $wrapper=[regex]::Match($command,'(?is)^(?:"[^"\r\n]*cmd\.exe"|\S*cmd\.exe|cmd)(?:\s+/(?:d|s|q|a|u|e:(?:on|off)|v:(?:on|off)))*\s+/(?:c|k)\s+(?<body>.+)$')
    if (-not $wrapper.Success) { return @() }
    $body=$wrapper.Groups['body'].Value.Trim()
    if ($body.Length -ge 2 -and $body[0] -eq '"' -and $body[$body.Length-1] -eq '"') { $body=$body.Substring(1,$body.Length-2).Trim() }
    # Expansions, escaping, pipes and redirections require a real shell parser.
    # They are intentionally not guessed by this bounded literal recognizer.
    if ($body -match '[%!^|<>\r\n]') { return @() }
    $segments=New-Object 'Collections.Generic.List[string]'
    $buffer=New-Object Text.StringBuilder
    $quoted=$false
    for($index=0;$index -lt $body.Length;$index++) {
        $character=$body[$index]
        if ($character -eq '"') { $quoted=-not $quoted; $null=$buffer.Append($character); continue }
        if ($character -eq '&' -and -not $quoted) {
            $segments.Add($buffer.ToString().Trim()); $null=$buffer.Clear()
            if ($index+1 -lt $body.Length -and $body[$index+1] -eq '&') { $index++ }
        } else { $null=$buffer.Append($character) }
    }
    if ($quoted) { return @() }
    $segments.Add($buffer.ToString().Trim())
    $operations=New-Object 'Collections.Generic.List[object]'
    foreach($segment in $segments) {
        $match=[regex]::Match($segment,'(?i)^(?:"(?<exe>[^"]+)"|(?<exe>\S+))\s+(?<verb>stop|start)\s+(?:"(?<service>[^"\r\n]+)"|(?<service>[^\s"&]+))(?:\s+/(?:y|yes))?\s*$')
        if (-not $match.Success -or (($match.Groups['exe'].Value -split '[\\/]')[-1] -notin @('net','net.exe'))) { $operations.Add($null); continue }
        $token=$match.Groups['service'].Value.Trim()
        if (-not $token -or $token.Length -gt 256 -or $token[0] -eq '/') { $operations.Add($null); continue }
        $operations.Add([PSCustomObject]@{Verb=$match.Groups['verb'].Value;Token=$token})
    }
    $targets=New-Object 'Collections.Generic.List[string]'
    for($index=0;$index+1 -lt $operations.Count;$index++) {
        $stop=$operations[$index];$start=$operations[$index+1]
        if ($null -ne $stop -and $null -ne $start -and $stop.Verb -ieq 'stop' -and $start.Verb -ieq 'start' -and $stop.Token -ieq $start.Token) { $targets.Add($stop.Token) }
    }
    # A process command can contain several pairs; each target is counted once
    # per observed process launch, not as proof that all pairs completed.
    return @($targets.ToArray() | Sort-Object -Unique)
}

function Get-WIServiceObservationSummary {
    param([object[]]$Records)
    $times=@($Records | ForEach-Object { $time=ConvertTo-WIServiceTime $_; if ($null -ne $time) { $time } } | Sort-Object)
    $intervals=New-Object 'Collections.Generic.List[double]'
    for($index=1;$index -lt $times.Count;$index++) { $intervals.Add(($times[$index]-$times[$index-1]).TotalSeconds) }
    return [PSCustomObject]@{
        Count=@($Records).Count;TimestampedCount=$times.Count
        FirstSeen=if($times.Count){$times[0].ToString('o')}else{$null}
        LastSeen=if($times.Count){$times[$times.Count-1].ToString('o')}else{$null}
        AverageIntervalSeconds=if($intervals.Count){($intervals|Measure-Object -Average).Average}else{$null}
        MinimumIntervalSeconds=if($intervals.Count){($intervals|Measure-Object -Minimum).Minimum}else{$null}
        MaximumIntervalSeconds=if($intervals.Count){($intervals|Measure-Object -Maximum).Maximum}else{$null}
        EvidenceIds=@($Records|ForEach-Object {Get-WIServiceEvidenceIds $_}|Sort-Object -Unique)
    }
}

function Get-WIServiceRestartAnalysis {
    <#
    .SYNOPSIS
        Separates recorded restart requests, service failures and state changes.
    .DESCRIPTION
        Pure analysis of supplied normalized history and optional current Service
        records. No collectors, commands, file reads or service changes occur.
        Counts describe the supplied observations only. They do not establish
        successful restart effects, continuous activity or the root cause.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Records=@())
    if ($Records.Count -gt 100000) { throw 'Service analysis accepts at most 100000 normalized records.' }
    $services=@($Records|Where-Object {(Get-WIProperty $_ Kind '') -eq 'Service'})
    $serviceNames=@{};$displayNames=@{};$paths=@{}
    foreach($service in $services) {
        $scope=Get-WIServiceScope $service
        $name=[string](Get-WIProperty $service ServiceName (Get-WIProperty $service Name ''))
        if (-not $name) { continue }
        $nameKey=$scope+'|'+$name.ToLowerInvariant()
        if (-not $serviceNames.ContainsKey($nameKey)) {$serviceNames[$nameKey]=New-Object 'Collections.Generic.List[object]'}
        $serviceNames[$nameKey].Add($service)
        $display=[string](Get-WIProperty $service DisplayName '')
        if ($display) {
            $displayKey=$scope+'|'+$display.ToLowerInvariant()
            if (-not $displayNames.ContainsKey($displayKey)) {$displayNames[$displayKey]=New-Object 'Collections.Generic.List[object]'}
            $displayNames[$displayKey].Add($service)
        }
        $path=[string](Get-WIProperty $service ExecutablePath (Get-WIProperty $service Path ''))
        if ($path -and $path -match '^(?:[A-Za-z]:[\\/]|/).+\.exe$' -and $path -notmatch '["%\r\n]') {
            $pathKey=$scope+'|'+$path.Replace('/','\').ToLowerInvariant()
            if (-not $paths.ContainsKey($pathKey)) {$paths[$pathKey]=New-Object 'Collections.Generic.List[object]'}
            $paths[$pathKey].Add($service)
        }
    }
    $groups=@{};$seen=@{};$serial=0
    foreach($record in $Records) {
        $kind=[string](Get-WIProperty $record Kind '')
        if ($kind -notin @('ServiceEvent','ProcessStart')) { continue }
        $serial++
        $scope=Get-WIServiceScope $record
        $id=[string](Get-WIProperty $record Id '')
        if ($id) { $dedup=$scope+'|'+$kind+'|'+$id; if($seen.ContainsKey($dedup)){continue};$seen[$dedup]=$true }
        $observations=New-Object 'Collections.Generic.List[object]'
        if ($kind -eq 'ServiceEvent') {
            $eventCode=0
            if (-not [int]::TryParse([string](Get-WIProperty $record SourceEventId ''),[ref]$eventCode) -or $eventCode -notin @(7031,7034,7036)) { continue }
            $token=[string](Get-WIProperty $record ServiceName '')
            $identity='ServiceName'
            if (-not $token) { $token=[string](Get-WIProperty $record ServiceDisplayName (Get-WIProperty $record Name ''));$identity='ServiceDisplayName' }
            if (-not $token) { continue }
            $observations.Add([PSCustomObject]@{Token=$token;Identity=$identity;Type=if($eventCode -eq 7036){'StateChange'}else{'Failure'};Mapping=$null})
        } else {
            foreach($token in @(Get-WINetRestartTokens $record)) { $observations.Add([PSCustomObject]@{Token=$token;Identity='LiteralServiceToken';Type='Request';Mapping=$null}) }
            $path=[string](Get-WIProperty $record Path '')
            $leaf=($path -split '[\\/]')[-1]
            $pathKey=$scope+'|'+$path.Replace('/','\').ToLowerInvariant()
            if ($path -and $leaf -notin @('svchost.exe','services.exe','explorer.exe','cmd.exe','powershell.exe','pwsh.exe','rundll32.exe','dllhost.exe','wscript.exe','cscript.exe') -and $paths.ContainsKey($pathKey) -and $paths[$pathKey].Count -eq 1) {
                $service=$paths[$pathKey][0]
                $observations.Add([PSCustomObject]@{Token=[string](Get-WIProperty $service ServiceName (Get-WIProperty $service Name ''));Identity='ServiceName';Type='ExecutableStart';Mapping=$service})
            }
        }
        foreach($observation in $observations) {
            $token=$observation.Token;$identity=$observation.Identity;$mappedService=$observation.Mapping
            $confidence=if($identity -eq 'LiteralServiceToken'){'Unknown'}elseif($observation.Type -eq 'ExecutableStart'){'Inferred'}else{'Confirmed'}
            $lookup=$scope+'|'+$token.ToLowerInvariant()
            if ($identity -ne 'ServiceDisplayName' -and $serviceNames.ContainsKey($lookup) -and $serviceNames[$lookup].Count -eq 1) {$mappedService=$serviceNames[$lookup][0];$identity='ServiceName';if($observation.Type -ne 'ExecutableStart'){$confidence='Confirmed'}}
            elseif ($identity -ne 'ServiceName' -and $displayNames.ContainsKey($lookup) -and $displayNames[$lookup].Count -eq 1) {$mappedService=$displayNames[$lookup][0];$token=[string](Get-WIProperty $mappedService ServiceName (Get-WIProperty $mappedService Name ''));$identity='ServiceName';$confidence='Probable'}
            # Missing host identity cannot justify pooling unrelated records.
            $safeScope=if([string]::IsNullOrWhiteSpace([string](Get-WIProperty $record ComputerName ''))){$scope+'|UnknownHostRecord:'+$(if($id){$id}else{$serial})}else{$scope}
            $key=$safeScope+'|'+$identity+'|'+$token.ToLowerInvariant()
            if (-not $groups.ContainsKey($key)) {
                $groups[$key]=[PSCustomObject]@{Token=$token;Identity=$identity;ComputerName=Get-WIProperty $record ComputerName;BootId=Get-WIProperty $record BootId;Confidence=$confidence;Mapping=$mappedService;Requests=(New-Object 'Collections.Generic.List[object]');Failures=(New-Object 'Collections.Generic.List[object]');States=(New-Object 'Collections.Generic.List[object]');Starts=(New-Object 'Collections.Generic.List[object]')}
            }
            $group=$groups[$key]
            if($null -ne $mappedService){$group.Mapping=$mappedService}
            if($confidence -eq 'Probable' -and $group.Confidence -eq 'Confirmed'){$group.Confidence='Probable'}
            switch($observation.Type){'Request'{$group.Requests.Add($record)} 'Failure'{$group.Failures.Add($record)} 'StateChange'{$group.States.Add($record)} 'ExecutableStart'{$group.Starts.Add($record)}}
        }
    }
    foreach($key in @($groups.Keys|Sort-Object)) {
        $group=$groups[$key]
        $requests=Get-WIServiceObservationSummary -Records $group.Requests.ToArray()
        $failures=Get-WIServiceObservationSummary -Records $group.Failures.ToArray()
        $allRecords=@($group.Requests.ToArray())+@($group.Failures.ToArray())+@($group.States.ToArray())+@($group.Starts.ToArray())
        $all=Get-WIServiceObservationSummary -Records $allRecords
        $patterns=@();if($requests.Count -gt 1){$patterns+='RepeatedRestartRequests'}elseif($requests.Count -eq 1){$patterns+='RestartRequest'};if($failures.Count -gt 1){$patterns+='RepeatedFailureEvents'}elseif($failures.Count -eq 1){$patterns+='FailureEvent'}
        $mappingEvidence=if($null -ne $group.Mapping){@(Get-WIServiceEvidenceIds $group.Mapping)}else{@()}
        [PSCustomObject]@{
            Id='ServiceAnalysis:'+(Get-WIHash -Text $key);Name=$group.Token;TargetIdentity=$group.Identity
            ServiceName=if($group.Identity -eq 'ServiceName'){$group.Token}else{$null}
            ComputerName=$group.ComputerName;BootId=$group.BootId
            RestartRequestCount=$requests.Count;FailureEventCount=$failures.Count;StateChangeEventCount=$group.States.Count
            ExecutableStartObservationCount=if($group.Starts.Count){$group.Starts.Count}else{$null}
            FirstSeen=$all.FirstSeen;LastSeen=$all.LastSeen;RestartRequests=$requests;FailureEvents=$failures
            StateChanges=@($group.States.ToArray()|ForEach-Object {[PSCustomObject]@{ObservedAt=Get-WIProperty $_ ObservedAt;ReportedState=Get-WIProperty $_ ServiceState;SourceEventId=Get-WIProperty $_ SourceEventId;EvidenceIds=@(Get-WIServiceEvidenceIds $_)}})
            ExecutableMapping=[PSCustomObject]@{Confidence=if($group.Starts.Count){'Inferred'}else{'Unknown'};Reason=if($group.Starts.Count){'An observed executable path exactly matches one supplied current service path; historical service ownership and a successful restart remain unproved.'}else{'No unique service executable mapping was established from the supplied records.'};EvidenceIds=$mappingEvidence}
            BehaviorPatterns=$patterns;ActualRestartCount=$null;Outcome='NotEstablished';Continuity='NotEstablished';RootCause='Undetermined'
            Confidence=$group.Confidence;Reason='Counts describe supplied recorded observations. A stop/start command requests a restart; failure events record unexpected terminations. Localized state labels are retained without English-only interpretation. Absence of a corresponding event proves neither success nor failure.'
            EvidenceIds=@(@($all.EvidenceIds)+@($mappingEvidence)|Sort-Object -Unique)
        }
    }
}

Export-ModuleMember -Function Get-WIServiceRestartAnalysis
