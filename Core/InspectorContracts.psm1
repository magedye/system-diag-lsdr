#requires -Version 5.1
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'Contracts.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'InspectorCommon.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'InspectorRedaction.psm1') -DisableNameChecking

$script:WIValidMetricAggregations = [Collections.Generic.HashSet[string]]::new([string[]]@('Instant', 'Average', 'Maximum', 'Minimum', 'P95', 'Count', 'State'), [StringComparer]::Ordinal)
$script:WIValidDataQualities = [Collections.Generic.HashSet[string]]::new([string[]]@('Complete', 'Partial', 'Unavailable', 'Unsupported'), [StringComparer]::Ordinal)
$script:WIValidEvidenceTypes = [Collections.Generic.HashSet[string]]::new([string[]]@('Metric', 'EventLog', 'Process', 'Service', 'File', 'Registry', 'Network', 'Update', 'SecuritySetting', 'UserObservation'), [StringComparer]::Ordinal)
$script:WIValidSensitivities = [Collections.Generic.HashSet[string]]::new([string[]]@('Low', 'Moderate', 'Sensitive'), [StringComparer]::Ordinal)
$script:WIMetricRequired = @('metricId', 'name', 'value', 'unit', 'aggregation', 'targetKey', 'dataQuality')
$script:WIMetricAllowed = [Collections.Generic.HashSet[string]]::new([string[]]@('metricId', 'name', 'value', 'unit', 'aggregation', 'targetKey', 'dataQuality', 'sampleStartUtc', 'sampleEndUtc', 'referenceRange', 'sensitivity', 'extensions'), [StringComparer]::Ordinal)
$script:WIEvidenceRequired = @('evidenceType', 'source', 'targetKey', 'label', 'summary', 'sensitivity')
$script:WIEvidenceAllowed = [Collections.Generic.HashSet[string]]::new([string[]]@('evidenceType', 'source', 'targetKey', 'label', 'summary', 'sensitivity', 'observedAtUtc', 'sampleStartUtc', 'sampleEndUtc', 'value', 'unit', 'sourceEventId', 'sourceIdentifier', 'extensions'), [StringComparer]::Ordinal)
$script:WIMetricStrings = @('metricId', 'name', 'unit', 'targetKey')
$script:WIEvidenceStrings = @('source', 'targetKey', 'label', 'summary')

function ConvertTo-WIEvidence {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Record)
    $props = $Record.PSObject.Properties
    $kind = if ($null -ne $props['Kind'] -and $null -ne $props['Kind'].Value) { [string]$props['Kind'].Value } else { 'Unknown' }
    $type = switch -Regex ($kind) {
        'Process' { 'Process'; break }
        'Event|Logon' { 'EventLog'; break }
        'Service' { 'Service'; break }
        'TCP|UDP|DNS|DoH|Route|Adapter|Network|InterfaceCounters|Telemetry' { 'Network'; break }
        'Startup' { 'Registry'; break }
        default { 'File' }
    }
    $eventProp = $props['SourceEventId']
    $eventNumber = if ($null -ne $eventProp) { $eventProp.Value } else { $null }
    $observedProp = $props['ObservedAt']
    $observed = if ($null -ne $observedProp -and $null -ne $observedProp.Value) { [string]$observedProp.Value } else { '' }
    $time = $null
    if ($observed) {
        $parsedTime = [datetimeoffset]::MinValue
        if ([datetimeoffset]::TryParse($observed, [ref]$parsedTime)) { $time = $parsedTime.ToUniversalTime().ToString('o') }
    }
    $idProp = $props['Id']
    $targetId = if ($null -ne $idProp -and $null -ne $idProp.Value) { [string]$idProp.Value } else { 'Unknown' }
    $sourceProp = $props['Source']
    $sourceName = if ($null -ne $sourceProp -and $null -ne $sourceProp.Value) { [string]$sourceProp.Value } else { 'Inspector' }
    $nameProp = $props['Name']
    $recordName = if ($null -ne $nameProp -and $null -ne $nameProp.Value) { [string]$nameProp.Value } else { '' }
    $sourceRecId = if ($null -ne $props['SourceRecordId']) { $props['SourceRecordId'].Value } else { $null }
    $sourceRecs = if ($null -ne $props['SourceRecords'] -and $null -ne $props['SourceRecords'].Value) { @($props['SourceRecords'].Value) } else { @() }

    $baseEvidence = [pscustomobject][ordered]@{
        evidenceType = $type; source = $sourceName; observedAtUtc = $time
        targetKey = $targetId; label = $kind
        summary = ('{0}: {1}' -f $kind, $recordName)
        sensitivity = 'Moderate'; sourceEventId = if ($null -eq $eventNumber) { $null } else { [int]$eventNumber }
        sourceIdentifier = $targetId
        extensions = [pscustomobject]@{ recordKind = $kind; sourceRecordId = $sourceRecId; sourceRecords = $sourceRecs }
    }
    $baseEvidence
    $evIdsProp = $props['EvidenceIds']
    if ($null -ne $evIdsProp -and $null -ne $evIdsProp.Value) {
        $seenIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $null = $seenIds.Add($targetId)
        foreach ($identifier in @($evIdsProp.Value)) {
            $idText = [string]$identifier
            if (-not $idText -or -not $seenIds.Add($idText)) { continue }
            $copy = [ordered]@{}
            foreach ($prop in $baseEvidence.PSObject.Properties) { $copy[$prop.Name] = $prop.Value }
            $copy.sourceIdentifier = $idText
            foreach ($sourceRecord in $sourceRecs) {
                $srEvProp = $sourceRecord.PSObject.Properties['EvidenceId']
                if ($null -ne $srEvProp -and [string]$srEvProp.Value -eq $idText) {
                    $srEventProp = $sourceRecord.PSObject.Properties['SourceEventId']
                    $sourceEvent = if ($null -ne $srEventProp) { $srEventProp.Value } else { $null }
                    $copy.sourceEventId = if ($null -eq $sourceEvent) { $null } else { [int]$sourceEvent }
                    $srRecIdProp = $sourceRecord.PSObject.Properties['SourceRecordId']
                    $srChanProp = $sourceRecord.PSObject.Properties['Channel']
                    $copy.extensions = [pscustomobject]@{
                        recordKind = $kind
                        sourceRecordId = if ($null -ne $srRecIdProp) { $srRecIdProp.Value } else { $null }
                        channel = if ($null -ne $srChanProp -and $null -ne $srChanProp.Value) { [string]$srChanProp.Value } else { '' }
                    }
                }
            }
            [pscustomobject]$copy
        }
    }
}

function ConvertTo-WIFinding {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$RuleId,[Parameter(Mandatory)][string]$Title,[Parameter(Mandatory)][string]$Summary,
        [string]$TargetKey='Host',[ValidateSet('Pass','Finding','Inconclusive','NotSupported','Error','Skipped')][string]$Status='Inconclusive',
        [ValidateSet('Informational','Low','Medium','High','Critical')][string]$Severity='Informational',
        [ValidateSet('Low','Medium','High')][string]$Confidence='Low',
        [ValidateSet('Complete','Partial','Unavailable','Unsupported')][string]$DataQuality='Partial',
        [object[]]$Evidence=@(),[string]$Recommendation='Review the supporting evidence and coverage before deciding on an action.')
    if ($Summary.Length -gt 4000) { $Summary=$Summary.Substring(0,3990)+' [limited]' }
    if ($Title.Length -gt 160) { $Title=$Title.Substring(0,160) }
    [pscustomobject][ordered]@{
        findingId=[guid]::NewGuid().ToString();ruleId=$RuleId;moduleId='LSDR.DIAG.RuntimeInspector';category='ProcessService'
        targetKey=$TargetKey;status=$Status;severity=$Severity;confidence=$Confidence;dataQuality=$DataQuality
        title=$Title;summary=$Summary;evidence=@($Evidence);possibleCauses=@();likelyCause=$null;temporalContext=$null
        recommendation=$Recommendation;suggestedRemediationIds=@();references=@();extensions=[pscustomobject]@{rootCause='Undetermined'}
    }
}

function ConvertTo-WIResult {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$View,[Parameter(Mandatory)][object]$Data,
        [object[]]$Coverage=@(),[object[]]$Findings=@(),[object[]]$Metrics=@(),[object[]]$Evidence=@(),[object]$Query=$null,
        [object]$HostInfo=$null,[string]$RunId=([guid]::NewGuid().ToString()),[string]$ExecutionId=([guid]::NewGuid().ToString()),
        [datetime]$StartedAtUtc=([datetime]::UtcNow),[object[]]$Errors=@())
    $gaps=[Collections.Generic.List[object]]::new()
    foreach($row in $Coverage) {
        if ((Get-WIProperty $row Status 'Unavailable') -ne 'Complete') {
            $gaps.Add([pscustomobject]@{Source=(Get-WIProperty $row Source 'Unknown');Reason=(Get-WIProperty $row Reason 'CoverageLimited');Status=(Get-WIProperty $row Status 'Unavailable');Detail=(Get-WIProperty $row Message '');Impact='Absence of records cannot establish absence of activity.'})
        }
    }
    $quality='Complete';$status='Completed'
    if ($gaps.Count -gt 0) {$quality='Partial';$status='Partial'}
    if ($Coverage.Count -gt 0 -and @($Coverage | Where-Object {(Get-WIProperty $_ Status '') -in @('Complete','Partial')}).Count -eq 0) {$quality='Unavailable';$status='Partial'}
    if ($Errors.Count -gt 0) {$quality='Unavailable';$status='Failed'}
    $now=[datetime]::UtcNow
    $result=[pscustomobject][ordered]@{
        contractVersion='1.0';executionId=$ExecutionId;runId=$RunId;moduleId='LSDR.DIAG.RuntimeInspector';moduleVersion='1.1.0'
        startedAtUtc=$StartedAtUtc.ToUniversalTime().ToString('o');completedAtUtc=$now.ToString('o');durationMs=[int][Math]::Max(0,($now-$StartedAtUtc.ToUniversalTime()).TotalMilliseconds)
        executionStatus=$status;dataQuality=$quality;metrics=@($Metrics);findings=@($Findings)
        warnings=@([pscustomobject]@{code='RedactionLimits';message='Raw commands, scripts, registry values and encoded payloads are omitted. Other strings are redacted heuristically; paths, user names and addresses may remain.'})
        errors=@($Errors);rawOutputReference=$null
        extensions=[pscustomobject]@{inspector=[pscustomobject][ordered]@{
            schemaVersion='1.1';productVersion='1.1.0';view=$View;query=$Query;host=$HostInfo;data=$Data
            coverage=@($Coverage);evidenceGaps=@($gaps.ToArray());evidence=@($Evidence)
            redaction=[pscustomobject]@{applied=$true;rawContentOmitted=$true;encodedPayloadsOmitted=$true;method='Field omission and pattern redaction';warnings=@('Pattern matching is not exhaustive. Review paths, identities and network metadata before sharing.')}
        }}
    }
    $safe=Protect-WIObject -InputObject $result
    $validation=Test-WIResult -Result $safe
    if (-not $validation.IsValid) { throw ('Inspector result contract violation: '+($validation.Errors -join '; ')) }
    return $safe
}

function Test-WINestedContract {
    param([AllowNull()][object]$Item, [string]$Kind)
    if ($null -eq $Item -or $Item -is [string] -or $Item -is [ValueType] -or $Item -is [System.Array]) { return @($Kind + ' must be an object.') }
    $issues = [Collections.Generic.List[string]]::new()
    $props = $Item.PSObject.Properties
    $isMetric = ($Kind -eq 'Metric')
    $required = if ($isMetric) { $script:WIMetricRequired } else { $script:WIEvidenceRequired }
    $allowed = if ($isMetric) { $script:WIMetricAllowed } else { $script:WIEvidenceAllowed }
    foreach ($name in $required) { if ($null -eq $props[$name]) { $issues.Add($Kind + ' missing ' + $name) } }
    foreach ($property in $props) { if (-not $allowed.Contains($property.Name)) { $issues.Add($Kind + ' unknown property ' + $property.Name) } }
    if ($issues.Count -gt 0) { return $issues.ToArray() }
    $strings = if ($isMetric) { $script:WIMetricStrings } else { $script:WIEvidenceStrings }
    foreach ($name in $strings) { if ($props[$name].Value -isnot [string]) { $issues.Add($Kind + ' invalid string ' + $name) } }
    if ($isMetric) {
        if (-not $script:WIValidMetricAggregations.Contains([string]$props['aggregation'].Value)) { $issues.Add('Metric invalid aggregation.') }
        if (-not $script:WIValidDataQualities.Contains([string]$props['dataQuality'].Value)) { $issues.Add('Metric invalid data quality.') }
    } else {
        if (-not $script:WIValidEvidenceTypes.Contains([string]$props['evidenceType'].Value)) { $issues.Add('Evidence invalid type.') }
        $numProp = $props['sourceEventId']
        $number = if ($null -ne $numProp) { $numProp.Value } else { $null }
        if ($null -ne $number -and $number -isnot [int] -and $number -isnot [long]) { $issues.Add('Evidence sourceEventId must be integer or null.') }
    }
    $sensProp = $props['sensitivity']
    $sensitivity = if ($null -ne $sensProp) { $sensProp.Value } else { $null }
    if ($null -ne $sensitivity -and -not $script:WIValidSensitivities.Contains([string]$sensitivity)) { $issues.Add($Kind + ' invalid sensitivity.') }
    foreach ($name in @('sampleStartUtc', 'sampleEndUtc', 'observedAtUtc')) {
        $tsProp = $props[$name]
        if ($null -ne $tsProp -and $null -ne $tsProp.Value) {
            $parsedTs = [datetimeoffset]::MinValue
            if (-not [datetimeoffset]::TryParse([string]$tsProp.Value, [ref]$parsedTs)) { $issues.Add($Kind + ' invalid timestamp ' + $name) }
        }
    }
    return $issues.ToArray()
}

function Test-WIResult {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowNull()][object]$Result)
    $errors=[Collections.Generic.List[string]]::new()
    $base=Test-LsdrExecutionResult -Result $Result
    foreach($errorText in $base.Errors) {$errors.Add([string]$errorText)}
    if (-not $base.IsValid) {return [pscustomobject]@{IsValid=$false;Errors=$errors.ToArray()}}
    $allowed=@('contractVersion','executionId','runId','moduleId','moduleVersion','startedAtUtc','completedAtUtc','durationMs','executionStatus','dataQuality','metrics','findings','warnings','errors','rawOutputReference','extensions')
    foreach($p in $Result.PSObject.Properties) {if($p.Name -notin $allowed){$errors.Add('Unknown root property: '+$p.Name)}}
    foreach($name in @('metrics','findings','warnings','errors')) {
        $v=$Result.PSObject.Properties[$name].Value
        if ($null -eq $v -or $v -isnot [System.Array]) {$errors.Add($name+' must be an array.')} elseif($v.Count -gt 20000){$errors.Add($name+' exceeds count budget.')}
    }
    foreach($name in @('runId','executionId')) { $parsedGuid=[guid]::Empty; if(-not [guid]::TryParse([string](Get-WIProperty $Result $name ''),[ref]$parsedGuid)){$errors.Add('Invalid '+$name)} }
    foreach($name in @('startedAtUtc','completedAtUtc')) {try{$null=[datetimeoffset]::Parse([string](Get-WIProperty $Result $name ''))}catch{$errors.Add('Invalid '+$name)}}
    foreach($metric in @($Result.metrics)){foreach($problem in @(Test-WINestedContract -Item $metric -Kind Metric)){$errors.Add($problem)}}
    foreach($finding in @($Result.findings)) {
        $check=Test-LsdrFinding -Finding $finding
        foreach($errorText in $check.Errors){$errors.Add($errorText)}
        foreach($item in @(Get-WIProperty $finding evidence @())){foreach($problem in @(Test-WINestedContract -Item $item -Kind Evidence)){$errors.Add($problem)}}
        if (@(Get-WIProperty $finding evidence @()).Count -gt 20000){$errors.Add('Finding evidence budget exceeded.')}
    }
    $ext=Get-WIProperty (Get-WIProperty $Result extensions $null) inspector $null
    if ($null -eq $ext) {$errors.Add('extensions.inspector required.')}
    else {
        foreach($name in @('schemaVersion','productVersion','view','query','host','data','coverage','evidenceGaps','evidence','redaction')) {
            if ($null -eq $ext.PSObject.Properties[$name]) {$errors.Add('Missing Inspector field: '+$name)}
        }
        foreach($item in @(Get-WIProperty $ext evidence @())){foreach($problem in @(Test-WINestedContract -Item $item -Kind Evidence)){$errors.Add($problem)}}
        if ((Get-WIProperty $ext schemaVersion '') -ne '1.1') {$errors.Add('Unknown Inspector schema version.')}
        foreach($name in @('coverage','evidenceGaps','evidence')) {if ($null -eq $ext.PSObject.Properties[$name] -or $ext.PSObject.Properties[$name].Value -isnot [System.Array]){$errors.Add($name+' must be an array.')}}
        foreach($row in @(Get-WIProperty $ext coverage @())) {if((Get-WIProperty $row Status '') -notin @('Complete','Partial','Unavailable','Unsupported')){$errors.Add('Invalid coverage state.')}}
        if ((Get-WIProperty (Get-WIProperty $ext redaction $null) applied $false) -ne $true){$errors.Add('Mandatory redaction metadata missing.')}
    }
    [pscustomobject]@{IsValid=($errors.Count -eq 0);Errors=$errors.ToArray()}
}

function ConvertTo-WISnapshot {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$InputObject)
    $extension=Get-WIProperty (Get-WIProperty $InputObject extensions $null) inspector $null
    if($extension) {
        $check=Test-WIResult -Result $InputObject
        if(-not $check.IsValid){throw ('Imported report contract invalid: '+($check.Errors -join '; '))}
        $data=Get-WIProperty $extension data $null;$hostInfo=Get-WIProperty $extension host $null
        return [pscustomobject]@{SchemaVersion='1.1';CollectedAt=$InputObject.completedAtUtc;ComputerName=(Get-WIProperty $hostInfo computerName '');BootId=(Get-WIProperty $hostInfo bootId '');Scope=(Get-WIProperty $extension query $null);Query=(Get-WIProperty $extension query $null);OriginalView=(Get-WIProperty $extension view '');WasRedacted=$true;Records=@(Get-WIProperty $data records @());Coverage=@(Get-WIProperty $extension coverage @());Diagnostics=@()}
    }
    if ($null -eq $InputObject.PSObject.Properties['Records'] -or $InputObject.PSObject.Properties['Records'].Value -isnot [System.Array]) {throw 'Input must be an Inspector report or inventory snapshot.'}
    if (@($InputObject.Records).Count -gt 100000) {throw 'Snapshot exceeds record budget.'}
    return $InputObject
}
Export-ModuleMember -Function @('ConvertTo-WIEvidence','ConvertTo-WIFinding','ConvertTo-WIResult','Test-WIResult','ConvertTo-WISnapshot')
