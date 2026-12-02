#requires -Version 5.1
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'InspectorCommon.psm1') -ErrorAction Stop

function ConvertTo-WIHistoryUtc {
    [CmdletBinding()]
    param([AllowNull()][object]$Value)
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return $null }
    try {
        if ($Value -is [datetime]) {
            if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value,[DateTimeKind]::Utc) }
            return $Value.ToUniversalTime()
        }
        return [datetime]::Parse([string]$Value,[Globalization.CultureInfo]::InvariantCulture,([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal))
    } catch { return $null }
}

function ConvertTo-WIHistoryPid {
    [CmdletBinding()]
    param([AllowNull()][object]$Value)
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return $null }
    try {
        $valueText=([string]$Value).Trim()
        if ($valueText -match '^0x[0-9a-fA-F]+$') { $number=[Convert]::ToUInt64($valueText.Substring(2),16) }
        elseif ($valueText -match '^\d+$') { $number=[Convert]::ToUInt64($valueText,10) }
        else { return $null }
        if ($number -gt [uint32]::MaxValue) { return $null }
        return [long]$number
    } catch { return $null }
}

function ConvertTo-WIHistoryGuid {
    [CmdletBinding()]
    param([AllowNull()][object]$Value)
    $guidValue=[guid]::Empty
    if ($null -ne $Value -and [guid]::TryParse([string]$Value,[ref]$guidValue) -and $guidValue -ne [guid]::Empty) {return $guidValue.ToString('D')}
    return $null
}

function ConvertTo-WIHistoryBootId {
    [CmdletBinding()]
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) {return ''}
    if ($Value -is [datetime] -or $Value -is [datetimeoffset]) {
        $instant=ConvertTo-WIHistoryUtc -Value $Value
        if ($null -ne $instant) {return $instant.ToString('o',[Globalization.CultureInfo]::InvariantCulture)}
    }
    $text=([string]$Value).Trim()
    if ($text -match '^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}') {
        $instant=ConvertTo-WIHistoryUtc -Value $text
        if ($null -ne $instant) {return $instant.ToString('o',[Globalization.CultureInfo]::InvariantCulture)}
    }
    return $text
}

function Get-WIHistoryEvidenceRefs {
    [CmdletBinding()]
    param([object]$Record)
    $refs=@(Get-WIProperty $Record EvidenceIds @() | Where-Object {-not [string]::IsNullOrWhiteSpace([string]$_)})
    if ($refs.Count -gt 0) {return $refs}
    $recordId=[string](Get-WIProperty $Record Id '')
    if ($recordId) {return $recordId}
}

function Get-WIHistoryCommandText {
    [CmdletBinding()]
    param([AllowNull()][object]$Value)
    $text=[string]$Value
    if ([string]::IsNullOrWhiteSpace($text) -or $text.Trim() -match '^\[(?:OMITTED|REDACTED|UNAVAILABLE)(?:\b|[:\]])') {return ''}
    return $text
}

function Get-WIProcessKey {
    [CmdletBinding()]
    param(
        [AllowNull()][object]$ProcessId,
        [AllowNull()][object]$CreationDate,
        [string]$ComputerName='',
        [AllowNull()][object]$BootId='',
        [AllowNull()][string]$ProcessGuid
    )
    $machine=([string]$ComputerName).Trim().ToLowerInvariant()
    if ([string]::IsNullOrWhiteSpace($machine)) { $machine='unknown-host' }
    $guidValue=[guid]::Empty
    if (-not [string]::IsNullOrWhiteSpace($ProcessGuid) -and [guid]::TryParse($ProcessGuid,[ref]$guidValue) -and $guidValue -ne [guid]::Empty) {
        return ('ProcessGuid:{0}:{1}' -f $machine,$guidValue.ToString('D'))
    }
    $number=ConvertTo-WIHistoryPid -Value $ProcessId
    $started=ConvertTo-WIHistoryUtc -Value $CreationDate
    if ($null -eq $number -or $null -eq $started) { return $null }
    $boot=ConvertTo-WIHistoryBootId -Value $BootId
    if ([string]::IsNullOrWhiteSpace($boot)) { $boot='unknown-boot' }
    return ('Process:{0}:{1}:{2}:{3}' -f $machine,$boot,$number,$started.ToString('o',[Globalization.CultureInfo]::InvariantCulture))
}

function Get-WIHistorySources {
    [CmdletBinding()]
    param([switch]$IncludePowerShell)
    $sources=@(
        [pscustomobject]@{Source='Security';Channel='Security';Provider='Microsoft-Windows-Security-Auditing';EventIds=@(4688,4689,4624,4634,4608);Optional=$false;Purpose='Process creation/termination and logon context; audit configuration may limit the recorded events.'},
        [pscustomobject]@{Source='Sysmon';Channel='Microsoft-Windows-Sysmon/Operational';Provider='Microsoft-Windows-Sysmon';EventIds=@(1,5,3);Optional=$true;Purpose='Process GUID, recorded working directory and optional network events; available only when installed/configured.'},
        [pscustomobject]@{Source='TaskScheduler';Channel='Microsoft-Windows-TaskScheduler/Operational';Provider='Microsoft-Windows-TaskScheduler';EventIds=@(100,101,102,107,129,200,201,202,203);Optional=$false;Purpose='Task and action history; a request is distinct from successful completion.'},
        [pscustomobject]@{Source='ServiceControlManager';Channel='System';Provider='Service Control Manager';EventIds=@(7000,7001,7009,7011,7023,7024,7031,7034,7036,7040,7045);Optional=$false;Purpose='Service state, configuration and failure observations; no inference from absent events.'}
    )
    if ($IncludePowerShell) {
        $sources += [pscustomobject]@{Source='PowerShell';Channel='Microsoft-Windows-PowerShell/Operational';Provider='Microsoft-Windows-PowerShell';EventIds=@(4103,4104);Optional=$true;Purpose='Available PowerShell module/script-block observations. Raw script text is not retained by this collector.'}
        $sources += [pscustomobject]@{Source='PowerShellCore';Channel='PowerShellCore/Operational';Provider='PowerShellCore';EventIds=@(4103,4104);Optional=$true;Purpose='Available PowerShell 7 logging. Raw script text is not retained by this collector.'}
    }
    return $sources
}

function ConvertTo-WIHistoryCoverage {
    [CmdletBinding()]
    param([string]$Source,[string]$Channel,[string]$Status,[string]$Reason,[string]$Message,[int]$Count=0,[object[]]$Errors=@(),[object[]]$Limitations=@())
    return [pscustomobject]@{
        Source=$Source;Channel=$Channel;Status=$Status;Reason=$Reason;Count=$Count;Message=$Message
        Errors=@($Errors);Limitations=@($Limitations);LogEnabled=$null;OldestRetainedUtc=$null;NewestRetainedUtc=$null
        ConfiguredRecording='Unknown';CommandLineRecording='Unknown';QueryStartUtc=$null;QueryEndUtc=$null
    }
}

function Get-WIHistoryErrorReason {
    [CmdletBinding()]
    param([object]$ErrorRecord)
    $exception=Get-WIProperty -Object $ErrorRecord -Name Exception
    $errorId=[string](Get-WIProperty -Object $ErrorRecord -Name FullyQualifiedErrorId -Default '')
    if ($errorId -match 'UnauthorizedAccess|AccessDenied') { return 'AccessDenied' }
    $inner=$exception;$depth=0
    while ($null -ne $inner -and $depth -lt 8) {
        if ($inner -is [UnauthorizedAccessException] -or $inner -is [System.Security.SecurityException]) {return 'AccessDenied'}
        $native=Get-WIProperty $inner NativeErrorCode
        $hr=Get-WIProperty $inner HResult
        if (($null -ne $native -and [long]$native -eq 5) -or ($null -ne $hr -and (([long]$hr -band 4294967295) -eq 2147942405))) {return 'AccessDenied'}
        $inner=Get-WIProperty $inner InnerException;$depth++
    }
    if ($errorId -match 'NoMatchingEventsFound') { return 'NoMatchingEvents' }
    if ($errorId -match 'NoMatchingLogsFound|EventLogNotFound') { return 'ChannelMissing' }
    if ($null -ne $exception -and $exception.GetType().FullName -eq 'System.Diagnostics.Eventing.Reader.EventLogNotFoundException') { return 'ChannelMissing' }
    return 'QueryFailed'
}

function Get-WITelemetryReadiness {
    [CmdletBinding()]
    param([datetime]$StartUtc=([datetime]::UtcNow.AddMinutes(-30)),[datetime]$EndUtc=([datetime]::UtcNow),[switch]$IncludePowerShell)
    $start=ConvertTo-WIHistoryUtc $StartUtc;$end=ConvertTo-WIHistoryUtc $EndUtc
    if ($null -eq $start -or $null -eq $end -or $start -ge $end) { throw 'Readiness requires a valid ascending UTC interval.' }
    $windows=Test-WIWindows
    foreach ($source in @(Get-WIHistorySources -IncludePowerShell:$IncludePowerShell)) {
        if (-not $windows) {
            $row=ConvertTo-WIHistoryCoverage -Source $source.Source -Channel $source.Channel -Status Unsupported -Reason UnsupportedPlatform -Message 'Windows Event Log is not available on this platform.'
            $row.QueryStartUtc=$start.ToString('o');$row.QueryEndUtc=$end.ToString('o');$row
            continue
        }
        $row=ConvertTo-WIHistoryCoverage -Source $source.Source -Channel $source.Channel -Status Complete -Reason Readable -Message 'Channel is enabled and readable; this does not establish that every requested event category is configured.'
        $row.QueryStartUtc=$start.ToString('o');$row.QueryEndUtc=$end.ToString('o')
        try {
            $log=Get-WinEvent -ListLog $source.Channel -ErrorAction Stop
            $row.LogEnabled=[bool](Get-WIProperty -Object $log -Name IsEnabled -Default $false)
            if (-not $row.LogEnabled) {
                $row.Status='Unavailable';$row.Reason='ChannelDisabled';$row.Message='The event channel is disabled. No settings were changed.';$row
                continue
            }
            $oldest=$null;$newest=$null
            try {
                $oldest=Get-WinEvent -LogName $source.Channel -Oldest -MaxEvents 1 -ErrorAction Stop
                $newest=Get-WinEvent -LogName $source.Channel -MaxEvents 1 -ErrorAction Stop
            } catch {
                $failure=Get-WIHistoryErrorReason -ErrorRecord $_
                if ($failure -eq 'NoMatchingEvents') {
                    $row.Reason='EmptyLog';$row.Message='The channel is readable but currently contains no events. Audit/subcategory recording is not established.'
                    $row.Limitations=@('An empty enabled channel does not prove that the requested event types are being recorded.')
                    $row;continue
                }
                throw
            }
            $oldTime=ConvertTo-WIHistoryUtc -Value (Get-WIProperty -Object $oldest -Name TimeCreated)
            $newTime=ConvertTo-WIHistoryUtc -Value (Get-WIProperty -Object $newest -Name TimeCreated)
            if ($null -ne $oldTime) { $row.OldestRetainedUtc=$oldTime.ToString('o') }
            if ($null -ne $newTime) { $row.NewestRetainedUtc=$newTime.ToString('o') }
            if ($null -ne $oldTime -and $oldTime -gt $start) {
                $row.Status='Partial';$row.Reason='RetentionBoundary';$row.Message='The requested interval begins before the oldest retained channel event. Earlier coverage cannot be established.'
                $row.Limitations=@('The oldest retained timestamp may reflect log rotation, clearing, installation or no earlier activity; the cause is not inferred.')
            }
            $row.Limitations += 'Enabled/readable channel status is distinct from audit-subcategory and command-line policy configuration.'
        } catch {
            $row.Status='Unavailable';$row.Reason=Get-WIHistoryErrorReason -ErrorRecord $_
            $row.Message='The event channel could not be read. This is an evidence gap, not absence of activity.'
            $row.Errors=@([string]$_.Exception.Message)
        }
        $row
    }
}

function ConvertFrom-WIEvent {
    [CmdletBinding(DefaultParameterSetName='Event')]
    param(
        [Parameter(Mandatory=$true,ParameterSetName='Event',ValueFromPipeline=$true)][object]$Event,
        [Parameter(Mandatory=$true,ParameterSetName='Xml')][string]$Xml,
        [string]$ComputerName='',
        [string]$BootId=''
    )
    process {
        if ($PSCmdlet.ParameterSetName -eq 'Xml') { $xmlText=$Xml }
        elseif ($Event -is [string]) { $xmlText=[string]$Event }
        elseif ($Event -is [System.Xml.XmlDocument]) { $xmlText=$Event.OuterXml }
        elseif ($Event.PSObject.Methods['ToXml']) { $xmlText=$Event.ToXml() }
        else { throw 'Event must be an event record, XML document or XML text.' }
        if ($xmlText.Length -gt 2097152) { throw 'Event XML exceeds the 2 MiB parser limit.' }
        $settings=New-Object System.Xml.XmlReaderSettings
        $settings.DtdProcessing=[System.Xml.DtdProcessing]::Prohibit
        $settings.XmlResolver=$null;$settings.MaxCharactersInDocument=2097152
        $reader=$null;$stringReader=$null
        try {
            $stringReader=New-Object System.IO.StringReader($xmlText)
            $reader=[System.Xml.XmlReader]::Create($stringReader,$settings)
            $document=New-Object System.Xml.XmlDocument
            $document.XmlResolver=$null;$document.Load($reader)
        } finally { if ($null -ne $reader) { $reader.Dispose() };if ($null -ne $stringReader) {$stringReader.Dispose()} }
        $system=$document.SelectSingleNode('/*[local-name()="Event"]/*[local-name()="System"]')
        if ($null -eq $system) { throw 'Event XML is missing its System section.' }
        $systemFields=@{}
        foreach ($node in $system.ChildNodes) { $systemFields[$node.LocalName]=$node.InnerText }
        $providerNode=$system.SelectSingleNode('*[local-name()="Provider"]')
        $timeNode=$system.SelectSingleNode('*[local-name()="TimeCreated"]')
        $provider=if($null -ne $providerNode){$providerNode.GetAttribute('Name')}else{''}
        $channel=[string](Get-WIProperty $systemFields 'Channel' '')
        $eventId=0
        if (-not [int]::TryParse([string](Get-WIProperty $systemFields 'EventID' ''),[ref]$eventId)) { throw 'Event XML contains no numeric event ID.' }
        $eventTime=if($null -ne $timeNode){ConvertTo-WIHistoryUtc $timeNode.GetAttribute('SystemTime')}else{$null}
        if ($null -eq $eventTime) { throw 'Event XML contains no valid UTC event timestamp.' }
        $hostName=[string](Get-WIProperty $systemFields 'Computer' $ComputerName)
        if ([string]::IsNullOrWhiteSpace($hostName)) { $hostName=$ComputerName }
        $sourceId=[string](Get-WIProperty $systemFields 'EventRecordID' '')
        $fields=@{}
        foreach ($node in @($document.SelectNodes('/*[local-name()="Event"]/*[local-name()="EventData"]/*[local-name()="Data"]'))) {
            $fieldName=$node.GetAttribute('Name')
            if (-not [string]::IsNullOrWhiteSpace($fieldName)) { $fields[$fieldName]=$node.InnerText }
        }
        # Some providers use named elements in UserData instead of EventData.
        foreach ($node in @($document.SelectNodes('/*[local-name()="Event"]/*[local-name()="UserData"]//*[not(*)]'))) {
            if (-not $fields.ContainsKey($node.LocalName)) { $fields[$node.LocalName]=$node.InnerText }
        }
        $evidenceId='Event:'+ (Get-WIHash -Text ($hostName+'|'+$channel+'|'+$provider+'|'+$sourceId+'|'+$eventTime.ToString('o')+'|'+$eventId))
        $row=[ordered]@{
            Kind='OtherEvent';Id=$evidenceId;Name=$provider;Path=$null;CommandLine=$null;Source=$provider;State='Observed';ObservedAt=$eventTime.ToString('o')
            ComputerName=$hostName;BootId=$BootId;Channel=$channel;SourceRecordId=$sourceId;SourceEventId=$eventId;EventTimeUtc=$eventTime.ToString('o')
            EvidenceIds=@($evidenceId);ProcessId=$null;ParentProcessId=$null;CreationDate=$null;ProcessGuid=$null;ParentProcessGuid=$null;ProcessKey=$null
            ParentProcessName=$null;ParentCommandLine=$null;WorkingDirectory=$null;WorkingDirectorySource=$null;ExitStatus=$null;LogonId=$null;UserName=$null
            Confidence='Confirmed';Reason='Named fields from the recorded event; cause and successful effect are separate questions.'
        }
        $isSecurity=($provider -eq 'Microsoft-Windows-Security-Auditing' -or $channel -eq 'Security')
        $isSysmon=($provider -eq 'Microsoft-Windows-Sysmon' -or $channel -eq 'Microsoft-Windows-Sysmon/Operational')
        if ($isSecurity -and $eventId -eq 4688) {
            $row.Kind='ProcessStart';$row.State='StartRecorded'
            $row.ProcessId=ConvertTo-WIHistoryPid (Get-WIProperty $fields 'NewProcessId')
            $row.ParentProcessId=ConvertTo-WIHistoryPid (Get-WIProperty $fields 'ProcessId')
            $row.Path=Get-WIProperty $fields 'NewProcessName';$row.CommandLine=Get-WIProperty $fields 'CommandLine'
            $row.ParentProcessName=Get-WIProperty $fields 'ParentProcessName'
            $row.CreationDate=$eventTime.ToString('o');$row.LogonId=Get-WIProperty $fields 'TargetLogonId' (Get-WIProperty $fields 'SubjectLogonId')
            $row.UserName=Get-WIProperty $fields 'TargetUserName' (Get-WIProperty $fields 'SubjectUserName')
        } elseif ($isSecurity -and $eventId -eq 4689) {
            $row.Kind='ProcessExit';$row.State='ExitRecorded';$row.ProcessId=ConvertTo-WIHistoryPid (Get-WIProperty $fields 'ProcessId')
            $row.Path=Get-WIProperty $fields 'ProcessName';$row.ExitStatus=Get-WIProperty $fields 'Status';$row.LogonId=Get-WIProperty $fields 'SubjectLogonId'
            $row.UserName=Get-WIProperty $fields 'SubjectUserName'
        } elseif ($isSysmon -and $eventId -in @(1,5,3)) {
            $sysmonTime=ConvertTo-WIHistoryUtc (Get-WIProperty $fields 'UtcTime')
            if ($null -ne $sysmonTime) { $row.ObservedAt=$sysmonTime.ToString('o') }
            $row.ProcessId=ConvertTo-WIHistoryPid (Get-WIProperty $fields 'ProcessId')
            $row.ProcessGuid=ConvertTo-WIHistoryGuid (Get-WIProperty $fields 'ProcessGuid');$row.Path=Get-WIProperty $fields 'Image';$row.UserName=Get-WIProperty $fields 'User'
            if ($eventId -eq 1) {
                $row.Kind='ProcessStart';$row.State='StartRecorded';$row.CreationDate=$row.ObservedAt
                $row.ParentProcessId=ConvertTo-WIHistoryPid (Get-WIProperty $fields 'ParentProcessId');$row.ParentProcessGuid=ConvertTo-WIHistoryGuid (Get-WIProperty $fields 'ParentProcessGuid')
                $row.ParentProcessName=Get-WIProperty $fields 'ParentImage';$row.ParentCommandLine=Get-WIProperty $fields 'ParentCommandLine'
                $row.CommandLine=Get-WIProperty $fields 'CommandLine';$row.WorkingDirectory=Get-WIProperty $fields 'CurrentDirectory'
                if ($row.WorkingDirectory) { $row.WorkingDirectorySource='SysmonRecordedCurrentDirectory' }
                $row.LogonId=Get-WIProperty $fields 'LogonId'
            } elseif ($eventId -eq 5) { $row.Kind='ProcessExit';$row.State='ExitRecorded' }
            else {
                $row.Kind='NetworkEvent';$row.Protocol=Get-WIProperty $fields 'Protocol';$row.Initiated=Get-WIProperty $fields 'Initiated'
                $row.SourceIp=Get-WIProperty $fields 'SourceIp';$row.SourcePort=Get-WIProperty $fields 'SourcePort'
                $row.DestinationIp=Get-WIProperty $fields 'DestinationIp';$row.DestinationPort=Get-WIProperty $fields 'DestinationPort'
            }
        } elseif ($isSecurity -and $eventId -in @(4624,4634)) {
            $row.Kind='Logon';$row.State=if($eventId -eq 4624){'LogonRecorded'}else{'LogoffRecorded'}
            $row.LogonId=Get-WIProperty $fields 'TargetLogonId';$row.UserName=Get-WIProperty $fields 'TargetUserName';$row.LogonType=Get-WIProperty $fields 'LogonType'
            $row.Name=if($eventId -eq 4624){'Logon'}else{'Logoff'}
        } elseif ($isSecurity -and $eventId -eq 4608) {
            $row.Kind='BootEvent';$row.Name='Security startup event';$row.State='BootRecorded'
        } elseif ($provider -eq 'Microsoft-Windows-TaskScheduler' -or $channel -eq 'Microsoft-Windows-TaskScheduler/Operational') {
            $row.Kind='TaskEvent';$row.TaskName=Get-WIProperty $fields 'TaskName';$row.Name=$row.TaskName
            $row.TaskInstanceId=Get-WIProperty $fields 'TaskInstanceId' (Get-WIProperty $fields 'InstanceId')
            $row.ActionName=Get-WIProperty $fields 'ActionName';$row.ResultCode=Get-WIProperty $fields 'ResultCode' (Get-WIProperty $fields 'ErrorCode')
            $row.ProcessId=ConvertTo-WIHistoryPid (Get-WIProperty $fields 'ProcessID' (Get-WIProperty $fields 'ProcessId'))
            $row.State=switch($eventId){100{'TaskStarted'} 101{'TaskStartFailed'} 102{'TaskCompleted'} 129{'ProcessLaunched'} 200{'ActionStarted'} 201{'ActionCompleted'} 202{'ActionFailed'} 203{'ActionStartFailed'} default{'TaskEventRecorded'}}
        } elseif ($provider -eq 'Service Control Manager') {
            $row.Kind='ServiceEvent';$row.ServiceName=Get-WIProperty $fields 'ServiceName';$row.ServiceDisplayName=Get-WIProperty $fields 'param1';$row.Name=if($row.ServiceName){$row.ServiceName}else{$row.ServiceDisplayName}
            $row.ServiceState=Get-WIProperty $fields 'param2';$row.ResultCode=Get-WIProperty $fields 'ErrorCode'
            $row.State=if($eventId -in @(7031,7034)){'UnexpectedTerminationRecorded'}elseif($eventId -eq 7036){'StateChangeRecorded'}elseif($eventId -eq 7040){'StartTypeChangeRecorded'}elseif($eventId -eq 7045){'ServiceInstallationRecorded'}else{'ServiceErrorRecorded'}
            $row.Reason='SCM event fields retained. State labels may be localized and are not interpreted as an English-only success or failure.'
        } elseif ($eventId -in @(4103,4104) -and ($provider -like '*PowerShell*' -or $channel -like '*PowerShell*')) {
            $row.Kind='PowerShellEvent';$row.ScriptBlockId=Get-WIProperty $fields 'ScriptBlockId';$row.ScriptPath=Get-WIProperty $fields 'Path';$row.Name='PowerShell logging observation'
            $row.ScriptContent='[OMITTED]';$row.State='LoggingRecorded';$row.Reason='Script block/module event identity retained; raw script content omitted.'
        }
        if ($row.Path) { $row.Name=([string]$row.Path -split '[\\/]')[-1] }
        if ($row.Kind -eq 'ProcessStart') {
            $row.ProcessKey=Get-WIProcessKey -ProcessId $row.ProcessId -CreationDate $row.CreationDate -ComputerName $hostName -BootId $BootId -ProcessGuid $row.ProcessGuid
            if ($row.ProcessKey) { $row.Id=$row.ProcessKey }
        } elseif ($row.ProcessGuid) {
            $row.ProcessKey=Get-WIProcessKey -ProcessId $row.ProcessId -CreationDate $null -ComputerName $hostName -BootId $BootId -ProcessGuid $row.ProcessGuid
        }
        [pscustomobject]$row
    }
}

function Merge-WIHistoryRecords {
    [CmdletBinding()]
    param([object[]]$Records)
    $result=New-Object 'Collections.Generic.List[object]'
    $indices=@{}
    foreach ($record in @($Records | Sort-Object ObservedAt,Source,SourceRecordId)) {
        $kind=[string](Get-WIProperty $record Kind '')
        $key=[string](Get-WIProperty $record Id '')
        if ($kind -eq 'ProcessStart') {
            $started=ConvertTo-WIHistoryUtc (Get-WIProperty $record CreationDate)
            $processNumber=ConvertTo-WIHistoryPid (Get-WIProperty $record ProcessId)
            $path=[string](Get-WIProperty $record Path '')
            if ($null -ne $started -and $null -ne $processNumber -and $path) {
                $key='StartExact|'+([string](Get-WIProperty $record ComputerName '')).ToLowerInvariant()+'|'+(ConvertTo-WIHistoryBootId (Get-WIProperty $record BootId ''))+'|'+$processNumber+'|'+$started.Ticks+'|'+$path.ToLowerInvariant()
            }
        }
        if ($key -and $indices.ContainsKey($key)) {
            $existing=$result[$indices[$key]]
            $oldGuid=[string](Get-WIProperty $existing ProcessGuid '')
            $newGuid=[string](Get-WIProperty $record ProcessGuid '')
            if ($oldGuid -and $newGuid -and $oldGuid -ine $newGuid) {
                # Contradictory instance GUIDs must never be merged based on time/PID alone.
                $result.Add($record);continue
            }
            $evidence=@(@(Get-WIProperty $existing EvidenceIds @())+@(Get-WIProperty $record EvidenceIds @()) | Sort-Object -Unique)
            $preferred=$existing
            if ($newGuid -and -not $oldGuid) { $preferred=$record }
            foreach ($property in @('CommandLine','ParentProcessName','ParentCommandLine','WorkingDirectory','WorkingDirectorySource','ParentProcessGuid')) {
                if (-not (Get-WIProperty $preferred $property)) {
                    $value=Get-WIProperty $existing $property (Get-WIProperty $record $property)
                    if (-not $value) { $value=Get-WIProperty $record $property }
                    $preferred | Add-Member -NotePropertyName $property -NotePropertyValue $value -Force
                }
            }
            $preferred | Add-Member -NotePropertyName EvidenceIds -NotePropertyValue $evidence -Force
            $preferred | Add-Member -NotePropertyName Sources -NotePropertyValue (@(@(Get-WIProperty $existing Sources @((Get-WIProperty $existing Source '')))+@(Get-WIProperty $record Sources @((Get-WIProperty $record Source ''))) | Sort-Object -Unique)) -Force
            $preferred | Add-Member -NotePropertyName SourceRecords -NotePropertyValue (@(@(Get-WIProperty $existing SourceRecords @([pscustomobject]@{Channel=$existing.Channel;SourceEventId=$existing.SourceEventId;SourceRecordId=$existing.SourceRecordId;EvidenceId=@($existing.EvidenceIds)[0]})))+@([pscustomobject]@{Channel=$record.Channel;SourceEventId=$record.SourceEventId;SourceRecordId=$record.SourceRecordId;EvidenceId=@($record.EvidenceIds)[0]})) -Force
            $result[$indices[$key]]=$preferred
        } else {
            if ($key) { $indices[$key]=$result.Count }
            $result.Add($record)
        }
    }
    return $result.ToArray()
}

function Resolve-WIHistoryLifetimes {
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Records)
    $startsByPid=@{};$exitsByPid=@{};$exitsByGuid=@{}
    foreach ($record in $Records) {
        $kind=[string](Get-WIProperty $record Kind '')
        $hostKey=([string](Get-WIProperty $record ComputerName '')).ToLowerInvariant()
        $processNumber=ConvertTo-WIHistoryPid (Get-WIProperty $record ProcessId)
        if ($null -eq $processNumber) {continue}
        $key=$hostKey+'|'+$processNumber
        if ($kind -eq 'ProcessStart') {
            if (-not $startsByPid.ContainsKey($key)) {$startsByPid[$key]=New-Object 'Collections.Generic.List[object]'}
            $startsByPid[$key].Add($record)
        } elseif ($kind -eq 'ProcessExit') {
            if (-not $exitsByPid.ContainsKey($key)) {$exitsByPid[$key]=New-Object 'Collections.Generic.List[object]'}
            $exitsByPid[$key].Add($record)
            $guidText=[string](ConvertTo-WIHistoryGuid (Get-WIProperty $record ProcessGuid ''))
            if ($guidText) {
                $guidKey=$hostKey+'|'+$guidText.ToLowerInvariant()
                if (-not $exitsByGuid.ContainsKey($guidKey)) {$exitsByGuid[$guidKey]=New-Object 'Collections.Generic.List[object]'}
                $exitsByGuid[$guidKey].Add($record)
            }
        }
    }
    foreach ($key in @($startsByPid.Keys)) {
        $starts=@($startsByPid[$key].ToArray() | Sort-Object CreationDate)
        for ($i=0;$i -lt $starts.Count;$i++) {
            $start=$starts[$i];$startTime=ConvertTo-WIHistoryUtc (Get-WIProperty $start CreationDate)
            $nextTime=$null
            if ($i+1 -lt $starts.Count) {$nextTime=ConvertTo-WIHistoryUtc (Get-WIProperty $starts[$i+1] CreationDate)}
            $candidates=@();$guidText=[string](ConvertTo-WIHistoryGuid (Get-WIProperty $start ProcessGuid ''))
            $confidence='Unknown';$state='CurrentStateUnknown';$reason='No correlated termination was returned; absence of a termination event does not prove the process is still running.'
            if ($guidText) {
                $guidKey=([string](Get-WIProperty $start ComputerName '')).ToLowerInvariant()+'|'+$guidText.ToLowerInvariant()
                if ($exitsByGuid.ContainsKey($guidKey)) {$candidates=@($exitsByGuid[$guidKey].ToArray() | Where-Object {$t=ConvertTo-WIHistoryUtc (Get-WIProperty $_ ObservedAt);(Test-WIHistoryScope $_ $start) -and $null -ne $t -and $t -ge $startTime});$confidence='Confirmed'}
            }
            if ($candidates.Count -eq 0 -and $exitsByPid.ContainsKey($key)) {
                $path=[string](Get-WIProperty $start Path '')
                $candidates=@($exitsByPid[$key].ToArray() | Where-Object {
                    $t=ConvertTo-WIHistoryUtc (Get-WIProperty $_ ObservedAt)
                    $exitPath=[string](Get-WIProperty $_ Path '')
                    $exitGuid=[string](ConvertTo-WIHistoryGuid (Get-WIProperty $_ ProcessGuid ''))
                    (Test-WIHistoryScope $_ $start) -and $null -ne $t -and $t -ge $startTime -and ($null -eq $nextTime -or $t -lt $nextTime) -and $path -and $exitPath -and $path.Replace('/','\') -ieq $exitPath.Replace('/','\') -and (-not $guidText -or -not $exitGuid -or $guidText -ieq $exitGuid)
                })
                if ($candidates.Count -gt 0) {$confidence='Probable'}
            }
            $matchedExit=$null
            if ($candidates.Count -gt 0) {
                $matchedExit=@($candidates | Sort-Object ObservedAt)[0];$state='TerminationCorrelated'
                $reason=if($confidence -eq 'Confirmed'){'Termination event identifies the same process GUID.'}else{'Termination matches the observed PID/image lifetime before any recorded reuse. Missing starts can conceal reuse.'}
            }
            $start | Add-Member -NotePropertyName LifecycleState -NotePropertyValue $state -Force
            $start | Add-Member -NotePropertyName TerminationConfidence -NotePropertyValue $confidence -Force
            $start | Add-Member -NotePropertyName TerminationReason -NotePropertyValue $reason -Force
            $start | Add-Member -NotePropertyName ExitDate -NotePropertyValue (Get-WIProperty $matchedExit ObservedAt) -Force
            $start | Add-Member -NotePropertyName ExitStatus -NotePropertyValue (Get-WIProperty $matchedExit ExitStatus) -Force
            $start | Add-Member -NotePropertyName TerminationEvidenceIds -NotePropertyValue (@(Get-WIProperty $matchedExit EvidenceIds @())) -Force
        }
    }
}

function Get-WIProcessHistory {
    [CmdletBinding()]
    param(
        [datetime]$StartUtc=([datetime]::UtcNow.AddMinutes(-30)),[datetime]$EndUtc=([datetime]::UtcNow),
        [ValidateRange(1,10000)][int]$MaxEvents=2000,[ValidateRange(1,300)][int]$MaxSeconds=60,[switch]$IncludePowerShell
    )
    $start=ConvertTo-WIHistoryUtc $StartUtc;$end=ConvertTo-WIHistoryUtc $EndUtc
    if ($start -ge $end) { throw 'History requires StartUtc earlier than EndUtc.' }
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $records=New-Object 'Collections.Generic.List[object]'
    $coverage=New-Object 'Collections.Generic.List[object]'
    $computer=[Environment]::MachineName;$bootId='';$bootTime=$null
    if (Test-WIWindows) {
        try {
            $operatingSystem=Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
            $bootTime=ConvertTo-WIHistoryUtc (Get-WIProperty $operatingSystem LastBootUpTime)
            if ($null -ne $bootTime) {$bootId=$bootTime.ToString('o')}
        } catch {
            $coverage.Add((ConvertTo-WIHistoryCoverage -Source BootIdentity -Channel CIM -Status Partial -Reason BootIdentityUnavailable -Message 'Current boot identity could not be read; timestamps and host remain part of process identity.' -Errors @($_.Exception.Message)))
        }
    }
    $readiness=@(Get-WITelemetryReadiness -StartUtc $start -EndUtc $end -IncludePowerShell:$IncludePowerShell)
    $remaining=$MaxEvents;$attemptedEvents=0
    foreach ($source in @(Get-WIHistorySources -IncludePowerShell:$IncludePowerShell)) {
        $ready=@($readiness | Where-Object {$_.Source -eq $source.Source})[0]
        if ($ready.Status -in @('Unavailable','Unsupported')) { $coverage.Add($ready);continue }
        if ($remaining -le 0 -or $clock.Elapsed.TotalSeconds -ge $MaxSeconds) {
            $reason=if($remaining -le 0){'EventLimit'}else{'TimeLimit'}
            $coverage.Add((ConvertTo-WIHistoryCoverage -Source $source.Source -Channel $source.Channel -Status Partial -Reason $reason -Message 'This provider was not queried because the explicit collection budget was exhausted.' -Limitations @('An unqueried provider is not evidence of absent activity.')))
            continue
        }
        $row=ConvertTo-WIHistoryCoverage -Source $source.Source -Channel $source.Channel -Status $ready.Status -Reason $ready.Reason -Message $ready.Message -Limitations @($ready.Limitations)
        $row.QueryStartUtc=$start.ToString('o');$row.QueryEndUtc=$end.ToString('o');$row.LogEnabled=$ready.LogEnabled
        $row.OldestRetainedUtc=$ready.OldestRetainedUtc;$row.NewestRetainedUtc=$ready.NewestRetainedUtc
        try {
            $filter=@{LogName=$source.Channel;ProviderName=$source.Provider;Id=$source.EventIds;StartTime=$start;EndTime=$end}
            $events=@(Get-WinEvent -FilterHashtable $filter -MaxEvents ($remaining+1) -ErrorAction Stop)
            if ($events.Count -gt $remaining) {
                $events=@($events | Select-Object -First $remaining)
                $row.Status='Partial';$row.Reason='EventLimit';$row.Message='Only the newest matching events fit the event budget. Earlier matching activity may be omitted.'
                $row.Limitations += 'Counts and repetition intervals cover retained results only, not the full requested window.'
            }
            foreach ($eventRecord in $events) {
                if ($clock.Elapsed.TotalSeconds -ge $MaxSeconds) {
                    $row.Status='Partial';$row.Reason='TimeLimit';$row.Message='Collection stopped at the time budget.';break
                }
                $remaining--;$attemptedEvents++
                try {
                    $record=ConvertFrom-WIEvent -Event $eventRecord -ComputerName $computer
                    $recordTime=ConvertTo-WIHistoryUtc $record.ObservedAt
                    if ($null -ne $bootTime -and $recordTime -ge $bootTime) {
                        $record.BootId=$bootId
                        if ($record.Kind -eq 'ProcessStart') {
                            $record.ProcessKey=Get-WIProcessKey -ProcessId $record.ProcessId -CreationDate $record.CreationDate -ComputerName $record.ComputerName -BootId $bootId -ProcessGuid $record.ProcessGuid
                            if ($record.ProcessKey) {$record.Id=$record.ProcessKey}
                        }
                    }
                    $records.Add($record);$row.Count++
                } catch {
                    $row.Status='Partial';$row.Reason='EventParseFailure';$row.Errors += $_.Exception.Message
                } finally { if ($eventRecord -is [IDisposable]) { $eventRecord.Dispose() } }
            }
            if ($row.Count -eq 0 -and $row.Reason -notin @('EventLimit','TimeLimit','EventParseFailure')) {$row.Status='Partial';$row.Reason='NoMatchingEvents';$row.Message='No matching event was returned from this readable channel for the requested interval; recording coverage remains unverified.'}
            $starts=@($records.ToArray() | Where-Object {$_.Kind -eq 'ProcessStart' -and $_.Channel -eq $source.Channel})
            if ($starts.Count -gt 0) {
                $row.ConfiguredRecording='ProcessStartsObserved'
                if (@($starts | Where-Object {-not [string]::IsNullOrWhiteSpace([string]$_.CommandLine)}).Count -gt 0) {$row.CommandLineRecording='ObservedInSomeEvents'}
                else {$row.CommandLineRecording='AbsentInReturnedEvents';if($row.Status -eq 'Complete'){$row.Status='Partial';$row.Reason='CommandLineUnavailable';$row.Message='Process-start records were returned without command-line fields; the policy cause is unknown.'};$row.Limitations += 'Returned process-start events have no command line. The collector does not infer the exact policy state.'}
            }
        } catch {
            $failure=Get-WIHistoryErrorReason $_
            if ($failure -eq 'NoMatchingEvents') {
                $row.Reason='NoMatchingEvents';$row.Message='No matching events were returned in this interval from a readable channel; recording of each requested event type remains unverified.'
                $row.Status='Partial';$row.Limitations += 'Recording of the requested event categories could not be established from this interval.'
            } else {
                $row.Status='Unavailable';$row.Reason=$failure;$row.Message='The bounded provider query failed; no conclusion about activity is available.';$row.Errors=@($_.Exception.Message)
            }
        }
        $coverage.Add($row)
    }
    $clock.Stop()
    $merged=@(Merge-WIHistoryRecords -Records $records.ToArray())
    Resolve-WIHistoryLifetimes -Records $merged
    return [pscustomobject]@{
        SchemaVersion='1.1';CollectedAt=[datetime]::UtcNow.ToString('o');ComputerName=$computer;BootId=$bootId
        Records=$merged;Coverage=$coverage.ToArray();Diagnostics=@()
        Query=[pscustomobject]@{StartUtc=$start.ToString('o');EndUtc=$end.ToString('o');RequestedStartUtc=$start.ToString('o');RequestedEndUtc=$end.ToString('o');MaxEvents=$MaxEvents;MaxSeconds=$MaxSeconds;IncludePowerShell=[bool]$IncludePowerShell;ReturnedRecords=$merged.Count;RawEvents=$attemptedEvents;ElapsedMilliseconds=$clock.ElapsedMilliseconds;TimeBudget='Cooperative between provider operations; isolated module host provides the hard process deadline.'}
    }
}

function Get-WIRecordIdentity {
    [CmdletBinding()]
    param([object]$Record)
    $key=Get-WIProcessKey -ProcessId (Get-WIProperty $Record ProcessId) -CreationDate (Get-WIProperty $Record CreationDate) -ComputerName ([string](Get-WIProperty $Record ComputerName '')) -BootId (Get-WIProperty $Record BootId '') -ProcessGuid (Get-WIProperty $Record ProcessGuid)
    if ($key) { return $key }
    return [string](Get-WIProperty $Record Id '')
}

function Test-WIHistoryScope {
    [CmdletBinding()]
    param([object]$First,[object]$Second)
    $firstHost=[string](Get-WIProperty $First ComputerName '')
    $secondHost=[string](Get-WIProperty $Second ComputerName '')
    if ($firstHost -ine $secondHost) { return $false }
    $firstBoot=ConvertTo-WIHistoryBootId (Get-WIProperty $First BootId '')
    $secondBoot=ConvertTo-WIHistoryBootId (Get-WIProperty $Second BootId '')
    if (($firstBoot -or $secondBoot) -and $firstBoot -ine $secondBoot) { return $false }
    return $true
}

function Get-WIHistoricalTree {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][AllowEmptyCollection()][object[]]$Records,[string]$ComputerName='')
    $starts=@($Records | Where-Object {(Get-WIProperty $_ Kind '') -in @('ProcessStart','Process','ProcessStartEvent') -and (-not $ComputerName -or (Get-WIProperty $_ ComputerName '') -ieq $ComputerName)})
    $exits=@($Records | Where-Object {(Get-WIProperty $_ Kind '') -eq 'ProcessExit'})
    $byPid=@{};$byGuid=@{};$exitsByPid=@{}
    foreach ($entry in $starts) {
        $hostKey=([string](Get-WIProperty $entry ComputerName '')).ToLowerInvariant()
        $number=ConvertTo-WIHistoryPid (Get-WIProperty $entry ProcessId)
        if ($null -ne $number) {
            $indexKey=$hostKey+'|'+$number
            if (-not $byPid.ContainsKey($indexKey)) {$byPid[$indexKey]=New-Object 'Collections.Generic.List[object]'}
            $byPid[$indexKey].Add($entry)
        }
        $guidText=[string](ConvertTo-WIHistoryGuid (Get-WIProperty $entry ProcessGuid ''))
        if ($guidText) {
            $indexKey=$hostKey+'|'+$guidText.ToLowerInvariant()
            if (-not $byGuid.ContainsKey($indexKey)) {$byGuid[$indexKey]=New-Object 'Collections.Generic.List[object]'}
            $byGuid[$indexKey].Add($entry)
        }
    }
    foreach ($entry in $exits) {
        $hostKey=([string](Get-WIProperty $entry ComputerName '')).ToLowerInvariant()
        $number=ConvertTo-WIHistoryPid (Get-WIProperty $entry ProcessId)
        if ($null -ne $number) {
            $indexKey=$hostKey+'|'+$number
            if (-not $exitsByPid.ContainsKey($indexKey)) {$exitsByPid[$indexKey]=New-Object 'Collections.Generic.List[object]'}
            $exitsByPid[$indexKey].Add($entry)
        }
    }
    foreach ($child in $starts) {
        $childId=Get-WIRecordIdentity $child
        $childTime=ConvertTo-WIHistoryUtc (Get-WIProperty $child CreationDate)
        $parentNumber=ConvertTo-WIHistoryPid (Get-WIProperty $child ParentProcessId)
        $parentGuid=[string](ConvertTo-WIHistoryGuid (Get-WIProperty $child ParentProcessGuid ''))
        $evidence=@(Get-WIHistoryEvidenceRefs -Record $child)
        $row=[ordered]@{Relation='ParentProcess';ChildId=$childId;ChildProcessId=Get-WIProperty $child ProcessId;ParentId=$null;ParentProcessId=$parentNumber;ParentName=Get-WIProperty $child ParentProcessName;Confidence='Unknown';Reason='Parent instance could not be established.';EvidenceIds=$evidence;ChildCreationDate=Get-WIProperty $child CreationDate;ParentCreationDate=$null}
        if ($null -eq $childTime) {$row.Reason='Child creation timestamp is unavailable.';[pscustomobject]$row;continue}
        if ($null -eq $parentNumber -and -not $parentGuid) {$row.Reason='No parent identity was recorded.';[pscustomobject]$row;continue}
        if ($parentNumber -eq 0 -and -not $parentGuid) {$row.Relation='NoRecordedParent';$row.Reason='Parent process ID is zero.';[pscustomobject]$row;continue}
        $hostKey=([string](Get-WIProperty $child ComputerName '')).ToLowerInvariant()
        $candidates=@()
        if ($parentGuid) {
            $indexKey=$hostKey+'|'+$parentGuid.ToLowerInvariant()
            if ($byGuid.ContainsKey($indexKey)) {$candidates=@($byGuid[$indexKey].ToArray() | Where-Object {Test-WIHistoryScope $_ $child})}
            $row.Reason='Recorded ParentProcessGuid has no unique corresponding parent creation event.'
        } else {
            $indexKey=$hostKey+'|'+$parentNumber
            $pidCandidates=@()
            if ($byPid.ContainsKey($indexKey)) {$pidCandidates=@($byPid[$indexKey].ToArray() | Where-Object {Test-WIHistoryScope $_ $child})}
            $prior=@($pidCandidates | Where-Object {$t=ConvertTo-WIHistoryUtc (Get-WIProperty $_ CreationDate);$null -ne $t -and $t -le $childTime} | Sort-Object @{Expression={ConvertTo-WIHistoryUtc (Get-WIProperty $_ CreationDate)}} -Descending)
            if ($prior.Count -gt 0) {
                $latestTime=ConvertTo-WIHistoryUtc (Get-WIProperty $prior[0] CreationDate)
                $candidates=@($prior | Where-Object {(ConvertTo-WIHistoryUtc (Get-WIProperty $_ CreationDate)) -eq $latestTime})
            } elseif ($pidCandidates.Count -gt 0) {$row.Relation='RejectedParent';$row.Reason='Observed same-PID instances were created after the child or lack creation timestamps; PID reuse cannot establish ancestry.'}
        }
        # Multiple source observations for exactly the same identity are one candidate.
        $unique=@{};$identityConflict=$false
        foreach ($candidate in $candidates) {
            $candidateKey=Get-WIRecordIdentity $candidate
            if ($unique.ContainsKey($candidateKey)) {
                $firstPath=[string](Get-WIProperty $unique[$candidateKey] Path '')
                $nextPath=[string](Get-WIProperty $candidate Path '')
                if ($firstPath -and $nextPath -and $firstPath.Replace('/','\') -ine $nextPath.Replace('/','\')) {$identityConflict=$true}
            }
            $unique[$candidateKey]=$candidate
        }
        $candidates=@($unique.Values)
        if ($identityConflict) {$row.Relation='RejectedParent';$row.Reason='Conflicting image paths describe the same parent identity.';[pscustomobject]$row;continue}
        if ($candidates.Count -ne 1) {
            if ($candidates.Count -gt 1) {$row.Reason='Multiple parent instances match; correlation remains ambiguous.'}
            [pscustomobject]$row;continue
        }
        $parent=$candidates[0];$parentId=Get-WIRecordIdentity $parent
        $parentTime=ConvertTo-WIHistoryUtc (Get-WIProperty $parent CreationDate)
        if ($parentId -eq $childId -or $null -eq $parentTime -or $parentTime -gt $childTime -or (-not $parentGuid -and $parentTime -eq $childTime)) {
            $row.Relation='RejectedParent';$row.Reason='Parent chronology is equal, later, missing or self-referential; no ancestry is asserted.';[pscustomobject]$row;continue
        }
        $reportedPath=[string](Get-WIProperty $child ParentProcessName '')
        $candidatePath=[string](Get-WIProperty $parent Path (Get-WIProperty $parent ExecutablePath ''))
        if ($reportedPath -and $candidatePath -and $reportedPath.Replace('/','\') -ine $candidatePath.Replace('/','\')) {
            $row.Relation='RejectedParent';$row.Reason='Recorded parent image conflicts with the candidate instance.';[pscustomobject]$row;continue
        }
        $matchingExits=@();$exitKey=$hostKey+'|'+(ConvertTo-WIHistoryPid (Get-WIProperty $parent ProcessId))
        if ($exitsByPid.ContainsKey($exitKey)) {$matchingExits=$exitsByPid[$exitKey].ToArray()}
        $priorExit=@($matchingExits | Where-Object {
            if (-not (Test-WIHistoryScope $_ $parent)) {return $false}
            $exitTime=ConvertTo-WIHistoryUtc (Get-WIProperty $_ ObservedAt)
            if ($null -eq $exitTime -or $exitTime -lt $parentTime -or $exitTime -gt $childTime) {return $false}
            $exitGuid=[string](ConvertTo-WIHistoryGuid (Get-WIProperty $_ ProcessGuid ''))
            $candidateGuid=[string](ConvertTo-WIHistoryGuid (Get-WIProperty $parent ProcessGuid ''))
            if ($candidateGuid -and $exitGuid) {return $candidateGuid -ieq $exitGuid}
            return (ConvertTo-WIHistoryPid (Get-WIProperty $_ ProcessId)) -eq $parentNumber
        })
        if ($priorExit.Count -gt 0) {$row.Relation='RejectedParent';$row.Reason='A matching parent termination observation precedes child creation.';[pscustomobject]$row;continue}
        $row.ParentId=$parentId;$row.ParentName=Get-WIProperty $parent Name;$row.ParentCreationDate=Get-WIProperty $parent CreationDate
        $row.EvidenceIds=@(@($evidence)+@(Get-WIHistoryEvidenceRefs -Record $parent) | Sort-Object -Unique)
        if ($parentGuid) {$row.Confidence='Confirmed';$row.Reason='Child ParentProcessGuid identifies the recorded parent instance; chronology is consistent.'}
        else {$row.Confidence='Probable';$row.Reason='Latest observed same-host/boot parent PID has consistent creation chronology and image. Missing history can still conceal PID reuse.'}
        [pscustomobject]$row
    }
}

function Get-WIRepeatedExecution {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][AllowEmptyCollection()][object[]]$Records,[datetime]$StartUtc=([datetime]::UtcNow.AddMinutes(-30)),[datetime]$EndUtc=([datetime]::UtcNow))
    $windowStart=ConvertTo-WIHistoryUtc $StartUtc;$windowEnd=ConvertTo-WIHistoryUtc $EndUtc
    if ($windowStart -ge $windowEnd) {throw 'Repeated execution analysis requires an ascending interval.'}
    $groups=@{}
    $seen=@{}
    foreach ($record in $Records) {
        if ((Get-WIProperty $record Kind '') -ne 'ProcessStart') {continue}
        $time=ConvertTo-WIHistoryUtc (Get-WIProperty $record CreationDate)
        if ($null -eq $time -or $time -lt $windowStart -or $time -gt $windowEnd) {continue}
        $identity=Get-WIRecordIdentity $record
        if ($identity -and $seen.ContainsKey($identity)) {continue}
        if ($identity) {$seen[$identity]=$true}
        $path=[string](Get-WIProperty $record Path '')
        $command=Get-WIHistoryCommandText (Get-WIProperty $record CommandLine '')
        $parentPath=[string](Get-WIProperty $record ParentProcessName '')
        $groupKey=Get-WIHash -Text (([string](Get-WIProperty $record ComputerName '')).ToLowerInvariant()+'|'+$path.ToLowerInvariant()+'|'+$command.Trim()+'|'+$parentPath.ToLowerInvariant())
        if (-not $groups.ContainsKey($groupKey)) {$groups[$groupKey]=New-Object 'Collections.Generic.List[object]'}
        $groups[$groupKey].Add($record)
    }
    foreach ($groupKey in @($groups.Keys | Sort-Object)) {
        $items=@($groups[$groupKey].ToArray() | Sort-Object CreationDate)
        if ($items.Count -lt 2) {continue}
        $times=@($items | ForEach-Object {ConvertTo-WIHistoryUtc (Get-WIProperty $_ CreationDate)})
        $intervals=New-Object 'Collections.Generic.List[double]'
        for ($i=1;$i -lt $times.Count;$i++) {$intervals.Add(($times[$i]-$times[$i-1]).TotalSeconds)}
        $stats=$intervals.ToArray() | Measure-Object -Average -Minimum -Maximum
        $command=Get-WIHistoryCommandText (Get-WIProperty $items[0] CommandLine '')
        $stopNames=@();$startNames=@()
        foreach ($serviceCommand in [regex]::Matches($command,'(?i)\bnet(?:\.exe)?\s+(stop|start)\s+(?:"([^"]+)"|([A-Za-z0-9_.-]+))')) {
            $serviceTarget=if($serviceCommand.Groups[2].Success){$serviceCommand.Groups[2].Value}else{$serviceCommand.Groups[3].Value}
            if ($serviceCommand.Groups[1].Value -ieq 'stop') {$stopNames += $serviceTarget}else{$startNames += $serviceTarget}
        }
        $restartRequests=@($stopNames | Where-Object {$_ -in $startNames}).Count -gt 0
        $pattern='RepeatedStartsObserved'
        if (-not $command) {$pattern='RepeatedImageStartsCommandUnavailable'}
        elseif ($restartRequests) {$pattern='RepeatedServiceRestartRequests'}
        elseif ($items.Count -ge 3 -and [double]$stats.Minimum -gt 0 -and [double]$stats.Maximum -le ([double]$stats.Average*1.2) -and [double]$stats.Minimum -ge ([double]$stats.Average*0.8)) {$pattern='ApproximatelyPeriodicWithinObservedSpan'}
        $evidence=@($items | ForEach-Object {@(Get-WIHistoryEvidenceRefs -Record $_)} | Sort-Object -Unique)
        [pscustomobject]@{
            Id='Repetition:'+$groupKey;PatternKey=$groupKey;Name=Get-WIProperty $items[0] Name;Path=Get-WIProperty $items[0] Path
            ExecutionCount=$items.Count;CountBasis='Distinct recorded process-start identities; missing events and nonidentical cross-provider timestamps may affect the count.'
            FirstSeenUtc=$times[0].ToString('o');LastSeenUtc=$times[-1].ToString('o');AverageIntervalSeconds=[math]::Round([double]$stats.Average,6)
            MinimumIntervalSeconds=[double]$stats.Minimum;MaximumIntervalSeconds=[double]$stats.Maximum;ObservedSpanSeconds=($times[-1]-$times[0]).TotalSeconds
            RequestedStartUtc=$windowStart.ToString('o');RequestedEndUtc=$windowEnd.ToString('o');CommandPattern=if($command){$command}else{$null}
            ParentApplication=Get-WIProperty $items[0] ParentProcessName;BehaviorPattern=$pattern
            Continuity='NotEstablished';ContinuityReason='Finite observed starts do not establish continuous repetition beyond the returned evidence.'
            RootCause='Undetermined';Outcome='NotEstablished';ResourceImpact='NotMeasured';Confidence=if($command){'Confirmed'}else{'Probable'};EvidenceIds=$evidence
            Reason=if(-not $command){'Repeated starts of the same executable were recorded, but unavailable or redacted commands cannot establish that the same function was repeated.'}elseif($restartRequests){'Repeated process creation with a stop/start command was recorded. The requested service outcome and reason are not established by the command.'}else{'Repeated matching process-start observations; no assumption of failure or malicious intent.'}
            CommandSpecificity=if($command){'ExactCommandText'}else{'ExecutableOnly; command unavailable'}
        }
    }
}

function Get-WITerminalInvestigation {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][AllowEmptyCollection()][object[]]$Records, [AllowEmptyCollection()][object[]]$Relationships)
    $terminalNames=@('powershell.exe','pwsh.exe','cmd.exe','windowsterminal.exe','conhost.exe','openconsole.exe','wscript.exe','cscript.exe','bash.exe','wsl.exe')
    if (-not $PSBoundParameters.ContainsKey('Relationships')) { $Relationships = @(Get-WIHistoricalTree -Records $Records) }
    $byChild = @{}
    foreach ($edge in $Relationships) {
        $childId = [string]$edge.ChildId
        if ($byChild.ContainsKey($childId)) { $byChild[$childId] = $null }
        else { $byChild[$childId] = $edge }
    }
    foreach ($record in $Records) {
        if ((Get-WIProperty $record Kind '') -notin @('ProcessStart','Process','ProcessStartEvent')) {continue}
        $name=[string](Get-WIProperty $record Name '')
        if ($name.ToLowerInvariant() -notin $terminalNames) {continue}
        $identity=Get-WIRecordIdentity $record
        $relation = $byChild[[string]$identity]
        $confidence=if($null -ne $relation){$relation.Confidence}else{'Unknown'}
        $reason=if($null -ne $relation){$relation.Reason}else{'No unique parent relation was available.'}
        $launchReason=$reason
        if ($name -ieq 'WindowsTerminal.exe' -and ([string](Get-WIProperty $record CommandLine '')) -match '(?i)(?:^|\s)-Embedding(?:\s|$)') {
            $launchReason += ' COM activation hosting does not identify the original user/application requestor.'
        }
        [pscustomobject]@{
            Id=$identity;Name=$name;ProcessId=Get-WIProperty $record ProcessId;CreationDate=Get-WIProperty $record CreationDate
            ParentId=if($null -ne $relation){$relation.ParentId}else{$null};ParentProcessId=Get-WIProperty $record ParentProcessId
            ParentName=if($null -ne $relation){$relation.ParentName}else{Get-WIProperty $record ParentProcessName}
            Confidence=$confidence;Reason=$launchReason;EvidenceIds=if($null -ne $relation){@($relation.EvidenceIds)}else{@(Get-WIHistoryEvidenceRefs -Record $record)}
            Visibility='Unknown';VisibilityReason='Process creation and console-host presence do not prove that a window was visible in the user session.'
            CommandLine=Get-WIProperty $record CommandLine;State=Get-WIProperty $record State
        }
    }
}

Export-ModuleMember -Function @('Get-WITelemetryReadiness','Get-WIProcessHistory','ConvertFrom-WIEvent','Get-WIProcessKey','Get-WIHistoricalTree','Get-WIRepeatedExecution','Get-WITerminalInvestigation','Get-WIHistorySources')
