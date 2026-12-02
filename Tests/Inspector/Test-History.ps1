#requires -Version 5.1
# Synthetic XML and records only. No event-policy, process, service or network changes.
$historyRoot=Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'Core'
Import-Module (Join-Path $historyRoot 'InspectorHistory.psm1') -Force -ErrorAction Stop
$historyModule=Get-Module InspectorHistory

function ConvertTo-WITestEventXml {
    param([string]$Provider='Microsoft-Windows-Security-Auditing',[string]$Channel='Security',[int]$EventId=4688,[long]$RecordId=1,[string]$Time='2026-12-02T10:00:00.0000000Z',[hashtable]$Fields=@{},[string]$Computer='TESTHOST')
    $data=@($Fields.Keys | Sort-Object | ForEach-Object {'<Data Name="'+[Security.SecurityElement]::Escape([string]$_)+'">'+[Security.SecurityElement]::Escape([string]$Fields[$_])+'</Data>'}) -join ''
    return '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="'+$Provider+'"/><EventID>'+$EventId+'</EventID><TimeCreated SystemTime="'+$Time+'"/><EventRecordID>'+$RecordId+'</EventRecordID><Channel>'+$Channel+'</Channel><Computer>'+$Computer+'</Computer></System><EventData>'+$data+'</EventData></Event>'
}
function ConvertTo-WITestStart {
    param([long]$Number,[long]$Parent,[string]$Time,[string]$Name='tool.exe',[string]$Path='C:\Tools\tool.exe',[string]$Command='tool.exe',[string]$Guid='', [string]$ParentGuid='', [string]$ParentPath='', [string]$Boot='boot-a',[string]$Computer='TESTHOST')
    return [pscustomobject]@{Kind='ProcessStart';Id=Get-WIProcessKey -ProcessId $Number -CreationDate $Time -ComputerName $Computer -BootId $Boot -ProcessGuid $Guid;Name=$Name;Path=$Path;CommandLine=$Command;Source='Synthetic';State='StartRecorded';ObservedAt=$Time;CreationDate=$Time;ProcessId=$Number;ParentProcessId=$Parent;ProcessGuid=$Guid;ParentProcessGuid=$ParentGuid;ParentProcessName=$ParentPath;ComputerName=$Computer;BootId=$Boot;EvidenceIds=@('evidence-'+$Number+'-'+$Time)}
}

$fixtureHost = 'HOST'
$keyA=Get-WIProcessKey -ProcessId 42 -CreationDate '2026-12-02T10:00:00Z' -ComputerName $fixtureHost -BootId BOOT
$keyB=Get-WIProcessKey -ProcessId 42 -CreationDate '2026-12-02T10:00:01Z' -ComputerName $fixtureHost -BootId BOOT
$keyUtc=Get-WIProcessKey -ProcessId 42 -CreationDate '2026-12-02T13:00:00+03:00' -ComputerName $fixtureHost -BootId BOOT
Assert-WI -Condition ($keyA -ne $keyB -and $keyA -eq $keyUtc) -Message 'History: process identity distinguishes PID reuse and normalizes timestamp offsets.'
Assert-WI -Condition ($null -eq (Get-WIProcessKey -ProcessId 42 -CreationDate $null -ComputerName $fixtureHost -BootId BOOT)) -Message 'History: PID without reliable creation time or GUID yields no process key.'
$guidKey=Get-WIProcessKey -ProcessId 42 -CreationDate $null -ComputerName $fixtureHost -ProcessGuid '{11111111-1111-1111-1111-111111111111}'
Assert-WI -Condition ($guidKey -eq 'ProcessGuid:host:11111111-1111-1111-1111-111111111111') -Message 'History: valid Sysmon process GUID provides stable instance identity.'
Assert-WI -Condition ($null -eq (Get-WIProcessKey -ProcessId 4294967296 -CreationDate '2026-12-02T10:00:00Z')) -Message 'History: process IDs outside UInt32 are rejected.'

$xml=ConvertTo-WITestEventXml -Fields @{NewProcessId='0x100';ProcessId='0x80';NewProcessName='C:\Windows\System32\cmd.exe';CommandLine='cmd.exe /C "net stop HPAudioAnalytics & net start HPAudioAnalytics"';ParentProcessName='C:\HP\HPAudioAnalytics.exe'}
$start=ConvertFrom-WIEvent -Xml $xml -BootId boot-a
Assert-WI -Condition ($start.Kind -eq 'ProcessStart' -and $start.ProcessId -eq 256 -and $start.ParentProcessId -eq 128) -Message 'History: Security 4688 extracts hexadecimal process and creator IDs by XML field name.'
Assert-WI -Condition ($start.SourceRecordId -eq '1' -and $start.SourceEventId -eq 4688 -and $start.EvidenceIds.Count -eq 1 -and $start.Channel -eq 'Security') -Message 'History: channel, record ID, event ID and evidence reference are preserved.'
Assert-WI -Condition ($null -eq $start.WorkingDirectory -and $start.State -eq 'StartRecorded') -Message 'History: Security data does not invent working directory or current process state.'
$emptyCommand=ConvertFrom-WIEvent -Xml (ConvertTo-WITestEventXml -Fields @{NewProcessId='0x101';ProcessId='0x80';NewProcessName='C:\app.exe'})
Assert-WI -Condition ($null -eq $emptyCommand.CommandLine) -Message 'History: unavailable command line stays null.'
$exit=ConvertFrom-WIEvent -Xml (ConvertTo-WITestEventXml -EventId 4689 -RecordId 2 -Time '2026-12-02T10:00:02Z' -Fields @{ProcessId='0x100';ProcessName='C:\Windows\System32\cmd.exe';Status='0x00000000'})
Assert-WI -Condition ($exit.Kind -eq 'ProcessExit' -and $exit.ExitStatus -eq '0x00000000' -and $null -eq $exit.CreationDate -and $null -eq $exit.ProcessKey) -Message 'History: termination observation retains exit code without fabricating its process creation timestamp.'
$sysmon=ConvertFrom-WIEvent -Xml (ConvertTo-WITestEventXml -Provider 'Microsoft-Windows-Sysmon' -Channel 'Microsoft-Windows-Sysmon/Operational' -EventId 1 -RecordId 3 -Fields @{ProcessId='256';ProcessGuid='{11111111-1111-1111-1111-111111111111}';ParentProcessId='128';ParentProcessGuid='{22222222-2222-2222-2222-222222222222}';Image='C:\Windows\System32\cmd.exe';ParentImage='C:\HP\HPAudioAnalytics.exe';UtcTime='2026-12-02 10:00:00.0000000';CurrentDirectory='D:\Projects\Demo\';CommandLine=$start.CommandLine}) -BootId boot-a
Assert-WI -Condition ($sysmon.WorkingDirectory -eq 'D:\Projects\Demo\' -and $sysmon.WorkingDirectorySource -eq 'SysmonRecordedCurrentDirectory' -and $sysmon.Id -like 'ProcessGuid:*') -Message 'History: Sysmon working directory is attributed to its recorded source and GUID is preferred.'
$sysmonExit=ConvertFrom-WIEvent -Xml (ConvertTo-WITestEventXml -Provider 'Microsoft-Windows-Sysmon' -Channel 'Microsoft-Windows-Sysmon/Operational' -EventId 5 -Fields @{ProcessId='256';ProcessGuid=$sysmon.ProcessGuid;Image=$sysmon.Path;UtcTime='2026-12-02 10:00:02.0000000'}) -BootId boot-a
Assert-WI -Condition ($sysmonExit.Kind -eq 'ProcessExit' -and $sysmonExit.ProcessKey -eq $sysmon.ProcessKey) -Message 'History: Sysmon termination references the same GUID identity without needing a start timestamp.'
$task=ConvertFrom-WIEvent -Xml (ConvertTo-WITestEventXml -Provider 'Microsoft-Windows-TaskScheduler' -Channel 'Microsoft-Windows-TaskScheduler/Operational' -EventId 201 -Fields @{TaskName='\SQLChat Embedding';TaskInstanceId='{33333333-3333-3333-3333-333333333333}';ActionName='pwsh.exe';ResultCode='13'})
Assert-WI -Condition ($task.Kind -eq 'TaskEvent' -and $task.ResultCode -eq '13' -and $task.State -eq 'ActionCompleted') -Message 'History: SQLChat-style task result 13 remains a raw application result rather than an invented Windows error.'
$service=ConvertFrom-WIEvent -Xml (ConvertTo-WITestEventXml -Provider 'Service Control Manager' -Channel System -EventId 7036 -Fields @{param1='HP Audio Analytics Service';param2='قيد التشغيل'})
Assert-WI -Condition ($service.Kind -eq 'ServiceEvent' -and $service.ServiceState -eq 'قيد التشغيل' -and $null -eq $service.ServiceName -and $service.State -eq 'StateChangeRecorded') -Message 'History: SCM localized state and display name are retained without guessing internal service name or English state text.'
$logon=ConvertFrom-WIEvent -Xml (ConvertTo-WITestEventXml -EventId 4624 -Fields @{TargetUserName='Majed';TargetLogonId='0x123';LogonType='3'})
Assert-WI -Condition ($logon.Kind -eq 'Logon' -and $logon.LogonType -eq '3') -Message 'History: network logon remains distinguishable from interactive logon.'
$psEvent=ConvertFrom-WIEvent -Xml (ConvertTo-WITestEventXml -Provider 'Microsoft-Windows-PowerShell' -Channel 'Microsoft-Windows-PowerShell/Operational' -EventId 4104 -Fields @{ScriptBlockText='secret-unclassified-text';ScriptBlockId='abc';Path='C:\scripts\one.ps1'})
Assert-WI -Condition (($psEvent | ConvertTo-Json -Depth 5) -notmatch 'secret-unclassified-text') -Message 'History: PowerShell script-block contents are not retained by the event parser.'
$blocked=$false
try {$null=ConvertFrom-WIEvent -Xml '<!DOCTYPE Event [<!ENTITY secret SYSTEM "file:///etc/passwd">]><Event><System>&secret;</System></Event>'}catch{$blocked=$true}
Assert-WI -Condition $blocked -Message 'History: XML external entity and DTD processing are prohibited.'

$merged=@(& $historyModule {param($a,$b) Merge-WIHistoryRecords -Records @($a,$b)} $start $sysmon)
Assert-WI -Condition ($merged.Count -eq 1 -and $merged[0].EvidenceIds.Count -eq 2 -and $merged[0].ProcessGuid -eq $sysmon.ProcessGuid -and $merged[0].SourceRecords.Count -eq 2) -Message 'History: exact cross-provider start identities merge while retaining both source evidence records.'
$near=ConvertFrom-WIEvent -Xml (ConvertTo-WITestEventXml -RecordId 4 -Time '2026-12-02T10:00:00.001Z' -Fields @{NewProcessId='0x100';ProcessId='0x80';NewProcessName=$start.Path;CommandLine=$start.CommandLine}) -BootId boot-a
$notMerged=@(& $historyModule {param($a,$b) Merge-WIHistoryRecords -Records @($a,$b)} $near $sysmon)
Assert-WI -Condition ($notMerged.Count -eq 2) -Message 'History: nearby timestamps alone do not merge two start identities.'

$parent=ConvertTo-WITestStart -Number 128 -Parent 4 -Time '2026-12-02T09:59:00Z' -Name HPAudioAnalytics.exe -Path 'C:\HP\HPAudioAnalytics.exe' -Guid '{22222222-2222-2222-2222-222222222222}'
$tree=@(Get-WIHistoricalTree -Records @($parent,$sysmon))
$edge=@($tree | Where-Object {$_.ChildProcessId -eq 256})[0]
Assert-WI -Condition ($edge.Confidence -eq 'Confirmed' -and $edge.ParentId -eq $parent.Id) -Message 'History: matching Sysmon ParentProcessGuid and valid chronology establish recorded parent instance.'
$parentPlain=ConvertTo-WITestStart -Number 128 -Parent 4 -Time '2026-12-02T09:59:00Z' -Name HPAudioAnalytics.exe -Path 'C:\HP\HPAudioAnalytics.exe'
$tree=@(Get-WIHistoricalTree -Records @($parentPlain,$start))
$edge=@($tree | Where-Object {$_.ChildProcessId -eq 256})[0]
Assert-WI -Condition ($edge.Confidence -eq 'Probable' -and $edge.ParentId -eq $parentPlain.Id) -Message 'History: PID/time-only ancestry is qualified because missing history can conceal reuse.'
$newParent=ConvertTo-WITestStart -Number 128 -Parent 4 -Time '2026-12-02T10:00:01Z' -Name unrelated.exe -Path 'C:\Other\unrelated.exe'
$tree=@(Get-WIHistoricalTree -Records @($newParent,$start))
$edge=@($tree | Where-Object {$_.ChildProcessId -eq 256})[0]
Assert-WI -Condition ($edge.Relation -eq 'RejectedParent' -and $null -eq $edge.ParentId) -Message 'History: parent PID reused after child creation is rejected.'
$parentExit=[pscustomobject]@{Kind='ProcessExit';ProcessId=128;ComputerName='TESTHOST';BootId='boot-a';ObservedAt='2026-12-02T09:59:59Z';ProcessGuid=$parent.ProcessGuid}
$tree=@(Get-WIHistoricalTree -Records @($parent,$parentExit,$sysmon))
$edge=@($tree | Where-Object {$_.ChildProcessId -eq 256})[0]
Assert-WI -Condition ($edge.Relation -eq 'RejectedParent') -Message 'History: a parent terminated before the child cannot be attached to its tree.'
$otherBoot=ConvertTo-WITestStart -Number 128 -Parent 4 -Time '2026-12-02T09:59:00Z' -Path 'C:\HP\HPAudioAnalytics.exe' -Boot boot-b
$tree=@(Get-WIHistoricalTree -Records @($otherBoot,$start))
$edge=@($tree | Where-Object {$_.ChildProcessId -eq 256})[0]
Assert-WI -Condition ($null -eq $edge.ParentId) -Message 'History: process ancestry never crosses known boot identities.'
$equalParent=ConvertTo-WITestStart -Number 128 -Parent 4 -Time '2026-12-02T10:00:00Z' -Path 'C:\HP\HPAudioAnalytics.exe'
$tree=@(Get-WIHistoricalTree -Records @($equalParent,$start))
$edge=@($tree | Where-Object {$_.ChildProcessId -eq 256})[0]
Assert-WI -Condition ($edge.Relation -eq 'RejectedParent') -Message 'History: ambiguous equal creation timestamps do not establish ancestry.'

$restart2=ConvertFrom-WIEvent -Xml (ConvertTo-WITestEventXml -RecordId 5 -Time '2026-12-02T10:00:09Z' -Fields @{NewProcessId='0x102';ProcessId='0x80';NewProcessName=$start.Path;CommandLine=$start.CommandLine;ParentProcessName=$start.ParentProcessName}) -BootId boot-a
$repeats=@(Get-WIRepeatedExecution -Records @($start,$restart2) -StartUtc '2026-12-02T09:59:00Z' -EndUtc '2026-12-02T10:20:00Z')
Assert-WI -Condition ($repeats.Count -eq 1 -and $repeats[0].ExecutionCount -eq 2 -and $repeats[0].AverageIntervalSeconds -eq 9 -and $repeats[0].BehaviorPattern -eq 'RepeatedServiceRestartRequests') -Message 'History: HP-style repeated stop/start requests have measured intervals and a request-based classification.'
Assert-WI -Condition ($repeats[0].Continuity -eq 'NotEstablished' -and $repeats[0].RootCause -eq 'Undetermined' -and $repeats[0].Outcome -eq 'NotEstablished' -and $repeats[0].ResourceImpact -eq 'NotMeasured') -Message 'History: two restart requests prove neither continuity, successful restart, root cause nor historical resource impact.'
$duplicates=@(Get-WIRepeatedExecution -Records @($start,$start,$restart2) -StartUtc '2026-12-02T09:59:00Z' -EndUtc '2026-12-02T10:20:00Z')
Assert-WI -Condition ($duplicates[0].ExecutionCount -eq 2) -Message 'History: repeated references to the same start identity do not inflate execution count.'
$serviceA=ConvertTo-WITestStart -Number 700 -Parent 1 -Time '2026-12-02T10:00:00Z' -Command 'net stop Alpha & net start Beta'
$serviceB=ConvertTo-WITestStart -Number 701 -Parent 1 -Time '2026-12-02T10:00:09Z' -Command 'net stop Alpha & net start Beta'
$differentServices=@(Get-WIRepeatedExecution -Records @($serviceA,$serviceB) -StartUtc '2026-12-02T09:59:00Z' -EndUtc '2026-12-02T10:20:00Z')
Assert-WI -Condition ($differentServices[0].BehaviorPattern -ne 'RepeatedServiceRestartRequests') -Message 'History: stopping one service and starting another is not labeled a restart of the same service.'

$hermes=ConvertTo-WITestStart -Number 500 -Parent 4 -Time '2026-12-02T10:00:00Z' -Name pythonw.exe -Path 'C:\Python\pythonw.exe' -Command 'pythonw.exe -m hermes_cli.main gateway run'
$hermesChild=ConvertTo-WITestStart -Number 501 -Parent 500 -Time '2026-12-02T10:00:01Z' -Name powershell.exe -Path 'C:\Windows\powershell.exe' -Command 'powershell.exe Get-CimInstance' -ParentPath $hermes.Path
$terminal=ConvertTo-WITestStart -Number 502 -Parent 600 -Time '2026-12-02T10:00:02Z' -Name WindowsTerminal.exe -Path 'C:\WindowsApps\WindowsTerminal.exe' -Command 'WindowsTerminal.exe -Embedding'
$terminals=@(Get-WITerminalInvestigation -Records @($hermes,$hermesChild,$terminal))
Assert-WI -Condition ($terminals.Count -eq 2 -and @($terminals | Where-Object {$_.ProcessId -eq 501})[0].ParentName -eq 'pythonw.exe' -and @($terminals | Where-Object {$_.ProcessId -eq 501})[0].Confidence -eq 'Probable') -Message 'History: Hermes-style terminal child is connected to evidence-qualified parent ancestry.'
Assert-WI -Condition (@($terminals | Where-Object {$_.Visibility -ne 'Unknown'}).Count -eq 0 -and @($terminals | Where-Object {$_.ProcessId -eq 502})[0].Reason -match 'COM activation') -Message 'History: terminal/conhost presence never proves visible UI, and COM activation is not original caller attribution.'

$ready=@(Get-WITelemetryReadiness -StartUtc '2026-12-02T09:00:00Z' -EndUtc '2026-12-02T10:00:00Z')
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    Assert-WI -Condition ($ready.Count -eq 4 -and @($ready | Where-Object {$_.Status -ne 'Unsupported'}).Count -eq 0) -Message 'History: non-Windows telemetry explicitly reports Unsupported rather than empty success.'
}
$readinessCases=& $historyModule {
    function Test-WIWindows {return $true}
    function Get-WinEvent {
        [CmdletBinding()]param([string]$ListLog,[string]$LogName,[switch]$Oldest,[int]$MaxEvents)
        if ($ListLog -eq 'Security') {throw [UnauthorizedAccessException]::new('Synthetic access denial')}
        if ($ListLog -eq 'Microsoft-Windows-Sysmon/Operational') {
            $e=New-Object Management.Automation.ErrorRecord((New-Object Exception('Synthetic missing channel')),'NoMatchingLogsFound',[Management.Automation.ErrorCategory]::ObjectNotFound,$ListLog)
            $PSCmdlet.ThrowTerminatingError($e)
        }
        if ($ListLog -eq 'Microsoft-Windows-TaskScheduler/Operational') {return [pscustomobject]@{IsEnabled=$false}}
        if ($ListLog -eq 'System') {return [pscustomobject]@{IsEnabled=$true}}
        return [pscustomobject]@{TimeCreated=[datetime]'2026-12-02T09:30:00Z'}
    }
    @(Get-WITelemetryReadiness -StartUtc '2026-12-02T09:00:00Z' -EndUtc '2026-12-02T10:00:00Z')
}
Assert-WI -Condition (@($readinessCases | Where-Object Source -eq Security)[0].Reason -eq 'AccessDenied') -Message 'History: denied log access is reported distinctly from missing events.'
Assert-WI -Condition (@($readinessCases | Where-Object Source -eq Sysmon)[0].Reason -eq 'ChannelMissing') -Message 'History: missing optional Sysmon channel is reported without installation or policy changes.'
Assert-WI -Condition (@($readinessCases | Where-Object Source -eq TaskScheduler)[0].Reason -eq 'ChannelDisabled') -Message 'History: disabled Task Scheduler channel is distinct from an empty readable channel.'
Assert-WI -Condition (@($readinessCases | Where-Object Source -eq ServiceControlManager)[0].Reason -eq 'RetentionBoundary' -and @($readinessCases | Where-Object Source -eq ServiceControlManager)[0].Status -eq 'Partial') -Message 'History: request before the oldest retained event produces an explicit coverage gap.'
$lifeRecords=@($sysmon,$sysmonExit)
& $historyModule {param($records) Resolve-WIHistoryLifetimes -Records $records} $lifeRecords
Assert-WI -Condition ($sysmon.LifecycleState -eq 'TerminationCorrelated' -and $sysmon.TerminationConfidence -eq 'Confirmed' -and $sysmon.ExitDate) -Message 'History: GUID termination evidence establishes exited lifecycle separately from start observation.'
& $historyModule {param($records) Resolve-WIHistoryLifetimes -Records $records} @($restart2)
Assert-WI -Condition ($restart2.LifecycleState -eq 'CurrentStateUnknown' -and $null -eq $restart2.ExitDate) -Message 'History: missing termination record never labels a historical process as currently running.'

$boundedXml=@(
    (ConvertTo-WITestEventXml -RecordId 10 -Time '2026-12-02T10:00:10Z' -Fields @{NewProcessId='0x110';ProcessId='0x80';NewProcessName='C:\Tool\one.exe'}),
    (ConvertTo-WITestEventXml -RecordId 11 -Time '2026-12-02T10:00:11Z' -Fields @{NewProcessId='0x111';ProcessId='0x80';NewProcessName='C:\Tool\two.exe'}),
    (ConvertTo-WITestEventXml -RecordId 12 -Time '2026-12-02T10:00:12Z' -Fields @{NewProcessId='0x112';ProcessId='0x80';NewProcessName='C:\Tool\three.exe'})
)
$bounded=& $historyModule {
    param($Fixtures)
    $state=@{Filters=New-Object 'Collections.Generic.List[object]'}
    function Test-WIWindows {return $true}
    function Get-CimInstance {[CmdletBinding()]param([string]$ClassName);return [pscustomobject]@{LastBootUpTime=[datetime]'2026-12-02T08:00:00Z'}}
    function Get-WITelemetryReadiness {
        param($StartUtc,$EndUtc,[switch]$IncludePowerShell)
        foreach($source in @(Get-WIHistorySources)){ConvertTo-WIHistoryCoverage -Source $source.Source -Channel $source.Channel -Status Complete -Reason Readable -Message 'Synthetic readable provider'}
    }
    function Get-WinEvent {
        [CmdletBinding()]param([hashtable]$FilterHashtable,[int]$MaxEvents)
        $state.Filters.Add([pscustomobject]@{Filter=$FilterHashtable;Maximum=$MaxEvents})
        return $Fixtures
    }
    $result=Get-WIProcessHistory -StartUtc '2026-12-02T10:00:00Z' -EndUtc '2026-12-02T10:01:00Z' -MaxEvents 2
    [pscustomobject]@{Result=$result;Filters=$state.Filters.ToArray()}
} $boundedXml
Assert-WI -Condition ($bounded.Result.Records.Count -eq 2 -and $bounded.Filters.Count -eq 1 -and $bounded.Filters[0].Maximum -eq 3 -and $bounded.Filters[0].Filter.ContainsKey('StartTime') -and $bounded.Filters[0].Filter.ContainsKey('Id')) -Message 'History: provider-side time/ID filter and shared event budget limit collection across channels.'
Assert-WI -Condition (@($bounded.Result.Coverage | Where-Object {$_.Reason -eq 'EventLimit'}).Count -eq 4 -and $bounded.Result.Query.RawEvents -eq 2) -Message 'History: truncation and unqueried providers explicitly remain evidence gaps.'
$unknownBoot=ConvertTo-WITestStart -Number 128 -Parent 4 -Time '2026-12-02T09:59:00Z' -Path 'C:\HP\HPAudioAnalytics.exe' -Boot ''
$tree=@(Get-WIHistoricalTree -Records @($unknownBoot,$start))
Assert-WI -Condition ($null -eq @($tree | Where-Object {$_.ChildProcessId -eq 256})[0].ParentId) -Message 'History: unknown boot identity is not silently promoted to a known-boot parent match.'
$conflictingParent=ConvertTo-WITestStart -Number 128 -Parent 4 -Time '2026-12-02T09:59:00Z' -Path 'C:\Other\unrelated.exe'
$tree=@(Get-WIHistoricalTree -Records @($parentPlain,$conflictingParent,$start))
Assert-WI -Condition (@($tree | Where-Object {$_.ChildProcessId -eq 256})[0].Relation -eq 'RejectedParent') -Message 'History: conflicting records of one parent identity remain ambiguous rather than selecting an arbitrary image.'
$currentParent=ConvertTo-WITestStart -Number 801 -Parent 0 -Time '2026-12-02T09:59:00Z'
$currentParent.Kind='Process'
$currentChild=ConvertTo-WITestStart -Number 802 -Parent 801 -Time '2026-12-02T10:00:00Z';$currentChild.Kind='ProcessStartEvent'
$tree=@(Get-WIHistoricalTree -Records @($currentParent,$currentChild))
Assert-WI -Condition (@($tree | Where-Object {$_.ChildProcessId -eq 802})[0].Confidence -eq 'Probable') -Message 'History: current CIM processes and captured start events share the same qualified identity correlation.'
$bootStringKey=Get-WIProcessKey -ProcessId 42 -CreationDate '2026-12-02T10:00:00Z' -ComputerName $fixtureHost -BootId '2026-12-02T08:00:00Z'
$bootDateKey=Get-WIProcessKey -ProcessId 42 -CreationDate '2026-12-02T10:00:00Z' -ComputerName $fixtureHost -BootId ([datetime]'2026-12-02T08:00:00Z')
$bootOffsetKey=Get-WIProcessKey -ProcessId 42 -CreationDate '2026-12-02T10:00:00Z' -ComputerName $fixtureHost -BootId '2026-12-02T11:00:00+03:00'
Assert-WI -Condition ($bootStringKey -eq $bootDateKey -and $bootDateKey -eq $bootOffsetKey) -Message 'History: boot timestamps normalize across JSON strings, DateTime objects and timezone offsets.'
$noEvidenceParent=ConvertTo-WITestStart -Number 901 -Parent 0 -Time '2026-12-02T09:59:00Z';$noEvidenceParent.PSObject.Properties.Remove('EvidenceIds')
$noEvidenceChild=ConvertTo-WITestStart -Number 902 -Parent 901 -Time '2026-12-02T10:00:00Z';$noEvidenceChild.PSObject.Properties.Remove('EvidenceIds')
$tree=@(Get-WIHistoricalTree -Records @($noEvidenceParent,$noEvidenceChild))
$noEvidenceEdge=@($tree | Where-Object {$_.ChildProcessId -eq 902})[0]
Assert-WI -Condition ($noEvidenceEdge.EvidenceIds -contains $noEvidenceParent.Id -and $noEvidenceEdge.EvidenceIds -contains $noEvidenceChild.Id) -Message 'History: current-process relations without event references fall back to resolvable record IDs.'
foreach ($sentinelText in @('[OMITTED FROM EXPORT]','[REDACTED]','[UNAVAILABLE: denied]','')) {
    $redactedFirst=ConvertTo-WITestStart -Number 910 -Parent 1 -Time '2026-12-02T10:00:00Z' -Command $sentinelText
    $redactedSecond=ConvertTo-WITestStart -Number 911 -Parent 1 -Time '2026-12-02T10:00:09Z' -Command $sentinelText
    $redactedRepeats=@(Get-WIRepeatedExecution -Records @($redactedFirst,$redactedSecond) -StartUtc '2026-12-02T09:59:00Z' -EndUtc '2026-12-02T10:20:00Z')
    Assert-WI -Condition ($redactedRepeats.Count -eq 1 -and $redactedRepeats[0].Confidence -eq 'Probable' -and $redactedRepeats[0].BehaviorPattern -eq 'RepeatedImageStartsCommandUnavailable' -and $redactedRepeats[0].CommandSpecificity -ne 'ExactCommandText' -and $null -eq $redactedRepeats[0].CommandPattern) -Message ('History: command sentinel/missing value cannot become a confirmed repeated command: '+$sentinelText)
}

$appCrashXml = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Application Error"/><EventID>1000</EventID><TimeCreated SystemTime="2026-12-02T10:05:00.0000000Z"/><EventRecordID>201</EventRecordID><Channel>Application</Channel><Computer>TESTHOST</Computer></System><EventData><Data>worker.exe</Data><Data>1.0.0</Data><Data>0</Data><Data>faultmod.dll</Data><Data>1.0</Data><Data>0</Data><Data>c0000005</Data><Data>0</Data><Data>100</Data><Data>0</Data><Data>D:\Apps\worker.exe</Data></EventData></Event>'
$appCrash = ConvertFrom-WIEvent -Xml $appCrashXml
Assert-WI -Condition ($appCrash.Kind -eq 'ApplicationEvent' -and $appCrash.State -eq 'ApplicationFaultRecorded' -and $appCrash.Path -eq 'D:\Apps\worker.exe' -and $appCrash.FaultingModule -eq 'faultmod.dll' -and $appCrash.ExceptionCode -eq 'c0000005') -Message 'History: Application Error 1000 parses positional fields without inventing causes.'

$dotNetXml = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name=".NET Runtime"/><EventID>1026</EventID><TimeCreated SystemTime="2026-12-02T10:05:05.0000000Z"/><EventRecordID>202</EventRecordID><Channel>Application</Channel><Computer>TESTHOST</Computer></System><EventData><Data>Application: AppClient.exe' + "`n" + 'Exception Info: secret-canary-stack-trace</Data></EventData></Event>'
$dotNetEvent = ConvertFrom-WIEvent -Xml $dotNetXml
Assert-WI -Condition ($dotNetEvent.Kind -eq 'ApplicationEvent' -and $dotNetEvent.Name -eq 'AppClient.exe' -and ($dotNetEvent | ConvertTo-Json -Depth 4) -notmatch 'secret-canary-stack-trace') -Message 'History: .NET Runtime 1026 keeps application name while omitting arbitrary stack dump text.'

$bootEvent = ConvertFrom-WIEvent -Xml (ConvertTo-WITestEventXml -Provider 'Microsoft-Windows-Kernel-Power' -Channel 'System' -EventId 41 -RecordId 203)
Assert-WI -Condition ($bootEvent.Kind -eq 'BootEvent' -and $bootEvent.State -eq 'UnexpectedPowerLossRecorded') -Message 'History: Kernel-Power event 41 records unexpected power-loss state.'

$netProfileEvent = ConvertFrom-WIEvent -Xml (ConvertTo-WITestEventXml -Provider 'Microsoft-Windows-NetworkProfile' -Channel 'Microsoft-Windows-NetworkProfile/Operational' -EventId 10000 -RecordId 204 -Fields @{Name='CorporateWiFi';Guid='{44444444-4444-4444-4444-444444444444}'})
Assert-WI -Condition ($netProfileEvent.Kind -eq 'NetworkEvent' -and $netProfileEvent.State -eq 'NetworkConnected' -and $netProfileEvent.NetworkName -eq 'CorporateWiFi') -Message 'History: NetworkProfile 10000 parses connection state safely.'

$defaultSources = @(Get-WIHistorySources)
$extendedSources = @(Get-WIHistorySources -IncludeExtended)
Assert-WI -Condition ($defaultSources.Count -eq 4 -and $extendedSources.Count -eq 6) -Message 'History: extended boot and application sources are additive while preserving default source set.'

$liveSyntheticTerminal = [pscustomobject]@{Kind='Process';Id='Process:999999:2026-12-02T10:00:00Z';Name='powershell.exe';ProcessId=999999;ParentProcessId=1;CreationDate='2026-12-02T10:00:00Z';CommandLine='powershell.exe';ComputerName='TESTHOST';BootId='boot-a';State='Observed';EvidenceIds=@('live-term')}
$termCheck = @(Get-WITerminalInvestigation -Records @($hermesChild, $liveSyntheticTerminal))
$histTerm = @($termCheck | Where-Object { $_.ProcessId -eq 501 })[0]
$liveTerm = @($termCheck | Where-Object { $_.ProcessId -eq 999999 })[0]
Assert-WI -Condition ($histTerm.Visibility -eq 'Unknown' -and $histTerm.MainWindowObservation.Status -eq 'HistoricalRecordOnly' -and $liveTerm.Visibility -eq 'Unknown' -and $liveTerm.MainWindowObservation.Status -eq 'Unavailable') -Message 'History: terminal MainWindowObservation handles historical and inaccessible live PIDs safely without falsifying visibility.'
