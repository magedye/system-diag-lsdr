#requires -Version 5.1
$repoRoot=Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
Import-Module (Join-Path $repoRoot 'Core/InspectorServiceAnalysis.psm1') -Force

function ConvertTo-ServiceTestRecord {
    param([string]$Id,[string]$Kind,[string]$Time,[hashtable]$Fields=@{})
    $record=[ordered]@{Id=$Id;Kind=$Kind;ObservedAt=$Time;ComputerName='TEST-HOST';BootId='boot-1';EvidenceIds=@($Id)}
    foreach($field in $Fields.Keys){$record[$field]=$Fields[$field]}
    return [PSCustomObject]$record
}

$first=ConvertTo-ServiceTestRecord -Id 'hp-1' -Kind ProcessStart -Time '2026-12-02T11:13:16Z' -Fields @{Path='C:\Windows\System32\cmd.exe';CommandLine='cmd.exe /C "net stop HPAudioAnalytics & net start HPAudioAnalytics"'}
$second=ConvertTo-ServiceTestRecord -Id 'hp-2' -Kind ProcessStart -Time '2026-12-02T11:13:25Z' -Fields @{Path='C:\Windows\System32\cmd.exe';CommandLine='cmd.exe /C "net stop HPAudioAnalytics & net start HPAudioAnalytics"'}
$analysis=@(Get-WIServiceRestartAnalysis -Records @($first,$second))
Assert-WI -Condition ($analysis.Count -eq 1 -and $analysis[0].RestartRequestCount -eq 2 -and $analysis[0].RestartRequests.AverageIntervalSeconds -eq 9) -Message 'Two HP restart command observations are counted with their actual nine-second interval.'
Assert-WI -Condition ($analysis[0].Continuity -eq 'NotEstablished' -and $analysis[0].RootCause -eq 'Undetermined' -and $null -eq $analysis[0].ActualRestartCount -and $analysis[0].Outcome -eq 'NotEstablished') -Message 'Two restart requests prove neither continuous restarts, successful completion nor an intended root cause.'
Assert-WI -Condition ($analysis[0].EvidenceIds.Count -eq 2 -and $analysis[0].FailureEventCount -eq 0 -and $analysis[0].Confidence -eq 'Unknown') -Message 'A command target remains an unverified literal service identity without a service catalog.'

$failA1=ConvertTo-ServiceTestRecord -Id 'fail-a-1' -Kind ServiceEvent -Time '2026-12-02T11:14:00Z' -Fields @{ServiceName='ServiceA';SourceEventId=7031}
$failA2=ConvertTo-ServiceTestRecord -Id 'fail-a-2' -Kind ServiceEvent -Time '2026-12-02T11:14:10Z' -Fields @{ServiceName='ServiceA';SourceEventId=7034}
$failB=ConvertTo-ServiceTestRecord -Id 'fail-b-1' -Kind ServiceEvent -Time '2026-12-02T11:14:12Z' -Fields @{ServiceName='ServiceB';SourceEventId=7031}
$failures=@(Get-WIServiceRestartAnalysis -Records @($failA1,$failA2,$failB))
$serviceA=@($failures|Where-Object ServiceName -eq ServiceA)[0]
$serviceB=@($failures|Where-Object ServiceName -eq ServiceB)[0]
Assert-WI -Condition ($failures.Count -eq 2 -and $serviceA.FailureEventCount -eq 2 -and $serviceB.FailureEventCount -eq 1) -Message 'SCM failures of different services are never pooled into one generic restart loop.'
Assert-WI -Condition ($serviceA.FailureEvents.AverageIntervalSeconds -eq 10 -and $null -eq $serviceB.FailureEvents.AverageIntervalSeconds) -Message 'Failure intervals are computed only between observations for the same exact service target.'

$state=ConvertTo-ServiceTestRecord -Id 'state-a-1' -Kind ServiceEvent -Time '2026-12-02T11:14:15Z' -Fields @{ServiceName='ServiceA';SourceEventId=7036;ServiceState='En fonctionnement'}
$states=@(Get-WIServiceRestartAnalysis -Records @($failA1,$state))
Assert-WI -Condition ($states[0].StateChangeEventCount -eq 1 -and $states[0].StateChanges[0].ReportedState -eq 'En fonctionnement' -and $states[0].Outcome -eq 'NotEstablished') -Message 'Localized SCM state text is retained without treating English keywords as successful restart proof.'

$different=ConvertTo-ServiceTestRecord -Id 'different' -Kind ProcessStart -Time '2026-12-02T11:14:20Z' -Fields @{Path='C:\Windows\System32\cmd.exe';CommandLine='cmd.exe /C "net stop ServiceA & net start ServiceB"'}
$echo=ConvertTo-ServiceTestRecord -Id 'echo' -Kind ProcessStart -Time '2026-12-02T11:14:21Z' -Fields @{Path='C:\Windows\System32\cmd.exe';CommandLine='cmd.exe /C "echo net stop ServiceA & net start ServiceA"'}
$scriptText=ConvertTo-ServiceTestRecord -Id 'script' -Kind ProcessStart -Time '2026-12-02T11:14:22Z' -Fields @{Path='C:\Program Files\PowerShell\7\pwsh.exe';CommandLine='pwsh.exe -Command "Write-Output ''net stop ServiceA & net start ServiceA''"'}
Assert-WI -Condition (@(Get-WIServiceRestartAnalysis -Records @($different,$echo,$scriptText)).Count -eq 0) -Message 'Different-service pairs and quoted/echoed script text do not become service restart requests.'

$catalog=ConvertTo-ServiceTestRecord -Id 'svc-hp' -Kind Service -Time '2026-12-02T11:15:00Z' -Fields @{Name='HPAudioAnalytics';ServiceName='HPAudioAnalytics';DisplayName='HP Audio Analytics';ExecutablePath='C:\Drivers\HP\HPAudioAnalytics.exe'}
$exe=ConvertTo-ServiceTestRecord -Id 'exe-hp' -Kind ProcessStart -Time '2026-12-02T11:13:23Z' -Fields @{Path='C:\Drivers\HP\HPAudioAnalytics.exe';CommandLine='C:\Drivers\HP\HPAudioAnalytics.exe'}
$displayRequest=ConvertTo-ServiceTestRecord -Id 'display-request' -Kind ProcessStart -Time '2026-12-02T11:13:30Z' -Fields @{Path='C:\Windows\System32\cmd.exe';CommandLine='cmd.exe /d /s /c "net stop "HP Audio Analytics" && net start "HP Audio Analytics""'}
$mapped=@(Get-WIServiceRestartAnalysis -Records @($catalog,$first,$exe,$displayRequest))
Assert-WI -Condition ($mapped.Count -eq 1 -and $mapped[0].ServiceName -eq 'HPAudioAnalytics' -and $mapped[0].RestartRequestCount -eq 2 -and $mapped[0].ExecutableStartObservationCount -eq 1) -Message 'An unambiguous supplied service catalog connects exact names, display tokens and an observed executable path.'
Assert-WI -Condition ($mapped[0].ExecutableMapping.Confidence -eq 'Inferred' -and $mapped[0].EvidenceIds -contains 'svc-hp' -and $null -eq $mapped[0].ActualRestartCount) -Message 'Service executable mapping remains inferred and does not prove a historical restart outcome.'
$duplicate=@(Get-WIServiceRestartAnalysis -Records @($first,$first,$second))
Assert-WI -Condition ($duplicate[0].RestartRequestCount -eq 2) -Message 'Duplicate copies of the same observed event/process identity do not inflate counts.'

$otherHost=ConvertTo-ServiceTestRecord -Id 'other-host' -Kind ServiceEvent -Time '2026-12-02T11:14:15Z' -Fields @{ServiceName='ServiceA';SourceEventId=7031;ComputerName='ANOTHER-HOST'}
$separate=@(Get-WIServiceRestartAnalysis -Records @($failA1,$otherHost))
Assert-WI -Condition ($separate.Count -eq 2) -Message 'Service observations from different computers remain separate.'
$sharedCatalog=ConvertTo-ServiceTestRecord -Id 'svc-shared' -Kind Service -Time '2026-12-02T11:15:00Z' -Fields @{Name='DifferentService';ServiceName='DifferentService';ExecutablePath='C:\Drivers\HP\HPAudioAnalytics.exe'}
Assert-WI -Condition (@(Get-WIServiceRestartAnalysis -Records @($catalog,$sharedCatalog,$exe)).Count -eq 0) -Message 'A shared executable path cannot uniquely attribute a process start to one service.'
