#requires -Version 5.1
# End-to-end synthetic acceptance. These fixtures do not claim live Windows validation.
$acceptanceRoot=Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
Import-Module (Join-Path $acceptanceRoot 'Core/Inspector.psm1') -Force -DisableNameChecking -ErrorAction Stop
Import-Module (Join-Path $acceptanceRoot 'Core/InspectorContracts.psm1') -DisableNameChecking -ErrorAction Stop
$acceptanceDirectory=Join-Path ([IO.Path]::GetTempPath()) ('wi-acceptance-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $acceptanceDirectory
$acceptanceWindow=@{Window='Custom';StartUtc=[datetime]'2026-12-02T09:50:00Z';EndUtc=[datetime]'2026-12-02T10:20:00Z'}

function ConvertTo-WIAcceptanceStart {
    param([long]$Number,[long]$Parent,[string]$Time,[string]$Name,[string]$Path,[string]$Command,[string]$Guid='', [string]$ParentGuid='', [string]$ParentPath='')
    return [pscustomobject]@{
        IsSynthetic=$true;Kind='ProcessStart';Id=('synthetic-start-'+$Number+'-'+$Time);Name=$Name;Path=$Path;ExecutablePath=$Path;CommandLine=$Command
        Source='SyntheticAcceptance';State='StartRecorded';ObservedAt=$Time;CreationDate=$Time;ProcessId=$Number;ParentProcessId=$Parent
        ProcessGuid=$Guid;ParentProcessGuid=$ParentGuid;ParentProcessName=$ParentPath;ComputerName='SYNTHETIC-ACCEPTANCE';BootId='synthetic-boot'
        EvidenceIds=@('synthetic-event-'+$Number+'-'+$Time)
    }
}
function ConvertTo-WIAcceptanceTask {
    param([string]$Name,[string]$Execute,[string]$Arguments,[int]$Result=0,[string]$Account='SyntheticUser')
    return [pscustomobject]@{
        IsSynthetic=$true;Kind='Task';Id=('SyntheticTask:\'+$Name);Name=$Name;TaskName=$Name;TaskPath='\';Path=$Execute;CommandLine=$null
        Source='SyntheticAcceptance';State='Configured';ObservedAt='2026-12-02T10:10:00Z';UserId=$Account;LogonType='Interactive';RunLevel='Limited';Enabled=$true
        LastTaskResult=$Result;LastRunTime='2026-12-02T10:00:00Z';Triggers=@([pscustomobject]@{Type='MSFT_TaskLogonTrigger';Enabled=$true})
        Actions=@([pscustomobject]@{Execute=$Execute;Arguments=$Arguments;WorkingDirectory=''})
    }
}
function Write-WIAcceptanceSnapshot {
    param([string]$Name,[object[]]$Records,[object[]]$Coverage=@())
    if ($Coverage.Count -eq 0) {$Coverage=@([pscustomobject]@{Source='SyntheticAcceptance';Status='Complete';Count=$Records.Count;Reason='SyntheticFixtureOnly';Message='Synthetic fixture; no live Windows source was queried.';Errors=@();Limitations=@()})}
    $snapshot=[pscustomobject]@{IsSynthetic=$true;SchemaVersion='1.1';ComputerName='SYNTHETIC-ACCEPTANCE';BootId='synthetic-boot';CollectedAt='2026-12-02T10:10:00Z';Scope=[pscustomobject]@{scopeId='synthetic-acceptance';view='Scan';profile='Quick'};Records=@($Records);Coverage=@($Coverage);Diagnostics=@()}
    $path=Join-Path $acceptanceDirectory ($Name+'.json')
    [IO.File]::WriteAllText($path,($snapshot | ConvertTo-Json -Depth 20),(New-Object Text.UTF8Encoding($false)))
    return $path
}
function Save-WIAcceptanceResult {
    param([string]$Name,[object]$Result)
    $path=Join-Path $acceptanceDirectory ($Name+'-result.json')
    [IO.File]::WriteAllText($path,($Result | ConvertTo-Json -Depth 28),(New-Object Text.UTF8Encoding($false)))
    return $path
}

try {
    # HP: two explicit restart requests are not a proven continuous or successful restart loop.
    $hpParent=ConvertTo-WIAcceptanceStart -Number 100 -Parent 4 -Time '2026-12-02T09:59:00Z' -Name HPAudioAnalytics.exe -Path 'C:\HP\HPAudioAnalytics.exe' -Command 'C:\HP\HPAudioAnalytics.exe' -Guid '11111111-1111-1111-1111-111111111111'
    $hpCommand='cmd.exe /C "net stop HPAudioAnalytics & net start HPAudioAnalytics"'
    $hpFirst=ConvertTo-WIAcceptanceStart -Number 101 -Parent 100 -Time '2026-12-02T10:00:00Z' -Name cmd.exe -Path 'C:\Windows\System32\cmd.exe' -Command $hpCommand -ParentGuid $hpParent.ProcessGuid -ParentPath $hpParent.Path
    $hpSecond=ConvertTo-WIAcceptanceStart -Number 102 -Parent 100 -Time '2026-12-02T10:00:09Z' -Name cmd.exe -Path $hpFirst.Path -Command $hpCommand -ParentGuid $hpParent.ProcessGuid -ParentPath $hpParent.Path
    $hpFile=Write-WIAcceptanceSnapshot -Name hp-two-requests -Records @($hpParent,$hpFirst,$hpSecond)
    $hpResults=@(Get-WIInspectorResult -View History -InputSnapshot $hpFile @acceptanceWindow)
    Assert-WI -Condition ($hpResults.Count -eq 1 -and (Test-WIResult -Result $hpResults[0]).IsValid) -Message 'Acceptance HP: imported synthetic history produces exactly one valid automation result.'
    $hp=$hpResults[0];$hpRepeat=@($hp.extensions.inspector.data.repetitions)
    Assert-WI -Condition ($hpRepeat.Count -eq 1 -and $hpRepeat[0].ExecutionCount -eq 2 -and $hpRepeat[0].AverageIntervalSeconds -eq 9) -Message 'Acceptance HP: two requests retain exact count and nine-second interval.'
    Assert-WI -Condition ($hpRepeat[0].Continuity -eq 'NotEstablished' -and $hpRepeat[0].RootCause -eq 'Undetermined' -and $hpRepeat[0].Outcome -eq 'NotEstablished') -Message 'Acceptance HP: no unsupported intentional-design, continuous-loop or successful-restart conclusion is emitted.'
    Assert-WI -Condition (@($hp.extensions.inspector.data.records | Where-Object {-not $_.IsSynthetic}).Count -eq 0 -and $hp.extensions.inspector.host.computerName -eq 'SYNTHETIC-ACCEPTANCE') -Message 'Acceptance provenance: imported source remains explicitly synthetic and is not relabeled as the execution host.'
    $null=Save-WIAcceptanceResult -Name hp-two-requests -Result $hp

    # Hermes: attribute a command shell through parent GUID evidence, not the python filename.
    $hermes=ConvertTo-WIAcceptanceStart -Number 200 -Parent 4 -Time '2026-12-02T09:59:00Z' -Name pythonw.exe -Path 'C:\Python\pythonw.exe' -Command 'pythonw.exe -m hermes_cli.main gateway run' -Guid '22222222-2222-2222-2222-222222222222'
    $hermesChild=ConvertTo-WIAcceptanceStart -Number 201 -Parent 200 -Time '2026-12-02T10:00:00Z' -Name powershell.exe -Path 'C:\Windows\powershell.exe' -Command 'powershell.exe Get-CimInstance Win32_Process' -ParentGuid $hermes.ProcessGuid -ParentPath $hermes.Path
    $hermesFile=Write-WIAcceptanceSnapshot -Name hermes -Records @($hermes,$hermesChild)
    $hermesResult=Get-WIInspectorResult -View History -InputSnapshot $hermesFile @acceptanceWindow
    $hermesTerminal=@($hermesResult.extensions.inspector.data.terminals | Where-Object {$_.ProcessId -eq 201})
    Assert-WI -Condition ($hermesTerminal.Count -eq 1 -and $hermesTerminal[0].Confidence -eq 'Confirmed' -and $hermesTerminal[0].ParentName -eq 'pythonw.exe') -Message 'Acceptance Hermes: child terminal source follows recorded parent-instance evidence.'
    Assert-WI -Condition ($hermesTerminal[0].Visibility -eq 'Unknown') -Message 'Acceptance Hermes: no tray or visible-window claim is inferred from a background interpreter.'
    $null=Save-WIAcceptanceResult -Name hermes -Result $hermesResult

    # SQLChat: decode as data, preserve application result semantics, redact secrets.
    $sentinel=Join-Path $acceptanceDirectory 'must-not-be-executed.txt'
    $decodedPayload='$apiKey = "fixture-api-key-9937"; [IO.File]::WriteAllText('''+$sentinel.Replace("'","''")+''',''unexpected execution''); exit 13'
    $encodedPayload=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($decodedPayload))
    $sqlTask=ConvertTo-WIAcceptanceTask -Name 'SQLChat BGE-M3 Embedding Service' -Execute 'C:\Program Files\PowerShell\7\pwsh.exe' -Arguments ('-NoProfile -EncodedCommand '+$encodedPayload) -Result 13
    $sqlFile=Write-WIAcceptanceSnapshot -Name sqlchat -Records @($sqlTask)
    $sqlResult=Get-WIInspectorResult -View Scan -InputSnapshot $sqlFile
    $sqlReview=@($sqlResult.findings | Where-Object {$_.ruleId -eq 'Inspector.TASK_RESULT_REVIEW'})
    Assert-WI -Condition ($sqlReview.Count -eq 1 -and $sqlReview[0].summary -match 'custom stage|application/action' -and $sqlReview[0].summary -notmatch 'invalid data') -Message 'Acceptance SQLChat: exit 13 is reported as an application/stage result requiring evidence.'
    $sqlInspect=Get-WIInspectorResult -View Inspect -InputSnapshot $sqlFile -RecordId $sqlTask.Id
    $sqlJson=$sqlInspect | ConvertTo-Json -Depth 28
    Assert-WI -Condition ($sqlInspect.extensions.inspector.data.inspection.DecodeSucceeded -and -not $sqlInspect.extensions.inspector.data.inspection.Executed -and -not (Test-Path -LiteralPath $sentinel)) -Message 'Acceptance SQLChat: Base64 payload is decoded without executing its sentinel command.'
    Assert-WI -Condition ($sqlJson -notmatch [regex]::Escape($encodedPayload) -and $sqlJson -notmatch 'fixture-api-key-9937' -and $sqlInspect.extensions.inspector.redaction.applied) -Message 'Acceptance SQLChat: both encoded original and decoded API key are absent from automation output.'
    $null=Save-WIAcceptanceResult -Name sqlchat -Result $sqlInspect

    # LM Studio: matching function/account is a possible duplicate, different commands are separate.
    $lmStartup=[pscustomobject]@{IsSynthetic=$true;Kind='Startup';Id='SyntheticStartup:LMStudio';Name='LM Studio';Path='C:\Program Files\LM Studio\LM Studio.exe';TargetPath='C:\Program Files\LM Studio\LM Studio.exe';CommandLine='"C:\Program Files\LM Studio\LM Studio.exe" --run-as-service';Source='SyntheticAcceptance';ObservedAt='2026-12-02T10:10:00Z';State='Configured';UserId='SyntheticUser';Scope='CurrentUser';WorkingDirectory=''}
    $lmSame=ConvertTo-WIAcceptanceTask -Name 'LM Studio same function' -Execute $lmStartup.Path -Arguments '--run-as-service'
    $lmDifferent=ConvertTo-WIAcceptanceTask -Name 'LM Studio update check' -Execute $lmStartup.Path -Arguments '--check-update'
    $lmDifferentFile=Write-WIAcceptanceSnapshot -Name lm-different-functions -Records @($lmStartup,$lmDifferent)
    $lmDifferentResult=Get-WIInspectorResult -View Scan -InputSnapshot $lmDifferentFile
    Assert-WI -Condition (@($lmDifferentResult.findings | Where-Object {$_.ruleId -eq 'Inspector.POSSIBLE_DUPLICATE_STARTUP'}).Count -eq 0) -Message 'Acceptance LM Studio: shared executable with different startup functions is not treated as duplicate.'
    $lmSameFile=Write-WIAcceptanceSnapshot -Name lm-matching-function -Records @($lmStartup,$lmSame,$lmDifferent)
    $lmSameResult=Get-WIInspectorResult -View Scan -InputSnapshot $lmSameFile
    Assert-WI -Condition (@($lmSameResult.findings | Where-Object {$_.ruleId -eq 'Inspector.POSSIBLE_DUPLICATE_STARTUP'}).Count -eq 1) -Message 'Acceptance LM Studio: matching account/executable/arguments produces one qualified possible-duplicate finding.'
    $null=Save-WIAcceptanceResult -Name lm-matching-function -Result $lmSameResult

    # OpenVPN: a netsh launch shows an attempted command, not verified configuration drift.
    $vpn=ConvertTo-WIAcceptanceStart -Number 300 -Parent 4 -Time '2026-12-02T09:59:00Z' -Name agent_ovpnconnect.exe -Path 'C:\OpenVPN\agent_ovpnconnect.exe' -Command 'agent_ovpnconnect.exe' -Guid '33333333-3333-3333-3333-333333333333'
    $netsh=ConvertTo-WIAcceptanceStart -Number 301 -Parent 300 -Time '2026-12-02T10:00:00Z' -Name netsh.exe -Path 'C:\Windows\System32\netsh.exe' -Command 'netsh.exe interface ipv4 add dnsservers name="Ethernet" address=1.1.1.1' -ParentGuid $vpn.ProcessGuid -ParentPath $vpn.Path
    $vpnFile=Write-WIAcceptanceSnapshot -Name openvpn-requests -Records @($vpn,$netsh)
    $vpnResult=Get-WIInspectorResult -View History -InputSnapshot $vpnFile @acceptanceWindow
    $vpnEdges=@($vpnResult.extensions.inspector.data.relationships | Where-Object {$_.ChildProcessId -eq 301})
    Assert-WI -Condition ($vpnEdges.Count -eq 1 -and $vpnEdges[0].Confidence -eq 'Confirmed' -and $vpnResult.extensions.inspector.data.network.Count -eq 0) -Message 'Acceptance OpenVPN: launcher relationship is recorded without inventing successful DNS changes or network measurements.'
    Assert-WI -Condition (@($vpnResult.findings | Where-Object {$_.ruleId -match 'ConfigurationDrift|UnexpectedConnection'}).Count -eq 0) -Message 'Acceptance OpenVPN: a command alone does not prove configuration drift or an unexpected connection.'
    $null=Save-WIAcceptanceResult -Name openvpn-requests -Result $vpnResult

    # NextDNS: discovery of a residual candidate performs no removal.
    $residualSentinel=Join-Path $acceptanceDirectory 'NextDNS-candidate.txt';[IO.File]::WriteAllText($residualSentinel,'synthetic candidate retained')
    $residual=[pscustomobject]@{IsSynthetic=$true;Kind='ResidualFolder';Id='SyntheticResidual:NextDNS';Name='NextDNS';Path=$residualSentinel;Source='SyntheticAcceptance';State='Candidate';ObservedAt='2026-12-02T10:10:00Z';ReferenceCount=0;Ownership='Unverified'}
    $nextFile=Write-WIAcceptanceSnapshot -Name nextdns-candidate -Records @($residual)
    $nextResult=Get-WIInspectorResult -View Search -Query NextDNS -InputSnapshot $nextFile
    Assert-WI -Condition ($nextResult.extensions.inspector.data.records.Count -eq 1 -and $nextResult.extensions.inspector.data.records[0].State -eq 'Candidate' -and (Test-Path -LiteralPath $residualSentinel) -and [IO.File]::ReadAllText($residualSentinel) -eq 'synthetic candidate retained') -Message 'Acceptance NextDNS: a residual search preserves the candidate and makes no deletion or ownership claim.'
    $null=Save-WIAcceptanceResult -Name nextdns-candidate -Result $nextResult

    # Missing permission plus reused PID: both must remain explicit, never empty success.
    $reused=ConvertTo-WIAcceptanceStart -Number 400 -Parent 4 -Time '2026-12-02T10:00:10Z' -Name unrelated.exe -Path 'C:\Other\unrelated.exe' -Command unrelated.exe
    $olderChild=ConvertTo-WIAcceptanceStart -Number 401 -Parent 400 -Time '2026-12-02T10:00:00Z' -Name cmd.exe -Path 'C:\Windows\cmd.exe' -Command 'cmd.exe /c task'
    $deniedCoverage=@([pscustomobject]@{Source='Security';Status='Unavailable';Count=0;Reason='AccessDenied';Message='Synthetic access denial; recording policy state is unknown.';Errors=@('Synthetic denied read');Limitations=@()})
    $reuseFile=Write-WIAcceptanceSnapshot -Name permissions-pid-reuse -Records @($reused,$olderChild) -Coverage $deniedCoverage
    $reuseResult=Get-WIInspectorResult -View History -InputSnapshot $reuseFile @acceptanceWindow
    $reuseEdge=@($reuseResult.extensions.inspector.data.relationships | Where-Object {$_.ChildProcessId -eq 401})
    Assert-WI -Condition ($reuseResult.executionStatus -eq 'Partial' -and $reuseResult.extensions.inspector.evidenceGaps.Count -ge 1 -and $reuseResult.extensions.inspector.evidenceGaps[0].Reason -eq 'AccessDenied') -Message 'Acceptance permissions: inaccessible source survives import as an explicit EvidenceGap.'
    Assert-WI -Condition ($reuseEdge.Count -eq 1 -and $reuseEdge[0].Relation -eq 'RejectedParent' -and $null -eq $reuseEdge[0].ParentId) -Message 'Acceptance PID reuse: a later process with the same parent PID is never attached to the older child.'
    $null=Save-WIAcceptanceResult -Name permissions-pid-reuse -Result $reuseResult

    # Raw opaque commands are omitted even when a heuristic cannot know their secret names.
    $secretA=ConvertTo-WIAcceptanceStart -Number 500 -Parent 4 -Time '2026-12-02T10:00:00Z' -Name pwsh.exe -Path 'C:\PS\pwsh.exe' -Command 'pwsh.exe --custom-value opaque-private-fixture-7413'
    $secretA | Add-Member -NotePropertyName ParentCommandLine -NotePropertyValue 'parent.exe --custom-value opaque-parent-fixture-7413'
    $secretB=ConvertTo-WIAcceptanceStart -Number 501 -Parent 4 -Time '2026-12-02T10:00:09Z' -Name pwsh.exe -Path $secretA.Path -Command $secretA.CommandLine
    $secretFile=Write-WIAcceptanceSnapshot -Name opaque-redaction -Records @($secretA,$secretB)
    $secretResult=Get-WIInspectorResult -View History -InputSnapshot $secretFile @acceptanceWindow
    $secretJson=$secretResult | ConvertTo-Json -Depth 28
    Assert-WI -Condition ($secretJson -notmatch 'opaque-private-fixture-7413|opaque-parent-fixture-7413') -Message 'Acceptance redaction: raw command patterns and parent command lines cannot bypass raw-content omission.'
    Assert-WI -Condition ($secretResult.extensions.inspector.redaction.warnings.Count -gt 0 -and $secretResult.extensions.inspector.redaction.rawContentOmitted) -Message 'Acceptance redaction: the output carries mandatory redaction metadata and non-exhaustive-detection warning.'
    $null=Save-WIAcceptanceResult -Name opaque-redaction -Result $secretResult

    $artifacts=@(Get-ChildItem -LiteralPath $acceptanceDirectory -Filter '*-result.json' -File)
    $invalid=@($artifacts | Where-Object {-not (Test-WIResult -Result (Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json)).IsValid})
    Assert-WI -Condition ($artifacts.Count -eq 8 -and $invalid.Count -eq 0) -Message 'Acceptance automation: eight saved synthetic result artifacts round-trip through the common contract.'
} finally {
    if (Test-Path -LiteralPath $acceptanceDirectory) {Remove-Item -LiteralPath $acceptanceDirectory -Recurse -Force}
}
