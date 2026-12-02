#requires -Version 5.1
$networkModulePath=Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'Core/InspectorNetwork.psm1'
Import-Module $networkModulePath -Force -DisableNameChecking -ErrorAction Stop
$networkModule=Get-Module InspectorNetwork
$sampleBefore=@([pscustomobject]@{ProcessId=10;Name='python.exe';CreationDate='2026-12-02T12:00:00Z';KernelModeTime=10000000;UserModeTime=20000000;WorkingSetSize=1000})
$sampleAfter=@([pscustomobject]@{ProcessId=10;Name='python.exe';CreationDate='2026-12-02T12:00:00Z';KernelModeTime=20000000;UserModeTime=30000000;WorkingSetSize=2000})
$sampleRows=@(& $networkModule {param($a,$b) Measure-WIProcessDelta -Before $a -After $b -ElapsedSeconds 2 -LogicalProcessors 4} $sampleBefore $sampleAfter)
Assert-WI ($sampleRows[0].CPUPercent -eq 25 -and $sampleRows[0].CPUDeltaSeconds -eq 2) 'CPU percentage uses measured delta, elapsed time and logical processor normalization.'
Assert-WI ($sampleRows[0].WorkingSetBytes -eq 2000 -and $sampleRows[0].MemoryMeaning -match 'shared') 'Working set is labeled without claiming exclusive physical memory.'
$sampleAfter[0].CreationDate='2026-12-02T12:00:00.1000000Z'
$sampleRows=@(& $networkModule {param($a,$b) Measure-WIProcessDelta -Before $a -After $b -ElapsedSeconds 2 -LogicalProcessors 4} $sampleBefore $sampleAfter)
Assert-WI ($null -eq $sampleRows[0].CPUPercent -and $sampleRows[0].DataQuality -eq 'Unavailable') 'Reused PID even 100 milliseconds later has no fabricated CPU delta.'
$sampleAfter[0].CreationDate=$sampleBefore[0].CreationDate;$sampleAfter[0].UserModeTime=$null
$sampleRows=@(& $networkModule {param($a,$b) Measure-WIProcessDelta -Before $a -After $b -ElapsedSeconds 2 -LogicalProcessors 4} $sampleBefore $sampleAfter)
Assert-WI ($null -eq $sampleRows[0].CPUPercent) 'Missing CPU counters are unknown rather than zero.'
$scopeA=[pscustomobject]@{View='Scan';Profile='Quick';StartUtc='2026-12-02T11:00:00Z';EndUtc='2026-12-02T12:00:00Z'}
$scopeB=[pscustomobject]@{View='Scan';Profile='Quick';StartUtc='2026-12-02T12:00:00Z';EndUtc='2026-12-02T13:00:00Z'}
$recordA=[pscustomobject]@{Kind='Task';Id='task|one';Name='one';Source='Tasks';State='Ready';ObservedAt='2026-12-02T12:00:00Z'}
$before=[pscustomobject]@{ComputerName='FixtureHost';BootId='boot-one';Scope=$scopeA;CollectedAt='2026-12-02T12:00:00Z';Records=@($recordA);Coverage=@([pscustomobject]@{Source='Tasks';Status='Complete'})}
$after=[pscustomobject]@{ComputerName='FixtureHost';BootId='boot-one';Scope=$scopeB;CollectedAt='2026-12-02T13:00:00Z';Records=@();Coverage=@([pscustomobject]@{Source='Tasks';Status='Complete'})}
$difference=Compare-WIInventory -Before $before -After $after
Assert-WI ($difference.Comparable -and $difference.Changes.Count -eq 1 -and $difference.Changes[0].ChangeType -eq 'Removed') 'Current inventories ignore capture-window timestamps and compare matching complete scope.'
$after.Coverage[0].Status='Unavailable'
$difference=Compare-WIInventory -Before $before -After $after
Assert-WI ($difference.Changes[0].ChangeType -eq 'Incomparable' -and @($difference.Changes | Where-Object ChangeType -eq 'Removed').Count -eq 0) 'Unavailable later coverage never becomes a deletion.'
$after.Coverage[0].Status='Complete';$after.ComputerName='DifferentHost'
$difference=Compare-WIInventory -Before $before -After $after
Assert-WI (-not $difference.Comparable -and $difference.Changes.Count -eq 0) 'Different hosts cannot produce an inventory change claim.'
$after.ComputerName='FixtureHost';$after.Scope=[pscustomobject]@{View='Scan';Profile='Full'}
$difference=Compare-WIInventory -Before $before -After $after
Assert-WI (-not $difference.Comparable) 'Different collection profiles are incomparable.'
$after.Scope=$scopeB;$after.Records=@([pscustomobject]@{Kind='Task';Id='task|one';Name='one';Source='Tasks';State='Disabled';ObservedAt='2026-12-02T13:00:00Z'})
$difference=Compare-WIInventory -Before $before -After $after
Assert-WI ($difference.Changes[0].ChangeType -eq 'Modified') 'A changed observed task state is reported with exact record identity.'
$after.Records[0].State=$null
$difference=Compare-WIInventory -Before $before -After $after
Assert-WI ($difference.Changes[0].ChangeType -eq 'Incomparable') 'A property becoming unreadable is not claimed as a configuration change.'
$after.Records[0].State='Ready'
$difference=Compare-WIInventory -Before $before -After $after
Assert-WI ($difference.Changes.Count -eq 0) 'Observation time alone does not create a changed-record finding.'
$before.Scope=$null
$difference=Compare-WIInventory -Before $before -After $after
Assert-WI (-not $difference.Comparable) 'Older snapshots without explicit scope are not treated as fully comparable.'
$before.Scope=$scopeA;$after.Records=@()
$before.Records=@([pscustomobject]@{Kind='Process';Id='process-10';Name='python.exe';ProcessId=10;CreationDate='2026-12-02T12:00:00Z';Source='Win32_Process'})
$before.Coverage=@([pscustomobject]@{Source='Processes';Status='Complete'});$after.Coverage=@([pscustomobject]@{Source='Processes';Status='Complete'})
$difference=Compare-WIInventory -Before $before -After $after
Assert-WI ($difference.Changes[0].ChangeType -eq 'Removed') 'Process records map Win32_Process provider evidence to Processes inventory coverage.'
$before.BootId=$null
$difference=Compare-WIInventory -Before $before -After $after
Assert-WI ($difference.Changes[0].ChangeType -eq 'Incomparable') 'Old process snapshots without boot context cannot establish lifetime changes.'
$before.BootId='boot-one';$before.Scope=[pscustomobject]@{View='History';StartUtc='2026-12-02T11:00:00Z';EndUtc='2026-12-02T12:00:00Z'}
$after.Scope=[pscustomobject]@{View='History';StartUtc='2026-12-02T12:00:00Z';EndUtc='2026-12-02T13:00:00Z'}
$difference=Compare-WIInventory -Before $before -After $after
Assert-WI (-not $difference.Comparable) 'Different historical event windows define different populations and cannot be diffed as deletions.'
if(-not (& $networkModule {Test-WIWindows})){
    $passive=Get-WINetworkContext
    Assert-WI (-not $passive.ProbeRequested -and $passive.Coverage[0].Status -eq 'Unsupported') 'Passive network mode does not manufacture Windows network results on Linux.'
    $sampling=Get-WIProcessResources -Seconds 1
    Assert-WI ($sampling.Records.Count -eq 0 -and $sampling.Coverage[0].Status -eq 'Unsupported') 'Unsupported resource sampling has explicit coverage, not synthetic zero utilization.'
}

$ipScopes = @{
    '0.0.0.0' = 'Unspecified'
    '127.0.0.1' = 'Loopback'
    '10.20.30.40' = 'PrivateRFC1918'
    '172.16.1.2' = 'PrivateRFC1918'
    '192.168.10.5' = 'PrivateRFC1918'
    '100.64.5.6' = 'CarrierGradeNAT'
    '169.254.8.9' = 'LinkLocal'
    '1.1.1.1' = 'ExternalPublic'
}
foreach ($addrKey in $ipScopes.Keys) {
    $actualScope = & $networkModule { param($ip) Get-WIIpDestinationScope -AddressText $ip } $addrKey
    Assert-WI ($actualScope -eq $ipScopes[$addrKey]) ("Network destination scope maps $addrKey to $($ipScopes[$addrKey]).")
}

$liveEval = Get-WINetworkLiveTelemetryEvaluation
Assert-WI ($liveEval.Kind -eq 'NetworkTelemetryCapability' -and -not $liveEval.Supported -and $liveEval.State -in @('Unavailable', 'Unsupported')) 'Live per-process byte measurement evaluation explicitly refuses inferred estimates.'
if (& $networkModule { Test-WIWindows }) {
    Assert-WI ($liveEval.EvaluatedMechanisms.Count -ge 4 -and $liveEval.Reason -eq 'ReliablePerProcessMeasurementUnavailable') 'Windows telemetry evaluation documents evaluated native ETW/API/SRUM constraints.'
}

$mappedDest = & $networkModule { param($r) Get-WIComparisonCoverageSource -Record $r -BeforeCoverage @{} -AfterCoverage @{} } ([pscustomobject]@{Kind='NetworkDestination';Source='Network.Destinations'})
Assert-WI ($mappedDest -eq 'Network.Destinations') 'Comparison coverage maps new native network kinds to their coverage sources.'
