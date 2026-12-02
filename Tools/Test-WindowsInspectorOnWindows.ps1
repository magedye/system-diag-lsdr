#requires -Version 5.1
<#
.SYNOPSIS
Collects bounded, sanitized Windows acceptance evidence for the current shell.
.DESCRIPTION
Verifies the package before importing its runtime, then invokes read-only views.
Writes local evidence files only. It never enables auditing, changes execution
policy/trust, installs a provider, probes the network, starts a watched app, or
invokes remediation. Repeat explicitly in each intended Windows shell/account.
.EXAMPLE
.\Tools\Test-WindowsInspectorOnWindows.ps1 -OutputDirectory D:\Tools\Inspector-Validation-PS51
.EXAMPLE
.\Tools\Test-WindowsInspectorOnWindows.ps1 -ProjectRoots D:\APP -HistoryWindow Boot -RequireSignatures -ExpectedThumbprint <existing-certificate-thumbprint>
#>
[CmdletBinding()]
param(
    [string]$PackageRoot=(Split-Path $PSScriptRoot -Parent),
    [string]$OutputDirectory,
    [string[]]$ProjectRoots=@(),
    [ValidateSet('Last30Minutes','LastHour','Last24Hours','Boot')][string]$HistoryWindow='Last30Minutes',
    [ValidateRange(100,10000)][int]$MaxEvents=1000,
    [switch]$RequireSignatures,
    [ValidatePattern('^[A-Fa-f0-9]{40}$')][string]$ExpectedThumbprint
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'

function Assert-WIValidationLocalPath {
    param([Parameter(Mandatory)][string]$Path)
    if(-not [IO.Path]::IsPathRooted($Path) -or $Path -match '^[\\/]{2}'){throw 'Validation paths must be absolute local paths.'}
    $full=[IO.Path]::GetFullPath($Path)
    $driveRoot=[IO.Path]::GetPathRoot($full)
    if([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT){
        if($full -notmatch '^[A-Za-z]:[\\/]'){throw 'Validation paths must use a local drive.'}
        $drive=New-Object IO.DriveInfo($driveRoot)
        if($drive.DriveType -eq [IO.DriveType]::Network){throw 'Validation paths must not use mapped network drives.'}
    }
    $cursor=$driveRoot
    $rootItem=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
    if(($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Validation paths must not traverse reparse points.'}
    foreach($segment in $full.Substring($driveRoot.Length).Split([char[]]@('\','/'),[StringSplitOptions]::RemoveEmptyEntries)){
        $cursor=Join-Path $cursor $segment
        try{$item=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop}
        catch{
            if($_.CategoryInfo.Category -eq [Management.Automation.ErrorCategory]::ObjectNotFound){return}
            throw
        }
        if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Validation paths must not traverse reparse points.'}
    }
}

$root=[IO.Path]::GetFullPath($PackageRoot)
Assert-WIValidationLocalPath $root
if(-not(Test-Path -LiteralPath $root -PathType Container)){throw 'Package root does not exist.'}
$windowsHost=([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT)
$now=[datetime]::UtcNow
$effectivePolicy='NotApplicable';$policyRows=@()
if($windowsHost){
    $effectivePolicy=[string](Get-ExecutionPolicy)
    $policyRows=@(Get-ExecutionPolicy -List | Select-Object Scope,ExecutionPolicy)
}
$requirePackageSignatures=$RequireSignatures -or $effectivePolicy -eq 'AllSigned'
$verifier=Join-Path $root 'Tools/Test-WindowsInspectorPackage.ps1'
Assert-WIValidationLocalPath $verifier
if(-not(Test-Path -LiteralPath $verifier -PathType Leaf)){throw 'Package verifier is missing; validation cannot continue.'}
$verifyParameters=@{PackageRoot=$root;RequireSignatures=$requirePackageSignatures}
if($ExpectedThumbprint){$verifyParameters.ExpectedThumbprint=$ExpectedThumbprint}
$package=& $verifier @verifyParameters
$summary=[pscustomobject][ordered]@{
    schemaVersion='1.0';product='Windows Inspector';productVersion='1.1.0'
    startedAtUtc=$now.ToString('o');completedAtUtc=$null;status='NotExecuted'
    currentShellOnly=$true;powerShellVersion=$PSVersionTable.PSVersion.ToString()
    powerShellEdition=if($PSVersionTable.ContainsKey('PSEdition')){[string]$PSVersionTable.PSEdition}else{'Desktop'}
    platform=[Environment]::OSVersion.Platform.ToString();processArchitecture=if([Environment]::Is64BitProcess){'x64'}else{'x86'}
    effectiveExecutionPolicy=$effectivePolicy;executionPolicies=$policyRows;package=$package
    isAdministrator=$null;hostBuild=$null;portableHarness=$null;cases=@();referenceObservations=@();summaryPath=$null
    operationalReadiness='NotEstablished';warnings=@('This collector records evidence from the current shell and privilege context only.','Raw command content is omitted and recognizable secrets are redacted; identifiers, paths and addresses may remain.','No event or application was created to make a case pass. Missing observations require coverage-aware review.')
}
if(-not $package.isValid){
    $summary.status='BlockedByPackageVerification'
    $summary.completedAtUtc=[datetime]::UtcNow.ToString('o')
    return $summary
}
if(-not $windowsHost){
    $summary.status='NotExecuted'
    $summary.warnings+=@('Windows providers were not executed on this platform.')
    $summary.completedAtUtc=[datetime]::UtcNow.ToString('o')
    return $summary
}
if($requirePackageSignatures -and $package.allSignedReady -ne $true){
    $summary.status='BlockedBySigningReadiness'
    $summary.completedAtUtc=[datetime]::UtcNow.ToString('o')
    return $summary
}

$core=Join-Path $root 'Core'
foreach($module in @('InspectorCommon','InspectorRedaction','InspectorContracts','InspectorRuntime','InspectorReporting','Storage')){
    Import-Module (Join-Path $core ($module+'.psm1')) -DisableNameChecking -ErrorAction Stop
}
$summary.isAdministrator=Test-WIAdministrator
try{
    $os=Get-CimInstance -ClassName Win32_OperatingSystem -Property Caption,Version,BuildNumber -ErrorAction Stop
    $summary.hostBuild=[pscustomobject]@{caption=[string]$os.Caption;version=[string]$os.Version;build=[string]$os.BuildNumber}
}catch{$summary.warnings+=@('OS build metadata was unavailable: '+(Protect-WIText $_.Exception.Message))}
if(-not $OutputDirectory){
    $localData=[Environment]::GetFolderPath('LocalApplicationData')
    if(-not $localData){throw 'Choose an explicit local OutputDirectory.'}
    $OutputDirectory=Join-Path $localData ('WindowsInspector/Validation/'+$now.ToString('yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))
}
$outputRoot=[IO.Path]::GetFullPath($OutputDirectory)
Assert-WIValidationLocalPath $outputRoot
if(-not(Test-Path -LiteralPath $outputRoot)){$null=New-Item -ItemType Directory -Path $outputRoot -Force -ErrorAction Stop}
Assert-WIValidationLocalPath $outputRoot
Write-LsdrJsonAtomic -InputObject (Protect-WIObject $package) -Path (Join-Path $outputRoot 'package-verification.json') -Depth 24

$harnessRow=[pscustomobject]@{status='Failed';report=$null;artifact=$null;errors=@();interpretation='Parser and synthetic fixture evidence in this shell; it does not qualify live Windows providers or prove AllSigned readiness.'}
$harnessOutputs=[System.Collections.Generic.List[object]]::new()
try{
    $harnessPath=Join-Path $root 'Tests/Inspector/Run-Tests.ps1'
    Assert-WIValidationLocalPath $harnessPath
    if(-not(Test-Path -LiteralPath $harnessPath -PathType Leaf)){throw 'The packaged Inspector test harness is missing.'}
    & $harnessPath -Quiet 6>$null | ForEach-Object {$harnessOutputs.Add($_)}
    if($harnessOutputs.Count -ne 1){throw 'The test harness did not return exactly one report.'}
    $harnessRow.report=$harnessOutputs[0]
    if((Get-WIProperty $harnessRow.report Failed $null) -ne 0){throw 'The portable harness reported failed checks.'}
    $harnessRow.status='Observed'
}catch{
    $harnessRow.errors=@(Protect-WIText $_.Exception.Message)
    if($harnessOutputs.Count -eq 1){$harnessRow.report=$harnessOutputs[0]}
}
$harnessRow.artifact=Join-Path $outputRoot 'portable-harness.json'
$summary.portableHarness=Protect-WIObject $harnessRow
Write-LsdrJsonAtomic -InputObject $summary.portableHarness -Path $harnessRow.artifact -Depth 24

$cases=@(
    [pscustomobject]@{Name='Readiness';Parameters=@{View='Readiness';Profile='Quick'}},
    [pscustomobject]@{Name='Scan';Parameters=@{View='Scan';Profile='Quick'}},
    [pscustomobject]@{Name='History';Parameters=@{View='History';Profile='Quick';Window=$HistoryWindow;MaxEvents=$MaxEvents}},
    [pscustomobject]@{Name='Projects';Parameters=@{View='Projects';Profile='Quick';ProjectRoots=$ProjectRoots}},
    [pscustomobject]@{Name='Network';Parameters=@{View='Network';Profile='Quick'}},
    [pscustomobject]@{Name='Resources';Parameters=@{View='Resources';Profile='Quick';Seconds=2}}
)
$caseRows=[System.Collections.Generic.List[object]]::new()
$observedRecords=[System.Collections.Generic.List[object]]::new()
$runDataPath=Join-Path $outputRoot 'RuntimeData'
foreach($case in $cases){
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $row=[pscustomobject][ordered]@{name=$case.Name;status='Failed';executionStatus=$null;dataQuality=$null;contractValid=$false;recordCount=0;evidenceGapCount=0;durationMs=$null;artifacts=$null;errors=@()}
    try{
        $results=@(Invoke-WIQuery -Parameters $case.Parameters -DataPath $runDataPath -NoSave)
        if($results.Count -ne 1){throw 'The query did not return exactly one contract object.'}
        $result=$results[0]
        $check=Test-WIResult -Result $result
        $row.contractValid=$check.IsValid
        if(-not $check.IsValid){throw ('Result contract validation failed: '+($check.Errors -join '; '))}
        $row.executionStatus=[string]$result.executionStatus;$row.dataQuality=[string]$result.dataQuality
        $ext=$result.extensions.inspector
        $records=@(Get-WIProperty $ext.data records @())
        $row.recordCount=$records.Count;$row.evidenceGapCount=@($ext.evidenceGaps).Count
        $row.errors=@($result.errors)
        $row.artifacts=Export-WIResult -Result $result -OutputDirectory (Join-Path $outputRoot $case.Name)
        if($result.executionStatus -in @('Failed','TimedOut','Cancelled')){$row.status='Failed'}
        elseif($result.dataQuality -ne 'Complete' -or $row.evidenceGapCount -gt 0){$row.status='ObservedWithGaps'}
        else{$row.status='Observed'}
        if($case.Name -in @('Scan','History')){foreach($record in $records){$observedRecords.Add($record)}}
    }catch{$row.errors=@([pscustomobject]@{code='ValidationCaseFailed';message=(Protect-WIText $_.Exception.Message)})}
    finally{$watch.Stop();$row.durationMs=[long]$watch.Elapsed.TotalMilliseconds}
    $caseRows.Add($row)
}
$referenceRows=[System.Collections.Generic.List[object]]::new()
foreach($reference in @('HPAudioAnalytics','Hermes','SQLChat','LM Studio','OpenVPN','NextDNS')){
    $matched=@($observedRecords.ToArray() | Where-Object {
        $text=([string](Get-WIProperty $_ Name ''))+' '+([string](Get-WIProperty $_ Path ''))+' '+([string](Get-WIProperty $_ DisplayName ''))
        $text.IndexOf($reference,[StringComparison]::OrdinalIgnoreCase) -ge 0
    })
    $referenceRows.Add([pscustomobject]@{name=$reference;observation=if($matched.Count){'ObservedInCollectedData'}else{'NotObservedInCollectedData'};recordCount=$matched.Count;interpretation='A literal name/path match only; inspect exact records, relationships and coverage. This is not a diagnosis or proof of complete absence.'})
}
$summary.cases=$caseRows.ToArray();$summary.referenceObservations=$referenceRows.ToArray()
$summary.status=if($harnessRow.status -eq 'Failed' -or @($caseRows.ToArray() | Where-Object {$_.status -eq 'Failed'}).Count){'NeedsReview'}else{'EvidenceCollected'}
$summary.completedAtUtc=[datetime]::UtcNow.ToString('o')
$summary.summaryPath=Join-Path $outputRoot 'WINDOWS-VALIDATION-SUMMARY.json'
$safeSummary=Protect-WIObject $summary
Write-LsdrJsonAtomic -InputObject $safeSummary -Path $summary.summaryPath -Depth 32
return $safeSummary
