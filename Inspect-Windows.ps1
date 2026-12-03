#requires -Version 5.1
<#
.SYNOPSIS
Windows Inspector 1.1.0 (LSDR 0.2.0): human console and contract-based automation on the LSDR core.
.DESCRIPTION
All diagnostic commands are read-only with respect to Windows configuration. An explicit
Network probe makes a bounded connection. Raw commands are never executed. Signing and
LSDR remediation require their own explicit tools. JSON is the default noninteractive output.
.EXAMPLE
.\Inspect-Windows.ps1 -Mode History -Window Boot -Format Json
.EXAMPLE
.\Inspect-Windows.ps1 -Mode Projects -ProjectRoots D:\APP -Format Json
.EXAMPLE
.\Inspect-Windows.ps1 -Mode Search -Query NextDNS -OutputDirectory .\Reports
.EXAMPLE
.\Inspect-Windows.ps1 -Mode Compare -BeforePath .\before.json -AfterPath .\after.json
#>
[CmdletBinding()]
param(
    [ValidateSet('Menu','Dashboard','Scan','Search','Port','History','Projects','Readiness','Resources','Network','Compare','Report','Watch','Inspect','Srum','Package','SelfTest')][string]$Mode='Menu',
    [ValidateSet('Quick','Standard','Full','Deep','Custom')][string]$Profile='Quick',[string]$Query,[ValidateRange(1,65535)][int]$Port=1234,
    [string[]]$ProjectRoots=@(),[ValidateSet('Last5Minutes','Last30Minutes','LastHour','Last24Hours','Last7Days','Boot','Logon','Custom')][string]$Window='Last30Minutes',
    [Nullable[datetime]]$StartUtc=$null,[Nullable[datetime]]$EndUtc=$null,[ValidateRange(100,10000)][int]$MaxEvents=2000,
    [string]$SrumCsvPath,[ValidateSet('Unspecified','UTC')][string]$SrumTimeBasis='Unspecified',[string]$InputSnapshot,[string]$BeforePath,[string]$AfterPath,[string]$ProbeHost,[ValidateRange(1,65535)][int]$ProbePort=443,
    [ValidateRange(1,240)][int]$Seconds=2,[string]$RecordId,[string]$ScriptPath,[switch]$IncludePowerShell,
    [ValidateSet('Json','Object')][string]$Format='Json',[string]$OutputDirectory,[string]$DataPath,[switch]$NoSave
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$core=Join-Path $PSScriptRoot 'Core'
if($Mode -eq 'SelfTest') {
    & (Join-Path $PSScriptRoot 'Tests/Inspector/Run-Tests.ps1')
    return
}
if($Mode -eq 'Menu') {
    Import-Module (Join-Path $core 'InspectorUI.psm1') -DisableNameChecking
    Show-WIConsole -DataPath $DataPath
    return
}
if($Mode -eq 'Package') {
    $verification=& (Join-Path $PSScriptRoot 'Tools/Test-WindowsInspectorPackage.ps1') -PackageRoot $PSScriptRoot
    Import-Module (Join-Path $core 'InspectorContracts.psm1') -DisableNameChecking
    $packageErrors=@();$packageCoverage=@()
    if(-not $verification.isValid){$packageErrors=@([pscustomobject]@{code='PackageIntegrityFailed';message=($verification.errors -join '; ')})}
    if($verification.signaturesRequired -and ($verification.signatureStatus -ne 'Passed' -or -not $verification.allSignedReady)){$packageCoverage=@([pscustomobject]@{Source='PackageSignatures';Status='Unavailable';Count=0;Reason=$verification.signatureStatus;Message='Authenticode signatures or AllSigned readiness were not established.'})}
    $result=ConvertTo-WIResult -View Package -Data ([pscustomobject]@{records=@();package=$verification}) -Errors $packageErrors -Coverage $packageCoverage
} else {
    Import-Module (Join-Path $core 'InspectorRuntime.psm1') -DisableNameChecking -ErrorAction Stop
    $view=if($Mode -eq 'Report'){'Scan'}else{$Mode}
    $parameters=@{View=$view;Profile=$Profile;Port=$Port;ProjectRoots=$ProjectRoots;Window=$Window;MaxEvents=$MaxEvents;ProbePort=$ProbePort;Seconds=$Seconds;SrumTimeBasis=$SrumTimeBasis}
    foreach($name in @('Query','SrumCsvPath','InputSnapshot','BeforePath','AfterPath','ProbeHost','RecordId','ScriptPath')) {
        $value=Get-Variable -Name $name -ValueOnly
        if(-not [string]::IsNullOrWhiteSpace($value)){$parameters[$name]=$value}
    }
    if($null -ne $StartUtc){$parameters.StartUtc=([datetime]$StartUtc).ToUniversalTime().ToString('o')}
    if($null -ne $EndUtc){$parameters.EndUtc=([datetime]$EndUtc).ToUniversalTime().ToString('o')}
    if($IncludePowerShell){$parameters.IncludePowerShell=$true}
    $result=Invoke-WIQuery -Parameters $parameters -DataPath $DataPath -NoSave:$NoSave
}
if($Mode -eq 'Report' -and -not $OutputDirectory){$OutputDirectory=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'WindowsInspector/Reports'}
if($OutputDirectory) {
    Import-Module (Join-Path $core 'InspectorReporting.psm1') -DisableNameChecking -ErrorAction Stop
    $files=Export-WIResult -Result $result -OutputDirectory $OutputDirectory
    $result.extensions.inspector.data | Add-Member -NotePropertyName exports -NotePropertyValue $files -Force
}
if($Format -eq 'Object'){$result}else{ConvertTo-Json -InputObject $result -Depth 32}
if($result.executionStatus -in @('Failed','TimedOut','Cancelled')){exit 1}
