#requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][string]$InputPath,[Parameter(Mandatory)][string]$OutputPath)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$toolkitRoot=Split-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) -Parent
$core=Join-Path $toolkitRoot 'Core'
Import-Module (Join-Path $core 'Inspector.psm1') -DisableNameChecking
Import-Module (Join-Path $core 'InspectorCommon.psm1') -DisableNameChecking
Import-Module (Join-Path $core 'InspectorContracts.psm1') -DisableNameChecking
Import-Module (Join-Path $core 'InspectorRedaction.psm1') -DisableNameChecking
Import-Module (Join-Path $core 'Storage.psm1') -DisableNameChecking
$inputData=Read-WIJsonDocument -Path $InputPath -MaxBytes 1048576
$outputFull=[IO.Path]::GetFullPath($OutputPath)
$expectedDirectory=[IO.Path]::GetFullPath([string]$inputData.tempPath).TrimEnd('\','/')
if(-not [IO.Path]::GetDirectoryName($outputFull).Equals($expectedDirectory,[StringComparison]::OrdinalIgnoreCase)){throw 'Module output must be in its assigned temp directory.'}
$parameters=@{RunId=[string]$inputData.runId;ExecutionId=[string]$inputData.executionId}
$allowed=@('View','Profile','Query','Port','ProjectRoots','Window','StartUtc','EndUtc','InputSnapshot','BeforePath','AfterPath','ProbeHost','ProbePort','Seconds','RecordId','ScriptPath','SrumCsvPath','SrumTimeBasis','MaxEvents','IncludePowerShell')
try {
    foreach($property in $inputData.parameters.PSObject.Properties) {
        if($property.Name -notin $allowed){throw 'Unknown Inspector module parameter.'}
        $parameters[$property.Name]=$property.Value
    }
    $result=Get-WIInspectorResult @parameters
    $json=ConvertTo-Json -InputObject $result -Depth 32
    if([Text.Encoding]::UTF8.GetByteCount($json) -gt 16777216){throw 'Output exceeds the 16 MiB contract limit. Narrow the interval or lower MaxEvents.'}
} catch {
    $result=ConvertTo-WIResult -View ([string](Get-WIProperty $parameters View 'Scan')) -Data ([pscustomobject]@{records=@()}) -RunId $inputData.runId -ExecutionId $inputData.executionId -Errors @([pscustomobject]@{code='InspectorQueryFailed';message='The requested operation failed inside the diagnostic provider. Verify the input format and provider readiness.'})
}
Write-LsdrJsonAtomic -InputObject $result -Path $outputFull -Depth 32
