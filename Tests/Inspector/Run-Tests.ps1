#requires -Version 5.1
[CmdletBinding()]
param([string]$OutputPath,[switch]$Quiet)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$script:WIAssertions=New-Object 'System.Collections.Generic.List[object]'
$script:WIQuiet=[bool]$Quiet
function Assert-WI {
    param([bool]$Condition,[string]$Message)
    $script:WIAssertions.Add([pscustomobject]@{Passed=$Condition;Test=$Message})
    if(-not $script:WIQuiet -or -not $Condition){Write-Information -InformationAction Continue -MessageData (('{0} {1}' -f $(if($Condition){'PASS'}else{'FAIL'}),$Message))}
}
$parseCount=0
$paths=@('Core','Modules','Tools','Tests/Inspector')
$files=@(foreach($relative in $paths){Get-ChildItem -LiteralPath (Join-Path $root $relative) -Recurse -File | Where-Object {$_.Extension -in @('.ps1','.psm1','.psd1')}})
$files += @(Get-ChildItem -LiteralPath $root -File | Where-Object {$_.Extension -in @('.ps1','.psm1','.psd1')})
foreach($file in $files){
    $parseErrors=$null;$tokens=$null
    $null=[Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$parseErrors)
    Assert-WI -Condition ($parseErrors.Count -eq 0) -Message ('Parser: '+$file.FullName.Substring($root.Length+1))
    if($parseErrors.Count){$parseErrors | Select-Object Message,Extent | Format-List | Out-Host}
    $parseCount++
}
if(@($script:WIAssertions | Where-Object {-not $_.Passed}).Count -eq 0){
    Import-Module (Join-Path $root 'Core/Inspector.psm1') -Force -DisableNameChecking
    foreach($testFile in @(Get-ChildItem -LiteralPath $PSScriptRoot -File -Filter 'Test-*.ps1' | Sort-Object Name)){
        try {. $testFile.FullName}
        catch {Assert-WI -Condition $false -Message ($testFile.Name+' threw: '+$_.Exception.Message);Write-Information -InformationAction Continue -MessageData $_.ScriptStackTrace}
    }
}
$failed=@($script:WIAssertions | Where-Object {-not $_.Passed}).Count
$report=[pscustomobject]@{
    Product='Windows Inspector';Version='1.1.0';TimestampUtc=[datetime]::UtcNow.ToString('o');PowerShell=$PSVersionTable.PSVersion.ToString();Platform=[Environment]::OSVersion.Platform.ToString()
    ParsedFiles=$parseCount;Passed=$script:WIAssertions.Count-$failed;Failed=$failed;Tests=$script:WIAssertions.ToArray()
    EvidenceType='Portable parser, pure-logic, synthetic fixtures and isolated synthetic child-host tests'
    WindowsProviderQualification='NotExecuted';WindowsPowerShell51='NotExecuted';WindowsAllSigned='NotExecuted';UserHostInspection='NotExecuted'
}
if($OutputPath){$report | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $OutputPath -Encoding UTF8}
if(-not $Quiet){Write-Information -InformationAction Continue -MessageData ("`n{0} passed; {1} failed. {2} parser/fixture evidence only." -f $report.Passed,$failed,$report.Platform)}
$report
if($failed){throw "$failed verification checks failed."}
