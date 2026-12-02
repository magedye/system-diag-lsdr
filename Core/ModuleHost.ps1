#requires -Version 5.1
<#
.SYNOPSIS
    Static, signable host for one trusted diagnostic package.
.DESCRIPTION
    Input is data, never generated PowerShell. The module ID is resolved through
    the installed trusted registry; callers cannot supply an executable path.
    Sign this file with the other package scripts when AllSigned is required.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$InputPath,
    [Parameter(Mandatory)][string]$OutputPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    Import-Module (Join-Path $PSScriptRoot 'Security.psm1') -ErrorAction Stop
    if (-not (Test-LsdrPathSafe -Path $InputPath -MustExist) -or -not (Test-LsdrPathSafe -Path $OutputPath)) {
        throw 'Invalid temporary file paths.'
    }
    $safeInput = [IO.Path]::GetFullPath($InputPath)
    $safeOutput = [IO.Path]::GetFullPath($OutputPath)
    if (Test-Path -LiteralPath $safeOutput) { throw 'A module output file already exists.' }
    $inputFile = Get-Item -LiteralPath $safeInput -Force
    if ($inputFile.PSIsContainer -or $inputFile.Length -gt 1048576) { throw 'Input exceeds its byte limit.' }
    $jsonArguments=@{ErrorAction='Stop'}
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $jsonArguments['DateKind']='String' }
    $request = [IO.File]::ReadAllText($safeInput,[Text.Encoding]::UTF8) | ConvertFrom-Json @jsonArguments
    if ($request.contractVersion -ne '1.0' -or $request.moduleId -notmatch '^LSDR\.DIAG\.[A-Za-z0-9]+$') { throw 'Invalid diagnostic identity.' }
    $executionGuid = [guid]::Empty
    $runGuid = [guid]::Empty
    if (-not [guid]::TryParse([string]$request.executionId,[ref]$executionGuid) -or -not [guid]::TryParse([string]$request.runId,[ref]$runGuid)) { throw 'Invalid run identity.' }
    $tempRoot = [IO.Path]::GetFullPath([string]$request.tempPath)
    if ([IO.Path]::GetDirectoryName($safeInput) -ne $tempRoot -or [IO.Path]::GetDirectoryName($safeOutput) -ne $tempRoot -or [IO.Path]::GetFullPath([string]$request.outputPath) -ne $safeOutput) { throw 'Input and output must use the declared run temporary directory.' }
    if ([IO.Path]::GetFileName($safeInput) -ne "$($request.executionId)-input.json" -or [IO.Path]::GetFileName($safeOutput) -ne "$($request.executionId)-output.json") { throw 'Unexpected input or output filename.' }
    Import-Module (Join-Path $PSScriptRoot 'Contracts.psm1') -Force -ErrorAction Stop
    Import-Module (Join-Path $PSScriptRoot 'ModuleRegistry.psm1') -Force -ErrorAction Stop
    $registration = Get-LsdrModuleById -ModuleId ([string]$request.moduleId)
    if ($registration.Kind -ne 'Diagnostic' -or -not $registration.IsTrusted) { throw 'Diagnostic identity not trusted.' }
    $entryPoint = $registration.EntryPoint
    # Results travel through the contract file. Diagnostic console output,
    # including verbose/debug streams, is deliberately not retained.
    & $entryPoint -InputPath $safeInput -OutputPath $safeOutput *> $null
    if (-not $?) { exit 1 }
    exit 0
} catch {
    # Avoid copying exception messages, which can include a queried secret or
    # source command. The orchestrator records an explicit host failure.
    exit 1
}
