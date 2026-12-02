#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$InputPath,
    [Parameter(Mandatory)][string]$OutputPath
)

Set-StrictMode -Version Latest
if (-not (Test-Path -LiteralPath $InputPath -PathType Leaf)) { throw 'A request file is required.' }
[pscustomobject]@{
    status = 'RollbackFailed'
    message = 'Standalone rollback is unavailable. Retain the existing cache and any backups for separately authorized recovery.'
    rolledBackAtUtc = [datetime]::UtcNow.ToString('o')
    checks = @()
} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
