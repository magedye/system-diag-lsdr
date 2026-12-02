#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$InputPath,
    [Parameter(Mandatory)][string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$inputData = Get-Content -LiteralPath $InputPath -Raw -Encoding UTF8 | ConvertFrom-Json
$now = [datetime]::UtcNow.ToString('o')
$result = [pscustomobject]@{
    contractVersion = '1.0'
    executionId = $inputData.executionId
    runId = $inputData.runId
    remediationId = 'LSDR.REM.ClearWindowsUpdateDownloadCache'
    remediationVersion = $inputData.remediationVersion
    startedAtUtc = $now
    completedAtUtc = $now
    executionStatus = 'Failed'
    riskLevel = $inputData.riskLevel
    simulationMode = $inputData.simulationMode
    previewShown = $inputData.previewShown
    approvalMethod = $inputData.approvalMethod
    preconditions = @([pscustomobject]@{ description = 'Qualified execution and recovery plan'; met = $false })
    changes = @()
    verification = [pscustomobject]@{ status = 'Unavailable' }
    warnings = @()
    errors = @([pscustomobject]@{
        code = 'CacheRemediationUnavailable'
        message = 'This operation is unavailable pending an isolated qualification of exact service targets and recovery. No changes were made.'
    })
    restartRequired = $inputData.restartRequired
    rollbackAvailability = 'None'
}
$result | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
