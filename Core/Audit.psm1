#requires -Version 5.1
<#
.SYNOPSIS
    LSDR Audit - Hash-chained audit logging.
.DESCRIPTION
    Provides tamper-evident audit logging using SHA-256 hash chains stored
    as monthly JSONL files. Each entry references the hash of the previous entry.
#>
Set-StrictMode -Version Latest

function Get-LsdrAuditFilePath {
    <#
    .SYNOPSIS
        Returns the audit file path for the current month.
    .PARAMETER AuditPath
        The audit directory path.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$AuditPath
    )

    $month = [System.DateTime]::UtcNow.ToString('yyyy-MM')
    return Join-Path $AuditPath "audit-$month.jsonl"
}

function Get-LsdrLastAuditEntry {
    <#
    .SYNOPSIS
        Reads the last entry from the current audit file to get the chain state.
    .PARAMETER AuditPath
        The audit directory path.
    .OUTPUTS
        PSCustomObject with Sequence and EntryHash, or defaults for a new chain.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$AuditPath
    )

    $auditFile = Get-LsdrAuditFilePath -AuditPath $AuditPath

    if (-not (Test-Path -LiteralPath $auditFile)) {
        return [PSCustomObject]@{
            Sequence   = 0
            EntryHash  = 'GENESIS'
        }
    }

    # Read last non-empty line
    $lines = [System.IO.File]::ReadAllLines($auditFile, [System.Text.Encoding]::UTF8)
    $lastLine = $null
    for ($i = $lines.Count - 1; $i -ge 0; $i--) {
        if (-not [string]::IsNullOrWhiteSpace($lines[$i])) {
            $lastLine = $lines[$i]
            break
        }
    }

    if ($null -eq $lastLine) {
        return [PSCustomObject]@{
            Sequence   = 0
            EntryHash  = 'GENESIS'
        }
    }

    try {
        $entry = $lastLine | ConvertFrom-Json
        return [PSCustomObject]@{
            Sequence   = [int]$entry.sequence
            EntryHash  = [string]$entry.entryHash
        }
    }
    catch {
        Write-Warning "Could not parse last audit entry; starting new chain segment"
        return [PSCustomObject]@{
            Sequence   = 0
            EntryHash  = 'GENESIS'
        }
    }
}

function Get-LsdrEntryHash {
    <#
    .SYNOPSIS
        Computes the SHA-256 hash for an audit entry.
    .PARAMETER Entry
        The audit entry object (without entryHash field).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$Entry
    )

    # Serialize deterministically (sorted keys via ConvertTo-Json)
    $json = $Entry | ConvertTo-Json -Depth 10 -Compress
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $hash = $sha.ComputeHash($bytes)
    $sha.Dispose()
    return [BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant()
}

function Write-LsdrAuditEntry {
    <#
    .SYNOPSIS
        Writes a hash-chained audit entry to the monthly audit log.
    .PARAMETER AuditPath
        The audit directory path.
    .PARAMETER Action
        The action being audited.
    .PARAMETER Target
        The target of the action.
    .PARAMETER RiskLevel
        Risk level: None, Low, or Medium.
    .PARAMETER Result
        Result description.
    .PARAMETER Mode
        Operating mode.
    .PARAMETER IsElevated
        Whether running elevated.
    .PARAMETER RunId
        Associated run ID (optional).
    .PARAMETER ExecutionId
        Associated execution ID (optional).
    .PARAMETER Details
        Additional sanitized details (optional).
    .PARAMETER PreviewShown
        Whether a preview was shown.
    .PARAMETER ApprovalState
        Approval state string.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$AuditPath,

        [Parameter(Mandatory)]
        [string]$Action,

        [Parameter(Mandatory)]
        [string]$Target,

        [ValidateSet('None', 'Low', 'Medium')]
        [string]$RiskLevel = 'None',

        [Parameter(Mandatory)]
        [string]$Result,

        [ValidateSet('ReadOnly', 'Operator', 'Developer')]
        [string]$Mode = 'ReadOnly',

        [bool]$IsElevated = $false,

        [string]$RunId = $null,
        [string]$ExecutionId = $null,
        [object]$Details = $null,
        [bool]$PreviewShown = $false,
        [string]$ApprovalState = $null
    )

    # Get chain state
    $chainState = Get-LsdrLastAuditEntry -AuditPath $AuditPath
    $sequence = $chainState.Sequence + 1
    $previousHash = $chainState.EntryHash

    $timestampUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $userId = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

    # Build entry without hash first
    $entryForHash = [PSCustomObject]@{
        entryId       = [guid]::NewGuid().ToString()
        timestampUtc  = $timestampUtc
        sequence      = $sequence
        previousHash  = $previousHash
        userId        = $userId
        processId     = $PID
        mode          = $Mode
        isElevated    = $IsElevated
        action        = $Action
        target        = $Target
        riskLevel     = $RiskLevel
        previewShown  = $PreviewShown
        approvalState = $ApprovalState
        result        = $Result
        runId         = $RunId
        executionId   = $ExecutionId
        details       = $Details
    }

    # Compute hash
    $entryHash = Get-LsdrEntryHash -Entry $entryForHash

    # Build final entry with hash
    $finalEntry = [PSCustomObject]@{
        entryId       = $entryForHash.entryId
        timestampUtc  = $timestampUtc
        sequence      = $sequence
        previousHash  = $previousHash
        entryHash     = $entryHash
        userId        = $userId
        processId     = $PID
        mode          = $Mode
        isElevated    = $IsElevated
        action        = $Action
        target        = $Target
        riskLevel     = $RiskLevel
        previewShown  = $PreviewShown
        approvalState = $ApprovalState
        result        = $Result
        runId         = $RunId
        executionId   = $ExecutionId
        details       = $Details
    }

    # Append to audit file
    $auditFile = Get-LsdrAuditFilePath -AuditPath $AuditPath
    $directory = Split-Path $auditFile -Parent
    if (-not (Test-Path -LiteralPath $directory)) {
        $null = New-Item -ItemType Directory -Path $directory -Force
    }

    $json = $finalEntry | ConvertTo-Json -Depth 10 -Compress
    Add-Content -LiteralPath $auditFile -Value $json -Encoding UTF8

    return $finalEntry
}

function Test-LsdrAuditChain {
    <#
    .SYNOPSIS
        Verifies the integrity of an audit chain.
    .PARAMETER AuditPath
        The audit directory path.
    .OUTPUTS
        PSCustomObject with IsValid, EntriesChecked, and Errors.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$AuditPath
    )

    $auditFile = Get-LsdrAuditFilePath -AuditPath $AuditPath
    $errors = [System.Collections.Generic.List[string]]::new()
    $entriesChecked = 0

    if (-not (Test-Path -LiteralPath $auditFile)) {
        return [PSCustomObject]@{ IsValid = $true; EntriesChecked = 0; Errors = @() }
    }

    $lines = [System.IO.File]::ReadAllLines($auditFile, [System.Text.Encoding]::UTF8)
    $previousHash = 'GENESIS'
    $expectedSequence = 1

    foreach ($line in $lines) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }

        try {
            $entry = $line | ConvertFrom-Json
        }
        catch {
            $errors.Add("Malformed entry at line $($entriesChecked + 1)")
            continue
        }

        # Check sequence
        if ($entry.sequence -ne $expectedSequence) {
            $errors.Add("Sequence gap: expected $expectedSequence, got $($entry.sequence)")
        }

        # Check previous hash
        if ($entry.previousHash -ne $previousHash) {
            $errors.Add("Hash chain broken at sequence $($entry.sequence)")
        }

        # Verify entry hash. ConvertFrom-Json on PowerShell 7+ (unlike Windows PowerShell
        # 5.1) auto-detects ISO-8601 strings and parses timestampUtc into a [DateTime],
        # which loses the original fixed-width millisecond formatting on re-serialization
        # (e.g. ".980Z" becomes ".98Z") and would otherwise produce spurious hash
        # mismatches. Force it back to the exact write-time string format first.
        $normalizedTimestamp = if ($entry.timestampUtc -is [System.DateTime]) {
            $entry.timestampUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        }
        else {
            [string]$entry.timestampUtc
        }

        $entryForHash = [PSCustomObject]@{
            entryId       = $entry.entryId
            timestampUtc  = $normalizedTimestamp
            sequence      = $entry.sequence
            previousHash  = $entry.previousHash
            userId        = $entry.userId
            processId     = $entry.processId
            mode          = $entry.mode
            isElevated    = $entry.isElevated
            action        = $entry.action
            target        = $entry.target
            riskLevel     = $entry.riskLevel
            previewShown  = $entry.previewShown
            approvalState = $entry.approvalState
            result        = $entry.result
            runId         = $entry.runId
            executionId   = $entry.executionId
            details       = $entry.details
        }
        $computedHash = Get-LsdrEntryHash -Entry $entryForHash
        if ($computedHash -ne $entry.entryHash) {
            $errors.Add("Hash mismatch at sequence $($entry.sequence): entry may be tampered")
        }

        $previousHash = $entry.entryHash
        $expectedSequence++
        $entriesChecked++
    }

    return [PSCustomObject]@{
        IsValid        = ($errors.Count -eq 0)
        EntriesChecked = $entriesChecked
        Errors         = $errors.ToArray()
    }
}

Export-ModuleMember -Function @(
    'Get-LsdrAuditFilePath'
    'Get-LsdrLastAuditEntry'
    'Get-LsdrEntryHash'
    'Write-LsdrAuditEntry'
    'Test-LsdrAuditChain'
)
