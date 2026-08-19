#requires -Version 5.1
<#
.SYNOPSIS
    LSDR Contracts - Enumerations, constants, and contract validation.
.DESCRIPTION
    Defines all shared enumerations, contract version constants, and validation
    functions used across the LSDR toolkit. No diagnostic or remediation logic.
#>
Set-StrictMode -Version Latest

# Contract version constant
$script:ContractVersion = '1.0'
$script:ProductVersion = '0.1.0'

function Get-LsdrContractVersion {
    <#
    .SYNOPSIS
        Returns the current contract version string.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return $script:ContractVersion
}

function Get-LsdrProductVersion {
    <#
    .SYNOPSIS
        Returns the current product version string.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return $script:ProductVersion
}

function Get-LsdrEnumValues {
    <#
    .SYNOPSIS
        Returns valid values for a named LSDR enumeration.
    .PARAMETER EnumName
        The enumeration name to query.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet(
            'ExecutionStatus', 'DataQuality', 'FindingStatus', 'Severity',
            'Confidence', 'Mode', 'RiskLevel', 'ModuleKind', 'Category',
            'Reversibility', 'SimulationMode', 'RestartRequirement',
            'RetryPolicy', 'DataSensitivity', 'RunStatus', 'AuditRiskLevel',
            'MetricAggregation'
        )]
        [string]$EnumName
    )

    $enums = @{
        ExecutionStatus    = @('Completed', 'Partial', 'Failed', 'TimedOut', 'Cancelled')
        DataQuality        = @('Complete', 'Partial', 'Unavailable', 'Unsupported')
        FindingStatus      = @('Pass', 'Finding', 'Inconclusive', 'NotSupported', 'Error', 'Skipped')
        Severity           = @('Informational', 'Low', 'Medium', 'High', 'Critical')
        Confidence         = @('Low', 'Medium', 'High', 'Confirmed')
        Mode               = @('ReadOnly', 'Operator', 'Developer')
        RiskLevel          = @('Low', 'Medium')
        ModuleKind         = @('Diagnostic', 'Remediation')
        Category           = @('System', 'CPU', 'Memory', 'Disk', 'Network', 'ProcessService', 'EventCrash', 'Driver', 'Security', 'Update')
        Reversibility      = @('Full', 'Partial', 'None')
        SimulationMode     = @('Native', 'Described')
        RestartRequirement = @('Never', 'Possible', 'Required')
        RetryPolicy        = @('None', 'TransientReadOnce')
        DataSensitivity    = @('Low', 'Moderate', 'Sensitive')
        RunStatus          = @('Running', 'Completed', 'Partial', 'Failed', 'Cancelled', 'Aborted')
        AuditRiskLevel     = @('None', 'Low', 'Medium')
        MetricAggregation  = @('Instant', 'Average', 'Maximum', 'Minimum', 'P95', 'Count', 'State')
    }

    return $enums[$EnumName]
}

function Test-LsdrEnumValue {
    <#
    .SYNOPSIS
        Tests whether a value is valid for a named enumeration.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [string]$EnumName,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Value
    )

    $valid = Get-LsdrEnumValues -EnumName $EnumName
    return ($valid -contains $Value)
}

function Test-LsdrExecutionResult {
    <#
    .SYNOPSIS
        Validates a deserialized execution result object against the contract.
    .PARAMETER Result
        The PSCustomObject to validate.
    .OUTPUTS
        PSCustomObject with IsValid (bool) and Errors (string[]).
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Result
    )

    $errors = [System.Collections.Generic.List[string]]::new()

    if ($null -eq $Result) {
        $errors.Add('Result is null')
        return [PSCustomObject]@{ IsValid = $false; Errors = $errors.ToArray() }
    }

    # Required fields
    $requiredFields = @(
        'contractVersion', 'executionId', 'runId', 'moduleId', 'moduleVersion',
        'startedAtUtc', 'completedAtUtc', 'durationMs', 'executionStatus',
        'dataQuality', 'metrics', 'findings', 'warnings', 'errors'
    )

    foreach ($field in $requiredFields) {
        # Indexer access, not `.PSObject.Properties.Name -contains` - the
        # latter throws under Set-StrictMode when the object has zero
        # properties (e.g. a misbehaving module that writes literal `{}` as
        # its output), which is exactly the malformed input this validator
        # exists to reject gracefully rather than crash on.
        if ($null -eq $Result.PSObject.Properties[$field]) {
            $errors.Add("Missing required field: $field")
        }
    }

    if ($errors.Count -gt 0) {
        return [PSCustomObject]@{ IsValid = $false; Errors = $errors.ToArray() }
    }

    # Validate contract version
    if ($Result.contractVersion -ne $script:ContractVersion) {
        $errors.Add("Invalid contractVersion: expected '$($script:ContractVersion)', got '$($Result.contractVersion)'")
    }

    # Validate executionStatus enum
    if (-not (Test-LsdrEnumValue -EnumName 'ExecutionStatus' -Value $Result.executionStatus)) {
        $errors.Add("Invalid executionStatus: '$($Result.executionStatus)'")
    }

    # Validate dataQuality enum
    if (-not (Test-LsdrEnumValue -EnumName 'DataQuality' -Value $Result.dataQuality)) {
        $errors.Add("Invalid dataQuality: '$($Result.dataQuality)'")
    }

    # Validate durationMs is non-negative
    if ($Result.durationMs -lt 0) {
        $errors.Add("durationMs must be non-negative, got: $($Result.durationMs)")
    }

    # Validate arrays
    foreach ($arrayField in @('metrics', 'findings', 'warnings', 'errors')) {
        $val = $Result.$arrayField
        if ($null -ne $val -and $val -isnot [System.Array] -and $val -isnot [System.Collections.IList]) {
            # Single object is acceptable - will be wrapped
        }
    }

    return [PSCustomObject]@{ IsValid = ($errors.Count -eq 0); Errors = $errors.ToArray() }
}

function Test-LsdrFinding {
    <#
    .SYNOPSIS
        Validates a diagnostic finding object against the contract.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Finding
    )

    $errors = [System.Collections.Generic.List[string]]::new()

    if ($null -eq $Finding) {
        $errors.Add('Finding is null')
        return [PSCustomObject]@{ IsValid = $false; Errors = $errors.ToArray() }
    }

    $requiredFields = @(
        'findingId', 'ruleId', 'moduleId', 'category', 'targetKey',
        'status', 'severity', 'confidence', 'dataQuality', 'title',
        'summary', 'evidence', 'possibleCauses', 'recommendation',
        'suggestedRemediationIds'
    )

    foreach ($field in $requiredFields) {
        if ($null -eq $Finding.PSObject.Properties[$field]) {
            $errors.Add("Missing required field: $field")
        }
    }

    if ($errors.Count -gt 0) {
        return [PSCustomObject]@{ IsValid = $false; Errors = $errors.ToArray() }
    }

    # Validate enums
    if (-not (Test-LsdrEnumValue -EnumName 'Category' -Value $Finding.category)) {
        $errors.Add("Invalid category: '$($Finding.category)'")
    }
    if (-not (Test-LsdrEnumValue -EnumName 'FindingStatus' -Value $Finding.status)) {
        $errors.Add("Invalid status: '$($Finding.status)'")
    }
    if (-not (Test-LsdrEnumValue -EnumName 'Severity' -Value $Finding.severity)) {
        $errors.Add("Invalid severity: '$($Finding.severity)'")
    }
    if (-not (Test-LsdrEnumValue -EnumName 'Confidence' -Value $Finding.confidence)) {
        $errors.Add("Invalid confidence: '$($Finding.confidence)'")
    }
    if (-not (Test-LsdrEnumValue -EnumName 'DataQuality' -Value $Finding.dataQuality)) {
        $errors.Add("Invalid dataQuality: '$($Finding.dataQuality)'")
    }

    # Confidence rule: single threshold cannot produce Confirmed
    if ($Finding.confidence -eq 'Confirmed' -and $Finding.moduleId -ne 'LSDR.CORRELATION') {
        $errors.Add("Confidence 'Confirmed' is only valid from correlation engine or verified remediation")
    }

    return [PSCustomObject]@{ IsValid = ($errors.Count -eq 0); Errors = $errors.ToArray() }
}

function New-LsdrExecutionResult {
    <#
    .SYNOPSIS
        Creates a new execution result object with required fields.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Factory function returns an in-memory object; no system state is changed.')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$ExecutionId,

        [Parameter(Mandatory)]
        [string]$RunId,

        [Parameter(Mandatory)]
        [string]$ModuleId,

        [Parameter(Mandatory)]
        [string]$ModuleVersion,

        [Parameter(Mandatory)]
        [ValidateSet('Completed', 'Partial', 'Failed', 'TimedOut', 'Cancelled')]
        [string]$ExecutionStatus,

        [Parameter(Mandatory)]
        [ValidateSet('Complete', 'Partial', 'Unavailable', 'Unsupported')]
        [string]$DataQuality,

        [Parameter(Mandatory)]
        [string]$StartedAtUtc,

        [Parameter(Mandatory)]
        [string]$CompletedAtUtc,

        [Parameter(Mandatory)]
        [ValidateRange(0, [int]::MaxValue)]
        [int]$DurationMs,

        [object[]]$Metrics = @(),
        [object[]]$Findings = @(),
        [object[]]$Warnings = @(),
        [object[]]$Errors = @(),
        [string]$RawOutputReference = $null
    )

    return [PSCustomObject]@{
        contractVersion    = $script:ContractVersion
        executionId        = $ExecutionId
        runId              = $RunId
        moduleId           = $ModuleId
        moduleVersion      = $ModuleVersion
        startedAtUtc       = $StartedAtUtc
        completedAtUtc     = $CompletedAtUtc
        durationMs         = $DurationMs
        executionStatus    = $ExecutionStatus
        dataQuality        = $DataQuality
        metrics            = $Metrics
        findings           = $Findings
        warnings           = $Warnings
        errors             = $Errors
        rawOutputReference = $RawOutputReference
    }
}

function New-LsdrFinding {
    <#
    .SYNOPSIS
        Creates a new diagnostic finding object.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Factory function returns an in-memory object; no system state is changed.')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$RuleId,

        [Parameter(Mandatory)]
        [string]$ModuleId,

        [Parameter(Mandatory)]
        [ValidateSet('System', 'CPU', 'Memory', 'Disk', 'Network', 'ProcessService', 'EventCrash', 'Driver', 'Security', 'Update')]
        [string]$Category,

        [Parameter(Mandatory)]
        [string]$TargetKey,

        [Parameter(Mandatory)]
        [ValidateSet('Pass', 'Finding', 'Inconclusive', 'NotSupported', 'Error', 'Skipped')]
        [string]$Status,

        [Parameter(Mandatory)]
        [ValidateSet('Informational', 'Low', 'Medium', 'High', 'Critical')]
        [string]$Severity,

        [Parameter(Mandatory)]
        [ValidateSet('Low', 'Medium', 'High', 'Confirmed')]
        [string]$Confidence,

        [Parameter(Mandatory)]
        [ValidateSet('Complete', 'Partial', 'Unavailable', 'Unsupported')]
        [string]$DataQuality,

        [Parameter(Mandatory)]
        [ValidateLength(1, 160)]
        [string]$Title,

        [Parameter(Mandatory)]
        [ValidateLength(1, 4000)]
        [string]$Summary,

        [object[]]$Evidence = @(),
        [string[]]$PossibleCauses = @(),
        [string]$LikelyCause = $null,
        [object]$TemporalContext = $null,

        [Parameter(Mandatory)]
        [string]$Recommendation,

        [string[]]$SuggestedRemediationIds = @(),
        [string[]]$References = @()
    )

    return [PSCustomObject]@{
        findingId               = [guid]::NewGuid().ToString()
        ruleId                  = $RuleId
        moduleId                = $ModuleId
        category                = $Category
        targetKey               = $TargetKey
        status                  = $Status
        severity                = $Severity
        confidence              = $Confidence
        dataQuality             = $DataQuality
        title                   = $Title
        summary                 = $Summary
        evidence                = $Evidence
        possibleCauses          = $PossibleCauses
        likelyCause             = $LikelyCause
        temporalContext         = $TemporalContext
        recommendation          = $Recommendation
        suggestedRemediationIds = $SuggestedRemediationIds
        references              = $References
    }
}

function New-LsdrMetric {
    <#
    .SYNOPSIS
        Creates a new metric object.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Factory function returns an in-memory object; no system state is changed.')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$MetricId,

        [Parameter(Mandatory)]
        [string]$Name,

        [Parameter(Mandatory)]
        [object]$Value,

        [Parameter(Mandatory)]
        [string]$Unit,

        [Parameter(Mandatory)]
        [ValidateSet('Instant', 'Average', 'Maximum', 'Minimum', 'P95', 'Count', 'State')]
        [string]$Aggregation,

        [string]$TargetKey = 'Host',

        [ValidateSet('Complete', 'Partial', 'Unavailable', 'Unsupported')]
        [string]$DataQuality = 'Complete',

        [string]$SampleStartUtc = $null,
        [string]$SampleEndUtc = $null,
        [object]$ReferenceRange = $null,
        [string]$Sensitivity = 'Low'
    )

    return [PSCustomObject]@{
        metricId       = $MetricId
        name           = $Name
        value          = $Value
        unit           = $Unit
        aggregation    = $Aggregation
        targetKey      = $TargetKey
        dataQuality    = $DataQuality
        sampleStartUtc = $SampleStartUtc
        sampleEndUtc   = $SampleEndUtc
        referenceRange = $ReferenceRange
        sensitivity    = $Sensitivity
    }
}

function New-LsdrEvidence {
    <#
    .SYNOPSIS
        Creates a new evidence item.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Factory function returns an in-memory object; no system state is changed.')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$EvidenceType,

        [Parameter(Mandatory)]
        [string]$Source,

        [Parameter(Mandatory)]
        [string]$Label,

        [Parameter(Mandatory)]
        [string]$Summary,

        [string]$TargetKey = 'Host',
        [object]$Value = $null,
        [string]$Unit = $null,
        [string]$ObservedAtUtc = $null,
        [string]$Sensitivity = 'Low',
        [string]$SourceEventId = $null,
        [string]$CounterPath = $null
    )

    return [PSCustomObject]@{
        evidenceType  = $EvidenceType
        source        = $Source
        label         = $Label
        value         = $Value
        unit          = $Unit
        targetKey     = $TargetKey
        observedAtUtc = $ObservedAtUtc
        summary       = $Summary
        sensitivity   = $Sensitivity
        sourceEventId = $SourceEventId
        counterPath   = $CounterPath
    }
}

function Test-LsdrRemediationResult {
    <#
    .SYNOPSIS
        Validates a deserialized remediation result object against the contract.
    .PARAMETER Result
        The PSCustomObject to validate.
    .OUTPUTS
        PSCustomObject with IsValid (bool) and Errors (string[]).
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Result
    )

    $errors = [System.Collections.Generic.List[string]]::new()

    if ($null -eq $Result) {
        $errors.Add('Result is null')
        return [PSCustomObject]@{ IsValid = $false; Errors = $errors.ToArray() }
    }

    $requiredFields = @(
        'contractVersion', 'executionId', 'runId', 'remediationId', 'remediationVersion',
        'startedAtUtc', 'completedAtUtc', 'executionStatus', 'riskLevel', 'simulationMode',
        'previewShown', 'approvalMethod', 'preconditions', 'changes', 'verification',
        'warnings', 'errors', 'restartRequired', 'rollbackAvailability'
    )

    foreach ($field in $requiredFields) {
        # Indexer access, not `.PSObject.Properties.Name -contains` - the
        # latter throws under Set-StrictMode when the object has zero
        # properties (e.g. a misbehaving module that writes literal `{}` as
        # its output), which is exactly the malformed input this validator
        # exists to reject gracefully rather than crash on.
        if ($null -eq $Result.PSObject.Properties[$field]) {
            $errors.Add("Missing required field: $field")
        }
    }

    if ($errors.Count -gt 0) {
        return [PSCustomObject]@{ IsValid = $false; Errors = $errors.ToArray() }
    }

    if ($Result.contractVersion -ne $script:ContractVersion) {
        $errors.Add("Invalid contractVersion: expected '$($script:ContractVersion)', got '$($Result.contractVersion)'")
    }

    $validStatuses = @('Previewed', 'Completed', 'Failed', 'Cancelled', 'TimedOut', 'VerificationFailed', 'RolledBack', 'RollbackFailed')
    if ($Result.executionStatus -notin $validStatuses) {
        $errors.Add("Invalid executionStatus: '$($Result.executionStatus)'")
    }

    if ($Result.riskLevel -notin @('Low', 'Medium')) {
        $errors.Add("Invalid riskLevel: '$($Result.riskLevel)'")
    }

    if ($Result.simulationMode -notin @('Native', 'Described')) {
        $errors.Add("Invalid simulationMode: '$($Result.simulationMode)'")
    }

    if ($Result.approvalMethod -notin @('Interactive', 'NonInteractiveExplicit', 'NoneForPreview')) {
        $errors.Add("Invalid approvalMethod: '$($Result.approvalMethod)'")
    }

    if ($Result.restartRequired -notin @('No', 'Possible', 'Yes')) {
        $errors.Add("Invalid restartRequired: '$($Result.restartRequired)'")
    }

    if ($Result.rollbackAvailability -notin @('Full', 'Partial', 'None')) {
        $errors.Add("Invalid rollbackAvailability: '$($Result.rollbackAvailability)'")
    }

    return [PSCustomObject]@{ IsValid = ($errors.Count -eq 0); Errors = $errors.ToArray() }
}

function New-LsdrRemediationResult {
    <#
    .SYNOPSIS
        Creates a new remediation result object with all contract-required fields.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Factory function returns an in-memory object; no system state is changed.')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$ExecutionId,

        [Parameter(Mandatory)]
        [string]$RunId,

        [Parameter(Mandatory)]
        [string]$RemediationId,

        [Parameter(Mandatory)]
        [string]$RemediationVersion,

        [Parameter(Mandatory)]
        [string]$StartedAtUtc,

        [Parameter(Mandatory)]
        [string]$CompletedAtUtc,

        [Parameter(Mandatory)]
        [ValidateSet('Previewed', 'Completed', 'Failed', 'Cancelled', 'TimedOut', 'VerificationFailed', 'RolledBack', 'RollbackFailed')]
        [string]$ExecutionStatus,

        [Parameter(Mandatory)]
        [ValidateSet('Low', 'Medium')]
        [string]$RiskLevel,

        [Parameter(Mandatory)]
        [ValidateSet('Native', 'Described')]
        [string]$SimulationMode,

        [Parameter(Mandatory)]
        [bool]$PreviewShown,

        [Parameter(Mandatory)]
        [ValidateSet('Interactive', 'NonInteractiveExplicit', 'NoneForPreview')]
        [string]$ApprovalMethod,

        [Parameter(Mandatory)]
        [ValidateSet('No', 'Possible', 'Yes')]
        [string]$RestartRequired,

        [Parameter(Mandatory)]
        [ValidateSet('Full', 'Partial', 'None')]
        [string]$RollbackAvailability,

        [object[]]$Preconditions = @(),
        [object[]]$Changes = @(),
        [object]$Verification = ([PSCustomObject]@{}),
        [object[]]$Warnings = @(),
        [object[]]$Errors = @(),
        [string]$PreStateReference = $null
    )

    return [PSCustomObject]@{
        contractVersion      = $script:ContractVersion
        executionId          = $ExecutionId
        runId                = $RunId
        remediationId        = $RemediationId
        remediationVersion   = $RemediationVersion
        startedAtUtc         = $StartedAtUtc
        completedAtUtc       = $CompletedAtUtc
        executionStatus      = $ExecutionStatus
        riskLevel            = $RiskLevel
        simulationMode       = $SimulationMode
        previewShown         = $PreviewShown
        approvalMethod       = $ApprovalMethod
        preconditions        = $Preconditions
        preStateReference    = $PreStateReference
        changes              = $Changes
        verification         = $Verification
        warnings             = $Warnings
        errors               = $Errors
        restartRequired      = $RestartRequired
        rollbackAvailability = $RollbackAvailability
    }
}

function ConvertTo-LsdrRestartRequiredValue {
    <#
    .SYNOPSIS
        Maps a manifest requiresRestart value (Never/Possible/Required) to the
        result-contract restartRequired value (No/Possible/Yes).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Never', 'Possible', 'Required')]
        [string]$RequiresRestart
    )

    switch ($RequiresRestart) {
        'Never'    { return 'No' }
        'Required' { return 'Yes' }
        default    { return 'Possible' }
    }
}

function Get-LsdrUtcTimestamp {
    <#
    .SYNOPSIS
        Returns the current UTC timestamp in ISO 8601 format.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
}

Export-ModuleMember -Function @(
    'Get-LsdrContractVersion'
    'Get-LsdrProductVersion'
    'Get-LsdrEnumValues'
    'Test-LsdrEnumValue'
    'Test-LsdrExecutionResult'
    'Test-LsdrFinding'
    'Test-LsdrRemediationResult'
    'New-LsdrExecutionResult'
    'New-LsdrFinding'
    'New-LsdrMetric'
    'New-LsdrEvidence'
    'New-LsdrRemediationResult'
    'ConvertTo-LsdrRestartRequiredValue'
    'Get-LsdrUtcTimestamp'
)
