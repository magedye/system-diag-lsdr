#requires -Version 5.1
<#
.SYNOPSIS
    LSDR ModuleRunner - Isolated child-process module execution.
.DESCRIPTION
    Launches each module in a fresh powershell.exe process with -NoProfile,
    passes JSON input/output paths, enforces timeout, captures stdout/stderr
    and exit code, and validates the output contract before accepting it.
#>
Set-StrictMode -Version Latest

function New-LsdrModuleInput {
    <#
    .SYNOPSIS
        Creates the JSON input payload for a module execution.
    .PARAMETER RuntimeContext
        The runtime context.
    .PARAMETER ModuleRegistration
        The module registration object.
    .PARAMETER Config
        The effective configuration.
    .PARAMETER Parameters
        Optional module-specific parameters.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Factory function builds an in-memory input payload; no system state is changed.')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$RuntimeContext,

        [Parameter(Mandatory)]
        [PSCustomObject]$ModuleRegistration,

        [Parameter(Mandatory)]
        [PSCustomObject]$Config,

        [hashtable]$Parameters = @{}
    )

    $executionId = [guid]::NewGuid().ToString()

    # Extract relevant thresholds for this module's category
    $thresholdSubset = $null
    if ($Config.PSObject.Properties.Name -contains 'thresholds') {
        $thresholdSubset = $Config.thresholds
    }

    $inputPayload = [PSCustomObject]@{
        contractVersion    = '1.0'
        executionId        = $executionId
        runId              = $RuntimeContext.RunId
        moduleId           = $ModuleRegistration.ModuleId
        mode               = $RuntimeContext.Mode
        isElevated         = $RuntimeContext.IsElevated
        profile            = if ($RuntimeContext.PSObject.Properties.Name -contains 'Profile') { $RuntimeContext.Profile } else { $null }
        scenario           = if ($RuntimeContext.PSObject.Properties.Name -contains 'Scenario') { $RuntimeContext.Scenario } else { $null }
        parameters         = $Parameters
        thresholds         = $thresholdSubset
        outputPath         = (Join-Path $RuntimeContext.TempPath "$executionId-output.json")
        tempPath           = $RuntimeContext.TempPath
        privacyMode        = if ($Config.privacy.PSObject.Properties.Name -contains 'defaultExportMode') { $Config.privacy.defaultExportMode } else { 'ShareSafe' }
        cancellationTokenPath = (Join-Path $RuntimeContext.TempPath "$executionId-cancel")
        hostSummary        = [PSCustomObject]@{
            osFamily     = $RuntimeContext.Platform.OSFamily
            build        = $RuntimeContext.Platform.Build
            architecture = $RuntimeContext.Platform.Architecture
            isElevated   = $RuntimeContext.IsElevated
        }
    }

    return $inputPayload
}

function Invoke-LsdrModule {
    <#
    .SYNOPSIS
        Executes a module in an isolated child PowerShell process.
    .PARAMETER RuntimeContext
        The runtime context.
    .PARAMETER ModuleRegistration
        The module registration object from the registry.
    .PARAMETER Config
        The effective configuration.
    .PARAMETER Parameters
        Optional module-specific parameters.
    .OUTPUTS
        Execution result object (validated against contract).
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$RuntimeContext,

        [Parameter(Mandatory)]
        [PSCustomObject]$ModuleRegistration,

        [Parameter(Mandatory)]
        [PSCustomObject]$Config,

        [hashtable]$Parameters = @{}
    )

    $startedAtUtc = [System.DateTime]::UtcNow
    $startedAtStr = $startedAtUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')

    # Create input payload
    $inputPayload = New-LsdrModuleInput -RuntimeContext $RuntimeContext -ModuleRegistration $ModuleRegistration -Config $Config -Parameters $Parameters
    $executionId = $inputPayload.executionId

    # Write input file
    $inputPath = Join-Path $RuntimeContext.TempPath "$executionId-input.json"
    $inputJson = $inputPayload | ConvertTo-Json -Depth 20
    [System.IO.File]::WriteAllText($inputPath, $inputJson, [System.Text.Encoding]::UTF8)

    $outputPath = $inputPayload.outputPath
    $timeoutSeconds = $ModuleRegistration.Timeout
    $entryPoint = $ModuleRegistration.EntryPoint

    # Build the child process command
    # The module script receives -InputPath and -OutputPath parameters
    $childScript = @"
param([string]`$InputPath, [string]`$OutputPath)
Set-StrictMode -Version Latest
try {
    & '$entryPoint' -InputPath `$InputPath -OutputPath `$OutputPath
} catch {
    `$errorResult = @{
        contractVersion = '1.0'
        executionId = '$executionId'
        runId = '$($RuntimeContext.RunId)'
        moduleId = '$($ModuleRegistration.ModuleId)'
        moduleVersion = '$($ModuleRegistration.Version)'
        startedAtUtc = '$startedAtStr'
        completedAtUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        durationMs = 0
        executionStatus = 'Failed'
        dataQuality = 'Unavailable'
        metrics = @()
        findings = @()
        warnings = @()
        errors = @(@{ code = 'ModuleException'; message = `$_.Exception.Message })
    }
    `$errorResult | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath `$OutputPath -Encoding UTF8
    exit 1
}
"@

    $childScriptPath = Join-Path $RuntimeContext.TempPath "$executionId-runner.ps1"
    [System.IO.File]::WriteAllText($childScriptPath, $childScript, [System.Text.Encoding]::UTF8)

    # Launch isolated process
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = 'powershell.exe'
    $psi.Arguments = "-NoProfile -NonInteractive -File `"$childScriptPath`" -InputPath `"$inputPath`" -OutputPath `"$outputPath`""
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.WorkingDirectory = $RuntimeContext.TempPath

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $psi

    $stdoutBuilder = [System.Text.StringBuilder]::new()
    $stderrBuilder = [System.Text.StringBuilder]::new()

    $stdoutEvent = Register-ObjectEvent -InputObject $process -EventName OutputDataReceived -Action {
        if ($null -ne $Event.SourceEventArgs.Data) {
            $Event.MessageData.AppendLine($Event.SourceEventArgs.Data) | Out-Null
        }
    } -MessageData $stdoutBuilder

    $stderrEvent = Register-ObjectEvent -InputObject $process -EventName ErrorDataReceived -Action {
        if ($null -ne $Event.SourceEventArgs.Data) {
            $Event.MessageData.AppendLine($Event.SourceEventArgs.Data) | Out-Null
        }
    } -MessageData $stderrBuilder

    $executionStatus = 'Failed'
    $exitCode = -1

    try {
        $null = $process.Start()
        $process.BeginOutputReadLine()
        $process.BeginErrorReadLine()

        $timedOut = -not $process.WaitForExit($timeoutSeconds * 1000)

        if ($timedOut) {
            try { $process.Kill() } catch { Write-Verbose "Module process already exited before Kill(): $($_.Exception.Message)" }
            $executionStatus = 'TimedOut'
        }
        else {
            $exitCode = $process.ExitCode
            if ($exitCode -eq 0) {
                $executionStatus = 'Completed'
            }
            else {
                $executionStatus = 'Failed'
            }
        }
    }
    catch {
        $executionStatus = 'Failed'
    }
    finally {
        Unregister-Event -SourceIdentifier $stdoutEvent.Name -ErrorAction SilentlyContinue
        Unregister-Event -SourceIdentifier $stderrEvent.Name -ErrorAction SilentlyContinue
        $process.Dispose()
    }

    $completedAtUtc = [System.DateTime]::UtcNow
    $completedAtStr = $completedAtUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $durationMs = [int]($completedAtUtc - $startedAtUtc).TotalMilliseconds

    # Read and validate output against the execution-result contract before accepting it
    $result = $null
    $contractErrors = $null
    if ((Test-Path -LiteralPath $outputPath) -and $executionStatus -ne 'TimedOut') {
        try {
            $outputContent = Get-Content -LiteralPath $outputPath -Raw -Encoding UTF8
            if (-not [string]::IsNullOrWhiteSpace($outputContent)) {
                # Size check
                $maxBytes = 5242880
                if ($outputContent.Length -le $maxBytes) {
                    $parsedResult = $outputContent | ConvertFrom-Json
                    $contractCheck = Test-LsdrExecutionResult -Result $parsedResult
                    if ($contractCheck.IsValid) {
                        $result = $parsedResult
                    }
                    else {
                        $executionStatus = 'Failed'
                        $contractErrors = $contractCheck.Errors -join '; '
                    }
                }
                else {
                    $executionStatus = 'Failed'
                }
            }
        }
        catch {
            $executionStatus = 'Failed'
        }
    }

    # If no valid, contract-compliant output, construct a failure result (failure containment)
    if ($null -eq $result) {
        $failureCode = if ($contractErrors) { 'ContractViolation' } else { 'NoValidOutput' }
        $failureMessage = if ($contractErrors) {
            "Module output failed contract validation: $contractErrors"
        }
        else {
            "Module produced no valid output. Exit code: $exitCode. Status: $executionStatus"
        }

        $result = [PSCustomObject]@{
            contractVersion    = '1.0'
            executionId        = $executionId
            runId              = $RuntimeContext.RunId
            moduleId           = $ModuleRegistration.ModuleId
            moduleVersion      = $ModuleRegistration.Version
            startedAtUtc       = $startedAtStr
            completedAtUtc     = $completedAtStr
            durationMs         = $durationMs
            executionStatus    = $executionStatus
            dataQuality        = 'Unavailable'
            metrics            = @()
            findings           = @()
            warnings           = @()
            errors             = @([PSCustomObject]@{
                    code    = $failureCode
                    message = $failureMessage
                })
            rawOutputReference = $null
        }
    }
    else {
        # Ensure status fields are set correctly
        if ($executionStatus -eq 'TimedOut') {
            $result | Add-Member -NotePropertyName 'executionStatus' -NotePropertyValue 'TimedOut' -Force
        }
    }

    # Clean up runner script
    Remove-Item -LiteralPath $childScriptPath -Force -ErrorAction SilentlyContinue

    return $result
}

function Invoke-LsdrModuleSet {
    <#
    .SYNOPSIS
        Executes a set of modules serially with failure containment.
    .PARAMETER RuntimeContext
        The runtime context.
    .PARAMETER ModuleIds
        Array of module IDs to execute.
    .PARAMETER Config
        The effective configuration.
    .PARAMETER ModuleParameters
        Optional hashtable keyed by moduleId, each value a hashtable of
        module-specific parameters (typically resolved from a scan profile).
    .PARAMETER ProgressCallback
        Optional script block for progress reporting.
    .OUTPUTS
        Array of execution results.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$RuntimeContext,

        [Parameter(Mandatory)]
        [string[]]$ModuleIds,

        [Parameter(Mandatory)]
        [PSCustomObject]$Config,

        [hashtable]$ModuleParameters = @{},

        [scriptblock]$ProgressCallback = $null
    )

    $results = [System.Collections.Generic.List[object]]::new()
    $total = $ModuleIds.Count
    $index = 0

    foreach ($moduleId in $ModuleIds) {
        $index++

        if ($null -ne $ProgressCallback) {
            & $ProgressCallback -ModuleId $moduleId -Index $index -Total $total
        }

        try {
            $registration = Get-LsdrModuleById -ModuleId $moduleId
        }
        catch {
            $results.Add([PSCustomObject]@{
                    contractVersion = '1.0'
                    executionId     = [guid]::NewGuid().ToString()
                    runId           = $RuntimeContext.RunId
                    moduleId        = $moduleId
                    moduleVersion   = '0.0.0'
                    startedAtUtc    = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
                    completedAtUtc  = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
                    durationMs      = 0
                    executionStatus = 'Failed'
                    dataQuality     = 'Unavailable'
                    metrics         = @()
                    findings        = @()
                    warnings        = @()
                    errors          = @([PSCustomObject]@{ code = 'ModuleNotFound'; message = $_.Exception.Message })
                })
            continue
        }

        # Defense in depth: a diagnostic module set (Quick/Standard/Full/Custom
        # scan, scenario) must never resolve to and execute a Remediation-kind
        # package, even if a caller (e.g. -Profile Custom -ModuleIds) supplies a
        # remediation ID. Remediations may only run through Invoke-LsdrRemediation,
        # which enforces preview/approval/audit; running one here would silently
        # bypass all of that.
        if ($registration.Kind -ne 'Diagnostic') {
            $results.Add([PSCustomObject]@{
                    contractVersion = '1.0'
                    executionId     = [guid]::NewGuid().ToString()
                    runId           = $RuntimeContext.RunId
                    moduleId        = $moduleId
                    moduleVersion   = $registration.Version
                    startedAtUtc    = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
                    completedAtUtc  = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
                    durationMs      = 0
                    executionStatus = 'Failed'
                    dataQuality     = 'Unavailable'
                    metrics         = @()
                    findings        = @()
                    warnings        = @()
                    errors          = @([PSCustomObject]@{ code = 'NotADiagnosticModule'; message = "'$moduleId' is a $($registration.Kind) module and cannot be run as part of a diagnostic scan." })
                })
            continue
        }

        # Check admin requirement
        if ($registration.RequiresAdmin -and -not $RuntimeContext.IsElevated) {
            $results.Add([PSCustomObject]@{
                    contractVersion = '1.0'
                    executionId     = [guid]::NewGuid().ToString()
                    runId           = $RuntimeContext.RunId
                    moduleId        = $moduleId
                    moduleVersion   = $registration.Version
                    startedAtUtc    = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
                    completedAtUtc  = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
                    durationMs      = 0
                    executionStatus = 'Partial'
                    dataQuality     = 'Partial'
                    metrics         = @()
                    findings        = @()
                    warnings        = @([PSCustomObject]@{ code = 'NotElevated'; message = "Module requires elevation; running with limited data" })
                    errors          = @()
                })
            continue
        }

        try {
            $paramsForModule = if ($ModuleParameters.ContainsKey($moduleId)) { $ModuleParameters[$moduleId] } else { @{} }
            $result = Invoke-LsdrModule -RuntimeContext $RuntimeContext -ModuleRegistration $registration -Config $Config -Parameters $paramsForModule
            $results.Add($result)
        }
        catch {
            # Failure containment: module failure does not crash the scan
            $results.Add([PSCustomObject]@{
                    contractVersion = '1.0'
                    executionId     = [guid]::NewGuid().ToString()
                    runId           = $RuntimeContext.RunId
                    moduleId        = $moduleId
                    moduleVersion   = $registration.Version
                    startedAtUtc    = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
                    completedAtUtc  = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
                    durationMs      = 0
                    executionStatus = 'Failed'
                    dataQuality     = 'Unavailable'
                    metrics         = @()
                    findings        = @()
                    warnings        = @()
                    errors          = @([PSCustomObject]@{ code = 'ExecutionException'; message = $_.Exception.Message })
                })
        }
    }

    return $results.ToArray()
}

Export-ModuleMember -Function @(
    'New-LsdrModuleInput'
    'Invoke-LsdrModule'
    'Invoke-LsdrModuleSet'
)
