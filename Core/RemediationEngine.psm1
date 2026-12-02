#requires -Version 5.1
<#
.SYNOPSIS
    LSDR RemediationEngine - Safe atomic remediation execution.
.DESCRIPTION
    Enforces mode, elevation, trust, risk, and approval requirements.
    Executes one remediation at a time with pre-state capture, verification,
    and audit recording.
#>
Set-StrictMode -Version Latest

function Test-LsdrRemediationAllowed {
    <#
    .SYNOPSIS
        Checks whether a remediation is allowed under current mode and conditions.
    .OUTPUTS
        PSCustomObject with IsAllowed and Reason.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$RuntimeContext,

        [Parameter(Mandatory)]
        [PSCustomObject]$RemediationManifest,

        [string]$ApproveRisk = $null,

        [string]$Target = $null,

        [switch]$NonInteractive
    )

    # ReadOnly mode blocks all remediations
    if ($RuntimeContext.Mode -eq 'ReadOnly') {
        return [PSCustomObject]@{ IsAllowed = $false; Reason = 'Remediation is blocked in ReadOnly mode.' }
    }

    # Check elevation
    if ($RemediationManifest.requiresAdmin -and -not $RuntimeContext.IsElevated) {
        return [PSCustomObject]@{ IsAllowed = $false; Reason = "Remediation '$($RemediationManifest.remediationId)' requires elevation." }
    }

    # Check risk approval. Interactive execution obtains exact confirmation
    # later. Non-interactive execution must provide the exact risk level.
    $riskLevel = $RemediationManifest.riskLevel
    if ($NonInteractive -and [string]::IsNullOrWhiteSpace($ApproveRisk)) {
        return [PSCustomObject]@{ IsAllowed = $false; Reason = "Non-interactive execution requires -ApproveRisk $riskLevel." }
    }
    if (-not [string]::IsNullOrWhiteSpace($ApproveRisk) -and $ApproveRisk -ne $riskLevel) {
        return [PSCustomObject]@{ IsAllowed = $false; Reason = "Risk level mismatch: remediation is '$riskLevel' but approved '$ApproveRisk'." }
    }
    if ($NonInteractive -and $riskLevel -eq 'Medium' -and [string]::IsNullOrWhiteSpace($Target)) {
        return [PSCustomObject]@{ IsAllowed = $false; Reason = 'Non-interactive Medium-risk execution requires an explicit -Target.' }
    }

    return [PSCustomObject]@{ IsAllowed = $true; Reason = '' }
}

function Write-LsdrRemediationAudit {
    <#
    .SYNOPSIS
        Writes one remediation lifecycle audit record without pipeline noise.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$RuntimeContext,

        [Parameter(Mandatory)]
        [PSCustomObject]$Manifest,

        [Parameter(Mandatory)]
        [string]$ExecutionId,

        [string]$Target = $null,

        [Parameter(Mandatory)]
        [string]$Result,

        [Parameter(Mandatory)]
        [bool]$PreviewShown,

        [Parameter(Mandatory)]
        [string]$ApprovalState,

        [object]$Details = $null
    )

    $targetForAudit = if ([string]::IsNullOrWhiteSpace($Target)) { 'Host' } else { $Target }
    Write-LsdrAuditEntry `
        -AuditPath $RuntimeContext.AuditPath `
        -Action "Remediation:$($Manifest.remediationId)" `
        -Target $targetForAudit `
        -RiskLevel $Manifest.riskLevel `
        -Result $Result `
        -Mode $RuntimeContext.Mode `
        -IsElevated $RuntimeContext.IsElevated `
        -RunId $RuntimeContext.RunId `
        -ExecutionId $ExecutionId `
        -Details $Details `
        -PreviewShown $PreviewShown `
        -ApprovalState $ApprovalState | Out-Null
}

function Invoke-LsdrRemediation {
    <#
    .SYNOPSIS
        Executes a single atomic remediation with full safety sequence.
    .PARAMETER RuntimeContext
        The runtime context.
    .PARAMETER RemediationId
        The remediation module ID.
    .PARAMETER Config
        The effective configuration.
    .PARAMETER Target
        Explicit target for the remediation.
    .PARAMETER ApproveRisk
        Risk level approval.
    .PARAMETER WhatIf
        Preview only - do not execute.
    .PARAMETER Force
        Skip interactive confirmation (non-interactive mode).
    .OUTPUTS
        Remediation result object.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$RuntimeContext,

        [Parameter(Mandatory)]
        [string]$RemediationId,

        [Parameter(Mandatory)]
        [PSCustomObject]$Config,

        [string]$Target = $null,

        [string]$ApproveRisk = $null,

        [switch]$Force
    )

    $startedAtUtc = [System.DateTime]::UtcNow
    $startedAtStr = $startedAtUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $executionId = [guid]::NewGuid().ToString()

    # Get remediation from registry
    $registration = Get-LsdrModuleById -ModuleId $RemediationId
    $manifest = $registration.Manifest
    $restartRequired = ConvertTo-LsdrRestartRequiredValue -RequiresRestart $manifest.requiresRestart

    # WhatIf is a read-only described/native preview. It is available even in
    # ReadOnly mode or without elevation because no state-changing command runs.
    if ($WhatIfPreference) {
        $previewResult = New-LsdrRemediationResult -ExecutionId $executionId -RunId $RuntimeContext.RunId `
            -RemediationId $RemediationId -RemediationVersion $manifest.version `
            -StartedAtUtc $startedAtStr -CompletedAtUtc (Get-LsdrUtcTimestamp) `
            -ExecutionStatus 'Previewed' -RiskLevel $manifest.riskLevel -SimulationMode $manifest.simulationMode `
            -PreviewShown $true -ApprovalMethod 'NoneForPreview' `
            -RestartRequired $restartRequired -RollbackAvailability $manifest.reversibility `
            -Changes $manifest.declaredChanges
        Write-LsdrRemediationAudit -RuntimeContext $RuntimeContext -Manifest $manifest -ExecutionId $executionId `
            -Target $Target -Result 'Previewed' -PreviewShown $true -ApprovalState 'NoneForPreview'
        return $previewResult
    }

    # Check permission for actual execution.
    $permission = Test-LsdrRemediationAllowed -RuntimeContext $RuntimeContext -RemediationManifest $manifest `
        -ApproveRisk $ApproveRisk -Target $Target -NonInteractive:$Force
    if (-not $permission.IsAllowed) {
        $blockedResult = New-LsdrRemediationResult -ExecutionId $executionId -RunId $RuntimeContext.RunId `
            -RemediationId $RemediationId -RemediationVersion $manifest.version `
            -StartedAtUtc $startedAtStr -CompletedAtUtc (Get-LsdrUtcTimestamp) `
            -ExecutionStatus 'Failed' -RiskLevel $manifest.riskLevel -SimulationMode $manifest.simulationMode `
            -PreviewShown $false -ApprovalMethod 'NoneForPreview' `
            -RestartRequired $restartRequired -RollbackAvailability $manifest.reversibility `
            -Preconditions @([PSCustomObject]@{ description = 'Remediation is allowed under current mode/elevation/risk policy'; met = $false }) `
            -Errors @([PSCustomObject]@{ code = 'RemediationBlocked'; message = $permission.Reason })
        Write-LsdrRemediationAudit -RuntimeContext $RuntimeContext -Manifest $manifest -ExecutionId $executionId `
            -Target $Target -Result 'Blocked' -PreviewShown $false -ApprovalState 'RejectedByPolicy' -Details $permission.Reason
        return $blockedResult
    }

    if ($null -ne $manifest.PSObject.Properties['enabled'] -and $manifest.enabled -ne $true) {
        Write-LsdrRemediationAudit -RuntimeContext $RuntimeContext -Manifest $manifest -ExecutionId $executionId `
            -Target $Target -Result 'Blocked' -PreviewShown $false -ApprovalState 'RejectedByPolicy'
        return New-LsdrRemediationResult -ExecutionId $executionId -RunId $RuntimeContext.RunId `
            -RemediationId $RemediationId -RemediationVersion $manifest.version `
            -StartedAtUtc $startedAtStr -CompletedAtUtc (Get-LsdrUtcTimestamp) `
            -ExecutionStatus 'Failed' -RiskLevel $manifest.riskLevel -SimulationMode $manifest.simulationMode `
            -PreviewShown $false -ApprovalMethod 'NoneForPreview' -RestartRequired $restartRequired -RollbackAvailability 'None' `
            -Errors @([pscustomobject]@{code='RemediationUnavailable'; message='This remediation is unavailable pending a qualified execution and recovery plan.'})
    }

    # Interactive approval (unless Force) - delegates to the UI interaction layer
    $approvalMethod = if ($Force) { 'NonInteractiveExplicit' } else { 'Interactive' }
    if (-not $Force) {
        Show-LsdrRemediationPreview -Manifest $manifest
        $approved = Confirm-LsdrAction -Message 'Execute this remediation?'
        if (-not $approved) {
            $cancelledResult = New-LsdrRemediationResult -ExecutionId $executionId -RunId $RuntimeContext.RunId `
                -RemediationId $RemediationId -RemediationVersion $manifest.version `
                -StartedAtUtc $startedAtStr -CompletedAtUtc (Get-LsdrUtcTimestamp) `
                -ExecutionStatus 'Cancelled' -RiskLevel $manifest.riskLevel -SimulationMode $manifest.simulationMode `
                -PreviewShown $true -ApprovalMethod $approvalMethod `
                -RestartRequired $restartRequired -RollbackAvailability $manifest.reversibility `
                -Changes $manifest.declaredChanges
            Write-LsdrRemediationAudit -RuntimeContext $RuntimeContext -Manifest $manifest -ExecutionId $executionId `
                -Target $Target -Result 'Cancelled' -PreviewShown $true -ApprovalState $approvalMethod
            return $cancelledResult
        }
    }

    # Audit must be durable before the first state-changing command starts.
    Write-LsdrRemediationAudit -RuntimeContext $RuntimeContext -Manifest $manifest -ExecutionId $executionId `
        -Target $Target -Result 'Started' -PreviewShown (-not [bool]$Force) -ApprovalState $approvalMethod

    # Execute the remediation in isolated process. The manifest-derived contract
    # fields travel in the input payload so the child script echoes a single
    # source of truth back rather than hardcoding a second copy.
    $inputPayload = [PSCustomObject]@{
        contractVersion      = '1.0'
        executionId          = $executionId
        runId                = $RuntimeContext.RunId
        remediationId        = $RemediationId
        remediationVersion   = $manifest.version
        mode                 = $RuntimeContext.Mode
        isElevated           = $RuntimeContext.IsElevated
        target               = $Target
        parameters           = @{}
        tempPath             = $RuntimeContext.TempPath
        outputPath           = (Join-Path $RuntimeContext.TempPath "$executionId-rem-output.json")
        riskLevel            = $manifest.riskLevel
        simulationMode       = $manifest.simulationMode
        restartRequired      = $restartRequired
        rollbackAvailability = $manifest.reversibility
        previewShown         = (-not [bool]$Force)
        approvalMethod       = $approvalMethod
        allowedServices      = $Config.remediation.allowedServices
        safeTempMinimumAgeHours = $Config.remediation.safeTempMinimumAgeHours
    }

    $inputPath = Join-Path $RuntimeContext.TempPath "$executionId-rem-input.json"
    $inputJson = $inputPayload | ConvertTo-Json -Depth 20
    [System.IO.File]::WriteAllText($inputPath, $inputJson, [System.Text.Encoding]::UTF8)

    $entryPoint = $registration.EntryPoint
    $outputPath = $inputPayload.outputPath

    # Launch isolated process
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = (Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell/v1.0/powershell.exe')
    $psi.Arguments = "-NoProfile -NonInteractive -File `"$entryPoint`" -InputPath `"$inputPath`" -OutputPath `"$outputPath`""
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.WorkingDirectory = $RuntimeContext.TempPath

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $psi

    $result = $null
    $timedOut = $false
    try {
        $null = $process.Start()
        $timedOut = -not $process.WaitForExit($manifest.timeoutSeconds * 1000)
        if ($timedOut) {
            try { $process.Kill() } catch { Write-Verbose "Remediation process already exited before Kill(): $($_.Exception.Message)" }
        }

        if ((Test-Path -LiteralPath $outputPath) -and -not $timedOut) {
            $outputInfo = Get-Item -LiteralPath $outputPath
            if ($outputInfo.Length -le 5242880) {
                $outputContent = Get-Content -LiteralPath $outputPath -Raw -Encoding UTF8
                if (-not [string]::IsNullOrWhiteSpace($outputContent)) {
                    $parsedResult = $outputContent | ConvertFrom-Json
                    $contractCheck = Test-LsdrRemediationResult -Result $parsedResult
                    if ($contractCheck.IsValid) {
                        $result = $parsedResult
                    }
                }
            }
        }
    }
    catch {
        # Handled below via the null-result fallback (failure containment)
        Write-Verbose "Remediation process launch/read failed: $($_.Exception.Message)"
    }
    finally {
        $process.Dispose()
    }

    $completedAtUtc = Get-LsdrUtcTimestamp

    if ($null -eq $result) {
        $failStatus = if ($timedOut) { 'TimedOut' } else { 'Failed' }
        $failMessage = if ($timedOut) { "Remediation exceeded timeout of $($manifest.timeoutSeconds)s" } else { 'Remediation produced no valid, contract-compliant output' }
        $result = New-LsdrRemediationResult -ExecutionId $executionId -RunId $RuntimeContext.RunId `
            -RemediationId $RemediationId -RemediationVersion $manifest.version `
            -StartedAtUtc $startedAtStr -CompletedAtUtc $completedAtUtc `
            -ExecutionStatus $failStatus -RiskLevel $manifest.riskLevel -SimulationMode $manifest.simulationMode `
            -PreviewShown $true -ApprovalMethod $approvalMethod `
            -RestartRequired $restartRequired -RollbackAvailability $manifest.reversibility `
            -Changes $manifest.declaredChanges `
            -Errors @([PSCustomObject]@{ code = 'RemediationExecutionFailed'; message = $failMessage })
    }

    # Run verification
    $verifyEntryPoint = Join-Path $registration.Directory $manifest.verificationEntryPoint
    if ($result.executionStatus -eq 'Completed' -and (Test-Path -LiteralPath $verifyEntryPoint)) {
        $verifyOutputPath = Join-Path $RuntimeContext.TempPath "$executionId-verify-output.json"
        $verifyPsi = [System.Diagnostics.ProcessStartInfo]::new()
        $verifyPsi.FileName = (Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell/v1.0/powershell.exe')
        $verifyPsi.Arguments = "-NoProfile -NonInteractive -File `"$verifyEntryPoint`" -InputPath `"$inputPath`" -OutputPath `"$verifyOutputPath`""
        $verifyPsi.UseShellExecute = $false
        $verifyPsi.RedirectStandardOutput = $true
        $verifyPsi.RedirectStandardError = $true
        $verifyPsi.CreateNoWindow = $true

        $verifyProcess = [System.Diagnostics.Process]::new()
        $verifyProcess.StartInfo = $verifyPsi
        try {
            # Give verification at least as long as the remediation itself was allowed to run
            $verifyTimeoutMs = [Math]::Max(60, $manifest.timeoutSeconds) * 1000
            $null = $verifyProcess.Start()
            $verifyTimedOut = -not $verifyProcess.WaitForExit($verifyTimeoutMs)
            if ($verifyTimedOut) {
                try { $verifyProcess.Kill() } catch { Write-Verbose "Verification process already exited before Kill(): $($_.Exception.Message)" }
            }

            $verifyResult = [PSCustomObject]@{ status = 'Unavailable'; message = 'Verification did not run to completion' }
            if ((Test-Path -LiteralPath $verifyOutputPath) -and -not $verifyTimedOut) {
                $verifyContent = Get-Content -LiteralPath $verifyOutputPath -Raw -Encoding UTF8
                if (-not [string]::IsNullOrWhiteSpace($verifyContent)) {
                    $verifyResult = $verifyContent | ConvertFrom-Json
                }
            }
            $result.verification = $verifyResult

            if ($verifyResult.PSObject.Properties.Name -contains 'status' -and $verifyResult.status -eq 'VerificationFailed') {
                $result.executionStatus = 'VerificationFailed'
            }
        }
        catch {
            $result.verification = [PSCustomObject]@{ status = 'Unavailable'; message = $_.Exception.Message }
        }
        finally {
            $verifyProcess.Dispose()
        }
    }

    # Record the final state after built-in targeted verification.
    Write-LsdrRemediationAudit -RuntimeContext $RuntimeContext -Manifest $manifest -ExecutionId $executionId `
        -Target $Target -Result $result.executionStatus -PreviewShown $result.previewShown -ApprovalState $approvalMethod `
        -Details $result.verification

    return $result
}

Export-ModuleMember -Function @(
    'Test-LsdrRemediationAllowed'
    'Write-LsdrRemediationAudit'
    'Invoke-LsdrRemediation'
)
