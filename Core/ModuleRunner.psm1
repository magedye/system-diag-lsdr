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
foreach ($dependency in @('Security', 'Contracts', 'ModuleRegistry')) {
    Import-Module (Join-Path $PSScriptRoot ($dependency + '.psm1')) -ErrorAction Stop
}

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
        privacyMode        = if ($null -ne $Config.PSObject.Properties['privacy'] -and $null -ne $Config.privacy -and $null -ne $Config.privacy.PSObject.Properties['defaultExportMode']) { $Config.privacy.defaultExportMode } else { 'ShareSafe' }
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
        Runs one trusted diagnostic through the static, signable module host.
    .DESCRIPTION
        No PowerShell source is generated. Each run uses a new local input and
        output file, an absolute host executable, and bounded output. A failed
        or timed-out host cannot be turned into success by a result file.
        Remediations are intentionally excluded from this boundary.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)][PSCustomObject]$RuntimeContext,
        [Parameter(Mandatory)][PSCustomObject]$ModuleRegistration,
        [Parameter(Mandatory)][PSCustomObject]$Config,
        [hashtable]$Parameters = @{}
    )
    $started = [DateTime]::UtcNow
    $startedText = $started.ToString('o')
    # Re-resolve trusted metadata instead of accepting a caller-supplied path.
    $registration = Get-LsdrModuleById -ModuleId ([string]$ModuleRegistration.ModuleId)
    if ($registration.Kind -ne 'Diagnostic' -or -not $registration.IsTrusted) { throw 'Only trusted diagnostics can run through ModuleRunner.' }
    if (-not (Test-LsdrPathSafe -Path $registration.EntryPoint -MustExist) -or -not (Test-LsdrPathSafe -Path $RuntimeContext.TempPath -MustExist)) { throw 'Module or temporary path is not a safe local path.' }
    $diagnosticRoot = [IO.Path]::GetFullPath((Get-LsdrModuleBasePath -Kind Diagnostic)).TrimEnd([char[]]@('/','\')) + [IO.Path]::DirectorySeparatorChar
    if (-not ([IO.Path]::GetFullPath($registration.EntryPoint).StartsWith($diagnosticRoot,[StringComparison]::OrdinalIgnoreCase))) { throw 'Diagnostic entry point escapes the diagnostic root.' }
    $inputPayload = New-LsdrModuleInput -RuntimeContext $RuntimeContext -ModuleRegistration $registration -Config $Config -Parameters $Parameters
    $executionId = $inputPayload.executionId
    $inputPath = Join-Path $RuntimeContext.TempPath "$executionId-input.json"
    $outputPath = $inputPayload.outputPath
    $hostPath = Join-Path $PSScriptRoot 'ModuleHost.ps1'
    if (-not (Test-LsdrPathSafe -Path $hostPath -MustExist)) { throw 'Static module host is missing or unsafe.' }
    $inputText = $inputPayload | ConvertTo-Json -Depth 24 -Compress
    if ([Text.Encoding]::UTF8.GetByteCount($inputText) -gt 1048576) { throw 'Module input exceeds the 1 MiB limit.' }
    if ((Test-Path -LiteralPath $inputPath) -or (Test-Path -LiteralPath $outputPath)) { throw 'Module input/output identity already exists.' }
    [IO.File]::WriteAllText($inputPath,$inputText,(New-Object Text.UTF8Encoding($false)))
    $isWindowsHost = -not $PSVersionTable.ContainsKey('Platform') -or $PSVersionTable.Platform -eq 'Win32NT'
    $engineName = if ($isWindowsHost) { if ($PSVersionTable.PSVersion.Major -ge 6) { 'pwsh.exe' } else { 'powershell.exe' } } else { 'pwsh' }
    # Reusing the current installation enables portable logic tests and PS7
    # qualification without looking up an executable from PATH.
    $enginePath = Join-Path $PSHOME $engineName
    $timeout = [int]$registration.Timeout
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $enginePath
    $psi.Arguments = '-NoLogo -NoProfile -NonInteractive -File "' + $hostPath + '" -InputPath "' + $inputPath + '" -OutputPath "' + $outputPath + '"'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.WorkingDirectory = [IO.Path]::GetFullPath($RuntimeContext.TempPath)
    $child = New-Object Diagnostics.Process
    $child.StartInfo = $psi
    $hostStatus = 'Failed'; $exitCode = -1; $failureCode = 'ModuleHostFailed'
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        $null = $child.Start()
        # Drain both streams with fixed buffers. Raw child text is deliberately
        # discarded; exception text can contain secrets and is not a result.
        $outBuffer = New-Object char[] 4096
        $errBuffer = New-Object char[] 4096
        $outRead = $child.StandardOutput.ReadAsync($outBuffer,0,$outBuffer.Length)
        $errRead = $child.StandardError.ReadAsync($errBuffer,0,$errBuffer.Length)
        $outDone = $false; $errDone = $false; $streamChars = 0L
        while ($true) {
            if (-not $outDone -and $outRead.IsCompleted) {
                $n = $outRead.GetAwaiter().GetResult(); $streamChars += $n
                if ($n -eq 0) { $outDone = $true } else { $outRead = $child.StandardOutput.ReadAsync($outBuffer,0,$outBuffer.Length) }
            }
            if (-not $errDone -and $errRead.IsCompleted) {
                $n = $errRead.GetAwaiter().GetResult(); $streamChars += $n
                if ($n -eq 0) { $errDone = $true } else { $errRead = $child.StandardError.ReadAsync($errBuffer,0,$errBuffer.Length) }
            }
            if ($streamChars -gt 262144) {
                $failureCode = 'ModuleConsoleOutputLimit'
                if (-not $child.HasExited) { $child.Kill(); $null = $child.WaitForExit(2000) }
                break
            }
            if ($watch.Elapsed.TotalSeconds -ge $timeout) {
                $hostStatus = 'TimedOut'; $failureCode = 'ModuleTimedOut'
                if (-not $child.HasExited) { $child.Kill(); $null = $child.WaitForExit(2000) }
                break
            }
            if ($child.HasExited -and $outDone -and $errDone) {
                $exitCode = $child.ExitCode
                if ($exitCode -eq 0) { $hostStatus = 'Completed' } else { $failureCode = 'ModuleNonzeroExit' }
                break
            }
            $null = $child.WaitForExit(25)
            if ($child.HasExited) { Start-Sleep -Milliseconds 5 }
        }
    } catch { $failureCode = 'ModuleHostException' }
    finally {
        $watch.Stop()
        try { if (-not $child.HasExited) { $child.Kill(); $null = $child.WaitForExit(2000) } } catch { $null = $_ }
        $child.Dispose()
        # The input can contain private search targets. It is never retained as
        # evidence; every accepted output has its own explicit retention path.
        if (Test-Path -LiteralPath $inputPath) { Remove-Item -LiteralPath $inputPath -Force -ErrorAction Stop }
    }
    $result = $null
    if ($hostStatus -eq 'Completed') {
        try {
            if (-not (Test-LsdrPathSafe -Path $outputPath -MustExist)) { throw 'Unsafe output.' }
            $maxBytes = if ($registration.ModuleId -eq 'LSDR.DIAG.RuntimeInspector') { 16777216 } else { 5242880 }
            $outputFile = Get-Item -LiteralPath $outputPath -Force -ErrorAction Stop
            if ($outputFile.PSIsContainer -or $outputFile.Length -gt $maxBytes) { $failureCode = 'ModuleOutputSizeLimit'; throw 'Output exceeds byte limit.' }
            $jsonArguments=@{ErrorAction='Stop'}
            if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $jsonArguments['DateKind']='String' }
            $parsed = [IO.File]::ReadAllText($outputPath,[Text.Encoding]::UTF8) | ConvertFrom-Json @jsonArguments
            $validation = Test-LsdrExecutionResult -Result $parsed
            if (-not $validation.IsValid) { $failureCode = 'ContractViolation'; throw 'Invalid result.' }
            if ($parsed.executionId -ne $executionId -or $parsed.runId -ne $RuntimeContext.RunId -or $parsed.moduleId -ne $registration.ModuleId -or $parsed.moduleVersion -ne $registration.Version) { $failureCode = 'ModuleResultIdentityMismatch'; throw 'Result identity mismatch.' }
            $result = $parsed
        } catch {
            $hostStatus = 'Failed'
            if ($failureCode -eq 'ModuleHostFailed') { $failureCode = 'NoValidOutput' }
        }
    }
    # Temporary module output is not an export and is removed in every outcome.
    if (Test-Path -LiteralPath $outputPath) {
        if (Test-LsdrPathSafe -Path $outputPath -MustExist) { Remove-Item -LiteralPath $outputPath -Force -ErrorAction Stop }
    }
    if ($null -eq $result) {
        return [PSCustomObject]@{
            contractVersion='1.0'; executionId=$executionId; runId=$RuntimeContext.RunId
            moduleId=$registration.ModuleId; moduleVersion=$registration.Version
            startedAtUtc=$startedText; completedAtUtc=[DateTime]::UtcNow.ToString('o')
            durationMs=[int][Math]::Min([int]::MaxValue,([DateTime]::UtcNow-$started).TotalMilliseconds)
            executionStatus=$hostStatus; dataQuality='Unavailable'
            metrics=@(); findings=@(); warnings=@()
            errors=@([PSCustomObject]@{code=$failureCode; message="Module host did not produce an accepted result. Exit code: $exitCode; status: $hostStatus."})
            rawOutputReference=$null
        }
    }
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
