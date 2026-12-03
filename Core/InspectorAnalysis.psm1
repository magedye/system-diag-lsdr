#requires -Version 5.1
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'InspectorCommon.psm1') -DisableNameChecking
# Pure interpretation of collected records. No detected command is executed here.

function Get-WITaskResult {
    [CmdletBinding()]
    param([AllowNull()][object]$Code)
    if ($null -eq $Code -or [string]::IsNullOrWhiteSpace([string]$Code)) {
        return [pscustomobject]@{ Code = $null; Hex = ''; Category = 'Unknown'; Meaning = 'No result was available.'; RequiresReview = $false }
    }
    try { $number = [long]$Code } catch {
        return [pscustomobject]@{ Code = $Code; Hex = ''; Category = 'Unknown'; Meaning = 'Unrecognized result format.'; RequiresReview = $true }
    }
    if ($number -lt 0 -and $number -ge -2147483648) { $number += 4294967296 }
    if ($number -lt 0 -or $number -gt 4294967295) {
        return [pscustomobject]@{ Code = $number; Hex = ''; Category = 'Unknown'; Meaning = 'Result is outside a 32-bit status value.'; RequiresReview = $true }
    }
    $hex = '0x{0:X8}' -f $number
    $category = 'Unknown'
    $meaning = 'Unrecognized result. Consult the task action and its own logs; a cause cannot be inferred from this number alone.'
    $review = $true
    switch ($hex) {
        '0x00000000' { $category = 'Success'; $meaning = 'The last action reported success; application readiness has not been tested.'; $review = $false }
        '0x00041300' { $category = 'Status'; $meaning = 'Task is ready for its next scheduled run.'; $review = $false }
        '0x00041301' { $category = 'Status'; $meaning = 'Task is currently running.'; $review = $false }
        '0x00041302' { $category = 'Status'; $meaning = 'Task is disabled.'; $review = $false }
        '0x00041303' { $category = 'Status'; $meaning = 'Task has not yet run; a placeholder LastRunTime is not an actual execution.'; $review = $false }
        '0x00041304' { $category = 'Status'; $meaning = 'No more runs are scheduled.'; $review = $false }
        '0x00041305' { $category = 'Status'; $meaning = 'No runs are scheduled or scheduling properties are incomplete.' }
        '0x00041306' { $category = 'Status'; $meaning = 'The last task run was terminated by a user.' }
        '0x00041307' { $category = 'Status'; $meaning = 'No enabled, valid triggers are configured.' }
        '0x00041308' { $category = 'Status'; $meaning = 'Event-triggered task; a fixed next-run time may not exist.'; $review = $false }
        '0x0004131B' { $category = 'Status'; $meaning = 'Some task triggers failed; consult the task event history.' }
        '0x0004131C' { $category = 'Status'; $meaning = 'The task account may lack the batch logon right.' }
        '0x00041325' { $category = 'Status'; $meaning = 'The task is queued.'; $review = $false }
        '0x80070002' { $category = 'WindowsError'; $meaning = 'Windows reported that a file was not found.' }
        '0x80070003' { $category = 'WindowsError'; $meaning = 'Windows reported that a path was not found.' }
        '0x80070005' { $category = 'WindowsError'; $meaning = 'Windows reported access denied.' }
        '0x8007052E' { $category = 'WindowsError'; $meaning = 'Windows reported a logon failure.' }
        '0x8007042B' { $category = 'WindowsError'; $meaning = 'Windows reported that the process terminated unexpectedly.' }
        '0x8004130A' { $category = 'SchedulerError'; $meaning = 'Required task properties are missing.' }
        '0x8004130B' { $category = 'SchedulerError'; $meaning = 'No running instance of the task exists.' }
        '0x8004130F' { $category = 'SchedulerError'; $meaning = 'Task account information is not configured.' }
        '0x80041315' { $category = 'SchedulerError'; $meaning = 'The Task Scheduler service is not running.' }
        '0x8004131F' { $category = 'SchedulerError'; $meaning = 'Another instance of the task is already running.' }
        '0x80041320' { $category = 'SchedulerError'; $meaning = 'The configured user is not logged on.' }
        '0x80041326' { $category = 'SchedulerError'; $meaning = 'Task is disabled.' }
        default {
            if ($number -gt 0 -and $number -le 65535) {
                $category = 'ApplicationExitCode'
                $meaning = 'Nonzero application/action result. It may be a custom stage or exit code; inspect the script or application logs before assigning a Windows error meaning.'
            }
        }
    }
    [pscustomobject]@{ Code = $number; Hex = $hex; Category = $category; Meaning = $meaning; RequiresReview = $review }
}

function ConvertTo-WINormalizedPath {
    param([AllowNull()][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    $value = [Environment]::ExpandEnvironmentVariables($Path.Trim().Trim('"'))
    $value = $value.Replace('/', '\').TrimEnd('\')
    return $value.ToLowerInvariant()
}

function Get-WIScriptTarget {
    param([AllowNull()][string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return '' }
    # Only a declared file argument, never guessed shell command content.
    $match = [regex]::Match($CommandLine, '(?i)(?:^|\s)-(?:file|f)\s+(?:"(?<path>[^"]+)"|''(?<path>[^'']+)''|(?<path>[^\s]+))')
    if ($match.Success) {
        $candidate = $match.Groups['path'].Value
        if ($candidate -match '^(?:[A-Za-z]:[\\/]|\\\\)') { return ConvertTo-WINormalizedPath $candidate }
    }
    return ''
}

function Get-WIRecordTargetKeys {
    param([Parameter(Mandatory=$true)][object]$Record)
    $kind = [string](Get-WIProperty $Record Kind '')
    $commands = @()
    if ($kind -eq 'Task') {
        foreach ($action in @(Get-WIProperty $Record Actions @())) {
            $commands += [pscustomobject]@{
                Executable = [string](Get-WIProperty $action Execute '')
                Arguments = [string](Get-WIProperty $action Arguments '')
                Full = ('"{0}" {1}' -f (Get-WIProperty $action Execute ''), (Get-WIProperty $action Arguments ''))
            }
        }
    } else {
        $command = [string](Get-WIProperty $Record CommandLine '')
        $path = [string](Get-WIProperty $Record ExecutablePath '')
        if (-not $path) { $path = [string](Get-WIProperty $Record TargetPath '') }
        if (-not $path -and $kind -eq 'Process') { $path = [string](Get-WIProperty $Record Path '') }
        if (-not $command -and $kind -eq 'Startup') { $command = [string](Get-WIProperty $Record ValueData '') }
        if (-not $path -and $command) {
            $resolution = Resolve-WICommand -CommandLine $command -WorkingDirectory ([string](Get-WIProperty $Record WorkingDirectory ''))
            $path = [string](Get-WIProperty $resolution Executable '')
        }
        $commands += [pscustomobject]@{ Executable = $path; Arguments = [string](Get-WIProperty $Record Arguments ''); Full = $command }
    }
    $keys = New-Object 'System.Collections.Generic.List[string]'
    foreach ($entry in $commands) {
        $scriptPath = Get-WIScriptTarget -CommandLine ($entry.Full + ' ' + $entry.Arguments)
        if ($scriptPath) { $keys.Add('script:' + $scriptPath); continue }
        $path = ConvertTo-WINormalizedPath $entry.Executable
        if (-not $path -or ($path -notmatch '^[a-z]:\\' -and $path -notmatch '^\\\\')) { continue }
        $baseName = ($path -split '\\')[-1]
        if ($baseName -match '^(?:powershell|pwsh|cmd|wscript|cscript|wt|windowsterminal|node|python(?:\d+(?:\.\d+)*)?|pythonw|bash|sh|rundll32|regsvr32|msiexec|explorer|svchost|conhost|openconsole)\.exe$') { continue }
        $keys.Add('exe:' + $path)
    }
    @($keys | Select-Object -Unique)
}

function Get-WIStartupFunctionKeys {
    param([Parameter(Mandatory=$true)][object]$Record)
    $kind=[string](Get-WIProperty $Record Kind '')
    $account=[string](Get-WIProperty $Record UserId '')
    if (-not $account) { $account=[string](Get-WIProperty $Record Scope '') }
    if (-not $account) { return }
    if ($kind -eq 'Task') {
        $triggers=@(Get-WIProperty $Record Triggers @() | Where-Object { (Get-WIProperty $_ Type '') -match '(?i)(Boot|Logon)' })
        if ($triggers.Count -eq 0) { return }
        foreach ($action in @(Get-WIProperty $Record Actions @())) {
            $exe=[string](Get-WIProperty $action Execute '')
            $args=[string](Get-WIProperty $action Arguments '')
            if (-not $exe) { continue }
            $raw=$exe.Trim('"').ToLowerInvariant()+'|'+$args.Trim()+'|'+$account.ToLowerInvariant()+'|'+[string](Get-WIProperty $action WorkingDirectory '')
            'function:'+(Get-WIHash -Text $raw)
        }
    } elseif ($kind -eq 'Startup') {
        $cmd=[string](Get-WIProperty $Record CommandLine '')
        if (-not $cmd) { $cmd=[string](Get-WIProperty $Record ValueData '') }
        if (-not $cmd) { return }
        $resolved=Resolve-WICommand -CommandLine $cmd
        if (-not $resolved.Executable) { return }
        $raw=$resolved.Executable.Trim('"').ToLowerInvariant()+'|'+$resolved.Arguments.Trim()+'|'+$account.ToLowerInvariant()+'|'+[string](Get-WIProperty $Record WorkingDirectory '')
        'function:'+(Get-WIHash -Text $raw)
    }
}

function Test-WIParentDates {
    param([object]$Parent, [object]$Child)
    try {
        $parentTime = [DateTimeOffset]::Parse([string](Get-WIProperty $Parent CreationDate ''))
        $childTime = [DateTimeOffset]::Parse([string](Get-WIProperty $Child CreationDate ''))
        return ($parentTime -le $childTime)
    } catch { return $false }
}

function Get-WIRelationships {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][object]$Snapshot, [Parameter(Mandatory=$true)][object]$Record)
    $records = @(Get-WIProperty $Snapshot Records @())
    $kind = [string](Get-WIProperty $Record Kind '')
    $recordId = [string](Get-WIProperty $Record Id '')
    $results = New-Object 'System.Collections.Generic.List[object]'
    $add = {
        param($relation, $confidence, $evidence, $target)
        $results.Add([pscustomobject]@{ Relation = $relation; Confidence = $confidence; Evidence = $evidence; RecordId = [string](Get-WIProperty $target Id ''); Name = [string](Get-WIProperty $target Name '') })
    }
    if ($kind -eq 'Process') {
        $processNumber = [long](Get-WIProperty $Record ProcessId -1)
        $parentNumber = [long](Get-WIProperty $Record ParentProcessId -1)
        foreach ($other in $records) {
            $otherKind = [string](Get-WIProperty $other Kind '')
            if ($otherKind -eq 'Process') {
                if ([long](Get-WIProperty $other ProcessId -2) -eq $parentNumber -and (Test-WIParentDates $other $Record)) {
                    & $add 'ParentProcess' 'Probable' 'Reported parent PID matches; parent creation time precedes child creation. This describes this snapshot.' $other
                }
                if ([long](Get-WIProperty $other ParentProcessId -2) -eq $processNumber -and (Test-WIParentDates $Record $other)) {
                    & $add 'ChildProcess' 'Probable' 'Reported child parent PID matches and creation times are consistent.' $other
                }
            } elseif ($otherKind -in @('TCP', 'UDP')) {
                if ([long](Get-WIProperty $other OwningProcess -2) -eq $processNumber) {
                    $dateValid = $true
                    try { $dateValid = ([DateTimeOffset]::Parse([string]$Record.CreationDate) -le [DateTimeOffset]::Parse([string]$other.ObservedAt)) } catch { $dateValid = $false }
                    if ($dateValid) { & $add 'OwnsEndpoint' 'Probable' 'Endpoint owner PID matches the process in this sequential snapshot; ownership may change after collection.' $other }
                }
            } elseif ($otherKind -eq 'Service' -and $processNumber -gt 0 -and [long](Get-WIProperty $other ProcessId -2) -eq $processNumber) {
                & $add 'HostsService' 'Probable' 'Service controller reported this ProcessId at collection time; shared hosts may contain several services.' $other
            }
        }
    }
    if ($kind -in @('TCP', 'UDP', 'Service')) {
        $ownerNumber = if ($kind -eq 'Service') { [long](Get-WIProperty $Record ProcessId 0) } else { [long](Get-WIProperty $Record OwningProcess 0) }
        if ($ownerNumber -gt 0) {
            foreach ($other in @($records | Where-Object { $_.Kind -eq 'Process' -and $_.ProcessId -eq $ownerNumber })) {
                $dateValid = $false
                try { $dateValid = ([DateTimeOffset]::Parse([string]$other.CreationDate) -le [DateTimeOffset]::Parse([string]$Record.ObservedAt)) } catch { Write-Verbose 'The evidence timestamp was unavailable.' }
                if ($dateValid) { & $add 'OwnerProcess' 'Probable' 'Windows-reported owner PID matches a process created before the endpoint/service observation. Snapshot collection is not atomic.' $other }
            }
        }
    }
    $keys = @(Get-WIRecordTargetKeys $Record)
    if ($keys.Count -gt 0) {
        foreach ($other in $records) {
            if ([string](Get-WIProperty $other Id '') -eq $recordId) { continue }
            if ([string](Get-WIProperty $other Kind '') -notin @('Process', 'Startup', 'Task', 'Service')) { continue }
            $otherKeys = @(Get-WIRecordTargetKeys $other)
            $common = @($keys | Where-Object { $otherKeys -contains $_ })
            if ($common.Count -gt 0) {
                & $add 'SameConfiguredTarget' 'Inferred' ('Exact executable or explicit script path matches: {0}. This does not prove that this startup item launched this running instance.' -f ($common -join ', ')) $other
            }
        }
    }
    if ($kind -eq 'Application') {
        $installRoot = ConvertTo-WINormalizedPath ([string](Get-WIProperty $Record InstallLocation ''))
        if ($installRoot -match '^[a-z]:\\.+') {
            foreach ($other in $records) {
                if ($other.Id -eq $recordId) { continue }
                $otherPath = [string](Get-WIProperty $other ExecutablePath '')
                if (-not $otherPath) { $otherPath = [string](Get-WIProperty $other TargetPath '') }
                $otherPath = ConvertTo-WINormalizedPath $otherPath
                if ($otherPath.StartsWith($installRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
                    & $add 'UnderInstallLocation' 'Inferred' 'Executable is inside the registered installation directory. Directory membership does not prove exclusive ownership.' $other
                }
            }
        }
    }
    @($results.ToArray())
}

function Get-WIDiagnostics {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][object]$Snapshot)
    $findings = New-Object 'System.Collections.Generic.List[object]'
    $add = {
        param($severity, $code, $title, $detail, $record, $evidence)
        $findings.Add([pscustomobject]@{ Severity = $severity; Code = $code; Title = $title; Detail = $detail; RecordId = [string](Get-WIProperty $record Id ''); Evidence = $evidence })
    }
    foreach ($coverage in @(Get-WIProperty $Snapshot Coverage @())) {
        if ((Get-WIProperty $coverage Status 'Unavailable') -ne 'Complete') {
            & $add 'Warning' 'INCOMPLETE_COVERAGE' 'Incomplete evidence coverage' ('{0}: {1}' -f (Get-WIProperty $coverage Source ''), (Get-WIProperty $coverage Message '')) $null 'Unavailable data is not evidence that no matching component exists.'
        }
    }
    $targetGroups = @{}
    foreach ($record in @(Get-WIProperty $Snapshot Records @())) {
        $kind = [string](Get-WIProperty $record Kind '')
        $command = [string](Get-WIProperty $record CommandLine '')
        if ($kind -eq 'Startup') {
            if (-not $command) { $command = [string](Get-WIProperty $record ValueData '') }
            $target = [string](Get-WIProperty $record TargetPath '')
            if ([string]::IsNullOrWhiteSpace($command.Trim().Trim('"')) -and [string]::IsNullOrWhiteSpace($target)) {
                & $add 'Warning' 'EMPTY_STARTUP' 'Empty startup entry' 'The startup entry is present, but its launch target is unspecified. Review its details before disabling it.' $record 'Empty command and target in the collected startup record.'
            } else {
                $resolved = Resolve-WICommand -CommandLine $command -WorkingDirectory ([string](Get-WIProperty $record WorkingDirectory ''))
                $exists = Get-WIProperty $resolved Exists $null
                if ($null -ne $exists -and $exists -eq $false) {
                    & $add 'Warning' 'MISSING_STARTUP_TARGET' 'Missing startup target' 'The specified target file could not be verified at scan time. It may reside on a disconnected volume or removed path; do not delete automatically.' $record ([string](Get-WIProperty $resolved Executable ''))
                }
            }
        }
        if ($kind -eq 'Task') {
            $result = Get-WITaskResult -Code (Get-WIProperty $record LastTaskResult $null)
            if ($result.RequiresReview) {
                & $add 'Warning' 'TASK_RESULT_REVIEW' 'Scheduled task result requires review' $result.Meaning $record ('LastTaskResult={0} ({1}); Category={2}; LastRunTime={3}' -f $result.Code, $result.Hex, $result.Category, (Get-WIProperty $record LastRunTime 'unknown'))
            }
            foreach ($action in @(Get-WIProperty $record Actions @())) {
                $execute = [string](Get-WIProperty $action Execute '')
                $arguments = [string](Get-WIProperty $action Arguments '')
                if ($arguments -match '(?i)(?:^|\s)-(?:encodedcommand|enc|ec)(?:\s|:|$)') {
                    & $add 'Info' 'ENCODED_COMMAND' 'Encoded PowerShell command' 'The payload can be decoded for read-only inspection. Base64 encoding alone does not prove malicious activity.' $record 'EncodedCommand was present in the task arguments.'
                }
                $logonType = [string](Get-WIProperty $record LogonType '')
                $hasLogonTrigger = @(@(Get-WIProperty $record Triggers @()) | Where-Object { (Get-WIProperty $_ Type '') -match '(?i)logon' -and (Get-WIProperty $_ Enabled $true) -ne $false }).Count -gt 0
                if ($execute -match '(?i)(?:^|[\\/])(?:powershell|pwsh|cmd|cscript|wt|WindowsTerminal)\.exe$' -and
                    $arguments -notmatch '(?i)-WindowStyle\s+(?:Hidden|1)\b' -and
                    $logonType -match '(?i)^(Interactive|InteractiveToken|InteractiveOrPassword|Group|3|4|6)$' -and
                    $hasLogonTrigger -and (Get-WIProperty $record Enabled $true) -ne $false) {
                    & $add 'Info' 'POSSIBLE_LOGIN_CONSOLE' 'Task may open a console at logon' 'Invokes a terminal host in an interactive session without a visible hide option. Correlate with process-creation events; configuration alone does not prove the source of a specific window.' $record ('Execute={0}; LogonType={1}' -f $execute, $logonType)
                }
            }
        } elseif ($command -match '(?i)(?:^|\s)-(?:encodedcommand|enc|ec)(?:\s|:|$)') {
            & $add 'Info' 'ENCODED_COMMAND' 'Encoded PowerShell command' 'Encoding does not imply encryption or prove malicious behavior. It can be inspected safely without execution from the Inspect view.' $record 'EncodedCommand was present in the collected command line.'
        }
        if ($kind -in @('Startup', 'Task') -and (Get-WIProperty $record Enabled $true) -ne $false) {
            foreach ($key in @(Get-WIStartupFunctionKeys $record)) {
                if (-not $targetGroups.ContainsKey($key)) { $targetGroups[$key] = New-Object 'System.Collections.Generic.List[object]' }
                $targetGroups[$key].Add($record)
            }
        }
    }
    foreach ($key in $targetGroups.Keys) {
        $group = @($targetGroups[$key].ToArray() | Sort-Object -Property Id -Unique)
        if ($group.Count -gt 1) {
            & $add 'Info' 'POSSIBLE_DUPLICATE_STARTUP' 'Multiple startup sources target the same command' 'Full command and known execution context match across sources. Duplicate execution remains a possibility that requires correlation with actual start events.' $group[0] ('FunctionFingerprint={0}; Sources={1}' -f $key, (($group | ForEach-Object { $_.Id }) -join ' | '))
        }
    }
    @($findings.ToArray())
}

Export-ModuleMember -Function @('Get-WIDiagnostics','Get-WIRelationships','Get-WITaskResult')
