#requires -Version 5.1
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'InspectorCommon.psm1') -DisableNameChecking
# Read-only Windows discovery. All returned records are ordinary serializable objects.
function ConvertTo-WIDiscoveryDate {
    param($Value)
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return $null }
    try { return ([datetime]$Value).ToUniversalTime().ToString('o') } catch { return $null }
}

function ConvertTo-WIDiscoveryRecord {
    param([string]$Kind, [string]$Id, [string]$Name, [string]$Source, [System.Collections.IDictionary]$Values)
    $record = [ordered]@{
        Kind = $Kind; Id = $Id; Name = $Name; Path = $null; CommandLine = $null
        Source = $Source; State = $null; ObservedAt = [datetime]::UtcNow.ToString('o')
    }
    if ($Values) { foreach ($key in $Values.Keys) { $record[$key] = $Values[$key] } }
    [pscustomobject]$record
}

function Invoke-WIDiscoveryCollector {
    param([string]$Source, [scriptblock]$Collector)
    $items = New-Object 'System.Collections.Generic.List[object]'
    $issues = New-Object 'System.Collections.Generic.List[string]'
    $notes = New-Object 'System.Collections.Generic.List[string]'
    $failed = $false
    try { & $Collector $items $issues $notes } catch { $failed = $true; $issues.Add($_.Exception.Message) }
    $status = 'Complete'
    if ($issues.Count -gt 0 -or $notes.Count -gt 0) { $status = 'Partial' }
    if ($failed -and $items.Count -eq 0) { $status = 'Unavailable' }
    [pscustomobject]@{
        Records = @($items.ToArray())
        Coverage = [pscustomobject]@{
            Source = $Source; Status = $status; Count = $items.Count
            Message = (@($issues.ToArray()) + @($notes.ToArray()) -join ' | ')
            Errors = @($issues.ToArray()); Limitations = @($notes.ToArray())
        }
    }
}

function Get-WIProcessInventory {
    Invoke-WIDiscoveryCollector -Source 'Processes' -Collector {
        param($items, $issues)
        $missing = 0
        foreach ($process in @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)) {
            $created = ConvertTo-WIDiscoveryDate $process.CreationDate
            $executable = [string]$process.ExecutablePath
            $command = [string]$process.CommandLine
            if ($process.ProcessId -gt 4 -and (-not $executable -or -not $command)) { $missing++ }
            $items.Add((ConvertTo-WIDiscoveryRecord -Kind 'Process' -Id ('Process:{0}:{1}' -f $process.ProcessId, $created) -Name $process.Name -Source 'Win32_Process' -Values @{
                ProcessId = [int]$process.ProcessId; ParentProcessId = [int]$process.ParentProcessId
                CreationDate = $created; ExecutablePath = $executable; Path = $executable
                CommandLine = $command; SessionId = [int]$process.SessionId; State = 'Observed'
                WorkingSetBytes = $process.WorkingSetSize; ThreadCount = $process.ThreadCount
                KernelTime100ns = $process.KernelModeTime; UserTime100ns = $process.UserModeTime
            }))
        }
        if ($missing -gt 0) { $issues.Add("$missing processes have unavailable executable paths or command lines; protected and exited processes may be inaccessible.") }
    }
}

function Get-WILoadedRegistryRoots {
    param([AllowNull()][System.Collections.Generic.List[string]]$Issues)
    # HKCU is represented by its stable loaded HKEY_USERS SID when possible, preventing duplicates.
    $roots = New-Object 'System.Collections.Generic.List[object]'
    $roots.Add([pscustomobject]@{ Path = 'Registry::HKEY_LOCAL_MACHINE'; Scope = 'Machine'; Current = $false })
    $currentSid = $null
    try {
        $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
        try { $currentSid=$identity.User.Value } finally { $identity.Dispose() }
    } catch { if ($null -ne $Issues) { $Issues.Add('Current user SID is unavailable; HKCU fallback will be used.') } }
    $foundCurrent = $false
    try {
        foreach ($hive in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction Stop)) {
            try {
                $sid = $hive.PSChildName
                if ($sid -notmatch '^S-1-5-(?:\d+-)*\d+$' -and $sid -ne '.DEFAULT') { continue }
                $isCurrent = ($sid -eq $currentSid)
                if ($isCurrent) { $foundCurrent = $true }
                $scope = 'LoadedUser:' + $sid
                if ($isCurrent) { $scope = 'CurrentUser' }
                $roots.Add([pscustomobject]@{ Path = 'Registry::HKEY_USERS\' + $sid; Scope = $scope; Current = $isCurrent })
            } finally { $hive.Close() }
        }
    } catch { if ($null -ne $Issues) { $Issues.Add('Loaded user hive enumeration was incomplete: ' + $_.Exception.Message) } }
    if (-not $foundCurrent) { $roots.Add([pscustomobject]@{ Path = 'Registry::HKEY_CURRENT_USER'; Scope = 'CurrentUser'; Current = $true }) }
    @($roots.ToArray())
}

function Get-WIStartupInventory {
    Invoke-WIDiscoveryCollector -Source 'Startup' -Collector {
        param($items, $issues, $notes)
        $roots = @(Get-WILoadedRegistryRoots -Issues $issues)
        if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { $issues.Add('Running in a 32-bit host; use 64-bit PowerShell to inspect native 64-bit registry entries.') }
        $suffixes = @(
            'SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
        )
        foreach ($root in $roots) {
            foreach ($suffix in $suffixes) {
                $keyPath = $root.Path + '\' + $suffix
                try {
                    if (-not (Test-Path -LiteralPath $keyPath -ErrorAction Stop)) { continue }
                    $key = Get-Item -LiteralPath $keyPath -ErrorAction Stop
                    try {
                        foreach ($valueName in $key.GetValueNames()) {
                            if (-not $valueName) { continue }
                            $raw = $key.GetValue($valueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                            $kind = [string]$key.GetValueKind($valueName)
                            $resolved = Resolve-WICommand -CommandLine ([string]$raw)
                            if ($root.Scope -like 'LoadedUser:*' -and (([string]$raw -match '%[^%]+%') -or $resolved.Resolution -eq 'CurrentPathLookup')) {
                                # The inspecting account cannot supply another account's environment or PATH.
                                $resolved=[pscustomobject]@{Executable=$null;Arguments=$null;Exists=$null;Resolution='UnknownExecutionContext'}
                            }
                            $state = 'Configured'
                            # StartupApproved is a registry enable flag, not deletion of the Run entry.
                            $approvedState = $null
                            $approvedName = 'Run'
                            if ($suffix -match 'WOW6432Node') { $approvedName = 'Run32' }
                            if ($suffix -notmatch 'RunOnce$') {
                                $approvedPath = $root.Path + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\' + $approvedName
                                if (Test-Path -LiteralPath $approvedPath -ErrorAction Stop) {
                                    $approvedKey = Get-Item -LiteralPath $approvedPath -ErrorAction Stop
                                    try {
                                        $approvalBytes = $approvedKey.GetValue($valueName, $null)
                                        if ($null -ne $approvalBytes -and @($approvalBytes).Count -gt 0) {
                                            $approvedState = [int]$approvalBytes[0]
                                            if ($approvedState -in @(3,7)) { $state = 'DisabledByStartupApproved' }
                                            elseif ($approvedState -notin @(2,6)) { $state = 'ConfiguredApprovalUnknown' }
                                        }
                                    } finally { $approvedKey.Close() }
                                }
                            }
                            $items.Add((ConvertTo-WIDiscoveryRecord -Kind 'Startup' -Id ('Registry:{0}|{1}' -f $keyPath,$valueName) -Name $valueName -Source $keyPath -Values @{
                                StartupType='Registry'; RegistryPath=$keyPath; ValueName=$valueName; ValueKind=$kind; ValueData=$raw
                                CommandLine=[string]$raw; Path=$resolved.Executable; Scope=$root.Scope; State=$state
                                ExecutableExists=$resolved.Exists; Resolution=$resolved.Resolution; StartupApprovedState=$approvedState
                                TargetPath=$resolved.Executable; Arguments=$resolved.Arguments; WorkingDirectory=$null
                            }))
                        }
                    } finally { $key.Close() }
                } catch { $issues.Add("Cannot fully read $keyPath : $($_.Exception.Message)") }
            }
        }
        $folders = @(
            [pscustomobject]@{ Path=[Environment]::GetFolderPath('Startup'); Scope='CurrentUser' },
            [pscustomobject]@{ Path=[Environment]::GetFolderPath('CommonStartup'); Scope='Machine' }
        )
        $shell = $null
        try {
            try { $shell = New-Object -ComObject WScript.Shell -ErrorAction Stop } catch { $issues.Add('Shortcut targets could not be resolved: ' + $_.Exception.Message) }
            foreach ($folder in $folders) {
                if (-not $folder.Path) { $issues.Add('Startup folder path unavailable for ' + $folder.Scope); continue }
                try {
                    if($folder.Path -match '^[\\/]{2}') {throw 'Remote startup folder is outside the local inspection scope.'}
                    $null=Assert-WILocalReadPath -Path $folder.Path
                    if (-not (Test-Path -LiteralPath $folder.Path -ErrorAction Stop)) { continue }
                    foreach ($file in @(Get-ChildItem -LiteralPath $folder.Path -File -Force -ErrorAction Stop)) {
                        if ($file.Name -eq 'desktop.ini') { continue }
                        if(($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){$issues.Add('Reparse startup entry was not read: '+$file.FullName);continue}
                        $null=Assert-WILocalReadPath -Path $file.FullName
                        $values = @{ StartupType='StartupFile'; ShortcutPath=$null; Path=$file.FullName; TargetPath=$file.FullName; Arguments=$null; WorkingDirectory=$null; Scope=$folder.Scope; State='Configured'; WindowStyle=$null; ExecutableExists=$true; Resolution='Exact' }
                        if ($file.Extension -ieq '.lnk') {
                            $values.StartupType='Shortcut'; $values.ShortcutPath=$file.FullName
                            if ($null -eq $shell) { $values.TargetPath=$null; $values.ExecutableExists=$null; $values.Resolution='Unavailable' }
                            else {
                                $link=$null
                                try {
                                    # CreateShortcut opens the existing .lnk; never call Save() during discovery.
                                    $link=$shell.CreateShortcut($file.FullName)
                                    $values.TargetPath=[string]$link.TargetPath; $values.Arguments=[string]$link.Arguments
                                    $values.WorkingDirectory=[string]$link.WorkingDirectory; $values.WindowStyle=[int]$link.WindowStyle
                                    $values.CommandLine=('"{0}" {1}' -f $link.TargetPath,$link.Arguments).Trim()
                                    $resolved=Resolve-WICommand -CommandLine $values.CommandLine -WorkingDirectory $values.WorkingDirectory
                                    $values.ExecutableExists=$resolved.Exists; $values.Resolution=$resolved.Resolution
                                } catch { $issues.Add("Cannot resolve shortcut $($file.FullName): $($_.Exception.Message)"); $values.ExecutableExists=$null }
                                finally { if ($null -ne $link) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($link) } }
                            }
                        }
                        $items.Add((ConvertTo-WIDiscoveryRecord -Kind 'Startup' -Id ('StartupFile:'+$file.FullName) -Name $file.Name -Source $folder.Path -Values $values))
                    }
                } catch { $issues.Add("Cannot fully read startup folder $($folder.Path): $($_.Exception.Message)") }
            }
        } finally { if ($null -ne $shell) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell) } }
        $notes.Add('Coverage includes Run/RunOnce in accessible loaded user hives and current/common Startup folders. Unloaded user hives, other users Startup folders, packaged startup tasks, Winlogon and browser extensions are outside this inventory.')
    }
}

function Get-WITaskInventory {
    param([switch]$IncludeTaskHistory, [string]$TaskDetailQuery, [string]$TaskRecordId, [int]$MaxSeconds = 30)
    Invoke-WIDiscoveryCollector -Source 'ScheduledTasks' -Collector {
        param($items, $issues)
        if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) { throw 'ScheduledTasks module is unavailable in this session.' }
        $taskReadErrors = @()
        $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue -ErrorVariable taskReadErrors)
        foreach ($readError in $taskReadErrors) { $issues.Add('Task enumeration: ' + [string]$readError) }
        if ($tasks.Count -eq 0 -and $taskReadErrors.Count -gt 0) { throw 'Task enumeration failed; no accessible task records.' }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $detailAttempts = 0
        $detailLimitReached = $false
        foreach ($task in $tasks) {
            if ($clock.Elapsed.TotalSeconds -ge $MaxSeconds) {
                $issues.Add('Task inventory reached its collection time budget.')
                break
            }
            try {
                $actions = @($task.Actions | ForEach-Object {
                    [pscustomobject]@{
                        Execute=[string](Get-WIProperty $_ 'Execute'); Arguments=[string](Get-WIProperty $_ 'Arguments')
                        WorkingDirectory=[string](Get-WIProperty $_ 'WorkingDirectory'); Type=[string]$_.CimClass.CimClassName
                        ClassId=[string](Get-WIProperty $_ 'ClassId')
                    }
                })
                $triggers = @($task.Triggers | ForEach-Object {
                    $repeat = Get-WIProperty $_ 'Repetition'
                    [pscustomobject]@{
                        Type=[string]$_.CimClass.CimClassName; Enabled=(Get-WIProperty $_ 'Enabled'); Delay=(Get-WIProperty $_ 'Delay')
                        StartBoundary=(Get-WIProperty $_ 'StartBoundary'); EndBoundary=(Get-WIProperty $_ 'EndBoundary')
                        RepetitionInterval=(Get-WIProperty $repeat 'Interval'); RepetitionDuration=(Get-WIProperty $repeat 'Duration')
                        UserId=(Get-WIProperty $_ 'UserId')
                    }
                })
                $info = $null
                $detailState = 'NotRequested'
                $taskIdentifier = [string]$task.TaskPath + [string]$task.TaskName
                $needsDetails = ($TaskRecordId -and $taskIdentifier -eq $TaskRecordId) -or
                    ($TaskDetailQuery -and $taskIdentifier.IndexOf($TaskDetailQuery, [StringComparison]::OrdinalIgnoreCase) -ge 0)
                if ($needsDetails -and $detailAttempts -lt 10) {
                    $detailAttempts++
                    try {
                        $info = Get-ScheduledTaskInfo -InputObject $task -ErrorAction Stop
                        $detailState = 'Available'
                    }
                    catch {
                        $detailState = 'Unavailable'
                        $issues.Add('Execution details for an explicitly selected task could not be read.')
                    }
                }
                elseif ($needsDetails) {
                    $detailState = 'LimitReached'
                    $detailLimitReached = $true
                }
                $firstAction=$null
                if ($actions.Count -gt 0) { $firstAction=$actions[0] }
                $commands = @($actions | ForEach-Object { ('"{0}" {1}' -f $_.Execute,$_.Arguments).Trim() })
                $settings=Get-WIProperty $task 'Settings'
                $principal=Get-WIProperty $task 'Principal'
                $values=@{
                    TaskName=[string]$task.TaskName; TaskPath=[string]$task.TaskPath; State=[string]$task.State
                    Actions=$actions; Triggers=$triggers; CommandLine=($commands -join ' ; '); Path=(Get-WIProperty $firstAction 'Execute')
                    ExecutionDetails=$detailState; LastTaskResult=(Get-WIProperty $info 'LastTaskResult'); LastRunTime=(ConvertTo-WIDiscoveryDate (Get-WIProperty $info 'LastRunTime'))
                    NextRunTime=(ConvertTo-WIDiscoveryDate (Get-WIProperty $info 'NextRunTime')); NumberOfMissedRuns=(Get-WIProperty $info 'NumberOfMissedRuns')
                    UserId=(Get-WIProperty $principal 'UserId'); LogonType=[string](Get-WIProperty $principal 'LogonType')
                    RunLevel=[string](Get-WIProperty $principal 'RunLevel'); Enabled=(Get-WIProperty $settings 'Enabled')
                    Description=[string](Get-WIProperty $task 'Description'); Author=[string](Get-WIProperty $task 'Author')
                }
                $items.Add((ConvertTo-WIDiscoveryRecord -Kind 'Task' -Id ([string]$task.TaskPath+[string]$task.TaskName) -Name $task.TaskName -Source 'TaskScheduler' -Values $values))
            } catch { $issues.Add("Cannot fully read task $($task.TaskPath)$($task.TaskName): $($_.Exception.Message)") }
        }
        if ($detailLimitReached) { $issues.Add('Execution-detail queries reached the ten-task limit.') }
        if ($IncludeTaskHistory) {
            try {
                $log=Get-WinEvent -ListLog 'Microsoft-Windows-TaskScheduler/Operational' -ErrorAction Stop
                if (-not $log.IsEnabled) { $issues.Add('Task history log is disabled; it was not enabled or modified.') }
                else {
                    $events = @()
                    if ([long]$log.RecordCount -gt 0) { $events=@(Get-WinEvent -LogName 'Microsoft-Windows-TaskScheduler/Operational' -MaxEvents 200 -ErrorAction Stop) }
                    foreach ($event in $events) {
                        $items.Add((ConvertTo-WIDiscoveryRecord -Kind 'TaskEvent' -Id ('TaskEvent:'+$event.RecordId) -Name ('Event '+$event.Id) -Source $log.LogName -Values @{
                            EventId=$event.Id; RecordId=$event.RecordId; TimeCreated=(ConvertTo-WIDiscoveryDate $event.TimeCreated)
                            State=$event.LevelDisplayName; Message=$event.Message
                        }))
                    }
                }
            } catch { $issues.Add('Task history unavailable: ' + $_.Exception.Message) }
        }
    }
}

function Get-WIServiceInventory {
    Invoke-WIDiscoveryCollector -Source 'Services' -Collector {
        param($items,$issues)
        foreach ($service in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
            $resolved=Resolve-WICommand -CommandLine ([string]$service.PathName)
            if ([string]$service.PathName -match '(?i)%(?:USERPROFILE|LOCALAPPDATA|APPDATA|HOMEDRIVE|HOMEPATH|USERNAME|ONEDRIVE)%' -or $resolved.Resolution -eq 'CurrentPathLookup') {
                $resolved=[pscustomobject]@{Executable=$null;Arguments=$null;Exists=$null;Resolution='UnknownExecutionContext'}
            }
            $dependencies=@()
            try {
                $serviceKey='Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\'+$service.Name
                $settings=Get-ItemProperty -LiteralPath $serviceKey -ErrorAction Stop
                $dependencies=@(Get-WIProperty $settings 'DependOnService' -Default @())
            } catch { $issues.Add("Service dependencies $($service.Name): $($_.Exception.Message)") }
            $items.Add((ConvertTo-WIDiscoveryRecord -Kind 'Service' -Id ('Service:'+$service.Name) -Name $service.Name -Source 'Win32_Service' -Values @{
                ServiceName=[string]$service.Name; DisplayName=[string]$service.DisplayName; StartMode=[string]$service.StartMode
                State=[string]$service.State; ProcessId=[int]$service.ProcessId; StartName=[string]$service.StartName
                CommandLine=[string]$service.PathName; Path=$resolved.Executable; ExecutablePath=$resolved.Executable
                ExecutableExists=$resolved.Exists; Resolution=$resolved.Resolution; Dependencies=$dependencies
                Description=[string]$service.Description; AcceptStop=$service.AcceptStop; ServiceType=[string]$service.ServiceType
            }))
        }
    }
}

function Get-WITcpInventory {
    Invoke-WIDiscoveryCollector -Source 'TCP' -Collector {
        param($items,$issues)
        foreach ($connection in @(Get-NetTCPConnection -ErrorAction Stop)) {
            $created=ConvertTo-WIDiscoveryDate (Get-WIProperty $connection 'CreationTime')
            $id='TCP:{0}:{1}:{2}:{3}:{4}:{5}' -f $connection.LocalAddress,$connection.LocalPort,$connection.RemoteAddress,$connection.RemotePort,$connection.OwningProcess,$connection.State
            $items.Add((ConvertTo-WIDiscoveryRecord -Kind 'TCP' -Id $id -Name ('TCP '+$connection.LocalPort) -Source 'Get-NetTCPConnection' -Values @{
                LocalAddress=[string]$connection.LocalAddress; LocalPort=[int]$connection.LocalPort
                RemoteAddress=[string]$connection.RemoteAddress; RemotePort=[int]$connection.RemotePort
                OwningProcess=[int]$connection.OwningProcess; State=[string]$connection.State; CreationTime=$created
            }))
        }
    }
}

function Get-WIUdpInventory {
    Invoke-WIDiscoveryCollector -Source 'UDP' -Collector {
        param($items,$issues)
        foreach ($endpoint in @(Get-NetUDPEndpoint -ErrorAction Stop)) {
            $items.Add((ConvertTo-WIDiscoveryRecord -Kind 'UDP' -Id ('UDP:{0}:{1}:{2}' -f $endpoint.LocalAddress,$endpoint.LocalPort,$endpoint.OwningProcess) -Name ('UDP '+$endpoint.LocalPort) -Source 'Get-NetUDPEndpoint' -Values @{
                LocalAddress=[string]$endpoint.LocalAddress; LocalPort=[int]$endpoint.LocalPort; RemoteAddress=$null; RemotePort=$null
                OwningProcess=[int]$endpoint.OwningProcess; State='Bound'; CreationTime=(ConvertTo-WIDiscoveryDate (Get-WIProperty $endpoint 'CreationTime'))
            }))
        }
    }
}

function Get-WIDnsInventory {
    Invoke-WIDiscoveryCollector -Source 'DNS' -Collector {
        param($items,$issues)
        foreach ($entry in @(Get-DnsClientServerAddress -ErrorAction Stop)) {
            $items.Add((ConvertTo-WIDiscoveryRecord -Kind 'DNS' -Id ('DNS:{0}:{1}' -f $entry.InterfaceIndex,$entry.AddressFamily) -Name $entry.InterfaceAlias -Source 'Get-DnsClientServerAddress' -Values @{
                InterfaceIndex=[int]$entry.InterfaceIndex; InterfaceAlias=[string]$entry.InterfaceAlias
                AddressFamily=[int]$entry.AddressFamily; ServerAddresses=@($entry.ServerAddresses); State='Configured'
            }))
        }
    }
}

function Get-WIDohInventory {
    Invoke-WIDiscoveryCollector -Source 'DoH' -Collector {
        param($items,$issues,$notes)
        if (-not (Get-Command Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue)) { throw 'Get-DnsClientDohServerAddress is unavailable on this Windows version.' }
        foreach ($entry in @(Get-DnsClientDohServerAddress -ErrorAction Stop)) {
            $items.Add((ConvertTo-WIDiscoveryRecord -Kind 'DoH' -Id ('DoH:'+$entry.ServerAddress) -Name $entry.ServerAddress -Source 'Get-DnsClientDohServerAddress' -Values @{
                ServerAddress=[string]$entry.ServerAddress; DohTemplate=[string]$entry.DohTemplate
                AllowFallbackToUdp=$entry.AllowFallbackToUdp; AutoUpgrade=$entry.AutoUpgrade; State='RegisteredTemplate'
            }))
        }
        $notes.Add('DoH template registration does not prove that the resolver is actively used. Browser, VPN and router DNS settings are not inferred.')
    }
}

function Get-WIApplicationInventory {
    Invoke-WIDiscoveryCollector -Source 'Applications' -Collector {
        param($items,$issues,$notes)
        if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { $issues.Add('Running in a 32-bit host; use 64-bit PowerShell for complete native registry views.') }
        foreach ($root in @(Get-WILoadedRegistryRoots -Issues $issues)) {
            foreach ($suffix in @('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
                $parentPath=$root.Path+'\'+$suffix
                try {
                    if (-not (Test-Path -LiteralPath $parentPath -ErrorAction Stop)) { continue }
                    foreach ($key in @(Get-ChildItem -LiteralPath $parentPath -ErrorAction Stop)) {
                        try {
                            $app=Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction Stop
                            $displayName=[string](Get-WIProperty $app 'DisplayName')
                            if (-not $displayName) { continue }
                            $uninstall=[string](Get-WIProperty $app 'UninstallString')
                            $installLocation=[string](Get-WIProperty $app 'InstallLocation')
                            $items.Add((ConvertTo-WIDiscoveryRecord -Kind 'Application' -Id ('Application:'+$key.Name) -Name $displayName -Source 'UninstallRegistry' -Values @{
                                DisplayName=$displayName; DisplayVersion=[string](Get-WIProperty $app 'DisplayVersion'); Publisher=[string](Get-WIProperty $app 'Publisher')
                                InstallLocation=$installLocation; Path=$installLocation; CommandLine=$uninstall; UninstallString=$uninstall
                                QuietUninstallString=[string](Get-WIProperty $app 'QuietUninstallString'); RegistryPath=[string]$key.PSPath
                                WindowsInstaller=(Get-WIProperty $app 'WindowsInstaller'); Scope=$root.Scope; State='Registered'
                                SystemComponent=(Get-WIProperty $app 'SystemComponent'); EstimatedSizeKB=(Get-WIProperty $app 'EstimatedSize')
                            }))
                        } catch { $issues.Add("Cannot read application $($key.Name): $($_.Exception.Message)") }
                        finally { if ($null -ne $key) { $key.Close() } }
                    }
                } catch { $issues.Add("Cannot enumerate $parentPath : $($_.Exception.Message)") }
            }
        }
        $notes.Add('Inventory is based on classic installed-application registry entries in accessible loaded hives. Portable programs, Appx packages, WSL/container packages and unloaded user hives are outside this list.')
    }
}

function Get-WISnapshot {
    [CmdletBinding()]
    param([switch]$IncludeTaskHistory, [string[]]$Sources=@(), [string]$TaskDetailQuery, [string]$TaskRecordId, [ValidateRange(100,100000)][int]$MaxRecords=15000, [ValidateRange(5,300)][int]$MaxSeconds=60)
    if (-not (Test-WIWindows)) { throw 'Live discovery requires Windows. Use the test suite or a previously saved report on other platforms.' }
    $scanClock=[Diagnostics.Stopwatch]::StartNew()
    $records=New-Object 'System.Collections.Generic.List[object]'
    $coverage=New-Object 'System.Collections.Generic.List[object]'
    $collectors=@(
        @{Name='Processes';Function={Get-WIProcessInventory}},
        @{Name='Startup';Function={Get-WIStartupInventory}},
        @{Name='ScheduledTasks';Function={Get-WITaskInventory -IncludeTaskHistory:$IncludeTaskHistory -TaskDetailQuery $TaskDetailQuery -TaskRecordId $TaskRecordId -MaxSeconds ([Math]::Max(1, [Math]::Min(30, $MaxSeconds - [int]$scanClock.Elapsed.TotalSeconds)))}},
        @{Name='Services';Function={Get-WIServiceInventory}},
        @{Name='TCP';Function={Get-WITcpInventory}},
        @{Name='UDP';Function={Get-WIUdpInventory}},
        @{Name='DNS';Function={Get-WIDnsInventory}},
        @{Name='DoH';Function={Get-WIDohInventory}},
        @{Name='Applications';Function={Get-WIApplicationInventory}}
    )
    for ($index=0; $index -lt $collectors.Count; $index++) {
        $collector=$collectors[$index]
        if ($Sources.Count -gt 0 -and $collector.Name -notin $Sources) { continue }
        if ($scanClock.Elapsed.TotalSeconds -ge $MaxSeconds -or $records.Count -ge $MaxRecords) {
            $coverage.Add([pscustomobject]@{Source=$collector.Name;Status='Unavailable';Count=0;Message='Collector skipped because the explicit collection budget was reached.';Reason='BudgetExceeded';Errors=@();Limitations=@('Not sampled')}); continue
        }
        Write-Progress -Activity 'Windows Inspector: read-only inventory' -Status $collector.Name -PercentComplete ([int](100*$index/$collectors.Count))
        try {
            $result=& $collector.Function
            foreach ($record in @($result.Records)) {
                if ($records.Count -ge $MaxRecords) { $result.Coverage.Status='Partial';$result.Coverage.Message+=' | Record limit reached.';break }
                $records.Add($record)
            }
            $coverage.Add($result.Coverage)
        } catch {
            $coverage.Add([pscustomobject]@{Source=$collector.Name;Status='Unavailable';Count=0;Message=$_.Exception.Message;Errors=@($_.Exception.Message);Limitations=@()})
        }
    }
    Write-Progress -Activity 'Windows Inspector: read-only inventory' -Completed
    $snapshot=[pscustomobject]@{
        SchemaVersion='1.0'; CollectedAt=[datetime]::UtcNow.ToString('o'); ComputerName=$env:COMPUTERNAME; UserName=[Environment]::UserName
        IsAdministrator=(Test-WIAdministrator); Platform=[Environment]::OSVersion.VersionString
        Records=@($records.ToArray()); Coverage=@($coverage.ToArray()); Diagnostics=@()
    }
    if ($false) {
        try { $snapshot.Diagnostics=@(Get-WIDiagnostics -Snapshot $snapshot) }
        catch { $snapshot.Coverage += [pscustomobject]@{Source='Diagnostics';Status='Unavailable';Count=0;Message=$_.Exception.Message} }
    }
    $snapshot
}

function Find-WIRecords {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Snapshot, [Parameter(Mandatory=$true)][string]$Query)
    if ([string]::IsNullOrWhiteSpace($Query)) { return }
    $needle=$Query.Trim()
    foreach ($record in @($Snapshot.Records)) {
        # Search scalar text, not JSON: JSON escaping would break literal path and quote searches.
        $text=@(Get-WIDiscoverySearchValues -Value $record) -join "`n"
        if ($text.IndexOf($needle,[StringComparison]::OrdinalIgnoreCase) -ge 0) { $record }
    }
}

function Get-WIDiscoverySearchValues {
    param([AllowNull()]$Value,[int]$Depth=0)
    if ($null -eq $Value -or $Depth -gt 12) { return }
    if ($Value -is [string] -or $Value -is [ValueType]) { [string]$Value; return }
    if ($Value -is [System.Collections.IDictionary]) {
        foreach ($key in $Value.Keys) { Get-WIDiscoverySearchValues -Value $Value[$key] -Depth ($Depth+1) }
    } elseif ($Value -is [System.Collections.IEnumerable]) {
        foreach ($item in $Value) { Get-WIDiscoverySearchValues -Value $item -Depth ($Depth+1) }
    } else {
        foreach ($property in $Value.PSObject.Properties) { Get-WIDiscoverySearchValues -Value $property.Value -Depth ($Depth+1) }
    }
}

function Get-WIProcessTrace {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Snapshot, [Parameter(Mandatory=$true)][int]$ProcessId)
    $processes=@($Snapshot.Records | Where-Object { $_.Kind -eq 'Process' })
    $current=@($processes | Where-Object { $_.ProcessId -eq $ProcessId })
    if ($current.Count -ne 1) {
        [pscustomobject]@{Depth=0;ProcessId=$ProcessId;Name=$null;RecordId=$null;Relation='Selected';Evidence='Unavailable';Detail='Selected PID is absent or ambiguous in this snapshot.'}
        return
    }
    $seen=@{}
    $depth=0
    $child=$current[0]
    [pscustomobject]@{Depth=$depth;ProcessId=$child.ProcessId;Name=$child.Name;RecordId=$child.Id;Relation='Selected';Evidence='Observed';Detail='Process present in snapshot.'}
    while ($depth -lt 64) {
        $seen[[string]$child.ProcessId]=$true
        $parentId=[int]$child.ParentProcessId
        if ($parentId -eq 0) { break }
        $depth++
        if ($seen.ContainsKey([string]$parentId)) {
            [pscustomobject]@{Depth=$depth;ProcessId=$parentId;Name=$null;RecordId=$null;Relation='Parent';Evidence='Unresolved';Detail='Cycle detected; trace stopped.'}; break
        }
        $parents=@($processes | Where-Object { $_.ProcessId -eq $parentId })
        if ($parents.Count -ne 1) {
            [pscustomobject]@{Depth=$depth;ProcessId=$parentId;Name=$null;RecordId=$null;Relation='Parent';Evidence='Unavailable';Detail='Parent exited, is inaccessible, or is absent from this snapshot.'}; break
        }
        $parent=$parents[0]
        $childTime=Get-WIProperty $child 'CreationDate'
        $parentTime=Get-WIProperty $parent 'CreationDate'
        if (-not $childTime -or -not $parentTime) {
            [pscustomobject]@{Depth=$depth;ProcessId=$parentId;Name=$parent.Name;RecordId=$parent.Id;Relation='ParentCandidate';Evidence='Unresolved';Detail='Creation time unavailable; PID may have been reused.'}; break
        }
        try { $parentNewer=([datetime]$parentTime -gt [datetime]$childTime) }
        catch {
            [pscustomobject]@{Depth=$depth;ProcessId=$parentId;Name=$parent.Name;RecordId=$parent.Id;Relation='ParentCandidate';Evidence='Unresolved';Detail='Creation time cannot be interpreted.'}; break
        }
        if ($parentNewer) {
            [pscustomobject]@{Depth=$depth;ProcessId=$parentId;Name=$parent.Name;RecordId=$parent.Id;Relation='RejectedParent';Evidence='PIDReused';Detail='Current holder of parent PID started after the child; not the creator.'}; break
        }
        [pscustomobject]@{Depth=$depth;ProcessId=$parentId;Name=$parent.Name;RecordId=$parent.Id;Relation='Parent';Evidence='Corroborated';Detail='Reported ParentProcessId matches an older process in the snapshot; launcher intent remains unknown.'}
        $child=$parent
    }
}

function Watch-WIProcess {
    [CmdletBinding()]
    param([ValidateRange(1,3600)][int]$Seconds=30)
    if (-not (Test-WIWindows)) { throw 'Process start tracing requires Windows.' }
    if (-not (Get-Command Register-CimIndicationEvent -ErrorAction SilentlyContinue)) { throw 'CIM event subscription is unavailable.' }
    $sourceId='WindowsInspector.ProcessStart.'+[guid]::NewGuid().ToString('N')
    $deadline=[datetime]::UtcNow.AddSeconds($Seconds)
    try {
        $null=Register-CimIndicationEvent -Namespace 'root/cimv2' -Query 'SELECT * FROM Win32_ProcessStartTrace' -SourceIdentifier $sourceId -ErrorAction Stop
        Write-Verbose "Watching process starts for $Seconds seconds. Very short-lived processes may have no command line."
        while ([datetime]::UtcNow -lt $deadline) {
            $event=Wait-Event -SourceIdentifier $sourceId -Timeout 1
            if ($null -eq $event) { continue }
            try {
                $started=$event.SourceEventArgs.NewEvent
                $number=[int]$started.ProcessID
                $details=$null
                try { $details=Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId='+$number) -ErrorAction Stop } catch { $details = $null }
                $eventTime=$null
                try { $eventTime=[datetime]::FromFileTimeUtc([long]$started.TIME_CREATED) } catch { $eventTime=$event.TimeGenerated.ToUniversalTime() }
                $state='StartEventCaptured'
                if ($null -ne $details) {
                    $created=ConvertTo-WIDiscoveryDate $details.CreationDate
                    if (-not $created -or [datetime]$created -gt $eventTime -or $details.Name -ne $started.ProcessName) { $details=$null; $state='UnresolvedEventProcessIdentity' }
                }
                ConvertTo-WIDiscoveryRecord -Kind 'ProcessStartEvent' -Id ('ProcessStart:{0}:{1}' -f $number,$eventTime.ToString('o')) -Name $started.ProcessName -Source 'Win32_ProcessStartTrace' -Values @{
                    ProcessId=$number; ParentProcessId=[int]$started.ParentProcessID; SessionId=$started.SessionID
                    CreationDate=$eventTime.ToString('o'); Path=(Get-WIProperty $details 'ExecutablePath'); CommandLine=(Get-WIProperty $details 'CommandLine')
                    State=$state; Detail='Event parent ID is historical; current parent identity requires creation-time correlation.'
                }
            } finally { Remove-Event -EventIdentifier $event.EventIdentifier -ErrorAction SilentlyContinue }
        }
    } finally {
        # This only unregisters this invocation's temporary subscription and queued events.
        Unregister-Event -SourceIdentifier $sourceId -ErrorAction SilentlyContinue
        Get-Event -SourceIdentifier $sourceId -ErrorAction SilentlyContinue | Remove-Event -ErrorAction SilentlyContinue
    }
}

function Test-WILocalDirectoryChain {
    param([Parameter(Mandatory=$true)][string]$Path)
    if (-not (Test-WIWindows) -or $Path -notmatch '^[A-Za-z]:[\\/]' -or $Path -match '^[\\/]{2}') { return $false }
    try {
        $full=[IO.Path]::GetFullPath($Path)
        $driveRoot=[IO.Path]::GetPathRoot($full)
        $drive=New-Object IO.DriveInfo($driveRoot)
        if ($drive.DriveType -notin @([IO.DriveType]::Fixed,[IO.DriveType]::Removable)) { return $false }
        $current=$driveRoot
        $segments=@($full.Substring($driveRoot.Length).Split([char[]]'\/',[StringSplitOptions]::RemoveEmptyEntries))
        foreach ($segment in $segments) {
            $current=Join-Path $current $segment
            $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
        }
        return $true
    } catch { return $false }
}

function Test-WIPathReference {
    param([AllowNull()][string]$Text,[Parameter(Mandatory=$true)][string]$Path)
    if (-not $Text -or -not $Path) { return $false }
    $normalizedPath=$Path.Replace('/','\').TrimEnd('\')
    $normalizedText=$Text.Replace('/','\')
    $pattern='(?i)(?<![A-Za-z0-9_\\])'+[regex]::Escape($normalizedPath)+'(?=[\\]|["''\s]|$)'
    return [regex]::IsMatch($normalizedText,$pattern)
}

function Get-WIPathReferences {
    param([Parameter(Mandatory=$true)]$Snapshot,[Parameter(Mandatory=$true)][string]$Path)
    foreach ($record in @($Snapshot.Records)) {
        if ($record.Kind -notin @('Process','Service','Task','Startup','Application')) { continue }
        $found=$false
        foreach ($value in @(Get-WIDiscoverySearchValues -Value $record)) {
            if (Test-WIPathReference -Text $value -Path $Path) { $found=$true; break }
        }
        if ($found) {
            [pscustomobject]@{Kind=$record.Kind;RecordId=$record.Id;Name=$record.Name;State=$record.State;Evidence='Explicit path reference in the snapshot; not an assessment of file ownership.'}
        }
    }
}

function Get-WIResidualCandidates {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Query,
        [Parameter(Mandatory=$true)]$Snapshot,
        [AllowNull()][System.Collections.Generic.List[string]]$Warnings
    )
    if (-not (Test-WIWindows)) { throw 'Known-folder discovery requires Windows.' }
    if ([string]::IsNullOrWhiteSpace($Query)) { return }
    $needle=$Query.Trim()
    $roots=@(
        [pscustomobject]@{Path=$env:ProgramFiles;Scope='Machine'},
        [pscustomobject]@{Path=${env:ProgramFiles(x86)};Scope='Machine'},
        [pscustomobject]@{Path=$env:ProgramData;Scope='Machine'},
        [pscustomobject]@{Path=[Environment]::GetFolderPath('LocalApplicationData');Scope='CurrentUser'},
        [pscustomobject]@{Path=[Environment]::GetFolderPath('ApplicationData');Scope='CurrentUser'}
    )
    $seen=@{}
    $stateDirectory=[string](Get-WIStateDirectory)
    foreach ($root in $roots) {
        if (-not $root.Path -or $seen.ContainsKey([string]$root.Path)) { continue }
        $seen[[string]$root.Path]=$true
        if (-not (Test-WILocalDirectoryChain -Path $root.Path)) {
            $message='Known application folder is absent, inaccessible, remote, or redirected through a reparse point; not scanned: '+$root.Path
            if ($null -ne $Warnings) { $Warnings.Add($message) } else { Write-Warning $message }
            continue
        }
        try {
            foreach ($folder in @(Get-ChildItem -LiteralPath $root.Path -Directory -Force -ErrorAction Stop)) {
                if ($folder.Name.IndexOf($needle,[StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
                if (($folder.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                if ($folder.FullName.TrimEnd('\') -ieq $stateDirectory.TrimEnd('\')) { continue }
                $references=@(Get-WIPathReferences -Snapshot $Snapshot -Path $folder.FullName)
                $state='CandidateOnly'
                if ($references.Count -gt 0) { $state='ReferencedFolder' }
                ConvertTo-WIDiscoveryRecord -Kind 'ResidualFolder' -Id ('ResidualFolder:'+$folder.FullName) -Name $folder.Name -Source 'ShallowKnownApplicationFolders' -Values @{
                    Path=$folder.FullName;Scope=$root.Scope;SearchRoot=$root.Path;State=$state;MatchBasis='LiteralFolderNameOnly'
                    ReferenceCount=$references.Count;ReferencedBy=$references;LastWriteTime=$folder.LastWriteTimeUtc.ToString('o')
                    Notice='A matching folder name is not proof of an orphan. This search reads immediate child folder names only; it does not inspect contents or all possible owners.'
                }
            }
        } catch {
            $message='Known-folder search incomplete for '+$root.Path+': '+$_.Exception.Message
            if ($null -ne $Warnings) { $Warnings.Add($message) } else { Write-Warning $message }
        }
    }
}

Export-ModuleMember -Function @('Get-WISnapshot','Find-WIRecords','Get-WIProcessTrace','Watch-WIProcess','Get-WIResidualCandidates','Get-WIPathReferences','Test-WIPathReference','Invoke-WIDiscoveryCollector')
