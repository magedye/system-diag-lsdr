#requires -Version 5.1
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'InspectorCommon.psm1') -DisableNameChecking -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'InspectorHistory.psm1') -DisableNameChecking -ErrorAction Stop

$script:ProjectMarkers = @('.git', '.hg', '.svn', 'package.json', 'pyproject.toml', 'setup.py', 'requirements.txt', 'Cargo.toml', 'go.mod', 'pom.xml', 'build.gradle', 'CMakeLists.txt')

function Get-WIProjectRecordKey {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Record)
    $props = $Record.PSObject.Properties
    $pk = $props['ProcessKey']
    if ($null -ne $pk -and -not [string]::IsNullOrWhiteSpace([string]$pk.Value)) { return [string]$pk.Value }
    $pidVal = if ($null -ne $props['ProcessId']) { $props['ProcessId'].Value } else { $null }
    $cdVal = if ($null -ne $props['CreationDate']) { $props['CreationDate'].Value } else { $null }
    $cnVal = if ($null -ne $props['ComputerName']) { [string]$props['ComputerName'].Value } else { '' }
    $bVal = if ($null -ne $props['BootId']) { [string]$props['BootId'].Value } else { '' }
    $gVal = if ($null -ne $props['ProcessGuid']) { [string]$props['ProcessGuid'].Value } else { '' }
    return Get-WIProcessKey -ProcessId $pidVal -CreationDate $cdVal -ComputerName $cnVal -BootId $bVal -ProcessGuid $gVal
}

function Get-WIShortProcessName {
    param([object]$Record)
    $nProp = $Record.PSObject.Properties['Name']
    $name = if ($null -ne $nProp) { [string]$nProp.Value } else { '' }
    return ($name -replace '^.*[\\/]', '').ToLowerInvariant()
}

function Test-WIGenericProcess {
    param([object]$Record, [switch]$InheritanceBoundary)
    $name = Get-WIShortProcessName $Record
    $base = $name -replace '\.exe$', ''
    if ($base -in @('explorer', 'services', 'svchost', 'wininit', 'winlogon', 'lsass', 'system', 'csrss',
        'chrome', 'msedge', 'firefox', 'brave', 'opera', 'vivaldi', 'dwm', 'taskhostw', 'runtimebroker')) { return $true }
    if ($InheritanceBoundary) { return $false }
    return ($base -match '^(node|python(?:w|[0-9.]*)|py|pwsh|powershell|cmd|wscript|cscript|bash|sh|wsl|conhost|openconsole|windowsterminal|dotnet|java|javaw|ruby|perl|php|bun|deno)$')
}

function Get-WISafeParentRecord {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Child, [Parameter(Mandatory)][object[]]$Records)
    $childKey = Get-WIProjectRecordKey $Child
    if (-not $childKey) { return $null }
    $cProps = $Child.PSObject.Properties
    $hostName = if ($null -ne $cProps['ComputerName']) { [string]$cProps['ComputerName'].Value } else { '' }
    $parentGuid = if ($null -ne $cProps['ParentProcessGuid']) { [string]$cProps['ParentProcessGuid'].Value } else { '' }
    $parentNumber = if ($null -ne $cProps['ParentProcessId']) { $cProps['ParentProcessId'].Value } else { $null }
    $childStart = if ($null -ne $cProps['CreationDate']) { $cProps['CreationDate'].Value } else { $null }
    if (-not $childStart) { return $null }
    try { $childTime = ([datetimeoffset]$childStart).UtcDateTime } catch { return $null }
    $childBoot = if ($null -ne $cProps['BootId']) { [string]$cProps['BootId'].Value } else { '' }
    $childKind = if ($null -ne $cProps['Kind']) { [string]$cProps['Kind'].Value } else { '' }
    $explicitStart = if ($null -ne $cProps['ParentCreationDate']) { $cProps['ParentCreationDate'].Value } else { $null }
    $matches = [System.Collections.Generic.List[object]]::new()
    $seenKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($candidate in $Records) {
        $pProps = $candidate.PSObject.Properties
        $candHost = if ($null -ne $pProps['ComputerName']) { [string]$pProps['ComputerName'].Value } else { '' }
        if ($candHost -ne $hostName) { continue }
        if ($parentGuid) {
            $candGuid = if ($null -ne $pProps['ProcessGuid']) { [string]$pProps['ProcessGuid'].Value } else { '' }
            if ($candGuid -ne $parentGuid) { continue }
        }
        else {
            $candPid = if ($null -ne $pProps['ProcessId']) { $pProps['ProcessId'].Value } else { -1 }
            if ($null -eq $parentNumber -or $candPid -ne $parentNumber) { continue }
        }
        $candidateKey = Get-WIProjectRecordKey $candidate
        if (-not $candidateKey -or $candidateKey -eq $childKey) { continue }
        $candStart = if ($null -ne $pProps['CreationDate']) { $pProps['CreationDate'].Value } else { $null }
        if (-not $candStart) { continue }
        try { $parentTime = ([datetimeoffset]$candStart).UtcDateTime } catch { continue }
        if ($parentTime -ge $childTime) { continue }
        $parentBoot = if ($null -ne $pProps['BootId']) { [string]$pProps['BootId'].Value } else { '' }
        if ($parentBoot -and $childBoot -and $parentBoot -ne $childBoot) { continue }
        $ended = if ($null -ne $pProps['ExitTime']) { $pProps['ExitTime'].Value } else { $null }
        if ($ended) {
            try { if (([datetimeoffset]$ended).UtcDateTime -lt $childTime) { continue } } catch { continue }
        }
        $candKind = if ($null -ne $pProps['Kind']) { [string]$pProps['Kind'].Value } else { '' }
        # A PID-only historical parent needs an observed lifetime bound; current
        # snapshot rows are concurrently alive. Historical ambiguity stays open.
        if (-not $parentGuid -and ($childKind -ne 'Process' -or $candKind -ne 'Process') -and -not $ended) {
            if (-not $explicitStart) { continue }
            try { if (([datetimeoffset]$explicitStart).UtcDateTime -ne $parentTime) { continue } } catch { continue }
        }
        if ($seenKeys.Add($candidateKey)) { $matches.Add($candidate) }
    }
    if ($matches.Count -eq 1) { return $matches[0] }
    return $null
}

function ConvertTo-WILocalProjectPath {
    [CmdletBinding()]
    param([AllowNull()][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.Length -gt 32767) { return $null }
    $value = $Path.Trim().Trim('"').Trim("'")
    if ($value -match '^file:') {
        try {
            $uri = [uri]$value
            if (-not $uri.IsFile -or $uri.IsUnc -or ($uri.Host -and $uri.Host -ne 'localhost')) { return $null }
            $value = $uri.LocalPath
        } catch { return $null }
    }
    if ($value -match '^[\\/]{2}' -or $value -match '^[A-Za-z]:[^\\/]' -or $value -match '\x00') { return $null }
    if ((Test-WIWindows) -and $value -notmatch '^[A-Za-z]:[\\/]') { return $null }
    if (-not [IO.Path]::IsPathRooted($value)) { return $null }
    try { return [IO.Path]::GetFullPath($value).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) } catch { return $null }
}

function Test-WIPathWithinProject {
    param([string]$Path, [string]$Root)
    $comparison = if (Test-WIWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    if ($Path.Equals($Root, $comparison)) { return $true }
    return $Path.StartsWith(($Root.TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar), $comparison)
}

function Find-WILocalProjectRoot {
    [CmdletBinding()]
    param([string]$CandidatePath, [string[]]$ProjectRoots, [int]$MaxDepth, [hashtable]$Cache)
    $candidate = ConvertTo-WILocalProjectPath $CandidatePath
    if (-not $candidate) { return $null }
    $leafKey = 'L|' + $candidate
    if ($Cache.ContainsKey($leafKey)) { return $Cache[$leafKey] }
    if ($Cache.ContainsKey($candidate)) { return $Cache[$candidate] }
    $Cache[$leafKey] = $null
    # On a non-Windows fixture host, do not turn C:\... into a local path.
    if (-not (Test-WIWindows) -and $candidate -match '^[A-Za-z]:') { return $null }
    $directory = $null
    try {
        if ([IO.Directory]::Exists($candidate)) {
            $null = Assert-WILocalReadPath -Path $candidate
            $directory = $candidate
        }
        elseif ([IO.File]::Exists($candidate)) {
            $null = Assert-WILocalReadPath -Path $candidate
            $directory = [IO.Path]::GetDirectoryName($candidate)
        }
        else {
            return $null
        }
    } catch { return $null }
    $hasScopes = ($ProjectRoots.Count -gt 0)
    $visited = New-Object 'System.Collections.Generic.List[string]'
    for ($level = 0; $directory -and $level -lt $MaxDepth; $level++) {
        if (-not $hasScopes) {
            $dirKey = 'D|' + $directory
            if ($Cache.ContainsKey($dirKey)) {
                $cachedHit = $Cache[$dirKey]
                foreach ($vDir in $visited) { $Cache['D|' + $vDir] = $cachedHit }
                $Cache[$leafKey] = $cachedHit
                return $cachedHit
            }
            $visited.Add($directory)
        }
        # Dependency directories may contain their own package markers. They are
        # not promoted to a user's active project by their marker alone.
        if ($directory -notmatch '[\\/](node_modules|\.venv|venv|\.git|\.cache)([\\/]|$)') {
            $scopeOk = (-not $hasScopes)
            if ($hasScopes) {
                foreach ($scopeRoot in $ProjectRoots) {
                    if (Test-WIPathWithinProject $directory $scopeRoot) { $scopeOk = $true; break }
                }
            }
            if ($scopeOk) {
                $safeKey = 'S|' + $directory
                $isSafeDir = $false
                if ($Cache.ContainsKey($safeKey)) {
                    $isSafeDir = [bool]$Cache[$safeKey]
                }
                else {
                    try {
                        $null = Assert-WILocalReadPath -Path $directory
                        $isSafeDir = $true
                    } catch {
                        $isSafeDir = $false
                    }
                    $Cache[$safeKey] = $isSafeDir
                }
                if (-not $isSafeDir) {
                    foreach ($vDir in $visited) { $Cache['D|' + $vDir] = $null }
                    return $null
                }
                foreach ($marker in $script:ProjectMarkers) {
                    $markerPath = [IO.Path]::Combine($directory, $marker)
                    if ([IO.File]::Exists($markerPath) -or [IO.Directory]::Exists($markerPath)) {
                        try {
                            $null = Assert-WILocalReadPath -Path $markerPath -AllowMissing
                            $Cache[$leafKey] = $directory
                            if (-not $hasScopes) {
                                foreach ($vDir in $visited) { $Cache['D|' + $vDir] = $directory }
                            }
                            return $directory
                        } catch {
                            foreach ($vDir in $visited) { $Cache['D|' + $vDir] = $null }
                            return $null
                        }
                    }
                }
            }
        }
        $parentDirectory = [IO.Path]::GetDirectoryName($directory)
        if (-not $parentDirectory -or $parentDirectory -eq $directory) { break }
        $directory = $parentDirectory
    }
    if (-not $hasScopes) {
        foreach ($vDir in $visited) { $Cache['D|' + $vDir] = $null }
    }
    return $null
}

function Test-WIExecutableProjectHintEligible {
    param([AllowNull()][string]$ExecutablePath)
    if ([string]::IsNullOrWhiteSpace($ExecutablePath)) { return $false }
    return ($ExecutablePath -notmatch '(?i)(?:^[A-Za-z]:[\\/](?:Windows|Program Files(?: \(x86\))?|ProgramData)|[\\/](?:AppData|Microsoft|scoop|chocolatey|\.vscode)[\\/])')
}

function Get-WIProjectPathEvidence {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Record)
    $paths = [System.Collections.Generic.List[object]]::new()
    $props = $Record.PSObject.Properties
    $currentDirectory = if ($null -ne $props['CurrentDirectory']) { [string]$props['CurrentDirectory'].Value } else { '' }
    $workingDirectory = if ($null -ne $props['WorkingDirectory']) { [string]$props['WorkingDirectory'].Value } else { '' }
    $source = if ($null -ne $props['Source']) { [string]$props['Source'].Value } else { '' }
    $wdSource = if ($null -ne $props['WorkingDirectorySource']) { [string]$props['WorkingDirectorySource'].Value } else { '' }
    $observed = ($null -ne $props['WorkingDirectoryObserved'] -and $props['WorkingDirectoryObserved'].Value -eq $true)
    if ($currentDirectory) {
        $paths.Add([pscustomobject]@{ Path = $currentDirectory; Direct = ($source -match 'Sysmon|ProcessTelemetry'); Kind = 'WorkingDirectory'; SourceLabel = if ($source -match 'Sysmon') { 'SysmonCurrentDirectory' } else { 'CurrentDirectory' }; Reason = 'Recorded current-directory field at the event time.' })
    }
    if ($workingDirectory) {
        $isDirectWd = ($observed -or $wdSource -match '^(Observed|Sysmon|ProcessTelemetry)' -or $source -match 'Sysmon')
        $paths.Add([pscustomobject]@{ Path = $workingDirectory; Direct = $isDirectWd; Kind = 'WorkingDirectory'; SourceLabel = if ($wdSource) { $wdSource } elseif ($observed) { 'ObservedWorkingDirectory' } else { 'WorkingDirectoryField' }; Reason = 'Working-directory field; actual observation provenance is required.' })
    }
    $workspaceHint = if ($null -ne $props['WorkspacePath']) { [string]$props['WorkspacePath'].Value } else { '' }
    if ($workspaceHint) {
        $paths.Add([pscustomobject]@{ Path = $workspaceHint; Direct = $false; Kind = 'WorkspaceHint'; SourceLabel = 'WorkspaceMetadata'; Reason = 'Workspace metadata is a hint, not a live-process observation.' })
    }
    $execPath = if ($null -ne $props['ExecutablePath']) { [string]$props['ExecutablePath'].Value } else { '' }
    if (-not $execPath -and $null -ne $props['Path']) { $execPath = [string]$props['Path'].Value }
    if ((Test-WIExecutableProjectHintEligible -ExecutablePath $execPath) -and ($execPath -match '^(?:[A-Za-z]:[\\/]|file:)')) {
        $paths.Add([pscustomobject]@{ Path = $execPath; Direct = $false; Kind = 'ExecutablePathHint'; SourceLabel = 'ProjectTreeExecutable'; Reason = 'Process executable resides inside a non-system folder; location hints at project origin until confirmed by parent or command path.' })
    }
    $command = if ($null -ne $props['CommandLine']) { [string]$props['CommandLine'].Value } else { '' }
    if (-not $command -or $command.Length -gt 32768) { return $paths.ToArray() }
    # Tokenize a command line as text only. Shell expressions, relative script
    # paths and payloads are never evaluated to obtain attribution.
    $rawMatches = [regex]::Matches($command, '"[^"\r\n]*"|''[^''\r\n]*''|[^\s]+')
    $tokenCount = [Math]::Min(256, $rawMatches.Count)
    if ($tokenCount -le 1) { return $paths.ToArray() }
    $tokens = New-Object 'string[]' $tokenCount
    for ($t = 0; $t -lt $tokenCount; $t++) {
        $tokens[$t] = $rawMatches[$t].Value.Trim('"').Trim("'")
    }
    $shortName = Get-WIShortProcessName $Record
    $isInterpreter = ($shortName -match '^(node|python(?:w|[0-9.]*)|py|pwsh|powershell|dotnet|java|javaw|bash|sh|bun|deno|tsx|ts-node)(\.exe)?$')
    $isGitLike = ($shortName -match '^(git|make|pnpm|npm|codex|uv)(\.exe)?$')
    $foundEntryScript = $false
    $skipNextValue = $false
    for ($index = 1; $index -lt $tokenCount; $index++) {
        if ($skipNextValue) { $skipNextValue = $false; continue }
        $token = $tokens[$index]
        # Allow uppercase -C <rooted-path> for tools like git/make/pnpm before stopping on lowercase -c code flags.
        if ($isGitLike -and $token -ceq '-C' -and $index + 1 -lt $tokenCount) {
            $nextVal = $tokens[$index + 1]
            if ($nextVal -match '^(?:[A-Za-z]:[\\/]|file:)') {
                $index++
                $paths.Add([pscustomobject]@{ Path = $nextVal; Direct = $true; Kind = 'WorkingDirectoryFlag'; SourceLabel = 'CommandLineFlag:-C'; Reason = 'Explicit -C directory launch argument.' })
                continue
            }
        }
        if ($token -match '^(?i)-(?:enc(?:odedcommand)?|en|ec|e|command|c)$') { break }
        if ($token -match '^(?i)--?(cwd|workdir|working-directory|startingDirectory|folder-uri|project|cd|dir|prefix|app-dir|manifest-path|File|f)=(.+)$') {
            $flagName = $Matches[1]
            $flagKind = if ($flagName -match '^(?i)(?:cwd|workdir|working-directory|startingDirectory|cd|dir|prefix|app-dir)$') { 'WorkingDirectoryFlag' } else { 'LaunchArgument' }
            $paths.Add([pscustomobject]@{ Path = $Matches[2]; Direct = $true; Kind = $flagKind; SourceLabel = ('CommandLineFlag:' + $flagName); Reason = 'Explicit path-valued launch argument.' })
            continue
        }
        if ($token -match '^(?i)--?(cwd|workdir|working-directory|startingDirectory|folder-uri|project|cd|dir|prefix|app-dir|manifest-path|File|f)$' -and $index + 1 -lt $tokenCount) {
            $flagName = $Matches[1]
            $index++
            $flagKind = if ($flagName -match '^(?i)(?:cwd|workdir|working-directory|startingDirectory|cd|dir|prefix|app-dir)$') { 'WorkingDirectoryFlag' } else { 'LaunchArgument' }
            $paths.Add([pscustomobject]@{ Path = $tokens[$index]; Direct = $true; Kind = $flagKind; SourceLabel = ('CommandLineFlag:' + $flagName); Reason = 'Explicit path-valued launch argument.' })
            continue
        }
        if ($isInterpreter -and -not $foundEntryScript) {
            if ($token -match '^(?i)(?:-ExecutionPolicy|-WindowStyle|-ep|-m|-r|--require|--loader|-W)$') {
                $skipNextValue = $true
                continue
            }
            if ($token.StartsWith('-')) { continue }
            if ($token -match '(?i)\.(?:js|mjs|cjs|ts|mts|py|ps1|cmd|bat|sh|dll|jar)$') {
                $foundEntryScript = $true
                $paths.Add([pscustomobject]@{ Path = $token; Direct = $true; Kind = 'EntryScript'; SourceLabel = 'EntryScriptArgument'; Reason = 'Unambiguous absolute entry-script argument.' })
            }
            else {
                # Stop looking for entry script once a non-flag positional subcommand appears (e.g. "run").
                $foundEntryScript = $true
            }
        }
    }
    return $paths.ToArray()
}

function Get-WIProjectAttribution {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Records,
        [string[]]$ProjectRoots = @(),
        [ValidateRange(1, 32)][int]$MaxDepth = 12,
        [ValidateRange(1, 60)][int]$MaxSeconds = 10
    )
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $roots = [System.Collections.Generic.List[string]]::new()
    $scopeRequested = $false
    foreach ($rc in $ProjectRoots) {
        if (-not [string]::IsNullOrWhiteSpace($rc)) {
            $scopeRequested = $true
            if ($roots.Count -lt 128) {
                $canonical = ConvertTo-WILocalProjectPath $rc
                if ($canonical) { $roots.Add($canonical) }
            }
        }
    }
    $rootArray = $roots.ToArray()
    $cache = @{}
    $processes = [System.Collections.Generic.List[object]]::new()
    $procMeta = [System.Collections.Generic.List[object]]::new()
    $parentIndex = @{}
    foreach ($rec in $Records) {
        if ($null -eq $rec) { continue }
        $rProps = $rec.PSObject.Properties
        $kind = if ($null -ne $rProps['Kind']) { [string]$rProps['Kind'].Value } else { '' }
        if ($kind -ne 'Process' -and $kind -ne 'ProcessStart') { continue }
        $processes.Add($rec)
        if ($processes.Count -ge 20000) { break }
    }
    foreach ($record in $processes) {
        $rProps = $record.PSObject.Properties
        $hostKey = if ($null -ne $rProps['ComputerName']) { [string]$rProps['ComputerName'].Value } else { '' }
        $pidVal = if ($null -ne $rProps['ProcessId']) { $rProps['ProcessId'].Value } else { $null }
        $guidKey = if ($null -ne $rProps['ProcessGuid']) { [string]$rProps['ProcessGuid'].Value } else { '' }
        $numberKey = $hostKey + '|pid|' + [string]$pidVal
        if (-not $parentIndex.ContainsKey($numberKey)) { $parentIndex[$numberKey] = [System.Collections.Generic.List[object]]::new() }
        $parentIndex[$numberKey].Add($record)
        if ($guidKey) {
            $gKey = $hostKey + '|guid|' + $guidKey
            if (-not $parentIndex.ContainsKey($gKey)) { $parentIndex[$gKey] = [System.Collections.Generic.List[object]]::new() }
            $parentIndex[$gKey].Add($record)
        }
        $procMeta.Add((Get-WIProjectRecordKey $record))
    }
    $rows = [System.Collections.Generic.List[object]]::new($processes.Count)
    $byKey = @{}
    for ($i = 0; $i -lt $processes.Count; $i++) {
        $record = $processes[$i]
        $key = $procMeta[$i]
        $rProps = $record.PSObject.Properties
        $recordId = if ($null -ne $rProps['Id']) { [string]$rProps['Id'].Value } else { '' }
        $pidVal = if ($null -ne $rProps['ProcessId']) { $rProps['ProcessId'].Value } else { $null }
        $row = [pscustomobject][ordered]@{
            RecordId = $recordId; ProcessKey = $key; ProcessId = $pidVal
            ProjectRoot = $null; ProjectName = $null; Attribution = 'Unknown'; Confidence = 'Unknown'
            Reason = 'No unambiguous observed project path.'; EvidenceIds = @($recordId); CandidateRoots = @()
            WorkingDirectory = $null; WorkingDirectorySource = $null; WorkingDirectoryConfidence = 'Unknown'
            ActionEligible = $false
        }
        if ($scopeRequested -and $roots.Count -eq 0) {
            $row.Reason = 'Requested project roots are not safe absolute local paths; the scope was not broadened.'
            $rows.Add($row); continue
        }
        if ($clock.Elapsed.TotalSeconds -ge $MaxSeconds) {
            $row.Reason = 'Project attribution budget reached; no absence conclusion is possible.'
            $rows.Add($row); continue
        }
        $evidence = @(Get-WIProjectPathEvidence $record)
        $directSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $hintSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $bestWd = $null; $bestWdSource = $null; $bestWdConfidence = 'Unknown'; $bestWdRank = 0
        foreach ($pathEvidence in $evidence) {
            if ($pathEvidence.Kind -eq 'WorkingDirectory' -or $pathEvidence.Kind -eq 'WorkingDirectoryFlag') {
                $candWd = ConvertTo-WILocalProjectPath $pathEvidence.Path
                if ($candWd) {
                    $rank = if ($pathEvidence.Direct -and $pathEvidence.Kind -eq 'WorkingDirectory') { 3 } elseif ($pathEvidence.Kind -eq 'WorkingDirectoryFlag') { 2 } else { 1 }
                    if ($rank -gt $bestWdRank) {
                        $bestWdRank = $rank
                        $bestWd = $candWd
                        $bestWdSource = $pathEvidence.SourceLabel
                        $bestWdConfidence = if ($rank -eq 3) { 'Confirmed' } elseif ($rank -eq 2) { 'Probable' } else { 'Inferred' }
                    }
                }
            }
            if ($clock.Elapsed.TotalSeconds -ge $MaxSeconds) { break }
            $found = Find-WILocalProjectRoot -CandidatePath $pathEvidence.Path -ProjectRoots $rootArray -MaxDepth $MaxDepth -Cache $cache
            if ($found) {
                if ($pathEvidence.Direct) { [void]$directSet.Add($found) } else { [void]$hintSet.Add($found) }
            }
        }
        $row.WorkingDirectory = $bestWd
        $row.WorkingDirectorySource = $bestWdSource
        $row.WorkingDirectoryConfidence = $bestWdConfidence
        $allCandSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($d in $directSet) { [void]$allCandSet.Add($d) }
        foreach ($h in $hintSet) { [void]$allCandSet.Add($h) }
        $candList = New-Object 'System.Collections.Generic.List[string]' ($allCandSet)
        $candList.Sort([StringComparer]::OrdinalIgnoreCase)
        $row.CandidateRoots = @($candList.ToArray())
        if ($directSet.Count -eq 1) {
            foreach ($d in $directSet) { $row.ProjectRoot = $d; break }
            $row.ProjectName = [IO.Path]::GetFileName($row.ProjectRoot)
            $row.Attribution = 'Direct'; $row.Confidence = 'Confirmed'
            $row.Reason = 'An observed directory or explicit launch-path argument resolves to this local project root. This is attribution evidence, not a safety verdict.'
        }
        elseif ($directSet.Count -gt 1) {
            $row.Reason = 'Conflicting direct project paths; no single project is assigned.'
        }
        elseif ($hintSet.Count -eq 1) {
            foreach ($h in $hintSet) { $row.ProjectRoot = $h; break }
            $row.ProjectName = [IO.Path]::GetFileName($row.ProjectRoot)
            $row.Attribution = 'Inferred'; $row.Confidence = 'Inferred'
            $row.Reason = 'Only workspace, executable location, or unverified directory metadata is available; process ownership is not proven.'
        }
        elseif ($hintSet.Count -gt 1) {
            $row.Reason = 'Conflicting workspace/directory hints; no project is assigned.'
        }
        if (-not $key -and $row.Attribution -eq 'Direct') {
            $row.Attribution = 'Inferred'; $row.Confidence = 'Inferred'
            $row.Reason = 'A path points to the project, but process creation identity is unavailable; scoped live attribution is unproven.'
        }
        $rows.Add($row)
        if ($key) { $byKey[$key] = $row }
    }
    # Multiple passes permit a scoped child chain without depending on record order.
    for ($pass = 0; $pass -lt $MaxDepth; $pass++) {
        $changed = $false
        for ($i = 0; $i -lt $processes.Count; $i++) {
            if ($clock.Elapsed.TotalSeconds -ge $MaxSeconds) { break }
            $record = $processes[$i]
            $key = $procMeta[$i]
            if (-not $key -or -not $byKey.ContainsKey($key)) { continue }
            $row = $byKey[$key]
            if ($row.Attribution -in @('Direct', 'ScopedInheritance') -or $row.CandidateRoots.Count -gt 1 -or $row.Reason -match 'budget') { continue }
            if (Test-WIGenericProcess $record -InheritanceBoundary) { continue }
            $rProps = $record.PSObject.Properties
            $parentHost = if ($null -ne $rProps['ComputerName']) { [string]$rProps['ComputerName'].Value } else { '' }
            $parentGuid = if ($null -ne $rProps['ParentProcessGuid']) { [string]$rProps['ParentProcessGuid'].Value } else { '' }
            $parentPid = if ($null -ne $rProps['ParentProcessId']) { [string]$rProps['ParentProcessId'].Value } else { '' }
            $lookupKey = if ($parentGuid) { $parentHost + '|guid|' + $parentGuid } else { $parentHost + '|pid|' + $parentPid }
            if (-not $parentIndex.ContainsKey($lookupKey)) { continue }
            $parent = Get-WISafeParentRecord -Child $record -Records $parentIndex[$lookupKey].ToArray()
            if ($null -eq $parent -or (Test-WIGenericProcess $parent -InheritanceBoundary)) { continue }
            $parentKey = Get-WIProjectRecordKey $parent
            if (-not $byKey.ContainsKey($parentKey)) { continue }
            $parentRow = $byKey[$parentKey]
            if ($parentRow.Attribution -notin @('Direct', 'ScopedInheritance')) { continue }
            if ($row.ProjectRoot -and $row.ProjectRoot -ne $parentRow.ProjectRoot) {
                $row.ProjectRoot = $null; $row.ProjectName = $null; $row.Attribution = 'Unknown'; $row.Confidence = 'Unknown'
                $candSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
                foreach ($cRoot in $row.CandidateRoots) { [void]$candSet.Add($cRoot) }
                [void]$candSet.Add($parentRow.ProjectRoot)
                $cList = New-Object 'System.Collections.Generic.List[string]' ($candSet)
                $cList.Sort([StringComparer]::OrdinalIgnoreCase)
                $row.CandidateRoots = @($cList.ToArray())
                $row.Reason = 'Own project hint conflicts with the scoped parent; inheritance rejected.'
                continue
            }
            $row.ProjectRoot = $parentRow.ProjectRoot; $row.ProjectName = $parentRow.ProjectName
            $row.Attribution = 'ScopedInheritance'; $row.Confidence = 'Probable'
            $evSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
            foreach ($eId in $row.EvidenceIds) { [void]$evSet.Add([string]$eId) }
            foreach ($eId in $parentRow.EvidenceIds) { [void]$evSet.Add([string]$eId) }
            $eList = New-Object 'System.Collections.Generic.List[string]' ($evSet)
            $eList.Sort([StringComparer]::Ordinal)
            $row.EvidenceIds = @($eList.ToArray())
            $row.Reason = 'Inherited through a creation-identity-checked parent without crossing a generic host boundary; this remains scoped relationship evidence.'
            $changed = $true
        }
        if (-not $changed) { break }
    }
    return $rows.ToArray()
}

function Get-WIProjectPortRelationships {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Records,
        [AllowEmptyCollection()][object[]]$Attributions = @(),
        [switch]$IncludeUnattributed
    )
    $attrById = @{}
    foreach ($attr in $Attributions) {
        if ($null -eq $attr) { continue }
        $attrId = [string](Get-WIProperty $attr RecordId '')
        if ($attrId) { $attrById[$attrId] = $attr }
    }
    $procsByPid = @{}
    $endpoints = [System.Collections.Generic.List[object]]::new()
    $dateStyles = ([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal)
    foreach ($rec in $Records) {
        if ($null -eq $rec) { continue }
        $rProps = $rec.PSObject.Properties
        $kind = if ($null -ne $rProps['Kind']) { [string]$rProps['Kind'].Value } else { '' }
        if ($kind -eq 'Process' -or $kind -eq 'ProcessStart') {
            $pIdRaw = if ($null -ne $rProps['ProcessId']) { $rProps['ProcessId'].Value } else { $null }
            $pIdNum = [long]0
            if ($null -ne $pIdRaw -and [long]::TryParse([string]$pIdRaw, [ref]$pIdNum) -and $pIdNum -ge 0 -and $pIdNum -le [uint32]::MaxValue) {
                if (-not $procsByPid.ContainsKey($pIdNum)) { $procsByPid[$pIdNum] = [System.Collections.Generic.List[object]]::new() }
                $procsByPid[$pIdNum].Add($rec)
            }
        }
        elseif ($kind -eq 'TCP' -or $kind -eq 'UDP') {
            $endpoints.Add($rec)
        }
    }
    $results = [System.Collections.Generic.List[object]]::new()
    foreach ($ep in $endpoints) {
        $eProps = $ep.PSObject.Properties
        $ownerRaw = if ($null -ne $eProps['OwningProcess']) { $eProps['OwningProcess'].Value } else { $null }
        $ownerPid = [long]0
        if ($null -eq $ownerRaw -or -not [long]::TryParse([string]$ownerRaw, [ref]$ownerPid) -or $ownerPid -le 0 -or $ownerPid -gt [uint32]::MaxValue) { continue }
        if (-not $procsByPid.ContainsKey($ownerPid)) { continue }
        $epTimeRaw = if ($null -ne $eProps['CreationTime'] -and $eProps['CreationTime'].Value) { $eProps['CreationTime'].Value } elseif ($null -ne $eProps['ObservedAt']) { $eProps['ObservedAt'].Value } else { $null }
        $epTime = [datetime]::MinValue
        $hasEpTime = ($null -ne $epTimeRaw -and [datetime]::TryParse([string]$epTimeRaw, [Globalization.CultureInfo]::InvariantCulture, $dateStyles, [ref]$epTime))
        $matchedProcs = [System.Collections.Generic.List[object]]::new()
        foreach ($cand in $procsByPid[$ownerPid]) {
            $cProps = $cand.PSObject.Properties
            $cTimeRaw = if ($null -ne $cProps['CreationDate']) { $cProps['CreationDate'].Value } else { $null }
            $cTime = [datetime]::MinValue
            $hasCTime = ($null -ne $cTimeRaw -and [datetime]::TryParse([string]$cTimeRaw, [Globalization.CultureInfo]::InvariantCulture, $dateStyles, [ref]$cTime))
            if ($hasEpTime -and $hasCTime -and $cTime -gt $epTime) { continue }
            $matchedProcs.Add($cand)
        }
        if ($matchedProcs.Count -eq 0) { continue }
        $ownerProc = $matchedProcs[0]
        $oProps = $ownerProc.PSObject.Properties
        $procId = if ($null -ne $oProps['Id']) { [string]$oProps['Id'].Value } else { '' }
        $procKind = if ($null -ne $oProps['Kind']) { [string]$oProps['Kind'].Value } else { '' }
        $procName = if ($null -ne $oProps['Name']) { [string]$oProps['Name'].Value } else { '' }
        $procKey = Get-WIProjectRecordKey $ownerProc
        $attr = if ($attrById.ContainsKey($procId)) { $attrById[$procId] } else { $null }
        $projectRoot = if ($null -ne $attr) { [string]$attr.ProjectRoot } else { '' }
        $projectName = if ($null -ne $attr) { [string]$attr.ProjectName } else { '' }
        $attribution = if ($null -ne $attr) { [string]$attr.Attribution } else { 'Unknown' }
        if (-not $IncludeUnattributed -and -not $projectRoot) { continue }
        $ambiguous = ($matchedProcs.Count -gt 1)
        $confidence = 'Unknown'
        if (-not $ambiguous -and $projectRoot) {
            if ($attribution -eq 'Direct' -and $procKind -eq 'Process') { $confidence = 'Confirmed' }
            elseif ($attribution -in @('Direct', 'ScopedInheritance')) { $confidence = 'Probable' }
            elseif ($attribution -eq 'Inferred') { $confidence = 'Inferred' }
        }
        $epId = if ($null -ne $eProps['Id']) { [string]$eProps['Id'].Value } else { '' }
        $epKind = if ($null -ne $eProps['Kind']) { [string]$eProps['Kind'].Value } else { '' }
        $localAddr = if ($null -ne $eProps['LocalAddress']) { [string]$eProps['LocalAddress'].Value } else { '' }
        $localPort = if ($null -ne $eProps['LocalPort']) { [int]$eProps['LocalPort'].Value } else { 0 }
        $remoteAddr = if ($null -ne $eProps['RemoteAddress'] -and $null -ne $eProps['RemoteAddress'].Value) { [string]$eProps['RemoteAddress'].Value } else { $null }
        $remotePort = if ($null -ne $eProps['RemotePort'] -and $null -ne $eProps['RemotePort'].Value) { [int]$eProps['RemotePort'].Value } else { $null }
        $epState = if ($null -ne $eProps['State']) { [string]$eProps['State'].Value } else { '' }
        $wdVal = if ($null -ne $attr) { $attr.WorkingDirectory } else { $null }
        $wdSrc = if ($null -ne $attr) { $attr.WorkingDirectorySource } else { $null }
        $reason = if ($ambiguous) {
            'Multiple process candidates share this owning PID; project-to-port assignment remains ambiguous.'
        } elseif ($projectRoot) {
            'Owning process PID/creation chronology aligns with socket observation, and process resolves to local project attribution.'
        } else {
            'Socket owner matches running process PID, without verified local project attribution.'
        }
        $results.Add([pscustomobject][ordered]@{
            Id = ('ProjectPort:' + $epId)
            Protocol = $epKind
            EndpointId = $epId
            LocalAddress = $localAddr
            LocalPort = $localPort
            RemoteAddress = $remoteAddr
            RemotePort = $remotePort
            State = $epState
            OwningProcess = [int]$ownerPid
            ProcessRecordId = $procId
            ProcessKey = $procKey
            ProcessName = $procName
            ProjectRoot = if ($projectRoot) { $projectRoot } else { $null }
            ProjectName = if ($projectName) { $projectName } else { $null }
            Attribution = $attribution
            WorkingDirectory = $wdVal
            WorkingDirectorySource = $wdSrc
            Confidence = $confidence
            Reason = $reason
            EvidenceIds = @($epId, $procId)
            ActionEligible = $false
        })
    }
    return @($results.ToArray() | Sort-Object ProjectName, LocalPort, Protocol, OwningProcess)
}

function Get-WIApplicationGroups {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Records,
        [object[]]$Attributions = @(),
        [object[]]$PortRelationships = @()
    )
    $attributionIndex = @{}
    foreach ($item in $Attributions) {
        $recId = [string](Get-WIProperty $item RecordId '')
        if ($recId) { $attributionIndex[$recId] = $item }
    }
    $portsByProcId = @{}
    foreach ($portRel in $PortRelationships) {
        if ($null -eq $portRel) { continue }
        $pRecId = [string](Get-WIProperty $portRel ProcessRecordId '')
        if (-not $pRecId) { continue }
        if (-not $portsByProcId.ContainsKey($pRecId)) { $portsByProcId[$pRecId] = [System.Collections.Generic.List[object]]::new() }
        $portsByProcId[$pRecId].Add($portRel)
    }
    $groups = @{}
    foreach ($record in $Records) {
        if ($null -eq $record) { continue }
        $rProps = $record.PSObject.Properties
        $kind = if ($null -ne $rProps['Kind']) { [string]$rProps['Kind'].Value } else { '' }
        if ($kind -ne 'Process' -and $kind -ne 'ProcessStart') { continue }
        $recordId = if ($null -ne $rProps['Id']) { [string]$rProps['Id'].Value } else { '' }
        $processKey = Get-WIProjectRecordKey $record
        $attribution = if ($attributionIndex.ContainsKey($recordId)) { $attributionIndex[$recordId] } else { $null }
        $projectRoot = if ($null -ne $attribution) { [string]$attribution.ProjectRoot } else { '' }
        $assignment = if ($null -ne $attribution) { [string]$attribution.Attribution } else { 'Unknown' }
        $executable = if ($null -ne $rProps['ExecutablePath'] -and $rProps['ExecutablePath'].Value) { [string]$rProps['ExecutablePath'].Value } elseif ($null -ne $rProps['Path']) { [string]$rProps['Path'].Value } else { '' }
        $groupType = 'ProcessInstance'; $confidence = 'Unknown'; $reason = 'No proven project or common application origin.'
        $name = if ($null -ne $rProps['Name']) { [string]$rProps['Name'].Value } else { '' }
        $groupKey = 'instance|' + $recordId
        if ($projectRoot -and $assignment -in @('Direct', 'ScopedInheritance')) {
            $groupKey = 'project|' + $projectRoot; $groupType = 'Project'; $name = [IO.Path]::GetFileName($projectRoot)
            $confidence = 'Probable'; $reason = 'Members have direct or creation-scoped project evidence; each attribution retains its own confidence.'
        }
        elseif ($executable -and -not (Test-WIGenericProcess $record)) {
            $groupKey = 'executable|' + $executable.ToLowerInvariant(); $groupType = 'ExecutableFamily'; $confidence = 'Probable'
            $reason = 'Same observed executable path. A common application instance or shared launch source is not implied.'
        }
        if (-not $groups.ContainsKey($groupKey)) {
            $groups[$groupKey] = [ordered]@{
                GroupId = (Get-WIHash -Text $groupKey); Name = $name; GroupType = $groupType
                ProjectRoot = if ($groupType -eq 'Project') { $projectRoot } else { $null }
                RecordIdSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
                ProcessKeySet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
                EvidenceIdSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
                PidSet = New-Object 'System.Collections.Generic.HashSet[int]'
                ParentPidSet = New-Object 'System.Collections.Generic.HashSet[int]'
                WdSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
                PortList = New-Object 'System.Collections.Generic.List[object]'
                WorkingSetBytesTotal = [long]0
                Confidence = $confidence; Reason = $reason; ActionEligible = $false
            }
        }
        $g = $groups[$groupKey]
        if ($recordId) { [void]$g.RecordIdSet.Add($recordId); [void]$g.EvidenceIdSet.Add($recordId) }
        if ($processKey) { [void]$g.ProcessKeySet.Add($processKey) }
        if ($null -ne $rProps['ProcessId'] -and $null -ne $rProps['ProcessId'].Value) { [void]$g.PidSet.Add([int]$rProps['ProcessId'].Value) }
        if ($null -ne $rProps['ParentProcessId'] -and $null -ne $rProps['ParentProcessId'].Value) { [void]$g.ParentPidSet.Add([int]$rProps['ParentProcessId'].Value) }
        if ($null -ne $rProps['WorkingSetBytes'] -and $null -ne $rProps['WorkingSetBytes'].Value) {
            try { $g.WorkingSetBytesTotal += [long]$rProps['WorkingSetBytes'].Value } catch { $null = $null }
        }
        if ($null -ne $attribution -and $attribution.WorkingDirectory) { [void]$g.WdSet.Add([string]$attribution.WorkingDirectory) }
        if ($portsByProcId.ContainsKey($recordId)) {
            foreach ($pRel in $portsByProcId[$recordId]) { $g.PortList.Add($pRel) }
        }
    }
    $final = [System.Collections.Generic.List[object]]::new($groups.Count)
    foreach ($g in $groups.Values) {
        $rList = New-Object 'System.Collections.Generic.List[string]' ($g.RecordIdSet); $rList.Sort([StringComparer]::Ordinal)
        $kList = New-Object 'System.Collections.Generic.List[string]' ($g.ProcessKeySet); $kList.Sort([StringComparer]::Ordinal)
        $eList = New-Object 'System.Collections.Generic.List[string]' ($g.EvidenceIdSet); $eList.Sort([StringComparer]::Ordinal)
        $pList = New-Object 'System.Collections.Generic.List[int]' ($g.PidSet); $pList.Sort()
        $ppList = New-Object 'System.Collections.Generic.List[int]' ($g.ParentPidSet); $ppList.Sort()
        $wList = New-Object 'System.Collections.Generic.List[string]' ($g.WdSet); $wList.Sort([StringComparer]::OrdinalIgnoreCase)
        $final.Add([pscustomobject][ordered]@{
            GroupId = $g.GroupId; Name = $g.Name; GroupType = $g.GroupType; ProjectRoot = $g.ProjectRoot
            RecordIds = @($rList.ToArray()); ProcessKeys = @($kList.ToArray())
            ProcessCount = $rList.Count; ProcessIds = @($pList.ToArray()); ParentProcessIds = @($ppList.ToArray())
            WorkingSetBytesTotal = $g.WorkingSetBytesTotal; WorkingDirectories = @($wList.ToArray())
            Ports = @($g.PortList.ToArray())
            Confidence = $g.Confidence; Reason = $g.Reason; EvidenceIds = @($eList.ToArray()); ActionEligible = $g.ActionEligible
        })
    }
    return @($final.ToArray() | Sort-Object Name, GroupId)
}

Export-ModuleMember -Function Get-WIProjectAttribution, Get-WIApplicationGroups, Get-WIProjectPortRelationships
