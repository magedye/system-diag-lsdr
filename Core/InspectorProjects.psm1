#requires -Version 5.1
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'InspectorCommon.psm1') -DisableNameChecking -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'InspectorHistory.psm1') -DisableNameChecking -ErrorAction Stop

function Get-WIProjectRecordKey {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Record)
    return Get-WIProcessKey -ProcessId (Get-WIProperty $Record ProcessId $null) -CreationDate (Get-WIProperty $Record CreationDate $null) -ComputerName ([string](Get-WIProperty $Record ComputerName '')) -BootId ([string](Get-WIProperty $Record BootId '')) -ProcessGuid ([string](Get-WIProperty $Record ProcessGuid ''))
}

function Get-WIShortProcessName {
    param([object]$Record)
    return ([string](Get-WIProperty $Record Name '') -replace '^.*[\\/]', '').ToLowerInvariant()
}

function Test-WIGenericProcess {
    param([object]$Record, [switch]$InheritanceBoundary)
    $name = Get-WIShortProcessName $Record
    $base = $name -replace '\.exe$', ''
    if ($base -in @('explorer','services','svchost','wininit','winlogon','lsass','system','csrss',
        'chrome','msedge','firefox','brave','opera','vivaldi','dwm','taskhostw','runtimebroker')) { return $true }
    if ($InheritanceBoundary) { return $false }
    return ($base -match '^(node|python(?:w|[0-9.]*)|py|pwsh|powershell|cmd|wscript|cscript|bash|sh|wsl|conhost|openconsole|windowsterminal|dotnet|java|javaw|ruby|perl|php|bun|deno)$')
}

function Get-WISafeParentRecord {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Child, [Parameter(Mandatory)][object[]]$Records)
    $childKey = Get-WIProjectRecordKey $Child
    if (-not $childKey) { return $null }
    $hostName = [string](Get-WIProperty $Child ComputerName '')
    $parentGuid = [string](Get-WIProperty $Child ParentProcessGuid '')
    $parentNumber = Get-WIProperty $Child ParentProcessId $null
    $childStart = Get-WIProperty $Child CreationDate $null
    if (-not $childStart) { return $null }
    try { $childTime = ([datetimeoffset]$childStart).UtcDateTime } catch { return $null }
    $matches = [System.Collections.Generic.List[object]]::new()
    foreach ($candidate in $Records) {
        if ([string](Get-WIProperty $candidate ComputerName '') -ne $hostName) { continue }
        if ($parentGuid) {
            if ([string](Get-WIProperty $candidate ProcessGuid '') -ne $parentGuid) { continue }
        } elseif ($null -eq $parentNumber -or (Get-WIProperty $candidate ProcessId -1) -ne $parentNumber) { continue }
        $candidateKey = Get-WIProjectRecordKey $candidate
        if (-not $candidateKey -or $candidateKey -eq $childKey) { continue }
        try { $parentTime = ([datetimeoffset](Get-WIProperty $candidate CreationDate $null)).UtcDateTime } catch { continue }
        if ($parentTime -ge $childTime) { continue }
        $parentBoot = [string](Get-WIProperty $candidate BootId '')
        $childBoot = [string](Get-WIProperty $Child BootId '')
        if ($parentBoot -and $childBoot -and $parentBoot -ne $childBoot) { continue }
        $ended = Get-WIProperty $candidate ExitTime $null
        if ($ended) {
            try { if (([datetimeoffset]$ended).UtcDateTime -lt $childTime) { continue } } catch { continue }
        }
        # A PID-only historical parent needs an observed lifetime bound; current
        # snapshot rows are concurrently alive. Historical ambiguity stays open.
        if (-not $parentGuid -and ((Get-WIProperty $Child Kind '') -ne 'Process' -or
            (Get-WIProperty $candidate Kind '') -ne 'Process') -and -not $ended) {
            $explicitStart = Get-WIProperty $Child ParentCreationDate $null
            if (-not $explicitStart) { continue }
            try { if (([datetimeoffset]$explicitStart).UtcDateTime -ne $parentTime) { continue } } catch { continue }
        }
        $matches.Add($candidate)
    }
    $unique = @($matches.ToArray() | Group-Object { Get-WIProjectRecordKey $_ })
    if ($unique.Count -eq 1) { return $unique[0].Group[0] }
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
    try { return [IO.Path]::GetFullPath($value).TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar) } catch { return $null }
}

function Test-WIPathWithinProject {
    param([string]$Path,[string]$Root)
    $comparison = if (Test-WIWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    if ($Path.Equals($Root,$comparison)) { return $true }
    return $Path.StartsWith(($Root.TrimEnd('\','/') + [IO.Path]::DirectorySeparatorChar),$comparison)
}

function Find-WILocalProjectRoot {
    [CmdletBinding()]
    param([string]$CandidatePath,[string[]]$ProjectRoots,[int]$MaxDepth,[hashtable]$Cache)
    $candidate = ConvertTo-WILocalProjectPath $CandidatePath
    if (-not $candidate) { return $null }
    if ($Cache.ContainsKey($candidate)) { return $Cache[$candidate] }
    $Cache[$candidate] = $null
    # On a non-Windows fixture host, do not turn C:\... into a local path.
    if (-not (Test-WIWindows) -and $candidate -match '^[A-Za-z]:') { return $null }
    try {
        $null = Assert-WILocalReadPath -Path $candidate
        $item = Get-Item -LiteralPath $candidate -Force -ErrorAction Stop
        $directory = if ($item.PSIsContainer) { $item.FullName } else { $item.DirectoryName }
    } catch { return $null }
    $markers = @('.git','.hg','.svn','package.json','pyproject.toml','setup.py','requirements.txt','Cargo.toml','go.mod','pom.xml','build.gradle','CMakeLists.txt')
    for ($level = 0; $directory -and $level -lt $MaxDepth; $level++) {
        # Dependency directories may contain their own package markers. They are
        # not promoted to a user's active project by their marker alone.
        if ($directory -notmatch '[\\/](node_modules|\.venv|venv|\.git|\.cache)([\\/]|$)') {
            $scopeOk = ($ProjectRoots.Count -eq 0)
            foreach ($scopeRoot in $ProjectRoots) { if (Test-WIPathWithinProject $directory $scopeRoot) { $scopeOk = $true; break } }
            if ($scopeOk) {
                foreach ($marker in $markers) {
                    $markerPath = Join-Path $directory $marker
                    try {
                        $null = Assert-WILocalReadPath -Path $markerPath -AllowMissing
                        if (Test-Path -LiteralPath $markerPath -ErrorAction Stop) {
                            $Cache[$candidate] = $directory
                            return $directory
                        }
                    } catch { return $null }
                }
            }
        }
        $parentDirectory = [IO.Path]::GetDirectoryName($directory)
        if (-not $parentDirectory -or $parentDirectory -eq $directory) { break }
        $directory = $parentDirectory
    }
    return $null
}

function Get-WIProjectPathEvidence {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Record)
    $paths = [System.Collections.Generic.List[object]]::new()
    $currentDirectory = [string](Get-WIProperty $Record CurrentDirectory '')
    $workingDirectory = [string](Get-WIProperty $Record WorkingDirectory '')
    $source = [string](Get-WIProperty $Record Source '')
    $wdSource = [string](Get-WIProperty $Record WorkingDirectorySource '')
    $observed = (Get-WIProperty $Record WorkingDirectoryObserved $false) -eq $true
    if ($currentDirectory) {
        $paths.Add([pscustomobject]@{Path=$currentDirectory;Direct=($source -match 'Sysmon|ProcessTelemetry');Reason='Recorded current-directory field at the event time.'})
    }
    if ($workingDirectory) {
        $paths.Add([pscustomobject]@{Path=$workingDirectory;Direct=($observed -or $wdSource -match '^(Observed|Sysmon|ProcessTelemetry)' -or $source -match 'Sysmon');Reason='Working-directory field; actual observation provenance is required.'})
    }
    $workspaceHint = [string](Get-WIProperty $Record WorkspacePath '')
    if ($workspaceHint) { $paths.Add([pscustomobject]@{Path=$workspaceHint;Direct=$false;Reason='Workspace metadata is a hint, not a live-process observation.'}) }
    $command = [string](Get-WIProperty $Record CommandLine '')
    if (-not $command -or $command.Length -gt 32768) { return $paths.ToArray() }
    # Tokenize a command line as text only. Shell expressions, relative script
    # paths and payloads are never evaluated to obtain attribution.
    $tokens = @([regex]::Matches($command,'"[^"\r\n]*"|''[^''\r\n]*''|[^\s]+') | Select-Object -First 256 | ForEach-Object { $_.Value.Trim('"').Trim("'") })
    for ($index = 1; $index -lt $tokens.Count; $index++) {
        $token = $tokens[$index]
        if ($token -match '^(?i)-(?:enc(?:odedcommand)?|en|ec|e|command|c)$') { break }
        if ($token -match '^(?i)(?:--(?:cwd|workdir|working-directory|startingDirectory|folder-uri|project)|-(?:File|f))=(.+)$') {
            $paths.Add([pscustomobject]@{Path=$Matches[1];Direct=$true;Reason='Explicit path-valued launch argument.'})
        } elseif ($token -match '^(?i)(?:--(?:cwd|workdir|working-directory|startingDirectory|folder-uri|project)|-(?:File|f))$' -and $index + 1 -lt $tokens.Count) {
            $index++
            $paths.Add([pscustomobject]@{Path=$tokens[$index];Direct=$true;Reason='Explicit path-valued launch argument.'})
        } elseif ($index -eq 1 -and $token -match '(?i)\.(?:js|mjs|cjs|py|ps1|cmd|bat|sh|dll|jar)$') {
            $name = Get-WIShortProcessName $Record
            if ($name -match '^(node|python(?:w|[0-9.]*)|py|pwsh|powershell|dotnet|java|bash|sh)(\.exe)?$') {
                $paths.Add([pscustomobject]@{Path=$token;Direct=$true;Reason='Unambiguous absolute entry-script argument.'})
            }
        }
    }
    return $paths.ToArray()
}

function Get-WIProjectAttribution {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Records,
        [string[]]$ProjectRoots=@(),
        [ValidateRange(1,32)][int]$MaxDepth=12,
        [ValidateRange(1,60)][int]$MaxSeconds=10
    )
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $roots = [System.Collections.Generic.List[string]]::new()
    $scopeRequested=@($ProjectRoots | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count -gt 0
    foreach ($rootCandidate in @($ProjectRoots | Select-Object -First 128)) {
        $canonical = ConvertTo-WILocalProjectPath $rootCandidate
        if ($canonical) { $roots.Add($canonical) }
    }
    $cache = @{}
    $processes = @($Records | Where-Object { (Get-WIProperty $_ Kind '') -in @('Process','ProcessStart') } | Select-Object -First 20000)
    $rows = [System.Collections.Generic.List[object]]::new()
    $byKey = @{}
    $parentIndex = @{}
    foreach ($record in $processes) {
        $hostKey=[string](Get-WIProperty $record ComputerName '')
        $numberKey=$hostKey+'|pid|'+[string](Get-WIProperty $record ProcessId '')
        if(-not $parentIndex.ContainsKey($numberKey)){$parentIndex[$numberKey]=[System.Collections.Generic.List[object]]::new()}
        $parentIndex[$numberKey].Add($record)
        $guidKey=[string](Get-WIProperty $record ProcessGuid '')
        if($guidKey){
            $guidKey=$hostKey+'|guid|'+$guidKey
            if(-not $parentIndex.ContainsKey($guidKey)){$parentIndex[$guidKey]=[System.Collections.Generic.List[object]]::new()}
            $parentIndex[$guidKey].Add($record)
        }
    }
    foreach ($record in $processes) {
        $key = Get-WIProjectRecordKey $record
        $recordId = [string](Get-WIProperty $record Id '')
        $row = [pscustomobject][ordered]@{
            RecordId=$recordId;ProcessKey=$key;ProcessId=(Get-WIProperty $record ProcessId $null)
            ProjectRoot=$null;ProjectName=$null;Attribution='Unknown';Confidence='Unknown'
            Reason='No unambiguous observed project path.';EvidenceIds=@($recordId);CandidateRoots=@();ActionEligible=$false
        }
        if ($scopeRequested -and $roots.Count -eq 0) {
            $row.Reason='Requested project roots are not safe absolute local paths; the scope was not broadened.'
            $rows.Add($row);continue
        }
        if ($clock.Elapsed.TotalSeconds -ge $MaxSeconds) {
            $row.Reason='Project attribution budget reached; no absence conclusion is possible.'
            $rows.Add($row);continue
        }
        $evidence = @(Get-WIProjectPathEvidence $record)
        $directRoots = [System.Collections.Generic.List[string]]::new()
        $hintRoots = [System.Collections.Generic.List[string]]::new()
        foreach ($pathEvidence in $evidence) {
            if ($clock.Elapsed.TotalSeconds -ge $MaxSeconds) { break }
            $found = Find-WILocalProjectRoot -CandidatePath $pathEvidence.Path -ProjectRoots $roots.ToArray() -MaxDepth $MaxDepth -Cache $cache
            if ($found) {
                if ($pathEvidence.Direct) { $directRoots.Add($found) } else { $hintRoots.Add($found) }
            }
        }
        $uniqueDirect = @($directRoots.ToArray() | Sort-Object -Unique)
        $uniqueHints = @($hintRoots.ToArray() | Sort-Object -Unique)
        $row.CandidateRoots = @(@($uniqueDirect) + @($uniqueHints) | Sort-Object -Unique)
        if ($uniqueDirect.Count -eq 1) {
            $row.ProjectRoot=$uniqueDirect[0];$row.ProjectName=Split-Path $uniqueDirect[0] -Leaf
            $row.Attribution='Direct';$row.Confidence='Confirmed'
            $row.Reason='An observed directory or explicit launch-path argument resolves to this local project root. This is attribution evidence, not a safety verdict.'
        } elseif ($uniqueDirect.Count -gt 1) {
            $row.Reason='Conflicting direct project paths; no single project is assigned.'
        } elseif ($uniqueHints.Count -eq 1) {
            $row.ProjectRoot=$uniqueHints[0];$row.ProjectName=Split-Path $uniqueHints[0] -Leaf
            $row.Attribution='Inferred';$row.Confidence='Inferred'
            $row.Reason='Only workspace or unverified directory metadata is available; process ownership is not proven.'
        } elseif ($uniqueHints.Count -gt 1) { $row.Reason='Conflicting workspace/directory hints; no project is assigned.' }
        if (-not $key -and $row.Attribution -eq 'Direct') {
            $row.Attribution='Inferred';$row.Confidence='Inferred'
            $row.Reason='A path points to the project, but process creation identity is unavailable; scoped live attribution is unproven.'
        }
        $rows.Add($row)
        if ($key) { $byKey[$key] = $row }
    }
    # Multiple passes permit a scoped child chain without depending on record order.
    for ($pass=0; $pass -lt $MaxDepth; $pass++) {
        $changed=$false
        foreach ($record in $processes) {
            if ($clock.Elapsed.TotalSeconds -ge $MaxSeconds) { break }
            $key=Get-WIProjectRecordKey $record
            if (-not $key -or -not $byKey.ContainsKey($key)) { continue }
            $row=$byKey[$key]
            if ($row.Attribution -in @('Direct','ScopedInheritance') -or $row.CandidateRoots.Count -gt 1 -or $row.Reason -match 'budget') { continue }
            if (Test-WIGenericProcess $record -InheritanceBoundary) { continue }
            $parentHost=[string](Get-WIProperty $record ComputerName '')
            $parentGuid=[string](Get-WIProperty $record ParentProcessGuid '')
            $lookupKey=if($parentGuid){$parentHost+'|guid|'+$parentGuid}else{$parentHost+'|pid|'+[string](Get-WIProperty $record ParentProcessId '')}
            if(-not $parentIndex.ContainsKey($lookupKey)){continue}
            $parent=Get-WISafeParentRecord -Child $record -Records $parentIndex[$lookupKey].ToArray()
            if ($null -eq $parent -or (Test-WIGenericProcess $parent -InheritanceBoundary)) { continue }
            $parentKey=Get-WIProjectRecordKey $parent
            if (-not $byKey.ContainsKey($parentKey)) { continue }
            $parentRow=$byKey[$parentKey]
            if ($parentRow.Attribution -notin @('Direct','ScopedInheritance')) { continue }
            if ($row.ProjectRoot -and $row.ProjectRoot -ne $parentRow.ProjectRoot) {
                $row.ProjectRoot=$null;$row.ProjectName=$null;$row.Attribution='Unknown';$row.Confidence='Unknown'
                $row.CandidateRoots=@($row.CandidateRoots + $parentRow.ProjectRoot | Sort-Object -Unique)
                $row.Reason='Own project hint conflicts with the scoped parent; inheritance rejected.'
                continue
            }
            $row.ProjectRoot=$parentRow.ProjectRoot;$row.ProjectName=$parentRow.ProjectName
            $row.Attribution='ScopedInheritance';$row.Confidence='Probable'
            $row.EvidenceIds=@($row.EvidenceIds + $parentRow.EvidenceIds | Sort-Object -Unique)
            $row.Reason='Inherited through a creation-identity-checked parent without crossing a generic host boundary; this remains scoped relationship evidence.'
            $changed=$true
        }
        if (-not $changed) { break }
    }
    return $rows.ToArray()
}

function Get-WIApplicationGroups {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Records,[object[]]$Attributions=@())
    $attributionIndex=@{}
    foreach ($item in $Attributions) { $attributionIndex[[string](Get-WIProperty $item RecordId '')]=$item }
    $groups=@{}
    foreach ($record in @($Records | Where-Object { (Get-WIProperty $_ Kind '') -in @('Process','ProcessStart') })) {
        $recordId=[string](Get-WIProperty $record Id '')
        $processKey=Get-WIProjectRecordKey $record
        $attribution=if($attributionIndex.ContainsKey($recordId)){$attributionIndex[$recordId]}else{$null}
        $projectRoot=[string](Get-WIProperty $attribution ProjectRoot '')
        $assignment=[string](Get-WIProperty $attribution Attribution 'Unknown')
        $executable=[string](Get-WIProperty $record ExecutablePath (Get-WIProperty $record Path ''))
        $groupType='ProcessInstance';$confidence='Unknown';$reason='No proven project or common application origin.';$name=[string](Get-WIProperty $record Name '')
        $groupKey='instance|'+$recordId
        if ($projectRoot -and $assignment -in @('Direct','ScopedInheritance')) {
            $groupKey='project|'+$projectRoot;$groupType='Project';$name=Split-Path $projectRoot -Leaf
            $confidence='Probable';$reason='Members have direct or creation-scoped project evidence; each attribution retains its own confidence.'
        } elseif ($executable -and -not (Test-WIGenericProcess $record)) {
            $groupKey='executable|'+$executable.ToLowerInvariant();$groupType='ExecutableFamily';$confidence='Probable'
            $reason='Same observed executable path. A common application instance or shared launch source is not implied.'
        }
        if (-not $groups.ContainsKey($groupKey)) {
            $groups[$groupKey]=[pscustomobject][ordered]@{GroupId=(Get-WIHash -Text $groupKey);Name=$name;GroupType=$groupType;ProjectRoot=if($groupType -eq 'Project'){$projectRoot}else{$null};RecordIds=@();ProcessKeys=@();Confidence=$confidence;Reason=$reason;EvidenceIds=@();ActionEligible=$false}
        }
        $group=$groups[$groupKey]
        $group.RecordIds=@($group.RecordIds + $recordId | Sort-Object -Unique)
        if($processKey){$group.ProcessKeys=@($group.ProcessKeys + $processKey | Sort-Object -Unique)}
        $group.EvidenceIds=@($group.EvidenceIds + $recordId | Sort-Object -Unique)
    }
    return @($groups.Values | Sort-Object Name,GroupId)
}

Export-ModuleMember -Function Get-WIProjectAttribution,Get-WIApplicationGroups
