#requires -Version 5.1
# Synthetic local project fixtures only. No attached script is executed.
$projectsModulePath=Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'Core/InspectorProjects.psm1'
Import-Module $projectsModulePath -Force -DisableNameChecking -ErrorAction Stop
$projectFixtureRoot=Join-Path ([IO.Path]::GetTempPath()) ('wi-project-fixtures-'+[guid]::NewGuid().ToString('N'))
function ConvertTo-WIProjectTestProcess {
    param([string]$Id,[int]$ProcessId,[int]$ParentProcessId,[string]$Name,[string]$CommandLine,[AllowNull()][string]$Created='2026-12-02T12:00:00.0000000Z')
    [pscustomobject]@{Kind='Process';Id=$Id;Name=$Name;ProcessId=$ProcessId;ParentProcessId=$ParentProcessId;CreationDate=$Created;CommandLine=$CommandLine;ComputerName='FixtureHost';BootId='FixtureBoot';Source='CIM.Process';ObservedAt='2026-12-02T12:01:00Z'}
}
try{
    $null=New-Item -ItemType Directory -Path $projectFixtureRoot -ErrorAction Stop
    $projectOne=Join-Path $projectFixtureRoot 'one';$projectTwo=Join-Path $projectFixtureRoot 'two'
    foreach($project in @($projectOne,$projectTwo)){
        $null=New-Item -ItemType Directory -Path $project -ErrorAction Stop
        '{}' | Set-Content -LiteralPath (Join-Path $project 'package.json') -Encoding UTF8
        '// fixture only' | Set-Content -LiteralPath (Join-Path $project 'server.js') -Encoding UTF8
    }
    $oneScript=Join-Path $projectOne 'server.js';$twoScript=Join-Path $projectTwo 'server.js'
    $rootOne=ConvertTo-WIProjectTestProcess 'one-root' 100 1 'node.exe' ('node.exe "'+$oneScript+'"')
    $rootTwo=ConvertTo-WIProjectTestProcess 'two-root' 200 1 'node.exe' ('node.exe "'+$twoScript+'"')
    $rows=@(Get-WIProjectAttribution -Records @($rootOne,$rootTwo) -ProjectRoots @($projectOne,$projectTwo))
    Assert-WI ($rows.Count -eq 2 -and $rows[0].Attribution -eq 'Direct' -and $rows[1].Attribution -eq 'Direct') 'Explicit script paths yield direct project attribution.'
    Assert-WI ($rows[0].ProjectRoot -ne $rows[1].ProjectRoot) 'Two projects using the same node.exe remain separate.'
    Assert-WI (@($rows | Where-Object ActionEligible).Count -eq 0) 'Project attribution never authorizes an action.'
    $rootOnly=ConvertTo-WIProjectTestProcess 'no-evidence' 300 1 'node.exe' 'node.exe'
    $noEvidence=@(Get-WIProjectAttribution -Records @($rootOnly) -ProjectRoots @($projectOne))
    Assert-WI ($noEvidence[0].Attribution -eq 'Unknown') 'Configured root and marker alone do not establish process ownership.'
    $child=ConvertTo-WIProjectTestProcess 'one-child' 101 100 'pythonw.exe' 'pythonw.exe -m some_worker' '2026-12-02T12:00:01Z'
    $rows=@(Get-WIProjectAttribution -Records @($child,$rootOne))
    $childRow=@($rows | Where-Object RecordId -eq 'one-child')[0]
    Assert-WI ($childRow.Attribution -eq 'ScopedInheritance' -and $childRow.ProjectRoot -eq $projectOne) 'Scoped parent attribution works independently of record order.'
    Assert-WI ($childRow.Confidence -eq 'Probable' -and $childRow.EvidenceIds.Count -eq 2) 'Inherited attribution keeps reduced confidence and both source references.'
    $boundary=ConvertTo-WIProjectTestProcess 'explorer-root' 400 1 'explorer.exe' ('explorer.exe --cwd "'+$projectOne+'"')
    $boundaryChild=ConvertTo-WIProjectTestProcess 'boundary-child' 401 400 'node.exe' 'node.exe' '2026-12-02T12:00:01Z'
    $rows=@(Get-WIProjectAttribution -Records @($boundary,$boundaryChild))
    Assert-WI ((@($rows | Where-Object RecordId -eq 'boundary-child')[0]).Attribution -eq 'Unknown') 'Project inheritance stops at explorer and generic host boundaries.'
    $reusedParent=ConvertTo-WIProjectTestProcess 'reused' 100 1 'node.exe' ('node.exe "'+$oneScript+'"') '2026-12-02T12:00:02Z'
    $rows=@(Get-WIProjectAttribution -Records @($child,$reusedParent))
    Assert-WI ((@($rows | Where-Object RecordId -eq 'one-child')[0]).Attribution -eq 'Unknown') 'A parent PID created after its child cannot confer ownership.'
    $noStart=ConvertTo-WIProjectTestProcess 'missing-start' 500 1 'node.exe' ('node.exe "'+$oneScript+'"') $null
    $rows=@(Get-WIProjectAttribution -Records @($noStart))
    Assert-WI ($rows[0].Attribution -eq 'Inferred' -and -not $rows[0].ProcessKey) 'Missing process creation identity prevents direct live attribution.'
    $conflict=ConvertTo-WIProjectTestProcess 'conflict' 600 1 'node.exe' ('node.exe "'+$oneScript+'" --cwd "'+$projectTwo+'"')
    $rows=@(Get-WIProjectAttribution -Records @($conflict))
    Assert-WI ($rows[0].Attribution -eq 'Unknown' -and -not $rows[0].ProjectRoot -and $rows[0].CandidateRoots.Count -eq 2) 'Contradictory direct project paths fail closed.'
    $hint=ConvertTo-WIProjectTestProcess 'workspace' 700 1 'pythonw.exe' 'pythonw.exe'
    $hint | Add-Member WorkspacePath $projectOne
    $rows=@(Get-WIProjectAttribution -Records @($hint))
    Assert-WI ($rows[0].Attribution -eq 'Inferred') 'Persistent workspace metadata remains an inference.'
    $directory=ConvertTo-WIProjectTestProcess 'cwd' 800 1 'pythonw.exe' 'pythonw.exe'
    $directory | Add-Member WorkingDirectory $projectOne
    $rows=@(Get-WIProjectAttribution -Records @($directory))
    Assert-WI ($rows[0].Attribution -eq 'Inferred') 'Unproven working-directory provenance cannot become direct attribution.'
    $directory | Add-Member WorkingDirectoryObserved $true
    $rows=@(Get-WIProjectAttribution -Records @($directory))
    Assert-WI ($rows[0].Attribution -eq 'Direct') 'Observed working-directory evidence plus marker supports direct attribution.'
    $remote=ConvertTo-WIProjectTestProcess 'remote' 900 1 'node.exe' 'node.exe "\\server\share\server.js"'
    $rows=@(Get-WIProjectAttribution -Records @($remote))
    Assert-WI ($rows[0].Attribution -eq 'Unknown') 'UNC launch paths are never probed or attributed through remote filesystem access.'
    $rel=ConvertTo-WIProjectTestProcess 'relative' 901 1 'node.exe' 'node.exe server.js'
    $rows=@(Get-WIProjectAttribution -Records @($rel))
    Assert-WI ($rows[0].Attribution -eq 'Unknown') 'Relative entry path without verified directory remains unknown.'
    $outsider=@(Get-WIProjectAttribution -Records @($rootTwo) -ProjectRoots @($projectOne))
    Assert-WI ($outsider[0].Attribution -eq 'Unknown') 'An explicit root scope is respected.'
    $invalidScope=@(Get-WIProjectAttribution -Records @($rootOne) -ProjectRoots @('\\server\share'))
    Assert-WI ($invalidScope[0].Attribution -eq 'Unknown' -and $invalidScope[0].Reason -match 'not broadened') 'Invalid or remote scope does not silently turn into an unrestricted attribution search.'
    $sameTimeChild=ConvertTo-WIProjectTestProcess 'same-time-child' 102 100 'node.exe' 'node.exe'
    $sameTimeRows=@(Get-WIProjectAttribution -Records @($rootOne,$sameTimeChild))
    Assert-WI ((@($sameTimeRows | Where-Object RecordId -eq 'same-time-child')[0]).Attribution -eq 'Unknown') 'Equal creation timestamps do not establish strict parent chronology.'
    $sysmon=ConvertTo-WIProjectTestProcess 'sysmon-directory' 903 1 'pythonw.exe' 'pythonw.exe'
    $sysmon | Add-Member WorkingDirectory $projectOne
    $sysmon | Add-Member WorkingDirectorySource 'SysmonRecordedCurrentDirectory'
    $sysmonRows=@(Get-WIProjectAttribution -Records @($sysmon))
    Assert-WI ($sysmonRows[0].Attribution -eq 'Direct') 'Sysmon recorded current-directory provenance is honored without PEB inspection.'
    $groups=@(Get-WIApplicationGroups -Records @($rootOne,$rootTwo))
    Assert-WI ($groups.Count -eq 2 -and @($groups | Where-Object GroupType -ne 'ProcessInstance').Count -eq 0) 'Generic interpreters are not merged by executable name alone.'
    $bothRows=@(Get-WIProjectAttribution -Records @($rootOne,$child,$rootTwo))
    $groups=@(Get-WIApplicationGroups -Records @($rootOne,$child,$rootTwo) -Attributions $bothRows)
    Assert-WI ($groups.Count -eq 2 -and (@($groups | Where-Object ProjectRoot -eq $projectOne)[0]).RecordIds.Count -eq 2) 'Application grouping uses scoped project ownership while preserving separate projects.'
    $key=& (Get-Module InspectorProjects) {param($row) Get-WIProcessKey -ProcessId $row.ProcessId -CreationDate $row.CreationDate -ComputerName $row.ComputerName -BootId $row.BootId} $rootOne
    Assert-WI ((@($bothRows | Where-Object RecordId -eq 'one-root')[0]).ProcessKey -eq $key) 'Project attribution reuses the historical engine canonical process identity.'

    $flaggedPython = ConvertTo-WIProjectTestProcess 'python-flagged' 105 1 'python.exe' ('python.exe -u "'+$oneScript+'"')
    $flaggedRows = @(Get-WIProjectAttribution -Records @($flaggedPython))
    Assert-WI ($flaggedRows[0].Attribution -eq 'Direct' -and $flaggedRows[0].ProjectRoot -eq $projectOne) 'Interpreter attribution locates positional entry script after leading flags like -u.'

    $gitCmd = ConvertTo-WIProjectTestProcess 'git-dash-c' 106 1 'git.exe' ('git.exe -C "'+$projectOne+'" status')
    $npmCmd = ConvertTo-WIProjectTestProcess 'npm-prefix' 107 1 'npm.exe' ('npm.exe --prefix "'+$projectTwo+'" run dev')
    $flagRows = @(Get-WIProjectAttribution -Records @($gitCmd, $npmCmd))
    Assert-WI ($flagRows[0].Attribution -eq 'Direct' -and $flagRows[0].ProjectRoot -eq $projectOne -and $flagRows[0].WorkingDirectory -eq $projectOne -and $flagRows[0].WorkingDirectorySource -eq 'CommandLineFlag:-C') 'Uppercase -C flag provides safe direct attribution and directory evidence for CLI tools.'
    Assert-WI ($flagRows[1].Attribution -eq 'Direct' -and $flagRows[1].ProjectRoot -eq $projectTwo -and $flagRows[1].WorkingDirectory -eq $projectTwo -and $flagRows[1].WorkingDirectoryConfidence -eq 'Probable') 'Prefix flag provides project attribution and probable working-directory evidence.'

    $projMod = Get-Module InspectorProjects
    Assert-WI ((& $projMod { Test-WIExecutableProjectHintEligible 'D:\APP\demo\.venv\Scripts\python.exe' }) -and -not (& $projMod { Test-WIExecutableProjectHintEligible 'C:\Windows\System32\cmd.exe' }) -and -not (& $projMod { Test-WIExecutableProjectHintEligible 'C:\Users\u\AppData\Local\Programs\Python\python.exe' })) 'Project-tree executables qualify as path hints while OS/AppData paths are excluded.'

    $tcpActive = [pscustomobject]@{Kind='TCP';Id='TCP:127.0.0.1:8787:0.0.0.0:0:100:Listen';Name='TCP 8787';LocalAddress='127.0.0.1';LocalPort=8787;RemoteAddress='0.0.0.0';RemotePort=0;OwningProcess=100;State='Listen';ObservedAt='2026-12-02T12:01:00Z';CreationTime='2026-12-02T12:00:15Z';Source='Get-NetTCPConnection'}
    $tcpStale = [pscustomobject]@{Kind='TCP';Id='TCP:127.0.0.1:8788:0.0.0.0:0:100:Listen';Name='TCP 8788';LocalAddress='127.0.0.1';LocalPort=8788;RemoteAddress='0.0.0.0';RemotePort=0;OwningProcess=100;State='Listen';ObservedAt='2026-12-02T11:59:00Z';CreationTime='2026-12-02T11:59:00Z';Source='Get-NetTCPConnection'}
    $portRels = @(Get-WIProjectPortRelationships -Records @($rootOne, $flaggedPython, $tcpActive, $tcpStale) -Attributions @($bothRows | Where-Object RecordId -eq 'one-root'))
    Assert-WI ($portRels.Count -eq 1 -and $portRels[0].LocalPort -eq 8787 -and $portRels[0].ProjectRoot -eq $projectOne -and $portRels[0].Confidence -eq 'Confirmed' -and -not $portRels[0].ActionEligible) 'Project-to-port correlation validates creation chronology and blocks stale/reused pre-creation sockets.'

    $enrichedGroups = @(Get-WIApplicationGroups -Records @($gitCmd, $flaggedPython) -Attributions @($flagRows[0], $flaggedRows[0]) -PortRelationships $portRels)
    $projGroup = @($enrichedGroups | Where-Object ProjectRoot -eq $projectOne)[0]
    Assert-WI ($projGroup.GroupType -eq 'Project' -and $projGroup.ProcessCount -eq 2 -and $projGroup.WorkingDirectories -contains $projectOne) 'Enriched project family groups track member counts and safe working directories.'
}finally{
    if(Test-Path -LiteralPath $projectFixtureRoot){Remove-Item -LiteralPath $projectFixtureRoot -Recurse -Force -ErrorAction Stop}
}
