#requires -Version 5.1
Set-StrictMode -Version Latest
foreach($name in @('InspectorCommon','InspectorRedaction','InspectorContracts','InspectorRuntime','InspectorReporting','ModuleRegistry')) {
    Import-Module (Join-Path $PSScriptRoot ($name+'.psm1')) -DisableNameChecking
}
function Show-WIResultSummary {
    param([Parameter(Mandatory)][object]$Result)
    $ext=$Result.extensions.inspector
    Write-Information -InformationAction Continue -MessageData ('View: {0} | Status: {1} | Quality: {2} | Evidence gaps: {3}' -f $ext.view,$Result.executionStatus,$Result.dataQuality,$ext.evidenceGaps.Count)
    Write-Information -InformationAction Continue -MessageData ('Collected: '+$Result.completedAtUtc+' UTC | '+(Get-WIProperty $ext.host computerName ''))
    if($Result.errors.Count){$Result.errors | Format-List | Out-Host}
    if($ext.evidenceGaps.Count){Write-Information -InformationAction Continue -MessageData 'Missing records are not proof of missing activity. Open Coverage to see the limits.'}
}
function Show-WIObjectRows {
    param([AllowEmptyCollection()][object[]]$Rows=@(),[string]$Title='Records',[int]$PageSize=20)
    if($Rows.Count -eq 0){Write-Information -InformationAction Continue -MessageData 'No rows in this view. Check coverage.';return}
    $page=0
    while($true){
        $from=$page*$PageSize;$to=[Math]::Min($Rows.Count-1,$from+$PageSize-1)
        Write-Information -InformationAction Continue -MessageData ("`n{0} — {1}-{2} of {3}" -f $Title,($from+1),($to+1),$Rows.Count)
        for($i=$from;$i -le $to;$i++){
            $r=$Rows[$i]
            $name=[string](Get-WIProperty $r Name (Get-WIProperty $r title (Get-WIProperty $r Source (Get-WIProperty $r ChildProcessId (Get-WIProperty $r Id 'Details')))))
            $detail=[string](Get-WIProperty $r Attribution (Get-WIProperty $r ChangeType (Get-WIProperty $r Confidence (Get-WIProperty $r Status (Get-WIProperty $r State (Get-WIProperty $r Kind ''))))))
            Write-Information -InformationAction Continue -MessageData ('{0,4}  {1}  [{2}]' -f ($i+1),(Protect-WIText $name),(Protect-WIText $detail))
        }
        $choice=Read-Host '[number] Details  N Next  P Previous  0 Back'
        if([string]::IsNullOrWhiteSpace($choice) -or $choice -eq '0'){return}
        if($choice -ieq 'N'){$page=[Math]::Min($page+1,[Math]::Floor(($Rows.Count-1)/$PageSize));continue}
        if($choice -ieq 'P'){$page=[Math]::Max(0,$page-1);continue}
        $number=0
        if([int]::TryParse($choice,[ref]$number) -and $number -ge 1 -and $number -le $Rows.Count){
            $safe=Protect-WIObject -InputObject $Rows[$number-1]
            $safe | ConvertTo-Json -Depth 24 | Out-Host
            $null=Read-Host 'Enter to return'
        }
    }
}
function Save-WIConsoleResult {
    param([object]$Result)
    $destination=Read-Host 'Export directory (blank uses your WindowsInspector Reports folder)'
    if(-not $destination){$destination=Join-Path (Get-WIStateDirectory) 'Reports'}
    $saved=Export-WIResult -Result $Result -OutputDirectory $destination
    $saved | Format-List | Out-Host
}
function Select-WIHistoryParameters {
    $parameters=@{View='History';Window='Last30Minutes'}
    Write-Information -InformationAction Continue -MessageData '1 Last 30 minutes  2 Since boot  3 Last 5 minutes  4 Last hour  5 Last 24 hours  6 Last 7 days  7 Custom UTC'
    switch(Read-Host 'Window [1]') {
        '2'{$parameters.Window='Boot'} '3'{$parameters.Window='Last5Minutes'} '4'{$parameters.Window='LastHour'}
        '5'{$parameters.Window='Last24Hours'} '6'{$parameters.Window='Last7Days'}
        '7'{$parameters.Window='Custom';$parameters.StartUtc=Read-Host 'Start ISO timestamp with offset, e.g. 2026-12-02T10:00:00Z';$parameters.EndUtc=Read-Host 'End ISO timestamp with offset'}
    }
    $filter=Read-Host 'Optional literal application/path search (blank = all)'
    if($filter){$parameters.Query=$filter}
    return $parameters
}
function Show-WISystemDiscovery {
    param([string]$DataPath)

    $options = @{
        '1' = @{ Title = 'Processes'; Sources = @('Processes'); Kinds = @('Process') }
        '2' = @{ Title = 'Terminal source evidence'; Sources = @('Processes'); Kinds = @() }
        '3' = @{ Title = 'Startup entries'; Sources = @('Startup'); Kinds = @('Startup') }
        '4' = @{ Title = 'Scheduled tasks'; Sources = @('ScheduledTasks'); Kinds = @('Task') }
        '5' = @{ Title = 'Services'; Sources = @('Services'); Kinds = @('Service') }
        '6' = @{ Title = 'Installed applications'; Sources = @('Applications'); Kinds = @('Application') }
        '7' = @{ Title = 'TCP and UDP endpoints'; Sources = @('Processes', 'TCP', 'UDP'); Kinds = @('TCP', 'UDP') }
        '8' = @{ Title = 'DNS and DoH'; Sources = @('DNS', 'DoH'); Kinds = @('DNS', 'DoH') }
    }
    $results = @{}
    $result = $null
    $lastRequest = $null
    $cacheKey = $null
    while ($true) {
        if ($result) { Show-WIResultSummary $result }
        Write-Information -InformationAction Continue -MessageData '1 Processes  2 Terminals  3 Startup  4 Scheduled tasks  5 Services'
        Write-Information -InformationAction Continue -MessageData '6 Installed applications  7 Ports  8 DNS  9 Search all sources  S Filter observation  I Inspect command/script'
        Write-Information -InformationAction Continue -MessageData 'C Coverage  F Findings  E Export  R Refresh active observation  0 Back'
        $choice = Read-Host 'Discovery'
        if (-not $choice -or $choice -eq '0') { return $result }

        if ($options.ContainsKey($choice)) {
            $selection = $options[$choice]
            $lastRequest = @{ View = 'Scan'; Sources = $selection.Sources }
            $cacheKey = $selection.Sources -join ','
            if (-not $results.ContainsKey($cacheKey)) {
                $results[$cacheKey] = Invoke-WIQuery -Parameters $lastRequest -DataPath $DataPath
            }
            $result = $results[$cacheKey]
            Show-WIResultSummary $result
            $data = $result.extensions.inspector.data
            $visible = if ($choice -eq '2') { Get-WIProperty $data terminals @() } else { $data.records | Where-Object Kind -in $selection.Kinds }
            Show-WIObjectRows -Rows @($visible) -Title $selection.Title
            continue
        }

        switch ($choice.ToUpperInvariant()) {
            '9' {
                $filter = Read-Host 'Literal search across discovery sources'
                if (-not $filter) { continue }
                $lastRequest = @{ View = 'Search'; Query = $filter }
                $cacheKey = $null
                $result = Invoke-WIQuery -Parameters $lastRequest -DataPath $DataPath
                Show-WIObjectRows -Rows @($result.extensions.inspector.data.records) -Title 'Search across discovery sources'
            }
            'S' {
                if (-not $result) { continue }
                $filter = Read-Host 'Literal filter of the current observation'
                if (-not $filter) { continue }
                Import-Module (Join-Path $PSScriptRoot 'InspectorInventory.psm1') -DisableNameChecking
                $filtered = Find-WIRecords -Snapshot ([pscustomobject]@{ Records = $result.extensions.inspector.data.records }) -Query $filter
                Show-WIObjectRows -Rows @($filtered) -Title 'Filter the current observation'
            }
            'I' {
                $id = Read-Host 'Exact record Id (blank to select a local script path)'
                $parameters = @{ View = 'Inspect' }
                if ($id) {
                    $parameters.RecordId = $id
                    if ($result -and $lastRequest.ContainsKey('Sources') -and $id -cin @($result.extensions.inspector.data.records | ForEach-Object { Get-WIProperty $_ Id '' })) {
                        $parameters.Sources = $lastRequest.Sources
                    }
                }
                else { $parameters.ScriptPath = Read-Host 'Local script path, read as text only' }
                if ($id -or $parameters['ScriptPath']) {
                    $inspection = Invoke-WIQuery -Parameters $parameters -DataPath $DataPath
                    Show-WIResultSummary $inspection
                    $details = Get-WIProperty $inspection.extensions.inspector.data inspection $null
                    if ($details) { Show-WIObjectRows -Rows @($details) -Title 'Sanitized command inspection' }
                }
            }
            'C' { if ($result) { Show-WIObjectRows -Rows @($result.extensions.inspector.coverage) -Title 'Coverage' } }
            'F' { if ($result) { Show-WIObjectRows -Rows @($result.findings) -Title 'Diagnostics' } }
            'E' { if ($result) { Save-WIConsoleResult $result } }
            'R' {
                if ($lastRequest) {
                    $result = Invoke-WIQuery -Parameters $lastRequest -DataPath $DataPath
                    if ($cacheKey) { $results[$cacheKey] = $result }
                }
            }
        }
        if (-not $result) { Write-Information -InformationAction Continue -MessageData 'Select a discovery source to collect an observation.' }
    }
}
function Show-WIHistoryConsole {
    param([string]$DataPath)
    $parameters=Select-WIHistoryParameters
    $result=Invoke-WIQuery -Parameters $parameters -DataPath $DataPath
    while($true){
        Show-WIResultSummary $result
        Write-Information -InformationAction Continue -MessageData '1 Execution events  2 Startup/logon/task/service timeline  3 Process tree'
        Write-Information -InformationAction Continue -MessageData '4 Repeated execution and restart requests  5 Terminal source  C Coverage'
        Write-Information -InformationAction Continue -MessageData 'E Export  R New time window  0 Back'
        $choice=Read-Host 'History'
        if(-not $choice -or $choice -eq '0'){return $result}
        $data=$result.extensions.inspector.data
        switch($choice.ToUpperInvariant()){
            '1'{Show-WIObjectRows -Rows @($data.records) -Title 'Historical events'}
            '2'{Show-WIObjectRows -Rows @($data.records | Where-Object {(Get-WIProperty $_ Kind '') -in @('Logon','Logoff','Boot','TaskEvent','ServiceEvent')}) -Title 'Observed timeline'}
            '3'{Show-WIObjectRows -Rows @($data.relationships) -Title 'Historical process ancestry'}
            '4'{Show-WIObjectRows -Rows (@($data.repetitions)+@(Get-WIProperty $data serviceRestarts @())) -Title 'Repeated executions and service restart evidence'}
            '5'{Show-WIObjectRows -Rows @($data.terminals) -Title 'Terminal attribution; visibility may be unknown'}
            'C'{Show-WIObjectRows -Rows @($result.extensions.inspector.coverage) -Title 'Coverage and retention'}
            'E'{Save-WIConsoleResult $result}
            'R'{$parameters=Select-WIHistoryParameters;$result=Invoke-WIQuery -Parameters $parameters -DataPath $DataPath}
        }
    }
}
function Show-WIConsole {
    [CmdletBinding()]
    param([string]$DataPath)
    $lastResult=$null
    while($true){
        Write-Information -InformationAction Continue -MessageData "`nWINDOWS INSPECTOR 1.1.0 (LSDR Core 0.2.0)"
        Write-Information -InformationAction Continue -MessageData 'System discovery, historical investigation and project context'
        Write-Information -InformationAction Continue -MessageData '01  Dashboard'
        Write-Information -InformationAction Continue -MessageData '02  System discovery'
        Write-Information -InformationAction Continue -MessageData '03  History, repeated execution and terminals'
        Write-Information -InformationAction Continue -MessageData '04  Projects and application families'
        Write-Information -InformationAction Continue -MessageData '05  Network and resource investigation'
        Write-Information -InformationAction Continue -MessageData '06  Compare snapshots and reports'
        Write-Information -InformationAction Continue -MessageData '07  Readiness, evidence coverage and package signatures'
        Write-Information -InformationAction Continue -MessageData '08  Governed management and Windows settings'
        Write-Information -InformationAction Continue -MessageData '00  Exit'
        $choice=Read-Host 'Select an option'
        if(-not $choice -or $choice -in @('0','00')){return}
        try {
            switch($choice.TrimStart('0')){
                '1'{
                    $lastResult=Invoke-WIQuery -Parameters @{View='Dashboard'} -DataPath $DataPath
                    Show-WIResultSummary $lastResult
                    $lastResult.extensions.inspector.data.dashboard | Select-Object records,processes,projectAssignments,uncertainAssignments,reviewItems,coverageGaps | Format-List | Out-Host
                    Write-Information -InformationAction Continue -MessageData 'Resource rates require an explicit sample in section 05; absence from the tray is not a threat verdict.'
                    Show-WIObjectRows -Rows @($lastResult.findings) -Title 'Review items'
                }
                '2'{$discovery=Show-WISystemDiscovery -DataPath $DataPath;if($discovery){$lastResult=$discovery}}
                '3'{$lastResult=Show-WIHistoryConsole -DataPath $DataPath}
                '4'{
                    $roots=Read-Host 'Optional project roots separated by semicolons (blank = observed local launch paths)'
                    $parameters=@{View='Projects'};if($roots){$parameters.ProjectRoots=@($roots.Split(';') | Where-Object {$_} | ForEach-Object {$_.Trim()})}
                    $lastResult=Invoke-WIQuery -Parameters $parameters -DataPath $DataPath
                    Show-WIResultSummary $lastResult
                    $sub=Read-Host '1 Project assignments  2 Application families  3 Process ancestry  4 Project-to-port relationships'
                    switch($sub){'2'{Show-WIObjectRows -Rows @($lastResult.extensions.inspector.data.applications) -Title 'Application families'};'3'{Show-WIObjectRows -Rows @($lastResult.extensions.inspector.data.relationships) -Title 'Process ancestry'};'4'{Show-WIObjectRows -Rows @(Get-WIProperty $lastResult.extensions.inspector.data projectPorts @()) -Title 'Project-to-port relationships'};default{Show-WIObjectRows -Rows @($lastResult.extensions.inspector.data.projects) -Title 'Project evidence and uncertainty'}}
                }
                '5'{
                    $sub=Read-Host '1 Passive network & live capability  2 Port owner  3 CPU/memory sample  4 Explicit TCP probe  5 Watch future process starts  6 Import parsed SRUM CSV  7 Network destination & telemetry summary'
                    $parameters=@{View='Network'}
                    switch($sub){
                        '2'{$portText=Read-Host 'Local port (1-65535)';$portValue=0;if(-not [int]::TryParse($portText,[ref]$portValue) -or $portValue -lt 1 -or $portValue -gt 65535){throw 'Invalid port.'};$parameters=@{View='Port';Port=$portValue}}
                        '3'{$parameters=@{View='Resources';Seconds=2}}
                        '4'{$target=Read-Host 'Hostname/IP for a requested TCP connection (blank cancels)';if(-not $target){continue};$portText=Read-Host 'TCP port [443]';$probePort=443;if($portText -and (-not [int]::TryParse($portText,[ref]$probePort) -or $probePort -lt 1 -or $probePort -gt 65535)){throw 'Invalid port.'};$parameters=@{View='Network';ProbeHost=$target;ProbePort=$probePort}}
                        '5'{$parameters=@{View='Watch';Seconds=30}}
                        '6'{
                            $sourcePath = Read-Host 'Absolute local path to parsed SRUM CSV (blank cancels)'
                            if (-not $sourcePath) { continue }
                            $parameters = @{View='Srum';SrumCsvPath=$sourcePath}
                        }
                    }
                    $lastResult=Invoke-WIQuery -Parameters $parameters -DataPath $DataPath
                    Show-WIResultSummary $lastResult
                    $viewRows = if ($sub -eq '7') {
                        @($lastResult.extensions.inspector.data.records | Where-Object { (Get-WIProperty $_ Kind '') -in @('NetworkDestination', 'NetworkTelemetryCapability', 'NetworkEvent') })
                    } else {
                        @($lastResult.extensions.inspector.data.records)
                    }
                    Show-WIObjectRows -Rows $viewRows -Title $(if ($sub -eq '7') { 'Network destinations, events & live telemetry capability' } else { $parameters.View })
                }
                '6'{
                    $sub=Read-Host '1 Export last result  2 Compare two report JSON files  3 Open an existing report JSON'
                    switch($sub){
                        '2'{$before=Read-Host 'Before JSON path';$after=Read-Host 'After JSON path';if($before -and $after){$lastResult=Invoke-WIQuery -Parameters @{View='Compare';BeforePath=$before;AfterPath=$after} -DataPath $DataPath;Show-WIResultSummary $lastResult;$comparison=Get-WIProperty $lastResult.extensions.inspector.data comparison $null;if($comparison){Write-Information -InformationAction Continue -MessageData $comparison.Reason;Show-WIObjectRows -Rows @($comparison.Changes) -Title 'Coverage-aware changes'}}}
                        '3'{$path=Read-Host 'Report JSON path';if($path){$candidate=Read-WIJsonDocument -Path $path;$check=Test-WIResult -Result $candidate;if(-not $check.IsValid){throw 'This is not a valid Inspector result.'};$lastResult=Protect-WIObject $candidate;Show-WIResultSummary $lastResult;Show-WIObjectRows -Rows @($lastResult.extensions.inspector.data.records) -Title 'Saved observation'}}
                        default {if($lastResult){Save-WIConsoleResult $lastResult}else{Write-Information -InformationAction Continue -MessageData 'Collect or load a result first.'}}
                    }
                }
                '7'{
                    $sub=Read-Host '1 Telemetry readiness  2 Package integrity/signature verification'
                    if($sub -eq '2'){$packageRoot=Split-Path $PSScriptRoot -Parent;& (Join-Path $packageRoot 'Tools/Test-WindowsInspectorPackage.ps1') -PackageRoot $packageRoot | ConvertTo-Json -Depth 16 | Out-Host}
                    else{$lastResult=Invoke-WIQuery -Parameters @{View='Readiness'} -DataPath $DataPath;Show-WIResultSummary $lastResult;Show-WIObjectRows -Rows @($lastResult.extensions.inspector.coverage) -Title 'Telemetry readiness'}
                }
                '8'{
                    Write-Information -InformationAction Continue -MessageData 'Management uses the existing LSDR approval, audit and verification flow. Project grouping never authorizes termination or deletion.'
                    Write-Information -InformationAction Continue -MessageData '1 Open governed LSDR console (Operator mode; each action still requires approval)'
                    Write-Information -InformationAction Continue -MessageData '2 Windows installed applications  3 Windows startup settings  0 Back'
                    switch(Read-Host 'Management'){
                        '1'{if(Test-WIWindows){& (Join-Path (Split-Path $PSScriptRoot -Parent) 'lsdr.ps1') -Mode Operator -DataPath $DataPath}else{Write-Information -InformationAction Continue -MessageData 'Windows is required.'}}
                        '2'{if(Test-WIWindows){Start-Process -FilePath 'ms-settings:appsfeatures' -ErrorAction Stop | Out-Null}}
                        '3'{if(Test-WIWindows){Start-Process -FilePath 'ms-settings:startupapps' -ErrorAction Stop | Out-Null}}
                    }
                }
            }
        } catch {Write-Information -InformationAction Continue -MessageData (Protect-WIText $_.Exception.Message)}
    }
}
Export-ModuleMember -Function Show-WIConsole
