#requires -Version 5.1
$contractRoot=Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
foreach($name in @('InspectorCommon','InspectorContracts','InspectorRedaction','InspectorReporting','InspectorRuntime','Inspector')){Import-Module (Join-Path $contractRoot ('Core/'+$name+'.psm1')) -Force -DisableNameChecking}
$valid=ConvertTo-WIResult -View Test -Data ([pscustomobject]@{records=@()})
Assert-WI -Condition (Test-WIResult $valid).IsValid -Message 'Contract: empty collections survive sanitization as JSON arrays.'
$copy=$valid | ConvertTo-Json -Depth 32 | ConvertFrom-Json
$copy.extensions.inspector.PSObject.Properties.Remove('coverage')
$threw=$false;$check=$null
try{$check=Test-WIResult $copy}catch{$threw=$true}
Assert-WI -Condition (-not $threw -and -not $check.IsValid) -Message 'Contract: a missing extension property returns invalid rather than throwing under strict mode.'
$copy=$valid | ConvertTo-Json -Depth 32 | ConvertFrom-Json
$copy.metrics=@('not-a-metric')
Assert-WI -Condition (-not (Test-WIResult $copy).IsValid) -Message 'Contract: scalar nested metrics are rejected.'
$copy=$valid | ConvertTo-Json -Depth 32 | ConvertFrom-Json
$copy.extensions.inspector.evidence=@([pscustomobject]@{evidenceType='Invented';source='test'})
Assert-WI -Condition (-not (Test-WIResult $copy).IsValid) -Message 'Contract: incomplete or invalid evidence is rejected.'
$copy=$valid | ConvertTo-Json -Depth 32 | ConvertFrom-Json
$copy | Add-Member -NotePropertyName unexpected -NotePropertyValue 'invalid'
Assert-WI -Condition (-not (Test-WIResult $copy).IsValid) -Message 'Contract: outer properties must remain compatible with the LSDR schema.'
$eventRecord=[pscustomobject]@{Kind='ProcessStart';Id='process-identity';Name='cmd.exe';Source='Security';SourceEventId=4688;SourceRecordId=77;ObservedAt='2026-12-02T10:00:00Z';EvidenceIds=@('Event:source1','Event:source2')}
$catalog=@(ConvertTo-WIEvidence $eventRecord)
Assert-WI -Condition ($catalog.Count -eq 3 -and 'Event:source1' -in $catalog.sourceIdentifier -and 'Event:source2' -in $catalog.sourceIdentifier) -Message 'Contract: every original source-event reference resolves in the evidence catalog.'
$redacted=Protect-WIObject ([pscustomobject]@{ParentCommandLine='opaque-literal-xxx';CommandPattern='opaque-literal-yyy';Arguments='opaque-literal-zzz';Notes='--api-key tokenvalue123 https://u:password@example.test/'})
$redactedJson=$redacted | ConvertTo-Json
Assert-WI -Condition ($redactedJson -notmatch 'opaque-literal|tokenvalue123|u:password') -Message 'Redaction: opaque raw parent/command fields and recognized tokens cannot leak into structured output.'
$cwd=Join-Path ([IO.Path]::GetTempPath()) ('wi-contracts-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $cwd
try{
    $nested = Protect-WIObject -InputObject ([ordered]@{
        Kind = 'HistoryEvent'; Message = 'historical-canary'
        records = @([pscustomobject]@{ Nested = @(); Label = 'fixture' })
    })
    Assert-WI -Condition ($nested.records -is [array] -and $nested.records.Count -eq 1 -and
        $nested.records[0].Nested -is [array] -and $nested.records[0].Nested.Count -eq 0 -and
        $nested.Message -eq '[OMITTED FROM EXPORT]') -Message 'Redaction: dictionary records preserve empty and singleton arrays and omit event messages.'

    Import-Module (Join-Path $contractRoot 'Core/Storage.psm1') -DisableNameChecking
    $boundedPath = Join-Path $cwd 'bounded.json'
    Write-LsdrJsonAtomic -InputObject @{ Marker = 'unchanged' } -Path $boundedPath
    $originalHash = (Get-FileHash -LiteralPath $boundedPath).Hash
    $oversizeRejected = $false
    try { Write-LsdrJsonAtomic -InputObject @{ Marker = ('x' * 2000) } -Path $boundedPath -MaxBytes 32 }
    catch { $oversizeRejected = $_.Exception.Message -match 'byte limit' }
    Assert-WI -Condition ($oversizeRejected -and (Get-FileHash -LiteralPath $boundedPath).Hash -eq $originalHash) -Message 'Transport: rejecting oversized UTF-8 JSON preserves the existing destination.'

    $scopedPath = Join-Path $cwd 'scoped.json'
    $sourceSnapshot = [pscustomobject]@{
        SchemaVersion = '1.0'; ComputerName = 'Synthetic'; Records = @(); Coverage = @()
        Scope = [pscustomobject]@{ ScopeId = 'original-dns-only-scope'; View = 'Scan'; Sources = @('dns') }
    }
    Write-LsdrJsonAtomic -InputObject $sourceSnapshot -Path $scopedPath
    $derived = Get-WIInspectorResult -View Scan -InputSnapshot $scopedPath
    $scope = $derived.extensions.inspector.query
    Assert-WI -Condition ($scope.sourceScopeId -eq (Get-WIHash -Text 'original-dns-only-scope') -and
        $scope.scopeId -ne (Get-WIHash -Text 'Scan|Quick||1234|')) -Message 'Comparison: a scoped import retains source identity and differs from the live full-scan scope.'
    $datePath=Join-Path $cwd 'date.json'
    [IO.File]::WriteAllText($datePath,'{"BootId":"2026-12-02T09:00:00.0000000Z"}',[Text.Encoding]::UTF8)
    $date=Read-WIJsonDocument $datePath
    Assert-WI -Condition ($date.BootId -is [string] -and $date.BootId -eq '2026-12-02T09:00:00.0000000Z') -Message 'JSON: date strings preserve their invariant identity across supported parser versions.'
    $deepPath=Join-Path $cwd 'deep.json'
    [IO.File]::WriteAllText($deepPath,('['*40)+'0'+(']'*40),[Text.Encoding]::UTF8)
    $rejected=$false;try{$null=Read-WIJsonDocument $deepPath}catch{$rejected=$true}
    Assert-WI -Condition $rejected -Message 'JSON: excessive nesting is rejected before deserialization.'
    $largePath=Join-Path $cwd 'large.json'
    [IO.File]::WriteAllText($largePath,(' '*2048),[Text.Encoding]::UTF8)
    $rejected=$false;try{$null=Read-WIJsonDocument $largePath -MaxBytes 1024}catch{$rejected=$true}
    Assert-WI -Condition $rejected -Message 'JSON: oversized documents are rejected before loading content.'
    if(-not (Test-WIWindows)){
        $outside=Join-Path $cwd 'outside';$null=New-Item -ItemType Directory -Path $outside
        [IO.File]::WriteAllText((Join-Path $outside 'file.json'),'{}')
        $link=Join-Path $cwd 'link';$null=New-Item -ItemType SymbolicLink -Path $link -Target $outside
        $rejected=$false;try{$null=Read-WIJsonDocument (Join-Path $link 'file.json')}catch{$rejected=$true}
        Assert-WI -Condition $rejected -Message 'Paths: reparse ancestors are rejected before reading the descendant JSON.'
    }
    $output=ConvertTo-WIResult -View Test -Data ([pscustomobject]@{records=@([pscustomobject]@{Kind='Fixture';Id='x';Name='=1+1';Path='<script>alert(1)</script>';State='Observed';Source='Test';ObservedAt='2026-12-02T10:00:00Z';CommandLine='opaque-secret-123';SafePreview='preview-canary-611';SafeDecodedPreview='decoded-canary-233';SentBytes='=6+6'})})
    $exports=Export-WIResult -Result $output -OutputDirectory (Join-Path $cwd 'reports')
    $html=[IO.File]::ReadAllText($exports.Html);$csv=[IO.File]::ReadAllText($exports.Csv);$json=[IO.File]::ReadAllText($exports.Json)
    Assert-WI -Condition ($html -notmatch '<script>' -and $html -match '(&lt;|\\u003[cC])script(&gt;|\\u003[eE])') -Message 'Reporting: record content cannot introduce executable HTML.'
    Assert-WI -Condition ($html -match '<html lang="en" dir="ltr">' -and $html -match 'System Discovery and Investigation Report' -and $html -notmatch '[\u0600-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF]') -Message 'Reporting: HTML report uses English-only runtime labels and LTR layout.'
    Assert-WI -Condition ($csv -match "'=1\+1" -and $csv -match "'=6\+6") -Message 'Reporting: spreadsheet formula prefixes are neutralized.'
    Assert-WI -Condition (($html+$csv+$json) -notmatch 'opaque-secret-123|preview-canary-611|decoded-canary-233') -Message 'Reporting: HTML, CSV and JSON use the same mandatory raw-content omission.'
    Assert-WI -Condition (Test-WIResult (Read-WIJsonDocument $exports.Json)).IsValid -Message 'Reporting: exported JSON remains the full validated automation contract.'
    $original=ConvertTo-WIResult -View History -Data ([pscustomobject]@{records=@(
        [pscustomobject]@{Kind='ProcessStart';Id='one';ProcessId=11;ParentProcessId=1;Name='node.exe';Path='C:\node.exe';Source='Security';CreationDate='2026-12-02T10:00:00Z';ObservedAt='2026-12-02T10:00:00Z';ComputerName='Synthetic';BootId='boot-a';CommandLine='node app.js'},
        [pscustomobject]@{Kind='ProcessStart';Id='two';ProcessId=12;ParentProcessId=1;Name='node.exe';Path='C:\node.exe';Source='Security';CreationDate='2026-12-02T10:00:09Z';ObservedAt='2026-12-02T10:00:09Z';ComputerName='Synthetic';BootId='boot-a';CommandLine='node app.js'}
    )}) -Query ([pscustomobject]@{view='History';profile='Quick';startUtc='2026-12-02T09:59:00Z';endUtc='2026-12-02T10:20:00Z';scopeId='Original'}) -HostInfo ([pscustomobject]@{computerName='Synthetic';bootId='boot-a'})
    $historyFile=Join-Path $cwd 'history.json';$original | ConvertTo-Json -Depth 32 | Set-Content -LiteralPath $historyFile -Encoding UTF8
    $imported=Get-WIInspectorResult -View History -InputSnapshot $historyFile
    Assert-WI -Condition ($imported.extensions.inspector.query.windowBasis -match 'Preserved' -and $imported.extensions.inspector.data.repetitions.Count -eq 1) -Message 'Import: historical re-analysis preserves the original query interval rather than the current default window.'
    Assert-WI -Condition ($imported.extensions.inspector.data.repetitions[0].CommandSpecificity -match 'unavailable' -and $imported.extensions.inspector.evidenceGaps.Reason -contains 'RawEvidenceOmitted') -Message 'Import: sanitized command placeholders are unavailable evidence with an explicit gap.'
    $failure=Invoke-WIQuery -Parameters @{View='Compare';BeforePath=(Join-Path $cwd 'missing.json');AfterPath=$historyFile}
    Assert-WI -Condition ($failure.executionStatus -eq 'Failed' -and (Test-WIResult $failure).IsValid) -Message 'Automation: operational errors still produce one valid structured failure contract.'
}finally{Remove-Item -LiteralPath $cwd -Recurse -Force}
