#requires -Version 5.1
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'InspectorCommon.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'InspectorRedaction.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'InspectorContracts.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Storage.psm1') -DisableNameChecking
function ConvertTo-WIReportHtml {
    param([AllowNull()][object]$Value)
    [Net.WebUtility]::HtmlEncode([string]$Value)
}
function ConvertTo-WIReportCell {
    param([AllowNull()][object]$Value)
    $text=[string]$Value
    if($text -match '^[\s\uFEFF]*[=+@-]' -or $text -match '^[\t\r\n]'){$text="'"+$text}
    $text
}
function Export-WIResult {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Result,[Parameter(Mandatory)][string]$OutputDirectory)
    $check=Test-WIResult -Result $Result
    if(-not $check.IsValid){throw 'Only a validated Inspector result can be exported.'}
    if($OutputDirectory -match '^[\\/]{2}'){throw 'Remote export destinations are not supported.'}
    $directory=[IO.Path]::GetFullPath($OutputDirectory)
    $null = Assert-WILocalReadPath -Path $directory -AllowMissing
    if(-not (Test-Path -LiteralPath $directory)){$null=New-Item -ItemType Directory -Path $directory -Force -ErrorAction Stop}
    $safe=Protect-WIObject -InputObject $Result
    $ext=$safe.extensions.inspector
    $base=Join-Path $directory ('WindowsInspector-'+[datetime]::UtcNow.ToString('yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))
    $jsonPath=$base+'.json';$htmlPath=$base+'.html';$csvPath=$base+'.csv'
    Write-LsdrJsonAtomic -InputObject $safe -Path $jsonPath -Depth 32
    $rows=@(foreach($record in @(Get-WIProperty $ext.data records @())){
        [pscustomobject]@{Kind=(ConvertTo-WIReportCell (Get-WIProperty $record Kind ''));Id=(ConvertTo-WIReportCell (Get-WIProperty $record Id ''));Name=(ConvertTo-WIReportCell (Get-WIProperty $record Name ''));Path=(ConvertTo-WIReportCell (Get-WIProperty $record Path ''));State=(ConvertTo-WIReportCell (Get-WIProperty $record State ''));Source=(ConvertTo-WIReportCell (Get-WIProperty $record Source ''));ObservedAt=(ConvertTo-WIReportCell (Get-WIProperty $record ObservedAt ''));ApplicationId=(ConvertTo-WIReportCell (Get-WIProperty $record ApplicationId ''));SentBytes=(ConvertTo-WIReportCell (Get-WIProperty $record SentBytes ''));ReceivedBytes=(ConvertTo-WIReportCell (Get-WIProperty $record ReceivedBytes ''));Rows=(ConvertTo-WIReportCell (Get-WIProperty $record Rows ''))}
    })
    if($rows.Count){$rows | Export-Csv -LiteralPath $csvPath -Encoding UTF8 -NoTypeInformation -ErrorAction Stop}
    else {[IO.File]::WriteAllText($csvPath,'"Kind","Id","Name","Path","State","Source","ObservedAt","ApplicationId","SentBytes","ReceivedBytes","Rows"'+[Environment]::NewLine,[Text.Encoding]::UTF8)}
    $html=New-Object Text.StringBuilder
    $null=$html.AppendLine(@'
<!doctype html><html lang="en" dir="ltr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>LSDR 0.2.0 · Windows Inspector 1.1.0 — Investigation Report</title><style>
:root{color-scheme:light}body{margin:0;background:#eef2f6;color:#172b42;font:15px/1.85 'Segoe UI',Tahoma,Arial,sans-serif}main{max-width:1280px;margin:auto;padding:28px}header{background:#102b46;color:#fff;padding:30px;border-radius:18px;margin-bottom:22px}h1{font-size:30px;margin:0 0 7px}h2{font-size:21px;color:#103959;margin-top:0}h3{margin:6px 0}p{margin:8px 0}.kicker{font-size:12px;letter-spacing:1px;color:#8be2d7}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin:20px 0}.card,section{background:#fff;border:1px solid #dbe4ef;border-radius:12px;padding:20px;margin-bottom:18px}.card b{display:block;font-size:29px;color:#126a72}.card span,.muted{color:#61738a}.notice{padding:13px 16px;border-left:4px solid #dda637;background:#fff7e0;border-radius:7px}.badge{background:#e6f4f2;color:#075550;border-radius:5px;padding:3px 7px;font-size:12px}table{border-collapse:collapse;width:100%;font-size:13px}th,td{padding:9px;text-align:left;border-bottom:1px solid #e4eaf1;vertical-align:top;overflow-wrap:anywhere}th{background:#f1f6fa;white-space:nowrap}.scroll{overflow:auto}pre,.ltr{direction:ltr;unicode-bidi:plaintext;text-align:left}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f7fa;padding:14px;max-height:500px;overflow:auto;border-radius:7px}summary{cursor:pointer;font-weight:600;margin:7px 0}details{padding:8px 0}footer{color:#64758a;padding:16px 0}@media print{body{background:white}main{padding:0}header{background:#fff;color:#102b46;border:1px solid #b5c5d7}details{break-inside:avoid}.card,section{box-shadow:none}}
</style></head><body><main><header><div class="kicker">WINDOWS INSPECTOR 1.1.0 · LSDR CORE 0.2.0</div><h1>System Discovery and Investigation Report</h1><p>Processes, projects, startup sources, and network context with supporting evidence and coverage limits.</p>
'@)
    $null=$html.AppendLine('<p>View: <b>'+ (ConvertTo-WIReportHtml $ext.view)+'</b> — Status: '+(ConvertTo-WIReportHtml $safe.executionStatus)+' — UTC Time: <span class="ltr">'+(ConvertTo-WIReportHtml $safe.completedAtUtc)+'</span></p></header>')
    $null=$html.AppendLine('<div class="notice">Findings describe available evidence within the selected scope and time window. Absent logs or unsampled periods do not prove absence of activity. Raw commands and known secrets are omitted; file paths, identities, and network addresses may remain.</div><div class="grid">')
    foreach($card in @(@('Displayed Records',$rows.Count),@('Diagnostic Findings',$safe.findings.Count),@('Evidence Gaps',$ext.evidenceGaps.Count),@('Project Attributions',@(Get-WIProperty $ext.data projects @()).Count))){$null=$html.AppendLine('<div class="card"><b>'+(ConvertTo-WIReportHtml $card[1])+'</b><span>'+(ConvertTo-WIReportHtml $card[0])+'</span></div>')}
    $null=$html.AppendLine('</div><section><h2>Inspection Scope</h2><pre>'+(ConvertTo-WIReportHtml ($ext.query | ConvertTo-Json -Depth 8))+'</pre><details><summary>Evidence Source Host Context</summary><pre>'+(ConvertTo-WIReportHtml ($ext.host | ConvertTo-Json -Depth 8))+'</pre></details></section>')
    foreach($section in @(@('Source Coverage',$ext.coverage),@('Evidence Gaps',$ext.evidenceGaps),@('Diagnostic Findings',$safe.findings),@('Projects and Attribution Confidence',@(Get-WIProperty $ext.data projects @())),@('Project-to-Port Relationships',@(Get-WIProperty $ext.data projectPorts @())),@('Application Families',@(Get-WIProperty $ext.data applications @())),@('Process Ancestry Tree',@(Get-WIProperty $ext.data relationships @())),@('Repeated Process Executions',@(Get-WIProperty $ext.data repetitions @())),@('Service Restart Request Evidence',@(Get-WIProperty $ext.data serviceRestarts @())),@('Terminal Source Investigation',@(Get-WIProperty $ext.data terminals @())))){
        $title=$section[0];$items=@($section[1])
        $null=$html.AppendLine('<section><h2>'+(ConvertTo-WIReportHtml $title)+' <span class="badge">'+$items.Count+'</span></h2>')
        if($items.Count -eq 0){$null=$html.AppendLine('<p class="muted">No items returned for this section in the current view; review source coverage.</p>')}
        foreach($item in $items){$name=Get-WIProperty $item title (Get-WIProperty $item Name (Get-WIProperty $item Source (Get-WIProperty $item ChildProcessId 'Details')));$null=$html.AppendLine('<details><summary>'+(ConvertTo-WIReportHtml $name)+'</summary><pre>'+(ConvertTo-WIReportHtml ($item | ConvertTo-Json -Depth 20))+'</pre></details>')}
        $null=$html.AppendLine('</section>')
    }
    $null=$html.AppendLine('<section><h2>Records</h2><div class="scroll"><table><thead><tr><th>Kind</th><th>Name</th><th>Source &amp; State</th><th>Sanitized Details</th></tr></thead><tbody>')
    foreach($record in @(Get-WIProperty $ext.data records @())){$null=$html.AppendLine('<tr><td>'+(ConvertTo-WIReportHtml (Get-WIProperty $record Kind ''))+'</td><td>'+(ConvertTo-WIReportHtml (Get-WIProperty $record Name ''))+'</td><td>'+(ConvertTo-WIReportHtml (Get-WIProperty $record Source ''))+'<br>'+(ConvertTo-WIReportHtml (Get-WIProperty $record State ''))+'</td><td><details><summary>View Evidence</summary><pre>'+(ConvertTo-WIReportHtml ($record | ConvertTo-Json -Depth 20))+'</pre></details></td></tr>')}
    $null=$html.AppendLine('</tbody></table></div></section>')
    foreach($field in @('comparison','inspection','resources','srum')){$v=Get-WIProperty $ext.data $field $null;if($null -ne $v){$null=$html.AppendLine('<section><h2>'+(ConvertTo-WIReportHtml $field)+'</h2><pre>'+(ConvertTo-WIReportHtml ($v | ConvertTo-Json -Depth 24))+'</pre></section>')}}
    $null=$html.AppendLine('<section><h2>Full Result Contract</h2><details><summary>View exact automation JSON payload</summary><pre>'+(ConvertTo-WIReportHtml ($safe | ConvertTo-Json -Depth 32))+'</pre></details></section><footer>Static local report with no JavaScript or external libraries. No recorded command is executed.</footer></main></body></html>')
    [IO.File]::WriteAllText($htmlPath,$html.ToString(),[Text.Encoding]::UTF8)
    [pscustomobject]@{Html=$htmlPath;Json=$jsonPath;Csv=$csvPath;RecordCount=$rows.Count;Redacted=$true}
}
Export-ModuleMember -Function Export-WIResult
