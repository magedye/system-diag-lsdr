#requires -Version 5.1
$caseRoot = Join-Path ([IO.Path]::GetTempPath()) ('LSDR-Srum-Test-' + [guid]::NewGuid())
$null = [IO.Directory]::CreateDirectory($caseRoot)
$csv = Join-Path $caseRoot 'usage.csv'
try {
    @(
        'Timestamp,ExeInfo,AppId,BytesSent,BytesRecvd'
        '2026-12-02T01:15:00Z,C:\Fixture\known.exe,4,100,200'
        '2026-12-02T04:20:00+03:00,,1,5,10'
        '2026-12-02T01:40:00,,2,7,8'
        '2026-12-02T03:00:00Z,,3,-1,9'
        '2026-12-02T03:00:00Z,,3,1,9,extra'
    ) | Set-Content -LiteralPath $csv -Encoding UTF8
    $result = Get-WIInspectorResult -View Srum -SrumCsvPath $csv
    $data = $result.extensions.inspector.data
    Assert-WI -Condition ($data.srum.sha256 -eq (Get-FileHash -LiteralPath $csv).Hash) -Message 'SRUM: provenance hashes the exact CSV bytes.'
    Assert-WI -Condition ($data.srum.sentBytes -eq 112 -and $data.srum.receivedBytes -eq 218 -and $data.srum.invalidRows -eq 2 -and $data.srum.malformedRows -eq 1) -Message 'SRUM: exact unsigned byte totals exclude invalid rows.'
    $unresolved = @($data.records | Where-Object { $_.Kind -eq 'SrumApplication' -and $_.State -eq 'Unresolved' })
    Assert-WI -Condition ($unresolved.Count -eq 2 -and '1' -in $unresolved.ApplicationId -and '2' -in $unresolved.ApplicationId) -Message 'SRUM: unresolved identifiers stay distinct without invented names.'
    $hour = @($data.records | Where-Object Kind -eq 'SrumHour')
    Assert-WI -Condition ($hour.Count -eq 1 -and $hour[0].SentBytes -eq 105 -and $data.srum.untimedRows -eq 1) -Message 'SRUM: UTC time buckets normalize explicit offsets and omit unspecified times.'
    $period = Get-WIInspectorResult -View Srum -SrumCsvPath $csv -StartUtc ([datetime]'2026-12-02T01:18:00Z') -EndUtc ([datetime]'2026-12-02T01:21:00Z')
    Assert-WI -Condition ($period.extensions.inspector.data.srum.sentBytes -eq 5) -Message 'SRUM: a selected UTC interval includes only qualified matching rows.'
    @(
        'AppId,BytesSent,BytesRecvd'
        '1,18446744073709551615,0'
        '1,1,3'
    ) | Set-Content -LiteralPath $csv -Encoding UTF8
    $wide = Get-WIInspectorResult -View Srum -SrumCsvPath $csv
    $roundTrip = $wide | ConvertTo-Json -Depth 32 | ConvertFrom-Json
    Assert-WI -Condition ($roundTrip.extensions.inspector.data.srum.sentBytes -ceq '18446744073709551616') -Message 'SRUM: exact wide totals survive JSON and exceed UInt64 without losing digits.'
    'AppId,BytesSent,BytesReceived,BytesRecvd' | Set-Content -LiteralPath $csv -Encoding UTF8
    $refused = $false
    try { $null = Get-WIInspectorResult -View Srum -SrumCsvPath $csv } catch { $refused = $true }
    Assert-WI -Condition $refused -Message 'SRUM: ambiguous byte columns fail explicitly.'
}
finally {
    if (Test-Path -LiteralPath $csv -PathType Leaf) { [IO.File]::Delete($csv) }
    [IO.Directory]::Delete($caseRoot)
}
