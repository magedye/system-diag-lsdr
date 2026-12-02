#requires -Version 5.1
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'InspectorCommon.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'InspectorRedaction.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'InspectorContracts.psm1') -DisableNameChecking

function Get-WISrumColumn {
    param([string[]]$Headers, [string[]]$Aliases)
    $matches = @($Headers | Where-Object { $_ -in $Aliases })
    if ($matches.Count -gt 1) { throw 'The CSV contains ambiguous columns for one SRUM field.' }
    if ($matches.Count -eq 1) { return $matches[0] }
    return $null
}

function Add-WISrumBytes {
    param([hashtable]$Buckets, [string]$Key, [string]$Kind, [string]$Name, [decimal]$Sent, [decimal]$Received, [string]$Attribution, [string]$ApplicationId)
    if (-not $Buckets.ContainsKey($Key)) {
        $Buckets[$Key] = [pscustomobject]@{
            Kind = $Kind
            Name = $Name
            Source = 'SRUM.ParsedCsv'
            State = $Attribution
            ApplicationId = $ApplicationId
            SentBytes = [decimal]0
            ReceivedBytes = [decimal]0
            Rows = 0
        }
    }
    $bucket = $Buckets[$Key]
    $bucket.SentBytes += $Sent
    $bucket.ReceivedBytes += $Received
    $bucket.Rows++
}

function Get-WISrumResult {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateSet('Unspecified', 'UTC')][string]$TimeBasis = 'Unspecified',
        [Nullable[datetime]]$StartUtc,
        [Nullable[datetime]]$EndUtc,
        [Parameter(Mandatory)][string]$RunId,
        [Parameter(Mandatory)][string]$ExecutionId
    )

    $started = [datetime]::UtcNow
    $null = Assert-WILocalReadPath -Path $Path
    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($file.PSIsContainer -or $file.Extension -ne '.csv') { throw 'Select a local parsed SRUM CSV file.' }
    # Read and hash the same bounded byte stream. The input is never copied into a run.
    $stream = [IO.File]::Open($file.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if ($stream.Length -gt 8388608) { throw 'The SRUM CSV exceeds 8 MiB.' }
        $buffer = [IO.MemoryStream]::new()
        try {
            $stream.CopyTo($buffer)
            $bytes = $buffer.ToArray()
        }
        finally { $buffer.Dispose() }
    }
    finally { $stream.Dispose() }

    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
    $content = [Text.UTF8Encoding]::new($false, $true).GetString($bytes).TrimStart([char]0xFEFF)
    $lines = $content -split '\r?\n'
    $header = $lines[0]
    $headers = @($header.Split(',') | ForEach-Object { $_.Trim().Trim('"') })
    if ($headers.Count -gt 64 -or @($headers | Where-Object { $_ -notmatch '^[A-Za-z][A-Za-z0-9_ ]{0,63}$' }).Count -gt 0 -or
        ($headers | Sort-Object -Unique).Count -ne $headers.Count) {
        throw 'SRUM CSV has missing, duplicate, or unsupported column names.'
    }
    $sentColumn = Get-WISrumColumn -Headers $headers -Aliases @('BytesSent')
    $receivedColumn = Get-WISrumColumn -Headers $headers -Aliases @('BytesReceived', 'BytesRecvd')
    $applicationColumn = Get-WISrumColumn -Headers $headers -Aliases @('ExeInfo', 'App', 'ApplicationName')
    $applicationIdColumn = Get-WISrumColumn -Headers $headers -Aliases @('AppId', 'ApplicationId')
    $timeColumn = Get-WISrumColumn -Headers $headers -Aliases @('Timestamp')
    if (-not $sentColumn -or -not $receivedColumn -or (-not $applicationColumn -and -not $applicationIdColumn)) {
        throw 'SRUM CSV must contain sent and received byte counts and an application identity column.'
    }
    $hasWindow = $null -ne $StartUtc -or $null -ne $EndUtc
    if ($hasWindow -and ($null -eq $StartUtc -or $null -eq $EndUtc -or $StartUtc -ge $EndUtc)) {
        throw 'SRUM period selection requires a start and a later end.'
    }
    if ($hasWindow -and -not $timeColumn) { throw 'The SRUM CSV does not include a timestamp field.' }

    # The supported CSV format uses one physical line per record. Preflight
    # the field count because ConvertFrom-Csv silently discards extra cells.
    $field = '(?:[^,"\r\n]*|"(?:""|[^"\r\n])*")'
    $pattern = '^' + $field + '(?:,' + $field + '){' + ($headers.Count - 1) + '}$'
    $rowValidator = [regex]::new($pattern, [Text.RegularExpressions.RegexOptions]::CultureInvariant, [timespan]::FromMilliseconds(100))
    $validLines = [Collections.Generic.List[string]]::new()
    $validLines.Add($header)
    $lineCount = 0
    $malformed = 0
    for ($lineNumber = 1; $lineNumber -lt $lines.Count; $lineNumber++) {
        $line = $lines[$lineNumber]
        if ($line.Length -eq 0 -and $lineNumber -eq $lines.Count - 1) { continue }
        $lineCount++
        if ($lineCount -gt 20000) { throw 'The SRUM CSV exceeds 20,000 data rows.' }
        if ($line.Length -gt 65536 -or -not $rowValidator.IsMatch($line)) {
            $malformed++
            continue
        }
        $validLines.Add($line)
    }
    $rows = @($validLines | ConvertFrom-Csv -ErrorAction Stop)
    $groups = @{}
    $first = $null
    $last = $null
    $valid = 0
    $invalid = $malformed
    $untimed = 0
    $unresolved = 0
    $outsideWindow = 0
    $sentTotal = [decimal]0
    $receivedTotal = [decimal]0
    $unresolvedBytes = [decimal]0
    $culture = [Globalization.CultureInfo]::InvariantCulture
    foreach ($row in $rows) {
        $sent = [uint64]0
        $received = [uint64]0
        if (-not [uint64]::TryParse($row.$sentColumn, [Globalization.NumberStyles]::None, $culture, [ref]$sent) -or
            -not [uint64]::TryParse($row.$receivedColumn, [Globalization.NumberStyles]::None, $culture, [ref]$received)) {
            $invalid++
            continue
        }
        $time = [DateTimeOffset]::MinValue
        $reportedTime = if ($timeColumn) { [string]$row.$timeColumn } else { '' }
        $hasOffset = $reportedTime -match '(?:Z|[+-]\d{2}:?\d{2})$'
        $timeKnown = $reportedTime -match '^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}' -and
            ($hasOffset -or $TimeBasis -eq 'UTC') -and
            [DateTimeOffset]::TryParse($reportedTime, $culture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$time)
        if (-not $timeKnown) { $untimed++ }
        elseif ($hasWindow -and ($time.UtcDateTime -lt ([datetime]$StartUtc).ToUniversalTime() -or $time.UtcDateTime -ge ([datetime]$EndUtc).ToUniversalTime())) {
            $outsideWindow++
            continue
        }
        if ($hasWindow -and -not $timeKnown) { continue }

        $id = if ($applicationIdColumn -and [string]$row.$applicationIdColumn -match '^\d{1,20}$') { [string]$row.$applicationIdColumn } else { $null }
        $label = if ($applicationColumn) { ([string]$row.$applicationColumn).Trim() } else { '' }
        $attribution = 'SourceReported'
        if (-not $label -or $label -match '^(?:\d+|\(?unknown\)?|\(?unresolved(?: application)?\)?|AppId\s*[:=]\s*\d+)$') {
            if (-not $id -and $label -match '^(?:AppId\s*[:=]\s*)?(\d{1,20})$') { $id = $Matches[1] }
            $label = 'Unresolved application'
            $attribution = 'Unresolved'
            $unresolved++
            $unresolvedBytes += [decimal]$sent + [decimal]$received
        }
        $valid++
        $sentTotal += [decimal]$sent
        $receivedTotal += [decimal]$received
        $label = Protect-WIText -Text $label.Substring(0, [Math]::Min($label.Length, 256))
        Add-WISrumBytes -Buckets $groups -Key ("app|$attribution|$id|$label") -Kind SrumApplication -Name $label -Sent $sent -Received $received -Attribution $attribution -ApplicationId $id
        if ($timeKnown) {
            if ($null -eq $first -or $time -lt $first) { $first = $time }
            if ($null -eq $last -or $time -gt $last) { $last = $time }
            $day = $time.UtcDateTime.ToString('yyyy-MM-dd', $culture)
            $hour = $time.UtcDateTime.ToString('yyyy-MM-ddTHH:00Z', $culture)
            Add-WISrumBytes -Buckets $groups -Key "day|$day" -Kind SrumDay -Name $day -Sent $sent -Received $received -Attribution 'UTC'
            Add-WISrumBytes -Buckets $groups -Key "hour|$hour" -Kind SrumHour -Name $hour -Sent $sent -Received $received -Attribution 'UTC'
        }
        if ($groups.Count -gt 6000) { throw 'The SRUM CSV exceeds the aggregation limit. Select a smaller source period.' }
    }
    $coverageStatus = if ($valid -eq 0) { 'Unavailable' } elseif ($invalid + $untimed + $unresolved -gt 0) { 'Partial' } else { 'Complete' }
    $coverage = [pscustomobject]@{
        Source = 'SRUM.ParsedCsv'; Status = $coverageStatus; Count = $valid; Reason = 'OfflineInput'
        Message = 'Statistics describe the supplied CSV rows only. Host coverage and destinations are unavailable.'
    }
    # Transport exact integer byte counts across both JSON parser versions.
    $records = @($groups.Values | Sort-Object -Property Kind, Name, ApplicationId)
    foreach ($record in $records) {
        $record.SentBytes = $record.SentBytes.ToString('0', $culture)
        $record.ReceivedBytes = $record.ReceivedBytes.ToString('0', $culture)
    }
    $data = [pscustomobject]@{
        records = $records
        srum = [pscustomobject]@{
            format = 'SRUM.NetworkUsageCsv'; sha256 = $hash; sizeBytes = $bytes.Length; unit = 'Bytes'
            rowCount = $lineCount; malformedRows = $malformed; includedRows = $valid; invalidRows = $invalid; untimedRows = $untimed
            outsidePeriodRows = $outsideWindow; unresolvedRows = $unresolved; unresolvedBytes = $unresolvedBytes.ToString('0', $culture)
            sentBytes = $sentTotal.ToString('0', $culture); receivedBytes = $receivedTotal.ToString('0', $culture); timezoneAssumption = $TimeBasis
            firstUtc = if ($null -ne $first) { $first.UtcDateTime.ToString('o') } else { $null }
            lastUtc = if ($null -ne $last) { $last.UtcDateTime.ToString('o') } else { $null }
            requestedStartUtc = if ($hasWindow) { ([datetime]$StartUtc).ToUniversalTime().ToString('o') } else { $null }
            requestedEndUtc = if ($hasWindow) { ([datetime]$EndUtc).ToUniversalTime().ToString('o') } else { $null }
        }
    }
    return Protect-WIObject -InputObject (ConvertTo-WIResult -View Srum -Data $data -Coverage @($coverage) -RunId $RunId -ExecutionId $ExecutionId -StartedAtUtc $started)
}

Export-ModuleMember -Function Get-WISrumResult
