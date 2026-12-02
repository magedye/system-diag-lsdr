#requires -Version 5.1
<#
.SYNOPSIS
    LSDR Storage - Atomic JSON/JSONL file persistence.
.DESCRIPTION
    Provides atomic file writes (temp + rename), JSON serialization with depth/size
    limits, JSONL append, and run data management.
#>
Set-StrictMode -Version Latest

function Write-LsdrJsonAtomic {
    <#
    .SYNOPSIS
        Writes an object as JSON atomically using temp-file-then-rename.
    .PARAMETER InputObject
        The object to serialize.
    .PARAMETER Path
        Target file path.
    .PARAMETER Depth
        JSON serialization depth.
    .PARAMETER MaxBytes
        Optional byte limit for the encoded JSON, including its UTF-8 preamble.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$InputObject,

        [Parameter(Mandatory)]
        [string]$Path,

        [ValidateRange(1, 50)]
        [int]$Depth = 20,

        [ValidateRange(0, 2147483647)]
        [int]$MaxBytes = 0
    )

    $directory = Split-Path $Path -Parent
    if (-not (Test-Path -LiteralPath $directory)) {
        $null = New-Item -ItemType Directory -Path $directory -Force
    }

    # -InputObject preserves an intentionally empty array as literal [].
    # Piping an empty array invokes ConvertTo-Json zero times and produces an
    # empty file, which makes a clean run unreadable later.
    $json = if ($InputObject -is [System.Array] -and $InputObject.Count -eq 0) {
        '[]'
    }
    else {
        ConvertTo-Json -InputObject $InputObject -Depth $Depth
    }

    $encoding = [Text.Encoding]::UTF8
    if ($MaxBytes -gt 0 -and ([long]$encoding.GetByteCount($json) + $encoding.GetPreamble().Length) -gt $MaxBytes) {
        throw 'Encoded JSON exceeds the configured byte limit.'
    }
    # Write to temp file in same directory, then rename
    $tempFile = Join-Path $directory "tmp-$([guid]::NewGuid().ToString('N')).json"
    try {
        [System.IO.File]::WriteAllText($tempFile, $json, $encoding)
        # Atomic rename (overwrites existing)
        if (Test-Path -LiteralPath $Path) {
            Remove-Item -LiteralPath $Path -Force
        }
        Move-Item -LiteralPath $tempFile -Destination $Path -Force
    }
    catch {
        # Clean up temp file on failure
        if (Test-Path -LiteralPath $tempFile) {
            Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue
        }
        throw
    }
}

function Write-LsdrJsonlAppend {
    <#
    .SYNOPSIS
        Appends a single object as a JSONL line to a file.
    .PARAMETER InputObject
        The object to serialize as one line.
    .PARAMETER Path
        Target JSONL file path.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$InputObject,

        [Parameter(Mandatory)]
        [string]$Path
    )

    $directory = Split-Path $Path -Parent
    if (-not (Test-Path -LiteralPath $directory)) {
        $null = New-Item -ItemType Directory -Path $directory -Force
    }

    $json = $InputObject | ConvertTo-Json -Depth 20 -Compress
    Add-Content -LiteralPath $Path -Value $json -Encoding UTF8
}

function Read-LsdrJsonFile {
    <#
    .SYNOPSIS
        Reads and deserializes a JSON file with size protection.
    .PARAMETER Path
        Path to the JSON file.
    .PARAMETER MaxBytes
        Maximum file size in bytes.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [int]$MaxBytes = 5242880
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "File not found: $Path"
    }

    $fileInfo = Get-Item -LiteralPath $Path
    if ($fileInfo.Length -gt $MaxBytes) {
        throw "File exceeds maximum size ($($fileInfo.Length) > $MaxBytes): $Path"
    }

    $content = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($content)) {
        throw "File is empty: $Path"
    }

    return ($content | ConvertFrom-Json)
}

function Read-LsdrJsonlFile {
    <#
    .SYNOPSIS
        Reads all lines from a JSONL file and returns deserialized objects.
    .PARAMETER Path
        Path to the JSONL file.
    .PARAMETER MaxLines
        Maximum number of lines to read.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [int]$MaxLines = 10000
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return @()
    }

    $results = [System.Collections.Generic.List[object]]::new()
    $lineCount = 0

    foreach ($line in [System.IO.File]::ReadLines($Path, [System.Text.Encoding]::UTF8)) {
        if ($lineCount -ge $MaxLines) { break }
        if ([string]::IsNullOrWhiteSpace($line)) { continue }

        try {
            $obj = $line | ConvertFrom-Json
            $results.Add($obj)
            $lineCount++
        }
        catch {
            # Skip malformed lines but do not silently ignore - log as warning
            Write-Warning "Skipping malformed JSONL line at position $($lineCount + 1) in $Path"
        }
    }

    return $results.ToArray()
}

function Save-LsdrRun {
    <#
    .SYNOPSIS
        Persists a run manifest and associated data to the run directory.
    .PARAMETER RuntimeContext
        The runtime context object.
    .PARAMETER RunManifest
        The run manifest object.
    .PARAMETER Findings
        Array of findings.
    .PARAMETER Metrics
        Array of metrics.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$RuntimeContext,

        [Parameter(Mandatory)]
        [PSCustomObject]$RunManifest,

        [object[]]$Findings = @(),
        [object[]]$Metrics = @()
    )

    $runPath = $RuntimeContext.RunPath

    # Write run manifest
    Write-LsdrJsonAtomic -InputObject $RunManifest -Path (Join-Path $runPath 'run.json')

    # Write findings
    Write-LsdrJsonAtomic -InputObject $Findings -Path (Join-Path $runPath 'findings.json')

    # Write metrics
    Write-LsdrJsonAtomic -InputObject $Metrics -Path (Join-Path $runPath 'metrics.json')
}

function Save-LsdrModuleResult {
    <#
    .SYNOPSIS
        Persists a module execution result to the run's modules directory.
    .PARAMETER RuntimeContext
        The runtime context object.
    .PARAMETER ModuleId
        The module identifier.
    .PARAMETER Result
        The execution result object.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$RuntimeContext,

        [Parameter(Mandatory)]
        [string]$ModuleId,

        [Parameter(Mandatory)]
        [object]$Result
    )

    $modulesPath = Join-Path $RuntimeContext.RunPath 'modules'
    if (-not (Test-Path -LiteralPath $modulesPath)) {
        $null = New-Item -ItemType Directory -Path $modulesPath -Force
    }

    $fileName = "$ModuleId.json"
    Write-LsdrJsonAtomic -InputObject $Result -Path (Join-Path $modulesPath $fileName)
}

function Get-LsdrDefaultFavoriteIds {
    <#
    .SYNOPSIS
        Returns the initial commonly used TUI workflows.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    return @(
        'preset:CpuApplications'
        'preset:MemoryApplications'
        'preset:PortConnections'
        'profile:Quick'
        'scenario:SlowComputer'
        'scenario:NetworkOrDns'
        'action:ReviewLatest'
        'action:RemediationCenter'
    )
}

function Get-LsdrFavoritesPath {
    <#
    .SYNOPSIS
        Returns the local per-data-root favorites file path.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$DataRoot
    )

    $root = [System.IO.Path]::GetFullPath([System.Environment]::ExpandEnvironmentVariables($DataRoot))
    return Join-Path $root 'UI\favorites.json'
}

function Get-LsdrFavoriteIds {
    <#
    .SYNOPSIS
        Loads saved favorite workflow IDs, or safe defaults on first use.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [string]$DataRoot
    )

    $path = Get-LsdrFavoritesPath -DataRoot $DataRoot
    if (-not (Test-Path -LiteralPath $path)) {
        return @(Get-LsdrDefaultFavoriteIds)
    }

    try {
        $document = Read-LsdrJsonFile -Path $path -MaxBytes 65536
        if ($document.schemaVersion -ne '1.0' -or $null -eq $document.PSObject.Properties['favoriteIds']) {
            throw 'Unsupported or incomplete favorites contract.'
        }

        $favoriteIds = @($document.favoriteIds |
            Where-Object { $_ -is [string] -and $_ -match '^[a-z]+:[A-Za-z0-9._-]+$' } |
            Select-Object -Unique)
        $defaultSetVersion = 1
        if ($null -ne $document.PSObject.Properties['defaultSetVersion']) {
            $defaultSetVersion = [int]$document.defaultSetVersion
        }

        # Version 2 added CPU/RAM investigations; version 3 adds the generic
        # port/connection investigation. Migrate non-empty legacy selections
        # once while preserving an intentionally empty favorites list.
        if ($favoriteIds.Count -gt 0 -and $defaultSetVersion -lt 3) {
            $migratedIds = [System.Collections.Generic.List[string]]::new()
            if ($defaultSetVersion -lt 2) {
                $migratedIds.Add('preset:CpuApplications')
                $migratedIds.Add('preset:MemoryApplications')
            }
            if ($defaultSetVersion -lt 3) {
                $migratedIds.Add('preset:PortConnections')
            }
            foreach ($favoriteId in $favoriteIds) {
                $migratedIds.Add($favoriteId)
            }
            $favoriteIds = @($migratedIds.ToArray() | Select-Object -Unique)
            Save-LsdrFavoriteIds -DataRoot $DataRoot -FavoriteIds $favoriteIds
        }

        return @($favoriteIds)
    }
    catch {
        Write-Warning "Could not load TUI favorites from '$path'; safe defaults will be used. $($_.Exception.Message)"
        return @(Get-LsdrDefaultFavoriteIds)
    }
}

function Save-LsdrFavoriteIds {
    <#
    .SYNOPSIS
        Atomically saves the selected safe workflow identifiers.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$DataRoot,

        [AllowEmptyCollection()]
        [string[]]$FavoriteIds = @()
    )

    $normalizedIds = @($FavoriteIds |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        Select-Object -Unique)
    if ($normalizedIds.Count -gt 64) {
        throw 'No more than 64 favorite workflows may be saved.'
    }
    foreach ($favoriteId in $normalizedIds) {
        if ($favoriteId -notmatch '^[a-z]+:[A-Za-z0-9._-]+$') {
            throw "Invalid favorite workflow ID: $favoriteId"
        }
    }

    $document = [PSCustomObject]@{
        schemaVersion     = '1.0'
        defaultSetVersion = 3
        updatedAtUtc      = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        favoriteIds       = $normalizedIds
    }
    Write-LsdrJsonAtomic -InputObject $document -Path (Get-LsdrFavoritesPath -DataRoot $DataRoot)
}

function Save-LsdrRemediationResult {
    <#
    .SYNOPSIS
        Persists a remediation and its verification result under a run.
    .PARAMETER RuntimeContext
        The remediation runtime context.
    .PARAMETER Result
        Contract-compliant remediation result.
    .PARAMETER DestinationRunPath
        Optional existing diagnostic run directory. When omitted, the
        remediation runtime run directory is used.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$RuntimeContext,

        [Parameter(Mandatory)]
        [PSCustomObject]$Result,

        [string]$DestinationRunPath = $null
    )

    $runPath = if ([string]::IsNullOrWhiteSpace($DestinationRunPath)) {
        $RuntimeContext.RunPath
    }
    else {
        $DestinationRunPath
    }

    $dataRootFull = [System.IO.Path]::GetFullPath($RuntimeContext.DataRoot).TrimEnd('\', '/')
    $runPathFull = [System.IO.Path]::GetFullPath($runPath).TrimEnd('\', '/')
    $requiredPrefix = $dataRootFull + [System.IO.Path]::DirectorySeparatorChar
    if (-not $runPathFull.StartsWith($requiredPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Remediation result destination is outside the approved data root: $runPathFull"
    }

    $remediationPath = Join-Path $runPathFull 'remediations'
    if (-not (Test-Path -LiteralPath $remediationPath)) {
        $null = New-Item -ItemType Directory -Path $remediationPath -Force
    }

    $executionId = [string]$Result.executionId
    $parsedExecutionId = [guid]::Empty
    if (-not [guid]::TryParse($executionId, [ref]$parsedExecutionId)) {
        throw "Remediation result executionId is not a valid GUID: $executionId"
    }

    Write-LsdrJsonAtomic -InputObject $Result -Path (Join-Path $remediationPath "$executionId.json")
}

function Get-LsdrRunHistory {
    <#
    .SYNOPSIS
        Lists available runs from the data root.
    .PARAMETER DataRoot
        The LSDR data root path.
    .PARAMETER MaxResults
        Maximum number of runs to return.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [string]$DataRoot,

        [int]$MaxResults = 50
    )

    $runsPath = Join-Path $DataRoot 'Runs'
    if (-not (Test-Path -LiteralPath $runsPath)) {
        # The leading comma preserves the empty array under Windows PowerShell
        # 5.1, which otherwise unrolls it to $null and breaks `.Count` callers.
        return ,@()
    }

    $runs = [System.Collections.Generic.List[object]]::new()
    $runFiles = Get-ChildItem -Path $runsPath -Filter 'run.json' -Recurse -File |
        Sort-Object LastWriteTimeUtc -Descending |
        Select-Object -First $MaxResults

    foreach ($file in $runFiles) {
        try {
            $manifest = Read-LsdrJsonFile -Path $file.FullName
            # Not part of the run-manifest contract; attached only for in-memory
            # convenience so callers (CLI Compare/Baseline/Report) can locate
            # findings.json/metrics.json without re-deriving the Runs\YYYY\MM\<RunId> path.
            $manifest | Add-Member -NotePropertyName 'runDirectory' -NotePropertyValue $file.DirectoryName -Force
            $runs.Add($manifest)
        }
        catch {
            Write-Warning "Could not read run manifest: $($file.FullName)"
        }
    }

    # The leading comma prevents Windows PowerShell 5.1 from unrolling a
    # single-element array to a scalar, which breaks `.Count` under StrictMode.
    return ,$runs.ToArray()
}

function Remove-LsdrTempData {
    <#
    .SYNOPSIS
        Cleans up temporary data for a completed run.
    .PARAMETER RuntimeContext
        The runtime context object.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$RuntimeContext
    )

    $tempPath = $RuntimeContext.TempPath
    if (Test-Path -LiteralPath $tempPath) {
        if ($PSCmdlet.ShouldProcess($tempPath, 'Remove temporary run data')) {
            Remove-Item -LiteralPath $tempPath -Recurse -Force -ErrorAction SilentlyContinue -Confirm:$false
        }
    }
}

function Invoke-LsdrMaintenance {
    <#
    .SYNOPSIS
        Applies retention policy to the LSDR data root.
    .DESCRIPTION
        Removes run directories and orphan temp directories that exceed the
        configured retention, and removes whole monthly audit files that are
        older than the audit retention. Respects -WhatIf.
    .PARAMETER DataRoot
        The LSDR data root path.
    .PARAMETER Config
        The effective configuration (retention section).
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$DataRoot,

        [PSCustomObject]$Config = $null
    )

    $result = [PSCustomObject]@{
        prunedRuns       = 0
        prunedAuditFiles = 0
        prunedTempDirs   = 0
        bytesReclaimed   = 0
        errors           = @()
    }

    $dataRootFull = [System.IO.Path]::GetFullPath($DataRoot)
    if (-not (Test-Path -LiteralPath $dataRootFull)) {
        return $result
    }

    $now = [System.DateTime]::UtcNow
    $retention = if ($null -ne $Config -and $null -ne $Config.PSObject.Properties['retention']) { $Config.retention } else { $null }
    $runDays = 90
    $auditDays = 180
    $tempOrphanDays = 1
    if ($null -ne $retention) {
        if ($null -ne $retention.PSObject.Properties['runDays']) { $runDays = [int]$retention.runDays }
        if ($null -ne $retention.PSObject.Properties['auditDays']) { $auditDays = [int]$retention.auditDays }
    }

    $requiredPrefix = $dataRootFull.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar

    function Test-UnderDataRoot {
        param([string]$Path)
        $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
        return $full.StartsWith($requiredPrefix, [System.StringComparison]::OrdinalIgnoreCase)
    }

    # Prune old run directories
    $runsPath = Join-Path $dataRootFull 'Runs'
    if (Test-Path -LiteralPath $runsPath) {
        $runDirs = Get-ChildItem -LiteralPath $runsPath -Directory -Recurse -ErrorAction SilentlyContinue |
            Where-Object { Test-UnderDataRoot -Path $_.FullName }
        foreach ($dir in $runDirs) {
            $manifestPath = Join-Path $dir.FullName 'run.json'
            $mtime = if (Test-Path -LiteralPath $manifestPath) {
                (Get-Item -LiteralPath $manifestPath).LastWriteTimeUtc
            }
            else {
                $dir.LastWriteTimeUtc
            }
            if (($now - $mtime).TotalDays -gt $runDays) {
                try {
                    $size = (Get-ChildItem -LiteralPath $dir.FullName -Recurse -File -ErrorAction SilentlyContinue |
                            Measure-Object -Property Length -Sum).Sum
                    if ($PSCmdlet.ShouldProcess($dir.FullName, 'Remove out-of-retention run directory')) {
                        Remove-Item -LiteralPath $dir.FullName -Recurse -Force -ErrorAction Stop -Confirm:$false
                        $result.prunedRuns++
                        $result.bytesReclaimed += $size
                    }
                }
                catch {
                    $result.errors += [PSCustomObject]@{ code = 'RunPruneFailed'; path = $dir.FullName; message = $_.Exception.Message }
                }
            }
        }
    }

    # Prune old monthly audit files
    $auditPath = Join-Path $dataRootFull 'Audit'
    if (Test-Path -LiteralPath $auditPath) {
        $auditFiles = Get-ChildItem -LiteralPath $auditPath -File -Filter 'audit-*.jsonl' -ErrorAction SilentlyContinue
        foreach ($file in $auditFiles) {
            if ($file.Name -match '^audit-(\d{4})-(\d{2})\.jsonl$') {
                try {
                    $fileMonth = [System.DateTime]::ParseExact(
                        "$($matches[1])-$($matches[2])-01",
                        'yyyy-MM-dd',
                        [System.Globalization.CultureInfo]::InvariantCulture
                    )
                    if (($now - $fileMonth).TotalDays -gt $auditDays) {
                        if ($PSCmdlet.ShouldProcess($file.FullName, 'Remove out-of-retention audit file')) {
                            $size = $file.Length
                            Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop -Confirm:$false
                            $result.prunedAuditFiles++
                            $result.bytesReclaimed += $size
                        }
                    }
                }
                catch {
                    $result.errors += [PSCustomObject]@{ code = 'AuditPruneFailed'; path = $file.FullName; message = $_.Exception.Message }
                }
            }
        }
    }

    # Prune orphan temp directories older than the orphan threshold
    $tempPath = Join-Path $dataRootFull 'Temp'
    if (Test-Path -LiteralPath $tempPath) {
        $tempDirs = Get-ChildItem -LiteralPath $tempPath -Directory -ErrorAction SilentlyContinue |
            Where-Object { ($now - $_.LastWriteTimeUtc).TotalDays -gt $tempOrphanDays }
        foreach ($dir in $tempDirs) {
            try {
                $size = (Get-ChildItem -LiteralPath $dir.FullName -Recurse -File -ErrorAction SilentlyContinue |
                        Measure-Object -Property Length -Sum).Sum
                if ($PSCmdlet.ShouldProcess($dir.FullName, 'Remove orphan temp directory')) {
                    Remove-Item -LiteralPath $dir.FullName -Recurse -Force -ErrorAction Stop -Confirm:$false
                    $result.prunedTempDirs++
                    $result.bytesReclaimed += $size
                }
            }
            catch {
                $result.errors += [PSCustomObject]@{ code = 'TempPruneFailed'; path = $dir.FullName; message = $_.Exception.Message }
            }
        }
    }

    return $result
}

Export-ModuleMember -Function @(
    'Write-LsdrJsonAtomic'
    'Write-LsdrJsonlAppend'
    'Read-LsdrJsonFile'
    'Read-LsdrJsonlFile'
    'Get-LsdrDefaultFavoriteIds'
    'Get-LsdrFavoritesPath'
    'Get-LsdrFavoriteIds'
    'Save-LsdrFavoriteIds'
    'Save-LsdrRun'
    'Save-LsdrModuleResult'
    'Save-LsdrRemediationResult'
    'Get-LsdrRunHistory'
    'Remove-LsdrTempData'
    'Invoke-LsdrMaintenance'
)
