#requires -Version 5.1
<#
.SYNOPSIS
    LSDR Config - Configuration loading, merging, and validation.
.DESCRIPTION
    Loads the default configuration, merges user overrides, validates the result,
    and provides access to effective configuration values.
#>
Set-StrictMode -Version Latest

function Get-LsdrDefaultConfigPath {
    <#
    .SYNOPSIS
        Returns the path to the default configuration file.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return Join-Path (Split-Path $PSScriptRoot -Parent) 'config.default.json'
}

function Get-LsdrUserConfigPath {
    <#
    .SYNOPSIS
        Returns the path to the user configuration file.
    .PARAMETER DataRoot
        The data root directory.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$DataRoot
    )
    return Join-Path $DataRoot 'config.user.json'
}

function Read-LsdrJsonFile {
    <#
    .SYNOPSIS
        Reads and deserializes a JSON file safely.
    .PARAMETER Path
        Path to the JSON file.
    .PARAMETER MaxBytes
        Maximum allowed file size in bytes.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [int]$MaxBytes = 1048576
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Configuration file not found: $Path"
    }

    $fileInfo = Get-Item -LiteralPath $Path
    if ($fileInfo.Length -gt $MaxBytes) {
        throw "Configuration file exceeds maximum size ($($fileInfo.Length) > $MaxBytes bytes): $Path"
    }

    $content = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($content)) {
        throw "Configuration file is empty: $Path"
    }

    try {
        $obj = $content | ConvertFrom-Json
    }
    catch {
        throw "Invalid JSON in configuration file: $Path. Error: $($_.Exception.Message)"
    }

    return $obj
}

function Merge-LsdrConfig {
    <#
    .SYNOPSIS
        Deep-merges user configuration over default configuration.
    .PARAMETER Default
        The default configuration object.
    .PARAMETER Override
        The user override configuration object.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$Default,

        [AllowNull()]
        [PSCustomObject]$Override
    )

    if ($null -eq $Override) {
        return $Default
    }

    $merged = $Default.PSObject.Copy()

    foreach ($prop in $Override.PSObject.Properties) {
        $name = $prop.Name
        $value = $prop.Value

        if ($value -is [PSCustomObject] -and
            ($merged.PSObject.Properties.Name -contains $name) -and
            ($merged.$name -is [PSCustomObject])) {
            # Recursive merge for nested objects
            $merged.$name = Merge-LsdrConfig -Default $merged.$name -Override $value
        }
        else {
            # Scalar or array: override completely
            if ($merged.PSObject.Properties.Name -contains $name) {
                $merged.$name = $value
            }
            else {
                $merged | Add-Member -NotePropertyName $name -NotePropertyValue $value -Force
            }
        }
    }

    return $merged
}

function Test-LsdrConfig {
    <#
    .SYNOPSIS
        Validates a merged configuration object.
    .OUTPUTS
        PSCustomObject with IsValid and Errors.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Config
    )

    $errors = [System.Collections.Generic.List[string]]::new()

    if ($null -eq $Config) {
        $errors.Add('Configuration is null')
        return [PSCustomObject]@{ IsValid = $false; Errors = $errors.ToArray() }
    }

    # Required top-level sections
    $requiredSections = @('schemaVersion', 'runtime', 'paths', 'profiles', 'thresholds', 'network', 'privacy', 'retention', 'remediation', 'reports', 'developer')
    foreach ($section in $requiredSections) {
        # Indexer access, not `.PSObject.Properties.Name -contains` - the
        # latter throws under Set-StrictMode when the object has zero
        # properties, which is exactly the malformed input this validator
        # exists to reject gracefully rather than crash on.
        if ($null -eq $Config.PSObject.Properties[$section]) {
            $errors.Add("Missing required configuration section: $section")
        }
    }

    if ($errors.Count -gt 0) {
        return [PSCustomObject]@{ IsValid = $false; Errors = $errors.ToArray() }
    }

    # Validate schema version
    if ($Config.schemaVersion -ne '1.0') {
        $errors.Add("Unsupported schemaVersion: '$($Config.schemaVersion)'. Expected '1.0'.")
    }

    # Validate runtime.mode
    if ($Config.runtime.defaultMode -notin @('ReadOnly', 'Operator', 'Developer')) {
        $errors.Add("Invalid runtime.defaultMode: '$($Config.runtime.defaultMode)'")
    }

    # Validate maxResultBytes is positive
    if ($Config.runtime.maxResultBytes -le 0) {
        $errors.Add("runtime.maxResultBytes must be positive")
    }

    # Validate remediation allowed services is array
    if ($Config.remediation.allowedServices -isnot [System.Array]) {
        $errors.Add("remediation.allowedServices must be an array")
    }

    return [PSCustomObject]@{ IsValid = ($errors.Count -eq 0); Errors = $errors.ToArray() }
}

function Get-LsdrEffectiveConfig {
    <#
    .SYNOPSIS
        Loads, merges, validates, and returns the effective configuration.
    .PARAMETER DataRoot
        The data root directory for user config lookup.
    .PARAMETER ConfigOverride
        Optional inline configuration overrides.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [string]$DataRoot = $null,

        [PSCustomObject]$ConfigOverride = $null
    )

    # Load default
    $defaultPath = Get-LsdrDefaultConfigPath
    $defaultConfig = Read-LsdrJsonFile -Path $defaultPath

    # Load user config if exists
    $userConfig = $null
    if ($DataRoot) {
        $userPath = Get-LsdrUserConfigPath -DataRoot $DataRoot
        if (Test-Path -LiteralPath $userPath) {
            $userConfig = Read-LsdrJsonFile -Path $userPath
        }
    }

    # Merge: default <- user <- inline override
    $effective = Merge-LsdrConfig -Default $defaultConfig -Override $userConfig
    if ($null -ne $ConfigOverride) {
        $effective = Merge-LsdrConfig -Default $effective -Override $ConfigOverride
    }

    # Validate
    $validation = Test-LsdrConfig -Config $effective
    if (-not $validation.IsValid) {
        throw "Configuration validation failed: $($validation.Errors -join '; ')"
    }

    return $effective
}

function Get-LsdrConfigHash {
    <#
    .SYNOPSIS
        Computes a SHA-256 hash of the effective configuration for audit purposes.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$Config
    )

    $json = $Config | ConvertTo-Json -Depth 20 -Compress
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $hash = $sha.ComputeHash($bytes)
    $sha.Dispose()
    return [BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant()
}

Export-ModuleMember -Function @(
    'Get-LsdrDefaultConfigPath'
    'Get-LsdrUserConfigPath'
    'Read-LsdrJsonFile'
    'Merge-LsdrConfig'
    'Test-LsdrConfig'
    'Get-LsdrEffectiveConfig'
    'Get-LsdrConfigHash'
)
