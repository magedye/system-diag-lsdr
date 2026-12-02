#requires -Version 5.1
<#
.SYNOPSIS
    LSDR Security - Sensitive data masking and privacy controls.
.DESCRIPTION
    Provides masking functions for user names, machine names, IP addresses,
    and other sensitive data before storage or export.
#>
Set-StrictMode -Version Latest

function Protect-LsdrSensitiveString {
    <#
    .SYNOPSIS
        Masks a sensitive string value, preserving only a hint of the original.
    .PARAMETER Value
        The string to mask.
    .PARAMETER MaskChar
        Character to use for masking.
    .PARAMETER RevealChars
        Number of leading characters to reveal.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Value,

        [char]$MaskChar = '*',

        [ValidateRange(0, 4)]
        [int]$RevealChars = 2
    )

    if ([string]::IsNullOrEmpty($Value)) {
        return $Value
    }

    if ($Value.Length -le $RevealChars) {
        return [string]::new($MaskChar, $Value.Length)
    }

    $revealed = $Value.Substring(0, $RevealChars)
    $masked = [string]::new($MaskChar, $Value.Length - $RevealChars)
    return $revealed + $masked
}

function Protect-LsdrIpAddress {
    <#
    .SYNOPSIS
        Masks the last octets of an IPv4 address or last groups of IPv6.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$IpAddress
    )

    if ([string]::IsNullOrEmpty($IpAddress)) {
        return $IpAddress
    }

    # IPv4
    if ($IpAddress -match '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$') {
        $parts = $IpAddress.Split('.')
        return "$($parts[0]).$($parts[1]).*.*"
    }

    # IPv6 - mask last 4 groups
    if ($IpAddress -match ':') {
        $parts = $IpAddress.Split(':')
        if ($parts.Count -gt 4) {
            $visible = $parts[0..($parts.Count - 5)] -join ':'
            return "${visible}:****"
        }
        return '****'
    }

    return Protect-LsdrSensitiveString -Value $IpAddress
}

function Protect-LsdrObject {
    <#
    .SYNOPSIS
        Recursively masks sensitive fields in an object based on privacy configuration.
    .PARAMETER InputObject
        The object to mask.
    .PARAMETER PrivacyConfig
        Privacy configuration section.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$InputObject,

        [Parameter(Mandatory)]
        [PSCustomObject]$PrivacyConfig
    )

    if ($null -eq $InputObject) {
        return $null
    }

    $maskUserName = $false
    $maskMachineName = $false
    $maskIps = $false

    if ($PrivacyConfig.PSObject.Properties.Name -contains 'maskUserName') {
        $maskUserName = [bool]$PrivacyConfig.maskUserName
    }
    if ($PrivacyConfig.PSObject.Properties.Name -contains 'maskMachineName') {
        $maskMachineName = [bool]$PrivacyConfig.maskMachineName
    }
    if ($PrivacyConfig.PSObject.Properties.Name -contains 'maskIpAddressesInShareSafe') {
        $maskIps = [bool]$PrivacyConfig.maskIpAddressesInShareSafe
    }

    # Process based on type
    if ($InputObject -is [string]) {
        return $InputObject
    }

    if ($InputObject -is [System.Array] -or $InputObject -is [System.Collections.IList]) {
        $result = @()
        foreach ($item in $InputObject) {
            $result += Protect-LsdrObject -InputObject $item -PrivacyConfig $PrivacyConfig
        }
        return $result
    }

    if ($InputObject -is [PSCustomObject]) {
        $clone = $InputObject.PSObject.Copy()
        foreach ($prop in $clone.PSObject.Properties) {
            $name = $prop.Name.ToLowerInvariant()

            # Mask user-related fields
            if ($maskUserName -and ($name -match 'user|owner|account|sid')) {
                if ($prop.Value -is [string]) {
                    $clone.$($prop.Name) = Protect-LsdrSensitiveString -Value $prop.Value
                }
            }
            # Mask machine name fields
            elseif ($maskMachineName -and ($name -match 'machinename|computername|hostname')) {
                if ($prop.Value -is [string]) {
                    $clone.$($prop.Name) = Protect-LsdrSensitiveString -Value $prop.Value
                }
            }
            # Mask IP addresses
            elseif ($maskIps -and ($name -match 'ip|address|gateway|dns')) {
                if ($prop.Value -is [string] -and $prop.Value -match '[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}') {
                    $clone.$($prop.Name) = Protect-LsdrIpAddress -IpAddress $prop.Value
                }
            }
            # Recurse into nested objects
            elseif ($prop.Value -is [PSCustomObject] -or $prop.Value -is [System.Array]) {
                $clone.$($prop.Name) = Protect-LsdrObject -InputObject $prop.Value -PrivacyConfig $PrivacyConfig
            }
        }
        return $clone
    }

    return $InputObject
}

function Test-LsdrPathSafe {
    <#
    .SYNOPSIS
        Checks an absolute local path and its ancestors before accessing it.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [string]$ApprovedRoot,
        [switch]$MustExist
    )

    try {
        $windows = -not $PSVersionTable.ContainsKey('Platform') -or $PSVersionTable.Platform -eq 'Win32NT'
        if (-not [IO.Path]::IsPathRooted($Path) -or $Path -match '^[\\/]{2}|[\x00-\x1f"]') { return $false }
        if ($windows -and $Path -notmatch '^[A-Za-z]:[\\/][^:]*$') { return $false }
        $fullPath = [IO.Path]::GetFullPath($Path)
        $driveRoot = [IO.Path]::GetPathRoot($fullPath)
        $comparison = if ($windows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
        if ($ApprovedRoot) {
            $root = [IO.Path]::GetFullPath($ApprovedRoot).TrimEnd([char[]]@('\', '/'))
            $prefix = $root + [IO.Path]::DirectorySeparatorChar
            if (-not $fullPath.Equals($root, $comparison) -and -not $fullPath.StartsWith($prefix, $comparison)) { return $false }
        }
        if ($windows -and [IO.DriveInfo]::new($driveRoot).DriveType -eq [IO.DriveType]::Network) { return $false }

        $cursor = $driveRoot
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
        foreach ($segment in $fullPath.Substring($driveRoot.Length).Split([char[]]@('\', '/'), [StringSplitOptions]::RemoveEmptyEntries)) {
            $cursor = Join-Path $cursor $segment
            try {
                $item = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
            }
            catch {
                return (-not $MustExist -and $_.CategoryInfo.Category -eq [Management.Automation.ErrorCategory]::ObjectNotFound)
            }
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
        }
        return $true
    }
    catch {
        return $false
    }
}

function Test-LsdrProhibitedCommand {
    <#
    .SYNOPSIS
        Checks script content for prohibited commands.
    .PARAMETER Content
        Script content to check.
    .OUTPUTS
        PSCustomObject with IsClean and Violations.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$Content
    )

    $prohibited = @(
        'Invoke-Expression'
        'iex '
        '-EncodedCommand'
        'Set-ExecutionPolicy'
        'Enter-PSSession'
        'Invoke-Command'
        'New-PSSession'
        'Add-Type'
        'DllImport'
    )

    $violations = [System.Collections.Generic.List[string]]::new()

    foreach ($pattern in $prohibited) {
        if ($Content.IndexOf($pattern, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $violations.Add("Prohibited command detected: $pattern")
        }
    }

    return [PSCustomObject]@{
        IsClean    = ($violations.Count -eq 0)
        Violations = $violations.ToArray()
    }
}

Export-ModuleMember -Function @(
    'Protect-LsdrSensitiveString'
    'Protect-LsdrIpAddress'
    'Protect-LsdrObject'
    'Test-LsdrPathSafe'
    'Test-LsdrProhibitedCommand'
)
