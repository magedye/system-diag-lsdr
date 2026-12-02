#requires -Version 5.1
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'InspectorCommon.psm1') -DisableNameChecking
# Export files are sanitized by default. Backups needed for restore are handled separately.

$script:SensitiveFieldPattern = [regex]::new('(?i)(password|passwd|secret|credential|token|api.?key)')
$script:OmittedFields = [Collections.Generic.HashSet[string]]::new([string[]]@(
    'CommandLine', 'ParentCommandLine', 'CommandPattern', 'Arguments', 'ValueData',
    'UninstallString', 'QuietUninstallString', 'SafePreview', 'SafeDecodedPreview',
    'DecodedCommand', 'DecodedText', 'DecodeError', 'ScriptContent', 'ScriptText',
    'RawCommand', 'RawXml', 'sourceQuery', 'Filter', 'Xml', 'Text', 'Body', 'Details',
    'Authorization', 'ProxyAuthorization', 'Cookie', 'SetCookie'
), [StringComparer]::OrdinalIgnoreCase)

function Protect-WIText {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text)
    return Protect-WIString $Text
}

function Protect-WIString ($Text) {
    if ($null -eq $Text) { return $null }
    # Existing patterns require punctuation/whitespace or a longer opaque token.
    # Short scalar labels and empty optional fields need no pattern replacements.
    if ($Text.Length -le 16 -and $Text -cmatch '^[A-Za-z0-9]*$') { return $Text }
    $value = $Text
    # Remove terminal escape sequences and control bytes from externally supplied names.
    $value = [regex]::Replace($value, '\x1B(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|$))', '')
    $value = [regex]::Replace($value, '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', '')
    # Opaque script payloads can contain arbitrarily named secrets; never preserve them.
    $value = [regex]::Replace($value, '(?i)(-(?:encodedcommand|enc|en|ec|e)\s+)(?:"[^"]*"|''[^'']*''|\S+)', '$1[REDACTED-ENCODED-COMMAND]')
    $value = [regex]::Replace($value, '(?i)([a-z][a-z0-9+.-]*://)[^\s/@:]+:[^\s/@]+@', '$1[REDACTED]@')
    $value = [regex]::Replace($value, '(?i)(\bAuthorization\s*:\s*(?:Bearer|Basic)\s+)[^\s,;]+', '$1[REDACTED]')
    $value = [regex]::Replace($value, '(?i)(\bBearer\s+)[A-Za-z0-9_./+=-]+', '$1[REDACTED]')
    $secretNames = '(?:password|passwd|pwd|passphrase|secret|client[-_]?secret|api[-_]?key|access[-_]?token|refresh[-_]?token|id[-_]?token|token|connectionstring|connection[-_]?string|credential|sas[-_]?token)'
    $pattern = '(?i)((?<![A-Za-z0-9_])(?:--?|\$env:|\$)?' + $secretNames + '\b["'']?\s*(?:=|:|\s)\s*)(?:"[^"]*"|''[^'']*''|[^\s;,}&]+)'
    $value = [regex]::Replace($value, $pattern, '$1[REDACTED]')
    # Common query secrets including Azure/S3 signature parameters.
    $value = [regex]::Replace($value, '(?i)([?&](?:sig|signature|key|code|token|x-amz-signature|x-amz-credential|x-goog-signature|access_token)=)[^&\s]+', '$1[REDACTED]')
    $value = [regex]::Replace($value, '\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|AKIA[A-Z0-9]{16})\b', '[REDACTED-TOKEN]')
    $value = [regex]::Replace($value, '\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b', '[REDACTED-JWT]')
    $value = [regex]::Replace($value, '(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/])', '[REDACTED-OPAQUE-PAYLOAD]')
    return $value
}

function Protect-WIObject {
    [CmdletBinding()]
    param([AllowNull()][object]$InputObject, [int]$Depth = 0)
    return ,(Protect-WIValue $InputObject $Depth)
}

function Protect-WIValue ($Value, [int]$Depth) {
    if ($Depth -gt 24) { return '[OMITTED: depth limit]' }
    if ($null -eq $Value) { return $null }
    if ($Value -is [string]) { return Protect-WIString $Value }
    if ($Value -is [datetime] -or $Value -is [DateTimeOffset]) { return $Value.ToString('o') }
    if ($Value -is [ValueType]) { return $Value }

    $nextDepth = $Depth + 1
    $dictionary = $Value -is [System.Collections.IDictionary]
    if (-not $dictionary -and $Value -is [System.Collections.IEnumerable]) {
        $items = [Collections.Generic.List[object]]::new()
        foreach ($item in $Value) { $items.Add((Protect-WIValue $item $nextDepth)) }
        return ,$items.ToArray()
    }

    $safe = [ordered]@{}
    $properties = if ($dictionary) { $Value.Keys } else { $Value.PSObject.Properties }
    foreach ($property in $properties) {
        if ($dictionary) { $name = [string]$property }
        else {
            if ($property.MemberType -notin @('NoteProperty', 'Property', 'AliasProperty', 'ScriptProperty')) { continue }
            $name = $property.Name
        }
        if ($script:OmittedFields.Contains($name) -or $script:SensitiveFieldPattern.IsMatch($name) -or
            ($name -eq 'Message' -and [string](Get-WIProperty $Value Kind '') -match 'Event|History')) {
            $safe[$name] = '[OMITTED FROM EXPORT]'
        }
        elseif ($dictionary) {
            $safe[$name] = Protect-WIValue $Value[$property] $nextDepth
        }
        else {
            try { $safe[$name] = Protect-WIValue $property.Value $nextDepth }
            catch { $safe[$name] = '[UNAVAILABLE]' }
        }
    }
    return [pscustomobject]$safe
}

Export-ModuleMember -Function @('Protect-WIText','Protect-WIObject')
