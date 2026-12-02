#requires -Version 5.1
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'InspectorCommon.psm1') -DisableNameChecking
# Export files are sanitized by default. Backups needed for restore are handled separately.

$script:SensitiveFieldPattern = [regex]::new('(?i)(password|passwd|pwd|passphrase|secret|credential|token|api.?key)', [Text.RegularExpressions.RegexOptions]::Compiled)
$script:OmittedFields = [Collections.Generic.HashSet[string]]::new([string[]]@(
    'CommandLine', 'ParentCommandLine', 'CommandPattern', 'Arguments', 'ValueData',
    'UninstallString', 'QuietUninstallString', 'SafePreview', 'SafeDecodedPreview',
    'DecodedCommand', 'DecodedText', 'DecodeError', 'ScriptContent', 'ScriptText',
    'RawCommand', 'RawXml', 'sourceQuery', 'Filter', 'Xml', 'Text', 'Body', 'Details',
    'Authorization', 'ProxyAuthorization', 'Cookie', 'SetCookie'
), [StringComparer]::OrdinalIgnoreCase)

$script:ControlTriggerRegex = [regex]::new('[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', [Text.RegularExpressions.RegexOptions]::Compiled)
$script:AnsiRegex = [regex]::new('\x1B(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|$))', [Text.RegularExpressions.RegexOptions]::Compiled)
$script:ControlStripRegex = [regex]::new('[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', [Text.RegularExpressions.RegexOptions]::Compiled)

$script:SecretNamesPattern = '(?:password|passwd|pwd|passphrase|secret|client[-_]?secret|api[-_]?key|access[-_]?token|refresh[-_]?token|id[-_]?token|token|connectionstring|connection[-_]?string|credential|sas[-_]?token)'
$script:SecretTriggerRegex = [regex]::new(
    ('(?:-(?:encodedcommand|enc|en|ec|e)\s|://|\bAuthorization\s*:|\bBearer\s+|' + $script:SecretNamesPattern + '\b|[?&](?:sig|signature|key|code|token|x-amz-signature|x-amz-credential|x-goog-signature|access_token)=|\b(?:sk-|gh[pousr]_|github_pat_|AKIA|eyJ)|[A-Za-z0-9+/]{80,})'),
    [Text.RegularExpressions.RegexOptions]::Compiled -bor [Text.RegularExpressions.RegexOptions]::IgnoreCase
)
$script:EncodedCommandRegex = [regex]::new('(-(?>encodedcommand|enc|en|ec|e)\s+)(?:"[^"]*"|''[^'']*''|\S+)', [Text.RegularExpressions.RegexOptions]::Compiled -bor [Text.RegularExpressions.RegexOptions]::IgnoreCase)
$script:UriCredsRegex = [regex]::new('([a-z][a-z0-9+.-]*://)[^\s/@:]+:[^\s/@]+@', [Text.RegularExpressions.RegexOptions]::Compiled -bor [Text.RegularExpressions.RegexOptions]::IgnoreCase)
$script:AuthHeaderRegex = [regex]::new('(\bAuthorization\s*:\s*(?:Bearer|Basic)\s+)[^\s,;]+', [Text.RegularExpressions.RegexOptions]::Compiled -bor [Text.RegularExpressions.RegexOptions]::IgnoreCase)
$script:BearerRegex = [regex]::new('(\bBearer\s+)[A-Za-z0-9_./+=-]+', [Text.RegularExpressions.RegexOptions]::Compiled -bor [Text.RegularExpressions.RegexOptions]::IgnoreCase)
$script:NamedSecretRegex = [regex]::new(('((?<![A-Za-z0-9_])(?:--?|\$env:|\$)?' + $script:SecretNamesPattern + '\b["'']?\s*(?:=|:|\s)\s*)(?:"[^"]*"|''[^'']*''|[^\s;,}&]+)'), [Text.RegularExpressions.RegexOptions]::Compiled -bor [Text.RegularExpressions.RegexOptions]::IgnoreCase)
$script:QuerySecretRegex = [regex]::new('([?&](?:sig|signature|key|code|token|x-amz-signature|x-amz-credential|x-goog-signature|access_token)=)[^&\s]+', [Text.RegularExpressions.RegexOptions]::Compiled -bor [Text.RegularExpressions.RegexOptions]::IgnoreCase)
$script:TokenPrefixRegex = [regex]::new('\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|AKIA[A-Z0-9]{16})\b', [Text.RegularExpressions.RegexOptions]::Compiled)
$script:JwtRegex = [regex]::new('\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b', [Text.RegularExpressions.RegexOptions]::Compiled)
$script:OpaqueBase64Regex = [regex]::new('(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/])', [Text.RegularExpressions.RegexOptions]::Compiled)

function Protect-WIText {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text)
    return Protect-WIString $Text
}

function Protect-WIString ($Text) {
    if ($null -eq $Text -or $Text.Length -eq 0) { return $Text }
    $value = $Text
    if ($script:ControlTriggerRegex.IsMatch($value)) {
        # Remove terminal escape sequences and control bytes from externally supplied names.
        $value = $script:AnsiRegex.Replace($value, '')
        $value = $script:ControlStripRegex.Replace($value, '')
    }
    if (-not $script:SecretTriggerRegex.IsMatch($value)) {
        return $value
    }
    # Opaque script payloads can contain arbitrarily named secrets; never preserve them.
    $value = $script:EncodedCommandRegex.Replace($value, '$1[REDACTED-ENCODED-COMMAND]')
    $value = $script:UriCredsRegex.Replace($value, '$1[REDACTED]@')
    $value = $script:AuthHeaderRegex.Replace($value, '$1[REDACTED]')
    $value = $script:BearerRegex.Replace($value, '$1[REDACTED]')
    $value = $script:NamedSecretRegex.Replace($value, '$1[REDACTED]')
    # Common query secrets including Azure/S3 signature parameters.
    $value = $script:QuerySecretRegex.Replace($value, '$1[REDACTED]')
    $value = $script:TokenPrefixRegex.Replace($value, '[REDACTED-TOKEN]')
    $value = $script:JwtRegex.Replace($value, '[REDACTED-JWT]')
    $value = $script:OpaqueBase64Regex.Replace($value, '[REDACTED-OPAQUE-PAYLOAD]')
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
    if ($dictionary) {
        $kindVal = if ($Value.Contains('Kind')) { [string]$Value['Kind'] } else { '' }
        $isEventKind = $kindVal -match 'Event|History'
        foreach ($key in $Value.Keys) {
            $name = [string]$key
            if ($script:OmittedFields.Contains($name) -or $script:SensitiveFieldPattern.IsMatch($name) -or ($isEventKind -and $name -eq 'Message')) {
                $safe[$name] = '[OMITTED FROM EXPORT]'
            } else {
                $safe[$name] = Protect-WIValue $Value[$key] $nextDepth
            }
        }
        return [pscustomobject]$safe
    }

    $kindProp = $Value.PSObject.Properties['Kind']
    $isEventObj = ($null -ne $kindProp -and ([string]$kindProp.Value) -match 'Event|History')
    foreach ($property in $Value.PSObject.Properties) {
        $mt = $property.MemberType
        if ($mt -ne [Management.Automation.PSMemberTypes]::NoteProperty -and
            $mt -ne [Management.Automation.PSMemberTypes]::Property -and
            $mt -ne [Management.Automation.PSMemberTypes]::AliasProperty -and
            $mt -ne [Management.Automation.PSMemberTypes]::ScriptProperty) { continue }
        $name = $property.Name
        if ($script:OmittedFields.Contains($name) -or $script:SensitiveFieldPattern.IsMatch($name) -or ($isEventObj -and $name -eq 'Message')) {
            $safe[$name] = '[OMITTED FROM EXPORT]'
        } else {
            try { $safe[$name] = Protect-WIValue $property.Value $nextDepth }
            catch { $safe[$name] = '[UNAVAILABLE]' }
        }
    }
    return [pscustomobject]$safe
}

Export-ModuleMember -Function @('Protect-WIText','Protect-WIObject')
