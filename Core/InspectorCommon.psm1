#requires -Version 5.1
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'Security.psm1') -ErrorAction Stop
$script:WIRoot=Split-Path $PSScriptRoot -Parent
$script:WIConfig=$null
function Get-WIProperty {
    param([AllowNull()]$Object, [Parameter(Mandatory = $true)][string]$Name, [AllowNull()]$Default = $null)
    if ($null -eq $Object) { return $Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $Default
    }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -ne $property) { return $property.Value }
    return $Default
}

function Test-WIWindows {
    return [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
}

function Test-WIAdministrator {
    if (-not (Test-WIWindows)) { return $false }
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $principal = New-Object Security.Principal.WindowsPrincipal($identity)
            return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        } finally { $identity.Dispose() }
    } catch { return $false }
}

function Get-WIHash {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][AllowEmptyString()][string]$Text)
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
        return ([BitConverter]::ToString($algorithm.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant()
    } finally { $algorithm.Dispose() }
}

function Resolve-WICommand {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$CommandLine, [AllowNull()][string]$WorkingDirectory, [AllowNull()][hashtable]$PathCache = $null)
    $result = [ordered]@{ Executable = $null; Arguments = ''; Exists = $null; Resolution = 'Unknown' }
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { $result.Resolution = 'Empty'; return [pscustomobject]$result }
    $command = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
    if ($command.StartsWith('"')) {
        $match = [regex]::Match($command, '^"(?<exe>[^"]+)"\s*(?<args>.*)$', [Text.RegularExpressions.RegexOptions]::Singleline)
        if (-not $match.Success) { $result.Resolution = 'Malformed'; return [pscustomobject]$result }
        $executable = $match.Groups['exe'].Value
        $result.Arguments = $match.Groups['args'].Value
    } else {
        $match = [regex]::Match($command, '^(?<exe>\S+)(?:\s+(?<args>.*))?$', [Text.RegularExpressions.RegexOptions]::Singleline)
        if (-not $match.Success) { return [pscustomobject]$result }
        $executable = $match.Groups['exe'].Value
        $result.Arguments = $match.Groups['args'].Value
        # Windows permits ambiguous unquoted paths with spaces. Do not guess their target.
        if ($command -match '^(?:[A-Za-z]:\\|\\\\)' -and $command -match '\s' -and
            $executable -notmatch '(?i)\.(exe|com|bat|cmd|ps1|vbs|js|lnk)$') {
            $result.Resolution = 'AmbiguousUnquotedPath'
            return [pscustomobject]$result
        }
    }
    if ($executable.StartsWith('\??\')) { $executable = $executable.Substring(4) }
    if ($executable -match '(?i)^\\SystemRoot\\' -and $env:SystemRoot) {
        $executable = $env:SystemRoot + $executable.Substring(11)
    }
    $result.Executable = $executable
    if ($executable -match '%[^%]+%' -or $executable -match '^\$') { return [pscustomobject]$result }
    # Never probe UNC/device paths: inspection must not trigger remote authentication.
    if ($executable -match '^[\\/]{2}') { $result.Resolution = 'RemotePathNotProbed'; return [pscustomobject]$result }
    $isAbsolute = $executable -match '^[A-Za-z]:[\\/]' -or (-not (Test-WIWindows) -and $executable.StartsWith('/'))
    if (-not $isAbsolute -and -not [string]::IsNullOrWhiteSpace($WorkingDirectory) -and
        $WorkingDirectory -notmatch '^\\\\' -and $executable -match '[\\/]') {
        try { $executable = [IO.Path]::GetFullPath((Join-Path $WorkingDirectory $executable)); $isAbsolute = $true } catch { Write-Verbose 'The candidate path could not be resolved.' }
    }
    if ($isAbsolute) {
        $result.Executable = $executable
        # A Windows path is not missing just because a Linux test host cannot resolve it.
        if (-not (Test-WIWindows) -and $executable -match '^[A-Za-z]:') { return [pscustomobject]$result }
        if ($null -ne $PathCache -and $PathCache.ContainsKey($executable)) {
            $cached = $PathCache[$executable]
            $result.Exists = $cached.Exists
            $result.Resolution = $cached.Resolution
            return [pscustomobject]$result
        }
        try {
            $null = Assert-WILocalReadPath -Path $executable -AllowMissing
            $result.Exists = Test-Path -LiteralPath $executable -PathType Leaf -ErrorAction Stop
            $result.Resolution = 'AbsolutePath'
        } catch { $result.Resolution = 'Inaccessible' }
        if ($null -ne $PathCache) {
            $PathCache[$executable] = @{ Exists = $result.Exists; Resolution = $result.Resolution }
        }
    } elseif ($executable -notmatch '[\\/]') {
        $result.Resolution = 'BareCommandNotProbed'
    }
    return [pscustomobject]$result
}

function ConvertFrom-WIEncodedCommand {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$CommandLine)
    $result = [ordered]@{Found=$false;Success=$false;Text=$null;Error=$null}
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return [pscustomobject]$result }
    $switchMatch=[regex]::Match($CommandLine,'(?i)(?:^|\s)-(?:encodedcommand|enc|en|ec|e)(?=\s|$)')
    if (-not $switchMatch.Success) { return [pscustomobject]$result }
    $result.Found=$true
    if ($CommandLine.Length -gt 2097152) { $result.Error='Command exceeds the 2 MiB inspection limit.'; return [pscustomobject]$result }
    $remaining=$CommandLine.Substring($switchMatch.Index + $switchMatch.Length).TrimStart()
    $match=[regex]::Match($remaining,'^(?:"(?<value>[^"]*)"|(?<value>\S+))')
    if (-not $match.Success) { $result.Error='EncodedCommand has no value.'; return [pscustomobject]$result }
    try {
        $bytes=[Convert]::FromBase64String($match.Groups['value'].Value)
        if (($bytes.Length % 2) -ne 0) { throw 'The payload is not UTF-16LE.' }
        $encoding=New-Object Text.UnicodeEncoding($false,$false,$true)
        $result.Text=$encoding.GetString($bytes)
        $result.Success=$true
    } catch { $result.Error='Invalid Base64 or UTF-16LE content.' }
    return [pscustomobject]$result
}

function Get-WIConfig {
    if ($null -eq $script:WIConfig) {
        $configFile=Join-Path $script:WIRoot 'Config/inspector.json'
        $script:WIConfig=Get-Content -LiteralPath $configFile -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    }
    return $script:WIConfig
}

function Get-WIStateDirectory {
    # Merely reading this path does not create files. Writers initialize it themselves.
    if (Test-WIWindows) {
        $base=[Environment]::GetFolderPath('LocalApplicationData')
        if ([string]::IsNullOrWhiteSpace($base)) { throw 'The current user has no LocalApplicationData directory.' }
    } else { $base=[IO.Path]::GetTempPath() }
    return Join-Path $base 'WindowsInspector'
}

function Read-WIScript {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$Path)
    if ($Path -match '^[\\/]{2}') { throw 'Remote paths are not read by the inspector.' }
    $null=Assert-WILocalReadPath -Path $Path
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -or $item.Extension -notin @('.ps1','.psm1','.psd1','.cmd','.bat','.vbs','.js','.json','.xml','.config','.txt')) {
        throw 'Select a supported local text script or configuration file.'
    }
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse-point files are not read automatically.' }
    if ($item.Length -gt 1048576) { throw 'The file exceeds the 1 MiB preview limit.' }
    return Get-Content -LiteralPath $item.FullName -Raw -ErrorAction Stop
}

function Get-WIFileEvidence {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$Path)
    if ($Path -match '^[\\/]{2}') { throw 'Remote paths are not inspected.' }
    $null=Assert-WILocalReadPath -Path $Path
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer) { throw 'Select a file.' }
    $signature=$null
    if (Test-WIWindows) { $signature=Get-AuthenticodeSignature -LiteralPath $item.FullName -ErrorAction SilentlyContinue }
    $hash=Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256 -ErrorAction Stop
    [pscustomobject]@{
        Path=$item.FullName;Bytes=$item.Length;LastWriteTime=$item.LastWriteTimeUtc.ToString('o');SHA256=$hash.Hash
        SignatureStatus=if($signature){[string]$signature.Status}else{'Unavailable'}
        Signer=if($signature -and $signature.SignerCertificate){$signature.SignerCertificate.Subject}else{$null}
        Note='A valid signature identifies a signer; it does not establish that the program is safe or needed.'
    }
}

function Assert-WILocalReadPath {
    param([Parameter(Mandatory)][string]$Path, [switch]$AllowMissing)
    if (-not (Test-LsdrPathSafe -Path $Path -MustExist:(-not $AllowMissing))) {
        throw 'Choose a safe absolute local path without reparse points.'
    }
}

Export-ModuleMember -Function @('Get-WIProperty','Test-WIWindows','Test-WIAdministrator','Get-WIHash','Resolve-WICommand','ConvertFrom-WIEncodedCommand','Get-WIConfig','Get-WIStateDirectory','Read-WIScript','Get-WIFileEvidence','Get-WIScriptCandidates','Assert-WILocalReadPath')

function Read-WIJsonDocument {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path,[ValidateRange(1024,16777216)][int]$MaxBytes=16777216,[ValidateRange(4,64)][int]$MaxDepth=32)
    $null=Assert-WILocalReadPath -Path $Path
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -or $item.Length -gt $MaxBytes) { throw 'Input is not a bounded JSON file.' }
    $text=[IO.File]::ReadAllText($item.FullName,[Text.Encoding]::UTF8)
    $depth=0; $quoted=$false; $escaped=$false
    foreach($ch in $text.ToCharArray()) {
        if ($quoted) {
            if ($escaped) { $escaped=$false;continue }
            if ($ch -eq '\') { $escaped=$true;continue }
            if ($ch -eq '"') { $quoted=$false };continue
        }
        if ($ch -eq '"') { $quoted=$true;continue }
        if ($ch -eq '{' -or $ch -eq '[') { $depth++;if ($depth -gt $MaxDepth) { throw 'JSON depth budget exceeded.' } }
        elseif ($ch -eq '}' -or $ch -eq ']') { $depth-- }
    }
    if ($quoted -or $depth -ne 0) { throw 'Malformed JSON boundaries.' }
    $jsonOptions=@{ErrorAction='Stop'}
    if((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')){$jsonOptions.DateKind='String'}
    return ($text | ConvertFrom-Json @jsonOptions)
}
Export-ModuleMember -Function Read-WIJsonDocument
