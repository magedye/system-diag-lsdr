#requires -Version 5.1
<#
.SYNOPSIS
    LSDR ModuleRegistry - Module discovery and manifest validation.
.DESCRIPTION
    Discovers module.json manifests without executing module code, validates
    them against the schema, and provides the trusted module inventory.
#>
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'Security.psm1') -ErrorAction Stop

function Get-LsdrModuleBasePath {
    <#
    .SYNOPSIS
        Returns the base path for diagnostic or remediation modules.
    .PARAMETER Kind
        Module kind: Diagnostic or Remediation.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Diagnostic', 'Remediation')]
        [string]$Kind
    )

    $root = Split-Path $PSScriptRoot -Parent
    if ($Kind -eq 'Diagnostic') {
        return Join-Path $root 'Modules\Diagnostics'
    }
    return Join-Path $root 'Modules\Remediations'
}

function Get-LsdrTrustedModulesPath {
    <#
    .SYNOPSIS
        Returns the path to the trusted modules registry file.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    return Join-Path $PSScriptRoot 'TrustedModules.psd1'
}

function Read-LsdrTrustedModulesData {
    <#
    .SYNOPSIS
        Parses the trusted registry as constant PSD1 data without execution.
    .DESCRIPTION
        Uses the PowerShell AST SafeGetValue API so the registry is never
        dot-sourced or evaluated as arbitrary code. This is reliable in both
        Windows PowerShell 5.1 and PowerShell 7 module scopes.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    $trustPath = Get-LsdrTrustedModulesPath
    if (-not (Test-LsdrPathSafe -Path $trustPath -MustExist)) { throw 'The trusted module registry path is unsafe.' }
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile(
        $trustPath,
        [ref]$tokens,
        [ref]$parseErrors
    )
    if ($parseErrors.Count -gt 0) {
        throw "Trusted module registry contains parse errors: $($parseErrors.Message -join '; ')"
    }

    $statements = @($ast.EndBlock.Statements)
    if ($statements.Count -ne 1 -or $statements[0].PipelineElements.Count -ne 1) {
        throw 'Trusted module registry must contain exactly one constant hashtable.'
    }

    $expression = $statements[0].PipelineElements[0].Expression
    if ($expression -isnot [System.Management.Automation.Language.HashtableAst]) {
        throw 'Trusted module registry root must be a constant hashtable.'
    }

    try {
        $trustData = $expression.SafeGetValue()
    }
    catch {
        throw "Trusted module registry contains non-constant or unsafe content: $($_.Exception.Message)"
    }
    if ($trustData -isnot [hashtable]) {
        throw 'Trusted module registry did not resolve to a hashtable.'
    }

    return $trustData
}

function Get-LsdrTrustedModuleIds {
    <#
    .SYNOPSIS
        Returns the trusted module ID allowlist for a module kind.
    .PARAMETER Kind
        Module kind: Diagnostic or Remediation.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Diagnostic', 'Remediation')]
        [string]$Kind
    )

    $trustData = Read-LsdrTrustedModulesData

    if ($Kind -eq 'Diagnostic') {
        return @($trustData.TrustedDiagnosticModules)
    }
    return @($trustData.TrustedRemediationModules)
}

function Test-LsdrModuleTrusted {
    <#
    .SYNOPSIS
        Determines whether a module ID is in the trusted allowlist for its kind.
    .PARAMETER ModuleId
        The module or remediation ID.
    .PARAMETER Kind
        Module kind: Diagnostic or Remediation.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [string]$ModuleId,

        [Parameter(Mandatory)]
        [ValidateSet('Diagnostic', 'Remediation')]
        [string]$Kind
    )

    $trusted = Get-LsdrTrustedModuleIds -Kind $Kind
    return ($trusted -contains $ModuleId)
}

function Test-LsdrLegacyPath {
    <#
    .SYNOPSIS
        Returns true if a path is under the Legacy directory (must be rejected).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    $root = Split-Path $PSScriptRoot -Parent
    $legacyPath = Join-Path $root 'Legacy'
    $fullPath = [System.IO.Path]::GetFullPath($Path)
    $fullLegacy = [System.IO.Path]::GetFullPath($legacyPath)

    return $fullPath.StartsWith($fullLegacy, [System.StringComparison]::OrdinalIgnoreCase)
}

function Test-LsdrModuleManifest {
    <#
    .SYNOPSIS
        Validates a module manifest object against required fields.
    .PARAMETER Manifest
        The manifest object to validate.
    .PARAMETER Kind
        Expected module kind.
    .OUTPUTS
        PSCustomObject with IsValid and Errors.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Manifest,

        [ValidateSet('Diagnostic', 'Remediation')]
        [string]$Kind = 'Diagnostic'
    )

    $errors = [System.Collections.Generic.List[string]]::new()

    if ($null -eq $Manifest) {
        $errors.Add('Manifest is null')
        return [PSCustomObject]@{ IsValid = $false; Errors = $errors.ToArray() }
    }

    if ($Kind -eq 'Diagnostic') {
        $requiredFields = @(
            'schemaVersion', 'moduleId', 'displayName', 'version', 'kind',
            'category', 'description', 'entryPoint', 'minimumPowerShell',
            'supportedPlatforms', 'requiresAdmin', 'requiresInternet',
            'timeoutSeconds', 'estimatedDurationSeconds', 'retryPolicy',
            'dataSensitivity', 'publisher', 'license'
        )
    }
    else {
        $requiredFields = @(
            'schemaVersion', 'remediationId', 'displayName', 'version', 'kind',
            'description', 'riskLevel', 'requiresAdmin', 'simulationMode',
            'reversibility', 'entryPoint', 'verificationEntryPoint',
            'applicableFindingRuleIds', 'preconditions', 'declaredChanges',
            'estimatedDurationSeconds', 'requiresRestart', 'timeoutSeconds',
            'dataSensitivity', 'publisher', 'license'
        )
    }

    foreach ($field in $requiredFields) {
        # Indexer access, not `.PSObject.Properties.Name -contains` - the
        # latter throws under Set-StrictMode when the manifest has zero
        # properties (e.g. a corrupted/truncated module.json), which is
        # exactly the malformed input this validator exists to reject
        # gracefully rather than crash on.
        if ($null -eq $Manifest.PSObject.Properties[$field]) {
            $errors.Add("Missing required field: $field")
        }
    }

    if ($errors.Count -gt 0) {
        return [PSCustomObject]@{ IsValid = $false; Errors = $errors.ToArray() }
    }

    # Validate schema version
    if ($Manifest.schemaVersion -ne '1.0') {
        $errors.Add("Unsupported schemaVersion: '$($Manifest.schemaVersion)'")
    }

    # Validate kind matches
    if ($Manifest.kind -ne $Kind) {
        $errors.Add("Kind mismatch: expected '$Kind', got '$($Manifest.kind)'")
    }

    # Validate ID pattern
    if ($Kind -eq 'Diagnostic') {
        if ($Manifest.moduleId -notmatch '^LSDR\.DIAG\.[A-Za-z0-9]+$') {
            $errors.Add("Invalid moduleId pattern: '$($Manifest.moduleId)'")
        }
    }
    else {
        if ($Manifest.remediationId -notmatch '^LSDR\.REM\.[A-Za-z0-9]+$') {
            $errors.Add("Invalid remediationId pattern: '$($Manifest.remediationId)'")
        }
    }

    if ($Kind -eq 'Remediation' -and $null -ne $Manifest.PSObject.Properties['enabled'] -and
        $Manifest.enabled -isnot [bool]) {
        $errors.Add('Remediation enabled must be a JSON boolean.')
    }

    # Validate timeout (diagnostics cap at 600s per module-manifest.schema.json;
    # remediations may run up to 7200s per remediation-manifest.schema.json)
    $maxTimeoutSeconds = if ($Kind -eq 'Diagnostic') { 600 } else { 7200 }
    if ($Manifest.timeoutSeconds -lt 5 -or $Manifest.timeoutSeconds -gt $maxTimeoutSeconds) {
        $errors.Add("timeoutSeconds out of range [5,$maxTimeoutSeconds]: $($Manifest.timeoutSeconds)")
    }

    return [PSCustomObject]@{ IsValid = ($errors.Count -eq 0); Errors = $errors.ToArray() }
}

function Get-LsdrModuleRegistry {
    <#
    .SYNOPSIS
        Discovers and validates all module manifests without executing module code.
    .PARAMETER Kind
        Filter by kind. Default returns all.
    .OUTPUTS
        Array of module registration objects.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [ValidateSet('Diagnostic', 'Remediation', 'All')]
        [string]$Kind = 'All',

        [string]$RequestedModuleId
    )

    $registry = [System.Collections.Generic.List[object]]::new()
    $kinds = if ($Kind -eq 'All') { @('Diagnostic', 'Remediation') } else { @($Kind) }

    foreach ($moduleKind in $kinds) {
        $basePath = Get-LsdrModuleBasePath -Kind $moduleKind
        if (-not (Test-LsdrPathSafe -Path $basePath -MustExist)) {
            continue
        }

        # Discover module directories
        $trustedIds = Get-LsdrTrustedModuleIds -Kind $moduleKind
        $folders = @{}
        foreach ($id in $trustedIds) { if (-not $RequestedModuleId -or $id -eq $RequestedModuleId) { $folders[($id -split '\.')[-1]] = $id } }
        $moduleDirs = Get-ChildItem -LiteralPath $basePath -Directory -ErrorAction Stop |
            Where-Object { $folders.ContainsKey($_.Name) -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }

        foreach ($dir in $moduleDirs) {
            # Reject Legacy paths (safety check)
            if (Test-LsdrLegacyPath -Path $dir.FullName) {
                Write-Warning "Rejected module path under Legacy: $($dir.FullName)"
                continue
            }

            $manifestPath = Join-Path $dir.FullName 'module.json'
            if (-not (Test-LsdrPathSafe -Path $manifestPath -ApprovedRoot $basePath -MustExist)) {
                continue
            }

            try {
                $manifestFile = Get-Item -LiteralPath $manifestPath -ErrorAction Stop
                if ($manifestFile.PSIsContainer -or $manifestFile.Length -gt 131072) { throw 'Manifest is not a bounded JSON file.' }
                $content = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 -ErrorAction Stop
                $manifest = $content | ConvertFrom-Json
            }
            catch {
                Write-Warning "Failed to parse manifest: $manifestPath - $($_.Exception.Message)"
                continue
            }

            $validation = Test-LsdrModuleManifest -Manifest $manifest -Kind $moduleKind
            if (-not $validation.IsValid) {
                Write-Warning "Invalid manifest: $manifestPath - $($validation.Errors -join '; ')"
                continue
            }

            $moduleId = if ($moduleKind -eq 'Diagnostic') { $manifest.moduleId } else { $manifest.remediationId }
            if ($moduleId -ne $folders[$dir.Name] -or $manifest.entryPoint -ne 'Invoke.ps1') {
                Write-Warning "Module identity or entry point does not match its installed package: $($dir.Name)"
                continue
            }
            $entryPointPath = Join-Path $dir.FullName 'Invoke.ps1'
            if (-not (Test-LsdrPathSafe -Path $entryPointPath -ApprovedRoot $basePath -MustExist) -or
                -not (Test-Path -LiteralPath $entryPointPath -PathType Leaf)) {
                Write-Warning "Module entry point is missing or unsafe: $($dir.Name)"
                continue
            }
            if ($moduleKind -eq 'Remediation') {
                $verifyPath = Join-Path $dir.FullName 'Verify.ps1'
                if ($manifest.verificationEntryPoint -ne 'Verify.ps1' -or
                    -not (Test-LsdrPathSafe -Path $verifyPath -ApprovedRoot $basePath -MustExist) -or
                    -not (Test-Path -LiteralPath $verifyPath -PathType Leaf)) {
                    Write-Warning "Remediation verification entry point is missing or unsafe: $($dir.Name)"
                    continue
                }
            }

            $registry.Add([PSCustomObject]@{
                    ModuleId     = $moduleId
                    Kind         = $moduleKind
                    DisplayName  = $manifest.displayName
                    Version      = $manifest.version
                    Category     = if ($moduleKind -eq 'Diagnostic') { $manifest.category } else { 'Remediation' }
                    Manifest     = $manifest
                    ManifestPath = $manifestPath
                    Directory    = $dir.FullName
                    EntryPoint   = $entryPointPath
                    Timeout      = $manifest.timeoutSeconds
                    RequiresAdmin = $manifest.requiresAdmin
                    IsTrusted    = $true
                })
        }
    }

    # The leading comma prevents Windows PowerShell 5.1 from unrolling a
    # single-element array to a scalar, which breaks `.Count` under StrictMode.
    return ,$registry.ToArray()
}

function Get-LsdrModuleById {
    <#
    .SYNOPSIS
        Retrieves a specific module from the registry by ID.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [string]$ModuleId
    )

    $kind = if ($ModuleId -like 'LSDR.DIAG.*') { 'Diagnostic' } elseif ($ModuleId -like 'LSDR.REM.*') { 'Remediation' } else { 'All' }
    $registry = Get-LsdrModuleRegistry -Kind $kind -RequestedModuleId $ModuleId
    $matches = @($registry | Where-Object { $_.ModuleId -eq $ModuleId })

    if ($matches.Count -ne 1) {
        throw "Module not found in registry: $ModuleId"
    }

    return $matches[0]
}

function Get-LsdrTrustedRegistryHash {
    <#
    .SYNOPSIS
        Computes a hash of the trusted module registry for audit.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $registry = Get-LsdrModuleRegistry
    $ids = ($registry | ForEach-Object { "$($_.ModuleId):$($_.Version)" }) -join '|'
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($ids)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $hash = $sha.ComputeHash($bytes)
    $sha.Dispose()
    return [BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant()
}

Export-ModuleMember -Function @(
    'Get-LsdrModuleBasePath'
    'Get-LsdrTrustedModulesPath'
    'Read-LsdrTrustedModulesData'
    'Get-LsdrTrustedModuleIds'
    'Test-LsdrModuleTrusted'
    'Test-LsdrLegacyPath'
    'Test-LsdrModuleManifest'
    'Get-LsdrModuleRegistry'
    'Get-LsdrModuleById'
    'Get-LsdrTrustedRegistryHash'
)
