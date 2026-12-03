#requires -Version 5.1
# Portable fixture checks. No installed Windows process/service/task is changed.
$repoRoot = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$verifier = Join-Path $repoRoot 'Tools/Test-WindowsInspectorPackage.ps1'
$signer = Join-Path $repoRoot 'Tools/Sign-WindowsInspector.ps1'
$hostSource = Get-Content -LiteralPath (Join-Path $repoRoot 'Core/ModuleHost.ps1') -Raw
$runnerSource = Get-Content -LiteralPath (Join-Path $repoRoot 'Core/ModuleRunner.psm1') -Raw
Assert-WI -Condition ($runnerSource -notmatch '\$childScript\s*=|runner\.ps1') -Message 'ModuleRunner does not generate unsigned executable scripts.'
Assert-WI -Condition ($hostSource -match 'Get-LsdrModuleById -ModuleId' -and (Get-Content -LiteralPath (Join-Path $repoRoot 'Core/ModuleRegistry.psm1') -Raw) -match 'matches.Count -ne 1') -Message 'Static module host requires exactly one trusted diagnostic registration.'
Assert-WI -Condition ($runnerSource -match 'ModuleNonzeroExit' -and $runnerSource -match "\`$hostStatus -eq 'Completed'") -Message 'Runner accepts output only after a successful host exit.'

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('wi-package-'+[guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $testRoot
try {
    [IO.File]::WriteAllText((Join-Path $testRoot 'Example.ps1'),'# reviewed test source',[Text.Encoding]::UTF8)
    [IO.File]::WriteAllText((Join-Path $testRoot 'Readme.txt'),'test package',[Text.Encoding]::UTF8)
    $files = @('Example.ps1','Readme.txt' | ForEach-Object {
        $filePath=Join-Path $testRoot $_
        [PSCustomObject]@{path=$_;sha256=(Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash;sizeBytes=(Get-Item -LiteralPath $filePath).Length}
    })
    $manifestPath=Join-Path $testRoot 'PACKAGE-MANIFEST.json'
    $manifest=[PSCustomObject]@{schemaVersion='1.0';productVersion='1.1.0';signingState='UnsignedBuild';files=$files}
    [IO.File]::WriteAllText($manifestPath,($manifest|ConvertTo-Json -Depth 5),[Text.Encoding]::UTF8)
    $result = & $verifier -PackageRoot $testRoot
    Assert-WI -Condition ($result.isValid -and $result.files.Count -eq 2 -and $result.hashStatus -eq 'Passed' -and $result.signatureStatus -eq 'NotRequired' -and -not $result.signaturesRequired) -Message 'Standard verification checks every file hash without requiring Authenticode.'
    $requiredSignatures=& $verifier -PackageRoot $testRoot -RequireSignatures
    Assert-WI -Condition (-not $requiredSignatures.isValid -and $requiredSignatures.signaturesRequired -and $requiredSignatures.hashStatus -eq 'Passed') -Message 'Explicit signing rejects the unsigned fixture even when the byte hashes match.'
    $unsignedManifestText=[IO.File]::ReadAllText($manifestPath)
    [IO.File]::WriteAllText((Join-Path $testRoot 'SIGNED-MANIFEST.json'),$unsignedManifestText,[Text.Encoding]::UTF8)
    $falseProfile=& $verifier -PackageRoot $testRoot
    Assert-WI -Condition (-not $falseProfile.isValid) -Message 'A preferred signed manifest cannot declare an unsigned profile.'
    if ($PSVersionTable.ContainsKey('Platform') -and $PSVersionTable.Platform -ne 'Win32NT') {
        $requiredSignatures=& $verifier -PackageRoot $testRoot -RequireSignatures
        Assert-WI -Condition (-not $requiredSignatures.isValid -and $requiredSignatures.signatureStatus -eq 'NotExecuted' -and $null -eq $requiredSignatures.allSignedReady) -Message 'Linux hash verification never claims Windows signature or AllSigned validation.'
    }
    $invalidSigned=[PSCustomObject]@{schemaVersion='1.0';productVersion='1.1.0';signingState='SignedLocally';baseManifestSha256=('0'*64);files=$files}
    [IO.File]::WriteAllText((Join-Path $testRoot 'SIGNED-MANIFEST.json'),($invalidSigned|ConvertTo-Json -Depth 5),[Text.Encoding]::UTF8)
    $invalidProvenance=& $verifier -PackageRoot $testRoot
    Assert-WI -Condition (-not $invalidProvenance.isValid -and ($invalidProvenance.errors -join ' ') -match 'preserved original build manifest') -Message 'A signed manifest must identify the unchanged original build manifest.'
    Remove-Item -LiteralPath (Join-Path $testRoot 'SIGNED-MANIFEST.json') -Force
    if ($PSVersionTable.ContainsKey('Platform') -and $PSVersionTable.Platform -ne 'Win32NT') {
        $linkRoot=Join-Path ([IO.Path]::GetTempPath()) ('wi-link-'+[guid]::NewGuid().ToString('N'))
        $null=New-Item -ItemType Directory -Path $linkRoot
        $linkPath=Join-Path $linkRoot 'bridge'
        $null=New-Item -ItemType SymbolicLink -Path $linkPath -Target ([IO.Path]::GetDirectoryName($testRoot))
        $linkedPackage=Join-Path $linkPath ([IO.Path]::GetFileName($testRoot))
        $script:wiPathProbePrefix=$linkPath+[IO.Path]::DirectorySeparatorChar
        $script:wiDescendantProbes=0
        try {
            # Observe metadata probes only in this private fixture. The path
            # guard must reject bridge itself before looking below it.
            function Get-Item {
                [CmdletBinding()]
                param([string]$LiteralPath,[switch]$Force)
                if ($LiteralPath.StartsWith($script:wiPathProbePrefix,[StringComparison]::Ordinal)) { $script:wiDescendantProbes++ }
                Microsoft.PowerShell.Management\Get-Item @PSBoundParameters
            }
            $linkedVerification=& $verifier -PackageRoot $linkedPackage
            $signerRejected=$false
            try { $null=& $signer -PackageRoot $linkedPackage -Thumbprint ('0'*40) -Preview }
            catch { $signerRejected=$true }
            Assert-WI -Condition (-not $linkedVerification.isValid -and $signerRejected -and $script:wiDescendantProbes -eq 0) -Message 'Signing and verification reject an ancestor symlink before probing any descendant.'
        } finally {
            Remove-Item -LiteralPath Function:\Get-Item -Force
            Remove-Item -LiteralPath $linkPath -Force
            Remove-Item -LiteralPath $linkRoot -Force
        }
    }
    $beforeHash = (Get-FileHash -LiteralPath (Join-Path $testRoot 'Example.ps1')).Hash
    $plan = & $signer -PackageRoot $testRoot -Thumbprint ('0'*40) -Preview
    Assert-WI -Condition ($plan.status -eq 'Preview' -and $plan.fileCount -eq 1 -and $plan.certificateValidation -eq 'NotExecuted') -Message 'Signing preview supplies a concrete executable inventory without pretending to validate a certificate.'
    $whatIfPlan = & $signer -PackageRoot $testRoot -Thumbprint ('0'*40) -WhatIf
    Assert-WI -Condition ($whatIfPlan.status -eq 'Preview' -and (Get-FileHash -LiteralPath (Join-Path $testRoot 'Example.ps1')).Hash -eq $beforeHash -and -not (Test-Path -LiteralPath (Join-Path $testRoot 'SIGNED-MANIFEST.json'))) -Message 'Signing WhatIf leaves source bytes and manifests unchanged.'
    [IO.File]::WriteAllText((Join-Path $testRoot 'Unlisted.psm1'),'# unexpected executable',[Text.Encoding]::UTF8)
    $unlisted=& $verifier -PackageRoot $testRoot
    Assert-WI -Condition (-not $unlisted.isValid -and ($unlisted.errors -join ' ') -match 'absent from the package manifest') -Message 'Executable files omitted from the signing inventory are rejected.'
    Remove-Item -LiteralPath (Join-Path $testRoot 'Unlisted.psm1') -Force
    [IO.File]::AppendAllText((Join-Path $testRoot 'Readme.txt'),'changed')
    $tampered=& $verifier -PackageRoot $testRoot
    Assert-WI -Condition (-not $tampered.isValid) -Message 'Non-executable package tampering also fails integrity verification.'
    $manifest.files[0].path='../escape.ps1'
    [IO.File]::WriteAllText($manifestPath,($manifest|ConvertTo-Json -Depth 5),[Text.Encoding]::UTF8)
    $traversal=& $verifier -PackageRoot $testRoot
    Assert-WI -Condition (-not $traversal.isValid -and ($traversal.errors -join ' ') -match 'unsafe') -Message 'Manifest path traversal fails before content is followed.'
} finally { Remove-Item -LiteralPath $testRoot -Recurse -Force }

# End-to-end process isolation is exercised only with synthetic diagnostic code
# inside a private temporary package. Windows AllSigned execution needs signed
# fixtures and a trusted local certificate, and is a separate qualification.
$isWindowsFixture = -not $PSVersionTable.ContainsKey('Platform') -or $PSVersionTable.Platform -eq 'Win32NT'
if (-not $isWindowsFixture -or (Get-ExecutionPolicy) -eq 'RemoteSigned') {
    $fixtureRoot=Join-Path ([IO.Path]::GetTempPath()) ('wi host fixture '+[guid]::NewGuid().ToString('N'))
    $fixtureCore=Join-Path $fixtureRoot 'Core'
    $fixtureModule=Join-Path $fixtureRoot 'Modules/Diagnostics/TestHost'
    $fixtureTemp=Join-Path $fixtureRoot 'Run Temp'
    foreach($directory in @($fixtureCore,$fixtureModule,$fixtureTemp)) { $null=New-Item -ItemType Directory -Path $directory -Force }
    try {
        foreach($name in @('Contracts.psm1','ModuleRegistry.psm1','ModuleRunner.psm1','ModuleHost.ps1','Security.psm1')) { Copy-Item -LiteralPath (Join-Path $repoRoot ('Core/'+$name)) -Destination (Join-Path $fixtureCore $name) }
        [IO.File]::WriteAllText((Join-Path $fixtureCore 'TrustedModules.psd1'),"@{ SchemaVersion='1.0'; ProductVersion='0.1.0'; TrustedDiagnosticModules=@('LSDR.DIAG.TestHost'); TrustedRemediationModules=@(); ExcludedPaths=@('Legacy/**') }",[Text.Encoding]::UTF8)
        $fixtureManifest=[ordered]@{schemaVersion='1.0';moduleId='LSDR.DIAG.TestHost';displayName='Synthetic host fixture';version='1.0.0';kind='Diagnostic';category='System';description='No host diagnostics';entryPoint='Invoke.ps1';minimumPowerShell='5.1';supportedPlatforms=@{architecture=@('x64');osFamilies=@('Windows11')};requiresAdmin=$false;requiresInternet=$false;timeoutSeconds=15;estimatedDurationSeconds=1;retryPolicy='None';dataSensitivity='Low';publisher='Test';license='MIT'}
        [IO.File]::WriteAllText((Join-Path $fixtureModule 'module.json'),($fixtureManifest|ConvertTo-Json -Depth 6),[Text.Encoding]::UTF8)
        $fixtureSource=@'
#requires -Version 5.1
param([string]$InputPath,[string]$OutputPath)
$request=Get-Content -LiteralPath $InputPath -Raw | ConvertFrom-Json
$result=[ordered]@{contractVersion='1.0';executionId=$request.executionId;runId=$request.runId;moduleId=$request.moduleId;moduleVersion='1.0.0';startedAtUtc=[DateTime]::UtcNow.ToString('o');completedAtUtc=[DateTime]::UtcNow.ToString('o');durationMs=0;executionStatus='Completed';dataQuality='Complete';metrics=@();findings=@();warnings=@();errors=@()}
if($request.parameters.case -eq 'mismatch'){$result.executionId=[guid]::NewGuid().ToString()}
[IO.File]::WriteAllText($OutputPath,($result|ConvertTo-Json -Depth 5),[Text.Encoding]::UTF8)
if($request.parameters.case -eq 'nonzero'){exit 7}
if($request.parameters.case -eq 'large'){[IO.File]::AppendAllText($OutputPath,('x'*6000000))}
if($request.parameters.case -eq 'timeout'){Start-Sleep -Seconds 10}
exit 0
'@
        [IO.File]::WriteAllText((Join-Path $fixtureModule 'Invoke.ps1'),$fixtureSource,[Text.Encoding]::UTF8)
        foreach($name in @('Contracts.psm1','ModuleRegistry.psm1','ModuleRunner.psm1')) { Import-Module (Join-Path $fixtureCore $name) -Force }
        $context=[PSCustomObject]@{RunId=[guid]::NewGuid().ToString();Mode='ReadOnly';IsElevated=$false;TempPath=$fixtureTemp;Platform=[PSCustomObject]@{OSFamily='Fixture';Build=0;Architecture='x64'}}
        $config=[PSCustomObject]@{privacy=[PSCustomObject]@{defaultExportMode='ShareSafe'}}
        $registration=Get-LsdrModuleById -ModuleId 'LSDR.DIAG.TestHost'
        $success=Invoke-LsdrModule -RuntimeContext $context -ModuleRegistration $registration -Config $config -Parameters @{case='success'}
        Assert-WI -Condition ($success.executionStatus -eq 'Completed') -Message 'Static isolated host runs a trusted fixture through a path containing spaces.'
        Assert-WI -Condition ($success.startedAtUtc -is [string] -and $success.completedAtUtc -is [string]) -Message 'Module result UTC fields remain strings across PowerShell JSON parser versions.'
        $failedExit=Invoke-LsdrModule -RuntimeContext $context -ModuleRegistration $registration -Config $config -Parameters @{case='nonzero'}
        Assert-WI -Condition ($failedExit.executionStatus -eq 'Failed' -and $failedExit.errors[0].code -eq 'ModuleNonzeroExit') -Message 'A nonzero host exit cannot be hidden by successful JSON.'
        $mismatch=Invoke-LsdrModule -RuntimeContext $context -ModuleRegistration $registration -Config $config -Parameters @{case='mismatch'}
        Assert-WI -Condition ($mismatch.executionStatus -eq 'Failed' -and $mismatch.errors[0].code -eq 'ModuleResultIdentityMismatch') -Message 'Result execution identity must match the originating request.'
        $oversize=Invoke-LsdrModule -RuntimeContext $context -ModuleRegistration $registration -Config $config -Parameters @{case='large'}
        Assert-WI -Condition ($oversize.executionStatus -eq 'Failed' -and $oversize.errors[0].code -eq 'ModuleOutputSizeLimit') -Message 'Result byte limit is checked before reading/parsing JSON.'
        $fixtureManifest.timeoutSeconds = 5
        $fixtureManifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $fixtureModule 'module.json') -Encoding UTF8
        $timeout=Invoke-LsdrModule -RuntimeContext $context -ModuleRegistration $registration -Config $config -Parameters @{case='timeout'}
        Assert-WI -Condition ($timeout.executionStatus -eq 'TimedOut') -Message 'Timeout overrides an apparently completed output file.'
        Assert-WI -Condition (@(Get-ChildItem -LiteralPath $fixtureTemp -File).Count -eq 0) -Message 'Host input/output temporary files are cleaned after every result.'
    } finally {
        Get-Module | Where-Object { $_.Path -and $_.Path.StartsWith($fixtureRoot,[StringComparison]::OrdinalIgnoreCase) } | Remove-Module -Force
        foreach($name in @('Contracts.psm1','ModuleRegistry.psm1','ModuleRunner.psm1')) { Import-Module (Join-Path $repoRoot ('Core/'+$name)) -Force }
        Remove-Item -LiteralPath $fixtureRoot -Recurse -Force
    }
}
