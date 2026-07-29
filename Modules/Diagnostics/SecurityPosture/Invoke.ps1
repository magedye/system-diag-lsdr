#requires -Version 5.1
<#
.SYNOPSIS
    D10 - Security Posture and Defender diagnostic module.
.DESCRIPTION
    Read-only inspection of Defender status/signature age, Firewall profiles,
    BitLocker, UAC, local admin summary, and exclusion inspection.
    Does not modify Defender, Firewall, BitLocker, UAC, accounts, exclusions, or policy.
#>
param(
    [Parameter(Mandatory)][string]$InputPath,
    [Parameter(Mandatory)][string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$startedAtUtc = [System.DateTime]::UtcNow
$startedAtStr = $startedAtUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')

$inputData = Get-Content -LiteralPath $InputPath -Raw -Encoding UTF8 | ConvertFrom-Json
$executionId = $inputData.executionId
$runId = $inputData.runId
$moduleId = 'LSDR.DIAG.SecurityPosture'
$moduleVersion = '1.0.0'

$metrics = [System.Collections.Generic.List[object]]::new()
$findings = [System.Collections.Generic.List[object]]::new()
$warnings = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[object]]::new()
$dataQuality = 'Complete'

$summaryOnly = $false
if ($inputData.PSObject.Properties.Name -contains 'parameters' -and $null -ne $inputData.parameters) {
    if ($null -ne $inputData.parameters.PSObject.Properties['summaryOnly']) {
        $summaryOnly = [bool]$inputData.parameters.summaryOnly
    }
}

try {
    # --- Windows Defender / Antivirus status ---
    $defenderAvailable = $false
    try {
        $avProduct = Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop |
            Select-Object -First 1
        if ($null -ne $avProduct) {
            $defenderAvailable = $true
            $metrics.Add([PSCustomObject]@{
                metricId = 'security.av.product'; name = 'Antivirus Product'
                value = $avProduct.displayName; unit = 'State'; aggregation = 'State'; targetKey = 'Host'
                dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
                referenceRange = $null; sensitivity = 'Low'
            })
        }
    }
    catch {
        $warnings.Add([PSCustomObject]@{ code = 'SecurityCenterUnavailable'; message = "SecurityCenter2 namespace unavailable: $($_.Exception.Message)" })
    }

    # Defender signature age via WMI
    try {
        $defenderStatus = Get-CimInstance -Namespace 'root/Microsoft/Windows/Defender' -ClassName MSFT_MpComputerStatus -ErrorAction Stop
        if ($null -ne $defenderStatus) {
            $defenderAvailable = $true
            $sigAge = $defenderStatus.AntivirusSignatureAge
            $metrics.Add([PSCustomObject]@{
                metricId = 'security.defender.signatureAge'; name = 'Defender Signature Age'
                value = $sigAge; unit = 'Days'; aggregation = 'Instant'; targetKey = 'Host'
                dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
                referenceRange = $null; sensitivity = 'Low'
            })

            if ($sigAge -gt 7) {
                $findings.Add([PSCustomObject]@{
                    findingId = [guid]::NewGuid().ToString(); ruleId = 'SEC.DefenderSigOld'
                    moduleId = $moduleId; category = 'Security'; targetKey = 'Host'
                    status = 'Finding'; severity = 'High'; confidence = 'High'
                    dataQuality = 'Complete'; title = "Defender signatures are $sigAge days old"
                    summary = "Windows Defender antimalware signatures have not been updated in $sigAge days. The system may be vulnerable to recent threats."
                    evidence = @([PSCustomObject]@{
                        evidenceType = 'Configuration'; source = $moduleId; label = 'Signature Age'
                        value = $sigAge; unit = 'Days'; targetKey = 'Host'
                        observedAtUtc = $startedAtStr; summary = "Signature age: $sigAge days (> 7 day threshold)"; sensitivity = 'Low'
                    })
                    possibleCauses = @('Update failure', 'No internet access', 'Service stopped', 'Group Policy restriction'); likelyCause = $null
                    temporalContext = $null; recommendation = 'Run Windows Update or manually update Defender definitions. LSDR does not modify Defender.'
                    suggestedRemediationIds = @(); references = @()
                })
            }
            elseif ($sigAge -gt 2) {
                $findings.Add([PSCustomObject]@{
                    findingId = [guid]::NewGuid().ToString(); ruleId = 'SEC.DefenderSigAging'
                    moduleId = $moduleId; category = 'Security'; targetKey = 'Host'
                    status = 'Finding'; severity = 'Medium'; confidence = 'High'
                    dataQuality = 'Complete'; title = "Defender signatures are $sigAge days old"
                    summary = "Windows Defender signatures are $sigAge days old. Consider updating to maintain protection."
                    evidence = @([PSCustomObject]@{
                        evidenceType = 'Configuration'; source = $moduleId; label = 'Signature Age'
                        value = $sigAge; unit = 'Days'; targetKey = 'Host'
                        observedAtUtc = $startedAtStr; summary = "Signature age: $sigAge days (> 2 day threshold)"; sensitivity = 'Low'
                    })
                    possibleCauses = @('Update pending', 'Temporary connectivity issue'); likelyCause = $null
                    temporalContext = $null; recommendation = 'Check Windows Update for pending definition updates.'
                    suggestedRemediationIds = @(); references = @()
                })
            }

            # Real-time protection status
            $rtDisabled = $defenderStatus.RealTimeProtectionEnabled -eq $false
            if ($rtDisabled) {
                $findings.Add([PSCustomObject]@{
                    findingId = [guid]::NewGuid().ToString(); ruleId = 'SEC.RealTimeOff'
                    moduleId = $moduleId; category = 'Security'; targetKey = 'Host'
                    status = 'Finding'; severity = 'High'; confidence = 'High'
                    dataQuality = 'Complete'; title = 'Real-time protection is disabled'
                    summary = 'Windows Defender real-time protection is turned off. The system is not actively scanning for malware.'
                    evidence = @([PSCustomObject]@{
                        evidenceType = 'Configuration'; source = $moduleId; label = 'Real-Time Protection'
                        value = 'Disabled'; unit = 'State'; targetKey = 'Host'
                        observedAtUtc = $startedAtStr; summary = 'Real-time protection: Disabled'; sensitivity = 'Low'
                    })
                    possibleCauses = @('User disabled', 'Group Policy', 'Third-party AV takeover', 'Tampering'); likelyCause = $null
                    temporalContext = $null; recommendation = 'Verify whether this is intentional. LSDR does not modify Defender settings.'
                    suggestedRemediationIds = @(); references = @()
                })
            }
        }
    }
    catch {
        $warnings.Add([PSCustomObject]@{ code = 'DefenderWmiUnavailable'; message = "Defender WMI unavailable: $($_.Exception.Message)" })
    }

    if (-not $defenderAvailable) {
        $metrics.Add([PSCustomObject]@{
            metricId = 'security.av.status'; name = 'Antivirus Status'
            value = 'Unavailable'; unit = 'State'; aggregation = 'State'; targetKey = 'Host'
            dataQuality = 'Unavailable'; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
        })
    }

    # --- Windows Firewall / BitLocker / local admins / Defender exclusions ---
    # Skipped under summaryOnly (Quick scan): these are the slower checks in
    # this module (extra WMI namespaces, a second CIM association query) and
    # are not needed for an immediate triage focused on AV/Defender state.
    if (-not $summaryOnly) {
    # --- Windows Firewall profiles ---
    try {
        $fwProfiles = Get-CimInstance -Namespace 'root/StandardCimv2' -ClassName MSFT_NetFirewallProfile -ErrorAction Stop
        foreach ($profile in $fwProfiles) {
            $metrics.Add([PSCustomObject]@{
                metricId = "security.firewall.$($profile.Name).enabled"; name = "Firewall $($profile.Name) Profile"
                value = if ($profile.Enabled) { 'Enabled' } else { 'Disabled' }; unit = 'State'; aggregation = 'State'
                targetKey = $profile.Name; dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
                referenceRange = $null; sensitivity = 'Low'
            })

            if (-not $profile.Enabled) {
                $findings.Add([PSCustomObject]@{
                    findingId = [guid]::NewGuid().ToString(); ruleId = 'SEC.FirewallDisabled'
                    moduleId = $moduleId; category = 'Security'; targetKey = $profile.Name
                    status = 'Finding'; severity = 'High'; confidence = 'High'
                    dataQuality = 'Complete'; title = "Firewall '$($profile.Name)' profile is disabled"
                    summary = "The Windows Firewall '$($profile.Name)' profile is disabled. Network traffic is not being filtered for this profile."
                    evidence = @([PSCustomObject]@{
                        evidenceType = 'Configuration'; source = $moduleId; label = 'Firewall Profile'
                        value = 'Disabled'; unit = 'State'; targetKey = $profile.Name
                        observedAtUtc = $startedAtStr; summary = "Firewall $($profile.Name): Disabled"; sensitivity = 'Low'
                    })
                    possibleCauses = @('User disabled', 'Group Policy', 'Third-party firewall'); likelyCause = $null
                    temporalContext = $null; recommendation = 'Verify whether a third-party firewall is active. LSDR does not modify firewall rules.'
                    suggestedRemediationIds = @(); references = @()
                })
            }
        }
    }
    catch {
        $warnings.Add([PSCustomObject]@{ code = 'FirewallUnavailable'; message = "Could not query firewall profiles: $($_.Exception.Message)" })
    }
    }

    # --- UAC status --- (kept outside summaryOnly: a single, near-instant registry read)
    try {
        $uacKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        $uacEnabled = (Get-ItemProperty -LiteralPath $uacKey -Name 'EnableLUA' -ErrorAction Stop).EnableLUA
        $metrics.Add([PSCustomObject]@{
            metricId = 'security.uac.enabled'; name = 'UAC Status'
            value = if ($uacEnabled -eq 1) { 'Enabled' } else { 'Disabled' }; unit = 'State'; aggregation = 'State'
            targetKey = 'Host'; dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
        })

        if ($uacEnabled -ne 1) {
            $findings.Add([PSCustomObject]@{
                findingId = [guid]::NewGuid().ToString(); ruleId = 'SEC.UacDisabled'
                moduleId = $moduleId; category = 'Security'; targetKey = 'Host'
                status = 'Finding'; severity = 'High'; confidence = 'High'
                dataQuality = 'Complete'; title = 'User Account Control (UAC) is disabled'
                summary = 'UAC is disabled. Applications run with full administrative privileges without prompting, increasing the risk of unauthorized system changes.'
                evidence = @([PSCustomObject]@{
                    evidenceType = 'Configuration'; source = $moduleId; label = 'UAC'
                    value = 'Disabled'; unit = 'State'; targetKey = 'Host'
                    observedAtUtc = $startedAtStr; summary = 'EnableLUA = 0'; sensitivity = 'Low'
                })
                possibleCauses = @('User disabled', 'Group Policy', 'Legacy application requirement'); likelyCause = $null
                temporalContext = $null; recommendation = 'Re-enable UAC unless there is a specific documented reason. LSDR does not modify UAC.'
                suggestedRemediationIds = @(); references = @()
            })
        }
    }
    catch {
        $warnings.Add([PSCustomObject]@{ code = 'UacUnavailable'; message = "Could not read UAC setting: $($_.Exception.Message)" })
    }

    if (-not $summaryOnly) {
    # --- BitLocker status ---
    try {
        $bitLocker = Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop
        foreach ($vol in $bitLocker) {
            $protectionStatus = switch ($vol.ProtectionStatus) {
                0 { 'Off' }
                1 { 'On' }
                2 { 'Unknown' }
                default { 'Unknown' }
            }
            $metrics.Add([PSCustomObject]@{
                metricId = "security.bitlocker.$($vol.DriveLetter)"; name = "BitLocker $($vol.DriveLetter)"
                value = $protectionStatus; unit = 'State'; aggregation = 'State'
                targetKey = $vol.DriveLetter; dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
                referenceRange = $null; sensitivity = 'Low'
            })
        }
    }
    catch {
        # BitLocker namespace may not exist on all editions
        $metrics.Add([PSCustomObject]@{
            metricId = 'security.bitlocker.status'; name = 'BitLocker Status'
            value = 'Unavailable'; unit = 'State'; aggregation = 'State'; targetKey = 'Host'
            dataQuality = 'Unavailable'; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
        })
    }

    # --- Local Administrators group ---
    try {
        $admins = Get-CimInstance -ClassName Win32_Group -Filter "Name='Administrators'" |
            Get-CimAssociatedInstance -ResultClassName Win32_UserAccount -ErrorAction Stop
        $adminCount = @($admins).Count
        $metrics.Add([PSCustomObject]@{
            metricId = 'security.localAdmins.count'; name = 'Local Administrators'
            value = $adminCount; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
            dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Moderate'
        })
    }
    catch {
        $warnings.Add([PSCustomObject]@{ code = 'AdminGroupUnavailable'; message = "Could not enumerate local admins: $($_.Exception.Message)" })
    }

    # --- Defender exclusions (read-only inspection) ---
    try {
        $prefs = Get-CimInstance -Namespace 'root/Microsoft/Windows/Defender' -ClassName MSFT_MpPreference -ErrorAction Stop
        $exclusionCount = 0
        if ($null -ne $prefs.ExclusionPath) { $exclusionCount += @($prefs.ExclusionPath).Count }
        if ($null -ne $prefs.ExclusionProcess) { $exclusionCount += @($prefs.ExclusionProcess).Count }
        if ($null -ne $prefs.ExclusionExtension) { $exclusionCount += @($prefs.ExclusionExtension).Count }

        $metrics.Add([PSCustomObject]@{
            metricId = 'security.defender.exclusions.count'; name = 'Defender Exclusions'
            value = $exclusionCount; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
            dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Moderate'
        })

        if ($exclusionCount -gt 10) {
            $findings.Add([PSCustomObject]@{
                findingId = [guid]::NewGuid().ToString(); ruleId = 'SEC.BroadExclusions'
                moduleId = $moduleId; category = 'Security'; targetKey = 'Host'
                status = 'Finding'; severity = 'Medium'; confidence = 'High'
                dataQuality = 'Complete'; title = "Broad Defender exclusions ($exclusionCount entries)"
                summary = "A large number of Defender exclusions ($exclusionCount) are configured. Broad exclusions reduce protection coverage and may indicate misconfiguration or tampering."
                evidence = @([PSCustomObject]@{
                    evidenceType = 'Configuration'; source = $moduleId; label = 'Exclusions'
                    value = $exclusionCount; unit = 'Count'; targetKey = 'Host'
                    observedAtUtc = $startedAtStr; summary = "$exclusionCount exclusion entries configured"; sensitivity = 'Moderate'
                })
                possibleCauses = @('Development environment', 'Performance tuning', 'Misconfiguration', 'Tampering'); likelyCause = $null
                temporalContext = $null; recommendation = 'Review exclusions for necessity. LSDR does not modify Defender exclusions.'
                suggestedRemediationIds = @(); references = @()
            })
        }
    }
    catch {
        $warnings.Add([PSCustomObject]@{ code = 'DefenderPrefsUnavailable'; message = "Could not read Defender preferences: $($_.Exception.Message)" })
    }
    }
    else {
        $metrics.Add([PSCustomObject]@{
            metricId = 'security.summaryOnly'; name = 'Extended Security Checks'
            value = 'Skipped (summaryOnly)'; unit = 'State'; aggregation = 'State'; targetKey = 'Host'
            dataQuality = 'Unavailable'; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
        })
    }
}
catch {
    $dataQuality = 'Partial'
    $errors.Add([PSCustomObject]@{ code = 'SecurityPostureError'; message = $_.Exception.Message })
}

$completedAtUtc = [System.DateTime]::UtcNow
$completedAtStr = $completedAtUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
$durationMs = [int]($completedAtUtc - $startedAtUtc).TotalMilliseconds

$result = [PSCustomObject]@{
    contractVersion = '1.0'; executionId = $executionId; runId = $runId
    moduleId = $moduleId; moduleVersion = $moduleVersion
    startedAtUtc = $startedAtStr; completedAtUtc = $completedAtStr; durationMs = $durationMs
    executionStatus = if ($errors.Count -eq 0) { 'Completed' } else { 'Partial' }
    dataQuality = $dataQuality; metrics = $metrics.ToArray(); findings = $findings.ToArray()
    warnings = $warnings.ToArray(); errors = $errors.ToArray(); rawOutputReference = $null
}

$result | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
exit 0
