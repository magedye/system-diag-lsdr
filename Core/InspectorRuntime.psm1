#requires -Version 5.1
Set-StrictMode -Version Latest
foreach($name in @('Bootstrap','Config','Contracts','ModuleRegistry','ModuleRunner','Storage','Security','InspectorCommon','InspectorRedaction','InspectorContracts')) {
    Import-Module (Join-Path $PSScriptRoot ($name+'.psm1')) -DisableNameChecking -ErrorAction Stop
}
function Invoke-WIQuery {
    [CmdletBinding()]
    param([hashtable]$Parameters=@{},[string]$DataPath,[switch]$NoSave)
    $started=[datetime]::UtcNow
    $view=[string](Get-WIProperty $Parameters View 'Scan')
    $result=$null; $context=$null
    try {
        if(-not (Test-WIWindows)) {
            if($view -notin @('Readiness','Compare','Srum') -and -not (Get-WIProperty $Parameters InputSnapshot '') -and -not (Get-WIProperty $Parameters ScriptPath '')) {throw 'Live inventory requires Windows. Offline snapshot analysis and SelfTest are available on this platform.'}
            Import-Module (Join-Path $PSScriptRoot 'Inspector.psm1') -DisableNameChecking
            $result=Get-WIInspectorResult @Parameters
        } else {
            $context=Initialize-LsdrRuntime -Mode ReadOnly -Action Scan -DataPath $DataPath -Transient:$NoSave
            $config=Get-LsdrEffectiveConfig -DataRoot $context.DataRoot
            $registration=Get-LsdrModuleById -ModuleId 'LSDR.DIAG.RuntimeInspector'
            $result=Invoke-LsdrModule -RuntimeContext $context -ModuleRegistration $registration -Config $config -Parameters $Parameters
            $check=Test-WIResult -Result $result
            if(-not $check.IsValid) {
                $errorRows=@(Get-WIProperty $result errors @())
                if($errorRows.Count -eq 0){$errorRows=@([pscustomobject]@{code='InspectorContractUnavailable';message=($check.Errors -join '; ')})}
                $result=ConvertTo-WIResult -View $view -Data ([pscustomobject]@{records=@()}) -RunId $context.RunId -StartedAtUtc $started -Errors $errorRows
            }
            # RuntimeInspector produces only validated, sanitized envelopes via ConvertTo-WIResult.
            if(-not $NoSave){Save-LsdrModuleResult -RuntimeContext $context -ModuleId 'LSDR.DIAG.RuntimeInspector' -Result $result}
            # Input/output temp files hold data, never generated executable code.
            # Child output has already been sanitized; normal LSDR retention governs the run.
        }
    } catch {
        $result=ConvertTo-WIResult -View $view -Data ([pscustomobject]@{records=@()}) -StartedAtUtc $started -Errors @([pscustomobject]@{code='InspectorExecutionFailed';message='The Inspector could not initialize or complete this request.'})
    }
    finally {
        if ($NoSave -and $null -ne $context -and (Test-LsdrPathSafe -Path $context.TempPath -ApprovedRoot ([IO.Path]::GetTempPath()) -MustExist)) {
            # The static runner removes its own transport files. Never
            # recursively delete unexpected entries from the temporary folder.
            if (@(Get-ChildItem -LiteralPath $context.TempPath -Force).Count -eq 0) {
                [IO.Directory]::Delete($context.TempPath)
            }
        }
    }
    return $result
}
Export-ModuleMember -Function Invoke-WIQuery
