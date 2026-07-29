#requires -Version 5.1
<#
.SYNOPSIS
    Verification for R07 - Repair System Files.
.DESCRIPTION
    Runs sfc.exe /verifyonly (read-only, no repair pass) and uses its exit
    code as the verdict, for the same reason Invoke.ps1 does not parse the
    scan's console text. RemediationEngine grants verification at least as
    long as the remediation's own timeoutSeconds, so this fits the same
    budget as the /scannow pass that preceded it.
#>
param(
    [Parameter(Mandatory)][string]$InputPath,
    [Parameter(Mandatory)][string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$checks = [System.Collections.Generic.List[object]]::new()
$status = 'Verified'
$message = 'sfc.exe /verifyonly reported no outstanding integrity violations.'

try {
    $sfcPath = Join-Path $env:WINDIR 'System32\sfc.exe'

    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $sfcPath
    $psi.Arguments = '/verifyonly'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $psi
    $null = $process.Start()
    $null = $process.StandardOutput.ReadToEnd()
    $null = $process.StandardError.ReadToEnd()
    $process.WaitForExit()
    $exitCode = $process.ExitCode
    $process.Dispose()

    $checks.Add([PSCustomObject]@{ description = 'sfc.exe /verifyonly exit code'; passed = ($exitCode -eq 0); exitCode = $exitCode })

    if ($exitCode -ne 0) {
        $status = 'VerificationFailed'
        $message = "sfc.exe /verifyonly returned exit code $exitCode."
    }
}
catch {
    $status = 'Unavailable'
    $message = "Could not run sfc.exe /verifyonly: $($_.Exception.Message)"
}

$result = [PSCustomObject]@{
    status       = $status
    message      = $message
    checkedAtUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    checks       = $checks.ToArray()
}

$result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
exit 0
