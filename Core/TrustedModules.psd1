@{
    # LSDR Trusted Modules Registry
    # This file defines the built-in trust for diagnostic and remediation modules.
    # Modules listed here are trusted without additional signing requirements.

    SchemaVersion = '1.0'
    ProductVersion = '0.2.0'

    TrustedDiagnosticModules = @(
        'LSDR.DIAG.Snapshot'
        'LSDR.DIAG.CpuKernel'
        'LSDR.DIAG.MemoryPressure'
        'LSDR.DIAG.DiskHealth'
        'LSDR.DIAG.NetworkDns'
        'LSDR.DIAG.ProcessService'
        'LSDR.DIAG.PortsConnections'
        'LSDR.DIAG.EventCrash'
        'LSDR.DIAG.DriverPnp'
        'LSDR.DIAG.SecurityPosture'
        'LSDR.DIAG.WindowsUpdate'
        'LSDR.DIAG.RuntimeInspector'
    )

    TrustedRemediationModules = @(
        'LSDR.REM.ClearSafeTempFiles'
        'LSDR.REM.ClearDnsCache'
        'LSDR.REM.RenewDhcpLease'
        'LSDR.REM.RestartAllowedService'
        'LSDR.REM.RepairWindowsUpdateServices'
        'LSDR.REM.ClearWindowsUpdateDownloadCache'
        'LSDR.REM.RepairSystemFiles'
    )

    # Modules under Legacy/** are NEVER trusted
    ExcludedPaths = @(
        'Legacy/**'
    )
}
