<#
.SYNOPSIS
    Comprehensive Windows 11 diagnostics, evidence-based remediation, monitoring,
    scheduling, and reporting in one self-contained PowerShell script.

.DESCRIPTION
    Retains the original performance, network, security-posture, forensics,
    service, port, and historical-diagnostics features and extends them with:
    Defender and Windows Update health, driver/device analysis, disk latency and
    health, memory pressure/compression indicators, scheduled-task analysis,
    known development-application grouping, CPU kernel/interrupt/DPC analysis,
    cyclic CPU-pattern detection, guarded fixes, rollback metadata, before/after
    comparison, stable JSON/CSV/HTML/TXT reports, and Task Scheduler integration.

    Read-only diagnostics require only the current user's permissions. Every
    state-changing operation is explicitly selected, logged, constrained to a
    safe target, and checked for Administrator requirements. AutoFix intentionally
    performs a conservative set of remediations; security-reducing or destructive
    operations require their own explicit switch.

.PARAMETER Mode
    Menu (default), Instant, Historical, Full, Advanced, Monitor, Fix, Schedule,
    Defender, Applications, Drivers, Updates, Rollback, or Help. All legacy modes
    remain available.

.PARAMETER SampleSeconds
    Sampling interval used to calculate current per-process CPU use.

.PARAMETER Top
    Number of processes shown in CPU and memory tables.

.PARAMETER HistoricalDays
    Number of days reviewed by Historical mode (1-365).

.PARAMETER OutputDirectory
    Report destination. Defaults to a Reports folder beside the script.

.PARAMETER DatabasePath
    Optional SQLite history database path. Defaults to
    Reports\system_diagnostics_history.sqlite beside the script.

.PARAMETER SaveToDatabase
    Save the completed diagnostic result to SQLite. Stored JSON and process paths
    follow the same privacy redaction rules as normal report exports.

.PARAMETER NoExport
    Do not automatically export reports in command-line scan modes.

.PARAMETER AutoFix
    Apply the conservative remediation profile after a Full or Advanced scan.
    This never disables Defender, terminates a process, deletes update databases,
    or restarts Windows unless the corresponding explicit switch is also supplied.

.PARAMETER ProjectPath
    One or more explicitly trusted local project folders eligible for a Defender
    exclusion when OptimizeDefender is supplied. Broad/system/UNC paths are rejected.

.PARAMETER Force
    Suppress interactive confirmation for explicitly selected remediation actions.
    Safety validation, protected-process checks, and Administrator checks still apply.

.EXAMPLE
    .\System-Diagnostics.ps1

.EXAMPLE
    .\System-Diagnostics.ps1 -FullScan -AutoFix -OptimizeDefender -ProjectPath C:\Dev\MyProject

.EXAMPLE
    .\System-Diagnostics.ps1 -AdvancedScan -ExportHTML -Interval 5

.EXAMPLE
    .\System-Diagnostics.ps1 -Monitor -Interval 5 -MonitorDurationSeconds 300

.EXAMPLE
    .\System-Diagnostics.ps1 -FullScan -SaveToDatabase

.EXAMPLE
    .\System-Diagnostics.ps1 -Mode Database

.EXAMPLE
    .\System-Diagnostics.ps1 -Schedule -Daily -Time 02:00

.NOTES
    Release: 2.1.0 (2026-07-22)
    Primary target: Windows 11; compatible with Windows 10 / Server 2016+
    Requires: Windows PowerShell 5.1+ or PowerShell 7+ on Windows
    Optional modules: Defender, Storage, ScheduledTasks, PSWindowsUpdate
    Administrator rights are optional for scanning and required for advanced fixes.
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [ValidateSet('Menu', 'Instant', 'Historical', 'Quick', 'Full', 'Advanced', 'Monitor', 'Fix', 'Schedule', 'Defender', 'Applications', 'Drivers', 'Updates', 'Rollback', 'Help', 'CPU', 'Memory', 'Network', 'SystemOther', 'Services', 'Ports', 'QuickNet', 'Ephemeral', 'Posture', 'Forensics', 'NetDeep', 'Database')]
    [string]$Mode = 'Menu',

    [ValidateRange(1, 30)]
    [int]$SampleSeconds = 2,

    [ValidateRange(3, 50)]
    [int]$Top = 10,

    [ValidateRange(1, 365)]
    [int]$HistoricalDays = 7,

    [string]$OutputDirectory,

    # Optional persistent history. The default database is created under the
    # report directory and uses Windows' built-in winsqlite3.dll provider.
    [string]$DatabasePath,
    [switch]$SaveToDatabase,

    [switch]$NoExport,

    # Friendly parameter set retained alongside -Mode for the requested examples.
    [switch]$QuickScan,
    [switch]$FullScan,
    [switch]$AdvancedScan,
    [switch]$AutoFix,
    [switch]$ExportHTML,
    [switch]$Monitor,

    [ValidateRange(1, 300)]
    [int]$Interval = 5,

    [ValidateRange(10, 86400)]
    [int]$MonitorDurationSeconds = 60,

    [ValidateRange(15, 600)]
    [int]$AdvancedDurationSeconds = 30,

    [switch]$Schedule,
    [switch]$Daily,

    [ValidatePattern('^(?:[01]\d|2[0-3]):[0-5]\d$')]
    [string]$Time = '02:00',

    [switch]$ExpertMode,

    [string[]]$ProjectPath = @(),
    [string[]]$TrustedProcessPath = @(),
    [switch]$OptimizeDefender,
    [switch]$DisableDefenderTemporarily,

    [ValidateRange(1, 240)]
    [int]$DefenderRealtimePauseMinutes = 15,

    [switch]$CleanTemporaryFiles,
    [switch]$OptimizeDisks,
    [switch]$OptimizePower,
    [switch]$RestartStoppedServices,
    [switch]$RepairWindowsUpdate,
    [switch]$RepairRegistry,
    [switch]$UpdateDrivers,
    [switch]$AllowProcessTermination,
    [switch]$AutoRestartIfUptime,

    [ValidateRange(48, 8760)]
    [int]$RestartUptimeHours = 48,

    [ValidateRange(1, 1440)]
    [int]$RestartDelayMinutes = 15,

    [switch]$CreateRestorePoint,
    [string]$ImportConfiguration,
    [string]$ExportConfiguration,
    [switch]$IncludeSensitiveData,
    [switch]$Notify,
    [switch]$Force
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:PingTarget = '8.8.8.8'
$script:DnsTarget = 'www.microsoft.com'
$script:HttpsTarget = 'https://www.msftconnecttest.com/connecttest.txt'
$script:CurrentSampleSeconds = $SampleSeconds
$script:CurrentTop = $Top
$script:TargetAdapter = 'Wi-Fi'
$script:MaxLatency = 200
$script:MaxJitter = 50
$script:MaxPacketLoss = 0
$script:PingSampleCount = 20
$script:RunLoadTest = $true
$script:LoadTestUrl = 'https://speed.cloudflare.com/__down?bytes=100000000'
$script:RunNetUsage = $true
$script:NetUsageSeconds = 5
$script:RunSpeedTest = $true
$script:SpeedDownBytes = 20000000
$script:SpeedUpBytes = 5000000
$script:OutputDetail = 'Standard'   # Summary | Standard | Full

$script:Config = [ordered]@{
    CpuWarningPercent       = 75
    CpuCriticalPercent      = 90
    MemoryWarningPercent    = 80
    MemoryCriticalPercent   = 90
    DiskWarningPercent      = 75
    DiskCriticalPercent     = 90
    FreeSpaceWarningPercent = 15
    FreeSpaceCriticalPercent= 8
    ProcessMemoryWarningMB  = 2048
    HandleWarningCount      = 10000
    ThreadWarningCount      = 500
}

$script:LastResult = $null
$script:IsAdmin = $false
$script:SupportsColor = $true
$script:ToolVersion = '2.1.0'
$script:RunId = (Get-Date -Format 'yyyyMMdd_HHmmss')
$script:FixLog = New-Object System.Collections.Generic.List[object]
$script:RollbackRecords = New-Object System.Collections.Generic.List[object]
$script:FixLogPath = $null
$script:RollbackPath = $null
$script:ReportDirectory = $null
$script:BaselineSnapshot = $null
$script:PostFixSnapshot = $null
$script:LastSelectedProcesses = $null

function Test-Administrator {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Clear-PerfDiagState {
    # Remove ETW capture sessions and WMI event subscriptions this script creates,
    # in case a previous run was interrupted (Ctrl-C) before it could clean up.
    if (Get-Command Remove-NetEventSession -ErrorAction SilentlyContinue) {
        foreach ($name in @('PerfDiagNetUsage', 'PerfDiagNetCap')) {
            try { Remove-NetEventSession -Name $name -ErrorAction SilentlyContinue | Out-Null } catch { }
        }
    }
    foreach ($sid in @('PerfDiagProcStart', 'PerfDiagProcStop')) {
        try { Get-Event -SourceIdentifier $sid -ErrorAction SilentlyContinue | Remove-Event -ErrorAction SilentlyContinue } catch { }
        try { Unregister-Event -SourceIdentifier $sid -ErrorAction SilentlyContinue } catch { }
    }
}

$script:ConfigKeys = @(
    'PingTarget', 'DnsTarget', 'HttpsTarget', 'CurrentSampleSeconds', 'CurrentTop', 'TargetAdapter',
    'MaxLatency', 'MaxJitter', 'MaxPacketLoss', 'PingSampleCount', 'RunLoadTest', 'LoadTestUrl',
    'RunNetUsage', 'NetUsageSeconds', 'RunSpeedTest', 'SpeedDownBytes', 'SpeedUpBytes', 'OutputDetail'
)

function Get-ConfigPath {
    $base = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    return (Join-Path $base 'System-Performance-Diagnostics.config.json')
}

function Import-DiagnosticsConfig {
    # Load persisted settings from the JSON config beside the script, if present.
    $path = Get-ConfigPath
    if (-not (Test-Path -LiteralPath $path)) { return }
    try {
        $cfg = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json
        foreach ($key in $script:ConfigKeys) {
            $prop = $cfg.PSObject.Properties[$key]
            if ($prop -and $null -ne $prop.Value) { Set-Variable -Name $key -Scope script -Value $prop.Value }
        }
    } catch { }
}

function Save-DiagnosticsConfig {
    param([switch]$Quiet)
    $path = Get-ConfigPath
    try {
        $obj = [ordered]@{}
        foreach ($key in $script:ConfigKeys) {
            $var = Get-Variable -Name $key -Scope script -ErrorAction SilentlyContinue
            if ($var) { $obj[$key] = $var.Value }
        }
        [pscustomobject]$obj | ConvertTo-Json -Depth 4 | Out-File -LiteralPath $path -Encoding UTF8
        if (-not $Quiet) { Write-Status "Settings saved to $path" Good }
    } catch { if (-not $Quiet) { Write-Status $_.Exception.Message Error } }
}

function Test-MeteredConnection {
    # Best-effort: uses the WinRT connection-cost API when available (Windows PowerShell 5.1).
    # Returns $false if it cannot be determined (e.g. PowerShell 7 without WinRT projection).
    try {
        $connProfile = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]::GetInternetConnectionProfile()
        if ($connProfile) {
            $cost = $connProfile.GetConnectionCost()
            if ($cost) {
                $type = [string]$cost.NetworkCostType
                return ($type -eq 'Fixed' -or $type -eq 'Variable')
            }
        }
    } catch { }
    return $false
}

function Write-Color {
    param([string]$Text, [ConsoleColor]$Color = [ConsoleColor]::Gray, [switch]$NoNewline)
    if ($script:SupportsColor) {
        Write-Host $Text -ForegroundColor $Color -NoNewline:$NoNewline
    } else {
        Write-Output $Text
    }
}

function Write-Title {
    param([string]$Text)
    Write-Host ''
    Write-Color (('=' * 78)) Cyan
    Write-Color $Text Cyan
    Write-Color (('=' * 78)) Cyan
}

function Write-Status {
    param([string]$Text, [ValidateSet('Info','Good','Warning','Error')] [string]$Kind = 'Info')
    $color = switch ($Kind) {
        'Good' { 'Green' }
        'Warning' { 'Yellow' }
        'Error' { 'Red' }
        default { 'Gray' }
    }
    Write-Color ("[{0}] {1}" -f $Kind.ToUpperInvariant(), $Text) $color
}

function ConvertTo-SizeText {
    param([double]$Bytes)
    if ($Bytes -ge 1TB) { return ('{0:N2} TB' -f ($Bytes / 1TB)) }
    if ($Bytes -ge 1GB) { return ('{0:N2} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N1} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N1} KB' -f ($Bytes / 1KB)) }
    return ('{0:N0} B' -f $Bytes)
}

function Get-SafeProperty {
    param($Object, [string]$Name, $Default = $null)
    try {
        $property = $Object.PSObject.Properties[$Name]
        if ($property -and $null -ne $property.Value) { return $property.Value }
    } catch { }
    return $Default
}

function Get-SystemSnapshot {
    $os = Get-CimInstance Win32_OperatingSystem
    $computer = Get-CimInstance Win32_ComputerSystem
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1

    $totalKB = [double]$os.TotalVisibleMemorySize
    $freeKB = [double]$os.FreePhysicalMemory
    $memoryPercent = if ($totalKB -gt 0) { [math]::Round((($totalKB - $freeKB) / $totalKB) * 100, 1) } else { 0 }
    $commitTotalKB = [double]$os.TotalVirtualMemorySize
    $commitFreeKB = [double]$os.FreeVirtualMemory
    $commitPercent = if ($commitTotalKB -gt 0) { [math]::Round((($commitTotalKB - $commitFreeKB) / $commitTotalKB) * 100, 1) } else { 0 }

    $cpuPercent = $null
    try {
        $cpuPerf = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
        $cpuPercent = [math]::Min(100, [math]::Round([double]$cpuPerf.PercentProcessorTime, 1))
    } catch {
        $cpuPercent = [math]::Round([double]$cpu.LoadPercentage, 1)
    }

    $diskBusy = $null
    try {
        $diskPerf = Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'"
        $diskBusy = [math]::Min(100, [math]::Round([double]$diskPerf.PercentDiskTime, 1))
    } catch { }

    $volumes = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
        $size = [double]$_.Size
        $free = [double]$_.FreeSpace
        [pscustomobject]@{
            Drive       = $_.DeviceID
            Label       = $_.VolumeName
            SizeGB      = [math]::Round($size / 1GB, 2)
            FreeGB      = [math]::Round($free / 1GB, 2)
            FreePercent = if ($size -gt 0) { [math]::Round(($free / $size) * 100, 1) } else { 0 }
        }
    })

    [pscustomobject]@{
        ComputerName       = $env:COMPUTERNAME
        UserName           = $env:USERNAME
        Manufacturer       = $computer.Manufacturer
        Model              = $computer.Model
        OperatingSystem    = $os.Caption
        OSVersion          = $os.Version
        LastBoot           = $os.LastBootUpTime
        UptimeHours        = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
        Processor          = $cpu.Name.Trim()
        LogicalProcessors  = [int]$computer.NumberOfLogicalProcessors
        CpuPercent         = $cpuPercent
        MemoryPercent      = $memoryPercent
        TotalMemoryGB      = [math]::Round(($totalKB * 1KB) / 1GB, 2)
        AvailableMemoryGB  = [math]::Round(($freeKB * 1KB) / 1GB, 2)
        CommitPercent      = $commitPercent
        DiskBusyPercent    = $diskBusy
        Volumes            = $volumes
    }
}

function Test-PublicIPAddress {
    param([string]$Address)
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($Address,[ref]$ip)) { return $false }
    if ([Net.IPAddress]::IsLoopback($ip)) { return $false }
    if ($ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) {
        $b = $ip.GetAddressBytes()
        if ($b[0] -eq 10 -or $b[0] -eq 127 -or $b[0] -eq 0) { return $false }
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }
        if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $false }
        if ($b[0] -eq 192 -and $b[1] -eq 168) { return $false }
        if ($b[0] -ge 224) { return $false }
        return $true
    }
    if ($ip.IsIPv6LinkLocal -or $ip.IsIPv6Multicast -or $ip.IsIPv6SiteLocal) { return $false }
    if ($Address -eq '::' -or $Address -eq '::1') { return $false }
    return $true
}

function Get-ProxyState {
    try {
        $settings = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction Stop
        return [pscustomobject]@{
            ProxyEnabled = [bool]$settings.ProxyEnable
            ProxyServer  = [string]$settings.ProxyServer
            AutoConfigUrl = [string]$settings.AutoConfigURL
        }
    }
    catch {
        return [pscustomobject]@{ ProxyEnabled = $false; ProxyServer  = ""; AutoConfigUrl = "" }
    }
}

function Test-InternetEndpoint {
    <#
        Tests an HTTPS endpoint but distinguishes a real outage from a TLS-inspection
        proxy/VPN. If the HTTP request fails on certificate/TLS trust yet the server
        is reachable on TCP, that is a middlebox intercepting TLS - NOT lost internet.
    #>
    param([string]$Url, [int]$TimeoutSec = 8)
    $result = [pscustomobject]@{ Success = $false; Details = ''; TlsIntercepted = $false }
    try {
        $response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec $TimeoutSec -ErrorAction Stop
        $result.Success = ($response.StatusCode -ge 200 -and $response.StatusCode -lt 400)
        $result.Details = "HTTP $($response.StatusCode)"
        return $result
    } catch {
        $msg = $_.Exception.Message
        $isTls = $msg -match '(?i)SSL|TLS|trust relationship|certificate|secure channel'
        $reachable = $false
        try {
            $uri = [Uri]$Url
            $port = if ($uri.Port -gt 0) { $uri.Port } else { 443 }
            $client = New-Object System.Net.Sockets.TcpClient
            $async = $client.BeginConnect($uri.Host, $port, $null, $null)
            if ($async.AsyncWaitHandle.WaitOne([TimeSpan]::FromSeconds([math]::Min(5, $TimeoutSec)))) {
                try { $client.EndConnect($async); $reachable = $client.Connected } catch { }
            }
            $client.Close()
        } catch { }
        if ($reachable -and $isTls) {
            $result.Success = $true; $result.TlsIntercepted = $true
            $result.Details = 'server reachable but TLS certificate is not trusted - likely a TLS-inspection proxy/VPN, not an internet outage'
        } elseif ($reachable) {
            $result.Success = $true
            $result.Details = "server reachable (TCP); HTTP layer failed: $msg"
        } else {
            $result.Details = $msg
        }
        return $result
    }
}

function Get-StandardDeviation {
    param([double[]]$Values)
    if (-not $Values -or $Values.Count -eq 0) { return $null }
    if ($Values.Count -eq 1) { return 0 }
    $average = ($Values | Measure-Object -Average).Average
    $variance = ($Values | ForEach-Object { [math]::Pow($_ - $average, 2) } | Measure-Object -Average).Average
    return [math]::Round([math]::Sqrt($variance), 2)
}

function Get-LatencySummary {
    param([double[]]$Values)
    if (-not $Values -or $Values.Count -eq 0) {
        return [pscustomobject]@{ Count = 0; Average = $null; Minimum = $null; Maximum = $null; Jitter  = $null }
    }
    $measure = $Values | Measure-Object -Average -Minimum -Maximum
    return [pscustomobject]@{
        Count   = $Values.Count
        Average = [math]::Round($measure.Average, 2)
        Minimum = [math]::Round($measure.Minimum, 2)
        Maximum = [math]::Round($measure.Maximum, 2)
        Jitter  = Get-StandardDeviation -Values $Values
    }
}

function Get-PingDiagnostics {
    param([string]$HostName, [int]$Count)
    $samples = @()
    $errors = @()
    for ($i = 1; $i -le $Count; $i++) {
        try {
            $reply = Test-Connection -ComputerName $HostName -Count 1 -ErrorAction Stop
            # Windows PowerShell 5.1 exposes ResponseTime; PowerShell 7 exposes Latency.
            $ms = $null
            $r = @($reply)[0]
            if ($r) {
                $ms = Get-SafeProperty $r 'ResponseTime' $null
                if ($null -eq $ms) { $ms = Get-SafeProperty $r 'Latency' $null }
            }
            if ($null -ne $ms) { $samples += [double]$ms }
        } catch { $errors += $_.Exception.Message }
    }
    $summary = Get-LatencySummary -Values $samples
    $packetLoss = if ($Count -gt 0) { [math]::Round((($Count - $summary.Count) / $Count) * 100, 2) } else { 0 }
    return [pscustomobject]@{
        TargetHost = $HostName
        Sent       = $Count
        Received   = $summary.Count
        PacketLoss = $packetLoss
        AverageMs  = $summary.Average
        JitterMs   = $summary.Jitter
    }
}

function Get-InstantNetworkSnapshot {
    param([ValidateRange(1,30)][int]$Seconds=$script:CurrentSampleSeconds)
    Write-Status "Sampling network adapters and connections for $Seconds second(s)..." Info
    $adapters = @()
    $throughput = @()
    $connections = @()
    $profiles = @()
    $tests = New-Object System.Collections.Generic.List[object]
    $proxy = Get-ProxyState

    try {
        $first = @{}
        $targetFilter = if ($script:TargetAdapter -and $script:TargetAdapter -ne '*') { "*$($script:TargetAdapter)*" } else { '*' }
        $networkInterfaces=@([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { $_.Name -like $targetFilter -or $_.Description -like $targetFilter })
        foreach($adapter in $networkInterfaces){
            $stats=$adapter.GetIPv4Statistics();$ip=$adapter.GetIPProperties()
            $first[$adapter.Id]=[pscustomobject]@{Sent=[double]$stats.BytesSent;Received=[double]$stats.BytesReceived}
            $unicast=@($ip.UnicastAddresses|ForEach-Object{$_.Address})
            $adapters += [pscustomobject]@{
                Name=$adapter.Name;Description=$adapter.Description;Status=[string]$adapter.OperationalStatus
                LinkSpeed=('{0:N1} Mbps' -f ([double]$adapter.Speed/1MB));MacAddress=$adapter.GetPhysicalAddress().ToString()
                InterfaceIndex='';IPv4=(@($unicast|Where-Object AddressFamily -eq ([Net.Sockets.AddressFamily]::InterNetwork))-join ', ')
                IPv6=(@($unicast|Where-Object AddressFamily -eq ([Net.Sockets.AddressFamily]::InterNetworkV6))-join ', ')
                Gateway=(@($ip.GatewayAddresses|ForEach-Object{$_.Address})-join ', ')
                DnsServers=(@($ip.DnsAddresses)-join ', ')
            }
        }
        $clock=[Diagnostics.Stopwatch]::StartNew();Start-Sleep -Seconds $Seconds
        $secondInterfaces=@([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { $_.Name -like $targetFilter -or $_.Description -like $targetFilter })
        $clock.Stop()
        $elapsed=[math]::Max(0.1,$clock.Elapsed.TotalSeconds)
        $throughput=@($secondInterfaces|ForEach-Object{
            $adapter=$_;$stats=$adapter.GetIPv4Statistics();$before=$first[$adapter.Id]
            $sentRate=if($before){[math]::Max(0.0,([double]$stats.BytesSent-$before.Sent)/$elapsed)}else{0.0}
            $receivedRate=if($before){[math]::Max(0.0,([double]$stats.BytesReceived-$before.Received)/$elapsed)}else{0.0}
            [pscustomobject]@{
                Adapter=$adapter.Name;SendMbps=[math]::Round(($sentRate*8)/1MB,3);ReceiveMbps=[math]::Round(($receivedRate*8)/1MB,3)
                TotalSentGB=[math]::Round([double]$stats.BytesSent/1GB,3);TotalReceivedGB=[math]::Round([double]$stats.BytesReceived/1GB,3)
                ReceivedErrors=[double]$stats.IncomingPacketsWithErrors;OutboundErrors=[double]$stats.OutgoingPacketsWithErrors
                ReceivedDiscards=[double]$stats.IncomingPacketsDiscarded;OutboundDiscards=[double]$stats.OutgoingPacketsDiscarded
            }
        })
    }catch{}

    $tcpConnections=@()
    try{
        foreach($line in (& netstat.exe -ano -p tcp 2>$null)){
            $parts=@(($line.Trim()-split '\s+')|Where-Object{$_})
            if($parts.Count -ge 5 -and $parts[0] -eq 'TCP' -and $parts[3] -eq 'ESTABLISHED'){
                $local=$parts[1];$remote=$parts[2];$localSplit=$local.LastIndexOf(':');$remoteSplit=$remote.LastIndexOf(':')
                if($localSplit -gt 0 -and $remoteSplit -gt 0){
                    $tcpConnections += [pscustomobject]@{
                        LocalAddress=$local.Substring(0,$localSplit).Trim('[',']');LocalPort=[int]$local.Substring($localSplit+1)
                        RemoteAddress=$remote.Substring(0,$remoteSplit).Trim('[',']');RemotePort=[int]$remote.Substring($remoteSplit+1)
                        State='Established';OwningProcess=[int]$parts[4]
                    }
                }
            }
        }
    }catch{}
    $ownerPids=@($tcpConnections|Select-Object -ExpandProperty OwningProcess -Unique)
    $processById = @{}
    foreach ($ownerPid in $ownerPids) {
        try {
            $ownerProcess=Get-Process -Id $ownerPid -ErrorAction Stop
            $ownerName=[string]$ownerProcess.ProcessName
            $ownerApplication=[string](Get-SafeProperty $ownerProcess 'Description' $ownerName)
            if ([string]::IsNullOrWhiteSpace($ownerApplication)){$ownerApplication=$ownerName}
            $ownerPath=''
            try{$ownerPath=[string]$ownerProcess.Path}catch{}
            $processById[[int]$ownerPid]=[pscustomobject]@{
                Name=$ownerName;Application=$ownerApplication;Path=$ownerPath
                Instance="$ownerName [PID $ownerPid]"
            }
        } catch { }
    }
    try {
        $connections = @($tcpConnections | ForEach-Object {
            $ownerPid=[int]$_.OwningProcess
            $hasOwner=$processById.ContainsKey($ownerPid)
            $owner=if($hasOwner){$processById[$ownerPid]}else{$null}
            [pscustomobject]@{
                Protocol='TCP'; State=$_.State; LocalAddress=$_.LocalAddress; LocalPort=$_.LocalPort
                RemoteAddress=$_.RemoteAddress; RemotePort=$_.RemotePort
                IsPublic=(Test-PublicIPAddress $_.RemoteAddress); PID=$ownerPid
                ProcessName=if($hasOwner){$owner.Name}else{'Unavailable'}
                Application=if($hasOwner){$owner.Application}else{'Unavailable'}
                Path=if($hasOwner){$owner.Path}else{$null}
                Instance=if($hasOwner){$owner.Instance}else{"PID $ownerPid"}
            }
        } | Sort-Object ProcessName,RemoteAddress,RemotePort)
    } catch { }

    $profiles=@($adapters|Where-Object Status -eq 'Up'|ForEach-Object{
        [pscustomobject]@{Name=$_.Name;InterfaceAlias=$_.Name;NetworkCategory='Not queried';IPv4Connectivity=if($_.IPv4){'Configured'}else{'None'};IPv6Connectivity=if($_.IPv6){'Configured'}else{'None'}}
    })

    $gateway = @($adapters | Where-Object { $_.Status -eq 'Up' -and $_.Gateway } | Select-Object -First 1 -ExpandProperty Gateway)
    if ($gateway.Count -and $gateway[0]) {
        try {
            $diag = Get-PingDiagnostics -HostName $gateway[0] -Count 4
            $success = ($diag.Received -gt 0)
            $details = if($success) { "Loss: $($diag.PacketLoss)%, Avg: $($diag.AverageMs)ms, Jitter: $($diag.JitterMs)ms" } else { 'No ICMP reply' }
            $tests.Add([pscustomobject]@{Test='Default gateway';Target=$gateway[0];Success=$success;Details=$details;Diag=$diag})
        } catch { $tests.Add([pscustomobject]@{Test='Default gateway';Target=$gateway[0];Success=$false;Details=$_.Exception.Message;Diag=$null}) }
    }
    try {
        $diag = Get-PingDiagnostics -HostName $script:PingTarget -Count 4
        $success = ($diag.Received -gt 0)
        $details = if($success) { "Loss: $($diag.PacketLoss)%, Avg: $($diag.AverageMs)ms, Jitter: $($diag.JitterMs)ms" } else { 'No ICMP reply' }
        $tests.Add([pscustomobject]@{Test="Internet latency ($($script:PingTarget))";Target=$script:PingTarget;Success=$success;Details=$details;Diag=$diag})
    } catch { $tests.Add([pscustomobject]@{Test="Internet latency ($($script:PingTarget))";Target=$script:PingTarget;Success=$false;Details=$_.Exception.Message;Diag=$null}) }
    try {
        $dnsResult = @(Resolve-DnsName $script:DnsTarget -Type A -DnsOnly -QuickTimeout -ErrorAction Stop |
            Where-Object { $_.PSObject.Properties['IPAddress'] -and $_.IPAddress } |
            Select-Object -First 3 | ForEach-Object { $_.IPAddress })
        $tests.Add([pscustomobject]@{Test='DNS resolution';Target=$script:DnsTarget;Success=($dnsResult.Count -gt 0);Details=($dnsResult -join ', ');Diag=$null})
    } catch { $tests.Add([pscustomobject]@{Test='DNS resolution';Target=$script:DnsTarget;Success=$false;Details=$_.Exception.Message;Diag=$null}) }
    $tlsInspection = $false
    try {
        $httpsResult = Test-InternetEndpoint -Url $script:HttpsTarget -TimeoutSec 8
        if ($httpsResult.TlsIntercepted) { $tlsInspection = $true }
        $tests.Add([pscustomobject]@{Test='HTTPS internet';Target=$script:HttpsTarget;Success=$httpsResult.Success;Details=$httpsResult.Details;Diag=$null})
    } catch { $tests.Add([pscustomobject]@{Test='HTTPS internet';Target=$script:HttpsTarget;Success=$false;Details=$_.Exception.Message;Diag=$null}) }

    [pscustomobject]@{
        SampledAt=Get-Date; Adapters=$adapters; Throughput=$throughput; Profiles=$profiles
        Connections=$connections; PublicConnections=@($connections | Where-Object IsPublic)
        Tests=$tests.ToArray()
        Proxy=$proxy
        TlsInspection=$tlsInspection
    }
}

function Get-RawProcessSnapshot {
    param([switch]$IncludeMetadata)
    $cimMap = @{}
    if ($IncludeMetadata) {
        try {
            # Use the classic System.Management provider here rather than a
            # second CIM/WSMan query. This avoids a Windows PowerShell 5.1
            # provider crash observed after NetTCPIP enumeration.
            $searcher = New-Object System.Management.ManagementObjectSearcher(
                'SELECT ProcessId,ParentProcessId,ExecutablePath,CommandLine,ReadTransferCount,WriteTransferCount FROM Win32_Process'
            )
            foreach ($item in $searcher.Get()) {
                $cimMap[[int]$item.ProcessId] = $item
            }
            $searcher.Dispose()
        } catch { }
    }

    $map = @{}
    foreach ($process in (Get-Process -ErrorAction SilentlyContinue)) {
        try {
            $cim = $cimMap[$process.Id]
            $cpu = if ($null -ne $process.CPU) { [double]$process.CPU } else { 0.0 }
            $map[$process.Id] = [pscustomobject]@{
                Id             = $process.Id
                Name           = $process.ProcessName
                Application    = [string](Get-SafeProperty $process 'Description' '')
                Company        = [string](Get-SafeProperty $process 'Company' '')
                CpuSeconds     = $cpu
                WorkingSet     = [double]$process.WorkingSet64
                PrivateMemory  = [double]$process.PrivateMemorySize64
                Handles        = [int](Get-SafeProperty $process 'HandleCount' 0)
                Threads        = [int](Get-SafeProperty (Get-SafeProperty $process 'Threads' @()) 'Count' 0)
                Responding     = [bool](Get-SafeProperty $process 'Responding' $true)
                HasMainWindow  = -not [string]::IsNullOrWhiteSpace([string](Get-SafeProperty $process 'MainWindowTitle' ''))
                SessionId      = [int](Get-SafeProperty $process 'SessionId' -1)
                Path           = Get-SafeProperty $cim 'ExecutablePath' $null
                CommandLine    = Get-SafeProperty $cim 'CommandLine' $null
                ParentId       = [int](Get-SafeProperty $cim 'ParentProcessId' 0)
                ReadBytes      = [double](Get-SafeProperty $cim 'ReadTransferCount' 0)
                WriteBytes     = [double](Get-SafeProperty $cim 'WriteTransferCount' 0)
            }
        } catch { }
    }
    return $map
}

function Get-ProcessPerformanceSample {
    param([ValidateRange(1, 30)] [int]$Seconds = 2)

    Write-Status "Sampling process activity for $Seconds second(s)..." Info
    # Both snapshots must include the cumulative process I/O counters.  If the
    # first snapshot omits them, the second snapshot's lifetime totals are
    # incorrectly reported as activity during this short sample window.
    $first = Get-RawProcessSnapshot -IncludeMetadata
    $sampleClock = [Diagnostics.Stopwatch]::StartNew()
    Start-Sleep -Seconds $Seconds
    $second = Get-RawProcessSnapshot -IncludeMetadata
    $sampleClock.Stop()
    # CIM collection can take several seconds on a busy machine. CPU deltas must
    # use the real wall-clock interval between snapshots, not only Start-Sleep.
    $actualSeconds = [math]::Max(0.1, $sampleClock.Elapsed.TotalSeconds)
    $logical = [math]::Max(1, [Environment]::ProcessorCount)

    # Associate hosted Windows services with their owning process. This is
    # especially important for repeated svchost.exe instances.
    $servicesByPid = @{}
    try {
        foreach ($service in (Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.ProcessId -gt 0 })) {
            $servicePid = [int]$service.ProcessId
            if (-not $servicesByPid.ContainsKey($servicePid)) {
                $servicesByPid[$servicePid] = New-Object System.Collections.Generic.List[string]
            }
            $servicesByPid[$servicePid].Add("$($service.Name) [$($service.DisplayName)]")
        }
    } catch { }

    $nameCounts = @{}
    $instanceNumbers = @{}
    $currentSessionId = -1
    try { $currentSessionId = [int](Get-Process -Id $PID -ErrorAction Stop).SessionId } catch { }
    foreach ($group in ($second.Values | Group-Object Name)) {
        $nameCounts[$group.Name] = $group.Count
        $number = 1
        foreach ($item in ($group.Group | Sort-Object Id)) {
            $instanceNumbers[[int]$item.Id] = $number
            $number++
        }
    }

    $records = foreach ($id in $second.Keys) {
        $current = $second[$id]
        $previous = $first[$id]
        $parent = if ($current.ParentId -and $second.ContainsKey([int]$current.ParentId)) { $second[[int]$current.ParentId] } else { $null }
        $application = if ([string]::IsNullOrWhiteSpace($current.Application)) { $current.Name } else { $current.Application }
        $hostedServices = if ($servicesByPid.ContainsKey([int]$id)) { $servicesByPid[[int]$id] -join '; ' } else { '' }
        $sessionId = [int]$current.SessionId
        $session = if ($sessionId -lt 0) {
            'Unavailable'
        } elseif ($sessionId -eq 0) {
            'Services [0]'
        } elseif ($sessionId -eq $currentSessionId) {
            "Current [$sessionId]"
        } else {
            "Session [$sessionId]"
        }
        $executableFolder = ''
        if (-not [string]::IsNullOrWhiteSpace([string]$current.Path)) {
            try { $executableFolder = Split-Path -Path ([string]$current.Path) -Parent -ErrorAction Stop } catch { }
        }
        $cpuPercent = 0.0
        $readRate = 0.0
        $writeRate = 0.0
        if ($previous -and $current.Name -eq $previous.Name) {
            $cpuDelta = [math]::Max(0.0, $current.CpuSeconds - $previous.CpuSeconds)
            $cpuPercent = [math]::Min(100, [math]::Round((($cpuDelta / $actualSeconds) / $logical) * 100, 1))
            $readRate = [math]::Max(0.0, ($current.ReadBytes - $previous.ReadBytes) / $actualSeconds)
            $writeRate = [math]::Max(0.0, ($current.WriteBytes - $previous.WriteBytes) / $actualSeconds)
        }
        [pscustomobject]@{
            Name          = $current.Name
            PID           = [int]$id
            Instance      = "$($current.Name) [PID $id]"
            InstanceNumber= [int]$instanceNumbers[[int]$id]
            SameNameCount = [int]$nameCounts[$current.Name]
            Application   = $application
            Company       = $current.Company
            SessionId     = $sessionId
            Session       = $session
            ExecutableFolder = $executableFolder
            CPUPercent    = $cpuPercent
            WorkingSetMB  = [math]::Round($current.WorkingSet / 1MB, 1)
            PrivateMB     = [math]::Round($current.PrivateMemory / 1MB, 1)
            ReadMBps      = [math]::Round($readRate / 1MB, 2)
            WriteMBps     = [math]::Round($writeRate / 1MB, 2)
            Handles       = $current.Handles
            Threads       = $current.Threads
            Responding    = $current.Responding
            HasMainWindow = $current.HasMainWindow
            ParentPID     = $current.ParentId
            ParentName    = if ($parent) { $parent.Name } else { '' }
            ParentPath    = if ($parent) { $parent.Path } else { $null }
            HostedServices= $hostedServices
            Path          = $current.Path
            CommandLine   = $current.CommandLine
        }
    }
    return @($records)
}

function Get-ReliabilityEvents {
    param([int]$Hours = 24)
    $since = (Get-Date).AddHours(-$Hours)
    $events = New-Object System.Collections.Generic.List[object]
    $queries = @(
        @{ LogName = 'System'; Id = 41, 129, 153, 2004; StartTime = $since },
        @{ LogName = 'Application'; Id = 1000, 1001, 1002; StartTime = $since }
    )
    foreach ($query in $queries) {
        try {
            foreach ($evt in (Get-WinEvent -FilterHashtable $query -ErrorAction Stop | Select-Object -First 50)) {
                $message = if ($evt.Message) { ($evt.Message -replace '\s+', ' ').Trim() } else { 'Message unavailable' }
                if ($message.Length -gt 240) { $message = $message.Substring(0, 240) + '...' }
                $events.Add([pscustomobject]@{
                    Time     = $evt.TimeCreated
                    Log      = $evt.LogName
                    Id       = $evt.Id
                    Provider = $evt.ProviderName
                    Message  = $message
                })
            }
        } catch { }
    }
    return @($events | Sort-Object Time -Descending)
}

function Get-HistoricalIncidents {
    param([ValidateRange(1,365)] [int]$Days = 7)
    $since = (Get-Date).AddDays(-$Days)
    $incidents = New-Object System.Collections.Generic.List[object]
    $queries = @(
        @{ LogName='System'; Id=41,55,129,153,2004,6008; StartTime=$since },
        @{ LogName='Application'; Id=1000,1001,1002; StartTime=$since },
        @{ LogName='Microsoft-Windows-Diagnostics-Performance/Operational'; Id=100,101,102,103,109,110,200,201,202,203; StartTime=$since },
        @{ LogName='System'; ProviderName='Microsoft-Windows-DNS-Client'; StartTime=$since },
        @{ LogName='System'; ProviderName='Microsoft-Windows-Dhcp-Client'; StartTime=$since },
        @{ LogName='System'; ProviderName='Microsoft-Windows-TCPIP'; StartTime=$since },
        @{ LogName='System'; ProviderName='Microsoft-Windows-NDIS'; StartTime=$since },
        @{ LogName='Microsoft-Windows-WLAN-AutoConfig/Operational'; Id=8001,8002,8003,10000,10001,11000,11001,11004,12011,12012,12013; StartTime=$since },
        @{ LogName='Microsoft-Windows-NetworkProfile/Operational'; Id=10000,10001; StartTime=$since },
        @{ LogName='Microsoft-Windows-NCSI/Operational'; Level=2,3; StartTime=$since }
    )
    foreach ($query in $queries) {
        try {
            foreach ($evt in (Get-WinEvent -FilterHashtable $query -ErrorAction Stop | Select-Object -First 500)) {
                $rawMessage = if ($evt.Message) { [string]$evt.Message } else { 'Message unavailable' }
                $message = ($rawMessage -replace '\s+', ' ').Trim()
                if ($message.Length -gt 500) { $message = $message.Substring(0,500) + '...' }
                $category = switch ([int]$evt.Id) {
                    41   { 'Unexpected shutdown' }
                    55   { 'File system' }
                    129  { 'Storage timeout/reset' }
                    153  { 'Storage I/O retry' }
                    2004 { 'Resource exhaustion' }
                    6008 { 'Unexpected shutdown' }
                    1000 { 'Application crash' }
                    1001 { 'Windows error report' }
                    1002 { 'Application hang' }
                    { $_ -ge 100 -and $_ -le 110 } { 'Slow boot/startup'; break }
                    { $_ -ge 200 -and $_ -le 203 } { 'Slow shutdown'; break }
                    default { 'Reliability' }
                }
                if ($evt.ProviderName -match 'DNS') { $category='Network DNS' }
                elseif ($evt.ProviderName -match 'Dhcp') { $category='Network DHCP' }
                elseif ($evt.ProviderName -match 'TCPIP|NDIS') { $category='Network adapter/TCP-IP' }
                elseif ($evt.LogName -match 'WLAN-AutoConfig') {
                    $category = if ($evt.Id -in 8001,11000) {'Network Wi-Fi connected'}
                        elseif ($evt.Id -in 8003,11001) {'Network Wi-Fi disconnected'}
                        else {'Network Wi-Fi issue'}
                }
                elseif ($evt.LogName -match 'NetworkProfile') {
                    $category = if ($evt.Id -eq 10000) {'Network connected'}else{'Network disconnected'}
                }
                elseif ($evt.LogName -match 'NCSI') { $category='Internet connectivity issue' }
                $subject = [string]$evt.ProviderName
                if ($rawMessage -match '(?im)Faulting application name:\s*([^,\r\n]+)') { $subject = $matches[1].Trim() }
                elseif ($rawMessage -match '(?im)The program\s+([^\s]+)') { $subject = $matches[1].Trim() }
                elseif ($rawMessage -match '(?im)File Name\s*:\s*([^\r\n]+)') { $subject = $matches[1].Trim() }
                if ([int]$evt.Id -eq 1001) {
                    $werEventName = ''
                    $werP1 = ''
                    if ($rawMessage -match '(?im)Event Name:\s*([^\r\n]+)') { $werEventName = $matches[1].Trim() }
                    if ($rawMessage -match '(?im)^\s*P1:\s*([^\r\n]*)') { $werP1 = $matches[1].Trim() }
                    if ($werEventName -match 'LiveKernelEvent') {
                        $category = 'Kernel/hardware event'
                        $subject = if ($werP1) { "LiveKernelEvent (code $werP1)" } else { 'LiveKernelEvent' }
                    } elseif ($werEventName -match 'RADAR.*LEAK') {
                        $category = 'Memory leak warning'
                        $subject = if ($werP1) { $werP1 } else { $werEventName }
                    } elseif ($werEventName -match 'Hang') {
                        $category = 'Application hang'
                        $subject = if ($werP1) { "$werP1 ($werEventName)" } else { $werEventName }
                    } elseif ($werEventName -match 'Crash|BEX') {
                        $category = 'Application crash'
                        $subject = if ($werP1) { "$werP1 ($werEventName)" } else { $werEventName }
                    } elseif ($werEventName -match 'Store|Update|Install') {
                        $category = 'Update/install failure'
                        $subject = if ($werP1) { "$werP1 ($werEventName)" } else { $werEventName }
                    } elseif ($werEventName) {
                        $subject = if ($werP1) { "$werP1 ($werEventName)" } else { $werEventName }
                    }
                }
                $path = ''
                if ($rawMessage -match '(?im)Faulting application path:\s*([^\r\n]+)') { $path = $matches[1].Trim() }
                $incidents.Add([pscustomobject]@{
                    Time=$evt.TimeCreated; Category=$category; Subject=$subject; Path=$path
                    EventId=[int]$evt.Id; Provider=$evt.ProviderName; Log=$evt.LogName
                    Source='Windows Event Log'; Message=$message
                })
            }
        } catch { }
    }

    # Reliability Monitor sometimes retains application failures that have
    # already rolled out of the ordinary event queries.
    try {
        foreach ($record in (Get-CimInstance Win32_ReliabilityRecords -ErrorAction Stop |
            Where-Object { $_.TimeGenerated -ge $since -and [string]$_.Message -match '(?i)fail|stopped working|not responding|fault|crash|hang|hardware error' } |
            Sort-Object TimeGenerated -Descending | Select-Object -First 500)) {
            $sourceName = [string]$record.SourceName
            $category = if ($sourceName -match 'Hang') { 'Application hang' }
                elseif ($sourceName -match 'Application|AppCrash') { 'Application crash' }
                elseif ($sourceName -match 'Windows') { 'Windows reliability' }
                else { 'Reliability' }
            $message = ([string]$record.Message -replace '\s+', ' ').Trim()
            if ($message.Length -gt 500) { $message = $message.Substring(0,500) + '...' }
            $subject = if ($record.ProductName) { [string]$record.ProductName } else { $sourceName }
            $incidents.Add([pscustomobject]@{
                Time=$record.TimeGenerated; Category=$category; Subject=$subject; Path=''
                EventId=[int]$record.EventIdentifier; Provider=$sourceName; Log='Reliability Monitor'
                Source='Reliability Monitor'; Message=$message
            })
        }
    } catch { }

    $deduplicated = @($incidents | Sort-Object Time -Descending | Group-Object {
        '{0:yyyyMMddHHmmss}|{1}|{2}' -f $_.Time,$_.Category,$_.Subject
    } | ForEach-Object { $_.Group | Select-Object -First 1 })
    return @($deduplicated | Sort-Object Time -Descending)
}

function Get-HistoricalFindings {
    param([object[]]$Incidents, [int]$Days)
    $findings = New-Object System.Collections.Generic.List[object]
    $groups = @($Incidents | Group-Object Category | Sort-Object Count -Descending)
    foreach ($group in $groups) {
        $severity = switch ($group.Name) {
            'Resource exhaustion' { 'Critical' }
            'File system' { 'Critical' }
            'Storage timeout/reset' { 'Warning' }
            'Storage I/O retry' { 'Warning' }
            'Unexpected shutdown' { 'Warning' }
            'Kernel/hardware event' { 'Warning' }
            'Memory leak warning' { 'Warning' }
            'Internet connectivity issue' { 'Warning' }
            'Network adapter/TCP-IP' { 'Warning' }
            'Network Wi-Fi issue' { 'Warning' }
            'Network DNS' { if ($group.Count -ge 3) { 'Warning' } else { 'Info' } }
            'Network DHCP' { if ($group.Count -ge 3) { 'Warning' } else { 'Info' } }
            'Application hang' { if ($group.Count -ge 3) { 'Warning' } else { 'Info' } }
            'Application crash' { if ($group.Count -ge 3) { 'Warning' } else { 'Info' } }
            default { 'Info' }
        }
        $recommendation = switch -Regex ($group.Name) {
            'Resource exhaustion' { 'Inspect Event ID 2004 details for the process consuming committed memory, then monitor that application for growth.' }
            'Storage|File system' { 'Check drive health, firmware, connections, and free space; back up important data before repair operations.' }
            'shutdown' { 'Correlate the timestamp with power loss, thermal events, updates, and Kernel-Power details.' }
            'Kernel|hardware' { 'Inspect the LiveKernelEvent code and dump path; update graphics/chipset/storage drivers and check temperatures before replacing hardware.' }
            'Memory leak' { 'Run Live Monitor while using the named application and confirm sustained private-memory or handle growth before restarting, updating, or repairing it.' }
            'Network|Internet' { 'Correlate the timestamps with adapter, router, VPN, DNS, and ISP changes. Use Instant diagnosis now to test the current path.' }
            'Application' { 'Identify the repeatedly affected application below, update or repair it, and test without add-ins or extensions.' }
            'boot|startup' { 'Review startup applications and the detailed Diagnostics-Performance event for the delayed component.' }
            default { 'Open the matching incident details and correlate its timestamp with the user-observed slowdown.' }
        }
        $findings.Add((New-Finding $severity History "$($group.Count) '$($group.Name)' incident(s) were recorded during the last $Days day(s)." $recommendation))
    }
    $recurring = @($Incidents | Where-Object Subject | Group-Object Subject | Where-Object Count -ge 3 | Sort-Object Count -Descending | Select-Object -First 5)
    foreach ($item in $recurring) {
        $findings.Add((New-Finding Warning Recurrence "$($item.Name) appears in $($item.Count) historical incidents." 'Prioritize this component because repeated evidence is stronger than a single event. Confirm its executable path in incident details or the current-process report.'))
    }
    if ($findings.Count -eq 0) {
        $findings.Add((New-Finding Info History "No matching reliability or performance incident was found during the last $Days day(s)." 'Windows does not retain per-process CPU/RAM history by default. Use Live Monitor while reproducing the issue for time-series evidence.'))
    }
    return $findings.ToArray()
}

function Get-StartupSummary {
    try {
        return @(Get-CimInstance Win32_StartupCommand -ErrorAction Stop | Select-Object Name, Location, User, Command)
    } catch { return @() }
}

function Get-ServiceInventory {
    try {
        return @(Get-CimInstance Win32_Service -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{
                Name        = $_.Name
                DisplayName = $_.DisplayName
                State       = $_.State
                StartMode   = $_.StartMode
                ProcessId   = [int]$_.ProcessId
                Path        = $_.PathName
                Account     = $_.StartName
                ExitCode    = $_.ExitCode
            }
        })
    } catch { return @() }
}

function New-Finding {
    param(
        [ValidateSet('Critical','Warning','Info')] [string]$Severity,
        [string]$Area,
        [string]$Evidence,
        [string]$Recommendation
    )
    [pscustomobject]@{
        Severity       = $Severity
        Area           = $Area
        Evidence       = $Evidence
        Recommendation = $Recommendation
    }
}

function Get-SeverityRank {
    param([string]$Severity)
    switch ($Severity) { 'Critical' { 0 } 'Warning' { 1 } default { 2 } }
}

function Show-VerdictCard {
    # Compact "answer first" header shown at the top of every scan result.
    param([string]$Scope, [object[]]$Findings, $DurationMs = $null)
    $findings = @($Findings)
    $crit = @($findings | Where-Object { $_.Severity -eq 'Critical' }).Count
    $warn = @($findings | Where-Object { $_.Severity -eq 'Warning' }).Count
    $ok = @($findings | Where-Object { $_.Severity -notin @('Critical', 'Warning') }).Count
    $verdict = if ($crit -gt 0) { 'NEEDS ATTENTION' } elseif ($warn -gt 0) { 'SUB-OPTIMAL' } else { 'HEALTHY' }
    $color = if ($crit -gt 0) { 'Red' } elseif ($warn -gt 0) { 'Yellow' } else { 'Green' }
    Write-Host ''
    Write-Color ('=' * 62) $color
    Write-Color (" $Scope HEALTH: $verdict") $color
    Write-Color ('=' * 62) $color
    $durTxt = if ($null -ne $DurationMs) { "   |   $([math]::Round($DurationMs / 1000, 1))s" } else { '' }
    Write-Host (" {0} critical   {1} warning   {2} ok{3}   |   admin: {4}" -f $crit, $warn, $ok, $durTxt, $(if ($script:IsAdmin) { 'yes' } else { 'no' }))
    $top = @($findings | Sort-Object @{Expression = { Get-SeverityRank $_.Severity } } | Select-Object -First 1)
    if ($top.Count -and $top[0].Severity -in @('Critical', 'Warning')) {
        Write-Host (" Top issue: {0}" -f $top[0].Evidence)
    }
}

function Show-TopActions {
    param([object[]]$Findings, [int]$Count = 3)
    $ranked = @(@($Findings) | Sort-Object @{Expression = { Get-SeverityRank $_.Severity } } | Select-Object -First $Count)
    if ($ranked.Count -eq 0) { return }
    Write-Host ''
    Write-Color 'TOP ACTIONS' Cyan
    $i = 1
    foreach ($f in $ranked) {
        $tag = switch ($f.Severity) { 'Critical' { '[CRITICAL]' } 'Warning' { '[WARNING] ' } default { '[INFO]    ' } }
        $color = switch ($f.Severity) { 'Critical' { 'Red' } 'Warning' { 'Yellow' } default { 'Gray' } }
        Write-Color (" {0}. {1} {2}: {3}" -f $i, $tag, $f.Area, $f.Evidence) $color
        if (-not [string]::IsNullOrWhiteSpace($f.Recommendation)) { Write-Host ("      -> {0}" -f $f.Recommendation) }
        $i++
    }
    Write-Host ''
}

function Get-NetworkFindings {
    param($Network)
    $findings = New-Object System.Collections.Generic.List[object]
    if (-not $Network) { return @() }
    $upAdapters = @($Network.Adapters | Where-Object Status -eq 'Up')
    if ($upAdapters.Count -eq 0) {
        $findings.Add((New-Finding Critical Network 'No network adapter reports an Up state.' 'Enable the intended adapter and check airplane mode, cable, Wi-Fi association, and the device driver.'))
    }
    $dns = $Network.Tests | Where-Object Test -eq 'DNS resolution' | Select-Object -First 1
    $https = $Network.Tests | Where-Object Test -eq 'HTTPS internet' | Select-Object -First 1
    if ($dns -and -not $dns.Success) {
        $findings.Add((New-Finding Warning Network "DNS resolution failed: $($dns.Details)" 'Verify the configured DNS servers, VPN/proxy policy, and router/ISP DNS. Test with another known resolver only if policy permits.'))
    }
    if ($https -and -not $https.Success) {
        $findings.Add((New-Finding Warning Internet "HTTPS connectivity test failed: $($https.Details)" 'Check captive portal, proxy/VPN, firewall, date/time, router, and ISP status. A blocked Microsoft test endpoint alone does not prove total internet loss.'))
    }
    $errorStats = @($Network.Throughput | Where-Object { ($_.ReceivedErrors+$_.OutboundErrors) -gt 0 })
    if ($errorStats.Count) {
        $summary = ($errorStats | ForEach-Object { "$($_.Adapter): RX errors $($_.ReceivedErrors), TX errors $($_.OutboundErrors)" }) -join '; '
        $findings.Add((New-Finding Warning Network "Adapter error counters are non-zero: $summary" 'Repeat the sample and compare whether counters increase. Check cable/signal, adapter driver, power saving, and switch/router port.'))
    }

    foreach ($test in $Network.Tests) {
        if ($null -ne $test.psobject.properties['Diag'] -and $test.Diag) {
            if ($test.Diag.PacketLoss -gt $script:MaxPacketLoss) {
                $findings.Add((New-Finding Warning Network "$($test.Test) packet loss is $($test.Diag.PacketLoss)% (Threshold: $($script:MaxPacketLoss)%)." 'Packet loss causes severe slowdowns. Check Wi-Fi interference, cabling, or router load.'))
            } elseif ($test.Diag.AverageMs -gt $script:MaxLatency) {
                $findings.Add((New-Finding Warning Network "$($test.Test) average latency is high ($($test.Diag.AverageMs)ms, Threshold: $($script:MaxLatency)ms)." 'High latency affects interactivity. Check background downloads, routing, or ISP issues.'))
            } elseif ($test.Diag.JitterMs -gt $script:MaxJitter) {
                $findings.Add((New-Finding Warning Network "$($test.Test) jitter is high ($($test.Diag.JitterMs)ms, Threshold: $($script:MaxJitter)ms)." 'High jitter indicates an unstable connection. This degrades voice/video calls significantly.'))
            }
        }
    }

    if ($Network.Proxy -and $Network.Proxy.ProxyEnabled) {
        $proxyDetails = "Server: $($Network.Proxy.ProxyServer) " + $(if($Network.Proxy.AutoConfigUrl){"PAC: $($Network.Proxy.AutoConfigUrl)"}else{""})
        $findings.Add((New-Finding Warning Network "A system proxy or VPN interceptor is configured. ($proxyDetails)" 'Proxies can silently degrade TTFB and connection speed. Verify if this is required by your organization or VPN.'))
    }
    if ($Network.PSObject.Properties['TlsInspection'] -and $Network.TlsInspection) {
        $findings.Add((New-Finding Info Internet 'HTTPS reached the server but its TLS certificate was not trusted - a TLS-inspection proxy or VPN is intercepting encrypted traffic (this is NOT an internet outage).' 'Confirm whether your VPN/RMM/antivirus does TLS inspection. It can add latency and break certificate pinning; disable it to test whether it contributes to the slowdown.'))
    }

    $reviewPorts = @(25,587,465,2525,4444,6667,31337,12345)
    $unusual = @($Network.PublicConnections | Where-Object { $reviewPorts -contains $_.RemotePort })
    if ($unusual.Count) {
        $targets = ($unusual | Select-Object -First 5 | ForEach-Object { "$($_.Application) [PID $($_.PID)] -> $($_.RemoteAddress):$($_.RemotePort)" }) -join '; '
        $findings.Add((New-Finding Warning Network "Connections using uncommon/mail review ports were observed: $targets" 'Confirm the owning application and expected server. Unexpected outbound mail ports might indicate spam/malware.'))
    }
    return $findings.ToArray()
}

function Get-DiagnosticFindings {
    param($System, [object[]]$Processes, [object[]]$Events, [object[]]$Startup, [object[]]$Services)
    $findings = New-Object System.Collections.Generic.List[object]
    $stoppedAutomaticServices = @($Services | Where-Object { $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' })

    if ($System.CpuPercent -ge $script:Config.CpuCriticalPercent) {
        $topCpu = $Processes | Sort-Object CPUPercent -Descending | Select-Object -First 1
        $cpuAdvice = if ($topCpu.CPUPercent -ge 25) {
            'Close or pause unnecessary work in the listed process. If sustained, update or repair that application and check cooling/power mode.'
        } else {
            'No single sampled process explains the system reading. Repeat Monitor mode; distributed workload, a short spike, drivers, interrupts, or kernel work may be responsible.'
        }
        $findings.Add((New-Finding Critical CPU "Overall CPU is $($System.CpuPercent)%; top sampled process is $($topCpu.Name) at $($topCpu.CPUPercent)%." $cpuAdvice))
    } elseif ($System.CpuPercent -ge $script:Config.CpuWarningPercent) {
        $findings.Add((New-Finding Warning CPU "Overall CPU is $($System.CpuPercent)% during this snapshot." 'Repeat the sample for 30-60 seconds. Investigate a process only if it remains near the top.'))
    }

    if ($System.MemoryPercent -ge $script:Config.MemoryCriticalPercent) {
        $topRam = $Processes | Sort-Object WorkingSetMB -Descending | Select-Object -First 1
        $findings.Add((New-Finding Critical Memory "RAM use is $($System.MemoryPercent)% with $($System.AvailableMemoryGB) GB available; $($topRam.Name) uses $($topRam.WorkingSetMB) MB." 'Save work, close unnecessary applications/tabs, and inspect repeated growth with Monitor mode before concluding there is a leak.'))
    } elseif ($System.MemoryPercent -ge $script:Config.MemoryWarningPercent) {
        $findings.Add((New-Finding Warning Memory "RAM use is $($System.MemoryPercent)% and commit use is $($System.CommitPercent)%." 'Review the top-memory table. Keep the Windows page file system-managed and reduce unneeded startup applications.'))
    }

    if ($null -ne $System.DiskBusyPercent -and $System.DiskBusyPercent -ge $script:Config.DiskCriticalPercent) {
        $io = $Processes | Sort-Object @{Expression={ $_.ReadMBps + $_.WriteMBps }} -Descending | Select-Object -First 1
        $findings.Add((New-Finding Critical Disk "Disk active time is $($System.DiskBusyPercent)%; highest sampled I/O is $($io.Name) at $([math]::Round($io.ReadMBps + $io.WriteMBps,2)) MB/s." 'Allow updates/scans to finish or pause the responsible application. Check storage health if high active time persists with very low throughput.'))
    } elseif ($null -ne $System.DiskBusyPercent -and $System.DiskBusyPercent -ge $script:Config.DiskWarningPercent) {
        $findings.Add((New-Finding Warning Disk "Disk active time is $($System.DiskBusyPercent)% in this snapshot." 'Repeat the sample and correlate with the process I/O table before taking action.'))
    }

    foreach ($volume in $System.Volumes) {
        if ($volume.FreePercent -le $script:Config.FreeSpaceCriticalPercent) {
            $findings.Add((New-Finding Critical Storage "$($volume.Drive) has only $($volume.FreeGB) GB free ($($volume.FreePercent)%)." 'Use Windows Storage settings to remove temporary files or move personal data. Keep at least 10-15% free.'))
        } elseif ($volume.FreePercent -le $script:Config.FreeSpaceWarningPercent) {
            $findings.Add((New-Finding Warning Storage "$($volume.Drive) has $($volume.FreeGB) GB free ($($volume.FreePercent)%)." 'Plan cleanup using Windows Storage settings; do not manually delete unknown system folders.'))
        }
    }

    foreach ($process in ($Processes | Where-Object {
        -not $_.Responding -and $_.HasMainWindow -and
        ($_.CPUPercent -ge 1 -or ($_.ReadMBps + $_.WriteMBps) -ge 0.1)
    } | Select-Object -First 5)) {
        $findings.Add((New-Finding Warning Application "$($process.Name) (PID $($process.PID)) was not responding." 'Wait briefly for recovery; if it remains hung, save other work and end only this task from Task Manager.'))
    }
    foreach ($process in ($Processes | Where-Object {
        $_.PID -gt 4 -and $_.Name -notin @('System','Registry','Memory Compression') -and
        ($_.Handles -ge $script:Config.HandleWarningCount -or $_.Threads -ge $script:Config.ThreadWarningCount)
    } | Select-Object -First 5)) {
        $findings.Add((New-Finding Warning Process "$($process.Name) (PID $($process.PID)) has $($process.Handles) handles and $($process.Threads) threads." 'Use Monitor mode to verify continued growth. A high single reading alone does not prove a leak.'))
    }
    foreach ($process in ($Processes | Where-Object { $_.WorkingSetMB -ge $script:Config.ProcessMemoryWarningMB } | Sort-Object WorkingSetMB -Descending | Select-Object -First 5)) {
        $findings.Add((New-Finding Info Process "$($process.Name) (PID $($process.PID)) uses $($process.WorkingSetMB) MB of working memory." 'Confirm that usage matches the workload. Use Monitor mode to distinguish a stable cache from continued growth.'))
    }

    $resourceEvents = @($Events | Where-Object { $_.Id -in 41,129,153,2004 })
    if ($resourceEvents.Count -gt 0) {
        $ids = ($resourceEvents | Group-Object Id | ForEach-Object { "ID $($_.Name): $($_.Count)" }) -join ', '
        $findings.Add((New-Finding Warning Reliability "Recent system/resource events found: $ids." 'Review the event section and timestamps. Storage reset events (129/153) merit drive, cable, firmware, and health checks.'))
    }
    $appEvents = @($Events | Where-Object { $_.Id -in 1000,1001,1002 })
    if ($appEvents.Count -ge 3) {
        $findings.Add((New-Finding Warning Reliability "$($appEvents.Count) application crash/hang events occurred in the selected period." 'Identify the repeating application/provider, update it, and test without its add-ins or extensions.'))
    }
    if ($Startup.Count -gt 20) {
        $findings.Add((New-Finding Info Startup "$($Startup.Count) startup entries were detected." 'Disable only unnecessary high-impact entries in Task Manager > Startup apps; do not disable security or hardware services blindly.'))
    }
    if ($stoppedAutomaticServices.Count -gt 0) {
        $names = (($stoppedAutomaticServices | Select-Object -First 5 -ExpandProperty Name) -join ', ')
        $findings.Add((New-Finding Info Services "$($stoppedAutomaticServices.Count) automatic service(s) are stopped (examples: $names)." 'Investigate only services related to an observed symptom; some delayed/trigger-start services may be stopped normally.'))
    }
    if ($findings.Count -eq 0) {
        $findings.Add((New-Finding Info System 'No threshold was exceeded in this snapshot.' 'If the slowdown is intermittent, run Monitor mode while reproducing it and use Full diagnosis afterward.'))
    }
    # Avoid a PowerShell 7 dynamic-binder edge case when coercing List[object]
    # directly with @(...). ToArray() is also compatible with Windows PowerShell 5.1.
    return $findings.ToArray()
}

function Get-HealthLabel {
    param([object[]]$Findings)
    if (@($Findings | Where-Object Severity -eq 'Critical').Count -gt 0) { return 'Critical' }
    if (@($Findings | Where-Object Severity -eq 'Warning').Count -gt 0) { return 'Needs attention' }
    return 'Good'
}

function Show-ProcessTable {
    param([object[]]$Processes, [ValidateSet('CPU','Memory','IO')] [string]$SortBy, [int]$Count = 10)
    $sorted = switch ($SortBy) {
        'Memory' { $Processes | Sort-Object WorkingSetMB -Descending }
        'IO' { $Processes | Sort-Object @{Expression={ $_.ReadMBps + $_.WriteMBps }} -Descending }
        default { $Processes | Sort-Object CPUPercent -Descending }
    }
    $sorted | Select-Object -First $Count Name, PID, Application, Session, CPUPercent, WorkingSetMB, ReadMBps, WriteMBps |
        Format-Table -AutoSize | Out-Host
}

function Get-DuplicateProcessExplanation {
    param($Process)
    $name = ([string]$Process.Name).ToLowerInvariant()
    if ($name -eq 'svchost') {
        if (-not [string]::IsNullOrWhiteSpace($Process.HostedServices)) {
            return "Windows separates service groups for reliability and security. This instance hosts: $($Process.HostedServices)"
        }
        return 'Windows uses separate Service Host instances to isolate service groups. PID and hosted-service names distinguish them.'
    }
    if ($name -match '^(chrome|msedge|firefox|msedgewebview2|code|chatgpt|teams|discord|slack|spotify)$') {
        return 'This application uses a multi-process design: the main UI, tabs/views, extensions, GPU, network, and crash handling may run in separate processes. PID and command line distinguish their roles.'
    }
    if ($name -eq 'conhost') {
        return 'Windows normally creates a Console Window Host for separate console applications or sessions.'
    }
    if ($name -eq 'runtimebroker') {
        return 'Runtime Broker instances mediate permissions and background activity for different Windows applications.'
    }
    if ($name -eq 'dllhost') {
        return 'COM Surrogate instances isolate COM components so one component failure does not crash Explorer or another application.'
    }
    if ($name -match '^(searchhost|startmenuexperiencehost|textinputhost|sihost)$') {
        return 'Windows shell components can run separate instances by user session or isolated feature.'
    }
    return 'The same executable was started more than once, or it created worker processes. Treat each PID as a separate instance and compare its path, parent, and command line.'
}

function Show-ProcessIdentityDetails {
    param([object[]]$Processes)
    $selected = @(
        @($Processes | Sort-Object CPUPercent -Descending | Select-Object -First 5) +
        @($Processes | Sort-Object WorkingSetMB -Descending | Select-Object -First 5) +
        @($Processes | Sort-Object @{Expression={ $_.ReadMBps + $_.WriteMBps }} -Descending | Select-Object -First 5) |
        Sort-Object PID -Unique
    )
    $script:LastSelectedProcesses = $selected
    Write-Title 'APPLICATION, PROCESS INSTANCE, SESSION, AND EXECUTABLE FOLDER'
    $index = 1
    foreach ($process in $selected) {
        $path = if ([string]::IsNullOrWhiteSpace($process.Path)) { 'Unavailable (system process or access denied)' } else { $process.Path }
        $folder = if ([string]::IsNullOrWhiteSpace($process.ExecutableFolder)) { 'Unavailable (system process or access denied)' } else { $process.ExecutableFolder }
        $company = if ([string]::IsNullOrWhiteSpace($process.Company)) { 'Unavailable' } else { $process.Company }
        $parent = if ([string]::IsNullOrWhiteSpace($process.ParentName)) { 'Unavailable' } else { "$($process.ParentName) [PID $($process.ParentPID)]" }
        Write-Color ("{0}. {1}" -f $index, $process.Application) Cyan
        Write-Host "   Instance : $($process.Name) [PID $($process.PID)] (instance $($process.InstanceNumber) of $($process.SameNameCount) with this name)"
        Write-Host "   Session  : $($process.Session)"
        Write-Host "   Folder   : $folder"
        Write-Host "   Path     : $path"
        Write-Host "   Company  : $company"
        Write-Host "   Parent   : $parent"
        if (-not [string]::IsNullOrWhiteSpace($process.HostedServices)) {
            Write-Host "   Services : $($process.HostedServices)"
        }
        if ($process.SameNameCount -gt 1) {
            Write-Host "   Repeated : $(Get-DuplicateProcessExplanation $process)"
        }
        $index++
    }
    Write-Host 'Note: Session IDs, executable folders, full paths, and command lines for every sampled process are included in the CSV and JSON reports.'
}

function Show-NetworkSnapshot {
    param($Network)
    if (-not $Network) { return }
    Write-Title 'INSTANT NETWORK AND INTERNET STATUS'
    Write-Host "Adapters: $($Network.Adapters.Count) | Established TCP: $($Network.Connections.Count) | Public endpoints: $($Network.PublicConnections.Count)"
    Write-Host 'Connectivity tests:'
    foreach ($test in $Network.Tests) {
        Write-Status ("{0} -> {1}: {2}" -f $test.Test,$test.Target,$test.Details) $(if($test.Success){'Good'}else{'Warning'})
    }
    Write-Host ''
    if ($Network.Proxy -and $Network.Proxy.ProxyEnabled) {
        Write-Status "System Proxy is ENABLED. Server: $($Network.Proxy.ProxyServer) PAC: $($Network.Proxy.AutoConfigUrl)" Warning
        Write-Host ''
    }
    $Network.Profiles | Format-Table Name,InterfaceAlias,NetworkCategory,IPv4Connectivity,IPv6Connectivity -AutoSize | Out-Host
    Write-Host 'Adapter addresses and configuration:'
    foreach ($adapter in $Network.Adapters) {
        Write-Color "$($adapter.Name) - $($adapter.Description)" Cyan
        Write-Host "   Status/Speed : $($adapter.Status) / $($adapter.LinkSpeed)"
        Write-Host "   IPv4         : $($adapter.IPv4)"
        Write-Host "   Gateway      : $($adapter.Gateway)"
        Write-Host "   DNS          : $($adapter.DnsServers)"
    }
    Write-Host 'Current throughput and cumulative adapter counters:'
    $Network.Throughput | Format-Table Adapter,SendMbps,ReceiveMbps,TotalSentGB,TotalReceivedGB,ReceivedErrors,OutboundErrors -AutoSize | Out-Host

    Write-Title 'CURRENT PUBLIC INTERNET CONNECTIONS BY APPLICATION'
    $connectionIndex=1
    $script:LastSelectedProcesses = @()
    foreach ($connection in ($Network.PublicConnections | Select-Object -First 30)) {
        $script:LastSelectedProcesses += [pscustomobject]@{
            Name = $connection.ProcessName
            PID = $connection.PID
        }
        Write-Color ("{0}. {1} [PID {2}] -> {3}:{4}" -f $connectionIndex,$connection.Application,$connection.PID,$connection.RemoteAddress,$connection.RemotePort) Cyan
        Write-Host "   Process : $($connection.ProcessName) | Local: $($connection.LocalAddress):$($connection.LocalPort)"
        Write-Host "   Path    : $(if($connection.Path){$connection.Path}else{'Unavailable'})"
        $connectionIndex++
    }
    if ($Network.PublicConnections.Count -gt 30) {
        Write-Host "Showing 30 of $($Network.PublicConnections.Count). The network CSV, JSON, and HTML reports contain all connections."
    } elseif ($Network.PublicConnections.Count -eq 0) { Write-Host 'No established public TCP endpoint was captured in this snapshot.' }
}

function Get-PingReplyMs {
    param($Reply)
    if (-not $Reply) { return $null }
    $value = Get-SafeProperty $Reply 'ResponseTime' $null      # Windows PowerShell 5.1
    if ($null -eq $value) { $value = Get-SafeProperty $Reply 'Latency' $null }  # PowerShell 7+
    if ($null -ne $value) { return [double]$value }
    return $null
}

function Get-DefaultGatewayAddress {
    param($Network)
    if ($Network) {
        $g = @($Network.Adapters | Where-Object { $_.Status -eq 'Up' -and $_.Gateway } | Select-Object -First 1 -ExpandProperty Gateway)
        if ($g.Count -and $g[0]) { return (($g[0] -split ',')[0]).Trim() }
    }
    try {
        $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Sort-Object RouteMetric | Select-Object -First 1
        if ($route -and $route.NextHop) { return [string]$route.NextHop }
    } catch { }
    return $null
}

function Measure-LinkQuality {
    <#
        Sends many sequential pings and returns loss, average/min/max latency,
        jitter (standard deviation), and a count of latency spikes. A longer
        sample is essential to catch INTERMITTENT wireless/ADSL problems that a
        4-ping check misses entirely.
    #>
    param([string]$HostName, [int]$Count = 20, [int]$SpikeMs = 150)
    $samples = New-Object System.Collections.Generic.List[double]
    for ($i = 0; $i -lt $Count; $i++) {
        try {
            $reply = Test-Connection -ComputerName $HostName -Count 1 -ErrorAction Stop
            $ms = Get-PingReplyMs (@($reply)[0])
            if ($null -ne $ms) { $samples.Add($ms) }
        } catch { }
    }
    $arr = $samples.ToArray()
    $received = $arr.Count
    $loss = if ($Count -gt 0) { [math]::Round((($Count - $received) / $Count) * 100, 1) } else { 0 }
    $avg = $null; $min = $null; $max = $null; $jitter = $null; $spikes = 0
    if ($received -gt 0) {
        $stats = $arr | Measure-Object -Average -Minimum -Maximum
        $avg = [math]::Round($stats.Average, 1)
        $min = [math]::Round($stats.Minimum, 1)
        $max = [math]::Round($stats.Maximum, 1)
        $jitter = Get-StandardDeviation -Values $arr
        $spikes = @($arr | Where-Object { $_ -ge $SpikeMs -or ($avg -gt 0 -and $_ -ge ($avg * 3)) }).Count
    }
    [pscustomobject]@{
        Target = $HostName; Sent = $Count; Received = $received; LossPercent = $loss
        AvgMs = $avg; MinMs = $min; MaxMs = $max; JitterMs = $jitter; Spikes = $spikes
    }
}

function Measure-LinkQualityPair {
    <#
        Runs the gateway and internet ping tests CONCURRENTLY in runspaces (halving
        the wall-clock of the two biggest sequential probes). Falls back to sequential
        Measure-LinkQuality if runspaces are unavailable or fail.
    #>
    param([string]$GatewayHost, [string]$InternetHost, [int]$Count = 20, [int]$SpikeMs = 150)
    $worker = {
        param($target, $count, $spikeMs)
        if ([string]::IsNullOrWhiteSpace($target)) { return $null }
        $samples = New-Object System.Collections.Generic.List[double]
        for ($i = 0; $i -lt $count; $i++) {
            try {
                $reply = Test-Connection -ComputerName $target -Count 1 -ErrorAction Stop
                $obj = @($reply)[0]; $ms = $null
                if ($obj) {
                    $p = $obj.PSObject.Properties['ResponseTime']; if ($p -and $null -ne $p.Value) { $ms = [double]$p.Value }
                    if ($null -eq $ms) { $p = $obj.PSObject.Properties['Latency']; if ($p -and $null -ne $p.Value) { $ms = [double]$p.Value } }
                }
                if ($null -ne $ms) { $samples.Add($ms) }
            } catch { }
        }
        $arr = $samples.ToArray(); $recv = $arr.Count
        $loss = if ($count -gt 0) { [math]::Round((($count - $recv) / $count) * 100, 1) } else { 0 }
        $avg = $null; $min = $null; $max = $null; $jit = $null; $spikes = 0
        if ($recv -gt 0) {
            $m = $arr | Measure-Object -Average -Minimum -Maximum
            $avg = [math]::Round($m.Average, 1); $min = [math]::Round($m.Minimum, 1); $max = [math]::Round($m.Maximum, 1)
            $mean = $m.Average
            $var = ($arr | ForEach-Object { [math]::Pow($_ - $mean, 2) } | Measure-Object -Average).Average
            $jit = [math]::Round([math]::Sqrt($var), 2)
            $spikes = @($arr | Where-Object { $_ -ge $spikeMs -or ($avg -gt 0 -and $_ -ge ($avg * 3)) }).Count
        }
        [pscustomobject]@{ Target = $target; Sent = $count; Received = $recv; LossPercent = $loss; AvgMs = $avg; MinMs = $min; MaxMs = $max; JitterMs = $jit; Spikes = $spikes }
    }
    $pair = [pscustomobject]@{ Gateway = $null; Internet = $null }
    try {
        $pool = [runspacefactory]::CreateRunspacePool(1, 2); $pool.Open()
        $jobs = @()
        foreach ($t in @(@{ Key = 'Gateway'; Host = $GatewayHost }, @{ Key = 'Internet'; Host = $InternetHost })) {
            if ([string]::IsNullOrWhiteSpace($t.Host)) { continue }
            $ps = [powershell]::Create(); $ps.RunspacePool = $pool
            [void]$ps.AddScript($worker).AddArgument($t.Host).AddArgument($Count).AddArgument($SpikeMs)
            $jobs += [pscustomobject]@{ Key = $t.Key; PS = $ps; Async = $ps.BeginInvoke() }
        }
        foreach ($j in $jobs) {
            try { $r = @($j.PS.EndInvoke($j.Async))[-1]; if ($j.Key -eq 'Gateway') { $pair.Gateway = $r } else { $pair.Internet = $r } } catch { }
            try { $j.PS.Dispose() } catch { }
        }
        $pool.Close(); $pool.Dispose()
    } catch {
        # Sequential fallback.
        if ($GatewayHost) { $pair.Gateway = Measure-LinkQuality -HostName $GatewayHost -Count $Count -SpikeMs $SpikeMs }
        $pair.Internet = Measure-LinkQuality -HostName $InternetHost -Count $Count -SpikeMs $SpikeMs
    }
    if ($GatewayHost -and -not $pair.Gateway) { $pair.Gateway = Measure-LinkQuality -HostName $GatewayHost -Count $Count -SpikeMs $SpikeMs }
    if (-not $pair.Internet) { $pair.Internet = Measure-LinkQuality -HostName $InternetHost -Count $Count -SpikeMs $SpikeMs }
    return $pair
}

function Get-WlanRadioInfo {
    # Parses `netsh wlan show interfaces` for the connected radio's live metrics.
    $lines = @()
    try { $lines = @(& netsh.exe wlan show interfaces 2>$null) } catch { return $null }
    if (-not $lines -or $lines.Count -eq 0) { return $null }
    $map = @{}
    foreach ($line in $lines) {
        $idx = $line.IndexOf(':')
        if ($idx -gt 0) {
            $key = $line.Substring(0, $idx).Trim()
            $val = $line.Substring($idx + 1).Trim()
            if ($key -and -not $map.ContainsKey($key)) { $map[$key] = $val }
        }
    }
    $pick = {
        param([string[]]$Keys)
        foreach ($k in $Keys) { if ($map.ContainsKey($k) -and $map[$k]) { return [string]$map[$k] } }
        return ''
    }
    $state = & $pick @('State')
    if ([string]::IsNullOrWhiteSpace($state)) { return $null }
    $signalText = & $pick @('Signal')
    $signal = $null; if ($signalText -match '(\d+)') { $signal = [int]$matches[1] }
    $channelText = & $pick @('Channel')
    $channel = $null; if ($channelText -match '(\d+)') { $channel = [int]$matches[1] }
    $band = & $pick @('Band')
    if ([string]::IsNullOrWhiteSpace($band) -and $channel) { $band = if ($channel -le 14) { '2.4 GHz' } else { '5 GHz' } }
    $rxText = & $pick @('Receive rate (Mbps)')
    $txText = & $pick @('Transmit rate (Mbps)')
    $rx = $null; if ($rxText -match '([\d\.]+)') { $rx = [double]$matches[1] }
    $tx = $null; if ($txText -match '([\d\.]+)') { $tx = [double]$matches[1] }
    [pscustomobject]@{
        Present = $true
        State = $state
        Ssid = (& $pick @('SSID'))
        Bssid = (& $pick @('BSSID'))
        RadioType = (& $pick @('Radio type'))
        Authentication = (& $pick @('Authentication'))
        Band = $band
        Channel = $channel
        SignalPercent = $signal
        ReceiveMbps = $rx
        TransmitMbps = $tx
    }
}

function Get-WlanChannelScan {
    # Parses `netsh wlan show networks mode=bssid` to gauge co-channel congestion.
    param([int]$CurrentChannel = 0, [string]$Band = '')
    $lines = @()
    try { $lines = @(& netsh.exe wlan show networks mode=bssid 2>$null) } catch { return $null }
    if (-not $lines -or $lines.Count -eq 0) { return $null }
    $aps = New-Object System.Collections.Generic.List[object]
    $currentSsid = ''
    $pendingSignal = $null
    foreach ($line in $lines) {
        $trim = $line.Trim()
        if ($trim -match '^SSID\s+\d+\s*:\s*(.*)$') { $currentSsid = $matches[1].Trim(); continue }
        if ($trim -match '^Signal\s*:\s*(\d+)%') { $pendingSignal = [int]$matches[1]; continue }
        if ($trim -match '^Channel\s*:\s*(\d+)') {
            $aps.Add([pscustomobject]@{ Ssid = $currentSsid; Channel = [int]$matches[1]; SignalPercent = $pendingSignal })
            $pendingSignal = $null
        }
    }
    if ($aps.Count -eq 0) { return $null }
    $is24 = ($Band -match '2\.4') -or ($CurrentChannel -gt 0 -and $CurrentChannel -le 14)
    $sameChannel = @($aps | Where-Object { $_.Channel -eq $CurrentChannel })
    $overlapping = @(if ($is24) {
        $aps | Where-Object { $_.Channel -ne $CurrentChannel -and [math]::Abs($_.Channel - $CurrentChannel) -le 4 }
    })
    $byChannel = @($aps | Group-Object Channel | Sort-Object Count -Descending |
        ForEach-Object { [pscustomobject]@{ Channel = [int]$_.Name; Count = $_.Count } })
    [pscustomobject]@{
        TotalNetworks = $aps.Count
        CurrentChannel = $CurrentChannel
        Is24GHz = $is24
        SameChannelCount = $sameChannel.Count
        OverlapCount = $overlapping.Count
        BusiestChannels = @($byChannel | Select-Object -First 6)
        Networks = $aps.ToArray()
    }
}

function Get-WifiPowerSaving {
    param([string]$AdapterName)
    try {
        $adapters = @(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' })
        $wifi = if ($AdapterName) { $adapters | Where-Object { $_.Name -like "*$AdapterName*" } | Select-Object -First 1 } else { $null }
        if (-not $wifi) { $wifi = $adapters | Where-Object { $_.InterfaceDescription -match '(?i)wi-?fi|wireless|802\.11|WLAN' } | Select-Object -First 1 }
        if (-not $wifi) { return [pscustomobject]@{ Supported = $false; AllowPowerDown = $null; Adapter = '' } }
        $pm = Get-NetAdapterPowerManagement -Name $wifi.Name -ErrorAction Stop
        $allow = ([string]$pm.AllowComputerToTurnOffDevice -match '(?i)enabled')
        return [pscustomobject]@{ Supported = $true; AllowPowerDown = $allow; Adapter = $wifi.Name }
    } catch { return [pscustomobject]@{ Supported = $false; AllowPowerDown = $null; Adapter = '' } }
}

function Test-PathMtu {
    param([string]$HostName = '8.8.8.8')
    $result = [pscustomobject]@{ Host = $HostName; Full1500 = $null; Pppoe1492 = $null; Detail = '' }
    try {
        $out1500 = & ping.exe -n 2 -f -l 1472 $HostName 2>$null
        if (($out1500 -join ' ') -match 'TTL=') {
            $result.Full1500 = $true
            $result.Detail = 'A full 1500-byte packet passes without fragmentation. No PPPoE MTU black hole on this path.'
            return $result
        }
        $result.Full1500 = $false
        $out1492 = & ping.exe -n 2 -f -l 1464 $HostName 2>$null
        if (($out1492 -join ' ') -match 'TTL=') {
            $result.Pppoe1492 = $true
            $result.Detail = '1500 fails but 1492 passes: the classic PPPoE/ADSL MTU. If pages stall or large downloads hang, set the router/PPPoE MTU to 1492 (or enable TCP MSS clamping).'
        } else {
            $result.Pppoe1492 = $false
            $result.Detail = 'Both 1500 and 1492 DF probes failed. The ISP may filter ICMP, or the MTU is lower; treat as inconclusive on its own.'
        }
    } catch { $result.Detail = 'MTU probe unavailable on this system.' }
    return $result
}

function Get-PathHops {
    param([string]$HostName = '8.8.8.8', [int]$MaxHops = 5)
    $hops = New-Object System.Collections.Generic.List[object]
    try {
        $out = & tracert.exe -d -h $MaxHops -w 400 $HostName 2>$null
        foreach ($line in $out) {
            if ($line -match '^\s*(\d+)\s+(.*)$') {
                # Capture the hop number and remainder BEFORE any further -match,
                # which would overwrite the automatic $matches variable.
                $hopNum = [int]$matches[1]
                $rest = $matches[2]
                $times = @([regex]::Matches($rest, '(\d+)\s*ms') | ForEach-Object { [int]$_.Groups[1].Value })
                $timeoutCount = ([regex]::Matches($rest, '\*')).Count
                $ipMatch = [regex]::Match($rest, '\d{1,3}(\.\d{1,3}){3}')
                $address = if ($ipMatch.Success) { $ipMatch.Value } elseif ($timeoutCount -ge 3) { 'request timed out' } else { $rest.Trim() }
                $avg = if ($times.Count) { [math]::Round(($times | Measure-Object -Average).Average, 0) } else { $null }
                $hops.Add([pscustomobject]@{ Hop = $hopNum; Address = $address; AvgMs = $avg; Timeouts = $timeoutCount })
            }
        }
    } catch { }
    return @($hops.ToArray())
}

function Measure-Bufferbloat {
    <#
        Compares idle latency to the gateway against latency measured WHILE a large
        download saturates the link. A big increase (latency-under-load) is the
        signature of bufferbloat, a very common ADSL cause of "everything lags when
        something is downloading" and of inconsistent perceived speed.
    #>
    param([string]$HostName, [string]$DownloadUrl, [int]$LoadSamples = 12)
    if ([string]::IsNullOrWhiteSpace($HostName)) { return [pscustomobject]@{ Supported = $false; Reason = 'No gateway to measure against.' } }
    $baseline = Measure-LinkQuality -HostName $HostName -Count 6
    if ($null -eq $baseline.AvgMs) { return [pscustomobject]@{ Supported = $false; Reason = 'Gateway did not answer idle pings.' } }
    $tempFile = $null; $job = $null
    try {
        $tempFile = [System.IO.Path]::GetTempFileName()
        $job = Start-Job -ScriptBlock {
            param($u, $f)
            try { Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 30 -OutFile $f } catch { }
        } -ArgumentList $DownloadUrl, $tempFile
    } catch { $job = $null }
    Start-Sleep -Milliseconds 900   # let the transfer ramp up and fill the buffer
    $loaded = Measure-LinkQuality -HostName $HostName -Count $LoadSamples
    if ($job) {
        try { Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue } catch { }
    }
    if ($tempFile) { try { Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue } catch { } }
    if ($null -eq $loaded.AvgMs) { return [pscustomobject]@{ Supported = $false; Reason = 'Gateway stopped answering during the load test.' } }
    $increase = [math]::Round($loaded.AvgMs - $baseline.AvgMs, 1)
    $grade = if ($increase -lt 30) { 'A (good)' } elseif ($increase -lt 60) { 'B (mild)' } elseif ($increase -lt 100) { 'C (moderate)' } elseif ($increase -lt 200) { 'D (bad)' } else { 'F (severe)' }
    [pscustomobject]@{
        Supported = $true; IdleMs = $baseline.AvgMs; LoadedMs = $loaded.AvgMs
        IncreaseMs = $increase; LoadedMaxMs = $loaded.MaxMs; Grade = $grade; Reason = ''
    }
}

function Get-ConnectionQualityData {
    param($Network)
    $gateway = Get-DefaultGatewayAddress -Network $Network
    $samples = [math]::Min(60, [math]::Max(8, $script:PingSampleCount))

    Write-Status 'Reading the wireless radio (signal, channel, band, rate)...' Info
    $wlan = Get-WlanRadioInfo
    $channelScan = $null
    if ($wlan -and $wlan.Present) {
        Write-Status 'Scanning nearby Wi-Fi networks for channel congestion...' Info
        $channelScan = Get-WlanChannelScan -CurrentChannel ([int](Get-SafeProperty $wlan 'Channel' 0)) -Band ([string](Get-SafeProperty $wlan 'Band' ''))
    }
    $power = Get-WifiPowerSaving -AdapterName $script:TargetAdapter

    Write-Status "Testing the router link and internet path in parallel ($samples pings each)..." Info
    $qualityPair = Measure-LinkQualityPair -GatewayHost $gateway -InternetHost $script:PingTarget -Count $samples
    $gatewayQuality = $qualityPair.Gateway
    $internetQuality = $qualityPair.Internet

    $bufferbloat = $null
    if ($script:RunLoadTest -and $gateway) {
        if (Test-MeteredConnection) {
            Write-Status 'Metered connection detected - skipping the bufferbloat download to save data.' Warning
        } else {
            Write-Status 'Measuring latency under load (bufferbloat) - downloading a test file...' Info
            $bufferbloat = Measure-Bufferbloat -HostName $gateway -DownloadUrl $script:LoadTestUrl
        }
    }

    Write-Status 'Probing path MTU (PPPoE/ADSL fragmentation)...' Info
    $mtu = Test-PathMtu -HostName $script:PingTarget
    Write-Status 'Tracing the first hops to localize where latency starts...' Info
    $hops = Get-PathHops -HostName $script:PingTarget -MaxHops 5

    [pscustomobject]@{
        Gateway = $gateway
        Wlan = $wlan
        ChannelScan = $channelScan
        PowerSaving = $power
        GatewayQuality = $gatewayQuality
        InternetQuality = $internetQuality
        Bufferbloat = $bufferbloat
        Mtu = $mtu
        Hops = $hops
    }
}

function Get-ConnectionQualityFindings {
    param($Quality)
    $findings = New-Object System.Collections.Generic.List[object]
    if (-not $Quality) { return @() }

    $wlan = $Quality.Wlan
    if ($wlan -and $wlan.Present) {
        $sig = Get-SafeProperty $wlan 'SignalPercent' $null
        if ($null -ne $sig) {
            if ($sig -lt 30) {
                $findings.Add((New-Finding Critical Network "Wi-Fi signal is very weak ($sig%) on '$($wlan.Ssid)' (channel $($wlan.Channel), $($wlan.Band))." 'A weak signal is the most common cause of drops and fluctuating speed. Move closer to the router, remove obstacles, or add a mesh node/repeater. If on 2.4 GHz try 5 GHz when close.'))
            } elseif ($sig -lt 55) {
                $findings.Add((New-Finding Warning Network "Wi-Fi signal is marginal ($sig%) on '$($wlan.Ssid)' (channel $($wlan.Channel), $($wlan.Band))." 'Marginal signal causes rate drops and jitter. Improve router placement/antenna orientation, or move closer. Consider 5 GHz for short range, 2.4 GHz for wall penetration.'))
            }
        }
        $rx = Get-SafeProperty $wlan 'ReceiveMbps' $null
        if ($null -ne $rx -and $rx -gt 0 -and $rx -lt 40 -and $wlan.Band -match '2\.4') {
            $findings.Add((New-Finding Warning Network "Wi-Fi receive rate is low ($rx Mbps) on 2.4 GHz." 'A low negotiated rate points to distance, interference, or an old 802.11 standard. It caps real throughput regardless of the ADSL plan speed.'))
        }
    } elseif ($null -ne $wlan) {
        # netsh ran but not connected wirelessly (or wired) - no finding needed.
    }

    $scan = $Quality.ChannelScan
    if ($scan) {
        if ($scan.Is24GHz -and ($scan.SameChannelCount + $scan.OverlapCount) -ge 4) {
            $busiest = ($scan.BusiestChannels | Select-Object -First 3 | ForEach-Object { "ch$($_.Channel):$($_.Count)" }) -join ', '
            $clear = @(1, 6, 11 | Where-Object { $c = $_; -not ($scan.Networks | Where-Object { [math]::Abs($_.Channel - $c) -le 2 }) })
            $suggest = if ($clear.Count) { "Try channel $($clear[0])." } else { 'Channels 1/6/11 are all busy; prefer 5 GHz if your devices support it.' }
            $findings.Add((New-Finding Warning Network "2.4 GHz channel $($scan.CurrentChannel) is congested: $($scan.SameChannelCount) network(s) on the same channel and $($scan.OverlapCount) overlapping. Busiest: $busiest." "Co-channel interference causes intermittent stalls and variable speed. Set the router to a fixed clear channel. $suggest"))
        }
    }

    $power = $Quality.PowerSaving
    if ($power -and $power.Supported -and $power.AllowPowerDown -eq $true) {
        $findings.Add((New-Finding Warning Network "Windows is allowed to turn off the Wi-Fi adapter '$($power.Adapter)' to save power." 'This setting causes periodic micro-disconnects and lag, especially on battery. Device Manager > the Wi-Fi adapter > Power Management > uncheck "Allow the computer to turn off this device".'))
    }

    $gw = $Quality.GatewayQuality
    $net = $Quality.InternetQuality
    $gwBad = $gw -and (($gw.LossPercent -gt 1) -or ($null -ne $gw.JitterMs -and $gw.JitterMs -gt 20) -or ($gw.Spikes -ge 2))
    $netBad = $net -and (($net.LossPercent -gt $script:MaxPacketLoss) -or ($null -ne $net.JitterMs -and $net.JitterMs -gt $script:MaxJitter) -or ($net.Spikes -ge 2))

    if ($gwBad) {
        $findings.Add((New-Finding Critical Network "The LOCAL link to the router is unstable (loss $($gw.LossPercent)%, jitter $($gw.JitterMs) ms, $($gw.Spikes) spike(s), max $($gw.MaxMs) ms). The problem is between this PC and the router, i.e. the Wi-Fi hop." 'Because even the router is hard to reach cleanly, focus on Wi-Fi: signal, channel/interference, adapter power saving, and driver. Test the same pings over an Ethernet cable to confirm; if cable is clean, it is definitely the wireless link.'))
    }
    if ($netBad -and -not $gwBad) {
        $findings.Add((New-Finding Warning Internet "The router is reachable cleanly, but the INTERNET path degrades (loss $($net.LossPercent)%, jitter $($net.JitterMs) ms, $($net.Spikes) spike(s), max $($net.MaxMs) ms). The Wi-Fi hop is fine; the fault is on the ADSL line or at the ISP." 'This points to the ADSL line/ISP, not your Wi-Fi. Check the DSL sync/line stats in the modem, phone-line/splitter/filter quality, and raise a fault with the ISP. Retest at different times to spot peak-hour contention.'))
    }
    if ($netBad -and $gwBad) {
        $findings.Add((New-Finding Warning Network 'Both the local link and the internet path show loss/jitter. Unstable Wi-Fi can inflate internet numbers too.' 'Fix the Wi-Fi link first (retest on Ethernet), then re-measure the internet path to see whether an ADSL/ISP issue remains.'))
    }
    if (-not $gwBad -and -not $netBad -and $gw -and $net) {
        $findings.Add((New-Finding Info Network "Sustained pings were clean this run (gateway loss $($gw.LossPercent)%/jitter $($gw.JitterMs) ms; internet loss $($net.LossPercent)%/jitter $($net.JitterMs) ms)." 'No drop was captured during this sample. Intermittent faults can hide between samples: re-run during an actual slowdown, and check the bufferbloat grade below for load-related lag.'))
    }

    $bb = $Quality.Bufferbloat
    if ($bb -and $bb.Supported -and $null -ne $bb.IncreaseMs -and $bb.IncreaseMs -ge 100) {
        $findings.Add((New-Finding Warning Internet "Bufferbloat detected: latency rises from $($bb.IdleMs) ms idle to $($bb.LoadedMs) ms under load (+$($bb.IncreaseMs) ms, grade $($bb.Grade))." 'This is why calls/pages lag whenever a download or update runs, and why speed feels inconsistent. Enable Smart Queue Management / SQM (fq_codel) or QoS on the router; on plain ADSL, setting the router upload rate slightly below the line rate helps most.'))
    }

    $mtu = $Quality.Mtu
    if ($mtu -and $mtu.Full1500 -eq $false -and $mtu.Pppoe1492 -eq $true) {
        $findings.Add((New-Finding Warning Internet "Path MTU is limited to 1492 (PPPoE/ADSL). $($mtu.Detail)" 'Set the router/PPPoE MTU to 1492 and enable MSS clamping. A wrong MTU makes some sites hang or load half-way while others work.'))
    }

    return $findings.ToArray()
}

function Show-ConnectionQuality {
    param($Quality)
    if (-not $Quality) { return }
    Write-Title 'DEEP WI-FI / ADSL CONNECTION QUALITY'

    $wlan = $Quality.Wlan
    if ($wlan -and $wlan.Present) {
        $sig = Get-SafeProperty $wlan 'SignalPercent' $null
        $sigKind = if ($null -eq $sig) { 'Info' } elseif ($sig -ge 70) { 'Good' } elseif ($sig -ge 55) { 'Info' } elseif ($sig -ge 30) { 'Warning' } else { 'Error' }
        Write-Host 'Wireless radio:'
        Write-Host "   SSID / BSSID : $($wlan.Ssid) / $($wlan.Bssid)"
        Write-Host "   Band/Channel : $($wlan.Band) / channel $($wlan.Channel) | Radio: $($wlan.RadioType)"
        Write-Status ("   Signal       : {0}%  |  Rx/Tx: {1}/{2} Mbps" -f $(if($null -ne $sig){$sig}else{'N/A'}), $wlan.ReceiveMbps, $wlan.TransmitMbps) $sigKind
    } else {
        Write-Host 'Wireless radio: no active Wi-Fi interface reported (wired connection, or Wi-Fi is off).'
    }

    $scan = $Quality.ChannelScan
    if ($scan) {
        Write-Host ''
        Write-Host "Channel congestion: $($scan.TotalNetworks) network(s) seen | same channel ($($scan.CurrentChannel)): $($scan.SameChannelCount) | overlapping: $($scan.OverlapCount)"
        $busy = ($scan.BusiestChannels | ForEach-Object { "ch$($_.Channel)=$($_.Count)" }) -join '  '
        Write-Host "   Busiest channels: $busy"
    }

    $power = $Quality.PowerSaving
    if ($power -and $power.Supported) {
        $kind = if ($power.AllowPowerDown) { 'Warning' } else { 'Good' }
        Write-Status ("Adapter power saving: {0}" -f $(if($power.AllowPowerDown){'ON (can cause micro-disconnects)'}else{'off'})) $kind
    }

    Write-Host ''
    Write-Host 'Sustained link quality (localizes the fault):'
    Write-Host ('   {0,-22} {1,6} {2,6} {3,7} {4,7} {5,7}' -f 'Target', 'Loss%', 'Avg', 'Max', 'Jitter', 'Spikes')
    foreach ($row in @(
        @{ L = "Router ($($Quality.Gateway))"; Q = $Quality.GatewayQuality },
        @{ L = "Internet ($($script:PingTarget))"; Q = $Quality.InternetQuality }
    )) {
        $q = $row.Q
        if ($q) {
            $kind = if (($q.LossPercent -gt 1) -or ($null -ne $q.JitterMs -and $q.JitterMs -gt 30) -or $q.Spikes -ge 2) { 'Warning' } else { 'Good' }
            Write-Status ('   {0,-22} {1,6} {2,6} {3,7} {4,7} {5,7}' -f $row.L, $q.LossPercent, $q.AvgMs, $q.MaxMs, $q.JitterMs, $q.Spikes) $kind
        } else {
            Write-Host ('   {0,-22} {1}' -f $row.L, 'not tested')
        }
    }

    $bb = $Quality.Bufferbloat
    if ($bb) {
        Write-Host ''
        if ($bb.Supported) {
            $kind = if ($bb.IncreaseMs -ge 100) { 'Warning' } elseif ($bb.IncreaseMs -ge 60) { 'Info' } else { 'Good' }
            Write-Status ("Bufferbloat (latency under load): idle {0} ms -> loaded {1} ms (+{2} ms, max {3} ms)  Grade {4}" -f $bb.IdleMs, $bb.LoadedMs, $bb.IncreaseMs, $bb.LoadedMaxMs, $bb.Grade) $kind
        } else {
            Write-Host "Bufferbloat test skipped: $($bb.Reason)"
        }
    }

    $mtu = $Quality.Mtu
    if ($mtu) {
        Write-Host ''
        $kind = if ($mtu.Full1500 -eq $false -and $mtu.Pppoe1492 -eq $true) { 'Warning' } else { 'Info' }
        Write-Status ("Path MTU: {0}" -f $mtu.Detail) $kind
    }

    if ($Quality.Hops -and $Quality.Hops.Count) {
        Write-Host ''
        Write-Host 'First hops (hop 1 = your modem/router; later hops = ISP):'
        foreach ($hop in $Quality.Hops) {
            Write-Host ("   {0,2}. {1,-24} {2} ms" -f $hop.Hop, $hop.Address, $(if($null -ne $hop.AvgMs){$hop.AvgMs}else{'*'}))
        }
    }
}

function Get-PerProcessNetworkUsage {
    <#
        Measures REAL bytes sent/received per process over a short window using the
        kernel ETW provider Microsoft-Windows-Kernel-Network. This is the only way
        Windows exposes true per-process bandwidth. Requires Administrator.
    #>
    param([int]$Seconds = 5)
    if (-not (Get-Command New-NetEventSession -ErrorAction SilentlyContinue)) {
        return [pscustomobject]@{ Supported = $false; Reason = 'NetEventPacketCapture module not available on this Windows edition.'; Seconds = 0; Items = @() }
    }
    if (-not $script:IsAdmin) {
        return [pscustomobject]@{ Supported = $false; Reason = 'per-process byte capture (ETW) requires Administrator'; Seconds = 0; Items = @() }
    }
    $sessionName = 'PerfDiagNetUsage'
    $etl = Join-Path ([System.IO.Path]::GetTempPath()) ('perfdiag_net_{0}.etl' -f ([Guid]::NewGuid().ToString('N')))
    $serviceMap = Get-ServicePidMap
    try { Remove-NetEventSession -Name $sessionName -ErrorAction SilentlyContinue | Out-Null } catch { }
    try {
        New-NetEventSession -Name $sessionName -LocalFilePath $etl -ErrorAction Stop | Out-Null
        Add-NetEventProvider -Name 'Microsoft-Windows-Kernel-Network' -SessionName $sessionName -ErrorAction Stop | Out-Null
        Start-NetEventSession -Name $sessionName -ErrorAction Stop
        Start-Sleep -Seconds $Seconds
        Stop-NetEventSession -Name $sessionName -ErrorAction Stop
    } catch {
        try { Remove-NetEventSession -Name $sessionName -ErrorAction SilentlyContinue | Out-Null } catch { }
        try { Remove-Item -LiteralPath $etl -Force -ErrorAction SilentlyContinue } catch { }
        return [pscustomobject]@{ Supported = $false; Reason = "ETW capture failed: $($_.Exception.Message)"; Seconds = 0; Items = @() }
    }
    try { Remove-NetEventSession -Name $sessionName -ErrorAction SilentlyContinue | Out-Null } catch { }

    $sentIds = @(10, 26, 42, 58)   # TCP/UDP data-sent (IPv4/IPv6) event IDs
    $recvIds = @(11, 27, 43, 59)   # TCP/UDP data-received event IDs
    $sent = @{}; $recv = @{}
    try {
        foreach ($evt in (Get-WinEvent -Path $etl -Oldest -ErrorAction Stop)) {
            $id = $evt.Id
            $isSent = ($sentIds -contains $id)
            if (-not $isSent -and ($recvIds -notcontains $id)) { continue }
            try {
                $xml = [xml]$evt.ToXml()
                $procId = $null; $size = $null
                foreach ($d in $xml.Event.EventData.Data) {
                    if ($d.Name -eq 'PID') { $procId = [int]$d.'#text' }
                    elseif ($d.Name -eq 'size') { $size = [double]$d.'#text' }
                }
                if ($null -eq $procId -or $null -eq $size) { continue }
                if ($isSent) {
                    if ($sent.ContainsKey($procId)) { $sent[$procId] += $size } else { $sent[$procId] = $size }
                } else {
                    if ($recv.ContainsKey($procId)) { $recv[$procId] += $size } else { $recv[$procId] = $size }
                }
            } catch { }
        }
    } catch {
        try { Remove-Item -LiteralPath $etl -Force -ErrorAction SilentlyContinue } catch { }
        return [pscustomobject]@{ Supported = $false; Reason = "ETL parse failed: $($_.Exception.Message)"; Seconds = $Seconds; Items = @() }
    }
    try { Remove-Item -LiteralPath $etl -Force -ErrorAction SilentlyContinue } catch { }

    $pids = @(@($sent.Keys) + @($recv.Keys) | Sort-Object -Unique)
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($procId in $pids) {
        if ($procId -le 0) { continue }
        $s = if ($sent.ContainsKey($procId)) { [double]$sent[$procId] } else { 0.0 }
        $r = if ($recv.ContainsKey($procId)) { [double]$recv[$procId] } else { 0.0 }
        $name = "PID $procId"; $appDesc = ''
        try {
            $proc = Get-Process -Id $procId -ErrorAction Stop
            $name = [string]$proc.ProcessName
            $appDesc = [string](Get-SafeProperty $proc 'Description' $name)
        } catch { }
        $svc = if ($serviceMap.ContainsKey($procId)) { (($serviceMap[$procId] | ForEach-Object { $_.Name }) -join ', ') } else { '' }
        $items.Add([pscustomobject]@{
            PID = $procId
            ProcessName = if ($name) { $name } else { "PID $procId" }
            Application = if ($appDesc) { $appDesc } else { $name }
            Services = $svc
            SentBytes = $s; RecvBytes = $r; TotalBytes = ($s + $r)
            SendMbps = [math]::Round((($s * 8) / 1MB) / $Seconds, 3)
            RecvMbps = [math]::Round((($r * 8) / 1MB) / $Seconds, 3)
            TotalMB = [math]::Round(($s + $r) / 1MB, 2)
        })
    }
    return [pscustomobject]@{
        Supported = $true; Reason = ''; Seconds = $Seconds
        Items = @($items.ToArray() | Sort-Object TotalBytes -Descending)
    }
}

function Get-NetworkConsumerFallback {
    # When exact bytes are unavailable (no admin / no ETW), rank network-active
    # processes by their count of established (and public) TCP connections.
    param($Network)
    if (-not $Network) { return @() }
    $groups = @($Network.Connections | Where-Object { $_.PID -gt 0 } | Group-Object PID)
    $items = foreach ($group in $groups) {
        $sample = $group.Group[0]
        $public = @($group.Group | Where-Object { $_.IsPublic }).Count
        [pscustomobject]@{
            PID = [int]$group.Name
            ProcessName = $sample.ProcessName
            Application = $sample.Application
            Connections = $group.Count
            PublicConnections = $public
        }
    }
    return @($items | Sort-Object PublicConnections, Connections -Descending)
}

function Invoke-WebDownloadSample {
    # Downloads a fixed number of bytes via Invoke-WebRequest (works through TLS-
    # inspection proxies where raw sockets fail) and returns bytes + elapsed.
    param([int]$Bytes, [int]$TimeoutSec = 90)
    $temp = [System.IO.Path]::GetTempFileName()
    try {
        $clock = [Diagnostics.Stopwatch]::StartNew()
        Invoke-WebRequest -Uri "https://speed.cloudflare.com/__down?bytes=$Bytes" -UseBasicParsing -TimeoutSec $TimeoutSec -OutFile $temp -ErrorAction Stop
        $clock.Stop()
        $len = (Get-Item -LiteralPath $temp).Length
        return [pscustomobject]@{ Bytes = [double]$len; Seconds = [math]::Max(0.05, $clock.Elapsed.TotalSeconds); Error = '' }
    } catch { return [pscustomobject]@{ Bytes = 0.0; Seconds = 0.0; Error = $_.Exception.Message } }
    finally { try { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue } catch { } }
}

function Measure-InternetSpeed {
    <#
        Measures download and upload throughput against Cloudflare's speed endpoint.
        The download auto-sizes from a quick probe so the main transfer lasts about
        $Seconds regardless of link speed - accurate on both slow ADSL and fast links,
        and reliable through VPN / TLS-inspection proxies (uses Invoke-WebRequest).
    #>
    param([int]$DownBytes = 20000000, [int]$UpBytes = 5000000, [int]$Streams = 4, [int]$Seconds = 8)
    $result = [pscustomobject]@{ Supported = $true; DownMbps = $null; UpMbps = $null; DownMB = $null; Seconds = $null; Reason = '' }
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls11 -bor [Net.SecurityProtocolType]::Tls
    } catch { }
    # Probe with a small transfer, then size the main download to ~$Seconds of steady transfer.
    $probe = Invoke-WebDownloadSample -Bytes 3000000
    if ($probe.Bytes -gt 0) {
        $probeMbps = (($probe.Bytes * 8) / 1MB) / $probe.Seconds
        $targetBytes = [double]($probeMbps / 8 * 1MB * $Seconds)
        $mainBytes = [int][math]::Min(80000000, [math]::Max(4000000, $targetBytes))
        $main = Invoke-WebDownloadSample -Bytes $mainBytes
        $use = if ($main.Bytes -gt 0) { $main } else { $probe }
        $result.DownMB = [math]::Round($use.Bytes / 1MB, 1)
        $result.Seconds = [math]::Round($use.Seconds, 2)
        $result.DownMbps = [math]::Round((($use.Bytes * 8) / 1MB) / $use.Seconds, 2)
    } else {
        $result.Reason = "Download test failed: $($probe.Error)"
    }
    try {
        $payload = New-Object byte[] $UpBytes
        $clock2 = [Diagnostics.Stopwatch]::StartNew()
        Invoke-WebRequest -Uri 'https://speed.cloudflare.com/__up' -Method Post -Body $payload -UseBasicParsing -TimeoutSec 90 -ErrorAction Stop | Out-Null
        $clock2.Stop()
        $seconds2 = [math]::Max(0.05, $clock2.Elapsed.TotalSeconds)
        $result.UpMbps = [math]::Round((($UpBytes * 8) / 1MB) / $seconds2, 2)
    } catch { if ([string]::IsNullOrWhiteSpace($result.Reason)) { $result.Reason = "Upload test failed: $($_.Exception.Message)" } }
    if ($null -eq $result.DownMbps -and $null -eq $result.UpMbps) { $result.Supported = $false }
    return $result
}

function Show-NetworkConsumers {
    param($Usage, $Fallback)
    Write-Title 'TOP INTERNET-CONSUMING PROCESSES / SERVICES'
    if ($Usage -and $Usage.Supported) {
        Write-Host "Measured over $($Usage.Seconds)s of live traffic (real bytes per process via kernel ETW):"
        if (-not $Usage.Items -or $Usage.Items.Count -eq 0) { Write-Host '   No network traffic was captured during the sample window.'; return }
        $fmt = '{0,3}  {1,-30} {2,-7} {3,10} {4,10} {5,9}'
        Write-Color ($fmt -f '#', 'Process (service)', 'PID', 'Down Mbps', 'Up Mbps', 'Total MB') Cyan
        Write-Color ('-' * 86) Cyan
        $rank = 1
        foreach ($item in ($Usage.Items | Select-Object -First 12)) {
            $label = if ($item.Services) { "$($item.ProcessName) [$($item.Services)]" } else { $item.ProcessName }
            if ($label.Length -gt 30) { $label = $label.Substring(0, 27) + '...' }
            Write-Host ($fmt -f $rank, $label, $item.PID, $item.RecvMbps, $item.SendMbps, $item.TotalMB)
            $rank++
        }
    } else {
        $reason = if ($Usage) { $Usage.Reason } else { 'per-process capture disabled' }
        Write-Status "Exact per-process bytes unavailable ($reason). Ranking by active connection count instead." Warning
        if ($Fallback -and $Fallback.Count) {
            $fmt = '{0,3}  {1,-32} {2,-7} {3,12} {4,13}'
            Write-Color ($fmt -f '#', 'Process (app)', 'PID', 'Connections', 'Public conns') Cyan
            Write-Color ('-' * 74) Cyan
            $rank = 1
            foreach ($item in ($Fallback | Select-Object -First 12)) {
                $label = if ($item.Application) { $item.Application } else { $item.ProcessName }
                if ($label.Length -gt 32) { $label = $label.Substring(0, 29) + '...' }
                Write-Host ($fmt -f $rank, $label, $item.PID, $item.Connections, $item.PublicConnections)
                $rank++
            }
            Write-Host 'Tip: run the script as Administrator to measure exact bytes/Mbps per process.'
        } else { Write-Host 'No active connections to rank.' }
    }
}

function Show-InternetSpeed {
    param($Speed, $Wlan)
    if (-not $Speed) { return }
    Write-Title 'INTERNET SPEED (THROUGHPUT)'
    if (-not $Speed.Supported) { Write-Status "Speed test unavailable: $($Speed.Reason)" Warning; return }
    $down = if ($null -ne $Speed.DownMbps) { "$($Speed.DownMbps) Mbps" } else { 'N/A' }
    $up = if ($null -ne $Speed.UpMbps) { "$($Speed.UpMbps) Mbps" } else { 'N/A' }
    Write-Status ("Download: {0}   |   Upload: {1}" -f $down, $up) Good
    if ($Speed.DownMB) { Write-Host "   (transferred $($Speed.DownMB) MB in $($Speed.Seconds)s via Cloudflare)" }
    if ($Wlan -and $Wlan.Present -and $Wlan.ReceiveMbps) {
        Write-Host "   Wi-Fi link negotiated at $($Wlan.ReceiveMbps) Mbps - that is the LOCAL ceiling; ADSL internet speed is normally lower."
    }
    if (-not [string]::IsNullOrWhiteSpace($Speed.Reason)) { Write-Host "   Note: $($Speed.Reason)" }
}

function Get-NetworkUsageFindings {
    param($Usage, $Speed)
    $findings = New-Object System.Collections.Generic.List[object]
    if ($Usage -and $Usage.Supported -and $Usage.Items -and $Usage.Items.Count) {
        $top = $Usage.Items[0]
        if (($top.SendMbps + $top.RecvMbps) -ge 0.3) {
            $svc = if ($top.Services) { " (service: $($top.Services))" } else { '' }
            $findings.Add((New-Finding Info Network "Top internet consumer during the sample: $($top.ProcessName)$svc at $([math]::Round($top.RecvMbps + $top.SendMbps, 2)) Mbps (down $($top.RecvMbps) / up $($top.SendMbps), $($top.TotalMB) MB)." 'If a background app dominates the link during your slowdowns, pause its sync/upload or close it, then re-test to confirm the improvement.'))
        }
    }
    if ($Speed -and $Speed.Supported -and $null -ne $Speed.DownMbps) {
        if ($Speed.DownMbps -lt 5) {
            $findings.Add((New-Finding Warning Internet "Measured download throughput is low ($($Speed.DownMbps) Mbps; upload $($Speed.UpMbps) Mbps)." 'Compare with your ADSL plan. If far below it: check DSL sync/line stats in the modem, DISCONNECT the VPN and retest (your path currently exits via a VPN), move closer to the router, and retest at a quiet hour to rule out ISP contention.'))
        } else {
            $findings.Add((New-Finding Info Internet "Measured throughput: download $($Speed.DownMbps) Mbps, upload $($Speed.UpMbps) Mbps." 'Compare against your subscribed ADSL speed. A large gap points to line quality, Wi-Fi distance, VPN overhead, or peak-hour contention.'))
        }
    }
    return $findings.ToArray()
}

function Get-QuickConnections {
    # Lightweight established-connection list for consumer fallback ranking,
    # without the full network snapshot (no pings/DNS/HTTPS). Fast.
    $rows = New-Object System.Collections.Generic.List[object]
    $conns = @()
    try { $conns = @(Get-NetTCPConnection -State Established -ErrorAction Stop) } catch { $conns = @() }
    $procCache = @{}
    foreach ($c in $conns) {
        $ownerPid = [int]$c.OwningProcess
        if ($ownerPid -le 0) { continue }
        if (-not $procCache.ContainsKey($ownerPid)) {
            $name = ''; $app = ''
            try {
                $proc = Get-Process -Id $ownerPid -ErrorAction Stop
                $name = [string]$proc.ProcessName
                $app = [string](Get-SafeProperty $proc 'Description' $name)
            } catch { }
            $procCache[$ownerPid] = [pscustomobject]@{ Name = $name; App = $app }
        }
        $pc = $procCache[$ownerPid]
        $rows.Add([pscustomobject]@{
            PID = $ownerPid
            ProcessName = if ($pc.Name) { $pc.Name } else { 'Unavailable' }
            Application = if ($pc.App) { $pc.App } else { $pc.Name }
            IsPublic = (Test-PublicIPAddress ([string]$c.RemoteAddress))
        })
    }
    return [pscustomobject]@{ Connections = @($rows.ToArray()) }
}

function Invoke-QuickNetworkMeasure {
    Write-Title 'QUICK NETWORK MEASURE (INTERNET SPEED + TOP CONSUMERS)'
    if (-not $script:IsAdmin) {
        Write-Status 'Not elevated: per-process byte capture falls back to connection-count ranking. Run as Administrator for exact Mbps per process.' Warning
    }

    $netUsage = $null
    if ($script:RunNetUsage) {
        Write-Status "Capturing per-process network usage for $($script:NetUsageSeconds)s..." Info
        $netUsage = Get-PerProcessNetworkUsage -Seconds $script:NetUsageSeconds
    }
    $fallback = @()
    if (-not ($netUsage -and $netUsage.Supported)) {
        Write-Status 'Collecting active connections for consumer ranking...' Info
        $fallback = Get-NetworkConsumerFallback -Network (Get-QuickConnections)
    }
    $speed = $null
    if ($script:RunSpeedTest) {
        if (Test-MeteredConnection) {
            Write-Status 'Metered connection detected - skipping the internet speed test to save data.' Warning
        } else {
            Write-Status 'Measuring internet speed (download/upload throughput)...' Info
            $speed = Measure-InternetSpeed -DownBytes $script:SpeedDownBytes -UpBytes $script:SpeedUpBytes
        }
    } else {
        Write-Status 'Internet speed test is disabled in Settings (option 13).' Info
    }
    $wlan = Get-WlanRadioInfo

    Show-NetworkConsumers $netUsage $fallback
    Show-InternetSpeed $speed $wlan

    foreach ($finding in @(Get-NetworkUsageFindings $netUsage $speed)) {
        $color = switch ($finding.Severity) { 'Critical' { 'Red' } 'Warning' { 'Yellow' } default { 'Gray' } }
        Write-Color ("[{0}] {1}: {2}" -f $finding.Severity, $finding.Area, $finding.Evidence) $color
        Write-Host ("   Recommended: {0}" -f $finding.Recommendation)
    }

    $script:LastQuickMeasure = [pscustomobject]@{
        GeneratedAt = Get-Date; NetUsage = $netUsage; NetConsumers = $fallback; InternetSpeed = $speed; Wlan = $wlan
    }

    $consumers = if ($netUsage -and $netUsage.Supported) { $netUsage.Items } else { $fallback }
    if (@($consumers).Count -gt 0) {
        Write-Host ''
        if ((Read-Host 'Export the consumer list to CSV/JSON evidence? (Y/N)') -match '^[Yy]') {
            Export-EvidenceLog -Kind 'internet-consumers' -Data $consumers
        }
    }
}

function Show-DiagnosticResult {
    param($Result)
    Show-VerdictCard -Scope 'SYSTEM' -Findings $Result.Findings
    Show-TopActions -Findings $Result.Findings
    if ($script:OutputDetail -eq 'Summary') { return }
    Write-Title "SYSTEM HEALTH: $($Result.Health)"
    $s = $Result.System
    Write-Host ("CPU {0}% | RAM {1}% ({2} GB available) | Commit {3}% | Disk {4}%" -f
        $s.CpuPercent, $s.MemoryPercent, $s.AvailableMemoryGB, $s.CommitPercent,
        $(if ($null -eq $s.DiskBusyPercent) { 'N/A' } else { $s.DiskBusyPercent }))
    Write-Host ("Uptime: {0} hours | Processes sampled: {1} | Admin: {2}" -f $s.UptimeHours, $Result.Processes.Count, $script:IsAdmin)
    Show-NetworkSnapshot $Result.Network

    Write-Title 'PRIORITIZED FINDINGS'
    $rank = 1
    foreach ($finding in ($Result.Findings | Sort-Object @{Expression={ switch ($_.Severity) { 'Critical' {0}; 'Warning' {1}; default {2} } }})) {
        $color = switch ($finding.Severity) { 'Critical' {'Red'}; 'Warning' {'Yellow'}; default {'Gray'} }
        Write-Color ("{0}. [{1}] {2}: {3}" -f $rank, $finding.Severity, $finding.Area, $finding.Evidence) $color
        Write-Host ("   Recommended: {0}" -f $finding.Recommendation)
        $rank++
    }

    Write-Title "TOP $($script:CurrentTop) BY CURRENT CPU"
    Show-ProcessTable $Result.Processes CPU $script:CurrentTop
    Write-Title "TOP $($script:CurrentTop) BY MEMORY"
    Show-ProcessTable $Result.Processes Memory $script:CurrentTop
    Write-Title "TOP $($script:CurrentTop) BY CURRENT DISK I/O"
    Show-ProcessTable $Result.Processes IO $script:CurrentTop
    Show-ProcessIdentityDetails $Result.Processes
    Show-ExecutiveSummary -Result $Result

    Write-Title 'LOCAL VOLUMES'
    $s.Volumes | Format-Table Drive, Label, SizeGB, FreeGB, FreePercent -AutoSize | Out-Host

    if ($Result.PSObject.Properties['StoppedAutomaticServices'] -and $Result.StoppedAutomaticServices.Count -gt 0) {
        Write-Title 'STOPPED AUTOMATIC SERVICES (WITH EXECUTABLE PATH)'
        $serviceIndex = 1
        foreach ($service in $Result.StoppedAutomaticServices) {
            Write-Color ("{0}. {1}" -f $serviceIndex, $service.DisplayName) Cyan
            Write-Host "   Service  : $($service.Name)"
            Write-Host "   State    : $($service.State) | Start mode: $($service.StartMode) | PID: $($service.ProcessId)"
            Write-Host "   Path     : $($service.Path)"
            Write-Host "   Account  : $($service.Account)"
            $serviceIndex++
        }
        Write-Host 'The JSON report contains the complete service inventory, including paths, accounts, state, start mode, and PID.'
    }
}

function Show-HistoricalResult {
    param($Result)
    Show-VerdictCard -Scope 'HISTORICAL' -Findings $Result.Findings
    Show-TopActions -Findings $Result.Findings
    if ($script:OutputDetail -eq 'Summary') { return }
    Write-Title "HISTORICAL HEALTH: $($Result.Health)"
    $historicalNetworkCount=@($Result.HistoricalIncidents | Where-Object { $_.Category -match '^Network|Internet connectivity' }).Count
    Write-Host "Period: last $($Result.HistoricalDays) day(s) | From: $($Result.PeriodStart) | Incidents: $($Result.HistoricalIncidents.Count) | Network incidents: $historicalNetworkCount"
    Write-Status 'Historical mode uses Windows Event Logs and Reliability Monitor. Windows does not store continuous per-process CPU/RAM history unless monitoring was configured beforehand.' Info

    Write-Title 'HISTORICAL FINDINGS'
    $rank = 1
    foreach ($finding in ($Result.Findings | Sort-Object @{Expression={ switch ($_.Severity) { 'Critical' {0}; 'Warning' {1}; default {2} } }})) {
        $color = switch ($finding.Severity) { 'Critical' {'Red'}; 'Warning' {'Yellow'}; default {'Gray'} }
        Write-Color ("{0}. [{1}] {2}" -f $rank,$finding.Severity,$finding.Evidence) $color
        Write-Host "   Recommended: $($finding.Recommendation)"
        $rank++
    }

    Write-Title 'INCIDENT COUNTS BY CATEGORY'
    $Result.HistoricalIncidents | Group-Object Category | Sort-Object Count -Descending |
        Select-Object Count, Name | Format-Table -AutoSize | Out-Host

    Write-Title 'RECURRING APPLICATIONS OR COMPONENTS'
    $recurring = @($Result.HistoricalIncidents | Where-Object Subject | Group-Object Subject |
        Where-Object Count -ge 2 | Sort-Object Count -Descending | Select-Object -First 15)
    if ($recurring.Count) {
        $recurring | Select-Object Count, Name | Format-Table -AutoSize | Out-Host
    } else { Write-Host 'No component appeared more than once in the selected period.' }

    Write-Title 'MOST RECENT HISTORICAL INCIDENTS'
    $index = 1
    foreach ($incident in ($Result.HistoricalIncidents | Select-Object -First 30)) {
        Write-Color ("{0}. {1} | {2} | Event {3}" -f $index,$incident.Time,$incident.Category,$incident.EventId) Cyan
        Write-Host "   Application/component: $($incident.Subject)"
        if (-not [string]::IsNullOrWhiteSpace($incident.Path)) { Write-Host "   Path                 : $($incident.Path)" }
        Write-Host "   Provider             : $($incident.Provider)"
        Write-Host "   Details              : $($incident.Message)"
        $index++
    }
    if ($Result.HistoricalIncidents.Count -gt 30) {
        Write-Host "Showing 30 of $($Result.HistoricalIncidents.Count). The exported CSV/JSON/HTML reports contain the complete history."
    }
}

function Get-CpuKernelBreakdown {
    <#
        Samples the kernel CPU counters that show WHERE processor time goes:
        user (apps) vs privileged (kernel/drivers/services) vs interrupt vs DPC,
        plus the processor queue length. This distinguishes an app problem from a
        driver/kernel problem. English counter paths (localized Windows returns
        nothing, handled gracefully).
    #>
    param([int]$Samples = 5)
    $counters = @(
        '\Processor(_Total)\% User Time'
        '\Processor(_Total)\% Privileged Time'
        '\Processor(_Total)\% Interrupt Time'
        '\Processor(_Total)\% DPC Time'
        '\System\Processor Queue Length'
    )
    $result = [pscustomobject]@{ UserPct = $null; PrivilegedPct = $null; InterruptPct = $null; DpcPct = $null; QueueLength = $null }
    try {
        $sets = @(Get-Counter -Counter $counters -SampleInterval 1 -MaxSamples $Samples -ErrorAction Stop)
        $byKey = @{}
        foreach ($set in $sets) {
            foreach ($cs in $set.CounterSamples) {
                $key = (([string]$cs.Path) -split '\\')[-1]
                if (-not $byKey.ContainsKey($key)) { $byKey[$key] = New-Object System.Collections.Generic.List[double] }
                $byKey[$key].Add([double]$cs.CookedValue)
            }
        }
        $avgOf = {
            param($k)
            if ($byKey.ContainsKey($k) -and $byKey[$k].Count) { [math]::Round(($byKey[$k] | Measure-Object -Average).Average, 1) } else { $null }
        }
        $result.UserPct = & $avgOf '% user time'
        $result.PrivilegedPct = & $avgOf '% privileged time'
        $result.InterruptPct = & $avgOf '% interrupt time'
        $result.DpcPct = & $avgOf '% dpc time'
        $result.QueueLength = & $avgOf 'processor queue length'
    } catch { }
    return $result
}

function Get-CpuKernelFindings {
    param($Breakdown)
    $findings = New-Object System.Collections.Generic.List[object]
    if (-not $Breakdown) { return @() }
    $logical = [math]::Max(1, [Environment]::ProcessorCount)
    if ($null -ne $Breakdown.PrivilegedPct -and $Breakdown.PrivilegedPct -ge 30) {
        $findings.Add((New-Finding Warning CPU "Kernel (privileged) CPU time is high ($($Breakdown.PrivilegedPct)%)." 'High kernel time points to system services, security software, virtualization, or drivers rather than a user app. If no top process explains the CPU, capture a WPR CPU trace (wpr -start CPU) and analyze it in Windows Performance Analyzer.'))
    }
    if ($null -ne $Breakdown.InterruptPct -and $Breakdown.InterruptPct -ge 5) {
        $findings.Add((New-Finding Warning CPU "Interrupt CPU time is high ($($Breakdown.InterruptPct)%)." 'Persistent high interrupt time usually indicates a hardware/driver issue. Check network, storage, USB, and device drivers.'))
    }
    if ($null -ne $Breakdown.DpcPct -and $Breakdown.DpcPct -ge 5) {
        $findings.Add((New-Finding Warning CPU "DPC CPU time is high ($($Breakdown.DpcPct)%)." 'High DPC time is a classic driver bottleneck. Capture a WPR CPU trace and inspect the responsible DPC/ISR module in Windows Performance Analyzer.'))
    }
    if ($null -ne $Breakdown.QueueLength -and $Breakdown.QueueLength -gt ($logical * 2)) {
        $findings.Add((New-Finding Warning CPU "Processor queue length is high ($($Breakdown.QueueLength) with $logical logical CPUs)." 'Many threads are waiting for a core (scheduling contention). Reduce concurrent heavy workloads, or the machine needs more CPU.'))
    }
    return $findings.ToArray()
}

function Invoke-ComponentDiagnosis {
    param([ValidateSet('CPU', 'Memory', 'Network', 'SystemOther')] [string]$Component)
    Write-Title "$($Component.ToUpperInvariant()) PERFORMANCE DIAGNOSIS"
    Write-Status 'Collecting system state...' Info
    $system = Get-SystemSnapshot
    $processes = @()
    $network = $null
    $connectionQuality = $null
    $netUsage = $null
    $netConsumers = @()
    $internetSpeed = $null
    $cpuKernel = $null
    $events = @()
    $startup = @()
    $services = @()

    if ($Component -in @('CPU', 'Memory')) {
        $processes = @(Get-ProcessPerformanceSample -Seconds $SampleSeconds)
        if ($Component -eq 'CPU') {
            Write-Status 'Sampling kernel CPU counters (user/privileged/interrupt/DPC/queue)...' Info
            $cpuKernel = Get-CpuKernelBreakdown -Samples 5
        }
    } elseif ($Component -eq 'Network') {
        $network = Get-InstantNetworkSnapshot -Seconds $SampleSeconds
        $connectionQuality = Get-ConnectionQualityData -Network $network
        if ($script:RunNetUsage) {
            Write-Status "Capturing per-process network usage for $($script:NetUsageSeconds)s..." Info
            $netUsage = Get-PerProcessNetworkUsage -Seconds $script:NetUsageSeconds
        }
        $netConsumers = Get-NetworkConsumerFallback -Network $network
        if ($script:RunSpeedTest) {
            if (Test-MeteredConnection) {
                Write-Status 'Metered connection detected - skipping the internet speed test to save data.' Warning
            } else {
                Write-Status 'Measuring internet speed (download/upload throughput)...' Info
                $internetSpeed = Measure-InternetSpeed -DownBytes $script:SpeedDownBytes -UpBytes $script:SpeedUpBytes
            }
        }
    } elseif ($Component -eq 'SystemOther') {
        Write-Status 'Reading reliability events, startup entries, and service state...' Info
        $events = @(Get-ReliabilityEvents -Hours 48)
        $startup = @(Get-StartupSummary)
        $services = @(Get-ServiceInventory)
    }

    $findings = @(Get-DiagnosticFindings $system $processes $events $startup $services)
    if ($network) { $findings += @(Get-NetworkFindings $network) }
    if ($connectionQuality) { $findings += @(Get-ConnectionQualityFindings $connectionQuality) }
    if ($network) { $findings += @(Get-NetworkUsageFindings $netUsage $internetSpeed) }
    if ($cpuKernel) { $findings += @(Get-CpuKernelFindings $cpuKernel) }

    $filteredFindings = @($findings | Where-Object {
        $a = $_.Area
        if ($Component -eq 'CPU') { $a -in @('CPU', 'Process', 'Application', 'System') }
        elseif ($Component -eq 'Memory') { $a -in @('Memory', 'Process', 'Application', 'System') }
        elseif ($Component -eq 'Network') { $a -in @('Network', 'Internet') }
        elseif ($Component -eq 'SystemOther') { $a -in @('Disk', 'Storage', 'Reliability', 'Startup', 'Services', 'System') }
        else { $true }
    })

    if ($filteredFindings.Count -eq 0) {
        $filteredFindings += New-Finding Info System 'No threshold was exceeded in this snapshot.' 'Review the components visually.'
    }

    $result = [pscustomobject]@{
        SchemaVersion = '1.0'
        GeneratedAt   = Get-Date
        Mode          = $Component
        Health        = Get-HealthLabel $filteredFindings
        System        = $system
        Findings      = $filteredFindings
        Processes     = $processes
        Network       = $network
        ConnectionQuality = $connectionQuality
        NetUsage      = $netUsage
        NetConsumers  = $netConsumers
        InternetSpeed = $internetSpeed
        CpuKernel     = $cpuKernel
        Events        = $events
        Startup       = $startup
        Services      = $services
        StoppedAutomaticServices = @($services | Where-Object { $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' })
        HistoricalDays = 0
        HistoricalIncidents = @()
    }
    $script:LastResult = $result

    $scopeName = switch ($Component) { 'CPU' { 'CPU' } 'Memory' { 'MEMORY' } 'Network' { 'NETWORK' } 'SystemOther' { 'SYSTEM' } default { $Component.ToUpperInvariant() } }
    Show-VerdictCard -Scope $scopeName -Findings $result.Findings
    Show-TopActions -Findings $result.Findings
    if ($script:OutputDetail -eq 'Summary') { return $result }

    Write-Title "SYSTEM HEALTH: $($result.Health)"
    $s = $result.System

    if ($Component -in @('CPU', 'Memory', 'SystemOther')) {
        Write-Host ("CPU {0}% | RAM {1}% ({2} GB available) | Commit {3}% | Disk {4}%" -f
            $s.CpuPercent, $s.MemoryPercent, $s.AvailableMemoryGB, $s.CommitPercent,
            $(if ($null -eq $s.DiskBusyPercent) { 'N/A' } else { $s.DiskBusyPercent }))
        Write-Host ("Uptime: {0} hours | Processes sampled: {1} | Admin: {2}" -f $s.UptimeHours, $result.Processes.Count, $script:IsAdmin)
    }

    if ($Component -eq 'Network') {
        Show-NetworkSnapshot $result.Network
        Show-ConnectionQuality $result.ConnectionQuality
        Show-NetworkConsumers $result.NetUsage $result.NetConsumers
        $wlanForSpeed = if ($result.ConnectionQuality) { $result.ConnectionQuality.Wlan } else { $null }
        Show-InternetSpeed $result.InternetSpeed $wlanForSpeed
    }

    if ($result.Findings.Count -gt 0) {
        Write-Title 'PRIORITIZED FINDINGS'
        $rank = 1
        foreach ($finding in ($result.Findings | Sort-Object @{Expression={ switch ($_.Severity) { 'Critical' {0}; 'Warning' {1}; default {2} } }})) {
            $color = switch ($finding.Severity) { 'Critical' {'Red'}; 'Warning' {'Yellow'}; default {'Gray'} }
            Write-Color ("{0}. [{1}] {2}: {3}" -f $rank, $finding.Severity, $finding.Area, $finding.Evidence) $color
            Write-Host ("   Recommended: {0}" -f $finding.Recommendation)
            $rank++
        }
    }

    if ($Component -eq 'CPU') {
        Write-Title "TOP $($script:CurrentTop) BY CURRENT CPU"
        Show-ProcessTable $result.Processes CPU $script:CurrentTop
        if ($result.CpuKernel) {
            $k = $result.CpuKernel
            Write-Title 'CPU KERNEL BREAKDOWN (where the time goes)'
            $fmt = { param($v) if ($null -ne $v) { "$v%" } else { 'N/A' } }
            Write-Host ("  User (apps)        : {0}" -f (& $fmt $k.UserPct))
            Write-Host ("  Privileged (kernel): {0}" -f (& $fmt $k.PrivilegedPct))
            Write-Host ("  Interrupt          : {0}" -f (& $fmt $k.InterruptPct))
            Write-Host ("  DPC                : {0}" -f (& $fmt $k.DpcPct))
            Write-Host ("  Processor queue    : {0}" -f $(if ($null -ne $k.QueueLength) { $k.QueueLength } else { 'N/A' }))
            Write-Host '  (High privileged/interrupt/DPC points to drivers or kernel, not a user app. Use a WPR CPU trace to attribute it.)'
        }
        Show-ProcessIdentityDetails $result.Processes
    } elseif ($Component -eq 'Memory') {
        Write-Title "TOP $($script:CurrentTop) BY MEMORY"
        Show-ProcessTable $result.Processes Memory $script:CurrentTop
        Show-ProcessIdentityDetails $result.Processes
    } elseif ($Component -eq 'SystemOther') {
        Write-Title 'LOCAL VOLUMES'
        $s.Volumes | Format-Table Drive, Label, SizeGB, FreeGB, FreePercent -AutoSize | Out-Host

        if ($result.StoppedAutomaticServices.Count -gt 0) {
            Write-Title 'STOPPED AUTOMATIC SERVICES'
            $serviceIndex = 1
            foreach ($service in $result.StoppedAutomaticServices) {
                Write-Color ("{0}. {1}" -f $serviceIndex, $service.DisplayName) Cyan
                Write-Host "   Service  : $($service.Name) | State: $($service.State) | Path: $($service.Path)"
                $serviceIndex++
            }
        }
        if ($result.Events.Count -gt 0) {
            Write-Title 'RECENT RELIABILITY EVENTS'
            $result.Events | Select-Object -First 15 | Format-Table Time, Log, Id, Provider, Message -AutoSize -Wrap | Out-Host
        }
    }

    Show-ExecutiveSummary -Result $result

    return $result
}

function Invoke-HistoricalDiagnosis {
    param([ValidateRange(1,365)] [int]$Days = 7)
    Write-Title "HISTORICAL PERFORMANCE AND RELIABILITY DIAGNOSIS ($Days DAYS)"
    Write-Status 'Reading Windows Event Logs and Reliability Monitor records...' Info
    $system = Get-SystemSnapshot
    $incidents = @(Get-HistoricalIncidents -Days $Days)
    $findings = @(Get-HistoricalFindings -Incidents $incidents -Days $Days)
    $result = [pscustomobject]@{
        SchemaVersion = '1.1'
        GeneratedAt = Get-Date
        Mode = 'Historical'
        Health = Get-HealthLabel $findings
        HistoricalDays = $Days
        PeriodStart = (Get-Date).AddDays(-$Days)
        System = $system
        Findings = $findings
        HistoricalIncidents = $incidents
        Processes = @()
        Events = @()
        Startup = @()
        Services = @()
        StoppedAutomaticServices = @()
        Network = $null
    }
    $script:LastResult = $result
    Show-HistoricalResult $result
    return $result
}

function Invoke-Diagnosis {
    param([switch]$Full)
    Write-Title $(if ($Full) { 'FULL PERFORMANCE DIAGNOSIS' } else { 'INSTANT PERFORMANCE AND NETWORK DIAGNOSIS' })
    Write-Status 'Collecting system state...' Info
    $system = Get-SystemSnapshot
    $network = Get-InstantNetworkSnapshot -Seconds $SampleSeconds
    # Collect network first. On Windows PowerShell 5.1, running the large CIM
    # process sampler first can destabilize subsequent NetTCPIP CIM queries.
    $processes = Get-ProcessPerformanceSample -Seconds $SampleSeconds
    $events = @()
    $startup = @()
    $services = @()
    if ($Full) {
        Write-Status 'Reading reliability events, startup entries, and service state...' Info
        $events = @(Get-ReliabilityEvents -Hours 48)
        $startup = @(Get-StartupSummary)
        $services = @(Get-ServiceInventory)
    }
    $findings = @(Get-DiagnosticFindings $system $processes $events $startup $services)
    $findings += @(Get-NetworkFindings $network)
    $result = [pscustomobject]@{
        SchemaVersion = '1.0'
        GeneratedAt   = Get-Date
        Mode          = if ($Full) { 'Full' } else { 'Instant' }
        Health        = Get-HealthLabel $findings
        System        = $system
        Findings      = $findings
        Processes     = $processes
        Network       = $network
        Events        = $events
        Startup       = $startup
        Services      = $services
        StoppedAutomaticServices = @($services | Where-Object { $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' })
        HistoricalDays = 0
        HistoricalIncidents = @()
    }
    $script:LastResult = $result
    Show-DiagnosticResult $result
    return $result
}

function ConvertTo-HtmlEncoded {
    param($Value)
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Export-DiagnosticReport {
    param($Result = $script:LastResult)
    if (-not $Result) {
        Write-Status 'No diagnosis is available. Run Instant, Historical, or Full diagnosis first.' Warning
        return $null
    }
    if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
        $base = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
        $targetDirectory = Join-Path $base 'Reports'
    } else { $targetDirectory = $OutputDirectory }
    if (-not (Test-Path -LiteralPath $targetDirectory)) {
        New-Item -ItemType Directory -Path $targetDirectory -Force | Out-Null
    }
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $baseName = "Performance_Diagnostic_$stamp"
    $jsonPath = Join-Path $targetDirectory "$baseName.json"
    $csvSuffix = if ($Result.Mode -eq 'Historical') { 'history' } else { 'processes' }
    $csvPath = Join-Path $targetDirectory "$baseName-$csvSuffix.csv"
    $networkCsvPath = $null
    $htmlPath = Join-Path $targetDirectory "$baseName.html"

    $Result | ConvertTo-Json -Depth 8 | Out-File -LiteralPath $jsonPath -Encoding UTF8
    if ($Result.Mode -eq 'Historical') {
        $Result.HistoricalIncidents | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
    } else {
        $Result.Processes | Sort-Object CPUPercent -Descending | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
        if ($Result.Network) {
            $networkCsvPath = Join-Path $targetDirectory "$baseName-network.csv"
            $Result.Network.Connections | Export-Csv -LiteralPath $networkCsvPath -NoTypeInformation -Encoding UTF8
        }
    }

    $findingRows = foreach ($f in $Result.Findings) {
        $class = $f.Severity.ToLowerInvariant()
        "<tr class='$class'><td>$(ConvertTo-HtmlEncoded $f.Severity)</td><td>$(ConvertTo-HtmlEncoded $f.Area)</td><td>$(ConvertTo-HtmlEncoded $f.Evidence)</td><td>$(ConvertTo-HtmlEncoded $f.Recommendation)</td></tr>"
    }
    $processRows = foreach ($p in ($Result.Processes | Sort-Object CPUPercent -Descending)) {
        $parent = if ($p.ParentName) { "$($p.ParentName) [PID $($p.ParentPID)]" } else { 'Unavailable' }
        "<tr><td>$(ConvertTo-HtmlEncoded $p.Application)</td><td>$(ConvertTo-HtmlEncoded $p.Name)</td><td>$($p.PID)</td><td>$($p.InstanceNumber) / $($p.SameNameCount)</td><td>$(ConvertTo-HtmlEncoded $p.Path)</td><td>$(ConvertTo-HtmlEncoded $parent)</td><td>$(ConvertTo-HtmlEncoded $p.HostedServices)</td><td>$($p.CPUPercent)%</td><td>$($p.WorkingSetMB) MB</td><td>$($p.ReadMBps)</td><td>$($p.WriteMBps)</td></tr>"
    }
    $volumeRows = foreach ($v in $Result.System.Volumes) {
        "<tr><td>$(ConvertTo-HtmlEncoded $v.Drive)</td><td>$(ConvertTo-HtmlEncoded $v.Label)</td><td>$($v.SizeGB)</td><td>$($v.FreeGB)</td><td>$($v.FreePercent)%</td></tr>"
    }
    $eventRows = foreach ($e in ($Result.Events | Select-Object -First 30)) {
        "<tr><td>$(ConvertTo-HtmlEncoded $e.Time)</td><td>$($e.Id)</td><td>$(ConvertTo-HtmlEncoded $e.Provider)</td><td>$(ConvertTo-HtmlEncoded $e.Message)</td></tr>"
    }
    $historicalRows = foreach ($incident in $Result.HistoricalIncidents) {
        "<tr><td>$(ConvertTo-HtmlEncoded $incident.Time)</td><td>$(ConvertTo-HtmlEncoded $incident.Category)</td><td>$(ConvertTo-HtmlEncoded $incident.Subject)</td><td>$(ConvertTo-HtmlEncoded $incident.Path)</td><td>$($incident.EventId)</td><td>$(ConvertTo-HtmlEncoded $incident.Provider)</td><td>$(ConvertTo-HtmlEncoded $incident.Message)</td></tr>"
    }
    $serviceRows = foreach ($service in $Result.Services) {
        "<tr><td>$(ConvertTo-HtmlEncoded $service.DisplayName)</td><td>$(ConvertTo-HtmlEncoded $service.Name)</td><td>$(ConvertTo-HtmlEncoded $service.State)</td><td>$(ConvertTo-HtmlEncoded $service.StartMode)</td><td>$($service.ProcessId)</td><td>$(ConvertTo-HtmlEncoded $service.Path)</td><td>$(ConvertTo-HtmlEncoded $service.Account)</td></tr>"
    }
    $networkTestRows = @()
    $networkAdapterRows = @()
    $networkConnectionRows = @()
    if ($Result.Network) {
        $networkTestRows = @($Result.Network.Tests | ForEach-Object {
            "<tr><td>$(ConvertTo-HtmlEncoded $_.Test)</td><td>$(ConvertTo-HtmlEncoded $_.Target)</td><td>$($_.Success)</td><td>$(ConvertTo-HtmlEncoded $_.Details)</td></tr>"
        })
        $networkAdapterRows = @($Result.Network.Adapters | ForEach-Object {
            $adapter=$_; $rate=$Result.Network.Throughput | Where-Object Adapter -eq $adapter.Name | Select-Object -First 1
            "<tr><td>$(ConvertTo-HtmlEncoded $adapter.Name)</td><td>$(ConvertTo-HtmlEncoded $adapter.Description)</td><td>$(ConvertTo-HtmlEncoded $adapter.Status)</td><td>$(ConvertTo-HtmlEncoded $adapter.LinkSpeed)</td><td>$(ConvertTo-HtmlEncoded $adapter.IPv4)</td><td>$(ConvertTo-HtmlEncoded $adapter.Gateway)</td><td>$(ConvertTo-HtmlEncoded $adapter.DnsServers)</td><td>$($rate.SendMbps)</td><td>$($rate.ReceiveMbps)</td></tr>"
        })
        $networkConnectionRows = @($Result.Network.Connections | ForEach-Object {
            "<tr><td>$(ConvertTo-HtmlEncoded $_.Application)</td><td>$(ConvertTo-HtmlEncoded $_.ProcessName)</td><td>$($_.PID)</td><td>$(ConvertTo-HtmlEncoded $_.Path)</td><td>$($_.LocalAddress):$($_.LocalPort)</td><td>$($_.RemoteAddress):$($_.RemotePort)</td><td>$($_.IsPublic)</td></tr>"
        })
    }

    # Deep Wi-Fi/ADSL sections (present only for Network-component results).
    $deepHtml = ''
    if ($Result.PSObject.Properties['ConnectionQuality'] -and $Result.ConnectionQuality) {
        $q = $Result.ConnectionQuality
        $rowsQ = @()
        if ($q.Wlan -and $q.Wlan.Present) { $rowsQ += "<tr><td>Wi-Fi radio</td><td>$(ConvertTo-HtmlEncoded "$($q.Wlan.Ssid) | $($q.Wlan.Band) ch $($q.Wlan.Channel) | signal $($q.Wlan.SignalPercent)% | Rx/Tx $($q.Wlan.ReceiveMbps)/$($q.Wlan.TransmitMbps) Mbps")</td></tr>" }
        if ($q.GatewayQuality) { $rowsQ += "<tr><td>Router link</td><td>loss $($q.GatewayQuality.LossPercent)% | avg $($q.GatewayQuality.AvgMs) ms | max $($q.GatewayQuality.MaxMs) ms | jitter $($q.GatewayQuality.JitterMs) ms | spikes $($q.GatewayQuality.Spikes)</td></tr>" }
        if ($q.InternetQuality) { $rowsQ += "<tr><td>Internet path</td><td>loss $($q.InternetQuality.LossPercent)% | avg $($q.InternetQuality.AvgMs) ms | max $($q.InternetQuality.MaxMs) ms | jitter $($q.InternetQuality.JitterMs) ms | spikes $($q.InternetQuality.Spikes)</td></tr>" }
        if ($q.Bufferbloat -and $q.Bufferbloat.Supported) { $rowsQ += "<tr><td>Bufferbloat</td><td>idle $($q.Bufferbloat.IdleMs) ms -> loaded $($q.Bufferbloat.LoadedMs) ms (+$($q.Bufferbloat.IncreaseMs) ms) grade $(ConvertTo-HtmlEncoded $q.Bufferbloat.Grade)</td></tr>" }
        if ($q.Mtu) { $rowsQ += "<tr><td>Path MTU</td><td>$(ConvertTo-HtmlEncoded $q.Mtu.Detail)</td></tr>" }
        if ($rowsQ.Count) { $deepHtml += "<h2>Wi-Fi / ADSL connection quality</h2><table><tr><th>Aspect</th><th>Measurement</th></tr>$($rowsQ -join "`n")</table>" }
    }
    if ($Result.PSObject.Properties['InternetSpeed'] -and $Result.InternetSpeed -and $Result.InternetSpeed.Supported) {
        $sp = $Result.InternetSpeed
        $deepHtml += "<h2>Internet speed</h2><table><tr><th>Download</th><th>Upload</th><th>Sample</th></tr><tr><td>$($sp.DownMbps) Mbps</td><td>$($sp.UpMbps) Mbps</td><td>$($sp.DownMB) MB in $($sp.Seconds)s</td></tr></table>"
    }
    $consumerSource = $null
    if ($Result.PSObject.Properties['NetUsage'] -and $Result.NetUsage -and $Result.NetUsage.Supported -and $Result.NetUsage.Items.Count) { $consumerSource = $Result.NetUsage.Items }
    if ($consumerSource) {
        $rowsC = @($consumerSource | Select-Object -First 15 | ForEach-Object {
            "<tr><td>$(ConvertTo-HtmlEncoded $_.ProcessName)</td><td>$($_.PID)</td><td>$(ConvertTo-HtmlEncoded $_.Services)</td><td>$($_.RecvMbps)</td><td>$($_.SendMbps)</td><td>$($_.TotalMB)</td></tr>"
        })
        $deepHtml += "<h2>Top internet-consuming processes</h2><table><tr><th>Process</th><th>PID</th><th>Services</th><th>Down Mbps</th><th>Up Mbps</th><th>Total MB</th></tr>$($rowsC -join "`n")</table>"
    }

    $html = @"
<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Performance Diagnostic</title>
<style>body{font-family:Segoe UI,Arial;margin:28px;color:#18212b}h1,h2{color:#174a7e} .summary{display:flex;gap:12px;flex-wrap:wrap}.card{padding:12px 18px;background:#eef5fb;border-radius:8px}table{border-collapse:collapse;width:100%;margin:10px 0 24px}th,td{border:1px solid #ccd6df;padding:7px;text-align:left;vertical-align:top}th{background:#174a7e;color:white}.critical{background:#ffd9d9}.warning{background:#fff2c6}.info{background:#eef5fb}.muted{color:#586674}</style></head><body>
<h1>Windows Performance Diagnostic</h1><p class="muted">Generated $(ConvertTo-HtmlEncoded $Result.GeneratedAt) | Mode $(ConvertTo-HtmlEncoded $Result.Mode) | Computer $(ConvertTo-HtmlEncoded $Result.System.ComputerName)</p>
<div class="summary"><div class="card"><b>Health</b><br>$(ConvertTo-HtmlEncoded $Result.Health)</div><div class="card"><b>CPU</b><br>$($Result.System.CpuPercent)%</div><div class="card"><b>Memory</b><br>$($Result.System.MemoryPercent)%</div><div class="card"><b>Disk active</b><br>$($Result.System.DiskBusyPercent)%</div><div class="card"><b>Available RAM</b><br>$($Result.System.AvailableMemoryGB) GB</div></div>
<h2>Prioritized findings</h2><table><tr><th>Severity</th><th>Area</th><th>Evidence</th><th>Recommended action</th></tr>$($findingRows -join "`n")</table>
<h2>Network and internet tests</h2><table><tr><th>Test</th><th>Target</th><th>Success</th><th>Details</th></tr>$($networkTestRows -join "`n")</table>
<h2>Network adapters</h2><table><tr><th>Name</th><th>Description</th><th>Status</th><th>Link speed</th><th>IPv4</th><th>Gateway</th><th>DNS</th><th>Send Mbps</th><th>Receive Mbps</th></tr>$($networkAdapterRows -join "`n")</table>
<h2>Established TCP connections</h2><table><tr><th>Application</th><th>Process</th><th>PID</th><th>Executable path</th><th>Local endpoint</th><th>Remote endpoint</th><th>Public</th></tr>$($networkConnectionRows -join "`n")</table>
$deepHtml
<h2>Top processes by sampled CPU</h2><p class="muted">Instance shows this PID's position among processes with the same executable name. The CSV and JSON files contain every sampled process and its command line.</p><table><tr><th>Application</th><th>Process</th><th>PID</th><th>Instance</th><th>Executable path</th><th>Parent</th><th>Hosted services</th><th>CPU</th><th>RAM</th><th>Read MB/s</th><th>Write MB/s</th></tr>$($processRows -join "`n")</table>
<h2>Volumes</h2><table><tr><th>Drive</th><th>Label</th><th>Size GB</th><th>Free GB</th><th>Free</th></tr>$($volumeRows -join "`n")</table>
<h2>Windows services</h2><table><tr><th>Application/service</th><th>Service name</th><th>State</th><th>Start mode</th><th>PID</th><th>Executable path</th><th>Account</th></tr>$($serviceRows -join "`n")</table>
<h2>Historical incidents</h2><table><tr><th>Time</th><th>Category</th><th>Application/component</th><th>Path</th><th>Event ID</th><th>Provider</th><th>Details</th></tr>$($historicalRows -join "`n")</table>
<h2>Recent reliability events</h2><table><tr><th>Time</th><th>ID</th><th>Provider</th><th>Message</th></tr>$($eventRows -join "`n")</table>
</body></html>
"@
    $html | Out-File -LiteralPath $htmlPath -Encoding UTF8
    Write-Status "Reports saved to: $targetDirectory" Good
    Write-Host "HTML: $htmlPath"
    Write-Host "JSON: $jsonPath"
    Write-Host "CSV : $csvPath"
    if ($networkCsvPath) { Write-Host "Network CSV: $networkCsvPath" }
    return [pscustomobject]@{ Html = $htmlPath; Json = $jsonPath; Csv = $csvPath; NetworkCsv=$networkCsvPath }
}

function Invoke-LiveMonitor {
    Write-Title 'LIVE PERFORMANCE MONITOR'
    $durationText = Read-Host 'Duration in seconds (30-600, default 60)'
    $duration = 60
    $parsed = 0
    if (-not [string]::IsNullOrWhiteSpace($durationText) -and [int]::TryParse($durationText, [ref]$parsed)) {
        $duration = [math]::Min(600, [math]::Max(30, $parsed))
    }
    $interval = [math]::Min(5, [math]::Max(2, $SampleSeconds))
    $iterations = [math]::Floor($duration / $interval)
    $history = @{}
    Write-Host 'Time       CPU%  RAM%  Disk%  Top process (sampled CPU / RAM)'
    for ($i = 0; $i -lt $iterations; $i++) {
        $system = Get-SystemSnapshot
        $processes = Get-ProcessPerformanceSample -Seconds $interval
        $topCpu = $processes | Sort-Object CPUPercent -Descending | Select-Object -First 1
        Write-Host ("{0}  {1,4}  {2,4}  {3,5}  {4} ({5}% / {6} MB)" -f (Get-Date -Format 'HH:mm:ss'), $system.CpuPercent, $system.MemoryPercent, $(if($null -eq $system.DiskBusyPercent){'N/A'}else{$system.DiskBusyPercent}), $topCpu.Name, $topCpu.CPUPercent, $topCpu.WorkingSetMB)
        foreach ($p in $processes) {
            if (-not $history.ContainsKey($p.PID)) { $history[$p.PID] = New-Object System.Collections.Generic.List[object] }
            $history[$p.PID].Add([pscustomobject]@{ Time = Get-Date; Name = $p.Name; MemoryMB = $p.WorkingSetMB; Handles = $p.Handles })
        }
    }
    Write-Title 'POSSIBLE GROWTH PATTERNS'
    $growth = foreach ($id in $history.Keys) {
        $samples = $history[$id]
        if ($samples.Count -ge 3) {
            $first = $samples[0]
            $last = $samples[$samples.Count - 1]
            $memoryGrowth = $last.MemoryMB - $first.MemoryMB
            $handleGrowth = $last.Handles - $first.Handles
            if ($memoryGrowth -ge 100 -or $handleGrowth -ge 500) {
                [pscustomobject]@{ Name=$last.Name; PID=$id; MemoryGrowthMB=[math]::Round($memoryGrowth,1); HandleGrowth=$handleGrowth; Samples=$samples.Count }
            }
        }
    }
    if ($growth) {
        $growth | Sort-Object MemoryGrowthMB -Descending | Format-Table -AutoSize | Out-Host
        Write-Status 'Growth is a lead, not proof of a leak. Repeat during a longer stable workload before remediation.' Warning
    } else {
        Write-Status 'No strong short-term memory/handle growth pattern was detected.' Good
    }
}

function Select-ProcessFromList {
    $processes = @(Get-Process -ErrorAction SilentlyContinue | Sort-Object WorkingSet64 -Descending | Select-Object -First 25)
    for ($i = 0; $i -lt $processes.Count; $i++) {
        Write-Host ("{0,2}. {1,-28} PID {2,-7} RAM {3,8:N1} MB" -f ($i+1), $processes[$i].ProcessName, $processes[$i].Id, ($processes[$i].WorkingSet64/1MB))
    }
    $choice = Read-Host "Choose 1-$($processes.Count), or Q to cancel"
    if ($choice -match '^[Qq]$') { return $null }
    $number = 0
    if ([int]::TryParse($choice, [ref]$number) -and $number -ge 1 -and $number -le $processes.Count) { return $processes[$number-1] }
    Write-Status 'Invalid selection.' Warning
    return $null
}

function Show-GuidedActions {
    while ($true) {
        Write-Title 'GUIDED ACTIONS (ALL CHANGES REQUIRE CONFIRMATION)'
        Write-Host '1. Lower a process priority to BelowNormal (temporary)'
        Write-Host '2. Stop a selected process (explicit STOP confirmation)'
        Write-Host '3. Restart Windows Explorer'
        Write-Host '4. Open Task Manager'
        Write-Host '5. Capture a kernel CPU trace (WPR) for driver/DPC analysis'
        Write-Host 'R. Return'
        $choice = Read-Host 'Select an option'
        switch -Regex ($choice) {
            '^1$' {
                $p = Select-ProcessFromList
                if ($p) {
                    $confirm = Read-Host "Type YES to set $($p.ProcessName) PID $($p.Id) to BelowNormal"
                    if ($confirm -ceq 'YES') {
                        try { $oldPriority = [string]$p.PriorityClass; $p.PriorityClass = [Diagnostics.ProcessPriorityClass]::BelowNormal; Write-Status 'Priority changed until the process restarts.' Good; Add-RollbackRecord -Type 'ProcessPriority' -Target "$($p.ProcessName)|$($p.Id)" -OriginalValue $oldPriority -AppliedValue 'BelowNormal'; Write-FixLog -Action 'Lower process priority' -Target "$($p.ProcessName) PID $($p.Id)" -Status Succeeded -Before $oldPriority -After 'BelowNormal' -Reversible $true | Out-Null; $null = Save-RollbackManifest }
                        catch { Write-Status $_.Exception.Message Error; Write-FixLog -Action 'Lower process priority' -Target "$($p.ProcessName) PID $($p.Id)" -Status Failed -Message $_.Exception.Message | Out-Null }
                    }
                }
            }
            '^2$' {
                $p = Select-ProcessFromList
                if ($p) {
                    $protected = @('Idle','System','Registry','smss','csrss','wininit','services','lsass','winlogon')
                    if ($protected -contains $p.ProcessName) { Write-Status 'This protected process cannot be stopped here.' Error }
                    else {
                        $confirm = Read-Host "Type STOP to terminate $($p.ProcessName) PID $($p.Id)"
                        if ($confirm -ceq 'STOP') {
                            try { Stop-Process -Id $p.Id -Force -ErrorAction Stop; Write-Status 'Process stopped.' Good; Write-FixLog -Action 'Terminate process' -Target "$($p.ProcessName) PID $($p.Id)" -Status Succeeded -Before 'Running' -After 'Stopped' -Reversible $false | Out-Null }
                            catch { Write-Status $_.Exception.Message Error; Write-FixLog -Action 'Terminate process' -Target "$($p.ProcessName) PID $($p.Id)" -Status Failed -Message $_.Exception.Message | Out-Null }
                        }
                    }
                }
            }
            '^3$' {
                $confirm = Read-Host 'Type RESTART to restart explorer.exe (taskbar and windows may flash)'
                if ($confirm -ceq 'RESTART') {
                    try { Stop-Process -Name explorer -Force -ErrorAction Stop; Write-Status 'Explorer restart requested.' Good; Write-FixLog -Action 'Restart Windows Explorer' -Target 'explorer.exe' -Status Succeeded -Before 'Running' -After 'Restart requested' -Reversible $false | Out-Null }
                    catch { Write-Status $_.Exception.Message Error; Write-FixLog -Action 'Restart Windows Explorer' -Target 'explorer.exe' -Status Failed -Message $_.Exception.Message | Out-Null }
                }
            }
            '^4$' { try { Start-Process taskmgr.exe } catch { Write-Status $_.Exception.Message Error } }
            '^5$' {
                if (-not (Get-Command wpr.exe -ErrorAction SilentlyContinue)) { Write-Status 'wpr.exe (Windows Performance Recorder) is not available on this system.' Error }
                elseif (-not $script:IsAdmin) { Write-Status 'Capturing a kernel trace requires Administrator. Restart elevated.' Warning }
                else {
                    $secText = Read-Host 'Trace duration in seconds (10-120, default 60)'
                    $sec = 60; $ps = 0
                    if (-not [string]::IsNullOrWhiteSpace($secText) -and [int]::TryParse($secText, [ref]$ps) -and $ps -ge 10 -and $ps -le 120) { $sec = $ps }
                    $etl = 'C:\Temp\CPU-High.etl'
                    $confirm = Read-Host "Type TRACE to record a $sec-second CPU trace to $etl (reproduce the high-CPU workload during it)"
                    if ($confirm -ceq 'TRACE') {
                        try {
                            if (-not (Test-Path 'C:\Temp')) { New-Item -Path 'C:\Temp' -ItemType Directory -Force | Out-Null }
                            & wpr.exe -cancel 2>$null | Out-Null
                            & wpr.exe -start CPU -filemode
                            Write-Status "Recording for $sec seconds - reproduce the workload now..." Info
                            Start-Sleep -Seconds $sec
                            & wpr.exe -stop $etl
                            Write-Status "Trace saved to $etl. Open it in Windows Performance Analyzer: CPU Usage (Sampled) -> Process/Thread/Stack/Module." Good
                            Write-FixLog -Action 'Capture CPU kernel trace' -Target $etl -Status Succeeded -After "$sec seconds" -Reversible $false | Out-Null
                        } catch { Write-Status $_.Exception.Message Error }
                    }
                }
            }
            '^[Rr]$' { return }
            default { Write-Status 'Invalid option.' Warning }
        }
        $null = Read-Host 'Press Enter to continue'
    }
}

function Show-HelpText {
    Write-Title 'HOW TO USE THE RESULTS'
    Write-Host @'
1. Reproduce the slowdown, then run Instant diagnosis. A snapshot taken while the
   computer is idle cannot identify an intermittent cause.
2. Treat current CPU% and MB/s as activity. CPU total time is deliberately not
   used for ranking because it measures the entire process lifetime.
3. A single high RAM/handle value does not prove a leak. Use Monitor mode and
   look for sustained growth during a stable workload.
4. Historical diagnosis reads recorded crashes, hangs, resource exhaustion,
   storage faults, network/DNS/DHCP/Wi-Fi events, unexpected shutdowns, and
   slow boot/shutdown events.
5. Windows does not retain continuous CPU/RAM history per process by default.
   Use Live Monitor when you need time-series evidence for a recurring slowdown.
6. Change one thing at a time and re-run the same diagnosis to verify improvement.

Version 2 commands:
  -QuickScan                         Fast snapshot and reports.
  -FullScan [-AutoFix]              All scanners; AutoFix cleans old temporary
                                     files and recovers a narrow essential-service list.
  -AdvancedScan -Interval 5         Adds CPU/interrupt/DPC time-series and cycle analysis.
  -Monitor -Interval 5              Real-time monitoring and leak-candidate analysis.
  -Schedule -Daily -Time 02:00      Registers a daily full scan in Task Scheduler.
  -FullScan -SaveToDatabase         Saves the result to SQLite history.
  -Mode Database                    Opens saved-reading browse/compare tools.
  -OptimizeDefender -ProjectPath X  Adds only validated, narrow project exclusions.

High-impact operations require their own switches. AutoFix never disables Defender,
terminates a process, resets the Windows Update cache, installs drivers, optimizes
volumes, changes the power plan, or restarts Windows unless the corresponding switch
is explicitly supplied. Temporary-file deletion and process termination cannot be
rolled back; the fix log identifies those actions as non-reversible.
'@
}

function Show-ExecutiveSummary {
    param($Result)
    Write-Title 'EXECUTIVE SUMMARY'
    $health = 'Stable'
    if ($null -ne $Result.psobject.properties['Health']) { $health = $Result.Health }

    $critical = @($Result.Findings | Where-Object Severity -eq 'Critical').Count
    $warning = @($Result.Findings | Where-Object Severity -eq 'Warning').Count

    $cpu = if ($Result.System) { "$([math]::Round($Result.System.CpuPercent,1))%" } else { "N/A" }
    $ram = if ($Result.System) { "$([math]::Round($Result.System.MemoryPercent,1))%" } else { "N/A" }

    $topProcessDesc = "N/A"
    if ($Result.Processes -and $Result.Processes.Count -gt 0) {
        $topProcess = @($Result.Processes | Sort-Object CPUPercent -Descending)[0]
        if ($topProcess) { $topProcessDesc = "$($topProcess.Name) ($($topProcess.CPUPercent)%)" }
    }

    $networkParts = @()
    $networkPacketLoss = $null

    if ($Result.Network) {
        $internetTest = @($Result.Network.Tests | Where-Object { $_.Test -like '*Internet latency*' -and $null -ne $_.psobject.properties['Diag'] -and $_.Diag })[0]
        if ($internetTest) {
            $networkPacketLoss = Get-SafeProperty $internetTest.Diag 'PacketLoss' $null
            $averageMs = Get-SafeProperty $internetTest.Diag 'AverageMs' $null
            $jitterMs = Get-SafeProperty $internetTest.Diag 'JitterMs' $null
            if ($null -ne $networkPacketLoss) { $networkParts += "Packet Loss: $networkPacketLoss %" }
            if ($null -ne $averageMs) { $networkParts += "Latency: $([math]::Round([double]$averageMs, 1)) ms" }
            if ($null -ne $jitterMs) { $networkParts += "Jitter: $([math]::Round([double]$jitterMs, 2)) ms" }
        }
    }

    Write-Host "Overall Health : " -NoNewline
    if ($health -eq 'Critical' -or $critical -gt 0) { Write-Color 'Needs Attention' Red }
    elseif ($health -eq 'Warning' -or $warning -gt 0) { Write-Color 'Sub-optimal' Yellow }
    else { Write-Color 'Healthy' Green }

    Write-Host "Core Resources : CPU $cpu | RAM $ram | Top Process: $topProcessDesc"

    # Component-only and Monitor modes intentionally do not collect network
    # quality. Omit the line instead of presenting three misleading N/A values.
    if ($networkParts.Count -gt 0) {
        $networkText = "Network Quality: $($networkParts -join ' | ')"
        if ($null -ne $networkPacketLoss -and [double]$networkPacketLoss -gt 0) { Write-Color $networkText Red }
        else { Write-Host $networkText }
    }

    Write-Host ''
    Write-Color "--- Suspected Causes & Recommendations ---" Cyan

    if ($Result.Findings.Count -gt 0) {
        $index = 1
        foreach ($finding in ($Result.Findings | Sort-Object @{Expression={ switch ($_.Severity) { 'Critical' {0}; 'Warning' {1}; default {2} } }})) {
            $color = switch ($finding.Severity) { 'Critical' {'Red'}; 'Warning' {'Yellow'}; default {'Gray'} }
            Write-Color "$index. [$($finding.Severity)] $($finding.Area): $($finding.Evidence)" $color
            Write-Host "   => Suspected Cause / Recommendation: $($finding.Recommendation)"
            $index++
        }
    } else {
        Write-Color "No critical or warning issues detected. The system appears to be operating optimally." Green
    }
    Write-Host ''
}

function Show-SettingsMenu {
    while ($true) {
        Clear-Host
        Write-Title 'SETTINGS & CONFIGURATION'
        Write-Host "1. Ping Target      : $($script:PingTarget)"
        Write-Host "2. DNS Target       : $($script:DnsTarget)"
        Write-Host "3. HTTPS Target     : $($script:HttpsTarget)"
        Write-Host "4. Sample Seconds   : $($script:CurrentSampleSeconds)"
        Write-Host "5. Top Items Count  : $($script:CurrentTop)"
        Write-Host "6. Target Adapter   : $($script:TargetAdapter) (* for all)"
        Write-Host "7. Max Latency (ms) : $($script:MaxLatency)"
        Write-Host "8. Max Jitter (ms)  : $($script:MaxJitter)"
        Write-Host "9. Max Loss (%)     : $($script:MaxPacketLoss)"
        Write-Host "10. Ping Sample Count (deep test) : $($script:PingSampleCount)"
        Write-Host "11. Load/Bufferbloat Test         : $($script:RunLoadTest)"
        Write-Host "12. Per-Process Usage Capture     : $($script:RunNetUsage) ($($script:NetUsageSeconds)s, needs admin)"
        Write-Host "13. Internet Speed Test           : $($script:RunSpeedTest)"
        Write-Host "14. Output detail                 : $($script:OutputDetail) (Summary/Standard/Full)"
        Write-Host "R. Return to Main Menu"
        Write-Host ''
        $choice = Read-Host 'Select setting to change (1-14, or R to return)'

        switch -Regex ($choice) {
            '^1$' {
                $new = Read-Host "Enter new Ping Target (Current: $($script:PingTarget))"
                if (-not [string]::IsNullOrWhiteSpace($new)) { $script:PingTarget = $new }
            }
            '^2$' {
                $new = Read-Host "Enter new DNS Target (Current: $($script:DnsTarget))"
                if (-not [string]::IsNullOrWhiteSpace($new)) { $script:DnsTarget = $new }
            }
            '^3$' {
                $new = Read-Host "Enter new HTTPS Target URL (Current: $($script:HttpsTarget))"
                if (-not [string]::IsNullOrWhiteSpace($new)) { $script:HttpsTarget = $new }
            }
            '^4$' {
                $new = Read-Host "Enter Sample Seconds (Current: $($script:CurrentSampleSeconds))"
                $num = 0
                if ([int]::TryParse($new, [ref]$num) -and $num -ge 1 -and $num -le 30) { $script:CurrentSampleSeconds = $num }
            }
            '^5$' {
                $new = Read-Host "Enter Top Items Count (Current: $($script:CurrentTop))"
                $num = 0
                if ([int]::TryParse($new, [ref]$num) -and $num -ge 3 -and $num -le 50) { $script:CurrentTop = $num }
            }
            '^6$' {
                $new = Read-Host "Enter Target Adapter name/keyword (Current: $($script:TargetAdapter)) [Type * for all]"
                if (-not [string]::IsNullOrWhiteSpace($new)) { $script:TargetAdapter = $new }
            }
            '^7$' {
                $new = Read-Host "Enter Max Latency threshold in ms (Current: $($script:MaxLatency))"
                $num = 0
                if ([int]::TryParse($new, [ref]$num) -and $num -gt 0) { $script:MaxLatency = $num }
            }
            '^8$' {
                $new = Read-Host "Enter Max Jitter threshold in ms (Current: $($script:MaxJitter))"
                $num = 0
                if ([int]::TryParse($new, [ref]$num) -and $num -ge 0) { $script:MaxJitter = $num }
            }
            '^9$' {
                $new = Read-Host "Enter Max Packet Loss threshold in % (Current: $($script:MaxPacketLoss))"
                $num = 0
                if ([int]::TryParse($new, [ref]$num) -and $num -ge 0 -and $num -le 100) { $script:MaxPacketLoss = $num }
            }
            '^10$' {
                $new = Read-Host "Enter Ping Sample Count for the deep test, 8-60 (Current: $($script:PingSampleCount))"
                $num = 0
                if ([int]::TryParse($new, [ref]$num) -and $num -ge 8 -and $num -le 60) { $script:PingSampleCount = $num }
            }
            '^11$' {
                $script:RunLoadTest = -not $script:RunLoadTest
                Write-Status "Load/Bufferbloat test is now: $($script:RunLoadTest)" Info
                $null = Read-Host 'Press Enter to continue'
            }
            '^12$' {
                $script:RunNetUsage = -not $script:RunNetUsage
                Write-Status "Per-process usage capture is now: $($script:RunNetUsage)" Info
                if ($script:RunNetUsage) {
                    $new = Read-Host "Capture window in seconds, 2-30 (Current: $($script:NetUsageSeconds))"
                    $num = 0
                    if ([int]::TryParse($new, [ref]$num) -and $num -ge 2 -and $num -le 30) { $script:NetUsageSeconds = $num }
                }
                $null = Read-Host 'Press Enter to continue'
            }
            '^13$' {
                $script:RunSpeedTest = -not $script:RunSpeedTest
                Write-Status "Internet speed test is now: $($script:RunSpeedTest)" Info
                $null = Read-Host 'Press Enter to continue'
            }
            '^14$' {
                $script:OutputDetail = switch ($script:OutputDetail) { 'Summary' { 'Standard' } 'Standard' { 'Full' } default { 'Summary' } }
                Write-Status "Output detail is now: $($script:OutputDetail)" Info
                $null = Read-Host 'Press Enter to continue'
            }
            '^[Rr]$' { Save-DiagnosticsConfig; $null = Read-Host 'Press Enter to continue'; return }
        }
    }
}

$script:SignatureCache = @{}

function Get-CertSubjectShort {
    param([string]$Subject)
    if ([string]::IsNullOrWhiteSpace($Subject)) { return '' }
    if ($Subject -match 'O="?([^",]+)"?') { return $matches[1].Trim() }
    if ($Subject -match 'CN="?([^",]+)"?') { return $matches[1].Trim() }
    return $Subject
}

function Get-FileTrust {
    # Authenticode signature status for an executable, cached by path.
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return [pscustomobject]@{ Signed = $false; Status = 'NoPath'; Signer = '' } }
    if ($script:SignatureCache.ContainsKey($Path)) { return $script:SignatureCache[$Path] }
    $info = [pscustomobject]@{ Signed = $false; Status = 'Unknown'; Signer = '' }
    try {
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            $info.Status = [string]$sig.Status
            $info.Signed = ($sig.Status -eq 'Valid')
            $cert = Get-SafeProperty $sig 'SignerCertificate' $null
            if ($cert) { $info.Signer = Get-CertSubjectShort ([string]$cert.Subject) }
        } else { $info.Status = 'NotFound' }
    } catch { $info.Status = 'Error' }
    $script:SignatureCache[$Path] = $info
    return $info
}

function Get-SuspicionFlags {
    <#
        Returns short indicator tags for an executable/endpoint that are worth a
        second look: unsigned or tampered signature, running from temp/downloads,
        listening on all interfaces on an unusual port, or a public outbound link.
    #>
    param([string]$Path, [int]$ListenPort = 0, [string]$LocalAddress = '', [bool]$PublicOutbound = $false)
    $flags = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($Path)) {
        $trust = Get-FileTrust -Path $Path
        if (-not $trust.Signed) {
            if ($trust.Status -eq 'NotSigned') { $flags.Add('unsigned') }
            elseif ($trust.Status -in @('HashMismatch', 'NotTrusted')) { $flags.Add("sig:$($trust.Status)") }
            # NotFound/Unknown/Error/Incompatible/NoPath = could not determine -> no flag (avoid false positives)
        }
        $low = $Path.ToLowerInvariant()
        if ($low -match '\\(temp|tmp)\\' -or $low -match '\\appdata\\local\\temp\\' -or $low -match '\\downloads\\' -or $low -match '\\\$recycle\.bin\\') { $flags.Add('runs-from-temp/downloads') }
        if ($low -match '\\users\\public\\' -or $low -match '\\programdata\\[^\\]+\\[a-z0-9]{12,}\.exe$') { $flags.Add('unusual-location') }
    }
    if ($ListenPort -ge 1024 -and ($LocalAddress -eq '0.0.0.0' -or $LocalAddress -eq '::' -or $LocalAddress -eq '[::]')) {
        $common = @(3389, 5353, 1900, 5040, 7680, 8080, 8443)
        if ($common -notcontains $ListenPort -and $ListenPort -lt 49152) { $flags.Add("listens-all:$ListenPort") }
    }
    if ($PublicOutbound) { $flags.Add('public-outbound') }
    # Unary comma preserves an empty array through return (otherwise it unrolls to $null).
    return , $flags.ToArray()
}

function Export-EvidenceLog {
    # Writes a timestamped CSV + JSON evidence pair under Reports\Evidence.
    param([string]$Kind, $Data)
    $rows = @(Get-ReportSafeObject $Data)
    if ($rows.Count -eq 0) { Write-Status 'Nothing to export.' Info; return }
    $dir = Join-Path (Get-DiagnosticsReportDirectory) 'Evidence'
    try {
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
        $csv = Join-Path $dir ("{0}_{1}.csv" -f $Kind, $stamp)
        $json = Join-Path $dir ("{0}_{1}.json" -f $Kind, $stamp)
        # Flatten array-valued properties (e.g. Flags) so the CSV is readable.
        $flat = foreach ($row in $rows) {
            $copy = [ordered]@{}
            foreach ($prop in $row.PSObject.Properties) {
                $value = $prop.Value
                if ($value -is [Array]) { $value = ($value -join '; ') }
                $copy[$prop.Name] = $value
            }
            [pscustomobject]$copy
        }
        $flat | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
        $rows | ConvertTo-Json -Depth 6 | Out-File -LiteralPath $json -Encoding UTF8
        Write-Status "Evidence saved ($($rows.Count) rows):" Good
        Write-Host "   CSV : $csv"
        Write-Host "   JSON: $json"
        # Chain-of-custody: SHA-256 each file and append to a manifest.
        try {
            $manifest = Join-Path $dir 'evidence-manifest.csv'
            $utc = (Get-Date).ToUniversalTime().ToString('o')
            $manifestRows = foreach ($file in @($csv, $json)) {
                $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash
                [pscustomobject]@{ TimestampUtc = $utc; Kind = $Kind; File = (Split-Path $file -Leaf); Rows = $rows.Count; SHA256 = $hash; Computer = $(if ($IncludeSensitiveData) { $env:COMPUTERNAME } else { '[REDACTED]' }); User = $(if ($IncludeSensitiveData) { $env:USERNAME } else { '[REDACTED]' }) }
            }
            $manifestRows | Export-Csv -LiteralPath $manifest -NoTypeInformation -Encoding UTF8 -Append
            Write-Host "   SHA-256 recorded in evidence-manifest.csv"
        } catch { }
    } catch { Write-Status $_.Exception.Message Error }
}

function Get-ServiceExecutablePath {
    param([string]$PathName)
    if ([string]::IsNullOrWhiteSpace($PathName)) { return '' }
    if ($PathName -match '^\s*"([^"]+)"') { return $matches[1] }
    return (($PathName.Trim() -split '\s+') | Select-Object -First 1)
}

function Get-BackgroundServiceInventory {
    <#
        Returns services that behave like background applications. By default only
        non-Windows (third-party) services are returned; -IncludeWindows adds the
        operating-system services. Each row carries the details needed to inspect
        and manage the service and to identify its related application/vendor.
    #>
    param([switch]$IncludeWindows)
    $winDir = ''
    try { $winDir = ([string]$env:WinDir).ToLowerInvariant() } catch { }
    $items = New-Object System.Collections.Generic.List[object]
    $services = @()
    try { $services = @(Get-CimInstance Win32_Service -ErrorAction Stop) } catch { $services = @() }
    foreach ($svc in $services) {
        $path = [string]$svc.PathName
        $exe = Get-ServiceExecutablePath $path
        $isOsService = $false
        if ([string]::IsNullOrWhiteSpace($exe)) { $isOsService = $true }
        elseif ($winDir -and $exe.ToLowerInvariant().StartsWith($winDir)) { $isOsService = $true }
        if (-not $IncludeWindows -and $isOsService) { continue }

        $vendor = ''
        try {
            if ($exe -and (Test-Path -LiteralPath $exe)) {
                $vendor = [string](Get-Item -LiteralPath $exe -ErrorAction Stop).VersionInfo.CompanyName
            }
        } catch { }

        $procName = ''
        $procPid = [int](Get-SafeProperty $svc 'ProcessId' 0)
        if ($procPid -gt 0) {
            try { $procName = [string](Get-Process -Id $procPid -ErrorAction Stop).ProcessName } catch { }
        }

        # Signature/indicator scan is limited to non-Windows services so the list stays fast.
        $signed = $null; $signer = ''; $flags = @()
        if (-not $isOsService) {
            $trust = Get-FileTrust -Path $exe
            $signed = $trust.Signed; $signer = $trust.Signer
            $flags = Get-SuspicionFlags -Path $exe
        }

        $items.Add([pscustomobject]@{
            Name        = [string]$svc.Name
            DisplayName = [string]$svc.DisplayName
            State       = [string]$svc.State
            StartMode   = [string]$svc.StartMode
            ProcessId   = $procPid
            ProcessName = $procName
            Path        = $path
            Executable  = $exe
            Account     = [string]$svc.StartName
            Vendor      = $vendor
            Description = [string]$svc.Description
            IsWindows   = $isOsService
            Signed      = $signed
            Signer      = $signer
            Flags       = $flags
        })
    }
    return @($items.ToArray() |
        Sort-Object @{Expression={ if ($_.State -eq 'Running') { 0 } else { 1 } }}, DisplayName)
}

$script:ProtectedServiceNames = @(
    'WinDefend','MsMpEng','MDCoreSvc','WdNisSvc','SecurityHealthService','wscsvc',
    'SamSs','LSM','RpcSs','RpcEptMapper','DcomLaunch','gpsvc','Winmgmt','EventLog',
    'mpssvc','BFE','CryptSvc','Dnscache','Dhcp','LanmanWorkstation','LanmanServer',
    'Schedule','Power','PlugPlay','ProfSvc','KeyIso','TrustedInstaller','UserManager',
    'BrokerInfrastructure','CoreMessagingRegistrar','nsi'
)

function Show-ServiceActionMenu {
    param($Service)
    $isProtected = $script:ProtectedServiceNames -contains $Service.Name
    while ($true) {
        Clear-Host
        Write-Title "MANAGE SERVICE: $($Service.DisplayName)"
        $liveState = $Service.State
        try { $liveState = [string](Get-Service -Name $Service.Name -ErrorAction Stop).Status } catch { }
        Write-Host "Service name : $($Service.Name)"
        Write-Host "Display name : $($Service.DisplayName)"
        Write-Host "State        : $liveState"
        Write-Host "Start mode   : $($Service.StartMode)"
        Write-Host "PID          : $(if ($Service.ProcessId -gt 0) { $Service.ProcessId } else { 'Not running' })"
        Write-Host "Process      : $(if ($Service.ProcessName) { $Service.ProcessName } else { '-' })"
        Write-Host "Vendor       : $(if ($Service.Vendor) { $Service.Vendor } else { 'Unknown' })"
        $trust = Get-FileTrust -Path $Service.Executable
        $sigText = if ($trust.Signer) { "$($trust.Status) - $($trust.Signer)" } else { $trust.Status }
        Write-Status ("Signature    : {0}" -f $sigText) $(if ($trust.Signed) { 'Good' } else { 'Warning' })
        if ($Service.PSObject.Properties['Flags'] -and $Service.Flags -and @($Service.Flags).Count -gt 0) {
            Write-Status ("Indicators   : {0}" -f ($Service.Flags -join ', ')) Warning
        }
        Write-Host "Account      : $($Service.Account)"
        Write-Host "Path         : $($Service.Path)"
        if (-not [string]::IsNullOrWhiteSpace($Service.Description)) {
            $desc = $Service.Description; if ($desc.Length -gt 300) { $desc = $desc.Substring(0,300) + '...' }
            Write-Host "Description  : $desc"
        }
        if ($isProtected) { Write-Status 'This is a protected/critical service. Stop/restart and disabling are blocked to keep the system stable.' Warning }
        if (-not $script:IsAdmin) { Write-Status 'Not elevated: changes will likely fail. Restart PowerShell as Administrator.' Warning }
        Write-Host ''
        Write-Host '1. Stop service'
        Write-Host '2. Start service'
        Write-Host '3. Restart service'
        Write-Host '4. Change startup type (Automatic / Manual / Disabled)'
        Write-Host 'R. Back to the service list'
        $action = Read-Host 'Choose an action'
        if ($action -match '^[Rr]$') { return }
        if ($isProtected -and $action -match '^[13]$') { Write-Status 'Blocked: protected service.' Error; $null = Read-Host 'Press Enter to continue'; continue }
        switch -Regex ($action) {
            '^1$' {
                $confirm = Read-Host "Type STOP to stop '$($Service.Name)'"
                if ($confirm -ceq 'STOP') {
                    try { Stop-Service -Name $Service.Name -Force -ErrorAction Stop; Write-Status 'Service stop requested.' Good; Write-FixLog -Action 'Stop service' -Target $Service.Name -Status Succeeded -Before $liveState -After 'Stopped' -Reversible $false | Out-Null }
                    catch { Write-Status $_.Exception.Message Error; Write-FixLog -Action 'Stop service' -Target $Service.Name -Status Failed -Message $_.Exception.Message | Out-Null }
                } else { Write-Status 'Cancelled.' Info }
            }
            '^2$' {
                try { Start-Service -Name $Service.Name -ErrorAction Stop; Write-Status 'Service start requested.' Good; Write-FixLog -Action 'Start service' -Target $Service.Name -Status Succeeded -Before $liveState -After 'Running' -Reversible $false | Out-Null }
                catch { Write-Status $_.Exception.Message Error; Write-FixLog -Action 'Start service' -Target $Service.Name -Status Failed -Message $_.Exception.Message | Out-Null }
            }
            '^3$' {
                $confirm = Read-Host "Type RESTART to restart '$($Service.Name)'"
                if ($confirm -ceq 'RESTART') {
                    try { Restart-Service -Name $Service.Name -Force -ErrorAction Stop; Write-Status 'Service restart requested.' Good; Write-FixLog -Action 'Restart service' -Target $Service.Name -Status Succeeded -Before $liveState -After 'Running' -Reversible $false | Out-Null }
                    catch { Write-Status $_.Exception.Message Error; Write-FixLog -Action 'Restart service' -Target $Service.Name -Status Failed -Message $_.Exception.Message | Out-Null }
                } else { Write-Status 'Cancelled.' Info }
            }
            '^4$' {
                Write-Host '  1. Automatic'
                Write-Host '  2. Manual'
                Write-Host '  3. Disabled'
                $modeSel = Read-Host 'Select new startup type (1-3)'
                $startupType = switch ($modeSel) { '1' { 'Automatic' } '2' { 'Manual' } '3' { 'Disabled' } default { $null } }
                if (-not $startupType) { Write-Status 'No change.' Info }
                elseif ($isProtected -and $startupType -eq 'Disabled') { Write-Status 'Blocked: cannot disable a protected service.' Error }
                else {
                    try {
                        $oldStartupType = $Service.StartMode
                        Set-Service -Name $Service.Name -StartupType $startupType -ErrorAction Stop
                        Write-Status "Startup type set to $startupType." Good
                        Add-RollbackRecord -Type 'ServiceStartup' -Target $Service.Name -OriginalValue $oldStartupType -AppliedValue $startupType
                        Write-FixLog -Action 'Change service startup type' -Target $Service.Name -Status Succeeded -Before $oldStartupType -After $startupType -Reversible $true | Out-Null
                        $null = Save-RollbackManifest
                        $Service.StartMode = $startupType
                    } catch { Write-Status $_.Exception.Message Error; Write-FixLog -Action 'Change service startup type' -Target $Service.Name -Status Failed -Message $_.Exception.Message | Out-Null }
                }
            }
            default { Write-Status 'Invalid action.' Warning }
        }
        $null = Read-Host 'Press Enter to continue'
    }
}

function Invoke-BackgroundServiceManager {
    $includeWindows = $false
    while ($true) {
        Clear-Host
        Write-Title 'BACKGROUND APPLICATIONS RUNNING AS A SERVICE'
        if (-not $script:IsAdmin) { Write-Status 'Not elevated: stopping or changing services will likely fail. Restart as Administrator for full control.' Warning }
        Write-Status 'Reading the service inventory...' Info
        $services = @(Get-BackgroundServiceInventory -IncludeWindows:$includeWindows)
        $scopeText = if ($includeWindows) { 'ALL services (Windows + third-party)' } else { 'Third-party / non-Windows background apps only' }
        Write-Host "Scope: $scopeText | Services listed: $($services.Count)"
        Write-Host ''
        if ($services.Count -eq 0) {
            Write-Status 'No services matched the current filter.' Info
        } else {
            $fmt = '{0,3}  {1,-9} {2,-9} {3,-7} {4,-34} {5}'
            Write-Color ($fmt -f '#', 'State', 'Start', 'PID', 'Service (display name)', 'Vendor / process') Cyan
            Write-Color ('-' * 104) Cyan
            for ($i = 0; $i -lt $services.Count; $i++) {
                $s = $services[$i]
                $disp = [string]$s.DisplayName
                if ($disp.Length -gt 34) { $disp = $disp.Substring(0, 31) + '...' }
                $hasFlags = ($s.PSObject.Properties['Flags'] -and $s.Flags -and @($s.Flags).Count -gt 0)
                $extra = if ($s.Vendor) { $s.Vendor } elseif ($s.ProcessName) { $s.ProcessName } else { $s.Name }
                if ($hasFlags) { $extra = "! $extra ($($s.Flags -join ','))" }
                $pidText = if ($s.ProcessId -gt 0) { $s.ProcessId } else { '-' }
                $color = if ($hasFlags) { 'Yellow' } elseif ($s.State -eq 'Running') { 'Green' } else { 'Gray' }
                Write-Color ($fmt -f ($i + 1), $s.State, $s.StartMode, $pidText, $disp, $extra) $color
            }
            $flaggedCount = @($services | Where-Object { $_.PSObject.Properties['Flags'] -and $_.Flags -and @($_.Flags).Count -gt 0 }).Count
            if ($flaggedCount -gt 0) { Write-Status "$flaggedCount service(s) marked '!' have suspicious indicators (unsigned / temp path)." Warning }
        }
        Write-Host ''
        Write-Host 'Enter a NUMBER to manage | A = toggle Windows services | E = export list as evidence | R / Enter = return'
        $choice = ([string](Read-Host 'Selection')).Trim()
        # Treat Enter, Q, R, and the word "back" as return. Trimming also makes
        # pasted input such as "R " behave as expected.
        if ([string]::IsNullOrWhiteSpace($choice) -or $choice -match '^(?i:r|q|back)$') { return }
        if ($choice -match '^[Aa]$') { $includeWindows = -not $includeWindows; continue }
        if ($choice -match '^[Ee]$') { Export-EvidenceLog -Kind 'services' -Data $services; $null = Read-Host 'Press Enter to continue'; continue }
        $num = 0
        if (-not [int]::TryParse($choice, [ref]$num) -or $num -lt 1 -or $num -gt $services.Count) {
            Write-Status 'Invalid selection.' Warning; $null = Read-Host 'Press Enter to continue'; continue
        }
        Show-ServiceActionMenu -Service $services[$num - 1]
    }
}

function Get-ServicePidMap {
    $map = @{}
    try {
        foreach ($svc in (Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.ProcessId -gt 0 })) {
            $servicePid = [int]$svc.ProcessId
            if (-not $map.ContainsKey($servicePid)) { $map[$servicePid] = New-Object System.Collections.Generic.List[object] }
            $map[$servicePid].Add([pscustomobject]@{ Name = [string]$svc.Name; DisplayName = [string]$svc.DisplayName })
        }
    } catch { }
    return $map
}

function Get-RawListeningEndpoints {
    # Prefer the native NetTCPIP cmdlets (locale-independent, structured); fall back
    # to parsing netstat only if they are unavailable.
    $raw = New-Object System.Collections.Generic.List[object]
    $usedNative = $false
    if ((Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) -and (Get-Command Get-NetUDPEndpoint -ErrorAction SilentlyContinue)) {
        try {
            foreach ($c in (Get-NetTCPConnection -State Listen -ErrorAction Stop)) {
                $raw.Add([pscustomobject]@{ Protocol = 'TCP'; LocalAddress = [string]$c.LocalAddress; LocalPort = [int]$c.LocalPort; PID = [int]$c.OwningProcess })
            }
            foreach ($u in (Get-NetUDPEndpoint -ErrorAction Stop)) {
                $raw.Add([pscustomobject]@{ Protocol = 'UDP'; LocalAddress = [string]$u.LocalAddress; LocalPort = [int]$u.LocalPort; PID = [int]$u.OwningProcess })
            }
            $usedNative = $true
        } catch { $usedNative = $false }
    }
    if (-not $usedNative) {
        $raw.Clear()
        $lines = @()
        try { $lines = @(& netstat.exe -ano 2>$null) } catch { }
        foreach ($line in $lines) {
            $parts = @(($line.Trim() -split '\s+') | Where-Object { $_ })
            if ($parts.Count -lt 4) { continue }
            $proto = $parts[0]; $local = $null; $ownerPid = 0
            if ($proto -eq 'TCP') {
                if ($parts.Count -lt 5 -or $parts[3] -ne 'LISTENING') { continue }
                $local = $parts[1]; $ownerPid = [int]$parts[4]
            } elseif ($proto -eq 'UDP') {
                $local = $parts[1]; $ownerPid = [int]$parts[$parts.Count - 1]
            } else { continue }
            $split = $local.LastIndexOf(':')
            if ($split -lt 0) { continue }
            $port = 0; [void][int]::TryParse($local.Substring($split + 1), [ref]$port)
            $raw.Add([pscustomobject]@{ Protocol = $proto; LocalAddress = $local.Substring(0, $split).Trim('[', ']'); LocalPort = $port; PID = $ownerPid })
        }
    }
    return $raw.ToArray()
}

function Get-ListeningPorts {
    <#
        Enumerates listening TCP endpoints and open UDP endpoints, then links each
        one to its owning process and to any Windows services hosted in that PID.
    #>
    $serviceMap = Get-ServicePidMap
    $procCache = @{}
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($ep in (Get-RawListeningEndpoints)) {
        $ownerPid = [int]$ep.PID
        if (-not $procCache.ContainsKey($ownerPid)) {
            $pName = ''; $pPath = ''
            try {
                $proc = Get-Process -Id $ownerPid -ErrorAction Stop
                $pName = [string]$proc.ProcessName
                try { $pPath = [string]$proc.Path } catch { }
            } catch { }
            $procCache[$ownerPid] = [pscustomobject]@{ Name = $pName; Path = $pPath }
        }
        $pc = $procCache[$ownerPid]
        $svcText = ''
        if ($serviceMap.ContainsKey($ownerPid)) {
            $svcText = (($serviceMap[$ownerPid] | ForEach-Object { "$($_.Name) [$($_.DisplayName)]" }) -join '; ')
        }
        $flags = Get-SuspicionFlags -Path $pc.Path -ListenPort $ep.LocalPort -LocalAddress $ep.LocalAddress
        $rows.Add([pscustomobject]@{
            Protocol     = $ep.Protocol
            LocalAddress = $ep.LocalAddress
            LocalPort    = $ep.LocalPort
            PID          = $ownerPid
            ProcessName  = if ($pc.Name) { $pc.Name } else { 'Unknown' }
            Path         = $pc.Path
            Services     = $svcText
            Flags        = $flags
        })
    }
    return @($rows.ToArray() | Sort-Object Protocol, LocalPort, PID)
}

function Close-ListeningEndpoint {
    param($Target)
    $protectedProc = @('idle','system','registry','smss','csrss','wininit','services','lsass','winlogon')
    Write-Title "CLOSE ENDPOINT: $($Target.Protocol) $($Target.LocalAddress):$($Target.LocalPort)"
    Write-Host "PID      : $($Target.PID)"
    Write-Host "Process  : $($Target.ProcessName)"
    Write-Host "Path     : $(if ($Target.Path) { $Target.Path } else { 'Unavailable' })"
    Write-Host "Services : $(if ($Target.Services) { $Target.Services } else { 'None hosted on this PID' })"
    Write-Host ''
    if ($Target.PID -le 4) { Write-Status 'The System/Idle PID cannot be closed.' Error; return }
    $procKey = ([string]$Target.ProcessName).ToLowerInvariant()
    if (($protectedProc -contains $procKey) -and -not $Target.Services) {
        Write-Status "'$($Target.ProcessName)' is a protected system process and will not be terminated here." Error
        return
    }

    if ($Target.Services) {
        Write-Status 'This port belongs to Windows service(s). Stopping the service is safer than killing the shared host process.' Warning
        Write-Host '1. Stop the owning service(s)'
        Write-Host '2. Force-kill the owning process (PID) anyway'
        Write-Host 'R. Cancel'
        $mode = Read-Host 'Choose'
        if ($mode -match '^[Rr]$') { Write-Status 'Cancelled.' Info; return }
        if ($mode -match '^1$') {
            foreach ($entry in ($Target.Services -split ';\s*')) {
                $svcName = (($entry.Trim() -split '\s+') | Select-Object -First 1)
                if ([string]::IsNullOrWhiteSpace($svcName)) { continue }
                if ($script:ProtectedServiceNames -contains $svcName) { Write-Status "Skipping protected service '$svcName'." Warning; continue }
                $confirm = Read-Host "Type STOP to stop service '$svcName'"
                if ($confirm -ceq 'STOP') {
                    try { Stop-Service -Name $svcName -Force -ErrorAction Stop; Write-Status "Stopped $svcName." Good; Write-FixLog -Action 'Close listening endpoint by stopping service' -Target "$svcName / $($Target.Protocol) $($Target.LocalPort)" -Status Succeeded -Before 'Running/listening' -After 'Stopped' -Reversible $false | Out-Null }
                    catch { Write-Status $_.Exception.Message Error; Write-FixLog -Action 'Close listening endpoint by stopping service' -Target $svcName -Status Failed -Message $_.Exception.Message | Out-Null }
                } else { Write-Status "Skipped $svcName." Info }
            }
            return
        }
    }

    $confirm = Read-Host "Type KILL to terminate PID $($Target.PID) ($($Target.ProcessName))"
    if ($confirm -ceq 'KILL') {
        try { Stop-Process -Id $Target.PID -Force -ErrorAction Stop; Write-Status "Terminated PID $($Target.PID)." Good; Write-FixLog -Action 'Close listening endpoint by terminating process' -Target "$($Target.ProcessName) PID $($Target.PID) / $($Target.Protocol) $($Target.LocalPort)" -Status Succeeded -Before 'Running/listening' -After 'Terminated' -Reversible $false | Out-Null }
        catch { Write-Status $_.Exception.Message Error; Write-FixLog -Action 'Close listening endpoint by terminating process' -Target "$($Target.ProcessName) PID $($Target.PID)" -Status Failed -Message $_.Exception.Message | Out-Null }
    } else { Write-Status 'Cancelled.' Info }
}

function Invoke-ListeningPortManager {
    while ($true) {
        Clear-Host
        Write-Title 'OPEN (LISTENING) PORTS MAPPED TO SERVICES / PROCESSES'
        if (-not $script:IsAdmin) { Write-Status 'Not elevated: closing some ports/processes will fail. Restart as Administrator for full control.' Warning }
        Write-Status 'Enumerating listening TCP/UDP endpoints...' Info
        $ports = @(Get-ListeningPorts)
        Write-Host "Listening endpoints: $($ports.Count) (TCP LISTENING + open UDP)"
        Write-Host ''
        if ($ports.Count -eq 0) {
            Write-Status 'No listening endpoints were captured.' Info
        } else {
            $fmt = '{0,3}  {1,-5} {2,-24} {3,-7} {4,-18} {5}'
            Write-Color ($fmt -f '#', 'Proto', 'Local address:port', 'PID', 'Process', 'Service(s) / indicators') Cyan
            Write-Color ('-' * 110) Cyan
            for ($i = 0; $i -lt $ports.Count; $i++) {
                $p = $ports[$i]
                $hasFlags = ($p.PSObject.Properties['Flags'] -and $p.Flags -and @($p.Flags).Count -gt 0)
                $endpoint = "$($p.LocalAddress):$($p.LocalPort)"
                if ($endpoint.Length -gt 24) { $endpoint = $endpoint.Substring(0, 24) }
                $svc = if ($p.Services) { $p.Services } else { '-' }
                if ($hasFlags) { $svc = "! $($p.Flags -join ',')  $svc" }
                if ($svc.Length -gt 46) { $svc = $svc.Substring(0, 43) + '...' }
                if ($hasFlags) { Write-Color ($fmt -f ($i + 1), $p.Protocol, $endpoint, $p.PID, $p.ProcessName, $svc) Yellow }
                else { Write-Host ($fmt -f ($i + 1), $p.Protocol, $endpoint, $p.PID, $p.ProcessName, $svc) }
            }
            $flaggedCount = @($ports | Where-Object { $_.PSObject.Properties['Flags'] -and $_.Flags -and @($_.Flags).Count -gt 0 }).Count
            if ($flaggedCount -gt 0) { Write-Status "$flaggedCount endpoint(s) marked '!' (unsigned owner / all-interface listen on an unusual port)." Warning }
        }
        Write-Host ''
        Write-Host 'Enter a NUMBER to close | E = export list as evidence | R / Enter = return'
        $choice = ([string](Read-Host 'Selection')).Trim()
        # Accept common return inputs and tolerate trailing whitespace from
        # pasted/IME input so this manager cannot trap the user in its loop.
        if ([string]::IsNullOrWhiteSpace($choice) -or $choice -match '^(?i:r|q|back)$') { return }
        if ($choice -match '^[Ee]$') { Export-EvidenceLog -Kind 'listening-ports' -Data $ports; $null = Read-Host 'Press Enter to continue'; continue }
        $num = 0
        if (-not [int]::TryParse($choice, [ref]$num) -or $num -lt 1 -or $num -gt $ports.Count) {
            Write-Status 'Invalid selection.' Warning; $null = Read-Host 'Press Enter to continue'; continue
        }
        Close-ListeningEndpoint -Target $ports[$num - 1]
        $null = Read-Host 'Press Enter to continue'
    }
}

function Get-RegistryValueSafe {
    param([string]$Path, [string]$Name)
    try {
        $item = Get-ItemProperty -LiteralPath $Path -ErrorAction Stop
        $prop = $item.PSObject.Properties[$Name]
        if ($prop) { return $prop.Value }
    } catch { }
    return $null
}

function New-PostureCheck {
    param(
        [string]$Category, [string]$Name,
        [ValidateSet('Good', 'Info', 'Warning', 'Critical', 'Unknown')] [string]$Level,
        [string]$Detail, [string]$Recommendation = ''
    )
    [pscustomobject]@{ Category = $Category; Name = $Name; Level = $Level; Detail = $Detail; Recommendation = $Recommendation }
}

function Add-PostureDefender {
    param($Checks)
    $cat = 'Antivirus'
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        try {
            $mp = Get-MpComputerStatus -ErrorAction Stop
            $rtp = [bool](Get-SafeProperty $mp 'RealTimeProtectionEnabled' $false)
            $Checks.Add((New-PostureCheck $cat 'Defender real-time protection' $(if ($rtp) { 'Good' } else { 'Critical' }) ("RealTimeProtection = $rtp") $(if ($rtp) { '' } else { 'Enable Microsoft Defender real-time protection, or confirm a third-party AV is active.' })))
            $age = [int](Get-SafeProperty $mp 'AntivirusSignatureAge' -1)
            if ($age -ge 0) {
                $lvl = if ($age -le 3) { 'Good' } elseif ($age -le 7) { 'Info' } else { 'Warning' }
                $Checks.Add((New-PostureCheck $cat 'AV signature age' $lvl "$age day(s) old" $(if ($age -gt 7) { 'Update antivirus definitions.' } else { '' })))
            }
            $tamper = Get-SafeProperty $mp 'IsTamperProtected' $null
            if ($null -ne $tamper) {
                $Checks.Add((New-PostureCheck $cat 'Tamper protection' $(if ($tamper) { 'Good' } else { 'Info' }) "IsTamperProtected = $tamper" $(if (-not $tamper) { 'Enable Tamper Protection in Windows Security.' } else { '' })))
            }
        } catch { $Checks.Add((New-PostureCheck $cat 'Defender status' 'Unknown' "Get-MpComputerStatus failed: $($_.Exception.Message)" '')) }
    } else {
        try {
            $av = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop)
            if ($av.Count) {
                $names = ($av | ForEach-Object { [string]$_.displayName }) -join ', '
                $Checks.Add((New-PostureCheck $cat 'Antivirus product' 'Info' "Registered AV: $names" ''))
            } else {
                $Checks.Add((New-PostureCheck $cat 'Antivirus' 'Warning' 'No AV product registered in Security Center.' 'Verify an antivirus is installed and running.'))
            }
        } catch { $Checks.Add((New-PostureCheck $cat 'Antivirus' 'Unknown' 'Could not query Defender or Security Center.' '')) }
    }
}

function Add-PostureFirewall {
    param($Checks)
    $cat = 'Firewall'
    if (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue) {
        try {
            foreach ($p in (Get-NetFirewallProfile -ErrorAction Stop)) {
                $on = [bool]$p.Enabled
                $Checks.Add((New-PostureCheck $cat "Firewall: $($p.Name) profile" $(if ($on) { 'Good' } else { 'Critical' }) ("Enabled = $on | DefaultInbound = $($p.DefaultInboundAction)") $(if ($on) { '' } else { "Turn the $($p.Name) firewall profile back on." })))
            }
        } catch { $Checks.Add((New-PostureCheck $cat 'Firewall profiles' 'Unknown' $_.Exception.Message '')) }
    } else {
        $Checks.Add((New-PostureCheck $cat 'Firewall' 'Unknown' 'Get-NetFirewallProfile unavailable.' ''))
    }
}

function Add-PostureBitLocker {
    param($Checks)
    $cat = 'Encryption'
    if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
        try {
            $sys = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
            $status = [string]$sys.ProtectionStatus
            $on = ($status -eq 'On')
            $Checks.Add((New-PostureCheck $cat "BitLocker ($env:SystemDrive)" $(if ($on) { 'Good' } else { 'Warning' }) "ProtectionStatus = $status" $(if ($on) { '' } else { 'Enable BitLocker on the system drive to protect data at rest.' })))
        } catch { $Checks.Add((New-PostureCheck $cat 'BitLocker' 'Unknown' 'Could not query BitLocker (needs admin, or not available on this edition).' '')) }
    } else {
        $Checks.Add((New-PostureCheck $cat 'BitLocker' 'Unknown' 'Get-BitLockerVolume unavailable on this edition.' ''))
    }
}

function Add-PostureSystemHardening {
    param($Checks)
    # UAC
    $enableLua = Get-RegistryValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
    if ($null -ne $enableLua) {
        $on = ([int]$enableLua -eq 1)
        $Checks.Add((New-PostureCheck 'Hardening' 'UAC (User Account Control)' $(if ($on) { 'Good' } else { 'Critical' }) "EnableLUA = $enableLua" $(if ($on) { '' } else { 'Re-enable UAC (EnableLUA=1); disabling it removes a core privilege barrier.' })))
    }
    # RDP + NLA
    $denyRdp = Get-RegistryValueSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
    if ($null -ne $denyRdp) {
        $rdpOn = ([int]$denyRdp -eq 0)
        if ($rdpOn) {
            $nla = Get-RegistryValueSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
            $nlaOn = ($null -ne $nla -and [int]$nla -eq 1)
            $Checks.Add((New-PostureCheck 'Hardening' 'Remote Desktop (RDP)' $(if ($nlaOn) { 'Warning' } else { 'Critical' }) "RDP enabled | NLA required = $nlaOn" $(if ($nlaOn) { 'RDP is on with NLA. Restrict it by firewall/VPN and strong passwords if not needed.' } else { 'RDP is on WITHOUT Network Level Authentication. Enable NLA or disable RDP.' })))
        } else {
            $Checks.Add((New-PostureCheck 'Hardening' 'Remote Desktop (RDP)' 'Good' 'RDP disabled (fDenyTSConnections=1)' ''))
        }
    }
    # SMBv1 + signing
    if (Get-Command Get-SmbServerConfiguration -ErrorAction SilentlyContinue) {
        try {
            $smb = Get-SmbServerConfiguration -ErrorAction Stop
            $smb1 = [bool](Get-SafeProperty $smb 'EnableSMB1Protocol' $false)
            $Checks.Add((New-PostureCheck 'Hardening' 'SMBv1 protocol' $(if ($smb1) { 'Warning' } else { 'Good' }) "EnableSMB1Protocol = $smb1" $(if ($smb1) { 'Disable the legacy SMBv1 protocol (vulnerable, e.g. WannaCry/EternalBlue).' } else { '' })))
            $sign = [bool](Get-SafeProperty $smb 'RequireSecuritySignature' $false)
            $Checks.Add((New-PostureCheck 'Hardening' 'SMB signing required' $(if ($sign) { 'Good' } else { 'Info' }) "RequireSecuritySignature = $sign" $(if ($sign) { '' } else { 'Consider requiring SMB signing to resist relay/tampering.' })))
        } catch { }
    }
    # LSA protection (RunAsPPL) + LM compatibility
    $ppl = Get-RegistryValueSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
    $pplOn = ($null -ne $ppl -and [int]$ppl -ge 1)
    $Checks.Add((New-PostureCheck 'Hardening' 'LSA protection (RunAsPPL)' $(if ($pplOn) { 'Good' } else { 'Info' }) "RunAsPPL = $(if($null -ne $ppl){$ppl}else{'not set'})" $(if ($pplOn) { '' } else { 'Enable LSA protection (RunAsPPL) to harden LSASS against credential theft.' })))
    $lm = Get-RegistryValueSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel'
    if ($null -ne $lm) {
        $weak = ([int]$lm -lt 3)
        $Checks.Add((New-PostureCheck 'Hardening' 'NTLM (LmCompatibilityLevel)' $(if ($weak) { 'Warning' } else { 'Good' }) "LmCompatibilityLevel = $lm" $(if ($weak) { 'Raise to 5 (NTLMv2 only) to block LM/NTLMv1 downgrade attacks.' } else { '' })))
    }
}

function Add-PostureAccounts {
    param($Checks)
    $cat = 'Accounts'
    if (Get-Command Get-LocalGroupMember -ErrorAction SilentlyContinue) {
        try {
            $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)
            $names = ($admins | ForEach-Object { [string]$_.Name }) -join ', '
            $lvl = if ($admins.Count -gt 4) { 'Warning' } else { 'Info' }
            $Checks.Add((New-PostureCheck $cat 'Local administrators' $lvl "$($admins.Count) member(s): $names" $(if ($admins.Count -gt 4) { 'Review the local Administrators group; remove unnecessary members.' } else { '' })))
        } catch { $Checks.Add((New-PostureCheck $cat 'Local administrators' 'Unknown' $_.Exception.Message '')) }
    }
    if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
        try {
            $guest = @(Get-LocalUser -ErrorAction Stop | Where-Object { [string]$_.SID -like '*-501' }) | Select-Object -First 1
            if ($guest) {
                $en = [bool]$guest.Enabled
                $Checks.Add((New-PostureCheck $cat 'Guest account' $(if ($en) { 'Warning' } else { 'Good' }) "$($guest.Name) enabled = $en" $(if ($en) { 'Disable the Guest account.' } else { '' })))
            }
        } catch { }
    }
}

function Add-PostureShares {
    param($Checks)
    if (-not (Get-Command Get-SmbShare -ErrorAction SilentlyContinue)) { return }
    try {
        $shares = @(Get-SmbShare -ErrorAction Stop | Where-Object { $_.Name -notlike '*$' })
        if ($shares.Count -eq 0) {
            $Checks.Add((New-PostureCheck 'Shares' 'Non-default SMB shares' 'Good' 'No user-created shares.' ''))
        } else {
            $names = ($shares | ForEach-Object { "$($_.Name) -> $($_.Path)" }) -join '; '
            $Checks.Add((New-PostureCheck 'Shares' 'Non-default SMB shares' 'Info' "$($shares.Count): $names" 'Confirm each share is intended and its NTFS/share permissions are least-privilege.'))
        }
    } catch { }
}

function Add-PostureUpdates {
    param($Checks)
    try {
        $last = Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
        if ($last -and $last.InstalledOn) {
            $days = [int]((Get-Date) - $last.InstalledOn).TotalDays
            $lvl = if ($days -le 35) { 'Good' } elseif ($days -le 60) { 'Info' } else { 'Warning' }
            $Checks.Add((New-PostureCheck 'Updates' 'Last hotfix installed' $lvl "$($last.HotFixID) on $($last.InstalledOn.ToString('yyyy-MM-dd')) ($days days ago)" $(if ($days -gt 60) { 'The system has not had an update in a while; check Windows Update.' } else { '' })))
        }
    } catch { }
}

function Add-PostureLoggingAudit {
    param($Checks)
    $cat = 'Logging'
    $psBase = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    $sbl = Get-RegistryValueSafe "$psBase\ScriptBlockLogging" 'EnableScriptBlockLogging'
    $ml = Get-RegistryValueSafe "$psBase\ModuleLogging" 'EnableModuleLogging'
    $tr = Get-RegistryValueSafe "$psBase\Transcription" 'EnableTranscripting'
    $sblOn = ($null -ne $sbl -and [int]$sbl -eq 1)
    $Checks.Add((New-PostureCheck $cat 'PowerShell Script Block Logging' $(if ($sblOn) { 'Good' } else { 'Info' }) "EnableScriptBlockLogging = $(if($null -ne $sbl){$sbl}else{'not set'})" $(if ($sblOn) { '' } else { 'Enable PowerShell Script Block Logging to record malicious script activity.' })))
    $Checks.Add((New-PostureCheck $cat 'PowerShell Module Logging' $(if ($null -ne $ml -and [int]$ml -eq 1) { 'Good' } else { 'Info' }) "EnableModuleLogging = $(if($null -ne $ml){$ml}else{'not set'})" ''))
    $Checks.Add((New-PostureCheck $cat 'PowerShell Transcription' $(if ($null -ne $tr -and [int]$tr -eq 1) { 'Good' } else { 'Info' }) "EnableTranscripting = $(if($null -ne $tr){$tr}else{'not set'})" ''))

    $cmdline = Get-RegistryValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
    $cmdOn = ($null -ne $cmdline -and [int]$cmdline -eq 1)
    $Checks.Add((New-PostureCheck $cat 'Process command-line auditing (4688)' $(if ($cmdOn) { 'Good' } else { 'Info' }) "ProcessCreationIncludeCmdLine_Enabled = $(if($null -ne $cmdline){$cmdline}else{'not set'})" $(if ($cmdOn) { '' } else { 'Enable command-line in 4688 events so short-lived processes are recorded with their arguments.' })))

    # auditpol (needs admin)
    if ($script:IsAdmin) {
        foreach ($sub in @('Process Creation', 'Logon', 'Credential Validation')) {
            try {
                $row = & auditpol.exe /get /subcategory:"$sub" /r 2>$null | ConvertFrom-Csv | Select-Object -First 1
                $setting = if ($row) { [string](Get-SafeProperty $row 'Inclusion Setting' '') } else { '' }
                if ($setting) {
                    $none = ($setting -match '(?i)No Auditing')
                    $Checks.Add((New-PostureCheck $cat "Audit policy: $sub" $(if ($none) { 'Warning' } else { 'Good' }) $setting $(if ($none) { "Enable auditing for '$sub' to capture security telemetry." } else { '' })))
                }
            } catch { }
        }
    } else {
        $Checks.Add((New-PostureCheck $cat 'Audit policy (auditpol)' 'Unknown' 'Requires Administrator to read effective audit policy.' 'Re-run as Administrator to audit logon/process-creation policy.'))
    }

    # Event-log health
    if (Get-Command Get-WinEvent -ErrorAction SilentlyContinue) {
        foreach ($logName in @('Security', 'System', 'Windows PowerShell', 'Microsoft-Windows-PowerShell/Operational')) {
            try {
                $log = Get-WinEvent -ListLog $logName -ErrorAction Stop
                $mb = [math]::Round([double]$log.MaximumSizeInBytes / 1MB, 0)
                $small = ($logName -eq 'Security' -and $mb -lt 64)
                $lvl = if (-not $log.IsEnabled) { 'Warning' } elseif ($small) { 'Info' } else { 'Good' }
                $detail = "enabled=$($log.IsEnabled) | max=${mb}MB | mode=$($log.LogMode)"
                $rec = if (-not $log.IsEnabled) { "Enable the $logName event log." } elseif ($small) { 'Increase the Security log size so events are retained longer.' } else { '' }
                $Checks.Add((New-PostureCheck 'Logging' "Event log: $logName" $lvl $detail $rec))
            } catch { }
        }
    }

    # Sysmon presence
    try {
        $sysmon = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'Sysmon*' })
        if ($sysmon.Count) {
            $running = @($sysmon | Where-Object { $_.Status -eq 'Running' }).Count -gt 0
            $Checks.Add((New-PostureCheck 'Logging' 'Sysmon' $(if ($running) { 'Good' } else { 'Info' }) "installed, running = $running" ''))
        } else {
            $Checks.Add((New-PostureCheck 'Logging' 'Sysmon' 'Info' 'not installed' 'Optional: Sysmon adds deep process/network/registry telemetry.'))
        }
    } catch { }
}

function Get-SecurityPosture {
    $checks = New-Object System.Collections.Generic.List[object]
    Add-PostureDefender $checks
    Add-PostureFirewall $checks
    Add-PostureBitLocker $checks
    Add-PostureSystemHardening $checks
    Add-PostureAccounts $checks
    Add-PostureShares $checks
    Add-PostureUpdates $checks
    Add-PostureLoggingAudit $checks
    return $checks.ToArray()
}

function Show-SecurityPosture {
    param($Checks)
    $order = @{ 'Critical' = 0; 'Warning' = 1; 'Info' = 2; 'Good' = 3; 'Unknown' = 4 }
    $colorOf = @{ 'Critical' = 'Red'; 'Warning' = 'Yellow'; 'Info' = 'Gray'; 'Good' = 'Green'; 'Unknown' = 'DarkGray' }
    $crit = @($Checks | Where-Object Level -eq 'Critical').Count
    $warn = @($Checks | Where-Object Level -eq 'Warning').Count
    $good = @($Checks | Where-Object Level -eq 'Good').Count
    Write-Title 'SECURITY & LOGGING POSTURE'
    if (-not $script:IsAdmin) { Write-Status 'Not elevated: some checks (audit policy, BitLocker) are limited. Re-run as Administrator for full coverage.' Warning }
    Write-Host ("Checks: {0} | Critical: {1} | Warning: {2} | Good: {3}" -f $Checks.Count, $crit, $warn, $good)
    foreach ($group in ($Checks | Group-Object Category)) {
        Write-Host ''
        Write-Color ("--- {0} ---" -f $group.Name) Cyan
        foreach ($c in ($group.Group | Sort-Object @{Expression = { $order[$_.Level] } })) {
            Write-Color ("  [{0,-8}] {1}: {2}" -f $c.Level, $c.Name, $c.Detail) $colorOf[$c.Level]
            if (-not [string]::IsNullOrWhiteSpace($c.Recommendation)) { Write-Host "             -> $($c.Recommendation)" }
        }
    }
}

function Get-MarkOfTheWeb {
    <#
        Scans Downloads/Desktop for the NTFS Zone.Identifier stream and extracts the
        URL each file was downloaded from (HostUrl) - ties suspicious binaries to their
        origin. Unsigned + internet-downloaded is a strong triage signal.
    #>
    param([int]$MaxFiles = 400)
    $roots = @((Join-Path $env:USERPROFILE 'Downloads'), (Join-Path $env:USERPROFILE 'Desktop')) |
        Where-Object { $_ -and (Test-Path -LiteralPath $_) }
    # Only executable types are worth an (expensive) signature check; docs/images/zips
    # are never Authenticode-signed, so we skip that to keep the scan fast.
    $execExt = @('.exe', '.dll', '.msi', '.ps1', '.bat', '.cmd', '.scr', '.js', '.vbs', '.jar', '.com', '.hta', '.sys')
    $items = New-Object System.Collections.Generic.List[object]
    $matched = 0; $scanned = 0
    foreach ($root in $roots) {
        $files = @()
        try { $files = @(Get-ChildItem -LiteralPath $root -File -Recurse -Depth 2 -ErrorAction SilentlyContinue) } catch { }
        foreach ($f in $files) {
            if ($matched -ge $MaxFiles -or $scanned -ge 3000) { break }
            $scanned++
            $zone = $null
            try { $zone = Get-Content -LiteralPath $f.FullName -Stream 'Zone.Identifier' -ErrorAction Stop } catch { continue }
            if (-not $zone) { continue }
            $matched++
            $text = ($zone -join "`n")
            $zoneId = ''; $hostUrl = ''; $refUrl = ''
            if ($text -match 'ZoneId=(\d+)') { $zoneId = $matches[1] }
            if ($text -match 'HostUrl=(.+)') { $hostUrl = $matches[1].Trim() }
            if ($text -match 'ReferrerUrl=(.+)') { $refUrl = $matches[1].Trim() }
            $isExec = ($execExt -contains $f.Extension.ToLowerInvariant())
            $signed = $null; $signer = ''
            $flags = New-Object System.Collections.Generic.List[string]
            if ($isExec) {
                $trust = Get-FileTrust -Path $f.FullName
                $signed = $trust.Signed; $signer = $trust.Signer
                if (-not $signed) { $flags.Add('unsigned-executable') }
            }
            $items.Add([pscustomobject]@{
                File = $f.FullName; SizeKB = [math]::Round($f.Length / 1KB, 1); Modified = $f.LastWriteTime
                ZoneId = $zoneId; HostUrl = $hostUrl; ReferrerUrl = $refUrl
                Signed = $signed; Signer = $signer; Flags = @($flags.ToArray())
            })
        }
        if ($matched -ge $MaxFiles -or $scanned -ge 3000) { break }
    }
    return @($items.ToArray() | Sort-Object Modified -Descending)
}

function Get-DnsCacheEntries {
    # Recently resolved domains from the local DNS resolver cache.
    $items = New-Object System.Collections.Generic.List[object]
    if (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue) {
        try {
            foreach ($e in (Get-DnsClientCache -ErrorAction Stop)) {
                $name = ([string]$e.Entry).TrimEnd('.')
                if ([string]::IsNullOrWhiteSpace($name)) { continue }
                $type = [string]$e.Type
                if ($type -notin @('A', 'AAAA', 'CNAME', '1', '28', '5')) { continue }
                $items.Add([pscustomobject]@{ Name = $name; Type = $type; Data = [string]$e.Data; TTL = [int](Get-SafeProperty $e 'TimeToLive' 0) })
            }
        } catch { }
    }
    if ($items.Count -eq 0) {
        try {
            $cur = ''
            foreach ($line in (& ipconfig.exe /displaydns 2>$null)) {
                if ($line -match 'Record Name[\s.]*:\s*(.+?)\s*$') { $cur = $matches[1].Trim() }
                elseif ($line -match 'Record Type[\s.]*:\s*1\b' -and $cur) { } # type A marker
                elseif ($line -match '(?:A \(Host\)|AAAA) Record[\s.]*:\s*(.+?)\s*$' -and $cur) {
                    $items.Add([pscustomobject]@{ Name = $cur; Type = 'A'; Data = $matches[1].Trim(); TTL = 0 })
                }
            }
        } catch { }
    }
    return @($items.ToArray() | Sort-Object Name -Unique)
}

function Get-HostsFileEntries {
    # Active (non-comment) hosts-file mappings; non-loopback targets may indicate hijack.
    $path = Join-Path $env:WinDir 'System32\drivers\etc\hosts'
    $items = New-Object System.Collections.Generic.List[object]
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    try {
        foreach ($line in (Get-Content -LiteralPath $path -ErrorAction Stop)) {
            $t = $line.Trim()
            if ($t -eq '' -or $t.StartsWith('#')) { continue }
            $parts = @(($t -split '\s+') | Where-Object { $_ })
            if ($parts.Count -lt 2) { continue }
            $ip = $parts[0]
            foreach ($h in ($parts[1..($parts.Count - 1)])) {
                if ($h.StartsWith('#')) { break }
                $blackhole = ($ip -eq '127.0.0.1' -or $ip -eq '::1' -or $ip -eq '0.0.0.0')
                $items.Add([pscustomobject]@{ IP = $ip; HostName = $h; Kind = $(if ($blackhole) { 'block' } else { 'redirect' }) })
            }
        }
    } catch { }
    return @($items.ToArray())
}

function Get-AutostartEntries {
    <#
        Enumerates persistence/autostart locations beyond ordinary startup entries:
        Run/RunOnce (HKLM+HKCU+WOW64), Winlogon Shell/Userinit, and AppInit_DLLs.
    #>
    $locations = @(
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Label = 'HKLM Run' },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; Label = 'HKLM RunOnce' },
        @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Label = 'HKCU Run' },
        @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; Label = 'HKCU RunOnce' },
        @{ Path = 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'; Label = 'HKLM Run (WOW64)' }
    )
    $items = New-Object System.Collections.Generic.List[object]
    $skip = @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')
    foreach ($loc in $locations) {
        try {
            $props = Get-ItemProperty -LiteralPath $loc.Path -ErrorAction Stop
            foreach ($p in $props.PSObject.Properties) {
                if ($skip -contains $p.Name) { continue }
                $cmd = [string]$p.Value
                $exe = [Environment]::ExpandEnvironmentVariables((Get-ServiceExecutablePath $cmd))
                $trust = Get-FileTrust -Path $exe
                $items.Add([pscustomobject]@{ Location = $loc.Label; Name = $p.Name; Command = $cmd; Path = $exe; Signed = $trust.Signed; Signer = $trust.Signer; Flags = (Get-SuspicionFlags -Path $exe) })
            }
        } catch { }
    }
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    foreach ($key in @('Shell', 'Userinit')) {
        $v = Get-RegistryValueSafe $winlogon $key
        if ($v) {
            $expected = if ($key -eq 'Shell') { 'explorer.exe' } else { 'userinit.exe' }
            $flags = @(if ([string]$v -notmatch [regex]::Escape($expected)) { 'modified-winlogon' })
            $items.Add([pscustomobject]@{ Location = "Winlogon $key"; Name = $key; Command = [string]$v; Path = ''; Signed = $null; Signer = ''; Flags = $flags })
        }
    }
    $appinit = Get-RegistryValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' 'AppInit_DLLs'
    if ($appinit -and ([string]$appinit).Trim()) {
        $items.Add([pscustomobject]@{ Location = 'AppInit_DLLs'; Name = 'AppInit_DLLs'; Command = [string]$appinit; Path = ''; Signed = $null; Signer = ''; Flags = @('appinit-dll-set') })
    }
    return @($items.ToArray())
}

function Get-HttpTimingBreakdown {
    <#
        Decomposes an HTTPS request into DNS / TCP-connect / TLS-handshake / TTFB /
        total using curl.exe -w, so you can see WHERE latency lives (slow DNS vs slow
        handshake vs slow server) - not just whether the site is reachable.
    #>
    param([string]$Url, [int]$MaxSeconds = 20)
    $empty = [pscustomobject]@{ Supported = $false; Reason = ''; Url = $Url; RemoteIp = ''; HttpCode = ''; DnsMs = $null; TcpMs = $null; TlsMs = $null; TtfbMs = $null; TotalMs = $null; SpeedKBps = $null }
    if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) { $empty.Reason = 'curl.exe not available on this system'; return $empty }
    $fmt = 'nl=%{time_namelookup};cn=%{time_connect};ac=%{time_appconnect};st=%{time_starttransfer};tt=%{time_total};sp=%{speed_download};ip=%{remote_ip};hc=%{http_code}'
    $text = ''
    try { $text = ((& curl.exe -s -L -o NUL --max-time $MaxSeconds -w $fmt $Url 2>$null) -join ' ') } catch { }
    if ([string]::IsNullOrWhiteSpace($text) -or $text -notmatch 'tt=([\d\.]+)') { $empty.Reason = 'no timing returned (host unreachable/blocked)'; return $empty }
    $num = @{}
    foreach ($k in @('nl', 'cn', 'ac', 'st', 'tt', 'sp')) {
        $num[$k] = if ($text -match "$k=([\d\.]+)") { [double]$matches[1] } else { 0.0 }
    }
    $ip = ''; if ($text -match 'ip=([^\s;]+)') { $ip = $matches[1] }
    $hc = ''; if ($text -match 'hc=(\d+)') { $hc = $matches[1] }
    $tlsBase = if ($num['ac'] -gt 0) { $num['ac'] } else { $num['cn'] }
    [pscustomobject]@{
        Supported = $true; Reason = ''; Url = $Url; RemoteIp = $ip; HttpCode = $hc
        DnsMs = [math]::Round($num['nl'] * 1000, 0)
        TcpMs = [math]::Round(([math]::Max(0, $num['cn'] - $num['nl'])) * 1000, 0)
        TlsMs = [math]::Round(([math]::Max(0, $num['ac'] - $num['cn'])) * 1000, 0)
        TtfbMs = [math]::Round(([math]::Max(0, $num['st'] - $tlsBase)) * 1000, 0)
        TotalMs = [math]::Round($num['tt'] * 1000, 0)
        SpeedKBps = [math]::Round($num['sp'] / 1KB, 0)
    }
}

function Get-DnsResolverBenchmark {
    param([string[]]$Names = @('www.microsoft.com', 'www.cloudflare.com', 'www.wikipedia.org'))
    $servers = @(
        @{ Label = 'System default'; Ip = $null },
        @{ Label = 'Cloudflare 1.1.1.1'; Ip = '1.1.1.1' },
        @{ Label = 'Google 8.8.8.8'; Ip = '8.8.8.8' },
        @{ Label = 'Quad9 9.9.9.9'; Ip = '9.9.9.9' }
    )
    $rows = @()
    foreach ($s in $servers) {
        $times = New-Object System.Collections.Generic.List[double]; $fail = 0
        foreach ($n in $Names) {
            try {
                $clock = [Diagnostics.Stopwatch]::StartNew()
                if ($s.Ip) { $null = Resolve-DnsName -Name $n -Server $s.Ip -Type A -DnsOnly -QuickTimeout -ErrorAction Stop }
                else { $null = Resolve-DnsName -Name $n -Type A -DnsOnly -QuickTimeout -ErrorAction Stop }
                $clock.Stop(); $times.Add($clock.Elapsed.TotalMilliseconds)
            } catch { $fail++ }
        }
        $avg = if ($times.Count) { [math]::Round(($times | Measure-Object -Average).Average, 0) } else { $null }
        $rows += [pscustomobject]@{ Resolver = $s.Label; Server = $(if ($s.Ip) { $s.Ip } else { '(system)' }); AvgMs = $avg; Ok = $times.Count; Fail = $fail }
    }
    return @($rows | Sort-Object @{Expression = { if ($null -eq $_.AvgMs) { [double]::MaxValue } else { $_.AvgMs } } })
}

function Get-TcpGlobalSettings {
    $map = @{}
    try {
        foreach ($line in (& netsh.exe int tcp show global 2>$null)) {
            $idx = $line.IndexOf(':')
            if ($idx -gt 0) {
                $key = $line.Substring(0, $idx).Trim()
                $val = $line.Substring($idx + 1).Trim()
                if ($key -and $val) { $map[$key] = $val }
            }
        }
    } catch { }
    return $map
}

function Get-NicOffloadInfo {
    $result = [pscustomobject]@{ Rss = ''; Rsc = ''; Settings = @() }
    try {
        $g = Get-NetOffloadGlobalSetting -ErrorAction Stop
        $result.Rss = [string](Get-SafeProperty $g 'ReceiveSideScaling' '')
        $result.Rsc = [string](Get-SafeProperty $g 'ReceiveSegmentCoalescing' '')
    } catch { }
    $rows = New-Object System.Collections.Generic.List[object]
    if (Get-Command Get-NetAdapterAdvancedProperty -ErrorAction SilentlyContinue) {
        try {
            $adapters = @(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' })
            foreach ($a in $adapters) {
                try {
                    foreach ($p in (Get-NetAdapterAdvancedProperty -Name $a.Name -ErrorAction Stop | Where-Object { $_.DisplayName -match '(?i)RSS|Large Send|LSO|Coalesc|Offload|Checksum|Interrupt Moder' })) {
                        $rows.Add([pscustomobject]@{ Adapter = $a.Name; Setting = [string]$p.DisplayName; Value = [string]$p.DisplayValue })
                    }
                } catch { }
            }
        } catch { }
    }
    $result.Settings = @($rows.ToArray())
    return $result
}

function Get-ProxyConfiguration {
    $user = Get-ProxyState
    $winhttp = ''
    try { $winhttp = (((& netsh.exe winhttp show proxy 2>$null) | Where-Object { $_ -match ':' }) -join ' | ').Trim() } catch { }
    [pscustomobject]@{
        UserProxyEnabled = [bool]$user.ProxyEnabled
        UserProxyServer = [string]$user.ProxyServer
        Pac = [string]$user.AutoConfigUrl
        WinHttp = $winhttp
    }
}

function Test-CaptivePortal {
    try {
        $r = Invoke-WebRequest -Uri 'http://www.google.com/generate_204' -UseBasicParsing -TimeoutSec 8 -MaximumRedirection 0 -ErrorAction Stop
        if ([int]$r.StatusCode -eq 204) { return [pscustomobject]@{ Portal = $false; Detail = 'HTTP 204 No Content - no captive portal' } }
        return [pscustomobject]@{ Portal = $true; Detail = "Unexpected HTTP $($r.StatusCode) - possible captive portal / interception" }
    } catch {
        $msg = $_.Exception.Message
        if ($msg -match '(?i)30\d|redirect|moved') { return [pscustomobject]@{ Portal = $true; Detail = 'Request was redirected - captive portal likely' } }
        return [pscustomobject]@{ Portal = $false; Detail = "Probe failed: $msg" }
    }
}

function Invoke-NetworkDeepAnalysis {
    Write-Title 'ADVANCED NETWORK PATH & STACK ANALYSIS'

    Write-Status 'Reading proxy configuration (user + WinHTTP + PAC)...' Info
    $proxy = Get-ProxyConfiguration
    Write-Status 'Checking for a captive portal...' Info
    $portal = Test-CaptivePortal
    Write-Status 'Breaking down HTTP request timing (DNS/TCP/TLS/TTFB) for baseline and target...' Info
    $baseline = Get-HttpTimingBreakdown -Url 'https://www.google.com/generate_204'
    $target = Get-HttpTimingBreakdown -Url $script:HttpsTarget
    Write-Status 'Benchmarking DNS resolvers...' Info
    $dnsBench = @(Get-DnsResolverBenchmark)
    Write-Status 'Reading TCP global stack settings...' Info
    $tcp = Get-TcpGlobalSettings
    Write-Status 'Inspecting NIC offload / RSS / coalescing...' Info
    $nic = Get-NicOffloadInfo

    Write-Title 'PROXY CONFIGURATION'
    Write-Status ("User proxy   : {0}" -f $(if ($proxy.UserProxyEnabled) { "ENABLED ($($proxy.UserProxyServer))" } else { 'disabled' })) $(if ($proxy.UserProxyEnabled) { 'Warning' } else { 'Good' })
    if ($proxy.Pac) { Write-Status "PAC (auto)   : $($proxy.Pac)" Warning }
    Write-Host "WinHTTP proxy: $(if ($proxy.WinHttp) { $proxy.WinHttp } else { '(none)' })"

    Write-Title 'CAPTIVE PORTAL'
    Write-Status $portal.Detail $(if ($portal.Portal) { 'Warning' } else { 'Good' })

    Write-Title 'HTTP REQUEST TIMING BREAKDOWN (milliseconds)'
    Write-Host ('{0,-34} {1,5} {2,5} {3,5} {4,6} {5,7}' -f 'Target', 'DNS', 'TCP', 'TLS', 'TTFB', 'Total')
    foreach ($t in @(
        @{ L = 'Baseline (google 204)'; R = $baseline },
        @{ L = 'Target'; R = $target }
    )) {
        $r = $t.R
        if ($r.Supported) {
            $slow = ($r.TotalMs -ge 1200)
            Write-Color ('{0,-34} {1,5} {2,5} {3,5} {4,6} {5,7}' -f $t.L, $r.DnsMs, $r.TcpMs, $r.TlsMs, $r.TtfbMs, $r.TotalMs) $(if ($slow) { 'Yellow' } else { 'Gray' })
        } else {
            Write-Host ('{0,-34} {1}' -f $t.L, "unavailable ($($r.Reason))")
        }
    }
    if ($target.Supported -and $baseline.Supported) {
        $delta = $target.TotalMs - $baseline.TotalMs
        $dom = @{ DNS = $target.DnsMs; TCP = $target.TcpMs; TLS = $target.TlsMs; TTFB = $target.TtfbMs }
        $worst = ($dom.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 1)
        Write-Host "Target is $delta ms slower than baseline; the largest stage is $($worst.Key) ($($worst.Value) ms)."
    }

    Write-Title 'DNS RESOLVER BENCHMARK (avg lookup time)'
    $dnsBench | Format-Table Resolver, Server, AvgMs, Ok, Fail -AutoSize | Out-Host
    $best = @($dnsBench | Where-Object { $null -ne $_.AvgMs } | Select-Object -First 1)
    if ($best.Count) { Write-Status "Fastest resolver: $($best[0].Resolver) at $($best[0].AvgMs) ms." Good }

    Write-Title 'TCP GLOBAL STACK SETTINGS'
    foreach ($key in @('Receive Window Auto-Tuning Level', 'ECN Capability', 'Receive Segment Coalescing State', 'RSS')) {
        if ($tcp.ContainsKey($key)) {
            $val = $tcp[$key]
            $warn = ($key -match 'Auto-Tuning' -and $val -match '(?i)disabled|restricted|highlyrestricted')
            Write-Status ("  {0,-38}: {1}" -f $key, $val) $(if ($warn) { 'Warning' } else { 'Info' })
        }
    }

    Write-Title 'NIC OFFLOAD / RSS / COALESCING'
    Write-Host "Global: ReceiveSideScaling=$($nic.Rss) | ReceiveSegmentCoalescing=$($nic.Rsc)"
    if ($nic.Rsc -match '(?i)enabled') { Write-Status 'RSC (packet coalescing) is enabled - it boosts throughput but can add micro-latency/jitter to interactive traffic.' Info }
    if ($nic.Settings.Count) {
        $nic.Settings | Select-Object -First 20 Adapter, Setting, Value | Format-Table -AutoSize | Out-Host
    }

    $script:LastNetDeep = [pscustomobject]@{
        GeneratedAt = Get-Date; Proxy = $proxy; CaptivePortal = $portal
        HttpTimingBaseline = $baseline; HttpTimingTarget = $target
        DnsBenchmark = $dnsBench; TcpGlobal = $tcp; NicOffload = $nic
    }
    return $script:LastNetDeep
}

function Invoke-ForensicCollection {
    Write-Title 'FORENSIC ARTIFACTS (DFIR)'
    Write-Status 'This reads download origins, DNS cache, the hosts file, and autostart persistence.' Info
    Write-Status 'It can reveal browsing/download history (privacy-sensitive).' Warning
    if ((Read-Host 'Continue? (Y/N)') -notmatch '^[Yy]') { Write-Status 'Cancelled.' Info; return }

    Write-Status 'Scanning download origins (Mark-of-the-Web)...' Info
    $motw = @(Get-MarkOfTheWeb)
    Write-Status 'Reading DNS resolver cache...' Info
    $dns = @(Get-DnsCacheEntries)
    Write-Status 'Reading hosts file...' Info
    $hosts = @(Get-HostsFileEntries)
    Write-Status 'Enumerating autostart / persistence keys...' Info
    $autostart = @(Get-AutostartEntries)

    Write-Title 'DOWNLOAD ORIGINS (MARK-OF-THE-WEB)'
    if ($motw.Count -eq 0) { Write-Host 'No files with a Zone.Identifier stream in Downloads/Desktop.' }
    else {
        foreach ($m in ($motw | Select-Object -First 25)) {
            $flagTxt = if (@($m.Flags).Count) { "  [!$($m.Flags -join ',')]" } else { '' }
            $color = if (@($m.Flags).Count) { 'Yellow' } else { 'Gray' }
            Write-Color ("- {0}{1}" -f (Split-Path $m.File -Leaf), $flagTxt) $color
            Write-Host "    from : $(if($m.HostUrl){$m.HostUrl}else{'(unknown)'})"
            Write-Host "    file : $($m.File)"
        }
        if ($motw.Count -gt 25) { Write-Host "  ... and $($motw.Count - 25) more (export for full list)." }
    }

    Write-Title 'RECENTLY RESOLVED DOMAINS (DNS CACHE)'
    if ($dns.Count -eq 0) { Write-Host 'DNS cache empty or unavailable.' }
    else {
        $dns | Select-Object -First 30 Name, Type, Data | Format-Table -AutoSize | Out-Host
        Write-Host "Total cached names: $($dns.Count)"
    }

    Write-Title 'HOSTS FILE ENTRIES'
    if ($hosts.Count -eq 0) { Write-Status 'No active hosts-file mappings (default).' Good }
    else {
        foreach ($h in $hosts) {
            $kindColor = if ($h.Kind -eq 'redirect') { 'Yellow' } else { 'Gray' }
            Write-Color ("  {0,-18} -> {1}  [{2}]" -f $h.IP, $h.HostName, $h.Kind) $kindColor
        }
        if (@($hosts | Where-Object Kind -eq 'redirect').Count) { Write-Status 'Redirect mappings to non-loopback IPs found - verify they are intentional (possible DNS hijack).' Warning }
    }

    Write-Title 'AUTOSTART / PERSISTENCE ENTRIES'
    if ($autostart.Count -eq 0) { Write-Host 'No autostart entries found.' }
    else {
        foreach ($a in $autostart) {
            $flagTxt = if (@($a.Flags).Count) { "  [!$($a.Flags -join ',')]" } else { '' }
            $color = if (@($a.Flags).Count) { 'Yellow' } else { 'Gray' }
            Write-Color ("  [{0}] {1}{2}" -f $a.Location, $a.Name, $flagTxt) $color
            Write-Host "      $($a.Command)"
        }
        $flagged = @($autostart | Where-Object { @($_.Flags).Count }).Count
        if ($flagged) { Write-Status "$flagged autostart entry(ies) flagged (unsigned / temp path / modified Winlogon / AppInit)." Warning }
    }

    $script:LastForensics = [pscustomobject]@{ GeneratedAt = Get-Date; MarkOfTheWeb = $motw; DnsCache = $dns; Hosts = $hosts; Autostart = $autostart }
    Write-Host ''
    if ((Read-Host 'Export these artifacts to CSV/JSON evidence (with SHA-256 manifest)? (Y/N)') -match '^[Yy]') {
        if ($motw.Count) { Export-EvidenceLog -Kind 'download-origins' -Data $motw }
        if ($dns.Count) { Export-EvidenceLog -Kind 'dns-cache' -Data $dns }
        if ($hosts.Count) { Export-EvidenceLog -Kind 'hosts-file' -Data $hosts }
        if ($autostart.Count) { Export-EvidenceLog -Kind 'autostart-persistence' -Data $autostart }
    }
    return $script:LastForensics
}

function Invoke-SecurityPosture {
    Write-Title 'SECURITY & LOGGING POSTURE AUDIT'
    Write-Status 'Reading Defender, firewall, encryption, hardening, accounts, and logging posture...' Info
    $checks = @(Get-SecurityPosture)
    # Map posture checks (Level) to the shared finding shape (Severity) for the verdict card.
    $findings = foreach ($c in $checks) {
        $sev = switch ($c.Level) { 'Critical' { 'Critical' } 'Warning' { 'Warning' } default { 'Info' } }
        New-Finding $sev $c.Category "$($c.Name): $($c.Detail)" $c.Recommendation
    }
    Show-VerdictCard -Scope 'SECURITY POSTURE' -Findings @($findings)
    Show-TopActions -Findings @($findings | Where-Object { $_.Severity -in @('Critical', 'Warning') })
    $script:LastPosture = [pscustomobject]@{ GeneratedAt = Get-Date; Checks = $checks }
    if ($script:OutputDetail -eq 'Summary') {
        Write-Host ''
        if ((Read-Host 'Export this posture audit to CSV/JSON evidence? (Y/N)') -match '^[Yy]') { Export-EvidenceLog -Kind 'security-posture' -Data $checks }
        return $script:LastPosture
    }
    Show-SecurityPosture $checks
    if ($checks.Count -gt 0) {
        Write-Host ''
        if ((Read-Host 'Export this posture audit to CSV/JSON evidence? (Y/N)') -match '^[Yy]') {
            Export-EvidenceLog -Kind 'security-posture' -Data $checks
        }
    }
    return $script:LastPosture
}

function Invoke-EphemeralWatch {
    <#
        Watches for short-lived PROCESSES and network ENDPOINTS that appear and then
        disappear during the window, and reports their SOURCE (parent process/path,
        owning process). Uses the kernel process trace (ETW) when elevated so it can
        catch even sub-second processes; otherwise polls on an interval.
    #>
    param([int]$Seconds = 0)
    Write-Title 'EPHEMERAL PROCESS & CONNECTION WATCH (APPEARED THEN VANISHED)'
    Write-Host 'Detects processes and external endpoints that start and vanish during the window,'
    Write-Host 'then reports their source (the parent process that spawned them).'
    $duration = $Seconds
    if ($duration -le 0) {
        $durationText = Read-Host 'Watch duration in seconds (10-300, default 30)'
        $duration = 30; $parsed = 0
        if (-not [string]::IsNullOrWhiteSpace($durationText) -and [int]::TryParse($durationText, [ref]$parsed)) {
            $duration = [math]::Min(300, [math]::Max(10, $parsed))
        }
    }
    $intervalMs = 700
    $startSid = 'PerfDiagProcStart'
    $stopSid = 'PerfDiagProcStop'
    $useEtw = $false
    if ($script:IsAdmin -and (Get-Command Register-CimIndicationEvent -ErrorAction SilentlyContinue)) {
        try {
            Get-Event -SourceIdentifier $startSid -ErrorAction SilentlyContinue | Remove-Event -ErrorAction SilentlyContinue
            Get-Event -SourceIdentifier $stopSid -ErrorAction SilentlyContinue | Remove-Event -ErrorAction SilentlyContinue
            Unregister-Event -SourceIdentifier $startSid -ErrorAction SilentlyContinue
            Unregister-Event -SourceIdentifier $stopSid -ErrorAction SilentlyContinue
        } catch { }
        try {
            Register-CimIndicationEvent -ClassName Win32_ProcessStartTrace -SourceIdentifier $startSid -ErrorAction Stop
            Register-CimIndicationEvent -ClassName Win32_ProcessStopTrace -SourceIdentifier $stopSid -ErrorAction Stop
            $useEtw = $true
        } catch {
            try { Unregister-Event -SourceIdentifier $startSid -ErrorAction SilentlyContinue } catch { }
            try { Unregister-Event -SourceIdentifier $stopSid -ErrorAction SilentlyContinue } catch { }
        }
    }
    $method = if ($useEtw) { 'kernel process trace (ETW) - catches even sub-second processes' }
              else { "polling every ${intervalMs}ms - misses processes shorter than the interval; run as Administrator for full coverage" }
    Write-Status "Watching for $duration second(s) using $method..." Info

    $connState = @{}
    $procPoll = @{}
    $tick = 0
    $lastTick = 0
    $deadline = (Get-Date).AddSeconds($duration)
    while ((Get-Date) -lt $deadline) {
        try {
            foreach ($conn in (Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)) {
                $ownerPid = [int]$conn.OwningProcess
                $remote = [string]$conn.RemoteAddress
                $key = "$remote|$($conn.RemotePort)|$ownerPid"
                if ($connState.ContainsKey($key)) { $connState[$key].Last = $tick }
                else {
                    $pname = ''
                    try { $pname = [string](Get-Process -Id $ownerPid -ErrorAction Stop).ProcessName } catch { }
                    $connState[$key] = [pscustomobject]@{
                        First = $tick; Last = $tick; PID = $ownerPid; ProcessName = $pname
                        RemoteAddress = $remote; RemotePort = [int]$conn.RemotePort
                        LocalPort = [int]$conn.LocalPort; IsPublic = (Test-PublicIPAddress $remote)
                    }
                }
            }
        } catch { }
        if (-not $useEtw) {
            try {
                foreach ($proc in (Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
                    $id = [int]$proc.ProcessId
                    if ($procPoll.ContainsKey($id)) { $procPoll[$id].Last = $tick }
                    else {
                        $procPoll[$id] = [pscustomobject]@{
                            First = $tick; Last = $tick; PID = $id; Name = [string]$proc.Name
                            Path = [string](Get-SafeProperty $proc 'ExecutablePath' '')
                            CommandLine = [string](Get-SafeProperty $proc 'CommandLine' '')
                            ParentId = [int](Get-SafeProperty $proc 'ParentProcessId' 0)
                        }
                    }
                }
            } catch { }
        }
        $lastTick = $tick
        $tick++
        Start-Sleep -Milliseconds $intervalMs
    }

    $ephemeralProcs = New-Object System.Collections.Generic.List[object]
    if ($useEtw) {
        $startEvents = @(Get-Event -SourceIdentifier $startSid -ErrorAction SilentlyContinue)
        $stopEvents = @(Get-Event -SourceIdentifier $stopSid -ErrorAction SilentlyContinue)
        $starts = @{}
        $startNames = @{}
        foreach ($evt in $startEvents) {
            $inst = Get-SafeProperty $evt.SourceEventArgs 'NewEvent' $null
            if (-not $inst) { continue }
            $id = [int](Get-SafeProperty $inst 'ProcessID' 0)
            if ($id -le 0) { continue }
            $starts[$id] = [pscustomobject]@{
                Name = [string](Get-SafeProperty $inst 'ProcessName' '')
                ParentId = [int](Get-SafeProperty $inst 'ParentProcessID' 0)
                Time = $evt.TimeGenerated
            }
            $startNames[$id] = [string](Get-SafeProperty $inst 'ProcessName' '')
        }
        $stops = @{}
        foreach ($evt in $stopEvents) {
            $inst = Get-SafeProperty $evt.SourceEventArgs 'NewEvent' $null
            if (-not $inst) { continue }
            $id = [int](Get-SafeProperty $inst 'ProcessID' 0)
            if ($id -le 0) { continue }
            if (-not $stops.ContainsKey($id)) { $stops[$id] = $evt.TimeGenerated }
        }
        foreach ($id in $starts.Keys) {
            if (-not $stops.ContainsKey($id)) { continue }
            $s = $starts[$id]
            $lifeMs = $null
            try { $lifeMs = [math]::Max(0, [math]::Round(($stops[$id] - $s.Time).TotalMilliseconds, 0)) } catch { }
            $parentName = ''
            if ($startNames.ContainsKey($s.ParentId)) { $parentName = $startNames[$s.ParentId] }
            if (-not $parentName) { try { $parentName = [string](Get-Process -Id $s.ParentId -ErrorAction Stop).ProcessName } catch { } }
            $parentPath = ''
            try { $parentPath = [string](Get-Process -Id $s.ParentId -ErrorAction Stop).Path } catch { }
            $ephemeralProcs.Add([pscustomobject]@{
                Name = $s.Name; PID = $id; ParentId = $s.ParentId
                ParentName = if ($parentName) { $parentName } else { 'unknown/exited' }
                ParentPath = $parentPath; LifetimeMs = $lifeMs; StartTime = $s.Time; Path = ''; CommandLine = ''
                Signer = ''; Flags = @(Get-SuspicionFlags -Path $parentPath)
            })
        }
        try { Get-Event -SourceIdentifier $startSid -ErrorAction SilentlyContinue | Remove-Event -ErrorAction SilentlyContinue } catch { }
        try { Get-Event -SourceIdentifier $stopSid -ErrorAction SilentlyContinue | Remove-Event -ErrorAction SilentlyContinue } catch { }
        try { Unregister-Event -SourceIdentifier $startSid -ErrorAction SilentlyContinue } catch { }
        try { Unregister-Event -SourceIdentifier $stopSid -ErrorAction SilentlyContinue } catch { }
    } else {
        $finalTick = $lastTick
        foreach ($rec in $procPoll.Values) {
            if ($rec.First -ge 1 -and $rec.Last -le ($finalTick - 1)) {
                $parentName = ''
                if ($procPoll.ContainsKey($rec.ParentId)) { $parentName = $procPoll[$rec.ParentId].Name }
                if (-not $parentName) { try { $parentName = [string](Get-Process -Id $rec.ParentId -ErrorAction Stop).ProcessName } catch { } }
                $parentPath = ''
                try { $parentPath = [string](Get-Process -Id $rec.ParentId -ErrorAction Stop).Path } catch { }
                $ephemeralProcs.Add([pscustomobject]@{
                    Name = $rec.Name; PID = $rec.PID; ParentId = $rec.ParentId
                    ParentName = if ($parentName) { $parentName } else { 'unknown/exited' }
                    ParentPath = $parentPath; LifetimeMs = $null; StartTime = $null
                    Path = $rec.Path; CommandLine = $rec.CommandLine
                    Signer = (Get-FileTrust -Path $rec.Path).Signer
                    Flags = @(Get-SuspicionFlags -Path $rec.Path)
                })
            }
        }
    }

    $finalTick = $lastTick
    $ephemeralConns = New-Object System.Collections.Generic.List[object]
    foreach ($rec in $connState.Values) {
        if ($rec.First -ge 1 -and $rec.Last -le ($finalTick - 1)) { $ephemeralConns.Add($rec) }
    }

    Write-Title 'PROCESSES THAT APPEARED THEN DISAPPEARED'
    $procsOut = @($ephemeralProcs.ToArray() | Sort-Object Name, PID)
    if ($procsOut.Count -eq 0) {
        Write-Status 'No short-lived process was captured in this window.' Good
        if (-not $useEtw) { Write-Host 'Note: polling can miss very fast processes. Re-run as Administrator to use the kernel process trace.' }
    } else {
        Write-Host "Captured $($procsOut.Count) short-lived process instance(s):"
        $idx = 1
        foreach ($p in ($procsOut | Select-Object -First 40)) {
            $life = if ($null -ne $p.LifetimeMs) { "$($p.LifetimeMs) ms" } else { 'within the watch window' }
            Write-Color ("{0}. {1} [PID {2}]  lifetime {3}" -f $idx, $p.Name, $p.PID, $life) Cyan
            Write-Host "   Source (parent): $($p.ParentName) [PID $($p.ParentId)]"
            if ($p.ParentPath) { Write-Host "   Parent path    : $($p.ParentPath)" }
            if ($p.Path) { Write-Host "   Executable     : $($p.Path)" }
            if ($p.CommandLine) { Write-Host "   Command line   : $($p.CommandLine)" }
            if ($p.PSObject.Properties['Flags'] -and $p.Flags -and @($p.Flags).Count -gt 0) {
                Write-Status ("   Indicators     : {0}" -f ($p.Flags -join ', ')) Warning
            }
            $idx++
        }
        Write-Title 'REPEATED SHORT-LIVED PROCESSES (BY NAME <- SOURCE)'
        $procsOut | Group-Object { "$($_.Name)  <-  $($_.ParentName)" } | Sort-Object Count -Descending |
            Select-Object -First 12 Count, Name | Format-Table -AutoSize | Out-Host
    }

    Write-Title 'EXTERNAL ENDPOINTS THAT APPEARED THEN DISAPPEARED'
    $connsOut = @($ephemeralConns.ToArray() | Where-Object { $_.IsPublic } | Sort-Object RemoteAddress)
    if ($connsOut.Count -eq 0) {
        Write-Status 'No short-lived public endpoint was captured in this window.' Good
    } else {
        Write-Host "Captured $($connsOut.Count) short-lived public endpoint(s):"
        $idx = 1
        foreach ($c in ($connsOut | Select-Object -First 40)) {
            $proc = if ($c.ProcessName) { $c.ProcessName } else { 'unavailable' }
            Write-Color ("{0}. {1}:{2}  <-  {3} [PID {4}]" -f $idx, $c.RemoteAddress, $c.RemotePort, $proc, $c.PID) Cyan
            $idx++
        }
        Write-Host 'These are external endpoints a process briefly connected to and then closed'
        Write-Host '(often update checks / telemetry; repeated short bursts to the same host can indicate beaconing).'
    }

    $script:LastEphemeralWatch = [pscustomobject]@{
        GeneratedAt = Get-Date; Method = $method; Processes = $procsOut; Connections = $connsOut
    }

    if ($procsOut.Count -gt 0 -or $connsOut.Count -gt 0) {
        Write-Host ''
        $exportChoice = Read-Host 'Export this evidence (processes + endpoints) to CSV/JSON? (Y/N)'
        if ($exportChoice -match '^[Yy]') {
            if ($procsOut.Count -gt 0) { Export-EvidenceLog -Kind 'ephemeral-processes' -Data $procsOut }
            if ($connsOut.Count -gt 0) { Export-EvidenceLog -Kind 'ephemeral-endpoints' -Data $connsOut }
        }
    }
}

# ============================================================================
# VERSION 2.0 - EXTENDED DIAGNOSTICS, GUARDED REMEDIATION, AND REPORTING
# ============================================================================

function Get-DiagnosticsReportDirectory {
    if ($script:ReportDirectory -and (Test-Path -LiteralPath $script:ReportDirectory)) {
        return $script:ReportDirectory
    }
    if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
        $base = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
        $target = Join-Path $base 'Reports'
    } else {
        $target = $OutputDirectory
    }
    if (-not (Test-Path -LiteralPath $target)) {
        New-Item -ItemType Directory -Path $target -Force -ErrorAction Stop | Out-Null
    }
    $script:ReportDirectory = (Resolve-Path -LiteralPath $target -ErrorAction Stop).Path
    return $script:ReportDirectory
}

function ConvertTo-LogText {
    param($Value)
    if ($null -eq $Value) { return '' }
    $text = [string]$Value
    $text = $text -replace '[\r\n]+', ' '
    if (-not $IncludeSensitiveData) {
        if ($env:USERPROFILE) { $text = [regex]::Replace($text,[regex]::Escape($env:USERPROFILE),'%USERPROFILE%',[Text.RegularExpressions.RegexOptions]::IgnoreCase) }
        if ($env:USERNAME) { $text = [regex]::Replace($text,[regex]::Escape($env:USERNAME),'[CURRENT_USER]',[Text.RegularExpressions.RegexOptions]::IgnoreCase) }
        $text = [regex]::Replace($text,'(?i)(password|passwd|pwd|token|secret|api[_-]?key)(\s*[:=]\s*)[^\s,;]+','$1$2[REDACTED]')
    }
    if ($text.Length -gt 600) { $text = $text.Substring(0, 600) + '...' }
    return $text
}

function Write-FixLog {
    param(
        [string]$Action,
        [string]$Target,
        [ValidateSet('Planned','Succeeded','Failed','Skipped','RolledBack','Warning')]
        [string]$Status,
        $Before = '',
        $After = '',
        [string]$Message = '',
        [bool]$Reversible = $false,
        [switch]$Quiet
    )
    try {
        $directory = Get-DiagnosticsReportDirectory
        if (-not $script:FixLogPath) {
            $script:FixLogPath = Join-Path $directory 'system_diagnostic_fixes.log'
            if (-not (Test-Path -LiteralPath $script:FixLogPath)) {
                'Timestamp | RunId | Status | Action | Target | Before | After | Reversible | Message' |
                    Out-File -LiteralPath $script:FixLogPath -Encoding UTF8
            }
        }
        $record = [pscustomobject]@{
            Timestamp  = (Get-Date).ToString('o')
            RunId      = $script:RunId
            Status     = $Status
            Action     = ConvertTo-LogText $Action
            Target     = ConvertTo-LogText $Target
            Before     = ConvertTo-LogText $Before
            After      = ConvertTo-LogText $After
            Reversible = $Reversible
            Message    = ConvertTo-LogText $Message
        }
        $script:FixLog.Add($record)
        $line = '{0} | {1} | {2} | {3} | {4} | {5} | {6} | {7} | {8}' -f
            $record.Timestamp, $record.RunId, $record.Status, $record.Action,
            $record.Target, $record.Before, $record.After, $record.Reversible, $record.Message
        $line | Out-File -LiteralPath $script:FixLogPath -Encoding UTF8 -Append
        if (-not $Quiet) {
            $kind = switch ($Status) {
                'Succeeded' { 'Good' }
                'Failed' { 'Error' }
                'Warning' { 'Warning' }
                'Skipped' { 'Warning' }
                'RolledBack' { 'Good' }
                default { 'Info' }
            }
            Write-Status ("{0}: {1} ({2})" -f $Action, $Target, $Status) $kind
        }
        return $record
    } catch {
        if (-not $Quiet) { Write-Status "Could not write the fix log: $($_.Exception.Message)" Warning }
        return $null
    }
}

function Add-RollbackRecord {
    param(
        [string]$Type,
        [string]$Target,
        $OriginalValue,
        $AppliedValue,
        [string]$Notes = ''
    )
    $script:RollbackRecords.Add([pscustomobject]@{
        Timestamp     = (Get-Date).ToString('o')
        RunId         = $script:RunId
        Type          = $Type
        Target        = $Target
        OriginalValue = $OriginalValue
        AppliedValue  = $AppliedValue
        Notes         = $Notes
    })
}

function Save-RollbackManifest {
    try {
        $directory = Get-DiagnosticsReportDirectory
        $script:RollbackPath = Join-Path $directory 'system_diagnostic_rollback.json'
        [pscustomobject]@{
            SchemaVersion = '1.0'
            ToolVersion   = $script:ToolVersion
            RunId         = $script:RunId
            GeneratedAt   = (Get-Date).ToString('o')
            Records       = @($script:RollbackRecords)
        } | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $script:RollbackPath -Encoding UTF8
        return $script:RollbackPath
    } catch {
        Write-FixLog -Action 'Save rollback manifest' -Target 'Rollback file' -Status Failed -Message $_.Exception.Message -Quiet | Out-Null
        return $null
    }
}

function Test-AdministratorForAction {
    param([string]$Action)
    if ($script:IsAdmin) { return $true }
    Write-FixLog -Action $Action -Target 'Local computer' -Status Skipped -Message 'Administrator rights are required. Re-run PowerShell as Administrator.' | Out-Null
    return $false
}

function Get-WindowsVersionDetails {
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $build = 0
        [void][int]::TryParse(([string]$os.BuildNumber), [ref]$build)
        [pscustomobject]@{
            Caption       = [string]$os.Caption
            Version       = [string]$os.Version
            Build         = $build
            Architecture  = [string]$os.OSArchitecture
            IsWindows11   = ($build -ge 22000 -and [string]$os.ProductType -eq '1')
            IsServer      = ([string]$os.ProductType -ne '1')
            SupportedBase = ($build -ge 14393)
        }
    } catch {
        [pscustomobject]@{
            Caption='Unknown'; Version='Unknown'; Build=0; Architecture='Unknown'
            IsWindows11=$false; IsServer=$false; SupportedBase=$false
        }
    }
}

function Get-ReportSafeObject {
    param($Data)
    if ($IncludeSensitiveData -or $null -eq $Data) { return $Data }
    try {
        $json = $Data | ConvertTo-Json -Depth 14
        if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
            $json = [regex]::Replace(
                $json,
                [regex]::Escape($env:USERPROFILE),
                '%USERPROFILE%',
                [Text.RegularExpressions.RegexOptions]::IgnoreCase
            )
        }
        if (-not [string]::IsNullOrWhiteSpace($env:USERNAME)) {
            $json = [regex]::Replace(
                $json,
                [regex]::Escape($env:USERNAME),
                '[CURRENT_USER]',
                [Text.RegularExpressions.RegexOptions]::IgnoreCase
            )
        }
        $json = [regex]::Replace(
            $json,
            '(?i)(password|passwd|pwd|token|secret|api[_-]?key)(\s*[:=]\s*)[^\s,;\\"]+',
            '$1$2[REDACTED]'
        )
        return ($json | ConvertFrom-Json)
    } catch {
        return $Data
    }
}

# ============================================================================
# SQLITE DIAGNOSTIC HISTORY (uses Windows' built-in winsqlite3.dll)
# ============================================================================

function Initialize-SqliteProvider {
    if ('SystemDiagnostics.SQLiteDatabase' -as [type]) { return }
    if (-not (Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\winsqlite3.dll'))) {
        throw 'Windows SQLite provider (winsqlite3.dll) is unavailable on this system.'
    }
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;

namespace SystemDiagnostics
{
    public sealed class SQLiteDatabase : IDisposable
    {
        private IntPtr database;
        private const int SQLITE_OK = 0;
        private const int SQLITE_ROW = 100;
        private const int SQLITE_DONE = 101;
        private const int SQLITE_INTEGER = 1;
        private const int SQLITE_FLOAT = 2;
        private const int SQLITE_TEXT = 3;
        private const int SQLITE_BLOB = 4;
        private const int SQLITE_NULL = 5;
        private static readonly IntPtr SQLITE_TRANSIENT = new IntPtr(-1);

        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_open_v2(byte[] filename, out IntPtr db, int flags, IntPtr zVfs);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_close_v2(IntPtr db);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr sqlite3_errmsg(IntPtr db);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_busy_timeout(IntPtr db, int milliseconds);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_prepare_v2(IntPtr db, byte[] sql, int length, out IntPtr statement, IntPtr tail);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_step(IntPtr statement);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_finalize(IntPtr statement);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_bind_null(IntPtr statement, int index);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_bind_int64(IntPtr statement, int index, long value);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_bind_double(IntPtr statement, int index, double value);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_bind_text(IntPtr statement, int index, byte[] value, int length, IntPtr destructor);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_column_count(IntPtr statement);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr sqlite3_column_name(IntPtr statement, int index);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_column_type(IntPtr statement, int index);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern long sqlite3_column_int64(IntPtr statement, int index);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern double sqlite3_column_double(IntPtr statement, int index);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr sqlite3_column_text(IntPtr statement, int index);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_column_bytes(IntPtr statement, int index);
        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern long sqlite3_last_insert_rowid(IntPtr db);

        public SQLiteDatabase(string path)
        {
            byte[] fileName = Utf8(path);
            int rc = sqlite3_open_v2(fileName, out database, 2 | 4 | 0x10000, IntPtr.Zero);
            if (rc != SQLITE_OK) throw new InvalidOperationException("Unable to open SQLite database: " + ErrorMessage());
            sqlite3_busy_timeout(database, 5000);
        }

        private static byte[] Utf8(string value)
        {
            return Encoding.UTF8.GetBytes((value ?? String.Empty) + "\0");
        }

        private string ErrorMessage()
        {
            if (database == IntPtr.Zero) return "unknown SQLite error";
            IntPtr pointer = sqlite3_errmsg(database);
            if (pointer == IntPtr.Zero) return "unknown SQLite error";
            int length = 0;
            while (Marshal.ReadByte(pointer, length) != 0) length++;
            byte[] bytes = new byte[length];
            Marshal.Copy(pointer, bytes, 0, length);
            return Encoding.UTF8.GetString(bytes);
        }

        private IntPtr Prepare(string sql)
        {
            IntPtr statement;
            byte[] text = Utf8(sql);
            int rc = sqlite3_prepare_v2(database, text, text.Length - 1, out statement, IntPtr.Zero);
            if (rc != SQLITE_OK) throw new InvalidOperationException("SQLite prepare failed: " + ErrorMessage());
            return statement;
        }

        private void Bind(IntPtr statement, object[] values)
        {
            if (values == null) return;
            for (int i = 0; i < values.Length; i++)
            {
                object value = values[i];
                int rc;
                if (value == null || value == DBNull.Value) rc = sqlite3_bind_null(statement, i + 1);
                else if (value is bool) rc = sqlite3_bind_int64(statement, i + 1, (bool)value ? 1 : 0);
                else if (value is byte || value is short || value is int || value is long || value is sbyte || value is ushort || value is uint)
                    rc = sqlite3_bind_int64(statement, i + 1, Convert.ToInt64(value, CultureInfo.InvariantCulture));
                else if (value is float || value is double || value is decimal)
                    rc = sqlite3_bind_double(statement, i + 1, Convert.ToDouble(value, CultureInfo.InvariantCulture));
                else
                {
                    string stringValue = value is DateTime
                        ? ((DateTime)value).ToString("o", CultureInfo.InvariantCulture)
                        : Convert.ToString(value, CultureInfo.InvariantCulture);
                    byte[] text = Utf8(stringValue);
                    rc = sqlite3_bind_text(statement, i + 1, text, text.Length - 1, SQLITE_TRANSIENT);
                }
                if (rc != SQLITE_OK) throw new InvalidOperationException("SQLite bind failed: " + ErrorMessage());
            }
        }

        public int Execute(string sql, params object[] values)
        {
            IntPtr statement = Prepare(sql);
            try
            {
                Bind(statement, values);
                int rc;
                do { rc = sqlite3_step(statement); } while (rc == SQLITE_ROW);
                if (rc != SQLITE_DONE) throw new InvalidOperationException("SQLite execute failed: " + ErrorMessage());
                return rc;
            }
            finally { sqlite3_finalize(statement); }
        }

        public List<Dictionary<string, object>> Query(string sql, params object[] values)
        {
            IntPtr statement = Prepare(sql);
            try
            {
                Bind(statement, values);
                List<Dictionary<string, object>> rows = new List<Dictionary<string, object>>();
                int rc;
                while ((rc = sqlite3_step(statement)) == SQLITE_ROW)
                {
                    Dictionary<string, object> row = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                    int count = sqlite3_column_count(statement);
                    for (int i = 0; i < count; i++)
                    {
                        string name = Marshal.PtrToStringAnsi(sqlite3_column_name(statement, i));
                        int type = sqlite3_column_type(statement, i);
                        object value;
                        if (type == SQLITE_INTEGER) value = sqlite3_column_int64(statement, i);
                        else if (type == SQLITE_FLOAT) value = sqlite3_column_double(statement, i);
                        else if (type == SQLITE_NULL) value = null;
                        else if (type == SQLITE_TEXT)
                        {
                            IntPtr pointer = sqlite3_column_text(statement, i);
                            int length = sqlite3_column_bytes(statement, i);
                            byte[] bytes = new byte[length];
                            if (length > 0) Marshal.Copy(pointer, bytes, 0, length);
                            value = Encoding.UTF8.GetString(bytes);
                        }
                        else if (type == SQLITE_BLOB) value = "[BLOB]";
                        else value = null;
                        row[name] = value;
                    }
                    rows.Add(row);
                }
                if (rc != SQLITE_DONE) throw new InvalidOperationException("SQLite query failed: " + ErrorMessage());
                return rows;
            }
            finally { sqlite3_finalize(statement); }
        }

        public long LastInsertRowId { get { return sqlite3_last_insert_rowid(database); } }

        public void Dispose()
        {
            if (database != IntPtr.Zero)
            {
                sqlite3_close_v2(database);
                database = IntPtr.Zero;
            }
            GC.SuppressFinalize(this);
        }
    }
}
'@
}

function Get-SqliteDatabasePath {
    $path = $DatabasePath
    if ([string]::IsNullOrWhiteSpace($path)) {
        $path = Join-Path (Get-DiagnosticsReportDirectory) 'system_diagnostics_history.sqlite'
    } else {
        $path = [Environment]::ExpandEnvironmentVariables($path)
        if (-not [IO.Path]::IsPathRooted($path)) { $path = Join-Path (Get-Location).Path $path }
    }
    return [IO.Path]::GetFullPath($path)
}

function Open-SqliteDiagnosticDatabase {
    param([switch]$Create)
    Initialize-SqliteProvider
    $path = Get-SqliteDatabasePath
    if (-not $Create -and -not (Test-Path -LiteralPath $path)) { return $null }
    $parent = Split-Path -Parent $path
    if ($Create -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $database = New-Object SystemDiagnostics.SQLiteDatabase($path)
    if ($Create) { Initialize-SqliteDiagnosticSchema -Database $database }
    return $database
}

function Initialize-SqliteDiagnosticSchema {
    param($Database)
    foreach ($statement in @(
        'PRAGMA journal_mode=WAL',
        'PRAGMA foreign_keys=ON',
        'CREATE TABLE IF NOT EXISTS diagnostic_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, snapshot_key TEXT NOT NULL UNIQUE, run_id TEXT NOT NULL, captured_at TEXT NOT NULL, mode TEXT, health TEXT, tool_version TEXT, computer_name TEXT, cpu_percent REAL, memory_percent REAL, commit_percent REAL, disk_percent REAL, uptime_hours REAL, process_count INTEGER, critical_count INTEGER, warning_count INTEGER, info_count INTEGER, packet_loss_percent REAL, latency_ms REAL, jitter_ms REAL, top_process TEXT, top_pid INTEGER, top_cpu_percent REAL, result_json TEXT NOT NULL)',
        'CREATE INDEX IF NOT EXISTS idx_diagnostic_runs_captured_at ON diagnostic_runs(captured_at DESC)',
        'CREATE TABLE IF NOT EXISTS diagnostic_findings (id INTEGER PRIMARY KEY AUTOINCREMENT, snapshot_id INTEGER NOT NULL REFERENCES diagnostic_runs(id) ON DELETE CASCADE, severity TEXT, area TEXT, evidence TEXT, recommendation TEXT)',
        'CREATE INDEX IF NOT EXISTS idx_diagnostic_findings_snapshot ON diagnostic_findings(snapshot_id)',
        'CREATE TABLE IF NOT EXISTS diagnostic_processes (id INTEGER PRIMARY KEY AUTOINCREMENT, snapshot_id INTEGER NOT NULL REFERENCES diagnostic_runs(id) ON DELETE CASCADE, importance_rank INTEGER, pid INTEGER, name TEXT, application TEXT, session TEXT, executable_folder TEXT, cpu_percent REAL, working_set_mb REAL, read_mbps REAL, write_mbps REAL)',
        'CREATE INDEX IF NOT EXISTS idx_diagnostic_processes_snapshot ON diagnostic_processes(snapshot_id)',
        'CREATE TABLE IF NOT EXISTS diagnostic_volumes (id INTEGER PRIMARY KEY AUTOINCREMENT, snapshot_id INTEGER NOT NULL REFERENCES diagnostic_runs(id) ON DELETE CASCADE, drive TEXT, label TEXT, size_gb REAL, free_gb REAL, free_percent REAL)',
        'CREATE INDEX IF NOT EXISTS idx_diagnostic_volumes_snapshot ON diagnostic_volumes(snapshot_id)',
        'PRAGMA user_version=1'
    )) { $null = $Database.Execute($statement, [object[]]@()) }
}

function Convert-SqliteRowsToObjects {
    param($Rows)
    foreach ($row in $Rows) {
        $properties = [ordered]@{}
        foreach ($key in $row.Keys) { $properties[[string]$key] = $row[$key] }
        [pscustomobject]$properties
    }
}

function Get-DiagnosticMetricSnapshot {
    param($Result)
    $system = Get-SafeProperty $Result 'System' $null
    $processes = @(Get-SafeProperty $Result 'Processes' @())
    $findings = @(Get-SafeProperty $Result 'Findings' @())
    $network = Get-SafeProperty $Result 'Network' $null
    $packetLoss = $null; $latency = $null; $jitter = $null
    if ($network) {
        $internetTest = @($network.Tests | Where-Object { $_.Test -like '*Internet latency*' -and $_.Diag } | Select-Object -First 1)
        if ($internetTest.Count) {
            $packetLoss = Get-SafeProperty $internetTest[0].Diag 'PacketLoss' $null
            $latency = Get-SafeProperty $internetTest[0].Diag 'AverageMs' $null
            $jitter = Get-SafeProperty $internetTest[0].Diag 'JitterMs' $null
        }
    }
    $topProcess = $processes | Sort-Object CPUPercent -Descending | Select-Object -First 1
    [pscustomobject]@{
        RunId=(Get-SafeProperty $Result 'RunId' $script:RunId)
        CapturedAt=(Get-SafeProperty $Result 'GeneratedAt' (Get-Date))
        Mode=(Get-SafeProperty $Result 'Mode' 'Unknown')
        Health=(Get-SafeProperty $Result 'Health' 'Unknown')
        ToolVersion=(Get-SafeProperty $Result 'ToolVersion' $script:ToolVersion)
        ComputerName=if ($system) { Get-SafeProperty $system 'ComputerName' $env:COMPUTERNAME } else { $env:COMPUTERNAME }
        CpuPercent=if ($system) { Get-SafeProperty $system 'CpuPercent' $null } else { $null }
        MemoryPercent=if ($system) { Get-SafeProperty $system 'MemoryPercent' $null } else { $null }
        CommitPercent=if ($system) { Get-SafeProperty $system 'CommitPercent' $null } else { $null }
        DiskPercent=if ($system) { Get-SafeProperty $system 'DiskBusyPercent' $null } else { $null }
        UptimeHours=if ($system) { Get-SafeProperty $system 'UptimeHours' $null } else { $null }
        ProcessCount=$processes.Count
        CriticalCount=@($findings | Where-Object Severity -eq 'Critical').Count
        WarningCount=@($findings | Where-Object Severity -eq 'Warning').Count
        InfoCount=@($findings | Where-Object Severity -eq 'Info').Count
        PacketLoss=$packetLoss; LatencyMs=$latency; JitterMs=$jitter
        TopProcess=if ($topProcess) { $topProcess.Name } else { '' }
        TopPID=if ($topProcess) { $topProcess.PID } else { $null }
        TopCPU=if ($topProcess) { $topProcess.CPUPercent } else { $null }
    }
}

function Save-DiagnosticSnapshotToSQLite {
    param($Result = $script:LastResult, [switch]$Quiet)
    if (-not $Result) {
        if (-not $Quiet) { Write-Status 'No current diagnostic result is available to save.' Warning }
        return $null
    }
    $database = $null
    try {
        $database = Open-SqliteDiagnosticDatabase -Create
        $safeResult = Get-ReportSafeObject $Result
        $metrics = Get-DiagnosticMetricSnapshot $safeResult
        $captured = try { ([datetime]$metrics.CapturedAt).ToString('o') } catch { (Get-Date).ToString('o') }
        $snapshotKey = "$($metrics.RunId)|$captured"
        $existing = @(Convert-SqliteRowsToObjects ($database.Query('SELECT id FROM diagnostic_runs WHERE snapshot_key = ?', [object[]]@($snapshotKey))))
        if ($existing.Count) {
            if (-not $Quiet) { Write-Status "This reading is already stored as snapshot $($existing[0].id)." Info }
            return [pscustomobject]@{SnapshotId=[long]$existing[0].id;AlreadyExisted=$true;Path=(Get-SqliteDatabasePath)}
        }

        $json = $safeResult | ConvertTo-Json -Depth 14 -Compress
        $null = $database.Execute('BEGIN IMMEDIATE', [object[]]@())
        try {
            $insertRun = @'
INSERT INTO diagnostic_runs
(snapshot_key,run_id,captured_at,mode,health,tool_version,computer_name,cpu_percent,memory_percent,commit_percent,disk_percent,uptime_hours,process_count,critical_count,warning_count,info_count,packet_loss_percent,latency_ms,jitter_ms,top_process,top_pid,top_cpu_percent,result_json)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
'@
            $values = [object[]]@(
                $snapshotKey,$metrics.RunId,$captured,$metrics.Mode,$metrics.Health,$metrics.ToolVersion,$metrics.ComputerName,
                $metrics.CpuPercent,$metrics.MemoryPercent,$metrics.CommitPercent,$metrics.DiskPercent,$metrics.UptimeHours,
                $metrics.ProcessCount,$metrics.CriticalCount,$metrics.WarningCount,$metrics.InfoCount,
                $metrics.PacketLoss,$metrics.LatencyMs,$metrics.JitterMs,$metrics.TopProcess,$metrics.TopPID,$metrics.TopCPU,$json
            )
            $null = $database.Execute($insertRun, $values)
            $snapshotId = [long]$database.LastInsertRowId

            foreach ($finding in @(Get-SafeProperty $safeResult 'Findings' @())) {
                $null = $database.Execute(
                    'INSERT INTO diagnostic_findings (snapshot_id,severity,area,evidence,recommendation) VALUES (?,?,?,?,?)',
                    [object[]]@($snapshotId,$finding.Severity,$finding.Area,$finding.Evidence,$finding.Recommendation)
                )
            }

            $allProcesses = @(Get-SafeProperty $safeResult 'Processes' @())
            $importantProcesses = @(
                @($allProcesses | Sort-Object CPUPercent -Descending | Select-Object -First 10) +
                @($allProcesses | Sort-Object WorkingSetMB -Descending | Select-Object -First 10) +
                @($allProcesses | Sort-Object @{Expression={ [double]$_.ReadMBps + [double]$_.WriteMBps }} -Descending | Select-Object -First 10) |
                Sort-Object PID -Unique | Sort-Object CPUPercent -Descending
            )
            $rank = 1
            foreach ($process in $importantProcesses) {
                $null = $database.Execute(
                    'INSERT INTO diagnostic_processes (snapshot_id,importance_rank,pid,name,application,session,executable_folder,cpu_percent,working_set_mb,read_mbps,write_mbps) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                    [object[]]@(
                        $snapshotId,$rank,$process.PID,$process.Name,$process.Application,
                        (Get-SafeProperty $process 'Session' ''),(Get-SafeProperty $process 'ExecutableFolder' ''),
                        $process.CPUPercent,$process.WorkingSetMB,$process.ReadMBps,$process.WriteMBps
                    )
                )
                $rank++
            }

            $system = Get-SafeProperty $safeResult 'System' $null
            if ($system) {
                foreach ($volume in @(Get-SafeProperty $system 'Volumes' @())) {
                    $null = $database.Execute(
                        'INSERT INTO diagnostic_volumes (snapshot_id,drive,label,size_gb,free_gb,free_percent) VALUES (?,?,?,?,?,?)',
                        [object[]]@($snapshotId,$volume.Drive,$volume.Label,$volume.SizeGB,$volume.FreeGB,$volume.FreePercent)
                    )
                }
            }
            $null = $database.Execute('COMMIT', [object[]]@())
        } catch {
            try { $null = $database.Execute('ROLLBACK', [object[]]@()) } catch { }
            throw
        }
        if (-not $Quiet) { Write-Status "Saved diagnostic snapshot $snapshotId to: $(Get-SqliteDatabasePath)" Good }
        return [pscustomobject]@{SnapshotId=$snapshotId;AlreadyExisted=$false;Path=(Get-SqliteDatabasePath)}
    } catch {
        if (-not $Quiet) { Write-Status "SQLite save failed: $($_.Exception.Message)" Error }
        else { Write-Warning "SQLite save failed: $($_.Exception.Message)" }
        return $null
    } finally {
        if ($database) { $database.Dispose() }
    }
}

function Get-SqliteDiagnosticRuns {
    param([ValidateRange(1,500)][int]$Limit = 50)
    $database = $null
    try {
        $database = Open-SqliteDiagnosticDatabase
        if (-not $database) { return @() }
        $sql = 'SELECT id,captured_at,mode,health,cpu_percent,memory_percent,disk_percent,critical_count,warning_count,packet_loss_percent,latency_ms,top_process,top_cpu_percent FROM diagnostic_runs ORDER BY captured_at DESC LIMIT ?'
        return @(Convert-SqliteRowsToObjects ($database.Query($sql, [object[]]@($Limit))))
    } finally { if ($database) { $database.Dispose() } }
}

function Get-SqliteDiagnosticRunDetails {
    param([long]$SnapshotId)
    $database = $null
    try {
        $database = Open-SqliteDiagnosticDatabase
        if (-not $database) { return $null }
        $run = @(Convert-SqliteRowsToObjects ($database.Query('SELECT * FROM diagnostic_runs WHERE id = ?', [object[]]@($SnapshotId))))
        if (-not $run.Count) { return $null }
        [pscustomobject]@{
            Run=$run[0]
            Findings=@(Convert-SqliteRowsToObjects ($database.Query('SELECT severity,area,evidence,recommendation FROM diagnostic_findings WHERE snapshot_id = ? ORDER BY CASE severity WHEN ''Critical'' THEN 0 WHEN ''Warning'' THEN 1 ELSE 2 END,id', [object[]]@($SnapshotId))))
            Processes=@(Convert-SqliteRowsToObjects ($database.Query('SELECT importance_rank,pid,name,application,session,executable_folder,cpu_percent,working_set_mb,read_mbps,write_mbps FROM diagnostic_processes WHERE snapshot_id = ? ORDER BY importance_rank', [object[]]@($SnapshotId))))
            Volumes=@(Convert-SqliteRowsToObjects ($database.Query('SELECT drive,label,size_gb,free_gb,free_percent FROM diagnostic_volumes WHERE snapshot_id = ? ORDER BY drive', [object[]]@($SnapshotId))))
        }
    } finally { if ($database) { $database.Dispose() } }
}

function Select-SqliteDiagnosticRun {
    param([int]$Limit = 30)
    $runs = @(Get-SqliteDiagnosticRuns -Limit $Limit)
    if (-not $runs.Count) {
        Write-Status "No saved readings were found at: $(Get-SqliteDatabasePath)" Warning
        return $null
    }
    Write-Title 'SAVED SQLITE DIAGNOSTIC READINGS'
    for ($i=0; $i -lt $runs.Count; $i++) {
        $run = $runs[$i]
        $timeText = try { ([datetime]$run.captured_at).ToString('yyyy-MM-dd HH:mm:ss') } catch { [string]$run.captured_at }
        Write-Host ("{0,3}. {1}  {2,-11} {3,-16} CPU {4,6}% RAM {5,6}%  C/W {6}/{7}  Top: {8} {9}%" -f
            ($i+1),$timeText,$run.mode,$run.health,$run.cpu_percent,$run.memory_percent,
            $run.critical_count,$run.warning_count,$run.top_process,$run.top_cpu_percent)
    }
    $choice = ([string](Read-Host 'Choose a reading number, or R to return')).Trim()
    if ($choice -match '^(?i:r|q|back)$' -or [string]::IsNullOrWhiteSpace($choice)) { return $null }
    $number = 0
    if (-not [int]::TryParse($choice,[ref]$number) -or $number -lt 1 -or $number -gt $runs.Count) {
        Write-Status 'Invalid saved-reading selection.' Warning
        return $null
    }
    return $runs[$number-1]
}

function Show-SqliteDiagnosticRun {
    param([long]$SnapshotId)
    $details = Get-SqliteDiagnosticRunDetails -SnapshotId $SnapshotId
    if (-not $details) { Write-Status "Saved snapshot $SnapshotId was not found." Warning; return }
    $run = $details.Run
    Write-Title "SAVED READING #$SnapshotId"
    Write-Host "Captured : $($run.captured_at) | Mode: $($run.mode) | Health: $($run.health) | Tool: $($run.tool_version)"
    Write-Host "Resources: CPU $($run.cpu_percent)% | RAM $($run.memory_percent)% | Commit $($run.commit_percent)% | Disk $($run.disk_percent)%"
    if ($null -ne $run.latency_ms) { Write-Host "Network  : Loss $($run.packet_loss_percent)% | Latency $($run.latency_ms) ms | Jitter $($run.jitter_ms) ms" }
    Write-Host "Findings : Critical $($run.critical_count) | Warning $($run.warning_count) | Info $($run.info_count)"
    Write-Host "Top CPU  : $($run.top_process) [PID $($run.top_pid)] $($run.top_cpu_percent)%"
    if ($details.Findings.Count) {
        Write-Title 'SAVED FINDINGS'
        $details.Findings | Format-Table severity,area,evidence -Wrap -AutoSize | Out-Host
    }
    if ($details.Processes.Count) {
        Write-Title 'SAVED IMPORTANT PROCESSES'
        $details.Processes | Select-Object -First 20 name,pid,application,session,cpu_percent,working_set_mb,read_mbps,write_mbps | Format-Table -AutoSize | Out-Host
    }
    if ($details.Volumes.Count) {
        Write-Title 'SAVED VOLUMES'
        $details.Volumes | Format-Table drive,label,size_gb,free_gb,free_percent -AutoSize | Out-Host
    }
}

function Compare-DiagnosticWithSqliteSnapshot {
    param($CurrentResult = $script:LastResult, [long]$SnapshotId)
    if (-not $CurrentResult) { Write-Status 'Run a current diagnosis before comparing it with saved history.' Warning; return $null }
    $details = Get-SqliteDiagnosticRunDetails -SnapshotId $SnapshotId
    if (-not $details) { Write-Status "Saved snapshot $SnapshotId was not found." Warning; return $null }
    $saved = $details.Run
    $current = Get-DiagnosticMetricSnapshot (Get-ReportSafeObject $CurrentResult)
    if ([string]$current.Mode -ne [string]$saved.mode) {
        Write-Status "The current mode '$($current.Mode)' differs from saved mode '$($saved.mode)'. Workload and collection scope can affect the comparison." Warning
    }
    $definitions = @(
        @{Metric='CPU';Current='CpuPercent';Saved='cpu_percent';Unit='%';Lower=$true},
        @{Metric='Memory';Current='MemoryPercent';Saved='memory_percent';Unit='%';Lower=$true},
        @{Metric='Commit';Current='CommitPercent';Saved='commit_percent';Unit='%';Lower=$true},
        @{Metric='Disk active';Current='DiskPercent';Saved='disk_percent';Unit='%';Lower=$true},
        @{Metric='Critical findings';Current='CriticalCount';Saved='critical_count';Unit='';Lower=$true},
        @{Metric='Warnings';Current='WarningCount';Saved='warning_count';Unit='';Lower=$true},
        @{Metric='Packet loss';Current='PacketLoss';Saved='packet_loss_percent';Unit='%';Lower=$true},
        @{Metric='Latency';Current='LatencyMs';Saved='latency_ms';Unit='ms';Lower=$true},
        @{Metric='Jitter';Current='JitterMs';Saved='jitter_ms';Unit='ms';Lower=$true}
    )
    $rows = foreach ($definition in $definitions) {
        $currentValue = Get-SafeProperty $current $definition.Current $null
        $savedValue = Get-SafeProperty $saved $definition.Saved $null
        if ($null -eq $currentValue -or $null -eq $savedValue) { continue }
        $delta = [math]::Round([double]$currentValue - [double]$savedValue,2)
        $assessment = if ([math]::Abs($delta) -lt 0.01) { 'Unchanged' } elseif (($delta -lt 0) -eq [bool]$definition.Lower) { 'Improved' } else { 'Regressed' }
        [pscustomobject]@{Metric=$definition.Metric;Saved=$savedValue;Current=$currentValue;Delta=$delta;Unit=$definition.Unit;Assessment=$assessment}
    }
    Write-Title "CURRENT VS SAVED READING #$SnapshotId"
    Write-Host "Saved : $($saved.captured_at) | $($saved.mode) | $($saved.health)"
    Write-Host "Current: $($current.CapturedAt) | $($current.Mode) | $($current.Health)"
    $rows | Format-Table Metric,Saved,Current,Delta,Unit,Assessment -AutoSize | Out-Host
    Write-Host "Top process then: $($saved.top_process) [PID $($saved.top_pid)] $($saved.top_cpu_percent)%"
    Write-Host "Top process now : $($current.TopProcess) [PID $($current.TopPID)] $($current.TopCPU)%"
    return [pscustomobject]@{SnapshotId=$SnapshotId;Saved=$saved;Current=$current;Metrics=@($rows)}
}

function Show-SqliteHistoryMenu {
    while ($true) {
        try { Clear-Host } catch { }
        Write-Title 'SQLITE DIAGNOSTIC HISTORY'
        Write-Host "Database: $(Get-SqliteDatabasePath)"
        Write-Host ' 1) Save the current result'
        Write-Host ' 2) Browse saved readings'
        Write-Host ' 3) Compare current result with a saved reading'
        Write-Host ' 4) Database information'
        Write-Host ' R) Back'
        $choice = ([string](Read-Host 'Select')).Trim()
        switch -Regex ($choice) {
            '^1$' { $null = Save-DiagnosticSnapshotToSQLite; $null = Read-Host 'Press Enter to continue' }
            '^2$' {
                $selected = Select-SqliteDiagnosticRun
                if ($selected) { Show-SqliteDiagnosticRun -SnapshotId ([long]$selected.id); $null = Read-Host 'Press Enter to continue' }
            }
            '^3$' {
                if (-not $script:LastResult) { Write-Status 'Run a diagnosis first; the current in-memory result is required for comparison.' Warning; $null = Read-Host 'Press Enter to continue'; continue }
                $selected = Select-SqliteDiagnosticRun
                if ($selected) { $null = Compare-DiagnosticWithSqliteSnapshot -SnapshotId ([long]$selected.id); $null = Read-Host 'Press Enter to continue' }
            }
            '^4$' {
                $path = Get-SqliteDatabasePath
                $runs = @(Get-SqliteDiagnosticRuns -Limit 500)
                if (Test-Path -LiteralPath $path) {
                    $item = Get-Item -LiteralPath $path
                    Write-Host "Path     : $path"
                    Write-Host "Size     : $([math]::Round($item.Length / 1KB,1)) KB"
                    Write-Host "Readings : $($runs.Count)$(if($runs.Count -eq 500){' (500+)'})"
                    if ($runs.Count) { Write-Host "Newest   : $($runs[0].captured_at)"; Write-Host "Oldest shown: $($runs[$runs.Count-1].captured_at)" }
                } else { Write-Status 'The database has not been created yet.' Info }
                $null = Read-Host 'Press Enter to continue'
            }
            '^(?i:r|q|back)$' { return }
            default { Write-Status 'Invalid option.' Warning; $null = Read-Host 'Press Enter' }
        }
    }
}

function Convert-WmiDate {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return [datetime]$Value }
    try { return [Management.ManagementDateTimeConverter]::ToDateTime([string]$Value) } catch { }
    try { return [datetime]$Value } catch { return $null }
}

function Get-MemoryDiagnostics {
    $result = [ordered]@{
        AvailableMB             = $null
        PagesPerSecond          = $null
        PageReadsPerSecond      = $null
        CommittedPercent        = $null
        PoolPagedMB             = $null
        PoolNonpagedMB          = $null
        CacheMB                 = $null
        MemoryCompressionEnabled= $null
        MemoryCompressionMB     = $null
        PageFiles               = @()
    }
    try {
        $memory = Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory -ErrorAction Stop
        $result.AvailableMB        = [math]::Round([double](Get-SafeProperty $memory 'AvailableMBytes' 0), 1)
        $result.PagesPerSecond     = [math]::Round([double](Get-SafeProperty $memory 'PagesPersec' 0), 1)
        $result.PageReadsPerSecond = [math]::Round([double](Get-SafeProperty $memory 'PageReadsPersec' 0), 1)
        $result.CommittedPercent   = [math]::Round([double](Get-SafeProperty $memory 'PercentCommittedBytesInUse' 0), 1)
        $result.PoolPagedMB        = [math]::Round([double](Get-SafeProperty $memory 'PoolPagedBytes' 0) / 1MB, 1)
        $result.PoolNonpagedMB     = [math]::Round([double](Get-SafeProperty $memory 'PoolNonpagedBytes' 0) / 1MB, 1)
        $result.CacheMB            = [math]::Round([double](Get-SafeProperty $memory 'CacheBytes' 0) / 1MB, 1)
    } catch { }
    try {
        if (Get-Command Get-MMAgent -ErrorAction SilentlyContinue) {
            $agent = Get-MMAgent -ErrorAction Stop
            $result.MemoryCompressionEnabled = [bool](Get-SafeProperty $agent 'MemoryCompression' $false)
        }
    } catch { }
    try {
        $compression = Get-Process -Name 'Memory Compression' -ErrorAction Stop | Select-Object -First 1
        $result.MemoryCompressionMB = [math]::Round([double]$compression.WorkingSet64 / 1MB, 1)
    } catch { }
    try {
        $result.PageFiles = @(Get-CimInstance Win32_PageFileUsage -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{
                Name          = $_.Name
                AllocatedMB   = [int]$_.AllocatedBaseSize
                CurrentUseMB  = [int]$_.CurrentUsage
                PeakUseMB     = [int]$_.PeakUsage
            }
        })
    } catch { }
    return [pscustomobject]$result
}

function Get-DiskDiagnostics {
    $performance = @()
    $physical = @()
    try {
        $performance = @(Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -ErrorAction Stop |
            Where-Object { $_.Name -ne '_Total' } | ForEach-Object {
                [pscustomobject]@{
                    Name              = [string]$_.Name
                    ActivePercent     = [math]::Min(100, [math]::Round([double]$_.PercentDiskTime, 1))
                    QueueLength       = [math]::Round([double]$_.CurrentDiskQueueLength, 2)
                    ReadLatencyMs     = [math]::Round([double]$_.AvgDisksecPerRead * 1000, 2)
                    WriteLatencyMs    = [math]::Round([double]$_.AvgDisksecPerWrite * 1000, 2)
                    ReadMBps          = [math]::Round([double]$_.DiskReadBytesPersec / 1MB, 2)
                    WriteMBps         = [math]::Round([double]$_.DiskWriteBytesPersec / 1MB, 2)
                    TransfersPerSecond= [math]::Round([double]$_.DiskTransfersPersec, 1)
                }
            })
    } catch { }
    if (Get-Command Get-PhysicalDisk -ErrorAction SilentlyContinue) {
        try {
            $physical = @(Get-PhysicalDisk -ErrorAction Stop | ForEach-Object {
                $disk = $_
                $reliability = $null
                try { $reliability = $disk | Get-StorageReliabilityCounter -ErrorAction Stop } catch { }
                [pscustomobject]@{
                    FriendlyName      = [string]$disk.FriendlyName
                    DeviceId          = [string]$disk.DeviceId
                    MediaType         = [string]$disk.MediaType
                    BusType           = [string]$disk.BusType
                    HealthStatus      = [string]$disk.HealthStatus
                    OperationalStatus = ([string[]]$disk.OperationalStatus -join ', ')
                    SizeGB            = [math]::Round([double]$disk.Size / 1GB, 1)
                    TemperatureC      = if ($reliability) { Get-SafeProperty $reliability 'Temperature' $null } else { $null }
                    WearPercent       = if ($reliability) { Get-SafeProperty $reliability 'Wear' $null } else { $null }
                    ReadErrorsTotal   = if ($reliability) { Get-SafeProperty $reliability 'ReadErrorsTotal' $null } else { $null }
                    WriteErrorsTotal  = if ($reliability) { Get-SafeProperty $reliability 'WriteErrorsTotal' $null } else { $null }
                }
            })
        } catch { }
    }
    [pscustomobject]@{
        SampledAt  = Get-Date
        Performance= $performance
        Physical   = $physical
    }
}

function Get-DriverDiagnostics {
    $problemDevices = @()
    $unsigned = @()
    $old = @()
    $events = @()
    try {
        $problemDevices = @(Get-CimInstance Win32_PnPEntity -ErrorAction Stop |
            Where-Object { [int](Get-SafeProperty $_ 'ConfigManagerErrorCode' 0) -ne 0 } |
            Select-Object -First 50 | ForEach-Object {
                [pscustomobject]@{
                    Name       = $_.Name
                    DeviceId   = $_.PNPDeviceID
                    Class      = $_.PNPClass
                    ErrorCode  = [int]$_.ConfigManagerErrorCode
                    Status     = $_.Status
                    Manufacturer = $_.Manufacturer
                }
            })
    } catch { }
    try {
        $driverRows = @(Get-CimInstance Win32_PnPSignedDriver -ErrorAction Stop)
        $unsigned = @($driverRows | Where-Object { -not [bool](Get-SafeProperty $_ 'IsSigned' $true) } |
            Select-Object -First 50 | ForEach-Object {
                [pscustomobject]@{
                    DeviceName  = $_.DeviceName
                    DriverProvider = $_.DriverProviderName
                    DriverVersion  = $_.DriverVersion
                    InfName        = $_.InfName
                    DeviceId       = $_.DeviceID
                }
            })
        $oldCutoff = (Get-Date).AddYears(-5)
        $old = @($driverRows | ForEach-Object {
            $date = Convert-WmiDate (Get-SafeProperty $_ 'DriverDate' $null)
            if ($date -and $date -lt $oldCutoff -and $_.DeviceName) {
                [pscustomobject]@{
                    DeviceName     = $_.DeviceName
                    DriverProvider = $_.DriverProviderName
                    DriverVersion  = $_.DriverVersion
                    DriverDate     = $date
                    InfName        = $_.InfName
                }
            }
        } | Sort-Object DriverDate | Select-Object -First 50)
    } catch { }
    try {
        $since = (Get-Date).AddDays(-7)
        $events = @(Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=$since; Id=219,225,411,442} -ErrorAction Stop |
            Select-Object -First 30 | ForEach-Object {
                $cleanMessage = if ($_.Message) { (($_.Message -replace '\s+', ' ').Trim()) } else { '' }
                [pscustomobject]@{
                    Time     = $_.TimeCreated
                    Id       = $_.Id
                    Provider = $_.ProviderName
                    Message  = if ($cleanMessage.Length -gt 300) { $cleanMessage.Substring(0,300) } else { $cleanMessage }
                }
            })
    } catch { }
    [pscustomobject]@{
        SampledAt      = Get-Date
        ProblemDevices = $problemDevices
        UnsignedDrivers= $unsigned
        OldDrivers     = $old
        RecentEvents   = $events
    }
}

function Test-PendingReboot {
    $checks = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )
    foreach ($path in $checks) {
        if (Test-Path -LiteralPath $path) { return $true }
    }
    try {
        $value = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction Stop).PendingFileRenameOperations
        if ($value) { return $true }
    } catch { }
    return $false
}

function Get-WindowsUpdateDiagnostics {
    $services = @()
    $failures = @()
    $successes = @()
    $lastHotfix = $null
    foreach ($name in @('wuauserv','bits','cryptsvc','usosvc')) {
        try {
            $svc = Get-CimInstance Win32_Service -Filter ("Name='{0}'" -f $name) -ErrorAction Stop
            $services += [pscustomobject]@{
                Name=$svc.Name; DisplayName=$svc.DisplayName; State=$svc.State
                StartMode=$svc.StartMode; ProcessId=[int]$svc.ProcessId; ExitCode=$svc.ExitCode
            }
        } catch { }
    }
    try {
        $lastHotfix = Get-HotFix -ErrorAction Stop | Where-Object InstalledOn |
            Sort-Object InstalledOn -Descending | Select-Object -First 1
    } catch { }
    try {
        $events = @(Get-WinEvent -FilterHashtable @{
            LogName='Microsoft-Windows-WindowsUpdateClient/Operational'
            StartTime=(Get-Date).AddDays(-14)
        } -ErrorAction Stop | Select-Object -First 200)
        $failures = @($events | Where-Object { $_.Id -in 20,25,31,34 } | Select-Object -First 30 | ForEach-Object {
            $cleanMessage = if ($_.Message) { (($_.Message -replace '\s+',' ').Trim()) } else { '' }
            [pscustomobject]@{
                Time=$_.TimeCreated; Id=$_.Id
                Message=if ($cleanMessage.Length -gt 300) { $cleanMessage.Substring(0,300) } else { $cleanMessage }
            }
        })
        $successes = @($events | Where-Object { $_.Id -in 19,43,44 } | Select-Object -First 30 | ForEach-Object {
            $cleanMessage = if ($_.Message) { (($_.Message -replace '\s+',' ').Trim()) } else { '' }
            [pscustomobject]@{
                Time=$_.TimeCreated; Id=$_.Id
                Message=if ($cleanMessage.Length -gt 300) { $cleanMessage.Substring(0,300) } else { $cleanMessage }
            }
        })
    } catch { }
    $latestFailure = $failures | Sort-Object Time -Descending | Select-Object -First 1
    $latestSuccess = $successes | Sort-Object Time -Descending | Select-Object -First 1
    $possiblyStuck = $false
    if ($failures.Count -ge 3) {
        if (-not $latestSuccess -or ($latestFailure -and $latestFailure.Time -gt $latestSuccess.Time)) { $possiblyStuck = $true }
    }
    if (@($services | Where-Object { $_.Name -in @('wuauserv','bits') -and $_.StartMode -eq 'Disabled' }).Count -gt 0) {
        $possiblyStuck = $true
    }
    [pscustomobject]@{
        SampledAt       = Get-Date
        PendingReboot   = Test-PendingReboot
        LastHotfix      = if ($lastHotfix) { [pscustomobject]@{Id=$lastHotfix.HotFixID; InstalledOn=$lastHotfix.InstalledOn; Description=$lastHotfix.Description} } else { $null }
        Services        = $services
        RecentFailures  = $failures
        RecentSuccesses = $successes
        PossiblyStuck   = $possiblyStuck
        PSWindowsUpdateAvailable = [bool](Get-Module -ListAvailable -Name PSWindowsUpdate -ErrorAction SilentlyContinue)
    }
}

function Get-DefenderDiagnostics {
    $status = $null
    $preference = $null
    $products = @()
    $available = [bool](Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)
    if ($available) {
        try {
            $mp = Get-MpComputerStatus -ErrorAction Stop
            $status = [pscustomobject]@{
                AMServiceEnabled             = Get-SafeProperty $mp 'AMServiceEnabled' $null
                AntivirusEnabled             = Get-SafeProperty $mp 'AntivirusEnabled' $null
                AntispywareEnabled           = Get-SafeProperty $mp 'AntispywareEnabled' $null
                RealTimeProtectionEnabled    = Get-SafeProperty $mp 'RealTimeProtectionEnabled' $null
                BehaviorMonitorEnabled       = Get-SafeProperty $mp 'BehaviorMonitorEnabled' $null
                IoavProtectionEnabled        = Get-SafeProperty $mp 'IoavProtectionEnabled' $null
                NISEnabled                   = Get-SafeProperty $mp 'NISEnabled' $null
                IsTamperProtected            = Get-SafeProperty $mp 'IsTamperProtected' $null
                AntivirusSignatureLastUpdated= Get-SafeProperty $mp 'AntivirusSignatureLastUpdated' $null
                AntivirusSignatureAge        = Get-SafeProperty $mp 'AntivirusSignatureAge' $null
                QuickScanAge                 = Get-SafeProperty $mp 'QuickScanAge' $null
                FullScanAge                  = Get-SafeProperty $mp 'FullScanAge' $null
                ComputerState                = Get-SafeProperty $mp 'ComputerState' $null
            }
        } catch { }
        try {
            $pref = Get-MpPreference -ErrorAction Stop
            $preference = [pscustomobject]@{
                ExclusionPath             = @($pref.ExclusionPath)
                ExclusionProcess          = @($pref.ExclusionProcess)
                ExclusionExtension        = @($pref.ExclusionExtension)
                DisableRealtimeMonitoring = Get-SafeProperty $pref 'DisableRealtimeMonitoring' $null
                ScanScheduleDay           = Get-SafeProperty $pref 'ScanScheduleDay' $null
                ScanScheduleTime          = Get-SafeProperty $pref 'ScanScheduleTime' $null
                ScanAvgCPULoadFactor      = Get-SafeProperty $pref 'ScanAvgCPULoadFactor' $null
                ScanOnlyIfIdleEnabled     = Get-SafeProperty $pref 'ScanOnlyIfIdleEnabled' $null
            }
        } catch { }
    }
    try {
        $products = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct -ErrorAction Stop |
            ForEach-Object {
                [pscustomobject]@{
                    DisplayName              = $_.displayName
                    ProductState             = ('0x{0:X6}' -f [int]$_.productState)
                    PathToSignedProductExe   = $_.pathToSignedProductExe
                    PathToSignedReportingExe = $_.pathToSignedReportingExe
                }
            })
    } catch { }
    [pscustomobject]@{
        SampledAt        = Get-Date
        DefenderAvailable= $available
        Status           = $status
        Preference       = $preference
        AntivirusProducts= $products
        MultipleProducts = ($products.Count -gt 1)
    }
}

function ConvertTo-TimeSpanSafe {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [timespan]) { return [timespan]$Value }
    try { return [Xml.XmlConvert]::ToTimeSpan([string]$Value) } catch { }
    try { return [timespan]::Parse([string]$Value) } catch { return $null }
}

function Get-ScheduledTaskDiagnostics {
    $frequent = @()
    $running = @()
    $failed = @()
    if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        return [pscustomobject]@{Available=$false; FrequentTasks=@(); RunningTasks=@(); FailedTasks=@()}
    }
    try {
        foreach ($task in (Get-ScheduledTask -ErrorAction Stop)) {
            $info = $null
            try { $info = $task | Get-ScheduledTaskInfo -ErrorAction Stop } catch { }
            $row = [pscustomobject]@{
                TaskName       = $task.TaskName
                TaskPath       = $task.TaskPath
                State          = [string]$task.State
                LastRunTime    = if ($info) { $info.LastRunTime } else { $null }
                NextRunTime    = if ($info) { $info.NextRunTime } else { $null }
                LastTaskResult = if ($info) { $info.LastTaskResult } else { $null }
                MissedRuns     = if ($info) { $info.NumberOfMissedRuns } else { $null }
                MinimumIntervalMinutes = $null
            }
            $intervals = @()
            foreach ($trigger in @($task.Triggers)) {
                $repetition = Get-SafeProperty $trigger 'Repetition' $null
                if ($repetition) {
                    $span = ConvertTo-TimeSpanSafe (Get-SafeProperty $repetition 'Interval' $null)
                    if ($span -and $span.TotalMinutes -gt 0) { $intervals += $span.TotalMinutes }
                }
            }
            if ($intervals.Count) {
                $row.MinimumIntervalMinutes = [math]::Round(($intervals | Measure-Object -Minimum).Minimum, 1)
                if ($row.MinimumIntervalMinutes -le 15) { $frequent += $row }
            }
            if ($task.State -eq 'Running') { $running += $row }
            if ($info -and $info.LastRunTime -gt (Get-Date).AddDays(-7) -and $info.LastTaskResult -notin 0,267009,267011) {
                $failed += $row
            }
        }
    } catch { }
    [pscustomobject]@{
        Available   = $true
        FrequentTasks = @($frequent | Sort-Object MinimumIntervalMinutes | Select-Object -First 50)
        RunningTasks  = @($running | Select-Object -First 50)
        FailedTasks   = @($failed | Sort-Object LastRunTime -Descending | Select-Object -First 50)
    }
}

function Get-KnownApplicationDiagnostics {
    param([object[]]$Processes)
    if (-not $Processes -or $Processes.Count -eq 0) {
        try { $Processes = @(Get-ProcessPerformanceSample -Seconds ([math]::Min(2, $SampleSeconds))) } catch { $Processes = @() }
    }
    $definitions = [ordered]@{
        'VS Code'          = @('code','code-insiders','code-tunnel')
        'Browsers'         = @('msedge','chrome','firefox','brave','opera','vivaldi')
        'Android Emulator' = @('emulator','qemu-system-x86_64','qemu-system-aarch64','qemu-system-i386','adb','studio64')
        'Development Runtimes' = @('node','python','pythonw','java','javaw','dotnet','php','ruby','perl','go')
        'Cloudflare WARP'  = @('warp-svc','warp-cli','cloudflare warp','cloudflare-warp')
    }
    $groups = @()
    foreach ($name in $definitions.Keys) {
        $names = $definitions[$name]
        $matches = @($Processes | Where-Object {
            $processName = ([string]$_.Name).ToLowerInvariant()
            $processPath = ([string](Get-SafeProperty $_ 'Path' '')).ToLowerInvariant()
            ($names -contains $processName) -or
            ($name -eq 'VS Code' -and $processPath -match '\\microsoft vs code\\') -or
            ($name -eq 'Cloudflare WARP' -and $processPath -match '\\cloudflare\\cloudflare warp\\')
        })
        if ($matches.Count -gt 0) {
            $groups += [pscustomobject]@{
                Group            = $name
                Count            = $matches.Count
                TotalCPUPercent  = [math]::Round([double](($matches | Measure-Object CPUPercent -Sum).Sum), 1)
                TotalMemoryMB    = [math]::Round([double](($matches | Measure-Object WorkingSetMB -Sum).Sum), 1)
                TotalReadMBps    = [math]::Round([double](($matches | Measure-Object ReadMBps -Sum).Sum), 2)
                TotalWriteMBps   = [math]::Round([double](($matches | Measure-Object WriteMBps -Sum).Sum), 2)
                ProcessIds       = @($matches | Select-Object -ExpandProperty PID)
                Processes       = $matches
            }
        }
    }
    $warpService = $null
    try {
        $warpService = Get-CimInstance Win32_Service -ErrorAction Stop |
            Where-Object { $_.Name -match '(?i)warp|cloudflare' -or $_.DisplayName -match '(?i)Cloudflare WARP' } |
            Select-Object -First 1 Name,DisplayName,State,StartMode,ProcessId
    } catch { }
    [pscustomobject]@{
        SampledAt        = Get-Date
        Groups           = $groups
        CloudflareService= $warpService
    }
}

function Get-ServiceConsistencyDiagnostics {
    param([object[]]$Services)
    if (-not $Services) { $Services = @(Get-ServiceInventory) }
    $stoppedWithPid = @($Services | Where-Object { $_.State -ne 'Running' -and [int]$_.ProcessId -gt 0 })
    $orphanExecutables = @()
    try {
        $runningPaths = @{}
        foreach ($p in (Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object ExecutablePath)) {
            $runningPaths[[string]$p.ExecutablePath.ToLowerInvariant()] = [int]$p.ProcessId
        }
        foreach ($service in ($Services | Where-Object { $_.State -ne 'Running' -and $_.Path -and $_.Path -notmatch '(?i)svchost\.exe' })) {
            $pathText = [Environment]::ExpandEnvironmentVariables([string]$service.Path)
            $exe = $null
            if ($pathText -match '^\s*"([^"]+\.exe)"') { $exe = $matches[1] }
            elseif ($pathText -match '^\s*([^\s]+\.exe)') { $exe = $matches[1] }
            if ($exe -and $runningPaths.ContainsKey($exe.ToLowerInvariant())) {
                $orphanExecutables += [pscustomobject]@{
                    ServiceName=$service.Name; DisplayName=$service.DisplayName
                    ServiceState=$service.State; ProcessId=$runningPaths[$exe.ToLowerInvariant()]
                    ExecutablePath=$exe
                }
            }
        }
    } catch { }
    [pscustomobject]@{
        StoppedWithProcessId = $stoppedWithPid
        StoppedServiceExecutablesStillRunning = $orphanExecutables
    }
}

function Get-FastPerformanceSample {
    $cpu = $null
    $system = $null
    $memory = $null
    $disk = $null
    $top = $null
    try { $cpu = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction Stop } catch { }
    try { $system = Get-CimInstance Win32_PerfFormattedData_PerfOS_System -ErrorAction Stop } catch { }
    try { $memory = Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory -ErrorAction Stop } catch { }
    try { $disk = Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'" -ErrorAction Stop } catch { }
    try {
        $logical = [math]::Max(1, [Environment]::ProcessorCount)
        $topRaw = Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -ErrorAction Stop |
            Where-Object { $_.Name -notin @('_Total','Idle') -and [int]$_.IDProcess -gt 0 } |
            Sort-Object PercentProcessorTime -Descending | Select-Object -First 1
        if ($topRaw) {
            $top = [pscustomobject]@{
                Name=[string]$topRaw.Name; PID=[int]$topRaw.IDProcess
                CPUPercent=[math]::Min(100,[math]::Round([double]$topRaw.PercentProcessorTime / $logical,1))
            }
        }
    } catch { }
    [pscustomobject]@{
        Time             = Get-Date
        CpuPercent       = if ($cpu) { [math]::Min(100,[math]::Round([double](Get-SafeProperty $cpu 'PercentProcessorTime' 0),1)) } else { $null }
        UserPercent      = if ($cpu) { [math]::Round([double](Get-SafeProperty $cpu 'PercentUserTime' 0),1) } else { $null }
        PrivilegedPercent= if ($cpu) { [math]::Round([double](Get-SafeProperty $cpu 'PercentPrivilegedTime' 0),1) } else { $null }
        InterruptPercent = if ($cpu) { [math]::Round([double](Get-SafeProperty $cpu 'PercentInterruptTime' 0),1) } else { $null }
        DpcPercent       = if ($cpu) { [math]::Round([double](Get-SafeProperty $cpu 'PercentDPCTime' 0),1) } else { $null }
        QueueLength      = if ($system) { [math]::Round([double](Get-SafeProperty $system 'ProcessorQueueLength' 0),1) } else { $null }
        MemoryCommittedPercent = if ($memory) { [math]::Round([double](Get-SafeProperty $memory 'PercentCommittedBytesInUse' 0),1) } else { $null }
        AvailableMemoryMB= if ($memory) { [math]::Round([double](Get-SafeProperty $memory 'AvailableMBytes' 0),1) } else { $null }
        DiskActivePercent= if ($disk) { [math]::Min(100,[math]::Round([double](Get-SafeProperty $disk 'PercentDiskTime' 0),1)) } else { $null }
        TopProcess       = $top
    }
}

function Get-PearsonCorrelation {
    param([double[]]$X, [double[]]$Y)
    if (-not $X -or -not $Y -or $X.Count -ne $Y.Count -or $X.Count -lt 3) { return 0.0 }
    $meanX = ($X | Measure-Object -Average).Average
    $meanY = ($Y | Measure-Object -Average).Average
    $numerator = 0.0
    $sumX = 0.0
    $sumY = 0.0
    for ($i = 0; $i -lt $X.Count; $i++) {
        $dx = $X[$i] - $meanX
        $dy = $Y[$i] - $meanY
        $numerator += $dx * $dy
        $sumX += $dx * $dx
        $sumY += $dy * $dy
    }
    $denominator = [math]::Sqrt($sumX * $sumY)
    if ($denominator -le 0) { return 0.0 }
    return [math]::Round($numerator / $denominator, 3)
}

function Find-CyclicCpuPattern {
    param([object[]]$Samples, [int]$SampleIntervalSeconds)
    $values = @($Samples | Where-Object { $null -ne $_.CpuPercent } | ForEach-Object { [double]$_.CpuPercent })
    if ($values.Count -lt 6) {
        return [pscustomobject]@{Detected=$false; PeriodSeconds=$null; Confidence=0; PeakCount=0; RepeatingProcess=''; Explanation='Not enough valid samples.'}
    }
    $bestCorrelation = -1.0
    $bestLag = 0
    $maximumLag = [math]::Floor($values.Count / 2)
    for ($lag = 2; $lag -le $maximumLag; $lag++) {
        $left = @()
        $right = @()
        for ($i = 0; $i -lt ($values.Count - $lag); $i++) {
            $left += $values[$i]
            $right += $values[$i + $lag]
        }
        $correlation = Get-PearsonCorrelation -X $left -Y $right
        if ($correlation -gt $bestCorrelation) {
            $bestCorrelation = $correlation
            $bestLag = $lag
        }
    }
    $mean = ($values | Measure-Object -Average).Average
    $sd = Get-StandardDeviation $values
    $peakThreshold = [math]::Max(70, $mean + $sd)
    $peakSamples = @($Samples | Where-Object { $null -ne $_.CpuPercent -and [double]$_.CpuPercent -ge $peakThreshold })
    $repeating = ''
    if ($peakSamples.Count) {
        $topNames = @($peakSamples | Where-Object TopProcess | ForEach-Object { $_.TopProcess.Name } | Where-Object { $_ })
        if ($topNames.Count) { $repeating = ($topNames | Group-Object | Sort-Object Count -Descending | Select-Object -First 1).Name }
    }
    $cycles = if ($bestLag -gt 0) { [math]::Floor($values.Count / $bestLag) } else { 0 }
    $detected = ($bestCorrelation -ge 0.65 -and $cycles -ge 3 -and $peakSamples.Count -ge 3)
    [pscustomobject]@{
        Detected        = $detected
        PeriodSeconds   = if ($detected) { $bestLag * $SampleIntervalSeconds } else { $null }
        Confidence      = [math]::Max(0,[math]::Round($bestCorrelation,2))
        PeakCount       = $peakSamples.Count
        PeakThreshold   = [math]::Round($peakThreshold,1)
        RepeatingProcess= $repeating
        Explanation     = if ($detected) { "CPU activity repeats approximately every $($bestLag * $SampleIntervalSeconds) seconds." } else { 'No statistically useful repeating CPU pattern was detected in this window.' }
    }
}

function Measure-CpuPerformancePattern {
    param(
        [ValidateRange(15,600)][int]$DurationSeconds = 30,
        [ValidateRange(1,60)][int]$SampleIntervalSeconds = 5
    )
    $sampleCount = [math]::Max(6, [math]::Floor($DurationSeconds / $SampleIntervalSeconds))
    $actualInterval = [math]::Max(1, [math]::Floor($DurationSeconds / $sampleCount))
    $samples = New-Object System.Collections.Generic.List[object]
    Write-Status "Sampling CPU/interrupt/DPC activity for approximately $DurationSeconds seconds..." Info
    for ($i = 0; $i -lt $sampleCount; $i++) {
        $samples.Add((Get-FastPerformanceSample))
        $percent = [math]::Round((($i + 1) / $sampleCount) * 100)
        Write-Progress -Activity 'Advanced CPU pattern analysis' -Status "Sample $($i + 1) of $sampleCount" -PercentComplete $percent
        if ($i -lt ($sampleCount - 1)) { Start-Sleep -Seconds $actualInterval }
    }
    Write-Progress -Activity 'Advanced CPU pattern analysis' -Completed
    [object[]]$sampleArray = $samples.ToArray()
    $pattern = Find-CyclicCpuPattern -Samples $sampleArray -SampleIntervalSeconds $actualInterval
    $cpuValues = @($sampleArray | Where-Object { $null -ne $_.CpuPercent } | ForEach-Object CpuPercent)
    $interruptValues = @($sampleArray | Where-Object { $null -ne $_.InterruptPercent } | ForEach-Object InterruptPercent)
    $dpcValues = @($sampleArray | Where-Object { $null -ne $_.DpcPercent } | ForEach-Object DpcPercent)
    [pscustomobject]@{
        DurationSeconds = $DurationSeconds
        IntervalSeconds = $actualInterval
        Samples         = $sampleArray
        AverageCPU      = if ($cpuValues.Count) { [math]::Round(($cpuValues | Measure-Object -Average).Average,1) } else { $null }
        MaximumCPU      = if ($cpuValues.Count) { [math]::Round(($cpuValues | Measure-Object -Maximum).Maximum,1) } else { $null }
        AverageInterrupt= if ($interruptValues.Count) { [math]::Round(($interruptValues | Measure-Object -Average).Average,1) } else { $null }
        MaximumInterrupt= if ($interruptValues.Count) { [math]::Round(($interruptValues | Measure-Object -Maximum).Maximum,1) } else { $null }
        AverageDPC      = if ($dpcValues.Count) { [math]::Round(($dpcValues | Measure-Object -Average).Average,1) } else { $null }
        MaximumDPC      = if ($dpcValues.Count) { [math]::Round(($dpcValues | Measure-Object -Maximum).Maximum,1) } else { $null }
        Pattern         = $pattern
    }
}

function Get-ExtendedDiagnosticFindings {
    param($Extended, $System)
    $findings = New-Object System.Collections.Generic.List[object]
    if (-not $Extended) { return @() }
    $memory = $Extended.Memory
    if ($memory) {
        if ($null -ne $memory.PagesPerSecond -and $memory.PagesPerSecond -ge 100 -and $memory.AvailableMB -lt 1024) {
            $findings.Add((New-Finding Warning Memory "Memory paging is sustained at $($memory.PagesPerSecond) pages/sec with only $($memory.AvailableMB) MB available." 'Close or restart the verified growing application, keep the page file system-managed, and use Monitor mode to confirm a leak before updating or repairing the application.'))
        }
        if ($null -ne $memory.PoolNonpagedMB -and $memory.PoolNonpagedMB -ge 1536) {
            $findings.Add((New-Finding Warning Memory "The nonpaged kernel pool is $($memory.PoolNonpagedMB) MB." 'A persistently growing nonpaged pool can indicate a driver leak. Capture a pool-tag trace with Windows Performance Recorder/PoolMon and update the responsible driver.'))
        }
        if ($null -ne $memory.MemoryCompressionMB -and $memory.MemoryCompressionMB -ge 2048) {
            $findings.Add((New-Finding Warning Memory "Memory Compression is using approximately $($memory.MemoryCompressionMB) MB." 'This is normally a symptom of memory pressure, not the root cause. Identify growing applications and avoid disabling memory compression.'))
        }
    }
    $disk = $Extended.Disk
    if ($disk) {
        foreach ($item in @($disk.Performance | Where-Object { $_.ReadLatencyMs -ge 50 -or $_.WriteLatencyMs -ge 50 -or $_.QueueLength -ge 4 })) {
            $findings.Add((New-Finding Warning Disk "$($item.Name) shows read/write latency of $($item.ReadLatencyMs)/$($item.WriteLatencyMs) ms and queue length $($item.QueueLength)." 'Correlate with process I/O. If high latency persists at low throughput, check storage health, firmware, controller driver, cable, and free space.'))
        }
        foreach ($item in @($disk.Physical | Where-Object { $_.HealthStatus -and $_.HealthStatus -ne 'Healthy' })) {
            $findings.Add((New-Finding Critical Storage "$($item.FriendlyName) reports health '$($item.HealthStatus)' and operational state '$($item.OperationalStatus)'." 'Back up important data immediately, review SMART/storage diagnostics, and plan drive replacement.'))
        }
        foreach ($item in @($disk.Physical | Where-Object { $null -ne $_.TemperatureC -and [double]$_.TemperatureC -ge 60 })) {
            $findings.Add((New-Finding Warning Storage "$($item.FriendlyName) reports $($item.TemperatureC) C." 'Check airflow, heatsink contact, dust, and sustained I/O. Verify temperature with the storage vendor tool.'))
        }
    }
    $drivers = $Extended.Drivers
    if ($drivers) {
        if ($drivers.ProblemDevices.Count -gt 0) {
            $names = ($drivers.ProblemDevices | Select-Object -First 5 | ForEach-Object { "$($_.Name) (code $($_.ErrorCode))" }) -join '; '
            $findings.Add((New-Finding Warning Drivers "$($drivers.ProblemDevices.Count) device(s) report Device Manager errors: $names." 'Use Device Manager and the OEM support channel to repair or update only the affected device. Create a restore point first.'))
        }
        if ($drivers.UnsignedDrivers.Count -gt 0) {
            $names = ($drivers.UnsignedDrivers | Select-Object -First 5 -ExpandProperty DeviceName) -join ', '
            $findings.Add((New-Finding Warning Security "$($drivers.UnsignedDrivers.Count) unsigned Plug and Play driver record(s) were found (examples: $names)." 'Verify each driver publisher and origin. Replace untrusted unsigned drivers with signed OEM or Windows Update packages.'))
        }
        if ($drivers.RecentEvents.Count -ge 3) {
            $findings.Add((New-Finding Warning Drivers "$($drivers.RecentEvents.Count) recent driver/device load or migration events were recorded." 'Group the events by device and timestamp. Update or roll back only the repeatedly failing device driver.'))
        }
        if ($drivers.OldDrivers.Count -gt 0) {
            $findings.Add((New-Finding Info Drivers "$($drivers.OldDrivers.Count) driver record(s) are older than five years." 'Driver age alone is not a defect. Check Windows Update and the hardware OEM only for devices tied to an observed symptom.'))
        }
    }
    $updates = $Extended.WindowsUpdate
    if ($updates) {
        if ($updates.PossiblyStuck) {
            $findings.Add((New-Finding Warning 'Windows Update' "Windows Update may be stalled: $($updates.RecentFailures.Count) recent failure event(s) and service-state checks were evaluated." 'Run the guarded Windows Update repair only after reviewing the failure code. The repair preserves the old SoftwareDistribution folder for rollback.'))
        }
        if ($updates.PendingReboot) {
            $findings.Add((New-Finding Info System 'Windows reports a pending reboot.' 'Save work and restart during an approved maintenance window. A reboot can complete updates and release stale kernel/driver state.'))
        }
    }
    $defender = $Extended.Defender
    if ($defender -and $defender.Status) {
        if (-not [bool]$defender.Status.RealTimeProtectionEnabled) {
            $severity = if ($defender.AntivirusProducts.Count -le 1) { 'Critical' } else { 'Warning' }
            $findings.Add((New-Finding $severity Defender 'Microsoft Defender real-time protection is not active.' 'Confirm whether an approved third-party antivirus is actively protecting the computer. Otherwise re-enable Defender and investigate policy/tamper settings.'))
        }
        if ($null -ne $defender.Status.AntivirusSignatureAge -and [int]$defender.Status.AntivirusSignatureAge -gt 3) {
            $findings.Add((New-Finding Warning Defender "Defender signatures are $($defender.Status.AntivirusSignatureAge) day(s) old." 'Update security intelligence with Update-MpSignature or Windows Update and verify proxy/update connectivity.'))
        }
        if ($defender.MultipleProducts) {
            $names = ($defender.AntivirusProducts | Select-Object -ExpandProperty DisplayName) -join ', '
            $findings.Add((New-Finding Info Defender "Multiple antivirus products are registered: $names." 'Registration alone does not prove an active conflict. Confirm which product is primary and avoid running two real-time engines simultaneously.'))
        }
        if ($defender.Preference) {
            $programFilesX86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
            $broad = @($defender.Preference.ExclusionPath | Where-Object {
                $value = [Environment]::ExpandEnvironmentVariables([string]$_).TrimEnd('\')
                $value -match '^[A-Za-z]:$' -or
                $value -ieq $env:SystemRoot -or
                $value -ieq $env:ProgramFiles -or
                ($programFilesX86 -and $value -ieq $programFilesX86)
            })
            if ($broad.Count) {
                $findings.Add((New-Finding Critical Defender "Broad Defender exclusion(s) were detected: $($broad -join ', ')." 'Remove drive-root or system-folder exclusions. Use narrowly scoped, explicitly trusted project folders only.'))
            }
        }
    }
    $tasks = $Extended.ScheduledTasks
    if ($tasks -and $tasks.Available) {
        if ($tasks.FrequentTasks.Count -gt 0) {
            $examples = ($tasks.FrequentTasks | Select-Object -First 5 | ForEach-Object { "$($_.TaskPath)$($_.TaskName) ($($_.MinimumIntervalMinutes)m)" }) -join '; '
            $findings.Add((New-Finding Info 'Scheduled Tasks' "$($tasks.FrequentTasks.Count) task(s) repeat every 15 minutes or less: $examples." 'Correlate task run times with CPU spikes. Do not disable Microsoft or management tasks without understanding ownership and impact.'))
        }
        if ($tasks.FailedTasks.Count -ge 3) {
            $findings.Add((New-Finding Warning 'Scheduled Tasks' "$($tasks.FailedTasks.Count) recently run scheduled tasks returned non-success results." 'Review Task Scheduler History and the owning application. Repair the application or credentials instead of repeatedly rerunning the task.'))
        }
    }
    $apps = $Extended.Applications
    if ($apps) {
        foreach ($group in $apps.Groups) {
            if ($group.Group -eq 'VS Code' -and ($group.Count -ge 20 -or $group.TotalMemoryMB -ge 4096)) {
                $findings.Add((New-Finding Warning Applications "VS Code has $($group.Count) processes using $($group.TotalMemoryMB) MB and $($group.TotalCPUPercent)% CPU." 'Use VS Code Process Explorer and Extension Bisect. Multiple processes are normal; investigate extensions or workspaces before terminating processes.'))
            } elseif ($group.Group -eq 'Android Emulator' -and ($group.TotalCPUPercent -ge 40 -or $group.TotalMemoryMB -ge 4096)) {
                $findings.Add((New-Finding Warning Applications "Android Emulator/QEMU uses $($group.TotalCPUPercent)% CPU and $($group.TotalMemoryMB) MB across $($group.Count) process(es)." 'Stop unused AVDs, enable hardware virtualization, update emulator/GPU drivers, and reduce the AVD core/RAM allocation if host pressure persists.'))
            } elseif ($group.Group -eq 'Browsers' -and ($group.Count -ge 30 -or $group.TotalMemoryMB -ge 6144)) {
                $findings.Add((New-Finding Info Applications "Browsers have $($group.Count) processes using $($group.TotalMemoryMB) MB." 'Use the browser task manager to identify the tab or extension. Multi-process architecture is normal; do not terminate the entire browser without saving work.'))
            }
        }
        if ($apps.CloudflareService -and $apps.CloudflareService.State -ne 'Running') {
            $findings.Add((New-Finding Warning Network "Cloudflare WARP service '$($apps.CloudflareService.Name)' is $($apps.CloudflareService.State)." 'If WARP is required, restart its service from the guarded application manager. If it is not required, disconnect it cleanly rather than killing warp-svc.'))
        }
    }
    $consistency = $Extended.ServiceConsistency
    if ($consistency) {
        if ($consistency.StoppedWithProcessId.Count -gt 0 -or $consistency.StoppedServiceExecutablesStillRunning.Count -gt 0) {
            $findings.Add((New-Finding Warning Services 'One or more stopped services still have an associated process identifier or executable instance.' 'Verify service state with sc.exe queryex and inspect the owning executable. Restart only the affected service; do not kill shared service hosts.'))
        }
    }
    $registry = $Extended.Registry
    if ($registry) {
        $highRisk = @($registry.Checks | Where-Object { -not $_.Healthy -and $_.Risk -eq 'High' })
        if ($highRisk.Count) {
            $details = ($highRisk | ForEach-Object { "$($_.Name)='$($_.Value)'" }) -join '; '
            $findings.Add((New-Finding Warning Security "Non-standard or unreadable Winlogon registry value(s) were detected: $details." 'Confirm enterprise shell policy and malware posture before repair. The scoped repair requires explicit REPAIR-WINLOGON confirmation and exports the key first.'))
        }
        $tempProblems = @($registry.Checks | Where-Object { -not $_.Healthy -and $_.Name -in @('User TEMP','User TMP') })
        if ($tempProblems.Count) {
            $findings.Add((New-Finding Warning System 'One or more per-user TEMP/TMP registry paths are missing or invalid.' 'Use the scoped registry repair to back up HKCU Environment and restore the standard per-user temporary directory.'))
        }
        if ($registry.BrokenStartupEntries.Count) {
            $findings.Add((New-Finding Info Startup "$($registry.BrokenStartupEntries.Count) startup entry target(s) do not currently exist." 'Review ownership and uninstall state. The tool reports these entries but never deletes them automatically.'))
        }
    }
    if ($System -and $System.UptimeHours -gt 48) {
        $severity = if ($System.UptimeHours -ge 336) { 'Warning' } else { 'Info' }
        $findings.Add((New-Finding $severity System "System uptime is $($System.UptimeHours) hours." 'A long uptime is not inherently a fault. If updates are pending or kernel/resource degradation is observed, schedule a controlled restart after saving work.'))
    }
    return $findings.ToArray()
}

function Get-RecommendationPlan {
    param([object[]]$Findings)
    $rank = 0
    $seen = @{}
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($finding in @($Findings | Sort-Object @{Expression={ Get-SeverityRank $_.Severity }})) {
        $key = ([string]$finding.Recommendation).Trim().ToLowerInvariant()
        if (-not $key -or $seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $rank++
        $horizon = switch ($finding.Severity) {
            'Critical' { 'Immediate' }
            'Warning'  { 'Short-term' }
            default    { 'Long-term' }
        }
        $items.Add([pscustomobject]@{
            Priority = $rank
            Horizon  = $horizon
            Severity = $finding.Severity
            Area     = $finding.Area
            Action   = $finding.Recommendation
            Evidence = $finding.Evidence
            SecurityWarning = ($finding.Area -in @('Security','Defender','Drivers'))
        })
    }
    return $items.ToArray()
}

function Get-RegistryHealthDiagnostics {
    $checks = @()
    $winlogonPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    try {
        $winlogon = Get-ItemProperty -LiteralPath $winlogonPath -ErrorAction Stop
        $shell = [string](Get-SafeProperty $winlogon 'Shell' '')
        $userinit = [string](Get-SafeProperty $winlogon 'Userinit' '')
        $checks += [pscustomobject]@{
            Name='Winlogon Shell'; Path=$winlogonPath; ValueName='Shell'; Value=$shell
            Expected='explorer.exe'; Healthy=($shell.Trim() -ieq 'explorer.exe')
            Repairable=$true; Risk='High'
        }
        $expectedUserinit = Join-Path $env:SystemRoot 'system32\userinit.exe'
        $normalizedUserinit = $userinit.Trim().TrimEnd(',')
        $checks += [pscustomobject]@{
            Name='Winlogon Userinit'; Path=$winlogonPath; ValueName='Userinit'; Value=$userinit
            Expected=($expectedUserinit + ','); Healthy=($normalizedUserinit -ieq $expectedUserinit)
            Repairable=$true; Risk='High'
        }
    } catch {
        $checks += [pscustomobject]@{Name='Winlogon values';Path=$winlogonPath;ValueName='';Value=$_.Exception.Message;Expected='Readable';Healthy=$false;Repairable=$false;Risk='High'}
    }
    $environmentPath = 'HKCU:\Environment'
    $defaultTemp = Join-Path $env:USERPROFILE 'AppData\Local\Temp'
    foreach ($name in @('TEMP','TMP')) {
        try {
            $raw = [string](Get-ItemPropertyValue -LiteralPath $environmentPath -Name $name -ErrorAction Stop)
            $expanded = [Environment]::ExpandEnvironmentVariables($raw)
            $healthy = (-not [string]::IsNullOrWhiteSpace($raw) -and (Test-Path -LiteralPath $expanded))
            $checks += [pscustomobject]@{
                Name="User $name"; Path=$environmentPath; ValueName=$name; Value=$raw
                Expected='%USERPROFILE%\AppData\Local\Temp'; Healthy=$healthy
                Repairable=$true; Risk='Low'
            }
        } catch {
            $checks += [pscustomobject]@{
                Name="User $name"; Path=$environmentPath; ValueName=$name; Value=''
                Expected='%USERPROFILE%\AppData\Local\Temp'; Healthy=(Test-Path -LiteralPath $defaultTemp)
                Repairable=$true; Risk='Low'
            }
        }
    }
    $brokenStartup = @()
    try {
        foreach ($entry in (Get-AutostartEntries)) {
            $command = [string](Get-SafeProperty $entry 'Command' (Get-SafeProperty $entry 'Value' ''))
            if (-not $command) { continue }
            $candidate = $null
            if ($command -match '^\s*"([^"]+\.exe)"') { $candidate=$matches[1] }
            elseif ($command -match '^\s*([^\s]+\.exe)') { $candidate=$matches[1] }
            if ($candidate) {
                $candidate = [Environment]::ExpandEnvironmentVariables($candidate)
                if (-not (Test-Path -LiteralPath $candidate)) {
                    $brokenStartup += [pscustomobject]@{Name=$entry.Name;Command=$command;Path=(Get-SafeProperty $entry 'Location' '');Executable=$candidate}
                }
            }
        }
    } catch { }
    [pscustomobject]@{
        SampledAt=Get-Date
        Checks=$checks
        BrokenStartupEntries=$brokenStartup
        GenericRegistryCleanerUsed=$false
        Policy='Only narrowly validated values are eligible for repair; no registry cleaner or bulk deletion is performed.'
    }
}

function Invoke-ScopedRegistryRepair {
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
    param()
    if ($WhatIfPreference) { Write-FixLog -Action 'Scoped registry repair' -Target 'Validated registry values' -Status Planned -Message 'WhatIf: no registry backup or change was made.' | Out-Null; return $false }
    $diagnostics = Get-RegistryHealthDiagnostics
    $backupDirectory = Get-DiagnosticsReportDirectory
    $backupPath = Join-Path $backupDirectory "registry_backup_$($script:RunId).reg"
    try {
        & reg.exe export 'HKCU\Environment' $backupPath /y | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "reg.exe export exited with code $LASTEXITCODE." }
        Write-FixLog -Action 'Back up scoped registry key' -Target 'HKCU\Environment' -Status Succeeded -After $backupPath -Reversible $true | Out-Null
    } catch {
        Write-FixLog -Action 'Back up scoped registry key' -Target 'HKCU\Environment' -Status Failed -Message $_.Exception.Message | Out-Null
        return $false
    }
    $changed = $false
    $defaultTemp = Join-Path $env:USERPROFILE 'AppData\Local\Temp'
    if (-not (Test-Path -LiteralPath $defaultTemp)) { New-Item -ItemType Directory -Path $defaultTemp -Force | Out-Null }
    foreach ($check in @($diagnostics.Checks | Where-Object { $_.Name -in @('User TEMP','User TMP') -and -not $_.Healthy })) {
        if (-not $PSCmdlet.ShouldProcess("$($check.Path)\$($check.ValueName)", 'Set a valid per-user temporary directory')) { continue }
        try {
            $original = $check.Value
            if (-not (Test-Path -LiteralPath 'HKCU:\Environment')) { New-Item -Path 'HKCU:\Environment' -Force | Out-Null }
            New-ItemProperty -LiteralPath 'HKCU:\Environment' -Name $check.ValueName -Value '%USERPROFILE%\AppData\Local\Temp' -PropertyType ExpandString -Force -ErrorAction Stop | Out-Null
            Add-RollbackRecord -Type 'RegistryValue' -Target "HKCU:\Environment|$($check.ValueName)" -OriginalValue $original -AppliedValue '%USERPROFILE%\AppData\Local\Temp'
            Write-FixLog -Action 'Repair scoped registry value' -Target "HKCU:\Environment\$($check.ValueName)" -Status Succeeded -Before $original -After '%USERPROFILE%\AppData\Local\Temp' -Reversible $true | Out-Null
            $changed=$true
        } catch {
            Write-FixLog -Action 'Repair scoped registry value' -Target "HKCU:\Environment\$($check.ValueName)" -Status Failed -Message $_.Exception.Message | Out-Null
        }
    }
    $winlogonProblems = @($diagnostics.Checks | Where-Object { $_.Name -like 'Winlogon*' -and -not $_.Healthy -and $_.Repairable })
    if ($winlogonProblems.Count -gt 0) {
        if (-not $script:IsAdmin) {
            Write-FixLog -Action 'Repair Winlogon registry values' -Target 'HKLM Winlogon' -Status Skipped -Message 'Administrator rights are required.' | Out-Null
        } else {
            $approved = $Force
            if (-not $approved) {
                $reply = Read-Host 'Non-standard Winlogon values may be intentional enterprise configuration. Type REPAIR-WINLOGON to restore Windows defaults'
                $approved = ($reply -ceq 'REPAIR-WINLOGON')
            }
            if ($approved) {
                $winlogonBackup = Join-Path $backupDirectory "winlogon_backup_$($script:RunId).reg"
                try {
                    & reg.exe export 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' $winlogonBackup /y | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw "reg.exe export exited with code $LASTEXITCODE." }
                    foreach ($check in $winlogonProblems) {
                        if ($PSCmdlet.ShouldProcess("$($check.Path)\$($check.ValueName)", "Restore '$($check.Expected)'")) {
                            Set-ItemProperty -LiteralPath $check.Path -Name $check.ValueName -Value $check.Expected -ErrorAction Stop
                            Add-RollbackRecord -Type 'RegistryValue' -Target "$($check.Path)|$($check.ValueName)" -OriginalValue $check.Value -AppliedValue $check.Expected
                            Write-FixLog -Action 'Repair Winlogon registry value' -Target $check.ValueName -Status Succeeded -Before $check.Value -After $check.Expected -Reversible $true -Message "Backup: $winlogonBackup" | Out-Null
                            $changed=$true
                        }
                    }
                } catch {
                    Write-FixLog -Action 'Repair Winlogon registry values' -Target 'HKLM Winlogon' -Status Failed -Message $_.Exception.Message | Out-Null
                }
            } else {
                Write-FixLog -Action 'Repair Winlogon registry values' -Target 'HKLM Winlogon' -Status Skipped -Message 'Explicit REPAIR-WINLOGON confirmation was not provided.' | Out-Null
            }
        }
    }
    if ($diagnostics.BrokenStartupEntries.Count -gt 0) {
        Write-FixLog -Action 'Review broken startup registry entries' -Target 'Run keys/startup locations' -Status Warning -Message "$($diagnostics.BrokenStartupEntries.Count) missing executable target(s) were detected. They were reported but not deleted automatically." | Out-Null
    }
    $null=Save-RollbackManifest
    return $changed
}

function Get-ExtendedDiagnostics {
    param(
        [object[]]$Processes,
        [object[]]$Services,
        [switch]$IncludeCpuPattern
    )
    Write-Status 'Collecting memory pressure and storage latency/health...' Info
    $memory = Get-MemoryDiagnostics
    $disk = Get-DiskDiagnostics
    Write-Status 'Checking devices, drivers, Defender, Windows Update, and scheduled tasks...' Info
    $drivers = Get-DriverDiagnostics
    $updates = Get-WindowsUpdateDiagnostics
    $defender = Get-DefenderDiagnostics
    $tasks = Get-ScheduledTaskDiagnostics
    $applications = Get-KnownApplicationDiagnostics -Processes $Processes
    $serviceConsistency = Get-ServiceConsistencyDiagnostics -Services $Services
    $registry = Get-RegistryHealthDiagnostics
    $cpuKernel = Get-CpuKernelBreakdown -Samples 3
    $cpuPattern = $null
    if ($IncludeCpuPattern) {
        $cpuPattern = Measure-CpuPerformancePattern -DurationSeconds $AdvancedDurationSeconds -SampleIntervalSeconds $Interval
    }
    [pscustomobject]@{
        Memory            = $memory
        Disk              = $disk
        Drivers           = $drivers
        WindowsUpdate     = $updates
        Defender          = $defender
        ScheduledTasks    = $tasks
        Applications      = $applications
        ServiceConsistency= $serviceConsistency
        Registry            = $registry
        CpuKernel         = $cpuKernel
        CpuPattern        = $cpuPattern
    }
}

function Test-LocalFixedDrivePath {
    param([Parameter(Mandatory=$true)][string]$Path)
    try {
        $fullPath = [IO.Path]::GetFullPath($Path)
        $root = [IO.Path]::GetPathRoot($fullPath)
        if ([string]::IsNullOrWhiteSpace($root) -or $root.StartsWith('\\')) { return $false }
        $drive = New-Object System.IO.DriveInfo -ArgumentList $root
        return ($drive.DriveType -eq [IO.DriveType]::Fixed)
    } catch {
        return $false
    }
}

function Resolve-SafeProjectPath {
    param([Parameter(Mandatory=$true)][string]$Path)
    try {
        $resolvedItem = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if (-not $resolvedItem.PSIsContainer -or $resolvedItem.PSProvider.Name -ne 'FileSystem') {
            throw 'The target is not a file-system directory.'
        }
        if (($resolvedItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Reparse points are not accepted as Defender exclusion roots.'
        }
        $resolved = $resolvedItem.FullName.TrimEnd('\')
        if ($resolved.StartsWith('\\')) { throw 'UNC/network paths are not accepted.' }
        $root = [IO.Path]::GetPathRoot($resolved).TrimEnd('\')
        if ($resolved -ieq $root) { throw 'A drive root cannot be excluded.' }
        if (-not (Test-LocalFixedDrivePath $resolved)) { throw 'Only a provably local fixed drive is accepted.' }
        $protectedTrees = @(
            $env:SystemRoot,
            $env:ProgramFiles,
            [Environment]::GetEnvironmentVariable('ProgramFiles(x86)'),
            $env:ProgramData
        ) | Where-Object { $_ }
        foreach ($protected in $protectedTrees) {
            $protectedPath = ([IO.Path]::GetFullPath($protected)).TrimEnd('\')
            if ($resolved -ieq $protectedPath -or $resolved.StartsWith($protectedPath + '\',[StringComparison]::OrdinalIgnoreCase)) {
                throw "System/application tree '$protectedPath' cannot be excluded."
            }
            if ($protectedPath.StartsWith($resolved + '\',[StringComparison]::OrdinalIgnoreCase)) {
                throw "The path is too broad because it contains '$protectedPath'."
            }
        }
        if ($env:USERPROFILE -and $resolved -ieq $env:USERPROFILE.TrimEnd('\')) {
            throw 'The entire user profile cannot be excluded.'
        }
        return $resolved
    } catch {
        Write-FixLog -Action 'Validate Defender project exclusion' -Target $Path -Status Skipped -Message $_.Exception.Message | Out-Null
        return $null
    }
}

function Get-AutomaticProjectCandidates {
    $candidates = New-Object System.Collections.Generic.List[string]
    $markers = @('.git','package.json','pyproject.toml','requirements.txt','Cargo.toml','go.mod','pom.xml','build.gradle','*.sln','*.csproj')
    try {
        $current = Get-Item -LiteralPath (Get-Location).Path -ErrorAction Stop
        $cursor = $current
        for ($i = 0; $i -lt 4 -and $cursor; $i++) {
            $found = $false
            foreach ($marker in $markers) {
                if (Get-ChildItem -LiteralPath $cursor.FullName -Filter $marker -Force -ErrorAction SilentlyContinue | Select-Object -First 1) {
                    $found = $true
                    break
                }
            }
            if ($found) {
                $safe = Resolve-SafeProjectPath $cursor.FullName
                if ($safe) { $candidates.Add($safe) }
                break
            }
            $cursor = $cursor.Parent
        }
    } catch { }
    return @($candidates | Select-Object -Unique)
}

function Resolve-TrustedExecutablePath {
    param([Parameter(Mandatory=$true)][string]$Path)
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($item.PSIsContainer -or $item.Extension -notin @('.exe','.com')) {
            throw 'The target must be an executable file.'
        }
        $fullPath = $item.FullName
        if ($fullPath.StartsWith('\\')) { throw 'UNC/network executables are not accepted.' }
        if (-not (Test-LocalFixedDrivePath $fullPath)) { throw 'Only an executable on a provably local fixed drive is accepted.' }
        $signature = Get-AuthenticodeSignature -LiteralPath $fullPath -ErrorAction Stop
        if ($signature.Status -ne 'Valid' -and -not $Force) {
            throw "The executable signature is '$($signature.Status)'. Use -Force only after independently verifying the file hash and publisher."
        }
        $hash = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256 -ErrorAction Stop).Hash
        return [pscustomobject]@{
            Path      = $fullPath
            Signature = [string]$signature.Status
            Publisher = if ($signature.SignerCertificate) { $signature.SignerCertificate.Subject } else { '' }
            SHA256    = $hash
        }
    } catch {
        Write-FixLog -Action 'Validate Defender process exclusion' -Target $Path -Status Skipped -Message $_.Exception.Message | Out-Null
        return $null
    }
}

function New-DiagnosticsRestorePoint {
    if ($WhatIfPreference) { Write-FixLog -Action 'Create system restore point' -Target 'System drive' -Status Planned -Message 'WhatIf: no restore point was created.' | Out-Null; return $false }
    if (-not (Test-AdministratorForAction 'Create system restore point')) { return $false }
    if (-not (Get-Command Checkpoint-Computer -ErrorAction SilentlyContinue)) {
        Write-FixLog -Action 'Create system restore point' -Target 'System drive' -Status Skipped -Message 'Checkpoint-Computer is unavailable in this host. Windows System Protection may be disabled.' | Out-Null
        return $false
    }
    try {
        Checkpoint-Computer -Description "System Diagnostics $($script:RunId)" -RestorePointType MODIFY_SETTINGS -ErrorAction Stop
        Write-FixLog -Action 'Create system restore point' -Target 'System drive' -Status Succeeded -After $script:RunId -Reversible $true | Out-Null
        Add-RollbackRecord -Type 'SystemRestorePoint' -Target 'System drive' -OriginalValue '' -AppliedValue $script:RunId -Notes 'Use Windows System Restore to return to this checkpoint.'
        return $true
    } catch {
        Write-FixLog -Action 'Create system restore point' -Target 'System drive' -Status Warning -Message $_.Exception.Message | Out-Null
        return $false
    }
}

function Resolve-SafeTemporaryCleanupPath {
    param([Parameter(Mandatory=$true)][string]$Path)
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if (-not $item.PSIsContainer -or $item.PSProvider.Name -ne 'FileSystem') {
            throw 'The cleanup target is not a file-system directory.'
        }
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'A reparse point cannot be used as a cleanup root.'
        }
        $fullPath = $item.FullName.TrimEnd('\')
        $root = [IO.Path]::GetPathRoot($fullPath).TrimEnd('\')
        if ($fullPath -ieq $root) { throw 'A drive root cannot be used as a temporary cleanup target.' }
        if (-not (Test-LocalFixedDrivePath $fullPath)) { throw 'Only a provably local fixed drive is accepted for cleanup.' }
        $leaf = Split-Path -Leaf $fullPath
        if ($leaf -notmatch '^(?i:temp|tmp)$') { throw "The cleanup root leaf must be named Temp or Tmp; '$leaf' was rejected." }

        $windowsRoot = if ($env:SystemRoot) { ([IO.Path]::GetFullPath($env:SystemRoot)).TrimEnd('\') } else { '' }
        $windowsTemp = if ($windowsRoot) { (Join-Path $windowsRoot 'Temp').TrimEnd('\') } else { '' }
        if ($windowsRoot -and $fullPath.StartsWith($windowsRoot + '\',[StringComparison]::OrdinalIgnoreCase) -and $fullPath -ine $windowsTemp) {
            throw 'Only the exact Windows Temp directory is accepted inside the Windows tree.'
        }
        $protectedRoots = @(
            $env:USERPROFILE,
            $env:ProgramFiles,
            [Environment]::GetEnvironmentVariable('ProgramFiles(x86)'),
            $env:ProgramData,
            $windowsRoot
        ) | Where-Object { $_ }
        foreach ($protected in $protectedRoots) {
            $protectedPath = ([IO.Path]::GetFullPath([string]$protected)).TrimEnd('\')
            if ($fullPath -ieq $protectedPath -or $protectedPath.StartsWith($fullPath + '\',[StringComparison]::OrdinalIgnoreCase)) {
                throw "The cleanup path is too broad because it is or contains protected root '$protectedPath'."
            }
        }
        return $fullPath
    } catch {
        Write-FixLog -Action 'Validate temporary cleanup path' -Target $Path -Status Skipped -Message $_.Exception.Message | Out-Null
        return $null
    }
}

function Invoke-TemporaryFileCleanup {
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='Medium')]
    param([ValidateRange(1,90)][int]$MinimumAgeDays = 7)
    $candidates = New-Object System.Collections.Generic.List[string]
    if ($env:TEMP -and (Test-Path -LiteralPath $env:TEMP)) { $candidates.Add($env:TEMP) }
    if ($script:IsAdmin) {
        $windowsTemp = Join-Path $env:SystemRoot 'Temp'
        if (Test-Path -LiteralPath $windowsTemp) { $candidates.Add($windowsTemp) }
    }
    $targets = New-Object System.Collections.Generic.List[string]
    foreach ($candidate in @($candidates | Select-Object -Unique)) {
        $safeTarget = Resolve-SafeTemporaryCleanupPath $candidate
        if ($safeTarget) { $targets.Add($safeTarget) }
    }
    $cutoff = (Get-Date).AddDays(-$MinimumAgeDays)
    $removedFiles = 0
    $removedBytes = 0.0
    $failedFiles = 0
    $skippedReparsePoints = 0
    $processedTargets = 0
    foreach ($target in $targets) {
        if (-not $PSCmdlet.ShouldProcess($target, "Delete temporary files older than $MinimumAgeDays days")) { continue }
        $processedTargets++
        try {
            # Traverse explicitly so junctions and symbolic links are never followed.
            $pending = New-Object System.Collections.Generic.Stack[string]
            $directories = New-Object System.Collections.Generic.List[object]
            $pending.Push($target)
            while ($pending.Count -gt 0) {
                $currentDirectory = $pending.Pop()
                try {
                    $children = @(Get-ChildItem -LiteralPath $currentDirectory -Force -ErrorAction Stop)
                } catch {
                    $failedFiles++
                    continue
                }
                foreach ($child in $children) {
                    if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                        $skippedReparsePoints++
                        continue
                    }
                    if ($child.PSIsContainer) {
                        $directories.Add($child)
                        $pending.Push($child.FullName)
                    } elseif ($child.LastWriteTime -lt $cutoff) {
                        try {
                            $length = [double]$child.Length
                            Remove-Item -LiteralPath $child.FullName -Force -ErrorAction Stop
                            $removedFiles++
                            $removedBytes += $length
                        } catch { $failedFiles++ }
                    }
                }
            }
            foreach ($directory in @($directories | Sort-Object { $_.FullName.Length } -Descending)) {
                if ($directory.LastWriteTime -ge $cutoff) { continue }
                try {
                    if (@(Get-ChildItem -LiteralPath $directory.FullName -Force -ErrorAction Stop).Count -eq 0) {
                        Remove-Item -LiteralPath $directory.FullName -Force -ErrorAction Stop
                    }
                } catch { }
            }
        } catch {
            Write-FixLog -Action 'Clean temporary files' -Target $target -Status Warning -Message $_.Exception.Message -Quiet | Out-Null
        }
    }
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
    $status = if ($WhatIfPreference) { 'Planned' } elseif ($targets.Count -eq 0 -or $processedTargets -eq 0) { 'Skipped' } elseif ($failedFiles -gt 0) { 'Warning' } else { 'Succeeded' }
    Write-FixLog -Action 'Clean temporary files' -Target ($targets -join '; ') -Status $status -Before "Age threshold: $MinimumAgeDays days" -After "$removedFiles files; $(ConvertTo-SizeText $removedBytes)" -Message "$failedFiles in-use/protected file(s) and $skippedReparsePoints reparse point(s) were skipped. Deleted temporary files are not recoverable by this tool." | Out-Null
    return [pscustomobject]@{RemovedFiles=$removedFiles; RemovedBytes=$removedBytes; FailedFiles=$failedFiles; SkippedReparsePoints=$skippedReparsePoints; Reversible=$false}
}

function Invoke-DnsCacheCleanup {
    if ($WhatIfPreference) { Write-FixLog -Action 'Clear DNS resolver cache' -Target 'Local DNS client' -Status Planned -Message 'WhatIf: cache was not cleared.' | Out-Null; return $false }
    try {
        if (Get-Command Clear-DnsClientCache -ErrorAction SilentlyContinue) {
            Clear-DnsClientCache -ErrorAction Stop
        } else {
            & ipconfig.exe /flushdns | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "ipconfig exited with code $LASTEXITCODE." }
        }
        Write-FixLog -Action 'Clear DNS resolver cache' -Target 'Local DNS client' -Status Succeeded -Message 'Cache will repopulate automatically.' | Out-Null
        return $true
    } catch {
        Write-FixLog -Action 'Clear DNS resolver cache' -Target 'Local DNS client' -Status Failed -Message $_.Exception.Message | Out-Null
        return $false
    }
}

function Invoke-PowerOptimization {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    if (-not (Test-AdministratorForAction 'Optimize power plan')) { return $false }
    try {
        $activeText = (& powercfg.exe /GetActiveScheme 2>&1 | Out-String).Trim()
        $activeGuid = if ($activeText -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') { $matches[1] } else { '' }
        if (-not $PSCmdlet.ShouldProcess('Active power scheme', 'Set Windows Balanced plan to avoid throttling from Power Saver while retaining thermal safeguards')) { return $false }
        & powercfg.exe /SetActive SCHEME_BALANCED | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "powercfg exited with code $LASTEXITCODE." }
        Write-FixLog -Action 'Optimize power plan' -Target 'Active power scheme' -Status Succeeded -Before $activeGuid -After 'SCHEME_BALANCED' -Reversible $true -Message 'Balanced is used instead of forcing High Performance on laptops or thermally constrained systems.' | Out-Null
        if ($activeGuid) { Add-RollbackRecord -Type 'PowerPlan' -Target 'Active power scheme' -OriginalValue $activeGuid -AppliedValue 'SCHEME_BALANCED' }
        return $true
    } catch {
        Write-FixLog -Action 'Optimize power plan' -Target 'Active power scheme' -Status Failed -Message $_.Exception.Message | Out-Null
        return $false
    }
}

function Invoke-SafeServiceRecovery {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param([switch]$IncludeUpdateServices)
    if (-not (Test-AdministratorForAction 'Restart stopped essential services')) { return @() }
    $essential = @('EventLog','Schedule','Dnscache','Dhcp','NlaSvc','AudioSrv','Winmgmt','WinDefend','SecurityHealthService')
    if ($IncludeUpdateServices) { $essential += @('wuauserv','bits','cryptsvc','usosvc') }
    $results = @()
    foreach ($name in ($essential | Select-Object -Unique)) {
        try {
            $cim = Get-CimInstance Win32_Service -Filter ("Name='{0}'" -f $name) -ErrorAction Stop
            if ($cim.State -eq 'Running') { continue }
            if ($cim.StartMode -eq 'Disabled') {
                Write-FixLog -Action 'Start essential service' -Target $name -Status Skipped -Before 'Disabled' -Message 'The script does not override an explicit Disabled startup setting.' | Out-Null
                continue
            }
            if (-not $PSCmdlet.ShouldProcess($name, 'Start stopped essential Windows service')) { continue }
            Start-Service -Name $name -ErrorAction Stop
            $service = Get-Service -Name $name -ErrorAction Stop
            Write-FixLog -Action 'Start essential service' -Target $name -Status Succeeded -Before $cim.State -After $service.Status -Reversible $false | Out-Null
            $results += $name
        } catch {
            if ($_.Exception.Message -notmatch 'Cannot find any service') {
                Write-FixLog -Action 'Start essential service' -Target $name -Status Warning -Message $_.Exception.Message | Out-Null
            }
        }
    }
    return $results
}

function Invoke-DefenderOptimization {
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='Medium')]
    param()
    if (-not (Test-AdministratorForAction 'Optimize Microsoft Defender')) { return $false }
    if (-not (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) -or -not (Get-Command Set-MpPreference -ErrorAction SilentlyContinue)) {
        Write-FixLog -Action 'Optimize Microsoft Defender' -Target 'Defender preferences' -Status Skipped -Message 'The Defender PowerShell module is not available, possibly because another antivirus owns protection.' | Out-Null
        return $false
    }
    try {
        $before = Get-MpPreference -ErrorAction Stop
        $beforeSnapshot = [pscustomobject]@{
            ScanScheduleDay       = Get-SafeProperty $before 'ScanScheduleDay' $null
            ScanScheduleTime      = Get-SafeProperty $before 'ScanScheduleTime' $null
            ScanAvgCPULoadFactor  = Get-SafeProperty $before 'ScanAvgCPULoadFactor' $null
            ScanOnlyIfIdleEnabled = Get-SafeProperty $before 'ScanOnlyIfIdleEnabled' $null
        }
        $scanTime = [datetime]::Today.Add([timespan]::ParseExact($Time,'hh\:mm',$null))
        if ($PSCmdlet.ShouldProcess('Defender scan schedule', "Schedule daily scan for $Time with idle preference and 30% average CPU limit")) {
            $command = Get-Command Set-MpPreference -ErrorAction Stop
            $parameters = @{ScanScheduleDay=0; ScanScheduleTime=$scanTime; ErrorAction='Stop'}
            if ($command.Parameters.ContainsKey('ScanAvgCPULoadFactor')) { $parameters.ScanAvgCPULoadFactor = 30 }
            if ($command.Parameters.ContainsKey('ScanOnlyIfIdleEnabled')) { $parameters.ScanOnlyIfIdleEnabled = $true }
            Set-MpPreference @parameters
            Add-RollbackRecord -Type 'DefenderPreferences' -Target 'Scan schedule' -OriginalValue $beforeSnapshot -AppliedValue ([pscustomobject]@{Time=$Time;CpuLimit=30;IdleOnly=$true})
            Write-FixLog -Action 'Optimize Defender scan schedule' -Target 'Defender preferences' -Status Succeeded -Before ($beforeSnapshot | ConvertTo-Json -Compress) -After "Daily $Time; CPU limit 30%; prefer idle" -Reversible $true | Out-Null
        }
        $paths = New-Object System.Collections.Generic.List[string]
        foreach ($candidate in $ProjectPath) {
            $safe = Resolve-SafeProjectPath $candidate
            if ($safe) { $paths.Add($safe) }
        }
        if ($paths.Count -eq 0) {
            foreach ($candidate in (Get-AutomaticProjectCandidates)) { $paths.Add($candidate) }
        }
        $current = Get-MpPreference -ErrorAction Stop
        foreach ($safePath in @($paths | Select-Object -Unique)) {
            if (@($current.ExclusionPath) -contains $safePath) {
                Write-FixLog -Action 'Add Defender project exclusion' -Target $safePath -Status Skipped -Message 'The exact exclusion already exists.' | Out-Null
                continue
            }
            if ($PSCmdlet.ShouldProcess($safePath, 'Add narrow Microsoft Defender folder exclusion')) {
                Add-MpPreference -ExclusionPath $safePath -ErrorAction Stop
                Add-RollbackRecord -Type 'DefenderExclusionPath' -Target $safePath -OriginalValue $false -AppliedValue $true
                Write-FixLog -Action 'Add Defender project exclusion' -Target $safePath -Status Succeeded -Before 'Not excluded' -After 'Excluded' -Reversible $true -Message 'Only the validated project folder was excluded.' | Out-Null
            }
        }
        if ($paths.Count -eq 0 -and $ProjectPath.Count -eq 0) {
            Write-FixLog -Action 'Add Defender project exclusion' -Target 'Project folders' -Status Skipped -Message 'No explicit path or project-marker-based current folder was found.' | Out-Null
        }
        foreach ($processPath in $TrustedProcessPath) {
            $trusted = Resolve-TrustedExecutablePath $processPath
            if (-not $trusted) { continue }
            $current = Get-MpPreference -ErrorAction Stop
            if (@($current.ExclusionProcess) -contains $trusted.Path) {
                Write-FixLog -Action 'Add Defender process exclusion' -Target $trusted.Path -Status Skipped -Message 'The exact exclusion already exists.' | Out-Null
                continue
            }
            if ($PSCmdlet.ShouldProcess($trusted.Path, 'Add Microsoft Defender process exclusion')) {
                Add-MpPreference -ExclusionProcess $trusted.Path -ErrorAction Stop
                Add-RollbackRecord -Type 'DefenderExclusionProcess' -Target $trusted.Path -OriginalValue $false -AppliedValue $true -Notes "SHA256=$($trusted.SHA256); Signature=$($trusted.Signature); Publisher=$($trusted.Publisher)"
                Write-FixLog -Action 'Add Defender process exclusion' -Target $trusted.Path -Status Succeeded -Before "SHA256 $($trusted.SHA256); signature $($trusted.Signature)" -After 'Excluded' -Reversible $true | Out-Null
            }
        }
        try {
            if (-not $WhatIfPreference -and (Get-Command Update-MpSignature -ErrorAction SilentlyContinue)) {
                Update-MpSignature -ErrorAction Stop | Out-Null
                Write-FixLog -Action 'Update Defender signatures' -Target 'Security intelligence' -Status Succeeded | Out-Null
            }
        } catch {
            Write-FixLog -Action 'Update Defender signatures' -Target 'Security intelligence' -Status Warning -Message $_.Exception.Message | Out-Null
        }
        return $true
    } catch {
        Write-FixLog -Action 'Optimize Microsoft Defender' -Target 'Defender preferences' -Status Failed -Message $_.Exception.Message | Out-Null
        return $false
    }
}

function Suspend-DefenderRealtimeTemporarily {
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
    param([ValidateRange(1,240)][int]$Minutes)
    if (-not (Test-AdministratorForAction 'Temporarily pause Defender real-time protection')) { return $false }
    if (-not (Get-Command Set-MpPreference -ErrorAction SilentlyContinue) -or -not (Get-Command Register-ScheduledTask -ErrorAction SilentlyContinue)) {
        Write-FixLog -Action 'Pause Defender real-time protection' -Target 'Microsoft Defender' -Status Skipped -Message 'Required Defender or ScheduledTasks commands are unavailable.' | Out-Null
        return $false
    }
    if (-not $PSCmdlet.ShouldProcess('Microsoft Defender', "Disable real-time monitoring for no more than $Minutes minutes")) { return $false }
    $taskName = 'SystemDiagnostics-ReenableDefender'
    try {
        $restoreAt = (Get-Date).AddMinutes($Minutes)
        $restoreCommand = 'Set-MpPreference -DisableRealtimeMonitoring $false; Unregister-ScheduledTask -TaskName ''SystemDiagnostics-ReenableDefender'' -Confirm:$false -ErrorAction SilentlyContinue'
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($restoreCommand))
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand $encoded"
        $trigger = New-ScheduledTaskTrigger -Once -At $restoreAt
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Description 'Automatically re-enables Microsoft Defender after a System Diagnostics temporary pause.' -Force -ErrorAction Stop | Out-Null
        Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop
        Add-RollbackRecord -Type 'DefenderRealtime' -Target 'Microsoft Defender' -OriginalValue $false -AppliedValue $true -Notes "Automatic re-enable task: $taskName at $($restoreAt.ToString('o'))"
        Write-FixLog -Action 'Pause Defender real-time protection' -Target 'Microsoft Defender' -Status Succeeded -Before 'Enabled' -After "Paused until approximately $restoreAt" -Reversible $true -Message 'A SYSTEM scheduled task was registered before protection was paused.' | Out-Null
        return $true
    } catch {
        try { Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue } catch { }
        try { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue } catch { }
        Write-FixLog -Action 'Pause Defender real-time protection' -Target 'Microsoft Defender' -Status Failed -Message "$($_.Exception.Message) Protection was left or returned to enabled." | Out-Null
        return $false
    }
}

function Invoke-StorageOptimization {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    if (-not (Test-AdministratorForAction 'Optimize local volumes')) { return @() }
    if (-not (Get-Command Optimize-Volume -ErrorAction SilentlyContinue)) {
        Write-FixLog -Action 'Optimize local volumes' -Target 'Fixed volumes' -Status Skipped -Message 'Optimize-Volume is unavailable.' | Out-Null
        return @()
    }
    $results = @()
    try {
        $volumes = @(Get-Volume -ErrorAction Stop | Where-Object { $_.DriveType -eq 'Fixed' -and $_.DriveLetter -and $_.FileSystemType -in @('NTFS','ReFS') })
        foreach ($volume in $volumes) {
            $mediaType = 'Unknown'
            try {
                $partition = Get-Partition -DriveLetter $volume.DriveLetter -ErrorAction Stop
                $physical = Get-PhysicalDisk -ErrorAction Stop | Where-Object { [string]$_.DeviceId -eq [string]$partition.DiskNumber } | Select-Object -First 1
                if ($physical) { $mediaType = [string]$physical.MediaType }
            } catch { }
            if ($mediaType -notin @('SSD','HDD')) {
                Write-FixLog -Action 'Optimize volume' -Target "$($volume.DriveLetter):" -Status Skipped -Before $mediaType -Message 'Media type could not be proven; no defrag/retrim operation was guessed.' | Out-Null
                continue
            }
            $operation = if ($mediaType -eq 'SSD') { 'ReTrim' } else { 'Defrag' }
            if (-not $PSCmdlet.ShouldProcess("$($volume.DriveLetter): ($mediaType)", $operation)) { continue }
            if ($mediaType -eq 'SSD') {
                Optimize-Volume -DriveLetter $volume.DriveLetter -ReTrim -Verbose -ErrorAction Stop | Out-Null
            } else {
                Optimize-Volume -DriveLetter $volume.DriveLetter -Defrag -Verbose -ErrorAction Stop | Out-Null
            }
            Write-FixLog -Action 'Optimize volume' -Target "$($volume.DriveLetter):" -Status Succeeded -Before $mediaType -After $operation -Reversible $false -Message 'SSD receives TRIM; HDD receives defragmentation.' | Out-Null
            $results += "$($volume.DriveLetter): $operation"
        }
    } catch {
        Write-FixLog -Action 'Optimize local volumes' -Target 'Fixed volumes' -Status Failed -Message $_.Exception.Message | Out-Null
    }
    return $results
}

function Invoke-WindowsUpdateRepair {
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
    param()
    if (-not (Test-AdministratorForAction 'Repair Windows Update')) { return $false }
    $target = Join-Path $env:SystemRoot 'SoftwareDistribution'
    $backup = "$target.SystemDiagnostics.$($script:RunId)"
    if (-not $PSCmdlet.ShouldProcess($target, 'Reset Windows Update cache by preserving and renaming the existing SoftwareDistribution folder')) { return $false }
    $serviceNames = @('bits','wuauserv','usosvc','cryptsvc')
    $originalStates = @{}
    try {
        foreach ($name in $serviceNames) {
            try {
                $svc = Get-Service -Name $name -ErrorAction Stop
                $originalStates[$name] = [string]$svc.Status
                if ($svc.Status -ne 'Stopped') { Stop-Service -Name $name -Force -ErrorAction Stop }
            } catch {
                Write-FixLog -Action 'Stop Windows Update service' -Target $name -Status Warning -Message $_.Exception.Message -Quiet | Out-Null
            }
        }
        Start-Sleep -Seconds 2
        if (Test-Path -LiteralPath $target) {
            Move-Item -LiteralPath $target -Destination $backup -ErrorAction Stop
            $rollbackState = [pscustomobject]@{
                BackupPath   = $backup
                ServiceStates= [pscustomobject]$originalStates
            }
            Add-RollbackRecord -Type 'WindowsUpdateCache' -Target $target -OriginalValue $rollbackState -AppliedValue $target -Notes 'The previous cache was renamed, not deleted; original service states were recorded.'
        }
        foreach ($name in $serviceNames) {
            if ($originalStates.ContainsKey($name) -and $originalStates[$name] -eq 'Running') {
                try { Start-Service -Name $name -ErrorAction Stop } catch { }
            }
        }
        try {
            $uso = Join-Path $env:SystemRoot 'System32\UsoClient.exe'
            if (Test-Path -LiteralPath $uso) { Start-Process -FilePath $uso -ArgumentList 'StartScan' -WindowStyle Hidden -ErrorAction Stop }
        } catch { }
        Write-FixLog -Action 'Repair Windows Update' -Target $target -Status Succeeded -Before $backup -After 'Fresh cache initialized; update scan requested' -Reversible $true -Message 'The preserved cache may be restored by Rollback before new updates are installed.' | Out-Null
        return $true
    } catch {
        foreach ($name in $serviceNames) {
            if ($originalStates.ContainsKey($name) -and $originalStates[$name] -eq 'Running') {
                try { Start-Service -Name $name -ErrorAction SilentlyContinue } catch { }
            }
        }
        Write-FixLog -Action 'Repair Windows Update' -Target $target -Status Failed -Message $_.Exception.Message | Out-Null
        return $false
    }
}

function Invoke-DriverUpdate {
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
    param()
    if (-not (Test-AdministratorForAction 'Update device drivers')) { return $false }
    if (-not $PSCmdlet.ShouldProcess('Windows Update driver category', 'Search for and install applicable Microsoft/OEM-published driver updates')) { return $false }
    try {
        if (Get-Module -ListAvailable -Name PSWindowsUpdate -ErrorAction SilentlyContinue) {
            Import-Module PSWindowsUpdate -ErrorAction Stop
            $updates = @(Get-WindowsUpdate -MicrosoftUpdate -Category 'Drivers' -Install -AcceptAll -IgnoreReboot -ErrorAction Stop)
            Write-FixLog -Action 'Update device drivers' -Target 'PSWindowsUpdate driver category' -Status Succeeded -After "$($updates.Count) result record(s)" -Reversible $false -Message 'A reboot may be required. Use Device Manager Roll Back Driver or a restore point if a new driver causes a regression.' | Out-Null
        } else {
            $uso = Join-Path $env:SystemRoot 'System32\UsoClient.exe'
            if (-not (Test-Path -LiteralPath $uso)) { throw 'Neither PSWindowsUpdate nor UsoClient is available.' }
            Start-Process -FilePath $uso -ArgumentList 'StartInteractiveScan' -ErrorAction Stop
            Write-FixLog -Action 'Update device drivers' -Target 'Windows Update' -Status Succeeded -After 'Interactive scan requested' -Reversible $false -Message 'Without PSWindowsUpdate, Windows Update controls discovery and installation. Review Optional updates for driver packages.' | Out-Null
        }
        return $true
    } catch {
        Write-FixLog -Action 'Update device drivers' -Target 'Windows Update' -Status Failed -Message $_.Exception.Message | Out-Null
        return $false
    }
}

function Restart-CloudflareWarp {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    if (-not (Test-AdministratorForAction 'Restart Cloudflare WARP service')) { return $false }
    try {
        $service = Get-CimInstance Win32_Service -ErrorAction Stop |
            Where-Object { $_.Name -match '(?i)warp|cloudflare' -or $_.DisplayName -match '(?i)Cloudflare WARP' } |
            Select-Object -First 1
        if (-not $service) { throw 'No Cloudflare WARP service was found.' }
        if (-not $PSCmdlet.ShouldProcess($service.Name, 'Restart Cloudflare WARP cleanly')) { return $false }
        if ($service.State -eq 'Running') {
            Restart-Service -Name $service.Name -Force -ErrorAction Stop
        } else {
            if ($service.StartMode -eq 'Disabled') { throw 'The WARP service is Disabled; this tool will not change its startup type.' }
            Start-Service -Name $service.Name -ErrorAction Stop
        }
        Write-FixLog -Action 'Restart Cloudflare WARP service' -Target $service.Name -Status Succeeded -Before $service.State -After 'Running' -Reversible $false | Out-Null
        return $true
    } catch {
        Write-FixLog -Action 'Restart Cloudflare WARP service' -Target 'Cloudflare WARP' -Status Failed -Message $_.Exception.Message | Out-Null
        return $false
    }
}

function Invoke-SelectedProcessTermination {
    param($ProcessRecord)
    if ($WhatIfPreference) { Write-FixLog -Action 'Terminate process' -Target ([string](Get-SafeProperty $ProcessRecord 'Name' 'Unknown')) -Status Planned -Message 'WhatIf: process was not terminated.' | Out-Null; return $false }
    $protected = @('idle','system','registry','smss','csrss','wininit','services','lsass','winlogon','fontdrvhost','dwm')
    if (-not $ProcessRecord -or $protected -contains ([string]$ProcessRecord.Name).ToLowerInvariant() -or [int]$ProcessRecord.PID -le 4) {
        Write-FixLog -Action 'Terminate process' -Target ([string](Get-SafeProperty $ProcessRecord 'Name' 'Unknown')) -Status Skipped -Message 'The target is protected or invalid.' | Out-Null
        return $false
    }
    $approved = $Force
    if (-not $approved) {
        $reply = Read-Host "Type STOP to terminate $($ProcessRecord.Name) PID $($ProcessRecord.PID); unsaved work may be lost"
        $approved = ($reply -ceq 'STOP')
    }
    if (-not $approved) {
        Write-FixLog -Action 'Terminate process' -Target "$($ProcessRecord.Name) PID $($ProcessRecord.PID)" -Status Skipped -Message 'User did not confirm STOP.' | Out-Null
        return $false
    }
    try {
        Stop-Process -Id ([int]$ProcessRecord.PID) -Force -ErrorAction Stop
        Write-FixLog -Action 'Terminate process' -Target "$($ProcessRecord.Name) PID $($ProcessRecord.PID)" -Status Succeeded -Before "CPU $($ProcessRecord.CPUPercent)%; RAM $($ProcessRecord.WorkingSetMB) MB; responding $($ProcessRecord.Responding)" -After 'Stopped' -Reversible $false -Message 'Process termination cannot be rolled back.' | Out-Null
        return $true
    } catch {
        Write-FixLog -Action 'Terminate process' -Target "$($ProcessRecord.Name) PID $($ProcessRecord.PID)" -Status Failed -Message $_.Exception.Message | Out-Null
        return $false
    }
}

function Invoke-HighResourceProcessRemediation {
    if (-not $AllowProcessTermination) { return @() }
    $processes = @()
    if ($script:LastResult -and $script:LastResult.PSObject.Properties['Processes']) {
        $processes = @($script:LastResult.Processes)
    }
    if ($processes.Count -eq 0) { $processes = @(Get-ProcessPerformanceSample -Seconds $SampleSeconds) }
    $eligibleNames = @('code','code-insiders','msedge','chrome','firefox','brave','emulator','qemu-system-x86_64','qemu-system-aarch64','node','python','pythonw','java','javaw')
    $targets = @($processes | Where-Object {
        $eligibleNames -contains ([string]$_.Name).ToLowerInvariant() -and
        -not $_.Responding -and
        ($_.CPUPercent -ge 10 -or $_.WorkingSetMB -ge 1024)
    })
    $stopped = @()
    foreach ($target in $targets) {
        if (Invoke-SelectedProcessTermination $target) { $stopped += $target }
    }
    if ($targets.Count -eq 0) {
        Write-FixLog -Action 'Terminate unresponsive high-resource processes' -Target 'Known development/application processes' -Status Skipped -Message 'No process met all safeguards: known non-system name, unresponsive state, and resource threshold.' | Out-Null
    }
    return $stopped
}

function Request-ControlledRestart {
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
    param(
        [ValidateRange(48,8760)][int]$ThresholdHours,
        [ValidateRange(1,1440)][int]$DelayMinutes
    )
    if (-not (Test-AdministratorForAction 'Schedule controlled Windows restart')) { return $false }
    $snapshot = Get-SystemSnapshot
    if ($snapshot.UptimeHours -lt $ThresholdHours) {
        Write-FixLog -Action 'Schedule controlled Windows restart' -Target 'Local computer' -Status Skipped -Before "$($snapshot.UptimeHours) uptime hours" -Message "Threshold is $ThresholdHours hours." | Out-Null
        return $false
    }
    if (-not $PSCmdlet.ShouldProcess('Local computer', "Schedule restart in $DelayMinutes minutes because uptime is $($snapshot.UptimeHours) hours")) { return $false }
    try {
        $seconds = $DelayMinutes * 60
        & shutdown.exe /r /t $seconds /d p:0:0 /c "System Diagnostics scheduled restart after $($snapshot.UptimeHours) hours uptime. Run shutdown /a to cancel." | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "shutdown.exe exited with code $LASTEXITCODE." }
        Add-RollbackRecord -Type 'ScheduledRestart' -Target 'Local computer' -OriginalValue 'No script-scheduled restart' -AppliedValue "$DelayMinutes minute delay"
        Write-FixLog -Action 'Schedule controlled Windows restart' -Target 'Local computer' -Status Succeeded -Before "$($snapshot.UptimeHours) uptime hours" -After "Restart in $DelayMinutes minutes" -Reversible $true -Message 'Run shutdown.exe /a before the timer expires to cancel.' | Out-Null
        return $true
    } catch {
        Write-FixLog -Action 'Schedule controlled Windows restart' -Target 'Local computer' -Status Failed -Message $_.Exception.Message | Out-Null
        return $false
    }
}

function Get-PerformanceComparison {
    param($Before, $After)
    if (-not $Before -or -not $After) { return @() }
    $definitions = @(
        @{Name='CPU utilization'; Property='CpuPercent'; Unit='%'; LowerIsBetter=$true},
        @{Name='Memory utilization'; Property='MemoryPercent'; Unit='%'; LowerIsBetter=$true},
        @{Name='Available memory'; Property='AvailableMemoryGB'; Unit='GB'; LowerIsBetter=$false},
        @{Name='Commit utilization'; Property='CommitPercent'; Unit='%'; LowerIsBetter=$true},
        @{Name='Disk active time'; Property='DiskBusyPercent'; Unit='%'; LowerIsBetter=$true}
    )
    $rows = @()
    foreach ($definition in $definitions) {
        $beforeValue = Get-SafeProperty $Before $definition.Property $null
        $afterValue = Get-SafeProperty $After $definition.Property $null
        if ($null -eq $beforeValue -or $null -eq $afterValue) { continue }
        $delta = [math]::Round([double]$afterValue - [double]$beforeValue,2)
        $improved = if ($definition.LowerIsBetter) { $delta -lt 0 } else { $delta -gt 0 }
        $rows += [pscustomobject]@{
            Metric=$definition.Name; Before=$beforeValue; After=$afterValue; Delta=$delta
            Unit=$definition.Unit; Improved=$improved
            Note='Short samples are directional evidence, not a performance guarantee.'
        }
    }
    return $rows
}

function Invoke-ConservativeFixes {
    param([switch]$UseDefaultProfile)
    Write-Title 'GUARDED REMEDIATION'
    $applyDefaultProfile = ($AutoFix -or $UseDefaultProfile)
    $script:BaselineSnapshot = Get-SystemSnapshot
    $needsAdminChange = $OptimizeDefender -or $DisableDefenderTemporarily -or $OptimizeDisks -or
        $OptimizePower -or $RestartStoppedServices -or $RepairWindowsUpdate -or $RepairRegistry -or
        $UpdateDrivers -or $AutoRestartIfUptime -or $applyDefaultProfile
    if (($CreateRestorePoint -or $needsAdminChange) -and $script:IsAdmin) {
        $null = New-DiagnosticsRestorePoint
    }
    if ($applyDefaultProfile -or $CleanTemporaryFiles) {
        $null = Invoke-TemporaryFileCleanup -MinimumAgeDays 7
        $null = Invoke-DnsCacheCleanup
    }
    if ($applyDefaultProfile -or $RestartStoppedServices) {
        $null = Invoke-SafeServiceRecovery -IncludeUpdateServices:$RepairWindowsUpdate
    }
    if ($OptimizeDefender -or $ProjectPath.Count -gt 0 -or $TrustedProcessPath.Count -gt 0) {
        $null = Invoke-DefenderOptimization
    }
    if ($DisableDefenderTemporarily) {
        if ($Force) {
            $null = Suspend-DefenderRealtimeTemporarily -Minutes $DefenderRealtimePauseMinutes -Confirm:$false
        } else {
            $null = Suspend-DefenderRealtimeTemporarily -Minutes $DefenderRealtimePauseMinutes
        }
    }
    if ($OptimizePower) { $null = Invoke-PowerOptimization }
    if ($OptimizeDisks) { $null = Invoke-StorageOptimization }
    if ($RepairWindowsUpdate) {
        if ($Force) { $null = Invoke-WindowsUpdateRepair -Confirm:$false }
        else { $null = Invoke-WindowsUpdateRepair }
    }
    if ($RepairRegistry) {
        if ($Force) { $null = Invoke-ScopedRegistryRepair -Confirm:$false }
        else { $null = Invoke-ScopedRegistryRepair }
    }
    if ($UpdateDrivers) {
        if ($Force) { $null = Invoke-DriverUpdate -Confirm:$false }
        else { $null = Invoke-DriverUpdate }
    }
    if ($AllowProcessTermination) { $null = Invoke-HighResourceProcessRemediation }
    if ($AutoRestartIfUptime) {
        if ($Force) {
            $null = Request-ControlledRestart -ThresholdHours $RestartUptimeHours -DelayMinutes $RestartDelayMinutes -Confirm:$false
        } else {
            $null = Request-ControlledRestart -ThresholdHours $RestartUptimeHours -DelayMinutes $RestartDelayMinutes
        }
    }
    Start-Sleep -Seconds 1
    $script:PostFixSnapshot = Get-SystemSnapshot
    $comparison = @(Get-PerformanceComparison -Before $script:BaselineSnapshot -After $script:PostFixSnapshot)
    $null = Save-RollbackManifest
    if ($script:LastResult) {
        $script:LastResult | Add-Member -NotePropertyName Fixes -NotePropertyValue $script:FixLog.ToArray() -Force
        $script:LastResult | Add-Member -NotePropertyName BeforeFix -NotePropertyValue $script:BaselineSnapshot -Force
        $script:LastResult | Add-Member -NotePropertyName AfterFix -NotePropertyValue $script:PostFixSnapshot -Force
        $script:LastResult | Add-Member -NotePropertyName PerformanceComparison -NotePropertyValue $comparison -Force
    }
    Write-Title 'REMEDIATION RESULT'
    $successful = @($script:FixLog | Where-Object Status -eq 'Succeeded').Count
    $failed = @($script:FixLog | Where-Object Status -eq 'Failed').Count
    $skipped = @($script:FixLog | Where-Object Status -in @('Skipped','Warning')).Count
    Write-Host "Succeeded: $successful | Failed: $failed | Skipped/warnings: $skipped"
    if ($comparison.Count) { $comparison | Format-Table Metric,Before,After,Delta,Unit,Improved -AutoSize | Out-Host }
    Write-Status 'Before/after values are short snapshots; verify sustained improvement under the same workload.' Info
    return [pscustomobject]@{Fixes=$script:FixLog.ToArray(); Before=$script:BaselineSnapshot; After=$script:PostFixSnapshot; Comparison=$comparison}
}

function Invoke-SystemRollback {
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
    param()
    if (-not (Test-AdministratorForAction 'Rollback System Diagnostics changes')) { return }
    $path = Join-Path (Get-DiagnosticsReportDirectory) 'system_diagnostic_rollback.json'
    if (-not (Test-Path -LiteralPath $path)) {
        Write-Status "Rollback manifest was not found: $path" Warning
        return
    }
    try {
        $manifest = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json
        $records = @($manifest.Records)
        [array]::Reverse($records)
        foreach ($record in $records) {
            if (-not $PSCmdlet.ShouldProcess($record.Target, "Rollback $($record.Type)")) { continue }
            try {
                switch ([string]$record.Type) {
                    'DefenderExclusionPath' {
                        Remove-MpPreference -ExclusionPath ([string]$record.Target) -ErrorAction Stop
                    }
                    'DefenderExclusionProcess' {
                        Remove-MpPreference -ExclusionProcess ([string]$record.Target) -ErrorAction Stop
                    }
                    'RemovedDefenderExclusionPath' {
                        Add-MpPreference -ExclusionPath ([string]$record.Target) -ErrorAction Stop
                    }
                    'RemovedDefenderExclusionProcess' {
                        Add-MpPreference -ExclusionProcess ([string]$record.Target) -ErrorAction Stop
                    }
                    'DefenderPreferences' {
                        $original = $record.OriginalValue
                        $parameters = @{ErrorAction='Stop'}
                        if ($null -ne $original.ScanScheduleDay) { $parameters.ScanScheduleDay = $original.ScanScheduleDay }
                        if ($null -ne $original.ScanScheduleTime) { $parameters.ScanScheduleTime = $original.ScanScheduleTime }
                        if ($null -ne $original.ScanAvgCPULoadFactor) { $parameters.ScanAvgCPULoadFactor = $original.ScanAvgCPULoadFactor }
                        if ($null -ne $original.ScanOnlyIfIdleEnabled) { $parameters.ScanOnlyIfIdleEnabled = [bool]$original.ScanOnlyIfIdleEnabled }
                        Set-MpPreference @parameters
                    }
                    'DefenderRealtime' {
                        Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
                    }
                    'PowerPlan' {
                        & powercfg.exe /SetActive ([string]$record.OriginalValue) | Out-Null
                        if ($LASTEXITCODE -ne 0) { throw "powercfg exited with code $LASTEXITCODE." }
                    }
                    'ProcessPriority' {
                        $parts = ([string]$record.Target) -split '\|'
                        if ($parts.Count -lt 2) { throw 'The recorded process identifier is invalid.' }
                        $process = Get-Process -Id ([int]$parts[1]) -ErrorAction Stop
                        if ($process.ProcessName -ne $parts[0]) { throw 'PID was reused by a different process; priority was not changed.' }
                        $process.PriorityClass = [Diagnostics.ProcessPriorityClass]([string]$record.OriginalValue)
                    }
                    'ServiceStartup' {
                        $startup = [string]$record.OriginalValue
                        if ($startup -eq 'Auto') { $startup = 'Automatic' }
                        Set-Service -Name ([string]$record.Target) -StartupType $startup -ErrorAction Stop
                    }
                    'RegistryValue' {
                        $parts = ([string]$record.Target) -split '\|',2
                        if ($parts.Count -ne 2) { throw 'The recorded registry target is invalid.' }
                        if ([string]::IsNullOrEmpty([string]$record.OriginalValue)) {
                            Remove-ItemProperty -LiteralPath $parts[0] -Name $parts[1] -ErrorAction SilentlyContinue
                        } else {
                            Set-ItemProperty -LiteralPath $parts[0] -Name $parts[1] -Value $record.OriginalValue -ErrorAction Stop
                        }
                    }
                    'ScheduledTask' {
                        $currentTask = Get-ScheduledTask -TaskName ([string]$record.Target) -ErrorAction SilentlyContinue |
                            Where-Object { $_.TaskName -eq [string]$record.Target } | Select-Object -First 1
                        if ($currentTask) {
                            Unregister-ScheduledTask -TaskName ([string]$record.Target) -Confirm:$false -ErrorAction Stop
                        }
                        $originalXml = [string]$record.OriginalValue
                        if ($originalXml.TrimStart().StartsWith('<')) {
                            Register-ScheduledTask -TaskName ([string]$record.Target) -Xml $originalXml -Force -ErrorAction Stop | Out-Null
                        }
                    }
                    'ScheduledRestart' {
                        & shutdown.exe /a | Out-Null
                        if ($LASTEXITCODE -ne 0) { throw 'There may be no pending restart timer to abort.' }
                    }
                    'WindowsUpdateCache' {
                        $current = [string]$record.Target
                        $storedState = $record.OriginalValue
                        $backup = if ($storedState -is [string]) { [string]$storedState } else { [string](Get-SafeProperty $storedState 'BackupPath' '') }
                        $serviceStates = if ($storedState -is [string]) { $null } else { Get-SafeProperty $storedState 'ServiceStates' $null }
                        if (-not (Test-Path -LiteralPath $backup)) { throw "Preserved cache '$backup' no longer exists." }
                        $updateServices = @('bits','wuauserv','usosvc','cryptsvc')
                        Stop-Service -Name $updateServices -Force -ErrorAction SilentlyContinue
                        try {
                            if (Test-Path -LiteralPath $current) {
                                $newCacheBackup = "$current.PostRepair.$((Get-Date).ToString('yyyyMMdd_HHmmss'))"
                                Move-Item -LiteralPath $current -Destination $newCacheBackup -ErrorAction Stop
                            }
                            Move-Item -LiteralPath $backup -Destination $current -ErrorAction Stop
                        } finally {
                            foreach ($serviceName in $updateServices) {
                                $wasRunning = if ($serviceStates -and $serviceStates.PSObject.Properties[$serviceName]) {
                                    [string]$serviceStates.PSObject.Properties[$serviceName].Value -eq 'Running'
                                } else {
                                    $serviceName -eq 'cryptsvc'
                                }
                                if ($wasRunning) { Start-Service -Name $serviceName -ErrorAction SilentlyContinue }
                            }
                        }
                    }
                    'SystemRestorePoint' {
                        Write-FixLog -Action 'Rollback system restore point' -Target $record.Target -Status Skipped -Message 'Use the Windows System Restore UI to apply the recorded checkpoint.' | Out-Null
                        continue
                    }
                    default {
                        Write-FixLog -Action "Rollback $($record.Type)" -Target $record.Target -Status Skipped -Message 'No automatic rollback handler is defined.' | Out-Null
                        continue
                    }
                }
                Write-FixLog -Action "Rollback $($record.Type)" -Target $record.Target -Status RolledBack -Before $record.AppliedValue -After $record.OriginalValue | Out-Null
            } catch {
                Write-FixLog -Action "Rollback $($record.Type)" -Target $record.Target -Status Failed -Message $_.Exception.Message | Out-Null
            }
        }
    } catch {
        Write-Status "Rollback failed: $($_.Exception.Message)" Error
    }
}

function Show-ExtendedDiagnostics {
    param($Result)
    if (-not $Result -or -not $Result.PSObject.Properties['Extended']) { return }
    $extended = $Result.Extended
    Write-Title 'EXTENDED DIAGNOSTIC SUMMARY'
    if ($extended.Memory) {
        Write-Host ("Memory: available {0} MB | committed {1}% | paging {2}/s | nonpaged pool {3} MB | compression {4} MB" -f
            $extended.Memory.AvailableMB, $extended.Memory.CommittedPercent,
            $extended.Memory.PagesPerSecond, $extended.Memory.PoolNonpagedMB,
            $(if ($null -ne $extended.Memory.MemoryCompressionMB) { $extended.Memory.MemoryCompressionMB } else { 'N/A' }))
    }
    if ($extended.Disk -and $extended.Disk.Performance.Count) {
        $extended.Disk.Performance | Format-Table Name,ActivePercent,QueueLength,ReadLatencyMs,WriteLatencyMs,ReadMBps,WriteMBps -AutoSize | Out-Host
    }
    if ($extended.CpuKernel) {
        $k = $extended.CpuKernel
        Write-Host ("Kernel CPU: privileged {0}% | interrupt {1}% | DPC {2}% | queue {3}" -f
            $k.PrivilegedPct, $k.InterruptPct, $k.DpcPct, $k.QueueLength)
    }
    if ($extended.CpuPattern) {
        $p = $extended.CpuPattern
        Write-Host ("CPU time series: average {0}% | maximum {1}% | interrupt max {2}% | DPC max {3}%" -f
            $p.AverageCPU, $p.MaximumCPU, $p.MaximumInterrupt, $p.MaximumDPC)
        $kind = if ($p.Pattern.Detected) { 'Warning' } else { 'Good' }
        Write-Status $p.Pattern.Explanation $kind
        if ($p.Pattern.RepeatingProcess) { Write-Host "Repeating top process candidate: $($p.Pattern.RepeatingProcess)" }
    }
    if ($extended.Applications -and $extended.Applications.Groups.Count) {
        Write-Title 'KNOWN APPLICATION GROUPS'
        $extended.Applications.Groups |
            Select-Object Group,Count,TotalCPUPercent,TotalMemoryMB,TotalReadMBps,TotalWriteMBps |
            Format-Table -AutoSize | Out-Host
    }
    if ($ExpertMode) {
        Write-Title 'EXPERT DETAILS'
        if ($extended.Drivers.ProblemDevices.Count) {
            Write-Color 'Problem devices' Yellow
            $extended.Drivers.ProblemDevices | Format-Table Name,Class,ErrorCode,Status,Manufacturer -AutoSize | Out-Host
        }
        if ($extended.Drivers.UnsignedDrivers.Count) {
            Write-Color 'Unsigned driver records' Yellow
            $extended.Drivers.UnsignedDrivers | Format-Table DeviceName,DriverProvider,DriverVersion,InfName -AutoSize | Out-Host
        }
        if ($extended.WindowsUpdate.RecentFailures.Count) {
            Write-Color 'Recent Windows Update failures' Yellow
            $extended.WindowsUpdate.RecentFailures | Format-Table Time,Id,Message -Wrap -AutoSize | Out-Host
        }
        if ($extended.ScheduledTasks.FrequentTasks.Count) {
            Write-Color 'Frequent scheduled tasks' Cyan
            $extended.ScheduledTasks.FrequentTasks |
                Format-Table TaskPath,TaskName,State,MinimumIntervalMinutes,LastTaskResult -AutoSize | Out-Host
        }
    }
}

function Invoke-ComprehensiveScan {
    param([switch]$Advanced)
    $stopwatch = [Diagnostics.Stopwatch]::StartNew()
    $result = Invoke-Diagnosis -Full
    $extended = Get-ExtendedDiagnostics -Processes @($result.Processes) -Services @($result.Services) -IncludeCpuPattern:$Advanced
    $findings = @($result.Findings)
    $findings += @(Get-ExtendedDiagnosticFindings -Extended $extended -System $result.System)
    $findings += @(Get-CpuKernelFindings -Breakdown $extended.CpuKernel)
    if ($extended.CpuPattern) {
        if ($extended.CpuPattern.Pattern.Detected) {
            $processText = if ($extended.CpuPattern.Pattern.RepeatingProcess) { " The recurring top-process candidate is $($extended.CpuPattern.Pattern.RepeatingProcess)." } else { '' }
            $findings += New-Finding Warning CPU "$($extended.CpuPattern.Pattern.Explanation)$processText" 'Correlate the period with Task Scheduler, Defender scans, update activity, application timers, and the process time series before changing configuration.'
        }
        if ($null -ne $extended.CpuPattern.AverageCPU -and $extended.CpuPattern.AverageCPU -ge $script:Config.CpuWarningPercent) {
            $findings += New-Finding Warning CPU "Average CPU remained $($extended.CpuPattern.AverageCPU)% during the advanced window (maximum $($extended.CpuPattern.MaximumCPU)%)." 'Use the repeating top process plus WPR sampled CPU stacks to distinguish application work from kernel/driver work.'
        }
        if ($null -ne $extended.CpuPattern.MaximumInterrupt -and $extended.CpuPattern.MaximumInterrupt -ge 10) {
            $findings += New-Finding Warning Drivers "Interrupt time peaked at $($extended.CpuPattern.MaximumInterrupt)% during the advanced sample." 'Disconnect nonessential USB devices one at a time and update chipset, storage, network, audio, and GPU drivers from Windows Update or the OEM.'
        }
        if ($null -ne $extended.CpuPattern.MaximumDPC -and $extended.CpuPattern.MaximumDPC -ge 10) {
            $findings += New-Finding Warning Drivers "DPC time peaked at $($extended.CpuPattern.MaximumDPC)% during the advanced sample." 'Capture a WPR CPU/DPC/ISR trace and use Windows Performance Analyzer to attribute the responsible module before replacing a driver.'
        }
    }
    $result.Mode = if ($Advanced) { 'Advanced' } else { 'Full' }
    $result.SchemaVersion = '2.0'
    $result.Findings = @($findings | Sort-Object @{Expression={ Get-SeverityRank $_.Severity }})
    $result.Health = Get-HealthLabel $result.Findings
    $result | Add-Member -NotePropertyName ToolVersion -NotePropertyValue $script:ToolVersion -Force
    $result | Add-Member -NotePropertyName RunId -NotePropertyValue $script:RunId -Force
    $result | Add-Member -NotePropertyName WindowsVersion -NotePropertyValue (Get-WindowsVersionDetails) -Force
    $result | Add-Member -NotePropertyName Extended -NotePropertyValue $extended -Force
    $result | Add-Member -NotePropertyName CpuKernel -NotePropertyValue $extended.CpuKernel -Force
    $result | Add-Member -NotePropertyName CpuPatterns -NotePropertyValue $extended.CpuPattern -Force
    $result | Add-Member -NotePropertyName Recommendations -NotePropertyValue (Get-RecommendationPlan $result.Findings) -Force
    $rootCauseCandidates = @($result.Findings | Group-Object Area | Sort-Object Count -Descending | ForEach-Object {
        [pscustomobject]@{
            Area=$_.Name; FindingCount=$_.Count
            HighestSeverity=(@($_.Group | Sort-Object @{Expression={ Get-SeverityRank $_.Severity }} | Select-Object -First 1)[0].Severity)
            Evidence=@($_.Group | Select-Object -First 3 -ExpandProperty Evidence)
        }
    })
    $result | Add-Member -NotePropertyName Analysis -NotePropertyValue ([pscustomobject]@{
        RootCauseCandidates=$rootCauseCandidates
        ProcessRelationships=@($result.Processes | Where-Object { $_.ParentPID -gt 0 } | Select-Object Name,PID,ParentName,ParentPID,SameNameCount,HostedServices)
        RecurringProblems=@($result.Findings | Where-Object { $_.Area -in @('Reliability','Scheduled Tasks','Windows Update','Drivers') })
        ImpactPriority=@($result.Findings | Group-Object Severity | ForEach-Object { [pscustomobject]@{Severity=$_.Name;Count=$_.Count} })
    }) -Force
    $result | Add-Member -NotePropertyName PrivacyMode -NotePropertyValue (-not $IncludeSensitiveData) -Force
    $result | Add-Member -NotePropertyName Fixes -NotePropertyValue $script:FixLog.ToArray() -Force
    $stopwatch.Stop()
    $result | Add-Member -NotePropertyName DurationSeconds -NotePropertyValue ([math]::Round($stopwatch.Elapsed.TotalSeconds,1)) -Force
    $script:LastResult = $result
    Show-VerdictCard -Scope $(if ($Advanced) { 'ADVANCED' } else { 'FULL' }) -Findings $result.Findings -DurationMs $stopwatch.ElapsedMilliseconds
    Show-TopActions -Findings $result.Findings -Count 5
    Show-ExtendedDiagnostics $result
    return $result
}

function Get-GrowthCandidates {
    param($History)
    $growth = @()
    foreach ($id in @($History.Keys)) {
        # Windows PowerShell 5.1 can throw "Argument types do not match" when a
        # generic List[object] is wrapped directly in @(...). Materialize a real
        # object array before indexing it.
        [object[]]$samples = $History[$id].ToArray()
        if ($samples.Count -lt 3) { continue }
        $first = $samples[0]
        $last = $samples[$samples.Count - 1]
        $durationMinutes = [math]::Max(0.0167, ($last.Time - $first.Time).TotalMinutes)
        $memoryGrowth = [double]$last.MemoryMB - [double]$first.MemoryMB
        $privateGrowth = [double]$last.PrivateMB - [double]$first.PrivateMB
        $handleGrowth = [int]$last.Handles - [int]$first.Handles
        $nonDecreasing = 0
        for ($i = 1; $i -lt $samples.Count; $i++) {
            if ([double]$samples[$i].PrivateMB -ge [double]$samples[$i-1].PrivateMB) { $nonDecreasing++ }
        }
        $monotonicRatio = [math]::Round($nonDecreasing / [math]::Max(1,$samples.Count-1),2)
        if (($privateGrowth -ge 100 -and $monotonicRatio -ge 0.7) -or $handleGrowth -ge 500) {
            $growth += [pscustomobject]@{
                Name            = $last.Name
                PID             = [int]$id
                MemoryGrowthMB  = [math]::Round($memoryGrowth,1)
                PrivateGrowthMB = [math]::Round($privateGrowth,1)
                HandleGrowth    = $handleGrowth
                PrivateMBPerMin = [math]::Round($privateGrowth / $durationMinutes,1)
                MonotonicRatio  = $monotonicRatio
                Samples         = $samples.Count
                Confidence      = if ($samples.Count -ge 10 -and $monotonicRatio -ge 0.85) { 'Medium' } else { 'Low' }
            }
        }
    }
    return @($growth | Sort-Object PrivateGrowthMB -Descending)
}

function Invoke-LiveMonitor {
    param(
        [int]$DurationSeconds = 0,
        [int]$SampleIntervalSeconds = 0,
        [switch]$NonInteractive
    )
    Write-Title 'LIVE PERFORMANCE MONITOR'
    if ($DurationSeconds -le 0) {
        if ($NonInteractive) { $DurationSeconds = $MonitorDurationSeconds }
        else {
            $durationText = Read-Host "Duration in seconds (10-86400, default $MonitorDurationSeconds)"
            $parsed = 0
            if (-not [string]::IsNullOrWhiteSpace($durationText) -and [int]::TryParse($durationText,[ref]$parsed)) {
                $DurationSeconds = [math]::Min(86400,[math]::Max(10,$parsed))
            } else { $DurationSeconds = $MonitorDurationSeconds }
        }
    }
    if ($SampleIntervalSeconds -le 0) { $SampleIntervalSeconds = $Interval }
    $SampleIntervalSeconds = [math]::Min(300,[math]::Max(1,$SampleIntervalSeconds))
    $history = @{}
    $samples = New-Object System.Collections.Generic.List[object]
    $lastProcesses = @()
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Write-Host 'Time       CPU%  RAM%  Disk%  IRQ%  DPC%  Queue  Top process'
    while ($clock.Elapsed.TotalSeconds -lt $DurationSeconds) {
        $fast = Get-FastPerformanceSample
        $processSampleSeconds = [math]::Min(30,[math]::Max(1,$SampleIntervalSeconds))
        $lastProcesses = @(Get-ProcessPerformanceSample -Seconds $processSampleSeconds)
        $topCpu = $lastProcesses | Sort-Object CPUPercent -Descending | Select-Object -First 1
        $system = Get-SystemSnapshot
        $sample = [pscustomobject]@{
            Time=$fast.Time; CpuPercent=$fast.CpuPercent; MemoryPercent=$system.MemoryPercent
            DiskActivePercent=$fast.DiskActivePercent; InterruptPercent=$fast.InterruptPercent
            DpcPercent=$fast.DpcPercent; QueueLength=$fast.QueueLength; TopProcess=$topCpu
        }
        $samples.Add($sample)
        $topName = if ($topCpu) { "$($topCpu.Name) [$($topCpu.PID)] $($topCpu.CPUPercent)%" } else { 'N/A' }
        Write-Host ("{0}  {1,4}  {2,4}  {3,5}  {4,4}  {5,4}  {6,5}  {7}" -f
            (Get-Date -Format 'HH:mm:ss'), $fast.CpuPercent, $system.MemoryPercent,
            $(if ($null -ne $fast.DiskActivePercent) { $fast.DiskActivePercent } else { 'N/A' }),
            $(if ($null -ne $fast.InterruptPercent) { $fast.InterruptPercent } else { 'N/A' }),
            $(if ($null -ne $fast.DpcPercent) { $fast.DpcPercent } else { 'N/A' }),
            $(if ($null -ne $fast.QueueLength) { $fast.QueueLength } else { 'N/A' }), $topName)
        foreach ($process in $lastProcesses) {
            if (-not $history.ContainsKey([int]$process.PID)) { $history[[int]$process.PID] = New-Object System.Collections.Generic.List[object] }
            $history[[int]$process.PID].Add([pscustomobject]@{
                Time=Get-Date; Name=$process.Name; MemoryMB=$process.WorkingSetMB
                PrivateMB=$process.PrivateMB; Handles=$process.Handles; CPUPercent=$process.CPUPercent
            })
        }
        $percent = [math]::Min(100,[math]::Round(($clock.Elapsed.TotalSeconds / $DurationSeconds) * 100))
        Write-Progress -Activity 'Real-time system monitoring' -Status "$([math]::Round($clock.Elapsed.TotalSeconds)) of $DurationSeconds seconds" -PercentComplete $percent
    }
    $clock.Stop()
    Write-Progress -Activity 'Real-time system monitoring' -Completed
    $growth = @(Get-GrowthCandidates -History $history)
    [object[]]$sampleArray = $samples.ToArray()
    $pattern = Find-CyclicCpuPattern -Samples $sampleArray -SampleIntervalSeconds $SampleIntervalSeconds
    $findings = New-Object System.Collections.Generic.List[object]
    foreach ($candidate in $growth) {
        $findings.Add((New-Finding Warning Memory "$($candidate.Name) PID $($candidate.PID) private memory grew $($candidate.PrivateGrowthMB) MB and handles grew $($candidate.HandleGrowth) across $($candidate.Samples) samples (confidence: $($candidate.Confidence))." 'This is a leak candidate, not proof. Repeat during a stable workload for longer, then update/restart the application or capture a heap trace.'))
    }
    if ($pattern.Detected) {
        $findings.Add((New-Finding Warning CPU $pattern.Explanation 'Match the detected period to scheduled tasks, scans, application timers, and the recurring top process.'))
    }
    $cpuValues = @($sampleArray | Where-Object { $null -ne $_.CpuPercent } | ForEach-Object CpuPercent)
    if ($cpuValues.Count -and ($cpuValues | Measure-Object -Average).Average -ge $script:Config.CpuWarningPercent) {
        $findings.Add((New-Finding Warning CPU "Average monitored CPU was $([math]::Round(($cpuValues | Measure-Object -Average).Average,1))%." 'Inspect the per-sample top process and kernel DPC/interrupt columns; use WPR if user processes do not explain the total.'))
    }
    if ($findings.Count -eq 0) { $findings.Add((New-Finding Info System 'No strong cyclic CPU or short-term memory/handle growth pattern was detected.' 'Repeat for a longer interval while reproducing the slowdown if it is intermittent.')) }
    $systemEnd = Get-SystemSnapshot
    $result = [pscustomobject]@{
        SchemaVersion='2.0'; ToolVersion=$script:ToolVersion; RunId=$script:RunId
        GeneratedAt=Get-Date; Mode='Monitor'; Health=(Get-HealthLabel $findings)
        System=$systemEnd; Findings=$findings.ToArray(); Processes=$lastProcesses
        TimeSeries=$sampleArray; MemoryGrowth=$growth; CpuPattern=$pattern
        Recommendations=(Get-RecommendationPlan $findings.ToArray())
        Events=@(); Startup=@(); Services=@(); HistoricalIncidents=@(); Network=$null
        PrivacyMode=(-not $IncludeSensitiveData); Fixes=$script:FixLog.ToArray()
        DurationSeconds=[math]::Round($clock.Elapsed.TotalSeconds,1)
    }
    $script:LastResult = $result
    Write-Title 'MONITOR ANALYSIS'
    if ($growth.Count) { $growth | Format-Table Name,PID,PrivateGrowthMB,HandleGrowth,PrivateMBPerMin,MonotonicRatio,Samples,Confidence -AutoSize | Out-Host }
    else { Write-Status 'No strong short-term memory/handle growth pattern was detected.' Good }
    Write-Status $pattern.Explanation $(if ($pattern.Detected) { 'Warning' } else { 'Good' })
    Show-VerdictCard -Scope 'MONITOR' -Findings $result.Findings -DurationMs $clock.ElapsedMilliseconds
    Show-TopActions -Findings $result.Findings
    return $result
}

function Invoke-KnownApplicationManager {
    while ($true) {
        Write-Title 'KNOWN APPLICATION PROCESS MANAGER'
        $processes = @(Get-ProcessPerformanceSample -Seconds ([math]::Min(2,$SampleSeconds)))
        $diagnostics = Get-KnownApplicationDiagnostics -Processes $processes
        if ($diagnostics.Groups.Count -eq 0) {
            Write-Status 'No VS Code, browser, Android/QEMU, development runtime, or Cloudflare WARP process was detected.' Info
            return
        }
        for ($i=0; $i -lt $diagnostics.Groups.Count; $i++) {
            $group = $diagnostics.Groups[$i]
            Write-Host ("{0}. {1,-24} {2,3} process(es)  CPU {3,6}%  RAM {4,9} MB" -f ($i+1),$group.Group,$group.Count,$group.TotalCPUPercent,$group.TotalMemoryMB)
        }
        Write-Host 'W. Restart Cloudflare WARP service cleanly'
        Write-Host 'R. Return'
        $choice = Read-Host 'Choose an application group'
        if ($choice -match '^[Rr]$') { return }
        if ($choice -match '^[Ww]$') {
            $null = Restart-CloudflareWarp
            $null = Read-Host 'Press Enter to continue'
            continue
        }
        $number = 0
        if (-not [int]::TryParse($choice,[ref]$number) -or $number -lt 1 -or $number -gt $diagnostics.Groups.Count) {
            Write-Status 'Invalid selection.' Warning
            continue
        }
        $selectedGroup = $diagnostics.Groups[$number-1]
        for ($i=0; $i -lt $selectedGroup.Processes.Count; $i++) {
            $process = $selectedGroup.Processes[$i]
            Write-Host ("{0}. {1,-25} PID {2,-7} {3,-13} CPU {4,6}% RAM {5,9} MB responding {6}" -f ($i+1),$process.Name,$process.PID,$process.Session,$process.CPUPercent,$process.WorkingSetMB,$process.Responding)
        }
        $processNumber = 0
        $processText = Read-Host 'Choose a process number, or press Enter to cancel'
        if ([string]::IsNullOrWhiteSpace($processText)) { continue }
        if (-not [int]::TryParse($processText,[ref]$processNumber) -or $processNumber -lt 1 -or $processNumber -gt $selectedGroup.Processes.Count) {
            Write-Status 'Invalid selection.' Warning
            continue
        }
        $selected = $selectedGroup.Processes[$processNumber-1]
        Write-Host '1. Set priority to BelowNormal until restart'
        Write-Host '2. Terminate this process (unsaved work may be lost)'
        Write-Host '3. Show identity/parent/command information'
        switch (Read-Host 'Select action') {
            '1' {
                try {
                    $runtime = Get-Process -Id $selected.PID -ErrorAction Stop
                    $before = [string]$runtime.PriorityClass
                    $runtime.PriorityClass = [Diagnostics.ProcessPriorityClass]::BelowNormal
                    Add-RollbackRecord -Type 'ProcessPriority' -Target "$($selected.Name)|$($selected.PID)" -OriginalValue $before -AppliedValue 'BelowNormal'
                    Write-FixLog -Action 'Lower process priority' -Target "$($selected.Name) PID $($selected.PID)" -Status Succeeded -Before $before -After 'BelowNormal' -Reversible $true | Out-Null
                    $null = Save-RollbackManifest
                } catch { Write-FixLog -Action 'Lower process priority' -Target "$($selected.Name) PID $($selected.PID)" -Status Failed -Message $_.Exception.Message | Out-Null }
            }
            '2' { $null = Invoke-SelectedProcessTermination $selected }
            '3' {
                $selected | Select-Object Name,PID,Application,Company,Session,SessionId,ExecutableFolder,Path,CommandLine,ParentName,ParentPID,HostedServices,CPUPercent,WorkingSetMB,PrivateMB,Handles,Threads | Format-List | Out-Host
            }
        }
        $null = Read-Host 'Press Enter to continue'
    }
}

function Show-DefenderManager {
    while ($true) {
        Write-Title 'MICROSOFT DEFENDER DIAGNOSTICS & OPTIMIZATION'
        $diagnostics = Get-DefenderDiagnostics
        if ($diagnostics.Status) { $diagnostics.Status | Format-List | Out-Host }
        if ($diagnostics.Preference) {
            Write-Host "Folder exclusions : $(@($diagnostics.Preference.ExclusionPath).Count)"
            Write-Host "Process exclusions: $(@($diagnostics.Preference.ExclusionProcess).Count)"
            if ($ExpertMode) {
                Write-Host 'Folder exclusions:'
                @($diagnostics.Preference.ExclusionPath) | ForEach-Object { Write-Host "  $_" }
                Write-Host 'Process exclusions:'
                @($diagnostics.Preference.ExclusionProcess) | ForEach-Object { Write-Host "  $_" }
            }
        }
        Write-Host '1. Optimize scan schedule and CPU limit'
        Write-Host '2. Add a validated project-folder exclusion'
        Write-Host '3. Add a signed executable exclusion'
        Write-Host '4. Temporarily pause real-time protection with automatic re-enable'
        Write-Host '5. Remove an existing exclusion'
        Write-Host 'R. Return'
        switch -Regex (Read-Host 'Select') {
            '^1$' { $null = Invoke-DefenderOptimization }
            '^2$' {
                $path = Read-Host 'Enter the exact trusted local project folder'
                if ($path) {
                    $script:ProjectPath = @($path)
                    $null = Invoke-DefenderOptimization
                }
            }
            '^3$' {
                $path = Read-Host 'Enter the exact trusted executable path'
                if ($path) {
                    $script:TrustedProcessPath = @($path)
                    $null = Invoke-DefenderOptimization
                }
            }
            '^4$' {
                $minutesText = Read-Host "Minutes (1-240, default $DefenderRealtimePauseMinutes)"
                $minutes = $DefenderRealtimePauseMinutes
                $parsed = 0
                if ([int]::TryParse($minutesText,[ref]$parsed) -and $parsed -ge 1 -and $parsed -le 240) { $minutes=$parsed }
                $null = Suspend-DefenderRealtimeTemporarily -Minutes $minutes
            }
            '^5$' {
                if (-not (Test-AdministratorForAction 'Remove Defender exclusion')) { continue }
                $all = @()
                foreach ($path in @($diagnostics.Preference.ExclusionPath)) { $all += [pscustomobject]@{Type='Path';Value=[string]$path} }
                foreach ($path in @($diagnostics.Preference.ExclusionProcess)) { $all += [pscustomobject]@{Type='Process';Value=[string]$path} }
                for ($i=0;$i -lt $all.Count;$i++) { Write-Host "$($i+1). [$($all[$i].Type)] $($all[$i].Value)" }
                $n=0; $pick=Read-Host 'Choose exclusion number, or press Enter to cancel'
                if ([int]::TryParse($pick,[ref]$n) -and $n -ge 1 -and $n -le $all.Count) {
                    $item=$all[$n-1]
                    if ((Read-Host "Type REMOVE to delete this $($item.Type) exclusion") -ceq 'REMOVE') {
                        try {
                            if ($item.Type -eq 'Path') { Remove-MpPreference -ExclusionPath $item.Value -ErrorAction Stop }
                            else { Remove-MpPreference -ExclusionProcess $item.Value -ErrorAction Stop }
                            Add-RollbackRecord -Type "RemovedDefenderExclusion$($item.Type)" -Target $item.Value -OriginalValue $true -AppliedValue $false
                            Write-FixLog -Action 'Remove Defender exclusion' -Target $item.Value -Status Succeeded -Before 'Excluded' -After 'Not excluded' -Reversible $true | Out-Null
                            $null=Save-RollbackManifest
                        } catch { Write-FixLog -Action 'Remove Defender exclusion' -Target $item.Value -Status Failed -Message $_.Exception.Message | Out-Null }
                    }
                }
            }
            '^[Rr]$' { return }
            default { Write-Status 'Invalid option.' Warning }
        }
        $null = Read-Host 'Press Enter to continue'
    }
}

function Show-WindowsUpdateManager {
    while ($true) {
        Write-Title 'WINDOWS UPDATE DIAGNOSTICS & REPAIR'
        $diagnostics = Get-WindowsUpdateDiagnostics
        $diagnostics.Services | Format-Table Name,State,StartMode,ProcessId,ExitCode -AutoSize | Out-Host
        Write-Host "Pending reboot: $($diagnostics.PendingReboot) | Possibly stuck: $($diagnostics.PossiblyStuck) | Failure events: $($diagnostics.RecentFailures.Count)"
        if ($diagnostics.LastHotfix) { Write-Host "Last hotfix: $($diagnostics.LastHotfix.Id) on $($diagnostics.LastHotfix.InstalledOn)" }
        Write-Host '1. Restart safe update services'
        Write-Host '2. Repair update cache (preserves old cache for rollback)'
        Write-Host '3. Request Windows Update scan'
        Write-Host '4. Install driver updates / request interactive driver scan'
        Write-Host 'R. Return'
        switch -Regex (Read-Host 'Select') {
            '^1$' { $null = Invoke-SafeServiceRecovery -IncludeUpdateServices }
            '^2$' { $null = Invoke-WindowsUpdateRepair }
            '^3$' {
                try {
                    $uso=Join-Path $env:SystemRoot 'System32\UsoClient.exe'
                    Start-Process -FilePath $uso -ArgumentList 'StartScan' -ErrorAction Stop
                    Write-FixLog -Action 'Request Windows Update scan' -Target 'UsoClient' -Status Succeeded | Out-Null
                } catch { Write-FixLog -Action 'Request Windows Update scan' -Target 'UsoClient' -Status Failed -Message $_.Exception.Message | Out-Null }
            }
            '^4$' { $null = Invoke-DriverUpdate }
            '^[Rr]$' { return }
            default { Write-Status 'Invalid option.' Warning }
        }
        $null = Read-Host 'Press Enter to continue'
    }
}

function Show-DriverAnalysis {
    Write-Title 'DRIVER & DEVICE ANALYSIS'
    $drivers = Get-DriverDiagnostics
    Write-Host "Problem devices: $($drivers.ProblemDevices.Count) | Unsigned records: $($drivers.UnsignedDrivers.Count) | Older than five years: $($drivers.OldDrivers.Count) | Recent events: $($drivers.RecentEvents.Count)"
    if ($drivers.ProblemDevices.Count) {
        Write-Color 'DEVICES WITH CONFIGURATION ERRORS' Yellow
        $drivers.ProblemDevices | Format-Table Name,Class,ErrorCode,Status,Manufacturer -Wrap -AutoSize | Out-Host
    }
    if ($drivers.UnsignedDrivers.Count) {
        Write-Color 'UNSIGNED DRIVER RECORDS' Yellow
        $drivers.UnsignedDrivers | Format-Table DeviceName,DriverProvider,DriverVersion,InfName -Wrap -AutoSize | Out-Host
    }
    if ($ExpertMode -and $drivers.OldDrivers.Count) {
        Write-Color 'OLD DRIVER RECORDS (AGE IS NOT PROOF OF A DEFECT)' Cyan
        $drivers.OldDrivers | Format-Table DeviceName,DriverProvider,DriverVersion,DriverDate,InfName -Wrap -AutoSize | Out-Host
    }
    return $drivers
}

function Register-DiagnosticScheduledScan {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    if (-not (Get-Command Register-ScheduledTask -ErrorAction SilentlyContinue)) {
        Write-FixLog -Action 'Schedule diagnostic scan' -Target 'Task Scheduler' -Status Failed -Message 'ScheduledTasks module is unavailable.' | Out-Null
        return $false
    }
    $scriptPath = if ($PSCommandPath) { $PSCommandPath } else { $MyInvocation.MyCommand.Path }
    if (-not $scriptPath -or -not (Test-Path -LiteralPath $scriptPath)) {
        Write-FixLog -Action 'Schedule diagnostic scan' -Target 'Task Scheduler' -Status Failed -Message 'The current script path could not be resolved.' | Out-Null
        return $false
    }
    $taskName = 'System Diagnostics Daily Scan'
    $reportPath = Get-DiagnosticsReportDirectory
    $existingTaskXml = ''
    try {
        $existingTask = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue |
            Where-Object { $_.TaskName -eq $taskName } | Select-Object -First 1
        if ($existingTask) {
            $existingTaskXml = Export-ScheduledTask -TaskName $taskName -ErrorAction Stop
        }
    } catch {
        Write-FixLog -Action 'Schedule diagnostic scan' -Target $taskName -Status Failed -Message "An existing task could not be exported for rollback: $($_.Exception.Message)" | Out-Null
        return $false
    }
    $escapedScript = $scriptPath.Replace('"','""')
    $escapedReport = $reportPath.Replace('"','""')
    $quote = [char]34
    $arguments = "-NoProfile -NonInteractive -File $quote$escapedScript$quote -FullScan -OutputDirectory $quote$escapedReport$quote -Force"
    if ($AutoFix) { $arguments += ' -AutoFix' }
    if ($Notify) { $arguments += ' -Notify' }
    foreach ($path in $ProjectPath) {
        $escapedPath = ([string]$path).Replace('"','""')
        $arguments += " -ProjectPath $quote$escapedPath$quote"
    }
    if (-not $PSCmdlet.ShouldProcess($taskName, "Register a daily scan at $Time")) { return $false }
    try {
        $at = [datetime]::Today.Add([timespan]::ParseExact($Time,'hh\:mm',$null))
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arguments
        $trigger = New-ScheduledTaskTrigger -Daily -At $at
        $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 2)
        $runLevel = if ($script:IsAdmin) { 'Highest' } else { 'Limited' }
        $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel $runLevel
        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description 'Runs the self-contained System Diagnostics tool and writes current reports.' -Force -ErrorAction Stop | Out-Null
        Add-RollbackRecord -Type 'ScheduledTask' -Target $taskName -OriginalValue $existingTaskXml -AppliedValue "Daily $Time" -Notes $(if ($existingTaskXml) { 'The previous task XML is stored for rollback.' } else { 'No task with this name existed before registration.' })
        $null = Save-RollbackManifest
        Write-FixLog -Action 'Schedule diagnostic scan' -Target $taskName -Status Succeeded -After "Daily $Time; run level $runLevel" -Reversible $true -Message 'Scheduled AutoFix is conservative; high-impact switches are not added automatically.' | Out-Null
        return $true
    } catch {
        Write-FixLog -Action 'Schedule diagnostic scan' -Target $taskName -Status Failed -Message $_.Exception.Message | Out-Null
        return $false
    }
}

function Get-ToolConfigurationObject {
    [pscustomobject]@{
        SchemaVersion='1.0'
        ToolVersion=$script:ToolVersion
        Settings=[pscustomobject]@{
            PingTarget=$script:PingTarget; DnsTarget=$script:DnsTarget; HttpsTarget=$script:HttpsTarget
            SampleSeconds=$script:CurrentSampleSeconds; Top=$script:CurrentTop
            TargetAdapter=$script:TargetAdapter; MaxLatency=$script:MaxLatency
            MaxJitter=$script:MaxJitter; MaxPacketLoss=$script:MaxPacketLoss
            PingSampleCount=$script:PingSampleCount; RunLoadTest=$script:RunLoadTest
            LoadTestUrl=$script:LoadTestUrl; RunNetUsage=$script:RunNetUsage
            NetUsageSeconds=$script:NetUsageSeconds; RunSpeedTest=$script:RunSpeedTest
            SpeedDownBytes=$script:SpeedDownBytes; SpeedUpBytes=$script:SpeedUpBytes
            OutputDetail=$script:OutputDetail; Interval=$Interval
            AdvancedDurationSeconds=$AdvancedDurationSeconds
        }
        Thresholds=[pscustomobject]$script:Config
        Security=[pscustomobject]@{
            PrivacyMode=(-not $IncludeSensitiveData)
            BroadDefenderExclusionsAllowed=$false
            AutoFixCanDisableDefender=$false
            AutoFixCanTerminateProcesses=$false
            AutoFixCanRestartWindows=$false
        }
    }
}

function Export-ToolConfiguration {
    param([Parameter(Mandatory=$true)][string]$Path)
    try {
        $parent = Split-Path -Parent $Path
        if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
        Get-ToolConfigurationObject | ConvertTo-Json -Depth 8 | Out-File -LiteralPath $Path -Encoding UTF8
        Write-Status "Configuration exported to $Path" Good
        return $true
    } catch {
        Write-Status "Configuration export failed: $($_.Exception.Message)" Error
        return $false
    }
}

function Import-ToolConfiguration {
    param([Parameter(Mandatory=$true)][string]$Path)
    try {
        $configFile = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json
        $settings = Get-SafeProperty $configFile 'Settings' $null
        if ($settings) {
            $mapping = [ordered]@{
                PingTarget='PingTarget'; DnsTarget='DnsTarget'; HttpsTarget='HttpsTarget'
                SampleSeconds='CurrentSampleSeconds'; Top='CurrentTop'; TargetAdapter='TargetAdapter'
                MaxLatency='MaxLatency'; MaxJitter='MaxJitter'; MaxPacketLoss='MaxPacketLoss'
                PingSampleCount='PingSampleCount'; RunLoadTest='RunLoadTest'; LoadTestUrl='LoadTestUrl'
                RunNetUsage='RunNetUsage'; NetUsageSeconds='NetUsageSeconds'; RunSpeedTest='RunSpeedTest'
                SpeedDownBytes='SpeedDownBytes'; SpeedUpBytes='SpeedUpBytes'; OutputDetail='OutputDetail'
            }
            foreach ($key in $mapping.Keys) {
                $property = $settings.PSObject.Properties[$key]
                if ($property -and $null -ne $property.Value) {
                    Set-Variable -Name $mapping[$key] -Scope script -Value $property.Value
                }
            }
            $intervalProperty = $settings.PSObject.Properties['Interval']
            if ($intervalProperty -and [int]$intervalProperty.Value -ge 1 -and [int]$intervalProperty.Value -le 300) { $script:Interval = [int]$intervalProperty.Value }
            $durationProperty = $settings.PSObject.Properties['AdvancedDurationSeconds']
            if ($durationProperty -and [int]$durationProperty.Value -ge 15 -and [int]$durationProperty.Value -le 600) { $script:AdvancedDurationSeconds = [int]$durationProperty.Value }
        }
        $thresholds = Get-SafeProperty $configFile 'Thresholds' $null
        if ($thresholds) {
            foreach ($key in @($script:Config.Keys)) {
                $property = $thresholds.PSObject.Properties[$key]
                if ($property -and $null -ne $property.Value) {
                    $value = [double]$property.Value
                    if ($value -ge 0 -and $value -le 100000) { $script:Config[$key] = $value }
                }
            }
        }
        Write-Status "Configuration imported from $Path" Good
        return $true
    } catch {
        Write-Status "Configuration import failed: $($_.Exception.Message)" Error
        return $false
    }
}

function Show-ResultNotification {
    param($Result)
    if (-not $Notify -or -not $Result) { return }
    try {
        $critical = @($Result.Findings | Where-Object Severity -eq 'Critical').Count
        $warning = @($Result.Findings | Where-Object Severity -eq 'Warning').Count
        $message = "System Diagnostics: $($Result.Health). Critical: $critical; Warning: $warning. Reports: $(Get-DiagnosticsReportDirectory)"
        if (Get-Command msg.exe -ErrorAction SilentlyContinue) {
            & msg.exe $env:USERNAME $message 2>$null | Out-Null
        }
    } catch { }
}

function Export-DiagnosticReport {
    param($Result = $script:LastResult)
    if (-not $Result) {
        Write-Status 'No diagnosis is available. Run a scan or monitor session first.' Warning
        return $null
    }
    $directory = Get-DiagnosticsReportDirectory
    $summaryPath = Join-Path $directory 'system_diagnostic_summary.txt'
    $jsonPath = Join-Path $directory 'system_diagnostic_details.json'
    $findingsCsvPath = Join-Path $directory 'system_diagnostic_findings.csv'
    $processCsvPath = Join-Path $directory 'system_diagnostic_processes.csv'
    $htmlPath = Join-Path $directory 'system_diagnostic_report.html'
    if (-not $script:FixLogPath) {
        $script:FixLogPath = Join-Path $directory 'system_diagnostic_fixes.log'
        if (-not (Test-Path -LiteralPath $script:FixLogPath)) {
            'Timestamp | RunId | Status | Action | Target | Before | After | Reversible | Message' |
                Out-File -LiteralPath $script:FixLogPath -Encoding UTF8
        }
    }
    if (-not $Result.PSObject.Properties['ToolVersion']) { $Result | Add-Member -NotePropertyName ToolVersion -NotePropertyValue $script:ToolVersion -Force }
    if (-not $Result.PSObject.Properties['RunId']) { $Result | Add-Member -NotePropertyName RunId -NotePropertyValue $script:RunId -Force }
    if (-not $Result.PSObject.Properties['Recommendations']) { $Result | Add-Member -NotePropertyName Recommendations -NotePropertyValue (Get-RecommendationPlan @($Result.Findings)) -Force }
    if (-not $Result.PSObject.Properties['Fixes']) { $Result | Add-Member -NotePropertyName Fixes -NotePropertyValue $script:FixLog.ToArray() -Force }
    $safeResult = Get-ReportSafeObject $Result
    $safeResult | ConvertTo-Json -Depth 14 | Out-File -LiteralPath $jsonPath -Encoding UTF8
    @($safeResult.Findings) | Export-Csv -LiteralPath $findingsCsvPath -NoTypeInformation -Encoding UTF8
    @($safeResult.Processes) | Export-Csv -LiteralPath $processCsvPath -NoTypeInformation -Encoding UTF8
    $networkCsvPath = $null
    $historyCsvPath = $null
    $servicesCsvPath = $null
    $startupCsvPath = $null
    $recommendationsCsvPath = Join-Path $directory 'system_diagnostic_recommendations.csv'
    @($safeResult.Recommendations) | Export-Csv -LiteralPath $recommendationsCsvPath -NoTypeInformation -Encoding UTF8
    if ($safeResult.PSObject.Properties['Network'] -and $safeResult.Network -and @($safeResult.Network.Connections).Count) {
        $networkCsvPath = Join-Path $directory 'system_diagnostic_network.csv'
        @($safeResult.Network.Connections) | Export-Csv -LiteralPath $networkCsvPath -NoTypeInformation -Encoding UTF8
    }
    if ($safeResult.PSObject.Properties['HistoricalIncidents'] -and @($safeResult.HistoricalIncidents).Count) {
        $historyCsvPath = Join-Path $directory 'system_diagnostic_history.csv'
        @($safeResult.HistoricalIncidents) | Export-Csv -LiteralPath $historyCsvPath -NoTypeInformation -Encoding UTF8
    }
    if ($safeResult.PSObject.Properties['Services'] -and @($safeResult.Services).Count) {
        $servicesCsvPath = Join-Path $directory 'system_diagnostic_services.csv'
        @($safeResult.Services) | Export-Csv -LiteralPath $servicesCsvPath -NoTypeInformation -Encoding UTF8
    }
    if ($safeResult.PSObject.Properties['Startup'] -and @($safeResult.Startup).Count) {
        $startupCsvPath = Join-Path $directory 'system_diagnostic_startup.csv'
        @($safeResult.Startup) | Export-Csv -LiteralPath $startupCsvPath -NoTypeInformation -Encoding UTF8
    }
    if ($safeResult.PSObject.Properties['Extended'] -and $safeResult.Extended -and $safeResult.Extended.Drivers) {
        @($safeResult.Extended.Drivers.ProblemDevices) | Export-Csv -LiteralPath (Join-Path $directory 'system_diagnostic_problem_devices.csv') -NoTypeInformation -Encoding UTF8
        @($safeResult.Extended.Drivers.UnsignedDrivers) | Export-Csv -LiteralPath (Join-Path $directory 'system_diagnostic_unsigned_drivers.csv') -NoTypeInformation -Encoding UTF8
    }
    if ($safeResult.PSObject.Properties['TimeSeries'] -and @($safeResult.TimeSeries).Count) {
        @($safeResult.TimeSeries) | Select-Object Time,CpuPercent,MemoryPercent,DiskActivePercent,InterruptPercent,DpcPercent,QueueLength,
            @{Name='TopProcess';Expression={ if ($_.TopProcess) { $_.TopProcess.Name } else { '' } }},
            @{Name='TopPID';Expression={ if ($_.TopProcess) { $_.TopProcess.PID } else { '' } }} |
            Export-Csv -LiteralPath (Join-Path $directory 'system_diagnostic_timeseries.csv') -NoTypeInformation -Encoding UTF8
    }
    $summary = New-Object System.Collections.Generic.List[string]
    $summary.Add('SYSTEM DIAGNOSTIC SUMMARY')
    $summary.Add(('=' * 78))
    $summary.Add("Tool version : $($safeResult.ToolVersion)")
    $summary.Add("Run ID       : $($safeResult.RunId)")
    $summary.Add("Generated    : $($safeResult.GeneratedAt)")
    $summary.Add("Mode         : $($safeResult.Mode)")
    $summary.Add("Health       : $($safeResult.Health)")
    $summary.Add("Privacy mode : $(-not $IncludeSensitiveData)")
    if ($safeResult.System) {
        $summary.Add(("CPU {0}% | RAM {1}% | Commit {2}% | Disk {3}% | Uptime {4}h" -f
            $safeResult.System.CpuPercent,$safeResult.System.MemoryPercent,$safeResult.System.CommitPercent,
            $(if ($null -ne $safeResult.System.DiskBusyPercent) { $safeResult.System.DiskBusyPercent } else { 'N/A' }),
            $safeResult.System.UptimeHours))
    }
    $summary.Add('')
    $summary.Add('PRIORITIZED FINDINGS')
    $index=1
    foreach ($finding in @($safeResult.Findings | Sort-Object @{Expression={ Get-SeverityRank $_.Severity }})) {
        $summary.Add(("{0}. [{1}] {2}: {3}" -f $index,$finding.Severity,$finding.Area,$finding.Evidence))
        $summary.Add(("   Recommended: {0}" -f $finding.Recommendation))
        $index++
    }
    $summary.Add('')
    $summary.Add('FIXES')
    if (@($safeResult.Fixes).Count) {
        foreach ($fix in @($safeResult.Fixes)) { $summary.Add(("[{0}] {1}: {2} - {3}" -f $fix.Status,$fix.Action,$fix.Target,$fix.Message)) }
    } else { $summary.Add('No state-changing action was applied.') }
    $summary | Out-File -LiteralPath $summaryPath -Encoding UTF8

    $findingRows = foreach ($finding in @($safeResult.Findings)) {
        $class = ([string]$finding.Severity).ToLowerInvariant()
        "<tr class='$class'><td>$(ConvertTo-HtmlEncoded $finding.Severity)</td><td>$(ConvertTo-HtmlEncoded $finding.Area)</td><td>$(ConvertTo-HtmlEncoded $finding.Evidence)</td><td>$(ConvertTo-HtmlEncoded $finding.Recommendation)</td></tr>"
    }
    $processRows = foreach ($process in @($safeResult.Processes | Sort-Object CPUPercent -Descending | Select-Object -First 50)) {
        "<tr><td>$(ConvertTo-HtmlEncoded $process.Name)</td><td>$($process.PID)</td><td>$(ConvertTo-HtmlEncoded $process.Application)</td><td>$(ConvertTo-HtmlEncoded (Get-SafeProperty $process 'Session' ''))</td><td>$(ConvertTo-HtmlEncoded (Get-SafeProperty $process 'ExecutableFolder' ''))</td><td>$($process.CPUPercent)%</td><td>$($process.WorkingSetMB) MB</td><td>$($process.ReadMBps)</td><td>$($process.WriteMBps)</td><td>$(ConvertTo-HtmlEncoded $process.ParentName)</td><td>$(ConvertTo-HtmlEncoded $process.HostedServices)</td></tr>"
    }
    $recommendationRows = foreach ($item in @($safeResult.Recommendations)) {
        "<tr><td>$($item.Priority)</td><td>$(ConvertTo-HtmlEncoded $item.Horizon)</td><td>$(ConvertTo-HtmlEncoded $item.Area)</td><td>$(ConvertTo-HtmlEncoded $item.Action)</td></tr>"
    }
    $fixRows = foreach ($fix in @($safeResult.Fixes)) {
        "<tr><td>$(ConvertTo-HtmlEncoded $fix.Timestamp)</td><td>$(ConvertTo-HtmlEncoded $fix.Status)</td><td>$(ConvertTo-HtmlEncoded $fix.Action)</td><td>$(ConvertTo-HtmlEncoded $fix.Target)</td><td>$(ConvertTo-HtmlEncoded $fix.Message)</td></tr>"
    }
    $comparisonRows = @()
    if ($safeResult.PSObject.Properties['PerformanceComparison']) {
        $comparisonRows = foreach ($row in @($safeResult.PerformanceComparison)) {
            "<tr><td>$(ConvertTo-HtmlEncoded $row.Metric)</td><td>$($row.Before) $($row.Unit)</td><td>$($row.After) $($row.Unit)</td><td>$($row.Delta)</td><td>$($row.Improved)</td></tr>"
        }
    }
    $volumeRows = foreach ($volume in @($safeResult.System.Volumes)) {
        "<tr><td>$(ConvertTo-HtmlEncoded $volume.Drive)</td><td>$(ConvertTo-HtmlEncoded $volume.Label)</td><td>$($volume.SizeGB)</td><td>$($volume.FreeGB)</td><td>$($volume.FreePercent)%</td></tr>"
    }
    $networkTestRows = @()
    $networkAdapterRows = @()
    $networkConnectionRows = @()
    if ($safeResult.PSObject.Properties['Network'] -and $safeResult.Network) {
        $networkTestRows = foreach ($test in @($safeResult.Network.Tests)) {
            "<tr><td>$(ConvertTo-HtmlEncoded $test.Test)</td><td>$(ConvertTo-HtmlEncoded $test.Target)</td><td>$($test.Success)</td><td>$(ConvertTo-HtmlEncoded $test.Details)</td></tr>"
        }
        $networkAdapterRows = foreach ($adapter in @($safeResult.Network.Adapters)) {
            $rate = $safeResult.Network.Throughput | Where-Object Adapter -eq $adapter.Name | Select-Object -First 1
            "<tr><td>$(ConvertTo-HtmlEncoded $adapter.Name)</td><td>$(ConvertTo-HtmlEncoded $adapter.Description)</td><td>$(ConvertTo-HtmlEncoded $adapter.Status)</td><td>$(ConvertTo-HtmlEncoded $adapter.LinkSpeed)</td><td>$(ConvertTo-HtmlEncoded $adapter.IPv4)</td><td>$(ConvertTo-HtmlEncoded $adapter.Gateway)</td><td>$($rate.SendMbps)</td><td>$($rate.ReceiveMbps)</td></tr>"
        }
        $networkConnectionRows = foreach ($connection in @($safeResult.Network.Connections | Select-Object -First 100)) {
            "<tr><td>$(ConvertTo-HtmlEncoded $connection.Application)</td><td>$($connection.PID)</td><td>$(ConvertTo-HtmlEncoded $connection.LocalAddress):$($connection.LocalPort)</td><td>$(ConvertTo-HtmlEncoded $connection.RemoteAddress):$($connection.RemotePort)</td><td>$(ConvertTo-HtmlEncoded $connection.State)</td><td>$($connection.IsPublic)</td></tr>"
        }
    }
    $serviceRows = foreach ($service in @($safeResult.Services)) {
        "<tr><td>$(ConvertTo-HtmlEncoded $service.DisplayName)</td><td>$(ConvertTo-HtmlEncoded $service.Name)</td><td>$(ConvertTo-HtmlEncoded $service.State)</td><td>$(ConvertTo-HtmlEncoded $service.StartMode)</td><td>$($service.ProcessId)</td><td>$(ConvertTo-HtmlEncoded $service.Path)</td><td>$(ConvertTo-HtmlEncoded $service.Account)</td></tr>"
    }
    $eventRows = foreach ($event in @($safeResult.Events | Select-Object -First 50)) {
        "<tr><td>$(ConvertTo-HtmlEncoded $event.Time)</td><td>$($event.Id)</td><td>$(ConvertTo-HtmlEncoded $event.Provider)</td><td>$(ConvertTo-HtmlEncoded $event.Message)</td></tr>"
    }
    $historicalRows = foreach ($incident in @($safeResult.HistoricalIncidents | Select-Object -First 200)) {
        "<tr><td>$(ConvertTo-HtmlEncoded $incident.Time)</td><td>$(ConvertTo-HtmlEncoded $incident.Category)</td><td>$(ConvertTo-HtmlEncoded $incident.Subject)</td><td>$($incident.EventId)</td><td>$(ConvertTo-HtmlEncoded $incident.Provider)</td><td>$(ConvertTo-HtmlEncoded $incident.Message)</td></tr>"
    }
    $diskRows = @()
    $driverRows = @()
    $updateRows = @()
    $taskRows = @()
    $applicationRows = @()
    if ($safeResult.PSObject.Properties['Extended'] -and $safeResult.Extended) {
        $diskRows = foreach ($disk in @($safeResult.Extended.Disk.Performance)) {
            "<tr><td>$(ConvertTo-HtmlEncoded $disk.Name)</td><td>$($disk.ActivePercent)%</td><td>$($disk.QueueLength)</td><td>$($disk.ReadLatencyMs)</td><td>$($disk.WriteLatencyMs)</td><td>$($disk.ReadMBps)</td><td>$($disk.WriteMBps)</td></tr>"
        }
        $driverRows = foreach ($driver in @($safeResult.Extended.Drivers.ProblemDevices)) {
            "<tr><td>$(ConvertTo-HtmlEncoded $driver.Name)</td><td>$(ConvertTo-HtmlEncoded $driver.Class)</td><td>$($driver.ErrorCode)</td><td>$(ConvertTo-HtmlEncoded $driver.Status)</td><td>$(ConvertTo-HtmlEncoded $driver.Manufacturer)</td></tr>"
        }
        $updateRows = foreach ($update in @($safeResult.Extended.WindowsUpdate.RecentFailures)) {
            "<tr><td>$(ConvertTo-HtmlEncoded $update.Time)</td><td>$($update.Id)</td><td>$(ConvertTo-HtmlEncoded $update.Message)</td></tr>"
        }
        $taskRows = foreach ($task in @($safeResult.Extended.ScheduledTasks.FrequentTasks)) {
            "<tr><td>$(ConvertTo-HtmlEncoded $task.TaskPath)$((ConvertTo-HtmlEncoded $task.TaskName))</td><td>$(ConvertTo-HtmlEncoded $task.State)</td><td>$($task.MinimumIntervalMinutes)</td><td>$(ConvertTo-HtmlEncoded $task.LastRunTime)</td><td>$($task.LastTaskResult)</td></tr>"
        }
        $applicationRows = foreach ($app in @($safeResult.Extended.Applications.Groups)) {
            "<tr><td>$(ConvertTo-HtmlEncoded $app.Group)</td><td>$($app.Count)</td><td>$($app.TotalCPUPercent)%</td><td>$($app.TotalMemoryMB)</td><td>$($app.TotalReadMBps)</td><td>$($app.TotalWriteMBps)</td></tr>"
        }
    }
    $criticalCount = @($safeResult.Findings | Where-Object Severity -eq 'Critical').Count
    $warningCount = @($safeResult.Findings | Where-Object Severity -eq 'Warning').Count
    $infoCount = @($safeResult.Findings | Where-Object Severity -eq 'Info').Count
    $system = $safeResult.System
    $html = @"
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>System Diagnostic Report</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f4f6f8;color:#17202a}
main{max-width:1200px;margin:auto;padding:28px}.hero{background:#13243a;color:white;padding:24px;border-radius:12px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin:18px 0}
.card{background:white;border-radius:10px;padding:16px;box-shadow:0 1px 4px #0002}.value{font-size:1.7rem;font-weight:700}
table{width:100%;border-collapse:collapse;background:white;margin:12px 0 26px}th,td{padding:9px;border:1px solid #dce1e5;text-align:left;vertical-align:top}
th{background:#e8eef5}.critical td:first-child{color:#a40000;font-weight:700}.warning td:first-child{color:#8a5a00;font-weight:700}
h2{margin-top:30px}.privacy{font-size:.9rem;color:#d9e6f2}.note{background:#fff6d6;padding:12px;border-left:4px solid #d49b00}
</style></head><body><main>
<section class="hero"><h1>System Diagnostic Report</h1>
<p>Run $(ConvertTo-HtmlEncoded $safeResult.RunId) | $(ConvertTo-HtmlEncoded $safeResult.GeneratedAt) | Mode $(ConvertTo-HtmlEncoded $safeResult.Mode)</p>
<p class="privacy">Privacy-safe export: $(-not $IncludeSensitiveData). Command-line secrets and current-user identifiers are redacted unless explicitly included.</p></section>
<section class="cards">
<div class="card"><div>Health</div><div class="value">$(ConvertTo-HtmlEncoded $safeResult.Health)</div></div>
<div class="card"><div>CPU</div><div class="value">$($system.CpuPercent)%</div></div>
<div class="card"><div>Memory</div><div class="value">$($system.MemoryPercent)%</div></div>
<div class="card"><div>Disk</div><div class="value">$(if ($null -ne $system.DiskBusyPercent) { "$($system.DiskBusyPercent)%" } else { 'N/A' })</div></div>
<div class="card"><div>Critical</div><div class="value">$criticalCount</div></div>
<div class="card"><div>Warnings</div><div class="value">$warningCount</div></div>
<div class="card"><div>Information</div><div class="value">$infoCount</div></div>
</section>
<p class="note">Performance snapshots are evidence from the sampled workload, not a guarantee. Reproduce the issue and compare repeated samples before changing drivers or security controls.</p>
<h2>Prioritized findings</h2><table><thead><tr><th>Severity</th><th>Area</th><th>Evidence</th><th>Recommendation</th></tr></thead><tbody>$($findingRows -join [Environment]::NewLine)</tbody></table>
<h2>Action plan</h2><table><thead><tr><th>#</th><th>Horizon</th><th>Area</th><th>Action</th></tr></thead><tbody>$($recommendationRows -join [Environment]::NewLine)</tbody></table>
<h2>Top processes</h2><table><thead><tr><th>Process</th><th>PID</th><th>Application</th><th>Session</th><th>Executable folder</th><th>CPU</th><th>RAM</th><th>Read MB/s</th><th>Write MB/s</th><th>Parent</th><th>Hosted services</th></tr></thead><tbody>$($processRows -join [Environment]::NewLine)</tbody></table>
<h2>Local volumes</h2><table><thead><tr><th>Drive</th><th>Label</th><th>Size GB</th><th>Free GB</th><th>Free</th></tr></thead><tbody>$($volumeRows -join [Environment]::NewLine)</tbody></table>
<h2>Disk performance</h2><table><thead><tr><th>Disk</th><th>Active</th><th>Queue</th><th>Read latency ms</th><th>Write latency ms</th><th>Read MB/s</th><th>Write MB/s</th></tr></thead><tbody>$($diskRows -join [Environment]::NewLine)</tbody></table>
<h2>Known application groups</h2><table><thead><tr><th>Group</th><th>Processes</th><th>CPU</th><th>RAM MB</th><th>Read MB/s</th><th>Write MB/s</th></tr></thead><tbody>$($applicationRows -join [Environment]::NewLine)</tbody></table>
<h2>Network tests</h2><table><thead><tr><th>Test</th><th>Target</th><th>Success</th><th>Details</th></tr></thead><tbody>$($networkTestRows -join [Environment]::NewLine)</tbody></table>
<h2>Network adapters</h2><table><thead><tr><th>Name</th><th>Description</th><th>Status</th><th>Link speed</th><th>IPv4</th><th>Gateway</th><th>Send Mbps</th><th>Receive Mbps</th></tr></thead><tbody>$($networkAdapterRows -join [Environment]::NewLine)</tbody></table>
<h2>TCP connections (first 100)</h2><table><thead><tr><th>Application</th><th>PID</th><th>Local</th><th>Remote</th><th>State</th><th>Public</th></tr></thead><tbody>$($networkConnectionRows -join [Environment]::NewLine)</tbody></table>
<h2>Windows services</h2><table><thead><tr><th>Display name</th><th>Service</th><th>State</th><th>Start mode</th><th>PID</th><th>Path</th><th>Account</th></tr></thead><tbody>$($serviceRows -join [Environment]::NewLine)</tbody></table>
<h2>Driver/device problems</h2><table><thead><tr><th>Device</th><th>Class</th><th>Error</th><th>Status</th><th>Manufacturer</th></tr></thead><tbody>$($driverRows -join [Environment]::NewLine)</tbody></table>
<h2>Windows Update failures</h2><table><thead><tr><th>Time</th><th>Event ID</th><th>Message</th></tr></thead><tbody>$($updateRows -join [Environment]::NewLine)</tbody></table>
<h2>Frequent scheduled tasks</h2><table><thead><tr><th>Task</th><th>State</th><th>Interval min</th><th>Last run</th><th>Result</th></tr></thead><tbody>$($taskRows -join [Environment]::NewLine)</tbody></table>
<h2>Recent reliability events</h2><table><thead><tr><th>Time</th><th>ID</th><th>Provider</th><th>Message</th></tr></thead><tbody>$($eventRows -join [Environment]::NewLine)</tbody></table>
<h2>Historical incidents</h2><table><thead><tr><th>Time</th><th>Category</th><th>Subject</th><th>Event ID</th><th>Provider</th><th>Message</th></tr></thead><tbody>$($historicalRows -join [Environment]::NewLine)</tbody></table>
<h2>Applied fixes</h2><table><thead><tr><th>Time</th><th>Status</th><th>Action</th><th>Target</th><th>Message</th></tr></thead><tbody>$($fixRows -join [Environment]::NewLine)</tbody></table>
<h2>Before/after comparison</h2><table><thead><tr><th>Metric</th><th>Before</th><th>After</th><th>Delta</th><th>Improved</th></tr></thead><tbody>$($comparisonRows -join [Environment]::NewLine)</tbody></table>
</main></body></html>
"@
    $html | Out-File -LiteralPath $htmlPath -Encoding UTF8
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    Copy-Item -LiteralPath $jsonPath -Destination (Join-Path $directory "Performance_Diagnostic_$stamp.json") -Force
    Copy-Item -LiteralPath $htmlPath -Destination (Join-Path $directory "Performance_Diagnostic_$stamp.html") -Force
    if ($historyCsvPath) {
        Copy-Item -LiteralPath $historyCsvPath -Destination (Join-Path $directory "Performance_Diagnostic_$stamp-history.csv") -Force
    } else {
        Copy-Item -LiteralPath $processCsvPath -Destination (Join-Path $directory "Performance_Diagnostic_$stamp-processes.csv") -Force
    }
    if ($networkCsvPath) { Copy-Item -LiteralPath $networkCsvPath -Destination (Join-Path $directory "Performance_Diagnostic_$stamp-network.csv") -Force }
    Write-Status "Reports saved to: $directory" Good
    Write-Host "Summary : $summaryPath"
    Write-Host "HTML    : $htmlPath"
    Write-Host "JSON    : $jsonPath"
    Write-Host "Findings: $findingsCsvPath"
    Write-Host "Processes: $processCsvPath"
    Write-Host "Fix log : $script:FixLogPath"
    Show-ResultNotification $Result
    return [pscustomobject]@{
        Summary=$summaryPath; Html=$htmlPath; Json=$jsonPath; FindingsCsv=$findingsCsvPath
        ProcessCsv=$processCsvPath; NetworkCsv=$networkCsvPath; HistoryCsv=$historyCsvPath
        ServicesCsv=$servicesCsvPath; StartupCsv=$startupCsvPath; RecommendationsCsv=$recommendationsCsvPath
        FixLog=$script:FixLogPath; Rollback=$script:RollbackPath
    }
}

function Invoke-PostScanPrompt {
    # After a scan, either offer the kill-by-number list (if a scan populated it) or wait.
    if ($script:LastSelectedProcesses) {
        while ($true) {
            $killChoice = Read-Host 'Enter a process number from the list above to terminate it, or press Enter to return'
            if ([string]::IsNullOrWhiteSpace($killChoice)) { break }
            $num = 0
            if ([int]::TryParse($killChoice, [ref]$num) -and $num -ge 1 -and $num -le $script:LastSelectedProcesses.Count) {
                $target = $script:LastSelectedProcesses[$num - 1]
                $confirm = Read-Host "Type YES to terminate $($target.Name) (PID $($target.PID))"
                if ($confirm -match '^(YES|yes|y|Y)$') {
                    $protectedNames = @('Idle','System','Registry','smss','csrss','wininit','services','lsass','winlogon')
                    if ($protectedNames -contains $target.Name -or $target.PID -le 4) {
                        Write-Status 'Protected process termination is blocked.' Error
                        Write-FixLog -Action 'Terminate process' -Target "$($target.Name) PID $($target.PID)" -Status Skipped -Message 'Protected process.' | Out-Null
                    } else {
                        try { Stop-Process -Id $target.PID -Force -ErrorAction Stop; Write-Status "Terminated $($target.Name) (PID $($target.PID))." Good; Write-FixLog -Action 'Terminate process' -Target "$($target.Name) PID $($target.PID)" -Status Succeeded -Before 'Running' -After 'Stopped' -Reversible $false | Out-Null }
                        catch { Write-Status $_.Exception.Message Error; Write-FixLog -Action 'Terminate process' -Target "$($target.Name) PID $($target.PID)" -Status Failed -Message $_.Exception.Message | Out-Null }
                    }
                }
            } else { Write-Status 'Invalid number.' Warning }
        }
    } else {
        $null = Read-Host 'Press Enter to return'
    }
}

function Invoke-MenuAction {
    # Clears the kill list, runs a scan action, then handles the post-scan prompt.
    param([scriptblock]$Action)
    $script:LastSelectedProcesses = $null
    & $Action
    Invoke-PostScanPrompt
}

function Show-PerformanceMenu {
    while ($true) {
        Clear-Host
        Write-Title 'PERFORMANCE'
        Write-Host ' 1) Instant snapshot        [fast]  - system + network + connections'
        Write-Host ' 2) Full diagnosis                  - all scanners + Defender/update/driver/task health'
        Write-Host ' 3) CPU analysis'
        Write-Host ' 4) Memory analysis'
        Write-Host ' 5) Disk / reliability / startup'
        Write-Host ' 6) Live monitor            [~1m+]  - detect memory/handle leaks'
        Write-Host ' 7) Historical incidents            - past crashes / network events'
        Write-Host ' 8) Advanced diagnosis      [~30s+] - full + cyclic CPU/interrupt/DPC time series'
        Write-Host ' R) Back'
        switch -Regex (Read-Host 'Select') {
            '^1$' { Invoke-MenuAction { $null = Invoke-Diagnosis } }
            '^2$' { Invoke-MenuAction { $null = Invoke-ComprehensiveScan } }
            '^3$' { Invoke-MenuAction { $null = Invoke-ComponentDiagnosis -Component CPU } }
            '^4$' { Invoke-MenuAction { $null = Invoke-ComponentDiagnosis -Component Memory } }
            '^5$' { Invoke-MenuAction { $null = Invoke-ComponentDiagnosis -Component SystemOther } }
            '^6$' { Invoke-MenuAction { Invoke-LiveMonitor } }
            '^7$' {
                $days = $HistoricalDays; $pd = 0
                $daysText = Read-Host "Historical days (1-365, default $HistoricalDays)"
                if (-not [string]::IsNullOrWhiteSpace($daysText) -and [int]::TryParse($daysText, [ref]$pd) -and $pd -ge 1 -and $pd -le 365) { $days = $pd }
                Invoke-MenuAction ({ $null = Invoke-HistoricalDiagnosis -Days $days }.GetNewClosure())
            }
            '^8$' { Invoke-MenuAction { $null = Invoke-ComprehensiveScan -Advanced } }
            '^[Rr]$' { return }
            default { Write-Status 'Invalid option.' Warning; $null = Read-Host 'Press Enter' }
        }
    }
}

function Show-NetworkMenu {
    while ($true) {
        Clear-Host
        Write-Title 'NETWORK  (read-only diagnostics)'
        Write-Host ' 1) Quick measure           [fast]  - internet speed + top consumers'
        Write-Host ' 2) Connection diagnosis    [~1m]   - Wi-Fi/ADSL, loss/jitter, bufferbloat, MTU'
        Write-Host ' 3) Deep path & stack               - HTTP timing, DNS benchmark, TCP, offload'
        Write-Host ' R) Back'
        switch -Regex (Read-Host 'Select') {
            '^1$' { Invoke-MenuAction { Invoke-QuickNetworkMeasure } }
            '^2$' { Invoke-MenuAction { $null = Invoke-ComponentDiagnosis -Component Network } }
            '^3$' { Invoke-MenuAction { $null = Invoke-NetworkDeepAnalysis } }
            '^[Rr]$' { return }
            default { Write-Status 'Invalid option.' Warning; $null = Read-Host 'Press Enter' }
        }
    }
}

function Show-SecurityMenu {
    while ($true) {
        Clear-Host
        Write-Title 'SECURITY'
        Write-Host ' 1) Posture audit                   - Defender/FW/BitLocker/UAC/SMB/logging'
        Write-Host ' 2) Forensic artifacts   [privacy]  - download origins, DNS, hosts, autostart'
        Write-Host ' 3) Threat hunt          [admin]    - short-lived processes/connections + source'
        Write-Host ' R) Back'
        switch -Regex (Read-Host 'Select') {
            '^1$' { Invoke-MenuAction { $null = Invoke-SecurityPosture } }
            '^2$' { Invoke-MenuAction { $null = Invoke-ForensicCollection } }
            '^3$' { Invoke-MenuAction { Invoke-EphemeralWatch } }
            '^[Rr]$' { return }
            default { Write-Status 'Invalid option.' Warning; $null = Read-Host 'Press Enter' }
        }
    }
}

function Show-ManageMenu {
    while ($true) {
        Clear-Host
        Write-Title 'SYSTEM MANAGE  (these tools can change system state)'
        Write-Host ' 1) Background services     [admin]  - inspect / stop / change startup type'
        Write-Host ' 2) Listening ports         [admin]  - map ports to services, close by number'
        Write-Host ' 3) Guided actions                   - priority, stop process, restart Explorer'
        Write-Host ' 4) Known applications               - VS Code/browser/Android/QEMU/WARP/dev runtimes'
        Write-Host ' 5) Defender manager         [admin]  - exclusions, schedule, protected temp pause'
        Write-Host ' 6) Windows Update manager   [admin]  - health, safe services, preserved-cache repair'
        Write-Host ' 7) Driver/device analysis           - errors, signatures, age, recent events'
        Write-Host ' 8) Conservative AutoFix             - cleanup + safe essential-service recovery'
        Write-Host ' 9) Roll back recorded changes [admin]'
        Write-Host '10) Scoped registry health/repair     - backed-up TEMP/TMP + guarded Winlogon defaults'
        Write-Host ' R) Back'
        switch -Regex (Read-Host 'Select') {
            '^1$' { Invoke-BackgroundServiceManager }
            '^2$' { Invoke-ListeningPortManager }
            '^3$' { Show-GuidedActions }
            '^4$' { Invoke-KnownApplicationManager }
            '^5$' { Show-DefenderManager }
            '^6$' { Show-WindowsUpdateManager }
            '^7$' { $null = Show-DriverAnalysis; $null = Read-Host 'Press Enter to return' }
            '^8$' { $null = Invoke-ConservativeFixes -UseDefaultProfile; $null = Read-Host 'Press Enter to return' }
            '^9$' { Invoke-SystemRollback; $null = Read-Host 'Press Enter to return' }
            '^10$' { $null = Invoke-ScopedRegistryRepair; $null = Read-Host 'Press Enter to return' }
            '^[Rr]$' { return }
            default { Write-Status 'Invalid option.' Warning; $null = Read-Host 'Press Enter' }
        }
    }
}

function Show-ReportsMenu {
    while ($true) {
        Clear-Host
        Write-Title 'REPORTS & SETUP'
        Write-Host ' 1) Show last result'
        Write-Host ' 2) Export last result (HTML / JSON / CSV)'
        Write-Host ' 3) Settings'
        Write-Host ' 4) Help & interpretation guide'
        Write-Host ' 5) Schedule daily full scan'
        Write-Host ' 6) SQLite history - save / browse / compare'
        Write-Host ' 7) Export expert configuration'
        Write-Host ' 8) Import expert configuration'
        Write-Host ' R) Back'
        switch -Regex (Read-Host 'Select') {
            '^1$' {
                if ($script:LastResult) {
                    if ($script:LastResult.Mode -eq 'Historical') { Show-HistoricalResult $script:LastResult }
                    else { Show-DiagnosticResult $script:LastResult }
                } else { Write-Status 'No result yet. Run a scan first.' Warning }
                $null = Read-Host 'Press Enter to return'
            }
            '^2$' { $null = Export-DiagnosticReport; $null = Read-Host 'Press Enter to return' }
            '^3$' { Show-SettingsMenu }
            '^4$' { Show-HelpText; $null = Read-Host 'Press Enter to return' }
            '^5$' {
                $script:Time = Read-Host "Daily time in HH:mm (current $Time)"
                if ($script:Time -notmatch '^(?:[01]\d|2[0-3]):[0-5]\d$') { Write-Status 'Invalid time; use HH:mm.' Warning }
                else { $null = Register-DiagnosticScheduledScan }
                $null = Read-Host 'Press Enter to return'
            }
            '^6$' { Show-SqliteHistoryMenu }
            '^7$' {
                $path = Read-Host 'Configuration JSON path'
                if ($path) { $null = Export-ToolConfiguration $path }
                $null = Read-Host 'Press Enter to return'
            }
            '^8$' {
                $path = Read-Host 'Configuration JSON path'
                if ($path) { $null = Import-ToolConfiguration $path }
                $null = Read-Host 'Press Enter to return'
            }
            '^[Rr]$' { return }
            default { Write-Status 'Invalid option.' Warning; $null = Read-Host 'Press Enter' }
        }
    }
}

function Show-MainMenu {
    while ($true) {
        Clear-Host
        Write-Title 'DIAGNOSTICS & SECURITY TOOLKIT'
        Write-Host ' 1) Performance      CPU / RAM / disk / processes / monitor / history'
        Write-Host ' 2) Network          speed, Wi-Fi/ADSL quality, deep path & DNS'
        Write-Host ' 3) Security         posture audit, forensics, threat hunt'
        Write-Host ' 4) System Manage    services, listening ports, guided actions'
        Write-Host ' 5) Reports & Setup  view/export results, settings, help'
        Write-Host ' Q) Exit'
        Write-Host ''
        Write-Host "Admin: $script:IsAdmin | Output: $script:OutputDetail | Sample: $($script:CurrentSampleSeconds)s | Top: $($script:CurrentTop)"
        switch -Regex (Read-Host 'Select a category') {
            '^1$' { Show-PerformanceMenu }
            '^2$' { Show-NetworkMenu }
            '^3$' { Show-SecurityMenu }
            '^4$' { Show-ManageMenu }
            '^5$' { Show-ReportsMenu }
            '^[Qq]$' { return }
            default { Write-Status 'Invalid option.' Warning; $null = Read-Host 'Press Enter' }
        }
    }
}

if ($env:OS -ne 'Windows_NT') {
    throw 'This script supports Windows only.'
}
$script:IsAdmin = Test-Administrator
try { $Host.UI.RawUI.WindowTitle = "System Diagnostics $($script:ToolVersion)" } catch { }
Import-DiagnosticsConfig
Clear-PerfDiagState

$friendlyModes = New-Object System.Collections.Generic.List[string]
if ($QuickScan) { $friendlyModes.Add('Instant') }
if ($FullScan) { $friendlyModes.Add('Full') }
if ($AdvancedScan) { $friendlyModes.Add('Advanced') }
if ($Monitor) { $friendlyModes.Add('Monitor') }
if ($Schedule) { $friendlyModes.Add('Schedule') }
if ($friendlyModes.Count -gt 1) {
    throw 'Choose only one of -QuickScan, -FullScan, -AdvancedScan, -Monitor, or -Schedule.'
}
if ($friendlyModes.Count -eq 1) {
    if ($PSBoundParameters.ContainsKey('Mode') -and $Mode -ne 'Menu') {
        throw 'Use either -Mode or a friendly scan switch, not both.'
    }
    $Mode = $friendlyModes[0]
}
if ($AutoFix -and $Mode -eq 'Menu') { $Mode = 'Fix' }
if ($ExpertMode) { $script:OutputDetail = 'Full' }

if ($ImportConfiguration) { $null = Import-ToolConfiguration -Path $ImportConfiguration }
if ($ExportConfiguration) { $null = Export-ToolConfiguration -Path $ExportConfiguration }
if (($ImportConfiguration -or $ExportConfiguration) -and $Mode -eq 'Menu' -and $friendlyModes.Count -eq 0 -and -not $AutoFix) {
    $Mode = 'ConfigurationOnly'
}

$windowsVersion = Get-WindowsVersionDetails
if (-not $windowsVersion.IsWindows11) {
    Write-Status "Primary target is Windows 11. Detected: $($windowsVersion.Caption), build $($windowsVersion.Build). Compatibility paths will be used." Warning
}

try {
    $shouldExport = (-not $NoExport -or $ExportHTML)
    switch ($Mode) {
        'Instant' {
            $result = Invoke-Diagnosis
            if ($AutoFix) { $null = Invoke-ConservativeFixes }
            if ($shouldExport) { $null = Export-DiagnosticReport $script:LastResult }
        }
        'Quick' {
            $result = Invoke-Diagnosis
            if ($AutoFix) { $null = Invoke-ConservativeFixes }
            if ($shouldExport) { $null = Export-DiagnosticReport $script:LastResult }
        }
        'Historical' {
            $result = Invoke-HistoricalDiagnosis -Days $HistoricalDays
            if ($AutoFix) { $null = Invoke-ConservativeFixes }
            if ($shouldExport) { $null = Export-DiagnosticReport $script:LastResult }
        }
        'Full' {
            $result = Invoke-ComprehensiveScan
            if ($AutoFix) { $null = Invoke-ConservativeFixes }
            if ($shouldExport) { $null = Export-DiagnosticReport $script:LastResult }
        }
        'Advanced' {
            $result = Invoke-ComprehensiveScan -Advanced
            if ($AutoFix) { $null = Invoke-ConservativeFixes }
            if ($shouldExport) { $null = Export-DiagnosticReport $script:LastResult }
        }
        'Fix' {
            $result = Invoke-ComprehensiveScan
            $null = Invoke-ConservativeFixes -UseDefaultProfile
            if ($shouldExport) { $null = Export-DiagnosticReport $script:LastResult }
        }
        'Monitor' {
            $result = Invoke-LiveMonitor -DurationSeconds $MonitorDurationSeconds -SampleIntervalSeconds $Interval -NonInteractive
            if ($AutoFix) { $null = Invoke-ConservativeFixes }
            if ($shouldExport) { $null = Export-DiagnosticReport $script:LastResult }
        }
        'CPU' {
            $result = Invoke-ComponentDiagnosis -Component CPU
            if ($AutoFix) { $null = Invoke-ConservativeFixes }
            if ($shouldExport) { $null = Export-DiagnosticReport $script:LastResult }
        }
        'Memory' {
            $result = Invoke-ComponentDiagnosis -Component Memory
            if ($AutoFix) { $null = Invoke-ConservativeFixes }
            if ($shouldExport) { $null = Export-DiagnosticReport $script:LastResult }
        }
        'Network' {
            $result = Invoke-ComponentDiagnosis -Component Network
            if ($AutoFix) { $null = Invoke-ConservativeFixes }
            if ($shouldExport) { $null = Export-DiagnosticReport $script:LastResult }
        }
        'SystemOther' {
            $result = Invoke-ComponentDiagnosis -Component SystemOther
            if ($AutoFix) { $null = Invoke-ConservativeFixes }
            if ($shouldExport) { $null = Export-DiagnosticReport $script:LastResult }
        }
        'Schedule' { $null = Register-DiagnosticScheduledScan }
        'Defender' { Show-DefenderManager }
        'Applications' { Invoke-KnownApplicationManager }
        'Drivers' { $null = Show-DriverAnalysis }
        'Updates' { Show-WindowsUpdateManager }
        'Rollback' {
            if ($Force) { Invoke-SystemRollback -Confirm:$false }
            else { Invoke-SystemRollback }
        }
        'Services' { Invoke-BackgroundServiceManager }
        'Ports' { Invoke-ListeningPortManager }
        'QuickNet' { Invoke-QuickNetworkMeasure }
        'Ephemeral' { Invoke-EphemeralWatch }
        'Posture' { $null = Invoke-SecurityPosture }
        'Forensics' { $null = Invoke-ForensicCollection }
        'NetDeep' { $null = Invoke-NetworkDeepAnalysis }
        'Database' { Show-SqliteHistoryMenu }
        'Help' { Show-HelpText }
        'ConfigurationOnly' { }
        default { Show-MainMenu }
    }
    if ($SaveToDatabase -and $script:LastResult) {
        $null = Save-DiagnosticSnapshotToSQLite -Result $script:LastResult
    }
}
finally {
    Clear-PerfDiagState   # always tear down tracing sessions on exit (including Ctrl-C)
}
