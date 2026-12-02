<#
.SYNOPSIS
    Unified System Resource Diagnostic Tool for Windows.
.DESCRIPTION
    Provides CPU and memory analysis, hardware inventory, process health checks,
    network diagnostics, baseline creation/comparison, process management,
    report generation, executive on-screen summaries, optional detail saving, and CSV/JSON export.
.NOTES
    Version: 5.2
    Target: Windows PowerShell 5.1 or later
#>

#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [string]$OutputRoot = "$env:USERPROFILE\Desktop",
    [string]$BaselinePath = "$env:USERPROFILE\Desktop\system_baseline.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

if ($env:OS -ne "Windows_NT") {
    throw "This script is supported only on Windows."
}

#region Configuration
$Script:Version = "6.0"
$Script:Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$Script:OutputDirectory = Join-Path $OutputRoot "Diagnostics_$Script:Timestamp"
$Script:LogFile = Join-Path $Script:OutputDirectory "diagnostic.log"
$Script:ReportFile = Join-Path $Script:OutputDirectory "system_report.txt"
$Script:ReportJsonFile = Join-Path $Script:OutputDirectory "system_report.json"
$Script:ProblemReport = Join-Path $Script:OutputDirectory "problem_report.txt"
$Script:NetworkReport = Join-Path $Script:OutputDirectory "network_report.txt"
$Script:BaselineFile = $BaselinePath
$Script:LastResults = $null
$Script:LastResultName = $null
$Script:DownloadTestUrl = "https://speed.cloudflare.com/__down?bytes=5000000"
$Script:ProtectedProcessNames = @(
    "idle", "system", "registry", "smss", "csrss", "wininit",
    "services", "lsass", "winlogon", "fontdrvhost", "dwm", "svchost"
)

New-Item -ItemType Directory -Path $Script:OutputDirectory -Force | Out-Null
#endregion

#region Common Helpers
function Write-Log {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet("DEBUG", "INFO", "WARNING", "ERROR")][string]$Level = "INFO",
        [switch]$NoConsole
    )

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $entry = "[$timestamp] [$Level] $Message"
    Add-Content -LiteralPath $Script:LogFile -Value $entry -Encoding UTF8

    if (-not $NoConsole) {
        $color = switch ($Level) {
            "ERROR"   { "Red" }
            "WARNING" { "Yellow" }
            "DEBUG"   { "DarkGray" }
            default   { "Gray" }
        }
        Write-Host $entry -ForegroundColor $color
    }
}

function Show-Header {
    param(
        [Parameter(Mandatory = $true)][string]$Title,
        [ConsoleColor]$Color = [ConsoleColor]::Cyan
    )

    $line = "=" * 88
    Write-Host ""
    Write-Host $line -ForegroundColor $Color
    Write-Host ("  " + $Title) -ForegroundColor White
    Write-Host $line -ForegroundColor $Color
}

function Read-YesNo {
    param(
        [Parameter(Mandatory = $true)][string]$Prompt,
        [bool]$Default = $false
    )

    $suffix = if ($Default) { "Y/n" } else { "y/N" }
    $answer = Read-Host "$Prompt [$suffix]"
    if ([string]::IsNullOrWhiteSpace($answer)) {
        return $Default
    }

    return ($answer -match "^(y|yes)$")
}

function Get-ObjectPropertyValue {
    param(
        [AllowNull()]$InputObject,
        [Parameter(Mandatory = $true)][string]$Name,
        $Default = $null
    )

    if ($null -eq $InputObject) {
        return $Default
    }

    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property) {
        return $Default
    }

    return $property.Value
}

function Get-HealthColor {
    param([string]$Status)

    switch -Regex ($Status) {
        "^(Pass|Good|Normal|Healthy|Available)$" { return [ConsoleColor]::Green }
        "^(Warning|Warn|Degraded|Elevated|Attention|Limited)$" { return [ConsoleColor]::Yellow }
        "^(Fail|Failed|Poor|Critical|Unavailable)$" { return [ConsoleColor]::Red }
        default { return [ConsoleColor]::Cyan }
    }
}

function Write-StatusLine {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][string]$Value,
        [string]$Status = ""
    )

    $color = if ([string]::IsNullOrWhiteSpace($Status)) { [ConsoleColor]::Gray } else { Get-HealthColor -Status $Status }
    Write-Host ("  {0,-24}: {1}" -f $Label, $Value) -ForegroundColor $color
}

function Show-ConsoleTable {
    param(
        [AllowEmptyCollection()][object[]]$Data,
        [string[]]$Properties,
        [ValidateRange(1, 200)][int]$MaxRows = 10,
        [string]$EmptyMessage = "No data available."
    )

    $items = @($Data)
    if ($items.Count -eq 0) {
        Write-Host "  $EmptyMessage" -ForegroundColor DarkGray
        return
    }

    $display = @($items | Select-Object -First $MaxRows)
    if ($null -ne $Properties -and $Properties.Count -gt 0) {
        $display | Format-Table -Property $Properties -AutoSize -Wrap | Out-Host
    }
    else {
        $display | Format-Table -AutoSize -Wrap | Out-Host
    }

    if ($items.Count -gt $MaxRows) {
        Write-Host "  Showing $MaxRows of $($items.Count) records." -ForegroundColor DarkGray
    }
}

function Write-Findings {
    param(
        [string]$Title = "Key findings",
        [string[]]$Items,
        [ConsoleColor]$Color = [ConsoleColor]::Yellow
    )

    $values = @($Items | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($values.Count -eq 0) {
        return
    }

    Write-Host ""
    Write-Host "  $Title" -ForegroundColor White
    foreach ($item in $values) {
        Write-Host "    - $item" -ForegroundColor $Color
    }
}

function Save-DetailedData {
    param(
        [Parameter(Mandatory = $true)][string]$BaseName,
        [Parameter(Mandatory = $true)]$Data,
        [object[]]$TableData,
        [string[]]$TextLines
    )

    $safeName = $BaseName -replace "[^\w.-]", "_"
    $jsonPath = Join-Path $Script:OutputDirectory "$safeName.json"
    $Data | ConvertTo-Json -Depth 15 | Out-File -LiteralPath $jsonPath -Encoding UTF8
    Write-Host "  JSON: $jsonPath" -ForegroundColor Green

    $rows = @($TableData)
    if ($rows.Count -gt 0) {
        $csvPath = Join-Path $Script:OutputDirectory "$safeName.csv"
        try {
            $rows | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
            Write-Host "  CSV : $csvPath" -ForegroundColor Green
        }
        catch {
            Write-Host "  CSV export was skipped: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }

    $lines = @($TextLines)
    if ($lines.Count -gt 0) {
        $textPath = Join-Path $Script:OutputDirectory "$safeName.txt"
        $lines | Out-File -LiteralPath $textPath -Encoding UTF8
        Write-Host "  TXT : $textPath" -ForegroundColor Green
    }
}

function Offer-SaveDetails {
    param(
        [Parameter(Mandatory = $true)][string]$BaseName,
        [Parameter(Mandatory = $true)]$Data,
        [object[]]$TableData,
        [string[]]$TextLines
    )

    Write-Host ""
    if (Read-YesNo -Prompt "Save detailed results" -Default $false) {
        Save-DetailedData -BaseName $BaseName -Data $Data -TableData $TableData -TextLines $TextLines
    }
}

function Get-NetworkConfigurationRecords {
    $records = @()
    $configurations = @(Get-NetIPConfiguration -ErrorAction SilentlyContinue)

    foreach ($config in $configurations) {
        $interfaceIndex = [int](Get-ObjectPropertyValue -InputObject $config -Name "InterfaceIndex" -Default 0)
        $interfaceAlias = [string](Get-ObjectPropertyValue -InputObject $config -Name "InterfaceAlias" -Default "N/A")

        $ipv4 = @()
        foreach ($address in @(Get-ObjectPropertyValue -InputObject $config -Name "IPv4Address" -Default @())) {
            $ip = [string](Get-ObjectPropertyValue -InputObject $address -Name "IPAddress" -Default "")
            $prefix = Get-ObjectPropertyValue -InputObject $address -Name "PrefixLength" -Default $null
            if (-not [string]::IsNullOrWhiteSpace($ip)) {
                $ipv4 += if ($null -ne $prefix) { "$ip/$prefix" } else { $ip }
            }
        }

        $ipv6 = @()
        foreach ($address in @(Get-ObjectPropertyValue -InputObject $config -Name "IPv6Address" -Default @())) {
            $ip = [string](Get-ObjectPropertyValue -InputObject $address -Name "IPAddress" -Default "")
            $prefix = Get-ObjectPropertyValue -InputObject $address -Name "PrefixLength" -Default $null
            if (-not [string]::IsNullOrWhiteSpace($ip)) {
                $ipv6 += if ($null -ne $prefix) { "$ip/$prefix" } else { $ip }
            }
        }

        $gateways = @()
        foreach ($gateway in @(Get-ObjectPropertyValue -InputObject $config -Name "IPv4DefaultGateway" -Default @())) {
            $nextHop = [string](Get-ObjectPropertyValue -InputObject $gateway -Name "NextHop" -Default "")
            if (-not [string]::IsNullOrWhiteSpace($nextHop)) {
                $gateways += $nextHop
            }
        }

        $dnsServers = @()
        foreach ($dnsObject in @(Get-ObjectPropertyValue -InputObject $config -Name "DNSServer" -Default @())) {
            foreach ($server in @(Get-ObjectPropertyValue -InputObject $dnsObject -Name "ServerAddresses" -Default @())) {
                if (-not [string]::IsNullOrWhiteSpace([string]$server)) {
                    $dnsServers += [string]$server
                }
            }
        }

        $ipInterface = $null
        if ($interfaceIndex -gt 0) {
            $ipInterface = Invoke-Safe {
                Get-NetIPInterface -InterfaceIndex $interfaceIndex -AddressFamily IPv4 -ErrorAction Stop | Select-Object -First 1
            } $null
        }
        $dhcpMode = [string](Get-ObjectPropertyValue -InputObject $ipInterface -Name "Dhcp" -Default "Unknown")
        $interfaceMetric = Get-ObjectPropertyValue -InputObject $ipInterface -Name "InterfaceMetric" -Default $null

        $cimConfig = $null
        if ($interfaceIndex -gt 0) {
            $cimConfig = Invoke-Safe {
                Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "InterfaceIndex = $interfaceIndex" -ErrorAction Stop | Select-Object -First 1
            } $null
        }
        $dhcpServer = [string](Get-ObjectPropertyValue -InputObject $cimConfig -Name "DHCPServer" -Default "N/A")
        if ([string]::IsNullOrWhiteSpace($dhcpServer)) {
            $dhcpServer = "N/A"
        }

        $netProfile = Get-ObjectPropertyValue -InputObject $config -Name "NetProfile" -Default $null
        $profileName = [string](Get-ObjectPropertyValue -InputObject $netProfile -Name "Name" -Default "N/A")
        $networkCategory = [string](Get-ObjectPropertyValue -InputObject $netProfile -Name "NetworkCategory" -Default "N/A")

        if ($ipv4.Count -gt 0 -or $ipv6.Count -gt 0) {
            $records += [PSCustomObject]@{
                InterfaceAlias = $interfaceAlias
                InterfaceIndex = $interfaceIndex
                IPv4 = ($ipv4 -join ", ")
                IPv6 = ($ipv6 -join ", ")
                DefaultGateway = if ($gateways.Count -gt 0) { $gateways -join ", " } else { "N/A" }
                DnsServers = if ($dnsServers.Count -gt 0) { ($dnsServers | Select-Object -Unique) -join ", " } else { "N/A" }
                DhcpEnabled = if ($dhcpMode -eq "Enabled") { "Yes" } elseif ($dhcpMode -eq "Disabled") { "No" } else { "Unknown" }
                DhcpServer = $dhcpServer
                ProfileName = $profileName
                NetworkCategory = $networkCategory
                InterfaceMetric = $interfaceMetric
            }
        }
    }

    return $records
}

function Read-Integer {
    param(
        [Parameter(Mandatory = $true)][string]$Prompt,
        [int]$Default = 0,
        [int]$Minimum = 0,
        [int]$Maximum = [int]::MaxValue
    )

    while ($true) {
        $raw = Read-Host "$Prompt [default: $Default]"
        if ([string]::IsNullOrWhiteSpace($raw)) {
            return $Default
        }

        $value = 0
        if ([int]::TryParse($raw, [ref]$value) -and $value -ge $Minimum -and $value -le $Maximum) {
            return $value
        }

        Write-Host "Enter an integer between $Minimum and $Maximum." -ForegroundColor Yellow
    }
}

function Invoke-Safe {
    param(
        [Parameter(Mandatory = $true)][scriptblock]$Action,
        $Default = $null
    )

    try {
        return & $Action
    }
    catch {
        return $Default
    }
}

function Set-LastResult {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        $Data
    )

    $Script:LastResultName = $Name
    $Script:LastResults = $Data
}

function Get-LogicalProcessorCount {
    $count = Invoke-Safe { (Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors } 1
    if (-not $count -or $count -lt 1) {
        $count = 1
    }
    return [int]$count
}

function Get-SystemMemoryState {
    $os = Get-CimInstance Win32_OperatingSystem
    $totalMB = [double]$os.TotalVisibleMemorySize / 1KB
    $freeMB = [double]$os.FreePhysicalMemory / 1KB
    $usedMB = $totalMB - $freeMB

    $totalVirtualKB = [double](Get-ObjectPropertyValue -InputObject $os -Name "TotalVirtualMemorySize" -Default 0)
    $freeVirtualKB = [double](Get-ObjectPropertyValue -InputObject $os -Name "FreeVirtualMemory" -Default 0)
    $committedMB = if ($totalVirtualKB -gt 0) { ($totalVirtualKB - $freeVirtualKB) / 1KB } else { 0 }
    $commitLimitMB = if ($totalVirtualKB -gt 0) { $totalVirtualKB / 1KB } else { 0 }

    [PSCustomObject]@{
        TotalMemoryMB = [math]::Round($totalMB, 2)
        TotalMemoryGB = [math]::Round($totalMB / 1KB, 2)
        FreeMemoryMB = [math]::Round($freeMB, 2)
        FreeMemoryGB = [math]::Round($freeMB / 1KB, 2)
        UsedMemoryMB = [math]::Round($usedMB, 2)
        UsedMemoryGB = [math]::Round($usedMB / 1KB, 2)
        MemoryUsagePercent = if ($totalMB -gt 0) { [math]::Round(($usedMB / $totalMB) * 100, 2) } else { 0 }
        CommittedMemoryMB = [math]::Round($committedMB, 2)
        CommittedMemoryGB = [math]::Round($committedMB / 1KB, 2)
        CommitLimitMB = [math]::Round($commitLimitMB, 2)
        CommitLimitGB = [math]::Round($commitLimitMB / 1KB, 2)
        CommitUsagePercent = if ($commitLimitMB -gt 0) { [math]::Round(($committedMB / $commitLimitMB) * 100, 2) } else { 0 }
    }
}

function Get-SystemCpuLoad {
    try {
        $sample = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
        if ($null -ne $sample.PercentProcessorTime) {
            return [math]::Round([double]$sample.PercentProcessorTime, 2)
        }
    }
    catch {
        Write-Log "Formatted CPU counter unavailable: $($_.Exception.Message)" "DEBUG" -NoConsole
    }

    try {
        $loads = @(Get-CimInstance Win32_Processor | ForEach-Object { [double]$_.LoadPercentage })
        if ($loads.Count -gt 0) {
            return [math]::Round(($loads | Measure-Object -Average).Average, 2)
        }
    }
    catch {
        Write-Log "CPU LoadPercentage unavailable: $($_.Exception.Message)" "DEBUG" -NoConsole
    }

    return 0
}

function Get-AverageSystemCpuLoad {
    param(
        [ValidateRange(1, 300)][int]$DurationSeconds = 5,
        [switch]$Quiet
    )

    $samples = @()
    for ($i = 0; $i -lt $DurationSeconds; $i++) {
        $samples += Get-SystemCpuLoad
        if (-not $Quiet) {
            Write-Host "." -NoNewline
        }
        if ($i -lt ($DurationSeconds - 1)) {
            Start-Sleep -Seconds 1
        }
    }

    if (-not $Quiet) {
        Write-Host ""
    }

    if ($samples.Count -eq 0) {
        return 0
    }

    return [math]::Round(($samples | Measure-Object -Average).Average, 2)
}

function Get-ProcessSnapshot {
    [CmdletBinding()]
    param()

    $processes = @(Get-Process -ErrorAction SilentlyContinue)
    $processNameById = @{}
    foreach ($process in $processes) {
        $processNameById[[int]$process.Id] = $process.Name
    }

    $cimById = @{}
    try {
        foreach ($cimProcess in @(Get-CimInstance Win32_Process -ErrorAction Stop)) {
            $cimById[[int]$cimProcess.ProcessId] = $cimProcess
        }
    }
    catch {
        Write-Log "Unable to read Win32_Process metadata: $($_.Exception.Message)" "DEBUG" -NoConsole
    }

    $results = @()
    foreach ($process in $processes) {
        $id = [int]$process.Id
        $cim = $null
        if ($cimById.ContainsKey($id)) {
            $cim = $cimById[$id]
        }

        $parentId = 0
        if ($null -ne $cim) {
            $parentId = [int]$cim.ParentProcessId
        }

        $path = Invoke-Safe { $process.Path } $null
        if ([string]::IsNullOrWhiteSpace([string]$path) -and $null -ne $cim) {
            $path = $cim.ExecutablePath
        }

        $startTime = Invoke-Safe { $process.StartTime } $null
        $cpuSeconds = Invoke-Safe { [double]$process.CPU } 0
        $responding = Invoke-Safe { [bool]$process.Responding } $true
        $mainWindowHandle = Invoke-Safe { [int64]$process.MainWindowHandle } 0
        $windowTitle = Invoke-Safe { [string]$process.MainWindowTitle } ""
        $threadCount = Invoke-Safe { [int]$process.Threads.Count } 0
        $handleCount = Invoke-Safe { [int]$process.HandleCount } 0

        $parentName = "N/A"
        if ($parentId -gt 0 -and $processNameById.ContainsKey($parentId)) {
            $parentName = $processNameById[$parentId]
        }

        $results += [PSCustomObject]@{
            ProcessName = $process.Name
            PID = $id
            CPUSeconds = [math]::Round($cpuSeconds, 4)
            WorkingSetMB = [math]::Round(([double]$process.WorkingSet64 / 1MB), 2)
            PrivateMemoryMB = [math]::Round(([double]$process.PrivateMemorySize64 / 1MB), 2)
            VirtualMemoryMB = [math]::Round(([double]$process.VirtualMemorySize64 / 1MB), 2)
            Threads = $threadCount
            Handles = $handleCount
            ParentPID = $parentId
            ParentProcess = $parentName
            Path = if ([string]::IsNullOrWhiteSpace([string]$path)) { "N/A" } else { [string]$path }
            StartTime = $startTime
            HasWindow = ($mainWindowHandle -ne 0)
            Responding = $responding
            WindowTitle = if ([string]::IsNullOrWhiteSpace($windowTitle)) { "N/A" } else { $windowTitle }
        }
    }

    return $results
}

function Get-ProcessCpuSample {
    [CmdletBinding()]
    param(
        [ValidateRange(1, 3600)][int]$DurationSeconds = 5,
        [switch]$Quiet
    )

    $logicalProcessors = Get-LogicalProcessorCount
    $startTime = Get-Date
    $start = @(Get-ProcessSnapshot)
    $startById = @{}
    foreach ($item in $start) {
        $startById[[int]$item.PID] = $item
    }

    if (-not $Quiet) {
        Write-Host "Sampling process CPU for $DurationSeconds second(s)" -ForegroundColor Yellow
    }

    for ($i = 0; $i -lt $DurationSeconds; $i++) {
        if (-not $Quiet) {
            Write-Host "." -NoNewline
        }
        Start-Sleep -Seconds 1
    }

    if (-not $Quiet) {
        Write-Host ""
    }

    $end = @(Get-ProcessSnapshot)
    $elapsedSeconds = ((Get-Date) - $startTime).TotalSeconds
    if ($elapsedSeconds -le 0) {
        $elapsedSeconds = [double]$DurationSeconds
    }

    $results = @()

    foreach ($item in $end) {
        $deltaCpu = 0.0
        if ($startById.ContainsKey([int]$item.PID)) {
            $deltaCpu = [double]$item.CPUSeconds - [double]$startById[[int]$item.PID].CPUSeconds
            if ($deltaCpu -lt 0) {
                $deltaCpu = 0
            }
        }

        $cpuPercent = ($deltaCpu / $elapsedSeconds / $logicalProcessors) * 100
        if ($cpuPercent -gt 100) {
            $cpuPercent = 100
        }

        $results += [PSCustomObject]@{
            ProcessName = $item.ProcessName
            PID = $item.PID
            CPUPercent = [math]::Round($cpuPercent, 2)
            CPUSecondsDelta = [math]::Round($deltaCpu, 4)
            WorkingSetMB = $item.WorkingSetMB
            PrivateMemoryMB = $item.PrivateMemoryMB
            Threads = $item.Threads
            Handles = $item.Handles
            ParentPID = $item.ParentPID
            ParentProcess = $item.ParentProcess
            Path = $item.Path
            StartTime = $item.StartTime
            HasWindow = $item.HasWindow
            Responding = $item.Responding
            WindowTitle = $item.WindowTitle
        }
    }

    return @($results | Sort-Object CPUPercent, WorkingSetMB -Descending)
}

function Invoke-PingTest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Target,
        [ValidateRange(1, 100)][int]$Count = 4,
        [ValidateRange(100, 30000)][int]$TimeoutMilliseconds = 2000
    )

    $latencies = @()
    $errors = @()
    $ping = New-Object System.Net.NetworkInformation.Ping

    try {
        for ($i = 0; $i -lt $Count; $i++) {
            try {
                $reply = $ping.Send($Target, $TimeoutMilliseconds)
                if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    $latencies += [double]$reply.RoundtripTime
                }
                else {
                    $errors += [string]$reply.Status
                }
            }
            catch {
                $errors += $_.Exception.Message
            }

            if ($i -lt ($Count - 1)) {
                Start-Sleep -Milliseconds 250
            }
        }
    }
    finally {
        $ping.Dispose()
    }

    $received = $latencies.Count
    $lost = $Count - $received
    $packetLoss = if ($Count -gt 0) { ($lost / [double]$Count) * 100 } else { 100 }

    $jitter = 0.0
    if ($latencies.Count -gt 1) {
        $differences = @()
        for ($index = 1; $index -lt $latencies.Count; $index++) {
            $differences += [math]::Abs($latencies[$index] - $latencies[$index - 1])
        }
        $jitter = ($differences | Measure-Object -Average).Average
    }

    [PSCustomObject]@{
        Target = $Target
        Sent = $Count
        Received = $received
        Lost = $lost
        PacketLossPercent = [math]::Round($packetLoss, 2)
        AverageLatencyMs = if ($received -gt 0) { [math]::Round(($latencies | Measure-Object -Average).Average, 2) } else { $null }
        MinimumLatencyMs = if ($received -gt 0) { [math]::Round(($latencies | Measure-Object -Minimum).Minimum, 2) } else { $null }
        MaximumLatencyMs = if ($received -gt 0) { [math]::Round(($latencies | Measure-Object -Maximum).Maximum, 2) } else { $null }
        AverageJitterMs = if ($received -gt 1) { [math]::Round($jitter, 2) } else { $null }
        Status = if ($received -gt 0) { "Success" } else { "Failed" }
        Errors = ($errors -join "; ")
    }
}

function Test-TcpPort {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$ComputerName,
        [ValidateRange(1, 65535)][int]$Port,
        [ValidateRange(100, 30000)][int]$TimeoutMilliseconds = 3000
    )

    $client = New-Object System.Net.Sockets.TcpClient
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $asyncResult = $client.BeginConnect($ComputerName, $Port, $null, $null)
        $connected = $asyncResult.AsyncWaitHandle.WaitOne($TimeoutMilliseconds, $false)
        if (-not $connected) {
            return [PSCustomObject]@{
                ComputerName = $ComputerName
                Port = $Port
                Connected = $false
                LatencyMs = $null
                Error = "Connection timed out"
            }
        }

        $client.EndConnect($asyncResult)
        $stopwatch.Stop()
        return [PSCustomObject]@{
            ComputerName = $ComputerName
            Port = $Port
            Connected = $true
            LatencyMs = [math]::Round($stopwatch.Elapsed.TotalMilliseconds, 2)
            Error = ""
        }
    }
    catch {
        $stopwatch.Stop()
        return [PSCustomObject]@{
            ComputerName = $ComputerName
            Port = $Port
            Connected = $false
            LatencyMs = $null
            Error = $_.Exception.Message
        }
    }
    finally {
        $client.Close()
    }
}

function Get-WiFiConnectionInfo {
    $results = @()
    $wifiAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
        $_.InterfaceDescription -match "Wireless|Wi-Fi|802\.11|WLAN" -or
        $_.Name -match "Wi-Fi|Wireless|WLAN"
    })

    $wifiCommand = Get-Command Get-NetAdapterWiFiInfo -ErrorAction SilentlyContinue
    if ($null -ne $wifiCommand) {
        foreach ($adapter in $wifiAdapters) {
            try {
                $wifi = Get-NetAdapterWiFiInfo -Name $adapter.Name -ErrorAction Stop
                $results += [PSCustomObject]@{
                    Name = $adapter.Name
                    Description = $adapter.InterfaceDescription
                    Status = [string]$adapter.Status
                    LinkSpeed = [string]$adapter.LinkSpeed
                    MacAddress = [string]$adapter.MacAddress
                    SSID = [string]$wifi.SSID
                    SignalPercent = [int]$wifi.SignalQuality
                    RadioType = [string]$wifi.RadioType
                    Band = [string]$wifi.Band
                    Channel = [string]$wifi.Channel
                    Authentication = [string]$wifi.Authentication
                    Cipher = [string]$wifi.Cipher
                    Source = "Get-NetAdapterWiFiInfo"
                }
            }
            catch {
                Write-Log "Unable to query Wi-Fi details for $($adapter.Name): $($_.Exception.Message)" "DEBUG" -NoConsole
            }
        }
    }

    if ($results.Count -eq 0) {
        $netshOutput = @()
        try {
            $netshOutput = @(& netsh.exe wlan show interfaces 2>$null)
        }
        catch {
            $netshOutput = @()
        }

        $ssid = ""
        $signal = 0
        $radio = ""
        $channel = ""
        foreach ($line in $netshOutput) {
            if ($line -match "^\s*SSID\s*:\s*(.+)$" -and $line -notmatch "BSSID") {
                $ssid = $Matches[1].Trim()
            }
            elseif ($line -match "^\s*(?:Signal|الإشارة)\s*:\s*(\d+)%") {
                $signal = [int]$Matches[1]
            }
            elseif ($line -match "^\s*(?:Radio type|نوع الراديو)\s*:\s*(.+)$") {
                $radio = $Matches[1].Trim()
            }
            elseif ($line -match "^\s*(?:Channel|القناة)\s*:\s*(.+)$") {
                $channel = $Matches[1].Trim()
            }
        }

        foreach ($adapter in $wifiAdapters) {
            $results += [PSCustomObject]@{
                Name = $adapter.Name
                Description = $adapter.InterfaceDescription
                Status = [string]$adapter.Status
                LinkSpeed = [string]$adapter.LinkSpeed
                MacAddress = [string]$adapter.MacAddress
                SSID = if ([string]::IsNullOrWhiteSpace($ssid)) { "N/A" } else { $ssid }
                SignalPercent = $signal
                RadioType = if ([string]::IsNullOrWhiteSpace($radio)) { "N/A" } else { $radio }
                Band = "N/A"
                Channel = if ([string]::IsNullOrWhiteSpace($channel)) { "N/A" } else { $channel }
                Authentication = "N/A"
                Cipher = "N/A"
                Source = "netsh/basic adapter data"
            }
        }
    }

    return $results
}
#endregion

#region CPU Analysis
function Get-CPUAnalysis {
    [CmdletBinding()]
    param(
        [ValidateRange(1, 3600)][int]$Duration = 5,
        [string]$Mode = "Real-time",
        [switch]$Quiet
    )

    Write-Log "Starting CPU analysis. Mode=$Mode; Duration=$Duration seconds" "INFO" -NoConsole
    $results = @(Get-ProcessCpuSample -DurationSeconds $Duration -Quiet:$Quiet)
    $sampledCpuTotal = ($results | Measure-Object -Property CPUPercent -Sum).Sum
    $systemCpu = if ($null -ne $sampledCpuTotal) { [math]::Round([math]::Min(100, [double]$sampledCpuTotal), 2) } else { Get-SystemCpuLoad }
    $top = @($results | Select-Object -First 10)
    $highCpu = @($results | Where-Object { [double]$_.CPUPercent -ge 50 })
    $status = if ($systemCpu -ge 90) { "Critical" } elseif ($systemCpu -ge 75) { "Elevated" } else { "Normal" }

    $findings = @()
    if ($top.Count -gt 0) {
        $findings += "Highest process: $($top[0].ProcessName) (PID $($top[0].PID)) at $($top[0].CPUPercent)% CPU."
    }
    if ($highCpu.Count -gt 0) {
        $findings += "$($highCpu.Count) process(es) used at least 50% CPU during the sample."
    }
    if ($systemCpu -ge 75) {
        $findings += "Sustained system CPU above 75% can cause responsiveness problems; repeat observation for confirmation."
    }
    elseif ($systemCpu -lt 25) {
        $findings += "No system-wide CPU pressure was observed at the end of the sample."
    }

    $details = [ordered]@{
        CollectedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        Mode = $Mode
        DurationSeconds = $Duration
        SystemCPUPercent = $systemCpu
        LogicalProcessors = Get-LogicalProcessorCount
        Status = $status
        Findings = $findings
        Processes = $results
    }

    if (-not $Quiet) {
        Show-Header "CPU ANALYSIS - $Mode"
        Write-StatusLine -Label "Overall status" -Value $status -Status $status
        Write-StatusLine -Label "System CPU" -Value "$systemCpu%" -Status $status
        Write-StatusLine -Label "Sample duration" -Value "$Duration seconds"
        Write-StatusLine -Label "Logical processors" -Value "$(Get-LogicalProcessorCount)"
        Write-StatusLine -Label "Processes sampled" -Value "$($results.Count)"
        Write-Host ""
        Write-Host "  Top CPU consumers" -ForegroundColor White
        Show-ConsoleTable -Data $top -Properties @("ProcessName", "PID", "CPUPercent", "WorkingSetMB", "Threads", "ParentProcess") -MaxRows 10
        Write-Findings -Items $findings
        Offer-SaveDetails -BaseName ("cpu_analysis_{0}" -f ($Mode -replace "[^\w-]", "_")) -Data $details -TableData $results
    }

    return $results
}

function Get-HistoricalCPUAnalysis {
    [CmdletBinding()]
    param(
        [ValidateRange(1, 1440)][int]$Minutes = 1,
        [ValidateRange(2, 300)][int]$IntervalSeconds = 10,
        [ValidateRange(1, 30)][int]$SampleSeconds = 2,
        [switch]$Quiet
    )

    if ($SampleSeconds -ge $IntervalSeconds) {
        $SampleSeconds = [math]::Max(1, $IntervalSeconds - 1)
    }

    $totalSeconds = $Minutes * 60
    $sampleCount = [math]::Max(1, [math]::Floor($totalSeconds / $IntervalSeconds))
    $aggregate = @{}
    $systemCpuSamples = @()

    Write-Log "Starting CPU observation. Minutes=$Minutes; Interval=$IntervalSeconds; Samples=$sampleCount" "INFO" -NoConsole
    if (-not $Quiet) {
        Write-Host "Collecting $sampleCount CPU samples..." -ForegroundColor Yellow
    }

    for ($sampleIndex = 1; $sampleIndex -le $sampleCount; $sampleIndex++) {
        $sample = @(Get-ProcessCpuSample -DurationSeconds $SampleSeconds -Quiet)
        $sampledCpuTotal = ($sample | Measure-Object -Property CPUPercent -Sum).Sum
        $systemCpuSamples += if ($null -ne $sampledCpuTotal) { [math]::Round([math]::Min(100, [double]$sampledCpuTotal), 2) } else { Get-SystemCpuLoad }
        foreach ($item in $sample) {
            $key = [string]$item.PID
            if (-not $aggregate.ContainsKey($key)) {
                $aggregate[$key] = [ordered]@{
                    ProcessName = $item.ProcessName
                    PID = $item.PID
                    Values = @()
                    MemoryValues = @()
                    Path = $item.Path
                }
            }

            $aggregate[$key].Values += [double]$item.CPUPercent
            $aggregate[$key].MemoryValues += [double]$item.WorkingSetMB
        }

        if (-not $Quiet) {
            Write-Host ("  Sample {0}/{1} completed." -f $sampleIndex, $sampleCount) -ForegroundColor DarkGray
        }

        if ($sampleIndex -lt $sampleCount) {
            $sleepSeconds = $IntervalSeconds - $SampleSeconds
            if ($sleepSeconds -gt 0) {
                Start-Sleep -Seconds $sleepSeconds
            }
        }
    }

    $results = @()
    foreach ($entry in $aggregate.Values) {
        $values = @($entry.Values)
        $memoryValues = @($entry.MemoryValues)
        $results += [PSCustomObject]@{
            ProcessName = $entry.ProcessName
            PID = $entry.PID
            AverageCPUPercent = [math]::Round(($values | Measure-Object -Average).Average, 2)
            MaximumCPUPercent = [math]::Round(($values | Measure-Object -Maximum).Maximum, 2)
            MinimumCPUPercent = [math]::Round(($values | Measure-Object -Minimum).Minimum, 2)
            AverageWorkingSetMB = [math]::Round(($memoryValues | Measure-Object -Average).Average, 2)
            SampleCount = $values.Count
            Path = $entry.Path
        }
    }

    $results = @($results | Sort-Object AverageCPUPercent -Descending)
    $averageSystemCpu = if ($systemCpuSamples.Count -gt 0) { [math]::Round(($systemCpuSamples | Measure-Object -Average).Average, 2) } else { 0 }
    $maximumSystemCpu = if ($systemCpuSamples.Count -gt 0) { [math]::Round(($systemCpuSamples | Measure-Object -Maximum).Maximum, 2) } else { 0 }
    $status = if ($averageSystemCpu -ge 85 -or $maximumSystemCpu -ge 95) { "Critical" } elseif ($averageSystemCpu -ge 65 -or $maximumSystemCpu -ge 85) { "Elevated" } else { "Normal" }
    $top = @($results | Select-Object -First 10)

    $findings = @()
    if ($top.Count -gt 0) {
        $findings += "Highest average process CPU: $($top[0].ProcessName) at $($top[0].AverageCPUPercent)% (maximum $($top[0].MaximumCPUPercent)%)."
    }
    if ($maximumSystemCpu -ge 85) {
        $findings += "System CPU reached $maximumSystemCpu%; correlate the timestamp with workload or scheduled tasks."
    }
    if ($averageSystemCpu -lt 50) {
        $findings += "Average system CPU remained below 50% during the observation window."
    }

    $details = [ordered]@{
        CollectedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        DurationMinutes = $Minutes
        IntervalSeconds = $IntervalSeconds
        SampleSeconds = $SampleSeconds
        SampleCount = $sampleCount
        AverageSystemCPUPercent = $averageSystemCpu
        MaximumSystemCPUPercent = $maximumSystemCpu
        Status = $status
        Findings = $findings
        Processes = $results
    }

    if (-not $Quiet) {
        Show-Header "CPU OBSERVATION - $Minutes MINUTE(S)"
        Write-StatusLine -Label "Overall status" -Value $status -Status $status
        Write-StatusLine -Label "Average system CPU" -Value "$averageSystemCpu%" -Status $status
        Write-StatusLine -Label "Maximum system CPU" -Value "$maximumSystemCpu%" -Status $(if ($maximumSystemCpu -ge 85) { "Elevated" } else { "Normal" })
        Write-StatusLine -Label "Samples" -Value "$sampleCount at $IntervalSeconds-second intervals"
        Write-Host ""
        Write-Host "  Top sustained CPU consumers" -ForegroundColor White
        Show-ConsoleTable -Data $top -Properties @("ProcessName", "PID", "AverageCPUPercent", "MaximumCPUPercent", "AverageWorkingSetMB", "SampleCount") -MaxRows 10
        Write-Findings -Items $findings
        Offer-SaveDetails -BaseName "cpu_observation" -Data $details -TableData $results
    }

    return $results
}

#endregion

#region Memory Analysis
function Get-MemoryAnalysis {
    [CmdletBinding()]
    param([switch]$Quiet)

    Write-Log "Starting memory analysis" "INFO" -NoConsole
    $memory = Get-SystemMemoryState
    $processes = @(Get-ProcessSnapshot | Sort-Object WorkingSetMB -Descending)

    $results = @()
    foreach ($process in $processes) {
        $results += [PSCustomObject]@{
            ProcessName = $process.ProcessName
            PID = $process.PID
            WorkingSetMB = $process.WorkingSetMB
            PrivateMemoryMB = $process.PrivateMemoryMB
            VirtualMemoryMB = $process.VirtualMemoryMB
            PhysicalMemorySharePercent = if ($memory.TotalMemoryMB -gt 0) { [math]::Round(($process.WorkingSetMB / $memory.TotalMemoryMB) * 100, 2) } else { 0 }
            Threads = $process.Threads
            Handles = $process.Handles
            ParentPID = $process.ParentPID
            ParentProcess = $process.ParentProcess
            Path = $process.Path
            StartTime = $process.StartTime
        }
    }

    $status = if ($memory.MemoryUsagePercent -ge 90 -or $memory.FreeMemoryGB -lt 0.5) { "Critical" } elseif ($memory.MemoryUsagePercent -ge 80 -or $memory.FreeMemoryGB -lt 1) { "Elevated" } elseif ($memory.MemoryUsagePercent -ge 70) { "Attention" } else { "Normal" }
    $top = @($results | Select-Object -First 10)
    $largeProcesses = @($results | Where-Object { [double]$_.WorkingSetMB -ge 1024 })
    $topFiveTotal = [math]::Round((($results | Select-Object -First 5 | Measure-Object -Property WorkingSetMB -Sum).Sum), 2)

    $findings = @()
    if ($top.Count -gt 0) {
        $findings += "Largest working set: $($top[0].ProcessName) (PID $($top[0].PID)) using $($top[0].WorkingSetMB) MB."
    }
    $findings += "Top five processes account for $topFiveTotal MB of physical working set."
    if ($largeProcesses.Count -gt 0) {
        $findings += "$($largeProcesses.Count) process(es) use at least 1 GB of working set."
    }
    if ($status -eq "Normal") {
        $findings += "Current physical memory pressure is within the configured normal range."
    }
    else {
        $findings += "Review high private-memory processes and repeat observation to distinguish workload from a leak."
    }

    $details = [ordered]@{
        CollectedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        Status = $status
        Memory = $memory
        Findings = $findings
        Processes = $results
    }

    if (-not $Quiet) {
        Show-Header "MEMORY ANALYSIS"
        Write-StatusLine -Label "Overall status" -Value $status -Status $status
        Write-StatusLine -Label "Physical memory" -Value "$($memory.UsedMemoryGB) GB used of $($memory.TotalMemoryGB) GB ($($memory.MemoryUsagePercent)%)" -Status $status
        Write-StatusLine -Label "Available memory" -Value "$($memory.FreeMemoryGB) GB"
        Write-StatusLine -Label "Committed memory" -Value "$($memory.CommittedMemoryGB) GB of $($memory.CommitLimitGB) GB ($($memory.CommitUsagePercent)%)"
        Write-StatusLine -Label "Process count" -Value "$($results.Count)"
        Write-Host ""
        Write-Host "  Top memory consumers" -ForegroundColor White
        Show-ConsoleTable -Data $top -Properties @("ProcessName", "PID", "WorkingSetMB", "PrivateMemoryMB", "PhysicalMemorySharePercent", "Threads", "Handles") -MaxRows 10
        Write-Findings -Items $findings
        Offer-SaveDetails -BaseName "memory_analysis" -Data $details -TableData $results
    }

    return $results
}

function Get-HistoricalMemoryAnalysis {
    [CmdletBinding()]
    param(
        [ValidateRange(1, 1440)][int]$Minutes = 1,
        [ValidateRange(2, 300)][int]$IntervalSeconds = 10,
        [switch]$Quiet
    )

    $totalSeconds = $Minutes * 60
    $sampleCount = [math]::Max(1, [math]::Floor($totalSeconds / $IntervalSeconds))
    $aggregate = @{}
    $systemSamples = @()

    Write-Log "Starting memory observation. Minutes=$Minutes; Interval=$IntervalSeconds; Samples=$sampleCount" "INFO" -NoConsole
    if (-not $Quiet) {
        Write-Host "Collecting $sampleCount memory samples..." -ForegroundColor Yellow
    }

    for ($sampleIndex = 1; $sampleIndex -le $sampleCount; $sampleIndex++) {
        $systemSamples += Get-SystemMemoryState
        $snapshot = @(Get-ProcessSnapshot)

        foreach ($item in $snapshot) {
            $key = [string]$item.PID
            if (-not $aggregate.ContainsKey($key)) {
                $aggregate[$key] = [ordered]@{
                    ProcessName = $item.ProcessName
                    PID = $item.PID
                    WorkingSetValues = @()
                    PrivateValues = @()
                    Path = $item.Path
                }
            }

            $aggregate[$key].WorkingSetValues += [double]$item.WorkingSetMB
            $aggregate[$key].PrivateValues += [double]$item.PrivateMemoryMB
        }

        if (-not $Quiet) {
            Write-Host ("  Sample {0}/{1} completed." -f $sampleIndex, $sampleCount) -ForegroundColor DarkGray
        }

        if ($sampleIndex -lt $sampleCount) {
            Start-Sleep -Seconds $IntervalSeconds
        }
    }

    $results = @()
    foreach ($entry in $aggregate.Values) {
        $workingValues = @($entry.WorkingSetValues)
        $privateValues = @($entry.PrivateValues)
        $firstWorking = if ($workingValues.Count -gt 0) { [double]$workingValues[0] } else { 0 }
        $lastWorking = if ($workingValues.Count -gt 0) { [double]$workingValues[$workingValues.Count - 1] } else { 0 }
        $growthMB = $lastWorking - $firstWorking
        $results += [PSCustomObject]@{
            ProcessName = $entry.ProcessName
            PID = $entry.PID
            AverageWorkingSetMB = [math]::Round(($workingValues | Measure-Object -Average).Average, 2)
            MaximumWorkingSetMB = [math]::Round(($workingValues | Measure-Object -Maximum).Maximum, 2)
            MinimumWorkingSetMB = [math]::Round(($workingValues | Measure-Object -Minimum).Minimum, 2)
            GrowthMB = [math]::Round($growthMB, 2)
            GrowthPercent = if ($firstWorking -gt 0) { [math]::Round(($growthMB / $firstWorking) * 100, 2) } else { 0 }
            AveragePrivateMemoryMB = [math]::Round(($privateValues | Measure-Object -Average).Average, 2)
            SampleCount = $workingValues.Count
            Path = $entry.Path
        }
    }

    $results = @($results | Sort-Object AverageWorkingSetMB -Descending)
    $averageFreeMemory = [math]::Round(($systemSamples.FreeMemoryMB | Measure-Object -Average).Average, 2)
    $minimumFreeMemory = [math]::Round(($systemSamples.FreeMemoryMB | Measure-Object -Minimum).Minimum, 2)
    $averageUsage = [math]::Round(($systemSamples.MemoryUsagePercent | Measure-Object -Average).Average, 2)
    $maximumUsage = [math]::Round(($systemSamples.MemoryUsagePercent | Measure-Object -Maximum).Maximum, 2)
    $status = if ($maximumUsage -ge 90 -or $minimumFreeMemory -lt 512) { "Critical" } elseif ($averageUsage -ge 80 -or $minimumFreeMemory -lt 1024) { "Elevated" } elseif ($averageUsage -ge 70) { "Attention" } else { "Normal" }
    $top = @($results | Select-Object -First 10)
    $growth = @($results | Where-Object { $_.GrowthMB -gt 0 } | Sort-Object GrowthMB -Descending | Select-Object -First 8)

    $findings = @()
    if ($top.Count -gt 0) {
        $findings += "Highest average working set: $($top[0].ProcessName) at $($top[0].AverageWorkingSetMB) MB."
    }
    if ($growth.Count -gt 0 -and $growth[0].GrowthMB -ge 100) {
        $findings += "Largest observed growth: $($growth[0].ProcessName) increased by $($growth[0].GrowthMB) MB."
    }
    if ($status -eq "Normal") {
        $findings += "No sustained system memory pressure was observed."
    }
    else {
        $findings += "Sustained or peak memory pressure requires correlation with application workload and page-file activity."
    }

    $details = [ordered]@{
        CollectedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        DurationMinutes = $Minutes
        IntervalSeconds = $IntervalSeconds
        SampleCount = $sampleCount
        Status = $status
        AverageFreeMemoryMB = $averageFreeMemory
        MinimumFreeMemoryMB = $minimumFreeMemory
        AverageMemoryUsagePercent = $averageUsage
        MaximumMemoryUsagePercent = $maximumUsage
        Findings = $findings
        SystemSamples = $systemSamples
        Processes = $results
    }

    if (-not $Quiet) {
        Show-Header "MEMORY OBSERVATION - $Minutes MINUTE(S)"
        Write-StatusLine -Label "Overall status" -Value $status -Status $status
        Write-StatusLine -Label "Average memory usage" -Value "$averageUsage%" -Status $status
        Write-StatusLine -Label "Maximum memory usage" -Value "$maximumUsage%" -Status $(if ($maximumUsage -ge 85) { "Elevated" } else { "Normal" })
        Write-StatusLine -Label "Minimum free memory" -Value "$minimumFreeMemory MB"
        Write-StatusLine -Label "Samples" -Value "$sampleCount at $IntervalSeconds-second intervals"
        Write-Host ""
        Write-Host "  Top memory consumers by average" -ForegroundColor White
        Show-ConsoleTable -Data $top -Properties @("ProcessName", "PID", "AverageWorkingSetMB", "MaximumWorkingSetMB", "GrowthMB", "AveragePrivateMemoryMB") -MaxRows 10
        if ($growth.Count -gt 0) {
            Write-Host ""
            Write-Host "  Largest working-set growth" -ForegroundColor White
            Show-ConsoleTable -Data $growth -Properties @("ProcessName", "PID", "GrowthMB", "GrowthPercent", "AverageWorkingSetMB", "MaximumWorkingSetMB") -MaxRows 8
        }
        Write-Findings -Items $findings
        Offer-SaveDetails -BaseName "memory_observation" -Data $details -TableData $results
    }

    return $results
}

#endregion

#region Hardware Information
function Get-HardwareInformation {
    [CmdletBinding()]
    param([switch]$Quiet)

    Write-Log "Collecting hardware information" "INFO" -NoConsole
    $computer = Get-CimInstance Win32_ComputerSystem
    $os = Get-CimInstance Win32_OperatingSystem
    $processors = @(Get-CimInstance Win32_Processor)
    $memoryModules = @(Get-CimInstance Win32_PhysicalMemory)
    $memoryArrays = @(Get-CimInstance Win32_PhysicalMemoryArray)
    $disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3")
    $gpus = @(Get-CimInstance Win32_VideoController | Where-Object { $_.Name -notmatch "Remote|Virtual" })

    $maxMemoryBytes = 0.0
    foreach ($array in $memoryArrays) {
        $extendedCapacity = [double](Get-ObjectPropertyValue -InputObject $array -Name "ExtendedMaxCapacity" -Default 0)
        $legacyCapacity = [double](Get-ObjectPropertyValue -InputObject $array -Name "MaxCapacity" -Default 0)
        if ($extendedCapacity -gt 0) {
            $maxMemoryBytes += ($extendedCapacity * 1KB)
        }
        elseif ($legacyCapacity -gt 0) {
            $maxMemoryBytes += ($legacyCapacity * 1KB)
        }
    }

    $cpuInfo = @()
    foreach ($cpu in $processors) {
        $cpuInfo += [PSCustomObject]@{
            Name = ([string]$cpu.Name).Trim()
            Manufacturer = $cpu.Manufacturer
            Socket = $cpu.SocketDesignation
            PhysicalCores = $cpu.NumberOfCores
            LogicalProcessors = $cpu.NumberOfLogicalProcessors
            MaxClockMHz = $cpu.MaxClockSpeed
            CurrentClockMHz = $cpu.CurrentClockSpeed
            L2CacheKB = $cpu.L2CacheSize
            L3CacheKB = $cpu.L3CacheSize
            LoadPercent = $cpu.LoadPercentage
            Status = $cpu.Status
        }
    }

    $memoryInfo = @()
    foreach ($module in $memoryModules) {
        $memoryInfo += [PSCustomObject]@{
            DeviceLocator = $module.DeviceLocator
            BankLabel = $module.BankLabel
            CapacityGB = [math]::Round(([double]$module.Capacity / 1GB), 2)
            SpeedMHz = $module.Speed
            ConfiguredClockMHz = $module.ConfiguredClockSpeed
            Manufacturer = ([string]$module.Manufacturer).Trim()
            PartNumber = ([string]$module.PartNumber).Trim()
            SerialNumber = ([string]$module.SerialNumber).Trim()
            FormFactorCode = $module.FormFactor
            MemoryTypeCode = $module.SMBIOSMemoryType
        }
    }

    $diskInfo = @()
    foreach ($disk in $disks) {
        $sizeGB = if ($disk.Size) { [math]::Round(([double]$disk.Size / 1GB), 2) } else { 0 }
        $freeGB = if ($disk.FreeSpace) { [math]::Round(([double]$disk.FreeSpace / 1GB), 2) } else { 0 }
        $usedPercent = if ([double]$disk.Size -gt 0) { [math]::Round((([double]$disk.Size - [double]$disk.FreeSpace) / [double]$disk.Size) * 100, 2) } else { 0 }

        $diskInfo += [PSCustomObject]@{
            Drive = $disk.DeviceID
            VolumeName = $disk.VolumeName
            FileSystem = $disk.FileSystem
            TotalGB = $sizeGB
            FreeGB = $freeGB
            UsedPercent = $usedPercent
            Status = if ($usedPercent -ge 95) { "Critical" } elseif ($usedPercent -ge 85) { "Warning" } else { "Normal" }
        }
    }

    $gpuInfo = @()
    foreach ($gpu in $gpus) {
        $adapterRam = [double](Get-ObjectPropertyValue -InputObject $gpu -Name "AdapterRAM" -Default 0)
        $gpuInfo += [PSCustomObject]@{
            Name = $gpu.Name
            DriverVersion = $gpu.DriverVersion
            DriverDate = $gpu.DriverDate
            Resolution = if ($gpu.CurrentHorizontalResolution -and $gpu.CurrentVerticalResolution) { "$($gpu.CurrentHorizontalResolution)x$($gpu.CurrentVerticalResolution)" } else { "N/A" }
            RefreshRateHz = $gpu.CurrentRefreshRate
            AdapterMemoryGB = if ($adapterRam -gt 0) { [math]::Round(($adapterRam / 1GB), 2) } else { $null }
        }
    }

    $memoryState = Get-SystemMemoryState
    $diskWarnings = @($diskInfo | Where-Object { $_.Status -ne "Normal" })
    $overallStatus = if (@($diskInfo | Where-Object { $_.Status -eq "Critical" }).Count -gt 0) { "Critical" } elseif ($diskWarnings.Count -gt 0 -or $memoryState.MemoryUsagePercent -ge 80) { "Warning" } else { "Healthy" }

    $findings = @()
    if ($cpuInfo.Count -gt 0) {
        $findings += "CPU: $($cpuInfo[0].Name), $($cpuInfo[0].PhysicalCores) core(s), $($cpuInfo[0].LogicalProcessors) logical processor(s)."
    }
    $findings += "Installed memory: $($memoryState.TotalMemoryGB) GB across $($memoryInfo.Count) detected module(s)."
    if ($diskWarnings.Count -gt 0) {
        foreach ($disk in $diskWarnings) {
            $findings += "Drive $($disk.Drive) is $($disk.UsedPercent)% used with $($disk.FreeGB) GB free."
        }
    }
    else {
        $findings += "No fixed drive exceeded 85% utilization."
    }

    $hardware = [ordered]@{
        CollectedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        OverallStatus = $overallStatus
        Findings = $findings
        System = [ordered]@{
            ComputerName = $env:COMPUTERNAME
            Manufacturer = $computer.Manufacturer
            Model = $computer.Model
            SystemType = $computer.SystemType
            Domain = $computer.Domain
            OperatingSystem = $os.Caption
            OSVersion = $os.Version
            OSBuild = $os.BuildNumber
            LastBoot = $os.LastBootUpTime
            UptimeHours = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 2)
        }
        CPU = $cpuInfo
        Memory = [ordered]@{
            State = $memoryState
            InstalledModules = $memoryInfo
            PhysicalSlots = ($memoryArrays | Measure-Object -Property MemoryDevices -Sum).Sum
            MaximumSupportedGB = if ($maxMemoryBytes -gt 0) { [math]::Round($maxMemoryBytes / 1GB, 2) } else { $null }
        }
        Disks = $diskInfo
        GPUs = $gpuInfo
    }

    if (-not $Quiet) {
        Show-Header "HARDWARE INFORMATION"
        Write-StatusLine -Label "Overall status" -Value $overallStatus -Status $overallStatus
        Write-StatusLine -Label "Computer" -Value "$($hardware.System.Manufacturer) $($hardware.System.Model)"
        Write-StatusLine -Label "Operating system" -Value "$($hardware.System.OperatingSystem) build $($hardware.System.OSBuild)"
        Write-StatusLine -Label "Uptime" -Value "$($hardware.System.UptimeHours) hours"
        Write-StatusLine -Label "Installed memory" -Value "$($memoryState.TotalMemoryGB) GB ($($memoryState.MemoryUsagePercent)% currently used)"
        if ($cpuInfo.Count -gt 0) {
            Write-StatusLine -Label "Processor" -Value "$($cpuInfo[0].Name)"
        }
        Write-Host ""
        Write-Host "  Processor" -ForegroundColor White
        Show-ConsoleTable -Data $cpuInfo -Properties @("Name", "PhysicalCores", "LogicalProcessors", "MaxClockMHz", "CurrentClockMHz", "LoadPercent") -MaxRows 4
        Write-Host ""
        Write-Host "  Memory modules" -ForegroundColor White
        Show-ConsoleTable -Data $memoryInfo -Properties @("DeviceLocator", "CapacityGB", "SpeedMHz", "ConfiguredClockMHz", "Manufacturer", "PartNumber") -MaxRows 12
        Write-Host ""
        Write-Host "  Fixed drives" -ForegroundColor White
        Show-ConsoleTable -Data $diskInfo -Properties @("Drive", "VolumeName", "FileSystem", "TotalGB", "FreeGB", "UsedPercent", "Status") -MaxRows 12
        if ($gpuInfo.Count -gt 0) {
            Write-Host ""
            Write-Host "  Graphics adapters" -ForegroundColor White
            Show-ConsoleTable -Data $gpuInfo -Properties @("Name", "DriverVersion", "Resolution", "RefreshRateHz", "AdapterMemoryGB") -MaxRows 8
        }
        Write-Findings -Items $findings
        Offer-SaveDetails -BaseName "hardware_information" -Data $hardware -TableData $diskInfo
    }

    return $hardware
}

#endregion

#region Baseline
function Set-SystemBaseline {
    [CmdletBinding()]
    param(
        [ValidateRange(2, 120)][int]$SampleSeconds = 10,
        [switch]$Quiet
    )

    Write-Log "Creating system baseline with a $SampleSeconds second sample" "INFO" -NoConsole
    if (-not $Quiet) {
        Show-Header "CREATE SYSTEM BASELINE"
        Write-Host "  Keep the system in a normal, representative state during sampling." -ForegroundColor Yellow
    }

    $memoryStart = Get-SystemMemoryState
    $cpuAverage = Get-AverageSystemCpuLoad -DurationSeconds $SampleSeconds -Quiet:$Quiet
    $processCpu = @(Get-ProcessCpuSample -DurationSeconds $SampleSeconds -Quiet)
    $processSnapshot = @(Get-ProcessSnapshot)
    $services = @(Get-Service | Where-Object { $_.Status -eq "Running" })
    $tcpConnections = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)

    $inventory = @()
    foreach ($group in ($processSnapshot | Group-Object ProcessName, Path)) {
        $sample = $group.Group | Select-Object -First 1
        $inventory += [PSCustomObject]@{
            ProcessName = $sample.ProcessName
            Path = $sample.Path
        }
    }

    $topProcesses = @($processCpu | Sort-Object WorkingSetMB -Descending | Select-Object -First 40 |
        Select-Object ProcessName, PID, CPUPercent, WorkingSetMB, PrivateMemoryMB, Threads, Handles, Path)

    $computer = Get-CimInstance Win32_ComputerSystem
    $os = Get-CimInstance Win32_OperatingSystem

    $baseline = [ordered]@{
        SchemaVersion = "1.0"
        CreatedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        ComputerName = $env:COMPUTERNAME
        System = [ordered]@{
            Manufacturer = $computer.Manufacturer
            Model = $computer.Model
            OperatingSystem = $os.Caption
            OSVersion = $os.Version
            LogicalProcessors = Get-LogicalProcessorCount
            TotalMemoryGB = $memoryStart.TotalMemoryGB
        }
        Metrics = [ordered]@{
            AverageCpuLoadPercent = $cpuAverage
            FreeMemoryMB = $memoryStart.FreeMemoryMB
            MemoryUsagePercent = $memoryStart.MemoryUsagePercent
            ProcessCount = $processSnapshot.Count
            RunningServiceCount = $services.Count
            EstablishedTcpConnections = $tcpConnections.Count
        }
        ProcessInventory = $inventory
        TopProcesses = $topProcesses
        RunningServices = @($services | Select-Object Name, DisplayName, StartType)
    }

    $baselineDirectory = Split-Path -Parent $Script:BaselineFile
    if (-not [string]::IsNullOrWhiteSpace($baselineDirectory)) {
        New-Item -ItemType Directory -Path $baselineDirectory -Force | Out-Null
    }

    $baseline | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $Script:BaselineFile -Encoding UTF8

    if (-not $Quiet) {
        Write-Host ""
        Write-StatusLine -Label "Baseline status" -Value "Created" -Status "Pass"
        Write-StatusLine -Label "Baseline file" -Value $Script:BaselineFile
        Write-StatusLine -Label "Average CPU" -Value "$($baseline.Metrics.AverageCpuLoadPercent)%"
        Write-StatusLine -Label "Memory usage" -Value "$($baseline.Metrics.MemoryUsagePercent)%"
        Write-StatusLine -Label "Processes" -Value "$($baseline.Metrics.ProcessCount)"
        Write-StatusLine -Label "Running services" -Value "$($baseline.Metrics.RunningServiceCount)"
        Write-StatusLine -Label "Established TCP" -Value "$($baseline.Metrics.EstablishedTcpConnections)"
        Write-Host ""
        Write-Host "  Top baseline processes by memory" -ForegroundColor White
        Show-ConsoleTable -Data $topProcesses -Properties @("ProcessName", "PID", "CPUPercent", "WorkingSetMB", "PrivateMemoryMB", "Threads") -MaxRows 10
        Write-Findings -Title "Operational note" -Items @("Recreate the baseline after major hardware, operating-system, or workload changes.") -Color Cyan
    }

    return $baseline
}

function Compare-ToBaseline {
    [CmdletBinding()]
    param(
        [ValidateRange(2, 120)][int]$SampleSeconds = 5,
        [switch]$Quiet
    )

    if (-not (Test-Path -LiteralPath $Script:BaselineFile)) {
        throw "Baseline file not found: $Script:BaselineFile"
    }

    $baseline = Get-Content -LiteralPath $Script:BaselineFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $schemaProperty = $baseline.PSObject.Properties["SchemaVersion"]
    if ($null -eq $schemaProperty -or [string]$schemaProperty.Value -ne "1.0") {
        throw "The baseline schema is unsupported or incomplete. Recreate it using menu option 12."
    }

    if ($baseline.ComputerName -ne $env:COMPUTERNAME) {
        Write-Log "Baseline computer '$($baseline.ComputerName)' differs from current computer '$env:COMPUTERNAME'." "WARNING" -NoConsole
    }

    $memory = Get-SystemMemoryState
    $cpuAverage = Get-AverageSystemCpuLoad -DurationSeconds $SampleSeconds -Quiet:$Quiet
    $processCpu = @(Get-ProcessCpuSample -DurationSeconds $SampleSeconds -Quiet)
    $snapshot = @(Get-ProcessSnapshot)
    $tcpConnections = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)
    $services = @(Get-Service | Where-Object { $_.Status -eq "Running" })

    $current = [ordered]@{
        AverageCpuLoadPercent = $cpuAverage
        FreeMemoryMB = $memory.FreeMemoryMB
        MemoryUsagePercent = $memory.MemoryUsagePercent
        ProcessCount = $snapshot.Count
        RunningServiceCount = $services.Count
        EstablishedTcpConnections = $tcpConnections.Count
    }

    $differences = [ordered]@{
        CpuLoadChangePoints = [math]::Round($current.AverageCpuLoadPercent - [double]$baseline.Metrics.AverageCpuLoadPercent, 2)
        FreeMemoryChangeMB = [math]::Round($current.FreeMemoryMB - [double]$baseline.Metrics.FreeMemoryMB, 2)
        MemoryUsageChangePoints = [math]::Round($current.MemoryUsagePercent - [double]$baseline.Metrics.MemoryUsagePercent, 2)
        ProcessCountChange = [int]$current.ProcessCount - [int]$baseline.Metrics.ProcessCount
        RunningServiceCountChange = [int]$current.RunningServiceCount - [int]$baseline.Metrics.RunningServiceCount
        TcpConnectionChange = [int]$current.EstablishedTcpConnections - [int]$baseline.Metrics.EstablishedTcpConnections
    }

    $alerts = @()
    $recommendations = @()

    if ($current.AverageCpuLoadPercent -ge 85) {
        $alerts += "Critical CPU load: $($current.AverageCpuLoadPercent)%."
        $recommendations += "Review the top CPU-consuming processes."
    }
    elseif ($differences.CpuLoadChangePoints -ge 30 -and $current.AverageCpuLoadPercent -ge 60) {
        $alerts += "CPU load increased by $($differences.CpuLoadChangePoints) percentage points from baseline."
    }

    if ($current.MemoryUsagePercent -ge 90 -or $current.FreeMemoryMB -lt 500) {
        $alerts += "Critical memory pressure: $($current.MemoryUsagePercent)% used; $($current.FreeMemoryMB) MB free."
        $recommendations += "Close unnecessary applications and inspect high-memory processes for leaks."
    }
    elseif ($differences.MemoryUsageChangePoints -ge 15 -and $current.MemoryUsagePercent -ge 75) {
        $alerts += "Memory usage increased by $($differences.MemoryUsageChangePoints) percentage points from baseline."
    }

    if ($differences.ProcessCountChange -ge 30) {
        $alerts += "Process count increased by $($differences.ProcessCountChange)."
        $recommendations += "Validate recently started applications, services, and scheduled tasks."
    }

    if ($differences.TcpConnectionChange -ge 100) {
        $alerts += "Established TCP connections increased by $($differences.TcpConnectionChange)."
        $recommendations += "Review processes with the largest number of network connections."
    }

    $baselineInventory = @{}
    foreach ($item in @($baseline.ProcessInventory)) {
        $key = ("{0}|{1}" -f ([string]$item.ProcessName).ToLowerInvariant(), ([string]$item.Path).ToLowerInvariant())
        $baselineInventory[$key] = $true
    }

    $newProcesses = @()
    foreach ($process in ($snapshot | Sort-Object WorkingSetMB -Descending)) {
        $key = ("{0}|{1}" -f ([string]$process.ProcessName).ToLowerInvariant(), ([string]$process.Path).ToLowerInvariant())
        if (-not $baselineInventory.ContainsKey($key)) {
            $newProcesses += [PSCustomObject]@{
                ProcessName = $process.ProcessName
                PID = $process.PID
                WorkingSetMB = $process.WorkingSetMB
                Path = $process.Path
            }
        }
    }
    $newProcesses = @($newProcesses | Select-Object -First 20)

    $baselineTopByIdentity = @{}
    foreach ($item in @($baseline.TopProcesses)) {
        $key = ("{0}|{1}" -f ([string]$item.ProcessName).ToLowerInvariant(), ([string]$item.Path).ToLowerInvariant())
        if (-not $baselineTopByIdentity.ContainsKey($key) -or [double]$item.WorkingSetMB -gt [double]$baselineTopByIdentity[$key].WorkingSetMB) {
            $baselineTopByIdentity[$key] = $item
        }
    }

    $resourceRegressions = @()
    foreach ($process in $processCpu) {
        $key = ("{0}|{1}" -f ([string]$process.ProcessName).ToLowerInvariant(), ([string]$process.Path).ToLowerInvariant())
        if ($baselineTopByIdentity.ContainsKey($key)) {
            $baselineProcess = $baselineTopByIdentity[$key]
            $memoryIncrease = [double]$process.WorkingSetMB - [double]$baselineProcess.WorkingSetMB
            $cpuIncrease = [double]$process.CPUPercent - [double]$baselineProcess.CPUPercent

            if (($memoryIncrease -ge 100 -and $process.WorkingSetMB -ge ([double]$baselineProcess.WorkingSetMB * 1.5)) -or
                ($cpuIncrease -ge 30 -and $process.CPUPercent -ge 50)) {
                $resourceRegressions += [PSCustomObject]@{
                    ProcessName = $process.ProcessName
                    PID = $process.PID
                    CurrentCPUPercent = $process.CPUPercent
                    BaselineCPUPercent = [math]::Round([double]$baselineProcess.CPUPercent, 2)
                    CurrentWorkingSetMB = $process.WorkingSetMB
                    BaselineWorkingSetMB = [math]::Round([double]$baselineProcess.WorkingSetMB, 2)
                    Path = $process.Path
                }
            }
        }
    }
    $resourceRegressions = @($resourceRegressions | Sort-Object CurrentCPUPercent, CurrentWorkingSetMB -Descending | Select-Object -First 20)

    if ($newProcesses.Count -gt 0) {
        $alerts += "$($newProcesses.Count) top resource process(es) were not present in the baseline inventory."
        $recommendations += "Validate new process paths and digital signatures before taking action."
    }

    if ($resourceRegressions.Count -gt 0) {
        $alerts += "$($resourceRegressions.Count) process(es) consume materially more resources than baseline."
        $recommendations += "Investigate the listed processes for workload changes, leaks, or abnormal execution."
    }

    $status = if (@($alerts | Where-Object { $_ -match "Critical" }).Count -gt 0) { "Critical" } elseif ($alerts.Count -gt 0) { "Attention" } else { "Normal" }
    $comparison = [ordered]@{
        ComparedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        Status = $status
        BaselineCreatedAt = $baseline.CreatedAt
        BaselineFile = $Script:BaselineFile
        Current = $current
        Baseline = $baseline.Metrics
        Differences = $differences
        Alerts = $alerts
        Recommendations = @($recommendations | Select-Object -Unique)
        NewProcesses = $newProcesses
        ResourceRegressions = $resourceRegressions
    }

    $metricTable = @(
        [PSCustomObject]@{ Metric = "CPU load (%)"; Baseline = [math]::Round([double]$baseline.Metrics.AverageCpuLoadPercent, 2); Current = $current.AverageCpuLoadPercent; Change = $differences.CpuLoadChangePoints },
        [PSCustomObject]@{ Metric = "Memory usage (%)"; Baseline = [math]::Round([double]$baseline.Metrics.MemoryUsagePercent, 2); Current = $current.MemoryUsagePercent; Change = $differences.MemoryUsageChangePoints },
        [PSCustomObject]@{ Metric = "Free memory (MB)"; Baseline = [math]::Round([double]$baseline.Metrics.FreeMemoryMB, 2); Current = $current.FreeMemoryMB; Change = $differences.FreeMemoryChangeMB },
        [PSCustomObject]@{ Metric = "Process count"; Baseline = [int]$baseline.Metrics.ProcessCount; Current = $current.ProcessCount; Change = $differences.ProcessCountChange },
        [PSCustomObject]@{ Metric = "Running services"; Baseline = [int]$baseline.Metrics.RunningServiceCount; Current = $current.RunningServiceCount; Change = $differences.RunningServiceCountChange },
        [PSCustomObject]@{ Metric = "TCP connections"; Baseline = [int]$baseline.Metrics.EstablishedTcpConnections; Current = $current.EstablishedTcpConnections; Change = $differences.TcpConnectionChange }
    )

    if (-not $Quiet) {
        Show-Header "BASELINE COMPARISON"
        Write-StatusLine -Label "Overall status" -Value $status -Status $status
        Write-StatusLine -Label "Baseline created" -Value "$($baseline.CreatedAt)"
        Write-StatusLine -Label "Comparison sample" -Value "$SampleSeconds seconds"
        Write-Host ""
        Write-Host "  Metric changes" -ForegroundColor White
        Show-ConsoleTable -Data $metricTable -Properties @("Metric", "Baseline", "Current", "Change") -MaxRows 10
        if ($resourceRegressions.Count -gt 0) {
            Write-Host ""
            Write-Host "  Resource regressions" -ForegroundColor White
            Show-ConsoleTable -Data $resourceRegressions -Properties @("ProcessName", "PID", "CurrentCPUPercent", "BaselineCPUPercent", "CurrentWorkingSetMB", "BaselineWorkingSetMB") -MaxRows 10
        }
        if ($newProcesses.Count -gt 0) {
            Write-Host ""
            Write-Host "  New high-resource processes" -ForegroundColor White
            Show-ConsoleTable -Data $newProcesses -Properties @("ProcessName", "PID", "WorkingSetMB", "Path") -MaxRows 10
        }
        if ($alerts.Count -eq 0) {
            Write-Findings -Title "Conclusion" -Items @("No material deviation from the stored baseline was detected.") -Color Green
        }
        else {
            Write-Findings -Title "Alerts" -Items $alerts -Color Yellow
        }
        Write-Findings -Title "Recommendations" -Items $comparison.Recommendations -Color Cyan
        Offer-SaveDetails -BaseName "baseline_comparison" -Data $comparison -TableData $metricTable
    }

    return $comparison
}

#endregion

#region Process Health and Management
function Get-ProblemProcesses {
    [CmdletBinding()]
    param(
        [ValidateRange(1, 30)][int]$SampleSeconds = 3,
        [ValidateRange(1, 100)][double]$CpuThresholdPercent = 80,
        [ValidateRange(128, 262144)][double]$MemoryThresholdMB = 2048,
        [ValidateRange(10, 10000)][int]$ThreadThreshold = 200,
        [ValidateRange(100, 100000)][int]$HandleThreshold = 2000,
        [switch]$Quiet
    )

    Write-Log "Starting process health check" "INFO" -NoConsole
    $initialSnapshot = @(Get-ProcessSnapshot)
    $initialById = @{}
    foreach ($item in $initialSnapshot) {
        $initialById[[int]$item.PID] = $item
    }

    $cpuSample = @(Get-ProcessCpuSample -DurationSeconds $SampleSeconds -Quiet)
    $problems = @()

    foreach ($process in $cpuSample) {
        $categories = @()
        $reasons = @()
        $initial = $null
        if ($initialById.ContainsKey([int]$process.PID)) {
            $initial = $initialById[[int]$process.PID]
        }

        if ($process.HasWindow -and -not $process.Responding) {
            if ($null -ne $initial -and $initial.HasWindow -and -not $initial.Responding) {
                $categories += "Frozen"
                $reasons += "Window remained unresponsive for at least $SampleSeconds seconds"
            }
            else {
                $categories += "Hung"
                $reasons += "Window is not responding"
            }
        }

        if ([double]$process.CPUPercent -ge $CpuThresholdPercent) {
            $categories += "Runaway"
            $reasons += "CPU $($process.CPUPercent)%"
        }
        if ([double]$process.WorkingSetMB -ge $MemoryThresholdMB) {
            $categories += "Runaway"
            $reasons += "Working set $($process.WorkingSetMB) MB"
        }
        if ([int]$process.Threads -ge $ThreadThreshold) {
            $categories += "Runaway"
            $reasons += "Threads $($process.Threads)"
        }
        if ([int]$process.Handles -ge $HandleThreshold) {
            $categories += "Runaway"
            $reasons += "Handles $($process.Handles)"
        }

        if ($categories.Count -gt 0) {
            $uniqueCategories = @($categories | Select-Object -Unique)
            $problems += [PSCustomObject]@{
                ProcessName = $process.ProcessName
                PID = $process.PID
                Category = ($uniqueCategories -join "+")
                Reasons = ($reasons -join "; ")
                CPUPercent = $process.CPUPercent
                WorkingSetMB = $process.WorkingSetMB
                Threads = $process.Threads
                Handles = $process.Handles
                Responding = $process.Responding
                WindowTitle = $process.WindowTitle
                ParentProcess = $process.ParentProcess
                Path = $process.Path
                Protected = ($process.PID -le 4 -or $Script:ProtectedProcessNames -contains $process.ProcessName.ToLowerInvariant() -or $process.PID -eq $PID)
            }
        }
    }

    $problems = @($problems | Sort-Object Category, CPUPercent, WorkingSetMB -Descending)
    $hungCount = @($problems | Where-Object { $_.Category -match "Hung" }).Count
    $frozenCount = @($problems | Where-Object { $_.Category -match "Frozen" }).Count
    $runawayCount = @($problems | Where-Object { $_.Category -match "Runaway" }).Count
    $status = if ($problems.Count -eq 0) { "Healthy" } elseif ($frozenCount -gt 0 -or $hungCount -gt 0) { "Attention" } else { "Warning" }

    $findings = @()
    if ($problems.Count -eq 0) {
        $findings += "No process exceeded the configured health thresholds during the sample."
    }
    else {
        $findings += "$($problems.Count) process record(s) require review: Hung=$hungCount, Frozen=$frozenCount, Runaway=$runawayCount."
        $findings += "A high-resource process is not automatically faulty; validate workload, ownership, path, and business impact before termination."
    }

    $reportLines = @(
        "PROCESS HEALTH REPORT",
        "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')",
        "Sample duration: $SampleSeconds seconds",
        "Thresholds: CPU=$CpuThresholdPercent%; Memory=$MemoryThresholdMB MB; Threads=$ThreadThreshold; Handles=$HandleThreshold",
        ("=" * 88),
        "Detected problems: $($problems.Count)",
        "Hung: $hungCount | Frozen: $frozenCount | Runaway: $runawayCount",
        ""
    )
    foreach ($problem in $problems) {
        $reportLines += "$($problem.ProcessName) (PID $($problem.PID)) [$($problem.Category)]"
        $reportLines += "  Reasons: $($problem.Reasons)"
        $reportLines += "  CPU: $($problem.CPUPercent)% | Memory: $($problem.WorkingSetMB) MB | Threads: $($problem.Threads) | Handles: $($problem.Handles)"
        $reportLines += "  Path: $($problem.Path)"
        $reportLines += "  Protected: $($problem.Protected)"
        $reportLines += ""
    }

    $details = [ordered]@{
        GeneratedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        Status = $status
        SampleSeconds = $SampleSeconds
        Thresholds = [ordered]@{
            CPUPercent = $CpuThresholdPercent
            MemoryMB = $MemoryThresholdMB
            Threads = $ThreadThreshold
            Handles = $HandleThreshold
        }
        Summary = [ordered]@{
            Total = $problems.Count
            Hung = $hungCount
            Frozen = $frozenCount
            Runaway = $runawayCount
        }
        Findings = $findings
        Processes = $problems
    }

    if (-not $Quiet) {
        Show-Header "PROCESS HEALTH CHECK" Red
        Write-StatusLine -Label "Overall status" -Value $status -Status $status
        Write-StatusLine -Label "Detected records" -Value "$($problems.Count)"
        Write-StatusLine -Label "Hung / Frozen" -Value "$hungCount / $frozenCount"
        Write-StatusLine -Label "Runaway" -Value "$runawayCount"
        Write-StatusLine -Label "Sample duration" -Value "$SampleSeconds seconds"
        if ($problems.Count -gt 0) {
            Write-Host ""
            Write-Host "  Processes requiring review" -ForegroundColor White
            Show-ConsoleTable -Data $problems -Properties @("ProcessName", "PID", "Category", "CPUPercent", "WorkingSetMB", "Threads", "Handles", "Protected") -MaxRows 20
        }
        Write-Findings -Items $findings -Color $(if ($problems.Count -eq 0) { [ConsoleColor]::Green } else { [ConsoleColor]::Yellow })
        Offer-SaveDetails -BaseName "process_health" -Data $details -TableData $problems -TextLines $reportLines
        if ($problems.Count -gt 0 -and (Read-YesNo -Prompt "Open process management for these records" -Default $false)) {
            Show-ProcessManagement -ProcessList $problems
        }
    }

    return $problems
}

function Show-ProcessManagement {
    [CmdletBinding()]
    param(
        [object[]]$ProcessList
    )

    if ($null -eq $ProcessList -or @($ProcessList).Count -eq 0) {
        $ProcessList = @(Get-ProcessSnapshot | Sort-Object WorkingSetMB -Descending | Select-Object -First 40)
    }

    Show-Header "PROCESS MANAGEMENT" Red
    Write-Host "  Protected Windows processes and the current PowerShell host cannot be terminated." -ForegroundColor Yellow
    Write-Host "  Select only after validating process ownership, path, and business impact." -ForegroundColor Yellow
    Write-Host ""

    $display = @()
    $map = @{}
    $index = 1
    foreach ($item in @($ProcessList)) {
        $pidValue = [int](Get-ObjectPropertyValue -InputObject $item -Name "PID" -Default (Get-ObjectPropertyValue -InputObject $item -Name "Id" -Default 0))
        $nameValue = [string](Get-ObjectPropertyValue -InputObject $item -Name "ProcessName" -Default (Get-ObjectPropertyValue -InputObject $item -Name "Name" -Default ""))
        if ($pidValue -le 0 -or [string]::IsNullOrWhiteSpace($nameValue)) {
            continue
        }

        $memoryValue = [double](Get-ObjectPropertyValue -InputObject $item -Name "WorkingSetMB" -Default (Get-ObjectPropertyValue -InputObject $item -Name "Memory_MB" -Default 0))
        $cpuPercent = Get-ObjectPropertyValue -InputObject $item -Name "CPUPercent" -Default $null
        $cpuSeconds = Get-ObjectPropertyValue -InputObject $item -Name "CPUSeconds" -Default $null
        $cpuDisplay = if ($null -ne $cpuPercent) { "$cpuPercent%" } elseif ($null -ne $cpuSeconds) { "$cpuSeconds sec" } else { "N/A" }
        $isProtected = ($pidValue -le 4 -or $Script:ProtectedProcessNames -contains $nameValue.ToLowerInvariant() -or $pidValue -eq $PID)

        $record = [PSCustomObject]@{
            Number = $index
            ProcessName = $nameValue
            PID = $pidValue
            CPU = $cpuDisplay
            WorkingSetMB = [math]::Round($memoryValue, 2)
            Protected = if ($isProtected) { "Yes" } else { "No" }
            IsProtected = $isProtected
        }
        $display += $record
        $map[$index] = $record
        $index++
    }

    Write-StatusLine -Label "Processes displayed" -Value "$($display.Count)"
    Write-StatusLine -Label "Protected records" -Value "$(@($display | Where-Object { $_.IsProtected }).Count)"
    Write-Host ""
    Show-ConsoleTable -Data $display -Properties @("Number", "ProcessName", "PID", "CPU", "WorkingSetMB", "Protected") -MaxRows 50

    if ($display.Count -eq 0) {
        Write-Host "  No selectable processes were found." -ForegroundColor Yellow
        return
    }

    $choice = Read-Integer -Prompt "Select process number; enter 0 to cancel" -Default 0 -Minimum 0 -Maximum $display.Count
    if ($choice -eq 0) {
        Write-Host "  Operation cancelled." -ForegroundColor Yellow
        return
    }

    $selected = $map[$choice]
    if ($selected.IsProtected) {
        Write-Host "  Termination blocked: $($selected.ProcessName) (PID $($selected.PID)) is protected." -ForegroundColor Red
        return
    }

    $liveProcess = Get-Process -Id $selected.PID -ErrorAction SilentlyContinue
    if ($null -eq $liveProcess) {
        Write-Host "  The selected process is no longer running." -ForegroundColor Yellow
        return
    }

    $livePath = Invoke-Safe { $liveProcess.Path } "N/A"
    Write-Host ""
    Write-StatusLine -Label "Selected process" -Value "$($selected.ProcessName) (PID $($selected.PID))" -Status "Warning"
    Write-StatusLine -Label "Executable path" -Value "$livePath"
    Write-StatusLine -Label "Working set" -Value "$([math]::Round($liveProcess.WorkingSet64 / 1MB, 2)) MB"
    Write-Host "  Forced termination can cause data loss and service interruption." -ForegroundColor Red
    $confirmation = Read-Host "Type TERMINATE to continue"
    if ($confirmation -cne "TERMINATE") {
        Write-Host "  Operation cancelled." -ForegroundColor Yellow
        return
    }

    try {
        Stop-Process -Id $selected.PID -Force -ErrorAction Stop
        Write-Host "  Process terminated successfully." -ForegroundColor Green
        Write-Log "User terminated $($selected.ProcessName) (PID $($selected.PID))" "WARNING" -NoConsole
    }
    catch {
        Write-Host "  Termination failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-Log "Failed to terminate PID $($selected.PID): $($_.Exception.Message)" "ERROR" -NoConsole
    }
}

#endregion

#region Network Analysis
function Get-NetworkInformation {
    [CmdletBinding()]
    param([switch]$Quiet)

    Write-Log "Collecting network information" "INFO" -NoConsole

    $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object `
        Name, InterfaceDescription, Status, MacAddress, LinkSpeed, MediaType, PhysicalMediaType, InterfaceIndex)
    $activeAdapters = @($adapters | Where-Object { $_.Status -eq "Up" })
    $ipConfigurations = @(Get-NetworkConfigurationRecords)
    $primaryConfiguration = @($ipConfigurations | Where-Object { $_.DefaultGateway -ne "N/A" } | Sort-Object InterfaceMetric | Select-Object -First 1)
    if ($primaryConfiguration.Count -eq 0) {
        $primaryConfiguration = @($ipConfigurations | Sort-Object InterfaceMetric | Select-Object -First 1)
    }

    $wifi = @(Get-WiFiConnectionInfo)

    $dnsTargets = @("microsoft.com", "github.com")
    $dnsTests = @()
    foreach ($domain in $dnsTargets) {
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $addresses = [System.Net.Dns]::GetHostAddresses($domain)
            $timer.Stop()
            $dnsTests += [PSCustomObject]@{
                Domain = $domain
                Status = "Success"
                ResolutionTimeMs = [math]::Round($timer.Elapsed.TotalMilliseconds, 2)
                Addresses = (($addresses | ForEach-Object { $_.IPAddressToString }) -join ", ")
                Error = ""
            }
        }
        catch {
            $timer.Stop()
            $dnsTests += [PSCustomObject]@{
                Domain = $domain
                Status = "Failed"
                ResolutionTimeMs = $null
                Addresses = ""
                Error = $_.Exception.Message
            }
        }
    }

    $tcpTests = @(
        (Test-TcpPort -ComputerName "www.microsoft.com" -Port 443),
        (Test-TcpPort -ComputerName "www.cloudflare.com" -Port 443)
    )

    $pingTargets = @()
    if ($primaryConfiguration.Count -gt 0 -and $primaryConfiguration[0].DefaultGateway -ne "N/A") {
        $pingTargets += @($primaryConfiguration[0].DefaultGateway -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    }
    $pingTargets += @("1.1.1.1", "8.8.8.8")
    $pingTargets = @($pingTargets | Select-Object -Unique)
    $pingTests = @()
    foreach ($target in $pingTargets) {
        $pingTests += Invoke-PingTest -Target $target -Count 3 -TimeoutMilliseconds 1500
    }

    $statistics = @()
    foreach ($stat in @(Get-NetAdapterStatistics -Name "*" -ErrorAction SilentlyContinue)) {
        $receivedPackets = [double](Get-ObjectPropertyValue -InputObject $stat -Name "ReceivedUnicastPackets" -Default 0) +
            [double](Get-ObjectPropertyValue -InputObject $stat -Name "ReceivedMulticastPackets" -Default 0) +
            [double](Get-ObjectPropertyValue -InputObject $stat -Name "ReceivedBroadcastPackets" -Default 0)
        $sentPackets = [double](Get-ObjectPropertyValue -InputObject $stat -Name "SentUnicastPackets" -Default 0) +
            [double](Get-ObjectPropertyValue -InputObject $stat -Name "SentMulticastPackets" -Default 0) +
            [double](Get-ObjectPropertyValue -InputObject $stat -Name "SentBroadcastPackets" -Default 0)

        $statistics += [PSCustomObject]@{
            Name = [string](Get-ObjectPropertyValue -InputObject $stat -Name "Name" -Default "N/A")
            ReceivedMB = [math]::Round(([double](Get-ObjectPropertyValue -InputObject $stat -Name "ReceivedBytes" -Default 0) / 1MB), 2)
            SentMB = [math]::Round(([double](Get-ObjectPropertyValue -InputObject $stat -Name "SentBytes" -Default 0) / 1MB), 2)
            ReceivedPackets = [math]::Round($receivedPackets, 0)
            SentPackets = [math]::Round($sentPackets, 0)
            ReceivedDiscarded = [double](Get-ObjectPropertyValue -InputObject $stat -Name "ReceivedDiscardedPackets" -Default 0)
            OutboundDiscarded = [double](Get-ObjectPropertyValue -InputObject $stat -Name "OutboundDiscardedPackets" -Default 0)
            ReceivedErrors = [double](Get-ObjectPropertyValue -InputObject $stat -Name "ReceivedPacketErrors" -Default 0)
            OutboundErrors = [double](Get-ObjectPropertyValue -InputObject $stat -Name "OutboundPacketErrors" -Default 0)
        }
    }

    $connections = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)
    $connectionProcesses = @()
    foreach ($group in ($connections | Group-Object OwningProcess | Sort-Object Count -Descending | Select-Object -First 20)) {
        $processName = Invoke-Safe { (Get-Process -Id ([int]$group.Name) -ErrorAction Stop).Name } "N/A"
        $connectionProcesses += [PSCustomObject]@{
            ProcessName = $processName
            PID = [int]$group.Name
            EstablishedConnections = $group.Count
        }
    }

    $dnsSuccessCount = @($dnsTests | Where-Object { $_.Status -eq "Success" }).Count
    $tcpSuccessCount = @($tcpTests | Where-Object { $_.Connected }).Count
    $adapterErrorCount = [double](($statistics | Measure-Object -Property ReceivedErrors -Sum).Sum) +
        [double](($statistics | Measure-Object -Property OutboundErrors -Sum).Sum) +
        [double](($statistics | Measure-Object -Property ReceivedDiscarded -Sum).Sum) +
        [double](($statistics | Measure-Object -Property OutboundDiscarded -Sum).Sum)

    $overallStatus = if ($activeAdapters.Count -eq 0 -or $ipConfigurations.Count -eq 0 -or $tcpSuccessCount -eq 0 -or $dnsSuccessCount -eq 0) {
        "Unavailable"
    }
    elseif ($tcpSuccessCount -lt $tcpTests.Count -or $dnsSuccessCount -lt $dnsTests.Count) {
        "Warning"
    }
    else {
        "Healthy"
    }

    $findings = @()
    if ($primaryConfiguration.Count -gt 0) {
        $primary = $primaryConfiguration[0]
        $findings += "Primary interface: $($primary.InterfaceAlias); IPv4=$($primary.IPv4); Gateway=$($primary.DefaultGateway); DHCP=$($primary.DhcpEnabled)."
    }
    else {
        $findings += "No active IP configuration was detected."
    }
    $findings += "DNS resolution: $dnsSuccessCount/$($dnsTests.Count) successful; HTTPS endpoints: $tcpSuccessCount/$($tcpTests.Count) reachable."
    if ($wifi.Count -gt 0) {
        foreach ($adapter in $wifi) {
            $findings += "Wi-Fi $($adapter.Name): SSID=$($adapter.SSID); Signal=$($adapter.SignalPercent)%; Link=$($adapter.LinkSpeed)."
        }
    }
    if ($adapterErrorCount -gt 0) {
        $findings += "Adapter counters contain $adapterErrorCount error/discard event(s); compare against a later sample to determine whether the count is increasing."
    }

    $summary = [ordered]@{
        OverallStatus = $overallStatus
        ActiveAdapters = $activeAdapters.Count
        ConfiguredInterfaces = $ipConfigurations.Count
        DnsSuccess = "$dnsSuccessCount/$($dnsTests.Count)"
        HttpsSuccess = "$tcpSuccessCount/$($tcpTests.Count)"
        EstablishedTcpConnections = $connections.Count
        AdapterErrorsAndDiscards = $adapterErrorCount
    }

    $network = [ordered]@{
        CollectedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        Summary = $summary
        Findings = $findings
        Adapters = $adapters
        IPConfiguration = $ipConfigurations
        WiFi = $wifi
        PingTests = $pingTests
        DnsTests = $dnsTests
        Tcp443Tests = $tcpTests
        AdapterStatistics = $statistics
        EstablishedConnectionCount = $connections.Count
        TopConnectionProcesses = $connectionProcesses
    }

    if (-not $Quiet) {
        Show-Header "NETWORK INFORMATION"
        Write-StatusLine -Label "Overall status" -Value $overallStatus -Status $overallStatus
        Write-StatusLine -Label "Active adapters" -Value "$($activeAdapters.Count) of $($adapters.Count)"
        Write-StatusLine -Label "Configured interfaces" -Value "$($ipConfigurations.Count)"
        Write-StatusLine -Label "DNS resolution" -Value "$dnsSuccessCount of $($dnsTests.Count) successful" -Status $(if ($dnsSuccessCount -eq $dnsTests.Count) { "Pass" } elseif ($dnsSuccessCount -gt 0) { "Warning" } else { "Fail" })
        Write-StatusLine -Label "HTTPS reachability" -Value "$tcpSuccessCount of $($tcpTests.Count) successful" -Status $(if ($tcpSuccessCount -eq $tcpTests.Count) { "Pass" } elseif ($tcpSuccessCount -gt 0) { "Warning" } else { "Fail" })
        Write-StatusLine -Label "Established TCP" -Value "$($connections.Count)"

        Write-Host ""
        Write-Host "  Active adapters" -ForegroundColor White
        Show-ConsoleTable -Data $activeAdapters -Properties @("Name", "Status", "LinkSpeed", "MacAddress", "InterfaceDescription") -MaxRows 10

        Write-Host ""
        Write-Host "  IP configuration" -ForegroundColor White
        Show-ConsoleTable -Data $ipConfigurations -Properties @("InterfaceAlias", "IPv4", "DefaultGateway", "DnsServers", "DhcpEnabled", "DhcpServer", "ProfileName") -MaxRows 10

        if ($wifi.Count -gt 0) {
            Write-Host ""
            Write-Host "  Wi-Fi connection" -ForegroundColor White
            Show-ConsoleTable -Data $wifi -Properties @("Name", "Status", "SSID", "SignalPercent", "LinkSpeed", "RadioType", "Band", "Channel") -MaxRows 8
        }

        Write-Host ""
        Write-Host "  Connectivity checks" -ForegroundColor White
        Show-ConsoleTable -Data $dnsTests -Properties @("Domain", "Status", "ResolutionTimeMs", "Addresses") -MaxRows 8
        Show-ConsoleTable -Data $tcpTests -Properties @("ComputerName", "Port", "Connected", "LatencyMs", "Error") -MaxRows 8

        if ($connectionProcesses.Count -gt 0) {
            Write-Host ""
            Write-Host "  Top processes by established TCP connections" -ForegroundColor White
            Show-ConsoleTable -Data $connectionProcesses -Properties @("ProcessName", "PID", "EstablishedConnections") -MaxRows 10
        }

        Write-Findings -Items $findings
        Offer-SaveDetails -BaseName "network_information" -Data $network -TableData $ipConfigurations
    }

    return $network
}

function Test-NetworkQuality {
    [CmdletBinding()]
    param(
        [ValidateRange(2, 50)][int]$PingCount = 6,
        [switch]$SkipDownloadTest,
        [switch]$Quiet
    )

    Write-Log "Starting network quality test" "INFO" -NoConsole

    $ipConfigurations = @(Get-NetworkConfigurationRecords)
    $gatewayTargets = @($ipConfigurations | Where-Object { $_.DefaultGateway -ne "N/A" } | ForEach-Object {
        $_.DefaultGateway -split "," | ForEach-Object { $_.Trim() }
    } | Where-Object { $_ } | Select-Object -Unique)

    $targets = @()
    $targets += $gatewayTargets
    $targets += @("1.1.1.1", "8.8.8.8")
    $targets = @($targets | Select-Object -Unique)

    $pingResults = @()
    foreach ($target in $targets) {
        $raw = Invoke-PingTest -Target $target -Count $PingCount -TimeoutMilliseconds 1500
        $assessment = if ($raw.Received -eq 0) {
            "No ICMP reply"
        }
        elseif ($raw.PacketLossPercent -ge 20) {
            "Poor"
        }
        elseif ($raw.PacketLossPercent -gt 0 -or ($null -ne $raw.AverageLatencyMs -and $raw.AverageLatencyMs -ge 150) -or ($null -ne $raw.AverageJitterMs -and $raw.AverageJitterMs -ge 50)) {
            "Degraded"
        }
        else {
            "Good"
        }

        $pingResults += [PSCustomObject]@{
            Target = $raw.Target
            Sent = $raw.Sent
            Received = $raw.Received
            PacketLossPercent = $raw.PacketLossPercent
            AverageLatencyMs = $raw.AverageLatencyMs
            MinimumLatencyMs = $raw.MinimumLatencyMs
            MaximumLatencyMs = $raw.MaximumLatencyMs
            AverageJitterMs = $raw.AverageJitterMs
            Assessment = $assessment
            Errors = $raw.Errors
        }
    }

    $dnsTests = @()
    foreach ($domain in @("www.microsoft.com", "www.cloudflare.com")) {
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $addresses = [System.Net.Dns]::GetHostAddresses($domain)
            $timer.Stop()
            $dnsTests += [PSCustomObject]@{
                Domain = $domain
                Success = $true
                ResolutionTimeMs = [math]::Round($timer.Elapsed.TotalMilliseconds, 2)
                AddressCount = $addresses.Count
                Error = ""
            }
        }
        catch {
            $timer.Stop()
            $dnsTests += [PSCustomObject]@{
                Domain = $domain
                Success = $false
                ResolutionTimeMs = $null
                AddressCount = 0
                Error = $_.Exception.Message
            }
        }
    }

    $tcpResults = @(
        (Test-TcpPort -ComputerName "www.microsoft.com" -Port 443),
        (Test-TcpPort -ComputerName "www.cloudflare.com" -Port 443)
    )

    $download = [PSCustomObject]@{
        Status = "Skipped"
        TestUrl = $Script:DownloadTestUrl
        Bytes = 0
        DurationSeconds = 0
        Mbps = 0
        Error = ""
    }

    if (-not $SkipDownloadTest) {
        $previousProtocol = [Net.ServicePointManager]::SecurityProtocol
        $client = $null
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $client = New-Object System.Net.WebClient
            $client.Headers.Add("User-Agent", "SystemResourceDiagnostic/$Script:Version")
            $timer = [System.Diagnostics.Stopwatch]::StartNew()
            $data = $client.DownloadData($Script:DownloadTestUrl)
            $timer.Stop()
            $bytes = $data.Length
            $seconds = $timer.Elapsed.TotalSeconds
            $mbps = if ($seconds -gt 0) { (($bytes * 8) / $seconds) / 1000000 } else { 0 }

            $download = [PSCustomObject]@{
                Status = "Success"
                TestUrl = $Script:DownloadTestUrl
                Bytes = $bytes
                DurationSeconds = [math]::Round($seconds, 2)
                Mbps = [math]::Round($mbps, 2)
                Error = ""
            }
        }
        catch {
            $download = [PSCustomObject]@{
                Status = "Failed"
                TestUrl = $Script:DownloadTestUrl
                Bytes = 0
                DurationSeconds = 0
                Mbps = 0
                Error = $_.Exception.Message
            }
        }
        finally {
            if ($null -ne $client) {
                $client.Dispose()
            }
            [Net.ServicePointManager]::SecurityProtocol = $previousProtocol
        }
    }

    $dnsSuccessCount = @($dnsTests | Where-Object { $_.Success }).Count
    $tcpSuccessCount = @($tcpResults | Where-Object { $_.Connected }).Count
    $publicPingResults = @($pingResults | Where-Object { $_.Target -in @("1.1.1.1", "8.8.8.8") })
    $publicPingReplyCount = @($publicPingResults | Where-Object { $_.Received -gt 0 }).Count

    $problems = @()
    $warnings = @()
    $recommendations = @()

    if ($dnsSuccessCount -eq 0) {
        $problems += "DNS resolution failed for all test domains."
        $recommendations += "Verify configured DNS servers, then flush the DNS cache and retry."
    }
    elseif ($dnsSuccessCount -lt $dnsTests.Count) {
        $warnings += "Only $dnsSuccessCount of $($dnsTests.Count) DNS tests succeeded."
    }

    if ($tcpSuccessCount -eq 0) {
        $problems += "HTTPS connectivity failed for all test endpoints."
        $recommendations += "Check the default route, firewall, proxy, TLS inspection, and ISP connectivity."
    }
    elseif ($tcpSuccessCount -lt $tcpResults.Count) {
        $warnings += "Only $tcpSuccessCount of $($tcpResults.Count) HTTPS endpoints were reachable."
    }

    if ($publicPingReplyCount -eq 0 -and $tcpSuccessCount -gt 0) {
        $warnings += "Public ICMP targets did not reply, but HTTPS connectivity works; ICMP may be blocked and is not treated as an internet outage."
    }
    else {
        foreach ($result in $publicPingResults | Where-Object { $_.Received -gt 0 }) {
            if ($result.PacketLossPercent -ge 20) {
                $warnings += "High packet loss to $($result.Target): $($result.PacketLossPercent)%."
            }
            elseif ($result.PacketLossPercent -gt 0) {
                $warnings += "Packet loss to $($result.Target): $($result.PacketLossPercent)%."
            }
            if ($null -ne $result.AverageLatencyMs -and $result.AverageLatencyMs -ge 150) {
                $warnings += "High average latency to $($result.Target): $($result.AverageLatencyMs) ms."
            }
            if ($null -ne $result.AverageJitterMs -and $result.AverageJitterMs -ge 50) {
                $warnings += "High jitter to $($result.Target): $($result.AverageJitterMs) ms."
            }
        }
    }

    if ($download.Status -eq "Failed") {
        $warnings += "The optional download test failed; endpoint, proxy, or TLS policy may block the test."
    }
    elseif ($download.Status -eq "Success" -and $download.Mbps -lt 5) {
        $warnings += "Measured download throughput is below 5 Mbps."
        $recommendations += "Repeat the test without VPN/proxy and compare over Ethernet before escalating to the ISP."
    }

    $overallStatus = if ($problems.Count -gt 0) { "Poor" } elseif ($warnings.Count -gt 0) { "Degraded" } else { "Good" }
    $icmpStatus = if ($publicPingReplyCount -eq 0) { "Unavailable" } elseif (@($publicPingResults | Where-Object { $_.PacketLossPercent -gt 0 }).Count -gt 0) { "Limited" } else { "Available" }
    if ($recommendations.Count -eq 0 -and $warnings.Count -gt 0) {
        $recommendations += "Repeat the test at another time and compare wired versus wireless performance before concluding that the line is faulty."
    }

    $resultObject = [ordered]@{
        TestedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        OverallStatus = $overallStatus
        InternetReachable = ($dnsSuccessCount -gt 0 -and $tcpSuccessCount -gt 0)
        IcmpStatus = $icmpStatus
        DnsSuccessCount = $dnsSuccessCount
        HttpsSuccessCount = $tcpSuccessCount
        Ping = $pingResults
        DNS = $dnsTests
        Tcp443 = $tcpResults
        Download = $download
        Problems = $problems
        Warnings = $warnings
        Recommendations = @($recommendations | Select-Object -Unique)
    }

    if (-not $Quiet) {
        Show-Header "NETWORK QUALITY TEST"
        Write-StatusLine -Label "Overall status" -Value $overallStatus -Status $overallStatus
        Write-StatusLine -Label "Internet reachability" -Value $(if ($resultObject.InternetReachable) { "Available" } else { "Unavailable" }) -Status $(if ($resultObject.InternetReachable) { "Available" } else { "Unavailable" })
        Write-StatusLine -Label "DNS tests" -Value "$dnsSuccessCount of $($dnsTests.Count) successful"
        Write-StatusLine -Label "HTTPS tests" -Value "$tcpSuccessCount of $($tcpResults.Count) successful"
        Write-StatusLine -Label "ICMP status" -Value $icmpStatus -Status $icmpStatus
        Write-StatusLine -Label "Download test" -Value $(if ($download.Status -eq "Success") { "$($download.Mbps) Mbps" } else { $download.Status }) -Status $(if ($download.Status -eq "Failed") { "Warning" } else { "Pass" })

        Write-Host ""
        Write-Host "  Latency, loss, and jitter" -ForegroundColor White
        Show-ConsoleTable -Data $pingResults -Properties @("Target", "Sent", "Received", "PacketLossPercent", "AverageLatencyMs", "AverageJitterMs", "Assessment") -MaxRows 10

        Write-Host ""
        Write-Host "  DNS and HTTPS" -ForegroundColor White
        Show-ConsoleTable -Data $dnsTests -Properties @("Domain", "Success", "ResolutionTimeMs", "AddressCount", "Error") -MaxRows 8
        Show-ConsoleTable -Data $tcpResults -Properties @("ComputerName", "Port", "Connected", "LatencyMs", "Error") -MaxRows 8

        if ($problems.Count -gt 0) {
            Write-Findings -Title "Problems" -Items $problems -Color Red
        }
        Write-Findings -Title "Warnings" -Items $warnings -Color Yellow
        Write-Findings -Title "Recommendations" -Items $resultObject.Recommendations -Color Cyan
        Offer-SaveDetails -BaseName "network_quality" -Data $resultObject -TableData $pingResults
    }

    return $resultObject
}

function Get-NetworkDiagnostics {
    [CmdletBinding()]
    param([switch]$Quiet)

    Write-Log "Running network diagnostics" "INFO" -NoConsole
    $results = @()
    $recommendations = @()

    $activeAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Up" })
    $results += [PSCustomObject]@{
        Check = "Active network adapter"
        Status = if ($activeAdapters.Count -gt 0) { "Pass" } else { "Fail" }
        Details = if ($activeAdapters.Count -gt 0) { ($activeAdapters.Name -join ", ") } else { "No active network adapter" }
    }
    if ($activeAdapters.Count -eq 0) {
        $recommendations += "Enable the required adapter and verify the physical or wireless link."
    }

    $ipConfigs = @(Get-NetworkConfigurationRecords)
    $results += [PSCustomObject]@{
        Check = "IPv4 configuration"
        Status = if (@($ipConfigs | Where-Object { -not [string]::IsNullOrWhiteSpace($_.IPv4) }).Count -gt 0) { "Pass" } else { "Fail" }
        Details = if ($ipConfigs.Count -gt 0) { (($ipConfigs | ForEach-Object { "$($_.InterfaceAlias)=$($_.IPv4)" }) -join "; ") } else { "No IPv4 address" }
    }
    if ($ipConfigs.Count -eq 0) {
        $recommendations += "Renew DHCP or validate the static IPv4 configuration."
    }

    $defaultRoutes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Sort-Object RouteMetric)
    $results += [PSCustomObject]@{
        Check = "Default IPv4 route"
        Status = if ($defaultRoutes.Count -gt 0) { "Pass" } else { "Fail" }
        Details = if ($defaultRoutes.Count -gt 0) { (($defaultRoutes | Select-Object -First 3 | ForEach-Object { "$($_.NextHop) via ifIndex $($_.InterfaceIndex), metric $($_.RouteMetric)" }) -join "; ") } else { "No default IPv4 route" }
    }
    if ($defaultRoutes.Count -eq 0) {
        $recommendations += "Verify the default gateway and routing configuration."
    }

    $gateways = @($ipConfigs | Where-Object { $_.DefaultGateway -ne "N/A" } | ForEach-Object {
        $_.DefaultGateway -split "," | ForEach-Object { $_.Trim() }
    } | Where-Object { $_ } | Select-Object -Unique)

    if ($gateways.Count -eq 0) {
        $results += [PSCustomObject]@{
            Check = "Default gateway address"
            Status = "Fail"
            Details = "No IPv4 default gateway is configured"
        }
    }
    else {
        foreach ($gateway in $gateways) {
            $test = Invoke-PingTest -Target $gateway -Count 3 -TimeoutMilliseconds 1200
            $results += [PSCustomObject]@{
                Check = "Gateway reachability $gateway"
                Status = if ($test.Received -gt 0) { "Pass" } else { "Warning" }
                Details = if ($test.Received -gt 0) { "Average latency $($test.AverageLatencyMs) ms; loss $($test.PacketLossPercent)%" } else { "No ICMP reply; gateway may block ping" }
            }
        }
    }

    $dnsConfigured = @($ipConfigs | Where-Object { $_.DnsServers -ne "N/A" }).Count
    $results += [PSCustomObject]@{
        Check = "DNS server configuration"
        Status = if ($dnsConfigured -gt 0) { "Pass" } else { "Fail" }
        Details = if ($dnsConfigured -gt 0) { (($ipConfigs | Where-Object { $_.DnsServers -ne "N/A" } | ForEach-Object { "$($_.InterfaceAlias)=$($_.DnsServers)" }) -join "; ") } else { "No DNS server configured" }
    }

    try {
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        $resolved = [System.Net.Dns]::GetHostAddresses("www.microsoft.com")
        $timer.Stop()
        $results += [PSCustomObject]@{
            Check = "DNS resolution"
            Status = "Pass"
            Details = "$($resolved.Count) address(es) resolved in $([math]::Round($timer.Elapsed.TotalMilliseconds, 2)) ms"
        }
    }
    catch {
        $results += [PSCustomObject]@{
            Check = "DNS resolution"
            Status = "Fail"
            Details = $_.Exception.Message
        }
        $recommendations += "Validate DNS servers and run ipconfig /flushdns before retesting."
    }

    $tcpTests = @(
        (Test-TcpPort -ComputerName "www.microsoft.com" -Port 443),
        (Test-TcpPort -ComputerName "www.cloudflare.com" -Port 443)
    )
    foreach ($tcpTest in $tcpTests) {
        $results += [PSCustomObject]@{
            Check = "HTTPS $($tcpTest.ComputerName)"
            Status = if ($tcpTest.Connected) { "Pass" } else { "Fail" }
            Details = if ($tcpTest.Connected) { "Connected in $($tcpTest.LatencyMs) ms" } else { $tcpTest.Error }
        }
    }
    if (@($tcpTests | Where-Object { $_.Connected }).Count -eq 0) {
        $recommendations += "Check firewall, proxy, TLS inspection, default route, and upstream connectivity."
    }

    foreach ($config in $ipConfigs | Where-Object { $_.DhcpEnabled -eq "Yes" }) {
        $results += [PSCustomObject]@{
            Check = "DHCP $($config.InterfaceAlias)"
            Status = if ($config.DhcpServer -ne "N/A") { "Pass" } else { "Warning" }
            Details = if ($config.DhcpServer -ne "N/A") { "Server $($config.DhcpServer)" } else { "DHCP is enabled but the server address was not exposed by this Windows build" }
        }
    }

    $adapterStats = @(Get-NetAdapterStatistics -Name "*" -ErrorAction SilentlyContinue)
    foreach ($stat in $adapterStats) {
        $errors = [double](Get-ObjectPropertyValue -InputObject $stat -Name "ReceivedPacketErrors" -Default 0) +
            [double](Get-ObjectPropertyValue -InputObject $stat -Name "OutboundPacketErrors" -Default 0)
        $discards = [double](Get-ObjectPropertyValue -InputObject $stat -Name "ReceivedDiscardedPackets" -Default 0) +
            [double](Get-ObjectPropertyValue -InputObject $stat -Name "OutboundDiscardedPackets" -Default 0)
        $packetTotal = [double](Get-ObjectPropertyValue -InputObject $stat -Name "ReceivedUnicastPackets" -Default 0) +
            [double](Get-ObjectPropertyValue -InputObject $stat -Name "ReceivedMulticastPackets" -Default 0) +
            [double](Get-ObjectPropertyValue -InputObject $stat -Name "ReceivedBroadcastPackets" -Default 0) +
            [double](Get-ObjectPropertyValue -InputObject $stat -Name "SentUnicastPackets" -Default 0) +
            [double](Get-ObjectPropertyValue -InputObject $stat -Name "SentMulticastPackets" -Default 0) +
            [double](Get-ObjectPropertyValue -InputObject $stat -Name "SentBroadcastPackets" -Default 0)
        $errorRate = if ($packetTotal -gt 0) { [math]::Round((($errors + $discards) / $packetTotal) * 100, 4) } else { 0 }
        $counterStatus = if (($errors + $discards) -ge 100 -and $errorRate -ge 0.01) { "Warning" } else { "Pass" }
        $results += [PSCustomObject]@{
            Check = "Adapter counters $($stat.Name)"
            Status = $counterStatus
            Details = "Errors=$errors; Discards=$discards; Rate=$errorRate%"
        }
        if ($counterStatus -eq "Warning") {
            $recommendations += "Check adapter driver, cable or Wi-Fi quality if error/discard counters continue increasing."
        }
    }

    $wifi = @(Get-WiFiConnectionInfo)
    if ($wifi.Count -gt 0) {
        foreach ($adapter in $wifi) {
            $wifiStatus = if ($adapter.Status -ne "Up") { "Fail" } elseif ($adapter.SignalPercent -gt 0 -and $adapter.SignalPercent -lt 40) { "Warning" } else { "Pass" }
            $results += [PSCustomObject]@{
                Check = "Wi-Fi $($adapter.Name)"
                Status = $wifiStatus
                Details = "SSID=$($adapter.SSID); Signal=$($adapter.SignalPercent)%; Link=$($adapter.LinkSpeed); Channel=$($adapter.Channel)"
            }
            if ($wifiStatus -eq "Warning") {
                $recommendations += "Improve Wi-Fi signal, reduce interference, or compare with Ethernet."
            }
        }
    }

    $passCount = @($results | Where-Object { $_.Status -eq "Pass" }).Count
    $warningCount = @($results | Where-Object { $_.Status -eq "Warning" }).Count
    $failCount = @($results | Where-Object { $_.Status -eq "Fail" }).Count
    $overallStatus = if ($failCount -gt 0) { "Poor" } elseif ($warningCount -gt 0) { "Degraded" } else { "Good" }
    $recommendations = @($recommendations | Select-Object -Unique)

    $details = [ordered]@{
        GeneratedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        OverallStatus = $overallStatus
        Summary = [ordered]@{
            Pass = $passCount
            Warning = $warningCount
            Fail = $failCount
        }
        Recommendations = $recommendations
        Results = $results
    }

    $textLines = @(
        "NETWORK DIAGNOSTICS",
        "Generated: $($details.GeneratedAt)",
        "Overall status: $overallStatus",
        "Pass=$passCount; Warning=$warningCount; Fail=$failCount",
        ("=" * 88)
    )
    foreach ($result in $results) {
        $textLines += "[$($result.Status)] $($result.Check): $($result.Details)"
    }
    if ($recommendations.Count -gt 0) {
        $textLines += ""
        $textLines += "RECOMMENDATIONS"
        foreach ($recommendation in $recommendations) {
            $textLines += "- $recommendation"
        }
    }

    if (-not $Quiet) {
        Show-Header "NETWORK DIAGNOSTICS"
        Write-StatusLine -Label "Overall status" -Value $overallStatus -Status $overallStatus
        Write-StatusLine -Label "Passed checks" -Value "$passCount" -Status "Pass"
        Write-StatusLine -Label "Warnings" -Value "$warningCount" -Status $(if ($warningCount -gt 0) { "Warning" } else { "Pass" })
        Write-StatusLine -Label "Failed checks" -Value "$failCount" -Status $(if ($failCount -gt 0) { "Fail" } else { "Pass" })
        Write-Host ""
        Write-Host "  Diagnostic checks" -ForegroundColor White
        Show-ConsoleTable -Data $results -Properties @("Check", "Status", "Details") -MaxRows 30
        if ($failCount -eq 0 -and $warningCount -eq 0) {
            Write-Findings -Title "Conclusion" -Items @("All diagnostic checks passed.") -Color Green
        }
        Write-Findings -Title "Recommendations" -Items $recommendations -Color Cyan
        Offer-SaveDetails -BaseName "network_diagnostics" -Data $details -TableData $results -TextLines $textLines
    }

    return $results
}

#endregion

#region Reporting and Export
function Generate-ComprehensiveReport {
    [CmdletBinding()]
    param([switch]$Quiet)

    Write-Log "Generating comprehensive report" "INFO" -NoConsole
    $hardware = Get-HardwareInformation -Quiet
    $memoryState = Get-SystemMemoryState
    $cpu = @(Get-ProcessCpuSample -DurationSeconds 3 -Quiet)
    $memoryProcesses = @(Get-ProcessSnapshot | Sort-Object WorkingSetMB -Descending)
    $networkDiagnostics = @(Get-NetworkDiagnostics -Quiet)
    $problemProcesses = @(Get-ProblemProcesses -SampleSeconds 3 -Quiet)

    $alerts = @()
    if ($memoryState.MemoryUsagePercent -ge 90) {
        $alerts += "Critical memory usage: $($memoryState.MemoryUsagePercent)%."
    }
    elseif ($memoryState.MemoryUsagePercent -ge 80) {
        $alerts += "High memory usage: $($memoryState.MemoryUsagePercent)%."
    }

    $topCpu = @($cpu | Select-Object -First 15)
    if ($topCpu.Count -gt 0 -and $topCpu[0].CPUPercent -ge 80) {
        $alerts += "High process CPU: $($topCpu[0].ProcessName) at $($topCpu[0].CPUPercent)%."
    }

    foreach ($disk in @($hardware.Disks)) {
        if ([double]$disk.UsedPercent -ge 90) {
            $alerts += "Low disk capacity on $($disk.Drive): $($disk.UsedPercent)% used."
        }
    }

    foreach ($diagnostic in $networkDiagnostics) {
        if ($diagnostic.Status -eq "Fail") {
            $alerts += "Network diagnostic failed: $($diagnostic.Check) - $($diagnostic.Details)"
        }
    }

    $overallStatus = if (@($alerts | Where-Object { $_ -match "Critical|failed" }).Count -gt 0) { "Critical" } elseif ($alerts.Count -gt 0 -or $problemProcesses.Count -gt 0) { "Attention" } else { "Healthy" }
    $networkFailCount = @($networkDiagnostics | Where-Object { $_.Status -eq "Fail" }).Count
    $networkWarningCount = @($networkDiagnostics | Where-Object { $_.Status -eq "Warning" }).Count

    $bundle = [ordered]@{
        GeneratedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        ToolVersion = $Script:Version
        OverallStatus = $overallStatus
        Hardware = $hardware
        MemoryState = $memoryState
        TopCpuProcesses = $topCpu
        TopMemoryProcesses = @($memoryProcesses | Select-Object -First 15)
        ProcessProblems = $problemProcesses
        NetworkDiagnostics = $networkDiagnostics
        Alerts = $alerts
    }

    $lines = @(
        "SYSTEM RESOURCE DIAGNOSTIC REPORT",
        "Generated: $($bundle.GeneratedAt)",
        "Tool version: $Script:Version",
        "Computer: $env:COMPUTERNAME",
        "Overall status: $overallStatus",
        ("=" * 88),
        "",
        "SYSTEM",
        "  Manufacturer/Model: $($hardware.System.Manufacturer) $($hardware.System.Model)",
        "  Operating system: $($hardware.System.OperatingSystem) $($hardware.System.OSVersion)",
        "  Uptime: $($hardware.System.UptimeHours) hours",
        "",
        "MEMORY",
        "  Total: $($memoryState.TotalMemoryGB) GB",
        "  Used: $($memoryState.UsedMemoryGB) GB ($($memoryState.MemoryUsagePercent)%)",
        "  Free: $($memoryState.FreeMemoryGB) GB",
        "  Committed: $($memoryState.CommittedMemoryGB) GB of $($memoryState.CommitLimitGB) GB",
        "",
        "TOP CPU PROCESSES"
    )

    foreach ($item in $topCpu) {
        $lines += ("  {0,-28} PID {1,7} CPU {2,7}% Memory {3,10} MB" -f $item.ProcessName, $item.PID, $item.CPUPercent, $item.WorkingSetMB)
    }

    $lines += ""
    $lines += "TOP MEMORY PROCESSES"
    foreach ($item in ($memoryProcesses | Select-Object -First 15)) {
        $lines += ("  {0,-28} PID {1,7} WorkingSet {2,10} MB Private {3,10} MB" -f $item.ProcessName, $item.PID, $item.WorkingSetMB, $item.PrivateMemoryMB)
    }

    $lines += ""
    $lines += "DISKS"
    foreach ($disk in @($hardware.Disks)) {
        $lines += "  $($disk.Drive) Total=$($disk.TotalGB) GB Free=$($disk.FreeGB) GB Used=$($disk.UsedPercent)%"
    }

    $lines += ""
    $lines += "NETWORK DIAGNOSTICS"
    foreach ($diagnostic in $networkDiagnostics) {
        $lines += "  [$($diagnostic.Status)] $($diagnostic.Check): $($diagnostic.Details)"
    }

    $lines += ""
    $lines += "PROCESS HEALTH"
    if ($problemProcesses.Count -eq 0) {
        $lines += "  No process met the configured problem thresholds."
    }
    else {
        foreach ($problem in $problemProcesses) {
            $lines += "  [$($problem.Category)] $($problem.ProcessName) PID=$($problem.PID): $($problem.Reasons)"
        }
    }

    $lines += ""
    $lines += "ALERTS"
    if ($alerts.Count -eq 0) {
        $lines += "  No critical alerts."
    }
    else {
        foreach ($alert in $alerts) {
            $lines += "  - $alert"
        }
    }

    $lines | Out-File -LiteralPath $Script:ReportFile -Encoding UTF8
    $bundle | ConvertTo-Json -Depth 12 | Out-File -LiteralPath $Script:ReportJsonFile -Encoding UTF8

    if (-not $Quiet) {
        Show-Header "COMPREHENSIVE REPORT"
        Write-StatusLine -Label "Overall status" -Value $overallStatus -Status $overallStatus
        Write-StatusLine -Label "Memory usage" -Value "$($memoryState.MemoryUsagePercent)% ($($memoryState.FreeMemoryGB) GB free)" -Status $(if ($memoryState.MemoryUsagePercent -ge 80) { "Warning" } else { "Pass" })
        Write-StatusLine -Label "Process findings" -Value "$($problemProcesses.Count)"
        Write-StatusLine -Label "Network fail/warn" -Value "$networkFailCount / $networkWarningCount" -Status $(if ($networkFailCount -gt 0) { "Fail" } elseif ($networkWarningCount -gt 0) { "Warning" } else { "Pass" })
        Write-StatusLine -Label "Alerts" -Value "$($alerts.Count)" -Status $(if ($alerts.Count -gt 0) { "Warning" } else { "Pass" })

        if ($topCpu.Count -gt 0) {
            Write-Host ""
            Write-Host "  Top CPU processes" -ForegroundColor White
            Show-ConsoleTable -Data $topCpu -Properties @("ProcessName", "PID", "CPUPercent", "WorkingSetMB") -MaxRows 5
        }
        Write-Host ""
        Write-Host "  Top memory processes" -ForegroundColor White
        Show-ConsoleTable -Data $memoryProcesses -Properties @("ProcessName", "PID", "WorkingSetMB", "PrivateMemoryMB") -MaxRows 5
        Write-Findings -Title "Alerts" -Items $alerts -Color Yellow
        Write-Host ""
        Write-Host "  Report files" -ForegroundColor White
        Write-Host "    TXT: $Script:ReportFile" -ForegroundColor Green
        Write-Host "    JSON: $Script:ReportJsonFile" -ForegroundColor Green
    }

    return $bundle
}

function Export-LastResults {
    [CmdletBinding()]
    param(
        [string]$BaseName = "export_results"
    )

    if ($null -eq $Script:LastResults) {
        Write-Host "No result is available. Run an analysis first." -ForegroundColor Yellow
        return
    }

    $safeName = $BaseName -replace "[^\w.-]", "_"
    $jsonPath = Join-Path $Script:OutputDirectory "$safeName.json"
    $Script:LastResults | ConvertTo-Json -Depth 15 | Out-File -LiteralPath $jsonPath -Encoding UTF8
    Write-Host "JSON exported: $jsonPath" -ForegroundColor Green

    $items = @($Script:LastResults)
    if ($items.Count -gt 0 -and -not ($Script:LastResults -is [System.Collections.IDictionary])) {
        $first = $items[0]
        if ($first -is [PSCustomObject] -or $first -is [System.Management.Automation.PSObject]) {
            $csvPath = Join-Path $Script:OutputDirectory "$safeName.csv"
            try {
                $items | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
                Write-Host "CSV exported: $csvPath" -ForegroundColor Green
            }
            catch {
                Write-Host "CSV export skipped because the result is nested or non-tabular." -ForegroundColor Yellow
            }
        }
    }
}
#endregion

#region Security and Forensics
function Invoke-IncidentInvestigation {
    Clear-Host
    Show-Header "DYNAMIC INCIDENT INVESTIGATION"

    $DomainKeywords = Read-Host "Enter DNS domain keywords (comma separated) [Default: godaddy,microsoft,login]"
    if ([string]::IsNullOrWhiteSpace($DomainKeywords)) { $DomainKeywords = "godaddy,microsoft,login,live,auth" }

    $ProcessKeywords = Read-Host "Enter process keywords (comma separated) [Default: Phone,Broker,Chrome,WebView]"
    if ([string]::IsNullOrWhiteSpace($ProcessKeywords)) { $ProcessKeywords = "Phone,Broker,Chrome,Edge,WebView,AAD,YourPhone" }

    $timeStr = Read-Host "Enter time window in minutes [Default: 60]"
    $TimeWindowMinutes = 60
    if ([int]::TryParse($timeStr, [ref]$TimeWindowMinutes) -eq $false -or $TimeWindowMinutes -le 0) { $TimeWindowMinutes = 60 }

    $DomainsList = $DomainKeywords -split "," | ForEach-Object { $_.Trim() }
    $ProcList    = $ProcessKeywords -split "," | ForEach-Object { $_.Trim() }
    $StartTimeLimit = (Get-Date).AddMinutes(-$TimeWindowMinutes)

    # Check and enable Process Creation Auditing
    $AuditStatus = auditpol /get /subcategory:"Process Creation" 2>&1
    if ($AuditStatus -match "No auditing" -or $AuditStatus -match "لا يوجد تدقيق") {
        Write-Host "`n[!] Process Creation Auditing is currently disabled." -ForegroundColor Yellow
        $enableAudit = Read-YesNo -Prompt "Do you want to enable Process Creation Auditing now to capture transient/ghost processes?" -Default $true
        if ($enableAudit) {
            auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable | Out-Null
            Write-Host "[+] Process Creation Auditing enabled successfully." -ForegroundColor Green
            Write-Host "[!] Note: Events will only be captured from this point forward." -ForegroundColor Yellow
        }
    }

    Write-Host "`n[+] DNS Cache Inspection..." -ForegroundColor Green
    $DnsPattern = ($DomainsList | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $DnsResults = @(Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Entry -match $DnsPattern })
    if ($DnsResults.Count -gt 0) { Show-ConsoleTable -Data $DnsResults -Properties @("Entry", "RecordClass", "Status", "TimeToLive") }
    else { Write-Host "  No matching DNS records found." -ForegroundColor DarkGray }

    Write-Host "`n[+] Active Processes & Command Lines..." -ForegroundColor Green
    $ProcPattern = ($ProcList | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $ActiveProcesses = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $ProcPattern -or $_.CommandLine -match $ProcPattern }
    $ReportProcData = @()
    foreach ($proc in $ActiveProcesses) {
        $procObj = Get-Process -Id $proc.ProcessId -ErrorAction SilentlyContinue
        $ReportProcData += [PSCustomObject]@{
            PID = $proc.ProcessId
            Name = $proc.Name
            StartTime = if ($procObj) { $procObj.StartTime } else { $null }
            Executable = $proc.ExecutablePath
        }
    }
    if ($ReportProcData.Count -gt 0) { Show-ConsoleTable -Data $ReportProcData -Properties @("PID", "Name", "StartTime", "Executable") }
    else { Write-Host "  No matching active processes found." -ForegroundColor DarkGray }

    Write-Host "`n[+] Transient/Ghost Processes (Security Event ID 4688)..." -ForegroundColor Green
    $GhostProcesses = @()
    try {
        $SecurityEvents = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=$StartTimeLimit} -ErrorAction Stop
        foreach ($event in $SecurityEvents) {
            $NewProcessName = $null
            $CommandLine = $null
            if ($event.Properties.Count -gt 8) {
                $NewProcessName = $event.Properties[5].Value
                $CommandLine = $event.Properties[8].Value
            }
            if ([string]::IsNullOrWhiteSpace($ProcessKeywords)) {
                $NoisePattern = 'svchost\.exe|conhost\.exe|taskhostw\.exe|SearchIndexer\.exe'
                if ($NewProcessName -match $NoisePattern) { continue }
            } else {
                if ($NewProcessName -notmatch $ProcPattern -and $CommandLine -notmatch $ProcPattern) { continue }
            }
            if (-not [string]::IsNullOrWhiteSpace($NewProcessName)) {
                $GhostProcesses += [PSCustomObject]@{
                    TimeCreated = $event.TimeCreated
                    ProcessPath = $NewProcessName
                    CommandLine = $CommandLine
                }
            }
        }
        if ($GhostProcesses.Count -gt 0) {
            Show-ConsoleTable -Data $GhostProcesses -Properties @("TimeCreated", "ProcessPath", "CommandLine") -MaxRows 20
        } else {
            Write-Host "  No suspicious transient processes detected." -ForegroundColor DarkGray
        }
    } catch {
        Write-Host "  No Event ID 4688 records found (Auditing may have been disabled)." -ForegroundColor DarkGray
    }

    Write-Host "`n[+] Established TCP Connections (Ports 80/443)..." -ForegroundColor Green
    $NetConnections = @()
    $connections = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $_.RemotePort -in @(80, 443) }
    foreach ($conn in $connections) {
        $pName = (Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue).ProcessName
        if ([string]::IsNullOrWhiteSpace($ProcessKeywords) -or $pName -match $ProcPattern) {
            $NetConnections += [PSCustomObject]@{ LocalAddress = $conn.LocalAddress; LocalPort = $conn.LocalPort; RemoteAddress = $conn.RemoteAddress; RemotePort = $conn.RemotePort; PID = $conn.OwningProcess; ProcessName = $pName }
        }
    }
    if ($NetConnections.Count -gt 0) { Show-ConsoleTable -Data $NetConnections -Properties @("LocalAddress", "RemoteAddress", "RemotePort", "PID", "ProcessName") }
    else { Write-Host "  No established connections found." -ForegroundColor DarkGray }

    $ResultObject = [ordered]@{
        GeneratedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        TimeWindowMinutes = $TimeWindowMinutes
        DomainKeywords = $DomainKeywords
        ProcessKeywords = $ProcessKeywords
        DnsCache = $DnsResults
        ActiveProcesses = $ReportProcData
        GhostProcesses = $GhostProcesses
        TcpConnections = $NetConnections
    }

    $textLines = @(
        "DYNAMIC INCIDENT INVESTIGATION REPORT",
        "Generated: $($ResultObject.GeneratedAt)",
        "Time Window Analyzed: Last $TimeWindowMinutes minutes",
        "Domain Filter: $DomainKeywords",
        "Process Filter: $ProcessKeywords",
        ("=" * 88),
        "",
        "DNS CACHE INSPECTION",
        "Found $($DnsResults.Count) records.",
        "",
        "ACTIVE PROCESSES",
        "Found $($ReportProcData.Count) processes.",
        "",
        "TRANSIENT/GHOST PROCESSES (ID 4688)",
        "Found $($GhostProcesses.Count) records.",
        "",
        "ESTABLISHED TCP CONNECTIONS",
        "Found $($NetConnections.Count) connections."
    )

    Offer-SaveDetails -BaseName "incident_investigation" -Data $ResultObject -TableData $GhostProcesses -TextLines $textLines

    return $ResultObject
}

function Get-SystemCrashAnalysis {
    Clear-Host
    Show-Header "SYSTEM CRASH & HANG ANALYSIS"

    $daysStr = Read-Host "Enter number of days to analyze [Default: 7]"
    $Days = 7
    if ([int]::TryParse($daysStr, [ref]$Days) -eq $false -or $Days -le 0) { $Days = 7 }

    $StartTimeLimit = (Get-Date).AddDays(-$Days)

    Write-Host "`n[+] Scanning System Log for Unexpected Shutdowns & BugChecks (BSOD)..." -ForegroundColor Green
    
    $CrashEvents = @()
    try {
        $CrashEvents = @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=@(41, 6008, 1001); StartTime=$StartTimeLimit} -ErrorAction Stop | Sort-Object TimeCreated)
    } catch {
        Write-Host "  No unexpected shutdown events found in the specified period." -ForegroundColor DarkGray
    }

    $Incidents = @()

    if ($CrashEvents.Count -gt 0) {
        Write-Host "  Found $($CrashEvents.Count) crash/unexpected restart events." -ForegroundColor Yellow
        
        foreach ($crash in $CrashEvents) {
            $crashTime = $crash.TimeCreated
            $windowStart = $crashTime.AddMinutes(-15)
            
            # Find probable causes in the 15 mins preceding the crash
            $precedingSystemErrors = @()
            try {
                $precedingSystemErrors = @(Get-WinEvent -FilterHashtable @{LogName='System'; Level=@(1,2,3); StartTime=$windowStart; EndTime=$crashTime} -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne 41 -and $_.Id -ne 6008 -and $_.Id -ne 1001 } | Select-Object -First 5)
            } catch {}

            $precedingAppErrors = @()
            try {
                $precedingAppErrors = @(Get-WinEvent -FilterHashtable @{LogName='Application'; Level=@(1,2); StartTime=$windowStart; EndTime=$crashTime} -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -match "Application Error|Application Hang|Windows Error Reporting" } | Select-Object -First 5)
            } catch {}

            $sysErrorsStr = if ($precedingSystemErrors.Count -gt 0) { ($precedingSystemErrors | ForEach-Object { "$($_.ProviderName) (ID: $($_.Id))" }) -join " | " } else { "None" }
            $appErrorsStr = if ($precedingAppErrors.Count -gt 0) { ($precedingAppErrors | ForEach-Object { "$($_.ProviderName) (ID: $($_.Id))" }) -join " | " } else { "None" }

            $incidentType = switch ($crash.Id) {
                41 { "Kernel-Power (Dirty Shutdown)" }
                6008 { "Unexpected Shutdown" }
                1001 { "BugCheck (BSOD)" }
                default { "Unknown Crash" }
            }

            $Incidents += [PSCustomObject]@{
                IncidentTime = $crashTime
                Type = $incidentType
                Message = $crash.Message -replace "`n|`r", " "
                PrecedingSystemErrors = $sysErrorsStr
                PrecedingAppErrors = $appErrorsStr
            }
        }
        
        Show-ConsoleTable -Data $Incidents -Properties @("IncidentTime", "Type", "PrecedingSystemErrors", "PrecedingAppErrors") -MaxRows 15
    } else {
        Write-Host "  No system crashes or unexpected restarts found in the last $Days days." -ForegroundColor Green
    }

    Write-Host "`n[+] Checking for Recent Application Hangs (Last $Days Days)..." -ForegroundColor Green
    $AppHangs = @()
    try {
        $AppHangsEvents = @(Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='Application Hang'; StartTime=$StartTimeLimit} -ErrorAction Stop)
        foreach ($hang in $AppHangsEvents) {
            $AppHangs += [PSCustomObject]@{
                TimeCreated = $hang.TimeCreated
                Message = ($hang.Message -split "`n")[0] -replace "`r", ""
            }
        }
        if ($AppHangs.Count -gt 0) {
            Write-Host "  Found $($AppHangs.Count) Application Hangs." -ForegroundColor Yellow
            Show-ConsoleTable -Data $AppHangs -Properties @("TimeCreated", "Message") -MaxRows 10
        } else {
            Write-Host "  No Application Hangs recorded." -ForegroundColor DarkGray
        }
    } catch {
        Write-Host "  No Application Hangs recorded." -ForegroundColor DarkGray
    }

    $ResultObject = [ordered]@{
        GeneratedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        DaysAnalyzed = $Days
        IncidentsCount = $Incidents.Count
        AppHangsCount = $AppHangs.Count
        CrashIncidents = $Incidents
        ApplicationHangs = $AppHangs
    }

    $textLines = @(
        "SYSTEM CRASH & HANG ANALYSIS",
        "Generated: $($ResultObject.GeneratedAt)",
        "Time Window Analyzed: Last $Days days",
        ("=" * 88),
        "",
        "CRASH & UNEXPECTED RESTART INCIDENTS ($($Incidents.Count))"
    )
    foreach ($inc in $Incidents) {
        $textLines += "[$($inc.IncidentTime)] Type: $($inc.Type)"
        $textLines += "  Preceding System Errors: $($inc.PrecedingSystemErrors)"
        $textLines += "  Preceding App Errors   : $($inc.PrecedingAppErrors)"
        $textLines += "  Message: $($inc.Message)"
        $textLines += ""
    }

    $textLines += "APPLICATION HANGS ($($AppHangs.Count))"
    foreach ($hang in $AppHangs) {
        $textLines += "[$($hang.TimeCreated)] $($hang.Message)"
    }

    Offer-SaveDetails -BaseName "crash_hang_analysis" -Data $ResultObject -TableData $Incidents -TextLines $textLines

    return $ResultObject
}

function Invoke-ExplorerDiagnostics {
    Clear-Host
    Show-Header "EXPLORER.EXE HANDLE DIAGNOSTICS & REPAIR"

    $HandleThreshold = 5000
    $userThreshold = Read-Host "Enter handle threshold for explorer.exe [Default: 5000]"
    if ([int]::TryParse($userThreshold, [ref]$HandleThreshold) -and $HandleThreshold -gt 0) {} else { $HandleThreshold = 5000 }

    $explorerProc = Get-Process -Name explorer -ErrorAction SilentlyContinue
    if (-not $explorerProc) {
        Write-Host "[-] explorer.exe is not currently running!" -ForegroundColor Red
        return
    }

    $currentHandles = $explorerProc.HandleCount
    $workingSetMB   = [math]::Round($explorerProc.WorkingSet64 / 1MB, 2)
    $threadsCount   = $explorerProc.Threads.Count

    Write-StatusLine -Label "Explorer PID" -Value $($explorerProc.Id)
    Write-StatusLine -Label "Current Handles" -Value $currentHandles
    Write-StatusLine -Label "Working Set (RAM)" -Value "$workingSetMB MB"
    Write-StatusLine -Label "Threads Count" -Value $threadsCount
    Write-StatusLine -Label "Alert Threshold" -Value $HandleThreshold
    Write-Host ""

    if ($currentHandles -gt $HandleThreshold) {
        Write-Host "[!] ALERT: High handle count detected ($currentHandles handles)!" -ForegroundColor Red
        $confirm = Read-Host "Do you want to force restart explorer.exe to release handles? (y/n)"
        if ($confirm -eq 'y' -or $confirm -eq 'Y') {
            Write-Host "Restarting explorer.exe..." -ForegroundColor Green
            Stop-Process -Name explorer -Force
            Start-Sleep -Seconds 1
            Start-Process explorer.exe
            Start-Sleep -Seconds 2
            $newProc = Get-Process -Name explorer -ErrorAction SilentlyContinue
            Write-Host "SUCCESS: Handles released! New handle count: $($newProc.HandleCount)" -ForegroundColor Green
        }
    } else {
        Write-Host "[+] Explorer handles are within normal limits." -ForegroundColor Green
    }

    Write-Host "`n[+] Checking Approved Shell Extensions..." -ForegroundColor Cyan
    $shellExts = Get-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" -ErrorAction SilentlyContinue
    if ($shellExts) {
        $props = $shellExts.PSObject.Properties | Where-Object { $_.Name -notmatch "PS|Path" } | Select-Object Name, Value -First 10
        Show-ConsoleTable -Data $props -Properties @("Name", "Value")
    }
}

function Invoke-ChromeMonitor {
    Clear-Host
    Show-Header "CHROME PERFORMANCE MONITOR"

    $BrowserName = "chrome"
    $RefreshRateSeconds = 3
    $WarningLimitMB = 800

    function Local-Restart-Chrome {
        Write-Host "`nRestarting Chrome..." -ForegroundColor Yellow
        try {
            Get-Process -Name $BrowserName -ErrorAction Stop | Stop-Process -Force
            Start-Sleep -Seconds 2
            Start-Process "chrome.exe"
            Write-Log -Message "Chrome restarted." -Level INFO -NoConsole
            Write-Host "Chrome restarted successfully." -ForegroundColor Green
        }
        catch {
            Write-Host "Failed to restart Chrome: $_" -ForegroundColor Red
            Write-Log -Message "ERROR restarting Chrome: $_" -Level ERROR -NoConsole
        }
    }

    function Local-Clear-ChromeCache {
        Write-Host "`nClearing Chrome cache..." -ForegroundColor Yellow
        $confirmation = Read-Host "This will close all Chrome windows and delete the cache. Continue? (y/n)"
        if ($confirmation -ne 'y') {
            Write-Host "Cache clear aborted." -ForegroundColor Gray
            return
        }

        try {
            Get-Process -Name $BrowserName -ErrorAction SilentlyContinue | Stop-Process -Force
            Start-Sleep -Seconds 2

            $cachePaths = @(
                "$env:LOCALAPPDATA\Google\Chrome\User Data\*\Cache",
                "$env:LOCALAPPDATA\Google\Chrome\User Data\*\Code Cache",
                "$env:LOCALAPPDATA\Google\Chrome\User Data\*\GPUCache"
            )

            foreach ($pattern in $cachePaths) {
                Get-ChildItem -Path $pattern -Directory -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
            }

            Write-Log -Message "Chrome cache cleared." -Level INFO -NoConsole
            Write-Host "Cache cleared. Starting Chrome..." -ForegroundColor Green
            Start-Process "chrome.exe"
        }
        catch {
            Write-Host "Error clearing cache: $_" -ForegroundColor Red
            Write-Log -Message "ERROR clearing cache: $_" -Level ERROR -NoConsole
        }
    }

    Write-Host "Chrome Performance Monitor - Hotkeys: [K]ill PID  [A]uto-kill over limit  [C]lear cache  [R]estart  [Q]uit" -ForegroundColor Cyan
    Write-Host "Press a key during refresh...`n" -ForegroundColor Yellow
    Write-Log -Message "Chrome Monitor started." -Level INFO -NoConsole

    while ($true) {
        $allProcesses = Get-Process -Name $BrowserName -ErrorAction SilentlyContinue

        if (-not $allProcesses) {
            Clear-Host
            Show-Header "CHROME PERFORMANCE MONITOR"
            Write-Host "`nChrome is not running." -ForegroundColor Green
            Write-Host "Hotkeys: [C]lear cache  [R]estart  [Q]uit" -ForegroundColor Cyan
            Write-Host "Press a key during refresh...`n" -ForegroundColor Yellow
            $processCount = 0
            $totalMemMB = 0
        } else {
            $mainPids = @($allProcesses | Where-Object { ![string]::IsNullOrWhiteSpace($_.MainWindowTitle) } | Select-Object -ExpandProperty Id)
            $totalMemMB = [math]::Round(($allProcesses | Measure-Object WorkingSet -Sum).Sum / 1MB, 2)
            $processCount = $allProcesses.Count

            $topProcesses = $allProcesses |
            Select-Object Id,
            @{Name = "RAM(MB)"; Expression = { [math]::Round($_.WorkingSet / 1MB, 2) } },
            @{Name = "CPU"; Expression = { [math]::Round($_.CPU, 2) } } |
            Sort-Object "RAM(MB)" -Descending |
            Select-Object -First 10

            Clear-Host
            Show-Header "CHROME PERFORMANCE MONITOR"
            Write-Host "Hotkeys: [K]ill PID  [A]uto-kill over limit  [C]lear cache  [R]estart  [Q]uit" -ForegroundColor Cyan
            Write-Host ("Total Chrome RAM: {0} MB  |  Processes: {1}" -f $totalMemMB, $processCount) -ForegroundColor White
            Write-Host ("Warning limit: {0} MB`n" -f $WarningLimitMB) -ForegroundColor DarkYellow
            Write-Host "Top 10 memory consumers:" -ForegroundColor White
            Write-Host "PID        RAM(MB)   CPU      TYPE" -ForegroundColor Gray
            Write-Host "------     -------   ----     ----" -ForegroundColor Gray

            foreach ($proc in $topProcesses) {
                $typeTag = if ($proc.Id -in $mainPids) { "[MAIN PROTECTED]" } else { "" }
                $line = "{0,-10} {1,8} {2,8}    {3}" -f $proc.Id, $proc.'RAM(MB)', $proc.CPU, $typeTag
                
                if ($proc.'RAM(MB)' -gt $WarningLimitMB) {
                    Write-Host $line -ForegroundColor Red
                }
                else {
                    Write-Host $line -ForegroundColor Gray
                }
            }
        }

        Write-Host ("`nLast refresh: {0:HH:mm:ss}" -f (Get-Date)) -ForegroundColor DarkGray

        $startTime = Get-Date
        do {
            if ([Console]::KeyAvailable) {
                $key = [Console]::ReadKey($true)

                switch ($key.Key) {
                    'K' {
                        if ($processCount -gt 0) {
                            $pidInput = Read-Host "`nEnter Process ID to kill"
                            try {
                                $pidInt = [int]$pidInput
                                if ($pidInt -in $mainPids) {
                                    Write-Host "ACTION BLOCKED: Process $pidInt is a MAIN Chrome process. Cannot kill." -ForegroundColor Red
                                    Write-Log -Message "Blocked attempt to kill MAIN process ID $pidInt" -Level WARNING -NoConsole
                                    break
                                }

                                $procToKill = Get-Process -Id $pidInt -ErrorAction Stop
                                if ($procToKill.ProcessName -eq $BrowserName) {
                                    $procToKill | Stop-Process -Force
                                    Write-Host "Process $pidInt killed." -ForegroundColor Green
                                    Write-Log -Message "Killed process ID $pidInt" -Level INFO -NoConsole
                                }
                                else {
                                    Write-Host "Process $pidInt is not a Chrome process." -ForegroundColor Red
                                }
                            }
                            catch {
                                Write-Host "Invalid PID or could not kill process: $_" -ForegroundColor Red
                            }
                        }
                        break
                    }
                    'A' {
                        if ($processCount -gt 0) {
                            $confirm = Read-Host "`nKill ALL Chrome child processes using more than $WarningLimitMB MB? (y/n)"
                            if ($confirm -eq 'y') {
                                $overLimit = $allProcesses | Where-Object { ($_.WorkingSet / 1MB) -gt $WarningLimitMB -and $_.Id -notin $mainPids }
                                if ($overLimit) {
                                    $overLimit | Stop-Process -Force
                                    Write-Host "Killed $($overLimit.Count) child process(es) over limit." -ForegroundColor Green
                                    Write-Log -Message "Auto-killed $($overLimit.Count) child processes over ${WarningLimitMB}MB" -Level INFO -NoConsole
                                }
                                else {
                                    Write-Host "No child processes exceed the limit." -ForegroundColor Yellow
                                }
                            }
                            else {
                                Write-Host "Auto-kill aborted." -ForegroundColor Gray
                            }
                        }
                        break
                    }
                    'C' {
                        Local-Clear-ChromeCache
                        break
                    }
                    'R' {
                        Local-Restart-Chrome
                        break
                    }
                    'Q' {
                        Write-Host "`nExiting monitor..." -ForegroundColor Cyan
                        Write-Log -Message "Chrome Monitor stopped by user." -Level INFO -NoConsole
                        return
                    }
                    default {
                        break
                    }
                }
                break
            }
            Start-Sleep -Milliseconds 100
        } while ((Get-Date) - $startTime).TotalSeconds -lt $RefreshRateSeconds
    }
}
#endregion

#region Menu
function Show-MainMenu {
    Clear-Host
    Show-Header "SYSTEM RESOURCE DIAGNOSTIC TOOL v$Script:Version"
    Write-Host "  Each analysis displays an executive summary and key findings first." -ForegroundColor Gray
    Write-Host "  Detailed JSON/CSV/TXT files are saved only when requested." -ForegroundColor Gray
    Write-Host ""
    Write-Host "System analysis" -ForegroundColor White
    Write-Host "  1. CPU analysis - 5 second sample" -ForegroundColor Yellow
    Write-Host "  2. CPU analysis - custom duration" -ForegroundColor Yellow
    Write-Host "  3. CPU observation - repeated samples" -ForegroundColor Yellow
    Write-Host "  4. Memory analysis - current" -ForegroundColor Green
    Write-Host "  5. Memory observation - repeated samples" -ForegroundColor Green
    Write-Host "  6. Process health check" -ForegroundColor Red
    Write-Host "  7. Process management" -ForegroundColor Red
    Write-Host ""
    Write-Host "Network analysis" -ForegroundColor White
    Write-Host "  8. Network information" -ForegroundColor Cyan
    Write-Host "  9. Network quality test" -ForegroundColor Cyan
    Write-Host " 10. Network diagnostics" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "Advanced" -ForegroundColor White
    Write-Host " 11. Hardware information" -ForegroundColor Magenta
    Write-Host " 12. Create system baseline" -ForegroundColor Magenta
    Write-Host " 13. Compare with baseline" -ForegroundColor Magenta
    Write-Host " 14. Generate comprehensive report" -ForegroundColor Magenta
    Write-Host " 15. Export last result" -ForegroundColor Magenta
    Write-Host ""
    Write-Host "Security & Forensics" -ForegroundColor White
    Write-Host " 16. Dynamic Incident Investigation" -ForegroundColor DarkCyan
    Write-Host " 17. Explorer Handle Diagnostics & Repair" -ForegroundColor DarkCyan
    Write-Host " 18. Chrome Performance Monitor" -ForegroundColor DarkCyan
    Write-Host " 19. System Crash & Hang Analysis" -ForegroundColor DarkCyan
    Write-Host "  0. Exit" -ForegroundColor White
    Write-Host ""
    Write-Host "Output directory: $Script:OutputDirectory" -ForegroundColor DarkGray
    if ($null -ne $Script:LastResultName) {
        Write-Host "Last result: $Script:LastResultName" -ForegroundColor DarkGray
    }
    Write-Host ""

    return (Read-Host "Select an option [0-19]")
}

function Invoke-MenuAction {
    param([string]$Choice)

    switch ($Choice) {
        "1" {
            $result = Get-CPUAnalysis -Duration 5 -Mode "Real-time"
            Set-LastResult -Name "CPU analysis" -Data $result
        }
        "2" {
            $duration = Read-Integer -Prompt "Duration in seconds" -Default 10 -Minimum 1 -Maximum 3600
            $result = Get-CPUAnalysis -Duration $duration -Mode "Custom"
            Set-LastResult -Name "CPU custom analysis" -Data $result
        }
        "3" {
            $minutes = Read-Integer -Prompt "Observation duration in minutes" -Default 1 -Minimum 1 -Maximum 1440
            $interval = Read-Integer -Prompt "Interval between samples in seconds" -Default 10 -Minimum 2 -Maximum 300
            $result = Get-HistoricalCPUAnalysis -Minutes $minutes -IntervalSeconds $interval
            Set-LastResult -Name "CPU observation" -Data $result
        }
        "4" {
            $result = Get-MemoryAnalysis
            Set-LastResult -Name "Memory analysis" -Data $result
        }
        "5" {
            $minutes = Read-Integer -Prompt "Observation duration in minutes" -Default 1 -Minimum 1 -Maximum 1440
            $interval = Read-Integer -Prompt "Interval between samples in seconds" -Default 10 -Minimum 2 -Maximum 300
            $result = Get-HistoricalMemoryAnalysis -Minutes $minutes -IntervalSeconds $interval
            Set-LastResult -Name "Memory observation" -Data $result
        }
        "6" {
            $result = Get-ProblemProcesses
            Set-LastResult -Name "Process health" -Data $result
        }
        "7" {
            $processList = $null
            if ($Script:LastResultName -eq "Process health" -and $null -ne $Script:LastResults) {
                $processList = @($Script:LastResults)
            }
            Show-ProcessManagement -ProcessList $processList
        }
        "8" {
            $result = Get-NetworkInformation
            Set-LastResult -Name "Network information" -Data $result
        }
        "9" {
            $runDownload = Read-YesNo -Prompt "Run the optional download throughput test" -Default $false
            $result = Test-NetworkQuality -SkipDownloadTest:(-not $runDownload)
            Set-LastResult -Name "Network quality" -Data $result
        }
        "10" {
            $result = Get-NetworkDiagnostics
            Set-LastResult -Name "Network diagnostics" -Data $result
        }
        "11" {
            $result = Get-HardwareInformation
            Set-LastResult -Name "Hardware information" -Data $result
        }
        "12" {
            $seconds = Read-Integer -Prompt "Baseline sample duration in seconds" -Default 10 -Minimum 2 -Maximum 120
            $result = Set-SystemBaseline -SampleSeconds $seconds
            Set-LastResult -Name "System baseline" -Data $result
        }
        "13" {
            $seconds = Read-Integer -Prompt "Comparison sample duration in seconds" -Default 5 -Minimum 2 -Maximum 120
            $result = Compare-ToBaseline -SampleSeconds $seconds
            Set-LastResult -Name "Baseline comparison" -Data $result
        }
        "14" {
            $result = Generate-ComprehensiveReport
            Set-LastResult -Name "Comprehensive report" -Data $result
        }
        "15" {
            $defaultName = if ([string]::IsNullOrWhiteSpace($Script:LastResultName)) {
                "export_results"
            }
            else {
                $Script:LastResultName -replace "\s+", "_"
            }
            $name = Read-Host "Export base name [default: $defaultName]"
            if ([string]::IsNullOrWhiteSpace($name)) {
                $name = $defaultName
            }
            Export-LastResults -BaseName $name
        }
        "16" {
            $result = Invoke-IncidentInvestigation
            Set-LastResult -Name "Incident Investigation" -Data $result
        }
        "17" {
            Invoke-ExplorerDiagnostics
            Set-LastResult -Name "Explorer Diagnostics" -Data "Completed"
        }
        "18" {
            Invoke-ChromeMonitor
            Set-LastResult -Name "Chrome Performance Monitor" -Data "Completed"
        }
        "19" {
            $result = Get-SystemCrashAnalysis
            Set-LastResult -Name "System Crash Analysis" -Data $result
        }
        "0" {
            return $false
        }
        default {
            Write-Host "Invalid selection." -ForegroundColor Yellow
        }
    }

    return $true
}

function Main {
    Write-Log "System Resource Diagnostic Tool v$Script:Version started" "INFO" -NoConsole

    $continue = $true
    while ($continue) {
        $choice = Show-MainMenu
        try {
            $continue = Invoke-MenuAction -Choice $choice
        }
        catch {
            Write-Host ""
            Write-Host "Operation failed: $($_.Exception.Message)" -ForegroundColor Red
            Write-Log "Menu option '$choice' failed: $($_.Exception.ToString())" "ERROR" -NoConsole
        }

        if ($continue) {
            Read-Host "`nPress Enter to return to the menu" | Out-Null
        }
    }

    Write-Log "System Resource Diagnostic Tool ended" "INFO" -NoConsole
    Write-Host "Output directory: $Script:OutputDirectory" -ForegroundColor Gray
}
#endregion

try {
    Main
}
catch {
    Write-Log "Fatal error: $($_.Exception.ToString())" "ERROR" -NoConsole
    Write-Host "Fatal error: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
