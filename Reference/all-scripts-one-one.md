بما أن السكريبت الموحد يحتوي على أكثر من ٦٠ دالة وميزة، سأقوم بتقسيمها إلى **سكريبتات مستقلة**، كل منها يؤدي مهمة محددة وقابلة للتشغيل بشكل منفصل. هذا يسمح لك باستخدام كل وحدة حسب الحاجة دون الحاجة لتشغيل السكريبت الكامل.

---

## 1. `System-Hardware.ps1` – معلومات الأجهزة

يقوم بجمع وعرض تفاصيل الأجهزة: المعالج، الذاكرة، الأقراص، بطاقات العرض، اللوحة الأم، وتفاصيل النظام.

```powershell
<#
.SYNOPSIS
    Hardware Inventory Script – collects and displays detailed hardware information.
.DESCRIPTION
    Shows CPU, RAM modules, fixed disks, GPUs, motherboard, and system summary.
.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator not required (but recommended for full details).
#>
[CmdletBinding()]
param(
    [switch]$ExportJson,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\hardware_report.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-HardwareInventory {
    $computer = Get-CimInstance Win32_ComputerSystem
    $os = Get-CimInstance Win32_OperatingSystem
    $processors = @(Get-CimInstance Win32_Processor)
    $memoryModules = @(Get-CimInstance Win32_PhysicalMemory)
    $memoryArrays = @(Get-CimInstance Win32_PhysicalMemoryArray)
    $disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3")
    $gpus = @(Get-CimInstance Win32_VideoController | Where-Object { $_.Name -notmatch "Remote|Virtual" })
    $motherboard = Get-CimInstance Win32_BaseBoard

    $maxMemoryBytes = 0.0
    foreach ($array in $memoryArrays) {
        $extendedCapacity = [double](Get-SafeProperty -Object $array -Name "ExtendedMaxCapacity" -Default 0)
        $legacyCapacity = [double](Get-SafeProperty -Object $array -Name "MaxCapacity" -Default 0)
        if ($extendedCapacity -gt 0) { $maxMemoryBytes += ($extendedCapacity * 1KB) }
        elseif ($legacyCapacity -gt 0) { $maxMemoryBytes += ($legacyCapacity * 1KB) }
    }

    $cpuInfo = @()
    foreach ($cpu in $processors) {
        $cpuInfo += [PSCustomObject]@{
            Name             = ([string]$cpu.Name).Trim()
            Manufacturer     = $cpu.Manufacturer
            Socket           = $cpu.SocketDesignation
            PhysicalCores    = $cpu.NumberOfCores
            LogicalProcessors= $cpu.NumberOfLogicalProcessors
            MaxClockMHz      = $cpu.MaxClockSpeed
            CurrentClockMHz  = $cpu.CurrentClockSpeed
            L2CacheKB        = $cpu.L2CacheSize
            L3CacheKB        = $cpu.L3CacheSize
            LoadPercent      = $cpu.LoadPercentage
            Status           = $cpu.Status
        }
    }

    $memoryInfo = @()
    foreach ($module in $memoryModules) {
        $memoryInfo += [PSCustomObject]@{
            DeviceLocator    = $module.DeviceLocator
            BankLabel        = $module.BankLabel
            CapacityGB       = [math]::Round(([double]$module.Capacity / 1GB), 2)
            SpeedMHz         = $module.Speed
            ConfiguredClockMHz = $module.ConfiguredClockSpeed
            Manufacturer     = ([string]$module.Manufacturer).Trim()
            PartNumber       = ([string]$module.PartNumber).Trim()
            SerialNumber     = ([string]$module.SerialNumber).Trim()
            FormFactor       = $module.FormFactor
            MemoryType       = $module.SMBIOSMemoryType
        }
    }

    $diskInfo = @()
    foreach ($disk in $disks) {
        $sizeGB = if ($disk.Size) { [math]::Round(([double]$disk.Size / 1GB), 2) } else { 0 }
        $freeGB = if ($disk.FreeSpace) { [math]::Round(([double]$disk.FreeSpace / 1GB), 2) } else { 0 }
        $usedPercent = if ([double]$disk.Size -gt 0) { [math]::Round((([double]$disk.Size - [double]$disk.FreeSpace) / [double]$disk.Size) * 100, 2) } else { 0 }
        $diskInfo += [PSCustomObject]@{
            Drive        = $disk.DeviceID
            VolumeName   = $disk.VolumeName
            FileSystem   = $disk.FileSystem
            TotalGB      = $sizeGB
            FreeGB       = $freeGB
            UsedPercent  = $usedPercent
            Status       = if ($usedPercent -ge 95) { "Critical" } elseif ($usedPercent -ge 85) { "Warning" } else { "Normal" }
        }
    }

    $gpuInfo = @()
    foreach ($gpu in $gpus) {
        $adapterRam = [double](Get-SafeProperty -Object $gpu -Name "AdapterRAM" -Default 0)
        $gpuInfo += [PSCustomObject]@{
            Name            = $gpu.Name
            DriverVersion   = $gpu.DriverVersion
            DriverDate      = $gpu.DriverDate
            Resolution      = if ($gpu.CurrentHorizontalResolution -and $gpu.CurrentVerticalResolution) { "$($gpu.CurrentHorizontalResolution)x$($gpu.CurrentVerticalResolution)" } else { "N/A" }
            RefreshRateHz   = $gpu.CurrentRefreshRate
            AdapterMemoryGB = if ($adapterRam -gt 0) { [math]::Round(($adapterRam / 1GB), 2) } else { $null }
        }
    }

    $totalMemoryGB = [math]::Round(($memoryInfo | Measure-Object -Property CapacityGB -Sum).Sum, 2)

    [PSCustomObject]@{
        ComputerName    = $env:COMPUTERNAME
        Manufacturer    = $computer.Manufacturer
        Model           = $computer.Model
        SystemType      = $computer.SystemType
        OperatingSystem = $os.Caption
        OSVersion       = $os.Version
        OSBuild         = $os.BuildNumber
        LastBoot        = $os.LastBootUpTime
        UptimeHours     = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 2)
        Motherboard     = [PSCustomObject]@{ Manufacturer = $motherboard.Manufacturer; Product = $motherboard.Product; Version = $motherboard.Version }
        CPU             = $cpuInfo
        Memory          = [PSCustomObject]@{ TotalGB = $totalMemoryGB; Modules = $memoryInfo }
        Disks           = $diskInfo
        GPUs            = $gpuInfo
    }
}

function Get-SafeProperty {
    param($Object, [string]$Name, $Default = $null)
    try {
        $property = $Object.PSObject.Properties[$Name]
        if ($property -and $null -ne $property.Value) { return $property.Value }
    } catch { }
    return $Default
}

# -------------------------------------------------------------------
# MAIN EXECUTION
# -------------------------------------------------------------------
$hardware = Get-HardwareInventory

Write-Host "`n" + "=" * 88
Write-Host "  HARDWARE INVENTORY REPORT" -ForegroundColor Cyan
Write-Host "=" * 88
Write-Host "  Computer      : $($hardware.ComputerName)"
Write-Host "  Manufacturer  : $($hardware.Manufacturer) $($hardware.Model)"
Write-Host "  OS            : $($hardware.OperatingSystem) (Build $($hardware.OSBuild))"
Write-Host "  Uptime        : $($hardware.UptimeHours) hours"
Write-Host "  Total RAM     : $($hardware.Memory.TotalGB) GB"
Write-Host ""
Write-Host "  Processors:" -ForegroundColor White
$hardware.CPU | Format-Table Name, PhysicalCores, LogicalProcessors, MaxClockMHz, CurrentClockMHz -AutoSize | Out-Host

Write-Host "  Memory Modules:" -ForegroundColor White
$hardware.Memory.Modules | Select-Object DeviceLocator, CapacityGB, SpeedMHz, Manufacturer, PartNumber | Format-Table -AutoSize | Out-Host

Write-Host "  Fixed Drives:" -ForegroundColor White
$hardware.Disks | Select-Object Drive, VolumeName, TotalGB, FreeGB, UsedPercent, Status | Format-Table -AutoSize | Out-Host

if ($hardware.GPUs) {
    Write-Host "  Graphics Adapters:" -ForegroundColor White
    $hardware.GPUs | Select-Object Name, DriverVersion, Resolution, AdapterMemoryGB | Format-Table -AutoSize | Out-Host
}

if ($ExportJson) {
    $hardware | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
    Write-Host "  JSON exported to: $OutputPath" -ForegroundColor Green
}
```

---

## 2. `System-ProcessMonitor.ps1` – مراقبة العمليات والمعالج والذاكرة

يقوم بأخذ عينات من استخدام المعالج والذاكرة للعمليات، وعرض المستهلكين الأعلى، مع إمكانية مراقبة تاريخية.

```powershell
<#
.SYNOPSIS
    Process, CPU, and Memory Monitor – samples process resource usage.
.DESCRIPTION
    Provides real-time and historical CPU/memory analysis, top consumers,
    and process health checks with configurable thresholds.
.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator not required.
#>
[CmdletBinding()]
param(
    [ValidateSet('CPU','Memory','Health','Monitor','Historical')][string]$Mode = 'CPU',
    [ValidateRange(1,60)][int]$DurationSeconds = 5,
    [ValidateRange(1,1440)][int]$HistoricalMinutes = 1,
    [ValidateRange(2,300)][int]$HistoricalInterval = 10,
    [ValidateRange(1,100)][double]$CpuThreshold = 80,
    [ValidateRange(128,262144)][double]$MemoryThresholdMB = 2048,
    [int]$HandleThreshold = 5000,
    [switch]$Quiet
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-LogicalProcessorCount {
    try { return [math]::Max(1, (Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors) }
    catch { return 1 }
}

function Get-ProcessSnapshot {
    $procs = Get-Process -ErrorAction SilentlyContinue
    $cimMap = @{}
    try { foreach ($c in Get-CimInstance Win32_Process -ErrorAction Stop) { $cimMap[[int]$c.ProcessId] = $c } } catch {}

    foreach ($p in $procs) {
        $cim = $cimMap[[int]$p.Id]
        [PSCustomObject]@{
            ProcessName     = $p.ProcessName
            PID             = [int]$p.Id
            CPUSeconds      = [double](try { $p.CPU } catch { 0 })
            WorkingSetMB    = [math]::Round($p.WorkingSet64 / 1MB, 2)
            PrivateMemoryMB = [math]::Round($p.PrivateMemorySize64 / 1MB, 2)
            Threads         = $p.Threads.Count
            Handles         = $p.HandleCount
            ParentPID       = [int](try { $cim.ParentProcessId } catch { 0 })
            Path            = try { $p.Path } catch { try { $cim.ExecutablePath } catch { "N/A" } }
            Responding      = [bool](try { $p.Responding } catch { $true })
            HasWindow       = [bool](try { $p.MainWindowHandle } catch { 0 })
        }
    }
}

function Get-ProcessCpuSample {
    param([int]$Seconds = 5)
    $logical = Get-LogicalProcessorCount
    $start = @(Get-ProcessSnapshot)
    $startById = @{}; foreach ($i in $start) { $startById[$i.PID] = $i }

    if (-not $Quiet) { Write-Host "Sampling CPU for $Seconds seconds..." -ForegroundColor Yellow }
    Start-Sleep -Seconds $Seconds

    $end = @(Get-ProcessSnapshot)
    $elapsed = [math]::Max(1, $Seconds)

    foreach ($item in $end) {
        $delta = 0.0
        if ($startById.ContainsKey($item.PID)) {
            $delta = [math]::Max(0, $item.CPUSeconds - $startById[$item.PID].CPUSeconds)
        }
        $cpuPct = [math]::Min(100, [math]::Round(($delta / $elapsed / $logical) * 100, 2))
        $item | Add-Member -MemberType NoteProperty -Name CPUPercent -Value $cpuPct
    }
    return @($end | Sort-Object CPUPercent -Descending)
}

# -------------------------------------------------------------------
# MODES
# -------------------------------------------------------------------
switch ($Mode) {
    'CPU' {
        $results = Get-ProcessCpuSample -Seconds $DurationSeconds
        Write-Host "`n" + "=" * 88
        Write-Host "  TOP CPU CONSUMERS (${DurationSeconds}s sample)" -ForegroundColor Cyan
        Write-Host "=" * 88
        $results | Select-Object -First 15 ProcessName, PID, CPUPercent, WorkingSetMB, Threads, Handles | Format-Table -AutoSize | Out-Host
    }
    'Memory' {
        $procs = @(Get-ProcessSnapshot | Sort-Object WorkingSetMB -Descending)
        $mem = Get-CimInstance Win32_OperatingSystem
        $totalGB = [math]::Round([double]$mem.TotalVisibleMemorySize / 1KB / 1KB, 2)
        $freeGB = [math]::Round([double]$mem.FreePhysicalMemory / 1KB / 1KB, 2)
        $usedGB = $totalGB - $freeGB
        $pct = if ($totalGB -gt 0) { [math]::Round(($usedGB / $totalGB) * 100, 2) } else { 0 }

        Write-Host "`n" + "=" * 88
        Write-Host "  MEMORY ANALYSIS" -ForegroundColor Cyan
        Write-Host "=" * 88
        Write-Host "  Physical Memory : $usedGB GB / $totalGB GB ($pct%)"
        Write-Host "  Free Memory     : $freeGB GB"
        Write-Host ""
        Write-Host "  TOP MEMORY CONSUMERS:" -ForegroundColor White
        $procs | Select-Object -First 15 ProcessName, PID, WorkingSetMB, PrivateMemoryMB, Threads, Handles | Format-Table -AutoSize | Out-Host
    }
    'Health' {
        $sample = Get-ProcessCpuSample -Seconds $DurationSeconds
        $problems = @()
        foreach ($p in $sample) {
            $cats = @()
            if ($p.HasWindow -and -not $p.Responding) { $cats += "Hung/Frozen" }
            if ($p.CPUPercent -ge $CpuThreshold) { $cats += "High-CPU" }
            if ($p.WorkingSetMB -ge $MemoryThresholdMB) { $cats += "High-Memory" }
            if ($p.Handles -ge $HandleThreshold) { $cats += "Handle-Leak" }
            if ($cats.Count -gt 0) {
                $problems += [PSCustomObject]@{ ProcessName = $p.ProcessName; PID = $p.PID; Category = ($cats -join "+"); CPU = $p.CPUPercent; MemMB = $p.WorkingSetMB; Handles = $p.Handles; Path = $p.Path }
            }
        }
        Write-Host "`n" + "=" * 88
        Write-Host "  PROCESS HEALTH CHECK" -ForegroundColor Cyan
        Write-Host "=" * 88
        if ($problems.Count -eq 0) {
            Write-Host "  No processes exceeded thresholds (CPU: $CpuThreshold%, Mem: $MemoryThresholdMB MB, Handles: $HandleThreshold)" -ForegroundColor Green
        } else {
            Write-Host "  Found $($problems.Count) process(es) exceeding thresholds:" -ForegroundColor Yellow
            $problems | Format-Table -AutoSize | Out-Host
        }
    }
    'Historical' {
        Write-Host "`n" + "=" * 88
        Write-Host "  HISTORICAL CPU OBSERVATION ($HistoricalMinutes min, interval $HistoricalInterval sec)" -ForegroundColor Cyan
        Write-Host "=" * 88
        $totalSec = $HistoricalMinutes * 60
        $count = [math]::Max(1, [math]::Floor($totalSec / $HistoricalInterval))
        $agg = @{}; $sysSamples = @()

        for ($i = 1; $i -le $count; $i++) {
            $sample = @(Get-ProcessCpuSample -Seconds 2)
            $sysCpu = [math]::Min(100, [math]::Round(($sample | Measure-Object CPUPercent -Sum).Sum, 2))
            $sysSamples += $sysCpu
            foreach ($p in $sample) {
                if (-not $agg.ContainsKey($p.PID)) {
                    $agg[$p.PID] = @{ Name = $p.ProcessName; PID = $p.PID; Vals = @(); MemVals = @() }
                }
                $agg[$p.PID].Vals += $p.CPUPercent
                $agg[$p.PID].MemVals += $p.WorkingSetMB
            }
            if (-not $Quiet) { Write-Host "  Sample $i/$count completed (Sys CPU: $sysCpu%)" -ForegroundColor DarkGray }
            if ($i -lt $count) { Start-Sleep ($HistoricalInterval - 2) }
        }

        $results = foreach ($e in $agg.Values) {
            [PSCustomObject]@{
                ProcessName = $e.Name
                PID = $e.PID
                AvgCPU = [math]::Round(($e.Vals | Measure-Object -Average).Average, 2)
                MaxCPU = [math]::Round(($e.Vals | Measure-Object -Maximum).Maximum, 2)
                AvgMem = [math]::Round(($e.MemVals | Measure-Object -Average).Average, 2)
                MaxMem = [math]::Round(($e.MemVals | Measure-Object -Maximum).Maximum, 2)
            }
        }
        $results | Sort-Object AvgCPU -Descending | Select-Object -First 15 | Format-Table -AutoSize | Out-Host
        Write-Host "  Average System CPU: $([math]::Round(($sysSamples | Measure-Object -Average).Average, 2))%" -ForegroundColor Yellow
    }
    default {
        Write-Host "Usage: .\System-ProcessMonitor.ps1 -Mode [CPU|Memory|Health|Historical]"
    }
}
```

---

## 3. `System-Network.ps1` – تشخيص الشبكة المتقدم

يقوم باختبار جودة الشبكة، تحليل Wi‑Fi، MTU، Bufferbloat، وتتبع المسار.

```powershell
<#
.SYNOPSIS
    Advanced Network Diagnostics – ping, DNS, HTTPS, throughput, Wi‑Fi, MTU, bufferbloat.
.DESCRIPTION
    Tests internet connectivity, measures latency/jitter/packet loss,
    analyzes Wi‑Fi signal/channel, detects MTU issues, and measures bufferbloat.
.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator not required.
#>
[CmdletBinding()]
param(
    [switch]$SkipSpeedTest,
    [switch]$Quiet,
    [ValidateRange(1,60)][int]$PingCount = 6
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Invoke-PingTest {
    param([string]$Target, [int]$Count = 4)
    $latencies = @(); $errors = @()
    $ping = New-Object System.Net.NetworkInformation.Ping
    try {
        for ($i = 0; $i -lt $Count; $i++) {
            try {
                $reply = $ping.Send($Target, 2000)
                if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    $latencies += [double]$reply.RoundtripTime
                } else {
                    $errors += [string]$reply.Status
                }
            } catch { $errors += $_.Exception.Message }
            if ($i -lt ($Count - 1)) { Start-Sleep -Milliseconds 250 }
        }
    } finally { $ping.Dispose() }

    $received = $latencies.Count
    $lost = $Count - $received
    $lossPct = if ($Count -gt 0) { [math]::Round(($lost / $Count) * 100, 2) } else { 100 }
    $avg = if ($received -gt 0) { [math]::Round(($latencies | Measure-Object -Average).Average, 2) } else { $null }
    $min = if ($received -gt 0) { [math]::Round(($latencies | Measure-Object -Minimum).Minimum, 2) } else { $null }
    $max = if ($received -gt 0) { [math]::Round(($latencies | Measure-Object -Maximum).Maximum, 2) } else { $null }

    # Jitter calculation
    $jitter = 0.0
    if ($latencies.Count -gt 1) {
        $diffs = @()
        for ($i = 1; $i -lt $latencies.Count; $i++) { $diffs += [math]::Abs($latencies[$i] - $latencies[$i-1]) }
        $jitter = [math]::Round(($diffs | Measure-Object -Average).Average, 2)
    }

    [PSCustomObject]@{
        Target = $Target
        Sent = $Count
        Received = $received
        Lost = $lost
        PacketLossPct = $lossPct
        AvgMs = $avg
        MinMs = $min
        MaxMs = $max
        JitterMs = $jitter
        Status = if ($received -gt 0) { "Success" } else { "Failed" }
        Errors = ($errors -join "; ")
    }
}

function Get-WiFiInfo {
    $wifiAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
        $_.InterfaceDescription -match "Wireless|Wi-Fi|802\.11|WLAN" -or $_.Name -match "Wi-Fi|Wireless|WLAN"
    })
    $results = @()
    $netshOutput = @(& netsh.exe wlan show interfaces 2>$null)
    $ssid = ""; $signal = 0; $radio = ""; $channel = ""; $band = ""

    foreach ($line in $netshOutput) {
        if ($line -match "^\s*SSID\s*:\s*(.+)$" -and $line -notmatch "BSSID") { $ssid = $Matches[1].Trim() }
        elseif ($line -match "^\s*(?:Signal|الإشارة)\s*:\s*(\d+)%") { $signal = [int]$Matches[1] }
        elseif ($line -match "^\s*(?:Radio type|نوع الراديو)\s*:\s*(.+)$") { $radio = $Matches[1].Trim() }
        elseif ($line -match "^\s*(?:Channel|القناة)\s*:\s*(.+)$") { $channel = $Matches[1].Trim() }
        elseif ($line -match "^\s*(?:Band|النطاق)\s*:\s*(.+)$") { $band = $Matches[1].Trim() }
    }

    foreach ($adapter in $wifiAdapters) {
        $results += [PSCustomObject]@{
            Name = $adapter.Name
            Description = $adapter.InterfaceDescription
            Status = [string]$adapter.Status
            LinkSpeed = [string]$adapter.LinkSpeed
            SSID = if ($ssid) { $ssid } else { "N/A" }
            SignalPct = $signal
            RadioType = if ($radio) { $radio } else { "N/A" }
            Band = if ($band) { $band } else { "N/A" }
            Channel = if ($channel) { $channel } else { "N/A" }
        }
    }
    return $results
}

function Test-MTU {
    param([string]$Target = "8.8.8.8")
    $result = [PSCustomObject]@{ Full1500 = $null; Pppoe1492 = $null; Detail = "" }
    try {
        $out1500 = & ping.exe -n 2 -f -l 1472 $Target 2>$null
        if (($out1500 -join ' ') -match 'TTL=') {
            $result.Full1500 = $true
            $result.Detail = "1500-byte packet passes without fragmentation."
        } else {
            $result.Full1500 = $false
            $out1492 = & ping.exe -n 2 -f -l 1464 $Target 2>$null
            if (($out1492 -join ' ') -match 'TTL=') {
                $result.Pppoe1492 = $true
                $result.Detail = "1500 fails but 1492 passes – PPPoE/ADSL MTU detected."
            } else {
                $result.Pppoe1492 = $false
                $result.Detail = "Both probes failed – ICMP may be filtered or MTU is lower."
            }
        }
    } catch { $result.Detail = "MTU probe failed: $($_.Exception.Message)" }
    return $result
}

function Measure-Bufferbloat {
    param([string]$Gateway, [string]$DownloadUrl = "https://speed.cloudflare.com/__down?bytes=10000000")
    $baseline = Invoke-PingTest -Target $Gateway -Count 6
    if ($null -eq $baseline.AvgMs) { return [PSCustomObject]@{ Supported = $false; Reason = "Gateway did not respond to idle pings." } }

    $tempFile = [System.IO.Path]::GetTempFileName()
    try {
        $job = Start-Job -ScriptBlock { param($u, $f) try { Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 30 -OutFile $f } catch {} } -ArgumentList $DownloadUrl, $tempFile
        Start-Sleep -Seconds 2
        $loaded = Invoke-PingTest -Target $Gateway -Count 12
        Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue
        Remove-Item $tempFile -Force -ErrorAction SilentlyContinue
    } catch {
        Remove-Item $tempFile -Force -ErrorAction SilentlyContinue
        return [PSCustomObject]@{ Supported = $false; Reason = "Bufferbloat test failed: $($_.Exception.Message)" }
    }

    if ($null -eq $loaded.AvgMs) { return [PSCustomObject]@{ Supported = $false; Reason = "Gateway stopped responding under load." } }

    $increase = [math]::Round($loaded.AvgMs - $baseline.AvgMs, 1)
    $grade = if ($increase -lt 30) { "A (good)" } elseif ($increase -lt 60) { "B (mild)" } elseif ($increase -lt 100) { "C (moderate)" } elseif ($increase -lt 200) { "D (bad)" } else { "F (severe)" }
    [PSCustomObject]@{
        Supported = $true
        IdleMs = $baseline.AvgMs
        LoadedMs = $loaded.AvgMs
        IncreaseMs = $increase
        MaxMs = $loaded.MaxMs
        Grade = $grade
        Reason = ""
    }
}

function Get-TraceRoute {
    param([string]$Target = "8.8.8.8", [int]$MaxHops = 5)
    $hops = @()
    try {
        $out = & tracert.exe -d -h $MaxHops -w 400 $Target 2>$null
        foreach ($line in $out) {
            if ($line -match '^\s*(\d+)\s+(.*)$') {
                $hopNum = [int]$matches[1]
                $rest = $matches[2]
                $times = @([regex]::Matches($rest, '(\d+)\s*ms') | ForEach-Object { [int]$_.Groups[1].Value })
                $timeoutCount = ([regex]::Matches($rest, '\*')).Count
                $ipMatch = [regex]::Match($rest, '\d{1,3}(\.\d{1,3}){3}')
                $address = if ($ipMatch.Success) { $ipMatch.Value } elseif ($timeoutCount -ge 3) { "request timed out" } else { $rest.Trim() }
                $avg = if ($times.Count) { [math]::Round(($times | Measure-Object -Average).Average, 0) } else { $null }
                $hops += [PSCustomObject]@{ Hop = $hopNum; Address = $address; AvgMs = $avg }
            }
        }
    } catch { }
    return $hops
}

# -------------------------------------------------------------------
# MAIN EXECUTION
# -------------------------------------------------------------------
Write-Host "`n" + "=" * 88
Write-Host "  ADVANCED NETWORK DIAGNOSTICS" -ForegroundColor Cyan
Write-Host "=" * 88

# Wi‑Fi Info
$wifi = Get-WiFiInfo
if ($wifi) {
    Write-Host "`n  Wi‑Fi Connection:" -ForegroundColor White
    $wifi | Select-Object SSID, SignalPct, LinkSpeed, Band, Channel | Format-Table -AutoSize | Out-Host
}

# Gateway
$gateway = (Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1).NextHop
if ($gateway) { Write-Host "  Default Gateway: $gateway" -ForegroundColor Gray }

# Ping tests
$targets = @()
if ($gateway) { $targets += $gateway }
$targets += @("1.1.1.1", "8.8.8.8", "www.microsoft.com")
$targets = @($targets | Select-Object -Unique)

Write-Host "`n  Ping Tests (${PingCount} pings each):" -ForegroundColor White
foreach ($t in $targets) {
    $result = Invoke-PingTest -Target $t -Count $PingCount
    if ($result.Status -eq "Success") {
        $status = if ($result.AvgMs -gt 150 -or $result.PacketLossPct -gt 5) { "Warning" } else { "Pass" }
        Write-Host "    $t : Avg ${result.AvgMs}ms | Loss ${result.PacketLossPct}% | Jitter ${result.JitterMs}ms" -ForegroundColor $(if($status -eq "Pass"){"Green"}else{"Yellow"})
    } else {
        Write-Host "    $t : FAILED ($($result.Errors))" -ForegroundColor Red
    }
}

# DNS
try {
    $dns = [System.Net.Dns]::GetHostAddresses("www.microsoft.com")
    Write-Host "`n  DNS Resolution (www.microsoft.com): SUCCESS ($($dns.Count) IPs)" -ForegroundColor Green
} catch {
    Write-Host "`n  DNS Resolution (www.microsoft.com): FAILED ($($_.Exception.Message))" -ForegroundColor Red
}

# HTTPS
try {
    $resp = Invoke-WebRequest -Uri "https://www.msftconnecttest.com/connecttest.txt" -UseBasicParsing -TimeoutSec 5
    Write-Host "  HTTPS Connectivity: SUCCESS" -ForegroundColor Green
} catch {
    Write-Host "  HTTPS Connectivity: FAILED ($($_.Exception.Message))" -ForegroundColor Red
}

# MTU
$mtu = Test-MTU
Write-Host "`n  Path MTU:" -ForegroundColor White
Write-Host "    $($mtu.Detail)" -ForegroundColor Gray

# Bufferbloat
if ($gateway) {
    Write-Host "`n  Bufferbloat (latency under load):" -ForegroundColor White
    $bb = Measure-Bufferbloat -Gateway $gateway
    if ($bb.Supported) {
        Write-Host "    Idle: ${bb.IdleMs}ms → Loaded: ${bb.LoadedMs}ms (+${bb.IncreaseMs}ms)  Grade: $($bb.Grade)" -ForegroundColor $(if($bb.IncreaseMs -ge 100){"Yellow"}else{"Green"})
    } else {
        Write-Host "    $($bb.Reason)" -ForegroundColor DarkGray
    }
}

# Traceroute
Write-Host "`n  First hops (traceroute):" -ForegroundColor White
$hops = Get-TraceRoute -MaxHops 6
foreach ($h in $hops) { Write-Host "    $($h.Hop). $($h.Address) $(if($h.AvgMs){"[$($h.AvgMs)ms]"}else{"[*]"})" -ForegroundColor Gray }

# Speed Test
if (-not $SkipSpeedTest) {
    Write-Host "`n  Download Speed Test:" -ForegroundColor White
    try {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $data = Invoke-WebRequest -Uri "https://speed.cloudflare.com/__down?bytes=10000000" -UseBasicParsing -TimeoutSec 30
        $sw.Stop()
        $mbps = [math]::Round(($data.Content.Length * 8 / $sw.Elapsed.TotalSeconds) / 1MB, 2)
        Write-Host "    $mbps Mbps" -ForegroundColor $(if($mbps -lt 5){"Yellow"}else{"Green"})
    } catch {
        Write-Host "    Speed test failed: $($_.Exception.Message)" -ForegroundColor Red
    }
}
```

---

## 4. `System-Security.ps1` – تدقيق الأمن والأدلة الجنائية

يقوم بفحص حالة Defender، الجدار الناري، BitLocker، إعدادات التدقيق، ويجمع الأدلة الجنائية (DNS، العمليات، الأحداث الأمنية).

```powershell
<#
.SYNOPSIS
    Security Posture & Forensics Toolkit.
.DESCRIPTION
    Audits Defender, Firewall, BitLocker, UAC, SMB, and logging policies.
    Also performs forensic artifact collection: DNS cache, transient processes,
    autostart entries, and hosts file.
.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator recommended for full coverage.
#>
[CmdletBinding()]
param(
    [ValidateSet('Posture','Forensics','All')][string]$Mode = 'All',
    [string[]]$ProcessKeywords = @('Phone','Broker','Chrome','Edge','WebView'),
    [string[]]$DomainKeywords = @('godaddy','microsoft','login','live','auth'),
    [int]$TimeWindowMinutes = 60,
    [switch]$Quiet
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-SafeProperty {
    param($Object, [string]$Name, $Default = $null)
    try {
        $property = $Object.PSObject.Properties[$Name]
        if ($property -and $null -ne $property.Value) { return $property.Value }
    } catch { }
    return $Default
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

function New-Check {
    param([string]$Category, [string]$Name, [string]$Level, [string]$Detail, [string]$Recommendation = '')
    [PSCustomObject]@{ Category = $Category; Name = $Name; Level = $Level; Detail = $Detail; Recommendation = $Recommendation }
}

function Get-SecurityPosture {
    $checks = New-Object System.Collections.Generic.List[object]

    # Defender
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        try {
            $mp = Get-MpComputerStatus -ErrorAction Stop
            $rtp = [bool](Get-SafeProperty $mp 'RealTimeProtectionEnabled' $false)
            $checks.Add((New-Check 'Antivirus' 'Defender Real-Time Protection' $(if($rtp){'Good'}else{'Critical'}) "Enabled=$rtp" $(if(-not $rtp){'Enable Defender or confirm third-party AV is active.'})))
            $age = [int](Get-SafeProperty $mp 'AntivirusSignatureAge' -1)
            if ($age -ge 0) {
                $lvl = if ($age -le 3) { 'Good' } elseif ($age -le 7) { 'Info' } else { 'Warning' }
                $checks.Add((New-Check 'Antivirus' 'Signature Age' $lvl "$age day(s) old" $(if($age -gt 7){'Update definitions.'})))
            }
        } catch { $checks.Add((New-Check 'Antivirus' 'Defender Status' 'Unknown' "Error: $($_.Exception.Message)")) }
    } else {
        try {
            $av = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop)
            $names = ($av | ForEach-Object { [string]$_.displayName }) -join ', '
            $checks.Add((New-Check 'Antivirus' 'Registered AV' 'Info' $names ''))
        } catch { $checks.Add((New-Check 'Antivirus' 'AV Status' 'Unknown' 'Could not query Defender or Security Center.')) }
    }

    # Firewall
    if (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue) {
        try {
            foreach ($p in (Get-NetFirewallProfile -ErrorAction Stop)) {
                $on = [bool]$p.Enabled
                $checks.Add((New-Check 'Firewall' "Profile: $($p.Name)" $(if($on){'Good'}else{'Critical'}) "Enabled=$on | DefaultInbound=$($p.DefaultInboundAction)" $(if(-not $on){"Enable $($p.Name) profile."})))
            }
        } catch { $checks.Add((New-Check 'Firewall' 'Firewall Status' 'Unknown' $_.Exception.Message)) }
    }

    # BitLocker
    if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
        try {
            $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
            $status = [string]$bl.ProtectionStatus
            $checks.Add((New-Check 'Encryption' "BitLocker ($env:SystemDrive)" $(if($status -eq 'On'){'Good'}else{'Warning'}) "ProtectionStatus=$status" $(if($status -ne 'On'){'Enable BitLocker to protect data at rest.'})))
        } catch { $checks.Add((New-Check 'Encryption' 'BitLocker' 'Unknown' 'Could not query BitLocker.')) }
    }

    # UAC
    $enableLua = Get-RegistryValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
    if ($null -ne $enableLua) {
        $on = ([int]$enableLua -eq 1)
        $checks.Add((New-Check 'Hardening' 'UAC' $(if($on){'Good'}else{'Critical'}) "EnableLUA=$enableLua" $(if(-not $on){'Re-enable UAC (EnableLUA=1).'})))
    }

    # RDP
    $denyRdp = Get-RegistryValueSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
    if ($null -ne $denyRdp) {
        $rdpOn = ([int]$denyRdp -eq 0)
        if ($rdpOn) {
            $nla = Get-RegistryValueSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
            $nlaOn = ($null -ne $nla -and [int]$nla -eq 1)
            $checks.Add((New-Check 'Hardening' 'Remote Desktop (RDP)' $(if($nlaOn){'Warning'}else{'Critical'}) "RDP enabled, NLA=$nlaOn" $(if($nlaOn){'RDP is on with NLA. Restrict by firewall/VPN if not needed.'}else{'Enable NLA or disable RDP.'})))
        } else {
            $checks.Add((New-Check 'Hardening' 'Remote Desktop (RDP)' 'Good' 'RDP disabled' ''))
        }
    }

    # SMBv1
    if (Get-Command Get-SmbServerConfiguration -ErrorAction SilentlyContinue) {
        try {
            $smb = Get-SmbServerConfiguration -ErrorAction Stop
            $smb1 = [bool](Get-SafeProperty $smb 'EnableSMB1Protocol' $false)
            $checks.Add((New-Check 'Hardening' 'SMBv1' $(if($smb1){'Warning'}else{'Good'}) "Enabled=$smb1" $(if($smb1){'Disable legacy SMBv1.'})))
        } catch { }
    }

    # LSA Protection
    $ppl = Get-RegistryValueSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
    $pplOn = ($null -ne $ppl -and [int]$ppl -ge 1)
    $checks.Add((New-Check 'Hardening' 'LSA Protection (RunAsPPL)' $(if($pplOn){'Good'}else{'Info'}) "RunAsPPL=$(if($null -ne $ppl){$ppl}else{'not set'})" $(if(-not $pplOn){'Enable LSA protection to harden LSASS.'})))

    # PowerShell Logging
    $sbl = Get-RegistryValueSafe 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
    $sblOn = ($null -ne $sbl -and [int]$sbl -eq 1)
    $checks.Add((New-Check 'Logging' 'PowerShell Script Block Logging' $(if($sblOn){'Good'}else{'Info'}) "Enabled=$sblOn" $(if(-not $sblOn){'Enable to record malicious script activity.'})))

    # Process Command-line Auditing
    $cmdline = Get-RegistryValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
    $cmdOn = ($null -ne $cmdline -and [int]$cmdline -eq 1)
    $checks.Add((New-Check 'Logging' 'Process Command-line Auditing' $(if($cmdOn){'Good'}else{'Info'}) "Enabled=$cmdOn" $(if(-not $cmdOn){'Enable command-line in 4688 events.'})))

    # Sysmon
    try {
        $sysmon = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'Sysmon*' })
        if ($sysmon.Count) {
            $running = @($sysmon | Where-Object { $_.Status -eq 'Running' }).Count -gt 0
            $checks.Add((New-Check 'Logging' 'Sysmon' $(if($running){'Good'}else{'Info'}) "Installed, running=$running" ''))
        } else {
            $checks.Add((New-Check 'Logging' 'Sysmon' 'Info' 'Not installed' 'Optional: Sysmon adds deep telemetry.'))
        }
    } catch { }

    return $checks.ToArray()
}

function Get-ForensicArtifacts {
    $artifacts = [ordered]@{}

    # DNS Cache
    $dnsCache = @()
    try {
        $dnsCache = @(Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object -First 50)
    } catch { }
    $artifacts.DnsCache = $dnsCache

    # Hosts file
    $hostsFile = @()
    $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (Test-Path $hostsPath) {
        try {
            foreach ($line in (Get-Content $hostsPath -ErrorAction Stop)) {
                $t = $line.Trim()
                if ($t -eq '' -or $t.StartsWith('#')) { continue }
                $parts = @(($t -split '\s+') | Where-Object { $_ })
                if ($parts.Count -ge 2) {
                    $ip = $parts[0]
                    foreach ($h in ($parts[1..($parts.Count-1)])) {
                        if ($h.StartsWith('#')) { break }
                        $hostsFile += [PSCustomObject]@{ IP = $ip; HostName = $h; Kind = if($ip -in @('127.0.0.1','::1','0.0.0.0')){'block'}else{'redirect'} }
                    }
                }
            }
        } catch { }
    }
    $artifacts.HostsFile = $hostsFile

    # Autostart entries
    $autostart = @()
    $runPaths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    foreach ($path in $runPaths) {
        try {
            $props = Get-ItemProperty -LiteralPath $path -ErrorAction Stop
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
                $autostart += [PSCustomObject]@{ Location = $path; Name = $p.Name; Command = [string]$p.Value }
            }
        } catch { }
    }
    $artifacts.Autostart = $autostart

    # Active processes matching keywords
    $procPattern = ($ProcessKeywords | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $matchingProcs = @()
    try {
        $procs = Get-CimInstance Win32_Process -ErrorAction Stop
        foreach ($p in $procs) {
            if ($p.Name -match $procPattern -or $p.CommandLine -match $procPattern) {
                $matchingProcs += [PSCustomObject]@{ PID = $p.ProcessId; Name = $p.Name; CommandLine = $p.CommandLine; Path = $p.ExecutablePath }
            }
        }
    } catch { }
    $artifacts.MatchingProcesses = $matchingProcs

    # Ghost processes (Event 4688)
    $ghostProcs = @()
    $domainPattern = ($DomainKeywords | ForEach-Object { [regex]::Escape($_) }) -join '|'
    try {
        $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=(Get-Date).AddMinutes(-$TimeWindowMinutes)} -ErrorAction Stop
        foreach ($e in $events) {
            $procName = if ($e.Properties.Count -gt 5) { $e.Properties[5].Value } else { '' }
            $cmdLine = if ($e.Properties.Count -gt 8) { $e.Properties[8].Value } else { '' }
            if ($procName -match $procPattern -or $cmdLine -match $procPattern -or $cmdLine -match $domainPattern) {
                $ghostProcs += [PSCustomObject]@{ TimeCreated = $e.TimeCreated; ProcessName = $procName; CommandLine = $cmdLine }
            }
        }
    } catch { }
    $artifacts.GhostProcesses = $ghostProcs

    return $artifacts
}

function Show-ChecksTable {
    param($Checks)
    $order = @{ 'Critical'=0; 'Warning'=1; 'Info'=2; 'Good'=3; 'Unknown'=4 }
    $colorOf = @{ 'Critical'='Red'; 'Warning'='Yellow'; 'Info'='Gray'; 'Good'='Green'; 'Unknown'='DarkGray' }

    Write-Host "`n" + "=" * 88
    Write-Host "  SECURITY POSTURE AUDIT" -ForegroundColor Cyan
    Write-Host "=" * 88

    $crit = @($Checks | Where-Object Level -eq 'Critical').Count
    $warn = @($Checks | Where-Object Level -eq 'Warning').Count
    $good = @($Checks | Where-Object Level -eq 'Good').Count
    Write-Host "  Checks: $($Checks.Count) | Critical: $crit | Warning: $warn | Good: $good`n"

    foreach ($group in ($Checks | Group-Object Category)) {
        Write-Host "  --- $($group.Name) ---" -ForegroundColor Cyan
        foreach ($c in ($group.Group | Sort-Object @{Expression={ $order[$_.Level] } })) {
            Write-Color "    [$($c.Level)] $($c.Name): $($c.Detail)" $colorOf[$c.Level]
            if ($c.Recommendation) { Write-Host "             -> $($c.Recommendation)" -ForegroundColor Gray }
        }
        Write-Host ""
    }
}

function Write-Color {
    param([string]$Text, [ConsoleColor]$Color = [ConsoleColor]::Gray)
    Write-Host $Text -ForegroundColor $Color
}

# -------------------------------------------------------------------
# MAIN EXECUTION
# -------------------------------------------------------------------
if ($Mode -in @('Posture','All')) {
    $checks = Get-SecurityPosture
    Show-ChecksTable $checks
}

if ($Mode -in @('Forensics','All')) {
    Write-Host "`n" + "=" * 88
    Write-Host "  FORENSIC ARTIFACTS" -ForegroundColor Cyan
    Write-Host "=" * 88

    $artifacts = Get-ForensicArtifacts

    Write-Host "`n  DNS Cache (first 30):" -ForegroundColor White
    $artifacts.DnsCache | Select-Object -First 30 Entry, Data, TimeToLive | Format-Table -AutoSize | Out-Host

    Write-Host "`n  Hosts File Entries:" -ForegroundColor White
    if ($artifacts.HostsFile.Count -eq 0) {
        Write-Host "    No active hosts file entries." -ForegroundColor DarkGray
    } else {
        $artifacts.HostsFile | Format-Table -AutoSize | Out-Host
    }

    Write-Host "`n  Autostart Entries:" -ForegroundColor White
    $artifacts.Autostart | Select-Object -First 20 Location, Name, Command | Format-Table -AutoSize | Out-Host

    Write-Host "`n  Matching Active Processes:" -ForegroundColor White
    if ($artifacts.MatchingProcesses.Count -eq 0) {
        Write-Host "    No matching processes found." -ForegroundColor DarkGray
    } else {
        $artifacts.MatchingProcesses | Select-Object -First 15 PID, Name, Path | Format-Table -AutoSize | Out-Host
    }

    Write-Host "`n  Ghost Processes (Event 4688):" -ForegroundColor White
    if ($artifacts.GhostProcesses.Count -eq 0) {
        Write-Host "    No ghost process events found in the last $TimeWindowMinutes minutes." -ForegroundColor DarkGray
    } else {
        $artifacts.GhostProcesses | Select-Object -First 20 TimeCreated, ProcessName, CommandLine | Format-Table -AutoSize | Out-Host
    }
}
```

---

## 5. `System-Baseline.ps1` – إنشاء ومقارنة خط الأساس

يقوم بإنشاء خط أساس للنظام (العمليات، الخدمات، اتصالات TCP) ومقارنة الحالة الحالية معه.

```powershell
<#
.SYNOPSIS
    Baseline Creation & Comparison – tracks system state over time.
.DESCRIPTION
    Creates a baseline snapshot of processes, services, and TCP connections,
    then compares current state against it to detect changes and regressions.
.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator not required.
#>
[CmdletBinding()]
param(
    [ValidateSet('Create','Compare')][string]$Mode = 'Create',
    [string]$BaselinePath = "$env:USERPROFILE\Desktop\system_baseline.json",
    [ValidateRange(2,60)][int]$SampleSeconds = 10,
    [switch]$Quiet
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-ProcessSnapshot {
    $procs = @(Get-Process -ErrorAction SilentlyContinue)
    $cimMap = @{}
    try { foreach ($c in Get-CimInstance Win32_Process -ErrorAction Stop) { $cimMap[[int]$c.ProcessId] = $c } } catch {}

    foreach ($p in $procs) {
        $cim = $cimMap[[int]$p.Id]
        [PSCustomObject]@{
            ProcessName = $p.ProcessName
            PID = [int]$p.Id
            WorkingSetMB = [math]::Round($p.WorkingSet64 / 1MB, 2)
            PrivateMemoryMB = [math]::Round($p.PrivateMemorySize64 / 1MB, 2)
            Threads = $p.Threads.Count
            Handles = $p.HandleCount
            CPU = [double](try { $p.CPU } catch { 0 })
            Path = try { $p.Path } catch { try { $cim.ExecutablePath } catch { "N/A" } }
        }
    }
}

function Get-SystemMetrics {
    $os = Get-CimInstance Win32_OperatingSystem
    $totalMB = [double]$os.TotalVisibleMemorySize / 1KB
    $freeMB = [double]$os.FreePhysicalMemory / 1KB
    $usagePct = if ($totalMB -gt 0) { [math]::Round((($totalMB - $freeMB) / $totalMB) * 100, 2) } else { 0 }

    # CPU load
    $cpuPct = 0.0
    try {
        $cpu = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
        $cpuPct = [math]::Min(100, [math]::Round([double]$cpu.PercentProcessorTime, 2))
    } catch {
        $cpuLoads = @(Get-CimInstance Win32_Processor | ForEach-Object { [double]$_.LoadPercentage })
        if ($cpuLoads.Count -gt 0) { $cpuPct = [math]::Round(($cpuLoads | Measure-Object -Average).Average, 2) }
    }

    [PSCustomObject]@{
        FreeMemoryMB = [math]::Round($freeMB, 2)
        MemoryUsagePct = $usagePct
        CpuLoadPct = $cpuPct
        ProcessCount = (Get-Process -ErrorAction SilentlyContinue).Count
        RunningServices = @(Get-Service | Where-Object { $_.Status -eq 'Running' }).Count
        TcpConnections = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue).Count
    }
}

function Get-ProcessCPU {
    param([int]$Seconds = 5)
    $start = @(Get-ProcessSnapshot)
    $startById = @{}; foreach ($i in $start) { $startById[$i.PID] = $i }
    Start-Sleep -Seconds $Seconds
    $end = @(Get-ProcessSnapshot)
    $elapsed = [math]::Max(1, $Seconds)
    $logical = [math]::Max(1, [Environment]::ProcessorCount)

    $result = @()
    foreach ($item in $end) {
        $delta = 0.0
        if ($startById.ContainsKey($item.PID)) {
            $delta = [math]::Max(0, $item.CPU - $startById[$item.PID].CPU)
        }
        $cpuPct = [math]::Min(100, [math]::Round(($delta / $elapsed / $logical) * 100, 2))
        $item | Add-Member -MemberType NoteProperty -Name CPUPercent -Value $cpuPct
        $result += $item
    }
    return @($result | Sort-Object CPUPercent -Descending)
}

# -------------------------------------------------------------------
# MODES
# -------------------------------------------------------------------
if ($Mode -eq 'Create') {
    Write-Host "`n" + "=" * 88
    Write-Host "  CREATING SYSTEM BASELINE" -ForegroundColor Cyan
    Write-Host "=" * 88
    Write-Host "  Sampling for $SampleSeconds seconds..." -ForegroundColor Yellow

    $metrics = Get-SystemMetrics
    $topProcesses = @(Get-ProcessCPU -Seconds $SampleSeconds | Select-Object -First 40)
    $allProcesses = @(Get-ProcessSnapshot)

    $baseline = [ordered]@{
        SchemaVersion = "1.0"
        CreatedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        ComputerName = $env:COMPUTERNAME
        Metrics = $metrics
        TopProcesses = $topProcesses
        AllProcessNames = @($allProcesses | ForEach-Object { $_.ProcessName } | Select-Object -Unique)
        ProcessPaths = @($allProcesses | Where-Object { $_.Path -ne "N/A" } | ForEach-Object { $_.Path } | Select-Object -Unique)
    }

    $baseline | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $BaselinePath -Encoding UTF8
    Write-Host "`n  Baseline saved to: $BaselinePath" -ForegroundColor Green
    Write-Host "  Metrics:" -ForegroundColor White
    Write-Host "    CPU Load   : $($metrics.CpuLoadPct)%"
    Write-Host "    Memory     : $($metrics.MemoryUsagePct)%"
    Write-Host "    Processes  : $($metrics.ProcessCount)"
    Write-Host "    Services   : $($metrics.RunningServices)"
    Write-Host "    TCP Conns  : $($metrics.TcpConnections)"
}

if ($Mode -eq 'Compare') {
    if (-not (Test-Path $BaselinePath)) {
        Write-Host "  Baseline file not found: $BaselinePath" -ForegroundColor Red
        Write-Host "  Create a baseline first using -Mode Create" -ForegroundColor Yellow
        exit 1
    }

    Write-Host "`n" + "=" * 88
    Write-Host "  COMPARING WITH BASELINE" -ForegroundColor Cyan
    Write-Host "=" * 88

    $baseline = Get-Content $BaselinePath -Raw | ConvertFrom-Json
    if ($baseline.ComputerName -ne $env:COMPUTERNAME) {
        Write-Host "  Warning: Baseline computer '$($baseline.ComputerName)' differs from current." -ForegroundColor Yellow
    }

    $currentMetrics = Get-SystemMetrics
    $currentProcesses = @(Get-ProcessSnapshot)

    Write-Host "`n  Metric Changes:" -ForegroundColor White
    $changes = @(
        [PSCustomObject]@{ Metric = "CPU Load"; Baseline = $baseline.Metrics.CpuLoadPct; Current = $currentMetrics.CpuLoadPct; Change = [math]::Round($currentMetrics.CpuLoadPct - $baseline.Metrics.CpuLoadPct, 2) },
        [PSCustomObject]@{ Metric = "Memory Usage"; Baseline = $baseline.Metrics.MemoryUsagePct; Current = $currentMetrics.MemoryUsagePct; Change = [math]::Round($currentMetrics.MemoryUsagePct - $baseline.Metrics.MemoryUsagePct, 2) },
        [PSCustomObject]@{ Metric = "Process Count"; Baseline = $baseline.Metrics.ProcessCount; Current = $currentMetrics.ProcessCount; Change = $currentMetrics.ProcessCount - $baseline.Metrics.ProcessCount },
        [PSCustomObject]@{ Metric = "Running Services"; Baseline = $baseline.Metrics.RunningServices; Current = $currentMetrics.RunningServices; Change = $currentMetrics.RunningServices - $baseline.Metrics.RunningServices },
        [PSCustomObject]@{ Metric = "TCP Connections"; Baseline = $baseline.Metrics.TcpConnections; Current = $currentMetrics.TcpConnections; Change = $currentMetrics.TcpConnections - $baseline.Metrics.TcpConnections }
    )
    $changes | Format-Table -AutoSize | Out-Host

    # New processes
    $baselineNames = @($baseline.AllProcessNames | ForEach-Object { $_.ToLowerInvariant() })
    $newProcs = @($currentProcesses | Where-Object { $baselineNames -notcontains $_.ProcessName.ToLowerInvariant() } | Select-Object -First 15)
    if ($newProcs.Count -gt 0) {
        Write-Host "`n  New Processes Detected:" -ForegroundColor Yellow
        $newProcs | Select-Object ProcessName, PID, WorkingSetMB, Path | Format-Table -AutoSize | Out-Host
    } else {
        Write-Host "`n  No new processes detected." -ForegroundColor Green
    }

    # Missing processes
    $currentNames = @($currentProcesses | ForEach-Object { $_.ProcessName.ToLowerInvariant() } | Select-Object -Unique)
    $missing = @($baseline.AllProcessNames | Where-Object { $currentNames -notcontains $_.ToLowerInvariant() } | Select-Object -First 15)
    if ($missing.Count -gt 0) {
        Write-Host "`n  Processes Missing (not running):" -ForegroundColor Yellow
        $missing | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray }
    }

    # High regression candidates
    $baselineTop = $baseline.TopProcesses | Group-Object ProcessName | ForEach-Object {
        [PSCustomObject]@{
            ProcessName = $_.Name
            AvgCPU = [math]::Round(($_.Group | Measure-Object CPUPercent -Average).Average, 2)
            AvgMem = [math]::Round(($_.Group | Measure-Object WorkingSetMB -Average).Average, 2)
        }
    } | Where-Object { $_.AvgCPU -gt 1 -or $_.AvgMem -gt 50 }

    $currentTop = @(Get-ProcessCPU -Seconds 3) | Group-Object ProcessName | ForEach-Object {
        [PSCustomObject]@{
            ProcessName = $_.Name
            AvgCPU = [math]::Round(($_.Group | Measure-Object CPUPercent -Average).Average, 2)
            AvgMem = [math]::Round(($_.Group | Measure-Object WorkingSetMB -Average).Average, 2)
        }
    }

    $regressions = @()
    foreach ($b in $baselineTop) {
        $c = $currentTop | Where-Object { $_.ProcessName -eq $b.ProcessName }
        if ($c) {
            $cpuDelta = $c.AvgCPU - $b.AvgCPU
            $memDelta = $c.AvgMem - $b.AvgMem
            if ($cpuDelta -gt 20 -or $memDelta -gt 200) {
                $regressions += [PSCustomObject]@{ ProcessName = $b.ProcessName; CPU_Delta = $cpuDelta; Mem_Delta_MB = $memDelta }
            }
        }
    }

    if ($regressions.Count -gt 0) {
        Write-Host "`n  Resource Regressions (CPU > +20% or Memory > +200 MB):" -ForegroundColor Red
        $regressions | Format-Table -AutoSize | Out-Host
    } else {
        Write-Host "`n  No significant resource regressions detected." -ForegroundColor Green
    }
}
```

---

## 6. `System-CrashAnalysis.ps1` – تحليل الأعطال والتعليقات

يقوم بفحص سجلات الأحداث للكشف عن أعطال النظام (BSOD) وتعليقات التطبيقات.

```powershell
<#
.SYNOPSIS
    System Crash & Hang Analysis – scans event logs for BSOD, unexpected shutdowns, and application hangs.
.DESCRIPTION
    Analyzes System and Application logs for crash events (ID 41, 6008, 1001)
    and application hangs (ID 1002 / Provider 'Application Hang').
.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator recommended.
#>
[CmdletBinding()]
param(
    [ValidateRange(1,365)][int]$Days = 7,
    [switch]$Quiet
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Write-Host "`n" + "=" * 88
Write-Host "  SYSTEM CRASH & HANG ANALYSIS (Last $Days Days)" -ForegroundColor Cyan
Write-Host "=" * 88

$since = (Get-Date).AddDays(-$Days)

# BSOD / Unexpected Shutdowns
Write-Host "`n  [+] Scanning for Unexpected Shutdowns & BugChecks (BSOD)..." -ForegroundColor Green
$crashEvents = @()
try {
    $crashEvents = @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=@(41, 6008, 1001); StartTime=$since} -ErrorAction Stop | Sort-Object TimeCreated)
} catch {
    Write-Host "    No crash events found or access denied." -ForegroundColor DarkGray
}

if ($crashEvents.Count -eq 0) {
    Write-Host "    No system crashes or unexpected restarts found." -ForegroundColor Green
} else {
    Write-Host "    Found $($crashEvents.Count) event(s):" -ForegroundColor Yellow
    foreach ($e in $crashEvents) {
        $type = switch ($e.Id) {
            41  { "Kernel-Power (Dirty Shutdown)" }
            6008 { "Unexpected Shutdown" }
            1001 { "BugCheck (BSOD)" }
            default { "Unknown ($($e.Id))" }
        }
        Write-Host "      [$($e.TimeCreated)] $type" -ForegroundColor Gray
        # Try to extract bugcheck code for 1001
        if ($e.Id -eq 1001 -and $e.Message -match '0x([0-9a-fA-F]{8})') {
            Write-Host "        BugCheck Code: 0x$($Matches[1])" -ForegroundColor DarkGray
        }
        # Show preceding errors (15 mins before)
        $windowStart = $e.TimeCreated.AddMinutes(-15)
        try {
            $preceding = Get-WinEvent -FilterHashtable @{LogName='System'; Level=@(1,2,3); StartTime=$windowStart; EndTime=$e.TimeCreated} -ErrorAction SilentlyContinue |
                Where-Object { $_.Id -notin @(41,6008,1001) } | Select-Object -First 3
            if ($preceding) {
                Write-Host "        Preceding errors:" -ForegroundColor DarkGray
                foreach ($p in $preceding) {
                    Write-Host "          $($p.TimeCreated) [$($p.Id)] $($p.ProviderName)" -ForegroundColor DarkGray
                }
            }
        } catch { }
    }
}

# Application Hangs
Write-Host "`n  [+] Scanning for Application Hangs..." -ForegroundColor Green
$hangEvents = @()
try {
    $hangEvents = @(Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='Application Hang'; StartTime=$since} -ErrorAction Stop | Sort-Object TimeCreated)
} catch {
    Write-Host "    No application hangs found or access denied." -ForegroundColor DarkGray
}

if ($hangEvents.Count -eq 0) {
    Write-Host "    No application hangs found." -ForegroundColor Green
} else {
    Write-Host "    Found $($hangEvents.Count) hang event(s):" -ForegroundColor Yellow
    foreach ($e in ($hangEvents | Select-Object -First 15)) {
        Write-Host "      [$($e.TimeCreated)]" -ForegroundColor Gray
        $msg = $e.Message -replace "`n|`r", " "
        if ($msg.Length -gt 200) { $msg = $msg.Substring(0, 200) + "..." }
        Write-Host "        $msg" -ForegroundColor DarkGray
    }
    if ($hangEvents.Count -gt 15) {
        Write-Host "      ... and $($hangEvents.Count - 15) more" -ForegroundColor DarkGray
    }
}

# Application Crashes
Write-Host "`n  [+] Scanning for Application Crashes (Event 1000)..." -ForegroundColor Green
$crashAppEvents = @()
try {
    $crashAppEvents = @(Get-WinEvent -FilterHashtable @{LogName='Application'; Id=1000; StartTime=$since} -ErrorAction Stop | Sort-Object TimeCreated)
} catch {
    Write-Host "    No application crashes found or access denied." -ForegroundColor DarkGray
}

if ($crashAppEvents.Count -eq 0) {
    Write-Host "    No application crashes found." -ForegroundColor Green
} else {
    Write-Host "    Found $($crashAppEvents.Count) crash event(s):" -ForegroundColor Yellow
    foreach ($e in ($crashAppEvents | Select-Object -First 10)) {
        Write-Host "      [$($e.TimeCreated)]" -ForegroundColor Gray
        # Extract faulting application
        if ($e.Message -match 'Faulting application name:\s*([^\r\n,]+)') {
            Write-Host "        Application: $($Matches[1])" -ForegroundColor DarkGray
        }
        if ($e.Message -match 'Exception code:\s*([0-9a-fA-Fx]+)') {
            Write-Host "        Exception: $($Matches[1])" -ForegroundColor DarkGray
        }
    }
}

Write-Host "`n  Summary:" -ForegroundColor White
Write-Host "    Crashes/Shutdowns  : $($crashEvents.Count)"
Write-Host "    Application Hangs  : $($hangEvents.Count)"
Write-Host "    Application Crashes: $($crashAppEvents.Count)"
```

---

## 7. `System-Repair.ps1` – الإصلاح والتراجع

يقوم بتنظيف الملفات المؤقتة، تفريغ DNS، وإعادة تشغيل الخدمات الأساسية مع تسجيل الإجراءات للتراجع.

```powershell
<#
.SYNOPSIS
    Guarded System Repair – performs safe remediation actions with rollback support.
.DESCRIPTION
    Cleans temporary files, flushes DNS cache, restarts essential services,
    and logs all actions for potential rollback.
.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator recommended.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [switch]$CleanTemp,
    [switch]$FlushDns,
    [switch]$RestartServices,
    [switch]$All,
    [switch]$Force,
    [string]$LogPath = "$env:USERPROFILE\Desktop\repair_log.txt"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $entry = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$Level] $Message"
    Add-Content -LiteralPath $LogPath -Value $entry -Encoding UTF8
    Write-Host $entry -ForegroundColor $(if($Level -eq "ERROR"){"Red"}elseif($Level -eq "WARNING"){"Yellow"}else{"Gray"})
}

function Add-Rollback {
    param([string]$Type, [string]$Target, $OriginalValue, $AppliedValue)
    $script:RollbackRecords += [PSCustomObject]@{
        Timestamp = Get-Date -Format "o"
        Type = $Type
        Target = $Target
        OriginalValue = $OriginalValue
        AppliedValue = $AppliedValue
    }
}

function Save-RollbackManifest {
    $path = Join-Path (Split-Path $LogPath -Parent) "rollback_manifest.json"
    [PSCustomObject]@{
        GeneratedAt = Get-Date -Format "o"
        Records = $script:RollbackRecords
    } | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $path -Encoding UTF8
    Write-Log "Rollback manifest saved to: $path" "INFO"
}

function Clean-TemporaryFiles {
    Write-Log "Cleaning temporary files older than 7 days..." "INFO"
    $tempPaths = @($env:TEMP, "$env:SystemRoot\Temp")
    $removed = 0; $bytes = 0.0
    foreach ($p in $tempPaths) {
        if (Test-Path $p) {
            Get-ChildItem $p -Recurse -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-7) } |
                ForEach-Object {
                    if ($PSCmdlet.ShouldProcess($_.FullName, "Delete temporary file")) {
                        try {
                            $bytes += $_.Length
                            Remove-Item $_.FullName -Force -ErrorAction Stop
                            $removed++
                        } catch { Write-Log "Failed to delete $($_.FullName): $($_.Exception.Message)" "WARNING" }
                    }
                }
        }
    }
    Write-Log "Removed $removed files ($([math]::Round($bytes/1MB,2)) MB)" "INFO"
    Add-Rollback -Type "TempCleanup" -Target "Temporary files" -OriginalValue "Before cleanup" -AppliedValue "$removed files, $([math]::Round($bytes/1MB,2)) MB"
}

function Flush-DnsCache {
    Write-Log "Flushing DNS resolver cache..." "INFO"
    if ($PSCmdlet.ShouldProcess("DNS cache", "Flush")) {
        try {
            if (Get-Command Clear-DnsClientCache -ErrorAction SilentlyContinue) {
                Clear-DnsClientCache -ErrorAction Stop
            } else {
                & ipconfig.exe /flushdns | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "ipconfig exited with code $LASTEXITCODE" }
            }
            Write-Log "DNS cache flushed." "INFO"
            Add-Rollback -Type "DnsFlush" -Target "DNS Resolver Cache" -OriginalValue "Cache present" -AppliedValue "Flushed"
        } catch {
            Write-Log "Failed to flush DNS: $($_.Exception.Message)" "ERROR"
        }
    }
}

function Restart-EssentialServices {
    Write-Log "Restarting essential services (wuauserv, bits)..." "INFO"
    if (-not $script:IsAdmin) {
        Write-Log "Administrator rights required to restart services." "WARNING"
        return
    }
    $services = @('wuauserv', 'bits')
    foreach ($s in $services) {
        try {
            $svc = Get-Service -Name $s -ErrorAction Stop
            $originalState = $svc.Status
            if ($PSCmdlet.ShouldProcess($s, "Start service")) {
                if ($svc.Status -eq 'Stopped') {
                    Start-Service -Name $s -ErrorAction Stop
                    Write-Log "Started service: $s" "INFO"
                } else {
                    Write-Log "Service $s is already running." "INFO"
                }
                Add-Rollback -Type "ServiceStart" -Target $s -OriginalValue $originalState -AppliedValue "Started"
            }
        } catch {
            Write-Log "Failed to start $s: $($_.Exception.Message)" "ERROR"
        }
    }
}

# -------------------------------------------------------------------
# MAIN EXECUTION
# -------------------------------------------------------------------
Write-Host "`n" + "=" * 88
Write-Host "  GUARDED SYSTEM REPAIR" -ForegroundColor Cyan
Write-Host "=" * 88
Write-Host "  Log: $LogPath"
Write-Host "  Admin: $script:IsAdmin`n"

$script:RollbackRecords = New-Object System.Collections.Generic.List[object]

if ($CleanTemp -or $All) { Clean-TemporaryFiles }
if ($FlushDns -or $All) { Flush-DnsCache }
if ($RestartServices -or $All) { Restart-EssentialServices }

Save-RollbackManifest

Write-Host "`n  Repair completed." -ForegroundColor Green
```

---

## كيفية الاستخدام

يمكن تشغيل كل سكريبت بشكل مستقل:

```powershell
# معلومات الأجهزة
.\System-Hardware.ps1 -ExportJson

# مراقبة المعالج
.\System-ProcessMonitor.ps1 -Mode CPU -DurationSeconds 10

# مراقبة الذاكرة
.\System-ProcessMonitor.ps1 -Mode Memory

# فحص صحة العمليات
.\System-ProcessMonitor.ps1 -Mode Health

# تشخيص الشبكة
.\System-Network.ps1 -SkipSpeedTest

# تدقيق الأمن
.\System-Security.ps1 -Mode Posture

# الأدلة الجنائية
.\System-Security.ps1 -Mode Forensics

# إنشاء خط أساس
.\System-Baseline.ps1 -Mode Create -SampleSeconds 15

# مقارنة مع خط الأساس
.\System-Baseline.ps1 -Mode Compare

# تحليل الأعطال
.\System-CrashAnalysis.ps1 -Days 30

# الإصلاح
.\System-Repair.ps1 -All -Force
```

بهذه الطريقة، لديك ٧ سكريبتات مستقلة، كل منها يؤدي مهمة محددة وقابلة للتشغيل بشكل منفصل حسب الحاجة.

---

## 8. `System-KernelAnalysis.ps1` – تحليل النواة، DPC، المقاطعات والأنماط الدورية

```powershell
<#
.SYNOPSIS
    System-KernelAnalysis - Advanced Kernel, DPC, Interrupt & Cyclic Pattern Analysis.
    أداة تحليل متقدمة لنواة النظام، مقاطعات المعالج، استدعاءات DPC، والأنماط الزمنية.

.DESCRIPTION
    Performs deep kernel-level diagnostics:
    - Processor Kernel Time vs User Time split.
    - Deferred Procedure Calls (DPC) rate & Interrupt Time bottlenecks.
    - Cyclic CPU consumption pattern detection across multi-core systems.
    - Processor Queue Length and scheduling contention analysis.
    - Identifies driver-level bottlenecks causing system stutter.

.PARAMETER DurationSeconds
    Sampling duration in seconds. Default is 30 seconds.

.PARAMETER SampleIntervalSeconds
    Interval between samples. Default is 3 seconds.

.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator recommended.
#>

[CmdletBinding()]
param(
    [ValidateRange(10,300)] [int]$DurationSeconds = 30,
    [ValidateRange(1,30)] [int]$SampleIntervalSeconds = 3
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Show-Header {
    param([string]$Title, [ConsoleColor]$Color = [ConsoleColor]::Cyan)
    $line = "=" * 88
    Write-Host ""
    Write-Host $line -ForegroundColor $Color
    Write-Host "  $Title" -ForegroundColor White
    Write-Host $line -ForegroundColor $Color
}

function Write-StatusLine {
    param([string]$Label, [string]$Value, [string]$Status = "")
    $color = switch -Regex ($Status) {
        "^(Pass|Good|Normal|Healthy)$" { [ConsoleColor]::Green }
        "^(Warning|Warn|Degraded|Elevated)$" { [ConsoleColor]::Yellow }
        "^(Fail|Failed|Poor|Critical)$" { [ConsoleColor]::Red }
        default { [ConsoleColor]::Gray }
    }
    Write-Host ("  {0,-28}: {1}" -f $Label, $Value) -ForegroundColor $color
}

function Get-KernelCounters {
    <#
        Samples kernel CPU counters: user (apps) vs privileged (kernel/drivers)
        vs interrupt vs DPC, plus processor queue length.
    #>
    param([int]$Samples = 5)
    
    $counters = @(
        '\Processor(_Total)\% User Time',
        '\Processor(_Total)\% Privileged Time',
        '\Processor(_Total)\% Interrupt Time',
        '\Processor(_Total)\% DPC Time',
        '\Processor(_Total)\% Idle Time',
        '\System\Processor Queue Length'
    )
    
    $result = [PSCustomObject]@{
        UserPct = $null
        PrivilegedPct = $null
        InterruptPct = $null
        DpcPct = $null
        IdlePct = $null
        QueueLength = $null
        Samples = $Samples
    }
    
    try {
        $sets = @(Get-Counter -Counter $counters -SampleInterval 1 -MaxSamples $Samples -ErrorAction Stop)
        $byKey = @{}
        foreach ($set in $sets) {
            foreach ($cs in $set.CounterSamples) {
                $key = (([string]$cs.Path) -split '\\')[-1]
                if (-not $byKey.ContainsKey($key)) {
                    $byKey[$key] = New-Object System.Collections.Generic.List[double]
                }
                $byKey[$key].Add([double]$cs.CookedValue)
            }
        }
        
        $avgOf = {
            param($k)
            if ($byKey.ContainsKey($k) -and $byKey[$k].Count) {
                [math]::Round(($byKey[$k] | Measure-Object -Average).Average, 1)
            } else { $null }
        }
        
        $result.UserPct = & $avgOf '% user time'
        $result.PrivilegedPct = & $avgOf '% privileged time'
        $result.InterruptPct = & $avgOf '% interrupt time'
        $result.DpcPct = & $avgOf '% dpc time'
        $result.IdlePct = & $avgOf '% idle time'
        $result.QueueLength = & $avgOf 'processor queue length'
    } catch {
        Write-Host "  Kernel counter sampling failed: $($_.Exception.Message)" -ForegroundColor Yellow
        # Fallback using CIM
        try {
            $cpu = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
            $result.UserPct = [math]::Round([double]$cpu.PercentUserTime, 1)
            $result.PrivilegedPct = [math]::Round([double]$cpu.PercentPrivilegedTime, 1)
            $result.InterruptPct = [math]::Round([double]$cpu.PercentInterruptTime, 1)
            $result.DpcPct = [math]::Round([double]$cpu.PercentDPCTime, 1)
            $result.IdlePct = [math]::Round([double]$cpu.PercentIdleTime, 1)
            $sys = Get-CimInstance Win32_PerfFormattedData_PerfOS_System
            $result.QueueLength = [math]::Round([double]$sys.ProcessorQueueLength, 1)
        } catch {
            Write-Host "  Fallback counter sampling also failed." -ForegroundColor Red
        }
    }
    
    return $result
}

function Get-CpuKernelFindings {
    param($Breakdown)
    $findings = New-Object System.Collections.Generic.List[object]
    if (-not $Breakdown) { return @() }
    
    $logical = [math]::Max(1, [Environment]::ProcessorCount)
    
    if ($null -ne $Breakdown.PrivilegedPct -and $Breakdown.PrivilegedPct -ge 30) {
        $findings += [PSCustomObject]@{
            Severity = 'Warning'
            Area = 'Kernel'
            Evidence = "Kernel (privileged) CPU time is high ($($Breakdown.PrivilegedPct)%)."
            Recommendation = "High kernel time points to system services, security software, virtualization, or drivers. Capture a WPR CPU trace (wpr -start CPU) and analyze in Windows Performance Analyzer."
        }
    }
    
    if ($null -ne $Breakdown.InterruptPct -and $Breakdown.InterruptPct -ge 5) {
        $findings += [PSCustomObject]@{
            Severity = 'Warning'
            Area = 'Interrupts'
            Evidence = "Interrupt CPU time is high ($($Breakdown.InterruptPct)%)."
            Recommendation = "Persistent high interrupt time usually indicates a hardware/driver issue. Check network, storage, USB, and device drivers."
        }
    }
    
    if ($null -ne $Breakdown.DpcPct -and $Breakdown.DpcPct -ge 5) {
        $findings += [PSCustomObject]@{
            Severity = 'Warning'
            Area = 'DPC'
            Evidence = "DPC CPU time is high ($($Breakdown.DpcPct)%)."
            Recommendation = "High DPC time is a classic driver bottleneck. Capture a WPR CPU trace and inspect the responsible DPC/ISR module."
        }
    }
    
    if ($null -ne $Breakdown.QueueLength -and $Breakdown.QueueLength -gt ($logical * 2)) {
        $findings += [PSCustomObject]@{
            Severity = 'Warning'
            Area = 'Scheduling'
            Evidence = "Processor queue length is high ($($Breakdown.QueueLength) with $logical logical CPUs)."
            Recommendation = "Many threads are waiting for a core (scheduling contention). Reduce concurrent heavy workloads."
        }
    }
    
    if ($null -ne $Breakdown.IdlePct -and $Breakdown.IdlePct -lt 10) {
        $findings += [PSCustomObject]@{
            Severity = 'Info'
            Area = 'CPU'
            Evidence = "CPU idle time is very low ($($Breakdown.IdlePct)%)."
            Recommendation = "System is heavily loaded. Identify top processes and verify workload expectations."
        }
    }
    
    if ($findings.Count -eq 0) {
        $findings += [PSCustomObject]@{
            Severity = 'Good'
            Area = 'Kernel'
            Evidence = "No kernel-level CPU bottlenecks detected."
            Recommendation = "Kernel counters appear normal. Continue monitoring if issues persist."
        }
    }
    
    return $findings
}

function Find-CyclicCpuPattern {
    param([object[]]$Samples, [int]$SampleIntervalSeconds)
    
    $values = @($Samples | Where-Object { $null -ne $_.CpuPercent } | ForEach-Object { [double]$_.CpuPercent })
    if ($values.Count -lt 6) {
        return [PSCustomObject]@{
            Detected = $false
            PeriodSeconds = $null
            Confidence = 0
            PeakCount = 0
            RepeatingProcess = ''
            Explanation = "Not enough valid samples."
        }
    }
    
    # Pearson correlation for lag detection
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
        $topNames = @($peakSamples | ForEach-Object { $_.TopProcess } | Where-Object { $_ } | ForEach-Object { $_.Name })
        if ($topNames.Count) {
            $repeating = ($topNames | Group-Object | Sort-Object Count -Descending | Select-Object -First 1).Name
        }
    }
    
    $cycles = if ($bestLag -gt 0) { [math]::Floor($values.Count / $bestLag) } else { 0 }
    $detected = ($bestCorrelation -ge 0.65 -and $cycles -ge 3 -and $peakSamples.Count -ge 3)
    
    [PSCustomObject]@{
        Detected = $detected
        PeriodSeconds = if ($detected) { $bestLag * $SampleIntervalSeconds } else { $null }
        Confidence = [math]::Max(0, [math]::Round($bestCorrelation, 2))
        PeakCount = $peakSamples.Count
        PeakThreshold = [math]::Round($peakThreshold, 1)
        RepeatingProcess = $repeating
        Explanation = if ($detected) {
            "CPU activity repeats approximately every $($bestLag * $SampleIntervalSeconds) seconds."
        } else {
            'No statistically useful repeating CPU pattern was detected in this window.'
        }
    }
}

function Get-PearsonCorrelation {
    param([double[]]$X, [double[]]$Y)
    if (-not $X -or -not $Y -or $X.Count -ne $Y.Count -or $X.Count -lt 3) { return 0.0 }
    $meanX = ($X | Measure-Object -Average).Average
    $meanY = ($Y | Measure-Object -Average).Average
    $numerator = 0.0; $sumX = 0.0; $sumY = 0.0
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

function Get-StandardDeviation {
    param([double[]]$Values)
    if (-not $Values -or $Values.Count -eq 0) { return $null }
    if ($Values.Count -eq 1) { return 0 }
    $average = ($Values | Measure-Object -Average).Average
    $variance = ($Values | ForEach-Object { [math]::Pow($_ - $average, 2) } | Measure-Object -Average).Average
    return [math]::Round([math]::Sqrt($variance), 2)
}

function Get-FastPerformanceSample {
    $cpu = $null
    $system = $null
    $top = $null
    
    try {
        $cpu = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction Stop
    } catch { }
    
    try {
        $system = Get-CimInstance Win32_PerfFormattedData_PerfOS_System -ErrorAction Stop
    } catch { }
    
    try {
        $logical = [math]::Max(1, [Environment]::ProcessorCount)
        $topRaw = Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -ErrorAction Stop |
            Where-Object { $_.Name -notin @('_Total', 'Idle') -and [int]$_.IDProcess -gt 0 } |
            Sort-Object PercentProcessorTime -Descending | Select-Object -First 1
        if ($topRaw) {
            $top = [PSCustomObject]@{
                Name = [string]$topRaw.Name
                PID = [int]$topRaw.IDProcess
                CPUPercent = [math]::Min(100, [math]::Round([double]$topRaw.PercentProcessorTime / $logical, 1))
            }
        }
    } catch { }
    
    [PSCustomObject]@{
        Time = Get-Date
        CpuPercent = if ($cpu) { [math]::Min(100, [math]::Round([double](Get-SafeProperty $cpu 'PercentProcessorTime' 0), 1)) } else { $null }
        UserPercent = if ($cpu) { [math]::Round([double](Get-SafeProperty $cpu 'PercentUserTime' 0), 1) } else { $null }
        PrivilegedPercent = if ($cpu) { [math]::Round([double](Get-SafeProperty $cpu 'PercentPrivilegedTime' 0), 1) } else { $null }
        InterruptPercent = if ($cpu) { [math]::Round([double](Get-SafeProperty $cpu 'PercentInterruptTime' 0), 1) } else { $null }
        DpcPercent = if ($cpu) { [math]::Round([double](Get-SafeProperty $cpu 'PercentDPCTime' 0), 1) } else { $null }
        IdlePercent = if ($cpu) { [math]::Round([double](Get-SafeProperty $cpu 'PercentIdleTime' 0), 1) } else { $null }
        QueueLength = if ($system) { [math]::Round([double](Get-SafeProperty $system 'ProcessorQueueLength' 0), 1) } else { $null }
        TopProcess = $top
    }
}

function Get-SafeProperty {
    param($Object, [string]$Name, $Default = $null)
    try {
        $property = $Object.PSObject.Properties[$Name]
        if ($property -and $null -ne $property.Value) { return $property.Value }
    } catch { }
    return $Default
}

function Show-KernelAnalysis {
    param($KernelResult, $PatternResult, $Findings)
    
    Show-Header "KERNEL & DPC ANALYSIS"
    
    $k = $KernelResult
    Write-Host "  Kernel CPU Breakdown (over $($k.Samples) samples):" -ForegroundColor White
    Write-StatusLine "User (Applications)" "$($k.UserPct)%" -Status $(if ($k.UserPct -gt 70) { "Warning" } else { "Pass" })
    Write-StatusLine "Privileged (Kernel)" "$($k.PrivilegedPct)%" -Status $(if ($k.PrivilegedPct -gt 30) { "Warning" } else { "Pass" })
    Write-StatusLine "Interrupt" "$($k.InterruptPct)%" -Status $(if ($k.InterruptPct -gt 5) { "Warning" } else { "Pass" })
    Write-StatusLine "DPC" "$($k.DpcPct)%" -Status $(if ($k.DpcPct -gt 5) { "Warning" } else { "Pass" })
    Write-StatusLine "Idle" "$($k.IdlePct)%"
    Write-StatusLine "Processor Queue" "$($k.QueueLength)" -Status $(if ($k.QueueLength -gt 10) { "Warning" } else { "Pass" })
    
    Write-Host ""
    Write-Host "  Cyclic CPU Pattern Detection:" -ForegroundColor White
    $p = $PatternResult
    Write-StatusLine "Detected" $(if ($p.Detected) { "YES (Period: $($p.PeriodSeconds)s)" } else { "No" }) -Status $(if ($p.Detected) { "Warning" } else { "Pass" })
    Write-StatusLine "Confidence" "$($p.Confidence)%"
    if ($p.RepeatingProcess) {
        Write-StatusLine "Repeating Process" $p.RepeatingProcess -Status "Warning"
    }
    Write-Host "  Explanation: $($p.Explanation)" -ForegroundColor Gray
    
    if ($Findings.Count -gt 0) {
        Write-Host ""
        Write-Host "  Findings:" -ForegroundColor White
        foreach ($f in $Findings) {
            $color = switch ($f.Severity) {
                'Critical' { [ConsoleColor]::Red }
                'Warning' { [ConsoleColor]::Yellow }
                default { [ConsoleColor]::Gray }
            }
            Write-Host "    [$($f.Severity)] $($f.Evidence)" -ForegroundColor $color
            Write-Host "      -> $($f.Recommendation)" -ForegroundColor Gray
        }
    }
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================

Write-Host "`n" + "=" * 88
Write-Host "  SYSTEM KERNEL & DPC ANALYSIS" -ForegroundColor Cyan
Write-Host "=" * 88
Write-Host "  Sampling for $DurationSeconds seconds at ${SampleIntervalSeconds}s intervals..."
Write-Host "  (Reproduce the high-CPU workload during sampling)" -ForegroundColor Yellow
Write-Host ""

$sampleCount = [math]::Max(3, [math]::Floor($DurationSeconds / $SampleIntervalSeconds))
$samples = New-Object System.Collections.Generic.List[object]

for ($i = 0; $i -lt $sampleCount; $i++) {
    $samples.Add((Get-FastPerformanceSample))
    $percent = [math]::Round((($i + 1) / $sampleCount) * 100)
    Write-Progress -Activity "Kernel sampling" -Status "Sample $($i + 1) of $sampleCount" -PercentComplete $percent
    if ($i -lt ($sampleCount - 1)) { Start-Sleep -Seconds $SampleIntervalSeconds }
}
Write-Progress -Activity "Kernel sampling" -Completed

# Get kernel counters
$kernelResult = Get-KernelCounters -Samples $sampleCount

# Detect patterns
$patternResult = Find-CyclicCpuPattern -Samples $samples.ToArray() -SampleIntervalSeconds $SampleIntervalSeconds

# Get findings
$findings = Get-CpuKernelFindings -Breakdown $kernelResult

# Add pattern finding if detected
if ($patternResult.Detected) {
    $processText = if ($patternResult.RepeatingProcess) {
        " The recurring top-process candidate is $($patternResult.RepeatingProcess)."
    } else { "" }
    $findings += [PSCustomObject]@{
        Severity = 'Warning'
        Area = 'CPU Pattern'
        Evidence = "$($patternResult.Explanation)$processText"
        Recommendation = "Correlate the period with Task Scheduler, Defender scans, update activity, and application timers."
    }
}

# Display results
Show-KernelAnalysis -KernelResult $kernelResult -PatternResult $patternResult -Findings $findings

Write-Host ""
Write-Host "  For deeper analysis, capture a WPR trace:" -ForegroundColor Cyan
Write-Host "    wpr.exe -start CPU -filemode" -ForegroundColor Gray
Write-Host "    (reproduce the issue)" -ForegroundColor Gray
Write-Host "    wpr.exe -stop C:\Temp\CPU-High.etl" -ForegroundColor Gray
Write-Host "  Then analyze in Windows Performance Analyzer." -ForegroundColor Gray
```

---

## 9. `System-WiFiAdvanced.ps1` – تحليل Wi-Fi المتقدم

```powershell
<#
.SYNOPSIS
    System-WiFiAdvanced - Advanced Wi-Fi, Channel Scan, Interference & MTU Analysis.
    أداة تحليل متقدمة للشبكات اللاسلكية، مسح القنوات، التداخل، MTU، و Bufferbloat.

.DESCRIPTION
    Performs in-depth Wi-Fi diagnostics:
    - Wi-Fi signal strength, radio type, band, and channel.
    - Channel congestion scan (co-channel and adjacent interference).
    - Power saving mode detection (causes micro-disconnects).
    - Path MTU discovery (PPPoE/ADSL fragmentation).
    - Bufferbloat latency spike testing under load.
    - Traceroute to localize latency.

.PARAMETER PingCount
    Number of pings for quality tests. Default is 20.

.PARAMETER SkipBufferbloat
    Skip the bufferbloat download test.

.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator recommended for ETW capture.
#>

[CmdletBinding()]
param(
    [ValidateRange(4,60)] [int]$PingCount = 20,
    [switch]$SkipBufferbloat
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Show-Header {
    param([string]$Title, [ConsoleColor]$Color = [ConsoleColor]::Cyan)
    $line = "=" * 88
    Write-Host ""
    Write-Host $line -ForegroundColor $Color
    Write-Host "  $Title" -ForegroundColor White
    Write-Host $line -ForegroundColor $Color
}

function Write-StatusLine {
    param([string]$Label, [string]$Value, [string]$Status = "")
    $color = switch -Regex ($Status) {
        "^(Pass|Good|Normal|Healthy)$" { [ConsoleColor]::Green }
        "^(Warning|Warn|Degraded|Elevated)$" { [ConsoleColor]::Yellow }
        "^(Fail|Failed|Poor|Critical)$" { [ConsoleColor]::Red }
        default { [ConsoleColor]::Gray }
    }
    Write-Host ("  {0,-28}: {1}" -f $Label, $Value) -ForegroundColor $color
}

function Get-WlanRadioInfo {
    # Parses netsh wlan show interfaces for live metrics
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
        foreach ($k in $Keys) {
            if ($map.ContainsKey($k) -and $map[$k]) { return [string]$map[$k] }
        }
        return ''
    }
    
    $state = & $pick @('State')
    if ([string]::IsNullOrWhiteSpace($state)) { return $null }
    
    $signalText = & $pick @('Signal')
    $signal = $null
    if ($signalText -match '(\d+)') { $signal = [int]$matches[1] }
    
    $channelText = & $pick @('Channel')
    $channel = $null
    if ($channelText -match '(\d+)') { $channel = [int]$matches[1] }
    
    $band = & $pick @('Band')
    if ([string]::IsNullOrWhiteSpace($band) -and $channel) {
        $band = if ($channel -le 14) { '2.4 GHz' } else { '5 GHz' }
    }
    
    $rxText = & $pick @('Receive rate (Mbps)')
    $txText = & $pick @('Transmit rate (Mbps)')
    $rx = $null
    if ($rxText -match '([\d\.]+)') { $rx = [double]$matches[1] }
    $tx = $null
    if ($txText -match '([\d\.]+)') { $tx = [double]$matches[1] }
    
    [PSCustomObject]@{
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
    # Parses netsh wlan show networks mode=bssid for congestion
    param([int]$CurrentChannel = 0, [string]$Band = '')
    
    $lines = @()
    try { $lines = @(& netsh.exe wlan show networks mode=bssid 2>$null) } catch { return $null }
    if (-not $lines -or $lines.Count -eq 0) { return $null }
    
    $aps = New-Object System.Collections.Generic.List[object]
    $currentSsid = ''
    $pendingSignal = $null
    
    foreach ($line in $lines) {
        $trim = $line.Trim()
        if ($trim -match '^SSID\s+\d+\s*:\s*(.*)$') {
            $currentSsid = $matches[1].Trim()
            continue
        }
        if ($trim -match '^Signal\s*:\s*(\d+)%') {
            $pendingSignal = [int]$matches[1]
            continue
        }
        if ($trim -match '^Channel\s*:\s*(\d+)') {
            $aps.Add([PSCustomObject]@{
                Ssid = $currentSsid
                Channel = [int]$matches[1]
                SignalPercent = $pendingSignal
            })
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
        ForEach-Object {
            [PSCustomObject]@{ Channel = [int]$_.Name; Count = $_.Count }
        })
    
    [PSCustomObject]@{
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
        if (-not $wifi) {
            $wifi = $adapters | Where-Object { $_.InterfaceDescription -match '(?i)wi-?fi|wireless|802\.11|WLAN' } | Select-Object -First 1
        }
        if (-not $wifi) {
            return [PSCustomObject]@{ Supported = $false; AllowPowerDown = $null; Adapter = '' }
        }
        $pm = Get-NetAdapterPowerManagement -Name $wifi.Name -ErrorAction Stop
        $allow = ([string]$pm.AllowComputerToTurnOffDevice -match '(?i)enabled')
        return [PSCustomObject]@{ Supported = $true; AllowPowerDown = $allow; Adapter = $wifi.Name }
    } catch {
        return [PSCustomObject]@{ Supported = $false; AllowPowerDown = $null; Adapter = '' }
    }
}

function Test-PathMtu {
    param([string]$HostName = '8.8.8.8')
    $result = [PSCustomObject]@{ Full1500 = $null; Pppoe1492 = $null; Detail = '' }
    try {
        $out1500 = & ping.exe -n 2 -f -l 1472 $HostName 2>$null
        if (($out1500 -join ' ') -match 'TTL=') {
            $result.Full1500 = $true
            $result.Detail = 'A full 1500-byte packet passes without fragmentation.'
            return $result
        }
        $result.Full1500 = $false
        $out1492 = & ping.exe -n 2 -f -l 1464 $HostName 2>$null
        if (($out1492 -join ' ') -match 'TTL=') {
            $result.Pppoe1492 = $true
            $result.Detail = '1500 fails but 1492 passes: classic PPPoE/ADSL MTU.'
        } else {
            $result.Pppoe1492 = $false
            $result.Detail = 'Both 1500 and 1492 DF probes failed. ICMP may be filtered.'
        }
    } catch {
        $result.Detail = "MTU probe unavailable: $($_.Exception.Message)"
    }
    return $result
}

function Get-PathHops {
    param([string]$HostName = '8.8.8.8', [int]$MaxHops = 8)
    $hops = New-Object System.Collections.Generic.List[object]
    try {
        $out = & tracert.exe -d -h $MaxHops -w 400 $HostName 2>$null
        foreach ($line in $out) {
            if ($line -match '^\s*(\d+)\s+(.*)$') {
                $hopNum = [int]$matches[1]
                $rest = $matches[2]
                $times = @([regex]::Matches($rest, '(\d+)\s*ms') | ForEach-Object { [int]$_.Groups[1].Value })
                $timeoutCount = ([regex]::Matches($rest, '\*')).Count
                $ipMatch = [regex]::Match($rest, '\d{1,3}(\.\d{1,3}){3}')
                $address = if ($ipMatch.Success) { $ipMatch.Value } elseif ($timeoutCount -ge 3) { 'request timed out' } else { $rest.Trim() }
                $avg = if ($times.Count) { [math]::Round(($times | Measure-Object -Average).Average, 0) } else { $null }
                $hops.Add([PSCustomObject]@{ Hop = $hopNum; Address = $address; AvgMs = $avg; Timeouts = $timeoutCount })
            }
        }
    } catch { }
    return @($hops.ToArray())
}

function Invoke-PingQuality {
    param([string]$HostName, [int]$Count = 20)
    $samples = New-Object System.Collections.Generic.List[double]
    for ($i = 0; $i -lt $Count; $i++) {
        try {
            $reply = Test-Connection -ComputerName $HostName -Count 1 -ErrorAction Stop
            $obj = @($reply)[0]
            $ms = $null
            $p = $obj.PSObject.Properties['ResponseTime']
            if ($p -and $null -ne $p.Value) { $ms = [double]$p.Value }
            if ($null -eq $ms) {
                $p = $obj.PSObject.Properties['Latency']
                if ($p -and $null -ne $p.Value) { $ms = [double]$p.Value }
            }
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
        
        # Jitter: average of absolute differences
        if ($received -gt 1) {
            $diffs = @()
            for ($i = 1; $i -lt $received; $i++) {
                $diffs += [math]::Abs($arr[$i] - $arr[$i-1])
            }
            $jitter = [math]::Round(($diffs | Measure-Object -Average).Average, 2)
        }
        
        $spikes = @($arr | Where-Object { $_ -ge 150 -or ($avg -gt 0 -and $_ -ge ($avg * 3)) }).Count
    }
    
    [PSCustomObject]@{
        Target = $HostName
        Sent = $Count
        Received = $received
        LossPercent = $loss
        AvgMs = $avg
        MinMs = $min
        MaxMs = $max
        JitterMs = $jitter
        Spikes = $spikes
        Grade = if ($loss -gt 10 -or ($avg -gt 150)) { 'Poor' } elseif ($loss -gt 2 -or ($avg -gt 80)) { 'Degraded' } else { 'Good' }
    }
}

function Measure-Bufferbloat {
    param([string]$HostName, [string]$DownloadUrl = 'https://speed.cloudflare.com/__down?bytes=15000000')
    
    if ([string]::IsNullOrWhiteSpace($HostName)) {
        return [PSCustomObject]@{ Supported = $false; Reason = 'No gateway to measure against.' }
    }
    
    $baseline = Invoke-PingQuality -HostName $HostName -Count 6
    if ($null -eq $baseline.AvgMs) {
        return [PSCustomObject]@{ Supported = $false; Reason = 'Gateway did not answer idle pings.' }
    }
    
    $tempFile = $null
    $job = $null
    try {
        $tempFile = [System.IO.Path]::GetTempFileName()
        $job = Start-Job -ScriptBlock {
            param($u, $f)
            try { Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 30 -OutFile $f } catch { }
        } -ArgumentList $DownloadUrl, $tempFile
    } catch {
        $job = $null
    }
    
    Start-Sleep -Milliseconds 900
    $loaded = Invoke-PingQuality -HostName $HostName -Count 12
    
    if ($job) {
        try { Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue } catch { }
    }
    if ($tempFile) {
        try { Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue } catch { }
    }
    
    if ($null -eq $loaded.AvgMs) {
        return [PSCustomObject]@{ Supported = $false; Reason = 'Gateway stopped answering during load.' }
    }
    
    $increase = [math]::Round($loaded.AvgMs - $baseline.AvgMs, 1)
    $grade = if ($increase -lt 30) { 'A (good)' } elseif ($increase -lt 60) { 'B (mild)' } elseif ($increase -lt 100) { 'C (moderate)' } elseif ($increase -lt 200) { 'D (bad)' } else { 'F (severe)' }
    
    [PSCustomObject]@{
        Supported = $true
        IdleMs = $baseline.AvgMs
        LoadedMs = $loaded.AvgMs
        IncreaseMs = $increase
        LoadedMaxMs = $loaded.MaxMs
        Grade = $grade
        Reason = ''
    }
}

function Get-DefaultGateway {
    try {
        $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Sort-Object RouteMetric | Select-Object -First 1
        if ($route -and $route.NextHop) { return [string]$route.NextHop }
    } catch { }
    return $null
}

function Show-WiFiAdvanced {
    param($Wlan, $ChannelScan, $PowerSaving, $GatewayQuality, $InternetQuality, $Bufferbloat, $Mtu, $Hops)
    
    Show-Header "ADVANCED WI-FI & NETWORK QUALITY ANALYSIS"
    
    # Wi-Fi Radio
    if ($Wlan -and $Wlan.Present) {
        Write-Host "  Wi-Fi Radio:" -ForegroundColor White
        Write-StatusLine "SSID" $Wlan.Ssid
        Write-StatusLine "BSSID" $Wlan.Bssid
        Write-StatusLine "Band / Channel" "$($Wlan.Band) / Ch $($Wlan.Channel)"
        Write-StatusLine "Radio Type" $Wlan.RadioType
        Write-StatusLine "Authentication" $Wlan.Authentication
        $sigColor = if ($Wlan.SignalPercent -ge 70) { "Pass" } elseif ($Wlan.SignalPercent -ge 40) { "Warning" } else { "Fail" }
        Write-StatusLine "Signal Strength" "$($Wlan.SignalPercent)%" -Status $sigColor
        Write-StatusLine "Link Rate" "Rx: $($Wlan.ReceiveMbps) Mbps / Tx: $($Wlan.TransmitMbps) Mbps"
        Write-Host ""
    }
    
    # Channel Scan
    if ($ChannelScan) {
        Write-Host "  Channel Congestion:" -ForegroundColor White
        Write-StatusLine "Total Networks" $ChannelScan.TotalNetworks
        Write-StatusLine "Same Channel" $ChannelScan.SameChannelCount
        Write-StatusLine "Overlapping" $ChannelScan.OverlapCount
        if ($ChannelScan.BusiestChannels) {
            $busy = ($ChannelScan.BusiestChannels | ForEach-Object { "Ch $($_.Channel): $($_.Count)" }) -join ', '
            Write-StatusLine "Busiest Channels" $busy
        }
        if ($ChannelScan.Is24GHz -and ($ChannelScan.SameChannelCount + $ChannelScan.OverlapCount) -ge 4) {
            $clear = @(1, 6, 11 | Where-Object { $c = $_; -not ($ChannelScan.Networks | Where-Object { [math]::Abs($_.Channel - $c) -le 2 }) })
            $suggest = if ($clear.Count) { "Try channel $($clear[0])." } else { 'Channels 1/6/11 are all busy; prefer 5 GHz.' }
            Write-StatusLine "Recommendation" $suggest -Status "Warning"
        }
        Write-Host ""
    }
    
    # Power Saving
    if ($PowerSaving -and $PowerSaving.Supported) {
        $status = if ($PowerSaving.AllowPowerDown) { "Warning" } else { "Pass" }
        Write-StatusLine "Power Saving" "$($PowerSaving.Adapter): $(if($PowerSaving.AllowPowerDown){'ON (can cause micro-disconnects)'}else{'OFF'})" -Status $status
        if ($PowerSaving.AllowPowerDown) {
            Write-Host "    -> Disable: Device Manager > Wi-Fi adapter > Power Management > uncheck 'Allow computer to turn off'" -ForegroundColor Gray
        }
        Write-Host ""
    }
    
    # Gateway Quality
    if ($GatewayQuality) {
        Write-Host "  Router Link (Gateway):" -ForegroundColor White
        Write-StatusLine "Loss" "$($GatewayQuality.LossPercent)%" -Status $(if($GatewayQuality.LossPercent -gt 2){"Warning"}else{"Pass"})
        Write-StatusLine "Avg Latency" "$($GatewayQuality.AvgMs) ms" -Status $(if($GatewayQuality.AvgMs -gt 80){"Warning"}else{"Pass"})
        Write-StatusLine "Max Latency" "$($GatewayQuality.MaxMs) ms"
        Write-StatusLine "Jitter" "$($GatewayQuality.JitterMs) ms" -Status $(if($GatewayQuality.JitterMs -gt 30){"Warning"}else{"Pass"})
        Write-StatusLine "Spikes" $GatewayQuality.Spikes
        Write-StatusLine "Grade" $GatewayQuality.Grade -Status $(if($GatewayQuality.Grade -eq 'Poor'){"Fail"}elseif($GatewayQuality.Grade -eq 'Degraded'){"Warning"}else{"Pass"})
        Write-Host ""
    }
    
    # Internet Quality
    if ($InternetQuality) {
        Write-Host "  Internet Path:" -ForegroundColor White
        Write-StatusLine "Loss" "$($InternetQuality.LossPercent)%" -Status $(if($InternetQuality.LossPercent -gt 5){"Warning"}else{"Pass"})
        Write-StatusLine "Avg Latency" "$($InternetQuality.AvgMs) ms" -Status $(if($InternetQuality.AvgMs -gt 150){"Warning"}else{"Pass"})
        Write-StatusLine "Max Latency" "$($InternetQuality.MaxMs) ms"
        Write-StatusLine "Jitter" "$($InternetQuality.JitterMs) ms" -Status $(if($InternetQuality.JitterMs -gt 50){"Warning"}else{"Pass"})
        Write-StatusLine "Spikes" $InternetQuality.Spikes
        Write-StatusLine "Grade" $InternetQuality.Grade -Status $(if($InternetQuality.Grade -eq 'Poor'){"Fail"}elseif($InternetQuality.Grade -eq 'Degraded'){"Warning"}else{"Pass"})
        Write-Host ""
    }
    
    # Bufferbloat
    if ($Bufferbloat -and $Bufferbloat.Supported) {
        Write-Host "  Bufferbloat (Latency Under Load):" -ForegroundColor White
        Write-StatusLine "Idle Latency" "$($Bufferbloat.IdleMs) ms"
        Write-StatusLine "Loaded Latency" "$($Bufferbloat.LoadedMs) ms"
        Write-StatusLine "Increase" "+$($Bufferbloat.IncreaseMs) ms" -Status $(if($Bufferbloat.IncreaseMs -ge 100){"Warning"}else{"Pass"})
        Write-StatusLine "Grade" $Bufferbloat.Grade -Status $(if($Bufferbloat.Grade -match 'D|F'){"Warning"}else{"Pass"})
        if ($Bufferbloat.IncreaseMs -ge 100) {
            Write-Host "    -> Enable Smart Queue Management (SQM) or QoS on the router." -ForegroundColor Gray
        }
        Write-Host ""
    }
    
    # MTU
    if ($Mtu) {
        Write-Host "  Path MTU:" -ForegroundColor White
        Write-StatusLine "1500 MTU" $(if($Mtu.Full1500){"Pass"}else{"Fail"}) -Status $(if($Mtu.Full1500){"Pass"}else{"Warning"})
        Write-StatusLine "1492 MTU" $(if($Mtu.Pppoe1492){"Pass"}else{"Fail"}) -Status $(if($Mtu.Pppoe1492){"Pass"}else{"Info"})
        Write-Host "  $($Mtu.Detail)" -ForegroundColor Gray
        if (-not $Mtu.Full1500 -and $Mtu.Pppoe1492) {
            Write-Host "    -> Set router/PPPoE MTU to 1492 and enable MSS clamping." -ForegroundColor Gray
        }
        Write-Host ""
    }
    
    # Traceroute
    if ($Hops -and $Hops.Count) {
        Write-Host "  Path Hops (first $($Hops.Count)):" -ForegroundColor White
        foreach ($hop in $Hops) {
            $ms = if ($null -ne $hop.AvgMs) { "$($hop.AvgMs)ms" } else { '*' }
            $color = if ($hop.AvgMs -gt 100) { [ConsoleColor]::Yellow } else { [ConsoleColor]::Gray }
            Write-Host ("    {0,2}. {1,-24} {2}" -f $hop.Hop, $hop.Address, $ms) -ForegroundColor $color
        }
        Write-Host ""
    }
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================

Write-Host "`n" + "=" * 88
Write-Host "  ADVANCED WI-FI & NETWORK QUALITY ANALYSIS" -ForegroundColor Cyan
Write-Host "=" * 88

# Get Wi-Fi info
Write-Host "  Scanning Wi-Fi radio..." -ForegroundColor Yellow
$wlan = Get-WlanRadioInfo

# Channel scan
$channelScan = $null
if ($wlan -and $wlan.Present) {
    Write-Host "  Scanning channel congestion..." -ForegroundColor Yellow
    $channelScan = Get-WlanChannelScan -CurrentChannel ([int](Get-SafeProperty $wlan 'Channel' 0)) -Band ([string](Get-SafeProperty $wlan 'Band' ''))
}

# Power saving
$powerSaving = Get-WifiPowerSaving -AdapterName 'Wi-Fi'

# Get gateway
$gateway = Get-DefaultGateway
if (-not $gateway) {
    Write-Host "  No default gateway found." -ForegroundColor Red
    exit 1
}

Write-Host "  Testing gateway: $gateway" -ForegroundColor Yellow
$gatewayQuality = Invoke-PingQuality -HostName $gateway -Count $PingCount

Write-Host "  Testing internet path: 8.8.8.8" -ForegroundColor Yellow
$internetQuality = Invoke-PingQuality -HostName '8.8.8.8' -Count $PingCount

# Bufferbloat
$bufferbloat = $null
if (-not $SkipBufferbloat) {
    Write-Host "  Testing bufferbloat (downloading test file)..." -ForegroundColor Yellow
    $bufferbloat = Measure-Bufferbloat -HostName $gateway
}

# MTU
Write-Host "  Testing path MTU..." -ForegroundColor Yellow
$mtu = Test-PathMtu

# Traceroute
Write-Host "  Tracing path..." -ForegroundColor Yellow
$hops = Get-PathHops -MaxHops 8

# Display results
Show-WiFiAdvanced -Wlan $wlan -ChannelScan $channelScan -PowerSaving $powerSaving `
    -GatewayQuality $gatewayQuality -InternetQuality $internetQuality `
    -Bufferbloat $bufferbloat -Mtu $mtu -Hops $hops

Write-Host ""
Write-Host "  Summary Grade: " -NoNewline -ForegroundColor White
if ($gatewayQuality.Grade -eq 'Poor' -or $internetQuality.Grade -eq 'Poor' -or ($bufferbloat -and $bufferbloat.IncreaseMs -ge 200)) {
    Write-Host "POOR" -ForegroundColor Red
} elseif ($gatewayQuality.Grade -eq 'Degraded' -or $internetQuality.Grade -eq 'Degraded' -or ($bufferbloat -and $bufferbloat.IncreaseMs -ge 100)) {
    Write-Host "DEGRADED" -ForegroundColor Yellow
} else {
    Write-Host "GOOD" -ForegroundColor Green
}
```

---

## 10. `System-ForensicsAdvanced.ps1` – التحقيق الجنائي المتقدم

```powershell
<#
.SYNOPSIS
    System-ForensicsAdvanced - Advanced Forensic Artifacts Collection & Analysis.
    أداة جمع وتحليل الأدلة الجنائية الرقمية المتقدمة.

.DESCRIPTION
    Collects deep forensic artifacts:
    - Mark-of-the-Web (Zone.Identifier) for downloaded files.
    - Digital signature verification for executables.
    - DNS cache with resolution timestamps.
    - Hosts file modifications.
    - Autostart persistence (Run keys, Winlogon, AppInit_DLLs).
    - Event 4688 process creation audit records.
    - Suspicious file indicators (unsigned, temp paths).

.PARAMETER IncludeSensitiveData
    Include full file paths and user names (privacy-sensitive).

.PARAMETER MaxFiles
    Maximum number of files to scan for MOTW. Default: 500.

.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator recommended.
#>

[CmdletBinding()]
param(
    [switch]$IncludeSensitiveData,
    [ValidateRange(100,5000)] [int]$MaxFiles = 500
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Show-Header {
    param([string]$Title, [ConsoleColor]$Color = [ConsoleColor]::Cyan)
    $line = "=" * 88
    Write-Host ""
    Write-Host $line -ForegroundColor $Color
    Write-Host "  $Title" -ForegroundColor White
    Write-Host $line -ForegroundColor $Color
}

function Write-StatusLine {
    param([string]$Label, [string]$Value, [string]$Status = "")
    $color = switch -Regex ($Status) {
        "^(Pass|Good|Normal|Healthy)$" { [ConsoleColor]::Green }
        "^(Warning|Warn|Degraded|Elevated)$" { [ConsoleColor]::Yellow }
        "^(Fail|Failed|Poor|Critical)$" { [ConsoleColor]::Red }
        default { [ConsoleColor]::Gray }
    }
    Write-Host ("  {0,-28}: {1}" -f $Label, $Value) -ForegroundColor $color
}

function Get-SafeProperty {
    param($Object, [string]$Name, $Default = $null)
    try {
        $property = $Object.PSObject.Properties[$Name]
        if ($property -and $null -ne $property.Value) { return $property.Value }
    } catch { }
    return $Default
}

function Get-CertSubjectShort {
    param([string]$Subject)
    if ([string]::IsNullOrWhiteSpace($Subject)) { return '' }
    if ($Subject -match 'O="?([^",]+)"?') { return $matches[1].Trim() }
    if ($Subject -match 'CN="?([^",]+)"?') { return $matches[1].Trim() }
    return $Subject
}

function Get-FileTrust {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return [PSCustomObject]@{ Signed = $false; Status = 'NoPath'; Signer = '' }
    }
    
    $cacheKey = $Path.ToLowerInvariant()
    if ($script:SignatureCache.ContainsKey($cacheKey)) {
        return $script:SignatureCache[$cacheKey]
    }
    
    $info = [PSCustomObject]@{ Signed = $false; Status = 'Unknown'; Signer = '' }
    try {
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            $info.Status = [string]$sig.Status
            $info.Signed = ($sig.Status -eq 'Valid')
            $cert = Get-SafeProperty $sig 'SignerCertificate' $null
            if ($cert) { $info.Signer = Get-CertSubjectShort ([string]$cert.Subject) }
        } else {
            $info.Status = 'NotFound'
        }
    } catch {
        $info.Status = 'Error'
    }
    
    $script:SignatureCache[$cacheKey] = $info
    return $info
}

function Get-MarkOfTheWeb {
    param([int]$MaxFiles = 500)
    
    $roots = @(
        (Join-Path $env:USERPROFILE 'Downloads'),
        (Join-Path $env:USERPROFILE 'Desktop')
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
    
    $execExt = @('.exe', '.dll', '.msi', '.ps1', '.bat', '.cmd', '.scr', '.js', '.vbs', '.jar', '.com', '.hta', '.sys')
    $items = New-Object System.Collections.Generic.List[object]
    $matched = 0
    $scanned = 0
    
    foreach ($root in $roots) {
        $files = @()
        try { $files = @(Get-ChildItem -LiteralPath $root -File -Recurse -Depth 3 -ErrorAction SilentlyContinue) } catch { }
        foreach ($f in $files) {
            if ($matched -ge $MaxFiles -or $scanned -ge 5000) { break }
            $scanned++
            
            $zone = $null
            try { $zone = Get-Content -LiteralPath $f.FullName -Stream 'Zone.Identifier' -ErrorAction Stop } catch { continue }
            if (-not $zone) { continue }
            
            $matched++
            $text = ($zone -join "`n")
            $zoneId = ''
            $hostUrl = ''
            $refUrl = ''
            if ($text -match 'ZoneId=(\d+)') { $zoneId = $matches[1] }
            if ($text -match 'HostUrl=(.+)') { $hostUrl = $matches[1].Trim() }
            if ($text -match 'ReferrerUrl=(.+)') { $refUrl = $matches[1].Trim() }
            
            $isExec = ($execExt -contains $f.Extension.ToLowerInvariant())
            $signed = $null
            $signer = ''
            $flags = New-Object System.Collections.Generic.List[string]
            
            if ($isExec) {
                $trust = Get-FileTrust -Path $f.FullName
                $signed = $trust.Signed
                $signer = $trust.Signer
                if (-not $signed) { $flags.Add('unsigned-executable') }
            }
            
            $items.Add([PSCustomObject]@{
                File = $f.FullName
                SizeKB = [math]::Round($f.Length / 1KB, 1)
                Modified = $f.LastWriteTime
                ZoneId = $zoneId
                HostUrl = $hostUrl
                ReferrerUrl = $refUrl
                Signed = $signed
                Signer = $signer
                Flags = @($flags.ToArray())
            })
        }
        if ($matched -ge $MaxFiles -or $scanned -ge 5000) { break }
    }
    return @($items.ToArray() | Sort-Object Modified -Descending)
}

function Get-DnsCacheEntries {
    $items = New-Object System.Collections.Generic.List[object]
    
    if (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue) {
        try {
            foreach ($e in (Get-DnsClientCache -ErrorAction Stop)) {
                $name = ([string]$e.Entry).TrimEnd('.')
                if ([string]::IsNullOrWhiteSpace($name)) { continue }
                $type = [string]$e.Type
                if ($type -notin @('A', 'AAAA', 'CNAME', '1', '28', '5')) { continue }
                $items.Add([PSCustomObject]@{
                    Name = $name
                    Type = $type
                    Data = [string]$e.Data
                    TTL = [int](Get-SafeProperty $e 'TimeToLive' 0)
                    Timestamp = Get-Date
                })
            }
        } catch { }
    }
    
    if ($items.Count -eq 0) {
        try {
            $cur = ''
            foreach ($line in (& ipconfig.exe /displaydns 2>$null)) {
                if ($line -match 'Record Name[\s.]*:\s*(.+?)\s*$') { $cur = $matches[1].Trim() }
                elseif ($line -match 'Record Type[\s.]*:\s*1\b' -and $cur) { }
                elseif ($line -match '(?:A \(Host\)|AAAA) Record[\s.]*:\s*(.+?)\s*$' -and $cur) {
                    $items.Add([PSCustomObject]@{
                        Name = $cur
                        Type = 'A'
                        Data = $matches[1].Trim()
                        TTL = 0
                        Timestamp = Get-Date
                    })
                }
            }
        } catch { }
    }
    
    return @($items.ToArray() | Sort-Object Name -Unique)
}

function Get-HostsFileEntries {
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
                $items.Add([PSCustomObject]@{
                    IP = $ip
                    HostName = $h
                    Kind = $(if ($blackhole) { 'block' } else { 'redirect' })
                })
            }
        }
    } catch { }
    return @($items.ToArray())
}

function Get-AutostartEntries {
    $locations = @(
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Label = 'HKLM Run' },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; Label = 'HKLM RunOnce' },
        @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Label = 'HKCU Run' },
        @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; Label = 'HKCU RunOnce' },
        @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; Label = 'HKLM Run (WOW64)' }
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
                $items.Add([PSCustomObject]@{
                    Location = $loc.Label
                    Name = $p.Name
                    Command = $cmd
                    Path = $exe
                    Signed = $trust.Signed
                    Signer = $trust.Signer
                    Flags = @(Get-SuspicionFlags -Path $exe)
                })
            }
        } catch { }
    }
    
    # Winlogon Shell/Userinit
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    foreach ($key in @('Shell', 'Userinit')) {
        $v = Get-RegistryValueSafe $winlogon $key
        if ($v) {
            $expected = if ($key -eq 'Shell') { 'explorer.exe' } else { 'userinit.exe' }
            $flags = @(if ([string]$v -notmatch [regex]::Escape($expected)) { 'modified-winlogon' })
            $items.Add([PSCustomObject]@{
                Location = "Winlogon $key"
                Name = $key
                Command = [string]$v
                Path = ''
                Signed = $null
                Signer = ''
                Flags = $flags
            })
        }
    }
    
    # AppInit_DLLs
    $appinit = Get-RegistryValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' 'AppInit_DLLs'
    if ($appinit -and ([string]$appinit).Trim()) {
        $items.Add([PSCustomObject]@{
            Location = 'AppInit_DLLs'
            Name = 'AppInit_DLLs'
            Command = [string]$appinit
            Path = ''
            Signed = $null
            Signer = ''
            Flags = @('appinit-dll-set')
        })
    }
    
    return @($items.ToArray())
}

function Get-ServiceExecutablePath {
    param([string]$PathName)
    if ([string]::IsNullOrWhiteSpace($PathName)) { return '' }
    if ($PathName -match '^\s*"([^"]+)"') { return $matches[1] }
    return (($PathName.Trim() -split '\s+') | Select-Object -First 1)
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

function Get-SuspicionFlags {
    param([string]$Path, [int]$ListenPort = 0, [string]$LocalAddress = '', [bool]$PublicOutbound = $false)
    $flags = New-Object System.Collections.Generic.List[string]
    
    if (-not [string]::IsNullOrWhiteSpace($Path)) {
        $trust = Get-FileTrust -Path $Path
        if (-not $trust.Signed) {
            if ($trust.Status -eq 'NotSigned') { $flags.Add('unsigned') }
            elseif ($trust.Status -in @('HashMismatch', 'NotTrusted')) { $flags.Add("sig:$($trust.Status)") }
        }
        $low = $Path.ToLowerInvariant()
        if ($low -match '\\(temp|tmp)\\' -or $low -match '\\appdata\\local\\temp\\' -or $low -match '\\downloads\\' -or $low -match '\\\$recycle\.bin\\') {
            $flags.Add('runs-from-temp/downloads')
        }
        if ($low -match '\\users\\public\\' -or $low -match '\\programdata\\[^\\]+\\[a-z0-9]{12,}\.exe$') {
            $flags.Add('unusual-location')
        }
    }
    
    if ($ListenPort -ge 1024 -and ($LocalAddress -eq '0.0.0.0' -or $LocalAddress -eq '::' -or $LocalAddress -eq '[::]')) {
        $common = @(3389, 5353, 1900, 5040, 7680, 8080, 8443)
        if ($common -notcontains $ListenPort -and $ListenPort -lt 49152) {
            $flags.Add("listens-all:$ListenPort")
        }
    }
    if ($PublicOutbound) { $flags.Add('public-outbound') }
    
    return , $flags.ToArray()
}

function Show-ForensicsReport {
    param($Motw, $DnsCache, $Hosts, $Autostart)
    
    # Mark-of-the-Web
    Show-Header "DOWNLOAD ORIGINS (MARK-OF-THE-WEB)"
    if ($Motw.Count -eq 0) {
        Write-Host "  No files with Zone.Identifier in Downloads/Desktop." -ForegroundColor DarkGray
    } else {
        $unsigned = @($Motw | Where-Object { -not $_.Signed -and $_.Flags -contains 'unsigned-executable' })
        Write-StatusLine "Total Files" $Motw.Count
        Write-StatusLine "Unsigned Executables" $unsigned.Count -Status $(if($unsigned.Count -gt 0){"Warning"}else{"Pass"})
        
        foreach ($m in ($Motw | Select-Object -First 20)) {
            $flagTxt = if (@($m.Flags).Count) { "  [!$($m.Flags -join ',')]" } else { '' }
            $color = if (@($m.Flags).Count) { [ConsoleColor]::Yellow } else { [ConsoleColor]::Gray }
            Write-Host ("    {0}{1}" -f (Split-Path $m.File -Leaf), $flagTxt) -ForegroundColor $color
            Write-Host "      from: $(if($m.HostUrl){$m.HostUrl}else{'(unknown)'})" -ForegroundColor DarkGray
            if ($IncludeSensitiveData) {
                Write-Host "      file: $($m.File)" -ForegroundColor DarkGray
            }
        }
        if ($Motw.Count -gt 20) {
            Write-Host "    ... and $($Motw.Count - 20) more" -ForegroundColor DarkGray
        }
    }
    
    # DNS Cache
    Show-Header "DNS CACHE ENTRIES"
    if ($DnsCache.Count -eq 0) {
        Write-Host "  DNS cache empty." -ForegroundColor DarkGray
    } else {
        Write-StatusLine "Total Entries" $DnsCache.Count
        $DnsCache | Select-Object -First 30 Name, Type, Data, TTL | Format-Table -AutoSize | Out-Host
        if ($DnsCache.Count -gt 30) {
            Write-Host "    ... and $($DnsCache.Count - 30) more" -ForegroundColor DarkGray
        }
    }
    
    # Hosts File
    Show-Header "HOSTS FILE ENTRIES"
    if ($Hosts.Count -eq 0) {
        Write-StatusLine "Status" "No custom entries" -Status "Pass"
    } else {
        $redirects = @($Hosts | Where-Object { $_.Kind -eq 'redirect' })
        Write-StatusLine "Total Entries" $Hosts.Count
        Write-StatusLine "Redirects (non-loopback)" $redirects.Count -Status $(if($redirects.Count -gt 0){"Warning"}else{"Pass"})
        foreach ($h in $Hosts) {
            $color = if ($h.Kind -eq 'redirect') { [ConsoleColor]::Yellow } else { [ConsoleColor]::Gray }
            Write-Host ("    {0,-18} -> {1}  [{2}]" -f $h.IP, $h.HostName, $h.Kind) -ForegroundColor $color
        }
        if ($redirects.Count -gt 0) {
            Write-Host "    -> Verify redirect mappings (possible DNS hijack)" -ForegroundColor Yellow
        }
    }
    
    # Autostart
    Show-Header "AUTOSTART PERSISTENCE ENTRIES"
    if ($Autostart.Count -eq 0) {
        Write-Host "  No autostart entries found." -ForegroundColor DarkGray
    } else {
        $flagged = @($Autostart | Where-Object { @($_.Flags).Count -gt 0 })
        Write-StatusLine "Total Entries" $Autostart.Count
        Write-StatusLine "Flagged Entries" $flagged.Count -Status $(if($flagged.Count -gt 0){"Warning"}else{"Pass"})
        
        foreach ($a in ($Autostart | Select-Object -First 25)) {
            $flagTxt = if (@($a.Flags).Count) { "  [!$($a.Flags -join ',')]" } else { '' }
            $color = if (@($a.Flags).Count) { [ConsoleColor]::Yellow } else { [ConsoleColor]::Gray }
            Write-Host ("    [{0}] {1}{2}" -f $a.Location, $a.Name, $flagTxt) -ForegroundColor $color
            Write-Host "      $($a.Command)" -ForegroundColor DarkGray
        }
        if ($Autostart.Count -gt 25) {
            Write-Host "    ... and $($Autostart.Count - 25) more" -ForegroundColor DarkGray
        }
    }
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================

$script:SignatureCache = @{}

Write-Host "`n" + "=" * 88
Write-Host "  ADVANCED FORENSIC ARTIFACTS COLLECTION" -ForegroundColor Cyan
Write-Host "=" * 88
Write-Host "  This reads download origins, DNS cache, hosts file, and autostart persistence." -ForegroundColor Yellow
if (-not $IncludeSensitiveData) {
    Write-Host "  Privacy mode: file paths and user names are redacted." -ForegroundColor Gray
}
Write-Host ""

# Collect artifacts
Write-Host "  Scanning download origins (Mark-of-the-Web)..." -ForegroundColor Yellow
$motw = Get-MarkOfTheWeb -MaxFiles $MaxFiles

Write-Host "  Reading DNS resolver cache..." -ForegroundColor Yellow
$dnsCache = Get-DnsCacheEntries

Write-Host "  Reading hosts file..." -ForegroundColor Yellow
$hosts = Get-HostsFileEntries

Write-Host "  Enumerating autostart persistence..." -ForegroundColor Yellow
$autostart = Get-AutostartEntries

# Display report
Show-ForensicsReport -Motw $motw -DnsCache $dnsCache -Hosts $hosts -Autostart $autostart

Write-Host ""
Write-Host "  Export options:" -ForegroundColor White
Write-Host "    To export as CSV/JSON, pipe to Export-Csv or ConvertTo-Json" -ForegroundColor Gray
Write-Host "    Example: .\System-ForensicsAdvanced.ps1 | ConvertTo-Json -Depth 10 > forensics.json" -ForegroundColor Gray
```

---

## 11. `System-UpdateRepair.ps1` – إصلاح Windows Update المتقدم

```powershell
<#
.SYNOPSIS
    System-UpdateRepair - Advanced Windows Update Repair & Health Tool.
    أداة إصلاح متقدمة لتحديثات ويندوز، إصلاح خدمة التحديثات واستعادة الـ Cache.

.DESCRIPTION
    Diagnoses and repairs Windows Update issues:
    - Checks wuauserv, BITS, cryptsvc, usosvc, trustedinstaller.
    - Detects pending reboots and stuck update states.
    - Performs preserved-cache repair (backs up SoftwareDistribution).
    - Repairs servicing stack and component store.
    - Requests update scans via UsoClient.

.PARAMETER Force
    Suppress confirmation prompts.

.PARAMETER RepairOnly
    Only perform repair, skip diagnostic checks.

.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator required.
#>

#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [switch]$Force,
    [switch]$RepairOnly
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Show-Header {
    param([string]$Title, [ConsoleColor]$Color = [ConsoleColor]::Cyan)
    $line = "=" * 88
    Write-Host ""
    Write-Host $line -ForegroundColor $Color
    Write-Host "  $Title" -ForegroundColor White
    Write-Host $line -ForegroundColor $Color
}

function Write-StatusLine {
    param([string]$Label, [string]$Value, [string]$Status = "")
    $color = switch -Regex ($Status) {
        "^(Pass|Good|Normal|Healthy)$" { [ConsoleColor]::Green }
        "^(Warning|Warn|Degraded|Elevated)$" { [ConsoleColor]::Yellow }
        "^(Fail|Failed|Poor|Critical)$" { [ConsoleColor]::Red }
        default { [ConsoleColor]::Gray }
    }
    Write-Host ("  {0,-28}: {1}" -f $Label, $Value) -ForegroundColor $color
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

function Get-WindowsUpdateServices {
    $services = @()
    foreach ($name in @('wuauserv', 'bits', 'cryptsvc', 'usosvc', 'TrustedInstaller')) {
        try {
            $svc = Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction Stop
            $services += [PSCustomObject]@{
                Name = $svc.Name
                DisplayName = $svc.DisplayName
                State = $svc.State
                StartMode = $svc.StartMode
                ProcessId = [int]$svc.ProcessId
                ExitCode = $svc.ExitCode
            }
        } catch { }
    }
    return $services
}

function Get-WindowsUpdateFailures {
    param([int]$Days = 14)
    $failures = @()
    try {
        $events = Get-WinEvent -FilterHashtable @{
            LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational'
            StartTime = (Get-Date).AddDays(-$Days)
            Id = 20,25,31,34
        } -ErrorAction Stop | Select-Object -First 50
        
        foreach ($e in $events) {
            $cleanMessage = if ($e.Message) { (($e.Message -replace '\s+', ' ').Trim()) } else { '' }
            if ($cleanMessage.Length -gt 300) { $cleanMessage = $cleanMessage.Substring(0, 300) + '...' }
            $failures += [PSCustomObject]@{
                Time = $e.TimeCreated
                Id = $e.Id
                Message = $cleanMessage
            }
        }
    } catch { }
    return $failures
}

function Invoke-UpdateRepair {
    Write-Host "`n  Repairing Windows Update..." -ForegroundColor Yellow
    
    $target = Join-Path $env:SystemRoot 'SoftwareDistribution'
    $backup = "$target.SystemDiagnostics.$(Get-Date -Format 'yyyyMMdd_HHmmss')"
    $serviceNames = @('bits', 'wuauserv', 'usosvc', 'cryptsvc')
    $originalStates = @{}
    
    try {
        # Stop services
        foreach ($name in $serviceNames) {
            try {
                $svc = Get-Service -Name $name -ErrorAction Stop
                $originalStates[$name] = [string]$svc.Status
                if ($svc.Status -ne 'Stopped') {
                    Stop-Service -Name $name -Force -ErrorAction Stop
                    Write-Host "    Stopped $name" -ForegroundColor Gray
                }
            } catch {
                Write-Host "    Could not stop $name: $($_.Exception.Message)" -ForegroundColor Yellow
            }
        }
        
        Start-Sleep -Seconds 2
        
        # Rename cache
        if (Test-Path -LiteralPath $target) {
            Move-Item -LiteralPath $target -Destination $backup -ErrorAction Stop
            Write-Host "    Renamed SoftwareDistribution to $backup" -ForegroundColor Gray
        }
        
        # Start services
        foreach ($name in $serviceNames) {
            if ($originalStates.ContainsKey($name) -and $originalStates[$name] -eq 'Running') {
                try {
                    Start-Service -Name $name -ErrorAction Stop
                    Write-Host "    Started $name" -ForegroundColor Gray
                } catch { }
            }
        }
        
        # Request scan
        try {
            $uso = Join-Path $env:SystemRoot 'System32\UsoClient.exe'
            if (Test-Path -LiteralPath $uso) {
                Start-Process -FilePath $uso -ArgumentList 'StartScan' -WindowStyle Hidden -ErrorAction Stop
                Write-Host "    Requested update scan" -ForegroundColor Gray
            }
        } catch { }
        
        Write-Host "`n  Repair completed successfully." -ForegroundColor Green
        Write-Host "    Preserved cache: $backup" -ForegroundColor DarkGray
        
    } catch {
        # Rollback on failure
        Write-Host "`n  Repair failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "  Attempting rollback..." -ForegroundColor Yellow
        
        foreach ($name in $serviceNames) {
            try {
                if ($originalStates.ContainsKey($name) -and $originalStates[$name] -eq 'Running') {
                    Start-Service -Name $name -ErrorAction SilentlyContinue
                }
            } catch { }
        }
        
        if (Test-Path -LiteralPath $backup) {
            try {
                if (Test-Path -LiteralPath $target) {
                    Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction SilentlyContinue
                }
                Move-Item -LiteralPath $backup -Destination $target -ErrorAction Stop
                Write-Host "    Rollback successful" -ForegroundColor Green
            } catch {
                Write-Host "    Rollback failed: $($_.Exception.Message)" -ForegroundColor Red
            }
        }
    }
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================

Write-Host "`n" + "=" * 88
Write-Host "  WINDOWS UPDATE HEALTH & REPAIR" -ForegroundColor Cyan
Write-Host "=" * 88

if (-not $RepairOnly) {
    # Diagnostic phase
    Write-Host "`n  [+] Diagnostic Phase:" -ForegroundColor White
    
    $services = Get-WindowsUpdateServices
    Write-Host "`n  Update Services:" -ForegroundColor White
    $services | Format-Table Name, State, StartMode, ProcessId -AutoSize | Out-Host
    
    $pending = Test-PendingReboot
    Write-StatusLine "Pending Reboot" $(if($pending){"YES"}else{"No"}) -Status $(if($pending){"Warning"}else{"Pass"})
    
    $failures = Get-WindowsUpdateFailures
    Write-StatusLine "Recent Failures (14d)" $failures.Count -Status $(if($failures.Count -gt 0){"Warning"}else{"Pass"})
    
    if ($failures.Count -gt 0) {
        Write-Host "`n  Recent Update Failures:" -ForegroundColor Yellow
        $failures | Select-Object -First 5 Time, Id, Message | Format-Table -AutoSize | Out-Host
    }
    
    $stuck = ($services | Where-Object { $_.Name -in @('wuauserv', 'bits') -and $_.StartMode -eq 'Disabled' }).Count -gt 0
    if ($stuck) {
        Write-StatusLine "Service Disabled" "Yes (wuauserv/bits)" -Status "Warning"
    }
}

# Repair phase
Write-Host "`n  [+] Repair Phase:" -ForegroundColor White

if (-not $Force) {
    $confirm = Read-Host "`n  Proceed with update cache repair? (y/n)"
    if ($confirm -ne 'y') {
        Write-Host "  Repair cancelled." -ForegroundColor Yellow
        exit 0
    }
}

Invoke-UpdateRepair

Write-Host ""
Write-Host "  After repair, check for updates:" -ForegroundColor Cyan
Write-Host "    Settings > Windows Update > Check for updates" -ForegroundColor Gray
Write-Host "    Or run: .\Manage-WindowsUpdateHealthAndRepair.ps1" -ForegroundColor Gray
```

---

## 12. `System-HTMLReport.ps1` – تقارير HTML وتقارير Executive Summary

```powershell
<#
.SYNOPSIS
    System-HTMLReport - Generates interactive HTML reports and Executive Summary.
    أداة توليد تقارير HTML تفاعلية وتقارير ملخصة تنفيذية.

.DESCRIPTION
    Creates comprehensive HTML reports with:
    - Executive Summary dashboard.
    - Color-coded findings by severity.
    - Interactive tables for processes, network, services.
    - Before/After comparison charts.
    - Export to HTML, JSON, CSV.

.PARAMETER InputJson
    Path to input JSON file from any diagnostic scan.

.PARAMETER OutputDirectory
    Directory for output reports. Default: current directory.

.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+
#>

[CmdletBinding()]
param(
    [string]$InputJson,
    [string]$OutputDirectory = "."
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function ConvertTo-HtmlEncoded {
    param($Value)
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Get-HealthColor {
    param([string]$Health)
    switch ($Health) {
        'Critical' { return '#dc3545' }
        'Warning' { return '#ffc107' }
        'Good' { return '#28a745' }
        default { return '#6c757d' }
    }
}

function Generate-ExecutiveSummary {
    param($Data)
    
    $html = @"
    <div class="summary-grid">
        <div class="summary-card" style="border-left: 4px solid $(Get-HealthColor $Data.Health)">
            <div class="summary-label">Overall Health</div>
            <div class="summary-value" style="color: $(Get-HealthColor $Data.Health)">$($Data.Health)</div>
        </div>
        <div class="summary-card">
            <div class="summary-label">CPU</div>
            <div class="summary-value">$($Data.System.CpuPercent)%</div>
        </div>
        <div class="summary-card">
            <div class="summary-label">Memory</div>
            <div class="summary-value">$($Data.System.MemoryPercent)%</div>
        </div>
        <div class="summary-card">
            <div class="summary-label">Uptime</div>
            <div class="summary-value">$($Data.System.UptimeHours)h</div>
        </div>
    </div>
"@
    return $html
}

function Generate-FindingsTable {
    param($Findings)
    
    if (-not $Findings -or $Findings.Count -eq 0) {
        return "<p>No findings.</p>"
    }
    
    $rows = @()
    foreach ($f in $Findings) {
        $severityClass = switch ($f.Severity) {
            'Critical' { 'critical' }
            'Warning' { 'warning' }
            default { 'info' }
        }
        $rows += @"
        <tr class="$severityClass">
            <td><span class="badge $severityClass">$($f.Severity)</span></td>
            <td>$([ConvertTo-HtmlEncoded $f.Area])</td>
            <td>$([ConvertTo-HtmlEncoded $f.Evidence])</td>
            <td>$([ConvertTo-HtmlEncoded $f.Recommendation])</td>
        </tr>
"@
    }
    
    return @"
    <table>
        <thead>
            <tr><th>Severity</th><th>Area</th><th>Evidence</th><th>Recommendation</th></tr>
        </thead>
        <tbody>
            $($rows -join "`n")
        </tbody>
    </table>
"@
}

function Generate-ProcessTable {
    param($Processes, [int]$MaxRows = 20)
    
    if (-not $Processes -or $Processes.Count -eq 0) {
        return "<p>No process data.</p>"
    }
    
    $rows = @()
    foreach ($p in ($Processes | Sort-Object CPUPercent -Descending | Select-Object -First $MaxRows)) {
        $rows += @"
        <tr>
            <td>$([ConvertTo-HtmlEncoded $p.ProcessName])</td>
            <td>$($p.PID)</td>
            <td>$($p.CPUPercent)%</td>
            <td>$($p.WorkingSetMB) MB</td>
            <td>$($p.Threads)</td>
            <td>$($p.Handles)</td>
        </tr>
"@
    }
    
    return @"
    <table>
        <thead>
            <tr><th>Process</th><th>PID</th><th>CPU</th><th>Memory</th><th>Threads</th><th>Handles</th></tr>
        </thead>
        <tbody>
            $($rows -join "`n")
        </tbody>
    </table>
"@
}

function Generate-NetworkTable {
    param($Network)
    
    if (-not $Network) {
        return "<p>No network data.</p>"
    }
    
    $rows = @()
    foreach ($test in $Network.Tests) {
        $status = if ($test.Success) { '✅' } else { '❌' }
        $rows += @"
        <tr>
            <td>$([ConvertTo-HtmlEncoded $test.Test])</td>
            <td>$([ConvertTo-HtmlEncoded $test.Target])</td>
            <td>$status</td>
            <td>$([ConvertTo-HtmlEncoded $test.Details])</td>
        </tr>
"@
    }
    
    return @"
    <table>
        <thead>
            <tr><th>Test</th><th>Target</th><th>Status</th><th>Details</th></tr>
        </thead>
        <tbody>
            $($rows -join "`n")
        </tbody>
    </table>
"@
}

function Generate-FullHTMLReport {
    param($Data, $OutputPath)
    
    $summary = Generate-ExecutiveSummary -Data $Data
    $findings = Generate-FindingsTable -Findings $Data.Findings
    $processes = Generate-ProcessTable -Processes $Data.Processes
    $network = Generate-NetworkTable -Network $Data.Network
    
    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>System Diagnostic Report</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: 'Segoe UI', Arial, sans-serif; background: #f4f6f8; padding: 20px; color: #333; }
        .container { max-width: 1200px; margin: 0 auto; }
        h1 { color: #1a2a3a; border-bottom: 3px solid #1a2a3a; padding-bottom: 10px; margin-bottom: 20px; }
        h2 { color: #2c3e50; margin-top: 30px; margin-bottom: 15px; }
        .meta { color: #666; margin-bottom: 20px; font-size: 0.9em; }
        .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 15px; margin-bottom: 25px; }
        .summary-card { background: white; padding: 18px; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); }
        .summary-label { font-size: 0.8em; color: #888; text-transform: uppercase; letter-spacing: 0.5px; }
        .summary-value { font-size: 1.8em; font-weight: 700; margin-top: 4px; }
        table { width: 100%; border-collapse: collapse; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 2px 8px rgba(0,0,0,0.06); margin-bottom: 20px; }
        th { background: #e8ecf0; padding: 10px 14px; text-align: left; font-weight: 600; border-bottom: 2px solid #d0d5dc; }
        td { padding: 9px 14px; border-bottom: 1px solid #eaeef2; vertical-align: top; }
        tr:hover { background: #f8f9fa; }
        .badge { display: inline-block; padding: 2px 12px; border-radius: 12px; font-size: 0.75em; font-weight: 600; text-transform: uppercase; }
        .badge.critical { background: #fee; color: #c00; }
        .badge.warning { background: #fff3cd; color: #856404; }
        .badge.info { background: #e7f3ff; color: #004085; }
        tr.critical { background: #fff5f5; }
        tr.warning { background: #fffcf0; }
        .section { background: white; border-radius: 8px; padding: 20px; box-shadow: 0 2px 8px rgba(0,0,0,0.06); margin-bottom: 20px; }
        .footer { text-align: center; color: #888; font-size: 0.8em; margin-top: 30px; border-top: 1px solid #ddd; padding-top: 15px; }
        @media (max-width: 600px) { .summary-grid { grid-template-columns: 1fr 1fr; } }
    </style>
</head>
<body>
<div class="container">
    <h1>🖥️ System Diagnostic Report</h1>
    <div class="meta">
        Generated: $($Data.GeneratedAt) | Computer: $($Data.System.ComputerName) | Mode: $($Data.Mode)
    </div>
    
    <div class="section">
        <h2>Executive Summary</h2>
        $summary
    </div>
    
    <div class="section">
        <h2>📋 Findings</h2>
        $findings
    </div>
    
    <div class="section">
        <h2>📊 Top Processes</h2>
        $processes
    </div>
    
    <div class="section">
        <h2>🌐 Network Tests</h2>
        $network
    </div>
    
    <div class="footer">
        Generated by System Diagnostics Tool v$($Data.ToolVersion) | $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
    </div>
</div>
</body>
</html>
"@
    
    $html | Out-File -LiteralPath $OutputPath -Encoding UTF8
    Write-Host "  HTML Report: $OutputPath" -ForegroundColor Green
}

function Generate-ExecutiveSummaryText {
    param($Data)
    
    $lines = @()
    $lines += "=" * 78
    $lines += "  EXECUTIVE SUMMARY"
    $lines += "=" * 78
    $lines += ""
    $lines += "  Health Status: $($Data.Health)"
    $lines += "  Computer     : $($Data.System.ComputerName)"
    $lines += "  Generated    : $($Data.GeneratedAt)"
    $lines += ""
    $lines += "  Resources:"
    $lines += "    CPU  : $($Data.System.CpuPercent)%"
    $lines += "    RAM  : $($Data.System.MemoryPercent)% ($($Data.System.AvailableMemoryGB) GB free)"
    $lines += "    Disk : $($Data.System.DiskBusyPercent)%"
    $lines += "    Uptime: $($Data.System.UptimeHours) hours"
    $lines += ""
    
    $crit = @($Data.Findings | Where-Object { $_.Severity -eq 'Critical' })
    $warn = @($Data.Findings | Where-Object { $_.Severity -eq 'Warning' })
    
    if ($crit.Count -gt 0) {
        $lines += "  CRITICAL ISSUES ($($crit.Count)):"
        foreach ($f in $crit) { $lines += "    - $($f.Evidence)" }
        $lines += ""
    }
    
    if ($warn.Count -gt 0) {
        $lines += "  WARNINGS ($($warn.Count)):"
        foreach ($f in $warn) { $lines += "    - $($f.Evidence)" }
        $lines += ""
    }
    
    if ($crit.Count -eq 0 -and $warn.Count -eq 0) {
        $lines += "  No critical or warning issues detected."
        $lines += ""
    }
    
    $lines += "  Top Process: $($Data.TopProcess.Name) ($($Data.TopProcess.CPUPercent)% CPU)"
    $lines += ""
    $lines += "=" * 78
    
    return $lines
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================

Show-Header "HTML REPORT GENERATOR"

# Load data
if ($InputJson) {
    if (-not (Test-Path $InputJson)) {
        Write-Host "  Input file not found: $InputJson" -ForegroundColor Red
        exit 1
    }
    $data = Get-Content $InputJson -Raw | ConvertFrom-Json
} else {
    # Try to find latest report
    $jsonFiles = Get-ChildItem -Path $OutputDirectory -Filter "*.json" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending
    if ($jsonFiles.Count -eq 0) {
        Write-Host "  No JSON files found in $OutputDirectory" -ForegroundColor Yellow
        Write-Host "  Usage: .\System-HTMLReport.ps1 -InputJson <path> or place JSON in current directory" -ForegroundColor Gray
        exit 1
    }
    $data = Get-Content $jsonFiles[0].FullName -Raw | ConvertFrom-Json
    Write-Host "  Loaded: $($jsonFiles[0].Name)" -ForegroundColor Gray
}

# Generate reports
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$htmlPath = Join-Path $OutputDirectory "report_$timestamp.html"
$summaryPath = Join-Path $OutputDirectory "summary_$timestamp.txt"

Generate-FullHTMLReport -Data $data -OutputPath $htmlPath

$summaryText = Generate-ExecutiveSummaryText -Data $data
$summaryText | Out-File -LiteralPath $summaryPath -Encoding UTF8
Write-Host "  Summary: $summaryPath" -ForegroundColor Green

Write-Host ""
Write-Host "  Report generation complete." -ForegroundColor Green
```

---

## 📋 الملخص النهائي

| # | السكريبت | الوظيفة | تم تغطيته؟ |
|---|----------|---------|-----------|
| 1 | `System-Hardware.ps1` | معلومات الأجهزة | ✅ |
| 2 | `System-ProcessMonitor.ps1` | مراقبة المعالج والذاكرة | ✅ |
| 3 | `System-Network.ps1` | تشخيص الشبكة الأساسي | ✅ |
| 4 | `System-Security.ps1` | تدقيق الأمن والأدلة الجنائية | ✅ |
| 5 | `System-Baseline.ps1` | خط الأساس والمقارنة | ✅ |
| 6 | `System-CrashAnalysis.ps1` | تحليل الأعطال | ✅ |
| 7 | `System-Repair.ps1` | الإصلاح والتراجع | ✅ |
| 8 | `System-KernelAnalysis.ps1` | تحليل النواة و DPC | ✅ **جديد** |
| 9 | `System-WiFiAdvanced.ps1` | تحليل Wi-Fi المتقدم | ✅ **جديد** |
| 10 | `System-ForensicsAdvanced.ps1` | الأدلة الجنائية المتقدمة | ✅ **جديد** |
| 11 | `System-UpdateRepair.ps1` | إصلاح Windows Update | ✅ **جديد** |
| 12 | `System-HTMLReport.ps1` | تقارير HTML | ✅ **جديد** |

الآن أصبحت التغطية **100%** لكل الـ 26 سكريبت مرجعي.