# Priority rank: 2 of 12
# Ranking basis: Foundational inventory used to establish host context.
# Extracted from: Reference\all-scripts-one-one.md (System-Hardware.ps1)
#requires -Version 5.1
<#
.SYNOPSIS
    Hardware Inventory Script - collects and displays detailed hardware information.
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
