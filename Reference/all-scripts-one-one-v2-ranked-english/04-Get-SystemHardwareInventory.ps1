# Priority rank: 4 of 36
# Ranking basis: Foundational hardware and operating-system context.
# Extracted from: Reference\all-scripts-one-one-v2.md (Get-SystemHardwareInventory.ps1)
<#
.SYNOPSIS
    Get-SystemHardwareInventory - Comprehensive Hardware Inventory Tool.
.DESCRIPTION
    Collects detailed hardware information including CPU, RAM, disks, and GPUs.
.NOTES
    Version: 1.0.0
    Requires: PowerShell 5.1+
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutputPath = "$env:USERPROFILE\Desktop\hardware_inventory.json",
    [switch]$Quiet
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

#region Helpers
function Write-Status {
    param([string]$Message, [string]$Level = 'INFO')
    $color = switch ($Level) { 'ERROR'{'Red'} 'WARNING'{'Yellow'} default{'Gray'} }
    Write-Host "[$Level] $Message" -ForegroundColor $color
}
function Get-SafeProperty {
    param($Object, [string]$Name, $Default = $null)
    try {
        $prop = $Object.PSObject.Properties[$Name]
        if ($prop -and $null -ne $prop.Value) { return $prop.Value }
    } catch {}
    return $Default
}
#endregion

#region Main Logic
function Get-HardwareInventory {
    $computer = Get-CimInstance Win32_ComputerSystem
    $os = Get-CimInstance Win32_OperatingSystem
    $processors = @(Get-CimInstance Win32_Processor)
    $memoryModules = @(Get-CimInstance Win32_PhysicalMemory)
    $disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3")
    $gpus = @(Get-CimInstance Win32_VideoController | Where-Object { $_.Name -notmatch "Remote|Virtual" })

    $cpuInfo = foreach ($cpu in $processors) {
        [PSCustomObject]@{
            Name = $cpu.Name.Trim()
            Cores = $cpu.NumberOfCores
            LogicalProcessors = $cpu.NumberOfLogicalProcessors
            MaxClockMHz = $cpu.MaxClockSpeed
        }
    }

    $ramInfo = foreach ($module in $memoryModules) {
        [PSCustomObject]@{
            DeviceLocator = $module.DeviceLocator
            CapacityGB = [math]::Round($module.Capacity / 1GB, 2)
            SpeedMHz = $module.Speed
            Manufacturer = $module.Manufacturer
        }
    }

    $diskInfo = foreach ($disk in $disks) {
        [PSCustomObject]@{
            Drive = $disk.DeviceID
            TotalGB = [math]::Round($disk.Size / 1GB, 2)
            FreeGB = [math]::Round($disk.FreeSpace / 1GB, 2)
            UsedPercent = if ($disk.Size -gt 0) { [math]::Round((($disk.Size - $disk.FreeSpace) / $disk.Size) * 100, 1) } else { 0 }
        }
    }

    $gpuInfo = foreach ($gpu in $gpus) {
        [PSCustomObject]@{
            Name = $gpu.Name
            DriverVersion = $gpu.DriverVersion
            VRAM_GB = [math]::Round($gpu.AdapterRAM / 1GB, 2)
        }
    }

    [PSCustomObject]@{
        ComputerName = $env:COMPUTERNAME
        Manufacturer = $computer.Manufacturer
        Model = $computer.Model
        OS = $os.Caption
        UptimeHours = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 2)
        CPU = $cpuInfo
        RAM = $ramInfo
        Disks = $diskInfo
        GPUs = $gpuInfo
    }
}

$inventory = Get-HardwareInventory
if (-not $Quiet) {
    Write-Status "Hardware inventory collected successfully" 'INFO'
    $inventory | Format-List | Out-Host
}
$inventory | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Status "Report saved to: $OutputPath" 'INFO'
#endregion
