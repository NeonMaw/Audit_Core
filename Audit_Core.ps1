<#
.SYNOPSIS
    Audit_Core - High-Performance Hardware & System Topology Auditor
.DESCRIPTION
    Evaluates core system metrics for hardware optimization, compute infrastructure,
    and kernel tuning. Executes all six hardware telemetry probes concurrently via a
    bounded .NET RunspacePool using projected CIM queries, WQL filter pushdown,
    direct MSFT_PhysicalDisk storage enumeration, and registry-backed power scheme
    detection. Supports interactive console rendering, structured JSON output,
    and pipeline-friendly PSCustomObject export.
.PARAMETER AsJson
    Outputs the audit results as a formatted JSON document.
.PARAMETER PassThru
    Returns the audit telemetry as a PSCustomObject for downstream PowerShell pipelines.
.PARAMETER LogPath
    Appends the audit results to the specified log file path.
.EXAMPLE
    .\Audit_Core.ps1
.EXAMPLE
    .\Audit_Core.ps1 -AsJson
.EXAMPLE
    $audit = .\Audit_Core.ps1 -PassThru
#>
[CmdletBinding()]
param(
    [switch]$AsJson,
    [switch]$PassThru,
    [string]$LogPath
)

$ErrorActionPreference = 'SilentlyContinue'

# --- Probe Definitions (Executed Concurrently via Bounded RunspacePool) ---
$probeScripts = [ordered]@{
    PowerPlan = {
        $ErrorActionPreference = 'SilentlyContinue'
        $knownSchemes = @{
            '381b4222-f694-41f0-9685-ff5bb260df2e' = 'Balanced'
            '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c' = 'High performance'
            'a1841308-3541-4fab-bc81-f71556f20b4a' = 'Power saver'
            'e9a42b02-d5df-448d-aa00-03f14749eb61' = 'Ultimate Performance'
        }
        $powerName = $null
        try {
            $activeGuid = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings' -Name 'ActivePowerScheme' -ErrorAction SilentlyContinue).ActivePowerScheme
            if (-not $activeGuid) {
                $activeGuid = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes' -Name 'ActivePowerScheme' -ErrorAction SilentlyContinue).ActivePowerScheme
            }
            if ($activeGuid) {
                $normGuid = ($activeGuid.ToString().Trim() -replace '^\{|\}$', '').ToLowerInvariant()
                if ($knownSchemes.ContainsKey($normGuid)) {
                    $powerName = $knownSchemes[$normGuid]
                } else {
                    $schemeKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes\$normGuid"
                    $friendly = (Get-ItemProperty -Path $schemeKey -Name 'FriendlyName' -ErrorAction SilentlyContinue).FriendlyName
                    if ($friendly) {
                        if ($friendly.StartsWith('@')) {
                            $parts = $friendly.Split(',', 2)
                            if ($parts.Length -eq 2 -and -not [string]::IsNullOrWhiteSpace($parts[1])) {
                                $powerName = $parts[1].Trim()
                            }
                        } else {
                            $powerName = $friendly.Trim()
                        }
                    }
                }
            }
            if (-not $powerName) {
                $cimPlan = Get-CimInstance -Namespace 'root\cimv2\power' -ClassName 'Win32_PowerPlan' -Property 'ElementName' -Filter 'IsActive = TRUE' -ErrorAction Stop | Select-Object -First 1
                if ($cimPlan -and $cimPlan.ElementName) {
                    $powerName = $cimPlan.ElementName
                } else {
                    $powerName = 'Unknown'
                }
            }
        } catch {
            $powerName = 'Unavailable (Restricted Session)'
        }
        return $powerName
    }

    BIOS = {
        $ErrorActionPreference = 'SilentlyContinue'
        $bios = Get-CimInstance -ClassName 'Win32_BIOS' -Property 'SMBIOSBIOSVersion', 'Manufacturer', 'ReleaseDate' | Select-Object -First 1
        return [ordered]@{
            Version      = $bios.SMBIOSBIOSVersion
            Manufacturer = $bios.Manufacturer
            ReleaseDate  = if ($bios.ReleaseDate) { (Get-Date $bios.ReleaseDate).ToString('yyyy-MM-dd') } else { 'N/A' }
        }
    }

    CPU = {
        $ErrorActionPreference = 'SilentlyContinue'
        $cpuProps = @('Name', 'NumberOfCores', 'NumberOfLogicalProcessors', 'MaxClockSpeed', 'CurrentClockSpeed', 'VirtualizationFirmwareEnabled')
        $cpu = Get-CimInstance -ClassName 'Win32_Processor' -Property $cpuProps -Filter "DeviceID = 'CPU0'"
        if (-not $cpu) {
            $cpu = Get-CimInstance -ClassName 'Win32_Processor' -Property $cpuProps | Select-Object -First 1
        }
        return [ordered]@{
            Name            = if ($cpu.Name) { ($cpu.Name -replace '\s+', ' ').Trim() } else { '' }
            Cores           = [int]$cpu.NumberOfCores
            Threads         = [int]$cpu.NumberOfLogicalProcessors
            BaseClockMHz    = [int]$cpu.MaxClockSpeed
            CurrentClockMHz = [int]$cpu.CurrentClockSpeed
            Virtualization  = [bool]$cpu.VirtualizationFirmwareEnabled
        }
    }

    Memory = {
        $ErrorActionPreference = 'SilentlyContinue'
        $os = Get-CimInstance -ClassName 'Win32_OperatingSystem' -Property 'TotalVisibleMemorySize', 'FreePhysicalMemory' | Select-Object -First 1
        $totalRamGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
        $freeRamGB  = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
        $usedRamGB  = [math]::Round($totalRamGB - $freeRamGB, 2)
        $usagePct   = if ($totalRamGB -gt 0) { [math]::Round(($usedRamGB / $totalRamGB) * 100, 1) } else { 0.0 }
        return [ordered]@{
            TotalGB  = $totalRamGB
            UsedGB   = $usedRamGB
            FreeGB   = $freeRamGB
            UsagePct = $usagePct
        }
    }

    GPU = {
        $ErrorActionPreference = 'SilentlyContinue'
        $gpuFilter = "(Name IS NULL) OR (NOT Name LIKE '%Basic Render%' AND NOT Name LIKE '%Remote%')"
        $list = @(Get-CimInstance -ClassName 'Win32_VideoController' -Property 'Name', 'DriverVersion', 'AdapterRAM' -Filter $gpuFilter | ForEach-Object {
            [ordered]@{
                Name      = $_.Name
                DriverVer = $_.DriverVersion
                VRAM_MB   = if ($_.AdapterRAM) { [math]::Round($_.AdapterRAM / 1MB) } else { 0 }
            }
        })
        if ($list.Count -eq 0) { return $null }
        if ($list.Count -eq 1) { return $list[0] }
        return $list
    }

    Storage = {
        $ErrorActionPreference = 'SilentlyContinue'
        $mediaMap = @{
            0 = 'Unspecified'
            3 = 'HDD'
            4 = 'SSD'
            5 = 'SCM'
        }
        $busMap = @{
            0  = 'Unknown'
            1  = 'SCSI'
            2  = 'ATAPI'
            3  = 'ATA'
            4  = '1394'
            5  = 'SSA'
            6  = 'Fibre Channel'
            7  = 'USB'
            8  = 'RAID'
            9  = 'iSCSI'
            10 = 'SAS'
            11 = 'SATA'
            12 = 'SD'
            13 = 'MMC'
            14 = 'MAX'
            15 = 'File Backed Virtual'
            16 = 'Storage Spaces'
            17 = 'NVMe'
            18 = 'SCM'
        }
        $healthMap = @{
            0 = 'Healthy'
            1 = 'Warning'
            2 = 'Unhealthy'
            5 = 'Unknown'
        }
        $opMap = @{
            0      = 'Unknown'
            1      = 'Other'
            2      = 'OK'
            3      = 'Degraded'
            4      = 'Stressed'
            5      = 'Predictive Failure'
            6      = 'Error'
            7      = 'Non-Recoverable Error'
            8      = 'Starting'
            9      = 'Stopping'
            10     = 'Stopped'
            11     = 'In Service'
            12     = 'No Contact'
            13     = 'Lost Communication'
            14     = 'Aborted'
            15     = 'Dormant'
            16     = 'Supporting Entity in Error'
            17     = 'Completed'
            0xD002 = 'Split'
            0xD003 = 'Stale Metadata'
            0xD004 = 'IO Error'
            0xD005 = 'Unrecognized Metadata'
            0xD00F = 'Transient Error'
            0xD010 = 'In Maintenance Mode'
        }

        $diskProps = @('FriendlyName', 'MediaType', 'BusType', 'Size', 'HealthStatus', 'OperationalStatus')
        $list = @(Get-CimInstance -Namespace 'root\Microsoft\Windows\Storage' -ClassName 'MSFT_PhysicalDisk' -Property $diskProps | ForEach-Object {
            $mCode = [int]$_.MediaType
            $bCode = [int]$_.BusType
            $hCode = [int]$_.HealthStatus
            $mediaStr  = if ($mediaMap.ContainsKey($mCode))  { $mediaMap[$mCode] }  else { "$mCode" }
            $busStr    = if ($busMap.ContainsKey($bCode))    { $busMap[$bCode] }    else { "$bCode" }
            $healthStr = if ($healthMap.ContainsKey($hCode)) { $healthMap[$hCode] } else { "$hCode" }

            $opNames = @()
            foreach ($code in @($_.OperationalStatus)) {
                if ($null -ne $code) {
                    $oCode = [int]$code
                    $opNames += if ($opMap.ContainsKey($oCode)) { $opMap[$oCode] } else { "$oCode" }
                }
            }
            $statusStr = if ($opNames.Count -eq 0) { 'Unknown' } elseif ($opNames.Count -eq 1) { $opNames[0] } else { $opNames -join ', ' }

            [ordered]@{
                Model     = $_.FriendlyName
                MediaType = $mediaStr
                BusType   = $busStr
                SizeGB    = if ($null -ne $_.Size) { [math]::Round($_.Size / 1GB, 1) } else { 0 }
                Health    = $healthStr
                Status    = $statusStr
            }
        })
        if ($list.Count -eq 0) { return $null }
        if ($list.Count -eq 1) { return $list[0] }
        return $list
    }
}

# --- Dispatch All 6 Probes Concurrently ---
$results = @{}
$pool = [runspacefactory]::CreateRunspacePool(1, 6)
$pool.ApartmentState = 'MTA'
$workers = @()
try {
    $pool.Open()
    foreach ($key in $probeScripts.Keys) {
        $ps = [powershell]::Create()
        $ps.RunspacePool = $pool
        [void]$ps.AddScript($probeScripts[$key])
        $handle = $ps.BeginInvoke()
        $workers += [PSCustomObject]@{
            Key    = $key
            PS     = $ps
            Handle = $handle
        }
    }
    foreach ($w in $workers) {
        $out = $w.PS.EndInvoke($w.Handle)
        if ($null -eq $out -or $out.Count -eq 0) {
            $results[$w.Key] = $null
        } elseif ($out.Count -eq 1) {
            $results[$w.Key] = $out[0]
        } else {
            $items = @()
            foreach ($entry in $out) { $items += $entry }
            $results[$w.Key] = $items
        }
    }
} finally {
    foreach ($w in $workers) {
        if ($w.PS) { $w.PS.Dispose() }
    }
    if ($pool) {
        $pool.Close()
        $pool.Dispose()
    }
}

$powerName = if ($results['PowerPlan']) { $results['PowerPlan'] } else { 'Unknown' }
$biosInfo  = $results['BIOS']
$cpuInfo   = $results['CPU']
$memInfo   = $results['Memory']
$gpus      = $results['GPU']
$disks     = $results['Storage']

# --- Compile Telemetry Object ---
$AuditResult = [PSCustomObject]@{
    Timestamp   = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssZ")
    HostName    = $env:COMPUTERNAME
    AuditEngine = "Audit_Core v2.1 (Neon Maw LLC)"
    PowerPlan   = $powerName
    BIOS        = $biosInfo
    CPU         = $cpuInfo
    Memory      = $memInfo
    GPU         = $gpus
    Storage     = $disks
}

# --- Output Dispatcher ---
if ($AsJson) {
    $json = $AuditResult | ConvertTo-Json -Depth 5
    Write-Output $json
    if ($LogPath) { $json | Out-File -FilePath $LogPath -Append -Encoding utf8 }
} elseif ($PassThru) {
    if ($LogPath) { ($AuditResult | ConvertTo-Json -Depth 5) | Out-File -FilePath $LogPath -Append -Encoding utf8 }
    return $AuditResult
} else {
    Write-Host "==============================================================================" -ForegroundColor Cyan
    Write-Host "  AUDIT_CORE v2.1 - SYSTEM PERFORMANCE & HARDWARE TOPOLOGY AUDIT" -ForegroundColor Cyan
    Write-Host "  Neon Maw LLC // High-Efficiency Hardware Optimization & Hardening" -ForegroundColor DarkCyan
    Write-Host "==============================================================================" -ForegroundColor Cyan

    $pColor = if ($powerName -match 'High|Ultimate') { 'Green' } else { 'Yellow' }
    Write-Host "[+] Active Power Profile    : " -NoNewline
    Write-Host "$powerName" -ForegroundColor $pColor

    Write-Host "[+] BIOS / Firmware         : " -NoNewline
    Write-Host "$($biosInfo.Manufacturer) v$($biosInfo.Version) ($($biosInfo.ReleaseDate))" -ForegroundColor Yellow

    Write-Host "[+] Processor Architecture  : " -NoNewline
    Write-Host "$($cpuInfo.Name)" -ForegroundColor Yellow
    Write-Host "    Topology & Clocks       : $($cpuInfo.Cores) Physical Cores, $($cpuInfo.Threads) Threads @ $($cpuInfo.BaseClockMHz) MHz (VT: $($cpuInfo.Virtualization))" -ForegroundColor Gray

    Write-Host "[+] Physical RAM Footprint  : " -NoNewline
    Write-Host "$($memInfo.UsedGB) GB used / $($memInfo.TotalGB) GB total ($($memInfo.UsagePct)% load, $($memInfo.FreeGB) GB free)" -ForegroundColor Yellow

    if ($gpus) {
        Write-Host "[+] Graphics / GPU Islands  :" -ForegroundColor Yellow
        foreach ($g in $gpus) {
            Write-Host "    -> $($g.Name) (Driver: $($g.DriverVer))" -ForegroundColor Green
        }
    }

    if ($disks) {
        Write-Host "[+] Storage Subsystem       :" -ForegroundColor Yellow
        foreach ($d in $disks) {
            $hColor = if ($d.Health -eq 'Healthy' -or $d.Status -eq 'OK') { 'Green' } else { 'Red' }
            Write-Host "    -> $($d.Model) [$($d.MediaType) / $($d.BusType)] - $($d.SizeGB) GB ($($d.Status))" -ForegroundColor $hColor
        }
    }

    Write-Host "------------------------------------------------------------------------------" -ForegroundColor Cyan
    Write-Host "[+] Audit 2.1 Complete. System Profile Evaluated Successfully." -ForegroundColor Green
    Write-Host "==============================================================================" -ForegroundColor Cyan

    if ($LogPath) {
        $logEntry = ($AuditResult | ConvertTo-Json -Depth 5)
        $logEntry | Out-File -FilePath $LogPath -Append -Encoding utf8
        Write-Host "[+] Telemetry appended to: $LogPath" -ForegroundColor DarkGray
    }
}
