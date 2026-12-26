<#
.SYNOPSIS
  Net Guard v1.0 - no background internet on the Dell Chromebook 3100.
  Only the app in front of you (plus apps you pin) may use the internet.

.DESCRIPTION
  Three layers, all permanent until you turn Net Guard off:
    1. Windows Update stopped: update services disabled, NoAutoUpdate
       policy set, update scheduled tasks disabled, Delivery Optimization
       and driver searching off, Store/Google/Edge/Adobe/Office updater
       tasks and services disabled.
    2. Background data stopped: telemetry, advertising ID, activity
       history, web search, Widgets/news, Copilot, error reporting and
       background Store apps turned off; every network set to metered.
    3. Firewall foreground-only: outbound traffic is blocked by default
       and existing outbound allow rules are disabled (except DNS/DHCP/
       IPv6 basics). Net Guard watches the foreground window and allows
       only that app's program while it is in front of you, with a
       30-second grace when you switch away. Pin an app from the tray to
       always allow it (calls, downloads, sync). Allow-all for 1 hour is
       one tray click. An enforcement task re-applies everything every
       15 minutes, so Windows cannot quietly turn it back on.

  Trade-offs, honestly: push notifications, background mail/cloud sync
  and minimized calls stop unless the app is pinned; Defender signature
  and Windows security updates stop while protection is on. Restore
  Everything (tray) or uninstalling puts every recorded setting back.

  Built by Omotoso Omotayo Olawande - github.com/ola1de
  For Coffee (BTC): bc1qylg5s8eta989ltn6ggyvrqfk0ptjztv3h5q3ty
#>
[CmdletBinding()]
param(
    [ValidateSet('Tray', 'Enforce', 'Preflight', 'Setup', 'Cleanup', 'Restore', 'Apply')]
    [string]$Mode = 'Tray',
    [string]$InstallDir = '',
    [string]$ResultFile = ''
)

$ErrorActionPreference = 'Continue'
$script:Version = '1.0'
$script:Credit = "Built by Omotoso Omotayo Olawande $([char]0x2014) github.com/ola1de"
$script:CoffeeBtc = 'bc1qylg5s8eta989ltn6ggyvrqfk0ptjztv3h5q3ty'
$script:TipEth = '0x158Fe4B4e1d0F456586fcFE4D2F1a7e64aF50185'
$script:DataDir = Join-Path $env:ProgramData 'Net Guard'
$script:LogFile = Join-Path $script:DataDir 'Net-Guard-Log.txt'
$script:ReportFile = Join-Path $script:DataDir 'Latest-Report.txt'
$script:ConfigFile = Join-Path $script:DataDir 'config.json'
$script:BackupFile = Join-Path $script:DataDir 'backup.json'
$script:TrayTaskName = 'Net Guard'
$script:EnforceTaskName = 'Net Guard Enforce'
$script:WinDir = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
if (-not $InstallDir) { $InstallDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$script:InstallDir = $InstallDir
$script:ScriptPath = Join-Path $script:InstallDir 'Net-Guard.ps1'
$script:IsSystem = ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18')

# --------------------------------------------------------------------------
# Logging and config
# --------------------------------------------------------------------------
function Ensure-DataDir {
    try {
        if (-not (Test-Path -LiteralPath $script:DataDir)) {
            New-Item -ItemType Directory -Path $script:DataDir -Force | Out-Null
        }
    } catch { }
}

function Write-Log {
    param([string]$Message)
    try {
        Ensure-DataDir
        if ((Test-Path -LiteralPath $script:LogFile) -and
            ((Get-Item -LiteralPath $script:LogFile).Length -gt 524288)) {
            Move-Item -LiteralPath $script:LogFile -Destination ($script:LogFile + '.old') -Force -ErrorAction SilentlyContinue
        }
        $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Mode, $Message
        for ($i = 0; $i -lt 3; $i++) {
            try {
                [System.IO.File]::AppendAllText($script:LogFile, $line + [Environment]::NewLine)
                break
            } catch { Start-Sleep -Milliseconds 200 }
        }
    } catch { }
}

function Get-Config {
    $cfg = [ordered]@{
        protectionOn    = $true
        allowAllUntilUtc = ''
        graceSeconds    = 30
        pinnedPaths     = @()
    }
    try {
        if (Test-Path -LiteralPath $script:ConfigFile) {
            $parsed = (Get-Content -LiteralPath $script:ConfigFile -Raw -ErrorAction Stop) |
                ConvertFrom-Json -ErrorAction Stop
            if ($null -ne $parsed.protectionOn) { $cfg.protectionOn = [bool]$parsed.protectionOn }
            if ($parsed.allowAllUntilUtc) { $cfg.allowAllUntilUtc = [string]$parsed.allowAllUntilUtc }
            if ([int]$parsed.graceSeconds -ge 0 -and [int]$parsed.graceSeconds -le 300) {
                $cfg.graceSeconds = [int]$parsed.graceSeconds
            }
            if ($parsed.pinnedPaths) { $cfg.pinnedPaths = @($parsed.pinnedPaths) }
        }
    } catch { }
    return $cfg
}

function Save-Config {
    param($Cfg)
    try {
        Ensure-DataDir
        ($Cfg | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath $script:ConfigFile -Encoding UTF8
    } catch {
        Write-Log "Could not save config: $($_.Exception.Message)"
    }
}

function Test-AllowAllActive {
    param($Cfg)
    if (-not $Cfg.allowAllUntilUtc) { return $false }
    try {
        return ([datetime]::UtcNow -lt [datetime]::Parse($Cfg.allowAllUntilUtc).ToUniversalTime())
    } catch { return $false }
}

function Write-ResultFile {
    param([string[]]$Lines)
    if (-not $ResultFile) { return }
    try {
        $dir = Split-Path -Parent $ResultFile
        if ($dir -and -not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        [System.IO.File]::WriteAllLines($ResultFile, $Lines)
    } catch { }
}

function Test-IsAdmin {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

# --------------------------------------------------------------------------
# Backup of the original state (created once, before first apply).
# Restore Everything replays it exactly.
# --------------------------------------------------------------------------
function Get-Backup {
    if (Test-Path -LiteralPath $script:BackupFile) {
        try {
            return (Get-Content -LiteralPath $script:BackupFile -Raw -ErrorAction Stop) |
                ConvertFrom-Json -ErrorAction Stop
        } catch {
            Write-Log "Backup file unreadable: $($_.Exception.Message)"
        }
    }
    return $null
}

function Save-Backup {
    param($Backup)
    try {
        Ensure-DataDir
        ($Backup | ConvertTo-Json -Depth 8) | Set-Content -LiteralPath $script:BackupFile -Encoding UTF8
    } catch {
        Write-Log "Could not save backup: $($_.Exception.Message)"
    }
}

function New-EmptyBackup {
    return [pscustomobject]@{
        createdUtc       = [datetime]::UtcNow.ToString('o')
        services         = @()
        registry         = @()
        tasks            = @()
        firewallProfiles = @()
        disabledRules    = @()
        metered          = @()
        wlanProfiles     = @()
    }
}

# Record a registry value's original state the first time we touch it.
function Backup-RegistryValue {
    param($Backup, [string]$Path, [string]$Name)
    foreach ($entry in @($Backup.registry)) {
        if ($entry.path -eq $Path -and $entry.name -eq $Name) { return }
    }
    $exists = $false; $value = $null; $type = 'DWord'
    try {
        $key = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($key.GetValueNames() -contains $Name) {
            $exists = $true
            $value = $key.GetValue($Name)
            $type = $key.GetValueKind($Name).ToString()
        }
    } catch { }
    $Backup.registry = @($Backup.registry) + [pscustomobject]@{
        path = $Path; name = $Name; exists = $exists; value = $value; type = $type
    }
}

function Set-RegDword {
    param($Backup, [string]$Path, [string]$Name, [int]$Value)
    if ($Backup) { Backup-RegistryValue -Backup $Backup -Path $Path -Name $Name }
    try {
        if (-not (Test-Path -LiteralPath $Path)) {
            New-Item -Path $Path -Force | Out-Null
        }
        New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value `
            -PropertyType DWord -Force | Out-Null
        return $true
    } catch {
        Write-Log "Registry set failed $Path\$Name : $($_.Exception.Message)"
        return $false
    }
}

function Remove-RegValue {
    param($Backup, [string]$Path, [string]$Name)
    if ($Backup) { Backup-RegistryValue -Backup $Backup -Path $Path -Name $Name }
    try {
        Remove-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $true
    } catch { return $false }
}

# --------------------------------------------------------------------------
# What gets switched off
# --------------------------------------------------------------------------
$script:DisableServices = @(
    # Windows Update and background transfer
    'wuauserv', 'UsoSvc', 'WaaSMedicSvc', 'uhssvc', 'BITS', 'DoSvc',
    # Telemetry, error reporting, location, maps, retail/demo, wallet, phone
    'DiagTrack', 'dmwappushservice', 'WerSvc', 'MapsBroker', 'lfsvc',
    'RetailDemo', 'WalletService', 'PhoneSvc', 'RemoteRegistry', 'Fax',
    'wisvc',
    # Xbox background services
    'XblAuthManager', 'XblGameSave', 'XboxGipSvc', 'XboxNetApiSvc',
    # Third-party updaters (only if present)
    'gupdate', 'gupdatem', 'edgeupdate', 'edgeupdatem',
    'AdobeARMservice', 'MozillaMaintenance'
)

$script:DisableTaskPaths = @(
    '\Microsoft\Windows\WindowsUpdate\*',
    '\Microsoft\Windows\UpdateOrchestrator\*',
    '\Microsoft\Windows\WaaSMedic\*',
    '\Microsoft\Windows\UpdateAssistant\*',
    '\Microsoft\Windows\InstallService\*',
    '\Microsoft\Windows\WindowsStore\*',
    '\Microsoft\Windows\Maps\*',
    '\Microsoft\Windows\PushToInstall\*',
    '\Microsoft\Windows\Customer Experience Improvement Program\*',
    '\Microsoft\Windows\Application Experience\*',
    '\Microsoft\Windows\Autochk\*',
    '\Microsoft\Windows\CloudExperienceHost\*',
    '\Microsoft\Windows\DiskDiagnostic\*',
    '\Microsoft\Windows\Feedback\Siuf\*',
    '\Microsoft\Windows\Flighting\*',
    '\Microsoft\Windows\NetTrace\*',
    '\Microsoft\Windows\Time Synchronization\*',
    '\GoogleSystem\*',
    '\Mozilla\*'
)

$script:DisableTaskNames = @(
    'MicrosoftEdgeUpdateTaskMachineCore', 'MicrosoftEdgeUpdateTaskMachineUA',
    'Adobe Acrobat Update Task', 'Office Automatic Updates 2.0',
    'Office Feature Updates Logon'
)

function Disable-Services {
    param($Backup)
    $done = 0; $failed = @()
    foreach ($name in $script:DisableServices) {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $svc) { continue }
        if ($Backup) {
            $already = $false
            foreach ($entry in @($Backup.services)) {
                if ($entry.name -eq $name) { $already = $true }
            }
            if (-not $already) {
                $startType = 'Manual'
                try { $startType = (Get-CimInstance Win32_Service -Filter "Name='$name'").StartMode } catch { }
                $Backup.services = @($Backup.services) + [pscustomobject]@{
                    name = $name; startMode = [string]$startType; status = [string]$svc.Status
                }
            }
        }
        try {
            Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
        } catch { }
        $ok = $false
        try {
            Set-Service -Name $name -StartupType Disabled -ErrorAction Stop
            $ok = $true
        } catch {
            # Protected services (UsoSvc/WaaSMedicSvc) often need the
            # registry Start value written directly.
            try {
                Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" `
                    -Name Start -Value 4 -Type DWord -Force -ErrorAction Stop
                $ok = $true
            } catch {
                Write-Log "Could not disable service $name : $($_.Exception.Message)"
            }
        }
        if ($ok) { $done++ } else { $failed += $name }
    }
    return [pscustomobject]@{ Done = $done; Failed = $failed }
}

function Disable-Tasks {
    param($Backup)
    $done = 0; $failed = @()
    $tasks = @()
    foreach ($pathPattern in $script:DisableTaskPaths) {
        try {
            $tasks += @(Get-ScheduledTask -TaskPath $pathPattern -ErrorAction SilentlyContinue)
        } catch { }
    }
    foreach ($taskName in $script:DisableTaskNames) {
        try {
            $tasks += @(Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue)
        } catch { }
    }
    # OneDrive updater/reporter tasks live in the root with user suffixes.
    try {
        $tasks += @(Get-ScheduledTask -ErrorAction SilentlyContinue |
            Where-Object { $_.TaskName -like 'OneDrive Reporting Task*' -or
                           $_.TaskName -like 'OneDrive Update Task*' })
    } catch { }

    $seen = @{}
    foreach ($task in $tasks) {
        $full = $task.TaskPath + $task.TaskName
        if ($seen.ContainsKey($full)) { continue }
        $seen[$full] = $true
        if ($task.State -eq 'Disabled') { continue }
        if ($Backup) {
            $already = $false
            foreach ($entry in @($Backup.tasks)) {
                if (($entry.path + $entry.name) -eq $full) { $already = $true }
            }
            if (-not $already) {
                $Backup.tasks = @($Backup.tasks) + [pscustomobject]@{
                    path = $task.TaskPath; name = $task.TaskName
                }
            }
        }
        try {
            Disable-ScheduledTask -TaskPath $task.TaskPath -TaskName $task.TaskName `
                -ErrorAction Stop | Out-Null
            $done++
        } catch {
            $failed += $full
            Write-Log "Could not disable task $full : $($_.Exception.Message)"
        }
    }
    return [pscustomobject]@{ Done = $done; Failed = $failed }
}

function Apply-Policies {
    param($Backup)
    $set = 0
    $machine = @(
        # Windows Update: no automatic checking/downloading, no driver search
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU', 'NoAutoUpdate', 1),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU', 'AUOptions', 2),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'SetDisableUXWUAccess', 1),
        @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\DriverSearching', 'SearchOrderConfig', 0),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization', 'DODownloadMode', 0),
        # Background Store apps: force deny
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy', 'LetAppsRunInBackground', 2),
        # Telemetry, advertising, tailored experiences, consumer features
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection', 'AllowTelemetry', 0),
        @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection', 'AllowTelemetry', 0),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo', 'DisabledByGroupPolicy', 1),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent', 'DisableWindowsConsumerFeatures', 1),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent', 'DisableTailoredExperiencesWithDiagnosticData', 1),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent', 'DisableSoftLanding', 1),
        # Search / Cortana / Widgets / Copilot / activity history
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search', 'AllowCortana', 0),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search', 'DisableWebSearch', 1),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Dsh', 'AllowNewsAndInterests', 0),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot', 'TurnOffWindowsCopilot', 1),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\System', 'PublishUserActivities', 0),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\System', 'UploadUserActivities', 0),
        # Error reporting uploads
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting', 'Disabled', 1),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting', 'DontSendAdditionalData', 1),
        # Store auto-downloads, Google/Edge updater checks
        @('HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore', 'AutoDownload', 2),
        @('HKLM:\SOFTWARE\Policies\Google\Update', 'UpdateDefault', 0),
        @('HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate', 'UpdateDefault', 0)
    )
    foreach ($item in $machine) {
        if (Set-RegDword -Backup $Backup -Path $item[0] -Name $item[1] -Value $item[2]) { $set++ }
    }

    # Per-user settings only make sense in the user's own session,
    # never from the SYSTEM enforcement task.
    if (-not $script:IsSystem) {
        $user = @(
            @('HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications', 'GlobalUserDisabled', 1),
            @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Search', 'BingSearchEnabled', 0),
            @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Search', 'CortanaConsent', 0),
            @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced', 'TaskbarDa', 0),
            @('HKCU:\Software\Policies\Microsoft\Windows\WindowsCopilot', 'TurnOffWindowsCopilot', 1),
            @('HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo', 'Enabled', 0),
            @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Privacy', 'TailoredExperiencesWithDiagnosticDataEnabled', 0)
        )
        foreach ($item in $user) {
            if (Set-RegDword -Backup $Backup -Path $item[0] -Name $item[1] -Value $item[2]) { $set++ }
        }
        # OneDrive must not auto-start and sync in the background.
        # Opening OneDrive yourself still works (pin it if sync must finish).
        $null = Remove-RegValue -Backup $Backup `
            -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'OneDrive'
    }
    return $set
}

function Apply-Metered {
    param($Backup)
    $done = 0
    # Per-adapter cost profiles used by the Data Usage service.
    try {
        $profilesRoot = 'HKLM:\SOFTWARE\Microsoft\DusmSvc\Profiles'
        if (Test-Path -LiteralPath $profilesRoot) {
            foreach ($adapter in (Get-ChildItem -LiteralPath $profilesRoot -ErrorAction SilentlyContinue)) {
                foreach ($sub in (Get-ChildItem -LiteralPath $adapter.PSPath -ErrorAction SilentlyContinue)) {
                    $regPath = 'HKLM:\SOFTWARE\Microsoft\DusmSvc\Profiles\' +
                        $adapter.PSChildName + '\' + $sub.PSChildName
                    if ($Backup) {
                        $already = $false
                        foreach ($entry in @($Backup.metered)) {
                            if ($entry.path -eq $regPath) { $already = $true }
                        }
                        if (-not $already) {
                            $exists = $false; $value = $null
                            try {
                                $key = Get-Item -LiteralPath $regPath -ErrorAction Stop
                                if ($key.GetValueNames() -contains 'UserCost') {
                                    $exists = $true; $value = $key.GetValue('UserCost')
                                }
                            } catch { }
                            $Backup.metered = @($Backup.metered) + [pscustomobject]@{
                                path = $regPath; exists = $exists; value = $value
                            }
                        }
                    }
                    try {
                        New-ItemProperty -LiteralPath $regPath -Name UserCost -Value 2 `
                            -PropertyType DWord -Force | Out-Null
                        $done++
                    } catch {
                        Write-Log "Metered set failed $regPath : $($_.Exception.Message)"
                    }
                }
            }
        }
    } catch {
        Write-Log "Metered profiles failed: $($_.Exception.Message)"
    }
    # Saved Wi-Fi profiles: fixed cost = metered.
    try {
        $netsh = Join-Path $script:WinDir 'System32\netsh.exe'
        $output = & $netsh wlan show profiles 2>&1 | Out-String
        foreach ($line in ($output -split "`r?`n")) {
            if ($line -match ':\s*(.+?)\s*$' -and $line -match 'Profile') {
                $profileName = $Matches[1].Trim()
                if (-not $profileName -or $profileName -eq '<None>') { continue }
                if ($Backup -and (@($Backup.wlanProfiles) -notcontains $profileName)) {
                    $Backup.wlanProfiles = @($Backup.wlanProfiles) + $profileName
                }
                $null = & $netsh wlan set profileparameter name="$profileName" cost=fixed 2>&1
                if ($LASTEXITCODE -eq 0) { $done++ }
            }
        }
    } catch {
        Write-Log "Wi-Fi metered profiles failed: $($_.Exception.Message)"
    }
    try { Restart-Service -Name DusmSvc -Force -ErrorAction SilentlyContinue } catch { }
    return $done
}

# --------------------------------------------------------------------------
# Firewall: outbound blocked by default, foreground app allowed.
# Existing outbound allow rules are disabled (recorded for restore),
# except the networking basics Windows needs to get an IP and resolve
# names. Net Guard's own rules are named NetGuard*.
# --------------------------------------------------------------------------
function Test-KeepRule {
    param($Rule)
    if ($Rule.Name -like 'NetGuard*') { return $true }
    if ($Rule.DisplayName -like 'Net Guard*') { return $true }
    $keepPatterns = @(
        'Core Networking - DNS*',
        'Core Networking - Dynamic Host Configuration Protocol*',
        'Core Networking - IPv6*',
        'Core Networking - *ICMPv6*',
        'Core Networking - Neighbor Discovery*',
        'Core Networking - Router *',
        'Core Networking - Multicast Listener*',
        'Core Networking - Internet Group Management Protocol*'
    )
    foreach ($pattern in $keepPatterns) {
        if ($Rule.DisplayName -like $pattern) { return $true }
    }
    return $false
}

function New-NetGuardRule {
    param(
        [string]$Name,
        [string]$DisplayName,
        [string]$Program,
        [bool]$Enabled = $false,
        [string]$Service = '',
        [string]$Protocol = '',
        [string]$LocalPort = '',
        [string]$RemotePort = ''
    )
    if (Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue) { return $true }
    try {
        $params = @{
            Name = $Name
            DisplayName = $DisplayName
            Direction = 'Outbound'
            Action = 'Allow'
            Program = $Program
            Profile = 'Any'
            Enabled = $(if ($Enabled) { 'True' } else { 'False' })
        }
        if ($Service) { $params.Service = $Service }
        if ($Protocol) { $params.Protocol = $Protocol }
        if ($LocalPort) { $params.LocalPort = $LocalPort }
        if ($RemotePort) { $params.RemotePort = $RemotePort }
        New-NetFirewallRule @params -ErrorAction Stop | Out-Null
        Write-Log "Created firewall rule $DisplayName ($Program)."
        return $true
    } catch {
        Write-Log "Create firewall rule $DisplayName failed: $($_.Exception.Message)"
        return $false
    }
}

function Ensure-NetGuardRules {
    $svchost = Join-Path $script:WinDir 'System32\svchost.exe'
    $cmd = Join-Path $script:WinDir 'System32\cmd.exe'
    # Foreground + grace slots start disabled, pointing at a harmless
    # program until the tray assigns the real foreground app.
    $null = New-NetGuardRule -Name 'NetGuardForeground' `
        -DisplayName 'Net Guard Foreground App' -Program $cmd -Enabled $false
    $null = New-NetGuardRule -Name 'NetGuardGrace' `
        -DisplayName 'Net Guard Grace App' -Program $cmd -Enabled $false
    # Name resolution and address assignment, scoped to their services
    # so no other svchost tenant can use them.
    $null = New-NetGuardRule -Name 'NetGuardDNS' -DisplayName 'Net Guard DNS' `
        -Program $svchost -Service 'Dnscache' -Protocol 'UDP' -RemotePort '53' -Enabled $true
    $null = New-NetGuardRule -Name 'NetGuardDNSTCP' -DisplayName 'Net Guard DNS TCP' `
        -Program $svchost -Service 'Dnscache' -Protocol 'TCP' -RemotePort '53' -Enabled $true
    $null = New-NetGuardRule -Name 'NetGuardDHCP' -DisplayName 'Net Guard DHCP' `
        -Program $svchost -Service 'Dhcp' -Protocol 'UDP' -LocalPort '68' `
        -RemotePort '67' -Enabled $true
    Sync-PinnedRules
    Sync-CompanionRules
}

function Get-PathHash {
    param([string]$Path)
    $md5 = [System.Security.Cryptography.MD5]::Create()
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Path.ToLowerInvariant())
    return ([System.BitConverter]::ToString($md5.ComputeHash($bytes)) -replace '-', '').Substring(0, 10)
}

function Sync-PinnedRules {
    $cfg = Get-Config
    $wanted = @{}
    foreach ($path in @($cfg.pinnedPaths)) {
        if ($path -and (Test-Path -LiteralPath $path)) {
            $wanted['NetGuardPinned' + (Get-PathHash $path)] = $path
        }
    }
    $existing = @(Get-NetFirewallRule -DisplayName 'Net Guard Pinned *' -ErrorAction SilentlyContinue)
    foreach ($rule in $existing) {
        if (-not $wanted.ContainsKey($rule.Name)) {
            Remove-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue
            Write-Log "Removed pinned rule $($rule.DisplayName)."
        }
    }
    foreach ($ruleName in $wanted.Keys) {
        $null = New-NetGuardRule -Name $ruleName `
            -DisplayName ('Net Guard Pinned ' + (Split-Path -Leaf $wanted[$ruleName])) `
            -Program $wanted[$ruleName] -Enabled $true
    }
}

# Many apps show web content through Edge WebView2 in a separate process.
# Companion rules exist but stay disabled unless a real foreground app is
# currently allowed, so background WebView traffic cannot piggyback alone.
function Sync-CompanionRules {
    $paths = @()
    $roots = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\EdgeWebView\Application'),
        (Join-Path $env:ProgramFiles 'Microsoft\EdgeWebView\Application'),
        (Join-Path $env:LOCALAPPDATA 'Microsoft\EdgeWebView\Application')
    )
    foreach ($root in $roots) {
        if ($root -and (Test-Path -LiteralPath $root)) {
            try {
                $paths += @(Get-ChildItem -LiteralPath $root -Recurse -Filter 'msedgewebview2.exe' `
                    -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
            } catch { }
        }
    }
    foreach ($path in ($paths | Select-Object -Unique)) {
        $null = New-NetGuardRule -Name ('NetGuardCompanion' + (Get-PathHash $path)) `
            -DisplayName 'Net Guard Companion WebView2' -Program $path -Enabled $false
    }
}

function Set-CompanionRulesEnabled {
    param([bool]$Enabled)
    $value = if ($Enabled) { 'True' } else { 'False' }
    foreach ($rule in @(Get-NetFirewallRule -DisplayName 'Net Guard Companion *' -ErrorAction SilentlyContinue)) {
        try {
            Set-NetFirewallRule -Name $rule.Name -Enabled $value -ErrorAction Stop
        } catch {
            Write-Log "Companion rule toggle failed: $($_.Exception.Message)"
        }
    }
}

function Set-ForegroundRule {
    param([string]$DisplayName, [string]$ProgramPath, [bool]$Enabled)
    try {
        $params = @{
            DisplayName = $DisplayName
            Enabled = $(if ($Enabled -and $ProgramPath) { 'True' } else { 'False' })
        }
        if ($ProgramPath) { $params.Program = $ProgramPath }
        Set-NetFirewallRule @params -ErrorAction Stop
        return $true
    } catch {
        Write-Log "Set rule $DisplayName enabled=$Enabled program=$ProgramPath failed: $($_.Exception.Message)"
        return $false
    }
}

function Disable-StrayAllowRules {
    param($Backup)
    $disabled = 0
    $rules = @(Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True `
        -ErrorAction SilentlyContinue)
    foreach ($rule in $rules) {
        if (Test-KeepRule -Rule $rule) { continue }
        if ($Backup -and (@($Backup.disabledRules) -notcontains $rule.Name)) {
            $Backup.disabledRules = @($Backup.disabledRules) + $rule.Name
        }
        try {
            Disable-NetFirewallRule -Name $rule.Name -ErrorAction Stop
            $disabled++
        } catch {
            Write-Log "Could not disable outbound allow rule '$($rule.DisplayName)': $($_.Exception.Message)"
        }
    }
    if ($disabled -gt 0) {
        Write-Log "Disabled $disabled pre-existing outbound allow rule(s) so background apps cannot use them."
    }
    return $disabled
}

function Apply-Firewall {
    param($Backup, [bool]$AllowAll)
    if ($Backup -and @($Backup.firewallProfiles).Count -eq 0) {
        foreach ($profile in (Get-NetFirewallProfile -ErrorAction SilentlyContinue)) {
            $Backup.firewallProfiles = @($Backup.firewallProfiles) + [pscustomobject]@{
                name = [string]$profile.Name
                enabled = [bool]$profile.Enabled
                defaultInbound = [string]$profile.DefaultInboundAction
                defaultOutbound = [string]$profile.DefaultOutboundAction
            }
        }
    }
    Ensure-NetGuardRules
    $null = Disable-StrayAllowRules -Backup $Backup
    $outbound = if ($AllowAll) { 'Allow' } else { 'Block' }
    try {
        Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True `
            -DefaultInboundAction Block -DefaultOutboundAction $outbound -ErrorAction Stop
        Write-Log "Firewall profiles: enabled, inbound Block, outbound $outbound."
        return $true
    } catch {
        Write-Log "Setting firewall profiles failed: $($_.Exception.Message)"
        return $false
    }
}

function Apply-Protection {
    param([string]$Reason = 'Apply')
    $cfg = Get-Config
    $backup = Get-Backup
    $isFirstApply = ($null -eq $backup)
    if ($isFirstApply) { $backup = New-EmptyBackup }

    $services = Disable-Services -Backup $backup
    $tasks = Disable-Tasks -Backup $backup
    $policies = Apply-Policies -Backup $backup
    $metered = Apply-Metered -Backup $backup
    $allowAll = Test-AllowAllActive -Cfg $cfg
    $firewallOk = Apply-Firewall -Backup $backup -AllowAll $allowAll

    # The backup is only written from state captured before changes;
    # later enforcement runs append newly-seen items (new allow rules,
    # new Wi-Fi profiles) so restore stays complete.
    Save-Backup -Backup $backup

    $cfg.protectionOn = $true
    Save-Config -Cfg $cfg

    $summary = [pscustomobject]@{
        ServicesDisabled = $services.Done
        ServicesFailed = $services.Failed
        TasksDisabled = $tasks.Done
        TasksFailed = $tasks.Failed
        PoliciesSet = $policies
        MeteredSet = $metered
        FirewallOk = $firewallOk
        AllowAll = $allowAll
        FirstApply = $isFirstApply
    }
    Write-Log ("Protection applied ({0}): services disabled {1} (failed: {2}), tasks disabled {3} (failed: {4}), policies {5}, metered {6}, firewall ok {7}, allow-all {8}." -f `
        $Reason, $services.Done, ($services.Failed -join ', '), $tasks.Done,
        ($tasks.Failed -join ', '), $policies, $metered, $firewallOk, $allowAll)
    Write-Report -Summary $summary
    return $summary
}

function Write-Report {
    param($Summary)
    $cfg = Get-Config
    $lines = @()
    $lines += 'Net Guard - latest report'
    $lines += ('Updated: {0}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm'))
    $lines += ('Protection: {0}' -f $(if ($cfg.protectionOn) { 'ON - foreground-only internet' } else { 'OFF - original settings restored' }))
    if (Test-AllowAllActive -Cfg $cfg) {
        $until = [datetime]::Parse($cfg.allowAllUntilUtc).ToLocalTime()
        $lines += ('Allow-all active until {0}, then foreground-only resumes.' -f $until.ToString('HH:mm'))
    }
    $lines += ''
    if ($Summary) {
        $lines += ('Update/background services disabled: {0}' -f $Summary.ServicesDisabled)
        if (@($Summary.ServicesFailed).Count -gt 0 -and $Summary.ServicesFailed[0]) {
            $lines += ('  Could not disable: {0} (firewall still blocks their traffic)' -f ($Summary.ServicesFailed -join ', '))
        }
        $lines += ('Update/telemetry scheduled tasks disabled: {0}' -f $Summary.TasksDisabled)
        if (@($Summary.TasksFailed).Count -gt 0 -and $Summary.TasksFailed[0]) {
            $lines += ('  Could not disable: {0}' -f ($Summary.TasksFailed -join ', '))
        }
        $lines += ('Privacy/update policies set: {0}' -f $Summary.PoliciesSet)
        $lines += ('Networks set to metered: {0}' -f $Summary.MeteredSet)
        $lines += ('Firewall outbound default: {0}' -f $(if ($Summary.AllowAll) { 'Allow (temporary)' } else { 'Block, foreground app only' }))
        $lines += ''
    }
    if (@($cfg.pinnedPaths).Count -gt 0) {
        $lines += 'Always allowed (pinned):'
        foreach ($path in @($cfg.pinnedPaths)) { $lines += "  $path" }
        $lines += ''
    }
    $lines += 'Remember: notifications, background sync and minimized calls'
    $lines += 'need the app pinned. Defender/Windows updates stay off while'
    $lines += 'protection is on. Tray icon: Allow all for 1 hour, pin the'
    $lines += 'current app, or Restore Everything to undo it all.'
    $lines += ''
    $lines += $script:Credit
    $lines += ('For Coffee (BTC): {0}' -f $script:CoffeeBtc)
    try {
        Ensure-DataDir
        [System.IO.File]::WriteAllLines($script:ReportFile, $lines)
    } catch { }
}

# --------------------------------------------------------------------------
# Restore: replay the backup exactly, remove Net Guard firewall rules.
# --------------------------------------------------------------------------
function Restore-Protection {
    param([string]$Reason = 'Restore')
    $backup = Get-Backup
    $cfg = Get-Config
    $cfg.protectionOn = $false
    $cfg.allowAllUntilUtc = ''
    Save-Config -Cfg $cfg

    if (-not $backup) {
        Write-Log 'Restore requested but no backup exists. Setting outbound Allow and removing Net Guard rules only.'
        try {
            Set-NetFirewallProfile -Profile Domain, Private, Public `
                -DefaultOutboundAction Allow -ErrorAction SilentlyContinue
        } catch { }
    } else {
        # Firewall profiles back to original.
        foreach ($profile in @($backup.firewallProfiles)) {
            try {
                Set-NetFirewallProfile -Profile $profile.name -Enabled ([bool]$profile.enabled) `
                    -DefaultInboundAction $profile.defaultInbound `
                    -DefaultOutboundAction $profile.defaultOutbound -ErrorAction Stop
            } catch {
                Write-Log "Restore firewall profile $($profile.name) failed: $($_.Exception.Message)"
            }
        }
        # Re-enable the outbound allow rules we disabled.
        foreach ($ruleName in @($backup.disabledRules)) {
            try { Enable-NetFirewallRule -Name $ruleName -ErrorAction Stop } catch {
                Write-Log "Re-enable rule $ruleName failed: $($_.Exception.Message)"
            }
        }
        # Services back to original start mode; restart those that ran.
        foreach ($entry in @($backup.services)) {
            $startType = switch ([string]$entry.startMode) {
                'Auto' { 'Automatic' }
                'Manual' { 'Manual' }
                'Disabled' { 'Disabled' }
                default { 'Manual' }
            }
            try {
                Set-Service -Name $entry.name -StartupType $startType -ErrorAction Stop
            } catch {
                $startValue = switch ($startType) { 'Automatic' { 2 } 'Manual' { 3 } 'Disabled' { 4 } }
                try {
                    Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($entry.name)" `
                        -Name Start -Value $startValue -Type DWord -Force -ErrorAction Stop
                } catch {
                    Write-Log "Restore service $($entry.name) failed: $($_.Exception.Message)"
                }
            }
            if ($entry.status -eq 'Running' -and $startType -ne 'Disabled') {
                try { Start-Service -Name $entry.name -ErrorAction SilentlyContinue } catch { }
            }
        }
        # Scheduled tasks back on.
        foreach ($entry in @($backup.tasks)) {
            try {
                Enable-ScheduledTask -TaskPath $entry.path -TaskName $entry.name `
                    -ErrorAction Stop | Out-Null
            } catch {
                Write-Log "Re-enable task $($entry.path)$($entry.name) failed: $($_.Exception.Message)"
            }
        }
        # Registry values back to original (or removed if they did not exist).
        foreach ($entry in @($backup.registry)) {
            # HKCU entries belong to the user's hive; SYSTEM cannot restore
            # them faithfully, so the tray/uninstaller (user context) does.
            if ($script:IsSystem -and $entry.path -like 'HKCU:*') { continue }
            try {
                if ($entry.exists) {
                    if (-not (Test-Path -LiteralPath $entry.path)) {
                        New-Item -Path $entry.path -Force | Out-Null
                    }
                    $propertyType = switch ([string]$entry.type) {
                        'String' { 'String' }
                        'ExpandString' { 'ExpandString' }
                        'MultiString' { 'MultiString' }
                        'QWord' { 'QWord' }
                        'Binary' { 'Binary' }
                        default { 'DWord' }
                    }
                    New-ItemProperty -LiteralPath $entry.path -Name $entry.name `
                        -Value $entry.value -PropertyType $propertyType -Force | Out-Null
                } else {
                    Remove-ItemProperty -LiteralPath $entry.path -Name $entry.name `
                        -ErrorAction SilentlyContinue
                }
            } catch {
                Write-Log "Restore registry $($entry.path)\$($entry.name) failed: $($_.Exception.Message)"
            }
        }
        # Metered costs back to original.
        foreach ($entry in @($backup.metered)) {
            try {
                if ($entry.exists) {
                    New-ItemProperty -LiteralPath $entry.path -Name UserCost `
                        -Value ([int]$entry.value) -PropertyType DWord -Force | Out-Null
                } else {
                    Remove-ItemProperty -LiteralPath $entry.path -Name UserCost `
                        -ErrorAction SilentlyContinue
                }
            } catch {
                Write-Log "Restore metered $($entry.path) failed: $($_.Exception.Message)"
            }
        }
        try {
            $netsh = Join-Path $script:WinDir 'System32\netsh.exe'
            foreach ($profileName in @($backup.wlanProfiles)) {
                $null = & $netsh wlan set profileparameter name="$profileName" cost=unrestricted 2>&1
            }
            Restart-Service -Name DusmSvc -Force -ErrorAction SilentlyContinue
        } catch { }
    }

    # Remove every Net Guard firewall rule.
    foreach ($rule in @(Get-NetFirewallRule -DisplayName 'Net Guard *' -ErrorAction SilentlyContinue)) {
        Remove-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue
    }
    Write-Log "Protection restored ($Reason). Original services, tasks, policies, metered costs and firewall state replayed; Net Guard rules removed."
    Write-Report -Summary $null
}

# --------------------------------------------------------------------------
# Enforcement (SYSTEM, boot + every 15 minutes + after logon):
# Windows and installers cannot quietly turn background internet back on.
# --------------------------------------------------------------------------
function Get-NetGuardProcesses {
    $found = @()
    try {
        foreach ($p in (Get-CimInstance -ClassName Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue)) {
            if ($p.ProcessId -eq $PID) { continue }
            if ([string]$p.CommandLine -match 'Net-Guard\.ps1') { $found += $p }
        }
    } catch { }
    return $found
}

function Invoke-Enforce {
    $cfg = Get-Config
    if (-not $cfg.protectionOn) {
        Write-Log 'Enforce check: protection is off, nothing to do.'
        return
    }
    $allowAll = Test-AllowAllActive -Cfg $cfg
    if ($cfg.allowAllUntilUtc -and -not $allowAll) {
        Write-Log 'Allow-all hour expired. Foreground-only resumes.'
        $cfg.allowAllUntilUtc = ''
        Save-Config -Cfg $cfg
    }
    # If the tray is not running, no app may keep a stale foreground pass.
    $trayRunning = $false
    foreach ($p in (Get-NetGuardProcesses)) {
        if ([string]$p.CommandLine -match '-Mode\s+Tray(\s|$)') { $trayRunning = $true }
    }
    if (-not $trayRunning -and -not $allowAll) {
        $null = Set-ForegroundRule -DisplayName 'Net Guard Foreground App' -ProgramPath '' -Enabled $false
        $null = Set-ForegroundRule -DisplayName 'Net Guard Grace App' -ProgramPath '' -Enabled $false
        Set-CompanionRulesEnabled -Enabled $false
        Write-Log 'Tray not running: foreground/grace/companion passes disabled until it returns.'
    }
    # Only re-apply when something actually drifted, so the 15-minute
    # check stays silent and light on a 16GB machine.
    $drift = @()
    $expectedOutbound = if ($allowAll) { 'Allow' } else { 'Block' }
    foreach ($profile in (Get-NetFirewallProfile -ErrorAction SilentlyContinue)) {
        if ([string]$profile.DefaultOutboundAction -ne $expectedOutbound -or -not $profile.Enabled) {
            $drift += "firewall profile $($profile.Name)"
        }
    }
    foreach ($name in 'wuauserv', 'UsoSvc', 'WaaSMedicSvc', 'BITS', 'DoSvc', 'DiagTrack') {
        try {
            $startMode = (Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction Stop).StartMode
            if ($startMode -ne 'Disabled') { $drift += "service $name is $startMode" }
        } catch { }
    }
    try {
        $noAuto = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' `
            -Name NoAutoUpdate -ErrorAction Stop).NoAutoUpdate
        if ([int]$noAuto -ne 1) { $drift += 'NoAutoUpdate policy' }
    } catch { $drift += 'NoAutoUpdate policy missing' }
    $stray = @(Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True `
        -ErrorAction SilentlyContinue | Where-Object { -not (Test-KeepRule -Rule $_) })
    if ($stray.Count -gt 0) { $drift += "$($stray.Count) stray outbound allow rule(s)" }

    if ($drift.Count -eq 0) {
        Write-Log 'Enforce check: no drift. Background internet still off.'
        return
    }
    Write-Log ('Enforce check: drift found ({0}). Re-applying.' -f ($drift -join '; '))
    $null = Apply-Protection -Reason 'Enforce'
}

# --------------------------------------------------------------------------
# Tray + foreground watcher (elevated, interactive user)
# --------------------------------------------------------------------------
$script:SystemProcessNames = @(
    'explorer', 'SearchHost', 'StartMenuExperienceHost', 'ShellExperienceHost',
    'Widgets', 'WidgetService', 'TextInputHost', 'svchost', 'System',
    'Registry', 'Idle', 'csrss', 'winlogon', 'LogonUI', 'LockApp',
    'RuntimeBroker', 'ApplicationFrameHost', 'dllhost', 'conhost',
    'consent', 'CredentialUIBroker', 'PickerHost', 'ctfmon', 'dwm',
    'fontdrvhost', 'sihost', 'taskhostw', 'backgroundTaskHost',
    'MoUsoCoreWorker', 'MusNotification', 'WUDFHost', 'spoolsv',
    'SearchIndexer', 'SearchProtocolHost', 'SearchFilterHost'
)

function Initialize-ForegroundNative {
    if ('NetGuardNative' -as [type]) { return }
    $code = @'
using System;
using System.Runtime.InteropServices;
public static class NetGuardNative
{
    [DllImport("user32.dll")]
    public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
    public static int GetForegroundProcessId()
    {
        IntPtr h = GetForegroundWindow();
        if (h == IntPtr.Zero) return 0;
        uint pid;
        GetWindowThreadProcessId(h, out pid);
        return (int)pid;
    }
}
'@
    Add-Type -TypeDefinition $code -ErrorAction SilentlyContinue
}

function Get-ForegroundApp {
    Initialize-ForegroundNative
    try {
        $pidValue = [NetGuardNative]::GetForegroundProcessId()
        if ($pidValue -le 0 -or $pidValue -eq $PID) { return $null }
        $proc = Get-Process -Id $pidValue -ErrorAction Stop
        if ($script:SystemProcessNames -contains $proc.ProcessName) { return $null }
        $path = $null
        try { $path = $proc.Path } catch { }
        if (-not $path) {
            try {
                $path = (Get-CimInstance Win32_Process -Filter "ProcessId=$pidValue" `
                    -ErrorAction Stop).ExecutablePath
            } catch { }
        }
        if (-not $path -or -not (Test-Path -LiteralPath $path)) { return $null }
        return [pscustomobject]@{ Name = $proc.ProcessName; Path = $path; Id = $pidValue }
    } catch {
        return $null
    }
}

# Pure decision mirrored in the test file: which program may pass now.
function Get-PassDecision {
    param(
        [string]$ForegroundPath,
        [string]$CurrentPassPath,
        [string]$GracePath,
        [datetime]$GraceUntilUtc,
        [datetime]$NowUtc,
        [bool]$ProtectionOn,
        [bool]$AllowAll
    )
    if (-not $ProtectionOn -or $AllowAll) {
        return [pscustomobject]@{ Pass = ''; Grace = ''; Action = 'none' }
    }
    if ($ForegroundPath -and $ForegroundPath -ne $CurrentPassPath) {
        $newGrace = ''
        if ($CurrentPassPath -and $CurrentPassPath -ne $ForegroundPath) {
            $newGrace = $CurrentPassPath
        }
        return [pscustomobject]@{ Pass = $ForegroundPath; Grace = $newGrace; Action = 'switch' }
    }
    if (-not $ForegroundPath -and $CurrentPassPath) {
        return [pscustomobject]@{ Pass = ''; Grace = $CurrentPassPath; Action = 'to-grace' }
    }
    if ($GracePath -and $NowUtc -ge $GraceUntilUtc) {
        return [pscustomobject]@{ Pass = $CurrentPassPath; Grace = ''; Action = 'grace-expired' }
    }
    return [pscustomobject]@{ Pass = $CurrentPassPath; Grace = $GracePath; Action = 'none' }
}

function New-NetGuardIcon {
    try {
        Add-Type -AssemblyName System.Drawing
        $bitmap = New-Object System.Drawing.Bitmap(32, 32)
        $g = [System.Drawing.Graphics]::FromImage($bitmap)
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $brush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(0, 128, 64))
        $g.FillEllipse($brush, 1, 1, 30, 30)
        $font = New-Object System.Drawing.Font('Segoe UI', 16, [System.Drawing.FontStyle]::Bold)
        $format = New-Object System.Drawing.StringFormat
        $format.Alignment = [System.Drawing.StringAlignment]::Center
        $format.LineAlignment = [System.Drawing.StringAlignment]::Center
        $g.DrawString('N', $font, [System.Drawing.Brushes]::White,
            (New-Object System.Drawing.RectangleF(0, 1, 32, 30)), $format)
        $g.Dispose(); $brush.Dispose(); $font.Dispose(); $format.Dispose()
        $script:TrayBitmap = $bitmap
        return [System.Drawing.Icon]::FromHandle($bitmap.GetHicon())
    } catch {
        return [System.Drawing.SystemIcons]::Shield
    }
}

function Get-StatusText {
    $cfg = Get-Config
    if (-not $cfg.protectionOn) {
        return 'Protection OFF - original settings restored'
    }
    if (Test-AllowAllActive -Cfg $cfg) {
        $until = [datetime]::Parse($cfg.allowAllUntilUtc).ToLocalTime()
        return "Allow-all until $($until.ToString('HH:mm')), then foreground-only"
    }
    $app = $script:CurrentPassName
    if (-not $app) { $app = 'none (desktop/system in front)' }
    $pinned = @($cfg.pinnedPaths).Count
    return "Foreground-only ON | Internet now: $app | Pinned apps: $pinned"
}

function Show-About {
    try {
        Add-Type -AssemblyName System.Windows.Forms
        Add-Type -AssemblyName System.Drawing
        $form = New-Object System.Windows.Forms.Form
        $form.Text = 'About Net Guard'
        $form.Width = 470; $form.Height = 360
        $form.StartPosition = 'CenterScreen'
        $form.FormBorderStyle = 'FixedDialog'
        $form.MaximizeBox = $false; $form.MinimizeBox = $false
        $label = New-Object System.Windows.Forms.Label
        $label.Left = 16; $label.Top = 14; $label.Width = 422; $label.Height = 190
        $label.Text = "Net Guard v$script:Version`r`n`r`n" +
            "Windows Update and background data are off. Only the app in " +
            "front of you may use the internet, plus apps you pin from " +
            "this tray menu (right for calls, downloads and sync).`r`n`r`n" +
            "Allow all for 1 hour opens everything temporarily. Restore " +
            "Everything puts every original setting back.`r`n`r`n$script:Credit"
        $form.Controls.Add($label)
        $btcButton = New-Object System.Windows.Forms.Button
        $btcButton.Left = 16; $btcButton.Top = 216; $btcButton.Width = 422; $btcButton.Height = 34
        $btcButton.Text = "Copy coffee tip (BTC): $script:CoffeeBtc"
        $btcButton.Add_Click({
            [System.Windows.Forms.Clipboard]::SetText($script:CoffeeBtc)
            $this.Text = 'BTC address copied'
        })
        $form.Controls.Add($btcButton)
        $ethButton = New-Object System.Windows.Forms.Button
        $ethButton.Left = 16; $ethButton.Top = 258; $ethButton.Width = 422; $ethButton.Height = 34
        $ethButton.Text = "Copy tip (ETH/BNB): $script:TipEth"
        $ethButton.Add_Click({
            [System.Windows.Forms.Clipboard]::SetText($script:TipEth)
            $this.Text = 'ETH/BNB address copied'
        })
        $form.Controls.Add($ethButton)
        $form.ShowDialog() | Out-Null
        $form.Dispose()
    } catch {
        Write-Log "About dialog failed: $($_.Exception.Message)"
    }
}

function Start-Tray {
    $createdNew = $false
    $mutex = $null
    try {
        $mutex = New-Object System.Threading.Mutex($true, "Net-Guard-Tray-$env:USERNAME", [ref]$createdNew)
    } catch {
        Write-Log "Tray mutex unavailable, proceeding without it: $($_.Exception.Message)"
        $createdNew = $true
    }
    if (-not $createdNew) {
        Write-Log 'Net Guard tray already running. This copy exits.'
        return
    }
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    Initialize-ForegroundNative

    $script:CurrentPassPath = ''
    $script:CurrentPassName = ''
    $script:GracePath = ''
    $script:GraceUntilUtc = [datetime]::MinValue
    $script:CompanionOn = $false

    $menu = New-Object System.Windows.Forms.ContextMenuStrip
    $statusItem = New-Object System.Windows.Forms.ToolStripMenuItem 'Net Guard'
    $statusItem.Enabled = $false
    $menu.Items.Add($statusItem) | Out-Null
    $menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $pinItem = New-Object System.Windows.Forms.ToolStripMenuItem 'Pin current app (always allow)'
    $pinItem.Add_Click({
        $app = $script:LastForegroundApp
        if (-not $app) { $app = Get-ForegroundApp }
        if (-not $app) {
            try {
                $script:TrayIcon.ShowBalloonTip(4000, 'Net Guard',
                    'Open the app first, then pin it from here while it is in front.',
                    [System.Windows.Forms.ToolTipIcon]::Info)
            } catch { }
            return
        }
        $cfg = Get-Config
        $pinned = @($cfg.pinnedPaths)
        if ($pinned -contains $app.Path) {
            $cfg.pinnedPaths = @($pinned | Where-Object { $_ -ne $app.Path })
            Write-Log "Unpinned $($app.Path)."
        } else {
            $cfg.pinnedPaths = $pinned + $app.Path
            Write-Log "Pinned $($app.Path) - always allowed."
        }
        Save-Config -Cfg $cfg
        Sync-PinnedRules
        Write-Report -Summary $null
    })
    $menu.Items.Add($pinItem) | Out-Null

    $allowItem = New-Object System.Windows.Forms.ToolStripMenuItem 'Allow all internet for 1 hour'
    $allowItem.Add_Click({
        $cfg = Get-Config
        $cfg.allowAllUntilUtc = [datetime]::UtcNow.AddHours(1).ToString('o')
        Save-Config -Cfg $cfg
        try {
            Set-NetFirewallProfile -Profile Domain, Private, Public `
                -DefaultOutboundAction Allow -ErrorAction Stop
        } catch {
            Write-Log "Allow-all failed: $($_.Exception.Message)"
        }
        Write-Log 'Allow-all internet for 1 hour chosen from tray. Updates stay off.'
        try {
            $script:TrayIcon.ShowBalloonTip(5000, 'Net Guard',
                'All internet allowed for 1 hour. Foreground-only resumes automatically.',
                [System.Windows.Forms.ToolTipIcon]::Info)
        } catch { }
    })
    $menu.Items.Add($allowItem) | Out-Null

    $resumeItem = New-Object System.Windows.Forms.ToolStripMenuItem 'Resume foreground-only now'
    $resumeItem.Add_Click({
        $cfg = Get-Config
        $cfg.allowAllUntilUtc = ''
        Save-Config -Cfg $cfg
        $null = Apply-Protection -Reason 'Resume from tray'
        Write-Log 'Foreground-only resumed from tray.'
    })
    $menu.Items.Add($resumeItem) | Out-Null
    $menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $reportItem = New-Object System.Windows.Forms.ToolStripMenuItem 'View Latest Report'
    $reportItem.Add_Click({
        try {
            Ensure-DataDir
            if (-not (Test-Path -LiteralPath $script:ReportFile)) { Write-Report -Summary $null }
            Start-Process -FilePath (Join-Path $script:WinDir 'System32\notepad.exe') `
                -ArgumentList "`"$script:ReportFile`"" | Out-Null
        } catch { Write-Log "Could not open report: $($_.Exception.Message)" }
    })
    $menu.Items.Add($reportItem) | Out-Null

    $logItem = New-Object System.Windows.Forms.ToolStripMenuItem 'View Log'
    $logItem.Add_Click({
        try {
            Ensure-DataDir
            if (-not (Test-Path -LiteralPath $script:LogFile)) { Write-Log 'Log opened.' }
            Start-Process -FilePath (Join-Path $script:WinDir 'System32\notepad.exe') `
                -ArgumentList "`"$script:LogFile`"" | Out-Null
        } catch { Write-Log "Could not open log: $($_.Exception.Message)" }
    })
    $menu.Items.Add($logItem) | Out-Null
    $menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $toggleItem = New-Object System.Windows.Forms.ToolStripMenuItem 'Restore Everything (turn protection off)'
    $toggleItem.Add_Click({
        $cfg = Get-Config
        if ($cfg.protectionOn) {
            $answer = [System.Windows.Forms.MessageBox]::Show(
                "Restore everything Net Guard changed?`r`n`r`nWindows Update, background apps, telemetry policies, metered connections and firewall rules go back to how they were before Net Guard. Your pinned app list is kept.",
                'Net Guard - Restore Everything',
                [System.Windows.Forms.MessageBoxButtons]::YesNo,
                [System.Windows.Forms.MessageBoxIcon]::Question)
            if ($answer -eq [System.Windows.Forms.DialogResult]::Yes) {
                Restore-Protection -Reason 'Tray restore'
                $script:CurrentPassPath = ''; $script:CurrentPassName = ''
                $script:GracePath = ''
                try {
                    $script:TrayIcon.ShowBalloonTip(5000, 'Net Guard',
                        'Everything restored. Protection is off.',
                        [System.Windows.Forms.ToolTipIcon]::Info)
                } catch { }
            }
        } else {
            $null = Apply-Protection -Reason 'Turned back on from tray'
            try {
                $script:TrayIcon.ShowBalloonTip(5000, 'Net Guard',
                    'Protection is back on: foreground-only internet.',
                    [System.Windows.Forms.ToolTipIcon]::Info)
            } catch { }
        }
    })
    $menu.Items.Add($toggleItem) | Out-Null

    $aboutItem = New-Object System.Windows.Forms.ToolStripMenuItem 'About Net Guard'
    $aboutItem.Add_Click({ Show-About })
    $menu.Items.Add($aboutItem) | Out-Null
    $menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $exitItem = New-Object System.Windows.Forms.ToolStripMenuItem 'Exit tray (protection stays on)'
    $exitItem.Add_Click({
        Write-Log 'Tray exit chosen. Foreground pass disabled; enforcement stays on.'
        $null = Set-ForegroundRule -DisplayName 'Net Guard Foreground App' -ProgramPath '' -Enabled $false
        $null = Set-ForegroundRule -DisplayName 'Net Guard Grace App' -ProgramPath '' -Enabled $false
        Set-CompanionRulesEnabled -Enabled $false
        try { $script:TrayIcon.Visible = $false } catch { }
        try { $script:TrayIcon.Dispose() } catch { }
        try { $script:AppContext.ExitThread() } catch { }
    })
    $menu.Items.Add($exitItem) | Out-Null

    $menu.Add_Opening({
        $statusItem.Text = Get-StatusText
        $cfg = Get-Config
        $toggleItem.Text = if ($cfg.protectionOn) {
            'Restore Everything (turn protection off)'
        } else {
            'Turn protection back on'
        }
        $app = $script:LastForegroundApp
        if ($app) {
            $pinItem.Text = if (@($cfg.pinnedPaths) -contains $app.Path) {
                "Stop always allowing $($app.Name)"
            } else {
                "Always allow $($app.Name) (pin for calls/downloads)"
            }
        } else {
            $pinItem.Text = 'Pin current app (open the app first)'
        }
    })

    $script:TrayIcon = New-Object System.Windows.Forms.NotifyIcon
    $script:TrayIcon.Icon = New-NetGuardIcon
    $script:TrayIcon.ContextMenuStrip = $menu
    $script:TrayIcon.Visible = $true
    $script:TrayIcon.Add_DoubleClick({
        try {
            $script:TrayIcon.ShowBalloonTip(5000, 'Net Guard', (Get-StatusText),
                [System.Windows.Forms.ToolTipIcon]::Info)
        } catch { }
    })

    $script:TickCount = 0
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 1000
    $timer.Add_Tick({
        try {
            $script:TickCount++
            $cfg = Get-Config
            $allowAll = Test-AllowAllActive -Cfg $cfg
            if ($cfg.allowAllUntilUtc -and -not $allowAll -and $cfg.protectionOn) {
                $cfg.allowAllUntilUtc = ''
                Save-Config -Cfg $cfg
                $null = Apply-Protection -Reason 'Allow-all expired'
                Write-Log 'Allow-all hour expired in tray. Foreground-only resumed.'
            }
            $app = Get-ForegroundApp
            if ($app) { $script:LastForegroundApp = $app }
            $foregroundPath = if ($app) { $app.Path } else { '' }
            $decision = Get-PassDecision -ForegroundPath $foregroundPath `
                -CurrentPassPath $script:CurrentPassPath -GracePath $script:GracePath `
                -GraceUntilUtc $script:GraceUntilUtc -NowUtc ([datetime]::UtcNow) `
                -ProtectionOn ([bool]$cfg.protectionOn) -AllowAll $allowAll
            if ($decision.Action -ne 'none') {
                if ($decision.Grace) {
                    $null = Set-ForegroundRule -DisplayName 'Net Guard Grace App' `
                        -ProgramPath $decision.Grace -Enabled $true
                    $script:GracePath = $decision.Grace
                    $script:GraceUntilUtc = [datetime]::UtcNow.AddSeconds([int]$cfg.graceSeconds)
                } else {
                    $null = Set-ForegroundRule -DisplayName 'Net Guard Grace App' `
                        -ProgramPath '' -Enabled $false
                    $script:GracePath = ''
                }
                $null = Set-ForegroundRule -DisplayName 'Net Guard Foreground App' `
                    -ProgramPath $decision.Pass -Enabled ([bool]$decision.Pass)
                $script:CurrentPassPath = $decision.Pass
                $script:CurrentPassName = if ($app -and $decision.Pass) { $app.Name } else { '' }
                Write-Log ("Foreground pass: {0} (grace: {1}, action: {2})." -f `
                    $(if ($decision.Pass) { $decision.Pass } else { 'none' }),
                    $(if ($script:GracePath) { $script:GracePath } else { 'none' }),
                    $decision.Action)
            }
            $wantCompanion = [bool]($cfg.protectionOn -and -not $allowAll -and
                ($script:CurrentPassPath -or $script:GracePath))
            if ($wantCompanion -ne $script:CompanionOn) {
                Set-CompanionRulesEnabled -Enabled $wantCompanion
                $script:CompanionOn = $wantCompanion
            }
            if (($script:TickCount % 30) -eq 0) {
                $text = 'Net Guard - ' + (Get-StatusText)
                if ($text.Length -gt 63) { $text = $text.Substring(0, 63) }
                $script:TrayIcon.Text = $text
            }
        } catch {
            Write-Log "Tray tick error: $($_.Exception.Message)"
        }
    })
    $timer.Start()

    Write-Log "Net Guard tray v$script:Version started (admin: $(Test-IsAdmin))."
    try {
        $script:TrayIcon.ShowBalloonTip(7000, 'Net Guard is on',
            'Background internet is off. Only the app in front of you can connect. Right-click the green N icon to pin an app or allow all for 1 hour.',
            [System.Windows.Forms.ToolTipIcon]::Info)
    } catch { }

    $script:AppContext = New-Object System.Windows.Forms.ApplicationContext
    [System.Windows.Forms.Application]::Run($script:AppContext)

    try { $timer.Stop(); $timer.Dispose() } catch { }
    try { if ($script:TrayIcon) { $script:TrayIcon.Visible = $false; $script:TrayIcon.Dispose() } } catch { }
    if ($mutex) { try { $mutex.ReleaseMutex(); $mutex.Dispose() } catch { } }
    Write-Log 'Net Guard tray stopped.'
}

# --------------------------------------------------------------------------
# Preflight, Setup and Cleanup (called by the installer)
# --------------------------------------------------------------------------
function Invoke-Preflight {
    try {
        $build = [Environment]::OSVersion.Version.Build
        try {
            $regBuild = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name CurrentBuild -ErrorAction Stop).CurrentBuild
            if ([int]$regBuild -gt 0) { $build = [int]$regBuild }
        } catch { }
        if ($build -lt 19041) {
            $msg = "Net Guard needs Windows 10 version 2004 (build 19041) or Windows 11. This PC reports build $build, so nothing was installed."
            Write-ResultFile @('Code=10', "Message=$msg")
            Write-Host $msg
            return 10
        }
        if (-not (Test-IsAdmin)) {
            $msg = 'Net Guard needs an administrator account to control the firewall and update services. Nothing was installed.'
            Write-ResultFile @('Code=11', "Message=$msg")
            Write-Host $msg
            return 11
        }
        $firewall = Get-Service -Name MpsSvc -ErrorAction SilentlyContinue
        if (-not $firewall) {
            $msg = 'Windows Defender Firewall service (MpsSvc) was not found, so Net Guard cannot block background traffic. Nothing was installed.'
            Write-ResultFile @('Code=12', "Message=$msg")
            Write-Host $msg
            return 12
        }
        $msg = "Preflight OK: Windows build $build, administrator, firewall service present ($($firewall.Status))."
        Write-ResultFile @('Code=0', "Message=$msg")
        Write-Host $msg
        return 0
    } catch {
        $msg = "Net Guard could not check this PC ($($_.Exception.Message)). Nothing was installed."
        Write-ResultFile @('Code=13', "Message=$msg")
        Write-Host $msg
        return 13
    }
}

function ConvertTo-XmlText {
    param([string]$Text)
    return [System.Security.SecurityElement]::Escape($Text)
}

function New-TaskXml {
    param(
        [string]$Description,
        [string]$TriggerXml,
        [string]$PrincipalXml,
        [string]$Arguments,
        [string]$ExecutionTimeLimit = 'PT30M'
    )
    $powershell = Join-Path $script:WinDir 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Omotoso Omotayo Olawande</Author>
    <Description>$(ConvertTo-XmlText $Description)</Description>
  </RegistrationInfo>
  <Triggers>
$TriggerXml
  </Triggers>
  <Principals>
$PrincipalXml
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>$ExecutionTimeLimit</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$(ConvertTo-XmlText $powershell)</Command>
      <Arguments>$(ConvertTo-XmlText $Arguments)</Arguments>
      <WorkingDirectory>$(ConvertTo-XmlText $script:InstallDir)</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"@
    return $xml
}

function Register-NetTask {
    param([string]$TaskName, [string]$Xml)
    $schtasks = Join-Path $script:WinDir 'System32\schtasks.exe'
    $xmlFile = Join-Path $env:TEMP ('net-guard-task-' + [guid]::NewGuid().ToString('N') + '.xml')
    try {
        [System.IO.File]::WriteAllText($xmlFile, $Xml, [System.Text.Encoding]::Unicode)
        $output = & $schtasks /Create /TN $TaskName /XML $xmlFile /F 2>&1 | Out-String
        $createCode = $LASTEXITCODE
        Write-Log "schtasks create '$TaskName' exit $createCode. $output"
        if ($createCode -ne 0) { return $false }
        $null = & $schtasks /Query /TN $TaskName 2>&1 | Out-String
        return ($LASTEXITCODE -eq 0)
    } catch {
        Write-Log "Registering task '$TaskName' failed: $($_.Exception.Message)"
        return $false
    } finally {
        Remove-Item -LiteralPath $xmlFile -Force -ErrorAction SilentlyContinue
    }
}

function Get-InteractiveUserName {
    try {
        $user = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).UserName
        if ($user) { return $user }
    } catch { }
    if ($env:USERDOMAIN -and $env:USERNAME) { return "$env:USERDOMAIN\$env:USERNAME" }
    return $env:USERNAME
}

function Stop-NetGuardProcesses {
    param([string]$Why)
    foreach ($p in (Get-NetGuardProcesses)) {
        try {
            Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop
            Write-Log "Stopped Net Guard process $($p.ProcessId) ($Why)."
        } catch {
            Write-Log "Could not stop Net Guard process $($p.ProcessId): $($_.Exception.Message)"
        }
    }
}

function Invoke-Setup {
    $results = @()
    Ensure-DataDir
    Write-Log "Setup started. InstallDir=$script:InstallDir Script=$script:ScriptPath"
    try {
        $icacls = Join-Path $script:WinDir 'System32\icacls.exe'
        $output = & $icacls $script:DataDir /inheritance:e `
            /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)M' 2>&1 | Out-String
        Write-Log "icacls exit $LASTEXITCODE. $output"
    } catch {
        Write-Log "Setting folder permissions failed: $($_.Exception.Message)"
    }

    Stop-NetGuardProcesses -Why 'install-over'
    Start-Sleep -Milliseconds 500

    # Apply protection first (records the original-state backup),
    # then wire up tray + enforcement so nothing is left half-on.
    $summary = Apply-Protection -Reason 'Install'
    $results += ('ServicesDisabled={0}' -f $summary.ServicesDisabled)
    $results += ('TasksDisabled={0}' -f $summary.TasksDisabled)
    $results += ('PoliciesSet={0}' -f $summary.PoliciesSet)
    $results += ('MeteredNetworks={0}' -f $summary.MeteredSet)
    $results += $(if ($summary.FirewallOk) { 'Firewall=ForegroundOnly' } else { 'Firewall=FAIL' })
    if (@($summary.ServicesFailed).Count -gt 0 -and $summary.ServicesFailed[0]) {
        $results += ('ServicesNotDisabled={0}' -f ($summary.ServicesFailed -join ','))
    }

    $interactiveUser = Get-InteractiveUserName
    Write-Log "Interactive user for the tray task: $interactiveUser"

    $trayTrigger = @"
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>$(ConvertTo-XmlText $interactiveUser)</UserId>
    </LogonTrigger>
"@
    # HighestAvailable: the tray manages firewall rules as you switch
    # apps, so it needs your administrator token (no UAC prompt at logon).
    $trayPrincipal = @"
    <Principal id="Author">
      <UserId>$(ConvertTo-XmlText $interactiveUser)</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
"@
    $trayArgs = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script:ScriptPath`" -Mode Tray -InstallDir `"$script:InstallDir`""
    $trayXml = New-TaskXml -Description 'Net Guard tray: only the foreground app (plus pinned apps) may use the internet.' `
        -TriggerXml $trayTrigger -PrincipalXml $trayPrincipal -Arguments $trayArgs `
        -ExecutionTimeLimit 'PT0S'
    $trayOk = Register-NetTask -TaskName $script:TrayTaskName -Xml $trayXml
    $results += $(if ($trayOk) { 'TrayTask=OK' } else { 'TrayTask=FAIL' })

    $startBoundary = (Get-Date).ToString('yyyy-MM-dd') + 'T00:05:00'
    $enforceTrigger = @"
    <BootTrigger>
      <Enabled>true</Enabled>
      <Delay>PT1M</Delay>
    </BootTrigger>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <Delay>PT2M</Delay>
    </LogonTrigger>
    <CalendarTrigger>
      <Enabled>true</Enabled>
      <StartBoundary>$startBoundary</StartBoundary>
      <Repetition>
        <Interval>PT15M</Interval>
        <Duration>P1D</Duration>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>
    </CalendarTrigger>
"@
    $enforcePrincipal = @"
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <LogonType>ServiceAccount</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
"@
    $enforceArgs = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script:ScriptPath`" -Mode Enforce -InstallDir `"$script:InstallDir`""
    $enforceXml = New-TaskXml -Description 'Net Guard enforcement: re-applies foreground-only internet, disabled update services and metered networks if anything drifts.' `
        -TriggerXml $enforceTrigger -PrincipalXml $enforcePrincipal -Arguments $enforceArgs `
        -ExecutionTimeLimit 'PT30M'
    $enforceOk = Register-NetTask -TaskName $script:EnforceTaskName -Xml $enforceXml
    $results += $(if ($enforceOk) { 'EnforceTask=OK' } else { 'EnforceTask=FAIL' })

    $trayStarted = 'No'
    try {
        $schtasks = Join-Path $script:WinDir 'System32\schtasks.exe'
        $null = & $schtasks /Run /TN $script:TrayTaskName 2>&1 | Out-String
        for ($i = 0; $i -lt 10 -and $trayStarted -eq 'No'; $i++) {
            foreach ($p in (Get-NetGuardProcesses)) {
                if ([string]$p.CommandLine -match '-Mode\s+Tray(\s|$)') { $trayStarted = 'Task' }
            }
            if ($trayStarted -eq 'No') { Start-Sleep -Seconds 1 }
        }
    } catch {
        Write-Log "Starting tray task failed: $($_.Exception.Message)"
    }
    if ($trayStarted -eq 'No') {
        try {
            $powershell = Join-Path $script:WinDir 'System32\WindowsPowerShell\v1.0\powershell.exe'
            Start-Process -FilePath $powershell -WindowStyle Hidden -ArgumentList `
                @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden',
                  '-File', "`"$script:ScriptPath`"", '-Mode', 'Tray',
                  '-InstallDir', "`"$script:InstallDir`"") | Out-Null
            Start-Sleep -Seconds 2
            foreach ($p in (Get-NetGuardProcesses)) {
                if ([string]$p.CommandLine -match '-Mode\s+Tray(\s|$)') { $trayStarted = 'DirectFallback' }
            }
        } catch {
            Write-Log "Direct tray start failed: $($_.Exception.Message)"
        }
    }
    $results += "TrayStarted=$trayStarted"
    Write-Log "Setup finished. $($results -join '; ')"
    Write-ResultFile $results
    if ($trayOk -and $enforceOk -and $summary.FirewallOk) { return 0 }
    return 20
}

function Invoke-Cleanup {
    Write-Log 'Cleanup started (uninstall). Restoring original state first.'
    # Restore before removing anything, in the user's context so HKCU
    # entries replay into the right hive.
    Restore-Protection -Reason 'Uninstall'
    Stop-NetGuardProcesses -Why 'uninstall'
    $schtasks = Join-Path $script:WinDir 'System32\schtasks.exe'
    foreach ($taskName in $script:TrayTaskName, $script:EnforceTaskName) {
        try {
            $output = & $schtasks /Delete /TN $taskName /F 2>&1 | Out-String
            Write-Log "schtasks delete '$taskName' exit $LASTEXITCODE. $output"
        } catch {
            Write-Log "Deleting task '$taskName' failed: $($_.Exception.Message)"
        }
    }
    Start-Sleep -Milliseconds 500
    try {
        if (Test-Path -LiteralPath $script:DataDir) {
            Remove-Item -LiteralPath $script:DataDir -Recurse -Force -ErrorAction Stop
        }
    } catch {
        Write-Host "Could not remove $($script:DataDir): $($_.Exception.Message)"
    }
    return 0
}

# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
$exitCode = 0
switch ($Mode) {
    'Tray'      { Start-Tray }
    'Enforce'   { Invoke-Enforce }
    'Apply'     { $null = Apply-Protection -Reason 'Manual apply' }
    'Restore'   { Restore-Protection -Reason 'Manual restore' }
    'Preflight' { $exitCode = Invoke-Preflight }
    'Setup'     { $exitCode = Invoke-Setup }
    'Cleanup'   { $exitCode = Invoke-Cleanup }
}
exit $exitCode
