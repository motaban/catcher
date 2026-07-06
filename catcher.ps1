#Requires -Version 7.4
#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [Parameter(Mandatory=$false)]
    [ValidateSet('Interactive','Service','Silent','Daemon','Install','Uninstall','Test')]
    [string]$Mode = 'Interactive',
    
    [Parameter(Mandatory=$false)]
    [switch]$Silent,
    
    [Parameter(Mandatory=$false)]
    [switch]$Help,
    
    [Parameter(Mandatory=$false)]
    [string]$ConfigPath = "$env:ProgramData\catcher\config\config.json",
    
    [Parameter(Mandatory=$false)]
    [string]$LogLevel = 'Info',
    
    [Parameter(Mandatory=$false)]
    [string]$Environment = 'Production',
    
    [Parameter(Mandatory=$false)]
    [string]$InstallPath = "$env:ProgramFiles\Catcher"
)

$ScriptPath = $MyInvocation.MyCommand.Path
$SignatureValid = $false

function Test-ScriptSignature {
    [CmdletBinding()]
    param()
    
    try {
        if (Get-Command -Name 'Get-AuthenticodeSignature' -ErrorAction SilentlyContinue) {
            $sig = Get-AuthenticodeSignature -FilePath $ScriptPath
            if ($sig -and $sig.Status -eq 'Valid') {
                $SignatureValid = $true
                return $true
            }
        }
        return $false
    } catch {
        return $false
    }
}

$sigCheck = Test-ScriptSignature
if (-not $sigCheck -and $Environment -eq 'Production' -and $Mode -ne 'Install') {
    Write-Warning "Script is not digitally signed. Enterprise environments may require signed scripts."
    if ($Help) { exit 0 }
}

if ($Help) {
    Write-Host @"
Catcher IDS v5.0.0 - Enterprise Intrusion Detection System

USAGE:
    .\Catcher-IDS.ps1 [OPTIONS]

OPTIONS:
    -Mode           Interactive | Service | Silent | Daemon | Install | Uninstall | Test (Default: Interactive)
    -Silent         Suppress all console output (logging only to file)
    -ConfigPath     Path to configuration file
    -LogLevel       Debug | Info | Warn | Error (Default: Info)
    -Environment    Development | Staging | Production (Default: Production)
    -InstallPath    Installation path (Default: $env:ProgramFiles\Catcher)
    -Help           Show this help message

INSTALLATION:
    .\Catcher-IDS.ps1 -Mode Install
    .\Catcher-IDS.ps1 -Mode Install -InstallPath "C:\Catcher"

TESTING:
    .\Catcher-IDS.ps1 -Mode Test

EXAMPLES:
    .\Catcher-IDS.ps1 -Mode Interactive
    .\Catcher-IDS.ps1 -Mode Service -Silent -Environment Production
    .\Catcher-IDS.ps1 -Mode Install -InstallPath "C:\ProgramData\Catcher"

"@
    exit 0
}

$VERSION = '5.0.0-Enterprise'
$DEVELOPER = 'M0TAB4N'
$SCRIPT_NAME = 'Catcher-IDS-Enterprise'
$StartTime = Get-Date
$Environment = $Environment
$IsService = $Mode -in @('Service', 'Daemon')
$IsSilent = $Silent -or $Mode -eq 'Service'
$Config = $null
$RateLimit = @{}
$UpdateCheckTime = $null
$CurrentVersion = $VERSION
$UpdateAvailable = $null
$UpdateInfo = $null
$TelemetryClient = $null
$IsInitialized = $false
$ServiceStopRequested = $false

if ($PSVersionTable.PSVersion.Major -lt 7 -or ($PSVersionTable.PSVersion.Major -eq 7 -and $PSVersionTable.PSVersion.Minor -lt 4)) {
    Write-Warning "PowerShell 7.4+ is recommended for optimal performance. Current version: $($PSVersionTable.PSVersion)"
}

$ENV_PATHS = @{
    Development = @{
        Base = "$PSScriptRoot\..\data"
        Config = "$PSScriptRoot\..\config"
        Logs = "$PSScriptRoot\..\logs"
        Database = "$PSScriptRoot\..\database"
        Reports = "$PSScriptRoot\..\reports"
        Rules = "$PSScriptRoot\..\rules"
        Backups = "$PSScriptRoot\..\backups"
        Plugins = "$PSScriptRoot\..\plugins"
        Cache = "$PSScriptRoot\..\cache"
        Temp = "$PSScriptRoot\..\temp"
        Evidence = "$PSScriptRoot\..\evidence"
        Archives = "$PSScriptRoot\..\archives"
        Modules = "$PSScriptRoot\..\modules"
    }
    Staging = @{
        Base = "$env:ProgramData\catcher\staging"
        Config = "$env:ProgramData\catcher\staging\config"
        Logs = "$env:ProgramData\catcher\staging\logs"
        Database = "$env:ProgramData\catcher\staging\database"
        Reports = "$env:ProgramData\catcher\staging\reports"
        Rules = "$env:ProgramData\catcher\staging\rules"
        Backups = "$env:ProgramData\catcher\staging\backups"
        Plugins = "$env:ProgramData\catcher\staging\plugins"
        Cache = "$env:ProgramData\catcher\staging\cache"
        Temp = "$env:ProgramData\catcher\staging\temp"
        Evidence = "$env:ProgramData\catcher\staging\evidence"
        Archives = "$env:ProgramData\catcher\staging\archives"
        Modules = "$env:ProgramData\catcher\staging\modules"
    }
    Production = @{
        Base = "$env:ProgramData\catcher"
        Config = "$env:ProgramData\catcher\config"
        Logs = "$env:ProgramData\catcher\logs"
        Database = "$env:ProgramData\catcher\database"
        Reports = "$env:ProgramData\catcher\reports"
        Rules = "$env:ProgramData\catcher\rules"
        Backups = "$env:ProgramData\catcher\backups"
        Plugins = "$env:ProgramData\catcher\plugins"
        Cache = "$env:ProgramData\catcher\cache"
        Temp = "$env:ProgramData\catcher\temp"
        Evidence = "$env:ProgramData\catcher\evidence"
        Archives = "$env:ProgramData\catcher\archives"
        Modules = "$env:ProgramData\catcher\modules"
    }
}

$BASE_CONFIG = $ENV_PATHS[$Environment]
if (-not $BASE_CONFIG) {
    $BASE_CONFIG = $ENV_PATHS['Production']
}

$BASE_DIR = $BASE_CONFIG.Base

$DIRS = @{}
foreach ($key in $BASE_CONFIG.Keys) {
    $DIRS[$key] = $BASE_CONFIG[$key]
}

foreach ($dir in $DIRS.Values) {
    if (-not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
}

$FILES = @{
    Database = "$($DIRS.Database)\catcher.db"
    Config = $ConfigPath
    MainLog = "$($DIRS.Logs)\catcher.log"
    AlertLog = "$($DIRS.Logs)\alerts.log"
    AuditLog = "$($DIRS.Logs)\audit.log"
    ErrorLog = "$($DIRS.Logs)\errors.log"
    Blacklist = "$($DIRS.Config)\blacklist.txt"
    Whitelist = "$($DIRS.Config)\whitelist.txt"
    Rules = "$($DIRS.Rules)\rules.json"
    CustomSigs = "$($DIRS.Rules)\custom_signatures.json"
    PluginsManifest = "$($DIRS.Plugins)\manifest.json"
    Telemetry = "$($DIRS.Cache)\telemetry.json"
    PID = "$($DIRS.Cache)\catcher.pid"
    VersionInfo = "$($DIRS.Base)\version.txt"
    UpdateCache = "$($DIRS.Cache)\update.json"
}

function Write-CatcherLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [ValidateSet('Debug', 'Info', 'Warn', 'Error', 'Alert', 'Critical', 'Audit')]
        [string]$Level,
        
        [Parameter(Mandatory=$true)]
        [string]$Message,
        
        [string]$Category = 'General',
        [hashtable]$Context = @{},
        [switch]$NoConsole
    )
    
    $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff'
    $logString = "[$Level] $timestamp - $Message"
    if ($Context.Count -gt 0) {
        $contextString = ($Context.Keys | ForEach-Object { "$_=$($Context[$_])" }) -join ','
        $logString += " | $contextString"
    }
    
    if (-not $NoConsole -and -not $IsSilent) {
        $color = switch ($Level) {
            'Debug' { 'Gray' }
            'Info' { 'Cyan' }
            'Warn' { 'Yellow' }
            'Error' { 'Red' }
            'Alert' { 'DarkYellow' }
            'Critical' { 'DarkRed' }
            'Audit' { 'Magenta' }
            default { 'White' }
        }
        Write-Host $logString -ForegroundColor $color
    }
    
    try {
        switch ($Level) {
            'Debug' { $logString | Add-Content -Path "$($DIRS.Logs)\debug.log" -ErrorAction SilentlyContinue }
            'Error' { $logString | Add-Content -Path $FILES.ErrorLog -ErrorAction SilentlyContinue }
            'Alert' { 
                $logString | Add-Content -Path $FILES.AlertLog -ErrorAction SilentlyContinue
                $logString | Add-Content -Path $FILES.MainLog -ErrorAction SilentlyContinue
            }
            'Critical' {
                $logString | Add-Content -Path $FILES.AlertLog -ErrorAction SilentlyContinue
                $logString | Add-Content -Path $FILES.MainLog -ErrorAction SilentlyContinue
            }
            'Audit' {
                $logString | Add-Content -Path $FILES.AuditLog -ErrorAction SilentlyContinue
                $logString | Add-Content -Path $FILES.MainLog -ErrorAction SilentlyContinue
            }
            default {
                $logString | Add-Content -Path $FILES.MainLog -ErrorAction SilentlyContinue
            }
        }
    } catch {}
}

function Write-CatcherDebug { param($m,$c='General') Write-CatcherLog -Level Debug -Message $m -Category $c }
function Write-CatcherInfo { param($m,$c='General') Write-CatcherLog -Level Info -Message $m -Category $c }
function Write-CatcherWarn { param($m,$c='General') Write-CatcherLog -Level Warn -Message $m -Category $c }
function Write-CatcherError { param($m,$c='General') Write-CatcherLog -Level Error -Message $m -Category $c }
function Write-CatcherAlert { param($m,$c='Security') Write-CatcherLog -Level Alert -Message $m -Category $c }
function Write-CatcherCritical { param($m,$c='Security') Write-CatcherLog -Level Critical -Message $m -Category $c }
function Write-CatcherAudit { param($m,$c='Audit') Write-CatcherLog -Level Audit -Message $m -Category $c }

function Initialize-CatcherConfig {
    [CmdletBinding()]
    param()
    
    Write-CatcherInfo 'Initializing configuration system'
    
    try {
        if (-not (Test-Path $FILES.Config)) {
            $defaultConfig = @{
                version = $VERSION
                environment = $Environment
                mode = $Mode
                
                logging = @{
                    level = $LogLevel
                    max_file_size_mb = 50
                    max_files = 10
                    include_debug = ($LogLevel -eq 'Debug')
                }
                
                auto_update = @{
                    enabled = $true
                    rules_repo = 'https://api.github.com/repos/motaban/catcher-rules/contents/rules'
                    check_interval_hours = 6
                    backup_before_update = $true
                    signature_version = 1
                    self_update_enabled = $true
                    self_update_repo = 'https://api.github.com/repos/motaban/catcher-ids/releases/latest'
                    self_update_interval_hours = 24
                }
                
                telemetry = @{
                    enabled = $false
                    anonymize = $true
                    send_interval_hours = 24
                    endpoint = 'https://telemetry.catcher-ids.com/api/v1/collect'
                }
                
                windows_defender = @{
                    enabled = $true
                    scan_on_detect = $true
                    scan_type = 'QuickScan'
                    quarantine = $true
                }
                
                auto_block = $true
                auto_response = @{
                    enabled = $true
                    kill_process = $true
                    isolate_process = $false
                    collect_evidence = $true
                    max_response_actions = 5
                    response_cooldown_seconds = 300
                }
                
                reputation = @{
                    threshold_critical = -70
                    threshold_high = -40
                    threshold_medium = -20
                    cache_ttl_minutes = 5
                    external_lookup = $true
                }
                
                scan_interval = 60
                max_events = 200
                data_retention_days = 30
                
                real_time_monitoring = @{
                    enabled = $true
                    provider = 'Get-WinEvent'
                    poll_interval = 5
                    log_sources = @('Security', 'Application', 'System', 'Windows PowerShell', 'Microsoft-Windows-Sysmon/Operational')
                    max_events_per_poll = 100
                }
                
                ml_engine = @{
                    enabled = $true
                    anomaly_threshold = 0.7
                    training_data = "$($DIRS.Database)\training_data.json"
                    auto_train = $true
                    training_interval_hours = 24
                    model_version = 1
                }
                
                behavioral_analysis = @{
                    enabled = $true
                    monitor_processes = $true
                    monitor_network = $true
                    monitor_file_system = $true
                    process_history_days = 7
                    max_history = 10000
                }
                
                virus_total = @{
                    enabled = $false
                    api_key = ''
                    scan_on_detect = $true
                    scan_on_hash = $true
                    rate_limit = 4
                }
                
                notifications = @{
                    email = @{ 
                        enabled = $false
                        smtp = ''
                        to = ''
                        from = "catcher@$env:COMPUTERNAME"
                        username = ''
                        password = ''
                        use_ssl = $true
                        port = 587
                    }
                    slack = @{ enabled = $false; webhook = '' }
                    telegram = @{ enabled = $false; bot_token = ''; chat_id = '' }
                    teams = @{ enabled = $false; webhook = '' }
                    discord = @{ enabled = $false; webhook = '' }
                }
                
                geoip = @{
                    enabled = $true
                    provider = 'ip-api.com'
                    cache_days = 7
                    fallback_provider = 'ipinfo.io'
                }
                
                backup = @{
                    enabled = $true
                    days_to_keep = 7
                    hour = '02:00'
                    compress = $true
                    include_evidence = $true
                }
                
                reports = @{
                    enabled = $true
                    format = 'html'
                    auto_generate = $true
                    max_reports = 10
                    include_charts = $true
                }
                
                web_dashboard = @{
                    enabled = $true
                    port = 8080
                    auth_enabled = $true
                    username = 'admin'
                    password_hash = ''
                    refresh_interval = 30
                    https = $false
                    rate_limit = @{
                        enabled = $true
                        max_requests_per_minute = 60
                        block_duration_minutes = 5
                    }
                }
                
                mitre_attack = @{
                    enabled = $true
                    detect_techniques = $true
                    techniques = @('T1003','T1021','T1047','T1059','T1086','T1190','T1210','T1486','T1496')
                    framework_version = '12.1'
                }
                
                persistence = @{
                    enabled = $true
                    check_run_keys = $true
                    check_scheduled_tasks = $true
                    check_services = $true
                    check_startup_folder = $true
                    check_wmi_persistence = $true
                    auto_remove = $false
                    monitor_interval_seconds = 300
                }
                
                services = @{
                    ssh = @{ enabled = $true; max_failures = 3; window = 300 }
                    rdp = @{ enabled = $true; max_failures = 3; window = 300 }
                    smb = @{ enabled = $true; max_failures = 5; window = 300 }
                    web = @{ enabled = $true; max_failures = 10; window = 300 }
                    ftp = @{ enabled = $true; max_failures = 5; window = 300 }
                    mysql = @{ enabled = $true; max_failures = 10; window = 300 }
                    mssql = @{ enabled = $true; max_failures = 10; window = 300 }
                }
                
                detection = @{
                    port_scan_threshold = 50
                    process_suspicious = @('nc.exe','ncat.exe','mimikatz.exe','psexec.exe','powershell.exe')
                    malware_miners = @('xmr-stak','cpuminer','minerd','ethminer')
                    ransomware_patterns = @('*.encrypted','*.locked','*.crypt')
                    suspicious_processes = @(
                        'mimikatz.exe','psexec.exe','nc.exe','ncat.exe',
                        'wmic.exe','cscript.exe','powershell.exe','cmd.exe',
                        'regsvr32.exe','rundll32.exe','mshta.exe','bitsadmin.exe',
                        'certutil.exe','schtasks.exe','wget.exe','curl.exe',
                        'plink.exe','winscp.exe','procdump.exe','strings.exe'
                    )
                    process_allowlist = @('svchost.exe','services.exe','lsass.exe','winlogon.exe','explorer.exe')
                    network_allowlist = @('127.0.0.1','::1','localhost')
                }
                
                process_analysis = @{
                    enabled = $true
                    max_history = 1000
                    monitor_new_processes = $true
                    calculate_hashes = $true
                    detect_injection = $true
                    detect_hollowing = $true
                    detect_credential_dumping = $true
                }
                
                service_watchdog = @{
                    enabled = $true
                    check_interval_seconds = 60
                    restart_on_failure = $true
                    max_restarts = 3
                    critical_services = @('EventLog','WinRM','Spooler')
                }
                
                modules = @{
                    enabled = $true
                    auto_load = $true
                    module_path = $DIRS.Modules
                    allowed_modules = @()
                    blocked_modules = @()
                }
            }
            
            $defaultConfig | ConvertTo-Json -Depth 10 | Out-File -Encoding utf8 $FILES.Config
            Write-CatcherInfo 'Default configuration file created'
        }
        
        $configContent = Get-Content $FILES.Config -Raw -ErrorAction Stop
        if ($configContent) {
            $Config = $configContent | ConvertFrom-Json -ErrorAction Stop
            Write-CatcherInfo 'Configuration loaded successfully'
        } else {
            throw 'Configuration file is empty'
        }
        
        if ($LogLevel -eq 'Debug') {
            $Config.logging.include_debug = $true
        }
        
        return $true
        
    } catch {
        Write-CatcherError "Failed to initialize configuration: $_" -Context @{ Error = $_.ToString() }
        return $false
    }
}

function Update-CatcherConfig {
    [CmdletBinding()]
    param(
        [hashtable]$Updates,
        [switch]$Save
    )
    
    try {
        if ($Updates) {
            foreach ($key in $Updates.Keys) {
                if ($Config.PSObject.Properties.Name -contains $key) {
                    $Config.$key = $Updates[$key]
                }
            }
        }
        
        if ($Save) {
            $Config | ConvertTo-Json -Depth 10 | Out-File -Encoding utf8 $FILES.Config
            Write-CatcherInfo 'Configuration saved'
        }
        
        return $true
    } catch {
        Write-CatcherError "Failed to update configuration: $_"
        return $false
    }
}

function Check-RateLimit {
    [CmdletBinding()]
    param(
        [string]$ClientId,
        [string]$Endpoint,
        [int]$MaxRequests = 60,
        [int]$TimeWindowSeconds = 60
    )
    
    $key = "$ClientId|$Endpoint"
    $now = Get-Date
    
    if (-not $RateLimit.ContainsKey($key)) {
        $RateLimit[$key] = @{
            requests = @()
            blocked_until = $null
        }
    }
    
    $state = $RateLimit[$key]
    
    if ($state.blocked_until -and $state.blocked_until -gt $now) {
        return @{
            Allowed = $false
            Reason = "Rate limit exceeded. Blocked until $($state.blocked_until)"
            RetryAfter = [int](($state.blocked_until - $now).TotalSeconds)
        }
    }
    
    $state.requests = $state.requests | Where-Object { $_ -gt $now.AddSeconds(-$TimeWindowSeconds) }
    $state.requests += $now
    
    if ($state.requests.Count -gt $MaxRequests) {
        $blockDuration = [int]$Config.web_dashboard.rate_limit.block_duration_minutes
        $state.blocked_until = $now.AddMinutes($blockDuration)
        
        Write-CatcherWarn "Rate limit exceeded for ${ClientId} on ${Endpoint}. Blocked for ${blockDuration} minutes"
        
        return @{
            Allowed = $false
            Reason = "Rate limit exceeded"
            RetryAfter = $blockDuration * 60
        }
    }
    
    $RateLimit[$key] = $state
    return @{
        Allowed = $true
        Remaining = $MaxRequests - $state.requests.Count
    }
}

function Check-CatcherUpdate {
    [CmdletBinding()]
    param(
        [switch]$Force
    )
    
    if (-not $Config.auto_update.self_update_enabled -and -not $Force) {
        Write-CatcherDebug 'Self-update disabled, skipping check'
        return $null
    }
    
    $lastCheck = $UpdateCheckTime
    $checkInterval = $Config.auto_update.self_update_interval_hours
    
    if (-not $Force -and $lastCheck -and (Get-Date) - $lastCheck -lt (New-TimeSpan -Hours $checkInterval)) {
        Write-CatcherDebug "Update check skipped (last checked: $lastCheck)"
        return $null
    }
    
    Write-CatcherInfo 'Checking for Catcher updates...'
    $UpdateCheckTime = Get-Date
    
    try {
        $repoUrl = $Config.auto_update.self_update_repo
        $response = Invoke-RestMethod -Uri $repoUrl -ErrorAction Stop
        
        if ($response -and $response.tag_name) {
            $latestVersion = $response.tag_name -replace '^v', ''
            $currentVersion = $VERSION -replace '-Enterprise$', ''
            
            $UpdateInfo = @{
                LatestVersion = $latestVersion
                CurrentVersion = $currentVersion
                ReleaseNotes = $response.body
                DownloadUrl = $response.assets | Where-Object { $_.name -match '\.ps1$' } | Select-Object -First 1 -ExpandProperty browser_download_url
                PublishedAt = $response.published_at
                IsUpdateAvailable = $false
            }
            
            if ([Version]$latestVersion -gt [Version]$currentVersion) {
                $UpdateInfo.IsUpdateAvailable = $true
                $UpdateAvailable = $true
                Write-CatcherInfo "Update available: v${latestVersion} (current: v${currentVersion})"
                
                $UpdateInfo | ConvertTo-Json -Depth 10 | Out-File -Encoding utf8 $FILES.UpdateCache
            } else {
                Write-CatcherInfo 'No updates available'
                $UpdateAvailable = $false
            }
            
            return $UpdateInfo
        }
        
        return $null
        
    } catch {
        Write-CatcherWarn "Failed to check for updates: $_"
        return $null
    }
}

function Install-CatcherUpdate {
    [CmdletBinding()]
    param(
        [switch]$Force
    )
    
    try {
        $updateInfo = if (Test-Path $FILES.UpdateCache) {
            Get-Content $FILES.UpdateCache -Raw | ConvertFrom-Json
        } else {
            Check-CatcherUpdate -Force
        }
        
        if (-not $updateInfo -or -not $updateInfo.IsUpdateAvailable) {
            Write-CatcherWarn 'No update available'
            return $false
        }
        
        Write-CatcherInfo "Installing Catcher update v$($updateInfo.LatestVersion)..."
        
        $tempDir = Join-Path $DIRS.Temp "update_$(Get-Date -Format 'yyyyMMddHHmmss')"
        New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
        
        try {
            $scriptPath = Join-Path $tempDir 'Catcher-IDS.ps1'
            
            if ($updateInfo.DownloadUrl) {
                Write-CatcherInfo "Downloading update from: $($updateInfo.DownloadUrl)"
                Invoke-WebRequest -Uri $updateInfo.DownloadUrl -OutFile $scriptPath -ErrorAction Stop
            } else {
                Write-CatcherWarn 'No download URL available'
                return $false
            }
            
            Write-CatcherInfo "Backing up current script..."
            $backupPath = Join-Path $DIRS.Backups "catcher_backup_$(Get-Date -Format 'yyyyMMdd_HHmmss').ps1"
            Copy-Item -Path $ScriptPath -Destination $backupPath -Force
            
            Write-CatcherInfo "Installing updated script..."
            Copy-Item -Path $scriptPath -Destination $ScriptPath -Force
            
            Write-CatcherInfo "Update installed successfully!"
            Write-CatcherInfo "Current version: v${VERSION} -> New version: v$($updateInfo.LatestVersion)"
            
            $updateInfo.LatestVersion | Out-File -Encoding utf8 $FILES.VersionInfo
            
            Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
            
            Write-CatcherAudit "Self-update: v${VERSION} -> v$($updateInfo.LatestVersion)"
            
            if ($Mode -ne 'Service' -and $Mode -ne 'Daemon') {
                Write-Host "`nUpdate installed. Please restart Catcher to apply changes." -ForegroundColor Yellow
                Write-Host "   To apply update, run: .\Catcher-IDS.ps1 -Mode $Mode" -ForegroundColor Yellow
            }
            
            return $true
            
        } catch {
            Write-CatcherError "Failed to install update: $_"
            return $false
        }
    } catch {
        Write-CatcherError "Failed to install update: $_"
        return $false
    }
}

$SqliteConnection = $null

function Initialize-SqliteSystem {
    [CmdletBinding()]
    param()
    
    Write-CatcherInfo 'Initializing SQLite database system'
    
    try {
        $loaded = $false
        $assemblies = [System.AppDomain]::CurrentDomain.GetAssemblies()
        foreach ($asm in $assemblies) {
            if ($asm.FullName -like '*System.Data.SQLite*') {
                $loaded = $true
                break
            }
        }
        
        if (-not $loaded) {
            $methods = @(
                { Add-Type -AssemblyName 'System.Data.SQLite' -ErrorAction SilentlyContinue },
                { [System.Reflection.Assembly]::LoadWithPartialName('System.Data.SQLite') | Out-Null }
            )
            
            foreach ($method in $methods) {
                try {
                    & $method
                    if ([System.AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.FullName -like '*System.Data.SQLite*' }) {
                        $loaded = $true
                        break
                    }
                } catch {}
            }
        }
        
        $dbFile = $FILES.Database
        if (-not (Test-Path $dbFile)) {
            New-Item -ItemType File -Path $dbFile -Force | Out-Null
        }
        
        $sql = @"
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source_ip TEXT,
    service TEXT,
    attack_type TEXT,
    severity TEXT,
    confidence INTEGER,
    details TEXT,
    geo_country TEXT,
    geo_city TEXT,
    isp TEXT,
    blocked INTEGER DEFAULT 0,
    mitre_technique TEXT,
    behavioral_score INTEGER,
    reputation_score INTEGER,
    processed INTEGER DEFAULT 0,
    hash TEXT,
    file_path TEXT,
    pid INTEGER,
    event_id INTEGER,
    evidence_path TEXT
);

CREATE TABLE IF NOT EXISTS processes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pid INTEGER,
    name TEXT,
    path TEXT,
    command_line TEXT,
    parent_pid INTEGER,
    start_time TEXT,
    behavioral_score INTEGER,
    is_suspicious INTEGER DEFAULT 0,
    detected_at TEXT,
    hash TEXT,
    mitre_techniques TEXT,
    file_version TEXT,
    company_name TEXT,
    product_name TEXT
);

CREATE TABLE IF NOT EXISTS network_connections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    source_ip TEXT,
    source_port INTEGER,
    dest_ip TEXT,
    dest_port INTEGER,
    protocol TEXT,
    process_id INTEGER,
    process_name TEXT,
    is_suspicious INTEGER DEFAULT 0,
    bytes_sent INTEGER,
    bytes_received INTEGER,
    connection_duration INTEGER,
    threat_score INTEGER
);

CREATE TABLE IF NOT EXISTS reputation (
    ip TEXT PRIMARY KEY,
    score INTEGER,
    first_seen TEXT,
    last_seen TEXT,
    total_incidents INTEGER,
    categories TEXT,
    country TEXT,
    asn TEXT,
    risk_level TEXT,
    last_check TEXT,
    external_data TEXT
);

CREATE TABLE IF NOT EXISTS persistence_mechanisms (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    detected_at TEXT,
    type TEXT,
    name TEXT,
    path TEXT,
    command TEXT,
    is_suspicious INTEGER DEFAULT 0,
    confidence INTEGER,
    mitre_technique TEXT,
    removed INTEGER DEFAULT 0,
    evidence_path TEXT,
    hash TEXT
);

CREATE TABLE IF NOT EXISTS mitre_attacks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    technique_id TEXT,
    technique_name TEXT,
    tactic TEXT,
    source_ip TEXT,
    target TEXT,
    severity TEXT,
    details TEXT,
    confidence INTEGER,
    evidence TEXT
);

CREATE TABLE IF NOT EXISTS ml_anomalies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    feature TEXT,
    value REAL,
    expected_value REAL,
    deviation REAL,
    confidence REAL,
    details TEXT,
    severity TEXT,
    model_version INTEGER
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    severity TEXT,
    message TEXT,
    source_ip TEXT,
    service TEXT,
    acknowledged INTEGER DEFAULT 0,
    escalated INTEGER DEFAULT 0,
    response_taken TEXT,
    resolution TEXT
);

CREATE TABLE IF NOT EXISTS auto_responses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    action TEXT,
    target TEXT,
    reason TEXT,
    successful INTEGER DEFAULT 0,
    details TEXT,
    response_time_ms INTEGER,
    evidence_path TEXT
);

CREATE TABLE IF NOT EXISTS detection_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT UNIQUE,
    name TEXT,
    description TEXT,
    pattern TEXT,
    severity TEXT,
    mitre_technique TEXT,
    enabled INTEGER DEFAULT 1,
    created_at TEXT,
    updated_at TEXT,
    version INTEGER,
    author TEXT
);

CREATE TABLE IF NOT EXISTS telemetry (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    event_type TEXT,
    data TEXT,
    anonymized INTEGER DEFAULT 0,
    sent INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS health_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    component TEXT,
    status TEXT,
    details TEXT,
    duration_ms INTEGER
);

CREATE TABLE IF NOT EXISTS plugin_executions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    plugin_name TEXT,
    action TEXT,
    duration_ms INTEGER,
    success INTEGER DEFAULT 0,
    result TEXT
);

CREATE INDEX IF NOT EXISTS idx_incidents_ip ON incidents(source_ip);
CREATE INDEX IF NOT EXISTS idx_incidents_timestamp ON incidents(timestamp);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);
CREATE INDEX IF NOT EXISTS idx_processes_pid ON processes(pid);
CREATE INDEX IF NOT EXISTS idx_processes_name ON processes(name);
CREATE INDEX IF NOT EXISTS idx_network_dest_ip ON network_connections(dest_ip);
CREATE INDEX IF NOT EXISTS idx_network_timestamp ON network_connections(timestamp);
CREATE INDEX IF NOT EXISTS idx_reputation_score ON reputation(score);
CREATE INDEX IF NOT EXISTS idx_reputation_risk ON reputation(risk_level);
CREATE INDEX IF NOT EXISTS idx_persistence_type ON persistence_mechanisms(type);
CREATE INDEX IF NOT EXISTS idx_mitre_technique ON mitre_attacks(technique_id);
CREATE INDEX IF NOT EXISTS idx_ml_anomalies_timestamp ON ml_anomalies(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_acknowledged ON alerts(acknowledged);
CREATE INDEX IF NOT EXISTS idx_detection_rules_enabled ON detection_rules(enabled);
CREATE INDEX IF NOT EXISTS idx_telemetry_timestamp ON telemetry(timestamp);
CREATE INDEX IF NOT EXISTS idx_health_checks_timestamp ON health_checks(timestamp);

CREATE TRIGGER IF NOT EXISTS update_reputation_on_incident
AFTER INSERT ON incidents
WHEN NEW.source_ip IS NOT NULL AND NEW.source_ip != ''
BEGIN
    INSERT OR REPLACE INTO reputation (ip, score, total_incidents, last_seen, risk_level, last_check)
    VALUES (
        NEW.source_ip,
        COALESCE((SELECT score FROM reputation WHERE ip = NEW.source_ip), 0) - 
            CASE NEW.severity
                WHEN 'CRITICAL' THEN 20
                WHEN 'HIGH' THEN 12
                WHEN 'MEDIUM' THEN 6
                ELSE 3
            END,
        COALESCE((SELECT total_incidents FROM reputation WHERE ip = NEW.source_ip), 0) + 1,
        datetime('now'),
        CASE 
            WHEN COALESCE((SELECT score FROM reputation WHERE ip = NEW.source_ip), 0) - 
                CASE NEW.severity
                    WHEN 'CRITICAL' THEN 20
                    WHEN 'HIGH' THEN 12
                    WHEN 'MEDIUM' THEN 6
                    ELSE 3
                END < -70 THEN 'CRITICAL'
            WHEN COALESCE((SELECT score FROM reputation WHERE ip = NEW.source_ip), 0) - 
                CASE NEW.severity
                    WHEN 'CRITICAL' THEN 20
                    WHEN 'HIGH' THEN 12
                    WHEN 'MEDIUM' THEN 6
                    ELSE 3
                END < -40 THEN 'HIGH'
            WHEN COALESCE((SELECT score FROM reputation WHERE ip = NEW.source_ip), 0) - 
                CASE NEW.severity
                    WHEN 'CRITICAL' THEN 20
                    WHEN 'HIGH' THEN 12
                    WHEN 'MEDIUM' THEN 6
                    ELSE 3
                END < -20 THEN 'MEDIUM'
            ELSE 'LOW'
        END,
        datetime('now')
    );
END;

CREATE TRIGGER IF NOT EXISTS log_auto_response
AFTER INSERT ON auto_responses
BEGIN
    INSERT INTO alerts (timestamp, severity, message, source_ip, service, acknowledged)
    VALUES (
        datetime('now'),
        'INFO',
        'Auto-response executed: ' || NEW.action || ' on ' || NEW.target,
        'localhost',
        'AutoResponse',
        0
    );
END;
"@
        
        Execute-SqliteQuery -Query $sql -NoReturn
        Write-CatcherInfo 'SQLite database initialized successfully'
        return $true
        
    } catch {
        Write-CatcherError "Failed to initialize SQLite: $_"
        return $false
    }
}

function Get-SqliteConnection {
    [CmdletBinding()]
    param()
    
    if ($SqliteConnection -and $SqliteConnection.State -eq 'Open') {
        return $SqliteConnection
    }
    
    try {
        if ([System.AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.FullName -like '*System.Data.SQLite*' }) {
            $cs = "Data Source=$($FILES.Database);Version=3;FailIfMissing=False;"
            $SqliteConnection = New-Object System.Data.SQLite.SQLiteConnection($cs)
            $SqliteConnection.Open()
            return $SqliteConnection
        }
    } catch {
        Write-CatcherError "SQLite connection failed: $_"
    }
    return $null
}

function Execute-SqliteQuery {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$Query,
        
        [hashtable]$Parameters,
        
        [switch]$NoReturn,
        
        [int]$RetryCount = 3,
        
        [int]$RetryDelay = 1000
    )
    
    for ($i = 0; $i -lt $RetryCount; $i++) {
        try {
            $conn = Get-SqliteConnection
            if ($conn) {
                $cmd = $conn.CreateCommand()
                $cmd.CommandText = $Query
                
                if ($Parameters) {
                    foreach ($key in $Parameters.Keys) {
                        $p = $cmd.CreateParameter()
                        $p.ParameterName = "@$key"
                        $p.Value = ($Parameters[$key] -replace "'", "''")
                        $cmd.Parameters.Add($p) | Out-Null
                    }
                }
                
                if ($NoReturn) {
                    $cmd.ExecuteNonQuery() | Out-Null
                    return $null
                } else {
                    $reader = $cmd.ExecuteReader()
                    $results = @()
                    while ($reader.Read()) {
                        $row = @{}
                        for ($j = 0; $j -lt $reader.FieldCount; $j++) {
                            $row[$reader.GetName($j)] = $reader[$j]
                        }
                        $results += $row
                    }
                    $reader.Close()
                    return $results
                }
            } else {
                return Execute-FallbackQuery -Query $Query -Parameters $Parameters -NoReturn:$NoReturn
            }
        } catch {
            if ($i -lt $RetryCount - 1) {
                Write-CatcherDebug "SQLite query failed, retrying ($($i+1)/${RetryCount}): $_"
                Start-Sleep -Milliseconds $RetryDelay
            } else {
                Write-CatcherError "SQLite query failed after ${RetryCount} attempts: $_"
                return $null
            }
        }
    }
}

function Execute-FallbackQuery {
    [CmdletBinding()]
    param(
        [string]$Query,
        [hashtable]$Parameters,
        [switch]$NoReturn
    )
    
    $table = $null
    if ($Query -match 'INSERT INTO (\w+)') { $table = $matches[1] }
    elseif ($Query -match 'SELECT \* FROM (\w+)') { $table = $matches[1] }
    elseif ($Query -match 'UPDATE (\w+)') { $table = $matches[1] }
    elseif ($Query -match 'DELETE FROM (\w+)') { $table = $matches[1] }
    
    if (-not $table) { return @() }
    
    $csvFile = "$($DIRS.Database)\$table.csv"
    
    if ($NoReturn) {
        if ($Query -match "INSERT INTO $table \(([^)]+)\) VALUES \(([^)]+)\)") {
            $cols = $matches[1] -split ',' | ForEach-Object { $_.Trim() }
            $vals = $matches[2] -split ',' | ForEach-Object { $_.Trim() -replace "^'|'$", '' -replace '^@', '' }
            
            if (-not (Test-Path $csvFile)) {
                ($cols -join ',') | Out-File -Encoding utf8 $csvFile
            }
            
            ($vals -join ',') | Out-File -Encoding utf8 -Append $csvFile
        }
        return $null
    } else {
        if (Test-Path $csvFile) {
            $data = Import-Csv -Path $csvFile
            if ($Query -match 'WHERE ([^=]+)=@([^\s]+)') {
                $col = $matches[1].Trim()
                $param = $matches[2]
                if ($Parameters -and $Parameters.ContainsKey($param)) {
                    return $data | Where-Object { $_[$col] -eq $Parameters[$param] }
                }
            }
            return $data
        }
        return @()
    }
}

function Install-Catcher {
    [CmdletBinding()]
    param()
    
    Write-Host @"
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   ██████╗ █████╗ ████████╗ ██████╗██╗  ██╗███████╗██████╗     ║
║  ██╔════╝██╔══██╗╚══██╔══╝██╔════╝██║  ██║██╔════╝██╔══██╗    ║
║  ██║     ███████║   ██║   ██║     ███████║█████╗  ██████╔╝    ║
║  ██║     ██╔══██║   ██║   ██║     ██╔══██║██╔══╝  ██╔══██╗    ║
║  ╚██████╗██║  ██║   ██║   ╚██████╗██║  ██║███████╗██║  ██║    ║
║   ╚═════╝╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝    ║
║                                                               ║
║         ENTERPRISE IDS SYSTEM INSTALLER v${VERSION}           ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
"@ -ForegroundColor Cyan
    
    Write-Host "`nInstallation Path: $InstallPath" -ForegroundColor Gray
    Write-Host "Environment: $Environment" -ForegroundColor Gray
    
    if (-not (Test-Path $InstallPath)) {
        New-Item -ItemType Directory -Path $InstallPath -Force | Out-Null
        Write-Host "✓ Created installation directory" -ForegroundColor Green
    }
    
    $scriptPath = $MyInvocation.MyCommand.Path
    $destScript = Join-Path $InstallPath 'Catcher-IDS.ps1'
    
    Write-Host "`nCopying script to $destScript..." -ForegroundColor Yellow
    try {
        Copy-Item -Path $scriptPath -Destination $destScript -Force
        Write-Host "✓ Script copied successfully" -ForegroundColor Green
    } catch {
        Write-Host "✗ Failed to copy script: $_" -ForegroundColor Red
        return $false
    }
    
    Write-Host "`nCreating configuration directories..." -ForegroundColor Yellow
    $configDirs = @(
        "$env:ProgramData\catcher\config",
        "$env:ProgramData\catcher\logs",
        "$env:ProgramData\catcher\database",
        "$env:ProgramData\catcher\reports",
        "$env:ProgramData\catcher\rules",
        "$env:ProgramData\catcher\backups",
        "$env:ProgramData\catcher\plugins",
        "$env:ProgramData\catcher\cache",
        "$env:ProgramData\catcher\evidence",
        "$env:ProgramData\catcher\archives",
        "$env:ProgramData\catcher\modules"
    )
    
    foreach ($dir in $configDirs) {
        if (-not (Test-Path $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
    }
    Write-Host "✓ Directories created" -ForegroundColor Green
    
    Write-Host "`nCreating default configuration..." -ForegroundColor Yellow
    $configPath = "$env:ProgramData\catcher\config\config.json"
    if (-not (Test-Path $configPath)) {
        $defaultConfig = @{
            version = $VERSION
            environment = $Environment
            mode = 'Interactive'
            logging = @{ level = 'Info'; max_file_size_mb = 50; max_files = 10; include_debug = $false }
            auto_update = @{ 
                enabled = $true
                rules_repo = 'https://api.github.com/repos/motaban/catcher-rules/contents/rules'
                check_interval_hours = 6
                backup_before_update = $true
                signature_version = 1
                self_update_enabled = $true
                self_update_repo = 'https://api.github.com/repos/motaban/catcher-ids/releases/latest'
                self_update_interval_hours = 24
            }
            telemetry = @{ enabled = $false; anonymize = $true; send_interval_hours = 24 }
            windows_defender = @{ enabled = $true; scan_on_detect = $true; scan_type = 'QuickScan'; quarantine = $true }
            auto_block = $true
            auto_response = @{ enabled = $true; kill_process = $true; isolate_process = $false; collect_evidence = $true; max_response_actions = 5; response_cooldown_seconds = 300 }
            reputation = @{ threshold_critical = -70; threshold_high = -40; threshold_medium = -20; cache_ttl_minutes = 5; external_lookup = $true }
            scan_interval = 60
            max_events = 200
            data_retention_days = 30
            real_time_monitoring = @{ enabled = $true; provider = 'Get-WinEvent'; poll_interval = 5; log_sources = @('Security', 'Application', 'System'); max_events_per_poll = 100 }
            ml_engine = @{ enabled = $true; anomaly_threshold = 0.7; auto_train = $true; training_interval_hours = 24; model_version = 1 }
            behavioral_analysis = @{ enabled = $true; monitor_processes = $true; monitor_network = $true; monitor_file_system = $true; process_history_days = 7; max_history = 10000 }
            virus_total = @{ enabled = $false; api_key = ''; scan_on_detect = $true; scan_on_hash = $true; rate_limit = 4 }
            notifications = @{ 
                email = @{ enabled = $false; smtp = ''; to = ''; from = "catcher@$env:COMPUTERNAME"; username = ''; password = ''; use_ssl = $true; port = 587 }
                slack = @{ enabled = $false; webhook = '' }
                telegram = @{ enabled = $false; bot_token = ''; chat_id = '' }
                teams = @{ enabled = $false; webhook = '' }
                discord = @{ enabled = $false; webhook = '' }
            }
            geoip = @{ enabled = $true; provider = 'ip-api.com'; cache_days = 7; fallback_provider = 'ipinfo.io' }
            backup = @{ enabled = $true; days_to_keep = 7; hour = '02:00'; compress = $true; include_evidence = $true }
            reports = @{ enabled = $true; format = 'html'; auto_generate = $true; max_reports = 10; include_charts = $true }
            web_dashboard = @{ 
                enabled = $true; port = 8080; auth_enabled = $true; username = 'admin'; password_hash = ''; refresh_interval = 30; https = $false
                rate_limit = @{ enabled = $true; max_requests_per_minute = 60; block_duration_minutes = 5 }
            }
            mitre_attack = @{ enabled = $true; detect_techniques = $true; techniques = @('T1003','T1021','T1047','T1059','T1086','T1190','T1210','T1486','T1496'); framework_version = '12.1' }
            persistence = @{ enabled = $true; check_run_keys = $true; check_scheduled_tasks = $true; check_services = $true; check_startup_folder = $true; check_wmi_persistence = $true; auto_remove = $false; monitor_interval_seconds = 300 }
            services = @{ 
                ssh = @{ enabled = $true; max_failures = 3; window = 300 }
                rdp = @{ enabled = $true; max_failures = 3; window = 300 }
                smb = @{ enabled = $true; max_failures = 5; window = 300 }
                web = @{ enabled = $true; max_failures = 10; window = 300 }
                ftp = @{ enabled = $true; max_failures = 5; window = 300 }
                mysql = @{ enabled = $true; max_failures = 10; window = 300 }
                mssql = @{ enabled = $true; max_failures = 10; window = 300 }
            }
            detection = @{
                port_scan_threshold = 50
                process_suspicious = @('nc.exe','ncat.exe','mimikatz.exe','psexec.exe','powershell.exe')
                malware_miners = @('xmr-stak','cpuminer','minerd','ethminer')
                ransomware_patterns = @('*.encrypted','*.locked','*.crypt')
                suspicious_processes = @('mimikatz.exe','psexec.exe','nc.exe','ncat.exe','wmic.exe','cscript.exe','powershell.exe','cmd.exe','regsvr32.exe','rundll32.exe','mshta.exe','bitsadmin.exe','certutil.exe','schtasks.exe','wget.exe','curl.exe','plink.exe','winscp.exe','procdump.exe','strings.exe')
                process_allowlist = @('svchost.exe','services.exe','lsass.exe','winlogon.exe','explorer.exe')
                network_allowlist = @('127.0.0.1','::1','localhost')
            }
            process_analysis = @{ enabled = $true; max_history = 1000; monitor_new_processes = $true; calculate_hashes = $true; detect_injection = $true; detect_hollowing = $true; detect_credential_dumping = $true }
            service_watchdog = @{ enabled = $true; check_interval_seconds = 60; restart_on_failure = $true; max_restarts = 3; critical_services = @('EventLog','WinRM','Spooler') }
            modules = @{ enabled = $true; auto_load = $true; module_path = "$env:ProgramData\catcher\modules"; allowed_modules = @(); blocked_modules = @() }
        }
        $defaultConfig | ConvertTo-Json -Depth 10 | Out-File -Encoding utf8 $configPath
        Write-Host "✓ Configuration created" -ForegroundColor Green
    } else {
        Write-Host "✓ Configuration already exists" -ForegroundColor Green
    }
    
    Write-Host "`nCreating shortcuts..." -ForegroundColor Yellow
    try {
        $shortcutPath = [Environment]::GetFolderPath('Programs')
        $shortcut = Join-Path $shortcutPath 'Catcher IDS.lnk'
        
        $wshShell = New-Object -ComObject WScript.Shell
        $sc = $wshShell.CreateShortcut($shortcut)
        $sc.TargetPath = 'powershell.exe'
        $sc.Arguments = "-NoExit -File `"$destScript`" -Mode Interactive"
        $sc.WorkingDirectory = $InstallPath
        $sc.Description = 'Catcher Intrusion Detection System'
        $sc.Save()
        Write-Host "✓ Shortcut created at: $shortcut" -ForegroundColor Green
    } catch {
        Write-Host "⚠️  Could not create shortcut: $_" -ForegroundColor Yellow
    }
    
    Write-Host "`nRegistering Windows Service?" -ForegroundColor Yellow
    Write-Host "  1. Yes - Register as Windows Service"
    Write-Host "  2. No - Skip"
    $svcChoice = Read-Host "Option"
    
    if ($svcChoice -eq '1') {
        $serviceName = Read-Host "Service name (default: CatcherIDS)"
        if (-not $serviceName) { $serviceName = 'CatcherIDS' }
        
        $cmd = "New-Service -Name '$serviceName' -DisplayName 'Catcher Intrusion Detection System' -Description 'Enterprise IDS for Windows' -BinaryPathName 'powershell.exe -File `"$destScript`" -Mode Service -Silent' -StartupType Automatic"
        try {
            Invoke-Expression $cmd
            Write-Host "✓ Service registered: $serviceName" -ForegroundColor Green
        } catch {
            Write-Host "✗ Failed to register service: $_" -ForegroundColor Red
        }
    }
    
    Write-Host "`n─────────────────────────────────────────────────────" -ForegroundColor Gray
    Write-Host "✅ Installation complete!" -ForegroundColor Green
    Write-Host "  Installation Path: $InstallPath" -ForegroundColor Gray
    Write-Host "  Config Path: $configPath" -ForegroundColor Gray
    Write-Host "  Script Path: $destScript" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  To start Catcher, run:" -ForegroundColor Yellow
    Write-Host "    $destScript -Mode Interactive" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  Or use the Start Menu shortcut." -ForegroundColor Gray
    Write-Host "─────────────────────────────────────────────────────" -ForegroundColor Gray
    
    return $true
}

function Uninstall-Catcher {
    [CmdletBinding()]
    param()
    
    Write-Host @"
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   ██████╗ █████╗ ████████╗ ██████╗██╗  ██╗███████╗██████╗     ║
║  ██╔════╝██╔══██╗╚══██╔══╝██╔════╝██║  ██║██╔════╝██╔══██╗    ║
║  ██║     ███████║   ██║   ██║     ███████║█████╗  ██████╔╝    ║
║  ██║     ██╔══██║   ██║   ██║     ██╔══██║██╔══╝  ██╔══██╗    ║
║  ╚██████╗██║  ██║   ██║   ╚██████╗██║  ██║███████╗██║  ██║    ║
║   ╚═════╝╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝    ║
║                                                               ║
║         ENTERPRISE IDS SYSTEM UNINSTALLER                     ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
"@ -ForegroundColor Red
    
    Write-Host "`n⚠️  WARNING: This will remove Catcher IDS from this system." -ForegroundColor Yellow
    Write-Host "   All configuration and data will be preserved (except shortcuts)." -ForegroundColor Yellow
    
    $confirm = Read-Host "`nContinue with uninstall? (y/n)"
    if ($confirm -ne 'y') {
        Write-Host "Uninstall cancelled" -ForegroundColor Gray
        return
    }
    
    Write-Host "`nRemoving Windows Service..." -ForegroundColor Yellow
    try {
        Stop-Service -Name 'CatcherIDS' -Force -ErrorAction SilentlyContinue
        sc.exe delete CatcherIDS 2>$null
        Write-Host "✓ Service removed" -ForegroundColor Green
    } catch {
        Write-Host "⚠️  Service not found or already removed" -ForegroundColor Yellow
    }
    
    Write-Host "`nRemoving shortcuts..." -ForegroundColor Yellow
    try {
        $shortcutPath = [Environment]::GetFolderPath('Programs')
        $shortcut = Join-Path $shortcutPath 'Catcher IDS.lnk'
        if (Test-Path $shortcut) {
            Remove-Item -Path $shortcut -Force
            Write-Host "✓ Shortcut removed" -ForegroundColor Green
        }
    } catch {}
    
    Write-Host "`nRemoving installed files..." -ForegroundColor Yellow
    $removeInstall = Read-Host "Remove installation files? (y/n)"
    if ($removeInstall -eq 'y') {
        try {
            if (Test-Path $InstallPath) {
                Remove-Item -Path $InstallPath -Recurse -Force -ErrorAction SilentlyContinue
                Write-Host "✓ Installation files removed" -ForegroundColor Green
            }
        } catch {
            Write-Host "⚠️  Could not remove files: $_" -ForegroundColor Yellow
        }
    }
    
    Write-Host "`nKeep configuration data?" -ForegroundColor Yellow
    Write-Host "  1. Yes - Keep data (recommended)"
    Write-Host "  2. No - Remove all data"
    $dataChoice = Read-Host "Option"
    
    if ($dataChoice -eq '2') {
        try {
            if (Test-Path "$env:ProgramData\catcher") {
                Remove-Item -Path "$env:ProgramData\catcher" -Recurse -Force -ErrorAction SilentlyContinue
                Write-Host "✓ Configuration data removed" -ForegroundColor Green
            }
        } catch {
            Write-Host "⚠️  Could not remove data: $_" -ForegroundColor Yellow
        }
    } else {
        Write-Host "✓ Configuration data preserved at: $env:ProgramData\catcher" -ForegroundColor Green
    }
    
    Write-Host "`n✅ Uninstall complete!" -ForegroundColor Green
}

function Invoke-CatcherTests {
    [CmdletBinding()]
    param()
    
    $testResults = @{
        Total = 0
        Passed = 0
        Failed = 0
        Skipped = 0
        Tests = @()
    }
    
    function Add-TestResult {
        param(
            [string]$Name,
            [bool]$Pass,
            [string]$Message = ''
        )
        $testResults.Total++
        if ($Pass) { $testResults.Passed++ } else { $testResults.Failed++ }
        $testResults.Tests += @{ Name = $Name; Pass = $Pass; Message = $Message }
        
        $color = if ($Pass) { 'Green' } else { 'Red' }
        Write-Host ("  {0,-50} {1}" -f $Name, ($Pass ? '✓ PASS' : '✗ FAIL')) -ForegroundColor $color
        if ($Message) { Write-Host "    → $Message" -ForegroundColor Gray }
    }
    
    Write-Host @"
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   ██████╗ █████╗ ████████╗ ██████╗██╗  ██╗███████╗██████╗     ║
║  ██╔════╝██╔══██╗╚══██╔══╝██╔════╝██║  ██║██╔════╝██╔══██╗    ║
║  ██║     ███████║   ██║   ██║     ███████║█████╗  ██████╔╝    ║
║  ██║     ██╔══██║   ██║   ██║     ██╔══██║██╔══╝  ██╔══██╗    ║
║  ╚██████╗██║  ██║   ██║   ╚██████╗██║  ██║███████╗██║  ██║    ║
║   ╚═════╝╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝    ║
║                                                               ║
║         ENTERPRISE IDS SYSTEM TESTS                           ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
"@ -ForegroundColor Cyan
    
    Write-Host "`n[1/4] Testing Configuration System" -ForegroundColor Yellow
    
    try {
        $configResult = Initialize-CatcherConfig
        Add-TestResult -Name "Configuration Initialization" -Pass $configResult
    } catch {
        Add-TestResult -Name "Configuration Initialization" -Pass $false -Message $_.ToString()
    }
    
    if ($Config) {
        Add-TestResult -Name "Config Object Created" -Pass $true
        Add-TestResult -Name "Config Version Check" -Pass ($Config.version -eq $VERSION)
        
        $requiredKeys = @('logging','auto_update','telemetry','windows_defender','auto_block','reputation')
        $missing = $requiredKeys | Where-Object { -not $Config.PSObject.Properties.Name -contains $_ }
        Add-TestResult -Name "Config Keys Present" -Pass ($missing.Count -eq 0) -Message ($missing.Count -gt 0 ? "Missing: $($missing -join ', ')" : '')
    } else {
        Add-TestResult -Name "Config Object Created" -Pass $false
    }
    
    Write-Host "`n[2/4] Testing SQLite System" -ForegroundColor Yellow
    
    try {
        $dbResult = Initialize-SqliteSystem
        Add-TestResult -Name "SQLite Initialization" -Pass $dbResult
        
        if ($dbResult) {
            $testQuery = Execute-SqliteQuery -Query "SELECT 1 as test" -ErrorAction SilentlyContinue
            Add-TestResult -Name "SQLite Query Test" -Pass ($testQuery -and $testQuery[0].test -eq 1)
            
            $tables = @('incidents','processes','network_connections','reputation','persistence_mechanisms','mitre_attacks','ml_anomalies','alerts','auto_responses','detection_rules','telemetry','health_checks','plugin_executions')
            foreach ($table in $tables) {
                $result = Execute-SqliteQuery -Query "SELECT name FROM sqlite_master WHERE type='table' AND name='$table'"
                Add-TestResult -Name "Table: $table" -Pass ($result.Count -gt 0)
            }
        }
    } catch {
        Add-TestResult -Name "SQLite Tests" -Pass $false -Message $_.ToString()
    }
    
    Write-Host "`n[3/4] Testing Core Functions" -ForegroundColor Yellow
    
    try {
        Write-CatcherDebug 'Test debug message' -NoConsole
        Add-TestResult -Name "Logging System" -Pass (Test-Path "$($DIRS.Logs)\debug.log")
        
        for ($i = 0; $i -lt 10; $i++) {
            $result = Check-RateLimit -ClientId 'test' -Endpoint '/test' -MaxRequests 5 -TimeWindowSeconds 60
            if ($i -lt 5) {
                Add-TestResult -Name "Rate Limit: Request $($i+1)" -Pass $result.Allowed
            } else {
                Add-TestResult -Name "Rate Limit: Request $($i+1) (blocked)" -Pass (-not $result.Allowed)
            }
        }
        
        $incidentResult = Save-Incident -IP '192.168.1.100' -Service 'Test' -AttackType 'TestAttack' -Severity 'LOW' -Confidence 50 -Details 'Test incident'
        Add-TestResult -Name "Save Incident" -Pass $incidentResult
        
        $incidents = Get-Incidents -IP '192.168.1.100' -Limit 1
        Add-TestResult -Name "Get Incidents" -Pass ($incidents.Count -gt 0)
        
        $health = Invoke-HealthCheck
        Add-TestResult -Name "Health Check" -Pass ($health.overall_status -in @('Healthy', 'Unhealthy'))
        
        $stats = Get-Statistics
        Add-TestResult -Name "Get Statistics" -Pass ($stats -and $stats.total_incidents -ge 0)
        
    } catch {
        Add-TestResult -Name "Core Functions" -Pass $false -Message $_.ToString()
    }
    
    Write-Host "`n[4/4] Testing Update System" -ForegroundColor Yellow
    
    try {
        $updateInfo = Check-CatcherUpdate -Force
        if ($updateInfo) {
            Add-TestResult -Name "Update Check" -Pass $true -Message "Latest: v$($updateInfo.LatestVersion)"
        } else {
            Add-TestResult -Name "Update Check" -Pass $false -Message "No response from update server"
        }
        
        $versionFile = $FILES.VersionInfo
        if (Test-Path $versionFile) {
            Add-TestResult -Name "Version Tracking" -Pass $true
        } else {
            $VERSION | Out-File -Encoding utf8 $versionFile
            Add-TestResult -Name "Version Tracking" -Pass (Test-Path $versionFile)
        }
    } catch {
        Add-TestResult -Name "Update System" -Pass $false -Message $_.ToString()
    }
    
    Write-Host "`n─────────────────────────────────────────────────────" -ForegroundColor Gray
    Write-Host "Test Results:" -ForegroundColor Cyan
    Write-Host "  Total: $($testResults.Total)" -ForegroundColor Gray
    Write-Host "  Passed: $($testResults.Passed)" -ForegroundColor Green
    Write-Host "  Failed: $($testResults.Failed)" -ForegroundColor Red
    
    $passRate = if ($testResults.Total -gt 0) { [Math]::Round(($testResults.Passed / $testResults.Total) * 100, 2) } else { 0 }
    Write-Host "  Pass Rate: $passRate%" -ForegroundColor $(if ($passRate -ge 80) { 'Green' } else { 'Red' })
    
    Write-Host "`nDetails:" -ForegroundColor Gray
    $testResults.Tests | ForEach-Object {
        $icon = if ($_.Pass) { '✓' } else { '✗' }
        $color = if ($_.Pass) { 'Green' } else { 'Red' }
        Write-Host ("  {0} {1,-60}" -f $icon, $_.Name) -ForegroundColor $color
        if ($_.Message) { Write-Host ("      → {0}" -f $_.Message) -ForegroundColor Gray }
    }
    Write-Host "─────────────────────────────────────────────────────" -ForegroundColor Gray
    
    return $testResults
}

$Plugins = @{}

function Initialize-PluginSystem {
    [CmdletBinding()]
    param()
    
    if (-not $Config.modules.enabled) {
        Write-CatcherInfo 'Plugin system disabled'
        return $true
    }
    
    Write-CatcherInfo 'Initializing plugin system...'
    
    try {
        $pluginPath = $DIRS.Plugins
        $manifestPath = $FILES.PluginsManifest
        
        $manifest = @{
            version = $VERSION
            plugins = @{}
            loaded_at = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        }
        
        if (Test-Path $manifestPath) {
            $manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json
        }
        
        $loadedPlugins = @()
        $pluginFiles = Get-ChildItem -Path $pluginPath -Filter '*.ps1' -ErrorAction SilentlyContinue
        
        foreach ($pluginFile in $pluginFiles) {
            try {
                $pluginName = $pluginFile.BaseName
                $pluginConfig = $manifest.plugins.$pluginName
                
                if ($pluginConfig -and $pluginConfig.enabled -eq $false) {
                    Write-CatcherDebug "Plugin ${pluginName} disabled in manifest"
                    continue
                }
                
                if ($Config.modules.blocked_modules -contains $pluginName) {
                    Write-CatcherDebug "Plugin ${pluginName} blocked by configuration"
                    continue
                }
                
                Write-CatcherDebug "Loading plugin: ${pluginName}"
                
                $scriptBlock = [scriptblock]::Create((Get-Content $pluginFile.FullName -Raw))
                
                $pluginInstance = @{
                    Name = $pluginName
                    Path = $pluginFile.FullName
                    ScriptBlock = $scriptBlock
                    Config = $pluginConfig
                    LoadedAt = Get-Date
                    LastExecution = $null
                    Status = 'Loaded'
                    Version = if ($pluginConfig) { $pluginConfig.version } else { '1.0.0' }
                }
                
                $Plugins[$pluginName] = $pluginInstance
                $loadedPlugins += $pluginName
                
                if (-not $manifest.plugins.$pluginName) {
                    $manifest.plugins | Add-Member -MemberType NoteProperty -Name $pluginName -Value @{
                        enabled = $true
                        version = '1.0.0'
                        loaded_at = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
                        author = 'Unknown'
                        description = 'Auto-discovered plugin'
                    }
                }
                
            } catch {
                Write-CatcherError "Failed to load plugin $($pluginFile.Name): $_"
            }
        }
        
        $manifest | ConvertTo-Json -Depth 10 | Out-File -Encoding utf8 $manifestPath
        
        Write-CatcherInfo "Loaded $($loadedPlugins.Count) plugins: $($loadedPlugins -join ', ')"
        
        if ($Config.modules.auto_load) {
            foreach ($pluginName in $loadedPlugins) {
                Execute-Plugin -PluginName $pluginName -Action 'Initialize' -Async
            }
        }
        
        return $true
        
    } catch {
        Write-CatcherError "Failed to initialize plugin system: $_"
        return $false
    }
}

function Execute-Plugin {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$PluginName,
        
        [Parameter(Mandatory=$true)]
        [string]$Action,
        
        [hashtable]$Parameters = @{},
        
        [switch]$Async,
        
        [int]$TimeoutSeconds = 60
    )
    
    if (-not $Plugins.ContainsKey($PluginName)) {
        Write-CatcherError "Plugin '$PluginName' not found"
        return $null
    }
    
    $plugin = $Plugins[$PluginName]
    
    try {
        $startTime = Get-Date
        
        if ($Async) {
            $job = Start-Job -Name "Plugin-${PluginName}-${Action}" -ScriptBlock {
                param($ScriptBlock, $Params, $ActionName)
                
                try {
                    $result = & $ScriptBlock -Action $ActionName -Params $Params
                    return @{ Success = $true; Result = $result; Error = $null }
                } catch {
                    return @{ Success = $false; Result = $null; Error = $_.ToString() }
                }
            } -ArgumentList $plugin.ScriptBlock, $Parameters, $Action
            
            $duration = (Get-Date) - $startTime
            
            $record = @{
                timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
                plugin_name = $PluginName
                action = $Action
                duration_ms = [int]$duration.TotalMilliseconds
                success = 1
                result = "Async job started (JobId: $($job.Id))"
            }
            
            $query = @"
INSERT INTO plugin_executions (timestamp, plugin_name, action, duration_ms, success, result)
VALUES (@timestamp, @plugin_name, @action, @duration_ms, @success, @result)
"@
            $params = @{
                timestamp = $record.timestamp
                plugin_name = $record.plugin_name
                action = $record.action
                duration_ms = $record.duration_ms
                success = $record.success
                result = $record.result
            }
            Execute-SqliteQuery -Query $query -Parameters $params -NoReturn
            
            $plugin.LastExecution = Get-Date
            return $job
            
        } else {
            $result = & $plugin.ScriptBlock -Action $Action -Params $Parameters
            $duration = (Get-Date) - $startTime
            
            $record = @{
                timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
                plugin_name = $PluginName
                action = $Action
                duration_ms = [int]$duration.TotalMilliseconds
                success = 1
                result = ($result | ConvertTo-Json -Compress)
            }
            
            $query = @"
INSERT INTO plugin_executions (timestamp, plugin_name, action, duration_ms, success, result)
VALUES (@timestamp, @plugin_name, @action, @duration_ms, @success, @result)
"@
            $params = @{
                timestamp = $record.timestamp
                plugin_name = $record.plugin_name
                action = $record.action
                duration_ms = $record.duration_ms
                success = $record.success
                result = $record.result
            }
            Execute-SqliteQuery -Query $query -Parameters $params -NoReturn
            
            $plugin.LastExecution = Get-Date
            return $result
        }
        
    } catch {
        Write-CatcherError "Plugin execution failed (${PluginName}:${Action}): $_"
        
        $query = @"
INSERT INTO plugin_executions (timestamp, plugin_name, action, duration_ms, success, result)
VALUES (@timestamp, @plugin_name, @action, @duration_ms, 0, @result)
"@
        $params = @{
            timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
            plugin_name = $PluginName
            action = $Action
            duration_ms = 0
            result = $_.ToString()
        }
        Execute-SqliteQuery -Query $query -Parameters $params -NoReturn
        
        return $null
    }
}

function Get-PluginStatus {
    [CmdletBinding()]
    param()
    
    $status = @{}
    
    foreach ($plugin in $Plugins.Keys) {
        $p = $Plugins[$plugin]
        $status[$plugin] = @{
            Status = $p.Status
            Version = $p.Version
            LastExecution = $p.LastExecution
            Path = $p.Path
            LoadedAt = $p.LoadedAt
        }
    }
    
    return $status
}

function Invoke-DefenderScan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$Path,
        
        [ValidateSet('QuickScan', 'FullScan', 'CustomScan')]
        [string]$ScanType = 'QuickScan',
        
        [switch]$Quarantine
    )
    
    if (-not $Config.windows_defender.enabled) {
        Write-CatcherDebug 'Windows Defender integration disabled'
        return $null
    }
    
    Write-CatcherInfo "Invoking Windows Defender scan: ${ScanType} on ${Path}"
    
    try {
        $scanCommand = switch ($ScanType) {
            'QuickScan' { "-Scan -ScanType 1 -File '$Path'" }
            'FullScan' { "-Scan -ScanType 2 -File '$Path'" }
            'CustomScan' { "-Scan -ScanType 3 -File '$Path'" }
        }
        
        $result = Start-Process -FilePath 'MpCmdRun.exe' -ArgumentList $scanCommand -Wait -PassThru -NoNewWindow
        
        $scanResult = @{
            Path = $Path
            ScanType = $ScanType
            ExitCode = $result.ExitCode
            Timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
            Detected = $false
            Threats = @()
            Quarantined = $false
        }
        
        if ($result.ExitCode -eq 0) {
            Write-CatcherInfo "Defender scan completed successfully: ${Path}"
            
            $threatLog = "$env:ProgramData\Microsoft\Windows Defender\Scans\History\Results\Quick\*"
            $threatFiles = Get-ChildItem -Path $threatLog -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            
            if ($threatFiles) {
                $content = Get-Content $threatFiles.FullName -Raw -ErrorAction SilentlyContinue
                if ($content -match 'Threats detected') {
                    $scanResult.Detected = $true
                    
                    $threats = [regex]::Matches($content, 'Name: ([^\n]+)\n.*Severity: ([^\n]+)')
                    foreach ($threat in $threats) {
                        $scanResult.Threats += @{
                            Name = $threat.Groups[1].Value.Trim()
                            Severity = $threat.Groups[2].Value.Trim()
                        }
                    }
                    
                    if ($Quarantine) {
                        Start-Process -FilePath 'MpCmdRun.exe' -ArgumentList '-Quarantine' -Wait -NoNewWindow
                        $scanResult.Quarantined = $true
                    }
                    
                    Write-CatcherCritical "Defender detected threats: $($scanResult.Threats.Count)"
                }
            }
        } else {
            Write-CatcherWarn "Defender scan exited with code: $($result.ExitCode)"
        }
        
        return $scanResult
        
    } catch {
        Write-CatcherError "Failed to invoke Defender scan: $_"
        return $null
    }
}

$IncidentCache = @{}
$ReputationCache = @{}

function Save-Incident {
    [CmdletBinding()]
    param(
        [Parameter(ParameterSetName='Basic')]
        [string]$IP,
        
        [Parameter(ParameterSetName='Basic')]
        [string]$Service,
        
        [Parameter(ParameterSetName='Basic', Mandatory=$true)]
        [string]$AttackType,
        
        [Parameter(ParameterSetName='Basic', Mandatory=$true)]
        [ValidateSet('LOW','MEDIUM','HIGH','CRITICAL')]
        [string]$Severity,
        
        [Parameter(ParameterSetName='Basic')]
        [int]$Confidence = 80,
        
        [Parameter(ParameterSetName='Basic')]
        [string]$Details = '',
        
        [Parameter(ParameterSetName='Basic')]
        [string]$GeoCountry = '',
        
        [Parameter(ParameterSetName='Basic')]
        [string]$GeoCity = '',
        
        [Parameter(ParameterSetName='Basic')]
        [string]$ISP = '',
        
        [Parameter(ParameterSetName='Basic')]
        [string]$MITRETechnique = '',
        
        [Parameter(ParameterSetName='Basic')]
        [int]$BehavioralScore = 0,
        
        [Parameter(ParameterSetName='Basic')]
        [int]$ReputationScore = 0,
        
        [Parameter(ParameterSetName='Basic')]
        [string]$Hash = '',
        
        [Parameter(ParameterSetName='Basic')]
        [string]$FilePath = '',
        
        [Parameter(ParameterSetName='Basic')]
        [int]$ProcessId = 0,
        
        [Parameter(ParameterSetName='Basic')]
        [int]$EventId = 0,
        
        [Parameter(ParameterSetName='Basic')]
        [string]$EvidencePath = ''
    )
    
    $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    
    if ($Confidence -lt 0) { $Confidence = 0 }
    if ($Confidence -gt 100) { $Confidence = 100 }
    
    $duplicateKey = "$IP|$Service|$AttackType|$Severity"
    if ($IncidentCache.ContainsKey($duplicateKey)) {
        $lastTime = $IncidentCache[$duplicateKey]
        if ((Get-Date) - $lastTime -lt (New-TimeSpan -Seconds 60)) {
            Write-CatcherDebug "Duplicate incident suppressed: ${duplicateKey}"
            return $false
        }
    }
    $IncidentCache[$duplicateKey] = Get-Date
    
    if ($IncidentCache.Count -gt 1000) {
        $oldKeys = $IncidentCache.Keys | Where-Object { (Get-Date) - $IncidentCache[$_] -gt (New-TimeSpan -Minutes 10) }
        foreach ($key in $oldKeys) {
            $IncidentCache.Remove($key)
        }
    }
    
    try {
        $query = @"
INSERT INTO incidents (
    timestamp, source_ip, service, attack_type, severity, confidence,
    details, geo_country, geo_city, isp, blocked, mitre_technique,
    behavioral_score, reputation_score, hash, file_path, pid, event_id, evidence_path
) VALUES (
    @timestamp, @source_ip, @service, @attack_type, @severity, @confidence,
    @details, @geo_country, @geo_city, @isp, 0, @mitre_technique,
    @behavioral_score, @reputation_score, @hash, @file_path, @pid, @event_id, @evidence_path
)
"@
        
        $params = @{
            timestamp = $timestamp
            source_ip = $IP
            service = $Service
            attack_type = $AttackType
            severity = $Severity
            confidence = $Confidence
            details = $Details
            geo_country = $GeoCountry
            geo_city = $GeoCity
            isp = $ISP
            mitre_technique = $MITRETechnique
            behavioral_score = $BehavioralScore
            reputation_score = $ReputationScore
            hash = $Hash
            file_path = $FilePath
            pid = $ProcessId
            event_id = $EventId
            evidence_path = $EvidencePath
        }
        
        Execute-SqliteQuery -Query $query -Parameters $params -NoReturn
        
        $logMessage = "Incident: ${AttackType} on ${Service} from ${IP} - ${Details}"
        if ($Severity -eq 'CRITICAL') {
            Write-CatcherCritical $logMessage -Context @{ IP = $IP; Type = $AttackType }
        } elseif ($Severity -eq 'HIGH') {
            Write-CatcherAlert $logMessage -Context @{ IP = $IP; Type = $AttackType }
        } else {
            Write-CatcherInfo $logMessage
        }
        
        if ($IP -and $IP -ne 'localhost' -and $IP -notmatch '^(127\.|0\.|10\.|192\.168\.|172\.1[6-9]\.|172\.2[0-9]\.|172\.3[0-1]\.|169\.254\.)') {
            Update-ReputationScore -IP $IP -Category $AttackType -Country $GeoCountry -ASN $ISP
        }
        
        if ($Severity -in @('CRITICAL', 'HIGH')) {
            Send-Notification -Severity $Severity -Message "Incident: ${AttackType} on ${Service} from ${IP}" -IP $IP
            
            if ($Config.virus_total.enabled -and $Config.virus_total.scan_on_detect) {
                Check-VirusTotal -IP $IP -Hash $Hash
            }
        }
        
        if ($Config.auto_block -and $Severity -eq 'CRITICAL') {
            Block-IP -IP $IP -Reason "${AttackType} - ${Details}"
        }
        
        if ($Config.auto_response.enabled -and $Severity -eq 'CRITICAL') {
            if ($ProcessId -gt 0 -and $Config.auto_response.kill_process) {
                try {
                    Stop-Process -Id $ProcessId -Force -ErrorAction SilentlyContinue
                    Write-CatcherAudit "Auto-response: Killed process PID ${ProcessId}"
                    Save-AutoResponse -Action 'KillProcess' -Target "$ProcessId" -Reason "${AttackType} detected" -Successful 1
                } catch {}
            }
            
            if ($FilePath -and $Config.auto_response.collect_evidence) {
                $evidence = Collect-Evidence -FilePath $FilePath -Reason $AttackType
                if ($evidence -and $evidence.evidence_path) {
                    $query2 = "UPDATE incidents SET evidence_path = @evidence_path WHERE pid = @pid AND timestamp = @timestamp"
                    $params2 = @{
                        evidence_path = $evidence.evidence_path
                        pid = $ProcessId
                        timestamp = $timestamp
                    }
                    Execute-SqliteQuery -Query $query2 -Parameters $params2 -NoReturn
                }
            }
        }
        
        return $true
        
    } catch {
        Write-CatcherError "Failed to save incident: $_"
        return $false
    }
}

function Get-Incidents {
    [CmdletBinding()]
    param(
        [int]$Id,
        [string]$IP,
        [string]$Severity,
        [string]$Service,
        [string]$AttackType,
        [datetime]$StartTime,
        [datetime]$EndTime,
        [int]$Limit = 100,
        [int]$Offset = 0
    )
    
    $conditions = @()
    $params = @{}
    
    if ($Id) {
        $conditions += 'id = @id'
        $params['id'] = $Id
    }
    
    if ($IP) {
        $conditions += 'source_ip = @source_ip'
        $params['source_ip'] = $IP
    }
    
    if ($Severity) {
        $conditions += 'severity = @severity'
        $params['severity'] = $Severity
    }
    
    if ($Service) {
        $conditions += 'service = @service'
        $params['service'] = $Service
    }
    
    if ($AttackType) {
        $conditions += 'attack_type LIKE @attack_type'
        $params['attack_type'] = "%$AttackType%"
    }
    
    if ($StartTime) {
        $conditions += 'timestamp >= @start_time'
        $params['start_time'] = $StartTime.ToString('yyyy-MM-dd HH:mm:ss')
    }
    
    if ($EndTime) {
        $conditions += 'timestamp <= @end_time'
        $params['end_time'] = $EndTime.ToString('yyyy-MM-dd HH:mm:ss')
    }
    
    $where = $conditions.Count -gt 0 ? "WHERE $($conditions -join ' AND ')" : ''
    $query = "SELECT * FROM incidents $where ORDER BY timestamp DESC LIMIT $Limit OFFSET $Offset"
    
    try {
        return Execute-SqliteQuery -Query $query -Parameters $params
    } catch {
        Write-CatcherError "Failed to get incidents: $_"
        return @()
    }
}

function Get-IncidentCount {
    [CmdletBinding()]
    param(
        [string]$Severity
    )
    
    try {
        $where = $Severity ? "WHERE severity = '$Severity'" : ''
        $query = "SELECT COUNT(*) as count FROM incidents $where"
        $result = Execute-SqliteQuery -Query $query
        return $result ? $result[0].count : 0
    } catch {
        return 0
    }
}

function Get-Reputation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$IP
    )
    
    if ($ReputationCache.ContainsKey($IP)) {
        $cached = $ReputationCache[$IP]
        if ($cached._cacheTime -and (Get-Date) - $cached._cacheTime -lt (New-TimeSpan -Minutes $Config.reputation.cache_ttl_minutes)) {
            return $cached
        }
    }
    
    try {
        $query = 'SELECT * FROM reputation WHERE ip = @ip'
        $params = @{ ip = $IP }
        $results = Execute-SqliteQuery -Query $query -Parameters $params
        
        if ($results -and $results.Count -gt 0) {
            $reputation = $results[0]
            $reputation._cacheTime = Get-Date
            $ReputationCache[$IP] = $reputation
            return $reputation
        }
        
        if ($Config.reputation.external_lookup) {
            $external = Invoke-ExternalReputation -IP $IP
            if ($external) {
                $reputation = @{
                    ip = $IP
                    score = $external.score
                    first_seen = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
                    last_seen = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
                    total_incidents = 0
                    categories = $external.categories
                    country = $external.country
                    asn = $external.asn
                    risk_level = if ($external.score -lt -70) { 'CRITICAL' } 
                                elseif ($external.score -lt -40) { 'HIGH' } 
                                elseif ($external.score -lt -20) { 'MEDIUM' } 
                                else { 'LOW' }
                    last_check = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
                    external_data = ($external | ConvertTo-Json -Compress)
                    _cacheTime = Get-Date
                }
                
                $query2 = @"
INSERT OR REPLACE INTO reputation (
    ip, score, first_seen, last_seen, total_incidents,
    categories, country, asn, risk_level, last_check, external_data
) VALUES (
    @ip, @score, @first_seen, @last_seen, @total_incidents,
    @categories, @country, @asn, @risk_level, @last_check, @external_data
)
"@
                $params2 = @{
                    ip = $reputation.ip
                    score = $reputation.score
                    first_seen = $reputation.first_seen
                    last_seen = $reputation.last_seen
                    total_incidents = $reputation.total_incidents
                    categories = $reputation.categories
                    country = $reputation.country
                    asn = $reputation.asn
                    risk_level = $reputation.risk_level
                    last_check = $reputation.last_check
                    external_data = $reputation.external_data
                }
                Execute-SqliteQuery -Query $query2 -Parameters $params2 -NoReturn
                
                $ReputationCache[$IP] = $reputation
                return $reputation
            }
        }
        
        return $null
    } catch {
        Write-CatcherError "Failed to get reputation for ${IP}: $_"
        return $null
    }
}

function Invoke-ExternalReputation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$IP
    )
    
    if ($IP -match '^(127\.|0\.|10\.|192\.168\.|172\.1[6-9]\.|172\.2[0-9]\.|172\.3[0-1]\.|169\.254\.)') {
        return @{ score = 0; categories = 'Local'; country = 'Local'; asn = 'Local' }
    }
    
    try {
        $url = "https://api.abuseipdb.com/api/v2/check?ipAddress=$IP"
        $headers = @{
            'Key' = $Config.reputation.external_api_key
            'Accept' = 'application/json'
        }
        
        $response = Invoke-RestMethod -Uri $url -Headers $headers -ErrorAction SilentlyContinue
        if ($response -and $response.data) {
            $score = -[Math]::Min($response.data.abuseConfidenceScore, 100)
            return @{
                score = $score
                categories = ($response.data.categories -join ',')
                country = $response.data.countryCode
                asn = $response.data.asn
                reports = $response.data.totalReports
            }
        }
    } catch {}
    
    try {
        $url = "http://ip-api.com/json/$IP?fields=status,country,countryCode,region,regionName,city,lat,lon,timezone,isp,org,as"
        $response = Invoke-RestMethod -Uri $url -ErrorAction SilentlyContinue
        if ($response -and $response.status -eq 'success') {
            return @{
                score = 0
                categories = 'Unknown'
                country = $response.countryCode
                asn = $response.as
                city = $response.city
                isp = $response.isp
            }
        }
    } catch {}
    
    return $null
}

function Update-ReputationScore {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$IP,
        
        [int]$IncidentCount = 1,
        
        [string]$Category = 'Unknown',
        
        [string]$Country = '',
        
        [string]$ASN = ''
    )
    
    if ($IP -eq 'localhost' -or $IP -eq '::1' -or $IP -match '^(127\.|0\.|10\.|192\.168\.|172\.1[6-9]\.|172\.2[0-9]\.|172\.3[0-1]\.|169\.254\.)') {
        return 0
    }
    
    try {
        $current = Get-Reputation -IP $IP
        $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        $decay = $IncidentCount * 5
        
        if ($current) {
            $newScore = [Math]::Max($current.score - $decay, -100)
            $newTotal = $current.total_incidents + $IncidentCount
            $categories = "$($current.categories),$Category"
            if ($categories.Length -gt 100) { $categories = $categories.Substring(0, 100) }
            
            $riskLevel = if ($newScore -lt -70) { 'CRITICAL' } 
                        elseif ($newScore -lt -40) { 'HIGH' } 
                        elseif ($newScore -lt -20) { 'MEDIUM' } 
                        else { 'LOW' }
            
            $query = @"
UPDATE reputation SET
    score = @score,
    last_seen = @last_seen,
    total_incidents = @total_incidents,
    categories = @categories,
    risk_level = @risk_level
WHERE ip = @ip
"@
            $params = @{
                ip = $IP
                score = $newScore
                last_seen = $timestamp
                total_incidents = $newTotal
                categories = $categories
                risk_level = $riskLevel
            }
            Execute-SqliteQuery -Query $query -Parameters $params -NoReturn
            
            $result = @{
                ip = $IP
                score = $newScore
                total_incidents = $newTotal
                categories = $categories
                last_seen = $timestamp
                risk_level = $riskLevel
                _cacheTime = Get-Date
            }
        } else {
            $newScore = -$decay
            $newScore = [Math]::Max($newScore, -100)
            
            $riskLevel = if ($newScore -lt -70) { 'CRITICAL' } 
                        elseif ($newScore -lt -40) { 'HIGH' } 
                        elseif ($newScore -lt -20) { 'MEDIUM' } 
                        else { 'LOW' }
            
            $query = @"
INSERT INTO reputation (
    ip, score, first_seen, last_seen,
    total_incidents, categories, country, asn, risk_level, last_check
) VALUES (
    @ip, @score, @first_seen, @last_seen,
    @total_incidents, @categories, @country, @asn, @risk_level, @last_check
)
"@
            $params = @{
                ip = $IP
                score = $newScore
                first_seen = $timestamp
                last_seen = $timestamp
                total_incidents = $IncidentCount
                categories = $Category
                country = $Country
                asn = $ASN
                risk_level = $riskLevel
                last_check = $timestamp
            }
            Execute-SqliteQuery -Query $query -Parameters $params -NoReturn
            
            $result = @{
                ip = $IP
                score = $newScore
                total_incidents = $IncidentCount
                categories = $Category
                first_seen = $timestamp
                last_seen = $timestamp
                country = $Country
                asn = $ASN
                risk_level = $riskLevel
                _cacheTime = Get-Date
            }
        }
        
        $ReputationCache[$IP] = $result
        
        if ($Config.auto_block -and $result.score -lt $Config.reputation.threshold_critical) {
            Block-IP -IP $IP -Reason "Critical reputation score: $($result.score)"
        }
        
        return $newScore
        
    } catch {
        Write-CatcherError "Failed to update reputation for ${IP}: $_"
        return 0
    }
}

function Save-AutoResponse {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$Action,
        
        [Parameter(Mandatory=$true)]
        [string]$Target,
        
        [Parameter(Mandatory=$true)]
        [string]$Reason,
        
        [int]$Successful = 1,
        
        [string]$Details = '',
        
        [int]$ResponseTime = 0,
        
        [string]$EvidencePath = ''
    )
    
    try {
        $query = @"
INSERT INTO auto_responses (
    timestamp, action, target, reason, successful,
    details, response_time_ms, evidence_path
) VALUES (
    @timestamp, @action, @target, @reason, @successful,
    @details, @response_time_ms, @evidence_path
)
"@
        $params = @{
            timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
            action = $Action
            target = $Target
            reason = $Reason
            successful = $Successful
            details = $Details
            response_time_ms = $ResponseTime
            evidence_path = $EvidencePath
        }
        Execute-SqliteQuery -Query $query -Parameters $params -NoReturn
        
        Write-CatcherAudit "Auto-response: ${Action} on ${Target} - ${Reason}"
        return $true
    } catch {
        Write-CatcherError "Failed to save auto-response: $_"
        return $false
    }
}

function Collect-Evidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$FilePath,
        
        [string]$Reason,
        
        [string]$OutputDir
    )
    
    if (-not $OutputDir) {
        $OutputDir = Join-Path $DIRS.Evidence "$(Get-Date -Format 'yyyyMMdd')"
        New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
    }
    
    Write-CatcherInfo "Collecting evidence for: ${FilePath}"
    
    try {
        $evidence = @{
            timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
            reason = $Reason
            file = $FilePath
            hash = ''
            size = 0
            created = ''
            modified = ''
            permissions = ''
            evidence_path = ''
        }
        
        if (Test-Path $FilePath) {
            $fileInfo = Get-Item $FilePath -ErrorAction SilentlyContinue
            if ($fileInfo) {
                $evidence.size = $fileInfo.Length
                $evidence.created = $fileInfo.CreationTime.ToString('yyyy-MM-dd HH:mm:ss')
                $evidence.modified = $fileInfo.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')
                
                try {
                    $hash = Get-FileHash -Path $FilePath -Algorithm SHA256 -ErrorAction SilentlyContinue
                    if ($hash) {
                        $evidence.hash = $hash.Hash
                        Check-VirusTotal -Hash $hash.Hash
                    }
                } catch {}
                
                $fileName = Split-Path $FilePath -Leaf
                $destPath = Join-Path $OutputDir $fileName
                Copy-Item -Path $FilePath -Destination $destPath -Force
                $evidence.evidence_path = $destPath
                
                try {
                    $acl = Get-Acl -Path $FilePath -ErrorAction SilentlyContinue
                    if ($acl) { $evidence.permissions = $acl.Sddl }
                } catch {}
            }
        }
        
        $evidenceFile = Join-Path $OutputDir "evidence_$(Get-Date -Format 'HHmmss').json"
        $evidence | ConvertTo-Json -Depth 10 | Out-File -Encoding utf8 $evidenceFile
        
        Write-CatcherAudit "Evidence collected: ${evidenceFile}"
        return $evidence
        
    } catch {
        Write-CatcherError "Failed to collect evidence: $_"
        return $null
    }
}

function Block-IP {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [ValidatePattern('^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')]
        [string]$IP,
        
        [string]$Reason = 'Security violation',
        
        [int]$Duration = 0
    )
    
    if ($IP -match '^(127\.|0\.|192\.168\.|10\.|172\.1[6-9]\.|172\.2[0-9]\.|172\.3[0-1]\.|169\.254\.)') {
        Write-CatcherWarn "Cannot block internal IP: ${IP}"
        return $false
    }
    
    if (Test-Path $FILES.Whitelist) {
        $whitelist = Get-Content $FILES.Whitelist
        if ($IP -in $whitelist) {
            Write-CatcherWarn "IP ${IP} is whitelisted, not blocking"
            return $false
        }
    }
    
    try {
        $existing = Get-NetFirewallRule -DisplayName "Block ${IP}*" -ErrorAction SilentlyContinue
        if ($existing) {
            Write-CatcherWarn "IP ${IP} already blocked"
            return $false
        }
        
        $ruleName = "Block ${IP} - ${Reason} - $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
        New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Action Block -RemoteAddress $IP -Profile Any -Description $Reason -ErrorAction Stop | Out-Null
        
        "$IP - $Reason - $(Get-Date)" | Add-Content -Path $FILES.Blacklist
        
        Write-CatcherCritical "IP blocked: ${IP} (${Reason})"
        Write-CatcherAudit "IP Block: ${IP} - Reason: ${Reason}"
        
        Send-Notification -Severity 'CRITICAL' -Message "IP blocked: ${IP} - ${Reason}" -IP $IP
        
        Save-Incident -IP $IP -Service 'Firewall' -AttackType 'Blocked' -Severity 'LOW' -Confidence 100 -Details $Reason
        
        Save-AutoResponse -Action 'BlockIP' -Target $IP -Reason $Reason -Successful 1
        
        return $true
    } catch {
        Write-CatcherError "Failed to block IP ${IP}: $_"
        return $false
    }
}

function Unblock-IP {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$IP
    )
    
    try {
        $rules = Get-NetFirewallRule -DisplayName "Block ${IP}*" -ErrorAction SilentlyContinue
        $count = 0
        foreach ($rule in $rules) {
            Remove-NetFirewallRule -DisplayName $rule.DisplayName -ErrorAction Stop
            $count++
        }
        
        if ($count -gt 0) {
            Write-CatcherInfo "IP ${IP} unblocked (${count} rules removed)"
            Write-CatcherAudit "IP Unblock: ${IP}"
            return $true
        } else {
            Write-CatcherWarn "IP ${IP} not found in firewall rules"
            return $false
        }
    } catch {
        Write-CatcherError "Failed to unblock IP ${IP}: $_"
        return $false
    }
}

function Get-BlockedIPs {
    [CmdletBinding()]
    param()
    
    try {
        $rules = Get-NetFirewallRule | Where-Object { 
            $_.DisplayName -like 'Block *' -and 
            $_.Enabled -eq $true -and
            $_.Action -eq 'Block'
        }
        
        $ips = @()
        foreach ($rule in $rules) {
            if ($rule.DisplayName -match 'Block (\d+\.\d+\.\d+\.\d+)') {
                $ips += $matches[1]
            }
        }
        return $ips | Select-Object -Unique
    } catch {
        Write-CatcherWarn "Failed to get blocked IPs: $_"
        return @()
    }
}

function Send-Notification {
    [CmdletBinding()]
    param(
        [string]$Severity,
        
        [string]$Message,
        
        [string]$IP = ''
    )
    
    $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $fullMessage = "[$Severity] $timestamp - $Message"
    
    if ($Config.notifications.email.enabled) {
        try {
            $mailParams = @{
                SmtpServer = $Config.notifications.email.smtp
                To = $Config.notifications.email.to
                From = $Config.notifications.email.from
                Subject = "Catcher Alert: $Severity"
                Body = $fullMessage
                ErrorAction = 'SilentlyContinue'
            }
            
            if ($Config.notifications.email.username) {
                $mailParams.Credential = Get-Credential -UserName $Config.notifications.email.username -Message 'Email credentials' -ErrorAction SilentlyContinue
            }
            
            Send-MailMessage @mailParams
        } catch {}
    }
    
    if ($Config.notifications.slack.enabled) {
        try {
            $payload = @{
                text = $fullMessage
                username = 'Catcher-IDS'
                icon_emoji = ':warning:'
            } | ConvertTo-Json
            
            $headers = @{ 'Content-Type' = 'application/json' }
            Invoke-RestMethod -Uri $Config.notifications.slack.webhook -Method Post -Body $payload -Headers $headers -ErrorAction SilentlyContinue
        } catch {}
    }
    
    if ($Config.notifications.telegram.enabled) {
        try {
            $url = "https://api.telegram.org/bot$($Config.notifications.telegram.bot_token)/sendMessage"
            $payload = @{
                chat_id = $Config.notifications.telegram.chat_id
                text = $fullMessage
            } | ConvertTo-Json
            
            Invoke-RestMethod -Uri $url -Method Post -Body $payload -ContentType 'application/json' -ErrorAction SilentlyContinue
        } catch {}
    }
    
    if ($Config.notifications.teams.enabled) {
        try {
            $payload = @{
                '@type' = 'MessageCard'
                '@context' = 'https://schema.org/extensions'
                summary = "Catcher Alert: $Severity"
                title = 'Catcher IDS Alert'
                text = $fullMessage
                themeColor = if ($Severity -eq 'CRITICAL') { 'FF0000' } 
                            elseif ($Severity -eq 'HIGH') { 'FF6B35' } 
                            else { '0078D4' }
            } | ConvertTo-Json
            
            Invoke-RestMethod -Uri $Config.notifications.teams.webhook -Method Post -Body $payload -ContentType 'application/json' -ErrorAction SilentlyContinue
        } catch {}
    }
    
    if ($Config.notifications.discord.enabled) {
        try {
            $fields = @(
                @{
                    name = 'Severity'
                    value = $Severity
                    inline = $true
                },
                @{
                    name = 'Timestamp'
                    value = $timestamp
                    inline = $true
                }
            )

            if ($IP) {
                $fields += @{
                    name = 'Source IP'
                    value = $IP
                    inline = $true
                }
            }

            $payload = @{
                content = $fullMessage
                username = 'Catcher-IDS'
                embeds = @(
                    @{
                        title = 'Catcher IDS Alert'
                        description = $Message
                        color = if ($Severity -eq 'CRITICAL') { 15158332 } 
                                elseif ($Severity -eq 'HIGH') { 15105570 } 
                                else { 3447003 }
                        fields = $fields
                    }
                )
            } | ConvertTo-Json -Depth 10

            Invoke-RestMethod -Uri $Config.notifications.discord.webhook -Method Post -Body $payload -ContentType 'application/json' -ErrorAction SilentlyContinue
        } catch {}
    }
}

$EventMonitorRunning = $false
$MonitorJob = $null

function Start-EventMonitor {
    [CmdletBinding()]
    param(
        [switch]$Background,
        
        [int]$PollInterval = 5
    )
    
    if ($EventMonitorRunning) {
        Write-CatcherWarn 'Event monitor already running'
        return
    }
    
    Write-CatcherInfo 'Starting real-time event monitor...'
    $EventMonitorRunning = $true
    
    $logSources = $Config.real_time_monitoring.log_sources
    if (-not $logSources -or $logSources.Count -eq 0) {
        $logSources = @('Security', 'Application', 'System')
    }
    
    $eventQueries = @{}
    foreach ($log in $logSources) {
        try {
            $evt = Get-WinEvent -LogName $log -MaxEvents 1 -ErrorAction SilentlyContinue
            if ($evt) {
                $eventQueries[$log] = @{ LogName = $log; FilterXPath = '*' }
            }
        } catch {}
    }
    
    if ($eventQueries.Count -eq 0) {
        Write-CatcherWarn 'No event logs available for monitoring'
        $EventMonitorRunning = $false
        return
    }
    
    if ($Background) {
        $MonitorJob = Start-Job -Name 'Catcher-EventMonitor' -ScriptBlock {
            param($Queries, $PollInterval)
            
            $running = $true
            while ($running) {
                try {
                    foreach ($logName in $Queries.Keys) {
                        try {
                            $maxEvents = $using:Config.real_time_monitoring.max_events_per_poll
                            $events = Get-WinEvent -LogName $logName -MaxEvents $maxEvents -ErrorAction SilentlyContinue
                            if ($events) {
                                foreach ($event in $events) {
                                    Process-Event -Event $event
                                }
                            }
                        } catch {}
                    }
                } catch {}
                
                Start-Sleep -Seconds $PollInterval
            }
        } -ArgumentList $eventQueries, $PollInterval
        
        Write-CatcherInfo "Event monitor started in background (Job: $($MonitorJob.Id))"
    } else {
        Write-CatcherInfo 'Event monitor running in foreground. Press Ctrl+C to stop.'
        
        while ($EventMonitorRunning) {
            try {
                foreach ($logName in $eventQueries.Keys) {
                    try {
                        $events = Get-WinEvent -LogName $logName -MaxEvents $Config.real_time_monitoring.max_events_per_poll -ErrorAction SilentlyContinue
                        if ($events) {
                            foreach ($event in $events) {
                                Process-Event -Event $event
                            }
                        }
                    } catch {}
                }
            } catch {}
            Start-Sleep -Seconds $PollInterval
        }
    }
}

function Stop-EventMonitor {
    [CmdletBinding()]
    param()
    
    Write-CatcherInfo 'Stopping event monitor...'
    $EventMonitorRunning = $false
    
    if ($MonitorJob) {
        try {
            Stop-Job -Job $MonitorJob -ErrorAction SilentlyContinue
            Remove-Job -Job $MonitorJob -ErrorAction SilentlyContinue
            $MonitorJob = $null
            Write-CatcherInfo 'Event monitor job stopped'
        } catch {
            Write-CatcherWarn "Error stopping event monitor job: $_"
        }
    }
}

function Process-Event {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        $Event
    )
    
    try {
        $eventId = $Event.Id
        $message = $Event.Message
        $ip = Extract-IPFromEvent -Event $Event
        
        switch ($eventId) {
            4625 {
                if ($ip) {
                    $service = if ($message -match 'SSH') { 'SSH' } 
                               elseif ($message -match 'RDP') { 'RDP' } 
                               else { 'Authentication' }
                    Save-Incident -IP $ip -Service $service -AttackType 'LoginFailure' -Severity 'MEDIUM' -Details $message -EventId $eventId
                }
            }
            4624 {
                if ($ip -and $ip -ne '127.0.0.1') {
                    $user = ($message -match 'Account Name:\s*(\w+)') ? $matches[1] : 'Unknown'
                    Write-CatcherAudit "Successful login from ${ip} as ${user}"
                }
            }
            4648 {
                if ($ip) {
                    Save-Incident -IP $ip -Service 'Authentication' -AttackType 'CredentialLogon' -Severity 'HIGH' -Details $message -EventId $eventId
                }
            }
            4688 {
                $processName = $Event.Properties[5].Value
                $commandLine = $Event.Properties[8].Value
                $pid = $Event.Properties[4].Value
                
                Track-Process -PID $pid -Name $processName -CommandLine $commandLine
                
                $suspicious = $Config.detection.suspicious_processes
                foreach ($proc in $suspicious) {
                    if ($processName -match $proc -or $commandLine -match $proc) {
                        $mitre = Get-MITREForProcess -ProcessName $processName
                        Save-Incident -IP 'localhost' -Service 'Process' -AttackType 'SuspiciousProcess' -Severity 'HIGH' -Details "Process: ${processName} - PID: ${pid}" -ProcessId $pid -MITRETechnique $mitre -EventId $eventId
                        break
                    }
                }
            }
            4698 {
                $taskName = ($message -match 'Task Name:\s*([^\n]+)') ? $matches[1] : 'Unknown'
                if ($taskName -match '(?i)(mimikatz|psexec|nc|ncat|miner|crypto|ransom)') {
                    Save-Incident -IP 'localhost' -Service 'Persistence' -AttackType 'ScheduledTask' -Severity 'HIGH' -Details "Suspicious task: ${taskName}" -MITRETechnique 'T1053.005' -EventId $eventId
                }
            }
            5156 {
                $destIP = $Event.Properties[3].Value
                $destPort = $Event.Properties[4].Value
                $processName = $Event.Properties[1].Value
                $processId = $Event.Properties[0].Value
                
                $suspiciousPorts = @(22,23,25,445,1433,3306,3389,5900,8080,8443,4444,4445)
                if ($destPort -in $suspiciousPorts) {
                    Save-Incident -IP $destIP -Service 'Network' -AttackType 'SuspiciousConnection' -Severity 'MEDIUM' -Details "Port: ${destPort} - Process: ${processName}" -ProcessId $processId -EventId $eventId
                }
                
                if ($processName -match '(?i)(mimikatz|psexec|nc|ncat)' -and $destIP -notmatch '^(127\.|10\.|192\.168\.|172\.1[6-9]\.|172\.2[0-9]\.|172\.3[0-1]\.|169\.254\.)') {
                    Save-Incident -IP $destIP -Service 'Network' -AttackType 'C2Connection' -Severity 'CRITICAL' -Details "Process: ${processName} connected to ${destIP}:${destPort}" -ProcessId $processId -EventId $eventId
                }
            }
        }
    } catch {
        Write-CatcherWarn "Error processing event: $_"
    }
}

function Extract-IPFromEvent {
    [CmdletBinding()]
    param($Event)
    
    $ip = $null
    $message = $Event.Message
    
    $patterns = @(
        'from\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',
        'IP\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',
        'address\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',
        '(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',
        'Source Address:\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',
        'Source IP Address:\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
    )
    
    foreach ($pattern in $patterns) {
        if ($message -match $pattern) {
            $ip = $matches[1]
            break
        }
    }
    
    if (-not $ip -and $Event.Properties) {
        for ($i = 0; $i -lt $Event.Properties.Count; $i++) {
            try {
                $value = $Event.Properties[$i].Value
                if ($value -and $value -match '\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b') {
                    $ip = $matches[0]
                    break
                }
            } catch {}
        }
    }
    
    return $ip
}

$AnomalyBaseline = @{}
$ProcessHistory = @{}

function Initialize-MLEngine {
    [CmdletBinding()]
    param()
    
    if (-not $Config.ml_engine.enabled) {
        Write-CatcherDebug 'ML Engine disabled'
        return $null
    }
    
    Write-CatcherInfo 'Initializing ML Engine...'
    
    try {
        $AnomalyBaseline = @{
            process_count = 0
            network_connections = 0
            login_failures = 0
            memory_usage = 0
            cpu_usage = 0
            disk_io = 0
            sample_count = 0
            running = $false
            trained_at = $null
            model_version = $Config.ml_engine.model_version
            std_devs = @{}
        }
        
        $trainingFile = $Config.ml_engine.training_data
        if (Test-Path $trainingFile) {
            try {
                $trainingData = Get-Content $trainingFile -Raw | ConvertFrom-Json
                if ($trainingData -and $trainingData.baseline) {
                    $AnomalyBaseline = $trainingData.baseline
                    $AnomalyBaseline.running = $true
                    Write-CatcherInfo "ML Engine loaded training data ($($AnomalyBaseline.sample_count) samples)"
                }
            } catch {
                Write-CatcherWarn "Failed to load training data: $_"
            }
        }
        
        if ($Config.ml_engine.auto_train -and -not $AnomalyBaseline.running) {
            Write-CatcherInfo 'Auto-training ML Engine...'
            Train-MLEngine -SampleCount 50
        }
        
        $AnomalyBaseline.running = $true
        Write-CatcherInfo 'ML Engine initialized successfully'
        return $AnomalyBaseline
        
    } catch {
        Write-CatcherError "Failed to initialize ML Engine: $_"
        return $null
    }
}

function Train-MLEngine {
    [CmdletBinding()]
    param(
        [int]$SampleCount = 100,
        
        [switch]$Force
    )
    
    if (-not $Config.ml_engine.enabled) {
        Write-CatcherWarn 'ML Engine disabled'
        return $false
    }
    
    if ($AnomalyBaseline.running -and -not $Force) {
        Write-CatcherWarn 'ML Engine already trained. Use -Force to retrain.'
        return $false
    }
    
    Write-CatcherInfo "Training ML Engine with ${SampleCount} samples..."
    
    try {
        $samples = @()
        $baseline = @{
            process_count = 0
            network_connections = 0
            login_failures = 0
            memory_usage = 0
            cpu_usage = 0
            disk_io = 0
            sample_count = 0
        }
        
        $progress = 0
        if (-not $IsSilent) {
            Write-Progress -Activity 'Training ML Engine' -Status 'Collecting samples...' -PercentComplete 0
        }
        
        for ($i = 0; $i -lt $SampleCount; $i++) {
            $progress = [Math]::Round(($i / $SampleCount) * 100)
            if (-not $IsSilent) {
                Write-Progress -Activity 'Training ML Engine' -Status "Collecting sample $i of $SampleCount" -PercentComplete $progress
            }
            
            $sample = @{
                timestamp = Get-Date
                process_count = (Get-Process).Count
                network_connections = (Get-NetTCPConnection -ErrorAction SilentlyContinue).Count
                login_failures = 0
                memory_usage = 0
                cpu_usage = 0
                disk_io = 0
            }
            
            try {
                $sample.login_failures = (Get-WinEvent -LogName Security -MaxEvents 100 -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq 4625 }).Count
                $sample.cpu_usage = (Get-Counter -Counter '\Processor(_Total)\% Processor Time' -ErrorAction SilentlyContinue).CounterSamples.CookedValue
            } catch {}
            
            $samples += $sample
            
            $baseline.process_count += $sample.process_count
            $baseline.network_connections += $sample.network_connections
            $baseline.login_failures += $sample.login_failures
            $baseline.memory_usage += $sample.memory_usage
            $baseline.cpu_usage += $sample.cpu_usage
            $baseline.sample_count++
            
            Start-Sleep -Milliseconds 100
        }
        
        if (-not $IsSilent) {
            Write-Progress -Activity 'Training ML Engine' -Completed
        }
        
        if ($baseline.sample_count -gt 0) {
            $baseline.process_count = [Math]::Round($baseline.process_count / $baseline.sample_count, 2)
            $baseline.network_connections = [Math]::Round($baseline.network_connections / $baseline.sample_count, 2)
            $baseline.login_failures = [Math]::Round($baseline.login_failures / $baseline.sample_count, 2)
            $baseline.memory_usage = [Math]::Round($baseline.memory_usage / $baseline.sample_count, 2)
            $baseline.cpu_usage = [Math]::Round($baseline.cpu_usage / $baseline.sample_count, 2)
            
            $stdDevs = @{
                process_count = 0
                network_connections = 0
                login_failures = 0
                memory_usage = 0
                cpu_usage = 0
            }
            
            foreach ($s in $samples) {
                $stdDevs.process_count += [Math]::Pow($s.process_count - $baseline.process_count, 2)
                $stdDevs.network_connections += [Math]::Pow($s.network_connections - $baseline.network_connections, 2)
                $stdDevs.login_failures += [Math]::Pow($s.login_failures - $baseline.login_failures, 2)
                $stdDevs.memory_usage += [Math]::Pow($s.memory_usage - $baseline.memory_usage, 2)
                $stdDevs.cpu_usage += [Math]::Pow($s.cpu_usage - $baseline.cpu_usage, 2)
            }
            
            foreach ($key in $stdDevs.Keys) {
                $stdDevs[$key] = [Math]::Sqrt($stdDevs[$key] / $baseline.sample_count)
            }
            
            $baseline.std_devs = $stdDevs
        }
        
        $baseline.running = $true
        $baseline.trained_at = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        $baseline.model_version = $Config.ml_engine.model_version
        
        $AnomalyBaseline = $baseline
        
        $trainingData = @{
            baseline = $baseline
            samples = $samples
            trained_at = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
            version = $VERSION
            sample_count = $samples.Count
            model_version = $Config.ml_engine.model_version
        }
        $trainingData | ConvertTo-Json -Depth 10 | Out-File -Encoding utf8 $Config.ml_engine.training_data
        
        Write-CatcherInfo "ML Engine training completed with $($samples.Count) samples"
        return $true
        
    } catch {
        Write-CatcherError "Failed to train ML Engine: $_"
        return $false
    }
}

function Detect-Anomalies {
    [CmdletBinding()]
    param(
        [switch]$Detailed
    )
    
    if (-not $Config.ml_engine.enabled -or -not $AnomalyBaseline.running) {
        if ($Detailed) { Write-CatcherWarn 'ML Engine not running or not trained' }
        return @()
    }
    
    $anomalies = @()
    
    try {
        $current = @{
            process_count = (Get-Process).Count
            network_connections = (Get-NetTCPConnection -ErrorAction SilentlyContinue).Count
            login_failures = 0
            memory_usage = 0
            cpu_usage = 0
        }
        
        try {
            $current.login_failures = (Get-WinEvent -LogName Security -MaxEvents 100 -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq 4625 }).Count
            $os = Get-WmiObject -Class Win32_OperatingSystem -ErrorAction SilentlyContinue
            if ($os) { $current.memory_usage = $os.TotalVisibleMemorySize / 1MB }
            $current.cpu_usage = (Get-Counter -Counter '\Processor(_Total)\% Processor Time' -ErrorAction SilentlyContinue).CounterSamples.CookedValue
        } catch {}
        
        $baseline = $AnomalyBaseline
        $threshold = $Config.ml_engine.anomaly_threshold
        
        $metrics = @(
            @{name='process_count'; value=$current.process_count; baseline=$baseline.process_count; std=$baseline.std_devs.process_count}
            @{name='network_connections'; value=$current.network_connections; baseline=$baseline.network_connections; std=$baseline.std_devs.network_connections}
            @{name='login_failures'; value=$current.login_failures; baseline=$baseline.login_failures; std=$baseline.std_devs.login_failures}
            @{name='memory_usage'; value=$current.memory_usage; baseline=$baseline.memory_usage; std=$baseline.std_devs.memory_usage}
            @{name='cpu_usage'; value=$current.cpu_usage; baseline=$baseline.cpu_usage; std=$baseline.std_devs.cpu_usage}
        )
        
        foreach ($metric in $metrics) {
            if ($metric.baseline -eq 0) { continue }
            
            $deviation = [Math]::Abs($metric.value - $metric.baseline) / $metric.baseline
            
            if ($metric.std -gt 0) {
                $zScore = [Math]::Abs($metric.value - $metric.baseline) / $metric.std
                if ($zScore -lt 1) { continue }
            }
            
            if ($deviation -ge $threshold) {
                $confidence = [Math]::Min($deviation * 100, 100)
                
                $anomaly = @{
                    timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
                    feature = $metric.name
                    value = $metric.value
                    expected_value = $metric.baseline
                    deviation = $deviation
                    confidence = [Math]::Round($confidence, 2)
                    severity = if ($confidence -ge 80) { 'CRITICAL' } 
                              elseif ($confidence -ge 60) { 'HIGH' } 
                              else { 'MEDIUM' }
                    details = "$($metric.name) deviated by $([Math]::Round($deviation * 100, 1))% from baseline"
                    model_version = $baseline.model_version
                }
                
                $anomalies += $anomaly
                
                $query = @"
INSERT INTO ml_anomalies (
    timestamp, feature, value, expected_value,
    deviation, confidence, details, severity, model_version
) VALUES (
    @timestamp, @feature, @value, @expected_value,
    @deviation, @confidence, @details, @severity, @model_version
)
"@
                $params = @{
                    timestamp = $anomaly.timestamp
                    feature = $anomaly.feature
                    value = $anomaly.value
                    expected_value = $anomaly.expected_value
                    deviation = $anomaly.deviation
                    confidence = $anomaly.confidence
                    details = $anomaly.details
                    severity = $anomaly.severity
                    model_version = $anomaly.model_version
                }
                Execute-SqliteQuery -Query $query -Parameters $params -NoReturn
                
                if ($anomaly.severity -in @('CRITICAL', 'HIGH')) {
                    Save-Incident -IP 'localhost' -Service 'ML_Anomaly' -AttackType $anomaly.feature -Severity $anomaly.severity -Confidence $anomaly.confidence -Details $anomaly.details
                }
                
                if ($Detailed) {
                    Write-CatcherAlert "$($anomaly.severity) Anomaly detected: $($anomaly.details)"
                }
            }
        }
        
        if ($anomalies.Count -gt 0) {
            Send-Telemetry -Data @{ anomalies = $anomalies.Count; features = ($anomalies | ForEach-Object { $_.feature }) }
        }
        
        return $anomalies
        
    } catch {
        Write-CatcherError "Failed to detect anomalies: $_"
        return @()
    }
}

function Get-MITREForProcess {
    [CmdletBinding()]
    param([string]$ProcessName)
    
    $map = @{
        'mimikatz.exe' = 'T1003'
        'psexec.exe' = 'T1021'
        'wmic.exe' = 'T1047'
        'powershell.exe' = 'T1059'
        'cmd.exe' = 'T1059'
        'cscript.exe' = 'T1059'
        'wscript.exe' = 'T1059'
        'mshta.exe' = 'T1218'
        'regsvr32.exe' = 'T1218'
        'rundll32.exe' = 'T1218'
        'bitsadmin.exe' = 'T1197'
        'certutil.exe' = 'T1105'
        'schtasks.exe' = 'T1053'
        'nc.exe' = 'T1021'
        'ncat.exe' = 'T1021'
        'plink.exe' = 'T1021'
        'procdump.exe' = 'T1003'
    }
    
    if ($ProcessName -and $map.ContainsKey($ProcessName.ToLower())) {
        return $map[$ProcessName.ToLower()]
    }
    return ''
}

function Get-MITREMatrix {
    [CmdletBinding()]
    param()
    
    return @{
        'Reconnaissance' = @('T1590','T1592','T1595')
        'Resource Development' = @('T1583','T1584','T1585','T1586','T1587','T1588')
        'Initial Access' = @('T1190','T1189','T1566','T1078','T1133','T1091')
        'Execution' = @('T1059','T1047','T1106','T1204','T1129','T1072')
        'Persistence' = @('T1547','T1136','T1098','T1053','T1505')
        'Privilege Escalation' = @('T1548','T1134','T1055','T1068','T1078')
        'Defense Evasion' = @('T1070','T1027','T1112','T1218','T1222','T1564')
        'Credential Access' = @('T1003','T1110','T1552','T1555','T1528','T1539')
        'Discovery' = @('T1082','T1087','T1016','T1049','T1057','T1069')
        'Lateral Movement' = @('T1021','T1570','T1534','T1080','T1563','T1072')
        'Collection' = @('T1119','T1113','T1005','T1039','T1074','T1213')
        'Command and Control' = @('T1071','T1090','T1572','T1573','T1008','T1104')
        'Exfiltration' = @('T1048','T1537','T1020','T1030','T1567','T1568')
        'Impact' = @('T1486','T1496','T1499','T1529','T1531','T1565')
    }
}

function Detect-MITRETechniques {
    [CmdletBinding()]
    param(
        [string]$ProcessName,
        
        [string]$CommandLine,
        
        [string]$Service
    )
    
    $techniques = @()
    
    if ($ProcessName) {
        $tech = Get-MITREForProcess -ProcessName $ProcessName
        if ($tech) { $techniques += $tech }
    }
    
    if ($CommandLine) {
        $patterns = @{
            'T1003' = @('mimikatz','procdump','lsass','sam','system','security')
            'T1059' = @('powershell','cmd','cscript','wscript','mshta','eval','iex')
            'T1047' = @('wmic','process call create','class win32')
            'T1218' = @('regsvr32','rundll32','mshta','regsvr32')
            'T1110' = @('brute','force','dictionary','password','spray')
            'T1190' = @('exploit','sqlmap','nikto','nmap','scan')
            'T1486' = @('encrypt','ransom','crypt','decrypt','locked')
            'T1496' = @('miner','crypto','eth','xmr','monero')
        }
        
        foreach ($tech in $patterns.Keys) {
            foreach ($pattern in $patterns[$tech]) {
                if ($CommandLine -match $pattern) {
                    $techniques += $tech
                    break
                }
            }
        }
    }
    
    if ($Service) {
        $map = @{
            'SSH' = 'T1021'
            'RDP' = 'T1021'
            'SMB' = 'T1210'
            'Web' = 'T1190'
            'FTP' = 'T1021'
            'MySQL' = 'T1190'
            'MSSQL' = 'T1190'
        }
        if ($map.ContainsKey($Service)) { $techniques += $map[$Service] }
    }
    
    return $techniques | Select-Object -Unique
}

function Track-Process {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [int]$PID,
        
        [Parameter(Mandatory=$true)]
        [string]$Name,
        
        [string]$CommandLine,
        
        [int]$ParentPID = 0
    )
    
    try {
        $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        $path = ''
        $hash = ''
        $fileVersion = ''
        $companyName = ''
        $productName = ''
        
        $proc = Get-Process -Id $PID -ErrorAction SilentlyContinue
        if ($proc -and $proc.Path) {
            $path = $proc.Path
            if (Test-Path $path) {
                try {
                    $version = Get-ItemProperty -Path $path -ErrorAction SilentlyContinue
                    if ($version -and $version.VersionInfo) {
                        $fileVersion = $version.VersionInfo.FileVersion
                        $companyName = $version.VersionInfo.CompanyName
                        $productName = $version.VersionInfo.ProductName
                    }
                } catch {}
                
                if ($Config.process_analysis.calculate_hashes) {
                    try {
                        $hash = (Get-FileHash -Path $path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
                    } catch {}
                }
            }
        }
        
        $query = @"
INSERT INTO processes (
    pid, name, path, command_line, parent_pid,
    start_time, detected_at, hash, file_version,
    company_name, product_name
) VALUES (
    @pid, @name, @path, @command_line, @parent_pid,
    @start_time, @detected_at, @hash, @file_version,
    @company_name, @product_name
)
"@
        $params = @{
            pid = $PID
            name = $Name
            path = $path
            command_line = $CommandLine
            parent_pid = $ParentPID
            start_time = $timestamp
            detected_at = $timestamp
            hash = $hash
            file_version = $fileVersion
            company_name = $companyName
            product_name = $productName
        }
        Execute-SqliteQuery -Query $query -Parameters $params -NoReturn
        
        if ($ProcessHistory.Count -gt $Config.process_analysis.max_history) {
            $ProcessHistory.Remove(($ProcessHistory.Keys | Select-Object -First 1))
        }
        $ProcessHistory[$PID] = @{
            name = $Name
            command = $CommandLine
            path = $path
            parent = $ParentPID
            timestamp = $timestamp
            hash = $hash
        }
        
        return $true
    } catch {
        Write-CatcherWarn "Failed to track process: $_"
        return $false
    }
}

function Full-Scan {
    [CmdletBinding()]
    param(
        [switch]$Quiet
    )
    
    if (-not $Quiet) { Write-CatcherInfo 'Starting full system scan...' }
    
    $startTime = Get-Date
    $results = @{
        timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        duration = 0
        incidents = 0
        anomalies = 0
        details = @()
    }
    
    try {
        $detections = @(
            @{ Name = 'Brute Force'; Action = { Detect-BruteForce -Threshold 5 -TimeWindow 300 } },
            @{ Name = 'LOLBins'; Action = { Detect-LOLBins } },
            @{ Name = 'Persistence'; Action = { Detect-Persistence } },
            @{ Name = 'Reputation'; Action = { Analyze-Reputation -Limit 10 } }
        )
        
        $total = $detections.Count
        $current = 0
        
        foreach ($detection in $detections) {
            $current++
            if (-not $Quiet) {
                Write-Progress -Activity 'Full Scan' -Status "Running: $($detection.Name)" -PercentComplete (($current / $total) * 100)
            }
            
            try {
                $result = & $detection.Action
                $count = if ($result) { @($result).Count } else { 0 }
                $results.details += @{
                    detection = $detection.Name
                    result = $count
                }
                $results.incidents += $count
            } catch {
                Write-CatcherError "Detection failed ($($detection.Name)): $_"
            }
        }
        
        if (-not $Quiet) { Write-Progress -Activity 'Full Scan' -Completed }
        
        if ($Config.ml_engine.enabled) {
            if (-not $Quiet) { Write-CatcherInfo 'Running ML anomaly detection...' }
            $anomalies = Detect-Anomalies -Detailed
            $results.anomalies = $anomalies.Count
        }
        
        if ($Config.reports.auto_generate) {
            if (-not $Quiet) { Write-CatcherInfo 'Generating report...' }
            Generate-Report -Format 'html'
        }
        
        if ($Config.windows_defender.enabled -and $Config.windows_defender.scan_on_detect) {
            if (-not $Quiet) { Write-CatcherInfo 'Running Windows Defender scan...' }
            Invoke-DefenderScan -Path $env:SystemDrive -ScanType $Config.windows_defender.scan_type -Quarantine:$Config.windows_defender.quarantine
        }
        
        $duration = (Get-Date) - $startTime
        $results.duration = $duration.TotalSeconds
        
        if (-not $Quiet) {
            Write-CatcherInfo "Full scan completed in $($duration.ToString('hh\:mm\:ss'))"
            Write-CatcherInfo "Incidents: $($results.incidents), Anomalies: $($results.anomalies)"
        }
        
        return $results
        
    } catch {
        Write-CatcherError "Full scan failed: $_"
        return $null
    }
}

function Quick-Scan {
    [CmdletBinding()]
    param()
    
    Write-CatcherInfo 'Starting quick scan...'
    
    $startTime = Get-Date
    
    try {
        Write-CatcherInfo 'Checking for brute force attacks...'
        $bf = Detect-BruteForce -Threshold 10 -TimeWindow 600
        
        Write-CatcherInfo 'Checking for suspicious processes...'
        $lolbins = Detect-LOLBins
        
        Write-CatcherInfo 'Checking persistence...'
        $persistence = Detect-Persistence
        
        Write-CatcherInfo 'Quick ML check...'
        $anomalies = Detect-Anomalies
        
        $duration = (Get-Date) - $startTime
        Write-CatcherInfo "Quick scan completed in $($duration.ToString('hh\:mm\:ss'))"
        Write-CatcherInfo "Detected: $($lolbins.Count + $persistence.Count) items"
        
        return @{
            duration = $duration.TotalSeconds
            lolbins = $lolbins.Count
            persistence = $persistence.Count
            anomalies = $anomalies.Count
        }
        
    } catch {
        Write-CatcherError "Quick scan failed: $_"
        return $null
    }
}

function Start-Monitoring {
    [CmdletBinding()]
    param(
        [int]$Interval = 60
    )
    
    if (-not $Interval) { $Interval = $Config.scan_interval }
    
    Write-CatcherInfo "Starting continuous monitoring (interval: ${Interval} seconds)..."
    
    $counter = 0
    $successful = 0
    $failed = 0
    $lastHealthCheck = $null
    
    while (-not $ServiceStopRequested) {
        try {
            $counter++
            Write-CatcherInfo "[Monitor #${counter}] $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -Context @{ iteration = $counter }
            
            $result = Full-Scan -Quiet
            
            if ($result) {
                $successful++
                Write-CatcherInfo "Scan completed: $($result.incidents) incidents, $($result.anomalies) anomalies"
                
                if (-not $EventMonitorRunning) {
                    Start-EventMonitor -Background
                }
                
                if ($Config.web_dashboard.enabled -and -not (Get-Job -Name 'Catcher-Dashboard' -ErrorAction SilentlyContinue)) {
                    Start-WebDashboard -Background
                }
            } else {
                $failed++
            }
            
            $currentHour = (Get-Date).Hour
            $backupHour = [int]($Config.backup.hour -split ':')[0]
            if ($Config.backup.enabled -and $currentHour -eq $backupHour -and $counter % 60 -eq 0) {
                Create-Backup
            }
            
            if ($counter % 120 -eq 0) {
                Cleanup-Database -DaysToKeep $Config.data_retention_days
            }
            
            if ($Config.ml_engine.auto_train -and $counter % 240 -eq 0) {
                Write-CatcherInfo 'Auto-training ML Engine...'
                Train-MLEngine -SampleCount 30
            }
            
            if (-not $lastHealthCheck -or (Get-Date) - $lastHealthCheck -gt (New-TimeSpan -Hours 1)) {
                $health = Invoke-HealthCheck
                if ($health.overall_status -eq 'Unhealthy') {
                    Write-CatcherWarn "Health check failed: $($health.issues -join ', ')"
                }
                $lastHealthCheck = Get-Date
            }
            
            if ($Config.auto_update.enabled -and $counter % 60 -eq 0) {
                Update-DetectionRules
            }
            
            if ($Config.auto_update.self_update_enabled -and $counter % 120 -eq 0) {
                $updateInfo = Check-CatcherUpdate
                if ($updateInfo -and $updateInfo.IsUpdateAvailable) {
                    Write-CatcherInfo "New version available: v$($updateInfo.LatestVersion)"
                    if ($Config.auto_update.self_update_enabled) {
                        Install-CatcherUpdate
                    }
                }
            }
            
            $serviceWatchdog = $Config.service_watchdog
            if ($serviceWatchdog.enabled -and $counter % $serviceWatchdog.check_interval_seconds -eq 0) {
                Check-ServiceWatchdog
            }
            
            Write-CatcherInfo "Status: ${successful} scans successful, ${failed} failed"
            Write-CatcherInfo "Waiting ${Interval} seconds..."
            
            for ($i = 0; $i -lt $Interval -and -not $ServiceStopRequested; $i += 5) {
                Start-Sleep -Seconds 5
            }
            
        } catch {
            Write-CatcherError "Monitoring error: $_"
            $failed++
            Start-Sleep -Seconds 5
        }
    }
    
    Write-CatcherInfo 'Monitoring stopped'
}

function Stop-Monitoring {
    [CmdletBinding()]
    param()
    
    Write-CatcherInfo 'Stopping monitoring...'
    $ServiceStopRequested = $true
    Stop-EventMonitor
    Stop-WebDashboard
}

function Check-ServiceWatchdog {
    [CmdletBinding()]
    param()
    
    $criticalServices = $Config.service_watchdog.critical_services
    
    foreach ($serviceName in $criticalServices) {
        try {
            $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
            if ($service -and $service.Status -ne 'Running') {
                Write-CatcherWarn "Critical service ${serviceName} is not running (Status: $($service.Status))"
                
                if ($Config.service_watchdog.restart_on_failure) {
                    try {
                        Start-Service -Name $serviceName -ErrorAction Stop
                        Write-CatcherInfo "Service ${serviceName} restarted successfully"
                        Save-AutoResponse -Action 'RestartService' -Target $serviceName -Reason 'Service watchdog triggered' -Successful 1
                    } catch {
                        Write-CatcherError "Failed to restart service ${serviceName}: $_"
                        Save-AutoResponse -Action 'RestartService' -Target $serviceName -Reason 'Service watchdog failed' -Successful 0
                    }
                }
            }
        } catch {}
    }
}

function Detect-LOLBins {
    [CmdletBinding()]
    param()
    
    $lolbins = @{
        'powershell.exe' = @{
            description = 'PowerShell Execution'
            mitre = 'T1059.001'
            indicators = @('-e','-EncodedCommand','IEX','Invoke-Expression','DownloadString','WebClient','base64')
        }
        'cmd.exe' = @{
            description = 'Command Prompt'
            mitre = 'T1059.003'
            indicators = @('/c','/k','cmd','|','&')
        }
        'wmic.exe' = @{
            description = 'Windows Management Instrumentation'
            mitre = 'T1047'
            indicators = @('process call create','class','get','where')
        }
        'rundll32.exe' = @{
            description = 'Run DLL'
            mitre = 'T1218.011'
            indicators = @('.dll','DllMain','#')
        }
        'regsvr32.exe' = @{
            description = 'Register DLL'
            mitre = 'T1218.010'
            indicators = @('/s','/u','.dll','-s')
        }
        'mshta.exe' = @{
            description = 'Microsoft HTML Application Host'
            mitre = 'T1218.005'
            indicators = @('.hta','javascript','vbscript','mshtml')
        }
        'cscript.exe' = @{
            description = 'Windows Script Host'
            mitre = 'T1059.007'
            indicators = @('.vbs','.js','-e','script')
        }
        'wscript.exe' = @{
            description = 'Windows Script Host'
            mitre = 'T1059.007'
            indicators = @('.vbs','.js','script')
        }
        'bitsadmin.exe' = @{
            description = 'BITS Admin'
            mitre = 'T1197'
            indicators = @('/transfer','/download','/upload','create','set')
        }
        'certutil.exe' = @{
            description = 'Certificate Utility'
            mitre = 'T1105'
            indicators = @('-urlcache','-split','-f','decode')
        }
        'schtasks.exe' = @{
            description = 'Scheduled Tasks'
            mitre = 'T1053.005'
            indicators = @('/create','/delete','/run','/change','/RU')
        }
        'reg.exe' = @{
            description = 'Registry Utility'
            mitre = 'T1112'
            indicators = @('add','delete','query','export','import')
        }
        'sc.exe' = @{
            description = 'Service Control'
            mitre = 'T1543.003'
            indicators = @('create','delete','config','start','stop')
        }
        'net.exe' = @{
            description = 'Net Utility'
            mitre = 'T1087'
            indicators = @('user','localgroup','group','share','use')
        }
    }
    
    $detected = @()
    
    try {
        $processes = Get-Process
        
        foreach ($proc in $processes) {
            $procName = $proc.Name.ToLower() + '.exe'
            if ($lolbins.ContainsKey($procName)) {
                $lolbin = $lolbins[$procName]
                $commandLine = ''
                
                try {
                    $commandLine = (Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $($proc.Id)" -ErrorAction SilentlyContinue).CommandLine
                } catch {}
                
                if ($commandLine) {
                    $suspiciousArgs = @()
                    foreach ($indicator in $lolbin.indicators) {
                        if ($commandLine -match "(?i)$indicator") {
                            $suspiciousArgs += $indicator
                        }
                    }
                    
                    if ($suspiciousArgs.Count -gt 0) {
                        $detected += @{
                            Process = $procName
                            PID = $proc.Id
                            CommandLine = $commandLine
                            LOLBin = $lolbin
                            SuspiciousArgs = $suspiciousArgs
                            MITRE = $lolbin.mitre
                            Timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
                        }
                        
                        Write-CatcherAlert "LOLBin detected: ${procName} with suspicious args: $($suspiciousArgs -join ', ')"
                        
                        Save-Incident -IP 'localhost' -Service 'LOLBin' -AttackType $procName -Severity 'HIGH' -Confidence 80 -Details "Args: $($suspiciousArgs -join ', ')" -MITRETechnique $lolbin.mitre -ProcessId $proc.Id
                    }
                }
            }
        }
    } catch {
        Write-CatcherWarn "Error detecting LOLBins: $_"
    }
    
    return $detected
}

function Detect-Persistence {
    [CmdletBinding()]
    param()
    
    $items = @()
    $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    
    $runKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\BootExecute',
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell',
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    )
    
    foreach ($key in $runKeys) {
        if (Test-Path $key) {
            try {
                $values = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
                foreach ($prop in $values.PSObject.Properties) {
                    if ($prop.Name -notin @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) {
                        $value = $prop.Value
                        if ($value -match '(?i)(mimikatz|psexec|nc|ncat|powershell.*-enc|cscript.*-e|mshta.*javascript|regsvr32.*-s)') {
                            $items += @{
                                type = 'Run Key'
                                name = $prop.Name
                                path = $key
                                command = $value
                                is_suspicious = $true
                                confidence = 85
                                detected_at = $timestamp
                                mitre_technique = 'T1547.001'
                            }
                        }
                    }
                }
            } catch {}
        }
    }
    
    $startupFolders = @(
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
        "$env:PROGRAMDATA\Microsoft\Windows\Start Menu\Programs\Startup",
        "$env:USERPROFILE\Start Menu\Programs\Startup"
    )
    
    foreach ($folder in $startupFolders) {
        if (Test-Path $folder) {
            $files = Get-ChildItem -Path $folder -Include '*.exe','*.bat','*.ps1','*.vbs','*.com','*.cmd' -ErrorAction SilentlyContinue
            foreach ($file in $files) {
                if ($file.Name -match '(?i)(mimikatz|psexec|nc|ncat|miner|crypto|ransom|reverse|bind)') {
                    $items += @{
                        type = 'Startup Folder'
                        name = $file.Name
                        path = $file.FullName
                        command = $file.FullName
                        is_suspicious = $true
                        confidence = 70
                        detected_at = $timestamp
                        mitre_technique = 'T1547.001'
                    }
                }
            }
        }
    }
    
    try {
        $tasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.State -ne 'Disabled' }
        foreach ($task in $tasks) {
            try {
                $taskAction = $task.Actions | ForEach-Object { $_.Execute }
                $taskAction = ($taskAction -join ' ')
                
                if ($taskAction -match '(?i)(mimikatz|psexec|nc|ncat|powershell.*-enc|miner|crypto)') {
                    $items += @{
                        type = 'Scheduled Task'
                        name = $task.TaskName
                        path = ''
                        command = $taskAction
                        is_suspicious = $true
                        confidence = 80
                        detected_at = $timestamp
                        mitre_technique = 'T1053.005'
                    }
                }
            } catch {}
        }
    } catch {}
    
    try {
        $services = Get-Service -ErrorAction SilentlyContinue | Where-Object { 
            $_.Status -eq 'Running' -and $_.StartType -in @('Automatic','AutomaticDelayedStart')
        }
        foreach ($service in $services) {
            try {
                $svcInfo = Get-WmiObject -Class Win32_Service -Filter "Name='$($service.Name)'" -ErrorAction SilentlyContinue
                if ($svcInfo -and $svcInfo.PathName -match '(?i)(mimikatz|psexec|nc|ncat|miner|crypto)') {
                    $items += @{
                        type = 'Service'
                        name = $service.Name
                        path = $svcInfo.PathName
                        command = $svcInfo.PathName
                        is_suspicious = $true
                        confidence = 75
                        detected_at = $timestamp
                        mitre_technique = 'T1543.003'
                    }
                }
            } catch {}
        }
    } catch {}
    
    if ($items.Count -gt 0) {
        foreach ($item in $items) {
            Write-CatcherAlert "Persistence mechanism detected: $($item.type) - $($item.name)"
            Save-Incident -IP 'localhost' -Service 'Persistence' -AttackType $item.type -Severity 'HIGH' -Confidence $item.confidence -Details "$($item.type): $($item.name) - $($item.command)" -MITRETechnique $item.mitre_technique
            
            $query = @"
INSERT INTO persistence_mechanisms (
    detected_at, type, name, path, command,
    is_suspicious, confidence, mitre_technique
) VALUES (
    @detected_at, @type, @name, @path, @command,
    1, @confidence, @mitre_technique
)
"@
            $params = @{
                detected_at = $item.detected_at
                type = $item.type
                name = $item.name
                path = $item.path
                command = $item.command
                confidence = $item.confidence
                mitre_technique = $item.mitre_technique
            }
            Execute-SqliteQuery -Query $query -Parameters $params -NoReturn
            
            if ($Config.persistence.auto_remove) {
                Remove-PersistenceMechanism -Item $item
            }
        }
    }
    
    return $items
}

function Remove-PersistenceMechanism {
    [CmdletBinding()]
    param($Item)
    
    Write-CatcherInfo "Auto-removing persistence: $($Item.type) - $($Item.name)"
    
    try {
        switch ($Item.type) {
            'Run Key' {
                Remove-ItemProperty -Path $Item.path -Name $Item.name -ErrorAction SilentlyContinue
                Write-CatcherAudit "Removed registry key: $($Item.path)\$($Item.name)"
            }
            'Startup Folder' {
                if (Test-Path $Item.path) {
                    Remove-Item -Path $Item.path -Force -ErrorAction SilentlyContinue
                    Write-CatcherAudit "Removed startup file: $($Item.path)"
                }
            }
            'Scheduled Task' {
                Unregister-ScheduledTask -TaskName $Item.name -Confirm:$false -ErrorAction SilentlyContinue
                Write-CatcherAudit "Removed scheduled task: $($Item.name)"
            }
            'Service' {
                Stop-Service -Name $Item.name -Force -ErrorAction SilentlyContinue
                sc.exe delete $Item.name 2>$null
                Write-CatcherAudit "Removed service: $($Item.name)"
            }
        }
        
        $query = "UPDATE persistence_mechanisms SET removed = 1 WHERE name = @name AND type = @type"
        $params = @{ name = $Item.name; type = $Item.type }
        Execute-SqliteQuery -Query $query -Parameters $params -NoReturn
        
        Save-AutoResponse -Action 'RemovePersistence' -Target "$($Item.type): $($Item.name)" -Reason 'Auto-removal of persistence' -Successful 1
        return $true
    } catch {
        Write-CatcherError "Failed to remove persistence: $_"
        return $false
    }
}

function Detect-BruteForce {
    [CmdletBinding()]
    param(
        [int]$Threshold = 5,
        
        [int]$TimeWindow = 300
    )
    
    $attacks = @()
    
    try {
        $endTime = Get-Date
        $startTime = $endTime.AddSeconds(-$TimeWindow)
        
        $events = Get-WinEvent -FilterHashtable @{
            LogName = 'Security'
            ID = 4625
            StartTime = $startTime
            EndTime = $endTime
        } -MaxEvents 1000 -ErrorAction SilentlyContinue
        
        $ipCounts = @{}
        $ipServices = @{}
        
        foreach ($event in $events) {
            $ip = Extract-IPFromEvent -Event $event
            if ($ip -and $ip -notlike '127.0.0.*' -and $ip -match '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$') {
                if (-not $ipCounts.ContainsKey($ip)) { $ipCounts[$ip] = 0 }
                $ipCounts[$ip]++
                
                $service = if ($event.Message -match 'SSH') { 'SSH' } 
                           elseif ($event.Message -match 'RDP') { 'RDP' } 
                           else { 'Authentication' }
                $ipServices[$ip] = $service
            }
        }
        
        foreach ($ip in $ipCounts.Keys) {
            if ($ipCounts[$ip] -ge $Threshold) {
                $geo = Get-GeoIP -IP $ip
                $attack = @{
                    IP = $ip
                    Attempts = $ipCounts[$ip]
                    Service = $ipServices[$ip]
                    Country = $geo.country
                    City = $geo.city
                    ISP = $geo.isp
                    Timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
                }
                $attacks += $attack
                
                $severity = if ($ipCounts[$ip] -ge $Threshold * 2) { 'CRITICAL' } else { 'HIGH' }
                Write-CatcherAlert "${severity} Brute force attack from ${ip} - $($ipCounts[$ip]) attempts on $($attack.Service)"
                
                Save-Incident -IP $ip -Service $attack.Service -AttackType 'BruteForce' -Severity $severity -Confidence 85 -Details "$($ipCounts[$ip]) attempts" -GeoCountry $geo.country -GeoCity $geo.city -ISP $geo.isp -MITRETechnique 'T1110'
                
                if ($Config.auto_block) {
                    Block-IP -IP $ip -Reason "Brute force attack ($($attack.Service))"
                }
            }
        }
    } catch {
        Write-CatcherWarn "Error detecting brute force: $_"
    }
    
    return $attacks
}

function Analyze-Reputation {
    [CmdletBinding()]
    param(
        [int]$Limit = 20
    )
    
    try {
        $query = "SELECT * FROM reputation ORDER BY score ASC LIMIT $Limit"
        $results = Execute-SqliteQuery -Query $query
        
        if (-not $results -or $results.Count -eq 0) {
            Write-CatcherWarn 'No reputation data available'
            return @()
        }
        
        if (-not $IsSilent) {
            Write-Host "`nIP REPUTATION ANALYSIS" -ForegroundColor Cyan
            Write-Host ("=" * 80) -ForegroundColor Gray
            Write-Host ("{0,-18} {1,-8} {2,-10} {3,-12} {4}" -f 'IP','Score','Incidents','Risk Level','Last Seen') -ForegroundColor Gray
            Write-Host ("-" * 80) -ForegroundColor Gray
            
            foreach ($item in $results) {
                $color = switch ($item.risk_level) {
                    'CRITICAL' { 'Red' }
                    'HIGH' { 'DarkRed' }
                    'MEDIUM' { 'Yellow' }
                    default { 'Green' }
                }
                Write-Host ("{0,-18} {1,-8} {2,-10} {3,-12} {4}" -f $item.ip, $item.score, $item.total_incidents, $item.risk_level, $item.last_seen) -ForegroundColor $color
            }
            Write-Host ""
        }
        
        return $results
    } catch {
        Write-CatcherError "Failed to analyze reputation: $_"
        return @()
    }
}

function Generate-Report {
    [CmdletBinding()]
    param(
        [string]$Format = 'html',
        
        [string]$Period = 'today'
    )
    
    $timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $reportFile = Join-Path $DIRS.Reports "report_$timestamp"
    
    $stats = Get-Statistics
    
    switch ($Format.ToLower()) {
        'html' { return Generate-HTMLReport -Stats $stats -File $reportFile }
        'json' { return Generate-JSONReport -Stats $stats -File $reportFile }
        'txt' { return Generate-TXTReport -Stats $stats -File $reportFile }
        default { return Generate-HTMLReport -Stats $stats -File $reportFile }
    }
}

$StatisticsCache = $null
$StatisticsCacheTime = $null

function Get-Statistics {
    [CmdletBinding()]
    param()
    
    if ($StatisticsCache -and $StatisticsCacheTime -and (Get-Date) - $StatisticsCacheTime -lt (New-TimeSpan -Seconds 10)) {
        return $StatisticsCache
    }
    
    $stats = @{
        total_incidents = 0
        critical = 0
        high = 0
        medium = 0
        low = 0
        blocked_ips = 0
        top_attackers = @()
        top_attacks = @()
        services = @{}
        last_24h = 0
        alerts_count = 0
        processes_monitored = 0
        persistence_detected = 0
        ml_anomalies = 0
    }
    
    try {
        $incidents = Get-Incidents -Limit 1000
        if ($incidents) {
            $stats.total_incidents = $incidents.Count
            $stats.critical = ($incidents | Where-Object { $_.severity -eq 'CRITICAL' }).Count
            $stats.high = ($incidents | Where-Object { $_.severity -eq 'HIGH' }).Count
            $stats.medium = ($incidents | Where-Object { $_.severity -eq 'MEDIUM' }).Count
            $stats.low = ($incidents | Where-Object { $_.severity -eq 'LOW' }).Count
            $stats.blocked_ips = ($incidents | Where-Object { $_.blocked -eq 1 }).Count
            
            $stats.top_attackers = $incidents | Group-Object source_ip | 
                Select-Object @{N='ip';E={$_.Name}}, @{N='count';E={$_.Count}} | 
                Sort-Object count -Descending | Select-Object -First 10
            
            $stats.top_attacks = $incidents | Group-Object attack_type | 
                Select-Object @{N='type';E={$_.Name}}, @{N='count';E={$_.Count}} | 
                Sort-Object count -Descending | Select-Object -First 10
            
            $stats.services = $incidents | Group-Object service | 
                Select-Object @{N='name';E={$_.Name}}, @{N='count';E={$_.Count}} | 
                Sort-Object count -Descending
            
            $last24h = (Get-Date).AddHours(-24)
            $stats.last_24h = ($incidents | Where-Object { [datetime]$_.timestamp -ge $last24h }).Count
        }
        
        $alerts = Get-Alerts -Limit 1000
        $stats.alerts_count = $alerts.Count
        
        $stats.processes_monitored = $ProcessHistory.Count
        
        $persistence = Get-Incidents -AttackType 'Run Key','Scheduled Task','Service','Startup Folder' -Limit 100
        $stats.persistence_detected = $persistence.Count
        
        $anomalies = Execute-SqliteQuery -Query 'SELECT COUNT(*) as count FROM ml_anomalies'
        if ($anomalies) { $stats.ml_anomalies = $anomalies[0].count }
        
        $StatisticsCache = $stats
        $StatisticsCacheTime = Get-Date
        
    } catch {
        Write-CatcherError "Failed to get statistics: $_"
    }
    
    return $stats
}

function Get-Alerts {
    [CmdletBinding()]
    param(
        [string]$Severity,
        
        [int]$Limit = 50,
        
        [switch]$Unacknowledged
    )
    
    $conditions = @()
    $params = @{}
    
    if ($Severity) {
        $conditions += 'severity = @severity'
        $params['severity'] = $Severity
    }
    
    if ($Unacknowledged) {
        $conditions += 'acknowledged = 0'
    }
    
    $where = $conditions.Count -gt 0 ? "WHERE $($conditions -join ' AND ')" : ''
    $query = "SELECT * FROM alerts $where ORDER BY timestamp DESC LIMIT $Limit"
    
    try {
        return Execute-SqliteQuery -Query $query -Parameters $params
    } catch {
        Write-CatcherError "Failed to get alerts: $_"
        return @()
    }
}

function Generate-HTMLReport {
    param($Stats, $File)
    
    $html = @"
<!DOCTYPE html>
<html>
<head><title>Catcher IDS Report</title>
<style>
body { font-family: Arial, sans-serif; background: #0a0e17; color: #e0e0e0; padding: 20px; }
h1 { color: #00d4ff; }
h2 { color: #8899aa; margin-top: 20px; }
table { width: 100%; border-collapse: collapse; margin: 10px 0; }
th, td { padding: 8px 12px; text-align: left; border-bottom: 1px solid #2a3a5e; }
th { color: #00d4ff; }
.stat-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px,1fr)); gap: 10px; }
.stat-card { background: #141b2d; padding: 15px; border-radius: 8px; text-align: center; border: 1px solid #2a3a5e; }
.stat-card .number { font-size: 1.5em; font-weight: bold; color: #00d4ff; }
.stat-card .label { color: #8899aa; }
.critical .number { color: #ff4757; }
.high .number { color: #ff6b35; }
.medium .number { color: #ffd93d; }
.low .number { color: #6bcb77; }
.footer { text-align: center; color: #556677; margin-top: 30px; padding-top: 20px; border-top: 1px solid #2a3a5e; }
</style>
</head>
<body>
<h1>🛡️ Catcher IDS - Security Report</h1>
<p>Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') | Host: $env:COMPUTERNAME</p>
<p>Version: $VERSION | Environment: $Environment</p>

<h2>📊 Statistics</h2>
<div class='stat-grid'>
    <div class='stat-card'><div class='number'>$($Stats.total_incidents)</div><div class='label'>Total Incidents</div></div>
    <div class='stat-card critical'><div class='number'>$($Stats.critical)</div><div class='label'>Critical</div></div>
    <div class='stat-card high'><div class='number'>$($Stats.high)</div><div class='label'>High</div></div>
    <div class='stat-card medium'><div class='number'>$($Stats.medium)</div><div class='label'>Medium</div></div>
    <div class='stat-card low'><div class='number'>$($Stats.low)</div><div class='label'>Low</div></div>
    <div class='stat-card'><div class='number'>$($Stats.blocked_ips)</div><div class='label'>Blocked IPs</div></div>
    <div class='stat-card'><div class='number'>$($Stats.last_24h)</div><div class='label'>Last 24 Hours</div></div>
</div>

<h2>🏆 Top Attackers</h2>
<table>
<tr><th>IP</th><th>Attempts</th></tr>
$($Stats.top_attackers | ForEach-Object { "<tr><td>$($_.ip)</td><td>$($_.count)</td></tr>" })
</table>

<h2>⚔️ Top Attack Types</h2>
<table>
<tr><th>Type</th><th>Count</th></tr>
$($Stats.top_attacks | ForEach-Object { "<tr><td>$($_.type)</td><td>$($_.count)</td></tr>" })
</table>

<h2>🔬 ML Anomalies</h2>
<p>Total anomalies detected: $($Stats.ml_anomalies)</p>

<div class='footer'>
    <p>Catcher IDS v$VERSION | Report generated at $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</p>
</div>
</body>
</html>
"@
    
    $htmlFile = "$File.html"
    $html | Out-File -Encoding utf8 $htmlFile
    Write-CatcherInfo "HTML Report generated: $htmlFile"
    return $htmlFile
}

function Generate-JSONReport {
    param($Stats, $File)
    
    $jsonFile = "$File.json"
    $Stats | ConvertTo-Json -Depth 10 | Out-File -Encoding utf8 $jsonFile
    Write-CatcherInfo "JSON Report generated: $jsonFile"
    return $jsonFile
}

function Generate-TXTReport {
    param($Stats, $File)
    
    $txtFile = "$File.txt"
    $content = @"
════════════════════════════════════════════════════════════════
                    CATCHER IDS - SECURITY REPORT
════════════════════════════════════════════════════════════════

Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
Host: $env:COMPUTERNAME
Version: $VERSION
Environment: $Environment

════════════════════════════════════════════════════════════════
STATISTICS
════════════════════════════════════════════════════════════════

Total Incidents:  $($Stats.total_incidents)
Critical:         $($Stats.critical)
High:             $($Stats.high)
Medium:           $($Stats.medium)
Low:              $($Stats.low)
Blocked IPs:      $($Stats.blocked_ips)
Last 24 Hours:    $($Stats.last_24h)
ML Anomalies:     $($Stats.ml_anomalies)

════════════════════════════════════════════════════════════════
TOP ATTACKERS
════════════════════════════════════════════════════════════════

$($Stats.top_attackers | ForEach-Object { "  $($_.ip): $($_.count) attempts" })

════════════════════════════════════════════════════════════════
TOP ATTACK TYPES
════════════════════════════════════════════════════════════════

$($Stats.top_attacks | ForEach-Object { "  $($_.type): $($_.count)" })

════════════════════════════════════════════════════════════════
END OF REPORT
════════════════════════════════════════════════════════════════
"@
    $content | Out-File -Encoding utf8 $txtFile
    Write-CatcherInfo "TXT Report generated: $txtFile"
    return $txtFile
}

$DashboardJob = $null

function Start-WebDashboard {
    [CmdletBinding()]
    param(
        [int]$Port,
        
        [switch]$Background
    )
    
    if ($DashboardJob -and (Get-Job -Id $DashboardJob -ErrorAction SilentlyContinue)) {
        Write-CatcherWarn 'Web dashboard already running'
        return
    }
    
    if (-not $Port) { $Port = $Config.web_dashboard.port }
    
    Write-CatcherInfo "Starting Web Dashboard on port ${Port}"
    
    if ($Background) {
        $DashboardJob = Start-Job -Name 'Catcher-Dashboard' -ScriptBlock {
            param($Port, $Config)
            
            try {
                $listener = New-Object System.Net.HttpListener
                $listener.Prefixes.Add("http://localhost:$Port/")
                $listener.Start()
                
                Write-Host "Web Dashboard started on http://localhost:$Port" -ForegroundColor Green
                
                while ($true) {
                    $context = $listener.GetContext()
                    $response = $context.Response
                    
                    $clientId = $context.Request.RemoteEndPoint.Address.ToString()
                    $rateCheck = Check-RateLimit -ClientId $clientId -Endpoint '/' -MaxRequests 60 -TimeWindowSeconds 60
                    
                    if (-not $rateCheck.Allowed) {
                        $response.StatusCode = 429
                        $response.StatusDescription = 'Too Many Requests'
                        $response.OutputStream.Close()
                        continue
                    }
                    
                    $html = Get-DashboardHTML
                    $buffer = [System.Text.Encoding]::UTF8.GetBytes($html)
                    $response.ContentLength64 = $buffer.Length
                    $response.ContentType = 'text/html; charset=utf-8'
                    $response.OutputStream.Write($buffer, 0, $buffer.Length)
                    $response.OutputStream.Close()
                }
            } catch {
                Write-Host "Error in web dashboard: $_" -ForegroundColor Red
            }
        } -ArgumentList $Port, $Config
        
        Write-CatcherInfo "Web Dashboard started in background"
        Start-Process "http://localhost:$Port"
    } else {
        try {
            $listener = New-Object System.Net.HttpListener
            $listener.Prefixes.Add("http://localhost:$Port/")
            $listener.Start()
            
            Write-CatcherInfo "Web Dashboard started on http://localhost:$Port"
            Start-Process "http://localhost:$Port"
            
            while ($true) {
                $context = $listener.GetContext()
                $response = $context.Response
                
                $clientId = $context.Request.RemoteEndPoint.Address.ToString()
                $rateCheck = Check-RateLimit -ClientId $clientId -Endpoint '/' -MaxRequests 60 -TimeWindowSeconds 60
                
                if (-not $rateCheck.Allowed) {
                    $response.StatusCode = 429
                    $response.StatusDescription = 'Too Many Requests'
                    $response.OutputStream.Close()
                    continue
                }
                
                $html = Get-DashboardHTML
                $buffer = [System.Text.Encoding]::UTF8.GetBytes($html)
                $response.ContentLength64 = $buffer.Length
                $response.ContentType = 'text/html; charset=utf-8'
                $response.OutputStream.Write($buffer, 0, $buffer.Length)
                $response.OutputStream.Close()
            }
        } catch {
            Write-CatcherError "Failed to start web dashboard: $_"
        }
    }
}

function Stop-WebDashboard {
    [CmdletBinding()]
    param()
    
    if ($DashboardJob) {
        try {
            Stop-Job -Job $DashboardJob -ErrorAction SilentlyContinue
            Remove-Job -Job $DashboardJob -ErrorAction SilentlyContinue
            $DashboardJob = $null
            Write-CatcherInfo 'Web dashboard stopped'
            return $true
        } catch {
            Write-CatcherError "Failed to stop web dashboard: $_"
            return $false
        }
    }
    return $false
}

function Get-DashboardHTML {
    $stats = Get-Statistics
    $alerts = Get-Alerts -Limit 10 -Unacknowledged
    $version = $VERSION
    
    return @"
<!DOCTYPE html>
<html lang='es'>
<head>
    <meta charset='UTF-8'>
    <meta name='viewport' content='width=device-width, initial-scale=1.0'>
    <title>Catcher IDS - Dashboard</title>
    <style>
        * { margin:0; padding:0; box-sizing:border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif;
            background: #0a0e17;
            color: #e0e0e0;
            padding: 20px;
            min-height: 100vh;
        }
        .container { max-width:1400px; margin:0 auto; }
        .header {
            text-align:center; padding:30px;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            border-radius:15px; margin-bottom:30px;
            border:1px solid #2a3a5e;
        }
        .header h1 { color:#00d4ff; font-size:2.5em; text-shadow:0 0 20px rgba(0,212,255,0.3); }
        .header .subtitle { color:#8899aa; font-size:1.1em; margin-top:10px; }
        .header .version { color:#556677; font-size:0.9em; margin-top:5px; }
        .stats-grid {
            display:grid; grid-template-columns:repeat(auto-fit, minmax(150px,1fr));
            gap:15px; margin:20px 0;
        }
        .stat-card {
            background:#141b2d; padding:20px; border-radius:10px;
            text-align:center; border:1px solid #2a3a5e;
            transition:transform 0.3s;
        }
        .stat-card:hover { transform:translateY(-5px); }
        .stat-card .number { font-size:2em; font-weight:bold; color:#00d4ff; }
        .stat-card .label { color:#8899aa; margin-top:5px; }
        .stat-card.critical .number { color:#ff4757; }
        .stat-card.high .number { color:#ff6b35; }
        .stat-card.medium .number { color:#ffd93d; }
        .stat-card.low .number { color:#6bcb77; }
        .stat-card.blocked .number { color:#ff6b6b; }
        .section {
            background:#141b2d; padding:20px; border-radius:10px;
            margin:20px 0; border:1px solid #2a3a5e;
        }
        .section h2 { color:#00d4ff; margin-bottom:15px; }
        table { width:100%; border-collapse:collapse; }
        th, td { padding:12px 15px; text-align:left; border-bottom:1px solid #2a3a5e; }
        th { color:#00d4ff; }
        tr:hover { background:#1a2540; }
        .badge {
            padding:3px 10px; border-radius:12px; font-size:0.8em;
        }
        .badge-critical { background:#ff4757; color:white; }
        .badge-high { background:#ff6b35; color:white; }
        .badge-medium { background:#ffd93d; color:#1a1a2e; }
        .badge-low { background:#6bcb77; color:#1a1a2e; }
        .badge-info { background:#00d4ff; color:#1a1a2e; }
        .footer {
            text-align:center; color:#556677; padding:20px;
            border-top:1px solid #2a3a5e; margin-top:30px;
        }
        .refresh-btn {
            background:#00d4ff; color:#1a1a2e; border:none;
            padding:8px 20px; border-radius:5px; cursor:pointer; font-weight:bold;
        }
        .refresh-btn:hover { background:#00a0cc; }
        .status-dot {
            display:inline-block; width:10px; height:10px;
            border-radius:50%; margin-right:8px;
        }
        .status-dot.online { background:#6bcb77; }
        .status-dot.offline { background:#ff4757; }
        .update-badge {
            background:#ff6b35; color:white; padding:3px 12px;
            border-radius:12px; margin-left:10px; font-size:0.8em;
        }
    </style>
    <script>
        function refreshPage() { location.reload(); }
        setInterval(function() { refreshPage(); }, 30000);
    </script>
</head>
<body>
    <div class='container'>
        <div class='header'>
            <h1>🛡️ Catcher IDS</h1>
            <div class='subtitle'>Enterprise Intrusion Detection System</div>
            <div class='version'>Version: $version | Host: $env:COMPUTERNAME</div>
            $($UpdateAvailable ? "<div style='margin-top:8px;'><span class='update-badge'>🔄 Update Available</span></div>" : "")
            <div style='margin-top:10px;'>
                <span class='status-dot online'></span> System Active
                <span style='margin-left:20px;color:#556677;'>
                    $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
                </span>
                <button class='refresh-btn' onclick='refreshPage()' style='margin-left:20px;'>🔄 Refresh</button>
            </div>
        </div>
        
        <div class='stats-grid'>
            <div class='stat-card'>
                <div class='number'>$($stats.total_incidents)</div>
                <div class='label'>Total Incidents</div>
            </div>
            <div class='stat-card critical'>
                <div class='number'>$($stats.critical)</div>
                <div class='label'>Critical</div>
            </div>
            <div class='stat-card high'>
                <div class='number'>$($stats.high)</div>
                <div class='label'>High</div>
            </div>
            <div class='stat-card medium'>
                <div class='number'>$($stats.medium)</div>
                <div class='label'>Medium</div>
            </div>
            <div class='stat-card low'>
                <div class='number'>$($stats.low)</div>
                <div class='label'>Low</div>
            </div>
            <div class='stat-card blocked'>
                <div class='number'>$($stats.blocked_ips)</div>
                <div class='label'>Blocked IPs</div>
            </div>
            <div class='stat-card'>
                <div class='number'>$($stats.last_24h)</div>
                <div class='label'>Last 24 Hours</div>
            </div>
        </div>
        
        <div class='section'>
            <h2>🚨 Recent Alerts</h2>
            <table>
                <tr><th>Time</th><th>Severity</th><th>Message</th><th>Source</th></tr>
"@
    
    if ($alerts -and $alerts.Count -gt 0) {
        foreach ($alert in $alerts | Select-Object -First 10) {
            $severityClass = $alert.severity.ToLower()
            $html += @"
                <tr>
                    <td>$($alert.timestamp)</td>
                    <td><span class='badge badge-$severityClass'>$($alert.severity)</span></td>
                    <td>$($alert.message)</td>
                    <td>$($alert.source_ip)</td>
                </tr>
"@
        }
    } else {
        $html += '<tr><td colspan="4" style="text-align:center;color:#556677;">No recent alerts</td></tr>'
    }
    
    $html += @"
            </table>
        </div>
        
        <div class='section'>
            <h2>🏆 Top Attackers</h2>
            <table>
                <tr><th>IP Address</th><th>Attempts</th><th>Risk Level</th></tr>
"@
    
    if ($stats.top_attackers.Count -gt 0) {
        foreach ($attacker in $stats.top_attackers | Select-Object -First 10) {
            $reputation = Get-Reputation -IP $attacker.ip
            $risk = if ($reputation) { $reputation.risk_level } else { 'Unknown' }
            $riskClass = $risk.ToLower()
            $html += @"
                <tr>
                    <td><code>$($attacker.ip)</code></td>
                    <td>$($attacker.count)</td>
                    <td><span class='badge badge-$riskClass'>$risk</span></td>
                </tr>
"@
        }
    } else {
        $html += '<tr><td colspan="3" style="text-align:center;color:#556677;">No attackers detected</td></tr>'
    }
    
    $html += @"
            </table>
        </div>
        
        <div class='section'>
            <h2>⚔️ Top Attack Types</h2>
            <table>
                <tr><th>Attack Type</th><th>Count</th><th>Severity</th></tr>
"@
    
    if ($stats.top_attacks.Count -gt 0) {
        foreach ($attack in $stats.top_attacks | Select-Object -First 10) {
            $severityClass = 'medium'
            if ($attack.type -match 'CRITICAL|Ransomware|Credential|Malware|C2|Injection') {
                $severityClass = 'critical'
            } elseif ($attack.type -match 'Brute|Scanning|Web|Exploit|Persistence') {
                $severityClass = 'high'
            }
            $html += @"
                <tr>
                    <td>$($attack.type)</td>
                    <td>$($attack.count)</td>
                    <td><span class='badge badge-$severityClass'>$($severityClass.ToUpper())</span></td>
                </tr>
"@
        }
    } else {
        $html += '<tr><td colspan="3" style="text-align:center;color:#556677;">No attacks detected</td></tr>'
    }
    
    $html += @"
            </table>
        </div>
        
        <div class='footer'>
            <p>Catcher IDS v$version | Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</p>
            <p style='font-size:0.8em;'>Live Dashboard - Auto-refresh every 30 seconds</p>
            <p style='font-size:0.7em;color:#445566;'>Rate limited: 60 requests per minute</p>
        </div>
    </div>
</body>
</html>
"@
}

function Create-Backup {
    [CmdletBinding()]
    param()
    
    $backupDir = Join-Path $DIRS.Backups "backup_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    
    if (Test-Path $FILES.Database) {
        Copy-Item $FILES.Database (Join-Path $backupDir 'catcher.db') -Force
    }
    
    if (Test-Path $FILES.Config) {
        Copy-Item $FILES.Config (Join-Path $backupDir 'config.json') -Force
    }
    
    if (Test-Path $FILES.Blacklist) {
        Copy-Item $FILES.Blacklist (Join-Path $backupDir 'blacklist.txt') -Force
    }
    
    if (Test-Path $FILES.Rules) {
        Copy-Item $FILES.Rules (Join-Path $backupDir 'rules.json') -Force
    }
    
    if ($Config.backup.include_evidence -and (Test-Path $DIRS.Evidence)) {
        Copy-Item -Path $DIRS.Evidence -Destination (Join-Path $backupDir 'evidence') -Recurse -Force -ErrorAction SilentlyContinue
    }
    
    $logFiles = Get-ChildItem -Path $DIRS.Logs -Filter '*.log' -ErrorAction SilentlyContinue
    foreach ($log in $logFiles) {
        Copy-Item -Path $log.FullName -Destination (Join-Path $backupDir 'logs') -Force -ErrorAction SilentlyContinue
    }
    
    if ($Config.backup.compress) {
        $zipPath = "$backupDir.zip"
        Compress-Archive -Path "$backupDir\*" -DestinationPath $zipPath -Force
        Remove-Item $backupDir -Recurse -Force
        Write-CatcherInfo "Backup created: $zipPath"
    } else {
        Write-CatcherInfo "Backup created: $backupDir"
    }
    
    $daysToKeep = $Config.backup.days_to_keep
    Get-ChildItem -Path $DIRS.Backups -Filter '*.zip' -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$daysToKeep) } |
        Remove-Item -Force -ErrorAction SilentlyContinue
    
    Get-ChildItem -Path $DIRS.Backups -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$daysToKeep) } |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    
    return $true
}

function Cleanup-Database {
    [CmdletBinding()]
    param(
        [int]$DaysToKeep = 30
    )
    
    Write-CatcherInfo "Cleaning up database (keeping ${DaysToKeep} days)..."
    
    try {
        $cutoff = (Get-Date).AddDays(-$DaysToKeep).ToString('yyyy-MM-dd HH:mm:ss')
        
        $queries = @(
            "DELETE FROM incidents WHERE timestamp < '$cutoff' AND processed = 1",
            "DELETE FROM alerts WHERE timestamp < '$cutoff' AND acknowledged = 1",
            "DELETE FROM ml_anomalies WHERE timestamp < '$cutoff'",
            "DELETE FROM processes WHERE detected_at < '$cutoff'",
            "DELETE FROM network_connections WHERE timestamp < '$cutoff'",
            "DELETE FROM health_checks WHERE timestamp < '$cutoff' AND status = 'Healthy'"
        )
        
        foreach ($query in $queries) {
            Execute-SqliteQuery -Query $query -NoReturn
        }
        
        Execute-SqliteQuery -Query 'VACUUM' -NoReturn
        
        Cleanup-Reputation -DaysToKeep $DaysToKeep
        
        Write-CatcherInfo "Database cleanup completed"
        return $true
        
    } catch {
        Write-CatcherError "Database cleanup failed: $_"
        return $false
    }
}

function Cleanup-Reputation {
    [CmdletBinding()]
    param(
        [int]$DaysToKeep = 90
    )
    
    try {
        $cutoff = (Get-Date).AddDays(-$DaysToKeep).ToString('yyyy-MM-dd HH:mm:ss')
        $query = "DELETE FROM reputation WHERE last_seen < '$cutoff' AND score > -20"
        Execute-SqliteQuery -Query $query -NoReturn
        return $true
    } catch {
        Write-CatcherError "Failed to cleanup reputation: $_"
        return $false
    }
}

function Check-VirusTotal {
    [CmdletBinding()]
    param(
        [string]$IP,
        
        [string]$Hash,
        
        [string]$File
    )
    
    if (-not $Config.virus_total.enabled) {
        return $null
    }
    
    $apiKey = $Config.virus_total.api_key
    if ([string]::IsNullOrEmpty($apiKey)) {
        Write-CatcherWarn 'VirusTotal API key not configured'
        return $null
    }
    
    $results = @{
        IP = $IP
        Hash = $Hash
        Detected = $false
        Malicious = 0
        Suspicious = 0
        Details = ''
    }
    
    try {
        $headers = @{ 'x-apikey' = $apiKey }
        
        if ($IP -and $IP -notmatch '^(127\.|0\.|10\.|192\.168\.|172\.1[6-9]\.|172\.2[0-9]\.|172\.3[0-1]\.|169\.254\.)') {
            $url = "https://www.virustotal.com/api/v3/ip_addresses/$IP"
            $response = Invoke-RestMethod -Uri $url -Headers $headers -ErrorAction SilentlyContinue
            
            if ($response -and $response.data) {
                $stats = $response.data.attributes.last_analysis_stats
                $results.Malicious = $stats.malicious
                $results.Suspicious = $stats.suspicious
                
                if ($stats.malicious -gt 0) {
                    $results.Detected = $true
                    $results.Details = "VT flagged with $($stats.malicious) malicious detections"
                    Write-CatcherCritical "VirusTotal: IP ${IP} flagged as malicious ($($stats.malicious) detections)"
                    Save-Incident -IP $IP -Service 'VirusTotal' -AttackType 'MaliciousIP' -Severity 'CRITICAL' -Confidence 90 -Details "VT flagged: $($stats.malicious) detections"
                    
                    if ($Config.auto_block) {
                        Block-IP -IP $IP -Reason "VirusTotal malicious IP"
                    }
                } elseif ($stats.suspicious -gt 0) {
                    $results.Details = "VT flagged with $($stats.suspicious) suspicious detections"
                    Write-CatcherAlert "VirusTotal: IP ${IP} flagged as suspicious ($($stats.suspicious) detections)"
                    Save-Incident -IP $IP -Service 'VirusTotal' -AttackType 'SuspiciousIP' -Severity 'HIGH' -Confidence 70 -Details "VT flagged: $($stats.suspicious) suspicious"
                }
            }
        }
        
        if ($Hash) {
            $url = "https://www.virustotal.com/api/v3/files/$Hash"
            $response = Invoke-RestMethod -Uri $url -Headers $headers -ErrorAction SilentlyContinue
            
            if ($response -and $response.data) {
                $stats = $response.data.attributes.last_analysis_stats
                $results.Malicious = $stats.malicious
                $results.Suspicious = $stats.suspicious
                
                if ($stats.malicious -gt 0) {
                    $results.Detected = $true
                    $results.Details = "VT flagged with $($stats.malicious) malicious detections"
                    Write-CatcherCritical "VirusTotal: File hash ${Hash} flagged as malicious ($($stats.malicious) detections)"
                    Save-Incident -IP 'localhost' -Service 'VirusTotal' -AttackType 'MaliciousFile' -Severity 'CRITICAL' -Confidence 95 -Details "VT flagged: $($stats.malicious) detections"
                } elseif ($stats.suspicious -gt 0) {
                    $results.Details = "VT flagged with $($stats.suspicious) suspicious detections"
                    Write-CatcherAlert "VirusTotal: File hash ${Hash} flagged as suspicious ($($stats.suspicious) detections)"
                    Save-Incident -IP 'localhost' -Service 'VirusTotal' -AttackType 'SuspiciousFile' -Severity 'HIGH' -Confidence 75 -Details "VT flagged: $($stats.suspicious) suspicious"
                }
            }
        }
        
        return $results
        
    } catch {
        Write-CatcherWarn "Error checking VirusTotal: $_"
        return $null
    }
}

function Get-GeoIP {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$IP
    )
    
    if ($IP -match '^(127\.|0\.|10\.|192\.168\.|172\.1[6-9]\.|172\.2[0-9]\.|172\.3[0-1]\.|169\.254\.|::1)') {
        return @{ 
            country = 'Local'
            city = 'Local'
            isp = 'Local'
            lat = 0
            lon = 0
            timezone = 'Local'
            as = 'Local'
        }
    }
    
    try {
        $url = "http://ip-api.com/json/$IP?fields=status,country,city,isp,lat,lon,timezone,as"
        $response = Invoke-RestMethod -Uri $url -ErrorAction SilentlyContinue
        if ($response -and $response.status -eq 'success') {
            return @{
                country = $response.country
                city = $response.city
                isp = $response.isp
                lat = $response.lat
                lon = $response.lon
                timezone = $response.timezone
                as = $response.as
            }
        }
    } catch {
        Write-CatcherDebug "Error getting GeoIP for ${IP}: $_"
    }
    
    return @{ 
        country = 'Unknown'
        city = 'Unknown'
        isp = 'Unknown'
        lat = 0
        lon = 0
        timezone = 'Unknown'
        as = 'Unknown'
    }
}

function Invoke-HealthCheck {
    [CmdletBinding()]
    param(
        [string]$Component = 'All'
    )
    
    $results = @{
        timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        components = @{}
        overall_status = 'Healthy'
        issues = @()
    }
    
    $checks = @{
        Database = { Test-DatabaseHealth }
        Config = { Test-ConfigHealth }
        Monitoring = { Test-MonitoringHealth }
        ML = { Test-MLHealth }
        Storage = { Test-StorageHealth }
        Network = { Test-NetworkHealth }
    }
    
    if ($Component -ne 'All') {
        $checks = $checks | Where-Object { $_.Key -eq $Component }
    }
    
    foreach ($check in $checks.Keys) {
        try {
            $startTime = Get-Date
            $result = & $checks[$check]
            $duration = (Get-Date) - $startTime
            
            $results.components[$check] = @{
                status = if ($result) { 'Healthy' } else { 'Unhealthy' }
                duration_ms = [int]$duration.TotalMilliseconds
                details = $result
            }
            
            if (-not $result) {
                $results.overall_status = 'Unhealthy'
                $results.issues += $check
            }
            
            $query = @"
INSERT INTO health_checks (timestamp, component, status, details, duration_ms)
VALUES (@timestamp, @component, @status, @details, @duration_ms)
"@
            $params = @{
                timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
                component = $check
                status = if ($result) { 'Healthy' } else { 'Unhealthy' }
                details = ($result | ConvertTo-Json -Compress)
                duration_ms = $results.components[$check].duration_ms
            }
            Execute-SqliteQuery -Query $query -Parameters $params -NoReturn
            
        } catch {
            $results.components[$check] = @{
                status = 'Unhealthy'
                duration_ms = 0
                details = $_.ToString()
            }
            $results.overall_status = 'Unhealthy'
            $results.issues += $check
        }
    }
    
    return $results
}

function Test-DatabaseHealth {
    try {
        $result = Execute-SqliteQuery -Query 'SELECT 1' -NoReturn
        return $true
    } catch { return $false }
}

function Test-ConfigHealth {
    try {
        return $Config -ne $null
    } catch { return $false }
}

function Test-MonitoringHealth {
    try {
        return $EventMonitorRunning
    } catch { return $false }
}

function Test-MLHealth {
    try {
        return $AnomalyBaseline.running
    } catch { return $false }
}

function Test-StorageHealth {
    try {
        $drive = (Get-Item $BASE_DIR).PSDrive.Name
        $free = (Get-PSDrive $drive).Free
        return $free -gt 100MB
    } catch { return $false }
}

function Test-NetworkHealth {
    try {
        $result = Test-Connection -ComputerName '8.8.8.8' -Count 1 -Quiet
        return $result
    } catch { return $false }
}

function Initialize-Telemetry {
    [CmdletBinding()]
    param()
    
    if (-not $Config.telemetry.enabled) {
        Write-CatcherDebug 'Telemetry disabled'
        return $null
    }
    
    Write-CatcherInfo 'Initializing telemetry system...'
    
    try {
        $telemetryFile = $FILES.Telemetry
        $data = @{
            client_id = [Guid]::NewGuid().ToString()
            version = $VERSION
            environment = $Environment
            host = $env:COMPUTERNAME
            os = (Get-WmiObject Win32_OperatingSystem).Caption
            installed_at = (Get-Item $FILES.Config).CreationTime.ToString('yyyy-MM-dd HH:mm:ss')
            last_send = $null
            queue = @()
        }
        
        if (Test-Path $telemetryFile) {
            $existing = Get-Content $telemetryFile -Raw | ConvertFrom-Json
            if ($existing -and $existing.client_id) {
                $data.client_id = $existing.client_id
                $data.queue = $existing.queue
            }
        }
        
        $data | ConvertTo-Json -Depth 10 | Out-File -Encoding utf8 $telemetryFile
        
        $TelemetryClient = $data
        Write-CatcherInfo "Telemetry initialized (ClientId: $($data.client_id))"
        return $data
        
    } catch {
        Write-CatcherError "Failed to initialize telemetry: $_"
        return $null
    }
}

function Send-Telemetry {
    [CmdletBinding()]
    param(
        [hashtable]$Data
    )
    
    if (-not $Config.telemetry.enabled) {
        return
    }
    
    try {
        $telemetryFile = $FILES.Telemetry
        $telemetry = Get-Content $telemetryFile -Raw | ConvertFrom-Json
        
        $entry = @{
            timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
            data = $Data
        }
        
        if ($Config.telemetry.anonymize) {
            $entry.data.host = $null
            $entry.data.username = $null
        }
        
        $telemetry.queue += $entry
        
        if ($telemetry.queue.Count -ge 10) {
            try {
                $payload = @{
                    client_id = $telemetry.client_id
                    version = $telemetry.version
                    environment = $telemetry.environment
                    data = $telemetry.queue
                }
                
                $json = $payload | ConvertTo-Json -Depth 10
                $null = Invoke-RestMethod -Uri $Config.telemetry.endpoint -Method Post -Body $json -ContentType 'application/json' -ErrorAction SilentlyContinue
                
                $telemetry.last_send = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
                $telemetry.queue = @()
                Write-CatcherDebug "Telemetry sent successfully"
                
            } catch {
                Write-CatcherDebug "Failed to send telemetry: $_"
            }
        }
        
        $telemetry | ConvertTo-Json -Depth 10 | Out-File -Encoding utf8 $telemetryFile
        
    } catch {
        Write-CatcherError "Telemetry error: $_"
    }
}

$RuleLastUpdate = $null
$Rules = $null

function Update-DetectionRules {
    [CmdletBinding()]
    param(
        [switch]$Force
    )
    
    if (-not $Config.auto_update.enabled -and -not $Force) {
        Write-CatcherDebug 'Auto-update disabled, skipping rule update'
        return $false
    }
    
    $lastCheck = $RuleLastUpdate
    $checkInterval = $Config.auto_update.check_interval_hours
    
    if (-not $Force -and $lastCheck -and (Get-Date) - $lastCheck -lt (New-TimeSpan -Hours $checkInterval)) {
        Write-CatcherDebug "Rule update check skipped (last checked: $lastCheck)"
        return $false
    }
    
    Write-CatcherInfo 'Checking for rule updates...'
    
    try {
        $repoUrl = $Config.auto_update.rules_repo
        $response = Invoke-RestMethod -Uri $repoUrl -ErrorAction Stop
        $RuleLastUpdate = Get-Date
        
        if ($response -and $response.Count -gt 0) {
            $updated = $false
            $rulesDir = $DIRS.Rules
            
            foreach ($file in $response) {
                if ($file.name -match '\.json$') {
                    $localPath = Join-Path $rulesDir $file.name
                    $downloadUrl = $file.download_url
                    
                    if ($Config.auto_update.backup_before_update -and (Test-Path $localPath)) {
                        $backupPath = Join-Path $rulesDir "backup_$(Get-Date -Format 'yyyyMMdd_HHmmss')_$($file.name)"
                        Copy-Item -Path $localPath -Destination $backupPath -Force
                        Write-CatcherDebug "Backed up rules to: $backupPath"
                    }
                    
                    $content = Invoke-RestMethod -Uri $downloadUrl -ErrorAction Stop
                    $content | ConvertTo-Json -Depth 10 | Out-File -Encoding utf8 $localPath
                    $updated = $true
                    Write-CatcherInfo "Updated rule file: $($file.name)"
                }
            }
            
            if ($updated) {
                $Config.auto_update.signature_version++
                Update-CatcherConfig -Save
                Write-CatcherInfo "Rule update completed (signature version: $($Config.auto_update.signature_version))"
                
                Reload-DetectionRules
                return $true
            }
        }
        
        Write-CatcherInfo 'No rule updates available'
        return $false
        
    } catch {
        Write-CatcherError "Failed to update rules: $_"
        return $false
    }
}

function Reload-DetectionRules {
    [CmdletBinding()]
    param()
    
    try {
        $rulesFile = $FILES.Rules
        if (Test-Path $rulesFile) {
            $Rules = Get-Content $rulesFile -Raw | ConvertFrom-Json
            Write-CatcherInfo "Rules reloaded ($($Rules.signatures.Count) signatures)"
            return $true
        }
        return $false
    } catch {
        Write-CatcherError "Failed to reload rules: $_"
        return $false
    }
}

function Start-ServiceMode {
    [CmdletBinding()]
    param()
    
    Write-CatcherInfo "Starting Catcher IDS in Service/Daemon mode"
    
    try {
        $pidFile = $FILES.PID
        if (Test-Path $pidFile) {
            $oldPid = Get-Content $pidFile -Raw
            try {
                $oldProcess = Get-Process -Id $oldPid -ErrorAction SilentlyContinue
                if ($oldProcess) {
                    Write-CatcherWarn "Another instance running (PID: ${oldPid}), stopping it..."
                    Stop-Process -Id $oldPid -Force -ErrorAction SilentlyContinue
                }
            } catch {}
        }
        $PID | Out-File -Encoding utf8 $pidFile
        
        Write-CatcherInfo "Catcher IDS service started (PID: ${PID})"
        
        $monitorInterval = $Config.scan_interval
        
        while (-not $ServiceStopRequested) {
            Start-Monitoring -Interval $monitorInterval
        }
        
        if (Test-Path $pidFile) {
            Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
        }
        
        Write-CatcherInfo "Catcher IDS service stopped"
        
    } catch {
        Write-CatcherError "Service mode failed: $_"
        exit 1
    }
}

function Register-WindowsService {
    [CmdletBinding()]
    param(
        [string]$ServiceName = 'CatcherIDS',
        
        [string]$DisplayName = 'Catcher Intrusion Detection System',
        
        [string]$Description = 'Enterprise IDS for Windows'
    )
    
    if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-CatcherError 'Administrator privileges required to register service'
        return $false
    }
    
    Write-CatcherInfo "Registering Windows Service: ${ServiceName}"
    
    try {
        $scriptPath = $MyInvocation.MyCommand.Path
        $cmd = "New-Service -Name '$ServiceName' -DisplayName '$DisplayName' -Description '$Description' -BinaryPathName 'powershell.exe -File `"$scriptPath`" -Mode Service -Silent' -StartupType Automatic -ErrorAction Stop"
        
        Invoke-Expression $cmd
        
        Write-CatcherInfo "Service ${ServiceName} registered successfully"
        Write-CatcherInfo "Use: sc start ${ServiceName} to start the service"
        return $true
    } catch {
        Write-CatcherError "Failed to register service: $_"
        return $false
    }
}

function Unregister-WindowsService {
    [CmdletBinding()]
    param(
        [string]$ServiceName = 'CatcherIDS'
    )
    
    if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-CatcherError 'Administrator privileges required to unregister service'
        return $false
    }
    
    Write-CatcherInfo "Unregistering Windows Service: ${ServiceName}"
    
    try {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        sc.exe delete $ServiceName 2>$null
        Write-CatcherInfo "Service ${ServiceName} unregistered"
        return $true
    } catch {
        Write-CatcherError "Failed to unregister service: $_"
        return $false
    }
}

function Main {
    [CmdletBinding()]
    param()
    
    if ($Mode -eq 'Install') {
        Install-Catcher
        return
    }
    
    if ($Mode -eq 'Uninstall') {
        Uninstall-Catcher
        return
    }
    
    if ($Mode -eq 'Test') {
        $results = Invoke-CatcherTests
        return
    }
    
    try {
        Initialize-CatcherConfig
        
        if (-not $IsSilent) {
            Write-Host @"
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   ██████╗ █████╗ ████████╗ ██████╗██╗  ██╗███████╗██████╗     ║
║  ██╔════╝██╔══██╗╚══██╔══╝██╔════╝██║  ██║██╔════╝██╔══██╗    ║
║  ██║     ███████║   ██║   ██║     ███████║█████╗  ██████╔╝    ║
║  ██║     ██╔══██║   ██║   ██║     ██╔══██║██╔══╝  ██╔══██╗    ║
║  ╚██████╗██║  ██║   ██║   ╚██████╗██║  ██║███████╗██║  ██║    ║
║   ╚═════╝╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝    ║
║                                                               ║
║         ENTERPRISE IDS SYSTEM v${VERSION}                     ║
║            Developer: ${DEVELOPER}                            ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
"@ -ForegroundColor Cyan
        }
        
        Initialize-SqliteSystem
        
        Initialize-MLEngine
        
        Initialize-PluginSystem
        
        if ($Config.real_time_monitoring.enabled) {
            Start-EventMonitor -Background
        }
        
        if ($Config.web_dashboard.enabled -and $Mode -eq 'Interactive') {
            Start-WebDashboard -Background
        }
        
        Initialize-Telemetry
        
        if ($Config.auto_update.enabled) {
            Update-DetectionRules
        }
        
        if ($Config.auto_update.self_update_enabled) {
            $updateInfo = Check-CatcherUpdate
            if ($updateInfo -and $updateInfo.IsUpdateAvailable -and $Mode -eq 'Interactive') {
                Write-Host "`n🔄 Update available: v$($updateInfo.LatestVersion)" -ForegroundColor Yellow
                Write-Host "   Current: v$($updateInfo.CurrentVersion)" -ForegroundColor Gray
                $installUpdate = Read-Host "   Install update now? (y/n)"
                if ($installUpdate -eq 'y') {
                    Install-CatcherUpdate
                }
            }
        }
        
        Send-Telemetry -Data @{
            event = 'startup'
            mode = $Mode
            environment = $Environment
            version = $VERSION
            plugins = $Plugins.Count
        }
        
        Write-CatcherInfo "Catcher IDS initialized (Mode: ${Mode}, Environment: ${Environment})"
        
        switch ($Mode) {
            'Service' { Start-ServiceMode }
            'Daemon' { Start-ServiceMode }
            'Silent' { Start-Monitoring }
            'Interactive' { Show-Menu }
            default { Show-Menu }
        }
        
    } catch {
        Write-CatcherError "Fatal error: $_"
        exit 1
    }
}

function Show-Menu {
    [CmdletBinding()]
    param()
    
    $isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    
    do {
        if (-not $IsSilent) {
            Clear-Host
            Write-Host @"
    ╔═══════════════════════════════════════════════════════════════╗
    ║                                                               ║
    ║   ██████╗ █████╗ ████████╗ ██████╗██╗  ██╗███████╗██████╗     ║
    ║  ██╔════╝██╔══██╗╚══██╔══╝██╔════╝██║  ██║██╔════╝██╔══██╗    ║
    ║  ██║     ███████║   ██║   ██║     ███████║█████╗  ██████╔╝    ║
    ║  ██║     ██╔══██║   ██║   ██║     ██╔══██║██╔══╝  ██╔══██╗    ║
    ║  ╚██████╗██║  ██║   ██║   ╚██████╗██║  ██║███████╗██║  ██║    ║
    ║   ╚═════╝╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝    ║
    ║                                                               ║
    ║         ENTERPRISE IDS SYSTEM v${VERSION}                     ║
    ║            Developer: ${DEVELOPER}                            ║
    ║                                                               ║
    ╚═══════════════════════════════════════════════════════════════╝
"@ -ForegroundColor Cyan
            
            if (-not $isAdmin) {
                Write-Host "  ⚠️  NOTICE: Some features require Administrator privileges" -ForegroundColor Yellow
            }
            
            if ($UpdateAvailable) {
                Write-Host "  🔄 UPDATE AVAILABLE! Run option 23 to install." -ForegroundColor Yellow
            }
            
            $status = if ($EventMonitorRunning) { '🟢 Active' } else { '🔴 Stopped' }
            Write-Host "  System Status: $status" -ForegroundColor $(if ($EventMonitorRunning) { 'Green' } else { 'Red' })
            Write-Host "  Incidents: $(Get-IncidentCount)" -ForegroundColor Cyan
            Write-Host "  Critical: $(Get-IncidentCount -Severity 'CRITICAL')" -ForegroundColor Red
            Write-Host "  Plugins: $($Plugins.Count)" -ForegroundColor Magenta
            
            Write-Host "`n  📋 MAIN MENU" -ForegroundColor Cyan
            Write-Host "  ════════════════════════════════════════════" -ForegroundColor Gray
            
            Write-Host "  🛡️  DETECTION & ANALYSIS" -ForegroundColor Cyan
            Write-Host "  ────────────────────────────────────────────" -ForegroundColor Gray
            Write-Host "   1.  🔍 Full Scan" -ForegroundColor Green
            Write-Host "   2.  ⚡ Quick Scan" -ForegroundColor Green
            Write-Host "   3.  🔄 Continuous Monitoring" -ForegroundColor Green
            Write-Host "   4.  📊 Generate Report" -ForegroundColor Green
            Write-Host "   5.  🌐 Web Dashboard" -ForegroundColor Green
            Write-Host "   6.  🔄 Update Rules" -ForegroundColor Green
            
            Write-Host "`n  🛠️  MANAGEMENT" -ForegroundColor Cyan
            Write-Host "  ────────────────────────────────────────────" -ForegroundColor Gray
            Write-Host "   7.  🚫 Block IP" -ForegroundColor Yellow
            Write-Host "   8.  ✅ Unblock IP" -ForegroundColor Yellow
            Write-Host "   9.  📋 View Blocked IPs" -ForegroundColor Yellow
            Write-Host "   10. 📝 View Logs" -ForegroundColor Yellow
            Write-Host "   11. ⚠️  View Alerts" -ForegroundColor Yellow
            
            Write-Host "`n  📈  ADVANCED ANALYSIS" -ForegroundColor Cyan
            Write-Host "  ────────────────────────────────────────────" -ForegroundColor Gray
            Write-Host "   12. 🎯 Reputation Analysis" -ForegroundColor Magenta
            Write-Host "   13. 🔬 ML Anomaly Detection" -ForegroundColor Magenta
            Write-Host "   14. 🔗 Threat Correlation" -ForegroundColor Magenta
            Write-Host "   15. 🧬 MITRE ATT&CK Matrix" -ForegroundColor Magenta
            Write-Host "   16. 🔍 Windows Defender Scan" -ForegroundColor Magenta
            
            Write-Host "`n  ⚙️  CONFIGURATION" -ForegroundColor Cyan
            Write-Host "  ────────────────────────────────────────────" -ForegroundColor Gray
            Write-Host "   17. ⚙️  View Config" -ForegroundColor Blue
            Write-Host "   18. 💾 Create Backup" -ForegroundColor Blue
            Write-Host "   19. 🧠 Train ML Engine" -ForegroundColor Blue
            Write-Host "   20. 🗑️  Cleanup Database" -ForegroundColor Blue
            Write-Host "   21. 🔧 Service Management" -ForegroundColor Blue
            Write-Host "   22. 🛑 Stop Monitoring" -ForegroundColor Blue
            Write-Host "   23. 🔄 Check/Install Update" -ForegroundColor Blue
            Write-Host "   24. 🧪 Run Tests" -ForegroundColor Blue
            
            Write-Host "`n  🚪  EXIT" -ForegroundColor Cyan
            Write-Host "  ────────────────────────────────────────────" -ForegroundColor Gray
            Write-Host "   0.  🚪 Exit" -ForegroundColor Red
            Write-Host "  ════════════════════════════════════════════" -ForegroundColor Gray
        }
        
        $choice = Read-Host "`nSelect option"
        
        switch ($choice) {
            '1' { $null = Full-Scan }
            '2' { $null = Quick-Scan }
            '3' { 
                $interval = Read-Host "Interval in seconds (default: $($Config.scan_interval))"
                if (-not $interval) { $interval = $Config.scan_interval }
                Start-Monitoring -Interval $interval
            }
            '4' {
                Write-Host "`nSelect format:"
                Write-Host "  1. HTML (recommended)"
                Write-Host "  2. JSON"
                Write-Host "  3. TXT"
                $formatChoice = Read-Host "Option"
                switch ($formatChoice) {
                    '1' { Generate-Report -Format 'html' }
                    '2' { Generate-Report -Format 'json' }
                    '3' { Generate-Report -Format 'txt' }
                    default { Generate-Report -Format 'html' }
                }
            }
            '5' {
                $port = Read-Host "Port (default: $($Config.web_dashboard.port))"
                if (-not $port) { $port = $Config.web_dashboard.port }
                Start-WebDashboard -Port $port
            }
            '6' {
                Write-Host "`nUpdating detection rules..." -ForegroundColor Cyan
                Update-DetectionRules -Force
            }
            '7' {
                $ip = Read-Host "IP to block"
                if ($ip -match '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$') {
                    $reason = Read-Host "Reason (optional)"
                    Block-IP -IP $ip -Reason $reason
                } else {
                    Write-CatcherError "Invalid IP address"
                }
            }
            '8' {
                $ip = Read-Host "IP to unblock"
                if ($ip -match '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$') {
                    Unblock-IP -IP $ip
                } else {
                    Write-CatcherError "Invalid IP address"
                }
            }
            '9' {
                $blocked = Get-BlockedIPs
                Write-Host "`nBlocked IPs:" -ForegroundColor Cyan
                Write-Host "-" * 40
                if ($blocked.Count -gt 0) {
                    foreach ($ip in $blocked) {
                        Write-Host "  $ip" -ForegroundColor Yellow
                    }
                    Write-Host "`nTotal: $($blocked.Count) IPs" -ForegroundColor Gray
                } else {
                    Write-Host "  No blocked IPs" -ForegroundColor Gray
                }
            }
            '10' {
                $lines = Read-Host "Lines to show (default: 30)"
                if (-not $lines) { $lines = 30 }
                Show-Logs -Lines $lines
            }
            '11' { Show-Alerts }
            '12' { Analyze-Reputation }
            '13' {
                Write-Host "`nRunning ML anomaly detection..." -ForegroundColor Cyan
                $anomalies = Detect-Anomalies -Detailed
                if ($anomalies.Count -gt 0) {
                    Write-Host "`nAnomalies detected:" -ForegroundColor Yellow
                    foreach ($anomaly in $anomalies) {
                        Write-Host "  - [$($anomaly.severity)] $($anomaly.details)" -ForegroundColor Red
                    }
                } else {
                    Write-Host "`nNo anomalies detected" -ForegroundColor Green
                }
            }
            '14' {
                $ip = Read-Host "IP to correlate"
                if ($ip -match '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$') {
                    $correlation = Correlate-Threats -IP $ip -TimeWindow 3600
                    Write-Host "`nThreat Correlation Results:" -ForegroundColor Cyan
                    Write-Host "-" * 40
                    Write-Host "  IP: $($correlation.IP)"
                    Write-Host "  Detected: $($correlation.Detected)"
                    Write-Host "  Score: $($correlation.Score)"
                    Write-Host "  Severity: $($correlation.Severity)"
                    if ($correlation.Patterns.Count -gt 0) {
                        Write-Host "`n  Patterns:"
                        foreach ($pattern in $correlation.Patterns) {
                            Write-Host "    - $pattern" -ForegroundColor Yellow
                        }
                    }
                    if ($correlation.Recommendations.Count -gt 0) {
                        Write-Host "`n  Recommendations:"
                        foreach ($rec in $correlation.Recommendations) {
                            Write-Host "    - $rec" -ForegroundColor Green
                        }
                    }
                } else {
                    Write-CatcherError "Invalid IP address"
                }
            }
            '15' {
                Write-Host "`nMITRE ATT&CK Matrix:" -ForegroundColor Cyan
                Write-Host "-" * 40
                $matrix = Get-MITREMatrix
                foreach ($tactic in $matrix.Keys) {
                    Write-Host "  $tactic" -ForegroundColor Yellow
                    $techs = $matrix[$tactic]
                    foreach ($tech in $techs | Select-Object -First 5) {
                        Write-Host "    $tech" -ForegroundColor Gray
                    }
                    if ($techs.Count -gt 5) {
                        Write-Host "    ... and $($techs.Count - 5) more" -ForegroundColor Gray
                    }
                }
            }
            '16' {
                $path = Read-Host "Path to scan (default: $env:SystemDrive)"
                if (-not $path) { $path = $env:SystemDrive }
                $scanType = Read-Host "Scan type (QuickScan/FullScan/CustomScan, default: QuickScan)"
                if (-not $scanType) { $scanType = 'QuickScan' }
                $quarantine = Read-Host "Quarantine threats? (y/n, default: n)"
                $null = Invoke-DefenderScan -Path $path -ScanType $scanType -Quarantine:($quarantine -eq 'y')
            }
            '17' {
                Write-Host "`nCurrent Configuration:" -ForegroundColor Cyan
                Write-Host "-" * 40
                $Config | ConvertTo-Json -Depth 5 | Write-Host -ForegroundColor Gray
            }
            '18' { Create-Backup }
            '19' {
                $samples = Read-Host "Number of samples (default: 100)"
                if (-not $samples) { $samples = 100 }
                Train-MLEngine -SampleCount $samples -Force
            }
            '20' {
                $days = Read-Host "Days to keep (default: 30)"
                if (-not $days) { $days = 30 }
                Cleanup-Database -DaysToKeep $days
            }
            '21' {
                Write-Host "`nService Management:" -ForegroundColor Cyan
                Write-Host "  1. Register Windows Service"
                Write-Host "  2. Unregister Windows Service"
                Write-Host "  3. Check Service Status"
                $svcChoice = Read-Host "Option"
                switch ($svcChoice) {
                    '1' {
                        $name = Read-Host "Service name (default: CatcherIDS)"
                        if (-not $name) { $name = 'CatcherIDS' }
                        Register-WindowsService -ServiceName $name
                    }
                    '2' {
                        $name = Read-Host "Service name (default: CatcherIDS)"
                        if (-not $name) { $name = 'CatcherIDS' }
                        Unregister-WindowsService -ServiceName $name
                    }
                    '3' {
                        $service = Get-Service -Name 'CatcherIDS' -ErrorAction SilentlyContinue
                        if ($service) {
                            Write-Host "Service: $($service.Name)" -ForegroundColor Cyan
                            Write-Host "  Status: $($service.Status)" -ForegroundColor $(if ($service.Status -eq 'Running') { 'Green' } else { 'Red' })
                            Write-Host "  Start Type: $($service.StartType)" -ForegroundColor Gray
                        } else {
                            Write-Host "Service not found" -ForegroundColor Yellow
                        }
                    }
                }
            }
            '22' {
                Stop-Monitoring
                Write-Host "`nMonitoring stopped" -ForegroundColor Yellow
            }
            '23' {
                Write-Host "`nChecking for updates..." -ForegroundColor Cyan
                $updateInfo = Check-CatcherUpdate -Force
                if ($updateInfo -and $updateInfo.IsUpdateAvailable) {
                    Write-Host "`nUpdate available: v$($updateInfo.LatestVersion)" -ForegroundColor Green
                    Write-Host "  Current: v$($updateInfo.CurrentVersion)" -ForegroundColor Gray
                    if ($updateInfo.ReleaseNotes) {
                        Write-Host "`nRelease Notes:" -ForegroundColor Cyan
                        Write-Host $updateInfo.ReleaseNotes -ForegroundColor Gray
                    }
                    $install = Read-Host "`nInstall update? (y/n)"
                    if ($install -eq 'y') {
                        Install-CatcherUpdate
                    }
                } else {
                    Write-Host "`nNo updates available" -ForegroundColor Green
                    Write-Host "Current version: v${VERSION}" -ForegroundColor Gray
                }
            }
            '24' {
                $results = Invoke-CatcherTests
                Read-Host "`nPress Enter to continue..."
            }
            '0' {
                Write-Host "`nShutting down Catcher IDS..." -ForegroundColor Yellow
                Stop-Monitoring
                Stop-WebDashboard
                Write-CatcherInfo "Catcher IDS shutdown"
                exit
            }
            default {
                Write-Host "`nInvalid option" -ForegroundColor Red
            }
        }
        
        if ($choice -ne '0' -and $choice -ne '3' -and -not $IsSilent) {
            Read-Host "`nPress Enter to continue..."
        }
        
    } while ($choice -ne '0')
}

function Show-Logs {
    [CmdletBinding()]
    param(
        [int]$Lines = 30
    )
    
    Write-Host "`nLogs (last ${Lines} lines):" -ForegroundColor Cyan
    Write-Host "-" * 60
    
    if (Test-Path $FILES.MainLog) {
        Get-Content $FILES.MainLog -Tail $Lines | ForEach-Object {
            if ($_ -match 'ERROR') { Write-Host $_ -ForegroundColor Red }
            elseif ($_ -match 'WARN') { Write-Host $_ -ForegroundColor Yellow }
            elseif ($_ -match 'ALERT|CRITICAL') { Write-Host $_ -ForegroundColor DarkRed }
            elseif ($_ -match 'INFO') { Write-Host $_ -ForegroundColor Green }
            else { Write-Host $_ }
        }
    } else {
        Write-Host "No logs found" -ForegroundColor Gray
    }
}

function Show-Alerts {
    [CmdletBinding()]
    param()
    
    Write-Host "`nAlerts:" -ForegroundColor Cyan
    Write-Host "-" * 60
    
    if (Test-Path $FILES.AlertLog) {
        Get-Content $FILES.AlertLog -Tail 20 | ForEach-Object {
            if ($_ -match 'CRITICAL') { Write-Host $_ -ForegroundColor DarkRed }
            elseif ($_ -match 'HIGH') { Write-Host $_ -ForegroundColor Red }
            elseif ($_ -match 'MEDIUM') { Write-Host $_ -ForegroundColor Yellow }
            else { Write-Host $_ }
        }
    } else {
        Write-Host "No alerts found" -ForegroundColor Gray
    }
}

function Correlate-Threats {
    [CmdletBinding()]
    param(
        [string]$IP,
        
        [int]$TimeWindow = 3600
    )
    
    $correlation = @{
        IP = $IP
        TimeWindow = $TimeWindow
        Detected = $false
        Score = 0
        Events = @()
        Patterns = @()
        MITRE_Techniques = @()
        Recommendations = @()
        Severity = 'LOW'
    }
    
    try {
        $endTime = Get-Date
        $startTime = $endTime.AddSeconds(-$TimeWindow)
        $incidents = Get-Incidents -IP $IP -StartTime $startTime -EndTime $endTime
        
        if ($incidents.Count -gt 0) {
            $correlation.Detected = $true
            $correlation.Events = $incidents
            
            $attackTypes = $incidents | Group-Object attack_type
            $severities = $incidents | Group-Object severity
            
            if ($attackTypes.Count -ge 2) {
                $correlation.Score += 25
                $correlation.Patterns += 'Multiple attack types detected (attack chain)'
                $correlation.MITRE_Techniques += 'T1021'
                $correlation.Recommendations += 'Investigate for potential breach'
            }
            
            if ($attackTypes | Where-Object { $_.Name -match 'BruteForce|LoginFailure|Credential' }) {
                $correlation.Score += 30
                $correlation.Patterns += 'Credential-based attacks detected'
                $correlation.MITRE_Techniques += 'T1110'
                $correlation.Recommendations += 'Reset compromised accounts, enable MFA'
            }
            
            if ($attackTypes | Where-Object { $_.Name -match 'ScheduledTask|RunKey|Service|Startup|Persistence' }) {
                $correlation.Score += 35
                $correlation.Patterns += 'Persistence mechanisms detected'
                $correlation.MITRE_Techniques += 'T1547'
                $correlation.Recommendations += 'Remove persistence entries, investigate source'
            }
            
            if ($attackTypes | Where-Object { $_.Name -match 'PortScan|NetworkConnection|SuspiciousConnection' }) {
                $correlation.Score += 20
                $correlation.Patterns += 'Network reconnaissance detected'
                $correlation.MITRE_Techniques += 'T1040'
                $correlation.Recommendations += 'Consider blocking IP, review firewall rules'
            }
            
            if ($attackTypes | Where-Object { $_.Name -match 'Mimikatz|PowerShell|LOLBin|SuspiciousProcess|ProcessInjection' }) {
                $correlation.Score += 40
                $correlation.Patterns += 'Malware indicators detected'
                $correlation.MITRE_Techniques += 'T1003', 'T1059'
                $correlation.Recommendations += 'Perform full malware scan, isolate affected systems'
            }
            
            if ($severities | Where-Object { $_.Name -eq 'CRITICAL' }) {
                $correlation.Score += 20
                $correlation.Patterns += 'Critical severity incidents detected'
            }
            
            $correlation.Severity = if ($correlation.Score -ge 80) { 'CRITICAL' } 
                                   elseif ($correlation.Score -ge 60) { 'HIGH' } 
                                   elseif ($correlation.Score -ge 40) { 'MEDIUM' } 
                                   else { 'LOW' }
            
            if ($correlation.Severity -eq 'CRITICAL' -and $Config.auto_block) {
                Block-IP -IP $IP -Reason "Critical threat correlation (Score: $($correlation.Score))"
            }
            
            $query = @"
INSERT INTO mitre_attacks (
    timestamp, technique_id, technique_name, tactic,
    source_ip, target, severity, details, confidence
) VALUES (
    @timestamp, @technique_id, @technique_name, @tactic,
    @source_ip, @target, @severity, @details, @confidence
)
"@
            $params = @{
                timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
                technique_id = ($correlation.MITRE_Techniques -join ', ')
                technique_name = 'Threat Correlation'
                tactic = 'Multiple'
                source_ip = $IP
                target = 'localhost'
                severity = $correlation.Severity
                details = "Score: $($correlation.Score) - Patterns: $($correlation.Patterns -join ', ')"
                confidence = [Math]::Min($correlation.Score, 100)
            }
            Execute-SqliteQuery -Query $query -Parameters $params -NoReturn
        }
    } catch {
        Write-CatcherWarn "Error correlating threats: $_"
    }
    
    return $correlation
}

Main