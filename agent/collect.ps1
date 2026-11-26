param([Parameter(Mandatory = $true)][string]$OutputPath)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$warnings = New-Object System.Collections.ArrayList
function Add-Warning([string]$message) { [void]$warnings.Add($message) }

$procs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
if (-not $procs) { Add-Warning 'Could not enumerate processes' }
$procList = @(foreach ($p in $procs) {
    [ordered]@{
        pid = [int]$p.ProcessId
        ppid = [int]$p.ParentProcessId
        name = [string]$p.Name
        path = [string]$p.ExecutablePath
        command_line = [string]$p.CommandLine
        sha256 = $null
    }
})

$connections = @()
try {
    $tcp = @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { $_.State -eq 'Established' -or $_.State -eq 'Listen' })
    $nameByPid = @{}
    foreach ($p in $procs) { $nameByPid[[int]$p.ProcessId] = [string]$p.Name }
    $connections = @(foreach ($c in $tcp) {
        [ordered]@{
            pid = [int]$c.OwningProcess
            process_name = $nameByPid[[int]$c.OwningProcess]
            local_port = [int]$c.LocalPort
            remote_ip = [string]$c.RemoteAddress
            remote_port = [int]$c.RemotePort
            state = [string]$c.State
        }
    })
} catch { Add-Warning 'Could not enumerate TCP connections' }

$remoteTools = @('anydesk.exe','teamviewer.exe','rustdesk.exe','screenconnect.client.exe','supremo.exe','winvnc.exe','tvnserver.exe','quickassist.exe','mstsc.exe','radmin.exe')
$pathsToHash = @()
foreach ($p in $procList) {
    if (-not $p.path) { continue }
    $lower = $p.path.ToLowerInvariant()
    $interesting = ($remoteTools -contains $p.name.ToLowerInvariant()) -or
        ($lower -match '\\(temp|downloads|users\\public|appdata\\local\\temp)\\')
    if ($interesting) { $pathsToHash += $p.path }
}
$pathsToHash = @($pathsToHash | Select-Object -Unique | Select-Object -First 40)
$hashes = @{}
foreach ($path in $pathsToHash) {
    try { $hashes[$path] = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() } catch { }
}
foreach ($p in $procList) {
    if ($p.path -and $hashes.ContainsKey($p.path)) { $p.sha256 = $hashes[$p.path] }
}

$autoruns = @()
$runKeys = @(
    @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Location = 'HKCU\Run' },
    @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'; Location = 'HKCU\RunOnce' },
    @{ Path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'; Location = 'HKLM\Run' },
    @{ Path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'; Location = 'HKLM\RunOnce' },
    @{ Path = 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; Location = 'HKLM\Run32' }
)
foreach ($key in $runKeys) {
    $props = Get-ItemProperty -Path $key.Path -ErrorAction SilentlyContinue
    if ($props) {
        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
            $autoruns += [ordered]@{ location = $key.Location; name = $prop.Name; command = [string]$prop.Value }
        }
    }
}
foreach ($folder in @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'))) {
    if (-not $folder) { continue }
    foreach ($file in @(Get-ChildItem -LiteralPath $folder -File -ErrorAction SilentlyContinue)) {
        $autoruns += [ordered]@{ location = 'StartupFolder'; name = $file.Name; command = $file.FullName }
    }
}

$failures = @()
try {
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = (Get-Date).AddMinutes(-30) } -MaxEvents 100 -ErrorAction Stop)
    foreach ($event in $events) {
        $xml = [xml]$event.ToXml()
        $data = @{}
        foreach ($field in $xml.Event.EventData.Data) { $data[$field.Name] = $field.'#text' }
        $failures += [ordered]@{
            time = $event.TimeCreated.ToUniversalTime().ToString('o')
            user = [string]$data['TargetUserName']
            source_ip = [string]$data['IpAddress']
            status = [string]$data['Status']
        }
    }
} catch { Add-Warning 'Security log unavailable; run the agent as administrator for sign-in monitoring' }

$threats = @()
try {
    foreach ($threat in @(Get-MpThreat -ErrorAction Stop)) {
        if (-not $threat.IsActive) { continue }
        $threats += [ordered]@{
            threat = [string]$threat.ThreatName
            path = [string](@($threat.Resources)[0])
            action = 'active'
        }
    }
} catch { Add-Warning 'Microsoft Defender threat history unavailable' }

$document = [ordered]@{
    ts = (Get-Date).ToUniversalTime().ToString('o')
    hostname = $env:COMPUTERNAME
    os = [Environment]::OSVersion.VersionString
    processes = $procList
    connections = $connections
    autoruns = @($autoruns)
    logon_failures = @($failures)
    defender_threats = @($threats)
    warnings = @($warnings)
}
$json = $document | ConvertTo-Json -Depth 6 -Compress
[IO.File]::WriteAllText($OutputPath, $json, (New-Object System.Text.UTF8Encoding($false)))
