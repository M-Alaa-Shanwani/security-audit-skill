# Read-only look at a Windows / IIS server. Changes nothing, sends nothing, prints no passwords or connection strings.
# Run it on the server in an administrator PowerShell:   powershell -ExecutionPolicy Bypass -File .\server-check.ps1
# It writes server-check.txt beside itself. The file describes the server's weak points: give it to the audit, then delete it.
param([string]$Out = (Join-Path $PSScriptRoot 'server-check.txt'))
$ErrorActionPreference = 'SilentlyContinue'
$lines = New-Object System.Collections.Generic.List[string]
function Add-Line($level, $area, $text) { $lines.Add("$level`t$area`t$text") }
function Test-Part($area, [scriptblock]$code) { try { $ErrorActionPreference = 'Stop'; & $code } catch { Add-Line 'UNKNOWN' $area ('could not be read: ' + $_.Exception.GetType().Name) } }
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Add-Line 'UNKNOWN' 'General' 'not run as administrator, so several answers are missing' }

Test-Part 'OP-04 Updates' {
    $os = Get-CimInstance Win32_OperatingSystem; Add-Line 'INFO' 'OP-04 Updates' ($os.Caption + ' build ' + $os.BuildNumber)
    $fix = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if (-not $fix) { Add-Line 'UNKNOWN' 'OP-04 Updates' 'no update date found' } else { $days = [int]((Get-Date) - $fix.InstalledOn).TotalDays; Add-Line $(if ($days -gt 45) { 'BAD' } else { 'OK' }) 'OP-04 Updates' "last update $days days ago" }
}
Test-Part 'OP-05 Ports' {
    $risky = @{ 21 = 'FTP'; 23 = 'Telnet'; 135 = 'RPC'; 445 = 'file sharing'; 1433 = 'SQL Server'; 1434 = 'SQL Browser'; 3306 = 'MySQL'; 3389 = 'Remote Desktop'; 5432 = 'PostgreSQL'; 5985 = 'WinRM'; 6379 = 'Redis'; 8443 = 'Plesk'; 8880 = 'Plesk'; 9200 = 'Elasticsearch'; 27017 = 'MongoDB' }
    $listen = Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -notmatch '^(127\.|::1$)' } | Select-Object -ExpandProperty LocalPort -Unique
    # ports that an enabled inbound rule opens to every address
    $open = @{}; Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -PolicyStore ActiveStore | ForEach-Object { $any = ($_ | Get-NetFirewallAddressFilter).RemoteAddress -contains 'Any'; if ($any) { foreach ($p in ($_ | Get-NetFirewallPortFilter).LocalPort) { $open["$p"] = $true } } }
    $off = Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { "$($_.Enabled)" -eq 'False' }
    if ($off) { Add-Line 'BAD' 'OP-05 Firewall' ('Windows firewall is off for: ' + ($off.Name -join ', ')) } else { Add-Line 'OK' 'OP-05 Firewall' 'Windows firewall is on' }
    foreach ($p in $listen | Sort-Object) { if ($risky[[int]$p]) { $wide = $off -or $open["$p"]; Add-Line $(if ($wide) { 'BAD' } else { 'OK' }) 'OP-05 Ports' "$p ($($risky[[int]$p])) listens; the Windows firewall $(if ($wide) { 'lets every address in' } else { 'does not open it by port to every address' })" } }
    Add-Line 'INFO' 'OP-05 Ports' 'a firewall in front of the server (hosting company, cloud) is not visible from here'
}
Test-Part 'OP-05 Remote Desktop' {
    $deny = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
    if ($deny -eq 0) { $nla = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication; Add-Line $(if ($nla -eq 1) { 'OK' } else { 'BAD' }) 'OP-05 Remote Desktop' "on, login before the session (NLA): $(if ($nla -eq 1) { 'yes' } else { 'no' })" } else { Add-Line 'OK' 'OP-05 Remote Desktop' 'off' }
}
Test-Part 'OP-05 Accounts' {
    $n = @(Get-LocalGroupMember -SID 'S-1-5-32-544').Count; Add-Line $(if ($n -gt 4) { 'BAD' } else { 'INFO' }) 'OP-05 Accounts' "$n members in the local Administrators group: is each one known?"
    $new = @(Get-LocalUser | Where-Object { $_.Enabled -and $_.PasswordLastSet -gt (Get-Date).AddDays(-30) }).Count; Add-Line 'INFO' 'OP-05 Accounts' "$new enabled local accounts got a new password (or were created) in the last 30 days"
}
Test-Part 'OP-04 Antivirus' { $d = Get-MpComputerStatus; Add-Line $(if ($d.RealTimeProtectionEnabled) { 'OK' } else { 'BAD' }) 'OP-04 Antivirus' "Defender real-time protection: $($d.RealTimeProtectionEnabled)"; $e = @((Get-MpPreference).ExclusionPath | Where-Object { $_ }).Count; if ($admin -and $e) { Add-Line 'INFO' 'OP-04 Antivirus' "$e excluded folders: attackers add them too, check the list" } }
Test-Part 'CR-01 TLS' { foreach ($v in 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') { $k = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$v\Server" -ErrorAction SilentlyContinue; $isOff = $k -and ($k.Enabled -eq 0 -or $k.DisabledByDefault -eq 1); Add-Line $(if ($isOff) { 'OK' } else { 'INFO' }) 'CR-01 TLS' "$v $(if ($isOff) { 'is switched off' } else { 'is not switched off explicitly; the default depends on the Windows version' })" } }
$iis = Get-Module -ListAvailable WebAdministration
if (-not $iis) { Add-Line 'INFO' 'IIS' 'not installed, or not visible to this account' } else { Test-Part 'IIS' {
    Import-Module WebAdministration
    foreach ($s in Get-ChildItem IIS:\Sites) {
        $name = $s.Name; $dir = [Environment]::ExpandEnvironmentVariables($s.physicalPath); $web = "IIS:\Sites\$name"
        $kinds = @($s.bindings.Collection | ForEach-Object protocol | Select-Object -Unique) -join ', '; Add-Line 'INFO' 'IIS' "$name bindings: $kinds"
        $list = (Get-WebConfigurationProperty -PSPath $web -Filter system.webServer/directoryBrowse -Name enabled).Value; if ($list) { Add-Line 'BAD' 'CF-03 IIS' "${name}: directory listing is on" }
        $pool = Get-Item "IIS:\AppPools\$($s.applicationPool)"; $id = "$($pool.processModel.identityType)"; if ($id -match 'LocalSystem') { Add-Line 'BAD' 'IIS' "${name}: the application pool runs as LocalSystem" } else { Add-Line 'OK' 'IIS' "${name}: the application pool runs as $id" }
        if (-not $dir -or -not (Test-Path $dir)) { continue }
        $cfg = Join-Path $dir 'web.config'; if ((Test-Path $cfg) -and (Select-String -Path $cfg -Pattern 'ASPNETCORE_ENVIRONMENT"\s+value="Development"' -Quiet)) { Add-Line 'BAD' 'CF-11 IIS' "${name}: runs in Development mode" }
        # write access of the site to its own program files lets one upload hole become a web shell
        $w = (Get-Acl $dir).Access | Where-Object { $_.AccessControlType -eq 'Allow' -and "$($_.FileSystemRights)" -match 'Write|Modify|FullControl' -and "$($_.IdentityReference)" -match 'IIS_IUSRS|IIS APPPOOL|Everyone|\\Users$|IUSR' }; if ($w) { Add-Line 'BAD' 'FU-02 IIS' "${name}: the site folder itself is writable for $(@($w | ForEach-Object { "$($_.IdentityReference)" } | Select-Object -Unique) -join ', '); only upload and log folders should be" }
        $root = if (Test-Path (Join-Path $dir 'wwwroot')) { Join-Path $dir 'wwwroot' } else { $dir }
        $sh = @(Get-ChildItem $root -Recurse -File -Include *.aspx, *.ashx, *.asmx, *.asp, *.php, *.jsp, *.cshtml -ErrorAction SilentlyContinue | Select-Object -First 20); if ($sh -and (Test-Path (Join-Path $dir 'wwwroot'))) { Add-Line 'BAD' 'FU-01 IIS' "${name}: script files inside wwwroot, possible web shells: $(@($sh | ForEach-Object { $_.FullName.Substring($root.Length) + ' (' + $_.LastWriteTime.ToString('yyyy-MM-dd') + ')' }) -join '; ')" }
        $left = @(Get-ChildItem $root -Recurse -File -Include *.bak, *.zip, *.rar, *.sql, *.pfx, *.old, *.env -ErrorAction SilentlyContinue | Select-Object -First 20); if ($left) { Add-Line 'BAD' 'CF-09 IIS' "${name}: files that do not belong in the web folder: $(@($left | ForEach-Object { $_.FullName.Substring($root.Length) }) -join '; ')" }
    } } }
Test-Part 'OP-05 Scheduled tasks' { $t = @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and "$($_.State)" -ne 'Disabled' }); Add-Line 'INFO' 'OP-05 Scheduled tasks' "$($t.Count) tasks not from Microsoft: $(@($t | Select-Object -First 25 | ForEach-Object TaskName) -join '; ')" }
Add-Line 'INFO' 'Not visible here' 'backups and a tried restore (OP-03), WAF and DDoS protection (OP-01), origin locked to the CDN (OP-07), hosting panel login (OP-08)'
$lines | Set-Content -Path $Out -Encoding UTF8
"Written: $Out"; $lines | Where-Object { $_ -match '^BAD' }
