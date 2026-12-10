#Requires -Version 5.1
# Kochengsdex - plain PowerShell, nothing else needed.
# Provisions a lightweight, Remote Desktop ready Windows desktop and publishes
# the connection details only after the session is actually reachable.

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$BrandName       = "Kochengsdex"
$RdpPort         = 3389
$DefaultUser     = "Kocheng"
$DefaultMinutes  = 350
$MaxMinutes      = 355
$WallpaperTask   = "KochengsdexWallpaper"
$PublicWallpaper = "C:\Users\Public\kochengsdex-wallpaper.jpg"
$WallpaperScript = "C:\Users\Public\kochengsdex-set-wallpaper.ps1"
$WallpaperAsset  = Join-Path $PSScriptRoot "..\assets\kochengsdex-wallpaper.jpg"
$RepoRoot        = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

function Write-Step($message) {
  Write-Host ""
  Write-Host "==> $message" -ForegroundColor Cyan
}

function Write-Ok($message) {
  Write-Host "    $message" -ForegroundColor Green
}

function Write-Skip($message) {
  Write-Host "    $message" -ForegroundColor DarkGray
}

function Test-IsAdmin {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = New-Object Security.Principal.WindowsPrincipal($identity)
  return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function New-RdpPassword {
  $upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
  $lower = "abcdefghijkmnopqrstuvwxyz"
  $digits = "23456789"
  $symbols = "!@#$%^&*"
  $all = $upper + $lower + $digits + $symbols

  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  $nextIndex = {
    param($max)
    $byte = New-Object byte[] 1
    $rng.GetBytes($byte)
    return ([int]$byte[0]) % $max
  }

  $chars = New-Object System.Collections.Generic.List[char]
  foreach ($set in @($upper, $lower, $digits, $symbols)) {
    $chars.Add($set[(& $nextIndex $set.Length)])
  }
  for ($i = 0; $i -lt 16; $i++) {
    $chars.Add($all[(& $nextIndex $all.Length)])
  }
  for ($i = $chars.Count - 1; $i -gt 0; $i--) {
    $j = & $nextIndex ($i + 1)
    $tmp = $chars[$i]
    $chars[$i] = $chars[$j]
    $chars[$j] = $tmp
  }
  return (-join $chars)
}

function New-FallbackWallpaper {
  param([string]$Path)

  Write-Skip "Wallpaper asset was not found, generating a clean fallback."
  Add-Type -AssemblyName System.Drawing

  $width = 1920
  $height = 1080
  $bitmap = New-Object System.Drawing.Bitmap($width, $height)
  $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
  $graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias

  $rect = New-Object System.Drawing.Rectangle(0, 0, $width, $height)
  $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
    $rect,
    [System.Drawing.Color]::FromArgb(10, 15, 26),
    [System.Drawing.Color]::FromArgb(22, 36, 54),
    45
  )
  $graphics.FillRectangle($brush, $rect)

  $font = New-Object System.Drawing.Font("Segoe UI Light", 40)
  $textBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(220, 255, 255, 255))
  $graphics.DrawString($BrandName, $font, $textBrush, 110, 860)
  $textBrush.Dispose()
  $font.Dispose()
  $brush.Dispose()
  $graphics.Dispose()
  $bitmap.Save($Path, [System.Drawing.Imaging.ImageFormat]::Jpeg)
  $bitmap.Dispose()
}

function Disable-ServiceIfPresent {
  param([string]$Name)

  $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
  if (-not $service) { return }

  try {
    if ($service.Status -eq "Running") {
      Stop-Service -Name $Name -Force -ErrorAction Stop
    }
    Set-Service -Name $Name -StartupType Disabled -ErrorAction Stop
    Write-Ok "service disabled: $Name"
  } catch {
    Write-Skip "service left untouched: $Name"
  }
}

function Disable-TaskIfPresent {
  param([string]$Path, [string]$Name)

  try {
    $task = Get-ScheduledTask -TaskPath $Path -TaskName $Name -ErrorAction SilentlyContinue
    if ($task -and $task.State -ne "Disabled") {
      Disable-ScheduledTask -TaskPath $Path -TaskName $Name -ErrorAction SilentlyContinue | Out-Null
      Write-Ok "scheduled task disabled: $Name"
    }
  } catch {
    Write-Skip "scheduled task left untouched: $Name"
  }
}

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------
Write-Step "Checking the $BrandName prerequisites"

if (-not (Test-IsAdmin)) {
  throw "The setup must run with administrator rights."
}
if ([string]::IsNullOrWhiteSpace($env:TS_AUTHKEY)) {
  throw "TS_AUTHKEY is empty. Add the Tailscale auth key to GitHub Actions Secrets."
}

$user = $env:RDP_USER
if ([string]::IsNullOrWhiteSpace($user)) {
  $user = $DefaultUser
  Write-Skip "RDP_USER is not set, using the default account '$user'."
}

$password = $env:RDP_PASSWORD
$generatedPassword = $false
if ([string]::IsNullOrWhiteSpace($password)) {
  $password = New-RdpPassword
  $generatedPassword = $true
  Write-Skip "RDP_PASSWORD is not set, a one-time password was generated."
}

$minutes = $DefaultMinutes
if (-not [string]::IsNullOrWhiteSpace($env:SESSION_MINUTES)) {
  $parsed = 0
  if ([int]::TryParse($env:SESSION_MINUTES, [ref]$parsed) -and $parsed -gt 0) {
    $minutes = $parsed
  } else {
    Write-Skip "SESSION_MINUTES is not a positive number, using $DefaultMinutes minutes."
  }
}
if ($minutes -lt 5) { $minutes = 5 }
if ($minutes -gt $MaxMinutes) {
  Write-Skip "SESSION_MINUTES is above the safe limit, capping at $MaxMinutes minutes."
  $minutes = $MaxMinutes
}

Write-Ok "prerequisites are available"

# ---------------------------------------------------------------------------
# Desktop account
# ---------------------------------------------------------------------------
Write-Step "Creating the desktop account"

$secure = ConvertTo-SecureString $password -AsPlainText -Force

if (-not (Get-LocalUser -Name $user -ErrorAction SilentlyContinue)) {
  New-LocalUser -Name $user -Password $secure -FullName $BrandName `
    -Description "$BrandName remote desktop" -PasswordNeverExpires | Out-Null
  Write-Ok "account '$user' created"
} else {
  Set-LocalUser -Name $user -Password $secure -PasswordNeverExpires $true
  Write-Ok "account '$user' updated"
}

Add-LocalGroupMember -Group "Administrators" -Member $user -ErrorAction SilentlyContinue
Add-LocalGroupMember -Group "Remote Desktop Users" -Member $user -ErrorAction SilentlyContinue
Write-Ok "account '$user' can sign in through Remote Desktop"

# ---------------------------------------------------------------------------
# Remote Desktop
# ---------------------------------------------------------------------------
Write-Step "Turning on Remote Desktop"

$termServer = "HKLM:\System\CurrentControlSet\Control\Terminal Server"
$rdpTcp = Join-Path $termServer "WinStations\RDP-Tcp"
Set-ItemProperty -Path $termServer -Name "fDenyTSConnections" -Value 0 -Type DWord
Set-ItemProperty -Path $rdpTcp -Name "UserAuthentication" -Value 0 -Type DWord
Set-ItemProperty -Path $rdpTcp -Name "PortNumber" -Value $RdpPort -Type DWord

# Remote Desktop hanya boleh dijangkau dari alamat tailnet Tailscale
# (100.64.0.0/10 dan fd7a:115c:a1e0::/48), bukan dari internet publik.
$tailnetRanges = @("100.64.0.0/10", "fd7a:115c:a1e0::/48")
$builtInRdpRules = Get-NetFirewallRule -DisplayGroup "Remote Desktop" -ErrorAction SilentlyContinue
if ($builtInRdpRules) {
  $builtInRdpRules | Set-NetFirewallRule -Enabled False -ErrorAction SilentlyContinue
}
if (-not (Get-NetFirewallRule -DisplayName "$BrandName RDP" -ErrorAction SilentlyContinue)) {
  New-NetFirewallRule -DisplayName "$BrandName RDP" -Direction Inbound -Protocol TCP `
    -LocalPort $RdpPort -RemoteAddress $tailnetRanges -Action Allow -Profile Any | Out-Null
} else {
  Set-NetFirewallRule -DisplayName "$BrandName RDP" -Enabled True -Action Allow `
    -RemoteAddress $tailnetRanges -ErrorAction SilentlyContinue
}
Enable-NetFirewallRule -DisplayName "$BrandName RDP" -ErrorAction SilentlyContinue
Write-Ok "firewall allows Remote Desktop only from your Tailscale network"

Set-Service -Name TermService -StartupType Automatic
try {
  Restart-Service -Name TermService -Force -ErrorAction Stop
} catch {
  Start-Service -Name TermService
}
Write-Ok "Remote Desktop service is running"

# Keep the machine awake for the whole session.
& powercfg.exe /change standby-timeout-ac 0 2>$null
& powercfg.exe /change hibernate-timeout-ac 0 2>$null

# ---------------------------------------------------------------------------
# Lightweight profile
# ---------------------------------------------------------------------------
Write-Step "Trimming background load (audio, clipboard and RDP stay intact)"

$servicesToDisable = @(
  "DiagTrack",
  "dmwappushservice",
  "WSearch",
  "SysMain",
  "RetailDemo",
  "MapsBroker",
  "Fax",
  "WerSvc",
  "RemoteRegistry",
  "DPS",
  "XblAuthManager",
  "XblGameSave",
  "XboxNetApiSvc",
  "WMPNetworkSvc",
  "wisvc"
)
foreach ($name in $servicesToDisable) {
  Disable-ServiceIfPresent -Name $name
}

$tasksToDisable = @(
  @{ Path = "\Microsoft\Windows\Application Experience\"; Name = "ProgramDataUpdater" },
  @{ Path = "\Microsoft\Windows\Application Experience\"; Name = "StartupAppTask" },
  @{ Path = "\Microsoft\Windows\Autochk\"; Name = "Proxy" },
  @{ Path = "\Microsoft\Windows\Customer Experience Improvement Program\"; Name = "Consolidator" },
  @{ Path = "\Microsoft\Windows\Customer Experience Improvement Program\"; Name = "UsbCeip" },
  @{ Path = "\Microsoft\Windows\DiskDiagnostic\"; Name = "Microsoft-Windows-DiskDiagnosticDataCollector" },
  @{ Path = "\Microsoft\Windows\Feedback\Siuf\"; Name = "DmClient" },
  @{ Path = "\Microsoft\Windows\Feedback\Siuf\"; Name = "DmClientOnScenarioDownload" }
)
foreach ($task in $tasksToDisable) {
  Disable-TaskIfPresent -Path $task.Path -Name $task.Name
}

try {
  $telemetry = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection"
  New-Item -Path $telemetry -Force | Out-Null
  Set-ItemProperty -Path $telemetry -Name "AllowTelemetry" -Value 0 -Type DWord

  $cloud = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent"
  New-Item -Path $cloud -Force | Out-Null
  Set-ItemProperty -Path $cloud -Name "DisableWindowsConsumerFeatures" -Value 1 -Type DWord
  Write-Ok "telemetry and consumer background content are off"
} catch {
  Write-Skip "some telemetry policies could not be written"
}

# High performance power plan, without touching sleep behaviour of the guest OS.
& powercfg.exe /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c 2>$null

# ---------------------------------------------------------------------------
# Wallpaper
# ---------------------------------------------------------------------------
Write-Step "Applying the $BrandName wallpaper"

$wallpaperSource = [System.IO.Path]::GetFullPath($WallpaperAsset)
if (Test-Path $wallpaperSource) {
  Copy-Item -Path $wallpaperSource -Destination $PublicWallpaper -Force
  Write-Ok "wallpaper copied from the repository asset"
} else {
  New-FallbackWallpaper -Path $PublicWallpaper
}
# Machine-wide personalization policy keeps the wallpaper for every new session.
$csp = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\PersonalizationCSP"
New-Item -Path $csp -Force | Out-Null
Set-ItemProperty -Path $csp -Name "DesktopImagePath" -Value $PublicWallpaper -Type String
Set-ItemProperty -Path $csp -Name "DesktopImageUrl" -Value ("file:///" + ($PublicWallpaper -replace "\\", "/")) -Type String
Set-ItemProperty -Path $csp -Name "DesktopImageStatus" -Value 1 -Type DWord

# Apply it to the current session as well.
function Set-CurrentWallpaper {
  param([string]$Path)
  if (-not ("KochengsdexWallpaper" -as [type])) {
    Add-Type -TypeDefinition @"
using System.Runtime.InteropServices;
public class KochengsdexWallpaper {
  [DllImport("user32.dll", CharSet = CharSet.Unicode)]
  public static extern int SystemParametersInfo(int action, int param, string value, int update);
}
"@
  }
  Set-ItemProperty -Path "HKCU:\Control Panel\Desktop" -Name "Wallpaper" -Value $Path
  Set-ItemProperty -Path "HKCU:\Control Panel\Desktop" -Name "WallpaperStyle" -Value "10"
  Set-ItemProperty -Path "HKCU:\Control Panel\Desktop" -Name "TileWallpaper" -Value "0"
  [void][KochengsdexWallpaper]::SystemParametersInfo(20, 0, $Path, 3)
}
Set-CurrentWallpaper -Path $PublicWallpaper
Write-Ok "wallpaper policy is active"

# The desktop account only gets its profile at first sign-in, so a logon task
# applies the wallpaper and the light visual tweaks for that profile.
$wallpaperTaskExists = $false
try {
  $wallpaperTaskExists = [bool](Get-ScheduledTask -TaskName $WallpaperTask -ErrorAction Stop)
} catch {
  $wallpaperTaskExists = $false
}
if (-not $wallpaperTaskExists) {
  $logonScript = @'
$ErrorActionPreference = "SilentlyContinue"

$wallpaper = "__WALLPAPER__"
$taskName = "__TASK__"

Add-Type -TypeDefinition @"
using System.Runtime.InteropServices;
public class KochengsdexWallpaperLogon {
  [DllImport("user32.dll", CharSet = CharSet.Unicode)]
  public static extern int SystemParametersInfo(int action, int param, string value, int update);
}
"@

Set-ItemProperty -Path "HKCU:\Control Panel\Desktop" -Name "Wallpaper" -Value $wallpaper
Set-ItemProperty -Path "HKCU:\Control Panel\Desktop" -Name "WallpaperStyle" -Value "10"
Set-ItemProperty -Path "HKCU:\Control Panel\Desktop" -Name "TileWallpaper" -Value "0"
Set-ItemProperty -Path "HKCU:\Control Panel\Desktop" -Name "MenuShowDelay" -Value "0"
Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" -Name "EnableTransparency" -Value 0
Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" -Name "TaskbarAnimations" -Value 0
Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize" -Name "StartupDelayInMSec" -Value 0

[void][KochengsdexWallpaperLogon]::SystemParametersInfo(20, 0, $wallpaper, 3)
Start-Process -FilePath "RUNDLL32.EXE" -ArgumentList "user32.dll,UpdatePerUserSystemParameters" -Wait

# The task is only needed once; the registry values above persist after reboot.
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
'@
  $logonScript = $logonScript.Replace("__WALLPAPER__", $PublicWallpaper).Replace("__TASK__", $WallpaperTask)
  Set-Content -Path $WallpaperScript -Value $logonScript -Encoding UTF8

  try {
    $action = New-ScheduledTaskAction -Execute "powershell.exe" `
      -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$WallpaperScript`""
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:COMPUTERNAME\$user"
    $principal = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\$user" `
      -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
      -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 2)
    Register-ScheduledTask -TaskName $WallpaperTask -Action $action -Trigger $trigger `
      -Principal $principal -Settings $settings -Force | Out-Null
    Write-Ok "wallpaper will be applied automatically at first sign-in"
  } catch {
    Write-Skip "logon wallpaper task could not be registered; the machine policy is still set"
  }
}

# ---------------------------------------------------------------------------
# Tailscale
# ---------------------------------------------------------------------------
Write-Step "Joining your Tailscale network"

$tailscale = "C:\Program Files\Tailscale\tailscale.exe"
if (-not (Test-Path $tailscale)) {
  $installer = Join-Path $env:TEMP "tailscale-setup.exe"
  Invoke-WebRequest -Uri "https://pkgs.tailscale.com/stable/tailscale-setup-latest.exe" `
    -OutFile $installer -UseBasicParsing
  $install = Start-Process -FilePath $installer -ArgumentList "/quiet" -Wait -PassThru
  if ($install.ExitCode -ne 0) {
    throw "Tailscale installer failed with exit code $($install.ExitCode)."
  }
}
if (-not (Test-Path $tailscale)) {
  throw "Tailscale was installed but tailscale.exe was not found."
}

$tailscaleService = Get-Service -Name "Tailscale" -ErrorAction SilentlyContinue
if ($tailscaleService -and $tailscaleService.Status -ne "Running") {
  Start-Service -Name "Tailscale" -ErrorAction SilentlyContinue
}

$hostName = if ($env:GITHUB_RUN_ID) { "kochengsdex-$env:GITHUB_RUN_ID" } else { "kochengsdex-" + (Get-Date -Format "yyyyMMddHHmmss") }
& $tailscale up --authkey $env:TS_AUTHKEY --hostname $hostName --unattended --accept-dns=false 2>&1 | ForEach-Object { Write-Host "    $_" }
if ($LASTEXITCODE -ne 0) {
  throw "Tailscale could not join your network. Check that the auth key is still valid."
}

$ip = $null
for ($i = 0; $i -lt 12; $i++) {
  $ip = (& $tailscale ip -4 2>$null | Select-Object -First 1)
  if ($ip) { break }
  Start-Sleep -Seconds 5
}
if ($ip) { $ip = ([string]$ip).Trim() }
if ([string]::IsNullOrWhiteSpace($ip) -or $ip -notmatch "^\d{1,3}(\.\d{1,3}){3}$") {
  throw "Tailscale did not report a usable IPv4 address."
}
Write-Ok "Tailnet address: $ip"

# ---------------------------------------------------------------------------
# Readiness
# ---------------------------------------------------------------------------
Write-Step "Verifying that Remote Desktop is ready"

$rdpReady = $false
for ($i = 0; $i -lt 10; $i++) {
  $listening = Get-NetTCPConnection -LocalPort $RdpPort -State Listen -ErrorAction SilentlyContinue
  $service = Get-Service -Name TermService -ErrorAction SilentlyContinue
  if ($listening -and $service -and $service.Status -eq "Running") {
    $rdpReady = $true
    break
  }
  Start-Sleep -Seconds 3
}
if (-not $rdpReady) {
  throw "Remote Desktop is not listening on port $RdpPort. The connection details were not published."
}
Write-Ok "Remote Desktop is listening on port $RdpPort"

$started = (Get-Date).ToUniversalTime()
$expires = $started.AddMinutes($minutes)

# ---------------------------------------------------------------------------
# Publish connection details
# ---------------------------------------------------------------------------
Write-Step "Publishing connection details"

$connection = @{
  ready      = $true
  brand      = $BrandName
  hostname   = $hostName
  ip         = $ip
  username   = $user
  port       = $RdpPort
  started_at = $started.ToString("o")
  expires_at = $expires.ToString("o")
  run_id     = $env:GITHUB_RUN_ID
}
$connectionJson = $connection | ConvertTo-Json
[System.IO.File]::WriteAllText(
  (Join-Path $RepoRoot "connection.json"),
  $connectionJson,
  (New-Object System.Text.UTF8Encoding($false))
)

Set-Location $RepoRoot
git config user.name $BrandName
git config user.email "kochengsdex@users.noreply.github.com"
git add connection.json

if (git diff --cached --quiet) {
  Write-Skip "connection.json is already up to date."
} else {
  git commit -m "${BrandName}: desktop ready on $ip" | Out-Host
  $pushed = $false
  for ($attempt = 1; $attempt -le 3; $attempt++) {
    git push 2>&1 | ForEach-Object { Write-Host "    $_" }
    if ($LASTEXITCODE -eq 0) {
      $pushed = $true
      break
    }
    Start-Sleep -Seconds (5 * $attempt)
    git pull --rebase --autostash 2>&1 | ForEach-Object { Write-Host "    $_" }
  }
  if ($pushed) {
    Write-Ok "connection details saved to the repository"
  } else {
    Write-Warning "connection details could not be pushed, but the desktop is still usable."
  }
}

# ---------------------------------------------------------------------------
# Connection log
# ---------------------------------------------------------------------------
$passwordDisplay = if ($generatedPassword) { $password } else { "(the value of your RDP_PASSWORD secret)" }
$line = "=" * 56

Write-Host ""
Write-Host $line -ForegroundColor DarkCyan
Write-Host "   KOCHENGSDEX RDP - CONNECTION READY" -ForegroundColor White
Write-Host $line -ForegroundColor DarkCyan
Write-Host "   Hostname : $hostName"
Write-Host "   IP       : $ip"
Write-Host "   Port     : $RdpPort"
Write-Host "   Username : $user"
Write-Host "   Password : $passwordDisplay"
Write-Host "   Expires  : $($expires.ToString('u')) (UTC)"
Write-Host "   Status   : Ready - Remote Desktop is listening"
Write-Host $line -ForegroundColor DarkCyan
Write-Host "   Connect with: mstsc /v:${ip}:$RdpPort" -ForegroundColor Gray
Write-Host ""

if ($env:GITHUB_STEP_SUMMARY) {
  $passwordCell = if ($generatedPassword) { $password } else { "value of the ``RDP_PASSWORD`` secret" }
  $summary = @"

## Kochengsdex RDP is ready

| Item | Value |
| --- | --- |
| Hostname | ``$hostName`` |
| IP address | ``$ip`` |
| Port | ``$RdpPort`` |
| Username | ``$user`` |
| Password | $passwordCell |
| Expires | $($expires.ToString("u")) UTC |
| Status | Ready - Remote Desktop is listening |

Connect with ``mstsc /v:${ip}:$RdpPort``.
"@
  $summary | Out-File -FilePath $env:GITHUB_STEP_SUMMARY -Encoding utf8 -Append
}

Write-Step "Desktop is live for $minutes minutes"
while ($true) {
  $remaining = $expires - (Get-Date).ToUniversalTime()
  if ($remaining.TotalSeconds -le 0) { break }
  $left = [int][Math]::Ceiling($remaining.TotalMinutes)
  Write-Host "[Kochengsdex] session alive, $left minute(s) left"
  Start-Sleep -Seconds ([Math]::Min(300, [int][Math]::Max(1, $remaining.TotalSeconds)))
}
Write-Step "Session finished. The Kochengsdex desktop is shutting down."
