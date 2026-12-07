$ErrorActionPreference = "Continue"
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = "C:\ZenGuard"
$report = Join-Path $env:TEMP "zenguard-install.txt"
"" | Set-Content $report

function Step($text) { Add-Content $report $text }

Stop-ScheduledTask -TaskName "ZenGuardAgent" -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
  Where-Object { $_.CommandLine -match "agent\.ps1|services\.ps1" } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

New-Item -ItemType Directory -Force $root, "C:\Sample" | Out-Null
foreach ($file in "agent.ps1", "services.ps1", "sysmon.xml", "Sysmon64.exe") {
  Copy-Item -LiteralPath (Join-Path $src $file) -Destination $root -Force
}
Step "dosyalar kopyalandı"

try { Add-MpPreference -ExclusionPath $root, "C:\Sample" -ErrorAction Stop; Step "defender istisna eklendi" } catch { Step "defender istisna: $($_.Exception.Message)" }
try { Set-MpPreference -DisableRealtimeMonitoring $true -MAPSReporting 0 -SubmitSamplesConsent 2 -ErrorAction Stop; Step "defender gerçek zamanlı kapandı" } catch { Step "defender ayar: $($_.Exception.Message)" }

$service = Get-Service Sysmon64 -ErrorAction SilentlyContinue
if ($service) {
  & "$root\Sysmon64.exe" -c "$root\sysmon.xml" | Out-Null
} else {
  & "$root\Sysmon64.exe" -accepteula -i "$root\sysmon.xml" | Out-Null
}
wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:268435456 | Out-Null
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { Step "sysmon kuruldu" } else { Step "sysmon KURULAMADI" }

netsh advfirewall set allprofiles state off | Out-Null
Step "güvenlik duvarı kapandı (makine izole)"

$policy = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
Set-ItemProperty $policy ConsentPromptBehaviorAdmin 0
Set-ItemProperty $policy PromptOnSecureDesktop 0
Step "UAC sorusu kapandı"

$adapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" }
foreach ($a in $adapters) { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses 127.0.0.1 }
Step "DNS 127.0.0.1: $($adapters.Name -join ', ')"

route delete 0.0.0.0 mask 0.0.0.0 10.0.2.2 | Out-Null
route -p add 0.0.0.0 mask 0.0.0.0 10.0.2.2 metric 50 | Out-Null
if ((route print -4) -match "0\.0\.0\.0\s+0\.0\.0\.0\s+10\.0\.2\.2") { Step "varsayılan rota 10.0.2.2" } else { Step "varsayılan rota EKLENEMEDİ" }

$autoplay = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers"
if (-not (Test-Path $autoplay)) { New-Item $autoplay | Out-Null }
Set-ItemProperty $autoplay DisableAutoplay 1 -Type DWord
$explorer = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
if (-not (Test-Path $explorer)) { New-Item $explorer | Out-Null }
Set-ItemProperty $explorer NoDriveTypeAutoRun 255 -Type DWord
Set-ItemProperty $explorer NoAutorun 1 -Type DWord
Step "otomatik kullan kapandı"

Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet" EnableActiveProbing 0 -Type DWord
$edge = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"
if (-not (Test-Path $edge)) { New-Item $edge -Force | Out-Null }
Set-ItemProperty $edge StartupBoostEnabled 0 -Type DWord
Set-ItemProperty $edge BackgroundModeEnabled 0 -Type DWord
Set-ItemProperty $edge HideFirstRunExperience 1 -Type DWord
Step "bağlantı testi ve Edge arka planı kapandı"

powercfg -setacvalueindex SCHEME_CURRENT SUB_BUTTONS PBUTTONACTION 3
powercfg -setactive SCHEME_CURRENT

powercfg -change -monitor-timeout-ac 0
powercfg -change -standby-timeout-ac 0
powercfg -change -hibernate-timeout-ac 0
Step "uyku kapandı"

$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\ZenGuard\agent.ps1"
$trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName "ZenGuardAgent" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
if (Get-ScheduledTask -TaskName "ZenGuardAgent" -ErrorAction SilentlyContinue) { Step "ajan görevi kuruldu" } else { Step "ajan görevi KURULAMADI" }

Start-ScheduledTask -TaskName "ZenGuardAgent"
Step "ajan başlatıldı"

$wallSrc = Join-Path $src "zenwall.jpg"
$wall = Join-Path $root "zenwall.jpg"
if (Test-Path $wallSrc) {
  Copy-Item $wallSrc $wall -Force
  Set-ItemProperty "HKCU:\Control Panel\Desktop" Wallpaper $wall
  Set-ItemProperty "HKCU:\Control Panel\Desktop" WallpaperStyle "10"
  Set-ItemProperty "HKCU:\Control Panel\Desktop" TileWallpaper "0"
  Add-Type -Namespace Zen -Name Desk -MemberDefinition '[System.Runtime.InteropServices.DllImport("user32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode)] public static extern bool SystemParametersInfo(int uAction, int uParam, string lpvParam, int fuWinIni);'
  [Zen.Desk]::SystemParametersInfo(20, 0, $wall, 3) | Out-Null
  $personal = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
  Set-ItemProperty $personal AppsUseLightTheme 0 -Type DWord
  Set-ItemProperty $personal SystemUsesLightTheme 0 -Type DWord
  Set-ItemProperty $personal ColorPrevalence 1 -Type DWord
  Set-ItemProperty "HKCU:\Software\Microsoft\Windows\DWM" AccentColor 0xFF99D334 -Type DWord -ErrorAction SilentlyContinue
  Set-ItemProperty "HKCU:\Software\Microsoft\Windows\DWM" ColorPrevalence 1 -Type DWord -ErrorAction SilentlyContinue
  Step "masaüstü zen"
}

$demoDir = Join-Path $src "demos"
$desk = Join-Path ([Environment]::GetFolderPath("Desktop")) "ZenGuard"
if (Test-Path $demoDir) {
  New-Item -ItemType Directory -Force $desk | Out-Null
  Get-ChildItem $demoDir -File | Copy-Item -Destination $desk -Force
  Get-ChildItem $desk -File | ForEach-Object { Unblock-File -LiteralPath $_.FullName }
  Step "deneme dosyaları masaüstüne kopyalandı"
}

Add-Type -AssemblyName System.Windows.Forms
[System.Windows.Forms.MessageBox]::Show((Get-Content $report -Raw), "ZenGuard kurulum") | Out-Null
