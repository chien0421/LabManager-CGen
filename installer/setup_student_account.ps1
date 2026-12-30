param(
  [string]$AdminPassword = "Admin@Lab2026",
  [string]$WifiSsid = "NSHM-STAFF",
  [switch]$ResetAdminProfile
)

$ErrorActionPreference = 'SilentlyContinue'

$logDir = Join-Path $env:ProgramData "LabManager-CGen"
New-Item -Path $logDir -ItemType Directory -Force | Out-Null
$setupLog = Join-Path $logDir "setup_student.log"
$warnLog = Join-Path $logDir "setup_warnings.log"

function Write-LabLog {
  param([string]$Message, [switch]$IsWarning)
  $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
  $line = "[$ts] $Message"
  Add-Content -Path $setupLog -Value $line -Encoding UTF8
  if ($IsWarning) {
    Add-Content -Path $warnLog -Value $line -Encoding UTF8
    Write-Warning $Message
  } else {
    Write-Host $Message
  }
}

Write-LabLog "=== Bat dau cau hinh may Hoc Sinh LabManager-CGen v1.5.0 ==="

# 0. Don sach cac tien trinh / dich vu LabManager ban cu (Python/NSSM/VBS) & go khoa Proxy cu
@("LabManagerService", "LabManagerAgent", "LabManagerClient", "LabClient") | ForEach-Object {
  sc.exe stop $_ | Out-Null
  sc.exe delete $_ | Out-Null
}
Get-ScheduledTask | Where-Object {
  $_.TaskName -match "Lab|Client|Agent|Python" -and $_.TaskPath -notmatch "Microsoft"
} | Unregister-ScheduledTask -Confirm:$false

Remove-Item "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\*LabManager*" -Force
Remove-Item "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\*.vbs" -Force
Remove-Item "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\*LabManager*" -Force
Remove-Item "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\*.vbs" -Force
Remove-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "LabManager*"

Get-Process -Name "python", "pythonw", "nssm", "wscript" | Stop-Process -Force

@("C:\LabManager", "C:\LabClient", "C:\Program Files\LabManager", "C:\Program Files (x86)\LabManager") | ForEach-Object {
  if (Test-Path $_) {
    takeown /F $_ /R /D Y | Out-Null
    icacls $_ /grant Administrators:F /T | Out-Null
    Remove-Item $_ -Recurse -Force
  }
}

Remove-Item "HKLM:\SOFTWARE\Policies\Google\Chrome" -Recurse -Force
Remove-Item "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Recurse -Force
Remove-Item "HKLM:\SOFTWARE\WOW6432Node\Policies\Google\Chrome" -Recurse -Force
Remove-Item "HKLM:\SOFTWARE\WOW6432Node\Policies\Microsoft\Edge" -Recurse -Force
Remove-Item "HKLM:\SYSTEM\CurrentControlSet\Services\iphlpsvc\Parameters\ProxyMgr" -Recurse -Force

@("HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings",
  "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings",
  "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings") | ForEach-Object {
  Remove-ItemProperty -Path $_ -Name "AutoConfigURL", "ProxyServer", "ProxyOverride"
  Set-ItemProperty -Path $_ -Name "ProxyEnable" -Value 0
}
netsh winhttp reset proxy | Out-Null

# Tat DNS over HTTPS (DoH) & QUIC tren Chrome va Edge qua HKLM Registry Policy
@("HKLM:\SOFTWARE\Policies\Google\Chrome", "HKLM:\SOFTWARE\Policies\Microsoft\Edge") | ForEach-Object {
  New-Item -Path $_ -Force | Out-Null
  Set-ItemProperty -Path $_ -Name "DnsOverHttpsMode" -Value "off" -Type String
  Set-ItemProperty -Path $_ -Name "QuicAllowed" -Value 0 -Type DWord
}

# 1. Dat mat khau cho tai khoan 'admin' (neu ton tai tren may)
net accounts /minpwlen:0 | Out-Null
$adminAccount = Get-LocalUser -Name "admin"
if ($adminAccount) {
  net user admin "$AdminPassword" /expires:never | Out-Null
}

# 2. Tao / chuan hoa tai khoan Standard User "HocSinh" (khong mat khau, khong co quyen Admin)
$hsAccount = Get-LocalUser -Name "HocSinh"
if (-not $hsAccount) {
  net user HocSinh "" /add /fullname:"Hoc Sinh Thuc Hanh" /expires:never /passwordchg:no | Out-Null
} else {
  net user HocSinh "" /fullname:"Hoc Sinh Thuc Hanh" /expires:never /passwordchg:no | Out-Null
}
net localgroup Users HocSinh /add | Out-Null
net localgroup Administrators HocSinh /delete | Out-Null
$hsAccount = Get-LocalUser -Name "HocSinh"
$hsSid = if ($hsAccount) { $hsAccount.SID.Value } else { "" }

# 3. Tu dong don sach toan bo tai khoan local user la KHONG nam trong danh sach trang
$allowedUsers = @("Administrator", "DefaultAccount", "Guest", "WDAGUtilityAccount", "admin", "HocSinh")
$allLocalUsers = Get-LocalUser
foreach ($u in $allLocalUsers) {
  if ($allowedUsers -notcontains $u.Name) {
    Write-LabLog "Xoa tai khoan local user la: $($u.Name)"
    Remove-LocalUser -Name $u.Name -ErrorAction SilentlyContinue
    if (Get-LocalUser -Name $u.Name -ErrorAction SilentlyContinue) {
      net user "$($u.Name)" /delete | Out-Null
    }
  }
}

# 4. Cau hinh tu dong dang nhap (AutoLogon) thang vao user HocSinh khi bat may
$winlogon = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
Set-ItemProperty -Path $winlogon -Name "AutoAdminLogon" -Value "1"
Set-ItemProperty -Path $winlogon -Name "DefaultUserName" -Value "HocSinh"
Set-ItemProperty -Path $winlogon -Name "DefaultPassword" -Value ""
Set-ItemProperty -Path $winlogon -Name "DefaultDomainName" -Value $env:COMPUTERNAME

# 5. Cau hinh AppLocker + Software Restriction Policies (SRP) chong chay game/phan mem lau (khong chan admin & SYSTEM)
Write-LabLog "Cau hinh AppLocker & Software Restriction Policies cho tai khoan chuan HocSinh..."

# 5a. Bat dich vu Application Identity (AppIDSvc) cho AppLocker
sc.exe config AppIDSvc start= auto | Out-Null
Start-Service -Name AppIDSvc -ErrorAction SilentlyContinue

$denyHocSinhXml = ""
if (-not [string]::IsNullOrWhiteSpace($hsSid)) {
  $denyHocSinhXml = @"
    <FilePathRule Id="d1000001-1111-4000-8000-000000000001" Name="Deny HocSinh LocalAppData" Description="Chan chay tu LocalAppData" UserOrGroupSid="$hsSid" Action="Deny">
      <Conditions><FilePathCondition Path="%OSDRIVE%\Users\*\AppData\Local\*" /></Conditions>
    </FilePathRule>
    <FilePathRule Id="d1000001-1111-4000-8000-000000000002" Name="Deny HocSinh RoamingAppData" Description="Chan chay tu AppData Roaming" UserOrGroupSid="$hsSid" Action="Deny">
      <Conditions><FilePathCondition Path="%OSDRIVE%\Users\*\AppData\Roaming\*" /></Conditions>
    </FilePathRule>
    <FilePathRule Id="d1000001-1111-4000-8000-000000000003" Name="Deny HocSinh Downloads" Description="Chan chay tu Downloads" UserOrGroupSid="$hsSid" Action="Deny">
      <Conditions><FilePathCondition Path="%OSDRIVE%\Users\*\Downloads\*" /></Conditions>
    </FilePathRule>
    <FilePathRule Id="d1000001-1111-4000-8000-000000000004" Name="Deny HocSinh Desktop" Description="Chan chay tu Desktop" UserOrGroupSid="$hsSid" Action="Deny">
      <Conditions><FilePathCondition Path="%OSDRIVE%\Users\*\Desktop\*" /></Conditions>
    </FilePathRule>
    <FilePathRule Id="d1000001-1111-4000-8000-000000000005" Name="Deny HocSinh Removable USB" Description="Chan chay tu USB" UserOrGroupSid="$hsSid" Action="Deny">
      <Conditions><FilePathCondition Path="%REMOVABLE%\*" /></Conditions>
    </FilePathRule>
"@
}

$denyHocSinhAppxXml = ""
if (-not [string]::IsNullOrWhiteSpace($hsSid)) {
  $denyHocSinhAppxXml = @"
    <FilePublisherRule Id="d4000001-1111-4000-8000-000000000001" Name="Deny HocSinh Microsoft Store" Description="Chan Microsoft Store cho HocSinh" UserOrGroupSid="$hsSid" Action="Deny">
      <Conditions><FilePublisherCondition PublisherName="*" ProductName="Microsoft.WindowsStore" BinaryName="*"><BinaryVersionRange LowSection="*" HighSection="*" /></FilePublisherCondition></Conditions>
    </FilePublisherRule>
    <FilePublisherRule Id="d4000001-1111-4000-8000-000000000002" Name="Deny HocSinh Snipping Tool" Description="Chan Snipping Tool cho HocSinh" UserOrGroupSid="$hsSid" Action="Deny">
      <Conditions><FilePublisherCondition PublisherName="*" ProductName="Microsoft.ScreenSketch" BinaryName="*"><BinaryVersionRange LowSection="*" HighSection="*" /></FilePublisherCondition></Conditions>
    </FilePublisherRule>
    <FilePublisherRule Id="d4000001-1111-4000-8000-000000000003" Name="Deny HocSinh Store Purchase App" Description="Chan Store Purchase cho HocSinh" UserOrGroupSid="$hsSid" Action="Deny">
      <Conditions><FilePublisherCondition PublisherName="*" ProductName="Microsoft.StorePurchaseApp" BinaryName="*"><BinaryVersionRange LowSection="*" HighSection="*" /></FilePublisherCondition></Conditions>
    </FilePublisherRule>
"@
}

$appLockerXml = @"
<AppLockerPolicy Version="1">
  <RuleCollection Type="Exe" EnforcementMode="Enabled">
    <FilePathRule Id="a1000001-1111-4000-8000-000000000001" Name="Allow Administrators All Exe" Description="Khong chan admin" UserOrGroupSid="S-1-5-32-544" Action="Allow">
      <Conditions><FilePathCondition Path="*" /></Conditions>
    </FilePathRule>
    <FilePathRule Id="a1000001-1111-4000-8000-000000000002" Name="Allow SYSTEM All Exe" Description="Khong chan SYSTEM" UserOrGroupSid="S-1-5-18" Action="Allow">
      <Conditions><FilePathCondition Path="*" /></Conditions>
    </FilePathRule>
    <FilePathRule Id="a1000001-1111-4000-8000-000000000003" Name="Allow Windows Folder" Description="Cho phep C:\Windows" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePathCondition Path="%WINDIR%\*" /></Conditions>
    </FilePathRule>
    <FilePathRule Id="a1000001-1111-4000-8000-000000000004" Name="Allow Program Files" Description="Cho phep Program Files" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePathCondition Path="%PROGRAMFILES%\*" /></Conditions>
    </FilePathRule>
    <FilePathRule Id="a1000001-1111-4000-8000-000000000005" Name="Allow Program Files x86" Description="Cho phep Program Files (x86)" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePathCondition Path="%OSDRIVE%\Program Files (x86)\*" /></Conditions>
    </FilePathRule>
$denyHocSinhXml
  </RuleCollection>
  <RuleCollection Type="Script" EnforcementMode="Enabled">
    <FilePathRule Id="a2000001-1111-4000-8000-000000000001" Name="Allow Administrators All Scripts" Description="Khong chan admin" UserOrGroupSid="S-1-5-32-544" Action="Allow">
      <Conditions><FilePathCondition Path="*" /></Conditions>
    </FilePathRule>
    <FilePathRule Id="a2000001-1111-4000-8000-000000000002" Name="Allow SYSTEM All Scripts" Description="Khong chan SYSTEM" UserOrGroupSid="S-1-5-18" Action="Allow">
      <Conditions><FilePathCondition Path="*" /></Conditions>
    </FilePathRule>
    <FilePathRule Id="a2000001-1111-4000-8000-000000000003" Name="Allow Windows Scripts" Description="Cho phep script trong C:\Windows" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePathCondition Path="%WINDIR%\*" /></Conditions>
    </FilePathRule>
    <FilePathRule Id="a2000001-1111-4000-8000-000000000004" Name="Allow Program Files Scripts" Description="Cho phep script trong Program Files" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePathCondition Path="%PROGRAMFILES%\*" /></Conditions>
    </FilePathRule>
    <FilePathRule Id="a2000001-1111-4000-8000-000000000005" Name="Allow Program Files x86 Scripts" Description="Cho phep script trong Program Files (x86)" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePathCondition Path="%OSDRIVE%\Program Files (x86)\*" /></Conditions>
    </FilePathRule>
  </RuleCollection>
  <RuleCollection Type="Msi" EnforcementMode="Enabled">
    <FilePathRule Id="a3000001-1111-4000-8000-000000000001" Name="Allow Administrators All MSI" Description="Khong chan admin" UserOrGroupSid="S-1-5-32-544" Action="Allow">
      <Conditions><FilePathCondition Path="*" /></Conditions>
    </FilePathRule>
    <FilePathRule Id="a3000001-1111-4000-8000-000000000002" Name="Allow SYSTEM All MSI" Description="Khong chan SYSTEM" UserOrGroupSid="S-1-5-18" Action="Allow">
      <Conditions><FilePathCondition Path="*" /></Conditions>
    </FilePathRule>
    <FilePathRule Id="a3000001-1111-4000-8000-000000000003" Name="Allow Windows Installer Cache" Description="Cho phep MSI trong Windows" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePathCondition Path="%WINDIR%\Installer\*" /></Conditions>
    </FilePathRule>
    <FilePathRule Id="a3000001-1111-4000-8000-000000000004" Name="Allow Program Files MSI" Description="Cho phep MSI trong Program Files" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePathCondition Path="%PROGRAMFILES%\*" /></Conditions>
    </FilePathRule>
    <FilePathRule Id="a3000001-1111-4000-8000-000000000005" Name="Allow Program Files x86 MSI" Description="Cho phep MSI trong Program Files (x86)" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePathCondition Path="%OSDRIVE%\Program Files (x86)\*" /></Conditions>
    </FilePathRule>
  </RuleCollection>
  <RuleCollection Type="Appx" EnforcementMode="Enabled">
    <FilePublisherRule Id="a4000001-1111-4000-8000-000000000001" Name="Allow Administrators All Appx" Description="Khong chan admin" UserOrGroupSid="S-1-5-32-544" Action="Allow">
      <Conditions><FilePublisherCondition PublisherName="*" ProductName="*" BinaryName="*"><BinaryVersionRange LowSection="*" HighSection="*" /></FilePublisherCondition></Conditions>
    </FilePublisherRule>
    <FilePublisherRule Id="a4000001-1111-4000-8000-000000000002" Name="Allow SYSTEM All Appx" Description="Khong chan SYSTEM" UserOrGroupSid="S-1-5-18" Action="Allow">
      <Conditions><FilePublisherCondition PublisherName="*" ProductName="*" BinaryName="*"><BinaryVersionRange LowSection="*" HighSection="*" /></FilePublisherCondition></Conditions>
    </FilePublisherRule>
    <FilePublisherRule Id="a4000001-1111-4000-8000-000000000003" Name="Allow Signed Windows Packaged Apps" Description="Cho phep ung dung he thong Windows 11" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePublisherCondition PublisherName="*" ProductName="*" BinaryName="*"><BinaryVersionRange LowSection="*" HighSection="*" /></FilePublisherCondition></Conditions>
    </FilePublisherRule>
$denyHocSinhAppxXml
  </RuleCollection>
</AppLockerPolicy>
"@

$appLockerXmlPath = Join-Path $logDir "applocker_policy.xml"
Set-Content -Path $appLockerXmlPath -Value $appLockerXml -Encoding UTF8
if (Get-Command Set-AppLockerPolicy -ErrorAction SilentlyContinue) {
  Set-AppLockerPolicy -XmlPolicy $appLockerXmlPath -ErrorAction SilentlyContinue
  Write-LabLog "Da ap dung AppLocker Policy thanh cong."
}

# 5b. Bo sung Software Restriction Policies (SRP) du phong (PolicyScope=1: chi ap dung cho Standard User, bo qua Administrators/SYSTEM)
$srpRoot = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers"
New-Item -Path $srpRoot -Force | Out-Null
Set-ItemProperty -Path $srpRoot -Name "DefaultLevel" -Value 0 -Type DWord
Set-ItemProperty -Path $srpRoot -Name "PolicyScope" -Value 1 -Type DWord
Set-ItemProperty -Path $srpRoot -Name "AuthenticodeEnabled" -Value 0 -Type DWord
Set-ItemProperty -Path $srpRoot -Name "TransparentEnabled" -Value 1 -Type DWord
Set-ItemProperty -Path $srpRoot -Name "ExecutableTypes" -Value @(
  "EXE", "BAT", "CMD", "PS1", "MSI", "MSP", "MST", "COM", "SCR", "PIF", "VBS", "JS", "HTA"
) -Type MultiString

# Danh sach duong dan duoc phep (Unrestricted = 262144)
$srpAllowPaths = @{
  "{10000001-2026-4000-8000-000000000001}" = "C:\Windows"
  "{10000001-2026-4000-8000-000000000002}" = "C:\Program Files"
  "{10000001-2026-4000-8000-000000000003}" = "C:\Program Files (x86)"
}
foreach ($guid in $srpAllowPaths.Keys) {
  $pKey = "$srpRoot\262144\Paths\$guid"
  New-Item -Path $pKey -Force | Out-Null
  Set-ItemProperty -Path $pKey -Name "ItemData" -Value $srpAllowPaths[$guid] -Type ExpandString
  Set-ItemProperty -Path $pKey -Name "SaferFlags" -Value 0 -Type DWord
  Set-ItemProperty -Path $pKey -Name "Description" -Value "LabManager Allow System Path" -Type String
}

# Danh sach duong dan cam tuyet doi (Disallowed = 0)
$srpDenyPaths = @{
  "{20000001-2026-4000-8000-000000000001}" = "%LOCALAPPDATA%\*"
  "{20000001-2026-4000-8000-000000000002}" = "%APPDATA%\*"
  "{20000001-2026-4000-8000-000000000003}" = "%USERPROFILE%\Downloads\*"
  "{20000001-2026-4000-8000-000000000004}" = "%USERPROFILE%\Desktop\*"
  "{20000001-2026-4000-8000-000000000005}" = "E:\*"
  "{20000001-2026-4000-8000-000000000006}" = "F:\*"
  "{20000001-2026-4000-8000-000000000007}" = "G:\*"
  "{20000001-2026-4000-8000-000000000008}" = "H:\*"
}
foreach ($guid in $srpDenyPaths.Keys) {
  $pKey = "$srpRoot\0\Paths\$guid"
  New-Item -Path $pKey -Force | Out-Null
  Set-ItemProperty -Path $pKey -Name "ItemData" -Value $srpDenyPaths[$guid] -Type ExpandString
  Set-ItemProperty -Path $pKey -Name "SaferFlags" -Value 0 -Type DWord
  Set-ItemProperty -Path $pKey -Name "Description" -Value "LabManager Deny User/USB Executables" -Type String
}

# 6. Khoa cung Wi-Fi duy nhat theo SSID cau hinh (neu co nhap) & an bieu tuong mang tren taskbar doi voi HocSinh
if (-not [string]::IsNullOrWhiteSpace($WifiSsid)) {
  Write-LabLog "Thiet lap khoa cung Wi-Fi duy nhat SSID '$WifiSsid'..."
  netsh wlan add filter permission=allow ssid="$WifiSsid" networktype=infrastructure | Out-Null
  netsh wlan add filter permission=denyall networktype=infrastructure | Out-Null
  netsh wlan set profileparameter name="$WifiSsid" connectionmode=auto | Out-Null
} else {
  Write-LabLog "Bo qua khoa Wi-Fi vi SSID de trong (che do cap LAN / khong khoa Wi-Fi)."
  netsh wlan delete filter permission=denyall networktype=infrastructure | Out-Null
}

# Chan sideload MSIX/AppX dev mode (tranh cai livewallpaper/cursor ngoai le)
$appxPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Appx"
New-Item -Path $appxPol -Force | Out-Null
Set-ItemProperty -Path $appxPol -Name "AllowDevelopmentWithoutDevLicense" -Value 0 -Type DWord

# Ap dung chinh sach khoa chat rieng cho tai khoan HocSinh (khong anh huong admin):
# an icon mang (neu khoa Wi-Fi), tat PrtSc/Snipping Tool, chan Microsoft Store, khoa Wallpaper/Cursor/Themes
function Apply-HocSinhHivePolicies {
  param([string]$RootKey, [bool]$HideNet)
  $expPol = "$RootKey\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
  $sysPol = "$RootKey\Software\Microsoft\Windows\CurrentVersion\Policies\System"
  $adPol  = "$RootKey\Software\Microsoft\Windows\CurrentVersion\Policies\ActiveDesktop"
  $disPol = "$expPol\DisallowRun"
  $kbPol  = "$RootKey\Control Panel\Keyboard"
  $tabPol = "$RootKey\Software\Policies\Microsoft\TabletPC"
  $stPol  = "$RootKey\Software\Policies\Microsoft\WindowsStore"
  $perPol = "$RootKey\Software\Policies\Microsoft\Windows\Personalization"

  @($expPol, $sysPol, $adPol, $disPol, $kbPol, $tabPol, $stPol, $perPol) | ForEach-Object {
    New-Item -Path $_ -Force | Out-Null
  }

  if ($HideNet) {
    Set-ItemProperty -Path $expPol -Name "HideSCAHealth" -Value 1 -Type DWord
    Set-ItemProperty -Path $expPol -Name "HideSCANetwork" -Value 1 -Type DWord
    Set-ItemProperty -Path $expPol -Name "NoNetworkConnections" -Value 1 -Type DWord
  }

  Set-ItemProperty -Path $adPol  -Name "NoChangingWallPaper" -Value 1 -Type DWord
  Set-ItemProperty -Path $sysPol -Name "NoDispBackgroundPage" -Value 1 -Type DWord
  Set-ItemProperty -Path $sysPol -Name "NoDispAppearancePage" -Value 1 -Type DWord
  Set-ItemProperty -Path $sysPol -Name "NoDispScrSavPage" -Value 1 -Type DWord
  Set-ItemProperty -Path $expPol -Name "NoThemesTab" -Value 1 -Type DWord
  Set-ItemProperty -Path $expPol -Name "NoChangingMousePointers" -Value 1 -Type DWord
  Set-ItemProperty -Path $expPol -Name "SettingsPageVisibility" -Value "hide:personalization;personalization-background;personalization-colors;personalization-themes;personalization-lockscreen;easeofaccess-mousepointer;mouse" -Type String
  Set-ItemProperty -Path $perPol -Name "NoChangingLockScreen" -Value 1 -Type DWord

  Set-ItemProperty -Path $kbPol  -Name "PrintScreenKeyForSnippingEnabled" -Value 0 -Type DWord
  Set-ItemProperty -Path $tabPol -Name "DisableSnippingTool" -Value 1 -Type DWord
  Set-ItemProperty -Path $stPol  -Name "RemoveWindowsStore" -Value 1 -Type DWord
  Set-ItemProperty -Path $stPol  -Name "DisableStoreApps" -Value 1 -Type DWord

  Set-ItemProperty -Path $expPol -Name "DisallowRun" -Value 1 -Type DWord
  Set-ItemProperty -Path $disPol -Name "1" -Value "SnippingTool.exe" -Type String
  Set-ItemProperty -Path $disPol -Name "2" -Value "ScreenClippingHost.exe" -Type String
  Set-ItemProperty -Path $disPol -Name "3" -Value "ScreenSketch.exe" -Type String
  Set-ItemProperty -Path $disPol -Name "4" -Value "WinStore.App.exe" -Type String
  Set-ItemProperty -Path $disPol -Name "5" -Value "Microsoft.StorePurchaseApp.exe" -Type String
}

$hideNetForHs = -not [string]::IsNullOrWhiteSpace($WifiSsid)
if (-not [string]::IsNullOrWhiteSpace($hsSid)) {
  $hsLoadedKey = "Registry::HKEY_USERS\$hsSid"
  if (Test-Path $hsLoadedKey) {
    Apply-HocSinhHivePolicies -RootKey $hsLoadedKey -HideNet $hideNetForHs
  } elseif (Test-Path "C:\Users\HocSinh\NTUSER.DAT") {
    reg.exe load "HKU\LabManagerHocSinhTemp" "C:\Users\HocSinh\NTUSER.DAT" | Out-Null
    Apply-HocSinhHivePolicies -RootKey "Registry::HKEY_USERS\LabManagerHocSinhTemp" -HideNet $hideNetForHs
    [gc]::Collect()
    Start-Sleep -Milliseconds 300
    reg.exe unload "HKU\LabManagerHocSinhTemp" | Out-Null
  }

  # Go bo Microsoft Store & cac app Wallpaper/Cursor da cai rieng cho tai khoan HocSinh (hieu luc ca tren Windows 11 Home/Pro)
  Write-LabLog "Go bo Microsoft Store & app Wallpaper/Cursor khoi tai khoan HocSinh..."
  Get-AppxPackage -AllUsers *WindowsStore* | ForEach-Object {
    Remove-AppxPackage -Package $_.PackageFullName -User $hsSid -ErrorAction SilentlyContinue
  }
  Get-AppxPackage -AllUsers *StorePurchaseApp* | ForEach-Object {
    Remove-AppxPackage -Package $_.PackageFullName -User $hsSid -ErrorAction SilentlyContinue
  }
  Get-AppxPackage -AllUsers | Where-Object {
    $_.Name -match "Wallpaper|Lively|Cursor" -and $_.Name -notmatch "^Microsoft\.(Windows|UI)"
  } | ForEach-Object {
    Write-LabLog "Go bo app rac khoi HocSinh: $($_.Name)"
    Remove-AppxPackage -Package $_.PackageFullName -User $hsSid -ErrorAction SilentlyContinue
  }
}

# 7. Tao thu muc luu bai thuc hanh chung (uu tien o D:, du phong o C:) va cap quyen ghi cho Users
$workDir = if (Test-Path "D:\") { "D:\BaiTapTinHoc" } else { "C:\BaiTapTinHoc" }
New-Item -Path $workDir -ItemType Directory -Force | Out-Null
icacls $workDir /grant "Users:(OI)(CI)M" /T | Out-Null

# 8. Tat Windows Fast Startup (chong loi Cold Boot), khoa Windows Recovery & tat tiet kiem dien Wi-Fi
$powerKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power"
if (Test-Path $powerKey) {
  Set-ItemProperty -Path $powerKey -Name "HiberbootEnabled" -Value 0 -Type DWord
}
reagentc /disable | Out-Null
powercfg /setacvalueindex SCHEME_CURRENT 19cbb8fa-5279-450e-9fac-8a3d5fedd0c1 12bbebe6-58d6-4636-95bb-3217ef867c1a 0 | Out-Null
powercfg /setactive SCHEME_CURRENT | Out-Null

# 9. Kiem tra moi truong Python: canh bao neu cai per-user trong %LOCALAPPDATA%\Programs\Python
$perUserPythonPaths = @()
if (Test-Path "$env:LOCALAPPDATA\Programs\Python") {
  $perUserPythonPaths += "$env:LOCALAPPDATA\Programs\Python"
}
Get-ChildItem -Path "C:\Users" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
  $candidate = Join-Path $_.FullName "AppData\Local\Programs\Python"
  if ((Test-Path $candidate) -and ($perUserPythonPaths -notcontains $candidate)) {
    $perUserPythonPaths += $candidate
  }
}

$systemPythonPaths = @()
$systemPythonPaths += Get-ChildItem -Path "C:\Program Files" -Directory -Filter "Python*" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName
$systemPythonPaths += Get-ChildItem -Path "C:\Program Files (x86)" -Directory -Filter "Python*" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName

if ($perUserPythonPaths.Count -gt 0) {
  $pathsJoined = $perUserPythonPaths -join "; "
  Write-LabLog "CANH BAO MOI TRUONG PYTHON: Phat hien Python dang cai dat theo tung user (per-user) tai: $pathsJoined (khong nam trong C:\Program Files\)." -IsWarning
  Write-LabLog "HUONG DAN KHAC PHUC: Hoc sinh co the xoa nham va AppLocker/SRP se chan chay Python trong LocalAppData. Hay go ban Python hien tai va cai lai o che do 'Customize installation' -> tich chon 'Install Python for all users' (thu muc dich C:\Program Files\Python3xx)." -IsWarning
} elseif ($systemPythonPaths.Count -eq 0) {
  Write-LabLog "Luu y: Chua thay Python cai dat he thong trong C:\Program Files\. Khi cai Python cho phong may, hay chon 'Install for all users' de chong hoc sinh xoa nham." -IsWarning
} else {
  Write-LabLog "Kiem tra Python OK: Da cai dat cho moi nguoi dung tai $($systemPythonPaths -join '; ')."
}

# 10. Tuy chon: Dat lich xoa sach profile cu cua 'admin' o lan khoi dong tiep theo (khi da tu dong vao HocSinh)
if ($ResetAdminProfile -and $adminAccount) {
  $resetScriptPath = "C:\ProgramData\LabManager_ResetAdmin.ps1"
  $resetLines = @(
    'Start-Sleep -Seconds 5',
    'Get-CimInstance -ClassName Win32_UserProfile | Where-Object { $_.LocalPath -like "*\admin" } | Remove-CimInstance -ErrorAction SilentlyContinue',
    'Remove-Item "C:\ProgramData\LabManager_ResetAdmin.ps1" -Force -ErrorAction SilentlyContinue'
  )
  Set-Content -Path $resetScriptPath -Value $resetLines -Encoding UTF8
  New-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" -Name "ResetAdminProfileOnce" -Value "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$resetScriptPath`"" -PropertyType String -Force | Out-Null
}

Write-LabLog "=== Hoan tat cau hinh may Hoc Sinh LabManager-CGen v1.5.0 ==="
