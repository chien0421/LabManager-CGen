param(
  [string]$AdminPassword = "Admin@Lab2026",
  [switch]$ResetAdminProfile
)

$ErrorActionPreference = 'SilentlyContinue'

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

# 1. Dat mat khau cho tai khoan 'admin' (neu ton tai tren may) ma khong xoa cac tai khoan quan tri khac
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

# 3. Cau hinh tu dong dang nhap (AutoLogon) thang vao user HocSinh khi bat may
$winlogon = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
Set-ItemProperty -Path $winlogon -Name "AutoAdminLogon" -Value "1"
Set-ItemProperty -Path $winlogon -Name "DefaultUserName" -Value "HocSinh"
Set-ItemProperty -Path $winlogon -Name "DefaultPassword" -Value ""
Set-ItemProperty -Path $winlogon -Name "DefaultDomainName" -Value $env:COMPUTERNAME

# 4. Tao thu muc luu bai thuc hanh chung (uu tien o D:, du phong o C:) va cap quyen ghi cho Users
$workDir = if (Test-Path "D:\") { "D:\BaiTapTinHoc" } else { "C:\BaiTapTinHoc" }
New-Item -Path $workDir -ItemType Directory -Force | Out-Null
icacls $workDir /grant "Users:(OI)(CI)M" /T | Out-Null

# 5. Khoa Windows Recovery & tat tiet kiem dien card mang/Wi-Fi
reagentc /disable | Out-Null
powercfg /setacvalueindex SCHEME_CURRENT 19cbb8fa-5279-450e-9fac-8a3d5fedd0c1 12bbebe6-58d6-4636-95bb-3217ef867c1a 0 | Out-Null
powercfg /setactive SCHEME_CURRENT | Out-Null

# 6. Tuy chon: Dat lich xoa sach profile cu cua 'admin' o lan khoi dong tiep theo (khi da tu dong vao HocSinh)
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
