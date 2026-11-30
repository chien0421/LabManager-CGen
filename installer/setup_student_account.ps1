param(
  [string]$AdminPassword = "Admin@Lab2026"
)

$ErrorActionPreference = 'SilentlyContinue'

# 0. Don sach ban LabManager Python cu (Service, Task Scheduler, tien trinh chay ngam va thu muc cu)
sc.exe stop LabManagerService | Out-Null
sc.exe delete LabManagerService | Out-Null
sc.exe stop LabManagerAgent | Out-Null
sc.exe delete LabManagerAgent | Out-Null
schtasks /delete /tn "LabManager*" /f | Out-Null

Get-Process python, pythonw -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-Item -Path "C:\LabManager", "C:\Program Files\LabManager" -Recurse -Force -ErrorAction SilentlyContinue

# 1. Cho phep mat khau rong va dat mat khau manh cho tai khoan admin hien tai
net accounts /minpwlen:0 | Out-Null
net user admin "$AdminPassword" /expires:never | Out-Null

# 2. Xoa cac tai khoan la do hoc sinh tu tao (giu lai tai khoan he thong, admin va HocSinh)
$keepUsers = @("Administrator", "DefaultAccount", "Guest", "WDAGUtilityAccount", "admin", "HocSinh")
Get-LocalUser | Where-Object { $keepUsers -notcontains $_.Name } | ForEach-Object {
  net user "$($_.Name)" /delete | Out-Null
}

# 3. Tao tai khoan Standard User "HocSinh" (khong mat khau) bang net user
net user HocSinh "" /add /fullname:"Hoc Sinh Thuc Hanh" /expires:never /passwordchg:no | Out-Null
net user HocSinh "" /expires:never /passwordchg:no | Out-Null
net localgroup Users HocSinh /add | Out-Null
net localgroup Administrators HocSinh /delete | Out-Null

# 4. Cau hinh tu dong dang nhap (AutoLogon) thang vao user HocSinh khi bat may
$winlogon = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
Set-ItemProperty -Path $winlogon -Name "AutoAdminLogon" -Value "1"
Set-ItemProperty -Path $winlogon -Name "DefaultUserName" -Value "HocSinh"
Set-ItemProperty -Path $winlogon -Name "DefaultPassword" -Value ""
Set-ItemProperty -Path $winlogon -Name "DefaultDomainName" -Value $env:COMPUTERNAME

# 5. Khoa cua sau Windows Recovery & tat tiet kiem dien Wi-Fi
reagentc /disable | Out-Null
powercfg /setacvalueindex SCHEME_CURRENT 19cbb8fa-5279-450e-9fac-8a3d5fedd0c1 12bbebe6-58d6-4636-95bb-3217ef867c1a 0 | Out-Null
powercfg /setactive SCHEME_CURRENT | Out-Null