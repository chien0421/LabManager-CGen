param(
  [string]$AdminPassword = "Admin@Lab2026"
)

$ErrorActionPreference = 'SilentlyContinue'

# 0. Dọn sạch bản LabManager Python cũ (Service, Task Scheduler, tiến trình chạy ngầm và thư mục cũ)
sc.exe stop LabManagerService | Out-Null
sc.exe delete LabManagerService | Out-Null
sc.exe stop LabManagerAgent | Out-Null
sc.exe delete LabManagerAgent | Out-Null
schtasks /delete /tn "LabManager*" /f | Out-Null

Get-Process python, pythonw -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-Item -Path "C:\LabManager", "C:\Program Files\LabManager" -Recurse -Force -ErrorAction SilentlyContinue

# 1. Đặt mật khẩu mạnh cho tài khoản admin hiện tại
$secAdminPass = ConvertTo-SecureString $AdminPassword -AsPlainText -Force
Set-LocalUser -Name "admin" -Password $secAdminPass -PasswordNeverExpires $true

# 2. Xóa các tài khoản lạ do học sinh tự tạo (giữ lại tài khoản hệ thống, admin và HocSinh)
$keepUsers = @("Administrator", "DefaultAccount", "Guest", "WDAGUtilityAccount", "admin", "HocSinh")
Get-LocalUser | Where-Object { $keepUsers -notcontains $_.Name } | ForEach-Object {
  Remove-LocalUser -Name $_.Name
}

# 3. Tạo tài khoản Standard User "HocSinh" (không mật khẩu)
$studentUser = Get-LocalUser -Name "HocSinh"
if (-not $studentUser) {
  $emptyPass = ConvertTo-SecureString "" -AsPlainText -Force
  New-LocalUser -Name "HocSinh" -Password $emptyPass -FullName "Hoc Sinh Thuc Hanh" -PasswordNeverExpires $true -UserMayNotChangePassword $true
}
Add-LocalGroupMember -Group "Users" -Member "HocSinh"
Remove-LocalGroupMember -Group "Administrators" -Member "HocSinh"

# 4. Cấu hình tự động đăng nhập (AutoLogon) thẳng vào user HocSinh khi bật máy
$winlogon = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
Set-ItemProperty -Path $winlogon -Name "AutoAdminLogon" -Value "1"
Set-ItemProperty -Path $winlogon -Name "DefaultUserName" -Value "HocSinh"
Set-ItemProperty -Path $winlogon -Name "DefaultPassword" -Value ""
Set-ItemProperty -Path $winlogon -Name "DefaultDomainName" -Value $env:COMPUTERNAME

# 5. Khóa cửa sau Windows Recovery (chặn Shift+Restart mở CMD tạo user ẩn) & tắt tiết kiệm điện Wi-Fi
reagentc /disable | Out-Null
powercfg /setacvalueindex SCHEME_CURRENT 19cbb8fa-5279-450e-9fac-8a3d5fedd0c1 12bbebe6-58d6-4636-95bb-3217ef867c1a 0 | Out-Null
powercfg /setactive SCHEME_CURRENT | Out-Null