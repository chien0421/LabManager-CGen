param(
  [string]$AdminPassword = "Admin@Lab2026"
)

$ErrorActionPreference = 'SilentlyContinue'

# 0. Don sach toan bo ban LabManager Python cu & go khoa Proxy (mo lai Internet)
@("LabManagerService", "LabManagerAgent", "LabManagerClient", "LabClient") | ForEach-Object {
  sc.exe stop $_ | Out-Null
  sc.exe delete $_ | Out-Null
}
schtasks /query /fo csv | ConvertFrom-Csv | Where-Object { $_.TaskName -match "LabManager|LabClient" } | ForEach-Object {
  schtasks /delete /tn $_.TaskName /f | Out-Null
}
Remove-Item "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\*LabManager*", "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\*LabManager*" -Force
Remove-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "LabManager*"

Get-CimInstance Win32_Process | Where-Object {
  ($_.Name -match "python|pythonw|nssm") -and ($_.CommandLine -match "lab|client|agent|manager")
} | ForEach-Object {
  Stop-Process -Id $_.ProcessId -Force
}

@("C:\LabManager", "C:\LabClient", "C:\Program Files\LabManager", "C:\Program Files (x86)\LabManager") | ForEach-Object {
  if (Test-Path $_) {
    takeown /F $_ /R /D Y | Out-Null
    icacls $_ /grant Administrators:F /T | Out-Null
    Remove-Item $_ -Recurse -Force
  }
}

@("HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings",
  "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings",
  "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings") | ForEach-Object {
  Remove-ItemProperty -Path $_ -Name "AutoConfigURL", "ProxyServer", "ProxyOverride"
  Set-ItemProperty -Path $_ -Name "ProxyEnable" -Value 0
}
netsh winhttp reset proxy | Out-Null

# 1. Cho phep mat khau rong va dat mat khau manh cho tai khoan admin hien tai
net accounts /minpwlen:0 | Out-Null
net user admin "$AdminPassword" /expires:never | Out-Null

# 2. Xoa cac tai khoan la do hoc sinh tu tao (giu lai tai khoan he thong, admin va HocSinh)
$keepUsers = @("Administrator", "DefaultAccount", "Guest", "WDAGUtilityAccount", "admin", "HocSinh")
Get-LocalUser | Where-Object { $keepUsers -notcontains $_.Name } | ForEach-Object {
  net user "$($_.Name)" /delete | Out-Null
}

# 3. Tao tai khoan Standard User "HocSinh" (khong mat khau)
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