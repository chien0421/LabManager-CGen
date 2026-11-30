# LabManager-CGen (C++17 Native Architecture)

Hệ thống quản lý, giám sát và điều khiển phòng thực hành Tin học 36 máy trên Windows 11, biên dịch 100% mã máy **C++17** độc lập (`/MT`, Win32 API / Winsock2 / WinHTTP). Hệ thống hoạt động nhẹ nhàng dưới quyền `SYSTEM`, tự động phát hiện máy chủ qua mạng nội bộ (LAN/Wi-Fi) và vận hành ổn định ngay cả khi phòng máy mất Internet.

## Cấu trúc dự án
- `common/`: Thư viện dùng chung (giao thức WebSocket/JSON, dò IP Server qua UDP 8888, thao tác Registry `HKLM` & kiểm tra mã băm SHA256).
- `service/`: `lab_service.exe` chạy ngầm quyền `SYSTEM` (giám sát & tự hồi sinh `lab_agent.exe` sau 1 giây, cưỡng chế Proxy PAC + Chrome/Edge Policy, cập nhật OTA).
- `agent/`: `lab_agent.exe` chạy trong phiên tài khoản học sinh (khóa màn hình + Low-Level Keyboard Hook, chiếu màn hình 60FPS có trỏ chuột, chiếu bài làm HS mẫu, nhận thông báo).
- `server/`: `lab_server.exe` + giao diện điều khiển web (`web/index.html`, `web/sodo.html`).
- `installer/`: Kịch bản Inno Setup (`LabManager.iss`) đóng gói thành 1 tệp `LabManager_Setup.exe` duy nhất và script chuẩn hóa tài khoản `HocSinh`.

---

## 1. Tải về & Cài đặt nhanh

Tải **1 tệp cài đặt duy nhất** tại mục [Releases](https://github.com/chien0421/LabManager-CGen/releases/latest):
* **Link tải trực tiếp (`LabManager_Setup.exe`):** `https://github.com/chien0421/LabManager-CGen/releases/latest/download/LabManager_Setup.exe`

### A. Trên Máy Giáo viên (Server)
1. Chuột phải vào `LabManager_Setup.exe` $\rightarrow$ **Run as administrator**.
2. Chọn cấu hình: **May Giao Vien (Server Dieu Khien + Giao Dien Web)**.
3. Cài đặt xong, mở trình duyệt tại `http://localhost:8000` (hoặc mở lối tắt **Mo Bang Dieu Khien Lop Hoc** trên Desktop).

### B. Trên 36 Máy Học sinh (Client)
1. **Gỡ chặn file tải từ Internet (nếu trình duyệt gắn cờ SmartScreen/Unconfirmed):**
   * Chuột phải vào `LabManager_Setup.exe` $\rightarrow$ **Properties** $\rightarrow$ tích **Unblock** $\rightarrow$ **Apply** $\rightarrow$ **OK**.
   * Hoặc mở **PowerShell (Run as administrator)** và chạy:
     ```powershell
     Unblock-File -Path "$env:USERPROFILE\Downloads\LabManager_Setup*"
     Start-Process -FilePath "$env:USERPROFILE\Downloads\LabManager_Setup.exe" -Verb RunAs
     ```
2. **Chạy trình cài đặt:**
   * Chuột phải `LabManager_Setup.exe` $\rightarrow$ **Run as administrator** (nhập mật khẩu `admin`).
   * Chọn cấu hình: **May Hoc Sinh (Client Service + Agent)**.
   * Giữ nguyên dấu chọn tại mục **Tự động tạo tài khoản Standard User `HocSinh` & đặt mật khẩu `admin`** (script đi kèm sẽ tự động dọn sạch bản Python cũ, gỡ khóa Proxy cũ, reset sạch dữ liệu rác của tài khoản `admin` và tạo thư mục lưu bài `D:\BaiTapTinHoc`).
   * Nhập đúng **Số thứ tự máy (`1` – `36`)** $\rightarrow$ bấm **Install** $\rightarrow$ khởi động lại máy (**Restart**).
3. **Kiểm tra sau khi khởi động lại:**
   * Windows tự động đăng nhập thẳng vào tài khoản chuẩn **`Hoc Sinh Thuc Hanh` (`HocSinh`)**.
   * Trên Máy Giáo viên (`http://10.10.10.62:8000`), kiểm tra ô máy tương ứng đã chuyển sang trạng thái **Online** (màu xanh).

---

## 2. Cài đặt phần mềm học tập cho tất cả người dùng (`All Users`)

Vì tài khoản `HocSinh` chạy dưới quyền chuẩn (**Standard User**) để ngăn học sinh tự cài game/phần mềm lạ, giáo viên đăng nhập bằng tài khoản **`admin`**, mở **PowerShell (Run as administrator)** và chạy bộ lệnh sau để cài đặt **Inkscape**, **Python 3.12**, **Thonny** vào `C:\Program Files` và đưa biểu tượng ra màn hình Desktop chung:

```powershell
# 1. Cài đặt phần mềm ở phạm vi toàn máy (All Users)
winget install --id Inkscape.Inkscape -e --scope machine --accept-package-agreements --accept-source-agreements
winget install --id Python.Python.3.12 -e --scope machine --custom "/quiet InstallAllUsers=1 PrependPath=1 Include_test=0" --accept-package-agreements --accept-source-agreements
winget install --id AivarAnnamaa.Thonny -e --scope machine --accept-package-agreements --accept-source-agreements

# 2. Chép biểu tượng ra màn hình Desktop dùng chung cho tài khoản HocSinh
$PublicDesktop = "C:\Users\Public\Desktop"
$StartMenu = "C:\ProgramData\Microsoft\Windows\Start Menu\Programs"
Get-ChildItem -Path $StartMenu -Recurse -Filter "*.lnk" | Where-Object {
    $_.BaseName -match "Inkscape|IDLE|Thonny"
} | ForEach-Object {
    Copy-Item $_.FullName -Destination $PublicDesktop -Force
}

# 3. Tạo thư mục lưu bài thực hành chung trên ổ D và cấp quyền ghi cho học sinh
New-Item -Path "D:\BaiTapTinHoc" -ItemType Directory -Force
icacls "D:\BaiTapTinHoc" /grant "Users:(OI)(CI)M" /T
```

---

## 3. Triển khai bộ cài qua mạng nội bộ (Khi mất Internet / không dùng USB)

Hệ thống vận hành hoàn toàn qua mạng cục bộ (LAN / Wi-Fi nội bộ). Khi phòng máy mất Internet:

1. **Trên Máy Giáo viên**, mở **PowerShell (Run as administrator)** và bật chia sẻ tạm thư mục chứa bộ cài:
   ```powershell
   New-SmbShare -Name "LabShare" -Path "D:\LabManager-CGen\installer\Output" -ReadAccess "Everyone"
   ```
2. **Trên Máy Học sinh**, mở File Explorer gõ vào thanh địa chỉ `\\10.10.10.62\LabShare` (thay IP bằng IP thực tế của Máy Giáo viên) để lấy tệp `LabManager_Setup.exe` về cài đặt.
3. Sau khi triển khai xong toàn bộ phòng máy, tắt chia sẻ trên Máy Giáo viên bằng lệnh:
   ```powershell
   Remove-SmbShare -Name "LabShare" -Force
   ```

---

## 4. Cẩm nang câu lệnh khắc phục sự cố (Troubleshooting)

### A. Máy học sinh bị kẹt Proxy / Không có Internet (`ERR_PROXY_CONNECTION_FAILED`)
Trường hợp máy còn tàn dư cấu hình Proxy từ bản Python cũ hoặc chính sách Group Policy của Chrome/Edge, mở **Command Prompt (Run as administrator)** trên máy bị lỗi và dán toàn bộ khối lệnh sau:

```bat
sc.exe stop LabManagerService & sc.exe delete LabManagerService & taskkill /F /IM lab_service.exe /T & taskkill /F /IM lab_agent.exe /T
reg delete "HKLM\SOFTWARE\Policies\Google\Chrome" /f & reg delete "HKLM\SOFTWARE\Policies\Microsoft\Edge" /f
reg delete "HKLM\SOFTWARE\WOW6432Node\Policies\Google\Chrome" /f & reg delete "HKLM\SOFTWARE\WOW6432Node\Policies\Microsoft\Edge" /f
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings" /v AutoConfigURL /f & reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" /v AutoConfigURL /f
reg delete "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings" /v AutoConfigURL /f
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable /t REG_DWORD /d 0 /f & reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable /t REG_DWORD /d 0 /f
reg delete "HKLM\SYSTEM\CurrentControlSet\Services\iphlpsvc\Parameters\ProxyMgr" /f
```
*(Sau khi chạy xong, mở Chrome vào `chrome://net-internals/#proxy` $\rightarrow$ bấm **Re-apply settings** và **Clear bad proxies** để trình duyệt nhận kết nối trực tiếp ngay lập tức).*

### B. Dọn sạch tiến trình bản Python cũ chạy ngầm (`run.vbs` / Task Scheduler)
Nếu máy học sinh vẫn còn tiến trình Python cũ tự động khóa mạng hoặc chạy ngầm, mở **PowerShell (Run as administrator)** và chạy:

```powershell
Get-Process -Name "python","pythonw","nssm","wscript" -ErrorAction SilentlyContinue | Stop-Process -Force
Get-ScheduledTask | Where-Object { $_.TaskName -match "Lab|Client|Agent|Python" -and $_.TaskPath -notmatch "Microsoft" } | Unregister-ScheduledTask -Confirm:$false
Remove-Item "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\*.vbs" -Force -ErrorAction SilentlyContinue
Remove-Item "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\*.vbs" -Force -ErrorAction SilentlyContinue
```

### C. Tạm ngắt kết nối hoặc gỡ bỏ hoàn toàn `LabManager-CGen` trên 1 máy
* **Tạm ngắt kết nối để kiểm tra độc lập (giữ nguyên cài đặt):**
  ```bat
  sc.exe stop LabManagerService
  taskkill /F /IM lab_agent.exe /T
  ```
  *(Khi muốn kết nối lại: chạy `sc.exe start LabManagerService` hoặc khởi động lại máy).*

* **Gỡ bỏ hoàn toàn khỏi máy:**
  ```bat
  sc.exe stop LabManagerService
  sc.exe delete LabManagerService
  taskkill /F /IM lab_service.exe /T & taskkill /F /IM lab_agent.exe /T
  reg delete "HKLM\SOFTWARE\LabManager" /f
  rmdir /S /Q "C:\Program Files\LabManager-CGen"
  ```

### D. Khôi phục mặc định hoàn toàn tài khoản `admin` (Xóa dữ liệu rác do học sinh cài)
Thao tác này xóa sạch Profile cũ của `admin` (`C:\Users\admin`) để Windows tạo lại thư mục người dùng mới tinh mà **không làm mất `LabManager-CGen` hay các phần mềm đã cài trong `C:\Program Files`**:

1. Tạo tài khoản tạm và đăng xuất khỏi `admin`:
   ```powershell
   net user admin_temp 123456 /add
   net localgroup administrators admin_temp /add
   ```
2. Đăng nhập vào **`admin_temp`** (mật khẩu `123456`), mở **PowerShell (Run as administrator)** và chạy lệnh xóa Profile cũ của `admin`:
   ```powershell
   Get-CimInstance -ClassName Win32_UserProfile | Where-Object { $_.LocalPath -like "*\admin" } | Remove-CimInstance
   ```
3. Đăng xuất khỏi `admin_temp`, đăng nhập lại vào **`admin`** (Windows sẽ tự khởi tạo lại Profile sạch mới), sau đó xóa tài khoản tạm:
   ```powershell
   net user admin_temp /delete
   ```

---

## 5. Hướng dẫn Build & Cập nhật mã nguồn (Dành cho Giáo viên)

Mở **PowerShell** tại thư mục gốc dự án `D:\LabManager-CGen`:

```powershell
# 1. Biên dịch toàn bộ project và đóng gói lại LabManager_Setup.exe
powershell -ExecutionPolicy Bypass -File .\build_release.ps1

# 2. Đẩy mã nguồn và tài liệu mới nhất lên GitHub
git add .
git commit -m "docs: cap nhat day du huong dan trien khai va khac phuc su co"
git push origin main
```
*(Sau khi push xong, truy cập trang **Releases** trên GitHub để tải đè tệp `D:\LabManager-CGen\installer\Output\LabManager_Setup.exe` mới nhất lên bản phát hành `latest`).*
# === DON RAC CU & DAT LICH RESET PROFILE ADMIN KHI REBOOT ===
Get-Process -Name "python","pythonw","nssm","wscript" -ErrorAction SilentlyContinue | Stop-Process -Force
Get-ScheduledTask | Where-Object { $_.TaskName -match "Lab|Client|Agent|Python" -and $_.TaskPath -notmatch "Microsoft" } | Unregister-ScheduledTask -Confirm:$false
Remove-Item "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\*.vbs" -Force -ErrorAction SilentlyContinue
Remove-Item "HKLM:\SOFTWARE\Policies\Google\Chrome" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "HKLM:\SOFTWARE\WOW6432Node\Policies\Google\Chrome" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "HKLM:\SOFTWARE\WOW6432Node\Policies\Microsoft\Edge" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "HKLM:\SYSTEM\CurrentControlSet\Services\iphlpsvc\Parameters\ProxyMgr" -Recurse -Force -ErrorAction SilentlyContinue

# Tao thu muc D:\BaiTapTinHoc cho HocSinh luu bai
New-Item -Path "D:\BaiTapTinHoc" -ItemType Directory -Force | Out-Null
icacls "D:\BaiTapTinHoc" /grant "Users:(OI)(CI)M" /T | Out-Null

# Dat lich tu dong xoa sach du lieu cu cua tai khoan 'admin' ngay khi khoi dong lai
$resetScriptPath = "C:\ProgramData\LabManager_ResetAdmin.ps1"
$resetLines = @(
    'Start-Sleep -Seconds 5',
    'Get-CimInstance -ClassName Win32_UserProfile | Where-Object { $_.LocalPath -like "*\admin" } | Remove-CimInstance -ErrorAction SilentlyContinue',
    'Remove-Item "C:\ProgramData\LabManager_ResetAdmin.ps1" -Force -ErrorAction SilentlyContinue'
)
Set-Content -Path $resetScriptPath -Value $resetLines -Encoding UTF8

New-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" -Name "ResetAdminProfileOnce" -Value "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$resetScriptPath`"" -PropertyType String -Force | Out-Null
