# LabManager-CGen — Hệ thống Quản lý Phòng Máy Thực Hành (v1.1.0)

Hệ thống giám sát, điều khiển phòng máy thực hành (hỗ trợ tối đa **64 máy**) viết thuần **C++17 Native** (`/MT`, Win32 API / Winsock2 / WinHTTP / GDI+):
- Tự động dò máy Giáo viên qua UDP Broadcast (hỗ trợ đa card mạng LAN/Wi-Fi).
- Hỗ trợ nhiều phòng máy dùng chung mạng trường học thông qua **Mã phòng (`LabCode`)**.
- Khóa/mở Internet tức thì qua **Local PAC Server** tích hợp trong Service `SYSTEM` + tùy chỉnh danh sách website cho phép (`Canvas`, `Azota`, `OLM`, `Google Classroom`, `Scratch`...) ngay trên giao diện web.
- Trình chiếu màn hình GV/HS mẫu giữ nguyên tỷ lệ khung hình, hỗ trợ màn hình Windows 11 High-DPI, tiết kiệm băng thông khi máy nhàn rỗi.

---

## Hướng dẫn cài đặt

### A. Trên Máy Giáo viên (Server)
1. Chuột phải vào `LabManager_Setup.exe` -> **Run as administrator**.
2. Chọn cấu hình: **May Giao Vien (Server Dieu Khien + Giao Dien Web)**.
3. Cài đặt xong, mở trình duyệt tại `http://localhost:8000` (hoặc lối tắt **Mo Bang Dieu Khien Lop Hoc** trên Desktop).
4. Bấm **⚙ Cài đặt phòng & Net** trên thanh bên để đặt **Tên phòng**, **Mã phòng** *(nếu trường có nhiều phòng dùng chung mạng)* và **Danh sách tên miền cho phép khi khóa Net**.
   *(Dữ liệu sơ đồ lớp, điểm thi đua và cấu hình được lưu bền vững tại `C:\ProgramData\LabManager-CGen`).*

### B. Trên Máy Học sinh (3 bước — dùng được cho cả phòng máy của bạn và các phòng máy khác)

#### Bước 1: Cài đặt `LabManager_Setup.exe`
1. Đăng nhập tài khoản quản trị (ví dụ `admin`) trên máy học sinh.
2. Chuột phải **`LabManager_Setup.exe`** -> **Run as administrator** (nếu hiện SmartScreen, bấm **More info** -> **Run anyway**).
3. Chọn cấu hình **May Hoc Sinh (Client Service + Agent)**:
   - Giữ dấu tích **Tu dong tao tai khoan Standard User 'HocSinh' & tu dong dang nhap**.
   - Nếu muốn xóa sạch dữ liệu rác cũ của user `admin` sau khi khởi động lại, tích thêm mục **Xoa sach du lieu cu (reset profile) cua user 'admin' khi khoi dong lai**.
   - Nhập **Số thứ tự máy** (`1` – `64`).
   - Nhập **IP/tên máy Giáo viên dự phòng** (hệ thống ưu tiên tự dò LAN tự động).
   - Nhập **Mã phòng / Token** *(để trống nếu trường chỉ có 1 phòng máy; nhập khớp với Máy Giáo viên nếu trường có nhiều phòng chung mạng)*.
4. Bấm **Next** -> **Install** -> **Restart** lại máy.

#### Bước 2: Kiểm tra sau khi khởi động lại
* Máy tự động đăng nhập vào tài khoản chuẩn **`Hoc Sinh Thuc Hanh` (`HocSinh`)** và kết nối với Máy Giáo viên.
* Nếu ở Bước 1 có tích tùy chọn reset profile `admin`, chờ khoảng **15 giây** sau khi vào màn hình chính để hệ thống dọn xong profile cũ của `admin`.

#### Bước 3: Cài phần mềm học tập cho toàn máy (`All Users`)
Đăng nhập lại tài khoản quản trị (`admin`), cài các bộ môn học ở chế độ **Install for all users** (hoặc dùng `winget --scope machine`):
* **Inkscape**, **Python** (tích `Add python.exe to PATH` + `Install Python for all users`), **Thonny** (`Install for all users`).
* Khởi động lại máy để tự động vào lại **`HocSinh`**.

---

## Biên dịch & Đóng gói lại (Dành cho quản trị viên)
Mở PowerShell tại `D:\LabManager-CGen` và chạy:
```powershell
powershell -ExecutionPolicy Bypass -File .\build_release.ps1
```
Tệp cài đặt mới sẽ được tạo tại `installer\Output\LabManager_Setup.exe` và tệp cập nhật OTA tại `installer\Output\lab_agent.exe`.

---

## Xử lý sự cố khẩn cấp (Nếu máy cũ bị khóa mạng / còn tàn dư bản cũ)
Mở **Administrator: Command Prompt** trên máy học sinh và chạy:
```bat
sc.exe stop LabManagerService & sc.exe delete LabManagerService & taskkill /F /IM lab_service.exe /T & taskkill /F /IM lab_agent.exe /T
reg delete "HKLM\SOFTWARE\Policies\Google\Chrome" /f & reg delete "HKLM\SOFTWARE\Policies\Microsoft\Edge" /f
reg delete "HKLM\SOFTWARE\WOW6432Node\Policies\Google\Chrome" /f & reg delete "HKLM\SOFTWARE\WOW6432Node\Policies\Microsoft\Edge" /f
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings" /v AutoConfigURL /f & reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" /v AutoConfigURL /f
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable /t REG_DWORD /d 0 /f & reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable /t REG_DWORD /d 0 /f
reg delete "HKLM\SYSTEM\CurrentControlSet\Services\iphlpsvc\Parameters\ProxyMgr" /f
```
