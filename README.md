# LabManager-CGen — Hệ thống Quản lý Phòng Máy Thực Hành

## Hướng dẫn cài đặt máy học sinh (3 bước bấm chuột — không cần gõ lệnh)

### Bước 1: Cài đặt phần mềm `LabManager_Setup.exe`
1. Bật máy học sinh, chọn tài khoản **`admin`** (góc dưới bên trái màn hình) và đăng nhập.
2. Tải tệp cài đặt mới nhất tại: **[Tải LabManager_Setup.exe](https://github.com/chien0421/LabManager-CGen/releases/latest/download/LabManager_Setup.exe)** *(hoặc lấy từ thư mục công cụ của trường / USB)*.
3. Bấm chuột phải vào tệp **`LabManager_Setup.exe`** -> chọn **Run as administrator** (nếu hiện bảng xanh của Windows, bấm **More info** -> **Run anyway**).
4. Chọn cấu hình **May Hoc Sinh (Client Service + Agent)** -> giữ nguyên dấu tích tạo tài khoản `HocSinh` -> nhập **Số thứ tự máy** (`1` – `36`) -> bấm **Next** -> **Install** -> **Finish (Restart)**.

### Bước 2: Khôi phục mặc định tài khoản `admin` (Tự động)
* Ngay khi máy khởi động lại sau Bước 1, hệ thống **tự động vào tài khoản `Hoc Sinh Thuc Hanh`** và **âm thầm xóa sạch toàn bộ dữ liệu rác, game, phần mềm cũ của tài khoản `admin`**.
* Giáo viên chờ khoảng **15 giây** sau khi màn hình chính hiện lên -> bấm **Start** -> bấm biểu tượng tài khoản -> **Sign out** để quay về màn hình đăng nhập.

### Bước 3: Cài các phần mềm phục vụ môn học
1. Ở góc dưới bên trái màn hình đăng nhập, chọn lại tài khoản **`admin`** và đăng nhập (lúc này tài khoản `admin` đã sạch 100% như mới cài Windows).
2. Mở thư mục chứa bộ cài công cụ học tập của trường, tải và chạy lần lượt các bộ cài (**Inkscape, Python, Thonny...**):
   * **Inkscape:** Bấm đúp chạy bình thường (Next -> Install).
   * **Python:** Tích chọn **`Add python.exe to PATH`** -> bấm **Customize installation** -> tích **`Install Python for all users`** -> **Install**.
   * **Thonny:** Chọn **Install for all users** -> **Next** -> **Install**.
3. Cài xong thì khởi động lại máy: Windows sẽ tự động vào thẳng tài khoản **`Hoc Sinh Thuc Hanh`** với đầy đủ phần mềm học tập và kết nối sẵn với Máy Giáo viên.

---

## Xử lý sự cố khẩn cấp (Nếu máy cũ bị khóa mạng / không tải được file)
Mở **Administrator: Command Prompt** trên máy học sinh và chạy lệnh sau để gỡ sạch khóa mạng cũ:
```bat
sc.exe stop LabManagerService & sc.exe delete LabManagerService & taskkill /F /IM lab_service.exe /T & taskkill /F /IM lab_agent.exe /T
reg delete "HKLM\SOFTWARE\Policies\Google\Chrome" /f & reg delete "HKLM\SOFTWARE\Policies\Microsoft\Edge" /f
reg delete "HKLM\SOFTWARE\WOW6432Node\Policies\Google\Chrome" /f & reg delete "HKLM\SOFTWARE\WOW6432Node\Policies\Microsoft\Edge" /f
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings" /v AutoConfigURL /f & reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" /v AutoConfigURL /f
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable /t REG_DWORD /d 0 /f & reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable /t REG_DWORD /d 0 /f
reg delete "HKLM\SYSTEM\CurrentControlSet\Services\iphlpsvc\Parameters\ProxyMgr" /f
```
