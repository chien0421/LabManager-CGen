# LabManager (C++17 Native Architecture)

Hệ thống quản lý phòng thực hành Tin học 36 máy trên Windows 11, biên dịch 100% mã máy C++17 độc lập (`/MT`).

## Cấu trúc thư mục
- `common/`: Thư viện dùng chung (giao thức WebSocket/JSON, dò IP qua UDP 8888, Registry `HKLM` & SHA256).
- `service/`: `lab_service.exe` chạy ngầm quyền `SYSTEM` (giám sát & hồi sinh `lab_agent.exe` sau 1s, cưỡng chế Proxy PAC + Chrome/Edge Policy, cập nhật OTA).
- `agent/`: `lab_agent.exe` chạy trong phiên tài khoản `HocSinh` (khóa toàn màn hình + Low-Level Keyboard Hook, chiếu màn hình 60FPS có trỏ chuột, chiếu bài làm HS mẫu, nhận thông báo).
- `server/`: `lab_server.exe` + giao diện web (`web/index.html`, `web/sodo.html`).
- `installer/`: Kịch bản Inno Setup (`LabManager.iss`) đóng gói thành 1 file `LabManager_Setup.exe` duy nhất và script chuẩn hóa user `HocSinh`.

# LabManager-CGen — Hệ thống Quản lý Phòng Máy C++17

Hệ thống giám sát, điều khiển phòng máy thực hành 36 máy tính chạy thuần **C++17 (Win32 API / Winsock2 / WinHTTP)** — nhẹ, khởi động cùng Windows dưới quyền `SYSTEM`, hoạt động độc lập qua mạng nội bộ (LAN/Wi-Fi) mà không cần Internet.

---

## 1. Tải về & Cài đặt nhanh

Chỉ cần tải **1 tệp cài đặt duy nhất** tại mục [Releases](https://github.com/chien0421/LabManager-CGen/releases/latest):
* Link tải trực tiếp: `https://github.com/chien0421/LabManager-CGen/releases/latest/download/LabManager_Setup.exe`

### Trên Máy Giáo viên (Server)
1. Chuột phải `LabManager_Setup.exe` $\rightarrow$ **Run as administrator**.
2. Chọn cấu hình: **May Giao Vien (Server Dieu Khien + Giao Dien Web)**.
3. Cài đặt xong, mở trình duyệt tại `http://localhost:8000` (hoặc bấm biểu tượng **Mo Bang Dieu Khien Lop Hoc** trên Desktop).

### Trên 36 Máy Học sinh (Client)
1. Chuột phải `LabManager_Setup.exe` $\rightarrow$ **Run as administrator** (nhập mật khẩu `admin`).
2. Chọn cấu hình: **May Hoc Sinh (Client Service + Agent)**.
3. Giữ nguyên dấu chọn ở mục **Tự động tạo tài khoản Standard User `HocSinh` & đặt mật khẩu `admin`**.
4. Nhập đúng **Số thứ tự máy (`1` – `36`)** $\rightarrow$ bấm **Install** $\rightarrow$ khởi động lại máy.
   *(Bộ cài sẽ tự động dọn sạch bản Python cũ, gỡ khóa Proxy mạng cũ, tạo tài khoản chuẩn `HocSinh` tự đăng nhập và cài đặt dịch vụ chạy ngầm).*

---

## 2. Xử lý sự cố khi mất Wi-Fi / mất Internet

Hệ thống vận hành hoàn toàn qua mạng cục bộ (LAN / Wi-Fi nội bộ). Khi phòng máy mất Internet:

### A. Triển khai bộ cài qua mạng nội bộ (không cần USB, không cần Internet)
1. **Trên Máy Giáo viên**, mở PowerShell (Admin) tại thư mục chứa `LabManager_Setup.exe` và chia sẻ tạm:
   ```powershell
   New-SmbShare -Name "LabShare" -Path "D:\LabManager-CGen\installer\Output" -ReadAccess "Everyone"