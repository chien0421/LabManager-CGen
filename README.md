# LabManager (C++17 Native Architecture)

Hệ thống quản lý phòng thực hành Tin học 36 máy trên Windows 11, biên dịch 100% mã máy C++17 độc lập (`/MT`).

## Cấu trúc thư mục
- `common/`: Thư viện dùng chung (giao thức WebSocket/JSON, dò IP qua UDP 8888, Registry `HKLM` & SHA256).
- `service/`: `lab_service.exe` chạy ngầm quyền `SYSTEM` (giám sát & hồi sinh `lab_agent.exe` sau 1s, cưỡng chế Proxy PAC + Chrome/Edge Policy, cập nhật OTA).
- `agent/`: `lab_agent.exe` chạy trong phiên tài khoản `HocSinh` (khóa toàn màn hình + Low-Level Keyboard Hook, chiếu màn hình 60FPS có trỏ chuột, chiếu bài làm HS mẫu, nhận thông báo).
- `server/`: `lab_server.exe` + giao diện web (`web/index.html`, `web/sodo.html`).
- `installer/`: Kịch bản Inno Setup (`LabManager.iss`) đóng gói thành 1 file `LabManager_Setup.exe` duy nhất và script chuẩn hóa user `HocSinh`.
