# LabManager-CGen — Báo Cáo Bàn Giao Kiến Trúc & Hiện Trạng (v1.3.0)

> Tài liệu phản ánh hiện trạng thực tế của mã nguồn tại nhánh `main` (commit `7b2ace3`, phiên bản `1.3.0`), phục vụ bàn giao kiến trúc và lập kế hoạch nâng cấp tiếp theo.

---

## 1. Tổng quan công nghệ & Thành phần chính

**LabManager-CGen** là hệ thống giám sát, điều khiển, bảo vệ và triển khai phần mềm cho phòng máy thực hành Windows (tối đa **64 máy học sinh**), viết thuần **C++17 Native** (MSVC `/MT` static runtime, không phụ thuộc runtime ngoài) kết hợp giao diện web tĩnh (HTML/CSS/Vanilla JS) và bộ cài đơn nhất bằng **Inno Setup 6**.

| Thành phần | Tệp nguồn chính | Môi trường chạy | Trách nhiệm chính |
| :--- | :--- | :--- | :--- |
| **Thư viện lõi** (`lm_common.lib`) | `common/protocol.{h,cpp}`, `common/net_discovery.{h,cpp}`, `common/win_security.{h,cpp}`, `common/app_catalog.{h,cpp}` | Link tĩnh vào cả 3 binary | Hằng số giao thức, parser/escape JSON phẳng, UDP/TCP Discovery, HKLM Registry, Firewall Outbound, PAC script, SHA-256/Random token, kiểm kê & khớp gói phần mềm. |
| **Windows Service** (`lab_service.exe`) | `service/lab_service.cpp` | Máy học sinh — Session 0, quyền `SYSTEM` (`LabManagerService`) | Watchdog hồi sinh `lab_agent.exe` (2s), Local PAC + HTTP/HTTPS CONNECT Whitelist Proxy (`127.0.0.1:18080+`), luồng Firewall Outbound, khóa Wi-Fi động, Named Pipe Server, cài đặt phần mềm ngầm tuần tự, OTA hot-swap `lab_agent.exe`, điều khiển nguồn (`Shutdown`/`Restart`). |
| **Client Agent** (`lab_agent.exe`) | `agent/lab_agent.cpp`, `agent/lock_overlay.{h,cpp}`, `agent/screen_stream.{h,cpp}`, `agent/popup_toast.{h,cpp}` | Máy học sinh — phiên đăng nhập user (`HocSinh` hoặc `admin`) | Dò máy Giáo viên song song, duy trì WebSocket + Heartbeat, chụp màn hình GDI+ JPEG & trình chiếu toàn màn hình, khóa màn hình toàn cục (`WH_KEYBOARD_LL`) + tự khóa khi mất kết nối >15s, popup thông báo, gửi kiểm kê phần mềm & theo dõi tiến độ cài đặt. |
| **Control Server** (`lab_server.exe`) | `server/lab_server.cpp`, `agent/screen_stream.cpp` | Máy Giáo viên — ứng dụng console mở cổng `8000`/`8888` | Máy chủ HTTP/WebSocket tự viết trên Winsock2, UDP Discovery responder/broadcaster, xác thực Dashboard (SHA-256 + cookie `HttpOnly`), trình chiếu màn hình GV, lưu trữ cấu hình/sơ đồ lớp, phục vụ OTA & kho bộ cài offline (`packages\`). |
| **Giao diện Web** | `server/web/index.html`, `server/web/sodo.html` | Trình duyệt máy Giáo viên (`http://localhost:8000`) | Quản lý lưới 64 máy, kéo thả bố cục bàn/máy, phóng to/trình chiếu/khóa/nhắn tin/khóa Net, quản lý & cài đặt phần mềm phòng máy, cài đặt phòng/Wi-Fi/mật khẩu, sơ đồ lớp + chấm điểm + xuất CSV/JSON + đồng hồ/random. |
| **Bộ cài & Hardening** | `installer/LabManager.iss`, `installer/setup_student_account.ps1`, `build_release.ps1` | Quyền Administrator khi triển khai | Đóng gói 1 tệp `LabManager_Setup.exe` cho 2 vai trò (Giáo viên / Học sinh); tạo user chuẩn `HocSinh` + AutoLogon, dọn bản cũ & user lạ, thiết lập AppLocker + SRP, khóa Wi-Fi, tắt Fast Startup & WinRE, siết NTFS ACL. |

---

## 2. Luồng giao tiếp & Kênh dữ liệu hiện tại

```mermaid
flowchart LR
  subgraph Teacher["Máy Giáo viên"]
    UI["Web Browser<br/>index.html / sodo.html"]
    SRV["lab_server.exe<br/>TCP 8000 (HTTP+WS)<br/>UDP 8888 (Discovery)"]
    DATA["C:\\ProgramData\\LabManager-CGen\\<br/>server_config.json, students_map.json,<br/>updates\\, packages\\"]
    UI <-->|"HTTP /api/* + WS /ws/dashboard<br/>(Cookie lm_session)"| SRV
    SRV <--> DATA
  end

  subgraph Student["Máy Học sinh"]
    AGT["lab_agent.exe (User Session)<br/>UI: LockOverlay, Toast, Viewer<br/>Capture: GDI+ JPEG"]
    SVC["lab_service.exe (SYSTEM)<br/>Watchdog, Firewall, Wi-Fi,<br/>PAC/Proxy 127.0.0.1:18080,<br/>InstallWorker, OTA"]
    OS["Windows OS<br/>HKLM\\SOFTWARE\\LabManager<br/>Firewall / WLAN / Chrome+Edge Policy"]
    AGT <-->|"Named Pipe<br/>\\\\.\\pipe\\LabManagerSvc"| SVC
    SVC <--> OS
  end

  SRV <-->|"UDP 8888 Broadcast/Probe<br/>+ TCP 8000 WS /ws/<id>?token=..."| AGT
  SRV -->|"HTTP GET /packages/<file><br/>(WINHTTP_ACCESS_TYPE_NO_PROXY)"| SVC
  SRV -->|"HTTP GET /updates/lab_agent.exe"| AGT
```

### 2.1. Cổng mạng & Endpoints chính
- **Máy Giáo viên (`lab_server.exe`)**:
  - `TCP 8000` (HTTP + WebSocket):
    - **Dành cho trình duyệt GV** *(bảo vệ bởi cookie `lm_session` khi đặt mật khẩu)*: `/ws/dashboard`, `/api/status`, `/api/config`, `/api/command`, `/api/sodo`, `/api/packages`, `/api/packages/upload` (streaming tối đa 600 MB), `/api/password`.
    - **Công khai cho đăng nhập / tải trang**: `/`, `/index.html`, `/sodo`, `/sodo.html`, `/api/auth`, `/api/login`, `/api/logout`.
    - **Dành cho máy học sinh** *(không dùng cookie GV; `/ws/<id>` xác thực bằng query `token` khớp `LabCode`)*: `/ws/<1..64>`, `/pac/block`, `/pac/open`, `/updates/lab_agent.exe`, `/packages/<filename>` (streaming chunk 64 KB).
  - `UDP 8888`: Phát gói `{"app":"LabManager-CGen","port":8000,"lab":"<LabCode>"}` mỗi 1 giây qua mọi interface IPv4, đồng thời trả lời unicast ngay lập tức khi nhận gói `LabManager-CGen-Probe` khớp mã phòng.
- **Máy Học sinh (`lab_service.exe` & `lab_agent.exe`)**:
  - `TCP 127.0.0.1:18080–18089`: Phục vụ `/proxy.pac` và làm HTTP/HTTPS `CONNECT` Filtering Proxy (tối đa 256 kết nối đồng thời).
  - **Named Pipe** `\\.\pipe\LabManagerSvc`: Nhận lệnh JSON từ `lab_agent.exe`: `net_policy`, `wifi_policy`, `save_last_server_ip`, `ota_swap`, `install_app`, `get_install_status`, `power`.

### 2.2. Giao thức truyền khung hình & Lệnh WebSocket
- **Agent → Server**:
  - Text JSON: `hello` (kèm `station_id`, `version`), `ping`, `apps_inventory`, `app_install_events`.
  - Binary: JPEG màn hình — chế độ thường `320×180` q48 (~1,2s/khung, lọc trùng bằng băm FNV-1a), chế độ Zoom `720p/900p/1080p` (~140ms/khung, lọc trùng FNV-1a), chế độ Học sinh mẫu trình chiếu (~33ms/khung).
- **Server → Agent**:
  - Text JSON: `pong`, `lock`, `unlock`, `toast`, `net_lock` (kèm `whitelist`), `wifi_config` (`enabled`, `ssid`), `resolution`, `zoom`, `bcast_start`, `bcast_stop`, `present_start`, `present_stop`, `apps_scan`, `install_app`, `ota_update`, `shutdown`, `restart`.
  - Binary: JPEG màn hình GV (chụp trong `TeacherBroadcastThread`, chu kỳ ~33ms) hoặc chuyển tiếp khung từ máy HS mẫu.
- **Server → Dashboard (`/ws/dashboard`)**:
  - Text JSON: `status` (toàn trạng thái 64 máy, cấu hình phòng, `apps`, `install_status`).
  - Binary: `[1 byte stationId][JPEG bytes]`.

### 2.3. Lưu trữ dữ liệu & Nhật ký
- **Máy Giáo viên** (`C:\ProgramData\LabManager-CGen\`): `server_config.json` (`config_version: 3`), `students_map.json`, `updates\lab_agent.exe`, `packages\`.
- **Máy Học sinh**: Cấu hình tại `HKLM\SOFTWARE\LabManager` (`StationId`, `ServerIp`, `LastServerIP`, `ServerPort`, `AuthToken`, `Version`, `NetLocked`, `Whitelist`, `WifiLockEnabled`, `WifiSsid`); log tự xoay vòng (>256 KB → `.old`) tại `C:\ProgramData\LabManager-CGen\` (`service.log`, `agent.log`, `setup_student.log`, `setup_warnings.log`).

---

## 3. Cơ chế Discovery & Bảo mật hiện có

### 3.1. Discovery chống lỗi Cold Boot & Heartbeat
- `DiscoverServerParallel()` chạy đồng thời 2 nhánh trong tối đa 2,2s/chu kỳ 3s:
  1. **Unicast TCP `8000`** tới `LastServerIP` (được lưu lại mỗi lần kết nối thành công) và `ServerIp` dự phòng (`s420.local`).
  2. **UDP `8888`** gửi chủ động 3 lần gói Probe (0ms, 450ms, 1200ms) trên mọi broadcast subnet + lắng nghe thụ động cổng `8888`.
- Đăng ký `NotifyIpInterfaceChange` và `NotifyUnicastIpAddressChange` để đánh thức vòng lặp mạng ngay khi card Wi-Fi/LAN nhận IP.
- **Heartbeat 2 chiều**: Client gửi `{"type":"ping"}` mỗi 5s, quá 15s không có phản hồi sẽ đóng socket treo để kết nối lại; Server gửi WebSocket Ping (`0x09`) mỗi 10s.
- **Tách nhiều phòng máy**: Lọc theo `LabCode`/`AuthToken` ở cả gói Discovery lẫn WebSocket handshake (`403 Invalid lab token` nếu không khớp).

### 3.2. Khóa Internet 2 lớp & Tự phục hồi
- **Lớp 1 (Proxy & Browser Policy)**:
  - Ép `ProxySettingsPerUser = 0`, `AutoConfigURL = http://127.0.0.1:<port>/proxy.pac?m=...&v=...` vào cả WinINet và Group Policy Chrome/Edge.
  - Tắt HTTP/3 (`QuicAllowed = 0`) và DNS-over-HTTPS (`DnsOverHttpsMode = off`) trên Chrome/Edge; `VerifyAndHealNetPolicy()` tự khôi phục mỗi 4 giây nếu bị sửa.
- **Lớp 2 (Windows Defender Firewall Outbound)**:
  - Khi khóa Net: `allprofiles firewallpolicy blockinbound,blockoutbound`.
  - Chỉ cho phép: DHCP (`UDP 68->67`), DNS (`UDP/TCP 53`), `lab_agent.exe`, `lab_service.exe` (`TCP 80,443`), mạng LAN (tự nhận diện dải IPv4 private qua `GetLocalLanSubnets()`, tối thiểu `/16` + `serverIp` + `lastServerIp`), và các IP phân giải được từ Whitelist + DNS Cache của Windows (`DnsGetCacheDataTable`, gom 64 IP/rule).

### 3.3. Bảo vệ máy trạm học sinh
- **Watchdog Service (`SYSTEM`)**: Đăng ký `delayed-auto`, phụ thuộc `NlaSvc`, tự restart sau 5s nếu lỗi; cứ 2s kiểm tra phiên console và khởi chạy lại `lab_agent.exe` nếu bị tắt.
- **Khóa màn hình & Tự khóa mất kết nối**: `LockOverlay` tạo cửa sổ `WS_EX_TOPMOST` phủ toàn Virtual Screen + `WH_KEYBOARD_LL` chặn `Win`, `Alt+Tab`, `Alt+F4`, `Ctrl+Esc`, `Alt+Esc`. Tài khoản không phải Admin tự khóa nếu mất kết nối Server quá **15 giây** (sau 10 giây ân hạn khởi động) và tự mở khi kết nối lại.
- **Khóa Wi-Fi động**: Khi `wifi_lock_enabled = true` và có `wifi_ssid` (mặc định `NSHM-STAFF`), áp dụng `netsh wlan add filter allow/denyall`; cứ 2s kiểm tra công tắc phần mềm Wi-Fi (`WlanSetInterface`), bật lại adapter bị disable (`netsh interface`), ngắt SSID lạ và ép kết nối lại; ẩn icon mạng taskbar cho user `HocSinh`.
- **Chống chạy game/phần mềm lậu**: Cài song song **AppLocker** (Exe, Script, MSI — Windows Enterprise/Education) và **SRP (`PolicyScope=1`)** (dự phòng cho Windows Pro): chỉ cho phép `C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`; chặn `LocalAppData`, `Roaming`, `Downloads`, `Desktop`, USB `E:`–`H:`; miễn trừ `Administrators` và `SYSTEM`.
- **Quản lý tài khoản & OS**: Tạo `HocSinh` Standard User (AutoLogon), đặt mật khẩu `admin` (mặc định `Admin@Lab2026`), xóa local user lạ ngoài whitelist, tắt Fast Startup (`HiberbootEnabled=0`), tắt WinRE (`reagentc /disable`), siết ACL thư mục cài đặt (`Users:(OI)(CI)RX`).

---

## 4. Quy trình Build, Đóng gói & Cập nhật OTA

1. **Biên dịch C++17 Release x64**: `cmake -B build -A x64` → `cmake --build build --config Release` (CMake tự copy `server/web/*` vào `build/Release/web/`).
2. **Đóng gói 1 bộ cài duy nhất**: [build_release.ps1](file:///d:/LabManager-CGen/build_release.ps1) gọi `ISCC.exe` biên dịch [LabManager.iss](file:///d:/LabManager-CGen/installer/LabManager.iss) thành `installer/Output/LabManager_Setup.exe` (chứa 2 component loại trừ nhau: `student` và `teacher`).
3. **Xuất gói OTA**: Copy `build/Release/lab_agent.exe` sang `installer/Output/lab_agent.exe` để đăng lên GitHub Releases (`chien0421/LabManager-CGen`).
4. **Cơ chế OTA hiện tại**: `lab_server.exe` đọc `version.json` trên GitHub và tải `lab_agent.exe` từ Releases (hoặc dùng bản cục bộ trong `updates\`), gửi lệnh `ota_update` kèm SHA-256 cho máy học sinh; `lab_agent.exe` tải về và nhờ `lab_service.exe` (`ota_swap`) xác thực SHA-256, dừng Agent, đổi tên `.bak` để thay nóng (tự rollback nếu lỗi).

---

## 5. Điểm còn thiếu, Nợ kỹ thuật & Rủi ro tiềm ẩn

### 5.1. Rủi ro bảo mật & Độ tin cậy cần ưu tiên xử lý
1. **Named Pipe dùng NULL DACL (`service/lab_service.cpp`)**: `SetSecurityDescriptorDacl(pSD, TRUE, nullptr, FALSE)` cho phép *mọi người dùng* kết nối `\\.\pipe\LabManagerSvc` và gửi lệnh đặc quyền `SYSTEM` (`net_policy`, `wifi_policy`, `ota_swap`, `install_app`, `power`). Một tiến trình tự viết chạy dưới `HocSinh` có thể lạm dụng để mở khóa mạng/Wi-Fi hoặc thay thế nhị phân. *(Khuyến nghị: xác thực PID/đường dẫn executable của client qua `GetNamedPipeClientProcessId` — chỉ chấp nhận đúng `C:\Program Files\LabManager-CGen\lab_agent.exe`.)*
2. **Trình phân tích JSON viết tay phẳng (`common/protocol.cpp`)**: `JsonGetString/Int/Bool` chỉ đọc khóa cấp 1 và không hiểu đầy đủ JSON lồng nhau; việc parse `app_install_events` trong `lab_server.cpp` dùng `find("{\"app_id\"")` và `find('}')` dễ vỡ nếu chuỗi thông báo chứa `}` hoặc đổi thứ tự trường.
3. **Khóa Net khi tải bộ cài từ Server (`common/win_security.cpp`)**: Rule `LabManager_NetLock_Service` mới mở `TCP 80,443` cho `lab_service.exe` (chưa mở `8000` độc lập); đồng thời `GetLocalLanSubnets()` chỉ mở subnet của chính máy học sinh — nếu máy Giáo viên nằm ở VLAN/subnet khác mà `LastServerIP` chưa lưu, việc tải `/packages/` sẽ bị Firewall Outbound chặn.
4. **Mật khẩu Dashboard tắt mặc định & không có giới hạn brute-force / TLS**: Nếu quên bật mật khẩu, mọi thiết bị trong LAN đều gọi được API điều khiển phòng máy; session lưu hoàn toàn trong RAM (restart `lab_server.exe` sẽ mất phiên).
5. **So sánh `LabCode` phân biệt HOA/thường & thiếu log từ chối trên Server**: Rất dễ gặp tình trạng máy học sinh bị trả `403 Invalid lab token` rồi tự khóa màn hình sau 15s (đã từng xảy ra thực tế giữa `S420` và chuỗi rỗng/`s420`) mà giáo viên không thấy cảnh báo trên giao diện web.
6. **Xử lý chuỗi Whitelist có ký tự xuống dòng**: `SplitCsv()` chỉ tách theo dấu phẩy `,`; nếu người dùng dán danh sách có xuống dòng `\n` trong textarea, 2 tên miền sẽ bị dính liền và không khớp bộ lọc.

### 5.2. Hạn chế về phân phối phần mềm & Hiệu năng
7. **Triển khai phần mềm học tập (`v1.3.0`) chưa hoàn thiện cho kịch bản thực tế**:
   - `IsSafePackageFilename()` mới hỗ trợ `.exe`/`.msi`, **chưa hỗ trợ `.zip`** (ví dụ `HeidiSQL Portable`).
   - `ScanInstalledApps()` chỉ quét Registry Uninstall (trừ Python), nên ứng dụng giải nén dạng ZIP hoặc MSI có `ARPSYSTEMCOMPONENT=1` có thể bị báo `missing`.
   - `lab_server.exe` chưa có hàng đợi chia lô (batch/throttle) khi đẩy 400+ MB bộ cài tới 36–64 máy qua Wi-Fi cùng lúc, và `DownloadPackageFromServer()` đang đặt timeout 120s, chưa kiểm tra dung lượng đĩa trống trước khi tải.
8. **Hiệu năng chụp màn hình & Quản lý luồng**:
   - `CMakeLists.txt` đã link `d3d11` và `dxgi`, nhưng `screen_stream.cpp` vẫn dùng GDI `BitBlt` (~30 FPS tối đa, tải CPU cao hơn DXGI Desktop Duplication).
   - `lab_server.cpp` tạo `std::thread(...).detach()` cho từng kết nối HTTP/WebSocket mà chưa có giới hạn số luồng hay thread pool.
9. **Phạm vi OTA & Tính năng quản trị còn thiếu**:
   - OTA mới chỉ nâng cấp `lab_agent.exe`, chưa tự cập nhật được `lab_service.exe` và `lab_server.exe`.
   - Chưa có: điều khiển chuột/bàn phím từ xa (Remote Control), phát đề & thu bài tập qua LAN, xem/đóng tiến trình đang chạy từ web, khóa/mở USB lưu trữ động, và bộ kiểm thử tự động (unit/integration tests).
