# LabManager-CGen — Hệ thống Quản lý Phòng Máy Thực Hành (v1.5.0)

Hệ thống giám sát, điều khiển, bảo vệ và triển khai phần mềm cho phòng máy thực hành (hỗ trợ tối đa **64 máy**) viết thuần **C++17 Native** (`/MT`, Win32 API / Winsock2 / WinHTTP / GDI+):

### Thành phần kiến trúc
- **`lab_server.exe`** *(Máy Giáo viên)*: Máy chủ HTTP + WebSocket (cổng `TCP 8000`), UDP Discovery (`UDP 8888`), xác thực mật khẩu quản trị Web Dashboard, kho phân phối bộ cài offline qua LAN (`packages\`). Dữ liệu cấu hình, sơ đồ lớp và gói OTA lưu bền vững tại `C:\ProgramData\LabManager-CGen`.
- **`lab_service.exe`** *(Máy Học sinh — Windows Service quyền `SYSTEM`)*: Watchdog hồi sinh Agent, Local PAC/Whitelist Proxy (`127.0.0.1:18080–18089`), Windows Defender Firewall Outbound Net-Lock (tự nhận diện dải mạng LAN), khóa cứng Wi-Fi cấu hình động, tự phục hồi Registry policy, cài đặt phần mềm ngầm All Users, cập nhật nóng OTA và điều khiển nguồn điện.
- **`lab_agent.exe`** *(Máy Học sinh — chạy trong phiên đăng nhập user)*: Dò máy Giáo viên song song, kết nối WebSocket kèm Heartbeat, kiểm kê phần mềm học tập, chụp/trình chiếu màn hình, khóa màn hình toàn cục và hiển thị thông báo nổi.

---

## Tính năng chính (v1.5.0)

### 1. Giám sát & Trình chiếu màn hình
- **Xem trực tiếp toàn phòng**: Lưới màn hình thu nhỏ (`320×180`, JPEG) tối ưu băng thông bằng loại bỏ khung hình trùng lặp (FNV-1a); lưu sẵn ảnh gần nhất để hiển thị ngay khi mở lại giao diện web.
- **Phóng to 1 máy (Zoom)**: Xem chi tiết trực tiếp một máy kèm thao tác nhanh Khóa / Mở / Chiếu mẫu.
- **Trình chiếu màn hình toàn lớp**: Chiếu màn hình **Giáo viên** hoặc **một máy học sinh mẫu** lên toàn màn hình các máy còn lại (hiển thị con trỏ chuột thật, giữ nguyên tỷ lệ khung hình, hỗ trợ High-DPI Per-Monitor v2).
- **Tùy chọn độ phân giải**: `720p` (1280×720), `900p` (1600×900), `1080p` (1920×1080) đồng bộ tức thì cho toàn lớp.

### 2. Điều khiển máy học sinh từ xa & Hỗ trợ chữa bài lập trình
- **Điều khiển chuột & bàn phím từ xa (Remote Control)**: Bật nút **`🖱 Bật điều khiển`** ngay trong cửa sổ Phóng to (Zoom) (hỗ trợ phóng toàn màn hình `⛶`):
  - Tự nâng tốc độ khung hình lên **~25 FPS** (`40ms`/khung) khi đang điều khiển.
  - Hỗ trợ đầy đủ chuột trái/phải/giữa, nhấp đúp, kéo bôi đen chọn code và cuộn con lăn (`wheel`) với tọa độ chuẩn hóa Virtual Screen (`0..65535`).
  - Hỗ trợ gõ tiếng Việt, mọi ký tự lập trình (`{} [] () ; : _ = + - * / < > " ' \ |`) qua `KEYEVENTF_UNICODE` và phím tắt lập trình (`Ctrl+C/V/S/Z/X/A`, `F1–F12`, `Tab`, phím mũi tên) không bị dính phím bổ trợ.
  - Nút **`📋 Dán code`** gửi nhanh đoạn code Python/SQL từ máy Giáo viên sang Clipboard (hoặc dán thẳng `Ctrl+V`) vào máy học sinh.
- **Khóa / Mở màn hình**: Từng máy hoặc toàn bộ phòng; phủ toàn màn hình kèm số máy và lý do, chặn tổ hợp phím `Win`, `Alt+Tab`, `Alt+F4`, `Ctrl+Esc`, `Alt+Esc`, **`PrtSc` (`VK_SNAPSHOT`)**, `Win+Shift+S`, tự giữ cửa sổ khóa ở lớp trên cùng và đóng ngay `SnippingTool.exe`/`ScreenClippingHost.exe` nếu xuất hiện.
- **Tự động khóa khi mất kết nối**: Tài khoản thường (`HocSinh`) sẽ tự động khóa màn hình nếu mất kết nối máy Giáo viên quá **15 giây** (sau 20 giây ân hạn lúc khởi động) và tự mở lại ngay khi kết nối lại. Tài khoản `Administrators` được miễn để bảo trì.
- **Gửi thông báo nổi (Toast)**: Nhắc nhở riêng từng máy hoặc gửi toàn lớp.
- **Điều khiển nguồn điện**: Tắt nguồn (`Shutdown`) hoặc Khởi động lại (`Restart`) **từng máy lẻ** (ngay trên ô máy hoặc trong cửa sổ Zoom) lẫn **toàn bộ phòng máy** thông qua quyền `SYSTEM` của Service.

### 3. Khóa / Mở Internet 2 lớp & Đồng bộ trạng thái Net 2 chiều
- **Chống khóa/mở Net hụt**: Máy học sinh báo cáo trạng thái `net_locked` & `Firewall` thực tế về máy Giáo viên; giao diện web hiển thị badge trạng thái Net trên từng ô máy (`🔒Net` / `🌐Net` / `⏳Net`) và Server tự động đẩy lại lệnh nếu máy nào bị lệch.
- **Tự động phát hiện dải mạng LAN nội bộ**: Tự đọc các dải IPv4 private đang hoạt động (tối thiểu `/16`) cho cả PAC và Firewall, mở thêm mDNS (`UDP 5353`), LLMNR (`UDP 5355`) và `TCP 8000` cho `lab_service.exe` để kết nối Cold Boot và tải bộ cài LAN luôn thông suốt.
- **Lớp 1 — Local PAC & Whitelist Proxy**: Tích hợp sẵn trong `lab_service.exe`, lọc lưu lượng HTTP và HTTPS `CONNECT`, chỉ cho phép mạng nội bộ và danh sách tên miền cho phép (whitelist).
- **Lớp 2 — Windows Defender Firewall Outbound**: Khi bật khóa Net, đặt chính sách mặc định `blockinbound,blockoutbound`; chỉ mở DHCP, DNS, mDNS/LLMNR, LAN, tiến trình LabManager và các IP phân giải được từ whitelist (kèm DNS Cache cho tên miền CDN/wildcard).
- **Chống lách proxy**: Áp dụng Group Policy cho Chrome và Edge để tắt **QUIC** (`QuicAllowed=0`) và tắt **DNS-over-HTTPS** (`DnsOverHttpsMode=off`), đồng thời tự kiểm tra và khôi phục Registry định kỳ mỗi 4 giây.
- **Tùy chỉnh Whitelist trên giao diện web**: Hỗ trợ nút thêm nhanh cho **Canvas LMS & SSO**, **Azota**, **OLM**, **Scratch**, **Google Classroom** (tách tự động cả dấu phẩy lẫn xuống dòng).

### 4. Kiểm kê & Cài đặt Phần mềm học tập tự động (`D:\LabApps`, lô 5 máy/đợt)
Hỗ trợ 6 bộ công cụ: **Python 3**, **MariaDB + HeidiSQL**, **Inkscape**, **GIMP 3**, **Thonny** (mở tại nút **📦 Phần mềm (`D:\LabApps`)** trên giao diện web):
- **Đọc trực tiếp từ `D:\LabApps`**: Server tự động tìm bộ cài trong `D:\LabApps` song song với `C:\ProgramData\LabManager-CGen\packages\` (có thể đổi đường dẫn trong Cài đặt hoặc tải file `.exe`/`.msi` lên từ trình duyệt).
- **Hàng đợi theo lô tối đa 5 máy/đợt**: Khi cài cho cả phòng qua Wi-Fi `NSHM-STAFF`, Server tự giới hạn tối đa **5 máy tải/cài đồng thời** để tránh nghẽn mạng, hiển thị tiến độ lô kèm nút hủy hàng đợi.
- **Cài đặt ngầm quyền `SYSTEM` (All Users, kiểm tra `>= 2 GB` trống ổ `C:`):**
  - **Python 3**: `/quiet InstallAllUsers=1 InstallLauncherAllUsers=1 PrependPath=1 Include_test=0`
  - **MariaDB 12.3.4 (`.msi`)**: `/qn /norestart SERVICENAME=MariaDB PORT=3306 UTF8=1 PASSWORD="..."` *(đã bao gồm sẵn HeidiSQL offline; tự bỏ qua nếu service `MariaDB` đã tồn tại)*
  - **GIMP 3 / Thonny / HeidiSQL rời**: `/VERYSILENT /NORESTART /ALLUSERS /SUPPRESSMSGBOXES`
  - **Inkscape**: `/S` (NSIS) hoặc `/qn ALLUSERS=1` (MSI)
- **Kiểm kê tự động**: Quét Registry kết hợp kiểm tra file thực tế trong `C:\Program Files\` (nhận diện đầy đủ cả MariaDB lẫn HeidiSQL nhúng trong MariaDB), báo `✓`, `⚠ Per-user`, `—`, `⏳`, `❌`.

### 5. Bảo mật Dashboard, Wi-Fi động & Đa phòng máy
- **Xác thực mật khẩu Web Dashboard (tùy chọn)**: Đặt/đổi/gỡ mật khẩu quản trị Giáo viên ngay trong **⚙ Cài đặt phòng & Net** (băm SHA-256 kèm salt ngẫu nhiên, phiên đăng nhập qua cookie `HttpOnly`). Khi quên mật khẩu, xóa hai trường `admin_password_salt` và `admin_password_hash` trong `C:\ProgramData\LabManager-CGen\server_config.json` rồi khởi động lại `lab_server.exe`.
- **Cấu hình động Khóa Wi-Fi**: Bật/tắt khóa Wi-Fi và đổi **SSID được phép** (mặc định `NSHM-STAFF`) ngay trên giao diện web hoặc khi cài đặt; để trống SSID nếu phòng máy dùng cáp LAN.
- **Dò Server song song (chống lỗi Cold Boot)**: Kết hợp **Unicast TCP `8000`** (tới `LastServerIP` đã lưu và địa chỉ dự phòng `s420.local`) với **UDP Broadcast/Probe `8888`** trên tất cả card mạng IPv4; tự đánh thức dò lại ngay khi card mạng nhận IP mới.
- **Tách phòng máy qua Mã phòng (`LabCode` / `AuthToken`)**: Cho phép nhiều phòng máy dùng chung mạng LAN/Wi-Fi.
- **Heartbeat 2 chiều**: Client gửi `PING/PONG` mỗi 5 giây (ngắt & kết nối lại nếu quá 15 giây không phản hồi).

### 6. Bảo vệ máy trạm học sinh
- **Watchdog hồi sinh Agent**: Kiểm tra mỗi 2 giây và tự chạy lại `lab_agent.exe` nếu bị tắt.
- **Quản lý tài khoản học sinh**: Tạo/chuẩn hóa tài khoản Standard User `HocSinh` (AutoLogon không mật khẩu), đặt mật khẩu bảo vệ cho `admin` (mặc định `Admin@Lab2026`, đổi được khi cài đặt) và **xóa các tài khoản local user lạ** ngoài danh sách cho phép (`Administrator`, `DefaultAccount`, `Guest`, `WDAGUtilityAccount`, `admin`, `HocSinh`).
- **Chống chạy game / phần mềm lậu & khóa chặt cá nhân hóa cho `HocSinh`**:
  - Áp dụng **AppLocker** (Exe, Script, MSI, **Appx**) + **SRP (`PolicyScope=1`)**: chỉ cho chạy từ `Windows`, `Program Files`, `Program Files (x86)`, chặn `LocalAppData`, `Roaming`, `Downloads`, `Desktop`, USB (`E:`–`H:`).
  - Khóa riêng cho `HocSinh` (không ảnh hưởng `admin`/`SYSTEM`, tự phục hồi mỗi 30 giây): chặn **Microsoft Store**, chặn **Snipping Tool / phím `PrtSc`**, chặn sideload AppX/MSIX và khóa đổi **Wallpaper, Cursor, Themes** (`DisallowRun` + `SettingsPageVisibility` + `ActiveDesktop`/`System` Policy).
- **Bảo mật Named Pipe**: `lab_service.exe` xác thực đường dẫn tiến trình gọi vào `\\.\pipe\LabManagerSvc` (chỉ chấp nhận `lab_agent.exe` trong thư mục cài đặt).
- **Tối ưu phòng máy**: Tắt Windows Fast Startup (`HiberbootEnabled=0`), tắt Windows Recovery (`reagentc /disable`), tắt tiết kiệm điện card Wi-Fi, tạo thư mục bài thực hành chung `D:\BaiTapTinHoc` (dự phòng `C:\BaiTapTinHoc`), tự dọn bản Python/NSSM/VBS cũ.

### 7. Bố cục phòng máy, Sơ đồ lớp & Công cụ dạy học
- **Trang Phòng máy (`/`)**: Kéo thả sửa bố cục bàn và ô máy (tối đa 64 máy), thêm/xóa/đổi tên bàn, cảnh báo máy đang online nhưng chưa xếp vào bố cục, hiển thị tên học sinh và dấu sao theo dõi trực tiếp trên màn hình thu nhỏ.
- **Trang Sơ đồ lớp (`/sodo.html`)**: Quản lý nhiều lớp học, nhập nhanh danh sách từ Excel/Word, kéo thả xếp/đổi chỗ, xáo trộn ngẫu nhiên, cộng/trừ điểm thi đua và tổng điểm nhóm, lưu số buổi học, xuất báo cáo **CSV** (UTF-8 BOM mở bằng Excel), sao lưu **JSON**, kèm thanh công cụ **Đồng hồ đếm ngược**, **Gọi tên Random** và **Quay hình phạt**.

### 8. Cập nhật OTA
- Nút **Cập nhật OTA** tải bản `lab_agent.exe` mới nhất từ GitHub Releases (hoặc file cục bộ tại `C:\ProgramData\LabManager-CGen\updates\lab_agent.exe`), kiểm tra **SHA-256** và thay thế nóng qua `lab_service.exe` (có backup `.bak` tự rollback nếu lỗi).
- *Lưu ý: OTA hiện chỉ cập nhật `lab_agent.exe`; khi nâng cấp `lab_service.exe` hoặc `lab_server.exe`, hãy chạy lại `LabManager_Setup.exe`.*

---

## Hướng dẫn cài đặt

### A. Trên Máy Giáo viên (Server)
1. Chuột phải **`LabManager_Setup.exe`** -> **Run as administrator**.
2. Chọn cấu hình: **May Giao Vien (Server Dieu Khien + Giao Dien Web)**.
3. Mở trình duyệt tại `http://localhost:8000` (hoặc lối tắt **Mo Bang Dieu Khien Lop Hoc** trên Desktop).
4. Bấm **⚙ Cài đặt phòng & Net** để đặt **Tên phòng**, **Mã phòng** *(nếu có nhiều phòng chung mạng)*, **Khóa Wi-Fi / SSID**, **Whitelist** và **Mật khẩu bảo vệ Web Dashboard**.
5. *(Khuyên dùng)* Vào **📦 Phần mềm phòng máy** để tải sẵn bộ cài `.exe`/`.msi` của Python, MariaDB, HeidiSQL, Inkscape, GIMP, Thonny lên kho offline `packages\`.

### B. Trên Máy Học sinh (3 bước)

#### Bước 1: Cài đặt `LabManager_Setup.exe`
1. Đăng nhập tài khoản quản trị (ví dụ `admin`) trên máy học sinh.
2. Chuột phải **`LabManager_Setup.exe`** -> **Run as administrator** (nếu hiện SmartScreen, bấm **More info** -> **Run anyway**).
3. Chọn cấu hình **May Hoc Sinh (Client Service + Agent)**:
   - Giữ dấu tích **Tu dong tao tai khoan Standard User 'HocSinh' & tu dong dang nhap**.
   - *(Tùy chọn)* Tích **Xoa sach du lieu cu (reset profile) cua user 'admin' khi khoi dong lai**.
   - Nhập **Số thứ tự máy** (`1` – `64`).
   - Nhập **IP hoặc tên máy Giáo viên dự phòng** (mặc định `s420.local`; hệ thống ưu tiên tự dò LAN).
   - Nhập **Mã phòng / Token** *(để trống nếu chỉ có 1 phòng máy)*.
   - Nhập **SSID Wi-Fi khóa cứng** *(mặc định `NSHM-STAFF`; để trống nếu phòng máy dùng cáp LAN / không khóa Wi-Fi)*.
   - Thiết lập mật khẩu bảo vệ cho tài khoản `admin` (mặc định `Admin@Lab2026`).
4. Bấm **Next** -> **Install** -> **Restart** lại máy.

#### Bước 2: Kiểm tra sau khi khởi động lại
* Máy tự động đăng nhập vào tài khoản chuẩn **`Hoc Sinh Thuc Hanh` (`HocSinh`)** và hiện online trên Máy Giáo viên.
* Nếu có tích reset profile `admin`, chờ khoảng **15 giây** sau khi vào màn hình chính để hệ thống dọn xong profile cũ.

#### Bước 3: Cài phần mềm học tập (All Users)
* **Cách tự động (khuyên dùng):** Từ giao diện Máy Giáo viên -> **📦 Phần mềm phòng máy** -> tích chọn Python, MariaDB, HeidiSQL, Inkscape, GIMP, Thonny -> bấm **⬇ Cài đặt ngay**.
* **Cách thủ công:** Đăng nhập tài khoản `admin`, cài ở chế độ **Install for all users** vào `C:\Program Files\` (không cài Python per-user trong `AppData\Local\Programs\Python`).

---

## Nhật ký chẩn đoán (Logs)
Lưu tại `C:\ProgramData\LabManager-CGen\` (tự xoay vòng khi vượt 256 KB):
- `service.log` — Trạng thái Service, Firewall Net-Lock, Wi-Fi lock, cài đặt phần mềm ngầm, khởi chạy Agent.
- `agent.log` — Quá trình dò Server, kết nối WebSocket, Heartbeat, tự khóa mất kết nối.
- `setup_student.log` & `setup_warnings.log` — Kết quả cài đặt và cảnh báo môi trường (bao gồm kiểm tra Python per-user).

---

## Biên dịch & Đóng gói lại (Dành cho quản trị viên)
Mở PowerShell tại `D:\LabManager-CGen` và chạy:
```powershell
powershell -ExecutionPolicy Bypass -File .\build_release.ps1
```
Đầu ra:
- `installer\Output\LabManager_Setup.exe`
- `installer\Output\lab_agent.exe`

---

## Xử lý sự cố khẩn cấp (Gỡ khóa mạng / Wi-Fi / Service trên máy học sinh)
Mở **Administrator: Command Prompt** trên máy học sinh và chạy:
```bat
sc.exe stop LabManagerService & sc.exe delete LabManagerService & taskkill /F /IM lab_service.exe /T & taskkill /F /IM lab_agent.exe /T
netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound
netsh wlan delete filter permission=denyall networktype=infrastructure
reg delete "HKLM\SOFTWARE\Policies\Google\Chrome" /f & reg delete "HKLM\SOFTWARE\Policies\Microsoft\Edge" /f
reg delete "HKLM\SOFTWARE\WOW6432Node\Policies\Google\Chrome" /f & reg delete "HKLM\SOFTWARE\WOW6432Node\Policies\Microsoft\Edge" /f
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings" /v AutoConfigURL /f & reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" /v AutoConfigURL /f
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable /t REG_DWORD /d 0 /f & reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable /t REG_DWORD /d 0 /f
reg delete "HKLM\SYSTEM\CurrentControlSet\Services\iphlpsvc\Parameters\ProxyMgr" /f
```

---

## Giới hạn hiện tại (chưa triển khai trong v1.5.0)
- Chưa có phát đề / thu bài tập tự động qua LAN.
- Chưa có quản lý danh sách tiến trình hoặc khóa/mở USB lưu trữ động từ giao diện web.
- Chưa nâng cấp chụp màn hình sang DXGI Desktop Duplication (hiện dùng GDI `BitBlt` + GDI+).
- OTA hiện chỉ áp dụng cho `lab_agent.exe` (chưa áp dụng cho `lab_service.exe` / `lab_server.exe`).
