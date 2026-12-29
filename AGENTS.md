# AGENTS.md — Quy tắc làm việc cho AI trong `LabManager-CGen`

Tài liệu này định nghĩa bối cảnh dự án, ranh giới an toàn và quy trình chuẩn mà mọi AI agent phải tuân thủ khi đọc, sửa mã nguồn hoặc build trong kho lưu trữ `LabManager-CGen`.

---

## 1. Cấu trúc thư mục

| Đường dẫn | Vai trò | Quyền sửa |
| :--- | :--- | :--- |
| `common/` | Thư viện lõi `lm_common.lib` (`protocol`, `net_discovery`, `win_security`, `app_catalog`) | Cẩn trọng cao (ảnh hưởng cả 3 binary) |
| `service/` | Windows Service quyền `SYSTEM` (`lab_service.cpp`) | Cẩn trọng cao |
| `agent/` | Client chạy trong user session (`lab_agent.cpp`, `lock_overlay`, `screen_stream`, `popup_toast`) | Được sửa theo yêu cầu |
| `server/` | Máy chủ máy Giáo viên (`lab_server.cpp`) và giao diện tĩnh (`server/web/index.html`, `sodo.html`) | Được sửa theo yêu cầu |
| `installer/` | Script Inno Setup (`LabManager.iss`) và hardening máy học sinh (`setup_student_account.ps1`) | Cẩn trọng cao |
| `docs/` | Tài liệu kiến trúc, báo cáo bàn giao, đặc tả | Được tạo / cập nhật |
| `CMakeLists.txt`, `build_release.ps1`, `version.json`, `README.md` | Cấu hình build, phiên bản, tài liệu người dùng | Luôn giữ đồng bộ |
| **`build/`**, **`installer/Output/`**, **`.git/`** | Đầu ra biên dịch & đóng gói (đã nằm trong `.gitignore`) | **TUYỆT ĐỐI KHÔNG chỉnh sửa thủ công** |

---

## 2. Quy tắc bắt buộc (Hard Rules)

1. **Không sửa tay các thư mục sinh tự động**: Không bao giờ đọc nhầm làm nguồn chính hoặc sửa trực tiếp các file trong `build/` và `installer/Output/`.
2. **Giữ thuần C++17 Native**: Không thêm thư viện bên thứ ba nặng (Boost, Qt, Node, Python runtime...) nếu Win32 API / Winsock2 / WinHTTP / GDI+ / C++17 chuẩn làm được. Dự án dùng MSVC static runtime (`/MT`), biên dịch với `/utf-8 /W4` và phải đạt **0 lỗi, 0 cảnh báo**.
3. **Lưu ý cú pháp MSVC với `/utf-8`**:
   - Mọi file mã nguồn phải lưu mã hóa UTF-8.
   - Tránh đặt dấu `\` ở cuối dòng comment `//` (gây warning `C4010` và nuốt dòng code bên dưới).
4. **Môi trường shell là Windows PowerShell 5.1**: Không dùng toán tử `&&` / `||` của bash; dùng `;` và kiểm tra `$LASTEXITCODE`.
5. **Không can thiệp hệ thống đang chạy thật ngoài phạm vi**: Không tự ý dừng `lab_server.exe`, sửa `C:\Program Files\LabManager-CGen\*` hay ghi đè `C:\ProgramData\LabManager-CGen\server_config.json` / `students_map.json` trừ khi người dùng yêu cầu rõ ràng.
6. **Không sửa code khi đang ở bước khảo sát/lập kế hoạch**: Nếu người dùng chỉ yêu cầu phân tích, lập plan hoặc viết tài liệu, tuyệt đối không chỉnh sửa tệp mã nguồn.

---

## 3. Quy trình Build & Đồng bộ phiên bản chuẩn

### Biên dịch nhanh (kiểm tra C++ Release x64)
```powershell
$cmake = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
if (-not (Test-Path $cmake)) { $cmake = "cmake" }
& $cmake -B build -A x64; if ($LASTEXITCODE -eq 0) { & $cmake --build build --config Release }
```

### Biên dịch & Đóng gói hoàn chỉnh (khuyên dùng trước khi phát hành)
```powershell
powershell -ExecutionPolicy Bypass -File .\build_release.ps1
```
- Đầu ra: `installer\Output\LabManager_Setup.exe` và `installer\Output\lab_agent.exe`.
- Luôn chạy build để xác minh **sau mọi thay đổi C++** trước khi báo hoàn tất.

### Checklist đồng bộ khi nâng phiên bản (`X.Y.Z`)
Cập nhật đồng bộ tất cả các vị trí sau:
1. `common/protocol.h` (`kAppVersion`)
2. `CMakeLists.txt` (`project(LabManager VERSION ...)`)
3. `version.json` (`version` & `release_notes`)
4. `installer/LabManager.iss` (`#define MyAppVersion`)
5. `installer/setup_student_account.ps1` (dòng log phiên bản)
6. `server/web/index.html` (nhãn phiên bản mặc định `#verLabel`)
7. `README.md`

---

## 4. Các tệp nhạy cảm cần đặc biệt cẩn trọng

### `common/protocol.h` & `common/protocol.cpp`
- Định nghĩa hợp đồng giao tiếp giữa `lab_server.exe`, `lab_agent.exe` và `lab_service.exe`.
- Thay đổi tên trường JSON, cổng mặc định (`8000`, `8888`, `18080`) hoặc tên Pipe/Service/Registry có thể **làm mất kết nối toàn bộ máy học sinh đang chạy bản cũ**.
- `JsonGetString/Int/Bool` là parser phẳng cấp 1: không dựa vào nó để đọc cấu trúc JSON lồng sâu phức tạp.

### `common/win_security.h` & `common/win_security.cpp`
- Trực tiếp chỉnh sửa `HKLM` Registry, Group Policy Chrome/Edge và **Windows Defender Firewall Outbound (`blockoutbound`)**.
- Sai sót ở `BuildPacScript()`, `ApplySystemNetPolicy()`, `GetLocalLanSubnets()` hoặc `ApplyWindowsFirewallNetLock()` có thể **khóa chết toàn bộ mạng máy học sinh** (không kết nối lại được máy Giáo viên).
- Luôn đảm bảo `127.0.0.0/8`, DHCP, DNS, `lab_agent.exe`, `lab_service.exe` và IP Server luôn có đường đi khi `NetLocked = true`.

### `common/net_discovery.cpp`
- Quyết định khả năng vượt lỗi Cold Boot và tách phòng qua `LabCode`.
- Không làm chậm vòng lặp dò tìm hoặc phá cơ chế hủy nhanh qua `cancelFlag`.

### `service/lab_service.cpp`
- Chạy ở quyền **`SYSTEM`** — mọi lỗ hổng input trên Named Pipe (`\\.\pipe\LabManagerSvc`) đều là rủi ro leo thang đặc quyền.
- Không chạy tác vụ nặng (tải file, cài MSI, chạy `netsh` nhiều lần) trực tiếp trên luồng `PipeControlThread` hoặc `WatchdogLoop`; phải đẩy sang luồng worker riêng (`FirewallWorkerThread`, `InstallWorkerThread`).
- Khi chỉnh logic khóa Wi-Fi, luôn kiểm tra trường hợp phòng máy dùng cáp LAN (`wifi_lock_enabled = false` hoặc `wifi_ssid` rỗng) để không tự cắt mạng.

### `agent/lab_agent.cpp` & `agent/lock_overlay.cpp`
- `DisconnectLockMonitorLoop` tự khóa toàn màn hình sau 15s mất kết nối (ân hạn 10s) và `LockOverlay` cài `WH_KEYBOARD_LL`.
- **Luôn giữ cơ chế miễn tự khóa cho `IsCurrentUserAdmin()`** để giáo viên/kỹ thuật viên luôn có đường vào tài khoản `admin` cứu hộ khi sự cố mạng xảy ra.

### `server/lab_server.cpp`
- Phân tách rạch ròi giữa endpoint quản trị trình duyệt GV (kiểm tra `IsRequestAuthenticated`) và endpoint cho máy học sinh (`/ws/<id>`, `/pac/*`, `/updates/lab_agent.exe`, `/packages/<filename>`). **Tuyệt đối không yêu cầu cookie đăng nhập GV ở các route của máy học sinh.**
- Mọi đường dẫn nhận tên file từ client phải đi qua kiểm tra an toàn (chống path traversal `..`, `/`, `\`).

### `installer/LabManager.iss` & `installer/setup_student_account.ps1`
- Thao tác xóa local user, ghi AppLocker/SRP, đặt mật khẩu `admin`, bật AutoLogon `HocSinh`, đổi ACL thư mục cài đặt.
- **Tuyệt đối không chặn `Administrators` (`S-1-5-32-544`) hoặc `SYSTEM` (`S-1-5-18`)** trong AppLocker/SRP, và luôn giữ danh sách trắng tài khoản hệ thống (`Administrator`, `DefaultAccount`, `Guest`, `WDAGUtilityAccount`, `admin`, `HocSinh`).

---

## 5. Lưu ý triển khai khi báo cáo kết quả cho người dùng

- Nếu có sửa `lab_service.exe` hoặc `lab_server.exe`, phải nhắc rõ người dùng **cài lại `LabManager_Setup.exe`** (vì tính năng **Cập nhật OTA** hiện tại chỉ thay nóng `lab_agent.exe`).
- Luôn nêu rõ phạm vi đã kiểm chứng (build thành công vs. đã test trên máy thật) và không tuyên bố đã chạy thử tính năng hệ thống (`SYSTEM`/Firewall/Wi-Fi/MSI) nếu chỉ mới biên dịch.
