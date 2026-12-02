// Tien ich Registry HKLM, NTFS ACL, PAC Script, DPI & kiem tra SHA256 OTA
#pragma once

#include <string>
#include "common/protocol.h"

namespace lm {

// Đọc & ghi cấu hình hệ thống tại HKLM\SOFTWARE\LabManager
SystemConfig LoadSystemConfig();
bool SaveSystemConfig(const SystemConfig& cfg);

// Tạo nội dung script PAC dựa trên trạng thái khóa và danh sách tên miền cho phép
std::string BuildPacScript(bool restrictNet, const std::string& serverIp,
                           const std::string& whitelistCsv);

// Cưỡng chế khóa/mở Internet ở cấp hệ thống (Proxy PAC + Chrome/Edge Policy chống QUIC/DoH)
bool ApplySystemNetPolicy(bool restrictNet, const std::wstring& pacUrl);

// Kiểm tra xem chính sách mạng trong Registry có bị can thiệp không và tự khôi phục
bool VerifyAndHealNetPolicy(bool restrictNet, const std::wstring& pacUrl);

// Tính mã băm SHA-256 của file (dùng xác thực gói cập nhật OTA)
std::string ComputeFileSha256(const std::wstring& filePath);

// Lấy đường dẫn thư mục chứa file .exe hiện tại và thư mục dữ liệu chung (%ProgramData%\LabManager-CGen)
std::wstring GetCurrentExecutableDir();
std::wstring GetServerDataDir();

// Bật DPI Awareness (Per-Monitor v2) để chụp ảnh và hiển thị sắc nét trên màn hình Windows 11
void EnableDpiAwareness();

// Ghi log chẩn đoán gọn nhẹ vào %ProgramData%\LabManager-CGen (tự xoay vòng khi > 256KB)
void AppendDiagnosticLog(const wchar_t* fileName, const std::string& line);

}  // namespace lm
