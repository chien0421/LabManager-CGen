// Tien ich Registry HKLM, NTFS ACL va kiem tra SHA256 OTA
#pragma once

#include <string>
#include "common/protocol.h"

namespace lm {

// Đọc & ghi cấu hình hệ thống tại HKLM\SOFTWARE\LabManager
SystemConfig LoadSystemConfig();
bool SaveSystemConfig(const SystemConfig& cfg);

// Cưỡng chế khóa/mở Internet ở cấp hệ thống (Proxy PAC + Chrome/Edge Policy chống QUIC/DoH)
bool ApplySystemNetPolicy(bool restrictToCanvas, const std::string& serverIp, uint16_t serverPort);

// Kiểm tra xem chính sách mạng trong Registry có bị can thiệp không và tự khôi phục
bool VerifyAndHealNetPolicy(bool restrictToCanvas, const std::string& serverIp, uint16_t serverPort);

// Tính mã băm SHA-256 của file (dùng xác thực gói cập nhật OTA)
std::string ComputeFileSha256(const std::wstring& filePath);

// Lấy đường dẫn thư mục chứa file .exe hiện tại
std::wstring GetCurrentExecutableDir();

}  // namespace lm