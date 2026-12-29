// Tien ich Registry HKLM, Firewall Outbound Net-Lock, PAC Script, DPI & kiem tra SHA256 OTA
#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include "common/protocol.h"

namespace lm {

struct LanSubnet {
  std::string network;
  std::string mask;
  std::string cidr;
};

// Tự động phát hiện các dải mạng LAN IPv4 nội bộ đang hoạt động (thay cho hardcode subnet)
std::vector<LanSubnet> GetLocalLanSubnets();

// Đọc & ghi cấu hình hệ thống tại HKLM\SOFTWARE\LabManager
SystemConfig LoadSystemConfig();
bool SaveSystemConfig(const SystemConfig& cfg);

// Đọc & ghi nhanh LastServerIP tại HKLM\SOFTWARE\LabManager\LastServerIP
std::string LoadLastServerIp();
bool SaveLastServerIp(const std::string& ip);

// Kiểm tra hostname có thuộc mạng nội bộ hoặc danh sách trắng hay không
bool IsHostAllowedByWhitelist(const std::string& host, const std::string& serverIp,
                              const std::string& whitelistCsv);

// Tạo nội dung script PAC dựa trên trạng thái khóa và danh sách tên miền cho phép
std::string BuildPacScript(bool restrictNet, const std::string& serverIp,
                           const std::string& whitelistCsv, uint16_t localProxyPort = 0);

// Cưỡng chế khóa/mở Internet ở cấp hệ thống (Proxy PAC + Chrome/Edge Policy chống QUIC/DoH)
bool ApplySystemNetPolicy(bool restrictNet, const std::wstring& pacUrl);

// Kiểm tra xem chính sách mạng trong Registry có bị can thiệp không và tự khôi phục
bool VerifyAndHealNetPolicy(bool restrictNet, const std::wstring& pacUrl);

// Cưỡng chế khóa/mở Internet ở tầng kernel bằng Windows Defender Firewall Outbound (quyền SYSTEM)
bool ApplyWindowsFirewallNetLock(bool restrictNet, const std::string& serverIp,
                                 const std::string& lastServerIp, const std::string& whitelistCsv,
                                 bool forceFullReapply = false);

// Chạy lệnh ẩn (CREATE_NO_WINDOW) và tùy chọn thu stdout
bool RunHiddenProcess(const std::wstring& cmdLine, uint32_t timeoutMs = 10000,
                      std::string* outStdout = nullptr);

// Tính mã băm SHA-256 của file hoặc chuỗi (dùng xác thực gói OTA & mật khẩu Dashboard)
std::string ComputeFileSha256(const std::wstring& filePath);
std::string ComputeStringSha256(const std::string& input);

// Sinh chuỗi hex ngẫu nhiên an toàn bằng CryptGenRandom (dùng cho session cookie & salt)
std::string GenerateRandomHexToken(size_t numBytes = 24);

// Lấy đường dẫn thư mục chứa file .exe hiện tại và thư mục dữ liệu chung (%ProgramData%\LabManager-CGen)
std::wstring GetCurrentExecutableDir();
std::wstring GetServerDataDir();

// Bật DPI Awareness (Per-Monitor v2) để chụp ảnh và hiển thị sắc nét trên màn hình Windows 11
void EnableDpiAwareness();

// Ghi log chẩn đoán gọn nhẹ vào %ProgramData%\LabManager-CGen (tự xoay vòng khi > 256KB)
void AppendDiagnosticLog(const wchar_t* fileName, const std::string& line);

}  // namespace lm
