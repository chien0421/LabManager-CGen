// Khai bao dinh dang goi tin giao tiep Server <-> Agent/Service
#pragma once

#include <cstdint>
#include <string>

namespace lm {

constexpr uint16_t kDefaultServerPort = 8000;
constexpr uint16_t kDiscoveryPort = 8888;
constexpr wchar_t kServiceName[] = L"LabManagerService";
constexpr wchar_t kServicePipeName[] = L"\\\\.\\pipe\\LabManagerSvc";
constexpr wchar_t kRegConfigPath[] = L"SOFTWARE\\LabManager";

struct SystemConfig {
  int station_id = 1;
  std::string server_ip = "s420.local";
  uint16_t server_port = kDefaultServerPort;
  std::string auth_token;
  std::string version = "1.0.0";
  bool net_locked = true;
};

// Chuyển đổi chuỗi UTF-8 <-> UTF-16 (Windows Wide)
std::wstring Utf8ToWide(const std::string& utf8);
std::string WideToUtf8(const std::wstring& wide);

// Trích xuất giá trị trường đơn giản từ chuỗi JSON phẳng
std::string JsonGetString(const std::string& json, const std::string& key,
                          const std::string& defaultVal = "");
int JsonGetInt(const std::string& json, const std::string& key, int defaultVal = 0);
bool JsonGetBool(const std::string& json, const std::string& key, bool defaultVal = false);
std::string JsonEscape(const std::string& raw);

}  // namespace lm