// Khai bao dinh dang goi tin giao tiep Server <-> Agent/Service
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace lm {

constexpr char kAppVersion[] = "1.3.0";
constexpr uint16_t kDefaultServerPort = 8000;
constexpr uint16_t kDiscoveryPort = 8888;
constexpr uint16_t kDefaultPacPort = 18080;
constexpr int kMaxStations = 64;
constexpr wchar_t kServiceName[] = L"LabManagerService";
constexpr wchar_t kServicePipeName[] = L"\\\\.\\pipe\\LabManagerSvc";
constexpr wchar_t kRegConfigPath[] = L"SOFTWARE\\LabManager";
constexpr char kDefaultWifiSsid[] = "NSHM-STAFF";

constexpr char kDefaultWhitelistCsv[] =
    "4015.instructure.com,*.instructure.com,*.canvaslms.com,*.cloudfront.net,"
    "login.microsoftonline.com,accounts.google.com,"
    "*.instructuremedia.com,*.inscloudgate.net,*.canvas-user-content.com,"
    "*.amazonaws.com,*.msauth.net,*.msftauth.net,login.live.com,"
    "apis.google.com,*.gstatic.com,*.googleapis.com";

struct SystemConfig {
  int station_id = 1;
  std::string server_ip = "s420.local";
  std::string last_server_ip;
  uint16_t server_port = kDefaultServerPort;
  std::string auth_token;
  std::string version = kAppVersion;
  bool net_locked = true;
  std::string whitelist_csv = kDefaultWhitelistCsv;
  bool wifi_lock_enabled = true;
  std::string wifi_ssid = kDefaultWifiSsid;
};

// Chuyển đổi chuỗi UTF-8 <-> UTF-16 (Windows Wide)
std::wstring Utf8ToWide(const std::string& utf8);
std::string WideToUtf8(const std::wstring& wide);

// Tiện ích chuỗi & so sánh phiên bản SemVer (trả về >0 nếu a > b, 0 nếu bằng, <0 nếu a < b)
std::string Trim(const std::string& s);
std::vector<std::string> SplitCsv(const std::string& csv);
int CompareSemVer(const std::string& a, const std::string& b);

// Trích xuất giá trị trường đơn giản từ chuỗi JSON phẳng
std::string JsonGetString(const std::string& json, const std::string& key,
                          const std::string& defaultVal = "");
int JsonGetInt(const std::string& json, const std::string& key, int defaultVal = 0);
bool JsonGetBool(const std::string& json, const std::string& key, bool defaultVal = false);
std::string JsonEscape(const std::string& raw);

}  // namespace lm
