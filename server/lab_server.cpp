#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <winhttp.h>
#include <shellapi.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "agent/screen_stream.h"
#include "common/app_catalog.h"
#include "common/net_discovery.h"
#include "common/protocol.h"
#include "common/win_security.h"

namespace {

constexpr int kMaxStations = lm::kMaxStations;
constexpr uint16_t kServerPort = lm::kDefaultServerPort;
constexpr wchar_t kGithubHost[] = L"github.com";
constexpr wchar_t kGithubLatestReleasePath[] =
    L"/chien0421/LabManager-CGen/releases/latest/download/lab_agent.exe";
constexpr wchar_t kGithubRawVersionHost[] = L"raw.githubusercontent.com";
constexpr wchar_t kGithubRawVersionPath[] =
    L"/chien0421/LabManager-CGen/main/version.json";

struct StationState {
  int id = 0;
  SOCKET sock = INVALID_SOCKET;
  bool online = false;
  bool locked = false;
  bool netLocked = true;
  bool netSynced = false;
  std::string version = lm::kAppVersion;
  std::string ip;
  std::vector<uint8_t> lastThumb;
  std::string appsJson = "[]";
  std::map<std::string, std::string> installState;
  std::map<std::string, std::string> installMsg;
  std::mutex sendMutex;
};

std::mutex g_cfgMutex;
std::string g_labName = "Phòng Tin Học S420";
std::string g_labCode;
std::string g_whitelistCsv = lm::kDefaultWhitelistCsv;
std::string g_packagesDir = "D:\\LabApps";
bool g_wifiLockEnabled = true;
std::string g_wifiSsid = lm::kDefaultWifiSsid;
std::string g_adminPasswordSalt;
std::string g_adminPasswordHash;

std::mutex g_authMutex;
std::set<std::string> g_validSessions;

constexpr size_t kMaxConcurrentInstalls = 5;

struct BatchInstallItem {
  int station_id = 0;
  std::string app_id;
  std::string pkg_file;
  std::string db_password;
};

std::mutex g_batchMutex;
std::deque<BatchInstallItem> g_batchQueue;
std::map<int, std::chrono::steady_clock::time_point> g_batchActiveStations;

StationState g_stations[kMaxStations + 1];

std::mutex g_dashMutex;
std::vector<SOCKET> g_dashSockets;

std::atomic<bool> g_stopServer{false};
std::atomic<bool> g_netLocked{true};
std::atomic<bool> g_teacherBroadcasting{false};
std::atomic<int> g_studentPresentId{0};
std::atomic<int> g_zoomedStationId{0};
std::atomic<int> g_remoteControlStationId{0};
std::atomic<int> g_streamHeight{900};

std::string g_latestAvailableVersion = lm::kAppVersion;
std::string g_otaAgentSha256;
std::wstring g_dataDir;

std::string ReadFileBytes(const std::wstring& path) {
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs) return "";
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

bool WriteFileBytes(const std::wstring& path, const std::string& content) {
  std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
  if (!ofs) return false;
  ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
  ofs.flush();
  return ofs.good();
}

void SaveServerConfig() {
  std::lock_guard<std::mutex> lock(g_cfgMutex);
  std::ostringstream oss;
  oss << "{\n"
      << "  \"config_version\": 4,\n"
      << "  \"lab_name\": \"" << lm::JsonEscape(g_labName) << "\",\n"
      << "  \"lab_code\": \"" << lm::JsonEscape(g_labCode) << "\",\n"
      << "  \"packages_dir\": \"" << lm::JsonEscape(g_packagesDir) << "\",\n"
      << "  \"net_locked\": " << (g_netLocked.load() ? "true" : "false") << ",\n"
      << "  \"stream_height\": " << g_streamHeight.load() << ",\n"
      << "  \"wifi_lock_enabled\": " << (g_wifiLockEnabled ? "true" : "false") << ",\n"
      << "  \"wifi_ssid\": \"" << lm::JsonEscape(g_wifiSsid) << "\",\n"
      << "  \"admin_password_salt\": \"" << lm::JsonEscape(g_adminPasswordSalt) << "\",\n"
      << "  \"admin_password_hash\": \"" << lm::JsonEscape(g_adminPasswordHash) << "\",\n"
      << "  \"whitelist\": \"" << lm::JsonEscape(g_whitelistCsv) << "\"\n"
      << "}\n";
  WriteFileBytes(g_dataDir + L"\\server_config.json", oss.str());
}

void LoadServerConfig() {
  std::string raw = ReadFileBytes(g_dataDir + L"\\server_config.json");
  if (raw.empty()) return;
  bool upgraded = false;
  {
    std::lock_guard<std::mutex> lock(g_cfgMutex);
    int cfgVer = lm::JsonGetInt(raw, "config_version", 1);
    std::string name = lm::JsonGetString(raw, "lab_name");
    if (!name.empty()) g_labName = name;
    g_labCode = lm::JsonGetString(raw, "lab_code");
    std::string pkgDir = lm::Trim(lm::JsonGetString(raw, "packages_dir"));
    if (!pkgDir.empty()) g_packagesDir = pkgDir;
    g_netLocked.store(lm::JsonGetBool(raw, "net_locked", true));
    int h = lm::JsonGetInt(raw, "stream_height", 900);
    if (h == 720 || h == 900 || h == 1080) g_streamHeight.store(h);
    std::string wl = lm::JsonGetString(raw, "whitelist");
    if (!wl.empty()) g_whitelistCsv = wl;
    g_wifiLockEnabled = lm::JsonGetBool(raw, "wifi_lock_enabled", true);
    if (raw.find("\"wifi_ssid\"") != std::string::npos) {
      g_wifiSsid = lm::Trim(lm::JsonGetString(raw, "wifi_ssid"));
    }
    g_adminPasswordSalt = lm::JsonGetString(raw, "admin_password_salt");
    g_adminPasswordHash = lm::JsonGetString(raw, "admin_password_hash");

    // Nâng cấp tự động lên v1.4.0: xóa mã phòng (tránh lỗi 403 lệch mã cho phòng đơn S420) & chuẩn hóa Canvas domains
    if (cfgVer < 4) {
      g_labCode.clear();
      static const char* kRequiredCanvasDomains[] = {
          "4015.instructure.com",
          "*.instructure.com",
          "*.canvaslms.com",
          "*.cloudfront.net",
          "login.microsoftonline.com",
          "accounts.google.com",
      };
      for (const char* dom : kRequiredCanvasDomains) {
        if (g_whitelistCsv.find(dom) == std::string::npos) {
          if (!g_whitelistCsv.empty()) g_whitelistCsv += ",";
          g_whitelistCsv += dom;
        }
      }
      upgraded = true;
    }
  }
  if (upgraded) SaveServerConfig();
}

bool IsAuthEnabled() {
  std::lock_guard<std::mutex> lock(g_cfgMutex);
  return !g_adminPasswordHash.empty();
}

bool VerifyAdminPassword(const std::string& plain) {
  std::string salt, hash;
  {
    std::lock_guard<std::mutex> lock(g_cfgMutex);
    salt = g_adminPasswordSalt;
    hash = g_adminPasswordHash;
  }
  if (hash.empty()) return true;
  std::string computed = lm::ComputeStringSha256(salt + ":" + plain);
  return _stricmp(computed.c_str(), hash.c_str()) == 0;
}

std::string ExtractCookieValue(const std::map<std::string, std::string>& headers,
                               const std::string& cookieName) {
  auto it = headers.find("cookie");
  if (it == headers.end()) return "";
  std::stringstream ss(it->second);
  std::string part;
  while (std::getline(ss, part, ';')) {
    std::string t = lm::Trim(part);
    std::string prefix = cookieName + "=";
    if (t.rfind(prefix, 0) == 0) return t.substr(prefix.size());
  }
  return "";
}

bool IsRequestAuthenticated(const std::map<std::string, std::string>& headers) {
  if (!IsAuthEnabled()) return true;
  std::string tok = ExtractCookieValue(headers, "lm_session");
  if (tok.empty()) {
    auto it = headers.find("x-lab-session");
    if (it != headers.end()) tok = lm::Trim(it->second);
  }
  if (tok.empty()) return false;
  std::lock_guard<std::mutex> lock(g_authMutex);
  return g_validSessions.count(tok) > 0;
}

std::string UrlDecode(const std::string& s) {
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '%' && i + 2 < s.size()) {
      int val = 0;
      if (sscanf_s(s.c_str() + i + 1, "%2x", &val) == 1) {
        out.push_back(static_cast<char>(val));
        i += 2;
        continue;
      }
    } else if (s[i] == '+') {
      out.push_back(' ');
      continue;
    }
    out.push_back(s[i]);
  }
  return out;
}

void ConfigureSocketDefaults(SOCKET s, DWORD rcvTimeoutMs, DWORD sndTimeoutMs) {
  BOOL nodelay = TRUE;
  setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rcvTimeoutMs), sizeof(rcvTimeoutMs));
  setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&sndTimeoutMs), sizeof(sndTimeoutMs));
}

std::string Base64Encode(const uint8_t* data, size_t len) {
  static const char kTable[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  for (size_t i = 0; i < len; i += 3) {
    uint32_t v = static_cast<uint32_t>(data[i]) << 16;
    if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
    if (i + 2 < len) v |= static_cast<uint32_t>(data[i + 2]);
    out.push_back(kTable[(v >> 18) & 0x3F]);
    out.push_back(kTable[(v >> 12) & 0x3F]);
    out.push_back((i + 1 < len) ? kTable[(v >> 6) & 0x3F] : '=');
    out.push_back((i + 2 < len) ? kTable[v & 0x3F] : '=');
  }
  return out;
}

std::string ComputeWebSocketAccept(const std::string& clientKey) {
  std::string combined = clientKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
  HCRYPTPROV hProv = 0;
  HCRYPTHASH hHash = 0;
  std::string accept;
  if (CryptAcquireContextW(&hProv, nullptr, nullptr, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
    if (CryptCreateHash(hProv, CALG_SHA1, 0, 0, &hHash)) {
      CryptHashData(hHash, reinterpret_cast<const BYTE*>(combined.data()),
                    static_cast<DWORD>(combined.size()), 0);
      BYTE digest[20] = {};
      DWORD dLen = sizeof(digest);
      if (CryptGetHashParam(hHash, HP_HASHVAL, digest, &dLen, 0)) {
        accept = Base64Encode(digest, dLen);
      }
      CryptDestroyHash(hHash);
    }
    CryptReleaseContext(hProv, 0);
  }
  return accept;
}

bool SendAll(SOCKET s, const void* buf, size_t len) {
  const char* p = static_cast<const char*>(buf);
  size_t sent = 0;
  while (sent < len) {
    int n = send(s, p + sent, static_cast<int>(len - sent), 0);
    if (n <= 0) return false;
    sent += static_cast<size_t>(n);
  }
  return true;
}

bool RecvAll(SOCKET s, void* buf, size_t len) {
  char* p = static_cast<char*>(buf);
  size_t got = 0;
  while (got < len) {
    int n = recv(s, p + got, static_cast<int>(len - got), 0);
    if (n <= 0) return false;
    got += static_cast<size_t>(n);
  }
  return true;
}

bool WsSendFrame(SOCKET s, uint8_t opcode, const void* payload, size_t len) {
  if (s == INVALID_SOCKET) return false;
  std::vector<uint8_t> frame;
  frame.reserve(10 + len);
  frame.push_back(static_cast<uint8_t>(0x80 | (opcode & 0x0F)));
  if (len <= 125) {
    frame.push_back(static_cast<uint8_t>(len));
  } else if (len <= 65535) {
    frame.push_back(126);
    frame.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
    frame.push_back(static_cast<uint8_t>(len & 0xFF));
  } else {
    frame.push_back(127);
    for (int i = 7; i >= 0; --i) {
      frame.push_back(static_cast<uint8_t>((static_cast<uint64_t>(len) >> (i * 8)) & 0xFF));
    }
  }
  if (len > 0) {
    const auto* p = static_cast<const uint8_t*>(payload);
    frame.insert(frame.end(), p, p + len);
  }
  return SendAll(s, frame.data(), frame.size());
}

void SendToStationText(int stationId, const std::string& json) {
  if (stationId < 1 || stationId > kMaxStations) return;
  std::lock_guard<std::mutex> lock(g_stations[stationId].sendMutex);
  if (g_stations[stationId].online && g_stations[stationId].sock != INVALID_SOCKET) {
    WsSendFrame(g_stations[stationId].sock, 0x01, json.data(), json.size());
  }
}

void BroadcastToAllStationsText(const std::string& json, int excludeId = 0) {
  for (int i = 1; i <= kMaxStations; ++i) {
    if (i == excludeId) continue;
    SendToStationText(i, json);
  }
}

void BroadcastToAllStationsBinary(const std::vector<uint8_t>& bin, int excludeId = 0) {
  if (bin.empty()) return;
  for (int i = 1; i <= kMaxStations; ++i) {
    if (i == excludeId) continue;
    std::lock_guard<std::mutex> lock(g_stations[i].sendMutex);
    if (g_stations[i].online && g_stations[i].sock != INVALID_SOCKET) {
      WsSendFrame(g_stations[i].sock, 0x02, bin.data(), bin.size());
    }
  }
}

void NotifyDashboardsText(const std::string& json) {
  std::lock_guard<std::mutex> lock(g_dashMutex);
  for (auto it = g_dashSockets.begin(); it != g_dashSockets.end();) {
    if (!WsSendFrame(*it, 0x01, json.data(), json.size())) {
      shutdown(*it, SD_BOTH);
      it = g_dashSockets.erase(it);
    } else {
      ++it;
    }
  }
}

void NotifyDashboardsBinary(int stationId, const std::vector<uint8_t>& jpeg) {
  if (jpeg.empty()) return;
  std::vector<uint8_t> pkt(1 + jpeg.size());
  pkt[0] = static_cast<uint8_t>(stationId);
  std::memcpy(pkt.data() + 1, jpeg.data(), jpeg.size());

  std::lock_guard<std::mutex> lock(g_dashMutex);
  for (auto it = g_dashSockets.begin(); it != g_dashSockets.end();) {
    if (!WsSendFrame(*it, 0x02, pkt.data(), pkt.size())) {
      shutdown(*it, SD_BOTH);
      it = g_dashSockets.erase(it);
    } else {
      ++it;
    }
  }
}

std::string BuildNetLockCommandJson() {
  std::string wl;
  {
    std::lock_guard<std::mutex> lock(g_cfgMutex);
    wl = g_whitelistCsv;
  }
  return std::string("{\"type\":\"net_lock\",\"restrict\":") +
         (g_netLocked.load() ? "true" : "false") +
         ",\"whitelist\":\"" + lm::JsonEscape(wl) + "\"}";
}

std::string BuildWifiConfigCommandJson() {
  bool enabled = true;
  std::string ssid;
  {
    std::lock_guard<std::mutex> lock(g_cfgMutex);
    enabled = g_wifiLockEnabled;
    ssid = g_wifiSsid;
  }
  return std::string("{\"type\":\"wifi_config\",\"enabled\":") +
         (enabled ? "true" : "false") +
         ",\"ssid\":\"" + lm::JsonEscape(ssid) + "\"}";
}

bool DirExistsW(const std::wstring& path) {
  DWORD attr = GetFileAttributesW(path.c_str());
  return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY);
}

std::vector<std::wstring> GetPackageSearchDirs() {
  std::vector<std::wstring> dirs;
  std::string cfgDir;
  {
    std::lock_guard<std::mutex> lock(g_cfgMutex);
    cfgDir = g_packagesDir;
  }
  if (!cfgDir.empty()) {
    std::wstring wCfg = lm::Utf8ToWide(cfgDir);
    if (DirExistsW(wCfg)) dirs.push_back(wCfg);
  }
  if (DirExistsW(L"D:\\LabApps")) {
    bool already = false;
    for (const auto& d : dirs) {
      if (_wcsicmp(d.c_str(), L"D:\\LabApps") == 0) already = true;
    }
    if (!already) dirs.push_back(L"D:\\LabApps");
  }
  std::wstring defaultPkg = g_dataDir + L"\\packages";
  CreateDirectoryW(defaultPkg.c_str(), nullptr);
  bool hasDef = false;
  for (const auto& d : dirs) {
    if (_wcsicmp(d.c_str(), defaultPkg.c_str()) == 0) hasDef = true;
  }
  if (!hasDef) dirs.push_back(defaultPkg);
  return dirs;
}

std::wstring ResolvePackageFullPath(const std::string& filename) {
  if (!lm::IsSafePackageFilename(filename)) return L"";
  std::wstring wName = lm::Utf8ToWide(filename);
  for (const auto& dir : GetPackageSearchDirs()) {
    std::wstring full = dir + L"\\" + wName;
    DWORD attr = GetFileAttributesW(full.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
      return full;
    }
  }
  return L"";
}

std::string FindMatchingPackageAcrossDirs(const std::string& appId) {
  for (const auto& dir : GetPackageSearchDirs()) {
    std::string found = lm::FindMatchingPackageFile(dir, appId);
    if (!found.empty()) return found;
  }
  return "";
}

void PumpBatchInstallQueue() {
  std::vector<BatchInstallItem> toDispatch;
  {
    std::lock_guard<std::mutex> lock(g_batchMutex);
    auto now = std::chrono::steady_clock::now();
    // Dọn các máy đã offline hoặc quá thời gian chờ 12 phút
    for (auto it = g_batchActiveStations.begin(); it != g_batchActiveStations.end();) {
      bool stillOnline = false;
      {
        std::lock_guard<std::mutex> stLock(g_stations[it->first].sendMutex);
        stillOnline = g_stations[it->first].online;
      }
      auto elapsedSec = std::chrono::duration_cast<std::chrono::seconds>(now - it->second).count();
      if (!stillOnline || elapsedSec > 720) {
        it = g_batchActiveStations.erase(it);
      } else {
        ++it;
      }
    }

    // Phát lệnh cho tối đa kMaxConcurrentInstalls (5) máy cùng lúc để tránh nghẽn Wi-Fi NSHM-STAFF
    for (auto it = g_batchQueue.begin();
         it != g_batchQueue.end() && g_batchActiveStations.size() < kMaxConcurrentInstalls;) {
      int stId = it->station_id;
      bool isOnline = false;
      {
        std::lock_guard<std::mutex> stLock(g_stations[stId].sendMutex);
        isOnline = g_stations[stId].online;
      }
      if (!isOnline) {
        it = g_batchQueue.erase(it);
        continue;
      }
      if (g_batchActiveStations.count(stId) > 0) {
        ++it;
        continue;
      }
      toDispatch.push_back(*it);
      g_batchActiveStations[stId] = now;
      it = g_batchQueue.erase(it);
    }
  }

  for (const auto& item : toDispatch) {
    {
      std::lock_guard<std::mutex> stLock(g_stations[item.station_id].sendMutex);
      g_stations[item.station_id].installState[item.app_id] = "downloading";
      g_stations[item.station_id].installMsg[item.app_id] = "Dang gui lenh cai dat (theo lo 5 may)...";
    }
    std::string cmd = "{\"type\":\"install_app\",\"app_id\":\"" + lm::JsonEscape(item.app_id) +
                      "\",\"pkg_file\":\"" + lm::JsonEscape(item.pkg_file) +
                      "\",\"db_password\":\"" + lm::JsonEscape(item.db_password) + "\"}";
    SendToStationText(item.station_id, cmd);
  }
}

std::string BuildPackagesListJson() {
  auto dirs = GetPackageSearchDirs();
  std::ostringstream dirLabel;
  for (size_t i = 0; i < dirs.size(); ++i) {
    if (i > 0) dirLabel << " ; ";
    dirLabel << lm::WideToUtf8(dirs[i]);
  }

  std::ostringstream oss;
  oss << "{\"packages_dir\":\"" << lm::JsonEscape(dirLabel.str()) << "\",\"supported_apps\":[";
  const auto& apps = lm::GetSupportedApps();
  for (size_t i = 0; i < apps.size(); ++i) {
    if (i > 0) oss << ",";
    oss << "{\"id\":\"" << lm::JsonEscape(apps[i].id)
        << "\",\"name\":\"" << lm::JsonEscape(apps[i].display_name)
        << "\",\"winget_id\":\"" << lm::JsonEscape(apps[i].winget_id) << "\"}";
  }
  oss << "],\"files\":[";

  std::set<std::string> seenLower;
  bool first = true;
  for (const auto& dir : dirs) {
    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) continue;
    std::string dirUtf8 = lm::WideToUtf8(dir);
    do {
      if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
      std::string fname = lm::WideToUtf8(fd.cFileName);
      if (!lm::IsSafePackageFilename(fname)) continue;
      std::string lower = fname;
      std::transform(lower.begin(), lower.end(), lower.begin(),
                     [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
      if (!seenLower.insert(lower).second) continue;

      ULARGE_INTEGER sz{};
      sz.LowPart = fd.nFileSizeLow;
      sz.HighPart = fd.nFileSizeHigh;
      std::string matched = lm::MatchPackageToAppId(fname);
      if (!first) oss << ",";
      first = false;
      oss << "{\"name\":\"" << lm::JsonEscape(fname)
          << "\",\"size\":" << sz.QuadPart
          << ",\"source\":\"" << lm::JsonEscape(dirUtf8)
          << "\",\"app_id\":\"" << lm::JsonEscape(matched) << "\"}";
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
  }
  oss << "]}";
  return oss.str();
}

std::string BuildConfigJson() {
  std::lock_guard<std::mutex> lock(g_cfgMutex);
  std::ostringstream oss;
  oss << "{\"lab_name\":\"" << lm::JsonEscape(g_labName)
      << "\",\"lab_code\":\"" << lm::JsonEscape(g_labCode)
      << "\",\"packages_dir\":\"" << lm::JsonEscape(g_packagesDir)
      << "\",\"whitelist\":\"" << lm::JsonEscape(g_whitelistCsv)
      << "\",\"wifi_lock_enabled\":" << (g_wifiLockEnabled ? "true" : "false")
      << ",\"wifi_ssid\":\"" << lm::JsonEscape(g_wifiSsid)
      << "\",\"auth_enabled\":" << (!g_adminPasswordHash.empty() ? "true" : "false")
      << ",\"max_stations\":" << kMaxStations << "}";
  return oss.str();
}

std::string BuildStatusJson() {
  std::string labName, labCode, wl, wifiSsid, pkgDir;
  bool wifiEnabled = true, authEnabled = false;
  {
    std::lock_guard<std::mutex> lock(g_cfgMutex);
    labName = g_labName;
    labCode = g_labCode;
    wl = g_whitelistCsv;
    pkgDir = g_packagesDir;
    wifiEnabled = g_wifiLockEnabled;
    wifiSsid = g_wifiSsid;
    authEnabled = !g_adminPasswordHash.empty();
  }
  size_t batchActive = 0, batchPending = 0;
  {
    std::lock_guard<std::mutex> bLock(g_batchMutex);
    batchActive = g_batchActiveStations.size();
    batchPending = g_batchQueue.size();
  }

  std::ostringstream oss;
  oss << "{\"type\":\"status\",\"server_version\":\"" << lm::kAppVersion
      << "\",\"latest_version\":\"" << lm::JsonEscape(g_latestAvailableVersion)
      << "\",\"lab_name\":\"" << lm::JsonEscape(labName)
      << "\",\"lab_code\":\"" << lm::JsonEscape(labCode)
      << "\",\"packages_dir\":\"" << lm::JsonEscape(pkgDir)
      << "\",\"whitelist\":\"" << lm::JsonEscape(wl)
      << "\",\"wifi_lock_enabled\":" << (wifiEnabled ? "true" : "false")
      << ",\"wifi_ssid\":\"" << lm::JsonEscape(wifiSsid)
      << "\",\"auth_enabled\":" << (authEnabled ? "true" : "false")
      << ",\"batch_active\":" << batchActive
      << ",\"batch_pending\":" << batchPending
      << ",\"max_stations\":" << kMaxStations
      << ",\"net_locked\":" << (g_netLocked.load() ? "true" : "false")
      << ",\"teacher_bcast\":" << (g_teacherBroadcasting.load() ? "true" : "false")
      << ",\"student_present\":" << g_studentPresentId.load()
      << ",\"remote_control\":" << g_remoteControlStationId.load()
      << ",\"height\":" << g_streamHeight.load() << ",\"stations\":[";

  for (int i = 1; i <= kMaxStations; ++i) {
    if (i > 1) oss << ",";
    std::lock_guard<std::mutex> lock(g_stations[i].sendMutex);
    oss << "{\"id\":" << i
        << ",\"online\":" << (g_stations[i].online ? "true" : "false")
        << ",\"locked\":" << (g_stations[i].locked ? "true" : "false")
        << ",\"net_locked\":" << (g_stations[i].netLocked ? "true" : "false")
        << ",\"net_synced\":" << (g_stations[i].netSynced ? "true" : "false")
        << ",\"version\":\"" << lm::JsonEscape(g_stations[i].version) << "\""
        << ",\"ip\":\"" << lm::JsonEscape(g_stations[i].ip) << "\""
        << ",\"apps\":" << (g_stations[i].appsJson.empty() ? "[]" : g_stations[i].appsJson)
        << ",\"install_status\":{";
    bool firstSt = true;
    for (const auto& kv : g_stations[i].installState) {
      if (!firstSt) oss << ",";
      firstSt = false;
      std::string msg = g_stations[i].installMsg.count(kv.first) ? g_stations[i].installMsg[kv.first] : "";
      oss << "\"" << lm::JsonEscape(kv.first) << "\":{\"state\":\"" << lm::JsonEscape(kv.second)
          << "\",\"message\":\"" << lm::JsonEscape(msg) << "\"}";
    }
    oss << "}}";
  }
  oss << "]}";
  return oss.str();
}

std::string HttpGetString(const wchar_t* host, const wchar_t* path) {
  std::string result;
  HINTERNET hSession = WinHttpOpen(L"LabManager-Server-OTA/1.2",
                                   WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, nullptr, nullptr, 0);
  if (!hSession) return result;
  WinHttpSetTimeouts(hSession, 4000, 4000, 8000, 8000);
  HINTERNET hConnect = WinHttpConnect(hSession, host, INTERNET_DEFAULT_HTTPS_PORT, 0);
  if (hConnect) {
    HINTERNET hReq = WinHttpOpenRequest(hConnect, L"GET", path, nullptr, WINHTTP_NO_REFERER,
                                        WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (hReq && WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                   WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hReq, nullptr)) {
      DWORD avail = 0;
      while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
        std::vector<char> buf(avail);
        DWORD readBytes = 0;
        if (WinHttpReadData(hReq, buf.data(), avail, &readBytes) && readBytes > 0) {
          result.append(buf.data(), readBytes);
        } else {
          break;
        }
      }
    }
    if (hReq) WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConnect);
  }
  WinHttpCloseHandle(hSession);
  return result;
}

bool DownloadLatestAgentFromGithub(std::string& outSha256, std::string& outVersion) {
  std::string verJson = HttpGetString(kGithubRawVersionHost, kGithubRawVersionPath);
  if (!verJson.empty()) {
    std::string v = lm::JsonGetString(verJson, "version");
    if (!v.empty()) outVersion = v;
  }
  if (outVersion.empty()) outVersion = lm::kAppVersion;

  std::wstring dir = g_dataDir + L"\\updates";
  CreateDirectoryW(dir.c_str(), nullptr);
  std::wstring destFile = dir + L"\\lab_agent.exe";
  std::wstring tmpFile = dir + L"\\lab_agent.tmp";

  HINTERNET hSession = WinHttpOpen(L"LabManager-Server-OTA/1.2",
                                   WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, nullptr, nullptr, 0);
  if (!hSession) return false;
  WinHttpSetTimeouts(hSession, 5000, 5000, 15000, 30000);
  HINTERNET hConnect = WinHttpConnect(hSession, kGithubHost, INTERNET_DEFAULT_HTTPS_PORT, 0);
  bool ok = false;
  if (hConnect) {
    HINTERNET hReq = WinHttpOpenRequest(hConnect, L"GET", kGithubLatestReleasePath, nullptr,
                                        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                        WINHTTP_FLAG_SECURE);
    if (hReq) {
      DWORD redirPolicy = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
      WinHttpSetOption(hReq, WINHTTP_OPTION_REDIRECT_POLICY, &redirPolicy, sizeof(redirPolicy));
      if (WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                             WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
          WinHttpReceiveResponse(hReq, nullptr)) {
        DWORD statusCode = 0, len = sizeof(statusCode);
        WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            nullptr, &statusCode, &len, nullptr);
        if (statusCode == 200) {
          HANDLE hFile = CreateFileW(tmpFile.c_str(), GENERIC_WRITE, 0, nullptr,
                                     CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
          if (hFile != INVALID_HANDLE_VALUE) {
            DWORD avail = 0;
            DWORD totalBytes = 0;
            while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
              std::vector<uint8_t> buf(avail);
              DWORD readBytes = 0;
              if (WinHttpReadData(hReq, buf.data(), avail, &readBytes) && readBytes > 0) {
                DWORD written = 0;
                WriteFile(hFile, buf.data(), readBytes, &written, nullptr);
                totalBytes += written;
              } else {
                break;
              }
            }
            CloseHandle(hFile);
            if (totalBytes > 0) {
              MoveFileExW(tmpFile.c_str(), destFile.c_str(), MOVEFILE_REPLACE_EXISTING);
              outSha256 = lm::ComputeFileSha256(destFile);
              ok = !outSha256.empty();
            } else {
              DeleteFileW(tmpFile.c_str());
            }
          }
        }
      }
      WinHttpCloseHandle(hReq);
    }
    WinHttpCloseHandle(hConnect);
  }
  WinHttpCloseHandle(hSession);
  return ok;
}

std::string GetLabCodeForDiscovery() {
  std::lock_guard<std::mutex> lock(g_cfgMutex);
  return g_labCode;
}

void DiscoveryThread() {
  lm::RunServerDiscoveryLoop(g_stopServer, kServerPort, GetLabCodeForDiscovery, lm::kDiscoveryPort);
}

void HeartbeatThread() {
  while (!g_stopServer.load()) {
    for (int i = 0; i < 100 && !g_stopServer.load(); ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    if (g_stopServer.load()) break;

    bool desiredNet = g_netLocked.load();
    std::string netCmd = BuildNetLockCommandJson();
    std::vector<int> needNetResync;

    for (int i = 1; i <= kMaxStations; ++i) {
      std::lock_guard<std::mutex> lock(g_stations[i].sendMutex);
      if (g_stations[i].online && g_stations[i].sock != INVALID_SOCKET) {
        if (!WsSendFrame(g_stations[i].sock, 0x09, "hb", 2)) {
          shutdown(g_stations[i].sock, SD_BOTH);
        } else if (!g_stations[i].netSynced || g_stations[i].netLocked != desiredNet) {
          needNetResync.push_back(i);
        }
      }
    }
    for (int stId : needNetResync) {
      SendToStationText(stId, netCmd);
    }

    PumpBatchInstallQueue();

    {
      std::lock_guard<std::mutex> lock(g_dashMutex);
      for (auto it = g_dashSockets.begin(); it != g_dashSockets.end();) {
        if (!WsSendFrame(*it, 0x09, "hb", 2)) {
          shutdown(*it, SD_BOTH);
          it = g_dashSockets.erase(it);
        } else {
          ++it;
        }
      }
    }
  }
}

void TeacherBroadcastThread() {
  while (!g_stopServer.load()) {
    if (g_teacherBroadcasting.load()) {
      bool anyOnline = false;
      for (int i = 1; i <= kMaxStations; ++i) {
        std::lock_guard<std::mutex> lock(g_stations[i].sendMutex);
        if (g_stations[i].online) {
          anyOnline = true;
          break;
        }
      }
      if (anyOnline) {
        int h = g_streamHeight.load();
        int w = (h == 1080) ? 1920 : (h == 720 ? 1280 : 1600);
        int q = (h == 1080) ? 80 : (h == 720 ? 68 : 75);
        auto frame = lm::CaptureScreenJpeg(w, h, q);
        if (!frame.empty()) {
          BroadcastToAllStationsBinary(frame, 0);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(33));
        continue;
      }
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
  }
}

void HandleStationWebSocket(SOCKET sock, int stationId, const std::string& clientIp) {
  ConfigureSocketDefaults(sock, 25000, 2000);

  {
    std::lock_guard<std::mutex> lock(g_stations[stationId].sendMutex);
    SOCKET oldSock = g_stations[stationId].sock;
    if (oldSock != INVALID_SOCKET && oldSock != sock) {
      shutdown(oldSock, SD_BOTH);
    }
    g_stations[stationId].id = stationId;
    g_stations[stationId].sock = sock;
    g_stations[stationId].online = true;
    g_stations[stationId].netSynced = false;
    g_stations[stationId].ip = clientIp;
  }

  SendToStationText(stationId, BuildNetLockCommandJson());
  SendToStationText(stationId, BuildWifiConfigCommandJson());
  SendToStationText(stationId, "{\"type\":\"resolution\",\"height\":" +
                                   std::to_string(g_streamHeight.load()) + "}");
  if (g_stations[stationId].locked) {
    SendToStationText(stationId, "{\"type\":\"lock\"}");
  }
  if (g_zoomedStationId.load() == stationId) {
    SendToStationText(stationId, "{\"type\":\"zoom\",\"active\":true}");
  }
  if (g_remoteControlStationId.load() == stationId) {
    SendToStationText(stationId, "{\"type\":\"remote_mode\",\"active\":true}");
  }
  if (g_teacherBroadcasting.load() ||
      (g_studentPresentId.load() > 0 && g_studentPresentId.load() != stationId)) {
    SendToStationText(stationId, "{\"type\":\"bcast_start\"}");
  }
  NotifyDashboardsText(BuildStatusJson());

  std::vector<uint8_t> msgAccum;
  uint8_t msgOpcode = 0;

  while (!g_stopServer.load()) {
    uint8_t hdr[2] = {};
    if (!RecvAll(sock, hdr, 2)) break;

    bool fin = (hdr[0] & 0x80) != 0;
    uint8_t opcode = hdr[0] & 0x0F;
    bool masked = (hdr[1] & 0x80) != 0;
    uint64_t payloadLen = hdr[1] & 0x7F;

    if (payloadLen == 126) {
      uint8_t ext[2] = {};
      if (!RecvAll(sock, ext, 2)) break;
      payloadLen = (static_cast<uint64_t>(ext[0]) << 8) | ext[1];
    } else if (payloadLen == 127) {
      uint8_t ext[8] = {};
      if (!RecvAll(sock, ext, 8)) break;
      payloadLen = 0;
      for (int i = 0; i < 8; ++i) payloadLen = (payloadLen << 8) | ext[i];
    }

    if (payloadLen > 8 * 1024 * 1024) break;

    uint8_t maskKey[4] = {};
    if (masked && !RecvAll(sock, maskKey, 4)) break;

    std::vector<uint8_t> payload(static_cast<size_t>(payloadLen));
    if (payloadLen > 0 && !RecvAll(sock, payload.data(), payload.size())) break;

    if (masked) {
      for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] ^= maskKey[i % 4];
      }
    }

    if (opcode == 0x08) {
      break;
    } else if (opcode == 0x09) {
      std::lock_guard<std::mutex> lock(g_stations[stationId].sendMutex);
      WsSendFrame(sock, 0x0A, payload.data(), payload.size());
      continue;
    } else if (opcode == 0x0A) {
      continue;
    }

    if (opcode == 0x01 || opcode == 0x02) {
      msgOpcode = opcode;
      msgAccum = std::move(payload);
    } else if (opcode == 0x00) {
      if (msgAccum.size() + payload.size() > 8 * 1024 * 1024) break;
      msgAccum.insert(msgAccum.end(), payload.begin(), payload.end());
    } else {
      continue;
    }

    if (!fin) continue;

    if (msgOpcode == 0x01) {
      std::string text(reinterpret_cast<const char*>(msgAccum.data()), msgAccum.size());
      msgAccum.clear();
      std::string type = lm::JsonGetString(text, "type");
      if (type == "ping") {
        SendToStationText(stationId, "{\"type\":\"pong\"}");
      } else if (type == "net_state") {
        bool stNet = lm::JsonGetBool(text, "net_locked", true);
        bool stFw = lm::JsonGetBool(text, "fw_locked", stNet);
        bool desired = g_netLocked.load();
        bool changed = false;
        {
          std::lock_guard<std::mutex> lock(g_stations[stationId].sendMutex);
          bool synced = (stNet == desired && stFw == desired);
          if (g_stations[stationId].netLocked != stNet || g_stations[stationId].netSynced != synced) {
            g_stations[stationId].netLocked = stNet;
            g_stations[stationId].netSynced = synced;
            changed = true;
          }
        }
        if (stNet != desired || stFw != desired) {
          SendToStationText(stationId, BuildNetLockCommandJson());
        }
        if (changed) NotifyDashboardsText(BuildStatusJson());
      } else if (type == "hello") {
        std::string ver = lm::JsonGetString(text, "version", lm::kAppVersion);
        {
          std::lock_guard<std::mutex> lock(g_stations[stationId].sendMutex);
          g_stations[stationId].version = ver;
        }
        if (!g_otaAgentSha256.empty() && lm::CompareSemVer(g_latestAvailableVersion, ver) > 0) {
          std::string otaCmd = "{\"type\":\"ota_update\",\"url\":\"/updates/lab_agent.exe\",\"sha256\":\"" +
                               g_otaAgentSha256 + "\",\"version\":\"" +
                               lm::JsonEscape(g_latestAvailableVersion) + "\"}";
          SendToStationText(stationId, otaCmd);
        }
        NotifyDashboardsText(BuildStatusJson());
      } else if (type == "apps_inventory") {
        size_t pos = text.find("\"apps\":");
        if (pos != std::string::npos) {
          size_t startB = text.find('[', pos);
          size_t endB = text.rfind(']');
          if (startB != std::string::npos && endB != std::string::npos && endB > startB) {
            std::lock_guard<std::mutex> lock(g_stations[stationId].sendMutex);
            g_stations[stationId].appsJson = text.substr(startB, endB - startB + 1);
          }
          NotifyDashboardsText(BuildStatusJson());
        }
      } else if (type == "app_install_events") {
        // Lưu nhanh từng sự kiện cài đặt {app_id, state, message}
        size_t searchPos = 0;
        bool updated = false;
        bool finishedOne = false;
        while (true) {
          size_t objStart = text.find("{\"app_id\"", searchPos);
          if (objStart == std::string::npos) break;
          size_t objEnd = text.find('}', objStart);
          if (objEnd == std::string::npos) break;
          std::string evObj = text.substr(objStart, objEnd - objStart + 1);
          std::string aid = lm::JsonGetString(evObj, "app_id");
          std::string st = lm::JsonGetString(evObj, "state");
          std::string msg = lm::JsonGetString(evObj, "message");
          if (!aid.empty() && !st.empty()) {
            std::lock_guard<std::mutex> lock(g_stations[stationId].sendMutex);
            g_stations[stationId].installState[aid] = st;
            g_stations[stationId].installMsg[aid] = msg;
            updated = true;
            if (st == "done" || st == "error") finishedOne = true;
          }
          searchPos = objEnd + 1;
        }
        if (finishedOne) {
          {
            std::lock_guard<std::mutex> bLock(g_batchMutex);
            g_batchActiveStations.erase(stationId);
          }
          PumpBatchInstallQueue();
        }
        if (updated) NotifyDashboardsText(BuildStatusJson());
      }
    } else if (msgOpcode == 0x02) {
      {
        std::lock_guard<std::mutex> lock(g_stations[stationId].sendMutex);
        g_stations[stationId].lastThumb = msgAccum;
      }
      NotifyDashboardsBinary(stationId, msgAccum);

      if (g_studentPresentId.load() == stationId) {
        BroadcastToAllStationsBinary(msgAccum, stationId);
      }
      msgAccum.clear();
    }
  }

  {
    std::lock_guard<std::mutex> lock(g_stations[stationId].sendMutex);
    if (g_stations[stationId].sock == sock) {
      g_stations[stationId].online = false;
      g_stations[stationId].netSynced = false;
      g_stations[stationId].sock = INVALID_SOCKET;
    }
  }
  {
    std::lock_guard<std::mutex> bLock(g_batchMutex);
    g_batchActiveStations.erase(stationId);
  }
  PumpBatchInstallQueue();
  if (g_studentPresentId.load() == stationId) {
    g_studentPresentId.store(0);
    BroadcastToAllStationsText("{\"type\":\"bcast_stop\"}");
  }
  if (g_remoteControlStationId.load() == stationId) {
    g_remoteControlStationId.store(0);
  }
  closesocket(sock);
  NotifyDashboardsText(BuildStatusJson());
}

void HandleDashboardWebSocket(SOCKET sock) {
  ConfigureSocketDefaults(sock, 25000, 2000);
  int ownedRemoteStation = 0;

  {
    std::lock_guard<std::mutex> lock(g_dashMutex);
    g_dashSockets.push_back(sock);
    std::string initStatus = BuildStatusJson();
    WsSendFrame(sock, 0x01, initStatus.data(), initStatus.size());

    // Gửi ngay ảnh màn hình gần nhất của các máy đang online để giao diện hiển thị tức thì
    for (int i = 1; i <= kMaxStations; ++i) {
      std::vector<uint8_t> thumbCopy;
      bool isOnline = false;
      {
        std::lock_guard<std::mutex> stLock(g_stations[i].sendMutex);
        isOnline = g_stations[i].online;
        if (isOnline && !g_stations[i].lastThumb.empty()) {
          thumbCopy = g_stations[i].lastThumb;
        }
      }
      if (isOnline && !thumbCopy.empty()) {
        std::vector<uint8_t> pkt(1 + thumbCopy.size());
        pkt[0] = static_cast<uint8_t>(i);
        std::memcpy(pkt.data() + 1, thumbCopy.data(), thumbCopy.size());
        WsSendFrame(sock, 0x02, pkt.data(), pkt.size());
      }
    }
  }

  std::vector<uint8_t> msgAccum;
  uint8_t msgOpcode = 0;

  while (!g_stopServer.load()) {
    uint8_t hdr[2] = {};
    if (!RecvAll(sock, hdr, 2)) break;
    bool fin = (hdr[0] & 0x80) != 0;
    uint8_t opcode = hdr[0] & 0x0F;
    bool masked = (hdr[1] & 0x80) != 0;
    uint64_t len = hdr[1] & 0x7F;
    if (len == 126) {
      uint8_t ext[2] = {};
      if (!RecvAll(sock, ext, 2)) break;
      len = (static_cast<uint64_t>(ext[0]) << 8) | ext[1];
    } else if (len == 127) {
      uint8_t ext[8] = {};
      if (!RecvAll(sock, ext, 8)) break;
      len = 0;
      for (int i = 0; i < 8; ++i) len = (len << 8) | ext[i];
    }
    if (len > 2 * 1024 * 1024) break;

    uint8_t mask[4] = {};
    if (masked && !RecvAll(sock, mask, 4)) break;
    std::vector<uint8_t> payload(static_cast<size_t>(len));
    if (len > 0 && !RecvAll(sock, payload.data(), payload.size())) break;
    if (masked) {
      for (size_t i = 0; i < payload.size(); ++i) payload[i] ^= mask[i % 4];
    }
    if (opcode == 0x08) break;
    if (opcode == 0x09) {
      std::lock_guard<std::mutex> lock(g_dashMutex);
      WsSendFrame(sock, 0x0A, payload.data(), payload.size());
      continue;
    }
    if (opcode == 0x0A) continue;

    if (opcode == 0x01 || opcode == 0x02) {
      msgOpcode = opcode;
      msgAccum = std::move(payload);
    } else if (opcode == 0x00) {
      if (msgAccum.size() + payload.size() > 2 * 1024 * 1024) break;
      msgAccum.insert(msgAccum.end(), payload.begin(), payload.end());
    } else {
      continue;
    }

    if (!fin) continue;

    if (msgOpcode == 0x01) {
      std::string text(reinterpret_cast<const char*>(msgAccum.data()), msgAccum.size());
      msgAccum.clear();
      std::string type = lm::JsonGetString(text, "type");
      if (type == "remote_toggle") {
        int target = lm::JsonGetInt(text, "target", 0);
        bool active = lm::JsonGetBool(text, "active", false);
        int nextId = (active && target >= 1 && target <= kMaxStations) ? target : 0;
        int prevId = g_remoteControlStationId.exchange(nextId);
        if (prevId > 0 && prevId != nextId) {
          SendToStationText(prevId, "{\"type\":\"remote_mode\",\"active\":false}");
        }
        if (nextId > 0) {
          SendToStationText(nextId, "{\"type\":\"remote_mode\",\"active\":true}");
        }
        ownedRemoteStation = nextId;
        NotifyDashboardsText(BuildStatusJson());
      } else if (type == "remote_input") {
        int target = lm::JsonGetInt(text, "target", 0);
        if (target >= 1 && target <= kMaxStations &&
            g_remoteControlStationId.load() == target) {
          SendToStationText(target, text);
        }
      }
    } else {
      msgAccum.clear();
    }
  }

  if (ownedRemoteStation > 0 && g_remoteControlStationId.load() == ownedRemoteStation) {
    g_remoteControlStationId.store(0);
    SendToStationText(ownedRemoteStation, "{\"type\":\"remote_mode\",\"active\":false}");
    NotifyDashboardsText(BuildStatusJson());
  }

  {
    std::lock_guard<std::mutex> lock(g_dashMutex);
    g_dashSockets.erase(std::remove(g_dashSockets.begin(), g_dashSockets.end(), sock),
                        g_dashSockets.end());
  }
  closesocket(sock);
}

std::string ExtractQueryParam(const std::string& rawTarget, const std::string& param) {
  size_t qPos = rawTarget.find('?');
  if (qPos == std::string::npos) return "";
  std::string query = rawTarget.substr(qPos + 1);
  std::stringstream ss(query);
  std::string kv;
  while (std::getline(ss, kv, '&')) {
    size_t eq = kv.find('=');
    if (eq != std::string::npos && kv.substr(0, eq) == param) {
      return kv.substr(eq + 1);
    }
  }
  return "";
}

void SendHttpResponse(SOCKET s, int code, const std::string& contentType,
                      const std::string& body, const std::string& extraHeaders = "") {
  std::string statusText = "OK";
  if (code == 401) statusText = "Unauthorized";
  else if (code == 403) statusText = "Forbidden";
  else if (code == 404) statusText = "Not Found";
  else if (code == 500) statusText = "Internal Server Error";
  else if (code >= 400) statusText = "Bad Request";

  std::ostringstream hdr;
  hdr << "HTTP/1.1 " << code << " " << statusText << "\r\n"
      << "Content-Type: " << contentType << "\r\n"
      << "Content-Length: " << body.size() << "\r\n"
      << "Cache-Control: no-store\r\n"
      << extraHeaders
      << "Connection: close\r\n\r\n";
  std::string h = hdr.str();
  SendAll(s, h.data(), h.size());
  if (!body.empty()) SendAll(s, body.data(), body.size());
}

void StreamFileResponse(SOCKET s, const std::wstring& path, const std::string& contentType) {
  HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                             OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
  if (hFile == INVALID_HANDLE_VALUE) {
    SendHttpResponse(s, 404, "text/plain", "Package not found");
    return;
  }
  LARGE_INTEGER fileSize{};
  if (!GetFileSizeEx(hFile, &fileSize) || fileSize.QuadPart <= 0) {
    CloseHandle(hFile);
    SendHttpResponse(s, 404, "text/plain", "Empty package");
    return;
  }

  DWORD sndTimeout = 60000;
  setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&sndTimeout), sizeof(sndTimeout));

  std::ostringstream hdr;
  hdr << "HTTP/1.1 200 OK\r\n"
      << "Content-Type: " << contentType << "\r\n"
      << "Content-Length: " << fileSize.QuadPart << "\r\n"
      << "Cache-Control: no-store\r\n"
      << "Connection: close\r\n\r\n";
  std::string h = hdr.str();
  if (!SendAll(s, h.data(), h.size())) {
    CloseHandle(hFile);
    return;
  }

  std::vector<char> buf(65536);
  DWORD bytesRead = 0;
  while (ReadFile(hFile, buf.data(), static_cast<DWORD>(buf.size()), &bytesRead, nullptr) &&
         bytesRead > 0) {
    if (!SendAll(s, buf.data(), bytesRead)) break;
  }
  CloseHandle(hFile);
}

void HandleClientConnection(SOCKET clientSock, std::string clientIp) {
  ConfigureSocketDefaults(clientSock, 5000, 5000);

  std::string reqBuf;
  size_t hdrEnd = std::string::npos;
  char chunk[4096];
  while (reqBuf.size() < 32768) {
    int n = recv(clientSock, chunk, sizeof(chunk), 0);
    if (n <= 0) {
      closesocket(clientSock);
      return;
    }
    reqBuf.append(chunk, static_cast<size_t>(n));
    hdrEnd = reqBuf.find("\r\n\r\n");
    if (hdrEnd != std::string::npos) break;
  }
  if (hdrEnd == std::string::npos) {
    closesocket(clientSock);
    return;
  }

  std::string reqHeader = reqBuf.substr(0, hdrEnd + 4);
  std::string leftover = reqBuf.substr(hdrEnd + 4);

  std::istringstream iss(reqHeader);
  std::string method, rawTarget, httpVer;
  iss >> method >> rawTarget >> httpVer;

  std::string path = rawTarget;
  size_t qPos = rawTarget.find('?');
  if (qPos != std::string::npos) path = rawTarget.substr(0, qPos);

  std::map<std::string, std::string> headers;
  std::string line;
  std::getline(iss, line);
  while (std::getline(iss, line) && line != "\r" && !line.empty()) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    size_t colon = line.find(':');
    if (colon != std::string::npos) {
      std::string k = line.substr(0, colon);
      std::string v = line.substr(colon + 1);
      while (!v.empty() && v.front() == ' ') v.erase(v.begin());
      std::transform(k.begin(), k.end(), k.begin(),
                     [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
      headers[k] = v;
    }
  }

  // Xử lý upload bộ cài offline dạng streaming (tối đa 600 MB) trước khi giới hạn buffer JSON 4 MB
  if (path == "/api/packages/upload" && method == "POST") {
    if (!IsRequestAuthenticated(headers)) {
      SendHttpResponse(clientSock, 401, "application/json", "{\"error\":\"unauthorized\"}");
      closesocket(clientSock);
      return;
    }
    std::string fname = UrlDecode(ExtractQueryParam(rawTarget, "name"));
    if (!lm::IsSafePackageFilename(fname)) {
      SendHttpResponse(clientSock, 400, "application/json",
                       "{\"ok\":false,\"error\":\"Ten file khong hop le (chi chap nhan .exe/.msi)\"}");
      closesocket(clientSock);
      return;
    }
    uint64_t contentLen = 0;
    if (headers.count("content-length")) {
      contentLen = std::strtoull(headers["content-length"].c_str(), nullptr, 10);
    }
    constexpr uint64_t kMaxPkgBytes = 600ULL * 1024ULL * 1024ULL;
    if (contentLen == 0 || contentLen > kMaxPkgBytes) {
      SendHttpResponse(clientSock, 400, "application/json",
                       "{\"ok\":false,\"error\":\"Kich thuoc file khong hop le (toi da 600MB)\"}");
      closesocket(clientSock);
      return;
    }

    DWORD rcvTimeout = 60000;
    setsockopt(clientSock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rcvTimeout), sizeof(rcvTimeout));

    std::wstring pkgDir = g_dataDir + L"\\packages";
    CreateDirectoryW(pkgDir.c_str(), nullptr);
    std::wstring finalPath = pkgDir + L"\\" + lm::Utf8ToWide(fname);
    std::wstring tmpPath = finalPath + L".tmp";

    HANDLE hFile = CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
      SendHttpResponse(clientSock, 500, "application/json",
                       "{\"ok\":false,\"error\":\"Khong ghi duoc thu muc packages\"}");
      closesocket(clientSock);
      return;
    }

    uint64_t remaining = contentLen;
    bool writeOk = true;
    if (!leftover.empty()) {
      uint64_t take = std::min<uint64_t>(leftover.size(), remaining);
      DWORD written = 0;
      if (!WriteFile(hFile, leftover.data(), static_cast<DWORD>(take), &written, nullptr) || written != take) {
        writeOk = false;
      }
      remaining -= take;
    }

    std::vector<char> buf(65536);
    while (writeOk && remaining > 0) {
      int toRead = static_cast<int>(std::min<uint64_t>(buf.size(), remaining));
      int n = recv(clientSock, buf.data(), toRead, 0);
      if (n <= 0) {
        writeOk = false;
        break;
      }
      DWORD written = 0;
      if (!WriteFile(hFile, buf.data(), static_cast<DWORD>(n), &written, nullptr) ||
          written != static_cast<DWORD>(n)) {
        writeOk = false;
        break;
      }
      remaining -= static_cast<uint64_t>(n);
    }
    CloseHandle(hFile);

    if (writeOk && remaining == 0) {
      MoveFileExW(tmpPath.c_str(), finalPath.c_str(), MOVEFILE_REPLACE_EXISTING);
      SendHttpResponse(clientSock, 200, "application/json; charset=utf-8",
                       "{\"ok\":true,\"name\":\"" + lm::JsonEscape(fname) + "\"}");
    } else {
      DeleteFileW(tmpPath.c_str());
      SendHttpResponse(clientSock, 500, "application/json",
                       "{\"ok\":false,\"error\":\"Upload bi gian doan\"}");
    }
    closesocket(clientSock);
    return;
  }

  std::string body = std::move(leftover);
  if (headers.count("content-length")) {
    size_t bodyLen = static_cast<size_t>(std::strtoull(headers["content-length"].c_str(), nullptr, 10));
    if (bodyLen > 4 * 1024 * 1024) {
      SendHttpResponse(clientSock, 400, "text/plain", "Payload too large");
      closesocket(clientSock);
      return;
    }
    if (body.size() < bodyLen) {
      size_t oldSz = body.size();
      body.resize(bodyLen);
      if (!RecvAll(clientSock, body.data() + oldSz, bodyLen - oldSz)) {
        closesocket(clientSock);
        return;
      }
    } else if (body.size() > bodyLen) {
      body.resize(bodyLen);
    }
  }

  if (headers.count("sec-websocket-key")) {
    if (path == "/ws/dashboard") {
      if (!IsRequestAuthenticated(headers)) {
        SendHttpResponse(clientSock, 401, "text/plain", "Unauthorized");
        closesocket(clientSock);
        return;
      }
      std::string acceptKey = ComputeWebSocketAccept(headers["sec-websocket-key"]);
      std::string hs =
          "HTTP/1.1 101 Switching Protocols\r\n"
          "Upgrade: websocket\r\n"
          "Connection: Upgrade\r\n"
          "Sec-WebSocket-Accept: " + acceptKey + "\r\n\r\n";
      SendAll(clientSock, hs.data(), hs.size());
      HandleDashboardWebSocket(clientSock);
      return;
    }
    if (path.rfind("/ws/", 0) == 0) {
      int stId = std::atoi(path.substr(4).c_str());
      std::string expectedCode;
      {
        std::lock_guard<std::mutex> lock(g_cfgMutex);
        expectedCode = g_labCode;
      }
      std::string token = ExtractQueryParam(rawTarget, "token");
      if (!expectedCode.empty() && _stricmp(token.c_str(), expectedCode.c_str()) != 0) {
        lm::AppendDiagnosticLog(L"server.log",
                                "Rejected /ws/" + std::to_string(stId) + " from " + clientIp +
                                " (token mismatch)");
        SendHttpResponse(clientSock, 403, "text/plain", "Invalid lab token");
        closesocket(clientSock);
        return;
      }
      if (stId >= 1 && stId <= kMaxStations) {
        std::string acceptKey = ComputeWebSocketAccept(headers["sec-websocket-key"]);
        std::string hs =
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: " + acceptKey + "\r\n\r\n";
        SendAll(clientSock, hs.data(), hs.size());
        HandleStationWebSocket(clientSock, stId, clientIp);
        return;
      }
    }
    closesocket(clientSock);
    return;
  }

  std::wstring exeDir = lm::GetCurrentExecutableDir();

  if (path == "/" || path == "/index.html") {
    std::string html = ReadFileBytes(exeDir + L"\\web\\index.html");
    if (html.empty()) html = "<h1>LabManager-CGen Server Ready</h1><p>Missing web/index.html</p>";
    SendHttpResponse(clientSock, 200, "text/html; charset=utf-8", html);
  } else if (path == "/sodo" || path == "/sodo.html") {
    std::string html = ReadFileBytes(exeDir + L"\\web\\sodo.html");
    if (html.empty()) html = "<h1>Missing web/sodo.html</h1>";
    SendHttpResponse(clientSock, 200, "text/html; charset=utf-8", html);
  } else if (path == "/pac/block" || path == "/pac/open") {
    std::string wl;
    {
      std::lock_guard<std::mutex> lock(g_cfgMutex);
      wl = g_whitelistCsv;
    }
    std::string pac = lm::BuildPacScript(path == "/pac/block", "", wl);
    SendHttpResponse(clientSock, 200, "application/x-ns-proxy-autoconfig", pac);
  } else if (path == "/updates/lab_agent.exe") {
    std::string bin = ReadFileBytes(g_dataDir + L"\\updates\\lab_agent.exe");
    if (bin.empty()) bin = ReadFileBytes(exeDir + L"\\updates\\lab_agent.exe");
    if (bin.empty()) {
      SendHttpResponse(clientSock, 404, "text/plain", "No update staged");
    } else {
      SendHttpResponse(clientSock, 200, "application/octet-stream", bin);
    }
  } else if (path.rfind("/packages/", 0) == 0) {
    std::string fname = UrlDecode(path.substr(10));
    std::wstring fullPath = ResolvePackageFullPath(fname);
    if (fullPath.empty()) {
      SendHttpResponse(clientSock, 404, "text/plain", "Package not found");
    } else {
      StreamFileResponse(clientSock, fullPath, "application/octet-stream");
    }
  } else if (path == "/api/auth") {
    bool req = IsAuthEnabled();
    bool authed = IsRequestAuthenticated(headers);
    SendHttpResponse(clientSock, 200, "application/json; charset=utf-8",
                     std::string("{\"auth_required\":") + (req ? "true" : "false") +
                         ",\"authenticated\":" + (authed ? "true" : "false") + "}");
  } else if (path == "/api/login" && method == "POST") {
    std::string pw = lm::JsonGetString(body, "password");
    if (!VerifyAdminPassword(pw)) {
      SendHttpResponse(clientSock, 401, "application/json; charset=utf-8",
                       "{\"ok\":false,\"error\":\"Sai mat khau quan tri\"}");
    } else {
      std::string tok = lm::GenerateRandomHexToken(24);
      {
        std::lock_guard<std::mutex> lock(g_authMutex);
        g_validSessions.insert(tok);
      }
      std::string cookieHdr = "Set-Cookie: lm_session=" + tok + "; Path=/; HttpOnly; SameSite=Lax\r\n";
      SendHttpResponse(clientSock, 200, "application/json; charset=utf-8", "{\"ok\":true}", cookieHdr);
    }
  } else if (path == "/api/logout" && method == "POST") {
    std::string tok = ExtractCookieValue(headers, "lm_session");
    if (!tok.empty()) {
      std::lock_guard<std::mutex> lock(g_authMutex);
      g_validSessions.erase(tok);
    }
    std::string clearHdr = "Set-Cookie: lm_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax\r\n";
    SendHttpResponse(clientSock, 200, "application/json; charset=utf-8", "{\"ok\":true}", clearHdr);
  } else if (path == "/api/password" && method == "POST") {
    if (!IsRequestAuthenticated(headers)) {
      SendHttpResponse(clientSock, 401, "application/json", "{\"error\":\"unauthorized\"}");
    } else {
      std::string curPw = lm::JsonGetString(body, "current_password");
      std::string newPw = lm::JsonGetString(body, "new_password");
      if (IsAuthEnabled() && !VerifyAdminPassword(curPw)) {
        SendHttpResponse(clientSock, 403, "application/json; charset=utf-8",
                         "{\"ok\":false,\"error\":\"Mat khau hien tai khong dung\"}");
      } else {
        {
          std::lock_guard<std::mutex> lock(g_cfgMutex);
          if (newPw.empty()) {
            g_adminPasswordSalt.clear();
            g_adminPasswordHash.clear();
          } else {
            g_adminPasswordSalt = lm::GenerateRandomHexToken(12);
            g_adminPasswordHash = lm::ComputeStringSha256(g_adminPasswordSalt + ":" + newPw);
          }
        }
        SaveServerConfig();
        std::string extraHdr;
        if (!newPw.empty()) {
          std::string tok = lm::GenerateRandomHexToken(24);
          {
            std::lock_guard<std::mutex> lock(g_authMutex);
            g_validSessions.clear();
            g_validSessions.insert(tok);
          }
          extraHdr = "Set-Cookie: lm_session=" + tok + "; Path=/; HttpOnly; SameSite=Lax\r\n";
        } else {
          std::lock_guard<std::mutex> lock(g_authMutex);
          g_validSessions.clear();
        }
        NotifyDashboardsText(BuildStatusJson());
        SendHttpResponse(clientSock, 200, "application/json; charset=utf-8", "{\"ok\":true}", extraHdr);
      }
    }
  } else if (path == "/api/packages") {
    if (!IsRequestAuthenticated(headers)) {
      SendHttpResponse(clientSock, 401, "application/json", "{\"error\":\"unauthorized\"}");
    } else {
      SendHttpResponse(clientSock, 200, "application/json; charset=utf-8", BuildPackagesListJson());
    }
  } else if (path == "/api/status") {
    if (!IsRequestAuthenticated(headers)) {
      SendHttpResponse(clientSock, 401, "application/json", "{\"error\":\"unauthorized\"}");
    } else {
      SendHttpResponse(clientSock, 200, "application/json; charset=utf-8", BuildStatusJson());
    }
  } else if (path == "/api/config") {
    if (!IsRequestAuthenticated(headers)) {
      SendHttpResponse(clientSock, 401, "application/json", "{\"error\":\"unauthorized\"}");
    } else if (method == "POST") {
      bool wifiChanged = false;
      {
        std::lock_guard<std::mutex> lock(g_cfgMutex);
        std::string name = lm::JsonGetString(body, "lab_name");
        if (!name.empty()) g_labName = name;
        if (body.find("\"lab_code\"") != std::string::npos) {
          g_labCode = lm::Trim(lm::JsonGetString(body, "lab_code"));
        }
        if (body.find("\"packages_dir\"") != std::string::npos) {
          g_packagesDir = lm::Trim(lm::JsonGetString(body, "packages_dir"));
        }
        std::string wl = lm::JsonGetString(body, "whitelist");
        if (!wl.empty()) g_whitelistCsv = wl;
        if (body.find("\"wifi_lock_enabled\"") != std::string::npos) {
          g_wifiLockEnabled = lm::JsonGetBool(body, "wifi_lock_enabled", true);
          wifiChanged = true;
        }
        if (body.find("\"wifi_ssid\"") != std::string::npos) {
          g_wifiSsid = lm::Trim(lm::JsonGetString(body, "wifi_ssid"));
          wifiChanged = true;
        }
      }
      SaveServerConfig();
      BroadcastToAllStationsText(BuildNetLockCommandJson());
      if (wifiChanged) {
        BroadcastToAllStationsText(BuildWifiConfigCommandJson());
      }
      NotifyDashboardsText(BuildStatusJson());
      SendHttpResponse(clientSock, 200, "application/json; charset=utf-8", "{\"ok\":true}");
    } else {
      SendHttpResponse(clientSock, 200, "application/json; charset=utf-8", BuildConfigJson());
    }
  } else if (path == "/api/command" && method == "POST") {
    if (!IsRequestAuthenticated(headers)) {
      SendHttpResponse(clientSock, 401, "application/json", "{\"error\":\"unauthorized\"}");
      closesocket(clientSock);
      return;
    }
    std::string action = lm::JsonGetString(body, "action");
    int target = lm::JsonGetInt(body, "target", 0);

    if (action == "lock" || action == "unlock") {
      bool lockState = (action == "lock");
      std::string reason = lm::JsonGetString(body, "reason", "Vui lòng chú ý lắng nghe bài giảng!");
      std::string cmd = std::string("{\"type\":\"") + action + "\",\"reason\":\"" +
                        lm::JsonEscape(reason) + "\"}";
      if (target == 0) {
        for (int i = 1; i <= kMaxStations; ++i) g_stations[i].locked = lockState;
        BroadcastToAllStationsText(cmd);
      } else if (target >= 1 && target <= kMaxStations) {
        g_stations[target].locked = lockState;
        SendToStationText(target, cmd);
      }
    } else if (action == "net_lock") {
      bool restrict = lm::JsonGetBool(body, "restrict", true);
      if (target == 0) {
        g_netLocked.store(restrict);
        SaveServerConfig();
        for (int i = 1; i <= kMaxStations; ++i) {
          std::lock_guard<std::mutex> lock(g_stations[i].sendMutex);
          g_stations[i].netSynced = false;
        }
        BroadcastToAllStationsText(BuildNetLockCommandJson());
      } else if (target >= 1 && target <= kMaxStations) {
        {
          std::lock_guard<std::mutex> lock(g_stations[target].sendMutex);
          g_stations[target].netSynced = false;
        }
        SendToStationText(target, BuildNetLockCommandJson());
      }
    } else if (action == "toast") {
      std::string title = lm::JsonGetString(body, "title", "THÔNG BÁO TỪ GIÁO VIÊN");
      std::string text = lm::JsonGetString(body, "text");
      std::string cmd = "{\"type\":\"toast\",\"title\":\"" + lm::JsonEscape(title) +
                        "\",\"text\":\"" + lm::JsonEscape(text) + "\"}";
      if (target == 0) BroadcastToAllStationsText(cmd);
      else SendToStationText(target, cmd);
    } else if (action == "zoom") {
      int prev = g_zoomedStationId.exchange(target);
      if (prev > 0 && prev != target) SendToStationText(prev, "{\"type\":\"zoom\",\"active\":false}");
      if (target > 0) SendToStationText(target, "{\"type\":\"zoom\",\"active\":true}");
      int prevRem = g_remoteControlStationId.load();
      if (prevRem > 0 && prevRem != target) {
        g_remoteControlStationId.store(0);
        SendToStationText(prevRem, "{\"type\":\"remote_mode\",\"active\":false}");
      }
    } else if (action == "bcast_teacher_start") {
      int prevSt = g_studentPresentId.exchange(0);
      if (prevSt > 0) SendToStationText(prevSt, "{\"type\":\"present_stop\"}");
      g_teacherBroadcasting.store(true);
      BroadcastToAllStationsText("{\"type\":\"bcast_start\"}");
    } else if (action == "bcast_student_start" && target >= 1 && target <= kMaxStations) {
      g_teacherBroadcasting.store(false);
      int prevSt = g_studentPresentId.exchange(target);
      if (prevSt > 0 && prevSt != target) SendToStationText(prevSt, "{\"type\":\"present_stop\"}");
      int h = g_streamHeight.load();
      SendToStationText(target, "{\"type\":\"present_start\",\"height\":" + std::to_string(h) + "}");
      BroadcastToAllStationsText("{\"type\":\"bcast_start\"}", target);
    } else if (action == "bcast_stop") {
      g_teacherBroadcasting.store(false);
      int prevSt = g_studentPresentId.exchange(0);
      if (prevSt > 0) SendToStationText(prevSt, "{\"type\":\"present_stop\"}");
      BroadcastToAllStationsText("{\"type\":\"bcast_stop\"}");
    } else if (action == "resolution") {
      int h = lm::JsonGetInt(body, "height", 900);
      if (h != 720 && h != 900 && h != 1080) h = 900;
      g_streamHeight.store(h);
      SaveServerConfig();
      BroadcastToAllStationsText("{\"type\":\"resolution\",\"height\":" + std::to_string(h) + "}");
    } else if (action == "shutdown" || action == "restart") {
      std::string cmd = std::string("{\"type\":\"") + action + "\"}";
      if (target == 0) BroadcastToAllStationsText(cmd);
      else SendToStationText(target, cmd);
    } else if (action == "apps_scan") {
      if (target == 0) BroadcastToAllStationsText("{\"type\":\"apps_scan\"}");
      else SendToStationText(target, "{\"type\":\"apps_scan\"}");
    } else if (action == "install_app") {
      std::string appId = lm::Trim(lm::JsonGetString(body, "app_id"));
      std::string pkgFile = lm::Trim(lm::JsonGetString(body, "pkg_file"));
      std::string dbPw = lm::JsonGetString(body, "db_password");
      if (!appId.empty() && lm::FindAppSpec(appId)) {
        if (pkgFile.empty()) {
          pkgFile = FindMatchingPackageAcrossDirs(appId);
        }
        std::vector<int> targets;
        if (target == 0) {
          for (int i = 1; i <= kMaxStations; ++i) {
            std::lock_guard<std::mutex> lock(g_stations[i].sendMutex);
            if (g_stations[i].online) targets.push_back(i);
          }
        } else if (target >= 1 && target <= kMaxStations) {
          std::lock_guard<std::mutex> lock(g_stations[target].sendMutex);
          if (g_stations[target].online) targets.push_back(target);
        }

        {
          std::lock_guard<std::mutex> bLock(g_batchMutex);
          for (int stId : targets) {
            {
              std::lock_guard<std::mutex> stLock(g_stations[stId].sendMutex);
              g_stations[stId].installState[appId] = "queued";
              g_stations[stId].installMsg[appId] = "Dang cho luot cai dat (lo 5 may)...";
            }
            g_batchQueue.push_back({stId, appId, pkgFile, dbPw});
          }
        }
        PumpBatchInstallQueue();
      }
    } else if (action == "cancel_install_queue") {
      std::lock_guard<std::mutex> bLock(g_batchMutex);
      g_batchQueue.clear();
      g_batchActiveStations.clear();
    } else if (action == "delete_package") {
      std::string fname = lm::Trim(lm::JsonGetString(body, "name"));
      if (lm::IsSafePackageFilename(fname)) {
        DeleteFileW((g_dataDir + L"\\packages\\" + lm::Utf8ToWide(fname)).c_str());
      }
    } else if (action == "ota_sync") {
      std::string sha, ver;
      bool downloaded = DownloadLatestAgentFromGithub(sha, ver);
      if (!downloaded) {
        std::wstring localPath = g_dataDir + L"\\updates\\lab_agent.exe";
        sha = lm::ComputeFileSha256(localPath);
        ver = lm::kAppVersion;
        downloaded = !sha.empty();
      }
      if (downloaded) {
        g_otaAgentSha256 = sha;
        g_latestAvailableVersion = ver;
        std::string otaCmd = "{\"type\":\"ota_update\",\"url\":\"/updates/lab_agent.exe\",\"sha256\":\"" +
                             sha + "\",\"version\":\"" + lm::JsonEscape(ver) + "\"}";
        BroadcastToAllStationsText(otaCmd);
      }
    }

    NotifyDashboardsText(BuildStatusJson());
    SendHttpResponse(clientSock, 200, "application/json", "{\"ok\":true}");
  } else if (path == "/api/sodo") {
    if (!IsRequestAuthenticated(headers)) {
      SendHttpResponse(clientSock, 401, "application/json", "{\"error\":\"unauthorized\"}");
      closesocket(clientSock);
      return;
    }
    std::wstring primaryPath = g_dataDir + L"\\students_map.json";
    std::wstring legacyPath = exeDir + L"\\students_map.json";
    if (method == "POST") {
      if (WriteFileBytes(primaryPath, body)) {
        SendHttpResponse(clientSock, 200, "application/json", "{\"ok\":true}");
      } else {
        SendHttpResponse(clientSock, 500, "application/json", "{\"ok\":false}");
      }
    } else {
      std::string data = ReadFileBytes(primaryPath);
      if (data.empty()) data = ReadFileBytes(legacyPath);
      if (data.empty()) data = "{}";
      SendHttpResponse(clientSock, 200, "application/json; charset=utf-8", data);
    }
  } else {
    SendHttpResponse(clientSock, 404, "text/plain", "Not Found");
  }

  closesocket(clientSock);
}

}  // namespace

int main() {
  SetConsoleOutputCP(CP_UTF8);
  lm::EnableDpiAwareness();

  WSADATA wsa{};
  if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
    printf("Loi khoi tao Winsock2.\n");
    return 1;
  }

  g_dataDir = lm::GetServerDataDir();
  CreateDirectoryW((g_dataDir + L"\\packages").c_str(), nullptr);
  CreateDirectoryW((g_dataDir + L"\\updates").c_str(), nullptr);
  LoadServerConfig();

  // Nếu có sẵn gói OTA cục bộ thì nạp SHA-256 trước
  std::string localSha = lm::ComputeFileSha256(g_dataDir + L"\\updates\\lab_agent.exe");
  if (!localSha.empty()) {
    g_otaAgentSha256 = localSha;
  }

  lm::InitGraphics();

  SOCKET listenSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (listenSock == INVALID_SOCKET) {
    printf("Khong the tao socket lang nghe.\n");
    return 1;
  }

  BOOL reuse = TRUE;
  setsockopt(listenSock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = INADDR_ANY;
  addr.sin_port = htons(kServerPort);

  if (bind(listenSock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
      listen(listenSock, SOMAXCONN) != 0) {
    printf("Cong %d dang ban hoac bi chan.\n", kServerPort);
    closesocket(listenSock);
    return 1;
  }

  std::thread discThread(DiscoveryThread);
  std::thread hbThread(HeartbeatThread);
  std::thread bcastThread(TeacherBroadcastThread);

  printf("==========================================================\n");
  printf("  LabManager-CGen Server v%s dang chay tai cong %d\n", lm::kAppVersion, kServerPort);
  printf("  Thu muc du lieu: %s\n", lm::WideToUtf8(g_dataDir).c_str());
  INTERFACE_INFO ifList[16] = {};
  DWORD bytesRet = 0;
  if (WSAIoctl(listenSock, SIO_GET_INTERFACE_LIST, nullptr, 0, ifList, sizeof(ifList),
               &bytesRet, nullptr, nullptr) == 0) {
    size_t cnt = bytesRet / sizeof(INTERFACE_INFO);
    for (size_t i = 0; i < cnt; ++i) {
      if (!(ifList[i].iiFlags & IFF_UP) || (ifList[i].iiFlags & IFF_LOOPBACK)) continue;
      if (ifList[i].iiAddress.Address.sa_family != AF_INET) continue;
      char ipStr[INET_ADDRSTRLEN] = {};
      inet_ntop(AF_INET, &ifList[i].iiAddress.AddressIn.sin_addr, ipStr, sizeof(ipStr));
      printf("  Dia chi LAN: http://%s:%d\n", ipStr, kServerPort);
    }
  }
  printf("  Mo trinh duyet: http://localhost:%d\n", kServerPort);
  printf("==========================================================\n");

  ShellExecuteW(nullptr, L"open", L"http://localhost:8000", nullptr, nullptr, SW_SHOWNORMAL);

  while (!g_stopServer.load()) {
    sockaddr_in clientAddr{};
    int clientLen = sizeof(clientAddr);
    SOCKET clientSock = accept(listenSock, reinterpret_cast<sockaddr*>(&clientAddr), &clientLen);
    if (clientSock == INVALID_SOCKET) continue;

    char ipBuf[INET_ADDRSTRLEN] = {};
    inet_ntop(AF_INET, &clientAddr.sin_addr, ipBuf, sizeof(ipBuf));
    std::thread(HandleClientConnection, clientSock, std::string(ipBuf)).detach();
  }

  g_stopServer.store(true);
  closesocket(listenSock);
  if (discThread.joinable()) discThread.join();
  if (hbThread.joinable()) hbThread.join();
  if (bcastThread.joinable()) bcastThread.join();
  lm::ShutdownGraphics();
  WSACleanup();
  return 0;
}
