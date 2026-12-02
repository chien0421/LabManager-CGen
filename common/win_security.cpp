#include "common/win_security.h"

#include <windows.h>
#include <wincrypt.h>
#include <wininet.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <sstream>
#include <vector>

namespace lm {

namespace {

bool WriteRegString(HKEY root, const wchar_t* subKey, const wchar_t* name, const std::wstring& val) {
  HKEY hKey = nullptr;
  if (RegCreateKeyExW(root, subKey, 0, nullptr, REG_OPTION_NON_VOLATILE,
                      KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &hKey, nullptr) != ERROR_SUCCESS) {
    return false;
  }
  LONG rc = RegSetValueExW(hKey, name, 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(val.c_str()),
                           static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t)));
  RegCloseKey(hKey);
  return rc == ERROR_SUCCESS;
}

bool WriteRegDword(HKEY root, const wchar_t* subKey, const wchar_t* name, DWORD val) {
  HKEY hKey = nullptr;
  if (RegCreateKeyExW(root, subKey, 0, nullptr, REG_OPTION_NON_VOLATILE,
                      KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &hKey, nullptr) != ERROR_SUCCESS) {
    return false;
  }
  LONG rc = RegSetValueExW(hKey, name, 0, REG_DWORD,
                           reinterpret_cast<const BYTE*>(&val), sizeof(DWORD));
  RegCloseKey(hKey);
  return rc == ERROR_SUCCESS;
}

std::wstring ReadRegString(HKEY root, const wchar_t* subKey, const wchar_t* name,
                           const std::wstring& defVal) {
  HKEY hKey = nullptr;
  if (RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
    return defVal;
  }
  wchar_t buf[2048] = {};
  DWORD size = sizeof(buf);
  DWORD type = 0;
  LONG rc = RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<BYTE*>(buf), &size);
  RegCloseKey(hKey);
  if (rc == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ)) {
    return std::wstring(buf);
  }
  return defVal;
}

DWORD ReadRegDword(HKEY root, const wchar_t* subKey, const wchar_t* name, DWORD defVal) {
  HKEY hKey = nullptr;
  if (RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
    return defVal;
  }
  DWORD val = defVal;
  DWORD size = sizeof(DWORD);
  DWORD type = 0;
  LONG rc = RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<BYTE*>(&val), &size);
  RegCloseKey(hKey);
  return (rc == ERROR_SUCCESS && type == REG_DWORD) ? val : defVal;
}

void ApplyBrowserPolicy(const wchar_t* policyPath, const std::wstring& pacUrl) {
  WriteRegString(HKEY_LOCAL_MACHINE, policyPath, L"ProxyMode", L"pac_script");
  WriteRegString(HKEY_LOCAL_MACHINE, policyPath, L"ProxyPacUrl", pacUrl);
  // Chặn HTTP/3 (QUIC) và DNS-over-HTTPS để trình duyệt không lách qua PAC Proxy
  WriteRegDword(HKEY_LOCAL_MACHINE, policyPath, L"QuicAllowed", 0);
  WriteRegString(HKEY_LOCAL_MACHINE, policyPath, L"DnsOverHttpsMode", L"off");
}

std::string NormalizeDomainPattern(std::string raw) {
  raw = Trim(raw);
  std::transform(raw.begin(), raw.end(), raw.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  if (raw.rfind("https://", 0) == 0) raw = raw.substr(8);
  else if (raw.rfind("http://", 0) == 0) raw = raw.substr(7);
  size_t slash = raw.find('/');
  if (slash != std::string::npos) raw = raw.substr(0, slash);
  size_t colon = raw.find(':');
  if (colon != std::string::npos) raw = raw.substr(0, colon);
  if (raw.rfind("*.", 0) == 0) raw = raw.substr(2);
  if (!raw.empty() && raw.front() == '.') raw = raw.substr(1);
  // Loại bỏ ký tự không an toàn khỏi biểu thức PAC
  std::string clean;
  for (char c : raw) {
    if (std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '-' || c == '_') {
      clean.push_back(c);
    }
  }
  return clean;
}

}  // namespace

SystemConfig LoadSystemConfig() {
  SystemConfig cfg;
  cfg.station_id = static_cast<int>(ReadRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"StationId", 1));
  cfg.server_ip = WideToUtf8(ReadRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"ServerIp", L"s420.local"));
  cfg.server_port = static_cast<uint16_t>(
      ReadRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"ServerPort", kDefaultServerPort));
  cfg.auth_token = WideToUtf8(ReadRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"AuthToken", L""));
  cfg.version = WideToUtf8(ReadRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"Version", Utf8ToWide(kAppVersion)));
  cfg.net_locked = ReadRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"NetLocked", 1) != 0;
  cfg.whitelist_csv = WideToUtf8(
      ReadRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"Whitelist", Utf8ToWide(kDefaultWhitelistCsv)));
  if (cfg.whitelist_csv.empty()) cfg.whitelist_csv = kDefaultWhitelistCsv;
  return cfg;
}

bool SaveSystemConfig(const SystemConfig& cfg) {
  bool ok = true;
  ok &= WriteRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"StationId",
                      static_cast<DWORD>(cfg.station_id));
  ok &= WriteRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"ServerIp", Utf8ToWide(cfg.server_ip));
  ok &= WriteRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"ServerPort", cfg.server_port);
  ok &= WriteRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"AuthToken", Utf8ToWide(cfg.auth_token));
  ok &= WriteRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"Version", Utf8ToWide(cfg.version));
  ok &= WriteRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"NetLocked", cfg.net_locked ? 1 : 0);
  ok &= WriteRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"Whitelist",
                       Utf8ToWide(cfg.whitelist_csv.empty() ? kDefaultWhitelistCsv : cfg.whitelist_csv));
  return ok;
}

std::string BuildPacScript(bool restrictNet, const std::string& serverIp,
                           const std::string& whitelistCsv) {
  if (!restrictNet) {
    return "function FindProxyForURL(url, host) { return \"DIRECT\"; }\n";
  }

  std::ostringstream oss;
  oss << "function FindProxyForURL(url, host) {\n"
      << "  var h = host.toLowerCase();\n"
      << "  if (isPlainHostName(h) ||\n"
      << "      h === \"localhost\" ||\n"
      << "      h === \"127.0.0.1\" ||\n"
      << "      shExpMatch(h, \"10.*\") ||\n"
      << "      shExpMatch(h, \"192.168.*\") ||\n"
      << "      shExpMatch(h, \"172.1[6-9].*\") ||\n"
      << "      shExpMatch(h, \"172.2[0-9].*\") ||\n"
      << "      shExpMatch(h, \"172.3[0-1].*\")";

  std::string cleanSrv = NormalizeDomainPattern(serverIp);
  if (!cleanSrv.empty()) {
    oss << " ||\n      h === \"" << cleanSrv << "\"";
  }

  std::vector<std::string> domains = SplitCsv(whitelistCsv.empty() ? kDefaultWhitelistCsv : whitelistCsv);
  for (const auto& raw : domains) {
    std::string dom = NormalizeDomainPattern(raw);
    if (dom.empty()) continue;
    oss << " ||\n      h === \"" << dom << "\" || shExpMatch(h, \"*." << dom << "\")";
  }

  oss << ") {\n"
      << "    return \"DIRECT\";\n"
      << "  }\n"
      << "  return \"PROXY 127.0.0.1:65535\";\n"
      << "}\n";
  return oss.str();
}

bool ApplySystemNetPolicy(bool restrictNet, const std::wstring& pacUrl) {
  const wchar_t* winInetPol =
      L"SOFTWARE\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
  const wchar_t* winInetHklm =
      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

  bool ok = true;
  // Áp dụng Proxy cho toàn máy (ProxySettingsPerUser = 0)
  ok &= WriteRegDword(HKEY_LOCAL_MACHINE, winInetPol, L"ProxySettingsPerUser", 0);
  ok &= WriteRegString(HKEY_LOCAL_MACHINE, winInetPol, L"AutoConfigURL", pacUrl);
  ok &= WriteRegDword(HKEY_LOCAL_MACHINE, winInetPol, L"ProxyEnable", 0);

  ok &= WriteRegDword(HKEY_LOCAL_MACHINE, winInetHklm, L"ProxySettingsPerUser", 0);
  ok &= WriteRegString(HKEY_LOCAL_MACHINE, winInetHklm, L"AutoConfigURL", pacUrl);
  ok &= WriteRegDword(HKEY_LOCAL_MACHINE, winInetHklm, L"ProxyEnable", 0);

  // Áp dụng Group Policy cho cả Microsoft Edge và Google Chrome
  ApplyBrowserPolicy(L"SOFTWARE\\Policies\\Microsoft\\Edge", pacUrl);
  ApplyBrowserPolicy(L"SOFTWARE\\Policies\\Google\\Chrome", pacUrl);

  // Lưu trạng thái khóa mạng hiện tại vào cấu hình hệ thống
  WriteRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"NetLocked", restrictNet ? 1 : 0);

  InternetSetOptionW(nullptr, INTERNET_OPTION_SETTINGS_CHANGED, nullptr, 0);
  InternetSetOptionW(nullptr, INTERNET_OPTION_REFRESH, nullptr, 0);
  return ok;
}

bool VerifyAndHealNetPolicy(bool restrictNet, const std::wstring& pacUrl) {
  const wchar_t* winInetPol =
      L"SOFTWARE\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
  std::wstring curWinInet = ReadRegString(HKEY_LOCAL_MACHINE, winInetPol, L"AutoConfigURL", L"");
  std::wstring curEdge =
      ReadRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Edge", L"ProxyPacUrl", L"");
  std::wstring curChrome =
      ReadRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Google\\Chrome", L"ProxyPacUrl", L"");
  DWORD edgeQuic = ReadRegDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Edge", L"QuicAllowed", 1);
  DWORD chromeQuic = ReadRegDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Google\\Chrome", L"QuicAllowed", 1);

  if (curWinInet != pacUrl || curEdge != pacUrl || curChrome != pacUrl ||
      edgeQuic != 0 || chromeQuic != 0) {
    ApplySystemNetPolicy(restrictNet, pacUrl);
    return true;
  }
  return false;
}

std::string ComputeFileSha256(const std::wstring& filePath) {
  HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                             OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
  if (hFile == INVALID_HANDLE_VALUE) return "";

  HCRYPTPROV hProv = 0;
  HCRYPTHASH hHash = 0;
  std::string hexOut;

  if (CryptAcquireContextW(&hProv, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
    if (CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
      std::vector<BYTE> buf(65536);
      DWORD bytesRead = 0;
      bool readOk = true;
      while (ReadFile(hFile, buf.data(), static_cast<DWORD>(buf.size()), &bytesRead, nullptr) &&
             bytesRead > 0) {
        if (!CryptHashData(hHash, buf.data(), bytesRead, 0)) {
          readOk = false;
          break;
        }
      }
      if (readOk) {
        BYTE hash[32] = {};
        DWORD hashLen = sizeof(hash);
        if (CryptGetHashParam(hHash, HP_HASHVAL, hash, &hashLen, 0)) {
          char hexBuf[65] = {};
          for (DWORD i = 0; i < hashLen; ++i) {
            snprintf(hexBuf + i * 2, 3, "%02x", hash[i]);
          }
          hexOut = hexBuf;
        }
      }
      CryptDestroyHash(hHash);
    }
    CryptReleaseContext(hProv, 0);
  }

  CloseHandle(hFile);
  return hexOut;
}

std::wstring GetCurrentExecutableDir() {
  wchar_t path[MAX_PATH] = {};
  DWORD len = GetModuleFileNameW(nullptr, path, MAX_PATH);
  if (len == 0 || len >= MAX_PATH) return L".";
  std::wstring full(path, len);
  size_t pos = full.find_last_of(L"\\/");
  return (pos == std::wstring::npos) ? L"." : full.substr(0, pos);
}

std::wstring GetServerDataDir() {
  wchar_t progData[MAX_PATH] = {};
  DWORD len = GetEnvironmentVariableW(L"ProgramData", progData, MAX_PATH);
  if (len > 0 && len < MAX_PATH) {
    std::wstring dir = std::wstring(progData, len) + L"\\LabManager-CGen";
    CreateDirectoryW(dir.c_str(), nullptr);
    std::wstring probe = dir + L"\\.write_test";
    HANDLE h = CreateFileW(probe.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
      CloseHandle(h);
      return dir;
    }
  }
  return GetCurrentExecutableDir();
}

void EnableDpiAwareness() {
  HMODULE hUser32 = GetModuleHandleW(L"user32.dll");
  if (hUser32) {
    using SetDpiCtxFn = BOOL(WINAPI*)(HANDLE);
    auto fn = reinterpret_cast<SetDpiCtxFn>(
        GetProcAddress(hUser32, "SetProcessDpiAwarenessContext"));
    if (fn && fn(reinterpret_cast<HANDLE>(-4))) {  // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
      return;
    }
  }
  SetProcessDPIAware();
}

void AppendDiagnosticLog(const wchar_t* fileName, const std::string& line) {
  std::wstring dir = GetServerDataDir();
  std::wstring path = dir + L"\\" + fileName;

  WIN32_FILE_ATTRIBUTE_DATA fad{};
  if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad) &&
      fad.nFileSizeLow > 256 * 1024) {
    std::wstring oldPath = path + L".old";
    MoveFileExW(path.c_str(), oldPath.c_str(), MOVEFILE_REPLACE_EXISTING);
  }

  HANDLE hFile = CreateFileW(path.c_str(), FILE_APPEND_DATA,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                             OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (hFile == INVALID_HANDLE_VALUE) return;

  SYSTEMTIME st{};
  GetLocalTime(&st);
  char ts[48];
  snprintf(ts, sizeof(ts), "[%04d-%02d-%02d %02d:%02d:%02d] ",
           st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
  std::string entry = std::string(ts) + line + "\r\n";
  DWORD written = 0;
  WriteFile(hFile, entry.data(), static_cast<DWORD>(entry.size()), &written, nullptr);
  CloseHandle(hFile);
}

}  // namespace lm
