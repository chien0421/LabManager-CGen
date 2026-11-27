#include "common/win_security.h"

#include <windows.h>
#include <wincrypt.h>
#include <wininet.h>

#include <cstdio>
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
  wchar_t buf[512] = {};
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

}  // namespace

SystemConfig LoadSystemConfig() {
  SystemConfig cfg;
  cfg.station_id = static_cast<int>(ReadRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"StationId", 1));
  cfg.server_ip = WideToUtf8(ReadRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"ServerIp", L"s420.local"));
  cfg.server_port = static_cast<uint16_t>(
      ReadRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"ServerPort", kDefaultServerPort));
  cfg.auth_token = WideToUtf8(ReadRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"AuthToken", L""));
  cfg.version = WideToUtf8(ReadRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"Version", L"1.0.0"));
  cfg.net_locked = ReadRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"NetLocked", 1) != 0;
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
  return ok;
}

bool ApplySystemNetPolicy(bool restrictToCanvas, const std::string& serverIp, uint16_t serverPort) {
  std::string mode = restrictToCanvas ? "block" : "open";
  std::wstring pacUrl = Utf8ToWide("http://" + serverIp + ":" +
                                   std::to_string(serverPort) + "/pac/" + mode);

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
  WriteRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"NetLocked", restrictToCanvas ? 1 : 0);

  InternetSetOptionW(nullptr, INTERNET_OPTION_SETTINGS_CHANGED, nullptr, 0);
  InternetSetOptionW(nullptr, INTERNET_OPTION_REFRESH, nullptr, 0);
  return ok;
}

bool VerifyAndHealNetPolicy(bool restrictToCanvas, const std::string& serverIp, uint16_t serverPort) {
  std::string mode = restrictToCanvas ? "block" : "open";
  std::wstring expectedUrl = Utf8ToWide("http://" + serverIp + ":" +
                                        std::to_string(serverPort) + "/pac/" + mode);

  const wchar_t* winInetPol =
      L"SOFTWARE\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
  std::wstring curWinInet = ReadRegString(HKEY_LOCAL_MACHINE, winInetPol, L"AutoConfigURL", L"");
  std::wstring curEdge =
      ReadRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Edge", L"ProxyPacUrl", L"");
  std::wstring curChrome =
      ReadRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Google\\Chrome", L"ProxyPacUrl", L"");

  if (curWinInet != expectedUrl || curEdge != expectedUrl || curChrome != expectedUrl) {
    ApplySystemNetPolicy(restrictToCanvas, serverIp, serverPort);
    return true;  // Đã phát hiện sai lệch và tự khôi phục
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

}  // namespace lm