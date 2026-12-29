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
#include <windns.h>
#include <wininet.h>

#include "common/win_security.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <mutex>
#include <set>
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
  // Chặn HTTP/3 (QUIC) và tắt DNS-over-HTTPS (DoH) để học sinh không lách qua DNS/Proxy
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
  while (!raw.empty() && raw.front() == '.') raw.erase(raw.begin());
  while (!raw.empty() && raw.back() == '.') raw.pop_back();
  std::string clean;
  for (char c : raw) {
    if (std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '-' || c == '_') {
      clean.push_back(c);
    }
  }
  return clean;
}

bool IsIpv4Literal(const std::string& s) {
  in_addr addr{};
  return inet_pton(AF_INET, s.c_str(), &addr) == 1;
}

bool IsPrivateIpv4HostOrder(uint32_t ipHost) {
  uint8_t a = static_cast<uint8_t>((ipHost >> 24) & 0xFF);
  uint8_t b = static_cast<uint8_t>((ipHost >> 16) & 0xFF);
  if (a == 10) return true;                          // 10.0.0.0/8
  if (a == 172 && b >= 16 && b <= 31) return true;   // 172.16.0.0/12
  if (a == 192 && b == 168) return true;             // 192.168.0.0/16
  return false;
}

int CountPrefixBits(uint32_t maskHost) {
  int bits = 0;
  for (int i = 31; i >= 0; --i) {
    if (maskHost & (1u << i)) ++bits;
    else break;
  }
  return bits;
}

bool IsInternalSubnetIp(const std::string& host) {
  if (host == "localhost" || host == "127.0.0.1" || host == "::1") return true;
  if (host.rfind("127.", 0) == 0) return true;
  if (!IsIpv4Literal(host)) return false;

  in_addr addr{};
  if (inet_pton(AF_INET, host.c_str(), &addr) != 1) return false;
  uint32_t ipHost = ntohl(addr.S_un.S_addr);

  auto subnets = GetLocalLanSubnets();
  for (const auto& sn : subnets) {
    in_addr netAddr{}, maskAddr{};
    if (inet_pton(AF_INET, sn.network.c_str(), &netAddr) == 1 &&
        inet_pton(AF_INET, sn.mask.c_str(), &maskAddr) == 1) {
      uint32_t netHost = ntohl(netAddr.S_un.S_addr);
      uint32_t maskHost = ntohl(maskAddr.S_un.S_addr);
      if ((ipHost & maskHost) == netHost) return true;
    }
  }
  return false;
}

bool MatchesDomain(const std::string& host, const std::string& dom) {
  if (dom.empty() || host.empty()) return false;
  if (host == dom) return true;
  if (host.size() > dom.size() + 1 &&
      host[host.size() - dom.size() - 1] == '.' &&
      host.compare(host.size() - dom.size(), dom.size(), dom) == 0) {
    return true;
  }
  return false;
}

struct DnsCacheEntry {
  DnsCacheEntry* pNext;
  PWSTR pszName;
  WORD wType;
  WORD wDataLength;
  DWORD dwFlags;
};

using DnsGetCacheDataTableFn = BOOL(WINAPI*)(DnsCacheEntry**);

void ResolveHostIps(const std::string& host, std::set<std::string>& outIps) {
  if (host.empty()) return;
  if (IsIpv4Literal(host)) {
    outIps.insert(host);
    return;
  }
  addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  if (getaddrinfo(host.c_str(), nullptr, &hints, &res) == 0 && res) {
    for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
      if (p->ai_family == AF_INET) {
        char buf[INET_ADDRSTRLEN] = {};
        auto* sin = reinterpret_cast<sockaddr_in*>(p->ai_addr);
        if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
          outIps.insert(buf);
        }
      }
    }
    freeaddrinfo(res);
  }
}

void HarvestDnsCacheForWhitelist(const std::vector<std::string>& patterns,
                                 std::set<std::string>& outIps) {
  HMODULE hDns = LoadLibraryW(L"dnsapi.dll");
  if (!hDns) return;
  auto fn = reinterpret_cast<DnsGetCacheDataTableFn>(
      GetProcAddress(hDns, "DnsGetCacheDataTable"));
  if (!fn) {
    FreeLibrary(hDns);
    return;
  }

  DnsCacheEntry* head = nullptr;
  if (fn(&head) && head) {
    for (DnsCacheEntry* cur = head; cur != nullptr; cur = cur->pNext) {
      if (!cur->pszName) continue;
      std::string name = WideToUtf8(cur->pszName);
      std::transform(name.begin(), name.end(), name.begin(),
                     [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
      bool matched = false;
      for (const auto& pat : patterns) {
        if (MatchesDomain(name, pat)) {
          matched = true;
          break;
        }
      }
      if (!matched) continue;

      PDNS_RECORD pRec = nullptr;
      if (DnsQuery_W(cur->pszName, DNS_TYPE_A, DNS_QUERY_NO_WIRE_QUERY, nullptr, &pRec, nullptr) == 0 && pRec) {
        for (PDNS_RECORD r = pRec; r != nullptr; r = r->pNext) {
          if (r->wType == DNS_TYPE_A) {
            in_addr addr{};
            addr.S_un.S_addr = r->Data.A.IpAddress;
            char buf[INET_ADDRSTRLEN] = {};
            if (inet_ntop(AF_INET, &addr, buf, sizeof(buf))) {
              outIps.insert(buf);
            }
          }
        }
        DnsRecordListFree(pRec, DnsFreeRecordList);
      }
    }
    DnsRecordListFree(reinterpret_cast<PDNS_RECORD>(head), DnsFreeRecordList);
  }

  FreeLibrary(hDns);
}

std::mutex g_fwMutex;
bool g_fwLastStateValid = false;
bool g_fwLastLocked = false;
std::string g_fwLastLanSig;
std::string g_fwLastWlIpsSig;
int g_fwLastWlChunks = 0;

}  // namespace

bool RunHiddenProcess(const std::wstring& cmdLine, uint32_t timeoutMs, std::string* outStdout) {
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;

  HANDLE hReadPipe = nullptr;
  HANDLE hWritePipe = nullptr;
  if (outStdout) {
    outStdout->clear();
    if (CreatePipe(&hReadPipe, &hWritePipe, &sa, 0)) {
      SetHandleInformation(hReadPipe, HANDLE_FLAG_INHERIT, 0);
    }
  }

  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESHOWWINDOW;
  si.wShowWindow = SW_HIDE;
  if (hWritePipe) {
    si.dwFlags |= STARTF_USESTDHANDLES;
    si.hStdOutput = hWritePipe;
    si.hStdError = hWritePipe;
  }

  PROCESS_INFORMATION pi{};
  std::wstring mutableCmd = cmdLine;
  BOOL created = CreateProcessW(
      nullptr,
      mutableCmd.data(),
      nullptr,
      nullptr,
      hWritePipe ? TRUE : FALSE,
      CREATE_NO_WINDOW,
      nullptr,
      nullptr,
      &si,
      &pi);

  if (hWritePipe) CloseHandle(hWritePipe);

  if (!created) {
    if (hReadPipe) CloseHandle(hReadPipe);
    return false;
  }

  if (hReadPipe && outStdout) {
    char buf[1024];
    DWORD bytesRead = 0;
    while (ReadFile(hReadPipe, buf, sizeof(buf), &bytesRead, nullptr) && bytesRead > 0) {
      outStdout->append(buf, bytesRead);
      if (outStdout->size() > 65536) break;
    }
    CloseHandle(hReadPipe);
  }

  DWORD waitRc = WaitForSingleObject(pi.hProcess, timeoutMs);
  DWORD exitCode = 1;
  if (waitRc == WAIT_TIMEOUT) {
    TerminateProcess(pi.hProcess, 1);
  } else {
    GetExitCodeProcess(pi.hProcess, &exitCode);
  }

  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  return waitRc == WAIT_OBJECT_0 && exitCode == 0;
}

std::vector<LanSubnet> GetLocalLanSubnets() {
  std::vector<LanSubnet> out;
  std::set<std::string> seen;

  WSADATA wsa{};
  bool wsaStarted = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
  SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (sock != INVALID_SOCKET) {
    INTERFACE_INFO ifList[32] = {};
    DWORD bytesRet = 0;
    if (WSAIoctl(sock, SIO_GET_INTERFACE_LIST, nullptr, 0, ifList, sizeof(ifList),
                 &bytesRet, nullptr, nullptr) == 0) {
      size_t count = bytesRet / sizeof(INTERFACE_INFO);
      for (size_t i = 0; i < count; ++i) {
        DWORD flags = ifList[i].iiFlags;
        if (!(flags & IFF_UP) || (flags & IFF_LOOPBACK)) continue;
        if (ifList[i].iiAddress.Address.sa_family != AF_INET) continue;

        uint32_t ipHost = ntohl(ifList[i].iiAddress.AddressIn.sin_addr.s_addr);
        uint32_t maskHost = ntohl(ifList[i].iiNetmask.AddressIn.sin_addr.s_addr);
        if (!IsPrivateIpv4HostOrder(ipHost)) continue;

        // Giới hạn mask tối thiểu /16 để tránh mở nhầm quá rộng khi cấu hình subnet đặc biệt
        int prefix = CountPrefixBits(maskHost);
        if (prefix < 16 || prefix > 30) {
          prefix = 24;
          maskHost = 0xFFFFFF00u;
        }
        uint32_t netHost = ipHost & maskHost;

        in_addr netAddr{}, maskAddr{};
        netAddr.S_un.S_addr = htonl(netHost);
        maskAddr.S_un.S_addr = htonl(maskHost);
        char netBuf[INET_ADDRSTRLEN] = {};
        char maskBuf[INET_ADDRSTRLEN] = {};
        if (inet_ntop(AF_INET, &netAddr, netBuf, sizeof(netBuf)) &&
            inet_ntop(AF_INET, &maskAddr, maskBuf, sizeof(maskBuf))) {
          std::string cidr = std::string(netBuf) + "/" + std::to_string(prefix);
          if (seen.insert(cidr).second) {
            out.push_back({netBuf, maskBuf, cidr});
          }
        }
      }
    }
    closesocket(sock);
  }
  if (wsaStarted) {
    // Không gọi WSACleanup để tránh ảnh hưởng socket đang dùng trong tiến trình
  }
  return out;
}

std::string LoadLastServerIp() {
  return Trim(WideToUtf8(ReadRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"LastServerIP", L"")));
}

bool SaveLastServerIp(const std::string& ip) {
  std::string clean = Trim(ip);
  if (clean.empty()) return false;
  return WriteRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"LastServerIP", Utf8ToWide(clean));
}

SystemConfig LoadSystemConfig() {
  SystemConfig cfg;
  cfg.station_id = static_cast<int>(ReadRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"StationId", 1));
  cfg.server_ip = WideToUtf8(ReadRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"ServerIp", L"s420.local"));
  cfg.last_server_ip = LoadLastServerIp();
  cfg.server_port = static_cast<uint16_t>(
      ReadRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"ServerPort", kDefaultServerPort));
  cfg.auth_token = WideToUtf8(ReadRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"AuthToken", L""));
  cfg.version = WideToUtf8(ReadRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"Version", Utf8ToWide(kAppVersion)));
  cfg.net_locked = ReadRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"NetLocked", 1) != 0;
  cfg.whitelist_csv = WideToUtf8(
      ReadRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"Whitelist", Utf8ToWide(kDefaultWhitelistCsv)));
  if (cfg.whitelist_csv.empty()) cfg.whitelist_csv = kDefaultWhitelistCsv;
  cfg.wifi_lock_enabled = ReadRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"WifiLockEnabled", 1) != 0;
  cfg.wifi_ssid = WideToUtf8(
      ReadRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"WifiSsid", Utf8ToWide(kDefaultWifiSsid)));
  if (cfg.wifi_lock_enabled && cfg.wifi_ssid.empty()) cfg.wifi_ssid = kDefaultWifiSsid;
  return cfg;
}

bool SaveSystemConfig(const SystemConfig& cfg) {
  bool ok = true;
  ok &= WriteRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"StationId",
                      static_cast<DWORD>(cfg.station_id));
  ok &= WriteRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"ServerIp", Utf8ToWide(cfg.server_ip));
  if (!cfg.last_server_ip.empty()) {
    ok &= WriteRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"LastServerIP",
                         Utf8ToWide(cfg.last_server_ip));
  }
  ok &= WriteRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"ServerPort", cfg.server_port);
  ok &= WriteRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"AuthToken", Utf8ToWide(cfg.auth_token));
  ok &= WriteRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"Version", Utf8ToWide(cfg.version));
  ok &= WriteRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"NetLocked", cfg.net_locked ? 1 : 0);
  ok &= WriteRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"Whitelist",
                       Utf8ToWide(cfg.whitelist_csv.empty() ? kDefaultWhitelistCsv : cfg.whitelist_csv));
  ok &= WriteRegDword(HKEY_LOCAL_MACHINE, kRegConfigPath, L"WifiLockEnabled",
                      cfg.wifi_lock_enabled ? 1 : 0);
  ok &= WriteRegString(HKEY_LOCAL_MACHINE, kRegConfigPath, L"WifiSsid", Utf8ToWide(cfg.wifi_ssid));
  return ok;
}

bool IsHostAllowedByWhitelist(const std::string& rawHost, const std::string& serverIp,
                              const std::string& whitelistCsv) {
  std::string host = NormalizeDomainPattern(rawHost);
  if (host.empty()) return false;
  if (IsInternalSubnetIp(host)) return true;

  std::string cleanSrv = NormalizeDomainPattern(serverIp);
  if (!cleanSrv.empty() && host == cleanSrv) return true;

  std::vector<std::string> domains =
      SplitCsv(whitelistCsv.empty() ? kDefaultWhitelistCsv : whitelistCsv);
  for (const auto& raw : domains) {
    std::string dom = NormalizeDomainPattern(raw);
    if (dom.empty()) continue;
    if (MatchesDomain(host, dom)) return true;
  }
  return false;
}

std::string BuildPacScript(bool restrictNet, const std::string& serverIp,
                           const std::string& whitelistCsv, uint16_t localProxyPort) {
  if (!restrictNet) {
    return "function FindProxyForURL(url, host) { return \"DIRECT\"; }\n";
  }

  std::ostringstream oss;
  oss << "function FindProxyForURL(url, host) {\n"
      << "  var h = host.toLowerCase();\n"
      << "  if (isPlainHostName(h) ||\n"
      << "      h === \"localhost\" ||\n"
      << "      h === \"127.0.0.1\"";

  auto lanSubnets = GetLocalLanSubnets();
  for (const auto& sn : lanSubnets) {
    oss << " ||\n      isInNet(h, \"" << sn.network << "\", \"" << sn.mask << "\")";
  }

  std::string cleanSrv = NormalizeDomainPattern(serverIp);
  if (!cleanSrv.empty()) {
    oss << " ||\n      h === \"" << cleanSrv << "\"";
  }

  oss << ") {\n"
      << "    return \"DIRECT\";\n"
      << "  }\n";

  std::set<std::string> seen;
  std::vector<std::string> domains =
      SplitCsv(whitelistCsv.empty() ? kDefaultWhitelistCsv : whitelistCsv);
  bool firstDom = true;
  for (const auto& raw : domains) {
    std::string dom = NormalizeDomainPattern(raw);
    if (dom.empty() || !seen.insert(dom).second) continue;
    if (firstDom) {
      oss << "  if (";
      firstDom = false;
    } else {
      oss << " ||\n      ";
    }
    oss << "h === \"" << dom << "\" || shExpMatch(h, \"*." << dom << "\")";
  }

  if (!firstDom) {
    oss << ") {\n";
    if (localProxyPort > 0) {
      oss << "    return \"PROXY 127.0.0.1:" << localProxyPort << "; DIRECT\";\n";
    } else {
      oss << "    return \"DIRECT\";\n";
    }
    oss << "  }\n";
  }

  oss << "  return \"PROXY 127.0.0.1:65535\";\n"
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

  // Áp dụng Group Policy cho cả Microsoft Edge và Google Chrome (tắt DoH & QUIC)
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
  std::wstring edgeDoh =
      ReadRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Edge", L"DnsOverHttpsMode", L"");
  std::wstring chromeDoh =
      ReadRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Google\\Chrome", L"DnsOverHttpsMode", L"");
  DWORD edgeQuic = ReadRegDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Edge", L"QuicAllowed", 1);
  DWORD chromeQuic = ReadRegDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Google\\Chrome", L"QuicAllowed", 1);

  if (curWinInet != pacUrl || curEdge != pacUrl || curChrome != pacUrl ||
      edgeDoh != L"off" || chromeDoh != L"off" ||
      edgeQuic != 0 || chromeQuic != 0) {
    ApplySystemNetPolicy(restrictNet, pacUrl);
    return true;
  }
  return false;
}

bool ApplyWindowsFirewallNetLock(bool restrictNet, const std::string& serverIp,
                                 const std::string& lastServerIp, const std::string& whitelistCsv,
                                 bool forceFullReapply) {
  std::lock_guard<std::mutex> lock(g_fwMutex);

  if (!restrictNet) {
    if (g_fwLastStateValid && !g_fwLastLocked && !forceFullReapply) {
      return true;
    }
    RunHiddenProcess(L"netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound");
    RunHiddenProcess(L"netsh advfirewall firewall delete rule name=\"LabManager_NetLock_LAN\"");
    RunHiddenProcess(L"netsh advfirewall firewall delete rule name=\"LabManager_NetLock_DHCP\"");
    RunHiddenProcess(L"netsh advfirewall firewall delete rule name=\"LabManager_NetLock_DNS_UDP\"");
    RunHiddenProcess(L"netsh advfirewall firewall delete rule name=\"LabManager_NetLock_DNS_TCP\"");
    RunHiddenProcess(L"netsh advfirewall firewall delete rule name=\"LabManager_NetLock_MDNS\"");
    RunHiddenProcess(L"netsh advfirewall firewall delete rule name=\"LabManager_NetLock_LLMNR\"");
    RunHiddenProcess(L"netsh advfirewall firewall delete rule name=\"LabManager_NetLock_Service\"");
    RunHiddenProcess(L"netsh advfirewall firewall delete rule name=\"LabManager_NetLock_Agent\"");
    for (int i = 1; i <= std::max(g_fwLastWlChunks, 8); ++i) {
      RunHiddenProcess(L"netsh advfirewall firewall delete rule name=\"LabManager_NetLock_Whitelist_" +
                       std::to_wstring(i) + L"\"");
    }
    g_fwLastStateValid = true;
    g_fwLastLocked = false;
    g_fwLastLanSig.clear();
    g_fwLastWlIpsSig.clear();
    g_fwLastWlChunks = 0;
    AppendDiagnosticLog(L"service.log", "Firewall NetLock DISABLED (outbound allowed)");
    return true;
  }

  // Khi khóa Net: tự động phát hiện dải mạng LAN IPv4 thực tế + server IP
  std::string lanIps = "127.0.0.0/8,::1,255.255.255.255";
  std::set<std::string> extraLan;
  for (const auto& sn : GetLocalLanSubnets()) {
    extraLan.insert(sn.cidr);
  }
  if (IsIpv4Literal(serverIp)) extraLan.insert(serverIp);
  if (IsIpv4Literal(lastServerIp)) extraLan.insert(lastServerIp);
  for (const auto& ip : extraLan) {
    lanIps += "," + ip;
  }

  bool needBaseRules = forceFullReapply || !g_fwLastStateValid || !g_fwLastLocked;
  if (needBaseRules) {
    RunHiddenProcess(L"netsh advfirewall set allprofiles state on");
    RunHiddenProcess(L"netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound");

    RunHiddenProcess(L"netsh advfirewall firewall delete rule name=\"LabManager_NetLock_DHCP\"");
    RunHiddenProcess(L"netsh advfirewall firewall add rule name=\"LabManager_NetLock_DHCP\" "
                     L"dir=out action=allow protocol=UDP localport=68 remoteport=67");

    RunHiddenProcess(L"netsh advfirewall firewall delete rule name=\"LabManager_NetLock_DNS_UDP\"");
    RunHiddenProcess(L"netsh advfirewall firewall add rule name=\"LabManager_NetLock_DNS_UDP\" "
                     L"dir=out action=allow protocol=UDP remoteport=53");

    RunHiddenProcess(L"netsh advfirewall firewall delete rule name=\"LabManager_NetLock_DNS_TCP\"");
    RunHiddenProcess(L"netsh advfirewall firewall add rule name=\"LabManager_NetLock_DNS_TCP\" "
                     L"dir=out action=allow protocol=TCP remoteport=53");

    RunHiddenProcess(L"netsh advfirewall firewall delete rule name=\"LabManager_NetLock_MDNS\"");
    RunHiddenProcess(L"netsh advfirewall firewall add rule name=\"LabManager_NetLock_MDNS\" "
                     L"dir=out action=allow protocol=UDP remoteport=5353");

    RunHiddenProcess(L"netsh advfirewall firewall delete rule name=\"LabManager_NetLock_LLMNR\"");
    RunHiddenProcess(L"netsh advfirewall firewall add rule name=\"LabManager_NetLock_LLMNR\" "
                     L"dir=out action=allow protocol=UDP remoteport=5355");

    std::wstring exeDir = GetCurrentExecutableDir();
    std::wstring svcExe = exeDir + L"\\lab_service.exe";
    std::wstring agentExe = exeDir + L"\\lab_agent.exe";

    RunHiddenProcess(L"netsh advfirewall firewall delete rule name=\"LabManager_NetLock_Service\"");
    RunHiddenProcess(L"netsh advfirewall firewall add rule name=\"LabManager_NetLock_Service\" "
                     L"dir=out action=allow protocol=TCP remoteport=80,443,8000 program=\"" + svcExe + L"\"");

    RunHiddenProcess(L"netsh advfirewall firewall delete rule name=\"LabManager_NetLock_Agent\"");
    RunHiddenProcess(L"netsh advfirewall firewall add rule name=\"LabManager_NetLock_Agent\" "
                     L"dir=out action=allow program=\"" + agentExe + L"\"");
  }

  if (needBaseRules || lanIps != g_fwLastLanSig) {
    RunHiddenProcess(L"netsh advfirewall firewall delete rule name=\"LabManager_NetLock_LAN\"");
    RunHiddenProcess(L"netsh advfirewall firewall add rule name=\"LabManager_NetLock_LAN\" "
                     L"dir=out action=allow remoteip=" + Utf8ToWide(lanIps));
    g_fwLastLanSig = lanIps;
  }

  // Phân giải IP của các tên miền Whitelist + thu thập thêm từ DNS Cache của Windows cho wildcard CDN
  std::vector<std::string> patterns;
  std::vector<std::string> rawItems =
      SplitCsv(whitelistCsv.empty() ? kDefaultWhitelistCsv : whitelistCsv);
  std::set<std::string> resolvedIps;

  for (const auto& item : rawItems) {
    std::string dom = NormalizeDomainPattern(item);
    if (dom.empty()) continue;
    patterns.push_back(dom);
    ResolveHostIps(dom, resolvedIps);
  }
  // Bổ sung các subdomain quan trọng của Canvas / SSO để kết nối trực tiếp luôn thông suốt
  static const char* kExtraSeedHosts[] = {
      "4015.instructure.com",
      "canvas.instructure.com",
      "sso.canvaslms.com",
      "login.microsoftonline.com",
      "accounts.google.com",
      "login.live.com",
      "apis.google.com",
      "fonts.googleapis.com",
      "fonts.gstatic.com",
  };
  for (const char* seed : kExtraSeedHosts) {
    if (IsHostAllowedByWhitelist(seed, serverIp, whitelistCsv)) {
      ResolveHostIps(seed, resolvedIps);
    }
  }
  HarvestDnsCacheForWhitelist(patterns, resolvedIps);

  std::string wlSig;
  for (const auto& ip : resolvedIps) {
    if (!wlSig.empty()) wlSig.push_back(',');
    wlSig += ip;
  }

  if (needBaseRules || wlSig != g_fwLastWlIpsSig) {
    int oldChunks = std::max(g_fwLastWlChunks, 1);
    for (int i = 1; i <= oldChunks; ++i) {
      RunHiddenProcess(L"netsh advfirewall firewall delete rule name=\"LabManager_NetLock_Whitelist_" +
                       std::to_wstring(i) + L"\"");
    }

    int chunkIdx = 0;
    std::vector<std::string> ipVec(resolvedIps.begin(), resolvedIps.end());
    for (size_t offset = 0; offset < ipVec.size(); offset += 64) {
      ++chunkIdx;
      std::string chunkCsv;
      size_t end = std::min(offset + 64, ipVec.size());
      for (size_t j = offset; j < end; ++j) {
        if (j > offset) chunkCsv.push_back(',');
        chunkCsv += ipVec[j];
      }
      RunHiddenProcess(
          L"netsh advfirewall firewall add rule name=\"LabManager_NetLock_Whitelist_" +
          std::to_wstring(chunkIdx) +
          L"\" dir=out action=allow protocol=TCP remoteport=80,443 remoteip=" +
          Utf8ToWide(chunkCsv));
    }
    g_fwLastWlChunks = chunkIdx;
    g_fwLastWlIpsSig = wlSig;
  }

  if (needBaseRules) {
    AppendDiagnosticLog(L"service.log",
                        "Firewall NetLock ENABLED (default outbound=BLOCK, whitelist IPs=" +
                        std::to_string(resolvedIps.size()) + ")");
  }

  g_fwLastStateValid = true;
  g_fwLastLocked = true;
  return true;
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

std::string ComputeStringSha256(const std::string& input) {
  HCRYPTPROV hProv = 0;
  HCRYPTHASH hHash = 0;
  std::string hexOut;

  if (CryptAcquireContextW(&hProv, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
    if (CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
      if (CryptHashData(hHash, reinterpret_cast<const BYTE*>(input.data()),
                        static_cast<DWORD>(input.size()), 0)) {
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
  return hexOut;
}

std::string GenerateRandomHexToken(size_t numBytes) {
  if (numBytes == 0) numBytes = 16;
  std::vector<BYTE> buf(numBytes);
  HCRYPTPROV hProv = 0;
  bool ok = false;
  if (CryptAcquireContextW(&hProv, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
    ok = (CryptGenRandom(hProv, static_cast<DWORD>(buf.size()), buf.data()) != FALSE);
    CryptReleaseContext(hProv, 0);
  }
  if (!ok) {
    LARGE_INTEGER li{};
    QueryPerformanceCounter(&li);
    for (size_t i = 0; i < buf.size(); ++i) {
      buf[i] = static_cast<BYTE>((li.QuadPart >> (i % 48)) ^ (GetTickCount64() + i * 37));
    }
  }
  std::string hex;
  hex.reserve(buf.size() * 2);
  static const char kHex[] = "0123456789abcdef";
  for (BYTE b : buf) {
    hex.push_back(kHex[(b >> 4) & 0x0F]);
    hex.push_back(kHex[b & 0x0F]);
  }
  return hex;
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
