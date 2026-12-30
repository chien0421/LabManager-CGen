// Windows Service quyen SYSTEM: Watchdog hoi sinh Agent + Local PAC/Whitelist Proxy +
// Windows Firewall Outbound Net-Lock + Khoa cung Wi-Fi NSHM-STAFF + OTA Hot-Swap + Power
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <userenv.h>
#include <winhttp.h>
#include <wlanapi.h>
#include <wtsapi32.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "common/app_catalog.h"
#include "common/protocol.h"
#include "common/win_security.h"

namespace {

SERVICE_STATUS g_svcStatus{};
SERVICE_STATUS_HANDLE g_svcStatusHandle = nullptr;
std::atomic<bool> g_stopService{false};
std::atomic<bool> g_updatingAgent{false};
std::atomic<uint16_t> g_pacPort{0};
std::atomic<uint64_t> g_pacVersion{1};
std::atomic<int> g_activeProxyConns{0};
SOCKET g_pacListenSock = INVALID_SOCKET;

std::mutex g_cfgMutex;
lm::SystemConfig g_sysCfg;

std::mutex g_fwWakeMutex;
std::condition_variable g_fwWakeCv;
bool g_fwSyncRequested = false;
bool g_fwForceFull = false;
std::atomic<bool> g_fwAppliedLocked{true};

std::string g_appliedWifiSsid;
bool g_wifiFilterApplied = false;

struct InstallJob {
  std::string app_id;
  std::string server_ip;
  uint16_t server_port = 8000;
  std::string pkg_file;
  std::string db_password;
};

struct InstallEvent {
  std::string app_id;
  std::string state;    // queued | downloading | installing | done | error
  std::string message;
};

std::mutex g_installMutex;
std::condition_variable g_installCv;
std::deque<InstallJob> g_installQueue;
std::vector<InstallEvent> g_installEvents;
std::atomic<bool> g_installBusy{false};

void PushInstallEvent(const std::string& appId, const std::string& state, const std::string& msg) {
  {
    std::lock_guard<std::mutex> lock(g_installMutex);
    if (g_installEvents.size() > 64) g_installEvents.erase(g_installEvents.begin());
    g_installEvents.push_back({appId, state, msg});
  }
  lm::AppendDiagnosticLog(L"service.log",
                          "AppInstall [" + appId + "] " + state + ": " + msg);
}

std::wstring ResolveWingetExePath() {
  // Tìm winget.exe trong WindowsApps (cần thiết khi chạy dưới tài khoản SYSTEM)
  WIN32_FIND_DATAW fd{};
  HANDLE hFind = FindFirstFileW(
      L"C:\\Program Files\\WindowsApps\\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe", &fd);
  if (hFind != INVALID_HANDLE_VALUE) {
    do {
      if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        std::wstring candidate = std::wstring(L"C:\\Program Files\\WindowsApps\\") +
                                 fd.cFileName + L"\\winget.exe";
        if (GetFileAttributesW(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) {
          FindClose(hFind);
          return candidate;
        }
      }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
  }
  return L"";
}

bool DownloadPackageFromServer(const std::string& serverIp, uint16_t serverPort,
                               const std::string& pkgFile, const std::wstring& destPath) {
  HINTERNET hSession = WinHttpOpen(L"LabManager-Service-Pkg/1.4",
                                   WINHTTP_ACCESS_TYPE_NO_PROXY, nullptr, nullptr, 0);
  if (!hSession) return false;
  WinHttpSetTimeouts(hSession, 5000, 5000, 30000, 300000);

  std::wstring wHost = lm::Utf8ToWide(serverIp);
  std::wstring wPath = L"/packages/" + lm::Utf8ToWide(pkgFile);

  HINTERNET hConnect = WinHttpConnect(hSession, wHost.c_str(), serverPort, 0);
  bool ok = false;
  if (hConnect) {
    HINTERNET hReq = WinHttpOpenRequest(hConnect, L"GET", wPath.c_str(), nullptr,
                                        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (hReq && WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                   WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hReq, nullptr)) {
      DWORD statusCode = 0, len = sizeof(statusCode);
      WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                          nullptr, &statusCode, &len, nullptr);
      if (statusCode == 200) {
        HANDLE hFile = CreateFileW(destPath.c_str(), GENERIC_WRITE, 0, nullptr,
                                   CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile != INVALID_HANDLE_VALUE) {
          DWORD avail = 0;
          DWORD total = 0;
          bool readOk = true;
          while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
            std::vector<uint8_t> buf(avail);
            DWORD got = 0;
            if (WinHttpReadData(hReq, buf.data(), avail, &got) && got > 0) {
              DWORD written = 0;
              if (!WriteFile(hFile, buf.data(), got, &written, nullptr) || written != got) {
                readOk = false;
                break;
              }
              total += written;
            } else {
              readOk = false;
              break;
            }
          }
          CloseHandle(hFile);
          ok = readOk && total > 0;
          if (!ok) DeleteFileW(destPath.c_str());
        }
      }
    }
    if (hReq) WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConnect);
  }
  WinHttpCloseHandle(hSession);
  return ok;
}

bool RunInstallerWithExitCode(const std::wstring& cmdLine, uint32_t timeoutMs, DWORD& outExitCode) {
  outExitCode = 1;
  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESHOWWINDOW;
  si.wShowWindow = SW_HIDE;

  PROCESS_INFORMATION pi{};
  std::wstring mutableCmd = cmdLine;
  if (!CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, FALSE,
                      CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
    outExitCode = GetLastError();
    return false;
  }

  DWORD waitRc = WaitForSingleObject(pi.hProcess, timeoutMs);
  if (waitRc == WAIT_TIMEOUT) {
    TerminateProcess(pi.hProcess, 1460);
    outExitCode = 1460;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return false;
  }
  GetExitCodeProcess(pi.hProcess, &outExitCode);
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  return (outExitCode == 0 || outExitCode == 3010 || outExitCode == 1641);
}

bool HasEnoughDiskSpace(const std::wstring& path, uint64_t minBytes) {
  ULARGE_INTEGER freeAvail{};
  if (!GetDiskFreeSpaceExW(path.c_str(), &freeAvail, nullptr, nullptr)) return true;
  return freeAvail.QuadPart >= minBytes;
}

bool IsWindowsServiceInstalled(const wchar_t* svcName) {
  SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
  if (!hScm) return false;
  SC_HANDLE hSvc = OpenServiceW(hScm, svcName, SERVICE_QUERY_STATUS);
  bool exists = (hSvc != nullptr);
  if (hSvc) CloseServiceHandle(hSvc);
  CloseServiceHandle(hScm);
  return exists;
}

void CleanAndSecureTmpPkgDir() {
  std::wstring tmpDir = lm::GetServerDataDir() + L"\\tmp_pkg";
  CreateDirectoryW(tmpDir.c_str(), nullptr);
  lm::RunHiddenProcess(
      L"icacls.exe \"" + tmpDir +
      L"\" /inheritance:r /grant:r Administrators:(OI)(CI)F SYSTEM:(OI)(CI)F",
      5000);
  WIN32_FIND_DATAW fd{};
  HANDLE hFind = FindFirstFileW((tmpDir + L"\\*").c_str(), &fd);
  if (hFind != INVALID_HANDLE_VALUE) {
    do {
      if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
      DeleteFileW((tmpDir + L"\\" + fd.cFileName).c_str());
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
  }
}

std::wstring BuildSilentInstallCmd(const std::string& appId, const std::wstring& pkgPath,
                                   const std::string& dbPassword) {
  bool isMsi = (pkgPath.size() >= 4 &&
                _wcsicmp(pkgPath.c_str() + pkgPath.size() - 4, L".msi") == 0);
  if (isMsi) {
    if (appId == "mariadb") {
      std::string safePw;
      for (char c : dbPassword) {
        if (c != '\"' && c != '\r' && c != '\n') safePw.push_back(c);
      }
      if (safePw.empty()) safePw = "Lab@2026";
      return L"msiexec.exe /i \"" + pkgPath +
             L"\" /qn /norestart SERVICENAME=MariaDB PORT=3306 UTF8=1 PASSWORD=\"" +
             lm::Utf8ToWide(safePw) + L"\"";
    }
    return L"msiexec.exe /i \"" + pkgPath + L"\" /qn /norestart ALLUSERS=1";
  }

  // Các trình cài .exe
  if (appId == "python") {
    return L"\"" + pkgPath +
           L"\" /quiet InstallAllUsers=1 InstallLauncherAllUsers=1 PrependPath=1 Include_test=0";
  }
  if (appId == "heidisql" || appId == "gimp" || appId == "thonny") {
    return L"\"" + pkgPath + L"\" /VERYSILENT /NORESTART /ALLUSERS /SUPPRESSMSGBOXES";
  }
  if (appId == "inkscape") {
    return L"\"" + pkgPath + L"\" /S";
  }
  return L"\"" + pkgPath + L"\" /S";
}

void InstallWorkerThread() {
  while (!g_stopService.load()) {
    InstallJob job;
    {
      std::unique_lock<std::mutex> lock(g_installMutex);
      g_installCv.wait(lock, []() { return !g_installQueue.empty() || g_stopService.load(); });
      if (g_stopService.load()) break;
      job = std::move(g_installQueue.front());
      g_installQueue.pop_front();
      g_installBusy.store(true);
    }

    const lm::AppSpec* spec = lm::FindAppSpec(job.app_id);
    if (!spec) {
      PushInstallEvent(job.app_id, "error", "Phan mem khong duoc ho tro: " + job.app_id);
      std::lock_guard<std::mutex> lock(g_installMutex);
      g_installBusy.store(!g_installQueue.empty());
      continue;
    }

    if (job.app_id == "mariadb" && IsWindowsServiceInstalled(L"MariaDB")) {
      PushInstallEvent(job.app_id, "done",
                       "MariaDB da duoc cai dat san (service MariaDB dang ton tai)");
      std::lock_guard<std::mutex> lock(g_installMutex);
      g_installBusy.store(!g_installQueue.empty());
      continue;
    }

    if (!HasEnoughDiskSpace(L"C:\\", 2ULL * 1024ULL * 1024ULL * 1024ULL)) {
      PushInstallEvent(job.app_id, "error", "O C: con duoi 2GB dung luong trong, dung cai dat");
      std::lock_guard<std::mutex> lock(g_installMutex);
      g_installBusy.store(!g_installQueue.empty());
      continue;
    }

    bool ok = false;
    DWORD exitCode = 0;

    if (!job.pkg_file.empty() && lm::IsSafePackageFilename(job.pkg_file)) {
      std::wstring tmpDir = lm::GetServerDataDir() + L"\\tmp_pkg";
      CreateDirectoryW(tmpDir.c_str(), nullptr);
      std::wstring destPath = tmpDir + L"\\" + lm::Utf8ToWide(job.pkg_file);

      PushInstallEvent(job.app_id, "downloading", "Dang tai " + job.pkg_file + " tu Server LAN...");
      if (!DownloadPackageFromServer(job.server_ip, job.server_port, job.pkg_file, destPath)) {
        PushInstallEvent(job.app_id, "error", "Khong tai duoc file " + job.pkg_file + " tu Server");
      } else {
        PushInstallEvent(job.app_id, "installing", "Dang cai dat im lang " + spec->display_name + "...");
        std::wstring cmd = BuildSilentInstallCmd(job.app_id, destPath, job.db_password);
        ok = RunInstallerWithExitCode(cmd, 600000, exitCode);
        DeleteFileW(destPath.c_str());
        if (ok) {
          std::string msg = "Da cai dat thanh cong " + spec->display_name;
          if (exitCode == 3010 || exitCode == 1641) msg += " (can khoi dong lai)";
          PushInstallEvent(job.app_id, "done", msg);
        } else {
          PushInstallEvent(job.app_id, "error",
                           "Cai dat that bai (exit code " + std::to_string(exitCode) + ")");
        }
      }
    } else {
      bool netLocked = true;
      {
        std::lock_guard<std::mutex> lock(g_cfgMutex);
        netLocked = g_sysCfg.net_locked;
      }
      if (netLocked) {
        PushInstallEvent(job.app_id, "error",
                         "Chua co bo cai offline trong packages\\ va may dang khoa Net");
      } else {
        std::wstring wingetExe = ResolveWingetExePath();
        if (wingetExe.empty()) {
          PushInstallEvent(job.app_id, "error",
                           "Chua co bo cai offline va khong tim thay winget duoi quyen SYSTEM");
        } else {
          PushInstallEvent(job.app_id, "installing",
                           "Dang cai " + spec->display_name + " qua winget (--scope machine)...");
          std::wstring cmd = L"\"" + wingetExe + L"\" install --id " +
                             lm::Utf8ToWide(spec->winget_id) +
                             L" --scope machine --silent --accept-package-agreements"
                             L" --accept-source-agreements --disable-interactivity";
          ok = RunInstallerWithExitCode(cmd, 600000, exitCode);
          if (ok) {
            PushInstallEvent(job.app_id, "done", "Da cai thanh cong " + spec->display_name + " (winget)");
          } else {
            PushInstallEvent(job.app_id, "error",
                             "winget that bai (exit code " + std::to_string(exitCode) + ")");
          }
        }
      }
    }

    {
      std::lock_guard<std::mutex> lock(g_installMutex);
      g_installBusy.store(!g_installQueue.empty());
    }
  }
}

void RequestFirewallSync(bool forceFull = false) {
  {
    std::lock_guard<std::mutex> lock(g_fwWakeMutex);
    g_fwSyncRequested = true;
    if (forceFull) g_fwForceFull = true;
  }
  g_fwWakeCv.notify_one();
}

std::wstring BuildCurrentPacUrlLocked() {
  std::string mode = g_sysCfg.net_locked ? "block" : "open";
  uint16_t port = g_pacPort.load();
  if (port > 0) {
    return lm::Utf8ToWide("http://127.0.0.1:" + std::to_string(port) +
                          "/proxy.pac?m=" + mode + "&v=" + std::to_string(g_pacVersion.load()));
  }
  return lm::Utf8ToWide("http://" + g_sysCfg.server_ip + ":" +
                        std::to_string(g_sysCfg.server_port) + "/pac/" + mode);
}

bool SendAllSock(SOCKET s, const char* data, size_t len) {
  size_t sent = 0;
  while (sent < len) {
    int n = send(s, data + sent, static_cast<int>(len - sent), 0);
    if (n <= 0) return false;
    sent += static_cast<size_t>(n);
  }
  return true;
}

SOCKET ConnectUpstreamTcp(const std::string& host, uint16_t port, int timeoutMs) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  std::string portStr = std::to_string(port);
  addrinfo* res = nullptr;
  if (getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0 || !res) {
    return INVALID_SOCKET;
  }

  SOCKET sock = INVALID_SOCKET;
  for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
    SOCKET s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
    if (s == INVALID_SOCKET) continue;

    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    int rc = connect(s, p->ai_addr, static_cast<int>(p->ai_addrlen));
    bool connected = (rc == 0);
    if (!connected && WSAGetLastError() == WSAEWOULDBLOCK) {
      fd_set wfds{}, efds{};
      FD_ZERO(&wfds);
      FD_ZERO(&efds);
      FD_SET(s, &wfds);
      FD_SET(s, &efds);
      timeval tv{timeoutMs / 1000, (timeoutMs % 1000) * 1000};
      int sel = select(0, nullptr, &wfds, &efds, &tv);
      if (sel > 0 && FD_ISSET(s, &wfds) && !FD_ISSET(s, &efds)) {
        int soErr = 0;
        int errLen = sizeof(soErr);
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &errLen) == 0 &&
            soErr == 0) {
          connected = true;
        }
      }
    }
    nb = 0;
    ioctlsocket(s, FIONBIO, &nb);
    if (connected) {
      sock = s;
      break;
    }
    closesocket(s);
  }
  freeaddrinfo(res);
  return sock;
}

void RelayBidirectional(SOCKET clientSock, SOCKET remoteSock) {
  char buf[16384];
  int idleSecs = 0;
  while (!g_stopService.load() && idleSecs < 120) {
    fd_set rfds{};
    FD_ZERO(&rfds);
    FD_SET(clientSock, &rfds);
    FD_SET(remoteSock, &rfds);
    timeval tv{2, 0};
    int sel = select(0, &rfds, nullptr, nullptr, &tv);
    if (sel < 0) break;
    if (sel == 0) {
      idleSecs += 2;
      continue;
    }
    idleSecs = 0;
    if (FD_ISSET(clientSock, &rfds)) {
      int n = recv(clientSock, buf, sizeof(buf), 0);
      if (n <= 0 || !SendAllSock(remoteSock, buf, static_cast<size_t>(n))) break;
    }
    if (FD_ISSET(remoteSock, &rfds)) {
      int n = recv(remoteSock, buf, sizeof(buf), 0);
      if (n <= 0 || !SendAllSock(clientSock, buf, static_cast<size_t>(n))) break;
    }
  }
}

void HandleLocalPacOrProxyClient(SOCKET clientSock) {
  struct ConnGuard {
    SOCKET s;
    ~ConnGuard() {
      if (s != INVALID_SOCKET) closesocket(s);
      g_activeProxyConns.fetch_sub(1);
    }
  } guard{clientSock};

  DWORD rcvTimeout = 5000;
  DWORD sndTimeout = 5000;
  setsockopt(clientSock, SOL_SOCKET, SO_RCVTIMEO,
             reinterpret_cast<const char*>(&rcvTimeout), sizeof(rcvTimeout));
  setsockopt(clientSock, SOL_SOCKET, SO_SNDTIMEO,
             reinterpret_cast<const char*>(&sndTimeout), sizeof(sndTimeout));

  std::string reqBuf;
  size_t hdrEnd = std::string::npos;
  char chunk[4096];
  while (reqBuf.size() < 16384) {
    int n = recv(clientSock, chunk, sizeof(chunk), 0);
    if (n <= 0) return;
    reqBuf.append(chunk, static_cast<size_t>(n));
    hdrEnd = reqBuf.find("\r\n\r\n");
    if (hdrEnd != std::string::npos) break;
  }
  if (hdrEnd == std::string::npos) return;

  size_t firstLineEnd = reqBuf.find("\r\n");
  if (firstLineEnd == std::string::npos) return;
  std::string firstLine = reqBuf.substr(0, firstLineEnd);

  std::istringstream iss(firstLine);
  std::string method, target, httpVer;
  iss >> method >> target >> httpVer;

  // 1. Phục vụ file proxy.pac cục bộ
  if (method == "GET" && (target.rfind("/proxy.pac", 0) == 0 || target == "/")) {
    std::string pacBody;
    {
      std::lock_guard<std::mutex> lock(g_cfgMutex);
      const std::string& activeSrv =
          g_sysCfg.last_server_ip.empty() ? g_sysCfg.server_ip : g_sysCfg.last_server_ip;
      pacBody = lm::BuildPacScript(g_sysCfg.net_locked, activeSrv,
                                   g_sysCfg.whitelist_csv, g_pacPort.load());
    }
    std::ostringstream hdr;
    hdr << "HTTP/1.1 200 OK\r\n"
        << "Content-Type: application/x-ns-proxy-autoconfig\r\n"
        << "Content-Length: " << pacBody.size() << "\r\n"
        << "Cache-Control: no-store\r\n"
        << "Connection: close\r\n\r\n";
    std::string resp = hdr.str() + pacBody;
    SendAllSock(clientSock, resp.data(), resp.size());
    return;
  }

  // 2. Xử lý HTTPS CONNECT Proxy có kiểm lọc Whitelist chặt chẽ
  bool netLocked = true;
  std::string srvIp, wlCsv;
  {
    std::lock_guard<std::mutex> lock(g_cfgMutex);
    netLocked = g_sysCfg.net_locked;
    srvIp = g_sysCfg.last_server_ip.empty() ? g_sysCfg.server_ip : g_sysCfg.last_server_ip;
    wlCsv = g_sysCfg.whitelist_csv;
  }

  if (method == "CONNECT") {
    std::string host = target;
    uint16_t port = 443;
    size_t colon = target.rfind(':');
    if (colon != std::string::npos) {
      host = target.substr(0, colon);
      int p = std::atoi(target.substr(colon + 1).c_str());
      if (p > 0 && p <= 65535) port = static_cast<uint16_t>(p);
    }
    if (!host.empty() && host.front() == '[' && host.back() == ']') {
      host = host.substr(1, host.size() - 2);
    }

    bool allowedPort = (port == 443 || port == 80 || port == lm::kDefaultServerPort);
    bool allowedHost = !netLocked || lm::IsHostAllowedByWhitelist(host, srvIp, wlCsv);
    if (!allowedPort || !allowedHost) {
      const char* denied =
          "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n"
          "Content-Length: 23\r\nConnection: close\r\n\r\nBlocked by LabManager\r\n";
      SendAllSock(clientSock, denied, std::strlen(denied));
      return;
    }

    SOCKET remoteSock = ConnectUpstreamTcp(host, port, 8000);
    if (remoteSock == INVALID_SOCKET) {
      const char* badGw =
          "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
      SendAllSock(clientSock, badGw, std::strlen(badGw));
      return;
    }

    const char* established = "HTTP/1.1 200 Connection Established\r\n\r\n";
    if (SendAllSock(clientSock, established, std::strlen(established))) {
      RelayBidirectional(clientSock, remoteSock);
    }
    closesocket(remoteSock);
    return;
  }

  // 3. Xử lý HTTP Proxy thường (http://host/path) có kiểm lọc Whitelist
  if (target.rfind("http://", 0) == 0) {
    std::string rest = target.substr(7);
    size_t slash = rest.find('/');
    std::string hostPort = (slash == std::string::npos) ? rest : rest.substr(0, slash);
    std::string relPath = (slash == std::string::npos) ? "/" : rest.substr(slash);

    std::string host = hostPort;
    uint16_t port = 80;
    size_t colon = hostPort.rfind(':');
    if (colon != std::string::npos) {
      host = hostPort.substr(0, colon);
      int p = std::atoi(hostPort.substr(colon + 1).c_str());
      if (p > 0 && p <= 65535) port = static_cast<uint16_t>(p);
    }

    bool allowedPort = (port == 80 || port == 443 || port == lm::kDefaultServerPort);
    bool allowedHost = !netLocked || lm::IsHostAllowedByWhitelist(host, srvIp, wlCsv);
    if (!allowedPort || !allowedHost) {
      const char* denied =
          "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n"
          "Content-Length: 23\r\nConnection: close\r\n\r\nBlocked by LabManager\r\n";
      SendAllSock(clientSock, denied, std::strlen(denied));
      return;
    }

    SOCKET remoteSock = ConnectUpstreamTcp(host, port, 8000);
    if (remoteSock == INVALID_SOCKET) {
      const char* badGw =
          "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
      SendAllSock(clientSock, badGw, std::strlen(badGw));
      return;
    }

    std::string fwdReq = method + " " + relPath + " " +
                         (httpVer.empty() ? "HTTP/1.1" : httpVer) +
                         reqBuf.substr(firstLineEnd);
    if (SendAllSock(remoteSock, fwdReq.data(), fwdReq.size())) {
      RelayBidirectional(clientSock, remoteSock);
    }
    closesocket(remoteSock);
    return;
  }

  const char* notFound = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
  SendAllSock(clientSock, notFound, std::strlen(notFound));
}

// Máy chủ PAC + Whitelist Filtering Proxy cục bộ (127.0.0.1:18080+)
void PacServerThread() {
  WSADATA wsa{};
  if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return;

  SOCKET listenSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (listenSock == INVALID_SOCKET) return;

  BOOL reuse = TRUE;
  setsockopt(listenSock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

  uint16_t boundPort = 0;
  for (uint16_t p = lm::kDefaultPacPort; p < lm::kDefaultPacPort + 10; ++p) {
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(p);
    if (bind(listenSock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
      boundPort = p;
      break;
    }
  }

  if (boundPort == 0 || listen(listenSock, SOMAXCONN) != 0) {
    closesocket(listenSock);
    return;
  }

  g_pacListenSock = listenSock;
  g_pacPort.store(boundPort);

  while (!g_stopService.load()) {
    SOCKET clientSock = accept(listenSock, nullptr, nullptr);
    if (clientSock == INVALID_SOCKET) {
      if (g_stopService.load()) break;
      Sleep(50);
      continue;
    }

    if (g_activeProxyConns.load() >= 256) {
      closesocket(clientSock);
      continue;
    }
    g_activeProxyConns.fetch_add(1);
    std::thread(HandleLocalPacOrProxyClient, clientSock).detach();
  }

  g_pacPort.store(0);
  if (g_pacListenSock != INVALID_SOCKET) {
    closesocket(g_pacListenSock);
    g_pacListenSock = INVALID_SOCKET;
  }
}

// Luồng riêng cập nhật Windows Defender Firewall Outbound để không chặn Pipe/Watchdog
void FirewallWorkerThread() {
  while (!g_stopService.load()) {
    bool doSync = false;
    bool forceFull = false;
    {
      std::unique_lock<std::mutex> lock(g_fwWakeMutex);
      g_fwWakeCv.wait_for(lock, std::chrono::seconds(10), []() {
        return g_fwSyncRequested || g_stopService.load();
      });
      if (g_stopService.load()) break;
      doSync = g_fwSyncRequested;
      forceFull = g_fwForceFull;
      g_fwSyncRequested = false;
      g_fwForceFull = false;
    }

    lm::SystemConfig cfgCopy;
    {
      std::lock_guard<std::mutex> lock(g_cfgMutex);
      cfgCopy = g_sysCfg;
    }

    if (doSync || cfgCopy.net_locked) {
      if (lm::ApplyWindowsFirewallNetLock(cfgCopy.net_locked, cfgCopy.server_ip,
                                          cfgCopy.last_server_ip, cfgCopy.whitelist_csv,
                                          forceFull)) {
        g_fwAppliedLocked.store(cfgCopy.net_locked);
      }
    }
  }
}

// Khóa cứng bộ lọc Wi-Fi chỉ cho phép duy nhất SSID cấu hình
void ApplyWifiWhitelistFilter(const std::string& ssid) {
  std::wstring wSsid = lm::Utf8ToWide(ssid);
  if (wSsid.empty()) return;
  if (!g_appliedWifiSsid.empty() && _stricmp(g_appliedWifiSsid.c_str(), ssid.c_str()) != 0) {
    lm::RunHiddenProcess(L"netsh wlan delete filter permission=allow ssid=\"" +
                         lm::Utf8ToWide(g_appliedWifiSsid) + L"\" networktype=infrastructure");
  }
  lm::RunHiddenProcess(L"netsh wlan add filter permission=allow ssid=\"" + wSsid +
                       L"\" networktype=infrastructure");
  lm::RunHiddenProcess(L"netsh wlan add filter permission=denyall networktype=infrastructure");
  lm::RunHiddenProcess(L"netsh wlan set profileparameter name=\"" + wSsid +
                       L"\" connectionmode=auto");
  g_appliedWifiSsid = ssid;
  g_wifiFilterApplied = true;
}

void RemoveWifiWhitelistFilter() {
  lm::RunHiddenProcess(L"netsh wlan delete filter permission=denyall networktype=infrastructure");
  if (!g_appliedWifiSsid.empty()) {
    lm::RunHiddenProcess(L"netsh wlan delete filter permission=allow ssid=\"" +
                         lm::Utf8ToWide(g_appliedWifiSsid) + L"\" networktype=infrastructure");
  }
  g_appliedWifiSsid.clear();
  g_wifiFilterApplied = false;
}

// Bật lại adapter Wi-Fi nếu bị tắt ở cấp NDIS (Network Connections)
bool ReEnableDisabledWifiAdapters() {
  std::string out;
  if (!lm::RunHiddenProcess(L"netsh interface show interface", 5000, &out)) return false;

  bool reEnabledAny = false;
  std::istringstream iss(out);
  std::string line;
  while (std::getline(iss, line)) {
    std::string lower = line;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower.find("disabled") != std::string::npos &&
        (lower.find("wi-fi") != std::string::npos ||
         lower.find("wireless") != std::string::npos ||
         lower.find("wlan") != std::string::npos)) {
      // Cột cuối cùng của `netsh interface show interface` sau "Dedicated" là tên adapter
      size_t dedPos = lower.find("dedicated");
      if (dedPos != std::string::npos) {
        std::string ifName = lm::Trim(line.substr(dedPos + 9));
        if (!ifName.empty()) {
          lm::AppendDiagnosticLog(L"service.log", "Re-enabling disabled Wi-Fi adapter: " + ifName);
          lm::RunHiddenProcess(L"netsh interface set interface name=\"" +
                               lm::Utf8ToWide(ifName) + L"\" admin=enabled");
          reEnabledAny = true;
        }
      }
    }
  }
  return reEnabledAny;
}

// Vòng giám sát Wi-Fi mỗi 2 giây (quyền SYSTEM): tự bật lại Wi-Fi & ép kết nối về SSID đã cấu hình
void EnforceWifiLockTick(const std::string& targetSsid, bool forceFilterRefresh) {
  static auto lastConnectAttempt = std::chrono::steady_clock::now() - std::chrono::seconds(30);

  if (targetSsid.empty()) return;

  HANDLE hClient = nullptr;
  DWORD negotiatedVer = 0;
  if (WlanOpenHandle(2, nullptr, &negotiatedVer, &hClient) != ERROR_SUCCESS || !hClient) {
    ReEnableDisabledWifiAdapters();
    return;
  }

  PWLAN_INTERFACE_INFO_LIST pIfList = nullptr;
  if (WlanEnumInterfaces(hClient, nullptr, &pIfList) != ERROR_SUCCESS || !pIfList) {
    WlanCloseHandle(hClient, nullptr);
    ReEnableDisabledWifiAdapters();
    return;
  }

  if (pIfList->dwNumberOfItems == 0) {
    WlanFreeMemory(pIfList);
    WlanCloseHandle(hClient, nullptr);
    if (ReEnableDisabledWifiAdapters()) {
      ApplyWifiWhitelistFilter(targetSsid);
      lm::RunHiddenProcess(L"netsh wlan connect name=\"" + lm::Utf8ToWide(targetSsid) + L"\"");
    }
    return;
  }

  if (!g_wifiFilterApplied || forceFilterRefresh ||
      _stricmp(g_appliedWifiSsid.c_str(), targetSsid.c_str()) != 0) {
    ApplyWifiWhitelistFilter(targetSsid);
  }

  for (DWORD i = 0; i < pIfList->dwNumberOfItems; ++i) {
    const WLAN_INTERFACE_INFO& info = pIfList->InterfaceInfo[i];

    // 1. Kiểm tra công tắc phần mềm Wi-Fi (Quick Settings Wi-Fi toggle) -> ép bật lại ON
    DWORD radioSize = 0;
    PWLAN_RADIO_STATE pRadioState = nullptr;
    if (WlanQueryInterface(hClient, &info.InterfaceGuid, wlan_intf_opcode_radio_state, nullptr,
                           &radioSize, reinterpret_cast<PVOID*>(&pRadioState), nullptr) == ERROR_SUCCESS &&
        pRadioState) {
      for (DWORD r = 0; r < pRadioState->dwNumberOfPhys; ++r) {
        if (pRadioState->PhyRadioState[r].dot11SoftwareRadioState == dot11_radio_state_off) {
          WLAN_PHY_RADIO_STATE setState{};
          setState.dwPhyIndex = pRadioState->PhyRadioState[r].dwPhyIndex;
          setState.dot11SoftwareRadioState = dot11_radio_state_on;
          setState.dot11HardwareRadioState = pRadioState->PhyRadioState[r].dot11HardwareRadioState;
          WlanSetInterface(hClient, &info.InterfaceGuid, wlan_intf_opcode_radio_state,
                           sizeof(setState), &setState, nullptr);
          lm::AppendDiagnosticLog(L"service.log", "Wi-Fi software radio was OFF -> turned back ON");
        }
      }
      WlanFreeMemory(pRadioState);
    }

    // 2. Kiểm tra SSID đang kết nối
    bool needReconnect = false;
    if (info.isState == wlan_interface_state_connected) {
      DWORD connSize = 0;
      PWLAN_CONNECTION_ATTRIBUTES pConn = nullptr;
      if (WlanQueryInterface(hClient, &info.InterfaceGuid, wlan_intf_opcode_current_connection,
                             nullptr, &connSize, reinterpret_cast<PVOID*>(&pConn), nullptr) == ERROR_SUCCESS &&
          pConn) {
        const DOT11_SSID& ssid = pConn->wlanAssociationAttributes.dot11Ssid;
        std::string curSsid(reinterpret_cast<const char*>(ssid.ucSSID), ssid.uSSIDLength);
        if (_stricmp(curSsid.c_str(), targetSsid.c_str()) != 0) {
          lm::AppendDiagnosticLog(L"service.log",
                                  "Unauthorized SSID '" + curSsid + "' -> forcing " + targetSsid);
          WlanDisconnect(hClient, &info.InterfaceGuid, nullptr);
          needReconnect = true;
        }
        WlanFreeMemory(pConn);
      }
    } else if (info.isState == wlan_interface_state_disconnected ||
               info.isState == wlan_interface_state_disconnecting) {
      needReconnect = true;
    } else {
      // Đang associating/authenticating -> chỉ ép lại nếu kẹt quá 6 giây
      auto now = std::chrono::steady_clock::now();
      if (std::chrono::duration_cast<std::chrono::seconds>(now - lastConnectAttempt).count() >= 6) {
        needReconnect = true;
      }
    }

    if (needReconnect) {
      auto now = std::chrono::steady_clock::now();
      if (std::chrono::duration_cast<std::chrono::seconds>(now - lastConnectAttempt).count() >= 2) {
        lastConnectAttempt = now;
        lm::RunHiddenProcess(L"netsh wlan connect name=\"" + lm::Utf8ToWide(targetSsid) + L"\"");
      }
    }
  }

  WlanFreeMemory(pIfList);
  WlanCloseHandle(hClient, nullptr);
}

void SetHkuDword(const std::wstring& sid, const wchar_t* relPath, const wchar_t* name, DWORD val) {
  std::wstring full = sid + L"\\" + relPath;
  HKEY hKey = nullptr;
  if (RegCreateKeyExW(HKEY_USERS, full.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                      KEY_SET_VALUE, nullptr, &hKey, nullptr) == ERROR_SUCCESS) {
    RegSetValueExW(hKey, name, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&val), sizeof(DWORD));
    RegCloseKey(hKey);
  }
}

void SetHkuString(const std::wstring& sid, const wchar_t* relPath, const wchar_t* name,
                  const wchar_t* val) {
  std::wstring full = sid + L"\\" + relPath;
  HKEY hKey = nullptr;
  if (RegCreateKeyExW(HKEY_USERS, full.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                      KEY_SET_VALUE, nullptr, &hKey, nullptr) == ERROR_SUCCESS) {
    RegSetValueExW(hKey, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(val),
                   static_cast<DWORD>((wcslen(val) + 1) * sizeof(wchar_t)));
    RegCloseKey(hKey);
  }
}

// Áp dụng bộ chính sách khóa chặt riêng cho tài khoản HocSinh (không ảnh hưởng admin/SYSTEM):
// ẩn icon mạng (nếu khóa Wi-Fi), tắt PrtSc/Snipping Tool, chặn Store, khóa Wallpaper/Cursor/Themes
void ApplyHocSinhExplorerPolicies(DWORD sessionId, bool hideNetIcon, bool forceRefresh) {
  static DWORD lastAppliedSession = 0xFFFFFFFF;
  if (sessionId == lastAppliedSession && !forceRefresh) return;

  LPWSTR userNameBuf = nullptr;
  DWORD userNameBytes = 0;
  if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sessionId, WTSUserName,
                                   &userNameBuf, &userNameBytes) || !userNameBuf) {
    return;
  }
  bool isHocSinh = (_wcsicmp(userNameBuf, L"HocSinh") == 0);
  WTSFreeMemory(userNameBuf);
  if (!isHocSinh) {
    lastAppliedSession = sessionId;
    return;
  }

  HANDLE hUserToken = nullptr;
  if (!WTSQueryUserToken(sessionId, &hUserToken)) return;

  DWORD infoLen = 0;
  GetTokenInformation(hUserToken, TokenUser, nullptr, 0, &infoLen);
  if (infoLen > 0) {
    std::vector<BYTE> buf(infoLen);
    if (GetTokenInformation(hUserToken, TokenUser, buf.data(), infoLen, &infoLen)) {
      auto* pUser = reinterpret_cast<TOKEN_USER*>(buf.data());
      LPWSTR sidStr = nullptr;
      if (ConvertSidToStringSidW(pUser->User.Sid, &sidStr) && sidStr) {
        std::wstring sid(sidStr);
        const wchar_t* kExp = L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer";
        const wchar_t* kSys = L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
        const wchar_t* kAd = L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\ActiveDesktop";
        const wchar_t* kDisallow =
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\DisallowRun";

        if (hideNetIcon) {
          SetHkuDword(sid, kExp, L"HideSCAHealth", 1);
          SetHkuDword(sid, kExp, L"HideSCANetwork", 1);
          SetHkuDword(sid, kExp, L"NoNetworkConnections", 1);
        }

        // Chặn đổi Wallpaper, Themes, Con trỏ chuột & ẩn các trang cá nhân hóa trong Settings
        SetHkuDword(sid, kAd, L"NoChangingWallPaper", 1);
        SetHkuDword(sid, kSys, L"NoDispBackgroundPage", 1);
        SetHkuDword(sid, kSys, L"NoDispAppearancePage", 1);
        SetHkuDword(sid, kSys, L"NoDispScrSavPage", 1);
        SetHkuDword(sid, kExp, L"NoThemesTab", 1);
        SetHkuDword(sid, kExp, L"NoChangingMousePointers", 1);
        SetHkuString(sid, kExp, L"SettingsPageVisibility",
                     L"hide:personalization;personalization-background;personalization-colors;"
                     L"personalization-themes;personalization-lockscreen;easeofaccess-mousepointer;mouse");
        SetHkuDword(sid, L"Software\\Policies\\Microsoft\\Windows\\Personalization",
                    L"NoChangingLockScreen", 1);

        // Tắt phím PrtSc mở Snipping Tool & chặn ứng dụng chụp màn hình / Microsoft Store
        SetHkuDword(sid, L"Control Panel\\Keyboard", L"PrintScreenKeyForSnippingEnabled", 0);
        SetHkuDword(sid, L"Software\\Policies\\Microsoft\\TabletPC", L"DisableSnippingTool", 1);
        SetHkuDword(sid, L"Software\\Policies\\Microsoft\\WindowsStore", L"RemoveWindowsStore", 1);
        SetHkuDword(sid, L"Software\\Policies\\Microsoft\\WindowsStore", L"DisableStoreApps", 1);

        SetHkuDword(sid, kExp, L"DisallowRun", 1);
        SetHkuString(sid, kDisallow, L"1", L"SnippingTool.exe");
        SetHkuString(sid, kDisallow, L"2", L"ScreenClippingHost.exe");
        SetHkuString(sid, kDisallow, L"3", L"ScreenSketch.exe");
        SetHkuString(sid, kDisallow, L"4", L"WinStore.App.exe");
        SetHkuString(sid, kDisallow, L"5", L"Microsoft.StorePurchaseApp.exe");

        lastAppliedSession = sessionId;
        LocalFree(sidStr);
      }
    }
  }
  CloseHandle(hUserToken);
}

// Xác thực tiến trình gọi vào Named Pipe (chỉ chấp nhận lab_agent.exe / lab_service.exe trong thư mục cài đặt)
bool IsAuthorizedPipeClient(HANDLE hPipe) {
  ULONG clientPid = 0;
  if (!GetNamedPipeClientProcessId(hPipe, &clientPid) || clientPid == 0) {
    return false;
  }
  HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, clientPid);
  if (!hProc) return false;
  wchar_t imgPath[MAX_PATH * 2] = {};
  DWORD pathLen = static_cast<DWORD>(std::size(imgPath));
  bool ok = false;
  if (QueryFullProcessImageNameW(hProc, 0, imgPath, &pathLen)) {
    std::wstring exeDir = lm::GetCurrentExecutableDir();
    std::wstring expectedAgent = exeDir + L"\\lab_agent.exe";
    std::wstring expectedSvc = exeDir + L"\\lab_service.exe";
    if (_wcsicmp(imgPath, expectedAgent.c_str()) == 0 ||
        _wcsicmp(imgPath, expectedSvc.c_str()) == 0) {
      ok = true;
    } else {
      lm::AppendDiagnosticLog(L"service.log",
                              "Rejected unauthorized pipe client: " + lm::WideToUtf8(imgPath));
    }
  }
  CloseHandle(hProc);
  return ok;
}

// Chấm dứt ngay các tiến trình bị cấm (Microsoft Store, Snipping Tool, Lively Wallpaper) trong phiên HocSinh
void TerminateForbiddenAppsInHocSinhSession(DWORD sessionId) {
  LPWSTR userNameBuf = nullptr;
  DWORD userNameBytes = 0;
  if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sessionId, WTSUserName,
                                   &userNameBuf, &userNameBytes) || !userNameBuf) {
    return;
  }
  bool isHocSinh = (_wcsicmp(userNameBuf, L"HocSinh") == 0);
  WTSFreeMemory(userNameBuf);
  if (!isHocSinh) return;

  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snap == INVALID_HANDLE_VALUE) return;

  PROCESSENTRY32W pe{};
  pe.dwSize = sizeof(pe);
  if (Process32FirstW(snap, &pe)) {
    do {
      if (_wcsicmp(pe.szExeFile, L"WinStore.App.exe") == 0 ||
          _wcsicmp(pe.szExeFile, L"Microsoft.StorePurchaseApp.exe") == 0 ||
          _wcsicmp(pe.szExeFile, L"SnippingTool.exe") == 0 ||
          _wcsicmp(pe.szExeFile, L"ScreenClippingHost.exe") == 0 ||
          _wcsicmp(pe.szExeFile, L"ScreenSketch.exe") == 0 ||
          _wcsicmp(pe.szExeFile, L"Lively.exe") == 0) {
        DWORD procSession = 0;
        if (ProcessIdToSessionId(pe.th32ProcessID, &procSession) && procSession == sessionId) {
          HANDLE hProc = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
          if (hProc) {
            TerminateProcess(hProc, 0);
            CloseHandle(hProc);
            lm::AppendDiagnosticLog(L"service.log",
                                    "Terminated forbidden app in HocSinh session: " +
                                    lm::WideToUtf8(pe.szExeFile));
          }
        }
      }
    } while (Process32NextW(snap, &pe));
  }
  CloseHandle(snap);
}

// Kiểm tra tiến trình lab_agent.exe có đang chạy trong phiên người dùng nào không
bool IsAgentRunningInSession(DWORD sessionId) {
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snap == INVALID_HANDLE_VALUE) return false;

  PROCESSENTRY32W pe{};
  pe.dwSize = sizeof(pe);
  bool found = false;

  if (Process32FirstW(snap, &pe)) {
    do {
      if (_wcsicmp(pe.szExeFile, L"lab_agent.exe") == 0) {
        DWORD procSession = 0;
        if (ProcessIdToSessionId(pe.th32ProcessID, &procSession) && procSession == sessionId) {
          found = true;
          break;
        }
      }
    } while (Process32NextW(snap, &pe));
  }
  CloseHandle(snap);
  return found;
}

// Dừng toàn bộ tiến trình lab_agent.exe (phục vụ Hot-Swap khi cập nhật OTA)
void TerminateAllAgents() {
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snap == INVALID_HANDLE_VALUE) return;

  PROCESSENTRY32W pe{};
  pe.dwSize = sizeof(pe);
  if (Process32FirstW(snap, &pe)) {
    do {
      if (_wcsicmp(pe.szExeFile, L"lab_agent.exe") == 0) {
        HANDLE hProc = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
        if (hProc) {
          TerminateProcess(hProc, 0);
          CloseHandle(hProc);
        }
      }
    } while (Process32NextW(snap, &pe));
  }
  CloseHandle(snap);
}

// Khởi chạy lab_agent.exe từ Session 0 (SYSTEM) vào đúng Desktop của user đang đăng nhập (Session 1+)
bool LaunchAgentInUserSession(DWORD sessionId) {
  HANDLE hUserToken = nullptr;
  if (!WTSQueryUserToken(sessionId, &hUserToken)) {
    lm::AppendDiagnosticLog(L"service.log",
                            "WTSQueryUserToken failed session=" + std::to_string(sessionId) +
                            " err=" + std::to_string(GetLastError()));
    return false;
  }

  HANDLE hDupToken = nullptr;
  BOOL dupOk = DuplicateTokenEx(hUserToken, MAXIMUM_ALLOWED, nullptr,
                                SecurityImpersonation, TokenPrimary, &hDupToken);
  CloseHandle(hUserToken);
  if (!dupOk || !hDupToken) {
    lm::AppendDiagnosticLog(L"service.log",
                            "DuplicateTokenEx failed err=" + std::to_string(GetLastError()));
    return false;
  }

  LPVOID envBlock = nullptr;
  CreateEnvironmentBlock(&envBlock, hDupToken, FALSE);

  std::wstring dir = lm::GetCurrentExecutableDir();
  std::wstring exePath = dir + L"\\lab_agent.exe";
  std::wstring cmdLine = L"\"" + exePath + L"\"";

  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.lpDesktop = const_cast<LPWSTR>(L"winsta0\\default");

  PROCESS_INFORMATION pi{};
  DWORD flags = CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW;

  BOOL created = CreateProcessAsUserW(
      hDupToken,
      exePath.c_str(),
      cmdLine.data(),
      nullptr,
      nullptr,
      FALSE,
      flags,
      envBlock,
      dir.c_str(),
      &si,
      &pi);

  if (created) {
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    lm::AppendDiagnosticLog(L"service.log",
                            "Launched lab_agent.exe in session=" + std::to_string(sessionId));
  } else {
    lm::AppendDiagnosticLog(L"service.log",
                            "CreateProcessAsUserW failed err=" + std::to_string(GetLastError()));
  }
  if (envBlock) DestroyEnvironmentBlock(envBlock);
  CloseHandle(hDupToken);
  return created != FALSE;
}

// Thực hiện thay thế nóng lab_agent.exe khi có gói cập nhật OTA hợp lệ
bool PerformAgentHotSwap(const std::string& stagedFileUtf8, const std::string& expectedSha256,
                         const std::string& newVersion, bool alreadyHoldingUpdateLock = false) {
  std::wstring stagedPath = lm::Utf8ToWide(stagedFileUtf8);
  if (GetFileAttributesW(stagedPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
    lm::AppendDiagnosticLog(L"service.log", "OTA failed: staged file not found: " + stagedFileUtf8);
    return false;
  }

  if (!expectedSha256.empty()) {
    std::string actualHash = lm::ComputeFileSha256(stagedPath);
    if (_stricmp(actualHash.c_str(), expectedSha256.c_str()) != 0) {
      lm::AppendDiagnosticLog(L"service.log", "OTA failed: SHA-256 mismatch");
      DeleteFileW(stagedPath.c_str());
      return false;
    }
  }

  if (!alreadyHoldingUpdateLock) g_updatingAgent.store(true);
  TerminateAllAgents();
  Sleep(500);

  std::wstring dir = lm::GetCurrentExecutableDir();
  std::wstring targetExe = dir + L"\\lab_agent.exe";
  std::wstring backupExe = dir + L"\\lab_agent.exe.bak";

  DeleteFileW(backupExe.c_str());
  for (int attempt = 0; attempt < 6; ++attempt) {
    if (MoveFileW(targetExe.c_str(), backupExe.c_str())) break;
    Sleep(200);
  }

  // Dùng CopyFileW thay vì MoveFileW để file đích luôn kế thừa ACL khóa chặt của thư mục Program Files
  bool swapped = false;
  for (int attempt = 0; attempt < 6; ++attempt) {
    if (CopyFileW(stagedPath.c_str(), targetExe.c_str(), FALSE)) {
      swapped = true;
      break;
    }
    Sleep(200);
  }
  DeleteFileW(stagedPath.c_str());

  if (!swapped) {
    MoveFileW(backupExe.c_str(), targetExe.c_str());
    lm::AppendDiagnosticLog(L"service.log", "OTA failed: could not replace lab_agent.exe -> rolled back");
  } else {
    DeleteFileW(backupExe.c_str());
    std::lock_guard<std::mutex> lock(g_cfgMutex);
    if (!newVersion.empty()) {
      g_sysCfg.version = newVersion;
      lm::SaveSystemConfig(g_sysCfg);
    }
    lm::AppendDiagnosticLog(L"service.log",
                            "OTA hot-swap succeeded -> version=" + newVersion);
  }

  g_updatingAgent.store(false);
  return swapped;
}

bool DownloadUrlToFileFromServer(const std::string& serverIp, uint16_t serverPort,
                                 const std::string& urlPath, const std::wstring& destPath) {
  HINTERNET hSession = WinHttpOpen(L"LabManager-Service-OTA/1.5",
                                   WINHTTP_ACCESS_TYPE_NO_PROXY, nullptr, nullptr, 0);
  if (!hSession) return false;
  WinHttpSetTimeouts(hSession, 5000, 5000, 15000, 60000);

  std::wstring wHost = lm::Utf8ToWide(serverIp);
  std::wstring wPath = lm::Utf8ToWide(urlPath.empty() ? "/updates/lab_agent.exe" : urlPath);

  HINTERNET hConnect = WinHttpConnect(hSession, wHost.c_str(), serverPort, 0);
  bool ok = false;
  if (hConnect) {
    HINTERNET hReq = WinHttpOpenRequest(hConnect, L"GET", wPath.c_str(), nullptr,
                                        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (hReq && WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                   WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hReq, nullptr)) {
      DWORD statusCode = 0, len = sizeof(statusCode);
      WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                          nullptr, &statusCode, &len, nullptr);
      if (statusCode == 200) {
        HANDLE hFile = CreateFileW(destPath.c_str(), GENERIC_WRITE, 0, nullptr,
                                   CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile != INVALID_HANDLE_VALUE) {
          DWORD avail = 0;
          DWORD total = 0;
          bool readOk = true;
          while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
            std::vector<uint8_t> buf(avail);
            DWORD got = 0;
            if (WinHttpReadData(hReq, buf.data(), avail, &got) && got > 0) {
              DWORD written = 0;
              if (!WriteFile(hFile, buf.data(), got, &written, nullptr) || written != got) {
                readOk = false;
                break;
              }
              total += written;
            } else {
              readOk = false;
              break;
            }
          }
          CloseHandle(hFile);
          ok = readOk && total > 0;
          if (!ok) DeleteFileW(destPath.c_str());
        }
      }
    }
    if (hReq) WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConnect);
  }
  WinHttpCloseHandle(hSession);
  return ok;
}

void RunSystemOtaDownloadAndSwap(std::string serverIp, uint16_t serverPort,
                                 std::string urlPath, std::string sha256, std::string newVer) {
  std::wstring staged = lm::GetCurrentExecutableDir() + L"\\lab_agent_update.exe";
  lm::AppendDiagnosticLog(L"service.log",
                          "OTA SYSTEM download start from " + serverIp + ":" +
                          std::to_string(serverPort) + urlPath + " -> v" + newVer);
  if (!DownloadUrlToFileFromServer(serverIp, serverPort, urlPath, staged)) {
    lm::AppendDiagnosticLog(L"service.log", "OTA SYSTEM download failed");
    g_updatingAgent.store(false);
    return;
  }
  PerformAgentHotSwap(lm::WideToUtf8(staged), sha256, newVer, true);
}

// Tắt hoặc khởi động lại máy bằng đặc quyền SYSTEM (hoạt động ngay cả khi user HocSinh bị hạn chế)
bool ExecuteSystemPowerAction(bool restart) {
  HANDLE hToken = nullptr;
  if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
    TOKEN_PRIVILEGES tkp{};
    if (LookupPrivilegeValueW(nullptr, SE_SHUTDOWN_NAME, &tkp.Privileges[0].Luid)) {
      tkp.PrivilegeCount = 1;
      tkp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
      AdjustTokenPrivileges(hToken, FALSE, &tkp, 0, nullptr, nullptr);
    }
    CloseHandle(hToken);
  }
  return InitiateSystemShutdownExW(nullptr, nullptr, 1, TRUE, restart ? TRUE : FALSE,
                                   SHTDN_REASON_MAJOR_OTHER) != FALSE;
}

// Luồng Named Pipe lắng nghe yêu cầu đặc quyền SYSTEM từ lab_agent.exe
void PipeControlThread() {
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = FALSE;
  PSECURITY_DESCRIPTOR pSD = static_cast<PSECURITY_DESCRIPTOR>(
      LocalAlloc(LPTR, SECURITY_DESCRIPTOR_MIN_LENGTH));
  if (pSD && InitializeSecurityDescriptor(pSD, SECURITY_DESCRIPTOR_REVISION)) {
    SetSecurityDescriptorDacl(pSD, TRUE, nullptr, FALSE);
    sa.lpSecurityDescriptor = pSD;
  }

  while (!g_stopService.load()) {
    HANDLE hPipe = CreateNamedPipeW(
        lm::kServicePipeName,
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
        4,
        8192,
        8192,
        0,
        pSD ? &sa : nullptr);

    if (hPipe == INVALID_HANDLE_VALUE) {
      Sleep(500);
      continue;
    }

    BOOL connected = ConnectNamedPipe(hPipe, nullptr)
                         ? TRUE
                         : (GetLastError() == ERROR_PIPE_CONNECTED);
    if (connected && !g_stopService.load()) {
      char buf[4096] = {};
      DWORD bytesRead = 0;
      if (IsAuthorizedPipeClient(hPipe) &&
          ReadFile(hPipe, buf, sizeof(buf) - 1, &bytesRead, nullptr) && bytesRead > 0) {
        std::string req(buf, bytesRead);
        std::string cmd = lm::JsonGetString(req, "cmd");
        std::string reply = "{\"ok\":false}";

        if (cmd == "get_net_status") {
          bool cfgLocked = true;
          {
            std::lock_guard<std::mutex> lock(g_cfgMutex);
            cfgLocked = g_sysCfg.net_locked;
          }
          reply = std::string("{\"ok\":true,\"net_locked\":") +
                  (cfgLocked ? "true" : "false") +
                  ",\"fw_locked\":" + (g_fwAppliedLocked.load() ? "true" : "false") + "}";
        } else if (cmd == "net_policy") {
          bool restrict = lm::JsonGetBool(req, "restrict", true);
          std::string ip = lm::JsonGetString(req, "server_ip");
          int port = lm::JsonGetInt(req, "server_port", 8000);
          std::string whitelist = lm::JsonGetString(req, "whitelist");
          {
            std::lock_guard<std::mutex> lock(g_cfgMutex);
            g_sysCfg.net_locked = restrict;
            if (!ip.empty()) g_sysCfg.last_server_ip = ip;
            if (port > 0) g_sysCfg.server_port = static_cast<uint16_t>(port);
            if (!whitelist.empty()) g_sysCfg.whitelist_csv = whitelist;
            g_pacVersion.fetch_add(1);
            lm::SaveSystemConfig(g_sysCfg);
            lm::ApplySystemNetPolicy(g_sysCfg.net_locked, BuildCurrentPacUrlLocked());
          }
          RequestFirewallSync(true);
          reply = "{\"ok\":true}";
        } else if (cmd == "save_last_server_ip") {
          std::string ip = lm::Trim(lm::JsonGetString(req, "ip"));
          int port = lm::JsonGetInt(req, "port", 8000);
          bool ipChanged = false;
          if (!ip.empty()) {
            std::lock_guard<std::mutex> lock(g_cfgMutex);
            if (g_sysCfg.last_server_ip != ip) {
              g_sysCfg.last_server_ip = ip;
              ipChanged = true;
            }
            if (port > 0) g_sysCfg.server_port = static_cast<uint16_t>(port);
            lm::SaveLastServerIp(ip);
          }
          if (ipChanged) RequestFirewallSync(false);
          reply = "{\"ok\":true}";
        } else if (cmd == "ota_download_and_swap") {
          std::string ip = lm::Trim(lm::JsonGetString(req, "server_ip"));
          int port = lm::JsonGetInt(req, "server_port", 8000);
          std::string url = lm::JsonGetString(req, "url", "/updates/lab_agent.exe");
          std::string sha = lm::JsonGetString(req, "sha256");
          std::string ver = lm::JsonGetString(req, "version");
          if (ip.empty()) {
            std::lock_guard<std::mutex> lock(g_cfgMutex);
            ip = g_sysCfg.last_server_ip.empty() ? g_sysCfg.server_ip : g_sysCfg.last_server_ip;
          }
          if (!ip.empty() && !g_updatingAgent.exchange(true)) {
            uint16_t uPort = (port > 0 && port <= 65535) ? static_cast<uint16_t>(port) : 8000;
            std::thread(RunSystemOtaDownloadAndSwap, ip, uPort, url, sha, ver).detach();
            reply = "{\"ok\":true}";
          }
        } else if (cmd == "ota_swap") {
          std::string staged = lm::JsonGetString(req, "staged_path");
          std::string sha = lm::JsonGetString(req, "sha256");
          std::string ver = lm::JsonGetString(req, "version");
          bool ok = PerformAgentHotSwap(staged, sha, ver);
          reply = ok ? "{\"ok\":true}" : "{\"ok\":false}";
        } else if (cmd == "wifi_policy") {
          bool enabled = lm::JsonGetBool(req, "enabled", true);
          std::string ssid = lm::Trim(lm::JsonGetString(req, "ssid"));
          {
            std::lock_guard<std::mutex> lock(g_cfgMutex);
            g_sysCfg.wifi_lock_enabled = enabled;
            g_sysCfg.wifi_ssid = ssid;
            lm::SaveSystemConfig(g_sysCfg);
          }
          if (enabled && !ssid.empty()) {
            ApplyWifiWhitelistFilter(ssid);
          } else {
            RemoveWifiWhitelistFilter();
          }
          reply = "{\"ok\":true}";
        } else if (cmd == "install_app") {
          InstallJob job;
          job.app_id = lm::Trim(lm::JsonGetString(req, "app_id"));
          job.server_ip = lm::Trim(lm::JsonGetString(req, "server_ip"));
          int port = lm::JsonGetInt(req, "server_port", 8000);
          job.server_port = (port > 0 && port <= 65535) ? static_cast<uint16_t>(port) : 8000;
          job.pkg_file = lm::Trim(lm::JsonGetString(req, "pkg_file"));
          job.db_password = lm::JsonGetString(req, "db_password");
          if (job.server_ip.empty()) {
            std::lock_guard<std::mutex> lock(g_cfgMutex);
            job.server_ip = g_sysCfg.last_server_ip.empty() ? g_sysCfg.server_ip : g_sysCfg.last_server_ip;
          }
          if (!job.app_id.empty()) {
            {
              std::lock_guard<std::mutex> lock(g_installMutex);
              g_installQueue.push_back(job);
              g_installBusy.store(true);
            }
            PushInstallEvent(job.app_id, "queued", "Da xep hang cai dat...");
            g_installCv.notify_one();
            reply = "{\"ok\":true}";
          }
        } else if (cmd == "get_install_status") {
          std::vector<InstallEvent> drained;
          bool busy = false;
          {
            std::lock_guard<std::mutex> lock(g_installMutex);
            drained.swap(g_installEvents);
            busy = g_installBusy.load() || !g_installQueue.empty();
          }
          std::ostringstream oss;
          oss << "{\"ok\":true,\"busy\":" << (busy ? "true" : "false") << ",\"events\":[";
          for (size_t i = 0; i < drained.size(); ++i) {
            if (i > 0) oss << ",";
            oss << "{\"app_id\":\"" << lm::JsonEscape(drained[i].app_id)
                << "\",\"state\":\"" << lm::JsonEscape(drained[i].state)
                << "\",\"message\":\"" << lm::JsonEscape(drained[i].message) << "\"}";
          }
          oss << "]}";
          reply = oss.str();
        } else if (cmd == "power") {
          std::string action = lm::JsonGetString(req, "action");
          bool ok = ExecuteSystemPowerAction(action == "restart");
          reply = ok ? "{\"ok\":true}" : "{\"ok\":false}";
        }

        DWORD bytesWritten = 0;
        WriteFile(hPipe, reply.c_str(), static_cast<DWORD>(reply.size()), &bytesWritten, nullptr);
        FlushFileBuffers(hPipe);
      }
    }

    DisconnectNamedPipe(hPipe);
    CloseHandle(hPipe);
  }

  if (pSD) LocalFree(pSD);
}

// Luồng giám sát trung tâm mỗi 2 giây: Hồi sinh Agent + Khóa Wi-Fi NSHM-STAFF + Tự phục hồi Net/DoH
void WatchdogLoop() {
  for (int i = 0; i < 20 && g_pacPort.load() == 0 && !g_stopService.load(); ++i) {
    Sleep(50);
  }

  CleanAndSecureTmpPkgDir();
  {
    std::lock_guard<std::mutex> lock(g_cfgMutex);
    g_sysCfg = lm::LoadSystemConfig();
    g_fwAppliedLocked.store(g_sysCfg.net_locked);
    lm::ApplySystemNetPolicy(g_sysCfg.net_locked, BuildCurrentPacUrlLocked());
  }
  RequestFirewallSync(true);

  int healTick = 0;
  int wifiFilterTick = 0;
  int hsPolicyTick = 0;

  while (!g_stopService.load()) {
    bool wifiLockOn = false;
    std::string wifiSsid;
    {
      std::lock_guard<std::mutex> lock(g_cfgMutex);
      wifiLockOn = g_sysCfg.wifi_lock_enabled;
      wifiSsid = g_sysCfg.wifi_ssid;
    }

    // 1. Watchdog hồi sinh lab_agent.exe & tự phục hồi chính sách khóa chặt HocSinh mỗi 30 giây
    bool refreshHsPol = (++hsPolicyTick >= 15);
    if (refreshHsPol) hsPolicyTick = 0;
    if (!g_updatingAgent.load()) {
      DWORD activeSession = WTSGetActiveConsoleSessionId();
      if (activeSession != 0xFFFFFFFF && activeSession != 0) {
        ApplyHocSinhExplorerPolicies(activeSession, wifiLockOn, refreshHsPol);
        TerminateForbiddenAppsInHocSinhSession(activeSession);
        if (!IsAgentRunningInSession(activeSession)) {
          LaunchAgentInUserSession(activeSession);
        }
      }
    }

    // 2. Giám sát & khóa cứng Wi-Fi nếu được bật (đọc động từ config)
    bool refreshFilter = (++wifiFilterTick >= 15);  // làm mới filter mỗi ~30 giây
    if (refreshFilter) wifiFilterTick = 0;
    if (wifiLockOn && !wifiSsid.empty()) {
      EnforceWifiLockTick(wifiSsid, refreshFilter);
    } else if (g_wifiFilterApplied) {
      RemoveWifiWhitelistFilter();
    }

    // 3. Mỗi 4 giây kiểm tra & tự phục hồi Registry Proxy PAC + Chrome/Edge Policy (DoH off, QUIC off)
    if (++healTick >= 2) {
      healTick = 0;
      std::lock_guard<std::mutex> lock(g_cfgMutex);
      lm::VerifyAndHealNetPolicy(g_sysCfg.net_locked, BuildCurrentPacUrlLocked());
    }

    for (int i = 0; i < 20 && !g_stopService.load(); ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  }
}

void ReportServiceStatus(DWORD currentState, DWORD win32ExitCode, DWORD waitHint) {
  static DWORD checkPoint = 1;
  g_svcStatus.dwCurrentState = currentState;
  g_svcStatus.dwWin32ExitCode = win32ExitCode;
  g_svcStatus.dwWaitHint = waitHint;
  g_svcStatus.dwControlsAccepted =
      (currentState == SERVICE_START_PENDING) ? 0 : (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN);

  if (currentState == SERVICE_RUNNING || currentState == SERVICE_STOPPED) {
    g_svcStatus.dwCheckPoint = 0;
  } else {
    g_svcStatus.dwCheckPoint = checkPoint++;
  }
  SetServiceStatus(g_svcStatusHandle, &g_svcStatus);
}

void WINAPI ServiceCtrlHandler(DWORD ctrlCode) {
  if (ctrlCode == SERVICE_CONTROL_STOP || ctrlCode == SERVICE_CONTROL_SHUTDOWN) {
    ReportServiceStatus(SERVICE_STOP_PENDING, NO_ERROR, 3000);
    g_stopService.store(true);
    g_fwWakeCv.notify_all();
    if (g_pacListenSock != INVALID_SOCKET) {
      closesocket(g_pacListenSock);
      g_pacListenSock = INVALID_SOCKET;
    }
  }
}

void WINAPI ServiceMain(DWORD, LPWSTR*) {
  g_svcStatusHandle = RegisterServiceCtrlHandlerW(lm::kServiceName, ServiceCtrlHandler);
  if (!g_svcStatusHandle) return;

  g_svcStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  g_svcStatus.dwServiceSpecificExitCode = 0;
  ReportServiceStatus(SERVICE_START_PENDING, NO_ERROR, 3000);

  std::thread pacThread(PacServerThread);
  std::thread fwThread(FirewallWorkerThread);
  std::thread installThread(InstallWorkerThread);
  std::thread pipeThread(PipeControlThread);
  ReportServiceStatus(SERVICE_RUNNING, NO_ERROR, 0);

  WatchdogLoop();

  g_fwWakeCv.notify_all();
  g_installCv.notify_all();
  if (g_pacListenSock != INVALID_SOCKET) {
    closesocket(g_pacListenSock);
    g_pacListenSock = INVALID_SOCKET;
  }
  HANDLE hWake = CreateFileW(lm::kServicePipeName, GENERIC_READ | GENERIC_WRITE, 0,
                             nullptr, OPEN_EXISTING, 0, nullptr);
  if (hWake != INVALID_HANDLE_VALUE) CloseHandle(hWake);
  if (pipeThread.joinable()) pipeThread.join();
  if (installThread.joinable()) installThread.join();
  if (fwThread.joinable()) fwThread.join();
  if (pacThread.joinable()) pacThread.join();

  ReportServiceStatus(SERVICE_STOPPED, NO_ERROR, 0);
}

}  // namespace

int wmain(int argc, wchar_t* argv[]) {
  if (argc > 1 && _wcsicmp(argv[1], L"--console") == 0) {
    std::thread pacThread(PacServerThread);
    std::thread fwThread(FirewallWorkerThread);
    std::thread installThread(InstallWorkerThread);
    std::thread pipeThread(PipeControlThread);
    WatchdogLoop();
    g_fwWakeCv.notify_all();
    g_installCv.notify_all();
    if (pipeThread.joinable()) pipeThread.join();
    if (installThread.joinable()) installThread.join();
    if (fwThread.joinable()) fwThread.join();
    if (pacThread.joinable()) pacThread.join();
    return 0;
  }

  SERVICE_TABLE_ENTRYW dispatchTable[] = {
      {const_cast<LPWSTR>(lm::kServiceName), ServiceMain},
      {nullptr, nullptr},
  };
  StartServiceCtrlDispatcherW(dispatchTable);
  return 0;
}
