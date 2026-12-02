// Windows Service quyen SYSTEM: Watchdog hoi sinh Agent + Local PAC Server + Khoa Net + OTA Hot-Swap + Power
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>
#include <userenv.h>
#include <wtsapi32.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>

#include "common/protocol.h"
#include "common/win_security.h"

namespace {

SERVICE_STATUS g_svcStatus{};
SERVICE_STATUS_HANDLE g_svcStatusHandle = nullptr;
std::atomic<bool> g_stopService{false};
std::atomic<bool> g_updatingAgent{false};
std::atomic<uint16_t> g_pacPort{0};
std::atomic<uint64_t> g_pacVersion{1};
SOCKET g_pacListenSock = INVALID_SOCKET;

std::mutex g_cfgMutex;
lm::SystemConfig g_sysCfg;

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

// Máy chủ PAC cục bộ (127.0.0.1:18080+) phản hồi tức thì, không phụ thuộc DNS hay kết nối máy GV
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

    DWORD rcvTimeout = 1500;
    setsockopt(clientSock, SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&rcvTimeout), sizeof(rcvTimeout));

    char reqBuf[2048];
    recv(clientSock, reqBuf, sizeof(reqBuf), 0);

    std::string pacBody;
    {
      std::lock_guard<std::mutex> lock(g_cfgMutex);
      pacBody = lm::BuildPacScript(g_sysCfg.net_locked, g_sysCfg.server_ip, g_sysCfg.whitelist_csv);
    }

    std::ostringstream hdr;
    hdr << "HTTP/1.1 200 OK\r\n"
        << "Content-Type: application/x-ns-proxy-autoconfig\r\n"
        << "Content-Length: " << pacBody.size() << "\r\n"
        << "Cache-Control: no-store\r\n"
        << "Connection: close\r\n\r\n";
    std::string resp = hdr.str() + pacBody;

    size_t sent = 0;
    while (sent < resp.size()) {
      int n = send(clientSock, resp.data() + sent, static_cast<int>(resp.size() - sent), 0);
      if (n <= 0) break;
      sent += static_cast<size_t>(n);
    }
    closesocket(clientSock);
  }

  g_pacPort.store(0);
  if (g_pacListenSock != INVALID_SOCKET) {
    closesocket(g_pacListenSock);
    g_pacListenSock = INVALID_SOCKET;
  }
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
                         const std::string& newVersion) {
  std::wstring stagedPath = lm::Utf8ToWide(stagedFileUtf8);
  if (GetFileAttributesW(stagedPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
    return false;
  }

  if (!expectedSha256.empty()) {
    std::string actualHash = lm::ComputeFileSha256(stagedPath);
    if (_stricmp(actualHash.c_str(), expectedSha256.c_str()) != 0) {
      DeleteFileW(stagedPath.c_str());
      return false;
    }
  }

  g_updatingAgent.store(true);
  TerminateAllAgents();
  Sleep(500);

  std::wstring dir = lm::GetCurrentExecutableDir();
  std::wstring targetExe = dir + L"\\lab_agent.exe";
  std::wstring backupExe = dir + L"\\lab_agent.exe.bak";

  DeleteFileW(backupExe.c_str());
  for (int attempt = 0; attempt < 5; ++attempt) {
    if (MoveFileW(targetExe.c_str(), backupExe.c_str())) break;
    Sleep(200);
  }

  bool swapped = false;
  for (int attempt = 0; attempt < 5; ++attempt) {
    if (MoveFileW(stagedPath.c_str(), targetExe.c_str())) {
      swapped = true;
      break;
    }
    Sleep(200);
  }

  if (!swapped) {
    MoveFileW(backupExe.c_str(), targetExe.c_str());
  } else {
    DeleteFileW(backupExe.c_str());
    std::lock_guard<std::mutex> lock(g_cfgMutex);
    if (!newVersion.empty()) {
      g_sysCfg.version = newVersion;
      lm::SaveSystemConfig(g_sysCfg);
    }
  }

  g_updatingAgent.store(false);
  return swapped;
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
      if (ReadFile(hPipe, buf, sizeof(buf) - 1, &bytesRead, nullptr) && bytesRead > 0) {
        std::string req(buf, bytesRead);
        std::string cmd = lm::JsonGetString(req, "cmd");
        std::string reply = "{\"ok\":false}";

        if (cmd == "net_policy") {
          bool restrict = lm::JsonGetBool(req, "restrict", true);
          std::string ip = lm::JsonGetString(req, "server_ip");
          int port = lm::JsonGetInt(req, "server_port", 8000);
          std::string whitelist = lm::JsonGetString(req, "whitelist");
          {
            std::lock_guard<std::mutex> lock(g_cfgMutex);
            g_sysCfg.net_locked = restrict;
            if (!ip.empty()) g_sysCfg.server_ip = ip;
            if (port > 0) g_sysCfg.server_port = static_cast<uint16_t>(port);
            if (!whitelist.empty()) g_sysCfg.whitelist_csv = whitelist;
            g_pacVersion.fetch_add(1);
            lm::SaveSystemConfig(g_sysCfg);
            lm::ApplySystemNetPolicy(g_sysCfg.net_locked, BuildCurrentPacUrlLocked());
          }
          reply = "{\"ok\":true}";
        } else if (cmd == "ota_swap") {
          std::string staged = lm::JsonGetString(req, "staged_path");
          std::string sha = lm::JsonGetString(req, "sha256");
          std::string ver = lm::JsonGetString(req, "version");
          bool ok = PerformAgentHotSwap(staged, sha, ver);
          reply = ok ? "{\"ok\":true}" : "{\"ok\":false}";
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

// Luồng giám sát trung tâm: Hồi sinh lab_agent.exe + Tự phục hồi khóa mạng mỗi 1.5 giây
void WatchdogLoop() {
  for (int i = 0; i < 20 && g_pacPort.load() == 0 && !g_stopService.load(); ++i) {
    Sleep(50);
  }

  {
    std::lock_guard<std::mutex> lock(g_cfgMutex);
    g_sysCfg = lm::LoadSystemConfig();
    lm::ApplySystemNetPolicy(g_sysCfg.net_locked, BuildCurrentPacUrlLocked());
  }

  int healTick = 0;
  while (!g_stopService.load()) {
    if (!g_updatingAgent.load()) {
      DWORD activeSession = WTSGetActiveConsoleSessionId();
      if (activeSession != 0xFFFFFFFF && activeSession != 0) {
        if (!IsAgentRunningInSession(activeSession)) {
          LaunchAgentInUserSession(activeSession);
        }
      }
    }

    // Mỗi 3 giây kiểm tra & tự phục hồi Registry Proxy PAC + Chrome/Edge Policy
    if (++healTick >= 2) {
      healTick = 0;
      std::lock_guard<std::mutex> lock(g_cfgMutex);
      lm::VerifyAndHealNetPolicy(g_sysCfg.net_locked, BuildCurrentPacUrlLocked());
    }

    for (int i = 0; i < 15 && !g_stopService.load(); ++i) {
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
    ReportServiceStatus(SERVICE_STOP_PENDING, NO_ERROR, 2000);
    g_stopService.store(true);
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
  std::thread pipeThread(PipeControlThread);
  ReportServiceStatus(SERVICE_RUNNING, NO_ERROR, 0);

  WatchdogLoop();

  if (g_pacListenSock != INVALID_SOCKET) {
    closesocket(g_pacListenSock);
    g_pacListenSock = INVALID_SOCKET;
  }
  HANDLE hWake = CreateFileW(lm::kServicePipeName, GENERIC_READ | GENERIC_WRITE, 0,
                             nullptr, OPEN_EXISTING, 0, nullptr);
  if (hWake != INVALID_HANDLE_VALUE) CloseHandle(hWake);
  if (pipeThread.joinable()) pipeThread.join();
  if (pacThread.joinable()) pacThread.join();

  ReportServiceStatus(SERVICE_STOPPED, NO_ERROR, 0);
}

}  // namespace

int wmain(int argc, wchar_t* argv[]) {
  if (argc > 1 && _wcsicmp(argv[1], L"--console") == 0) {
    std::thread pacThread(PacServerThread);
    std::thread pipeThread(PipeControlThread);
    WatchdogLoop();
    if (pipeThread.joinable()) pipeThread.join();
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
