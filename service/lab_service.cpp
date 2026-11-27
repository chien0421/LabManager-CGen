// Windows Service quyen SYSTEM: Watchdog hoi sinh Agent + Khoa Net HKLM/Policy + OTA Hot-Swap
#include <windows.h>
#include <tlhelp32.h>
#include <userenv.h>
#include <wtsapi32.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>

#include "common/protocol.h"
#include "common/win_security.h"

namespace {

SERVICE_STATUS g_svcStatus{};
SERVICE_STATUS_HANDLE g_svcStatusHandle = nullptr;
std::atomic<bool> g_stopService{false};
std::atomic<bool> g_updatingAgent{false};

std::mutex g_cfgMutex;
lm::SystemConfig g_sysCfg;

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
    return false;
  }

  HANDLE hDupToken = nullptr;
  BOOL dupOk = DuplicateTokenEx(hUserToken, MAXIMUM_ALLOWED, nullptr,
                                SecurityIdentification, TokenPrimary, &hDupToken);
  CloseHandle(hUserToken);
  if (!dupOk || !hDupToken) return false;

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
  MoveFileW(targetExe.c_str(), backupExe.c_str());

  bool swapped = MoveFileW(stagedPath.c_str(), targetExe.c_str()) != FALSE;
  if (!swapped) {
    // Khôi phục bản cũ nếu lỗi ghi file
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

// Luồng Named Pipe lắng nghe yêu cầu đặc quyền SYSTEM từ lab_agent.exe
void PipeControlThread() {
  // Cho phép user HocSinh (Authenticated Users) gửi lệnh điều khiển qua Pipe tới Service SYSTEM
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = FALSE;
  PSECURITY_DESCRIPTOR pSD = static_cast<PSECURITY_DESCRIPTOR>(
      LocalAlloc(LPTR, SECURITY_DESCRIPTOR_MIN_LENGTH));
  if (pSD && InitializeSecurityDescriptor(pSD, SECURITY_DESCRIPTOR_REVISION)) {
    // DACL rỗng (NULL) cho phép tiến trình cục bộ giao tiếp; mọi lệnh đều được Service kiểm duyệt
    SetSecurityDescriptorDacl(pSD, TRUE, nullptr, FALSE);
    sa.lpSecurityDescriptor = pSD;
  }

  while (!g_stopService.load()) {
    HANDLE hPipe = CreateNamedPipeW(
        lm::kServicePipeName,
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
        4,
        4096,
        4096,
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
      char buf[2048] = {};
      DWORD bytesRead = 0;
      if (ReadFile(hPipe, buf, sizeof(buf) - 1, &bytesRead, nullptr) && bytesRead > 0) {
        std::string req(buf, bytesRead);
        std::string cmd = lm::JsonGetString(req, "cmd");
        std::string reply = "{\"ok\":false}";

        if (cmd == "net_policy") {
          bool restrict = lm::JsonGetBool(req, "restrict", true);
          std::string ip = lm::JsonGetString(req, "server_ip");
          int port = lm::JsonGetInt(req, "server_port", 8000);
          {
            std::lock_guard<std::mutex> lock(g_cfgMutex);
            g_sysCfg.net_locked = restrict;
            if (!ip.empty()) g_sysCfg.server_ip = ip;
            if (port > 0) g_sysCfg.server_port = static_cast<uint16_t>(port);
            lm::ApplySystemNetPolicy(g_sysCfg.net_locked, g_sysCfg.server_ip, g_sysCfg.server_port);
          }
          reply = "{\"ok\":true}";
        } else if (cmd == "ota_swap") {
          std::string staged = lm::JsonGetString(req, "staged_path");
          std::string sha = lm::JsonGetString(req, "sha256");
          std::string ver = lm::JsonGetString(req, "version");
          bool ok = PerformAgentHotSwap(staged, sha, ver);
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
  {
    std::lock_guard<std::mutex> lock(g_cfgMutex);
    g_sysCfg = lm::LoadSystemConfig();
    lm::ApplySystemNetPolicy(g_sysCfg.net_locked, g_sysCfg.server_ip, g_sysCfg.server_port);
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
      lm::VerifyAndHealNetPolicy(g_sysCfg.net_locked, g_sysCfg.server_ip, g_sysCfg.server_port);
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
  }
}

void WINAPI ServiceMain(DWORD, LPWSTR*) {
  g_svcStatusHandle = RegisterServiceCtrlHandlerW(lm::kServiceName, ServiceCtrlHandler);
  if (!g_svcStatusHandle) return;

  g_svcStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  g_svcStatus.dwServiceSpecificExitCode = 0;
  ReportServiceStatus(SERVICE_START_PENDING, NO_ERROR, 3000);

  std::thread pipeThread(PipeControlThread);
  ReportServiceStatus(SERVICE_RUNNING, NO_ERROR, 0);

  WatchdogLoop();

  // Đánh thức Named Pipe để thoát luồng sạch sẽ khi dừng dịch vụ
  HANDLE hWake = CreateFileW(lm::kServicePipeName, GENERIC_READ | GENERIC_WRITE, 0,
                             nullptr, OPEN_EXISTING, 0, nullptr);
  if (hWake != INVALID_HANDLE_VALUE) CloseHandle(hWake);
  if (pipeThread.joinable()) pipeThread.join();

  ReportServiceStatus(SERVICE_STOPPED, NO_ERROR, 0);
}

}  // namespace

int wmain(int argc, wchar_t* argv[]) {
  // Hỗ trợ chạy thử nghiệm trực tiếp từ dòng lệnh (--console) khi phát triển
  if (argc > 1 && _wcsicmp(argv[1], L"--console") == 0) {
    std::thread pipeThread(PipeControlThread);
    WatchdogLoop();
    if (pipeThread.joinable()) pipeThread.join();
    return 0;
  }

  SERVICE_TABLE_ENTRYW dispatchTable[] = {
      {const_cast<LPWSTR>(lm::kServiceName), ServiceMain},
      {nullptr, nullptr},
  };
  StartServiceCtrlDispatcherW(dispatchTable);
  return 0;
}