#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <shellapi.h>
#include <winhttp.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "agent/lock_overlay.h"
#include "agent/popup_toast.h"
#include "agent/remote_input.h"
#include "agent/screen_stream.h"
#include "common/app_catalog.h"
#include "common/net_discovery.h"
#include "common/protocol.h"
#include "common/win_security.h"

namespace {

constexpr UINT kWmAgentCmd = WM_APP + 20;
constexpr int64_t kHeartbeatIntervalMs = 5000;
constexpr int64_t kHeartbeatTimeoutMs = 15000;
constexpr int64_t kDisconnectLockDelayMs = 15000;
constexpr int64_t kStartupGraceMs = 20000;

enum class UiCommandType {
  kLock,
  kUnlock,
  kToast,
  kBcastStart,
  kBcastStop,
};

struct UiCommand {
  UiCommandType type;
  std::wstring title;
  std::wstring body;
};

lm::SystemConfig g_cfg;
std::string g_resolvedServerIp;
uint16_t g_resolvedServerPort = 8000;

std::atomic<bool> g_stop{false};
std::atomic<bool> g_wsConnected{false};
std::atomic<bool> g_isZoomed{false};
std::atomic<bool> g_isRemoteControlled{false};
std::atomic<bool> g_isPresentSource{false};
std::atomic<int> g_streamHeight{900};
std::atomic<uint64_t> g_lastFrameHash{0};

std::atomic<int64_t> g_lastPongMs{0};
std::atomic<int64_t> g_disconnectedSinceMs{0};
std::atomic<bool> g_teacherLocked{false};
std::atomic<bool> g_disconnectLocked{false};
std::mutex g_lockReasonMutex;
std::wstring g_teacherLockReason = L"Vui lòng chú ý lắng nghe bài giảng!";

HANDLE g_netChangeEvent = nullptr;
HANDLE g_hIpIfNotif = nullptr;
HANDLE g_hAddrNotif = nullptr;
std::atomic<bool> g_netChangedFlag{false};

HWND g_msgHwnd = nullptr;
lm::LockOverlay g_lock;
lm::PopupToast g_toast;
lm::BroadcastViewer g_viewer;

std::mutex g_wsSendMutex;
HINTERNET g_hWebSocket = nullptr;

std::wstring BuildDisconnectLockMsg() {
  if (g_cfg.wifi_lock_enabled && !g_cfg.wifi_ssid.empty()) {
    return L"Mất kết nối với hệ thống quản lý phòng máy! Vui lòng giữ nguyên Wi-Fi " +
           lm::Utf8ToWide(g_cfg.wifi_ssid) + L" và báo giáo viên.";
  }
  return L"Mất kết nối với hệ thống quản lý phòng máy! Vui lòng kiểm tra cáp mạng LAN/Wi-Fi và báo giáo viên.";
}

int64_t NowSteadyMs() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

bool IsCurrentUserAdmin() {
  SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
  PSID adminGroup = nullptr;
  BOOL isAdmin = FALSE;
  if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                               DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminGroup)) {
    CheckTokenMembership(nullptr, adminGroup, &isAdmin);
    FreeSid(adminGroup);
  }
  return isAdmin != FALSE;
}

VOID NETIOAPI_API_ OnIpInterfaceChange(PVOID, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE) {
  g_netChangedFlag.store(true);
  if (g_netChangeEvent) SetEvent(g_netChangeEvent);
}

VOID NETIOAPI_API_ OnUnicastAddrChange(PVOID, PMIB_UNICASTIPADDRESS_ROW, MIB_NOTIFICATION_TYPE) {
  g_netChangedFlag.store(true);
  if (g_netChangeEvent) SetEvent(g_netChangeEvent);
}

uint64_t ComputeFnv1a64(const std::vector<uint8_t>& data) {
  uint64_t h = 14695981039346656037ULL;
  for (uint8_t b : data) {
    h ^= b;
    h *= 1099511628211ULL;
  }
  return h;
}

void PostUiCommand(UiCommand* cmd) {
  if (g_msgHwnd) {
    PostMessageW(g_msgHwnd, kWmAgentCmd, 0, reinterpret_cast<LPARAM>(cmd));
  } else {
    delete cmd;
  }
}

bool SendServicePipeRequestWithReply(const std::string& jsonReq, std::string& outReply) {
  outReply.clear();
  HANDLE hPipe = CreateFileW(lm::kServicePipeName, GENERIC_READ | GENERIC_WRITE, 0,
                             nullptr, OPEN_EXISTING, 0, nullptr);
  if (hPipe == INVALID_HANDLE_VALUE) return false;

  DWORD mode = PIPE_READMODE_MESSAGE;
  SetNamedPipeHandleState(hPipe, &mode, nullptr, nullptr);

  DWORD written = 0;
  WriteFile(hPipe, jsonReq.c_str(), static_cast<DWORD>(jsonReq.size()), &written, nullptr);

  char resp[8192] = {};
  DWORD bytesRead = 0;
  ReadFile(hPipe, resp, sizeof(resp) - 1, &bytesRead, nullptr);
  CloseHandle(hPipe);

  outReply.assign(resp, bytesRead);
  return outReply.find("\"ok\":true") != std::string::npos;
}

bool SendServicePipeRequest(const std::string& jsonReq) {
  std::string reply;
  return SendServicePipeRequestWithReply(jsonReq, reply);
}

void PersistLastServerIp(const std::string& ip, uint16_t port) {
  if (ip.empty()) return;
  g_cfg.last_server_ip = ip;
  // Thử ghi trực tiếp nếu có quyền, đồng thời gửi qua Service (quyền SYSTEM) cho user chuẩn HocSinh
  lm::SaveLastServerIp(ip);
  std::string req = "{\"cmd\":\"save_last_server_ip\",\"ip\":\"" + lm::JsonEscape(ip) +
                    "\",\"port\":" + std::to_string(port) + "}";
  SendServicePipeRequest(req);
}

bool WsSendMessage(WINHTTP_WEB_SOCKET_BUFFER_TYPE type, const void* data, DWORD len) {
  std::lock_guard<std::mutex> lock(g_wsSendMutex);
  if (!g_hWebSocket || !g_wsConnected.load()) return false;
  DWORD rc = WinHttpWebSocketSend(g_hWebSocket, type, const_cast<void*>(data), len);
  return rc == NO_ERROR;
}

bool WsSendText(const std::string& text) {
  return WsSendMessage(WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
                       text.data(), static_cast<DWORD>(text.size()));
}

void WsSendBinary(const std::vector<uint8_t>& bin) {
  if (bin.empty()) return;
  WsSendMessage(WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE,
                bin.data(), static_cast<DWORD>(bin.size()));
}

void SendAppsInventoryToServer() {
  if (!g_wsConnected.load()) return;
  auto apps = lm::ScanInstalledApps();
  std::string msg = "{\"type\":\"apps_inventory\",\"apps\":" +
                    lm::BuildAppsInventoryJson(apps) + "}";
  WsSendText(msg);
}

void SendNetStateToServer() {
  if (!g_wsConnected.load()) return;
  std::string reply;
  if (SendServicePipeRequestWithReply("{\"cmd\":\"get_net_status\"}", reply)) {
    bool netLocked = lm::JsonGetBool(reply, "net_locked", g_cfg.net_locked);
    bool fwLocked = lm::JsonGetBool(reply, "fw_locked", netLocked);
    g_cfg.net_locked = netLocked;
    std::string msg = std::string("{\"type\":\"net_state\",\"net_locked\":") +
                      (netLocked ? "true" : "false") +
                      ",\"fw_locked\":" + (fwLocked ? "true" : "false") + "}";
    WsSendText(msg);
  }
}

std::atomic<bool> g_installPollActive{false};

void InstallStatusPollLoop() {
  while (!g_stop.load()) {
    std::string reply;
    bool ok = SendServicePipeRequestWithReply("{\"cmd\":\"get_install_status\"}", reply);
    if (ok && g_wsConnected.load()) {
      bool hasDone = (reply.find("\"state\":\"done\"") != std::string::npos);
      if (reply.find("\"events\":[]") == std::string::npos &&
          reply.find("\"events\":[{") != std::string::npos) {
        size_t arrPos = reply.find("\"events\":");
        if (arrPos != std::string::npos) {
          size_t startBracket = reply.find('[', arrPos);
          size_t endBracket = reply.rfind(']');
          if (startBracket != std::string::npos && endBracket != std::string::npos &&
              endBracket > startBracket) {
            std::string eventsArr = reply.substr(startBracket, endBracket - startBracket + 1);
            WsSendText("{\"type\":\"app_install_events\",\"events\":" + eventsArr + "}");
          }
        }
      }
      if (hasDone) {
        SendAppsInventoryToServer();
      }
      bool busy = lm::JsonGetBool(reply, "busy", false);
      if (!busy) {
        g_installPollActive.store(false);
        break;
      }
    } else if (!ok) {
      g_installPollActive.store(false);
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(1000));
  }
}

void DownloadAndApplyOta(const std::string& urlPath, const std::string& sha256,
                         const std::string& newVersion) {
  std::string safeUrl = urlPath.empty() ? "/updates/lab_agent.exe" : urlPath;

  // Ưu tiên nhờ lab_service.exe (quyền SYSTEM) trực tiếp tải & thay nóng (chạy mượt 100% dưới user HocSinh)
  std::string svcReq = "{\"cmd\":\"ota_download_and_swap\",\"server_ip\":\"" +
                       lm::JsonEscape(g_resolvedServerIp) +
                       "\",\"server_port\":" + std::to_string(g_resolvedServerPort) +
                       ",\"url\":\"" + lm::JsonEscape(safeUrl) +
                       "\",\"sha256\":\"" + lm::JsonEscape(sha256) +
                       "\",\"version\":\"" + lm::JsonEscape(newVersion) + "\"}";
  if (SendServicePipeRequest(svcReq)) {
    lm::AppendDiagnosticLog(L"agent.log",
                            "OTA delegated to lab_service.exe -> target v" + newVersion);
    return;
  }

  // Dự phòng cho lab_service bản cũ: tải vào thư mục %TEMP% (user HocSinh có quyền ghi) rồi gọi ota_swap
  std::wstring wHost = lm::Utf8ToWide(g_resolvedServerIp);
  std::wstring wPath = lm::Utf8ToWide(safeUrl);

  HINTERNET hSession = WinHttpOpen(L"LabManager-Agent-OTA/1.5",
                                   WINHTTP_ACCESS_TYPE_NO_PROXY, nullptr, nullptr, 0);
  if (!hSession) return;

  HINTERNET hConnect = WinHttpConnect(hSession, wHost.c_str(), g_resolvedServerPort, 0);
  if (!hConnect) {
    WinHttpCloseHandle(hSession);
    return;
  }

  HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", wPath.c_str(),
                                          nullptr, WINHTTP_NO_REFERER,
                                          WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
  if (hRequest && WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                     WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
      WinHttpReceiveResponse(hRequest, nullptr)) {
    DWORD statusCode = 0, sLen = sizeof(statusCode);
    WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        nullptr, &statusCode, &sLen, nullptr);
    if (statusCode == 200) {
      wchar_t tmpDir[MAX_PATH] = {};
      DWORD tLen = GetTempPathW(MAX_PATH, tmpDir);
      std::wstring stagedFile = (tLen > 0 && tLen < MAX_PATH)
                                    ? (std::wstring(tmpDir) + L"lab_agent_update.exe")
                                    : (lm::GetCurrentExecutableDir() + L"\\lab_agent_update.exe");
      HANDLE hFile = CreateFileW(stagedFile.c_str(), GENERIC_WRITE, 0, nullptr,
                                 CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
      if (hFile != INVALID_HANDLE_VALUE) {
        DWORD avail = 0;
        DWORD totalBytes = 0;
        bool dlOk = true;
        while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
          std::vector<uint8_t> chunk(avail);
          DWORD readBytes = 0;
          if (WinHttpReadData(hRequest, chunk.data(), avail, &readBytes) && readBytes > 0) {
            DWORD written = 0;
            WriteFile(hFile, chunk.data(), readBytes, &written, nullptr);
            totalBytes += written;
          } else {
            dlOk = false;
            break;
          }
        }
        CloseHandle(hFile);

        if (dlOk && totalBytes > 0) {
          std::string req = "{\"cmd\":\"ota_swap\",\"staged_path\":\"" +
                            lm::JsonEscape(lm::WideToUtf8(stagedFile)) +
                            "\",\"sha256\":\"" + lm::JsonEscape(sha256) +
                            "\",\"version\":\"" + lm::JsonEscape(newVersion) + "\"}";
          SendServicePipeRequest(req);
        } else {
          DeleteFileW(stagedFile.c_str());
        }
      } else {
        lm::AppendDiagnosticLog(L"agent.log",
                                "OTA fallback failed: cannot write staged file err=" +
                                std::to_string(GetLastError()));
      }
    }
  }

  if (hRequest) WinHttpCloseHandle(hRequest);
  WinHttpCloseHandle(hConnect);
  WinHttpCloseHandle(hSession);
}

void HandleServerTextCommand(const std::string& msg) {
  g_lastPongMs.store(NowSteadyMs());
  std::string type = lm::JsonGetString(msg, "type");

  if (type == "pong") {
    return;
  } else if (type == "ping") {
    WsSendText("{\"type\":\"pong\"}");
    return;
  } else if (type == "lock") {
    std::string reason = lm::JsonGetString(msg, "reason", "Vui lòng chú ý lắng nghe bài giảng!");
    std::wstring wReason = lm::Utf8ToWide(reason);
    {
      std::lock_guard<std::mutex> lock(g_lockReasonMutex);
      g_teacherLockReason = wReason;
    }
    g_teacherLocked.store(true);
    PostUiCommand(new UiCommand{UiCommandType::kLock, L"", wReason});
  } else if (type == "unlock") {
    g_teacherLocked.store(false);
    if (!g_disconnectLocked.load()) {
      PostUiCommand(new UiCommand{UiCommandType::kUnlock, L"", L""});
    }
  } else if (type == "toast" || type == "message") {
    std::string title = lm::JsonGetString(msg, "title", "THÔNG BÁO TỪ GIÁO VIÊN");
    std::string body = lm::JsonGetString(msg, "text", lm::JsonGetString(msg, "message"));
    PostUiCommand(new UiCommand{UiCommandType::kToast, lm::Utf8ToWide(title), lm::Utf8ToWide(body)});
  } else if (type == "net_lock") {
    bool restrict = lm::JsonGetBool(msg, "restrict", true);
    std::string whitelist = lm::JsonGetString(msg, "whitelist");
    std::string req = std::string("{\"cmd\":\"net_policy\",\"restrict\":") +
                      (restrict ? "true" : "false") +
                      ",\"server_ip\":\"" + lm::JsonEscape(g_resolvedServerIp) +
                      "\",\"server_port\":" + std::to_string(g_resolvedServerPort);
    if (!whitelist.empty()) {
      req += ",\"whitelist\":\"" + lm::JsonEscape(whitelist) + "\"";
    }
    req += "}";
    SendServicePipeRequest(req);
    SendNetStateToServer();
    std::thread([]() {
      std::this_thread::sleep_for(std::chrono::milliseconds(1500));
      SendNetStateToServer();
    }).detach();
  } else if (type == "wifi_config") {
    bool enabled = lm::JsonGetBool(msg, "enabled", true);
    std::string ssid = lm::Trim(lm::JsonGetString(msg, "ssid"));
    g_cfg.wifi_lock_enabled = enabled;
    g_cfg.wifi_ssid = ssid;
    std::string req = std::string("{\"cmd\":\"wifi_policy\",\"enabled\":") +
                      (enabled ? "true" : "false") +
                      ",\"ssid\":\"" + lm::JsonEscape(ssid) + "\"}";
    SendServicePipeRequest(req);
  } else if (type == "apps_scan") {
    std::thread(SendAppsInventoryToServer).detach();
  } else if (type == "install_app") {
    std::string appId = lm::Trim(lm::JsonGetString(msg, "app_id"));
    std::string pkgFile = lm::Trim(lm::JsonGetString(msg, "pkg_file"));
    std::string dbPw = lm::JsonGetString(msg, "db_password");
    std::string req = "{\"cmd\":\"install_app\",\"app_id\":\"" + lm::JsonEscape(appId) +
                      "\",\"server_ip\":\"" + lm::JsonEscape(g_resolvedServerIp) +
                      "\",\"server_port\":" + std::to_string(g_resolvedServerPort) +
                      ",\"pkg_file\":\"" + lm::JsonEscape(pkgFile) +
                      "\",\"db_password\":\"" + lm::JsonEscape(dbPw) + "\"}";
    if (SendServicePipeRequest(req)) {
      if (!g_installPollActive.exchange(true)) {
        std::thread(InstallStatusPollLoop).detach();
      }
    } else {
      WsSendText("{\"type\":\"app_install_events\",\"events\":[{\"app_id\":\"" +
                 lm::JsonEscape(appId) +
                 "\",\"state\":\"error\",\"message\":\"Khong gui duoc lenh toi lab_service\"}]}");
    }
  } else if (type == "zoom") {
    bool active = lm::JsonGetBool(msg, "active", false);
    g_isZoomed.store(active);
    if (!active) {
      g_isRemoteControlled.store(false);
      lm::ReleaseRemoteModifierKeys();
    }
    g_lastFrameHash.store(0);
  } else if (type == "remote_mode") {
    bool active = lm::JsonGetBool(msg, "active", false);
    g_isRemoteControlled.store(active);
    if (!active) lm::ReleaseRemoteModifierKeys();
    g_lastFrameHash.store(0);
  } else if (type == "remote_input") {
    if (!g_teacherLocked.load() && !g_disconnectLocked.load()) {
      lm::HandleRemoteInputJson(msg);
    }
  } else if (type == "bcast_start") {
    PostUiCommand(new UiCommand{UiCommandType::kBcastStart, L"", L""});
  } else if (type == "bcast_stop") {
    g_isPresentSource.store(false);
    PostUiCommand(new UiCommand{UiCommandType::kBcastStop, L"", L""});
  } else if (type == "present_start") {
    int h = lm::JsonGetInt(msg, "height", 900);
    if (h == 720 || h == 900 || h == 1080) g_streamHeight.store(h);
    g_isPresentSource.store(true);
  } else if (type == "present_stop") {
    g_isPresentSource.store(false);
  } else if (type == "resolution") {
    int h = lm::JsonGetInt(msg, "height", 900);
    if (h == 720 || h == 900 || h == 1080) g_streamHeight.store(h);
  } else if (type == "ota_update") {
    std::string url = lm::JsonGetString(msg, "url", "/updates/lab_agent.exe");
    std::string sha = lm::JsonGetString(msg, "sha256");
    std::string ver = lm::JsonGetString(msg, "version");
    std::thread(DownloadAndApplyOta, url, sha, ver).detach();
  } else if (type == "shutdown" || type == "restart") {
    std::string req = "{\"cmd\":\"power\",\"action\":\"" + type + "\"}";
    if (!SendServicePipeRequest(req)) {
      const wchar_t* args = (type == "restart") ? L"/r /t 2 /f" : L"/s /t 2 /f";
      ShellExecuteW(nullptr, L"open", L"shutdown.exe", args, nullptr, SW_HIDE);
    }
  }
}

void DisconnectLockMonitorLoop() {
  bool isAdmin = IsCurrentUserAdmin();
  if (isAdmin) {
    lm::AppendDiagnosticLog(L"agent.log",
                            "Running under Admin account -> disconnect auto-lock bypassed for maintenance");
    return;
  }

  // Cho phép 10 giây ổn định sau khi khởi động xong trước khi bắt đầu đếm 15 giây mất kết nối
  g_disconnectedSinceMs.store(NowSteadyMs() + kStartupGraceMs);

  while (!g_stop.load()) {
    if (!g_wsConnected.load()) {
      int64_t since = g_disconnectedSinceMs.load();
      int64_t now = NowSteadyMs();
      if (since > 0 && now >= since && (now - since) >= kDisconnectLockDelayMs) {
        if (!g_disconnectLocked.exchange(true)) {
          lm::AppendDiagnosticLog(L"agent.log",
                                  "Server disconnected > 15s -> enabling lock_overlay");
          PostUiCommand(new UiCommand{UiCommandType::kLock, L"", BuildDisconnectLockMsg()});
        }
      }
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
  }
}

void ScreenCaptureLoop() {
  int idleSkipCount = 0;
  int zoomSkipCount = 0;

  while (!g_stop.load()) {
    if (g_wsConnected.load()) {
      int h = g_streamHeight.load();
      int w = (h == 1080) ? 1920 : (h == 720 ? 1280 : 1600);
      int q = (h == 1080) ? 80 : (h == 720 ? 68 : 75);

      if (g_isPresentSource.load()) {
        auto frame = lm::CaptureScreenJpeg(w, h, q);
        WsSendBinary(frame);
        std::this_thread::sleep_for(std::chrono::milliseconds(33));
        continue;
      } else if (g_isZoomed.load() && g_isRemoteControlled.load()) {
        int rq = (h == 1080) ? 72 : (h == 720 ? 64 : 68);
        auto frame = lm::CaptureScreenJpeg(w, h, rq);
        if (!frame.empty()) {
          uint64_t hash = ComputeFnv1a64(frame);
          if (hash != g_lastFrameHash.load() || ++zoomSkipCount >= 25) {
            g_lastFrameHash.store(hash);
            zoomSkipCount = 0;
            WsSendBinary(frame);
          }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
        continue;
      } else if (g_isZoomed.load()) {
        auto frame = lm::CaptureScreenJpeg(w, h, q);
        if (!frame.empty()) {
          uint64_t hash = ComputeFnv1a64(frame);
          if (hash != g_lastFrameHash.load() || ++zoomSkipCount >= 12) {
            g_lastFrameHash.store(hash);
            zoomSkipCount = 0;
            WsSendBinary(frame);
          }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(140));
        continue;
      } else {
        auto thumb = lm::CaptureScreenJpeg(320, 180, 48);
        if (!thumb.empty()) {
          uint64_t hash = ComputeFnv1a64(thumb);
          if (hash != g_lastFrameHash.load() || ++idleSkipCount >= 8) {
            g_lastFrameHash.store(hash);
            idleSkipCount = 0;
            WsSendBinary(thumb);
          }
        }
      }
    } else {
      idleSkipCount = 0;
      zoomSkipCount = 0;
    }

    for (int i = 0; i < 12 && !g_stop.load() && !g_isPresentSource.load() &&
                    !g_isZoomed.load() && !g_isRemoteControlled.load(); ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  }
}

void NetworkLoop() {
  bool loggedFail = false;
  bool skipUnicastOnce = false;

  while (!g_stop.load()) {
    int64_t cycleStart = NowSteadyMs();
    g_netChangedFlag.store(false);

    // Chạy vòng lặp tìm kiếm song song (Unicast TCP 8000 tới LastServerIP + UDP Broadcast 8888)
    std::string cachedLastIp = skipUnicastOnce ? "" : g_cfg.last_server_ip;
    std::string fallbackHost = skipUnicastOnce ? "" : g_cfg.server_ip;
    skipUnicastOnce = false;

    lm::DiscoveredServer disc = lm::DiscoverServerParallel(
        cachedLastIp, fallbackHost, g_cfg.server_port, lm::kDiscoveryPort,
        2200, g_cfg.auth_token, &g_stop);

    if (disc.found) {
      g_resolvedServerIp = disc.ip;
      g_resolvedServerPort = disc.port;
    } else {
      // Nếu chưa tìm thấy Server trong chu kỳ 3 giây này, chờ phần thời gian còn lại
      // hoặc thức dậy NGAY LẬP TỨC khi card Wi-Fi vừa nhận IP (NotifyIpInterfaceChange)
      int64_t elapsed = NowSteadyMs() - cycleStart;
      int64_t waitMs = 3000 - elapsed;
      if (waitMs > 0 && !g_stop.load() && !g_netChangedFlag.load()) {
        if (g_netChangeEvent) {
          WaitForSingleObject(g_netChangeEvent, static_cast<DWORD>(waitMs));
        } else {
          Sleep(static_cast<DWORD>(waitMs));
        }
      }
      continue;
    }

    HINTERNET hSession = WinHttpOpen(L"LabManager-Agent/1.5",
                                     WINHTTP_ACCESS_TYPE_NO_PROXY, nullptr, nullptr, 0);
    if (!hSession) {
      Sleep(1000);
      continue;
    }

    DWORD timeoutMs = 20000;
    WinHttpSetTimeouts(hSession, 3000, 3000, timeoutMs, timeoutMs);

    std::wstring wHost = lm::Utf8ToWide(g_resolvedServerIp);
    HINTERNET hConnect = WinHttpConnect(hSession, wHost.c_str(), g_resolvedServerPort, 0);
    if (!hConnect) {
      if (!loggedFail) {
        lm::AppendDiagnosticLog(L"agent.log",
                                "WinHttpConnect failed host=" + g_resolvedServerIp +
                                " port=" + std::to_string(g_resolvedServerPort) +
                                " err=" + std::to_string(GetLastError()));
        loggedFail = true;
      }
      WinHttpCloseHandle(hSession);
      if (g_netChangeEvent) WaitForSingleObject(g_netChangeEvent, 1500);
      else Sleep(1500);
      continue;
    }

    std::wstring wsPath = L"/ws/" + std::to_wstring(g_cfg.station_id);
    if (!g_cfg.auth_token.empty()) {
      wsPath += L"?token=" + lm::Utf8ToWide(g_cfg.auth_token);
    }

    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", wsPath.c_str(),
                                            nullptr, WINHTTP_NO_REFERER,
                                            WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (hRequest) {
      WinHttpSetOption(hRequest, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0);
      if (WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                             WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
          WinHttpReceiveResponse(hRequest, nullptr)) {
        HINTERNET hWs = WinHttpWebSocketCompleteUpgrade(hRequest, 0);
        if (!hWs) {
          DWORD statusCode = 0, sLen = sizeof(statusCode);
          WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                              nullptr, &statusCode, &sLen, nullptr);
          if (statusCode == 403 || statusCode == 404) {
            skipUnicastOnce = true;
          }
          if (!loggedFail) {
            lm::AppendDiagnosticLog(L"agent.log",
                                    "WebSocket upgrade failed host=" + g_resolvedServerIp +
                                    " http=" + std::to_string(statusCode) +
                                    " err=" + std::to_string(GetLastError()));
            loggedFail = true;
          }
        }
        WinHttpCloseHandle(hRequest);
        hRequest = nullptr;

        if (hWs) {
          loggedFail = false;
          // Lưu LastServerIP vào HKLM\SOFTWARE\LabManager khi bắt tay thành công
          PersistLastServerIp(g_resolvedServerIp, g_resolvedServerPort);

          lm::AppendDiagnosticLog(L"agent.log",
                                  "Connected station=" + std::to_string(g_cfg.station_id) +
                                  " server=" + g_resolvedServerIp + ":" +
                                  std::to_string(g_resolvedServerPort) +
                                  " (" + disc.source + ")");
          g_lastFrameHash.store(0);
          g_lastPongMs.store(NowSteadyMs());
          g_disconnectedSinceMs.store(0);

          {
            std::lock_guard<std::mutex> lock(g_wsSendMutex);
            g_hWebSocket = hWs;
            g_wsConnected.store(true);
          }

          // Tự mở khóa ngay lập tức nếu trước đó bị khóa do mất kết nối > 15 giây
          if (g_disconnectLocked.exchange(false)) {
            lm::AppendDiagnosticLog(L"agent.log", "Reconnected -> clearing disconnect lock_overlay");
            if (g_teacherLocked.load()) {
              std::wstring reason;
              {
                std::lock_guard<std::mutex> lock(g_lockReasonMutex);
                reason = g_teacherLockReason;
              }
              PostUiCommand(new UiCommand{UiCommandType::kLock, L"", reason});
            } else {
              PostUiCommand(new UiCommand{UiCommandType::kUnlock, L"", L""});
            }
          }

          // Luôn báo phiên bản thực tế của chính file nhị phân lab_agent.exe đang chạy
          std::string hello = "{\"type\":\"hello\",\"station_id\":" +
                              std::to_string(g_cfg.station_id) +
                              ",\"version\":\"" + lm::JsonEscape(lm::kAppVersion) + "\"}";
          WsSendText(hello);
          SendNetStateToServer();
          std::thread(SendAppsInventoryToServer).detach();

          // Luồng Heartbeat PING/PONG mỗi 5 giây + đồng bộ trạng thái Net mỗi 15 giây
          std::atomic<bool> connAlive{true};
          std::thread hbThread([&]() {
            int64_t nextPingMs = NowSteadyMs() + kHeartbeatIntervalMs;
            int pingCount = 0;
            while (connAlive.load() && !g_stop.load()) {
              int64_t now = NowSteadyMs();
              if (now - g_lastPongMs.load() >= kHeartbeatTimeoutMs) {
                lm::AppendDiagnosticLog(L"agent.log",
                                        "Heartbeat PING/PONG timeout (>15s) -> closing stale socket");
                std::lock_guard<std::mutex> lock(g_wsSendMutex);
                if (g_hWebSocket == hWs) {
                  WinHttpWebSocketShutdown(hWs,
                                           WINHTTP_WEB_SOCKET_ENDPOINT_TERMINATED_CLOSE_STATUS,
                                           nullptr, 0);
                }
                break;
              }
              if (now >= nextPingMs) {
                if (!WsSendText("{\"type\":\"ping\"}")) {
                  std::lock_guard<std::mutex> lock(g_wsSendMutex);
                  if (g_hWebSocket == hWs) {
                    WinHttpWebSocketShutdown(hWs,
                                             WINHTTP_WEB_SOCKET_ENDPOINT_TERMINATED_CLOSE_STATUS,
                                             nullptr, 0);
                  }
                  break;
                }
                if (++pingCount >= 3) {
                  pingCount = 0;
                  SendNetStateToServer();
                }
                nextPingMs = now + kHeartbeatIntervalMs;
              }
              std::this_thread::sleep_for(std::chrono::milliseconds(200));
            }
          });

          std::vector<uint8_t> rxBuf(512 * 1024);
          std::vector<uint8_t> msgAccum;

          while (!g_stop.load()) {
            DWORD bytesRead = 0;
            WINHTTP_WEB_SOCKET_BUFFER_TYPE bufType{};
            DWORD rc = WinHttpWebSocketReceive(hWs, rxBuf.data(),
                                               static_cast<DWORD>(rxBuf.size()),
                                               &bytesRead, &bufType);
            if (rc != NO_ERROR || bufType == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE) {
              break;
            }

            g_lastPongMs.store(NowSteadyMs());
            msgAccum.insert(msgAccum.end(), rxBuf.begin(), rxBuf.begin() + bytesRead);

            if (bufType == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE) {
              std::string text(reinterpret_cast<const char*>(msgAccum.data()), msgAccum.size());
              msgAccum.clear();
              HandleServerTextCommand(text);
            } else if (bufType == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE) {
              if (g_viewer.IsVisible()) {
                g_viewer.PushJpegFrame(msgAccum.data(), msgAccum.size());
              }
              msgAccum.clear();
            }
          }

          connAlive.store(false);
          {
            std::lock_guard<std::mutex> lock(g_wsSendMutex);
            g_wsConnected.store(false);
            g_hWebSocket = nullptr;
          }
          if (hbThread.joinable()) hbThread.join();

          g_disconnectedSinceMs.store(NowSteadyMs());
          g_isZoomed.store(false);
          g_isRemoteControlled.store(false);
          lm::ReleaseRemoteModifierKeys();
          g_isPresentSource.store(false);
          PostUiCommand(new UiCommand{UiCommandType::kBcastStop, L"", L""});

          WinHttpWebSocketClose(hWs, WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS, nullptr, 0);
          WinHttpCloseHandle(hWs);
        }
      } else if (!loggedFail) {
        lm::AppendDiagnosticLog(L"agent.log",
                                "WinHttpSend/Receive failed host=" + g_resolvedServerIp +
                                " port=" + std::to_string(g_resolvedServerPort) +
                                " err=" + std::to_string(GetLastError()));
        loggedFail = true;
      }
    }

    if (hRequest) WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);

    if (!g_stop.load()) {
      int64_t elapsed = NowSteadyMs() - cycleStart;
      int64_t waitMs = 3000 - elapsed;
      if (waitMs < 500) waitMs = 500;
      if (g_netChangeEvent) {
        WaitForSingleObject(g_netChangeEvent, static_cast<DWORD>(waitMs));
      } else {
        Sleep(static_cast<DWORD>(waitMs));
      }
    }
  }
}

LRESULT CALLBACK AgentMsgWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
  if (msg == kWmAgentCmd) {
    auto* cmd = reinterpret_cast<UiCommand*>(lParam);
    if (cmd) {
      switch (cmd->type) {
        case UiCommandType::kLock:
          g_lock.Show(cmd->body);
          break;
        case UiCommandType::kUnlock:
          g_lock.Hide();
          break;
        case UiCommandType::kToast:
          g_toast.ShowMessage(cmd->title, cmd->body);
          break;
        case UiCommandType::kBcastStart:
          g_viewer.ShowViewer();
          break;
        case UiCommandType::kBcastStop:
          g_viewer.HideViewer();
          break;
      }
      delete cmd;
    }
    return 0;
  }
  return DefWindowProcW(hwnd, msg, wParam, lParam);
}

}  // namespace

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int) {
  HANDLE hMutex = CreateMutexW(nullptr, TRUE, L"Local\\LabManagerCGenAgentSingleton");
  if (GetLastError() == ERROR_ALREADY_EXISTS) {
    if (hMutex) CloseHandle(hMutex);
    return 0;
  }

  lm::EnableDpiAwareness();
  g_cfg = lm::LoadSystemConfig();
  lm::InitGraphics();

  g_netChangeEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
  NotifyIpInterfaceChange(AF_INET, OnIpInterfaceChange, nullptr, FALSE, &g_hIpIfNotif);
  NotifyUnicastIpAddressChange(AF_INET, OnUnicastAddrChange, nullptr, FALSE, &g_hAddrNotif);

  WNDCLASSEXW wc{};
  wc.cbSize = sizeof(wc);
  wc.lpfnWndProc = AgentMsgWndProc;
  wc.hInstance = hInst;
  wc.lpszClassName = L"LabManagerCGenMsgLoop";
  RegisterClassExW(&wc);
  g_msgHwnd = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0,
                              HWND_MESSAGE, nullptr, hInst, nullptr);

  g_lock.Init(hInst, g_cfg.station_id);
  g_toast.Init(hInst);
  g_viewer.Init(hInst);

  std::thread netThread(NetworkLoop);
  std::thread capThread(ScreenCaptureLoop);
  std::thread discLockThread(DisconnectLockMonitorLoop);

  MSG msg{};
  while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
    TranslateMessage(&msg);
    DispatchMessageW(&msg);
  }

  g_stop.store(true);
  if (g_netChangeEvent) SetEvent(g_netChangeEvent);
  if (netThread.joinable()) netThread.join();
  if (capThread.joinable()) capThread.join();
  if (discLockThread.joinable()) discLockThread.join();

  if (g_hIpIfNotif) CancelMibChangeNotify2(g_hIpIfNotif);
  if (g_hAddrNotif) CancelMibChangeNotify2(g_hAddrNotif);
  if (g_netChangeEvent) CloseHandle(g_netChangeEvent);

  g_viewer.Shutdown();
  g_toast.Shutdown();
  g_lock.Shutdown();
  lm::ShutdownGraphics();
  if (hMutex) CloseHandle(hMutex);
  return 0;
}
