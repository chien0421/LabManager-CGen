#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <shellapi.h>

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
#include "agent/screen_stream.h"
#include "common/net_discovery.h"
#include "common/protocol.h"
#include "common/win_security.h"

namespace {

constexpr UINT kWmAgentCmd = WM_APP + 20;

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
std::atomic<bool> g_isPresentSource{false};
std::atomic<int> g_streamHeight{900};
std::atomic<uint64_t> g_lastFrameHash{0};

HWND g_msgHwnd = nullptr;
lm::LockOverlay g_lock;
lm::PopupToast g_toast;
lm::BroadcastViewer g_viewer;

std::mutex g_wsSendMutex;
HINTERNET g_hWebSocket = nullptr;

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

bool SendServicePipeRequest(const std::string& jsonReq) {
  HANDLE hPipe = CreateFileW(lm::kServicePipeName, GENERIC_READ | GENERIC_WRITE, 0,
                             nullptr, OPEN_EXISTING, 0, nullptr);
  if (hPipe == INVALID_HANDLE_VALUE) return false;

  DWORD mode = PIPE_READMODE_MESSAGE;
  SetNamedPipeHandleState(hPipe, &mode, nullptr, nullptr);

  DWORD written = 0;
  WriteFile(hPipe, jsonReq.c_str(), static_cast<DWORD>(jsonReq.size()), &written, nullptr);

  char resp[512] = {};
  DWORD bytesRead = 0;
  ReadFile(hPipe, resp, sizeof(resp) - 1, &bytesRead, nullptr);
  CloseHandle(hPipe);

  return std::string(resp, bytesRead).find("\"ok\":true") != std::string::npos;
}

bool WsSendMessage(WINHTTP_WEB_SOCKET_BUFFER_TYPE type, const void* data, DWORD len) {
  std::lock_guard<std::mutex> lock(g_wsSendMutex);
  if (!g_hWebSocket || !g_wsConnected.load()) return false;
  DWORD rc = WinHttpWebSocketSend(g_hWebSocket, type, const_cast<void*>(data), len);
  return rc == NO_ERROR;
}

void WsSendText(const std::string& text) {
  WsSendMessage(WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
                text.data(), static_cast<DWORD>(text.size()));
}

void WsSendBinary(const std::vector<uint8_t>& bin) {
  if (bin.empty()) return;
  WsSendMessage(WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE,
                bin.data(), static_cast<DWORD>(bin.size()));
}

void DownloadAndApplyOta(const std::string& urlPath, const std::string& sha256,
                         const std::string& newVersion) {
  std::wstring wHost = lm::Utf8ToWide(g_resolvedServerIp);
  std::wstring wPath = lm::Utf8ToWide(urlPath.empty() ? "/updates/lab_agent.exe" : urlPath);

  HINTERNET hSession = WinHttpOpen(L"LabManager-Agent-OTA/1.1",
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
      std::wstring dir = lm::GetCurrentExecutableDir();
      std::wstring stagedFile = dir + L"\\lab_agent_update.exe";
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
      }
    }
  }

  if (hRequest) WinHttpCloseHandle(hRequest);
  WinHttpCloseHandle(hConnect);
  WinHttpCloseHandle(hSession);
}

void HandleServerTextCommand(const std::string& msg) {
  std::string type = lm::JsonGetString(msg, "type");

  if (type == "lock") {
    std::string reason = lm::JsonGetString(msg, "reason", "Vui lòng chú ý lắng nghe bài giảng!");
    auto* cmd = new UiCommand{UiCommandType::kLock, L"", lm::Utf8ToWide(reason)};
    PostUiCommand(cmd);
  } else if (type == "unlock") {
    PostUiCommand(new UiCommand{UiCommandType::kUnlock, L"", L""});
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
  } else if (type == "zoom") {
    g_isZoomed.store(lm::JsonGetBool(msg, "active", false));
    g_lastFrameHash.store(0);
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

    for (int i = 0; i < 12 && !g_stop.load() && !g_isPresentSource.load() && !g_isZoomed.load(); ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  }
}

void NetworkLoop() {
  bool loggedFail = false;
  while (!g_stop.load()) {
    lm::DiscoveredServer disc = lm::DiscoverServerUdp(lm::kDiscoveryPort, 2200, g_cfg.auth_token);
    if (disc.found) {
      g_resolvedServerIp = disc.ip;
      g_resolvedServerPort = disc.port;
    } else {
      g_resolvedServerIp = g_cfg.server_ip;
      g_resolvedServerPort = g_cfg.server_port;
    }

    HINTERNET hSession = WinHttpOpen(L"LabManager-Agent/1.1",
                                     WINHTTP_ACCESS_TYPE_NO_PROXY, nullptr, nullptr, 0);
    if (!hSession) {
      Sleep(1000);
      continue;
    }

    DWORD timeoutMs = 30000;
    WinHttpSetTimeouts(hSession, 4000, 4000, timeoutMs, timeoutMs);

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
      Sleep(1000);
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
        if (!hWs && !loggedFail) {
          DWORD statusCode = 0, sLen = sizeof(statusCode);
          WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                              nullptr, &statusCode, &sLen, nullptr);
          lm::AppendDiagnosticLog(L"agent.log",
                                  "WebSocket upgrade failed host=" + g_resolvedServerIp +
                                  " http=" + std::to_string(statusCode) +
                                  " err=" + std::to_string(GetLastError()));
          loggedFail = true;
        }
        WinHttpCloseHandle(hRequest);
        hRequest = nullptr;

        if (hWs) {
          loggedFail = false;
          lm::AppendDiagnosticLog(L"agent.log",
                                  "Connected station=" + std::to_string(g_cfg.station_id) +
                                  " server=" + g_resolvedServerIp + ":" +
                                  std::to_string(g_resolvedServerPort) +
                                  (disc.found ? " (UDP)" : " (fallback)"));
          g_lastFrameHash.store(0);
          {
            std::lock_guard<std::mutex> lock(g_wsSendMutex);
            g_hWebSocket = hWs;
            g_wsConnected.store(true);
          }

          std::string hello = "{\"type\":\"hello\",\"station_id\":" +
                              std::to_string(g_cfg.station_id) +
                              ",\"version\":\"" + lm::JsonEscape(g_cfg.version) + "\"}";
          WsSendText(hello);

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

          {
            std::lock_guard<std::mutex> lock(g_wsSendMutex);
            g_wsConnected.store(false);
            g_hWebSocket = nullptr;
          }
          g_isZoomed.store(false);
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

    if (!g_stop.load()) Sleep(800);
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

  MSG msg{};
  while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
    TranslateMessage(&msg);
    DispatchMessageW(&msg);
  }

  g_stop.store(true);
  if (netThread.joinable()) netThread.join();
  if (capThread.joinable()) capThread.join();

  g_viewer.Shutdown();
  g_toast.Shutdown();
  g_lock.Shutdown();
  lm::ShutdownGraphics();
  if (hMutex) CloseHandle(hMutex);
  return 0;
}
