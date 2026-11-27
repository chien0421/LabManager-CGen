// HTTP & WebSocket Server C++ tren may Giao vien + Quan ly OTA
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

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "agent/screen_stream.h"
#include "common/net_discovery.h"
#include "common/protocol.h"
#include "common/win_security.h"

namespace {

constexpr int kMaxStations = 36;
constexpr uint16_t kServerPort = 8000;
constexpr char kCurrentServerVersion[] = "1.0.0";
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
  std::string version = "1.0.0";
  std::string ip;
  std::vector<uint8_t> lastThumb;
  std::mutex sendMutex;
};

std::mutex g_stationsMutex;
StationState g_stations[kMaxStations + 1];

std::mutex g_dashMutex;
std::vector<SOCKET> g_dashSockets;

std::atomic<bool> g_stopServer{false};
std::atomic<bool> g_netLocked{true};
std::atomic<bool> g_teacherBroadcasting{false};
std::atomic<int> g_studentPresentId{0};
std::atomic<int> g_zoomedStationId{0};
std::atomic<int> g_targetFps{30};

std::string g_authToken;
std::string g_latestAvailableVersion = kCurrentServerVersion;
std::string g_otaAgentSha256;

// --- Tiện ích Base64 & SHA-1 phục vụ WebSocket Handshake RFC 6455 ---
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

// Gửi khung WebSocket (opcode 0x01 = Text, 0x02 = Binary)
bool WsSendFrame(SOCKET s, uint8_t opcode, const void* payload, size_t len) {
  if (s == INVALID_SOCKET) return false;
  std::vector<uint8_t> header;
  header.push_back(static_cast<uint8_t>(0x80 | (opcode & 0x0F)));
  if (len <= 125) {
    header.push_back(static_cast<uint8_t>(len));
  } else if (len <= 65535) {
    header.push_back(126);
    header.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
    header.push_back(static_cast<uint8_t>(len & 0xFF));
  } else {
    header.push_back(127);
    for (int i = 7; i >= 0; --i) {
      header.push_back(static_cast<uint8_t>((static_cast<uint64_t>(len) >> (i * 8)) & 0xFF));
    }
  }
  if (!SendAll(s, header.data(), header.size())) return false;
  if (len > 0 && !SendAll(s, payload, len)) return false;
  return true;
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
      closesocket(*it);
      it = g_dashSockets.erase(it);
    } else {
      ++it;
    }
  }
}

void NotifyDashboardsBinary(int stationId, const std::vector<uint8_t>& jpeg) {
  if (jpeg.empty()) return;
  // Gắn 1 byte stationId ở đầu gói nhị phân để trình duyệt biết ảnh của máy nào
  std::vector<uint8_t> pkt(1 + jpeg.size());
  pkt[0] = static_cast<uint8_t>(stationId);
  std::memcpy(pkt.data() + 1, jpeg.data(), jpeg.size());

  std::lock_guard<std::mutex> lock(g_dashMutex);
  for (auto it = g_dashSockets.begin(); it != g_dashSockets.end();) {
    if (!WsSendFrame(*it, 0x02, pkt.data(), pkt.size())) {
      closesocket(*it);
      it = g_dashSockets.erase(it);
    } else {
      ++it;
    }
  }
}

std::string BuildStatusJson() {
  std::ostringstream oss;
  oss << "{\"type\":\"status\",\"server_version\":\"" << kCurrentServerVersion
      << "\",\"latest_version\":\"" << lm::JsonEscape(g_latestAvailableVersion)
      << "\",\"net_locked\":" << (g_netLocked.load() ? "true" : "false")
      << ",\"teacher_bcast\":" << (g_teacherBroadcasting.load() ? "true" : "false")
      << ",\"student_present\":" << g_studentPresentId.load()
      << ",\"fps\":" << g_targetFps.load() << ",\"stations\":[";

  for (int i = 1; i <= kMaxStations; ++i) {
    if (i > 1) oss << ",";
    std::lock_guard<std::mutex> lock(g_stations[i].sendMutex);
    oss << "{\"id\":" << i
        << ",\"online\":" << (g_stations[i].online ? "true" : "false")
        << ",\"locked\":" << (g_stations[i].locked ? "true" : "false")
        << ",\"version\":\"" << lm::JsonEscape(g_stations[i].version) << "\""
        << ",\"ip\":\"" << lm::JsonEscape(g_stations[i].ip) << "\"}";
  }
  oss << "]}";
  return oss.str();
}

// --- Kiểm tra & tải gói cập nhật OTA từ GitHub Releases về thư mục updates/ ---
std::string HttpGetString(const wchar_t* host, const wchar_t* path) {
  std::string result;
  HINTERNET hSession = WinHttpOpen(L"LabManager-Server-OTA/1.0",
                                   WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, nullptr, nullptr, 0);
  if (!hSession) return result;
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
  if (outVersion.empty()) outVersion = kCurrentServerVersion;

  std::wstring dir = lm::GetCurrentExecutableDir() + L"\\updates";
  CreateDirectoryW(dir.c_str(), nullptr);
  std::wstring destFile = dir + L"\\lab_agent.exe";

  HINTERNET hSession = WinHttpOpen(L"LabManager-Server-OTA/1.0",
                                   WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, nullptr, nullptr, 0);
  if (!hSession) return false;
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
          HANDLE hFile = CreateFileW(destFile.c_str(), GENERIC_WRITE, 0, nullptr,
                                     CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
          if (hFile != INVALID_HANDLE_VALUE) {
            DWORD avail = 0;
            while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
              std::vector<uint8_t> buf(avail);
              DWORD readBytes = 0;
              if (WinHttpReadData(hReq, buf.data(), avail, &readBytes) && readBytes > 0) {
                DWORD written = 0;
                WriteFile(hFile, buf.data(), readBytes, &written, nullptr);
              } else {
                break;
              }
            }
            CloseHandle(hFile);
            outSha256 = lm::ComputeFileSha256(destFile);
            ok = !outSha256.empty();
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

// --- Luồng phát UDP Discovery & Luồng chiếu màn hình Giáo viên ---
void DiscoveryThread() {
  while (!g_stopServer.load()) {
    lm::BroadcastServerPresence(kServerPort, lm::kDiscoveryPort);
    for (int i = 0; i < 20 && !g_stopServer.load(); ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  }
}

void TeacherBroadcastThread() {
  while (!g_stopServer.load()) {
    if (g_teacherBroadcasting.load()) {
      int fps = g_targetFps.load();
      auto frame = lm::CaptureScreenJpeg(1600, 900, 75);
      if (!frame.empty()) {
        BroadcastToAllStationsBinary(frame, 0);
      }
      int delayMs = 1000 / (fps > 0 ? fps : 30);
      std::this_thread::sleep_for(std::chrono::milliseconds(delayMs));
    } else {
      std::this_thread::sleep_for(std::chrono::milliseconds(150));
    }
  }
}

// --- Xử lý vòng lặp WebSocket cho máy Học sinh ---
void HandleStationWebSocket(SOCKET sock, int stationId, const std::string& clientIp) {
  {
    std::lock_guard<std::mutex> lock(g_stations[stationId].sendMutex);
    if (g_stations[stationId].sock != INVALID_SOCKET && g_stations[stationId].sock != sock) {
      closesocket(g_stations[stationId].sock);
    }
    g_stations[stationId].id = stationId;
    g_stations[stationId].sock = sock;
    g_stations[stationId].online = true;
    g_stations[stationId].ip = clientIp;
  }

  // Đồng bộ ngay trạng thái hiện tại của lớp cho máy vừa kết nối
  SendToStationText(stationId, std::string("{\"type\":\"net_lock\",\"restrict\":") +
                                   (g_netLocked.load() ? "true}" : "false}"));
  if (g_stations[stationId].locked) {
    SendToStationText(stationId, "{\"type\":\"lock\"}");
  }
  if (g_teacherBroadcasting.load() ||
      (g_studentPresentId.load() > 0 && g_studentPresentId.load() != stationId)) {
    SendToStationText(stationId, "{\"type\":\"bcast_start\"}");
  }
  NotifyDashboardsText(BuildStatusJson());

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
      break;  // Close
    } else if (opcode == 0x09) {
      std::lock_guard<std::mutex> lock(g_stations[stationId].sendMutex);
      WsSendFrame(sock, 0x0A, payload.data(), payload.size());  // Pong
    } else if (opcode == 0x01 && fin) {
      std::string text(reinterpret_cast<const char*>(payload.data()), payload.size());
      std::string type = lm::JsonGetString(text, "type");
      if (type == "hello") {
        std::string ver = lm::JsonGetString(text, "version", "1.0.0");
        {
          std::lock_guard<std::mutex> lock(g_stations[stationId].sendMutex);
          g_stations[stationId].version = ver;
        }
        // Nếu Server đã tải sẵn bản Agent mới hơn trong updates/, đẩy lệnh cập nhật ngay
        if (!g_otaAgentSha256.empty() && ver != g_latestAvailableVersion) {
          std::string otaCmd = "{\"type\":\"ota_update\",\"url\":\"/updates/lab_agent.exe\",\"sha256\":\"" +
                               g_otaAgentSha256 + "\",\"version\":\"" + g_latestAvailableVersion + "\"}";
          SendToStationText(stationId, otaCmd);
        }
        NotifyDashboardsText(BuildStatusJson());
      }
    } else if (opcode == 0x02 && fin) {
      {
        std::lock_guard<std::mutex> lock(g_stations[stationId].sendMutex);
        g_stations[stationId].lastThumb = payload;
      }
      NotifyDashboardsBinary(stationId, payload);

      // Nếu máy học sinh này đang được chọn chiếu mẫu cho cả lớp -> phát tiếp tới 35 máy còn lại
      if (g_studentPresentId.load() == stationId) {
        BroadcastToAllStationsBinary(payload, stationId);
      }
    }
  }

  {
    std::lock_guard<std::mutex> lock(g_stations[stationId].sendMutex);
    if (g_stations[stationId].sock == sock) {
      g_stations[stationId].online = false;
      g_stations[stationId].sock = INVALID_SOCKET;
    }
  }
  if (g_studentPresentId.load() == stationId) {
    g_studentPresentId.store(0);
    BroadcastToAllStationsText("{\"type\":\"bcast_stop\"}");
  }
  closesocket(sock);
  NotifyDashboardsText(BuildStatusJson());
}

// --- Xử lý vòng lặp WebSocket cho trình duyệt Giáo viên ---
void HandleDashboardWebSocket(SOCKET sock) {
  {
    std::lock_guard<std::mutex> lock(g_dashMutex);
    g_dashSockets.push_back(sock);
  }
  std::string initStatus = BuildStatusJson();
  WsSendFrame(sock, 0x01, initStatus.data(), initStatus.size());

  while (!g_stopServer.load()) {
    uint8_t hdr[2] = {};
    if (!RecvAll(sock, hdr, 2)) break;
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
    uint8_t mask[4] = {};
    if (masked && !RecvAll(sock, mask, 4)) break;
    std::vector<uint8_t> payload(static_cast<size_t>(len));
    if (len > 0 && !RecvAll(sock, payload.data(), payload.size())) break;
    if (masked) {
      for (size_t i = 0; i < payload.size(); ++i) payload[i] ^= mask[i % 4];
    }
    if (opcode == 0x08) break;
    if (opcode == 0x09) WsSendFrame(sock, 0x0A, payload.data(), payload.size());
  }

  {
    std::lock_guard<std::mutex> lock(g_dashMutex);
    g_dashSockets.erase(std::remove(g_dashSockets.begin(), g_dashSockets.end(), sock),
                        g_dashSockets.end());
  }
  closesocket(sock);
}

// --- Phục vụ tệp tĩnh & REST API điều khiển ---
std::string ReadFileBytes(const std::wstring& path) {
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs) return "";
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

void SendHttpResponse(SOCKET s, int code, const std::string& contentType, const std::string& body) {
  std::string statusText = (code == 200) ? "OK" : (code == 404 ? "Not Found" : "Bad Request");
  std::ostringstream hdr;
  hdr << "HTTP/1.1 " << code << " " << statusText << "\r\n"
      << "Content-Type: " << contentType << "\r\n"
      << "Content-Length: " << body.size() << "\r\n"
      << "Access-Control-Allow-Origin: *\r\n"
      << "Cache-Control: no-store\r\n"
      << "Connection: close\r\n\r\n";
  std::string h = hdr.str();
  SendAll(s, h.data(), h.size());
  if (!body.empty()) SendAll(s, body.data(), body.size());
}

void HandleClientConnection(SOCKET clientSock, std::string clientIp) {
  std::string reqHeader;
  char ch = 0;
  while (reqHeader.size() < 16384) {
    int n = recv(clientSock, &ch, 1, 0);
    if (n <= 0) {
      closesocket(clientSock);
      return;
    }
    reqHeader.push_back(ch);
    if (reqHeader.size() >= 4 &&
        reqHeader.compare(reqHeader.size() - 4, 4, "\r\n\r\n") == 0) {
      break;
    }
  }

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
      std::transform(k.begin(), k.end(), k.begin(), ::tolower);
      headers[k] = v;
    }
  }

  std::string body;
  if (headers.count("content-length")) {
    size_t bodyLen = static_cast<size_t>(std::strtoull(headers["content-length"].c_str(), nullptr, 10));
    if (bodyLen > 0 && bodyLen <= 2 * 1024 * 1024) {
      body.resize(bodyLen);
      RecvAll(clientSock, body.data(), bodyLen);
    }
  }

  // 1. Nâng cấp kết nối WebSocket (/ws/dashboard hoặc /ws/<1..36>)
  if (headers.count("sec-websocket-key")) {
    std::string acceptKey = ComputeWebSocketAccept(headers["sec-websocket-key"]);
    std::string hs =
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Accept: " + acceptKey + "\r\n\r\n";
    SendAll(clientSock, hs.data(), hs.size());

    if (path == "/ws/dashboard") {
      HandleDashboardWebSocket(clientSock);
      return;
    }
    if (path.rfind("/ws/", 0) == 0) {
      int stId = std::atoi(path.substr(4).c_str());
      if (stId >= 1 && stId <= kMaxStations) {
        HandleStationWebSocket(clientSock, stId, clientIp);
        return;
      }
    }
    closesocket(clientSock);
    return;
  }

  std::wstring exeDir = lm::GetCurrentExecutableDir();

  // 2. Giao diện Web Dashboard & Sơ đồ lớp
  if (path == "/" || path == "/index.html") {
    std::string html = ReadFileBytes(exeDir + L"\\web\\index.html");
    if (html.empty()) html = "<h1>LabManager-CGen Server Ready</h1><p>Missing web/index.html</p>";
    SendHttpResponse(clientSock, 200, "text/html; charset=utf-8", html);
  } else if (path == "/sodo" || path == "/sodo.html") {
    std::string html = ReadFileBytes(exeDir + L"\\web\\sodo.html");
    if (html.empty()) html = "<h1>Missing web/sodo.html</h1>";
    SendHttpResponse(clientSock, 200, "text/html; charset=utf-8", html);
  } else if (path == "/pac/block") {
    // Chỉ cho phép truy cập nội bộ phòng máy & Canvas LMS
    std::string pac =
        "function FindProxyForURL(url, host) {\n"
        "  if (isPlainHostName(host) || shExpMatch(host, '*.local') ||\n"
        "      isInNet(host, '10.0.0.0', '255.0.0.0') ||\n"
        "      isInNet(host, '172.16.0.0', '255.240.0.0') ||\n"
        "      isInNet(host, '192.168.0.0', '255.255.0.0') ||\n"
        "      shExpMatch(host, '*instructure.com') ||\n"
        "      shExpMatch(host, '*vinschool.edu.vn')) {\n"
        "    return 'DIRECT';\n"
        "  }\n"
        "  return 'PROXY 127.0.0.1:9';\n"
        "}\n";
    SendHttpResponse(clientSock, 200, "application/x-ns-proxy-autoconfig", pac);
  } else if (path == "/pac/open") {
    std::string pac = "function FindProxyForURL(url, host) { return 'DIRECT'; }\n";
    SendHttpResponse(clientSock, 200, "application/x-ns-proxy-autoconfig", pac);
  } else if (path == "/updates/lab_agent.exe") {
    std::string bin = ReadFileBytes(exeDir + L"\\updates\\lab_agent.exe");
    if (bin.empty()) {
      SendHttpResponse(clientSock, 404, "text/plain", "No update staged");
    } else {
      SendHttpResponse(clientSock, 200, "application/octet-stream", bin);
    }
  } else if (path == "/api/status") {
    SendHttpResponse(clientSock, 200, "application/json; charset=utf-8", BuildStatusJson());
  } else if (path == "/api/command" && method == "POST") {
    std::string action = lm::JsonGetString(body, "action");
    int target = lm::JsonGetInt(body, "target", 0);  // 0 = tất cả máy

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
      g_netLocked.store(restrict);
      BroadcastToAllStationsText(std::string("{\"type\":\"net_lock\",\"restrict\":") +
                                 (restrict ? "true}" : "false}"));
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
    } else if (action == "bcast_teacher_start") {
      int prevSt = g_studentPresentId.exchange(0);
      if (prevSt > 0) SendToStationText(prevSt, "{\"type\":\"present_stop\"}");
      g_teacherBroadcasting.store(true);
      BroadcastToAllStationsText("{\"type\":\"bcast_start\"}");
    } else if (action == "bcast_student_start" && target >= 1 && target <= kMaxStations) {
      g_teacherBroadcasting.store(false);
      int prevSt = g_studentPresentId.exchange(target);
      if (prevSt > 0 && prevSt != target) SendToStationText(prevSt, "{\"type\":\"present_stop\"}");
      int fps = g_targetFps.load();
      SendToStationText(target, "{\"type\":\"present_start\",\"fps\":" + std::to_string(fps) + "}");
      BroadcastToAllStationsText("{\"type\":\"bcast_start\"}", target);
    } else if (action == "bcast_stop") {
      g_teacherBroadcasting.store(false);
      int prevSt = g_studentPresentId.exchange(0);
      if (prevSt > 0) SendToStationText(prevSt, "{\"type\":\"present_stop\"}");
      BroadcastToAllStationsText("{\"type\":\"bcast_stop\"}");
    } else if (action == "fps") {
      int fps = std::clamp(lm::JsonGetInt(body, "fps", 30), 1, 60);
      g_targetFps.store(fps);
      int curSt = g_studentPresentId.load();
      if (curSt > 0) {
        SendToStationText(curSt, "{\"type\":\"fps\",\"fps\":" + std::to_string(fps) + "}");
      }
    } else if (action == "shutdown" || action == "restart") {
      std::string cmd = std::string("{\"type\":\"") + action + "\"}";
      if (target == 0) BroadcastToAllStationsText(cmd);
      else SendToStationText(target, cmd);
    } else if (action == "ota_sync") {
      std::string sha, ver;
      if (DownloadLatestAgentFromGithub(sha, ver)) {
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
    std::wstring sodoJsonPath = exeDir + L"\\students_map.json";
    if (method == "POST") {
      std::ofstream ofs(sodoJsonPath, std::ios::binary);
      ofs << body;
      SendHttpResponse(clientSock, 200, "application/json", "{\"ok\":true}");
    } else {
      std::string data = ReadFileBytes(sodoJsonPath);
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
  WSADATA wsa{};
  if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
    printf("Loi khoi tao Winsock2.\n");
    return 1;
  }

  lm::InitGraphics();
  lm::SystemConfig sysCfg = lm::LoadSystemConfig();
  g_authToken = sysCfg.auth_token;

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
  std::thread bcastThread(TeacherBroadcastThread);

  printf("==========================================================\n");
  printf("  LabManager-CGen Server v%s dang chay tai cong %d\n", kCurrentServerVersion, kServerPort);
  printf("  Mo trinh duyet: http://localhost:%d\n", kServerPort);
  printf("==========================================================\n");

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
  if (bcastThread.joinable()) bcastThread.join();
  lm::ShutdownGraphics();
  WSACleanup();
  return 0;
}