#include "common/net_discovery.h"
#include "common/protocol.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <chrono>
#include <mutex>
#include <thread>
#include <vector>

namespace lm {

namespace {

void EnsureWinsock() {
  static bool initialized = false;
  if (!initialized) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
      initialized = true;
    }
  }
}

void SendUdpToAllBroadcasts(SOCKET sock, const std::string& msg, uint16_t port) {
  sockaddr_in globalDest{};
  globalDest.sin_family = AF_INET;
  globalDest.sin_addr.s_addr = INADDR_BROADCAST;
  globalDest.sin_port = htons(port);
  sendto(sock, msg.c_str(), static_cast<int>(msg.size()), 0,
         reinterpret_cast<sockaddr*>(&globalDest), sizeof(globalDest));

  INTERFACE_INFO ifList[32] = {};
  DWORD bytesReturned = 0;
  if (WSAIoctl(sock, SIO_GET_INTERFACE_LIST, nullptr, 0, ifList, sizeof(ifList),
               &bytesReturned, nullptr, nullptr) == 0) {
    size_t count = bytesReturned / sizeof(INTERFACE_INFO);
    for (size_t i = 0; i < count; ++i) {
      DWORD flags = ifList[i].iiFlags;
      if (!(flags & IFF_UP) || (flags & IFF_LOOPBACK) || !(flags & IFF_BROADCAST)) continue;
      if (ifList[i].iiAddress.Address.sa_family != AF_INET) continue;

      uint32_t ip = ifList[i].iiAddress.AddressIn.sin_addr.s_addr;
      uint32_t mask = ifList[i].iiNetmask.AddressIn.sin_addr.s_addr;
      uint32_t directedBcast = (ip & mask) | (~mask);

      if (directedBcast != 0 && directedBcast != INADDR_BROADCAST) {
        sockaddr_in subDest{};
        subDest.sin_family = AF_INET;
        subDest.sin_addr.s_addr = directedBcast;
        subDest.sin_port = htons(port);
        sendto(sock, msg.c_str(), static_cast<int>(msg.size()), 0,
               reinterpret_cast<sockaddr*>(&subDest), sizeof(subDest));
      }
    }
  }
}

bool TryParseServerReply(SOCKET sock, const std::string& expectedLabCode, DiscoveredServer& out) {
  char buf[1024] = {};
  sockaddr_in sender{};
  int senderLen = sizeof(sender);
  int n = recvfrom(sock, buf, sizeof(buf) - 1, 0,
                   reinterpret_cast<sockaddr*>(&sender), &senderLen);
  if (n <= 0) return false;

  std::string payload(buf, static_cast<size_t>(n));
  std::string app = JsonGetString(payload, "app");
  if (app != "LAB_MANAGER" && app != "LabManager-CGen") return false;

  std::string pktLab = JsonGetString(payload, "lab");
  if (!expectedLabCode.empty() && !pktLab.empty() &&
      _stricmp(pktLab.c_str(), expectedLabCode.c_str()) != 0) {
    return false;
  }
  if (!expectedLabCode.empty() && pktLab.empty()) return false;
  if (expectedLabCode.empty() && !pktLab.empty()) return false;

  char ipStr[INET_ADDRSTRLEN] = {};
  inet_ntop(AF_INET, &sender.sin_addr, ipStr, sizeof(ipStr));
  out.ip = ipStr;
  out.port = static_cast<uint16_t>(JsonGetInt(payload, "port", kDefaultServerPort));
  out.lab_code = pktLab;
  out.source = "udp";
  out.found = !out.ip.empty();
  return out.found;
}

}  // namespace

bool ProbeTcpServer(const std::string& hostOrIp, uint16_t port, int timeoutMs,
                    std::string& outResolvedIp, const std::atomic<bool>* cancelFlag) {
  EnsureWinsock();
  std::string target = Trim(hostOrIp);
  if (target.empty()) return false;

  addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  std::string portStr = std::to_string(port);
  addrinfo* res = nullptr;
  if (getaddrinfo(target.c_str(), portStr.c_str(), &hints, &res) != 0 || !res) {
    return false;
  }

  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
  bool ok = false;

  for (addrinfo* p = res; p != nullptr && !ok; p = p->ai_next) {
    if (cancelFlag && cancelFlag->load()) break;
    SOCKET s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
    if (s == INVALID_SOCKET) continue;

    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    int rc = connect(s, p->ai_addr, static_cast<int>(p->ai_addrlen));
    bool connected = (rc == 0);

    if (!connected && WSAGetLastError() == WSAEWOULDBLOCK) {
      while (!connected) {
        if (cancelFlag && cancelFlag->load()) break;
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) break;
        long remMs = static_cast<long>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        long sliceMs = std::min(remMs, 150L);

        fd_set wfds{}, efds{};
        FD_ZERO(&wfds);
        FD_ZERO(&efds);
        FD_SET(s, &wfds);
        FD_SET(s, &efds);
        timeval tv{sliceMs / 1000, (sliceMs % 1000) * 1000};
        int sel = select(0, nullptr, &wfds, &efds, &tv);
        if (sel > 0) {
          if (FD_ISSET(s, &efds)) break;
          if (FD_ISSET(s, &wfds)) {
            int soErr = 0;
            int errLen = sizeof(soErr);
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &errLen) == 0 &&
                soErr == 0) {
              connected = true;
            }
            break;
          }
        } else if (sel < 0) {
          break;
        }
      }
    }

    if (connected) {
      char ipStr[INET_ADDRSTRLEN] = {};
      auto* sin = reinterpret_cast<sockaddr_in*>(p->ai_addr);
      if (inet_ntop(AF_INET, &sin->sin_addr, ipStr, sizeof(ipStr))) {
        outResolvedIp = ipStr;
      } else {
        outResolvedIp = target;
      }
      ok = true;
    }
    closesocket(s);
  }

  freeaddrinfo(res);
  return ok;
}

DiscoveredServer DiscoverServerUdp(uint16_t discoveryPort, int timeoutMs,
                                   const std::string& expectedLabCode,
                                   const std::atomic<bool>* cancelFlag) {
  EnsureWinsock();
  DiscoveredServer res;

  // Socket 1: Chủ động gửi Probe ra cổng 8888 và nhận trả lời unicast (vượt qua Firewall inbound của máy HS)
  SOCKET sockProbe = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (sockProbe != INVALID_SOCKET) {
    BOOL bcast = TRUE;
    setsockopt(sockProbe, SOL_SOCKET, SO_BROADCAST,
               reinterpret_cast<const char*>(&bcast), sizeof(bcast));
    sockaddr_in ephemeral{};
    ephemeral.sin_family = AF_INET;
    ephemeral.sin_addr.s_addr = INADDR_ANY;
    ephemeral.sin_port = 0;
    if (bind(sockProbe, reinterpret_cast<sockaddr*>(&ephemeral), sizeof(ephemeral)) != 0) {
      closesocket(sockProbe);
      sockProbe = INVALID_SOCKET;
    }
  }

  // Socket 2: Lắng nghe thụ động Broadcast cổng 8888 (phòng trường hợp server chỉ broadcast một chiều)
  SOCKET sockBcast = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (sockBcast != INVALID_SOCKET) {
    BOOL reuse = TRUE;
    setsockopt(sockBcast, SOL_SOCKET, SO_REUSEADDR,
               reinterpret_cast<const char*>(&reuse), sizeof(reuse));
    sockaddr_in bindAddr{};
    bindAddr.sin_family = AF_INET;
    bindAddr.sin_addr.s_addr = INADDR_ANY;
    bindAddr.sin_port = htons(discoveryPort);
    if (bind(sockBcast, reinterpret_cast<sockaddr*>(&bindAddr), sizeof(bindAddr)) != 0) {
      closesocket(sockBcast);
      sockBcast = INVALID_SOCKET;
    }
  }

  if (sockProbe == INVALID_SOCKET && sockBcast == INVALID_SOCKET) {
    return res;
  }

  std::string probeMsg = "{\"app\":\"LabManager-CGen-Probe\",\"lab\":\"" +
                         JsonEscape(expectedLabCode) + "\"}";
  if (sockProbe != INVALID_SOCKET) {
    SendUdpToAllBroadcasts(sockProbe, probeMsg, discoveryPort);
  }

  auto start = std::chrono::steady_clock::now();
  auto deadline = start + std::chrono::milliseconds(timeoutMs);
  bool secondProbeSent = false;
  bool thirdProbeSent = false;

  while (true) {
    if (cancelFlag && cancelFlag->load()) break;
    auto now = std::chrono::steady_clock::now();
    if (now >= deadline) break;

    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - start).count();
    if (!secondProbeSent && sockProbe != INVALID_SOCKET && elapsed >= 450) {
      SendUdpToAllBroadcasts(sockProbe, probeMsg, discoveryPort);
      secondProbeSent = true;
    }
    if (!thirdProbeSent && sockProbe != INVALID_SOCKET && elapsed >= 1200) {
      SendUdpToAllBroadcasts(sockProbe, probeMsg, discoveryPort);
      thirdProbeSent = true;
    }

    long remMs = static_cast<long>(
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
    if (remMs <= 0) break;
    long sliceMs = std::min(remMs, 150L);

    fd_set fds{};
    FD_ZERO(&fds);
    if (sockProbe != INVALID_SOCKET) FD_SET(sockProbe, &fds);
    if (sockBcast != INVALID_SOCKET) FD_SET(sockBcast, &fds);

    timeval tv{};
    tv.tv_sec = sliceMs / 1000;
    tv.tv_usec = (sliceMs % 1000) * 1000;

    int sel = select(0, &fds, nullptr, nullptr, &tv);
    if (sel > 0) {
      if (sockProbe != INVALID_SOCKET && FD_ISSET(sockProbe, &fds)) {
        if (TryParseServerReply(sockProbe, expectedLabCode, res)) break;
      }
      if (sockBcast != INVALID_SOCKET && FD_ISSET(sockBcast, &fds)) {
        if (TryParseServerReply(sockBcast, expectedLabCode, res)) break;
      }
    }
  }

  if (sockProbe != INVALID_SOCKET) closesocket(sockProbe);
  if (sockBcast != INVALID_SOCKET) closesocket(sockBcast);
  return res;
}

DiscoveredServer DiscoverServerParallel(const std::string& lastServerIp,
                                        const std::string& fallbackHost,
                                        uint16_t defaultPort,
                                        uint16_t discoveryPort,
                                        int timeoutMs,
                                        const std::string& expectedLabCode,
                                        const std::atomic<bool>* externalCancel) {
  EnsureWinsock();
  std::atomic<bool> localCancel{false};
  std::mutex resMutex;
  DiscoveredServer winner;

  auto isCancelled = [&]() -> bool {
    return localCancel.load() || (externalCancel && externalCancel->load());
  };

  // Nhánh 1: Unicast TCP 8000 song song tới LastServerIP (và fallbackHost nếu khác)
  std::thread unicastThread([&]() {
    std::vector<std::string> targets;
    std::string cleanLast = Trim(lastServerIp);
    std::string cleanFallback = Trim(fallbackHost);
    if (!cleanLast.empty()) targets.push_back(cleanLast);
    if (!cleanFallback.empty() && cleanFallback != cleanLast) targets.push_back(cleanFallback);

    for (const auto& t : targets) {
      if (isCancelled()) break;
      std::string resolved;
      if (ProbeTcpServer(t, defaultPort, std::min(timeoutMs, 1800), resolved, &localCancel)) {
        std::lock_guard<std::mutex> lock(resMutex);
        if (!winner.found) {
          winner.ip = resolved;
          winner.port = defaultPort;
          winner.lab_code = expectedLabCode;
          winner.source = (t == cleanLast) ? "unicast_last_ip" : "unicast_fallback";
          winner.found = true;
          localCancel.store(true);
        }
        break;
      }
    }
  });

  // Nhánh 2: UDP Broadcast 8888 song song
  std::thread udpThread([&]() {
    // Theo dõi cả externalCancel thông qua một cờ tổng hợp
    std::atomic<bool> udpCancel{false};
    std::thread watcher([&]() {
      while (!udpCancel.load()) {
        if (isCancelled()) {
          udpCancel.store(true);
          break;
        }
        Sleep(50);
      }
    });

    DiscoveredServer udpRes = DiscoverServerUdp(discoveryPort, timeoutMs, expectedLabCode, &udpCancel);
    udpCancel.store(true);
    if (watcher.joinable()) watcher.join();

    if (udpRes.found) {
      std::lock_guard<std::mutex> lock(resMutex);
      if (!winner.found) {
        winner = udpRes;
        localCancel.store(true);
      }
    }
  });

  if (unicastThread.joinable()) unicastThread.join();
  if (udpThread.joinable()) udpThread.join();
  return winner;
}

void BroadcastServerPresence(uint16_t serverPort, const std::string& labCode,
                             uint16_t discoveryPort) {
  EnsureWinsock();
  SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (sock == INVALID_SOCKET) return;

  BOOL bcast = TRUE;
  setsockopt(sock, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char*>(&bcast), sizeof(bcast));

  std::string msg = "{\"app\":\"LabManager-CGen\",\"port\":" + std::to_string(serverPort) +
                    ",\"lab\":\"" + JsonEscape(labCode) + "\"}";
  SendUdpToAllBroadcasts(sock, msg, discoveryPort);
  closesocket(sock);
}

void RunServerDiscoveryLoop(std::atomic<bool>& stopFlag, uint16_t serverPort,
                            std::string (*getLabCodeFn)(), uint16_t discoveryPort) {
  EnsureWinsock();
  SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (sock == INVALID_SOCKET) return;

  BOOL reuse = TRUE;
  setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));
  BOOL bcast = TRUE;
  setsockopt(sock, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char*>(&bcast), sizeof(bcast));

  sockaddr_in bindAddr{};
  bindAddr.sin_family = AF_INET;
  bindAddr.sin_addr.s_addr = INADDR_ANY;
  bindAddr.sin_port = htons(discoveryPort);
  bool bound = (bind(sock, reinterpret_cast<sockaddr*>(&bindAddr), sizeof(bindAddr)) == 0);

  auto nextBcast = std::chrono::steady_clock::now();

  while (!stopFlag.load()) {
    auto now = std::chrono::steady_clock::now();
    std::string labCode = getLabCodeFn ? getLabCodeFn() : "";
    std::string announce = "{\"app\":\"LabManager-CGen\",\"port\":" + std::to_string(serverPort) +
                           ",\"lab\":\"" + JsonEscape(labCode) + "\"}";

    if (now >= nextBcast) {
      SendUdpToAllBroadcasts(sock, announce, discoveryPort);
      nextBcast = now + std::chrono::milliseconds(1000);
    }

    if (bound) {
      fd_set fds{};
      FD_ZERO(&fds);
      FD_SET(sock, &fds);
      timeval tv{0, 200000};
      int sel = select(0, &fds, nullptr, nullptr, &tv);
      if (sel > 0 && FD_ISSET(sock, &fds)) {
        char buf[1024] = {};
        sockaddr_in sender{};
        int senderLen = sizeof(sender);
        int n = recvfrom(sock, buf, sizeof(buf) - 1, 0,
                         reinterpret_cast<sockaddr*>(&sender), &senderLen);
        if (n > 0) {
          std::string payload(buf, static_cast<size_t>(n));
          if (JsonGetString(payload, "app") == "LabManager-CGen-Probe") {
            std::string reqLab = JsonGetString(payload, "lab");
            if (_stricmp(reqLab.c_str(), labCode.c_str()) == 0) {
              sendto(sock, announce.c_str(), static_cast<int>(announce.size()), 0,
                     reinterpret_cast<sockaddr*>(&sender), senderLen);
            }
          }
        }
      }
    } else {
      Sleep(200);
    }
  }

  closesocket(sock);
}

}  // namespace lm
