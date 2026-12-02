#include "common/net_discovery.h"
#include "common/protocol.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <chrono>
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
}  // namespace

DiscoveredServer DiscoverServerUdp(uint16_t discoveryPort, int timeoutMs,
                                   const std::string& expectedLabCode) {
  EnsureWinsock();
  DiscoveredServer res;

  SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (sock == INVALID_SOCKET) return res;

  BOOL reuse = TRUE;
  setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

  sockaddr_in bindAddr{};
  bindAddr.sin_family = AF_INET;
  bindAddr.sin_addr.s_addr = INADDR_ANY;
  bindAddr.sin_port = htons(discoveryPort);

  if (bind(sock, reinterpret_cast<sockaddr*>(&bindAddr), sizeof(bindAddr)) == 0) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);

    while (true) {
      auto now = std::chrono::steady_clock::now();
      if (now >= deadline) break;

      long remMs = static_cast<long>(
          std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
      if (remMs <= 0) break;

      fd_set fds{};
      FD_ZERO(&fds);
      FD_SET(sock, &fds);

      timeval tv{};
      tv.tv_sec = remMs / 1000;
      tv.tv_usec = (remMs % 1000) * 1000;

      int sel = select(0, &fds, nullptr, nullptr, &tv);
      if (sel <= 0) break;

      char buf[1024] = {};
      sockaddr_in sender{};
      int senderLen = sizeof(sender);
      int n = recvfrom(sock, buf, sizeof(buf) - 1, 0,
                       reinterpret_cast<sockaddr*>(&sender), &senderLen);
      if (n <= 0) continue;

      std::string payload(buf, static_cast<size_t>(n));
      std::string app = JsonGetString(payload, "app");
      if (app != "LAB_MANAGER" && app != "LabManager-CGen") continue;

      std::string pktLab = JsonGetString(payload, "lab");
      if (!expectedLabCode.empty() && pktLab != expectedLabCode) continue;
      if (expectedLabCode.empty() && !pktLab.empty()) continue;

      char ipStr[INET_ADDRSTRLEN] = {};
      inet_ntop(AF_INET, &sender.sin_addr, ipStr, sizeof(ipStr));
      res.ip = ipStr;
      res.port = static_cast<uint16_t>(JsonGetInt(payload, "port", kDefaultServerPort));
      res.lab_code = pktLab;
      res.found = !res.ip.empty();
      if (res.found) break;
    }
  }

  closesocket(sock);
  return res;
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

  // Phát tới 255.255.255.255
  sockaddr_in globalDest{};
  globalDest.sin_family = AF_INET;
  globalDest.sin_addr.s_addr = INADDR_BROADCAST;
  globalDest.sin_port = htons(discoveryPort);
  sendto(sock, msg.c_str(), static_cast<int>(msg.size()), 0,
         reinterpret_cast<sockaddr*>(&globalDest), sizeof(globalDest));

  // Phát tới địa chỉ subnet broadcast của từng card mạng IPv4 đang hoạt động (tránh lỗi đa NIC)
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
        subDest.sin_port = htons(discoveryPort);
        sendto(sock, msg.c_str(), static_cast<int>(msg.size()), 0,
               reinterpret_cast<sockaddr*>(&subDest), sizeof(subDest));
      }
    }
  }

  closesocket(sock);
}

}  // namespace lm
