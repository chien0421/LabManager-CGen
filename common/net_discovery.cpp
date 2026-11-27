#include "common/net_discovery.h"
#include "common/protocol.h"

#include <winsock2.h>
#include <ws2tcpip.h>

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

DiscoveredServer DiscoverServerUdp(uint16_t discoveryPort, int timeoutMs) {
  EnsureWinsock();
  DiscoveredServer res;

  SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (sock == INVALID_SOCKET) return res;

  BOOL reuse = TRUE;
  setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

  DWORD tv = static_cast<DWORD>(timeoutMs);
  setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));

  sockaddr_in bindAddr{};
  bindAddr.sin_family = AF_INET;
  bindAddr.sin_addr.s_addr = INADDR_ANY;
  bindAddr.sin_port = htons(discoveryPort);

  if (bind(sock, reinterpret_cast<sockaddr*>(&bindAddr), sizeof(bindAddr)) == 0) {
    char buf[1024] = {};
    sockaddr_in sender{};
    int senderLen = sizeof(sender);
    int n = recvfrom(sock, buf, sizeof(buf) - 1, 0,
                     reinterpret_cast<sockaddr*>(&sender), &senderLen);
    if (n > 0) {
      std::string payload(buf, static_cast<size_t>(n));
      std::string app = JsonGetString(payload, "app");
      if (app == "LAB_MANAGER" || app == "LabManager-CGen") {
        char ipStr[INET_ADDRSTRLEN] = {};
        inet_ntop(AF_INET, &sender.sin_addr, ipStr, sizeof(ipStr));
        res.ip = ipStr;
        res.port = static_cast<uint16_t>(JsonGetInt(payload, "port", 8000));
        res.found = !res.ip.empty();
      }
    }
  }

  closesocket(sock);
  return res;
}

void BroadcastServerPresence(uint16_t serverPort, uint16_t discoveryPort) {
  EnsureWinsock();
  SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (sock == INVALID_SOCKET) return;

  BOOL bcast = TRUE;
  setsockopt(sock, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char*>(&bcast), sizeof(bcast));

  std::string msg = "{\"app\":\"LabManager-CGen\",\"port\":" + std::to_string(serverPort) + "}";

  sockaddr_in dest{};
  dest.sin_family = AF_INET;
  dest.sin_addr.s_addr = INADDR_BROADCAST;
  dest.sin_port = htons(discoveryPort);

  sendto(sock, msg.c_str(), static_cast<int>(msg.size()), 0,
         reinterpret_cast<sockaddr*>(&dest), sizeof(dest));

  closesocket(sock);
}

}  // namespace lm