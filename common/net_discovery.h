// Khai bao UDP Discovery cong 8888
#pragma once

#include <cstdint>
#include <string>

namespace lm {

struct DiscoveredServer {
  std::string ip;
  uint16_t port = 8000;
  bool found = false;
};

// Lắng nghe gói tin UDP Broadcast cổng 8888 từ máy Giáo viên
DiscoveredServer DiscoverServerUdp(uint16_t discoveryPort = 8888, int timeoutMs = 2500);

// Phát gói tin UDP Broadcast thông báo sự hiện diện của Server (dùng cho lab_server.exe)
void BroadcastServerPresence(uint16_t serverPort, uint16_t discoveryPort = 8888);

}  // namespace lm