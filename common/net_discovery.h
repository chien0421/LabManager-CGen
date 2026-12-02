// Khai bao UDP Discovery cong 8888 (ho tro da card mang & phan biet ma phong)
#pragma once

#include <cstdint>
#include <string>

namespace lm {

struct DiscoveredServer {
  std::string ip;
  uint16_t port = 8000;
  std::string lab_code;
  bool found = false;
};

// Lắng nghe gói tin UDP Broadcast cổng 8888 từ máy Giáo viên
DiscoveredServer DiscoverServerUdp(uint16_t discoveryPort = 8888, int timeoutMs = 2000,
                                   const std::string& expectedLabCode = "");

// Phát gói tin UDP Broadcast qua tất cả card mạng IPv4 (dùng cho lab_server.exe)
void BroadcastServerPresence(uint16_t serverPort, const std::string& labCode = "",
                             uint16_t discoveryPort = 8888);

}  // namespace lm
