// Khai bao UDP Discovery cong 8888 (Active Probe xuyen Firewall + Passive Broadcast da card mang)
#pragma once

#include <atomic>
#include <cstdint>
#include <string>

namespace lm {

struct DiscoveredServer {
  std::string ip;
  uint16_t port = 8000;
  std::string lab_code;
  bool found = false;
};

// Máy học sinh: Chủ động gửi UDP Probe + lắng nghe Broadcast cổng 8888 từ máy Giáo viên
DiscoveredServer DiscoverServerUdp(uint16_t discoveryPort = 8888, int timeoutMs = 2200,
                                   const std::string& expectedLabCode = "");

// Phát gói tin UDP Broadcast qua tất cả card mạng IPv4 (dùng cho lab_server.exe)
void BroadcastServerPresence(uint16_t serverPort, const std::string& labCode = "",
                             uint16_t discoveryPort = 8888);

// Máy Giáo viên: Vừa phát Broadcast định kỳ vừa lắng nghe & trả lời tức thì gói UDP Probe từ học sinh
void RunServerDiscoveryLoop(std::atomic<bool>& stopFlag, uint16_t serverPort,
                            std::string (*getLabCodeFn)(), uint16_t discoveryPort = 8888);

}  // namespace lm
