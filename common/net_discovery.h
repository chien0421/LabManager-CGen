// Khai bao UDP Discovery cong 8888 + Unicast TCP Probe song song chong loi Cold Boot
#pragma once

#include <atomic>
#include <cstdint>
#include <string>

namespace lm {

struct DiscoveredServer {
  std::string ip;
  uint16_t port = 8000;
  std::string lab_code;
  std::string source;  // "udp" hoac "unicast"
  bool found = false;
};

// Kiểm tra nhanh kết nối TCP Unicast tới hostOrIp:port (không chặn quá timeoutMs)
bool ProbeTcpServer(const std::string& hostOrIp, uint16_t port, int timeoutMs,
                    std::string& outResolvedIp, const std::atomic<bool>* cancelFlag = nullptr);

// Máy học sinh: Chủ động gửi UDP Probe + lắng nghe Broadcast cổng 8888 từ máy Giáo viên
DiscoveredServer DiscoverServerUdp(uint16_t discoveryPort = 8888, int timeoutMs = 2200,
                                   const std::string& expectedLabCode = "",
                                   const std::atomic<bool>* cancelFlag = nullptr);

// Máy học sinh: Chạy song song Unicast TCP 8000 (LastServerIP / fallback) + UDP Broadcast 8888
DiscoveredServer DiscoverServerParallel(const std::string& lastServerIp,
                                        const std::string& fallbackHost,
                                        uint16_t defaultPort,
                                        uint16_t discoveryPort,
                                        int timeoutMs,
                                        const std::string& expectedLabCode,
                                        const std::atomic<bool>* externalCancel = nullptr);

// Phát gói tin UDP Broadcast qua tất cả card mạng IPv4 (dùng cho lab_server.exe)
void BroadcastServerPresence(uint16_t serverPort, const std::string& labCode = "",
                             uint16_t discoveryPort = 8888);

// Máy Giáo viên: Vừa phát Broadcast định kỳ vừa lắng nghe & trả lời tức thì gói UDP Probe từ học sinh
void RunServerDiscoveryLoop(std::atomic<bool>& stopFlag, uint16_t serverPort,
                            std::string (*getLabCodeFn)(), uint16_t discoveryPort = 8888);

}  // namespace lm
