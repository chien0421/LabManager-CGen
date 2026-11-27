#pragma once

#include <windows.h>
#include <cstdint>
#include <mutex>
#include <vector>

namespace lm {

// Khởi tạo / giải phóng GDI+
void InitGraphics();
void ShutdownGraphics();

// Chụp màn hình hiện tại (kèm con trỏ chuột), thu phóng về maxWidth x maxHeight và nén JPEG trên RAM
std::vector<uint8_t> CaptureScreenJpeg(int maxWidth, int maxHeight, int quality);

// Cửa sổ trình chiếu toàn màn hình (nhận luồng màn hình Giáo viên hoặc Học sinh mẫu)
class BroadcastViewer {
 public:
  bool Init(HINSTANCE hInst);
  void Shutdown();

  void ShowViewer();
  void HideViewer();
  bool IsVisible() const { return visible_; }

  void PushJpegFrame(const uint8_t* data, size_t size);

 private:
  static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);

  HWND hwnd_ = nullptr;
  bool visible_ = false;
  std::mutex frameMutex_;
  std::vector<uint8_t> currentJpeg_;
};

}  // namespace lm