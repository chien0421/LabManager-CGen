#pragma once

#include <windows.h>
#include <string>

namespace lm {

class LockOverlay {
 public:
  bool Init(HINSTANCE hInst, int stationId);
  void Shutdown();

  void Show(const std::wstring& reason = L"Vui lòng chú ý lắng nghe bài giảng!");
  void Hide();
  bool IsLocked() const { return locked_; }

 private:
  static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
  static LRESULT CALLBACK LowLevelKeyboardProc(int nCode, WPARAM wParam, LPARAM lParam);

  HWND hwnd_ = nullptr;
  HHOOK kbHook_ = nullptr;
  int stationId_ = 1;
  bool locked_ = false;
  std::wstring reason_ = L"Vui lòng chú ý lắng nghe bài giảng!";
};

}  // namespace lm