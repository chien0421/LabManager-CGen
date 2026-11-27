#pragma once

#include <windows.h>
#include <string>

namespace lm {

class PopupToast {
 public:
  bool Init(HINSTANCE hInst);
  void Shutdown();
  void ShowMessage(const std::wstring& title, const std::wstring& body, int durationSec = 8);

 private:
  static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);

  HWND hwnd_ = nullptr;
  std::wstring title_;
  std::wstring body_;
};

}  // namespace lm