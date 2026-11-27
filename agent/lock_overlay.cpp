// Man hinh khoa toan cuc + Low-Level Keyboard Hook
#include "agent/lock_overlay.h"

#include <cstdio>

namespace lm {

namespace {
LockOverlay* g_instance = nullptr;
constexpr wchar_t kLockClassName[] = L"LabManagerCGenLockClass";
}  // namespace

bool LockOverlay::Init(HINSTANCE hInst, int stationId) {
  g_instance = this;
  stationId_ = stationId;

  WNDCLASSEXW wc{};
  wc.cbSize = sizeof(wc);
  wc.lpfnWndProc = WndProc;
  wc.hInstance = hInst;
  wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
  wc.lpszClassName = kLockClassName;
  RegisterClassExW(&wc);

  int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
  int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
  int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
  int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);

  hwnd_ = CreateWindowExW(
      WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
      kLockClassName,
      L"LabManager Lock",
      WS_POPUP,
      vx, vy, vw, vh,
      nullptr, nullptr, hInst, nullptr);

  kbHook_ = SetWindowsHookExW(WH_KEYBOARD_LL, LowLevelKeyboardProc, hInst, 0);
  return hwnd_ != nullptr;
}

void LockOverlay::Shutdown() {
  if (kbHook_) {
    UnhookWindowsHookEx(kbHook_);
    kbHook_ = nullptr;
  }
  if (hwnd_) {
    DestroyWindow(hwnd_);
    hwnd_ = nullptr;
  }
  g_instance = nullptr;
}

void LockOverlay::Show(const std::wstring& reason) {
  if (!reason.empty()) reason_ = reason;
  locked_ = true;
  if (!hwnd_) return;

  int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
  int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
  int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
  int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);

  SetWindowPos(hwnd_, HWND_TOPMOST, vx, vy, vw, vh, SWP_SHOWWINDOW);
  ShowWindow(hwnd_, SW_SHOWMAXIMIZED);
  SetForegroundWindow(hwnd_);
  InvalidateRect(hwnd_, nullptr, TRUE);
}

void LockOverlay::Hide() {
  locked_ = false;
  if (hwnd_) {
    ShowWindow(hwnd_, SW_HIDE);
  }
}

LRESULT CALLBACK LockOverlay::LowLevelKeyboardProc(int nCode, WPARAM wParam, LPARAM lParam) {
  if (nCode == HC_ACTION && g_instance && g_instance->locked_) {
    const auto* kb = reinterpret_cast<KBDLLHOOKSTRUCT*>(lParam);
    bool alt = (kb->flags & LLKHF_ALTDOWN) != 0;
    bool ctrl = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0;

    switch (kb->vkCode) {
      case VK_LWIN:
      case VK_RWIN:
        return 1;
      case VK_TAB:
      case VK_F4:
        if (alt) return 1;
        break;
      case VK_ESCAPE:
        if (ctrl || alt) return 1;
        break;
      default:
        break;
    }
  }
  return CallNextHookEx(nullptr, nCode, wParam, lParam);
}

LRESULT CALLBACK LockOverlay::WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
  switch (msg) {
    case WM_PAINT: {
      PAINTSTRUCT ps;
      HDC hdc = BeginPaint(hwnd, &ps);
      RECT rc;
      GetClientRect(hwnd, &rc);

      HBRUSH bg = CreateSolidBrush(RGB(15, 23, 42));
      FillRect(hdc, &rc, bg);
      DeleteObject(bg);

      SetBkMode(hdc, TRANSPARENT);
      HFONT fTitle = CreateFontW(-42, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                 DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                 CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
      HFONT fSub = CreateFontW(-24, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                               DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                               CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");

      HFONT oldFont = static_cast<HFONT>(SelectObject(hdc, fTitle));
      SetTextColor(hdc, RGB(56, 189, 248));

      wchar_t header[64];
      int st = g_instance ? g_instance->stationId_ : 0;
      swprintf_s(header, 64, L"MÁY THỰC HÀNH SỐ %02d", st);

      int cy = (rc.bottom - rc.top) / 2;
      RECT r1{rc.left, cy - 110, rc.right, cy - 45};
      DrawTextW(hdc, header, -1, &r1, DT_CENTER | DT_SINGLELINE | DT_VCENTER);

      SetTextColor(hdc, RGB(248, 250, 252));
      RECT r2{rc.left, cy - 40, rc.right, cy + 20};
      DrawTextW(hdc, L"MÀN HÌNH ĐANG TẠM KHÓA", -1, &r2, DT_CENTER | DT_SINGLELINE | DT_VCENTER);

      SelectObject(hdc, fSub);
      SetTextColor(hdc, RGB(148, 163, 184));
      RECT r3{rc.left + 40, cy + 30, rc.right - 40, cy + 90};
      const wchar_t* subText = g_instance ? g_instance->reason_.c_str() : L"";
      DrawTextW(hdc, subText, -1, &r3, DT_CENTER | DT_SINGLELINE | DT_VCENTER);

      SelectObject(hdc, oldFont);
      DeleteObject(fTitle);
      DeleteObject(fSub);
      EndPaint(hwnd, &ps);
      return 0;
    }
    case WM_SYSCOMMAND:
      if ((wParam & 0xFFF0) == SC_CLOSE || (wParam & 0xFFF0) == SC_MINIMIZE) return 0;
      break;
    case WM_CLOSE:
      return 0;
    default:
      break;
  }
  return DefWindowProcW(hwnd, msg, wParam, lParam);
}

}  // namespace lm