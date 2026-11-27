// Cua so thong bao nhac nho tu giao vien
#include "agent/popup_toast.h"

namespace lm {

namespace {
PopupToast* g_toastInst = nullptr;
constexpr wchar_t kToastClassName[] = L"LabManagerCGenToastClass";
constexpr UINT_PTR kToastTimerId = 101;
}  // namespace

bool PopupToast::Init(HINSTANCE hInst) {
  g_toastInst = this;

  WNDCLASSEXW wc{};
  wc.cbSize = sizeof(wc);
  wc.lpfnWndProc = WndProc;
  wc.hInstance = hInst;
  wc.hCursor = LoadCursorW(nullptr, IDC_HAND);
  wc.lpszClassName = kToastClassName;
  RegisterClassExW(&wc);

  hwnd_ = CreateWindowExW(
      WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
      kToastClassName,
      L"Thông báo từ Giáo viên",
      WS_POPUP,
      0, 0, 440, 150,
      nullptr, nullptr, hInst, nullptr);

  return hwnd_ != nullptr;
}

void PopupToast::Shutdown() {
  if (hwnd_) {
    KillTimer(hwnd_, kToastTimerId);
    DestroyWindow(hwnd_);
    hwnd_ = nullptr;
  }
  g_toastInst = nullptr;
}

void PopupToast::ShowMessage(const std::wstring& title, const std::wstring& body, int durationSec) {
  if (!hwnd_) return;
  title_ = title.empty() ? L"THÔNG BÁO TỪ GIÁO VIÊN" : title;
  body_ = body;

  RECT workArea{};
  SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0);
  int w = 460;
  int h = 160;
  int x = workArea.right - w - 24;
  int y = workArea.bottom - h - 24;

  KillTimer(hwnd_, kToastTimerId);
  SetWindowPos(hwnd_, HWND_TOPMOST, x, y, w, h, SWP_SHOWWINDOW | SWP_NOACTIVATE);
  InvalidateRect(hwnd_, nullptr, TRUE);
  SetTimer(hwnd_, kToastTimerId, static_cast<UINT>(durationSec * 1000), nullptr);
}

LRESULT CALLBACK PopupToast::WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
  switch (msg) {
    case WM_TIMER:
      if (wParam == kToastTimerId) {
        KillTimer(hwnd, kToastTimerId);
        ShowWindow(hwnd, SW_HIDE);
      }
      return 0;
    case WM_LBUTTONUP:
      KillTimer(hwnd, kToastTimerId);
      ShowWindow(hwnd, SW_HIDE);
      return 0;
    case WM_PAINT: {
      PAINTSTRUCT ps;
      HDC hdc = BeginPaint(hwnd, &ps);
      RECT rc;
      GetClientRect(hwnd, &rc);

      HBRUSH bg = CreateSolidBrush(RGB(30, 41, 59));
      FillRect(hdc, &rc, bg);
      DeleteObject(bg);

      HPEN borderPen = CreatePen(PS_SOLID, 2, RGB(56, 189, 248));
      HPEN oldPen = static_cast<HPEN>(SelectObject(hdc, borderPen));
      HBRUSH oldBrush = static_cast<HBRUSH>(SelectObject(hdc, GetStockObject(NULL_BRUSH)));
      Rectangle(hdc, rc.left + 1, rc.top + 1, rc.right - 1, rc.bottom - 1);
      SelectObject(hdc, oldBrush);
      SelectObject(hdc, oldPen);
      DeleteObject(borderPen);

      SetBkMode(hdc, TRANSPARENT);
      HFONT fHead = CreateFontW(-19, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
      HFONT fBody = CreateFontW(-18, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");

      HFONT oldFont = static_cast<HFONT>(SelectObject(hdc, fHead));
      SetTextColor(hdc, RGB(56, 189, 248));
      RECT rHead{18, 14, rc.right - 18, 44};
      const wchar_t* tStr = g_toastInst ? g_toastInst->title_.c_str() : L"";
      DrawTextW(hdc, tStr, -1, &rHead, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

      SelectObject(hdc, fBody);
      SetTextColor(hdc, RGB(241, 245, 249));
      RECT rBody{18, 50, rc.right - 18, rc.bottom - 14};
      const wchar_t* bStr = g_toastInst ? g_toastInst->body_.c_str() : L"";
      DrawTextW(hdc, bStr, -1, &rBody, DT_LEFT | DT_WORDBREAK);

      SelectObject(hdc, oldFont);
      DeleteObject(fHead);
      DeleteObject(fBody);
      EndPaint(hwnd, &ps);
      return 0;
    }
    default:
      break;
  }
  return DefWindowProcW(hwnd, msg, wParam, lParam);
}

}  // namespace lm