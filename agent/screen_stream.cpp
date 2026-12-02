// Chup man hinh 60FPS (GDI+ co ve con tro chuot) & trinh chieu GV/HS (double-buffered, giu ty le khung hinh)
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "agent/screen_stream.h"
#include <objidl.h>
#include <gdiplus.h>
#include <algorithm>
#include <cstring>

namespace lm {

namespace {
ULONG_PTR g_gdiplusToken = 0;
CLSID g_jpegClsid{};
bool g_hasJpegClsid = false;

BroadcastViewer* g_viewerInst = nullptr;
constexpr wchar_t kViewerClassName[] = L"LabManagerCGenViewerClass";
constexpr UINT kWmNewFrame = WM_APP + 10;

bool FindJpegEncoderClsid(CLSID* outClsid) {
  UINT num = 0, size = 0;
  Gdiplus::GetImageEncodersSize(&num, &size);
  if (size == 0) return false;

  std::vector<uint8_t> buf(size);
  auto* info = reinterpret_cast<Gdiplus::ImageCodecInfo*>(buf.data());
  if (Gdiplus::GetImageEncoders(num, size, info) != Gdiplus::Ok) return false;

  for (UINT i = 0; i < num; ++i) {
    if (wcscmp(info[i].MimeType, L"image/jpeg") == 0) {
      *outClsid = info[i].Clsid;
      return true;
    }
  }
  return false;
}
}  // namespace

void InitGraphics() {
  if (g_gdiplusToken == 0) {
    Gdiplus::GdiplusStartupInput input;
    if (Gdiplus::GdiplusStartup(&g_gdiplusToken, &input, nullptr) == Gdiplus::Ok) {
      g_hasJpegClsid = FindJpegEncoderClsid(&g_jpegClsid);
    }
  }
}

void ShutdownGraphics() {
  if (g_gdiplusToken != 0) {
    Gdiplus::GdiplusShutdown(g_gdiplusToken);
    g_gdiplusToken = 0;
  }
}

std::vector<uint8_t> CaptureScreenJpeg(int maxWidth, int maxHeight, int quality) {
  std::vector<uint8_t> out;
  if (!g_hasJpegClsid) return out;

  int sx = GetSystemMetrics(SM_XVIRTUALSCREEN);
  int sy = GetSystemMetrics(SM_YVIRTUALSCREEN);
  int sw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
  int sh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
  if (sw <= 0 || sh <= 0) return out;

  double scaleX = static_cast<double>(maxWidth) / sw;
  double scaleY = static_cast<double>(maxHeight) / sh;
  double scale = std::min({1.0, scaleX, scaleY});
  int dw = std::max(1, static_cast<int>(sw * scale));
  int dh = std::max(1, static_cast<int>(sh * scale));

  HDC hScreen = GetDC(nullptr);
  HDC hFullDC = CreateCompatibleDC(hScreen);
  HBITMAP hFullBmp = CreateCompatibleBitmap(hScreen, sw, sh);
  HGDIOBJ oldFull = SelectObject(hFullDC, hFullBmp);

  BitBlt(hFullDC, 0, 0, sw, sh, hScreen, sx, sy, SRCCOPY | CAPTUREBLT);

  // Vẽ con trỏ chuột thật lên khung hình
  CURSORINFO ci{};
  ci.cbSize = sizeof(ci);
  if (GetCursorInfo(&ci) && (ci.flags & CURSOR_SHOWING)) {
    ICONINFO ii{};
    if (GetIconInfo(ci.hCursor, &ii)) {
      int cx = ci.ptScreenPos.x - sx - static_cast<int>(ii.xHotspot);
      int cy = ci.ptScreenPos.y - sy - static_cast<int>(ii.yHotspot);
      DrawIconEx(hFullDC, cx, cy, ci.hCursor, 0, 0, 0, nullptr, DI_NORMAL);
      if (ii.hbmMask) DeleteObject(ii.hbmMask);
      if (ii.hbmColor) DeleteObject(ii.hbmColor);
    }
  }

  HDC hScaledDC = CreateCompatibleDC(hScreen);
  HBITMAP hScaledBmp = CreateCompatibleBitmap(hScreen, dw, dh);
  HGDIOBJ oldScaled = SelectObject(hScaledDC, hScaledBmp);

  SetStretchBltMode(hScaledDC, HALFTONE);
  SetBrushOrgEx(hScaledDC, 0, 0, nullptr);
  StretchBlt(hScaledDC, 0, 0, dw, dh, hFullDC, 0, 0, sw, sh, SRCCOPY);

  {
    Gdiplus::Bitmap bmp(hScaledBmp, nullptr);
    IStream* stream = nullptr;
    if (CreateStreamOnHGlobal(nullptr, TRUE, &stream) == S_OK && stream) {
      Gdiplus::EncoderParameters params{};
      params.Count = 1;
      params.Parameter[0].Guid = Gdiplus::EncoderQuality;
      params.Parameter[0].Type = Gdiplus::EncoderParameterValueTypeLong;
      params.Parameter[0].NumberOfValues = 1;
      ULONG q = static_cast<ULONG>(std::clamp(quality, 10, 100));
      params.Parameter[0].Value = &q;

      if (bmp.Save(stream, &g_jpegClsid, &params) == Gdiplus::Ok) {
        HGLOBAL hMem = nullptr;
        if (GetHGlobalFromStream(stream, &hMem) == S_OK && hMem) {
          SIZE_T bytes = GlobalSize(hMem);
          void* ptr = GlobalLock(hMem);
          if (ptr && bytes > 0) {
            out.resize(bytes);
            std::memcpy(out.data(), ptr, bytes);
            GlobalUnlock(hMem);
          }
        }
      }
      stream->Release();
    }
  }

  SelectObject(hScaledDC, oldScaled);
  DeleteObject(hScaledBmp);
  DeleteDC(hScaledDC);

  SelectObject(hFullDC, oldFull);
  DeleteObject(hFullBmp);
  DeleteDC(hFullDC);
  ReleaseDC(nullptr, hScreen);

  return out;
}

bool BroadcastViewer::Init(HINSTANCE hInst) {
  g_viewerInst = this;

  WNDCLASSEXW wc{};
  wc.cbSize = sizeof(wc);
  wc.lpfnWndProc = WndProc;
  wc.hInstance = hInst;
  wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
  wc.lpszClassName = kViewerClassName;
  RegisterClassExW(&wc);

  int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
  int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
  int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
  int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);

  hwnd_ = CreateWindowExW(
      WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
      kViewerClassName,
      L"Trình chiếu màn hình lớp học",
      WS_POPUP,
      vx, vy, vw, vh,
      nullptr, nullptr, hInst, nullptr);

  return hwnd_ != nullptr;
}

void BroadcastViewer::Shutdown() {
  if (hwnd_) {
    DestroyWindow(hwnd_);
    hwnd_ = nullptr;
  }
  g_viewerInst = nullptr;
}

void BroadcastViewer::ShowViewer() {
  visible_ = true;
  if (!hwnd_) return;
  int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
  int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
  int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
  int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
  SetWindowPos(hwnd_, HWND_TOPMOST, vx, vy, vw, vh, SWP_SHOWWINDOW);
  ShowWindow(hwnd_, SW_SHOWMAXIMIZED);
}

void BroadcastViewer::HideViewer() {
  visible_ = false;
  if (hwnd_) {
    ShowWindow(hwnd_, SW_HIDE);
  }
}

void BroadcastViewer::PushJpegFrame(const uint8_t* data, size_t size) {
  if (!data || size == 0 || !hwnd_) return;
  {
    std::lock_guard<std::mutex> lock(frameMutex_);
    currentJpeg_.assign(data, data + size);
  }
  PostMessageW(hwnd_, kWmNewFrame, 0, 0);
}

LRESULT CALLBACK BroadcastViewer::WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
  switch (msg) {
    case kWmNewFrame:
      InvalidateRect(hwnd, nullptr, FALSE);
      return 0;
    case WM_PAINT: {
      PAINTSTRUCT ps;
      HDC hdc = BeginPaint(hwnd, &ps);
      RECT rc;
      GetClientRect(hwnd, &rc);
      int dstW = rc.right - rc.left;
      int dstH = rc.bottom - rc.top;

      std::vector<uint8_t> jpegCopy;
      if (g_viewerInst) {
        std::lock_guard<std::mutex> lock(g_viewerInst->frameMutex_);
        jpegCopy = g_viewerInst->currentJpeg_;
      }

      HDC memDC = CreateCompatibleDC(hdc);
      HBITMAP memBmp = CreateCompatibleBitmap(hdc, std::max(1, dstW), std::max(1, dstH));
      HGDIOBJ oldBmp = SelectObject(memDC, memBmp);

      HBRUSH bg = CreateSolidBrush(RGB(10, 15, 28));
      FillRect(memDC, &rc, bg);
      DeleteObject(bg);

      if (!jpegCopy.empty()) {
        HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, jpegCopy.size());
        if (hMem) {
          void* ptr = GlobalLock(hMem);
          if (ptr) {
            std::memcpy(ptr, jpegCopy.data(), jpegCopy.size());
            GlobalUnlock(hMem);
            IStream* stream = nullptr;
            if (CreateStreamOnHGlobal(hMem, TRUE, &stream) == S_OK && stream) {
              Gdiplus::Bitmap bmp(stream);
              if (bmp.GetLastStatus() == Gdiplus::Ok && bmp.GetWidth() > 0 && bmp.GetHeight() > 0) {
                double sx = static_cast<double>(dstW) / bmp.GetWidth();
                double sy = static_cast<double>(dstH) / bmp.GetHeight();
                double scale = std::min(sx, sy);
                int drawW = std::max(1, static_cast<int>(bmp.GetWidth() * scale));
                int drawH = std::max(1, static_cast<int>(bmp.GetHeight() * scale));
                int drawX = (dstW - drawW) / 2;
                int drawY = (dstH - drawH) / 2;

                Gdiplus::Graphics gfx(memDC);
                gfx.SetInterpolationMode(Gdiplus::InterpolationModeBilinear);
                gfx.DrawImage(&bmp, drawX, drawY, drawW, drawH);
              }
              stream->Release();
            } else {
              GlobalFree(hMem);
            }
          } else {
            GlobalFree(hMem);
          }
        }
      }

      BitBlt(hdc, 0, 0, dstW, dstH, memDC, 0, 0, SRCCOPY);
      SelectObject(memDC, oldBmp);
      DeleteObject(memBmp);
      DeleteDC(memDC);

      EndPaint(hwnd, &ps);
      return 0;
    }
    case WM_CLOSE:
      return 0;
    default:
      break;
  }
  return DefWindowProcW(hwnd, msg, wParam, lParam);
}

}  // namespace lm
