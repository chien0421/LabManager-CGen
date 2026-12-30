#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#include "agent/remote_input.h"
#include "common/protocol.h"

#include <algorithm>
#include <cstring>
#include <vector>

namespace lm {

namespace {

bool IsExtendedVirtualKey(WORD vk) {
  switch (vk) {
    case VK_LEFT:
    case VK_RIGHT:
    case VK_UP:
    case VK_DOWN:
    case VK_HOME:
    case VK_END:
    case VK_PRIOR:
    case VK_NEXT:
    case VK_INSERT:
    case VK_DELETE:
    case VK_DIVIDE:
    case VK_RCONTROL:
    case VK_RMENU:
    case VK_LWIN:
    case VK_RWIN:
    case VK_APPS:
      return true;
    default:
      return false;
  }
}

void SendMouseEvent(const std::string& ev, int normX, int normY, int btn, int delta) {
  INPUT inp{};
  inp.type = INPUT_MOUSE;

  if (ev == "wheel") {
    inp.mi.dwFlags = MOUSEEVENTF_WHEEL;
    int clamped = std::clamp(delta, -1200, 1200);
    inp.mi.mouseData = static_cast<DWORD>(clamped);
    SendInput(1, &inp, sizeof(INPUT));
    return;
  }

  LONG dx = static_cast<LONG>(std::clamp(normX, 0, 65535));
  LONG dy = static_cast<LONG>(std::clamp(normY, 0, 65535));
  DWORD flags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;

  if (ev == "down") {
    if (btn == 0) flags |= MOUSEEVENTF_LEFTDOWN;
    else if (btn == 1) flags |= MOUSEEVENTF_MIDDLEDOWN;
    else if (btn == 2) flags |= MOUSEEVENTF_RIGHTDOWN;
  } else if (ev == "up") {
    if (btn == 0) flags |= MOUSEEVENTF_LEFTUP;
    else if (btn == 1) flags |= MOUSEEVENTF_MIDDLEUP;
    else if (btn == 2) flags |= MOUSEEVENTF_RIGHTUP;
  }

  inp.mi.dx = dx;
  inp.mi.dy = dy;
  inp.mi.dwFlags = flags;
  SendInput(1, &inp, sizeof(INPUT));
}

void SendUnicodeText(const std::string& utf8Text) {
  std::wstring wide = Utf8ToWide(utf8Text);
  if (wide.empty()) return;

  std::vector<INPUT> inputs;
  inputs.reserve(wide.size() * 2);

  for (wchar_t ch : wide) {
    if (ch == L'\r') continue;
    if (ch == L'\n') {
      INPUT down{};
      down.type = INPUT_KEYBOARD;
      down.ki.wVk = VK_RETURN;
      INPUT up = down;
      up.ki.dwFlags = KEYEVENTF_KEYUP;
      inputs.push_back(down);
      inputs.push_back(up);
      continue;
    }
    INPUT down{};
    down.type = INPUT_KEYBOARD;
    down.ki.wScan = static_cast<WORD>(ch);
    down.ki.dwFlags = KEYEVENTF_UNICODE;
    INPUT up = down;
    up.ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
    inputs.push_back(down);
    inputs.push_back(up);
  }

  if (!inputs.empty()) {
    SendInput(static_cast<UINT>(inputs.size()), inputs.data(), sizeof(INPUT));
  }
}

void SendAtomicKeyCombo(int vkInt, bool ctrl, bool alt, bool shift) {
  if (vkInt <= 0 || vkInt >= 255) return;
  WORD vk = static_cast<WORD>(vkInt);

  // Chặn tổ hợp nguy hiểm không cần thiết (Ctrl+Alt+Del không thể giả lập, bỏ qua Win key lẻ)
  if (vk == VK_LWIN || vk == VK_RWIN) return;

  std::vector<INPUT> seq;
  seq.reserve(8);

  auto pushKey = [&](WORD k, bool keyUp) {
    INPUT in{};
    in.type = INPUT_KEYBOARD;
    in.ki.wVk = k;
    in.ki.wScan = static_cast<WORD>(MapVirtualKeyW(k, MAPVK_VK_TO_VSC));
    DWORD f = 0;
    if (IsExtendedVirtualKey(k)) f |= KEYEVENTF_EXTENDEDKEY;
    if (keyUp) f |= KEYEVENTF_KEYUP;
    in.ki.dwFlags = f;
    seq.push_back(in);
  };

  if (ctrl && vk != VK_CONTROL && vk != VK_LCONTROL && vk != VK_RCONTROL) pushKey(VK_CONTROL, false);
  if (alt && vk != VK_MENU && vk != VK_LMENU && vk != VK_RMENU) pushKey(VK_MENU, false);
  if (shift && vk != VK_SHIFT && vk != VK_LSHIFT && vk != VK_RSHIFT) pushKey(VK_SHIFT, false);

  pushKey(vk, false);
  pushKey(vk, true);

  if (shift && vk != VK_SHIFT && vk != VK_LSHIFT && vk != VK_RSHIFT) pushKey(VK_SHIFT, true);
  if (alt && vk != VK_MENU && vk != VK_LMENU && vk != VK_RMENU) pushKey(VK_MENU, true);
  if (ctrl && vk != VK_CONTROL && vk != VK_LCONTROL && vk != VK_RCONTROL) pushKey(VK_CONTROL, true);

  if (!seq.empty()) {
    SendInput(static_cast<UINT>(seq.size()), seq.data(), sizeof(INPUT));
  }
}

bool SetClipboardUnicodeText(const std::string& utf8Text) {
  std::wstring wide = Utf8ToWide(utf8Text);
  // Chuẩn hóa \n thành \r\n cho các trình soạn thảo Windows
  std::wstring norm;
  norm.reserve(wide.size() + 32);
  for (size_t i = 0; i < wide.size(); ++i) {
    if (wide[i] == L'\n' && (i == 0 || wide[i - 1] != L'\r')) {
      norm.push_back(L'\r');
    }
    norm.push_back(wide[i]);
  }

  bool opened = false;
  for (int attempt = 0; attempt < 5; ++attempt) {
    if (OpenClipboard(nullptr)) {
      opened = true;
      break;
    }
    Sleep(20);
  }
  if (!opened) return false;

  EmptyClipboard();
  size_t bytes = (norm.size() + 1) * sizeof(wchar_t);
  HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
  bool ok = false;
  if (hMem) {
    void* ptr = GlobalLock(hMem);
    if (ptr) {
      std::memcpy(ptr, norm.c_str(), bytes);
      GlobalUnlock(hMem);
      if (SetClipboardData(CF_UNICODETEXT, hMem) != nullptr) {
        ok = true;
      } else {
        GlobalFree(hMem);
      }
    } else {
      GlobalFree(hMem);
    }
  }
  CloseClipboard();
  return ok;
}

}  // namespace

void ReleaseRemoteModifierKeys() {
  WORD mods[3] = {VK_CONTROL, VK_SHIFT, VK_MENU};
  std::vector<INPUT> ups;
  for (WORD vk : mods) {
    if (GetAsyncKeyState(vk) & 0x8000) {
      INPUT in{};
      in.type = INPUT_KEYBOARD;
      in.ki.wVk = vk;
      in.ki.dwFlags = KEYEVENTF_KEYUP;
      ups.push_back(in);
    }
  }
  if (!ups.empty()) {
    SendInput(static_cast<UINT>(ups.size()), ups.data(), sizeof(INPUT));
  }
}

void HandleRemoteInputJson(const std::string& jsonMsg) {
  std::string ev = JsonGetString(jsonMsg, "ev");
  if (ev == "move" || ev == "down" || ev == "up" || ev == "wheel") {
    int x = JsonGetInt(jsonMsg, "x", 0);
    int y = JsonGetInt(jsonMsg, "y", 0);
    int btn = JsonGetInt(jsonMsg, "btn", 0);
    int delta = JsonGetInt(jsonMsg, "delta", 0);
    SendMouseEvent(ev, x, y, btn, delta);
  } else if (ev == "text") {
    std::string text = JsonGetString(jsonMsg, "text");
    if (!text.empty() && text.size() <= 4096) {
      SendUnicodeText(text);
    }
  } else if (ev == "key") {
    int vk = JsonGetInt(jsonMsg, "vk", 0);
    bool ctrl = JsonGetBool(jsonMsg, "ctrl", false);
    bool alt = JsonGetBool(jsonMsg, "alt", false);
    bool shift = JsonGetBool(jsonMsg, "shift", false);
    SendAtomicKeyCombo(vk, ctrl, alt, shift);
  } else if (ev == "paste") {
    std::string text = JsonGetString(jsonMsg, "text");
    bool autoPaste = JsonGetBool(jsonMsg, "auto_paste", true);
    if (!text.empty() && text.size() <= 262144) {
      if (SetClipboardUnicodeText(text) && autoPaste) {
        Sleep(30);
        SendAtomicKeyCombo('V', true, false, false);
      }
    }
  } else if (ev == "release_all") {
    ReleaseRemoteModifierKeys();
  }
}

}  // namespace lm
