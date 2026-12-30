// Dieu khien chuot, ban phim (Unicode + phim tat lap trinh) & dan Clipboard tu xa bang Win32 SendInput
#pragma once

#include <string>

namespace lm {

// Xử lý một sự kiện JSON remote_input (move / down / up / wheel / key / text / paste / release_all)
void HandleRemoteInputJson(const std::string& jsonMsg);

// Đảm bảo nhả toàn bộ phím bổ trợ (Ctrl/Shift/Alt) khi tắt điều khiển từ xa
void ReleaseRemoteModifierKeys();

}  // namespace lm
