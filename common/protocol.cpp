#include "common/protocol.h"

#include <windows.h>

#include <cctype>
#include <cstdlib>

namespace lm {

std::wstring Utf8ToWide(const std::string& utf8) {
  if (utf8.empty()) return L"";
  int len = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
  if (len <= 0) return L"";
  std::wstring out(len, L'\0');
  MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), len);
  return out;
}

std::string WideToUtf8(const std::wstring& wide) {
  if (wide.empty()) return "";
  int len = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
                                nullptr, 0, nullptr, nullptr);
  if (len <= 0) return "";
  std::string out(len, '\0');
  WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
                      out.data(), len, nullptr, nullptr);
  return out;
}

std::string JsonEscape(const std::string& raw) {
  std::string out;
  out.reserve(raw.size() + 8);
  for (unsigned char c : raw) {
    switch (c) {
      case '\"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          snprintf(buf, sizeof(buf), "\\u%04x", c);
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  return out;
}

namespace {

size_t FindKeyValuePos(const std::string& json, const std::string& key) {
  std::string needle = "\"" + key + "\"";
  size_t pos = 0;
  while ((pos = json.find(needle, pos)) != std::string::npos) {
    size_t afterKey = pos + needle.size();
    while (afterKey < json.size() && std::isspace(static_cast<unsigned char>(json[afterKey]))) {
      ++afterKey;
    }
    if (afterKey < json.size() && json[afterKey] == ':') {
      size_t valPos = afterKey + 1;
      while (valPos < json.size() && std::isspace(static_cast<unsigned char>(json[valPos]))) {
        ++valPos;
      }
      return valPos;
    }
    pos = afterKey;
  }
  return std::string::npos;
}

}  // namespace

std::string JsonGetString(const std::string& json, const std::string& key,
                          const std::string& defaultVal) {
  size_t pos = FindKeyValuePos(json, key);
  if (pos == std::string::npos || pos >= json.size() || json[pos] != '\"') {
    return defaultVal;
  }
  std::string result;
  for (size_t i = pos + 1; i < json.size(); ++i) {
    if (json[i] == '\\' && i + 1 < json.size()) {
      char next = json[++i];
      switch (next) {
        case '\"': result.push_back('\"'); break;
        case '\\': result.push_back('\\'); break;
        case '/':  result.push_back('/'); break;
        case 'n':  result.push_back('\n'); break;
        case 'r':  result.push_back('\r'); break;
        case 't':  result.push_back('\t'); break;
        default:   result.push_back(next); break;
      }
    } else if (json[i] == '\"') {
      return result;
    } else {
      result.push_back(json[i]);
    }
  }
  return defaultVal;
}

int JsonGetInt(const std::string& json, const std::string& key, int defaultVal) {
  size_t pos = FindKeyValuePos(json, key);
  if (pos == std::string::npos || pos >= json.size()) return defaultVal;
  char* endPtr = nullptr;
  long val = std::strtol(json.c_str() + pos, &endPtr, 10);
  if (endPtr == json.c_str() + pos) return defaultVal;
  return static_cast<int>(val);
}

bool JsonGetBool(const std::string& json, const std::string& key, bool defaultVal) {
  size_t pos = FindKeyValuePos(json, key);
  if (pos == std::string::npos || pos >= json.size()) return defaultVal;
  if (json.compare(pos, 4, "true") == 0) return true;
  if (json.compare(pos, 5, "false") == 0) return false;
  return defaultVal;
}

}  // namespace lm