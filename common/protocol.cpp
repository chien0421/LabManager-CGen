#include "common/protocol.h"

#include <windows.h>

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <sstream>
#include <tuple>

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

std::string Trim(const std::string& s) {
  size_t start = 0;
  while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
    ++start;
  }
  size_t end = s.size();
  while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
    --end;
  }
  return s.substr(start, end - start);
}

std::vector<std::string> SplitCsv(const std::string& csv) {
  std::vector<std::string> items;
  std::string cur;
  for (char c : csv) {
    if (c == ',' || c == ';' || c == '\n' || c == '\r') {
      std::string t = Trim(cur);
      if (!t.empty()) items.push_back(t);
      cur.clear();
    } else {
      cur.push_back(c);
    }
  }
  std::string t = Trim(cur);
  if (!t.empty()) items.push_back(t);
  return items;
}

int CompareSemVer(const std::string& a, const std::string& b) {
  auto parse = [](const std::string& v) {
    int parts[3] = {0, 0, 0};
    std::stringstream ss(v);
    std::string seg;
    for (int i = 0; i < 3 && std::getline(ss, seg, '.'); ++i) {
      parts[i] = std::atoi(seg.c_str());
    }
    return std::tuple<int, int, int>(parts[0], parts[1], parts[2]);
  };
  auto va = parse(a);
  auto vb = parse(b);
  if (va < vb) return -1;
  if (va > vb) return 1;
  return 0;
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

// Quét qua các trường JSON cấp 1 (bỏ qua nội dung bên trong chuỗi giá trị hoặc object lồng)
size_t FindKeyValuePos(const std::string& json, const std::string& key) {
  size_t i = 0;
  size_t n = json.size();
  int depth = 0;

  while (i < n) {
    char c = json[i];
    if (c == '{' || c == '[') {
      ++depth;
      ++i;
      continue;
    }
    if (c == '}' || c == ']') {
      --depth;
      ++i;
      continue;
    }
    if (c == '\"') {
      size_t strStart = i + 1;
      size_t j = strStart;
      while (j < n) {
        if (json[j] == '\\' && j + 1 < n) {
          j += 2;
        } else if (json[j] == '\"') {
          break;
        } else {
          ++j;
        }
      }
      std::string token = (j < n) ? json.substr(strStart, j - strStart) : "";
      i = (j < n) ? j + 1 : n;

      size_t k = i;
      while (k < n && std::isspace(static_cast<unsigned char>(json[k]))) ++k;
      if (k < n && json[k] == ':') {
        size_t valPos = k + 1;
        while (valPos < n && std::isspace(static_cast<unsigned char>(json[valPos]))) ++valPos;
        if (depth <= 1 && token == key) {
          return valPos;
        }
      }
      continue;
    }
    ++i;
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
        case 'b':  result.push_back('\b'); break;
        case 'f':  result.push_back('\f'); break;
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
