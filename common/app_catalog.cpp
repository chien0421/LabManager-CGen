#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#include "common/app_catalog.h"
#include "common/protocol.h"

#include <algorithm>
#include <cctype>
#include <sstream>
#include <vector>

namespace lm {

namespace {

std::string ToLowerAscii(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return s;
}

bool EndsWithInsensitive(const std::string& s, const std::string& suffix) {
  if (s.size() < suffix.size()) return false;
  return _stricmp(s.c_str() + (s.size() - suffix.size()), suffix.c_str()) == 0;
}

bool FileExists(const std::wstring& path) {
  DWORD attr = GetFileAttributesW(path.c_str());
  return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

bool DirExists(const std::wstring& path) {
  DWORD attr = GetFileAttributesW(path.c_str());
  return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY);
}

struct InstalledEntry {
  std::string display_name;
  std::string display_version;
  std::string install_location;
  bool is_user_scope = false;
};

std::string ReadRegStr(HKEY hKey, const wchar_t* name) {
  wchar_t buf[1024] = {};
  DWORD size = sizeof(buf);
  DWORD type = 0;
  if (RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<BYTE*>(buf), &size) == ERROR_SUCCESS &&
      (type == REG_SZ || type == REG_EXPAND_SZ)) {
    return WideToUtf8(buf);
  }
  return "";
}

void EnumUninstallKey(HKEY root, const wchar_t* path, REGSAM viewFlag, bool isUserScope,
                      std::vector<InstalledEntry>& out) {
  HKEY hBase = nullptr;
  if (RegOpenKeyExW(root, path, 0, KEY_READ | viewFlag, &hBase) != ERROR_SUCCESS) return;

  DWORD index = 0;
  wchar_t subName[256];
  DWORD subLen = 256;
  while (RegEnumKeyExW(hBase, index++, subName, &subLen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
    HKEY hSub = nullptr;
    if (RegOpenKeyExW(hBase, subName, 0, KEY_READ | viewFlag, &hSub) == ERROR_SUCCESS) {
      std::string disp = ReadRegStr(hSub, L"DisplayName");
      if (!disp.empty()) {
        InstalledEntry e;
        e.display_name = disp;
        e.display_version = ReadRegStr(hSub, L"DisplayVersion");
        e.install_location = ReadRegStr(hSub, L"InstallLocation");
        e.is_user_scope = isUserScope;
        out.push_back(std::move(e));
      }
      RegCloseKey(hSub);
    }
    subLen = 256;
  }
  RegCloseKey(hBase);
}

bool EntryMatchesApp(const std::string& appId, const std::string& lowerName) {
  if (appId == "python") {
    return lowerName.rfind("python 3.", 0) == 0 &&
           lowerName.find("launcher") == std::string::npos &&
           lowerName.find("core interpreter") == std::string::npos &&
           lowerName.find("development libraries") == std::string::npos &&
           lowerName.find("standard library") == std::string::npos &&
           lowerName.find("test suite") == std::string::npos &&
           lowerName.find("documentation") == std::string::npos &&
           lowerName.find("utility scripts") == std::string::npos &&
           lowerName.find("executables") == std::string::npos &&
           lowerName.find("tcltk") == std::string::npos &&
           lowerName.find("tcl/tk") == std::string::npos &&
           lowerName.find("pip bootstrap") == std::string::npos &&
           lowerName.find("add to path") == std::string::npos;
  }
  if (appId == "mariadb") {
    return lowerName.find("mariadb") != std::string::npos;
  }
  if (appId == "heidisql") {
    return lowerName.find("heidisql") != std::string::npos;
  }
  if (appId == "inkscape") {
    return lowerName.find("inkscape") != std::string::npos;
  }
  if (appId == "gimp") {
    return lowerName.rfind("gimp", 0) == 0 || lowerName.find("gimp ") != std::string::npos;
  }
  if (appId == "thonny") {
    return lowerName.find("thonny") != std::string::npos;
  }
  return false;
}

bool HasPerUserPythonFolder(std::string& outPath) {
  WIN32_FIND_DATAW fd{};
  HANDLE hFind = FindFirstFileW(L"C:\\Users\\*", &fd);
  if (hFind == INVALID_HANDLE_VALUE) return false;

  bool found = false;
  do {
    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
    if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
    std::wstring candidate = std::wstring(L"C:\\Users\\") + fd.cFileName + L"\\AppData\\Local\\Programs\\Python";
    if (DirExists(candidate)) {
      outPath = WideToUtf8(candidate);
      found = true;
      break;
    }
  } while (FindNextFileW(hFind, &fd));

  FindClose(hFind);
  return found;
}

bool FindSystemPythonInProgramFiles(std::string& outVer) {
  const wchar_t* roots[] = {L"C:\\Program Files\\Python*", L"C:\\Program Files (x86)\\Python*"};
  for (const wchar_t* pattern : roots) {
    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) continue;
    do {
      if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
      std::wstring base = (wcsstr(pattern, L"(x86)") != nullptr)
                              ? L"C:\\Program Files (x86)\\"
                              : L"C:\\Program Files\\";
      std::wstring pyExe = base + fd.cFileName + L"\\python.exe";
      if (FileExists(pyExe)) {
        outVer = WideToUtf8(fd.cFileName);
        FindClose(hFind);
        return true;
      }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
  }
  return false;
}

bool FindGlobExeInProgramFiles(const wchar_t* dirPattern, const wchar_t* relExe,
                               std::string& outFolderName) {
  WIN32_FIND_DATAW fd{};
  HANDLE hFind = FindFirstFileW(dirPattern, &fd);
  if (hFind == INVALID_HANDLE_VALUE) return false;
  std::wstring patternStr(dirPattern);
  size_t slash = patternStr.find_last_of(L'\\');
  std::wstring parentDir = (slash != std::wstring::npos) ? patternStr.substr(0, slash + 1) : L"";
  do {
    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
    std::wstring candidate = parentDir + fd.cFileName + L"\\" + relExe;
    if (FileExists(candidate)) {
      outFolderName = WideToUtf8(fd.cFileName);
      FindClose(hFind);
      return true;
    }
  } while (FindNextFileW(hFind, &fd));
  FindClose(hFind);
  return false;
}

bool FindGimpInProgramFiles(std::string& outVer) {
  WIN32_FIND_DATAW fd{};
  HANDLE hFind = FindFirstFileW(L"C:\\Program Files\\GIMP*", &fd);
  if (hFind == INVALID_HANDLE_VALUE) return false;
  do {
    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
    std::wstring binPattern = std::wstring(L"C:\\Program Files\\") + fd.cFileName + L"\\bin\\gimp*.exe";
    WIN32_FIND_DATAW efd{};
    HANDLE hExe = FindFirstFileW(binPattern.c_str(), &efd);
    if (hExe != INVALID_HANDLE_VALUE) {
      FindClose(hExe);
      outVer = WideToUtf8(fd.cFileName);
      FindClose(hFind);
      return true;
    }
  } while (FindNextFileW(hFind, &fd));
  FindClose(hFind);
  return false;
}

}  // namespace

const std::vector<AppSpec>& GetSupportedApps() {
  static const std::vector<AppSpec> kApps = {
      {"python", "Python 3", "Python.Python.3.12", "python"},
      {"mariadb", "MariaDB", "MariaDB.Server", "mariadb"},
      {"heidisql", "HeidiSQL", "HeidiSQL.HeidiSQL", "heidisql"},
      {"inkscape", "Inkscape", "Inkscape.Inkscape", "inkscape"},
      {"gimp", "GIMP", "GIMP.GIMP", "gimp"},
      {"thonny", "Thonny", "AivarAnnamaa.Thonny", "thonny"},
  };
  return kApps;
}

const AppSpec* FindAppSpec(const std::string& id) {
  for (const auto& spec : GetSupportedApps()) {
    if (_stricmp(spec.id.c_str(), id.c_str()) == 0) return &spec;
  }
  return nullptr;
}

std::vector<AppInfo> ScanInstalledApps() {
  std::vector<InstalledEntry> entries;
  const wchar_t* kUninst = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
  EnumUninstallKey(HKEY_LOCAL_MACHINE, kUninst, KEY_WOW64_64KEY, false, entries);
  EnumUninstallKey(HKEY_LOCAL_MACHINE, kUninst, KEY_WOW64_32KEY, false, entries);
  EnumUninstallKey(HKEY_CURRENT_USER, kUninst, KEY_WOW64_64KEY, true, entries);

  std::string perUserPyPath;
  bool hasPerUserPy = HasPerUserPythonFolder(perUserPyPath);
  std::string pfPyVer;
  bool hasPfPy = FindSystemPythonInProgramFiles(pfPyVer);

  std::vector<AppInfo> result;
  for (const auto& spec : GetSupportedApps()) {
    AppInfo info;
    info.id = spec.id;
    info.name = spec.display_name;
    info.status = "missing";

    bool foundSys = false;
    bool foundUser = false;
    std::string sysVer, userVer, detail;

    for (const auto& e : entries) {
      std::string lowerName = ToLowerAscii(e.display_name);
      if (!EntryMatchesApp(spec.id, lowerName)) continue;

      std::string lowerLoc = ToLowerAscii(e.install_location);
      bool locInAppData = (lowerLoc.find("\\appdata\\") != std::string::npos);

      if (!e.is_user_scope && !locInAppData) {
        foundSys = true;
        if (sysVer.empty()) sysVer = e.display_version;
        if (detail.empty()) detail = e.display_name;
      } else {
        foundUser = true;
        if (userVer.empty()) userVer = e.display_version;
        if (detail.empty()) detail = e.install_location.empty() ? e.display_name : e.install_location;
      }
    }

    if (spec.id == "python") {
      if (!foundSys && hasPfPy) {
        foundSys = true;
        sysVer = pfPyVer;
        detail = "C:\\Program Files\\" + pfPyVer;
      }
      if (hasPerUserPy && !foundSys) {
        foundUser = true;
        detail = perUserPyPath;
      } else if (hasPerUserPy && foundSys) {
        detail += " (co them ban per-user)";
      }
    } else if (spec.id == "mariadb" && !foundSys) {
      std::string folder;
      if (FindGlobExeInProgramFiles(L"C:\\Program Files\\MariaDB*", L"bin\\mariadbd.exe", folder) ||
          FindGlobExeInProgramFiles(L"C:\\Program Files\\MariaDB*", L"bin\\mysqld.exe", folder)) {
        foundSys = true;
        sysVer = folder;
        detail = "C:\\Program Files\\" + folder;
      }
    } else if (spec.id == "heidisql" && !foundSys) {
      std::string folder;
      if (FileExists(L"C:\\Program Files\\HeidiSQL\\heidisql.exe")) {
        foundSys = true;
        sysVer = "AllUsers";
        detail = "C:\\Program Files\\HeidiSQL\\heidisql.exe";
      } else if (FindGlobExeInProgramFiles(L"C:\\Program Files\\MariaDB*", L"bin\\heidisql.exe", folder)) {
        foundSys = true;
        sysVer = "MariaDB";
        detail = "C:\\Program Files\\" + folder + "\\bin\\heidisql.exe";
      }
    } else if (spec.id == "inkscape" && !foundSys) {
      if (FileExists(L"C:\\Program Files\\Inkscape\\bin\\inkscape.exe")) {
        foundSys = true;
        sysVer = "AllUsers";
        detail = "C:\\Program Files\\Inkscape\\bin\\inkscape.exe";
      }
    } else if (spec.id == "gimp" && !foundSys) {
      std::string folder;
      if (FindGimpInProgramFiles(folder)) {
        foundSys = true;
        sysVer = folder;
        detail = "C:\\Program Files\\" + folder;
      }
    }

    if (foundSys) {
      info.status = "ok";
      info.version = sysVer;
      info.detail = detail;
    } else if (foundUser) {
      info.status = "per_user";
      info.version = userVer;
      info.detail = detail.empty() ? "Cai dat per-user (AppData)" : detail;
    } else {
      info.status = "missing";
      info.detail = "Chua cai dat";
    }

    result.push_back(std::move(info));
  }

  return result;
}

std::string BuildAppsInventoryJson(const std::vector<AppInfo>& apps) {
  std::ostringstream oss;
  oss << "[";
  for (size_t i = 0; i < apps.size(); ++i) {
    if (i > 0) oss << ",";
    oss << "{\"id\":\"" << JsonEscape(apps[i].id)
        << "\",\"name\":\"" << JsonEscape(apps[i].name)
        << "\",\"status\":\"" << JsonEscape(apps[i].status)
        << "\",\"version\":\"" << JsonEscape(apps[i].version)
        << "\",\"detail\":\"" << JsonEscape(apps[i].detail) << "\"}";
  }
  oss << "]";
  return oss.str();
}

bool IsSafePackageFilename(const std::string& name) {
  if (name.empty() || name.size() > 180) return false;
  if (name.find("..") != std::string::npos) return false;
  if (!EndsWithInsensitive(name, ".exe") && !EndsWithInsensitive(name, ".msi")) return false;
  for (unsigned char c : name) {
    bool ok = std::isalnum(c) || c == '.' || c == '-' || c == '_' || c == '+';
    if (!ok) return false;
  }
  return true;
}

std::string MatchPackageToAppId(const std::string& filename) {
  std::string lower = ToLowerAscii(filename);
  for (const auto& spec : GetSupportedApps()) {
    if (lower.rfind(spec.match_prefix, 0) == 0 ||
        lower.find("_" + spec.match_prefix) != std::string::npos ||
        lower.find("-" + spec.match_prefix) != std::string::npos) {
      return spec.id;
    }
  }
  return "";
}

std::string FindMatchingPackageFile(const std::wstring& packagesDir, const std::string& appId) {
  std::wstring pattern = packagesDir + L"\\*";
  WIN32_FIND_DATAW fd{};
  HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
  if (hFind == INVALID_HANDLE_VALUE) return "";

  std::string best;
  do {
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
    std::string fname = WideToUtf8(fd.cFileName);
    if (!IsSafePackageFilename(fname)) continue;
    if (MatchPackageToAppId(fname) == appId) {
      // Ưu tiên tên mới hơn theo thứ tự từ điển (vd python-3.12 > python-3.11)
      if (best.empty() || fname > best) {
        best = fname;
      }
    }
  } while (FindNextFileW(hFind, &fd));
  FindClose(hFind);
  return best;
}

}  // namespace lm
