// Danh muc phan mem hoc tap & kiem ke (Python, MariaDB, HeidiSQL, Inkscape, GIMP, Thonny)
#pragma once

#include <string>
#include <vector>

namespace lm {

struct AppSpec {
  std::string id;            // python, mariadb, heidisql, inkscape, gimp, thonny
  std::string display_name;  // Ten hien thi tren giao dien
  std::string winget_id;     // ID dung khi fallback winget --scope machine
  std::string match_prefix;  // Tien to file bo cai offline trong packages\ (viet thuong)
};

struct AppInfo {
  std::string id;
  std::string name;
  std::string status;   // "ok" | "per_user" | "missing"
  std::string version;
  std::string detail;
};

const std::vector<AppSpec>& GetSupportedApps();
const AppSpec* FindAppSpec(const std::string& id);

// Quét Registry HKLM/WOW6432Node/HKCU + thư mục Users để kiểm kê phần mềm học tập
std::vector<AppInfo> ScanInstalledApps();
std::string BuildAppsInventoryJson(const std::vector<AppInfo>& apps);

// Xác thực tên file bộ cài offline (chống path traversal, chỉ cho phép .exe / .msi)
bool IsSafePackageFilename(const std::string& name);

// Khớp tên file bộ cài với app_id (vd: python-3.12.exe -> "python")
std::string MatchPackageToAppId(const std::string& filename);

// Tìm file bộ cài phù hợp nhất trong thư mục packages
std::string FindMatchingPackageFile(const std::wstring& packagesDir, const std::string& appId);

}  // namespace lm
