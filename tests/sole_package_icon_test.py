"""Exercise the sole-package-icon check with a simulated NotifyIconSettings key.

Run with Python 3 and a C++17 compiler available on PATH.
"""

from pathlib import Path
import shutil
import subprocess
import tempfile

source = (Path(__file__).resolve().parents[1] / "tray-order-lock.wh.cpp").read_text(encoding="utf-8")


def section(start, end):
    return source[source.index(start) : source.index(end, source.index(start))]


code = r'''
#include <algorithm>
#include <cstdint>
#include <cwchar>
#include <cwctype>
#include <iostream>
#include <map>
#include <string>
#include <utility>
#include <vector>
using DWORD = unsigned long;
using LONG = long;
using BYTE = unsigned char;
using HKEY = void*;
#define ARRAYSIZE(a) (sizeof(a) / sizeof((a)[0]))
#define KEY_READ 0
#define ERROR_SUCCESS 0L
#define ERROR_NO_MORE_ITEMS 259L
#define HKEY_CURRENT_USER nullptr
#define TOR_LOG(...) ((void)0)
constexpr wchar_t kNotifyIconSettingsPath[] = L"Control Panel\\NotifyIconSettings";
''' + section("struct ContinuityIdentityMetadata {", "struct LiveIdentityMapping {") + section(
    "std::wstring ToLower(", "std::wstring MakeTrayEntrySubkey("
) + r'''
std::map<std::wstring, std::wstring> entries;
std::wstring MakeTrayEntrySubkey(std::uint64_t identity) {
    return std::wstring(kNotifyIconSettingsPath) + L"\\" + std::to_wstring(identity);
}
LONG RegOpenKeyExW(HKEY, const wchar_t*, DWORD, DWORD, HKEY* key) { *key = &entries; return ERROR_SUCCESS; }
LONG RegCloseKey(HKEY) { return ERROR_SUCCESS; }
LONG RegEnumKeyExW(HKEY, DWORD index, wchar_t* name, DWORD* length, void*, void*, void*, void*) {
    if (index >= entries.size()) return ERROR_NO_MORE_ITEMS;
    auto it = entries.begin();
    std::advance(it, index);
    wcsncpy(name, it->first.c_str(), *length);
    return ERROR_SUCCESS;
}
std::wstring QueryStringValue(const std::wstring& subkey, const wchar_t*) {
    const std::wstring prefix = std::wstring(kNotifyIconSettingsPath) + L"\\";
    if (subkey.rfind(prefix, 0) != 0) return L"";
    const auto it = entries.find(subkey.substr(prefix.size()));
    return it == entries.end() ? L"" : it->second;
}
''' + section("bool IsSolePackageIconForVersion(", "bool FindWindowsAppsUidCanonicalPredecessor(") + r'''
bool check(bool condition, const char* name) {
    if (!condition) std::cerr << "FAIL: " << name << '\n';
    return condition;
}
int main() {
    const std::wstring current = LR"(C:\Program Files\WindowsApps\WhatsApp_2.2546.4.0_x64__publisher\WhatsApp.exe)";
    const std::wstring older = LR"(C:\Program Files\WindowsApps\WhatsApp_2.2540.1.0_x64__publisher\WhatsApp.exe)";
    ContinuityIdentityMetadata metadata;
    metadata.normalizedExecutablePath = BuildWindowsAppsGuidContinuityPath(current, &metadata.packageVersion);
    entries = {{L"100", current}, {L"200", older}, {L"300", LR"(C:\Windows\explorer.exe)"}};
    if (!check(IsSolePackageIconForVersion(100, metadata),
               "the only icon of a package version is recognized")) return 1;
    if (!check(!IsSolePackageIconForVersion(200, metadata),
               "an icon of another package version is not the sole icon")) return 1;
    entries[L"400"] = current;
    if (!check(!IsSolePackageIconForVersion(100, metadata),
               "two icons of the same package version are not sole")) return 1;
    std::cout << "PASS: sole package icon detection\n";
    return 0;
}
'''

compiler = shutil.which("g++") or shutil.which("clang++")
if not compiler:
    raise SystemExit("A C++17 compiler (g++ or clang++) is required on PATH")
folder = Path(tempfile.gettempdir()) / "tray-order-lock-continuity-test"
folder.mkdir(exist_ok=True)
cpp = folder / "sole_package_icon_test.cpp"
exe = folder / "sole_package_icon_test.exe"
cpp.write_text(code, encoding="utf-8")
subprocess.run([compiler, "-std=c++17", str(cpp), "-o", str(exe)], check=True)
raise SystemExit(subprocess.run([str(exe)]).returncode)
