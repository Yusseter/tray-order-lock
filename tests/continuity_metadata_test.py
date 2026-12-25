"""Exercise production continuity matching with simulated tray registry entries.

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
#include <cwctype>
#include <iostream>
#include <cwchar>
#include <mutex>
#include <map>
#include <string>
#include <vector>
using BYTE = unsigned char;
using DWORD = unsigned long;
struct Entry { DWORD uid; std::wstring path, tooltip; std::vector<BYTE> icon; };
std::map<std::wstring, Entry> entries;
std::map<std::wstring,std::wstring> packageStorage;
bool packageWriteSuccess=true;
int Wh_SetStringValue(const wchar_t* key,const wchar_t* value) {
    if(!packageWriteSuccess) return 0;
    packageStorage[key]=value; return 1;
}
std::size_t Wh_GetStringValue(const wchar_t* key,wchar_t* buffer,std::size_t chars) {
    const auto it=packageStorage.find(key);
    if(it==packageStorage.end() || it->second.size()>=chars) return 0;
    std::copy(it->second.begin(),it->second.end(),buffer);
    buffer[it->second.size()]=0; return it->second.size();
}
''' + section("struct ContinuityIdentityMetadata {", "struct LiveIdentityMapping {") + section(
    "std::wstring ToLower(", "std::wstring MakeTrayEntrySubkey(") + r'''
std::wstring MakeTrayEntrySubkey(std::uint64_t identity) { return std::to_wstring(identity); }
bool QueryIconGuid(const std::wstring&, std::wstring*) { return false; }
bool QueryDwordValue(const std::wstring& key, const wchar_t*, DWORD* uid) {
    *uid = entries.at(key).uid; return true;
}
std::wstring QueryStringValue(const std::wstring& key, const wchar_t* name) {
    return std::wstring(name) == L"ExecutablePath" ? entries.at(key).path : entries.at(key).tooltip;
}
bool QueryBinaryValue(const std::wstring& key, const wchar_t*, std::vector<BYTE>* value) {
    *value = entries.at(key).icon; return !value->empty();
}
''' + section("std::wstring NormalizeContinuityTooltip(", "std::wstring BuildLogicalKey(") + r'''
bool check(bool condition, const char* name) {
    if (!condition) std::cerr << "FAIL: " << name << '\n';
    return condition;
}
int main() {
    entries[L"1"] = {3, LR"(C:\Program Files\WindowsApps\Claude_6.6395.0.0_x64__publisher\app\Claude.exe)", L"", {1,2,3}};
    entries[L"2"] = {3, LR"(C:\Program Files\WindowsApps\Claude_6.28899.2.0_x64__publisher\app\Claude.exe)", L"", {1,2,3}};
    entries[L"3"] = {3, LR"(C:\Program Files\WindowsApps\Other_6.28899.2.0_x64__publisher\app\Other.exe)", L"", {1,2,3}};
    entries[L"4"] = {4, entries[L"2"].path, L"", {1,2,3}};
    entries[L"5"] = {3, entries[L"2"].path, L"", {1,2,4}};
    entries[L"6"] = {3, LR"(C:\other.exe)", L"  Example  ", {1,2,3}};
    entries[L"7"] = {3, LR"(C:\other2.exe)", L"example", {1,2,3}};
    entries[L"8"] = {3, LR"(C:\other.exe)", L"", {1,2,3}};
    entries[L"9"] = {3, LR"(D:\WindowsApps\Claude_6.6395.0.0_x64__publisher\app\Claude.exe)", L"", {1,2,3}};
    entries[L"10"] = {3, entries[L"2"].path, L"Claude", {1,2,3}};
    entries[L"11"] = {3, entries[L"3"].path, L"Claude", {1,2,3}};
    entries[L"12"] = {3, entries[L"2"].path, L"Claude", {1,2,4}};
    ContinuityIdentityMetadata a,b,c,d,e,legacy1,legacy2,nonpackage,otherRoot,withTooltip,otherFamily,otherIcon;
    if (!check(BuildContinuityIdentityMetadata(1, &a), "old WindowsApps identity without tooltip is supported")) return 1;
    if (!check(BuildContinuityIdentityMetadata(2, &b), "new WindowsApps identity without tooltip is supported")) return 1;
    if (!check(BuildContinuityIdentityMetadata(3, &c) && BuildContinuityIdentityMetadata(4, &d) && BuildContinuityIdentityMetadata(5, &e), "other WindowsApps identities are supported")) return 1;
    if (!check(ContinuityIdentityMatches(a,b), "same family, UID and icon match across package versions")) return 1;
    if (!check(BuildContinuityIdentityMetadata(9, &otherRoot) && ContinuityIdentityMatches(otherRoot,b), "matching package across installation roots")) return 1;
    if (!check(!ContinuityIdentityMatches(a,c) && !ContinuityIdentityMatches(a,d), "different family or UID do not match")) return 1;
    if (!check(ContinuityIdentityMatches(a,e) && ContinuityIdentityMatches(e,a), "packaged icon artwork changes across updates still match")) return 1;
    if (!check(BuildContinuityIdentityMetadata(10, &withTooltip) && BuildContinuityIdentityMetadata(11, &otherFamily) && BuildContinuityIdentityMetadata(12, &otherIcon), "WindowsApps identities with tooltips are supported")) return 1;
    if (!check(ContinuityIdentityMatches(a,withTooltip) && ContinuityIdentityMatches(withTooltip,a), "a missing tooltip on either version preserves same-family matching")) return 1;
    if (!check(!ContinuityIdentityMatches(a,otherFamily) && !ContinuityIdentityMatches(otherFamily,a) && ContinuityIdentityMatches(a,otherIcon) && ContinuityIdentityMatches(otherIcon,a), "mixed tooltip states match by family and UID, not artwork")) return 1;
    if (!check(BuildContinuityIdentityMetadata(6, &legacy1) && BuildContinuityIdentityMetadata(7, &legacy2) && ContinuityIdentityMatches(legacy1,legacy2), "legacy tooltip matching remains supported")) return 1;
    if (!check(!BuildContinuityIdentityMetadata(8, &nonpackage), "missing tooltip on non-WindowsApps identity remains unsupported")) return 1;
    const std::wstring storedGuid=L"guid:{persisted-package}";
    RememberPackageIdentity(storedGuid,entries[L"2"].path,entries[L"2"].icon);
    g_packageHistory.clear();
    ContinuityIdentityMetadata stored;
    if (!check(LoadPackageIdentity(storedGuid,&stored) && stored.guidBacked &&
               ContinuityIdentityMatches(a,stored), "GUID evidence survives an in-memory cache reset")) return 1;
    const auto uidKey=L"uid:3|path:"+BuildVersionNormalizedPath(entries[L"2"].path);
    RememberPackageIdentity(uidKey,entries[L"2"].path,entries[L"2"].icon);
    g_packageHistory.clear();
    if (!check(LoadPackageIdentity(uidKey,&stored) && !stored.guidBacked && stored.uid==3 &&
               ContinuityIdentityMatches(b,stored), "UID evidence also survives session changes")) return 1;
    if (!check(ContinuityIdentityMatches(e,stored), "cached UID evidence matches an updated icon")) return 1;
    const auto guidName=HashedStorageName(L"PackageIdentityV2",storedGuid);
    const auto guidRecord=packageStorage[guidName];
    const auto storeRecord=[&](const std::wstring& record){packageStorage[guidName]=record;g_packageHistory.clear();};
    storeRecord(L"TOR_PACKAGE_V2\tguid:{other}\t"+entries[L"2"].path+L"\t01");
    if (!check(!LoadPackageIdentity(storedGuid,&stored), "a record stored for another key is rejected")) return 1;
    storeRecord(guidRecord);
    if (!check(LoadPackageIdentity(storedGuid,&stored) && guidRecord.find(L'\n')==std::wstring::npos,
               "package records contain no line breaks")) return 1;
    storeRecord(L"TOR_PACKAGE_V2\t"+storedGuid+L"\t"+entries[L"2"].path+L"\t0g");
    if (!check(!LoadPackageIdentity(storedGuid,&stored), "invalid hex metadata is rejected")) return 1;
    storeRecord(L"TOR_PACKAGE_V2\t"+storedGuid+L"\t"+entries[L"2"].path+L"\t0");
    if (!check(!LoadPackageIdentity(storedGuid,&stored), "truncated metadata is rejected")) return 1;
    storeRecord(L"unknown-version\t"+storedGuid+L"\t"+entries[L"2"].path+L"\t01");
    if (!check(!LoadPackageIdentity(storedGuid,&stored), "unsupported metadata format is rejected")) return 1;
    packageStorage[HashedStorageName(L"PackageIdentityV2",uidKey)]=L"TOR_PACKAGE_V2\t"+uidKey+L"\t"+entries[L"3"].path+L"\t010203";
    if (!check(!LoadPackageIdentity(uidKey,&stored), "a UID record with the wrong executable is rejected")) return 1;
    ContinuityIdentityMetadata guidOld,guidNew;
    guidOld.guidBacked=guidNew.guidBacked=true;
    guidOld.normalizedExecutablePath=LR"({pf}\windowsapps\app_<version>_x64__publisher\app.exe)";
    guidNew.normalizedExecutablePath=guidOld.normalizedExecutablePath;
    guidOld.iconSnapshot={1,2,3}; guidNew.iconSnapshot={4,5,6};
    if (!check(!ContinuityIdentityMatches(guidNew,guidOld), "GUID artwork change needs a sole package icon")) return 1;
    guidNew.soleVersionIcon=true;
    if (!check(ContinuityIdentityMatches(guidNew,guidOld) && ContinuityIdentityMatches(guidOld,guidNew),
               "sole GUID package icon matches across artwork changes")) return 1;
    entries[L"20"]={51,LR"(c:\tools\app.exe)",L"App",{7,7,7}};
    entries[L"21"]={52,entries[L"20"].path,L"App",{7,7,7}};
    entries[L"22"]={53,entries[L"20"].path,L"Sensor",{8,8,8}};
    const std::wstring volatileOld=LR"(uid:51|path:c:\tools\app.exe)";
    const std::wstring volatileNew=LR"(uid:52|path:c:\tools\app.exe)";
    const std::wstring volatileOther=LR"(uid:53|path:c:\tools\app.exe)";
    std::wstring volatilePredecessor;
    if (!check(!FindVolatileUidPredecessor(21,volatileNew,{volatileOld},&volatilePredecessor),
               "no volatile UID predecessor before one was recorded")) return 1;
    RememberVolatileUidKey(20,volatileOld);
    g_volatileUidHistory.clear();
    if (!check(FindVolatileUidPredecessor(21,volatileNew,{L"first",volatileOld},&volatilePredecessor) &&
               volatilePredecessor==volatileOld, "a relaunch with a new UID inherits the recorded key")) return 1;
    if (!check(!FindVolatileUidPredecessor(22,volatileOther,{volatileOld},&volatilePredecessor),
               "a sibling icon with different artwork is not merged")) return 1;
    if (!check(!FindVolatileUidPredecessor(21,volatileNew,{volatileOld,volatileNew},&volatilePredecessor),
               "a known UID key keeps its own position")) return 1;
    if (!check(!FindVolatileUidPredecessor(21,volatileNew,{L"first"},&volatilePredecessor),
               "a recorded key missing from canonical order is ignored")) return 1;
    RememberVolatileUidKey(1,L"uid:3|path:"+BuildVersionNormalizedPath(entries[L"1"].path));
    if (!check(packageStorage.count(HashedStorageName(L"VolatileUidV2",BuildVersionNormalizedPath(entries[L"1"].path)))==0,
               "packaged UID keys stay with package continuity")) return 1;
    packageWriteSuccess=false;
    RememberPackageIdentity(L"guid:{failed-write}",entries[L"2"].path,entries[L"2"].icon);
    if (!check(!LoadPackageIdentity(L"guid:{failed-write}",&stored), "a failed write does not create false persisted evidence")) return 1;
    std::cout << "PASS: continuity metadata matching\n";
}
'''

compiler = shutil.which("g++") or shutil.which("clang++")
if not compiler:
    raise SystemExit("A C++17 compiler (g++ or clang++) is required on PATH")
folder = Path(tempfile.gettempdir()) / "tray-order-lock-continuity-test"
folder.mkdir(exist_ok=True)
cpp = folder / "continuity_metadata_test.cpp"
exe = folder / "continuity_metadata_test.exe"
cpp.write_text(code, encoding="utf-8")
subprocess.run([compiler, "-std=c++17", str(cpp), "-o", str(exe)], check=True)
raise SystemExit(subprocess.run([str(exe)]).returncode)
