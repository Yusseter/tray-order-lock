"""Migrate pre-0.4.0 storage into per-user values that portable Windhawk can hold,
keep the stored order within the portable value limit, and load it when Windows
has no UIOrderList yet.

The fake storage rejects line breaks in values and `=` in value names, as the
INI file of portable Windhawk does. Pass `--dump <file>` with a JSON object of
legacy string values (and `ints` for integer values) to run the migration on a
copy of real storage.

Run with Python 3 and a C++17 compiler available on PATH.
"""

from pathlib import Path
import json
import shutil
import subprocess
import sys
import tempfile

source = (Path(__file__).resolve().parents[1] / "tray-order-lock.wh.cpp").read_text(encoding="utf-8")


def section(start, end):
    return source[source.index(start) : source.index(end, source.index(start))]


def literal(text):
    return "std::wstring{" + ",".join(f"wchar_t({ord(c)})" for c in text) + "}"


package_path = r"{6D809377-6AF0-444B-8957-A3773F02200E}\WindowsApps\Vendor.App_1.2.3.0_x64__abc\App.exe"
legacy = {
    "CanonicalOrderV200": "TRAY_ORDER_LOCK_V200\nguid:{11111111-2222-3333-4444-555555555555}\n"
    "uid:7|path:c:\\tools\\a=b\\app.exe\nuid:1|path:{6d809377-6af0-444b-8957-a3773f02200e}\\windowsapps\\vendor.app_<version>_x64__abc\\app.exe\n",
    "PackageIdentityV1.guid:{11111111-2222-3333-4444-555555555555}": "TOR_PACKAGE_V1\n" + package_path + "\n0102",
    "PackageIdentityV1.uid:7|path:c:\\tools\\a=b\\app.exe": "TOR_PACKAGE_V1\nC:\\Tools\\a=b\\App.exe\nff",
    "VolatileUidV1.c:\\tools\\a=b\\app.exe": "TOR_VOLATILE_UID_V1\nuid:7|path:c:\\tools\\a=b\\app.exe\n0a0b",
}
ints = {"CanonicalLiveBaselineSizeV1": 12, "CanonicalLiveBaselineTrustedV1": 1}
if "--dump" in sys.argv:
    dump = json.loads(Path(sys.argv[sys.argv.index("--dump") + 1]).read_text(encoding="utf-8"))
    ints = dump.pop("ints", {})
    legacy = dump

seed = "".join(f"    storage[{literal(k)}]={literal(v)};\n" for k, v in legacy.items())
seed += "".join(f"    intStorage[{literal(k)}]={int(v)};\n" for k, v in ints.items())

code = r'''
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <iostream>
#include <map>
#include <mutex>
#include <string>
#include <vector>
using BOOL = int;
#define FALSE 0
#define TOR_LOG(...) ((void)0)
std::map<std::wstring, std::wstring> storage;
std::map<std::wstring, int> intStorage;
BOOL Wh_SetStringValue(const wchar_t* name, const wchar_t* value) {
    const std::wstring text = value;
    if (std::wstring(name).find(L'=') != std::wstring::npos ||
        text.find_first_of(L"\r\n") != std::wstring::npos) return FALSE;
    storage[name] = text;
    return 1;
}
std::size_t Wh_GetStringValue(const wchar_t* name, wchar_t* buffer, std::size_t chars) {
    const auto found = storage.find(name);
    if (found == storage.end() || found->second.size() >= chars) return 0;
    std::copy(found->second.begin(), found->second.end(), buffer);
    buffer[found->second.size()] = 0;
    return found->second.size();
}
int Wh_GetIntValue(const wchar_t* name, int fallback) {
    const auto found = intStorage.find(name);
    return found == intStorage.end() ? fallback : found->second;
}
BOOL Wh_SetIntValue(const wchar_t* name, int value) {
    if (std::wstring(name).find(L'=') != std::wstring::npos) return FALSE;
    intStorage[name] = value;
    return 1;
}
''' + section("// Value names get the current user's prefix", "constexpr int kOverflowLocation") + r'''
std::vector<std::wstring> g_canonicalOrder;
std::mutex g_canonicalMutex;
bool g_canonicalLoadedFromStorage = false;
std::atomic<bool> g_liveBaselineTrusted = false;
std::atomic<unsigned int> g_liveBaselineSize = 0;
std::atomic<bool> g_liveBaselineActiveInSession = false;
std::mutex g_packageHistoryMutex, g_volatileUidMutex;
std::map<std::wstring, std::wstring> g_packageHistory, g_volatileUidHistory;
void ExpireTrayEntryCache() {}
''' + section("// Windhawk storage is shared by every user", "// Keep package identity evidence") + section(
    "std::wstring VolatileUidPath(", "std::wstring HexBytes("
) + section("std::wstring SerializeCanonicalOrder(", "std::vector<std::wstring> CollectRegistryLogicalKeys(") + r'''
struct UIOrderSnapshot { bool valid = false; long status = 2; std::vector<std::uint64_t> entries; };
struct LogicalSnapshotEntry { std::wstring key; };
std::vector<std::wstring> registryKeys, trayKeys;
UIOrderSnapshot CaptureUIOrderSnapshot() { return {}; }
std::vector<LogicalSnapshotEntry> BuildLogicalSnapshot(const UIOrderSnapshot&) {
    std::vector<LogicalSnapshotEntry> entries;
    for (const auto& key : trayKeys) entries.push_back({key});
    return entries;
}
std::vector<std::wstring> CollectRegistryLogicalKeys() { return registryKeys; }
''' + section("bool PersistCanonicalOrderLocked(", "unsigned int MergeLiveKeysLocked(") + r'''
unsigned int MergeLiveKeysLocked(const std::vector<LogicalSnapshotEntry>& entries) {
    for (const auto& entry : entries) g_canonicalOrder.push_back(entry.key);
    return static_cast<unsigned int>(entries.size());
}
unsigned int MergeLoadedLiveKeysLocked(const std::vector<LogicalSnapshotEntry>&, const std::vector<std::wstring>&,
                                       unsigned int*) { return 0; }
''' + section("void InitializeCanonicalState(", "std::vector<std::uint64_t> WithoutIdentity(") + r'''
bool check(bool ok, const char* name) { if (!ok) std::cerr << "FAIL: " << name << '\n'; return ok; }
std::vector<std::wstring> order(const std::wstring& prefix) {
    std::vector<std::wstring> result;
    g_storagePrefix = prefix;
    ParseStoredOrder(ReadStorageString(StorageName(kCanonicalOrderValueName)), kCanonicalStorageHeader, L'\t', &result);
    return result;
}
std::wstring field(const std::wstring& value, std::size_t index) {
    std::size_t start = 0;
    for (std::size_t i = 0; i < index; ++i) start = value.find(L'\t', start) + 1;
    return value.substr(start, value.find(L'\t', start) - start);
}
int main() {
''' + seed + r'''
    const auto before = storage;
    std::vector<std::wstring> legacyOrder;
    if (!check(ParseStoredOrder(storage[kLegacyCanonicalOrderValueName], kLegacyCanonicalStorageHeader, L'\n', &legacyOrder),
               "legacy order parses")) return 1;
    const std::wstring first = L"S-1-5-21-1-1001.";
    g_storagePrefix = first;
    MigrateLegacyStorageLocked();
    if (!check(order(first) == legacyOrder, "the migrated order equals the legacy order")) return 1;
    unsigned packages = 0, volatileUids = 0;
    for (const auto& key : legacyOrder) {
        const auto package = before.find(L"PackageIdentityV1." + key);
        if (package != before.end()) {
            const auto record = ReadStorageString(HashedStorageName(L"PackageIdentityV2", key));
            const auto& old = package->second;
            const auto split = old.find(L'\n', 15);
            if (!check(field(record, 0) == L"TOR_PACKAGE_V2" && field(record, 1) == key &&
                       field(record, 2) == old.substr(15, split - 15) && field(record, 3) == old.substr(split + 1),
                       "every package record survives under its hashed name")) return 1;
            packages++;
        }
        const auto path = VolatileUidPath(key);
        const auto uid = path.empty() ? before.end() : before.find(L"VolatileUidV1." + path);
        if (uid != before.end()) {
            const auto record = ReadStorageString(HashedStorageName(L"VolatileUidV2", path));
            const auto& old = uid->second;
            const auto split = old.find(L'\n', 20);
            if (!check(field(record, 0) == L"TOR_VOLATILE_UID_V2" && field(record, 1) == old.substr(20, split - 20) &&
                       field(record, 2) == old.substr(split + 1),
                       "every volatile UID record survives under its hashed name")) return 1;
            volatileUids++;
        }
    }
    for (const auto& value : storage) {
        if (before.count(value.first)) continue;
        if (!check(value.first.compare(0, first.size(), first) == 0, "new values carry the user prefix")) return 1;
    }
    if (!check(intStorage[StorageName(kLiveBaselineSizeValueName)] == Wh_GetIntValue(kLiveBaselineSizeValueName, 0) &&
               intStorage[StorageName(kLiveBaselineTrustedValueName)] == Wh_GetIntValue(kLiveBaselineTrustedValueName, 0) &&
               intStorage[kLegacyStorageClaimedValueName] == 1, "the baseline is copied and the legacy data is claimed")) return 1;
    for (const auto& value : before) {
        if (!check(storage[value.first] == value.second, "legacy values stay for a downgrade")) return 1;
    }
    if (!check(order(L"S-1-5-21-1-1002.").empty() && (MigrateLegacyStorageLocked(), order(L"S-1-5-21-1-1002.").empty()),
               "a second user starts with an empty order")) return 1;
    storage.clear(); intStorage.clear();
    storage[kLegacyCanonicalOrderValueName] = L"TRAY_ORDER_LOCK_V200 guid:{1} guid:{2}";
    g_storagePrefix = first;
    MigrateLegacyStorageLocked();
    if (!check(order(first).empty() && intStorage.count(kLegacyStorageClaimedValueName) == 0,
               "a legacy order flattened by portable storage is not claimed")) return 1;
    storage.clear();
    g_canonicalOrder.clear();
    for (int i = 0; i < 600; ++i) g_canonicalOrder.push_back(L"uid:" + std::to_wstring(i) + L"|path:" + std::wstring(80, L'x'));
    trayKeys = {g_canonicalOrder[0], g_canonicalOrder[599]};
    registryKeys = {g_canonicalOrder[1], g_canonicalOrder[2]};
    const auto kept = g_canonicalOrder;
    if (!check(PersistCanonicalOrderLocked(), "an oversized order is trimmed and stored")) return 1;
    const auto stored = order(first);
    if (!check(stored == g_canonicalOrder && ReadStorageString(StorageName(kCanonicalOrderValueName)).size() <= kMaximumStorageValueChars,
               "the trimmed order fits the portable value limit")) return 1;
    for (const auto& key : {kept[0], kept[1], kept[2], kept[599]}) {
        if (!check(std::find(stored.begin(), stored.end(), key) != stored.end(),
                   "tray and registry keys are kept before other keys")) return 1;
    }
    if (!check(std::find(stored.begin(), stored.end(), kept[3]) == stored.end() &&
               std::find(stored.begin(), stored.end(), kept[598]) != stored.end(),
               "earlier keys without a registry entry go first")) return 1;
    g_canonicalOrder = kept;
    trayKeys.assign(kept.begin() + 3, kept.end());
    if (!check(!PersistCanonicalOrderLocked() && g_canonicalOrder == kept,
               "a failed write leaves the order untouched")) return 1;
    if (!check(!WriteStorageString(L"long", std::wstring(kMaximumStorageValueChars + 1, L'a')) &&
               WriteStorageString(L"long", std::wstring(kMaximumStorageValueChars, L'a')),
               "values above the portable limit are not stored")) return 1;
    storage.clear(); intStorage.clear(); trayKeys.clear();
    g_storagePrefix = first;
    g_canonicalOrder = {L"guid:{1}", L"guid:{2}", L"guid:{3}"};
    const auto learned = g_canonicalOrder;
    PersistCanonicalOrderLocked();
    g_canonicalOrder.clear();
    InitializeCanonicalState();
    if (!check(g_canonicalOrder == learned && g_canonicalLoadedFromStorage && order(first) == learned,
               "the learned order loads without UIOrderList")) return 1;
    std::cout << "PASS: legacy storage migration (" << legacyOrder.size() << " keys, " << packages
              << " package records, " << volatileUids << " volatile UID records), order trimming and loading without UIOrderList\n";
    return 0;
}
'''

compiler = shutil.which("g++") or shutil.which("clang++")
if not compiler:
    raise SystemExit("A C++17 compiler (g++ or clang++) is required on PATH")
folder = Path(tempfile.gettempdir()) / "tray-order-lock-continuity-test"
folder.mkdir(exist_ok=True)
cpp = folder / "storage_migration_test.cpp"
exe = folder / "storage_migration_test.exe"
cpp.write_text(code, encoding="utf-8")
subprocess.run([compiler, "-std=c++17", str(cpp), "-o", str(exe)], check=True)
raise SystemExit(subprocess.run([str(exe)]).returncode)
