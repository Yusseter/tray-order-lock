"""Run the whole mod source against a fake registry, mod storage and overflow area.

Run with Python 3 and a C++20 compiler available on PATH.
"""

from pathlib import Path
import shutil
import subprocess
import tempfile

source = Path(__file__).resolve().parents[1] / "tray-order-lock.wh.cpp"

header = r'''
#pragma once
#include <windows.h>
#include <commctrl.h>
#include <string>
#include <vector>

#define Wh_Log(...) ((void)0)

LONG FakeRegGetValue(HKEY, LPCWSTR, LPCWSTR, DWORD, DWORD*, void*, DWORD*);
LONG FakeRegOpenKey(HKEY, LPCWSTR, DWORD, REGSAM, HKEY*);
LONG FakeRegEnumKey(HKEY, DWORD, LPWSTR, DWORD*, DWORD*, LPWSTR, DWORD*, FILETIME*);
LONG FakeRegCloseKey(HKEY);
#undef RegGetValueW
#undef RegOpenKeyExW
#undef RegEnumKeyExW
#define RegGetValueW FakeRegGetValue
#define RegOpenKeyExW FakeRegOpenKey
#define RegEnumKeyExW FakeRegEnumKey
#define RegCloseKey FakeRegCloseKey

int Wh_GetIntSetting(const wchar_t*);
size_t Wh_GetModStoragePath(wchar_t*, size_t);
size_t Wh_GetStringValue(const wchar_t*, wchar_t*, size_t);
BOOL Wh_SetStringValue(const wchar_t*, const wchar_t*);
int Wh_GetIntValue(const wchar_t*, int);
BOOL Wh_SetIntValue(const wchar_t*, int);
BOOL Wh_ApplyHookOperations();

namespace WindhawkUtils {
struct StringSetting {
    std::wstring value;
    operator const wchar_t*() const { return value.c_str(); }
    static StringSetting make(const wchar_t* name) {
        return {std::wstring(name) == L"orderingBehavior" ? L"preserveManual" : L"windowsDefault"};
    }
};
using SubclassProc = LRESULT(CALLBACK*)(HWND, UINT, WPARAM, LPARAM, DWORD_PTR);
inline BOOL SetWindowSubclassFromAnyThread(HWND, SubclassProc, DWORD_PTR) { return FALSE; }
inline void RemoveWindowSubclassFromAnyThread(HWND, SubclassProc) {}
struct SYMBOL_HOOK {
    std::vector<std::wstring> symbols;
    void* original;
    void* hook = nullptr;
    bool optional = false;
    template <class A>
    SYMBOL_HOOK(std::vector<std::wstring> s, A a) : symbols(s), original((void*)a) {}
    template <class A, class B>
    SYMBOL_HOOK(std::vector<std::wstring> s, A a, B, bool o = false)
        : symbols(s), original((void*)a), optional(o) {}
};
inline bool HookSymbols(HMODULE, SYMBOL_HOOK*, size_t) { return false; }
template <class A>
bool SetFunctionHook(A, A, A*) { return true; }
}
'''

code = r'''
#include "tray-order-lock.wh.cpp"
#include <iostream>
#include <map>

struct Entry { std::wstring guid; std::wstring path; std::wstring tooltip; DWORD uid = 0; std::vector<BYTE> image; };
std::map<std::uint64_t, Entry> registry;
std::vector<std::uint64_t> trayOrder;
std::map<std::wstring, std::wstring> strings;
std::map<std::wstring, int> integers;
LONG enumerationError = ERROR_SUCCESS;
DWORD enumerationErrorIndex = 0;
unsigned int failedEnumerations = 0;
std::uint64_t entryWriteTime = 0;
unsigned int entryReads = 0;
unsigned int recordReads = 0;

LONG FakeRegGetValue(HKEY, LPCWSTR key, LPCWSTR value, DWORD, DWORD* type, void* data, DWORD* size) {
    const auto put = [&](DWORD valueType, const void* bytes, std::size_t length) -> LONG {
        if (type) *type = valueType;
        const DWORD capacity = *size;
        *size = static_cast<DWORD>(length);
        if (!data) return ERROR_SUCCESS;
        if (capacity < length) return ERROR_MORE_DATA;
        std::memcpy(data, bytes, length);
        return ERROR_SUCCESS;
    };
    const auto text = [&](const std::wstring& content) -> LONG {
        return content.empty() ? ERROR_FILE_NOT_FOUND
                               : put(REG_SZ, content.c_str(), (content.size() + 1) * sizeof(wchar_t));
    };
    const std::wstring name = value;
    if (name == L"UIOrderList") return put(REG_BINARY, trayOrder.data(), trayOrder.size() * sizeof(trayOrder[0]));
    ++entryReads;
    const std::wstring path = key;
    const auto found = registry.find(std::wcstoull(path.substr(path.rfind(L'\\') + 1).c_str(), nullptr, 10));
    if (found == registry.end()) return ERROR_FILE_NOT_FOUND;
    const Entry& entry = found->second;
    if (name == L"IconGuid") return text(entry.guid);
    if (name == L"ExecutablePath") return text(entry.path);
    if (name == L"InitialTooltip") return text(entry.tooltip);
    if (name == L"UID" && entry.guid.empty()) return put(REG_DWORD, &entry.uid, sizeof(entry.uid));
    if (name == L"IconSnapshot") return put(REG_BINARY, entry.image.data(), entry.image.size());
    return ERROR_FILE_NOT_FOUND;
}
LONG FakeRegOpenKey(HKEY, LPCWSTR, DWORD, REGSAM, HKEY* key) { *key = reinterpret_cast<HKEY>(1); return ERROR_SUCCESS; }
LONG FakeRegCloseKey(HKEY) { return ERROR_SUCCESS; }
// A changed entry gets another write time, long before the current time unless entryWriteTime is set.
std::uint64_t WriteTime(const Entry& entry) {
    const std::hash<std::wstring> hash;
    return entryWriteTime ? entryWriteTime
                          : hash(entry.guid + L"|" + entry.path + L"|" + entry.tooltip + L"|" + std::to_wstring(entry.uid) +
                                 L"|" + std::wstring(entry.image.begin(), entry.image.end())) >> 16;
}
LONG FakeRegEnumKey(HKEY, DWORD index, LPWSTR name, DWORD* length, DWORD*, LPWSTR, DWORD*, FILETIME* written) {
    if (enumerationError != ERROR_SUCCESS && index >= enumerationErrorIndex) {
        if (++failedEnumerations > 1000) {
            std::cerr << "FAIL: a failing registry enumeration never ends\n";
            std::exit(1);
        }
        return enumerationError;
    }
    if (index >= registry.size()) return ERROR_NO_MORE_ITEMS;
    const auto& [identity, entry] = *std::next(registry.begin(), index);
    const std::wstring text = std::to_wstring(identity);
    if (written) {
        const std::uint64_t time = WriteTime(entry);
        *written = {static_cast<DWORD>(time), static_cast<DWORD>(time >> 32)};
    }
    std::wcscpy(name, text.c_str());
    *length = static_cast<DWORD>(text.size());
    return ERROR_SUCCESS;
}

int Wh_GetIntSetting(const wchar_t*) { return 0; }
size_t Wh_GetModStoragePath(wchar_t*, size_t) { return 0; }
size_t Wh_GetStringValue(const wchar_t* name, wchar_t* buffer, size_t capacity) {
    ++recordReads;
    const auto found = strings.find(name);
    if (found == strings.end() || found->second.size() >= capacity) return 0;
    std::wcscpy(buffer, found->second.c_str());
    return found->second.size();
}
BOOL Wh_SetStringValue(const wchar_t* name, const wchar_t* value) { strings[name] = value; return TRUE; }
int Wh_GetIntValue(const wchar_t* name, int fallback) {
    const auto found = integers.find(name);
    return found == integers.end() ? fallback : found->second;
}
BOOL Wh_SetIntValue(const wchar_t* name, int value) { integers[name] = value; return TRUE; }
BOOL Wh_ApplyHookOperations() { return TRUE; }

struct Icon : IUnknown {
    std::uint64_t identity = 0;
    ULONG references = 1;
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID, void** object) override { *object = this; ++references; return S_OK; }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++references; }
    ULONG STDMETHODCALLTYPE Release() override { return --references; }
};
std::vector<Icon*> overflow;

// Same vtable order as IVector: three IUnknown and three IInspectable methods, GetAt, get_Size.
struct IconVector {
    virtual HRESULT QueryInterface(REFIID, void** object) { *object = this; return S_OK; }
    virtual ULONG AddRef() { return 1; }
    virtual ULONG Release() { return 1; }
    virtual void GetIids() {}
    virtual void GetRuntimeClassName() {}
    virtual void GetTrustLevel() {}
    virtual HRESULT GetAt(unsigned int index, void** icon) {
        if (index >= overflow.size()) return E_FAIL;
        overflow[index]->AddRef();
        *icon = static_cast<IUnknown*>(overflow[index]);
        return S_OK;
    }
    virtual HRESULT GetSize(unsigned int* size) { *size = static_cast<unsigned int>(overflow.size()); return S_OK; }
} iconVector;
Icon model;
GUID vectorId{};

std::size_t TrayPosition(std::uint64_t identity) {
    return std::find(trayOrder.begin(), trayOrder.end(), identity) - trayOrder.begin();
}
int GetOverflow(void*, void** result) { *result = &iconVector; return S_OK; }
void AddVisible(void*, void* implementation) {
    Icon* icon = static_cast<Icon*>(implementation);
    auto position = overflow.begin();
    while (position != overflow.end() && TrayPosition((*position)->identity) < TrayPosition(icon->identity)) ++position;
    overflow.insert(position, icon);
}
void MoveInOverflow(Icon* icon, unsigned int index) {
    overflow.erase(std::find(overflow.begin(), overflow.end(), icon));
    overflow.insert(overflow.begin() + index, icon);
    trayOrder.erase(trayOrder.begin() + TrayPosition(icon->identity));
    const std::size_t position = index + 1 < overflow.size() ? TrayPosition(overflow[index + 1]->identity)
                                                             : TrayPosition(overflow[index - 1]->identity) + 1;
    trayOrder.insert(trayOrder.begin() + position, icon->identity);
}
void ManagerMove(void*, void* wrapper, int, unsigned int index) {
    Icon* icon = *static_cast<Icon**>(wrapper);
    MoveInOverflow(icon, index);
    icon->Release();
}
int ModelMove(void*, void* abi, int location, unsigned int index) {
    Icon* icon = static_cast<Icon*>(static_cast<IUnknown*>(abi));
    if (location == kOverflowLocation) {
        MoveInOverflow(icon, index);
    } else {
        trayOrder.erase(trayOrder.begin() + TrayPosition(icon->identity));
        trayOrder.insert(trayOrder.begin() + index, icon->identity);
    }
    return S_OK;
}

Icon* CreateIcon(std::uint64_t identity) {
    Icon* icon = new Icon;
    icon->identity = identity;
    StoreLiveMapping({icon, static_cast<IUnknown*>(icon), identity});
    return icon;
}
void StartApp(std::uint64_t identity) { NotificationAreaIconManager_AddVisible_Hook(&model, CreateIcon(identity)); }
void StartExplorer(const std::vector<std::uint64_t>& running) {
    overflow.clear();
    g_liveMappings.clear();
    g_restoreRetryIdentities.clear();
    g_scheduledRetryIdentities.clear();
    g_canonicalOrder.clear();
    g_packageHistory.clear();
    g_volatileUidHistory.clear();
    LoadSettings();
    g_storagePrefix = L"USER.";
    InitializeCanonicalState();
    for (const std::uint64_t identity : running) StartApp(identity);
}
// Windows fills the interface slots of a new icon object in its constructor.
int iconVtable = 0;
int otherVtable = 0;
void* iconInterfaceVtable = &iconVtable;
void* ConstructIcon(void* object, void*, void*) {
    void** slots = static_cast<void**>(object);
    slots[0] = &otherVtable;
    slots[2] = iconInterfaceVtable;
    return object;
}
bool IsMapped(void** object, std::uint64_t identity) {
    g_liveMappings.clear();
    LiveIdentityMapping mapping;
    return NotificationAreaIcon2_Constructor_Hook(object, nullptr, &identity) == object &&
           LookupLiveMapping(object + 2, &mapping) && mapping.implementation == object &&
           mapping.windowsIdentity == identity;
}
int StoredTrust() { return integers[StorageName(kLiveBaselineTrustedValueName)]; }

// Icons 1-10 of ten apps; the first nine run in the overflow area.
std::vector<std::uint64_t> ResetTray(bool trusted) {
    registry.clear();
    trayOrder.clear();
    strings.clear();
    integers.clear();
    for (std::uint64_t identity = 1; identity <= 10; ++identity) {
        Entry entry;
        entry.path = L"C:\\Program Files\\App" + std::to_wstring(identity) + L"\\App.exe";
        entry.tooltip = L"App " + std::to_wstring(identity);
        entry.uid = static_cast<DWORD>(identity);
        entry.image.assign(64, static_cast<BYTE>(identity));
        registry[identity] = entry;
        trayOrder.push_back(identity);
    }
    StartExplorer({});
    integers[StorageName(kLiveBaselineTrustedValueName)] = trusted ? 1 : 0;
    integers[StorageName(kLiveBaselineSizeValueName)] = trusted ? 9 : 0;
    return {1, 2, 3, 4, 5, 6, 7, 8, 9};
}

bool check(bool condition, const char* message) {
    if (!condition) std::cerr << "FAIL: " << message << '\n';
    return condition;
}

int main() {
    TaskbarModel_GetOverflowIcons_Original = GetOverflow;
    g_notificationAreaIconVectorId = &vectorId;
    g_taskbarModel6 = &model;
    NotificationAreaIconManager_AddVisible_Original = AddVisible;
    NotificationAreaIconManager_MoveIcon = ManagerMove;
    TaskbarModel_MoveNotificationAreaIcon_Original = ModelMove;

    // A new icon is recognized only by its INotificationAreaIcon vtable.
    void* object[4]{};
    NotificationAreaIcon2_Constructor_Original = ConstructIcon;
    if (!check(!IsMapped(object, 7) && g_liveMappings.empty(), "no icon is mapped without the vtable symbol")) return 1;
    g_notificationAreaIconVtable = &iconVtable;
    if (!check(IsMapped(object, 7), "an icon with the known vtable is mapped to its Windows identity")) return 1;
    iconInterfaceVtable = &otherVtable;
    if (!check(!IsMapped(object, 7) && g_liveMappings.empty(), "an icon with another object layout is not mapped")) return 1;

    // A drag in the visible area does not touch the learned overflow order.
    StartExplorer(ResetTray(true));
    const std::vector<std::wstring> learned = g_canonicalOrder;
    TaskbarModel_MoveNotificationAreaIcon_Hook(&model, static_cast<IUnknown*>(CreateIcon(10)), 0, 0);
    if (!check(trayOrder.front() == 10, "Windows applies a move in the visible area")) return 1;
    if (!check(g_canonicalOrder == learned && StoredTrust() == 1 && g_liveBaselineActiveInSession,
               "a move in the visible area keeps the learned overflow order active")) return 1;
    overflow.erase(overflow.begin());
    trayOrder.erase(trayOrder.begin() + TrayPosition(1));
    trayOrder.push_back(1);
    StartApp(1);
    if (!check(overflow.front()->identity == 1, "a recreated icon is still restored after that move")) return 1;

    // Icon 3 belongs to a packaged app that was updated while the mod was off and is closed now.
    std::vector<std::uint64_t> running = ResetTray(true);
    registry[3].path = L"C:\\Program Files\\WindowsApps\\Vendor.App_1.0.0.0_x64__abc\\App.exe";
    strings.clear();
    StartExplorer(running);
    integers[StorageName(kLiveBaselineTrustedValueName)] = 1;
    integers[StorageName(kLiveBaselineSizeValueName)] = 9;
    registry[11] = registry[3];
    registry[11].path = L"C:\\Program Files\\WindowsApps\\Vendor.App_2.0.0.0_x64__abc\\App.exe";
    trayOrder.push_back(11);
    running.erase(running.begin() + 2);
    StartExplorer(running);
    const std::wstring updatedKey = BuildLogicalKey(11);
    if (!check(!ContainsCanonicalKeyLocked(updatedKey), "the start leaves the updated icon for later")) return 1;
    TaskbarModel_MoveNotificationAreaIcon_Hook(&model, static_cast<IUnknown*>(overflow[4]), kOverflowLocation, 6);
    if (!check(!ContainsCanonicalKeyLocked(updatedKey), "a drag of another icon does not learn a closed updated icon")) return 1;
    if (!check(StoredTrust() == 1 && g_liveBaselineActiveInSession, "that drag is learned")) return 1;
    StartApp(11);
    if (!check(overflow[2]->identity == 11, "the updated app takes its learned place")) return 1;

    // A packaged app is updated and restarted while only a few of the learned apps are running.
    for (const bool oldEntryRemoved : {false, true}) {
        ResetTray(true);
        registry[3].path = L"C:\\Program Files\\WindowsApps\\Vendor.App_1.0.0.0_x64__abc\\App.exe";
        registry[3].tooltip.clear();
        strings.clear();
        StartExplorer({});
        integers[StorageName(kLiveBaselineTrustedValueName)] = 1;
        integers[StorageName(kLiveBaselineSizeValueName)] = 9;
        StartExplorer({2, 3, 5, 8});
        overflow.erase(overflow.begin() + 1);
        registry[11] = registry[3];
        registry[11].path = L"C:\\Program Files\\WindowsApps\\Vendor.App_2.0.0.0_x64__abc\\App.exe";
        registry[11].image.assign(64, 11);
        trayOrder.insert(trayOrder.begin(), 11);
        if (oldEntryRemoved) {
            registry.erase(3);
            trayOrder.erase(trayOrder.begin() + TrayPosition(3));
        }
        StartApp(11);
        if (!check(overflow.size() == 4 && overflow[1]->identity == 11,
                   "an updated app takes its learned place while few learned apps are running")) return 1;
    }

    // The dragged icon is learned next to known neighbors, not next to closed unknown ones.
    ResetTray(true);
    StartExplorer({1, 2, 3, 4, 5, 6, 7, 8, 9});
    MoveInOverflow(overflow[0], 7);
    for (const std::uint64_t closed : {12, 13}) {
        registry[closed] = registry[10];
        registry[closed].path = L"C:\\Program Files\\Closed" + std::to_wstring(closed) + L"\\Closed.exe";
    }
    trayOrder.insert(trayOrder.begin() + TrayPosition(1), 12);
    trayOrder.insert(trayOrder.begin() + TrayPosition(9), 13);
    LearnManualMove(CaptureUIOrderSnapshot(), 1, L"test", kOverflowLocation, 7);
    if (!check(StoredTrust() == 1 && !ContainsCanonicalKeyLocked(BuildLogicalKey(12)) &&
                   g_canonicalOrder[7] == BuildLogicalKey(1) && g_canonicalOrder[8] == BuildLogicalKey(9),
               "unknown closed neighbors do not stop the drag from being learned")) return 1;

    // A registry enumeration error ends the search instead of repeating forever.
    ContinuityIdentityMetadata target;
    std::uint64_t predecessor = 0;
    std::wstring predecessorKey;
    ResetTray(true);
    registry[1].guid = L"{00000000-0000-0000-0000-000000000001}";
    registry[1].path = L"C:\\Program Files\\WindowsApps\\Vendor.App_1.0.0.0_x64__abc\\App.exe";
    registry[2] = registry[1];
    registry[2].guid = L"{00000000-0000-0000-0000-000000000002}";
    registry[2].path = L"C:\\Program Files\\WindowsApps\\Vendor.App_2.0.0.0_x64__abc\\App.exe";
    ExpireTrayEntryCache();
    if (!check(BuildContinuityIdentityMetadata(2, &target), "the updated icon has metadata")) return 1;
    const std::vector<std::wstring> known{BuildLogicalKey(1)};
    if (!check(FindGuidContinuityPredecessorFromRegistry(target, BuildLogicalKey(2), known, &predecessor, &predecessorKey) &&
                   predecessor == 1,
               "a complete enumeration finds the earlier icon")) return 1;
    enumerationError = ERROR_KEY_DELETED;
    enumerationErrorIndex = 2;
    if (!check(!FindGuidContinuityPredecessorFromRegistry(target, BuildLogicalKey(2), known, &predecessor, &predecessorKey),
               "an incomplete enumeration does not select a match")) return 1;
    if (!check(CollectRegistryLogicalKeys().size() == 2, "the key list ends at the error")) return 1;
    enumerationError = ERROR_SUCCESS;

    // An added icon reuses the registry values and stored records that earlier icons already read.
    running = ResetTray(true);
    const auto addPackagedIcon = [&](std::uint64_t identity, std::uint64_t app, int version) {
        Entry entry;
        entry.guid = L"{00000000-0000-0000-0000-000000000" + std::to_wstring(identity) + L"}";
        entry.path = L"C:\\Program Files\\WindowsApps\\Vendor.App" + std::to_wstring(app) + L"_" +
                     std::to_wstring(version) + L".0.0.0_x64__abc\\App.exe";
        entry.image.assign(64, static_cast<BYTE>(app));
        registry[identity] = entry;
        trayOrder.push_back(identity);
    };
    for (std::uint64_t identity = 100; identity < 350; ++identity) addPackagedIcon(identity, identity, 1);
    strings.clear();
    StartExplorer({});
    integers[StorageName(kLiveBaselineTrustedValueName)] = 1;
    integers[StorageName(kLiveBaselineSizeValueName)] = 9;
    for (std::uint64_t identity = 100; identity < 250; ++identity) {
        registry.erase(identity);
        trayOrder.erase(trayOrder.begin() + TrayPosition(identity));
    }
    addPackagedIcon(400, 300, 2);
    addPackagedIcon(401, 301, 2);
    StartExplorer(running);
    StartApp(400);
    entryReads = recordReads = 0;
    StartApp(401);
    if (!check(overflow.back()->identity == 401 && ContainsCanonicalKeyLocked(BuildLogicalKey(401)) &&
                   !ContainsCanonicalKeyLocked(BuildLogicalKey(301)),
               "the second updated icon takes over the learned place")) return 1;
    if (!check(entryReads <= 10 && recordReads <= 10, "an added icon does not read everything again")) {
        std::cerr << entryReads << " registry reads, " << recordReads << " storage reads\n";
        return 1;
    }

    // Values that Windows writes late are seen by the next event, even within one clock tick.
    ContinuityIdentityMetadata late;
    addPackagedIcon(402, 302, 2);
    for (const auto& [recent, drag] : {std::pair{false, false}, {true, false}, {false, true}}) {
        FILETIME now{};
        GetSystemTimeAsFileTime(&now);
        entryWriteTime = recent ? (static_cast<std::uint64_t>(now.dwHighDateTime) << 32) | now.dwLowDateTime : 0;
        registry[402].image.clear();
        ExpireTrayEntryCache();
        if (!check(!BuildContinuityIdentityMetadata(402, &late), "an icon without artwork is incomplete")) return 1;
        registry[402].image.assign(64, 1);
        if (drag) {
            TaskbarModel_MoveNotificationAreaIcon_Hook(&model, static_cast<IUnknown*>(overflow[4]), kOverflowLocation, 6);
        } else {
            overflow.erase(overflow.begin());
            StartApp(1);
        }
        if (!check(BuildContinuityIdentityMetadata(402, &late), "artwork that arrives later completes the icon")) return 1;
    }
    entryWriteTime = 0;

    // Without an active learned order, known icons are not checked again on every added icon.
    StartExplorer(ResetTray(false));
    if (!check(overflow.size() == 9 && g_restoreRetryIdentities.empty(), "an inactive learned order queues no retries")) return 1;

    std::cout << "PASS: icon recognition, visible-area moves, closed and running updated icons, enumeration errors, cached reads and inactive learned order\n";
}
'''

compiler = shutil.which("g++") or shutil.which("clang++")
if not compiler:
    raise SystemExit("A C++20 compiler (g++ or clang++) is required on PATH")
folder = Path(tempfile.gettempdir()) / "tray-order-lock-session-test"
folder.mkdir(exist_ok=True)
(folder / "windhawk_utils.h").write_text(header, encoding="utf-8")
shutil.copyfile(source, folder / source.name)
cpp = folder / "taskbar_session_test.cpp"
exe = folder / "taskbar_session_test.exe"
cpp.write_text(code, encoding="utf-8")
subprocess.run(
    [compiler, "-std=c++20", "-w", "-I", str(folder), str(cpp), "-o", str(exe), "-ladvapi32", "-lole32", "-lcomctl32", "-luuid"],
    check=True,
)
raise SystemExit(subprocess.run([str(exe)]).returncode)
