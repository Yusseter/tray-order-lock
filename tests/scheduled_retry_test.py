"""Replay delayed tray metadata without another visible-icon event."""

from pathlib import Path
import shutil
import subprocess
import tempfile

source = (Path(__file__).resolve().parents[1] / "tray-order-lock.wh.cpp").read_text(encoding="utf-8")


def section(start, end):
    return source[source.index(start):source.index(end, source.index(start))]


timer_marker = "UINT_PTR DeferredLiveRetryTimerId("
retry_end = timer_marker if timer_marker in source else "void ReconcileKnownLiveOverflowOrder("
timer = section(timer_marker, "void ReconcileKnownLiveOverflowOrder(") if timer_marker in source else ""
code = r'''
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <iostream>
#include <mutex>
#include <string>
#include <vector>
#define CALLBACK
#ifndef __cdecl
#define __cdecl
#endif
#define TOR_LOG(...) ((void)0)
using HWND=void*; using UINT=unsigned; using UINT_PTR=std::uintptr_t;
using WPARAM=UINT_PTR; using LPARAM=std::intptr_t; using LRESULT=std::intptr_t;
using DWORD_PTR=UINT_PTR; using DWORD=unsigned; using HRESULT=long;
constexpr HRESULT E_FAIL=-1;
#define FAILED(value) ((value)<0)
#define SUCCEEDED(value) ((value)>=0)
constexpr UINT WM_TIMER=0x113, WM_NCDESTROY=0x82;
enum class OrderingBehavior { LockAll, PreserveManual };
std::atomic<int> g_orderingBehavior{1};
unsigned g_internalMoveDepth=0,g_taskbarMoveDepth=0;
std::mutex g_restoreRetryMutex;
std::mutex g_taskbarModelMutex;
std::vector<std::uint64_t> g_restoreRetryIdentities,g_scheduledRetryIdentities;
std::atomic<bool> g_deferredRetryStopping{false};
std::atomic<HWND> g_deferredRetryWindow{nullptr};
std::atomic<DWORD> g_taskbarModelThreadId{7};
UINT_PTR g_deferredRetryTimer=0;
unsigned g_deferredRetryAttempts=0;
constexpr unsigned kDeferredRetryMaxAttempts=64;
constexpr UINT kDeferredRetryStopMessage=0xC001;
DWORD currentThread=7,windowThread=7;
HWND window=reinterpret_cast<HWND>(1);
UINT_PTR queuedTimer=0;
unsigned timerSets=0,held=0,restores=0,visibleAdds=0,moves=0;
bool metadataReady=false,interfaceAvailable=true,timerAvailable=true,subclassAvailable=true;
using Subclass=LRESULT(*)(HWND,UINT,WPARAM,LPARAM,DWORD_PTR);
Subclass installed=nullptr;
DWORD GetCurrentThreadId(){return currentThread;}
DWORD GetWindowThreadProcessId(HWND,DWORD*){return windowThread;}
HWND FindCurrentProcessTaskbarWindow(){return window;}
UINT_PTR SetTimer(HWND,UINT_PTR id,UINT,void*){
    ++timerSets;if(!timerAvailable)return 0;queuedTimer=id;return id;
}
bool KillTimer(HWND,UINT_PTR){queuedTimer=0;return true;}
LRESULT DefSubclassProc(HWND,UINT,WPARAM,LPARAM){return 99;}
LRESULT SendMessageW(HWND hwnd,UINT msg,WPARAM w,LPARAM l){
    return installed?installed(hwnd,msg,w,l,0):0;
}
namespace WindhawkUtils {
bool SetWindowSubclassFromAnyThread(HWND,Subclass proc,DWORD_PTR){
    if(!subclassAvailable)return false;installed=proc;return true;
}
void RemoveWindowSubclassFromAnyThread(HWND,Subclass){installed=nullptr;}
}
struct IUnknown {
    HRESULT QueryInterface(int,void** value){
        if(!interfaceAvailable){*value=nullptr;return E_FAIL;}
        *value=this;++held;return 0;
    }
    unsigned AddRef(){return ++held;}
    unsigned Release(){return --held;}
} model,icon;
int modelIid=5;
const int* g_taskbarModel5InterfaceId=&modelIid;
std::atomic<void*> g_taskbarModel6{&model};
int modelMove(void*,void*,int,unsigned){++moves;return 0;}
auto TaskbarModel_MoveNotificationAreaIcon_Original=&modelMove;
void managerMove(void*,void**,int,unsigned){++moves;}
auto NotificationAreaIconManager_MoveIcon=&managerMove;
constexpr int kOverflowLocation=1;
''' + section("void MoveIconThroughManager(", "void HandleNewIcon(") + r'''
struct LiveOverflowEntry {std::uint64_t windowsIdentity;std::wstring logicalKey;bool mapped=true,uniqueLogical=true;};
struct LiveOverflowSnapshot {bool valid=true;unsigned size=1,mappedEntries=1;std::vector<LiveOverflowEntry> entries{{2,L"updated"}};};
struct LiveIdentityMapping {std::uint64_t windowsIdentity=2;};
LiveOverflowSnapshot snapshot;
LiveOverflowSnapshot CaptureLiveOverflowSnapshot(void*){return snapshot;}
void* AcquireCurrentOverflowIconAtIndex(unsigned,const LiveOverflowEntry&){++held;return &icon;}
bool LookupLiveMapping(void*,LiveIdentityMapping* value){value->windowsIdentity=2;return true;}
void RestoreCanonicalRelationForMapping(void*,const LiveIdentityMapping&,void* model5=nullptr){
    if(metadataReady){++restores;g_restoreRetryIdentities.erase(
        std::remove(g_restoreRetryIdentities.begin(),g_restoreRetryIdentities.end(),2),g_restoreRetryIdentities.end());
        if(model5)MoveLiveOverflowIcon(nullptr,&icon,6,model5);}
    else {g_restoreRetryIdentities={2};g_scheduledRetryIdentities={2};}
}
void RestoreCanonicalRelation(void* manager,void*){RestoreCanonicalRelationForMapping(manager,{});}
void ReconcileKnownLiveOverflowOrder(void*,unsigned long long){}
unsigned cacheExpiries=0;
void ExpireTrayEntryCache(){++cacheExpiries;}
void NotificationAreaIconManager_AddVisible_Original(void*,void*){++visibleAdds;}
std::atomic<unsigned long long> g_visibleAddCount{0},g_restoreSuppressedTaskbarMoveCount{0};
''' + section("void RetryDeferredLiveContinuity(", retry_end) + timer + section(
    "void __cdecl NotificationAreaIconManager_AddVisible_Hook(",
    "int __cdecl TaskbarModel_GetOverflowIcons_Hook("
) + r'''
bool check(bool ok,const char* name){if(!ok)std::cerr<<"FAIL: "<<name<<'\n';return ok;}
void tick(){auto timer=queuedTimer;if(installed&&timer)installed(window,WM_TIMER,timer,0,0);}
int main(){
    NotificationAreaIconManager_AddVisible_Hook(&model,&icon);
    if(!check(queuedTimer!=0&&installed,"deferred metadata schedules a retry without waiting for another icon"))return 1;
    const auto initialSets=timerSets;
    NotificationAreaIconManager_AddVisible_Hook(&model,&icon);
    if(!check(timerSets==initialSets,"repeated events do not postpone an active retry"))return 1;
    tick();
    if(!check(restores==0&&queuedTimer!=0&&held==0,"missing metadata waits and releases acquired interfaces"))return 1;
    const auto additionsBefore=visibleAdds;
    g_restoreRetryIdentities.push_back(99);
    const auto expiriesBefore=cacheExpiries;
    metadataReady=true;tick();
    if(!check(cacheExpiries==expiriesBefore+1,"a retry looks for registry values written since the last event"))return 1;
    if(!check(restores==1&&moves==1&&visibleAdds==additionsBefore&&queuedTimer==0&&held==0,
              "metadata readiness repairs the icon without an unrelated visible-add event"))return 1;
    if(!check(g_restoreRetryIdentities==std::vector<std::uint64_t>{99},
              "scheduled metadata repair leaves unrelated pending icons alone"))return 1;
''' + (r'''
    metadataReady=false;NotificationAreaIconManager_AddVisible_Hook(&model,&icon);
    snapshot.mappedEntries=0;tick();
    if(!check(restores==1&&held==0&&queuedTimer!=0,"an incomplete snapshot remains deferred"))return 1;
    snapshot.mappedEntries=1;
    interfaceAvailable=false;tick();
    if(!check(restores==1&&held==0&&queuedTimer!=0,"unavailable move interface cannot consume pending repairs"))return 1;
    interfaceAvailable=true;
    for(unsigned i=0;i<kDeferredRetryMaxAttempts+2;++i)tick();
    if(!check(queuedTimer==0&&held==0,"permanently unavailable metadata has a bounded retry budget"))return 1;
    NotificationAreaIconManager_AddVisible_Hook(&model,&icon);
    if(!check(queuedTimer!=0,"a later real event can start a new retry window"))return 1;
    g_orderingBehavior=0;metadataReady=true;tick();
    if(!check(queuedTimer==0&&restores==1,"changing ordering mode cancels scheduled work"))return 1;
    g_orderingBehavior=1;metadataReady=false;NotificationAreaIconManager_AddVisible_Hook(&model,&icon);
    StopDeferredLiveRetry();
    metadataReady=true;tick();
    if(!check(!installed&&queuedTimer==0&&held==0&&restores==1,"unload removes the callback and timer before model release"))return 1;
    g_deferredRetryStopping=false;metadataReady=false;currentThread=8;
    NotificationAreaIconManager_AddVisible_Hook(&model,&icon);
    if(!check(!installed&&queuedTimer==0,"a foreign thread cannot schedule UI COM calls"))return 1;
''' if timer else "") + r'''
    std::cout<<"PASS: scheduled metadata retry, COM ownership and teardown\n";
}
'''
compiler = shutil.which("g++") or shutil.which("clang++")
if not compiler:
    raise SystemExit("A C++17 compiler is required on PATH")
folder = Path(tempfile.gettempdir()) / "tray-order-lock-continuity-test"
folder.mkdir(exist_ok=True)
cpp, exe = folder / "scheduled_retry_test.cpp", folder / "scheduled_retry_test.exe"
cpp.write_text(code, encoding="utf-8")
subprocess.run([compiler, "-std=c++17", str(cpp), "-o", str(exe)], check=True)
raise SystemExit(subprocess.run([str(exe)]).returncode)
