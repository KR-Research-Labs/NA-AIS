#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wtsapi32.h>
#include <setupapi.h>

#include <atomic>
#include <cstdint>
#include <string>

// Disposable, harmless ATLAS test target process (v1.4.0).
// Returns non-zero exit code if any requested stimulus failed:
//   0  = all requested stimuli succeeded
//   10 = VirtualAlloc(RWX) failed
//   11 = LoadLibraryW(version.dll) failed
//   12 = Self QueueUserAPC did not execute
//   13 = WTSEnumerateSessionsW failed
//   14 = SetupDiGetClassDevsW failed
namespace {
std::atomic<bool> g_apc_ran{false};

void NTAPI benign_apc_cb(ULONG_PTR /*param*/) noexcept {
    g_apc_ran.store(true);
}
} // namespace

int main(int argc, char* argv[]) {
    DWORD wait_ms = 2500;
    bool alloc_rwx = false;
    bool load_benign_dll = false;
    bool self_apc = false;
    bool enum_rdp = false;
    bool enum_usb_hid = false;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--wait-ms" && i + 1 < argc) {
            wait_ms = static_cast<DWORD>(std::stoul(argv[++i]));
        } else if (a == "--alloc-rwx") {
            alloc_rwx = true;
        } else if (a == "--load-benign-dll") {
            load_benign_dll = true;
        } else if (a == "--self-apc") {
            self_apc = true;
        } else if (a == "--enum-rdp") {
            enum_rdp = true;
        } else if (a == "--enum-usb-hid") {
            enum_usb_hid = true;
        }
    }

    int rc = 0;
    void* mem = nullptr;
    if (alloc_rwx) {
        mem = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!mem) rc = 10;
    }

    HMODULE benign_mod = nullptr;
    if (load_benign_dll) {
        benign_mod = LoadLibraryW(L"version.dll");
        if (!benign_mod && rc == 0) rc = 11;
    }

    if (enum_rdp) {
        PWTS_SESSION_INFOW info = nullptr;
        DWORD count = 0;
        if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &info, &count)) {
            if (rc == 0) rc = 13;
        } else if (info) {
            WTSFreeMemory(info);
        }
    }

    if (enum_usb_hid) {
        HDEVINFO devs = SetupDiGetClassDevsW(nullptr, L"USB", nullptr, DIGCF_ALLCLASSES | DIGCF_PRESENT);
        if (devs == INVALID_HANDLE_VALUE) {
            if (rc == 0) rc = 14;
        } else {
            SP_DEVINFO_DATA data{};
            data.cbSize = sizeof(data);
            DWORD idx = 0;
            while (SetupDiEnumDeviceInfo(devs, idx, &data) && idx < 16) {
                ++idx;
            }
            SetupDiDestroyDeviceInfoList(devs);
        }
    }

    if (self_apc) {
        g_apc_ran.store(false);
        const DWORD q = QueueUserAPC(benign_apc_cb, GetCurrentThread(), 0);
        SleepEx(wait_ms, TRUE);
        if (q == 0 || !g_apc_ran.load()) {
            if (rc == 0) rc = 12;
        }
    } else {
        Sleep(wait_ms);
    }

    if (benign_mod) FreeLibrary(benign_mod);
    if (mem) VirtualFree(mem, 0, MEM_RELEASE);
    return rc;
}
