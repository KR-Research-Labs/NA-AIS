#include "scm_service.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace sentinel::service {

namespace {

SERVICE_STATUS_HANDLE g_status_handle = nullptr;
SERVICE_STATUS g_status{};
std::atomic<bool>* g_running_flag = nullptr;
std::function<int(std::atomic<bool>&)> g_worker;

void set_status(DWORD state,
                DWORD exit_code = NO_ERROR,
                DWORD wait_hint_ms = 0,
                DWORD service_specific_exit_code = 0) noexcept {
    if (!g_status_handle) return;
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwWin32ExitCode = exit_code;
    g_status.dwServiceSpecificExitCode = service_specific_exit_code;
    g_status.dwWaitHint = wait_hint_ms;
    g_status.dwControlsAccepted = (state == SERVICE_RUNNING)
        ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
        : 0;
    SetServiceStatus(g_status_handle, &g_status);
}

void WINAPI scm_ctrl_handler(DWORD ctrl) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        set_status(SERVICE_STOP_PENDING, NO_ERROR, 5000);
        if (g_running_flag) {
            g_running_flag->store(false);
        }
    }
}

void WINAPI scm_service_main(DWORD, LPWSTR*) {
    g_status_handle = RegisterServiceCtrlHandlerW(kScmServiceName, scm_ctrl_handler);
    if (!g_status_handle) return;

    set_status(SERVICE_START_PENDING, NO_ERROR, 5000);
    std::atomic<bool> running{true};
    g_running_flag = &running;
    set_status(SERVICE_RUNNING);

    int rc = 0;
    if (g_worker) {
        rc = g_worker(running);
    }

    g_running_flag = nullptr;
    set_status(SERVICE_STOPPED,
               rc == 0 ? NO_ERROR : ERROR_SERVICE_SPECIFIC_ERROR,
               0,
               rc == 0 ? 0 : static_cast<DWORD>(rc));
}

} // namespace

bool install_scm_service(const std::filesystem::path& exe_path,
                         const std::filesystem::path& runtime_dir,
                         std::string& error_out) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        error_out = "OpenSCManagerW failed (Admin required, err=" + std::to_string(GetLastError()) + ")";
        return false;
    }

    const std::wstring bin_path = L"\"" + exe_path.wstring() + L"\" --scm --runtime-dir \"" +
                                  runtime_dir.wstring() + L"\" --mode Observe";
    SC_HANDLE svc = CreateServiceW(
        scm,
        kScmServiceName,
        kScmDisplayName,
        SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS,
        SERVICE_DEMAND_START, // Safe default: manual start, never alters boot unexpectedly
        SERVICE_ERROR_NORMAL,
        bin_path.c_str(),
        nullptr, nullptr, nullptr, nullptr, nullptr);

    if (!svc) {
        error_out = "CreateServiceW failed (err=" + std::to_string(GetLastError()) + ")";
        CloseServiceHandle(scm);
        return false;
    }

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return true;
}

bool uninstall_scm_service(std::string& error_out) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        error_out = "OpenSCManagerW failed (Admin required, err=" + std::to_string(GetLastError()) + ")";
        return false;
    }

    SC_HANDLE svc = OpenServiceW(scm, kScmServiceName, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    if (!svc) {
        error_out = "OpenServiceW failed (err=" + std::to_string(GetLastError()) + ")";
        CloseServiceHandle(scm);
        return false;
    }

    SERVICE_STATUS st{};
    (void)ControlService(svc, SERVICE_CONTROL_STOP, &st);
    const BOOL del_ok = DeleteService(svc);
    if (!del_ok) {
        error_out = "DeleteService failed (err=" + std::to_string(GetLastError()) + ")";
    }

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return del_ok != FALSE;
}

int run_as_scm_service(std::function<int(std::atomic<bool>& running)> worker) {
    g_worker = std::move(worker);
    SERVICE_TABLE_ENTRYW table[] = {
        { const_cast<LPWSTR>(kScmServiceName), scm_service_main },
        { nullptr, nullptr }
    };
    return StartServiceCtrlDispatcherW(table) ? 0 : static_cast<int>(GetLastError());
}

} // namespace sentinel::service
