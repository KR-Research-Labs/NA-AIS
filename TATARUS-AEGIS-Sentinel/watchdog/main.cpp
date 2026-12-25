#include "../core/key_manager.hpp"
#include "../core/sentinel_clock.hpp"
#include "../core/sentinel_crypto.hpp"
#include "../enforcement/enforcement_engine.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

constexpr const wchar_t* kWatchdogServiceName = L"NaAisWatchdog";
std::atomic<bool> g_running{true};
SERVICE_STATUS_HANDLE g_svc_handle = nullptr;
SERVICE_STATUS g_svc_status{};

std::filesystem::path g_runtime_dir = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\runtime";
std::uint64_t g_stale_ms = 15000ULL;
std::uint64_t g_poll_ms = 2000ULL;
bool g_once = false;
bool g_recover_now = false;
bool g_require_hmac = false;

void handle_signal(int) noexcept {
    g_running.store(false);
}

void set_svc_status(DWORD state, DWORD exit_code = NO_ERROR, DWORD wait_hint = 0) noexcept {
    if (!g_svc_handle) return;
    g_svc_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svc_status.dwCurrentState = state;
    g_svc_status.dwWin32ExitCode = exit_code;
    g_svc_status.dwWaitHint = wait_hint;
    g_svc_status.dwControlsAccepted = (state == SERVICE_RUNNING)
        ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
        : 0;
    SetServiceStatus(g_svc_handle, &g_svc_status);
}

void WINAPI watchdog_ctrl_handler(DWORD ctrl) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        set_svc_status(SERVICE_STOP_PENDING, NO_ERROR, 5000);
        g_running.store(false);
    }
}

using NtResumeProcessFn = LONG(NTAPI*)(HANDLE);

NtResumeProcessFn resolve_nt_resume() noexcept {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return nullptr;
    return reinterpret_cast<NtResumeProcessFn>(
        reinterpret_cast<void*>(GetProcAddress(ntdll, "NtResumeProcess")));
}

bool verify_hmac_line(const std::string& body,
                      const std::string& mac_hex,
                      const std::vector<std::uint8_t>& key) noexcept {
    if (key.empty() || mac_hex.empty()) return false;
    sentinel::Sha256Digest exp{}, act{};
    if (!sentinel::crypto::from_hex(mac_hex, exp)) return false;
    if (!sentinel::crypto::hmac_sha256(
            key,
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()),
            act)) {
        return false;
    }
    return sentinel::crypto::constant_time_equal(exp, act);
}

void write_log(const std::filesystem::path& log_path, const std::string& msg) {
    try {
        std::filesystem::create_directories(log_path.parent_path());
        std::ofstream out(log_path, std::ios::app | std::ios::binary);
        if (!out.is_open()) return;
        out << sentinel::clock::now_unix_ms() << " | " << msg << "\n";
    } catch (...) {
    }
}

std::vector<std::uint8_t> load_shared_key(const std::filesystem::path& runtime_dir) {
    try {
        const auto key_dir = runtime_dir / "keys";
        std::error_code ec;
        if (!std::filesystem::exists(key_dir, ec)) return {};
        sentinel::crypto::KeyManager key_mgr(key_dir, sentinel::crypto::KeyScope::Production);
        std::string kerr;
        const auto st = key_mgr.initialize(true, kerr);
        if (st == sentinel::crypto::KeyLoadStatus::LoadedExisting) {
            return key_mgr.active_key();
        }
    } catch (...) {
    }
    return {};
}

struct SuspendedEntry final {
    std::uint32_t pid = 0;
    std::uint64_t creation_time_ft = 0;
    std::uint64_t suspended_ms = 0;
    std::string raw_line;
};

struct HeartbeatState final {
    bool valid = false;
    bool authenticated = false;
    std::uint64_t timestamp_ms = 0;
    std::uint32_t service_pid = 0;
    std::uint64_t service_ct = 0;
    std::string mode;
    std::size_t suspended_count = 0;
};

HeartbeatState read_heartbeat(const std::filesystem::path& hb_path,
                              const std::vector<std::uint8_t>& key,
                              bool require_hmac,
                              const std::filesystem::path& log_path) {
    HeartbeatState st;
    std::ifstream in(hb_path, std::ios::binary);
    if (!in.is_open()) return st;
    std::string line;
    if (!std::getline(in, line)) return st;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    std::vector<std::string> cols;
    std::stringstream ss(line);
    std::string tok;
    while (std::getline(ss, tok, '|')) cols.push_back(tok);
    if (cols.size() < 5) return st;

    if (cols.size() >= 6 && !key.empty()) {
        const std::string body = cols[0] + "|" + cols[1] + "|" + cols[2] + "|" + cols[3] + "|" + cols[4];
        if (!verify_hmac_line(body, cols[5], key)) {
            write_log(log_path, "HEARTBEAT_INVALID_HMAC (treating service state as untrusted/stale)");
            return st;
        }
        st.authenticated = true;
    } else if (require_hmac) {
        write_log(log_path, "HEARTBEAT_UNAUTHENTICATED_REJECTED (fail-safe: treating as stale)");
        return st;
    }

    try {
        st.timestamp_ms = std::stoull(cols[0]);
        st.service_pid = static_cast<std::uint32_t>(std::stoul(cols[1]));
        st.service_ct = std::stoull(cols[2]);
        st.mode = cols[3];
        st.suspended_count = static_cast<std::size_t>(std::stoull(cols[4]));
        st.valid = true;
    } catch (...) {
        st.valid = false;
    }
    return st;
}

bool is_service_alive(const HeartbeatState& hb) noexcept {
    if (!hb.valid || hb.service_pid == 0) return false;
    sentinel::ProcessIdentity live{};
    if (!sentinel::enforcement::EnforcementEngine::query_live_process_identity(hb.service_pid, live)) {
        return false;
    }
    if (hb.service_ct != 0 && live.creation_time_ft != hb.service_ct) {
        return false;
    }
    return true;
}

std::vector<SuspendedEntry> read_ledger(const std::filesystem::path& ledger_path,
                                        const std::vector<std::uint8_t>& key,
                                        bool require_hmac,
                                        const std::filesystem::path& log_path) {
    std::vector<SuspendedEntry> out;
    std::ifstream in(ledger_path, std::ios::binary);
    if (!in.is_open()) return out;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        std::vector<std::string> cols;
        std::stringstream ss(line);
        std::string tok;
        while (std::getline(ss, tok, '\t')) cols.push_back(tok);
        if (cols.size() < 2) {
            write_log(log_path, "LEDGER_MALFORMED_LINE_SKIPPED");
            continue;
        }
        if (cols.size() >= 4 && !key.empty()) {
            const std::string body = cols[0] + "\t" + cols[1] + "\t" + cols[2];
            if (!verify_hmac_line(body, cols[3], key)) {
                write_log(log_path, "LEDGER_INVALID_HMAC_SKIP pid=" + cols[0]);
                continue;
            }
        } else if (require_hmac) {
            write_log(log_path, "LEDGER_UNAUTHENTICATED_SKIP pid=" + cols[0]);
            continue;
        }
        try {
            SuspendedEntry e;
            e.pid = static_cast<std::uint32_t>(std::stoul(cols[0]));
            e.creation_time_ft = std::stoull(cols[1]);
            e.suspended_ms = (cols.size() >= 3) ? std::stoull(cols[2]) : 0;
            e.raw_line = line;
            if (e.pid != 0 && e.creation_time_ft != 0) {
                out.push_back(std::move(e));
            }
        } catch (...) {
            write_log(log_path, "LEDGER_PARSE_ERROR_SKIP");
            continue;
        }
    }
    return out;
}

std::size_t recover_suspended(const std::filesystem::path& ledger_path,
                              const std::filesystem::path& log_path,
                              const std::vector<std::uint8_t>& key,
                              bool require_hmac,
                              const std::string& reason) {
    const auto entries = read_ledger(ledger_path, key, require_hmac, log_path);
    if (entries.empty()) return 0;

    auto resume_fn = resolve_nt_resume();
    if (!resume_fn) {
        write_log(log_path, "ERROR NtResumeProcess unavailable; reason=" + reason);
        return 0;
    }

    std::size_t resumed = 0;
    std::vector<SuspendedEntry> remaining;
    for (const auto& e : entries) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SUSPEND_RESUME, FALSE, e.pid);
        if (!h) {
            const DWORD err = GetLastError();
            if (err == ERROR_INVALID_PARAMETER) {
                write_log(log_path, "DROP_EXITED pid=" + std::to_string(e.pid) +
                                        " ct=" + std::to_string(e.creation_time_ft) +
                                        " (confirmed exited); reason=" + reason);
            } else {
                // Transient access/OS error: KEEP ledger entry so we never strand a live suspended process!
                remaining.push_back(e);
                write_log(log_path, "KEEP_TRANSIENT_INACCESSIBLE pid=" + std::to_string(e.pid) +
                                        " ct=" + std::to_string(e.creation_time_ft) +
                                        " err=" + std::to_string(err) + "; reason=" + reason);
            }
            continue;
        }
        sentinel::ProcessIdentity live{};
        live.pid = e.pid;
        FILETIME ft_c{}, ft_e{}, ft_k{}, ft_u{};
        if (GetProcessTimes(h, &ft_c, &ft_e, &ft_k, &ft_u)) {
            live.creation_time_ft =
                (static_cast<std::uint64_t>(ft_c.dwHighDateTime) << 32U) |
                static_cast<std::uint64_t>(ft_c.dwLowDateTime);
        }
        if (live.creation_time_ft != e.creation_time_ft) {
            CloseHandle(h);
            write_log(log_path, "SKIP_PID_REUSE pid=" + std::to_string(e.pid) +
                                    " expected_ct=" + std::to_string(e.creation_time_ft) +
                                    " live_ct=" + std::to_string(live.creation_time_ft));
            continue;
        }
        const LONG st = resume_fn(h);
        CloseHandle(h);
        if (st == 0) {
            ++resumed;
            write_log(log_path, "RESUMED pid=" + std::to_string(e.pid) +
                                    " ct=" + std::to_string(e.creation_time_ft) +
                                    "; reason=" + reason);
        } else {
            remaining.push_back(e);
            write_log(log_path, "FAIL_RESUME pid=" + std::to_string(e.pid) +
                                    " ntstatus=" + std::to_string(st) +
                                    "; reason=" + reason);
        }
    }

    std::error_code ec;
    if (remaining.empty()) {
        std::filesystem::remove(ledger_path, ec);
    } else {
        const std::filesystem::path tmp = ledger_path.string() + ".tmp";
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (out.is_open()) {
            for (const auto& r : remaining) {
                out << r.raw_line << "\n";
            }
            out.close();
            MoveFileExW(tmp.c_str(), ledger_path.c_str(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        }
    }
    return resumed;
}

int run_watchdog_loop() {
    const auto hb_path = g_runtime_dir / "service_heartbeat.txt";
    const auto ledger_path = g_runtime_dir / "quarantine" / "suspended_ledger.tsv";
    const auto log_path = g_runtime_dir / "watchdog_recovery.log";

    std::vector<std::uint8_t> key = load_shared_key(g_runtime_dir);
    std::cout << "[WATCHDOG] Monitoring " << g_runtime_dir.string()
              << " (stale_ms=" << g_stale_ms << ", poll_ms=" << g_poll_ms
              << ", require_hmac=" << (g_require_hmac ? "true" : "false")
              << ", key_loaded=" << (!key.empty() ? "true" : "false")
              << (g_once ? ", once" : "") << (g_recover_now ? ", recover-now" : "") << ")\n";

    std::size_t total_resumed = 0;
    do {
        if (key.empty()) {
            key = load_shared_key(g_runtime_dir);
        }
        if (g_recover_now) {
            const std::size_t r = recover_suspended(ledger_path, log_path, key, g_require_hmac, "MANUAL_RECOVER_NOW");
            total_resumed += r;
            std::cout << "[WATCHDOG] MANUAL_RECOVER_NOW resumed=" << r << "\n";
            break;
        }

        if (std::filesystem::exists(ledger_path)) {
            const auto hb = read_heartbeat(hb_path, key, g_require_hmac, log_path);
            const std::uint64_t now = sentinel::clock::now_unix_ms();
            const bool alive = is_service_alive(hb);
            const bool stale = !hb.valid || (now > hb.timestamp_ms && (now - hb.timestamp_ms) > g_stale_ms);
            if (!alive || stale) {
                const std::string reason = !alive ? "SERVICE_DEAD_OR_MISSING_HEARTBEAT"
                                                  : ("HEARTBEAT_STALE_" + std::to_string(now - hb.timestamp_ms) + "ms");
                const std::size_t r = recover_suspended(ledger_path, log_path, key, g_require_hmac, reason);
                total_resumed += r;
                std::cout << "[WATCHDOG] RECOVERY triggered (" << reason << ") resumed=" << r << "\n";
            }
        }

        if (g_once) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(g_poll_ms));
    } while (g_running.load());

    std::cout << "[WATCHDOG] Exiting cleanly (total_resumed=" << total_resumed << ")\n";
    return 0;
}

void WINAPI watchdog_service_main(DWORD, LPWSTR*) {
    g_svc_handle = RegisterServiceCtrlHandlerW(kWatchdogServiceName, watchdog_ctrl_handler);
    if (!g_svc_handle) return;
    set_svc_status(SERVICE_START_PENDING, NO_ERROR, 5000);
    g_running.store(true);
    set_svc_status(SERVICE_RUNNING);
    const int rc = run_watchdog_loop();
    set_svc_status(SERVICE_STOPPED, rc == 0 ? NO_ERROR : static_cast<DWORD>(rc));
}

} // namespace

int main(int argc, char* argv[]) {
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    bool run_scm = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--runtime-dir" && i + 1 < argc) {
            g_runtime_dir = argv[++i];
        } else if (arg == "--stale-ms" && i + 1 < argc) {
            g_stale_ms = std::stoull(argv[++i]);
        } else if (arg == "--poll-ms" && i + 1 < argc) {
            g_poll_ms = std::stoull(argv[++i]);
        } else if (arg == "--require-hmac") {
            g_require_hmac = true;
        } else if (arg == "--scm") {
            run_scm = true;
            g_require_hmac = true;
        } else if (arg == "--once") {
            g_once = true;
        } else if (arg == "--recover-now") {
            g_recover_now = true;
            g_once = true;
        }
    }

    if (run_scm) {
        SERVICE_TABLE_ENTRYW table[] = {
            { const_cast<LPWSTR>(kWatchdogServiceName), watchdog_service_main },
            { nullptr, nullptr }
        };
        return StartServiceCtrlDispatcherW(table) ? 0 : static_cast<int>(GetLastError());
    }

    return run_watchdog_loop();
}
