#include "../core/sentinel_clock.hpp"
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

std::atomic<bool> g_running{true};

void handle_signal(int) noexcept {
    g_running.store(false);
}

using NtResumeProcessFn = LONG(NTAPI*)(HANDLE);

NtResumeProcessFn resolve_nt_resume() noexcept {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return nullptr;
    return reinterpret_cast<NtResumeProcessFn>(
        reinterpret_cast<void*>(GetProcAddress(ntdll, "NtResumeProcess")));
}

struct SuspendedEntry final {
    std::uint32_t pid = 0;
    std::uint64_t creation_time_ft = 0;
    std::uint64_t suspended_ms = 0;
};

struct HeartbeatState final {
    bool valid = false;
    std::uint64_t timestamp_ms = 0;
    std::uint32_t service_pid = 0;
    std::uint64_t service_ct = 0;
    std::string mode;
    std::size_t suspended_count = 0;
};

HeartbeatState read_heartbeat(const std::filesystem::path& hb_path) {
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

std::vector<SuspendedEntry> read_ledger(const std::filesystem::path& ledger_path) {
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
        if (cols.size() < 2) continue;
        try {
            SuspendedEntry e;
            e.pid = static_cast<std::uint32_t>(std::stoul(cols[0]));
            e.creation_time_ft = std::stoull(cols[1]);
            e.suspended_ms = (cols.size() >= 3) ? std::stoull(cols[2]) : 0;
            if (e.pid != 0 && e.creation_time_ft != 0) {
                out.push_back(e);
            }
        } catch (...) {
            continue;
        }
    }
    return out;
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

std::size_t recover_suspended(const std::filesystem::path& ledger_path,
                              const std::filesystem::path& log_path,
                              const std::string& reason) {
    const auto entries = read_ledger(ledger_path);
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
            write_log(log_path, "SKIP pid=" + std::to_string(e.pid) + " ct=" + std::to_string(e.creation_time_ft) +
                                    " (process exited or inaccessible); reason=" + reason);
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
                out << r.pid << "\t" << r.creation_time_ft << "\t" << r.suspended_ms << "\n";
            }
            out.close();
            MoveFileExW(tmp.c_str(), ledger_path.c_str(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        }
    }
    return resumed;
}

} // namespace

int main(int argc, char* argv[]) {
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    std::filesystem::path runtime_dir = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\runtime";
    std::uint64_t stale_ms = 15000ULL;
    std::uint64_t poll_ms = 2000ULL;
    bool once = false;
    bool recover_now = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--runtime-dir" && i + 1 < argc) {
            runtime_dir = argv[++i];
        } else if (arg == "--stale-ms" && i + 1 < argc) {
            stale_ms = std::stoull(argv[++i]);
        } else if (arg == "--poll-ms" && i + 1 < argc) {
            poll_ms = std::stoull(argv[++i]);
        } else if (arg == "--once") {
            once = true;
        } else if (arg == "--recover-now") {
            recover_now = true;
            once = true;
        }
    }

    const auto hb_path = runtime_dir / "service_heartbeat.txt";
    const auto ledger_path = runtime_dir / "quarantine" / "suspended_ledger.tsv";
    const auto log_path = runtime_dir / "watchdog_recovery.log";

    std::cout << "[WATCHDOG] Monitoring " << runtime_dir.string()
              << " (stale_ms=" << stale_ms << ", poll_ms=" << poll_ms
              << (once ? ", once" : "") << (recover_now ? ", recover-now" : "") << ")\n";

    std::size_t total_resumed = 0;
    do {
        if (recover_now) {
            const std::size_t r = recover_suspended(ledger_path, log_path, "MANUAL_RECOVER_NOW");
            total_resumed += r;
            std::cout << "[WATCHDOG] MANUAL_RECOVER_NOW resumed=" << r << "\n";
            break;
        }

        const auto entries = read_ledger(ledger_path);
        if (!entries.empty()) {
            const auto hb = read_heartbeat(hb_path);
            const std::uint64_t now = sentinel::clock::now_unix_ms();
            const bool alive = is_service_alive(hb);
            const bool stale = !hb.valid || (now > hb.timestamp_ms && (now - hb.timestamp_ms) > stale_ms);
            if (!alive || stale) {
                const std::string reason = !alive ? "SERVICE_DEAD_OR_MISSING_HEARTBEAT"
                                                  : ("HEARTBEAT_STALE_" + std::to_string(now - hb.timestamp_ms) + "ms");
                const std::size_t r = recover_suspended(ledger_path, log_path, reason);
                total_resumed += r;
                std::cout << "[WATCHDOG] RECOVERY triggered (" << reason << ") resumed=" << r << "\n";
            }
        }

        if (once) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(poll_ms));
    } while (g_running.load());

    std::cout << "[WATCHDOG] Exiting cleanly (total_resumed=" << total_resumed << ")\n";
    return 0;
}
