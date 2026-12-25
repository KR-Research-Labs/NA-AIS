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

#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

namespace {

int run_process_wait(const std::wstring& cmd_line, DWORD timeout_ms = 15000) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring mut = cmd_line;
    if (!CreateProcessW(nullptr, mut.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        return -1;
    }
    WaitForSingleObject(pi.hProcess, timeout_ms);
    DWORD ec = 1;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(ec);
}

std::string read_all(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in.is_open()) return {};
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* id, const char* msg) {
    if (cond) {
        ++g_pass;
        std::cout << "[PASS] " << id << " : " << msg << "\n";
    } else {
        ++g_fail;
        std::cout << "[FAIL] " << id << " : " << msg << "\n";
    }
}

} // namespace

int main(int argc, char* argv[]) {
    std::filesystem::path wd_exe = std::filesystem::current_path() / "na_ais_watchdog.exe";
    if (argc >= 2) {
        wd_exe = argv[1];
    } else {
        wchar_t self_buf[MAX_PATH * 2]{};
        const DWORD n = GetModuleFileNameW(nullptr, self_buf, static_cast<DWORD>(std::size(self_buf)));
        if (n > 0) {
            wd_exe = std::filesystem::path(self_buf, self_buf + n).parent_path() / "na_ais_watchdog.exe";
        }
    }

    if (!std::filesystem::exists(wd_exe)) {
        std::cerr << "[ERROR] Watchdog binary not found: " << wd_exe.string() << "\n";
        return 2;
    }

    const auto stamp = std::to_string(sentinel::clock::now_unix_ms());
    const auto tmp = std::filesystem::temp_directory_path() / ("na_ais_wd_crash_" + stamp);
    const auto key_dir = tmp / "keys";
    const auto q_dir = tmp / "quarantine";
    const auto log_path = tmp / "watchdog_recovery.log";
    const auto ledger_path = q_dir / "suspended_ledger.tsv";
    std::filesystem::create_directories(key_dir);
    std::filesystem::create_directories(q_dir);

    std::cout << "=== NA-AIS Watchdog Crash & HMAC Resilience Test ===\n";
    std::cout << "Watchdog: " << wd_exe.string() << "\n";
    std::cout << "WorkDir : " << tmp.string() << "\n";

    sentinel::crypto::KeyManager key_mgr(key_dir, sentinel::crypto::KeyScope::Production);
    std::string kerr;
    const auto kst = key_mgr.initialize(false, kerr);
    if (kst != sentinel::crypto::KeyLoadStatus::CreatedInitial &&
        kst != sentinel::crypto::KeyLoadStatus::LoadedExisting) {
        std::cerr << "[ERROR] KeyManager init failed: " << kerr << "\n";
        return 3;
    }
    const auto key = key_mgr.active_key();

    // Helper to spawn a disposable hidden child process
    auto spawn_child = [](PROCESS_INFORMATION& pi) -> bool {
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        std::wstring cmd = L"cmd.exe /c ping -n 30 127.0.0.1 >nul";
        return CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE,
                              CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi) != FALSE;
    };
    auto kill_child = [](PROCESS_INFORMATION& pi) {
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 2000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    };

    // Scenario 1: Real EnforcementEngine::suspend_process -> simulated service crash -> watchdog resumes
    {
        PROCESS_INFORMATION pi{};
        bool ok = false;
        if (spawn_child(pi)) {
            sentinel::ProcessIdentity id{};
            if (sentinel::enforcement::EnforcementEngine::query_live_process_identity(pi.dwProcessId, id)) {
                sentinel::enforcement::EnforcementEngine enf(q_dir, key);
                const auto sres = enf.suspend_process(id, "crash_test_child.exe");
                // Simulate abrupt service crash: do NOT call enf.resume_process(); no heartbeat exists!
                const std::wstring cmd = L"\"" + wd_exe.wstring() + L"\" --runtime-dir \"" +
                                         tmp.wstring() + L"\" --require-hmac --stale-ms 100 --once";
                const int rc = run_process_wait(cmd);
                const std::string log = read_all(log_path);
                const bool ledger_cleared = !std::filesystem::exists(ledger_path);
                const bool logged_resume = (log.find("RESUMED pid=" + std::to_string(pi.dwProcessId)) != std::string::npos);
                ok = (sres.outcome == sentinel::EnforcementOutcome::Succeeded) &&
                     (rc == 0) && ledger_cleared && logged_resume;
            }
            kill_child(pi);
        }
        check(ok, "WD-CRASH-01", "Real suspended child recovered by na_ais_watchdog --require-hmac after missing heartbeat");
    }

    // Scenario 2: Tampered HMAC ledger line MUST be rejected
    {
        std::filesystem::remove(log_path);
        PROCESS_INFORMATION pi{};
        bool ok = false;
        if (spawn_child(pi)) {
            sentinel::ProcessIdentity id{};
            if (sentinel::enforcement::EnforcementEngine::query_live_process_identity(pi.dwProcessId, id)) {
                const std::string fake_mac(64, 'a');
                {
                    std::ofstream out(ledger_path, std::ios::binary | std::ios::trunc);
                    out << id.pid << "\t" << id.creation_time_ft << "\t"
                        << sentinel::clock::now_unix_ms() << "\t" << fake_mac << "\n";
                }
                const std::wstring cmd = L"\"" + wd_exe.wstring() + L"\" --runtime-dir \"" +
                                         tmp.wstring() + L"\" --require-hmac --stale-ms 100 --once";
                const int rc = run_process_wait(cmd);
                const std::string log = read_all(log_path);
                ok = (rc == 0) &&
                     (log.find("LEDGER_INVALID_HMAC_SKIP pid=" + std::to_string(id.pid)) != std::string::npos) &&
                     (log.find("RESUMED pid=" + std::to_string(id.pid)) == std::string::npos);
            }
            kill_child(pi);
        }
        check(ok, "WD-CRASH-02", "Tampered HMAC ledger entry is rejected and logged (never resumed)");
    }

    // Scenario 3: Unauthenticated legacy 3-column line MUST be rejected when --require-hmac is set
    {
        std::filesystem::remove(log_path);
        PROCESS_INFORMATION pi{};
        bool ok = false;
        if (spawn_child(pi)) {
            sentinel::ProcessIdentity id{};
            if (sentinel::enforcement::EnforcementEngine::query_live_process_identity(pi.dwProcessId, id)) {
                {
                    std::ofstream out(ledger_path, std::ios::binary | std::ios::trunc);
                    out << id.pid << "\t" << id.creation_time_ft << "\t"
                        << sentinel::clock::now_unix_ms() << "\n";
                }
                const std::wstring cmd = L"\"" + wd_exe.wstring() + L"\" --runtime-dir \"" +
                                         tmp.wstring() + L"\" --require-hmac --stale-ms 100 --once";
                const int rc = run_process_wait(cmd);
                const std::string log = read_all(log_path);
                ok = (rc == 0) &&
                     (log.find("LEDGER_UNAUTHENTICATED_SKIP pid=" + std::to_string(id.pid)) != std::string::npos) &&
                     (log.find("RESUMED pid=" + std::to_string(id.pid)) == std::string::npos);
            }
            kill_child(pi);
        }
        check(ok, "WD-CRASH-03", "Unauthenticated legacy ledger line is rejected under --require-hmac");
    }

    // Scenario 4: Valid HMAC ledger with mismatched creation_time_ft MUST skip safely (PID reuse guard)
    {
        std::filesystem::remove(log_path);
        PROCESS_INFORMATION pi{};
        bool ok = false;
        if (spawn_child(pi)) {
            sentinel::ProcessIdentity id{};
            if (sentinel::enforcement::EnforcementEngine::query_live_process_identity(pi.dwProcessId, id)) {
                const std::uint64_t wrong_ct = id.creation_time_ft + 123456ULL;
                const std::string body = std::to_string(id.pid) + "\t" +
                                         std::to_string(wrong_ct) + "\t" +
                                         std::to_string(sentinel::clock::now_unix_ms());
                sentinel::Sha256Digest mac{};
                (void)sentinel::crypto::hmac_sha256(
                    key,
                    std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()),
                    mac);
                {
                    std::ofstream out(ledger_path, std::ios::binary | std::ios::trunc);
                    out << body << "\t" << sentinel::crypto::to_hex(mac) << "\n";
                }
                const std::wstring cmd = L"\"" + wd_exe.wstring() + L"\" --runtime-dir \"" +
                                         tmp.wstring() + L"\" --require-hmac --stale-ms 100 --once";
                const int rc = run_process_wait(cmd);
                const std::string log = read_all(log_path);
                ok = (rc == 0) &&
                     (log.find("SKIP_PID_REUSE pid=" + std::to_string(id.pid)) != std::string::npos) &&
                     (log.find("RESUMED pid=" + std::to_string(id.pid)) == std::string::npos);
            }
            kill_child(pi);
        }
        check(ok, "WD-CRASH-04", "Valid HMAC with mismatched creation_time_ft triggers PID-reuse protection");
    }

    std::error_code ec;
    std::filesystem::remove_all(tmp, ec);

    std::cout << "=== Watchdog Crash Test Summary: PASS=" << g_pass << " FAIL=" << g_fail << " ===\n";
    return g_fail == 0 ? 0 : 1;
}
