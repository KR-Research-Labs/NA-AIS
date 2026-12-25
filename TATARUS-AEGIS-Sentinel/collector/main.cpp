#include "../core/key_manager.hpp"
#include "../core/sentinel_clock.hpp"
#include "../core/sentinel_crypto.hpp"
#include "../core/sentinel_version.hpp"
#include "../forensics/evidence_vault.hpp"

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

constexpr const wchar_t* kCollectorServiceName = L"NaAisCollector";
std::atomic<bool> g_running{true};
SERVICE_STATUS_HANDLE g_svc_handle = nullptr;
SERVICE_STATUS g_svc_status{};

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

void WINAPI collector_ctrl_handler(DWORD ctrl) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        set_svc_status(SERVICE_STOP_PENDING, NO_ERROR, 5000);
        g_running.store(false);
    }
}

bool verify_envelope(const std::string& raw,
                     std::span<const std::uint8_t> key,
                     std::uint64_t last_seq,
                     std::uint64_t& accepted_seq_out,
                     bool& gap_detected_out,
                     std::string& reason) {
    accepted_seq_out = last_seq;
    gap_detected_out = false;
    std::string line = raw;
    while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) {
        line.pop_back();
    }
    // Expected format: seq|ts|type|hash|hmac
    std::vector<std::string> parts;
    std::stringstream ss(line);
    std::string tok;
    while (std::getline(ss, tok, '|')) {
        parts.push_back(tok);
    }
    if (parts.size() != 5) {
        reason = "MALFORMED_ENVELOPE";
        return false;
    }

    std::uint64_t seq = 0;
    try {
        seq = std::stoull(parts[0]);
    } catch (...) {
        reason = "INVALID_SEQUENCE";
        return false;
    }
    if (seq <= last_seq) {
        reason = "REPLAY_OR_SEQUENCE_REGRESSION";
        return false;
    }

    const std::string body = parts[0] + "|" + parts[1] + "|" + parts[2] + "|" + parts[3];
    sentinel::Sha256Digest expected{};
    sentinel::Sha256Digest actual{};
    if (!sentinel::crypto::from_hex(parts[4], expected)) {
        reason = "INVALID_HMAC_HEX";
        return false;
    }
    if (!sentinel::crypto::hmac_sha256(
            key,
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()),
            actual)) {
        reason = "HMAC_COMPUTE_ERROR";
        return false;
    }
    if (!sentinel::crypto::constant_time_equal(expected, actual)) {
        reason = "HMAC_AUTHENTICATION_FAILED";
        return false;
    }

    // Do NOT mutate caller's last_seq until durable persistence succeeds!
    accepted_seq_out = seq;
    gap_detected_out = (last_seq > 0 && seq > last_seq + 1);
    reason = gap_detected_out ? "OK_GAP_DETECTED" : "OK";
    return true;
}

std::filesystem::path g_runtime_dir;
std::filesystem::path g_out_dir = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\runtime\\collector";
std::filesystem::path g_key_dpapi = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\runtime\\evidence\\vault.key.dpapi";

int run_collector_loop() {
    std::filesystem::create_directories(g_out_dir);
    std::vector<std::uint8_t> key;
    if (!g_runtime_dir.empty()) {
        const auto key_dir = g_runtime_dir / "keys";
        std::filesystem::create_directories(key_dir);
        bool loaded = false;
        for (int attempt = 0; attempt < 20 && g_running.load(); ++attempt) {
            sentinel::crypto::KeyManager key_mgr(key_dir, sentinel::crypto::KeyScope::Production);
            std::string kerr;
            const auto st = key_mgr.initialize(false, kerr);
            if (st != sentinel::crypto::KeyLoadStatus::MissingKeyWhenVaultExists &&
                st != sentinel::crypto::KeyLoadStatus::CorruptedOrUnreadable &&
                st != sentinel::crypto::KeyLoadStatus::ScopeMismatch &&
                st != sentinel::crypto::KeyLoadStatus::WriteError) {
                key = key_mgr.active_key();
                loaded = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
        }
        if (!loaded) {
            std::cerr << "[EvidenceCollector " << sentinel::kSentinelVersionNumeric
                      << "] ERROR: Unable to load KeyManager key from " << key_dir.string() << "\n";
            return 2;
        }
    } else if (!sentinel::crypto::load_dpapi_key(g_key_dpapi, key)) {
        std::cerr << "[EvidenceCollector " << sentinel::kSentinelVersionNumeric
                  << "] ERROR: Shared DPAPI key not found or unreadable (" << g_key_dpapi.string()
                  << "). Refusing to silently create a new key identity!\n";
        return 2;
    }

    sentinel::forensics::EvidenceVault collector_vault(key);
    const auto seq_path = g_out_dir / "collector_seq.state";
    std::uint64_t last_seq = 0;
    std::string last_envelope_hash;
    if (std::filesystem::exists(seq_path)) {
        std::ifstream sin(seq_path);
        sin >> last_seq;
        sin >> last_envelope_hash;
    }

    std::uint64_t accepted = 0;
    std::uint64_t rejected = 0;
    const auto log_path = g_out_dir / "collector_vault.jsonl";
    const auto rej_path = g_out_dir / "collector_rejected.log";

    std::cout << "[EvidenceCollector " << sentinel::kSentinelVersionNumeric
              << "] Authenticated pipe \\\\.\\pipe\\NaAisCollector"
              << " | LastSeq=" << last_seq << " | Key=DPAPI" << std::endl;

    while (g_running.load()) {
        HANDLE pipe = CreateNamedPipeW(
            L"\\\\.\\pipe\\NaAisCollector",
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            4,
            4096,
            4096,
            0,
            nullptr);
        if (pipe == INVALID_HANDLE_VALUE) {
            std::cerr << "[EvidenceCollector] Failed to create named pipe\n";
            return 1;
        }

        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) {
            CloseHandle(pipe);
            return 1;
        }

        bool connected = false;
        const BOOL c_ok = ConnectNamedPipe(pipe, &ov);
        if (c_ok) {
            connected = true;
        } else {
            const DWORD err = GetLastError();
            if (err == ERROR_PIPE_CONNECTED) {
                connected = true;
            } else if (err == ERROR_IO_PENDING) {
                while (g_running.load()) {
                    const DWORD w = WaitForSingleObject(ov.hEvent, 500);
                    if (w == WAIT_OBJECT_0) {
                        DWORD dummy = 0;
                        connected = GetOverlappedResult(pipe, &ov, &dummy, FALSE) != FALSE;
                        break;
                    }
                    if (w != WAIT_TIMEOUT) break;
                }
                if (!connected) {
                    CancelIo(pipe);
                }
            }
        }
        CloseHandle(ov.hEvent);

        if (connected) {
            char buf[4096]{};
            DWORD bytes_read = 0;
            if (ReadFile(pipe, buf, sizeof(buf) - 1, &bytes_read, nullptr) && bytes_read > 0) {
                const std::string envelope(buf, bytes_read);
                std::string reason;
                std::uint64_t candidate_seq = last_seq;
                bool gap_detected = false;
                if (verify_envelope(envelope, key, last_seq, candidate_seq, gap_detected, reason)) {
                    const auto rec = collector_vault.append(
                        sentinel::clock::now_unix_ms(),
                        gap_detected ? "VERIFIED_ENVELOPE_WITH_GAP" : "VERIFIED_ENVELOPE",
                        envelope);
                    const bool log_ok = sentinel::forensics::EvidenceVault::append_jsonl_line(log_path, rec);
                    bool seq_ok = false;
                    if (log_ok) {
                        const auto tmp_seq = seq_path.string() + ".tmp";
                        HANDLE sh = CreateFileW(
                            std::filesystem::path(tmp_seq).c_str(),
                            GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
                        if (sh != INVALID_HANDLE_VALUE) {
                            const std::string sdata = std::to_string(candidate_seq) + " " + rec.record_hash_hex + "\n";
                            DWORD sw = 0;
                            const BOOL wok = WriteFile(sh, sdata.data(), static_cast<DWORD>(sdata.size()), &sw, nullptr);
                            const BOOL fok = wok ? FlushFileBuffers(sh) : FALSE;
                            CloseHandle(sh);
                            if (wok && fok && sw == sdata.size()) {
                                seq_ok = MoveFileExW(std::filesystem::path(tmp_seq).c_str(),
                                                     seq_path.c_str(),
                                                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE;
                            }
                        }
                    }
                    std::string ack;
                    if (log_ok && seq_ok) {
                        // Transactional commit: advance last_seq ONLY after durable log + cursor flush!
                        last_seq = candidate_seq;
                        last_envelope_hash = rec.record_hash_hex;
                        ++accepted;
                        if (gap_detected) {
                            std::ofstream rout(rej_path, std::ios::app);
                            rout << sentinel::clock::now_unix_ms() << "|GAP_DETECTED|seq=" << candidate_seq << "\n";
                        }
                        const std::string abody = "ACK|" + std::to_string(last_seq) + "|OK";
                        sentinel::Sha256Digest amac{};
                        (void)sentinel::crypto::hmac_sha256(
                            key,
                            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(abody.data()), abody.size()),
                            amac);
                        ack = abody + "|" + sentinel::crypto::to_hex(amac) + "\n";
                    } else {
                        // Transactional rollback: last_seq remains unchanged so sender can safely retry!
                        ack = "ERR|" + std::to_string(candidate_seq) + "|PERSIST_FAILED\n";
                    }
                    DWORD aw = 0;
                    WriteFile(pipe, ack.data(), static_cast<DWORD>(ack.size()), &aw, nullptr);
                    FlushFileBuffers(pipe);
                } else if (reason == "REPLAY_OR_SEQUENCE_REGRESSION" && last_seq > 0) {
                    // Idempotent retransmission check: if sender retried last committed seq with identical HMAC,
                    // re-ACK without duplicating the record in the collector vault!
                    std::uint64_t re_seq = 0;
                    bool re_gap = false;
                    std::string re_reason;
                    if (verify_envelope(envelope, key, last_seq - 1, re_seq, re_gap, re_reason) && re_seq == last_seq) {
                        const std::string abody = "ACK|" + std::to_string(last_seq) + "|OK";
                        sentinel::Sha256Digest amac{};
                        (void)sentinel::crypto::hmac_sha256(
                            key,
                            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(abody.data()), abody.size()),
                            amac);
                        const std::string ack = abody + "|" + sentinel::crypto::to_hex(amac) + "\n";
                        DWORD aw = 0;
                        WriteFile(pipe, ack.data(), static_cast<DWORD>(ack.size()), &aw, nullptr);
                        FlushFileBuffers(pipe);
                    } else {
                        ++rejected;
                        std::ofstream rout(rej_path, std::ios::app);
                        rout << sentinel::clock::now_unix_ms() << "|" << reason << "|" << envelope << "\n";
                        const std::string nack = "ERR|0|" + reason + "\n";
                        DWORD nw = 0;
                        WriteFile(pipe, nack.data(), static_cast<DWORD>(nack.size()), &nw, nullptr);
                        FlushFileBuffers(pipe);
                    }
                } else {
                    ++rejected;
                    std::ofstream rout(rej_path, std::ios::app);
                    rout << sentinel::clock::now_unix_ms() << "|" << reason << "|" << envelope << "\n";
                    const std::string nack = "ERR|0|" + reason + "\n";
                    DWORD nw = 0;
                    WriteFile(pipe, nack.data(), static_cast<DWORD>(nack.size()), &nw, nullptr);
                    FlushFileBuffers(pipe);
                }
            }
            DisconnectNamedPipe(pipe);
        }
        CloseHandle(pipe);
    }

    std::cout << "[EvidenceCollector " << sentinel::kSentinelVersionNumeric
              << "] Stopped cleanly (accepted=" << accepted << ", rejected=" << rejected << ")\n";
    return 0;
}

void WINAPI collector_service_main(DWORD, LPWSTR*) {
    g_svc_handle = RegisterServiceCtrlHandlerW(kCollectorServiceName, collector_ctrl_handler);
    if (!g_svc_handle) return;
    set_svc_status(SERVICE_START_PENDING, NO_ERROR, 5000);
    g_running.store(true);
    set_svc_status(SERVICE_RUNNING);
    const int rc = run_collector_loop();
    set_svc_status(SERVICE_STOPPED, rc == 0 ? NO_ERROR : static_cast<DWORD>(rc));
}

} // namespace

int main(int argc, char* argv[]) {
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    bool self_test = false;
    bool run_scm = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--self-test") {
            self_test = true;
        } else if (arg == "--scm") {
            run_scm = true;
        } else if (arg == "--runtime-dir" && i + 1 < argc) {
            g_runtime_dir = argv[++i];
            g_out_dir = g_runtime_dir / "collector";
        } else if (arg == "--dir" && i + 1 < argc) {
            g_out_dir = argv[++i];
        } else if (arg == "--key-dpapi" && i + 1 < argc) {
            g_key_dpapi = argv[++i];
        }
    }

    if (self_test) {
        const auto self_test_dir = (g_runtime_dir.empty() && g_out_dir == "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\runtime\\collector")
            ? (std::filesystem::temp_directory_path() / "na_ais_collector_selftest")
            : g_out_dir;
        std::filesystem::create_directories(self_test_dir);
        const auto key = sentinel::forensics::EvidenceVault::generate_key();
        sentinel::forensics::EvidenceVault collector_vault(key);

        std::uint64_t last_seq = 0;
        const std::string body = "1|1700000000000|SELF_TEST|abc123";
        sentinel::Sha256Digest mac{};
        (void)sentinel::crypto::hmac_sha256(
            key,
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()),
            mac);
        const std::string valid_env = body + "|" + sentinel::crypto::to_hex(mac);
        const std::string bad_body = "2|1700000000000|SELF_TEST|abc123";
        const std::string bad_env = bad_body + "|0000000000000000000000000000000000000000000000000000000000000000";

        std::string r1, r2, r3, r4;
        std::uint64_t s1 = 0, s2 = 0, s3 = 0, s4 = 0;
        bool g1 = false, g2 = false, g3 = false, g4 = false;
        const bool ok1 = verify_envelope(valid_env, key, last_seq, s1, g1, r1);
        if (ok1) last_seq = s1;
        const bool ok2 = verify_envelope(valid_env, key, last_seq, s2, g2, r2);
        const bool ok3 = verify_envelope(bad_env, key, last_seq, s3, g3, r3);

        // Verify gap detection without advancing last_seq before commit
        const std::string gap_body = "5|1700000000001|SELF_TEST|def456";
        sentinel::Sha256Digest gmac{};
        (void)sentinel::crypto::hmac_sha256(
            key,
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(gap_body.data()), gap_body.size()),
            gmac);
        const std::string gap_env = gap_body + "|" + sentinel::crypto::to_hex(gmac);
        const bool ok4 = verify_envelope(gap_env, key, last_seq, s4, g4, r4) && g4 && (last_seq == 1);

        (void)collector_vault.append(sentinel::clock::now_unix_ms(), "COLLECTOR_SELF_TEST", "auth=ok;replay_rejected=true;hmac_verified=true;gap_detected=true");
        const auto v = collector_vault.verify_all();
        const bool saved = collector_vault.save_jsonl(self_test_dir / "collector_selftest.jsonl");
        const bool all_ok = ok1 && !ok2 && !ok3 && ok4 && v.valid && saved;
        std::cout << "[EvidenceCollector " << sentinel::kSentinelVersionNumeric
                  << "] self-test=" << (all_ok ? "PASS" : "FAIL")
                  << " valid_env=" << ok1 << "(" << r1 << ")"
                  << " replay_blocked=" << !ok2 << "(" << r2 << ")"
                  << " bad_hmac_blocked=" << !ok3 << "(" << r3 << ")"
                  << " gap_detected=" << ok4 << "(" << r4 << ")" << std::endl;
        return all_ok ? 0 : 1;
    }

    if (run_scm) {
        SERVICE_TABLE_ENTRYW table[] = {
            { const_cast<LPWSTR>(kCollectorServiceName), collector_service_main },
            { nullptr, nullptr }
        };
        return StartServiceCtrlDispatcherW(table) ? 0 : static_cast<int>(GetLastError());
    }

    return run_collector_loop();
}
