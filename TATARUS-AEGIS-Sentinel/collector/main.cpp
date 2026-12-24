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

#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

bool verify_envelope(const std::string& raw,
                     std::span<const std::uint8_t> key,
                     std::uint64_t& last_seq,
                     std::string& reason) {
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

    last_seq = seq;
    reason = "OK";
    return true;
}

} // namespace

int main(int argc, char* argv[]) {
    std::filesystem::path out_dir = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\runtime\\collector";
    std::filesystem::path key_dpapi = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\runtime\\evidence\\vault.key.dpapi";
    bool self_test = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--self-test") {
            self_test = true;
        } else if (arg == "--dir" && i + 1 < argc) {
            out_dir = argv[++i];
        } else if (arg == "--key-dpapi" && i + 1 < argc) {
            key_dpapi = argv[++i];
        }
    }

    std::filesystem::create_directories(out_dir);
    std::vector<std::uint8_t> key;
    if (self_test) {
        key = sentinel::forensics::EvidenceVault::generate_key();
    } else if (!sentinel::crypto::load_dpapi_key(key_dpapi, key)) {
        std::cerr << "[EvidenceCollector " << sentinel::kSentinelVersionNumeric
                  << "] ERROR: Shared DPAPI key not found or unreadable (" << key_dpapi.string()
                  << "). Refusing to silently create a new key identity!\n";
        return 2;
    }

    sentinel::forensics::EvidenceVault collector_vault(key);

    if (self_test) {
        // Test valid envelope + reject tampered + reject replay!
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

        std::string r1, r2, r3;
        const bool ok1 = verify_envelope(valid_env, key, last_seq, r1);
        const bool ok2 = verify_envelope(valid_env, key, last_seq, r2); // replay must fail!
        const bool ok3 = verify_envelope(bad_env, key, last_seq, r3);   // forged HMAC must fail!

        (void)collector_vault.append(sentinel::clock::now_unix_ms(), "COLLECTOR_SELF_TEST", "auth=ok;replay_rejected=true;hmac_verified=true");
        const auto v = collector_vault.verify_all();
        const bool saved = collector_vault.save_jsonl(out_dir / "collector_selftest.jsonl");
        const bool all_ok = ok1 && !ok2 && !ok3 && v.valid && saved;
        std::cout << "[EvidenceCollector " << sentinel::kSentinelVersionNumeric
                  << "] self-test=" << (all_ok ? "PASS" : "FAIL")
                  << " valid_env=" << ok1 << "(" << r1 << ")"
                  << " replay_blocked=" << !ok2 << "(" << r2 << ")"
                  << " bad_hmac_blocked=" << !ok3 << "(" << r3 << ")" << std::endl;
        return all_ok ? 0 : 1;
    }

    const auto seq_path = out_dir / "collector_seq.state";
    std::uint64_t last_seq = 0;
    if (std::filesystem::exists(seq_path)) {
        std::ifstream sin(seq_path);
        sin >> last_seq;
    }

    std::uint64_t accepted = 0;
    std::uint64_t rejected = 0;
    const auto log_path = out_dir / "collector_vault.jsonl";
    const auto rej_path = out_dir / "collector_rejected.log";

    std::cout << "[EvidenceCollector " << sentinel::kSentinelVersionNumeric
              << "] Authenticated pipe \\\\.\\pipe\\TatarusAegisCollector"
              << " | LastSeq=" << last_seq << " | Key=DPAPI" << std::endl;

    while (true) {
        HANDLE pipe = CreateNamedPipeW(
            L"\\\\.\\pipe\\TatarusAegisCollector",
            PIPE_ACCESS_INBOUND,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            4,
            4096,
            4096,
            0,
            nullptr);
        if (pipe == INVALID_HANDLE_VALUE) {
            std::cerr << "[EvidenceCollector] Failed to create named pipe\n";
            return 1;
        }

        const BOOL connected = ConnectNamedPipe(pipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (connected) {
            char buf[4096]{};
            DWORD bytes_read = 0;
            if (ReadFile(pipe, buf, sizeof(buf) - 1, &bytes_read, nullptr) && bytes_read > 0) {
                const std::string envelope(buf, bytes_read);
                std::string reason;
                if (verify_envelope(envelope, key, last_seq, reason)) {
                    ++accepted;
                    const auto rec = collector_vault.append(
                        sentinel::clock::now_unix_ms(), "VERIFIED_ENVELOPE", envelope);
                    (void)sentinel::forensics::EvidenceVault::append_jsonl_line(log_path, rec);
                    std::ofstream sout(seq_path, std::ios::trunc);
                    sout << last_seq;
                } else {
                    ++rejected;
                    std::ofstream rout(rej_path, std::ios::app);
                    rout << sentinel::clock::now_unix_ms() << "|" << reason << "|" << envelope << "\n";
                }
            }
        }
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }
}
