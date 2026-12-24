#include "../core/sentinel_clock.hpp"
#include "../core/sentinel_crypto.hpp"
#include "../correlation/correlation_engine.hpp"
#include "../enforcement/enforcement_engine.hpp"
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
#include <string>
#include <vector>

// SENT-A03 — Harmless, isolated Screenshot-Spyware Scenario TestLab
// NO malware, NO screen pixels captured, NO real user data transmitted.
// Verifies:
//  1) Multi-stage behavioral correlation (unsigned process -> memory hint -> capture hint -> periodic loopback)
//  2) Real OS-level reversible containment (NtSuspendProcess) on a harmless child sleep process
//  3) Real OS-level reversible recovery (NtResumeProcess)
//  4) Real file quarantine & SHA-256-verified restore of a harmless dummy file
//  5) Signed, tamper-evident forensic record in Evidence Vault
int main() {
    std::cout << "=== SENT-A03 Screenshot-Spyware Scenario TestLab (Harmless / Isolated) ===\n";

    const std::filesystem::path lab_dir = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\runtime\\testlab_a03";
    std::filesystem::create_directories(lab_dir / "quarantine");

    // 1) Spawn a harmless dummy target process (cmd.exe /c ping -n 20 127.0.0.1 >nul)
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    wchar_t cmd[] = L"C:\\Windows\\System32\\timeout.exe /T 15 /NOBREAK";
    if (!CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        std::cerr << "[FAIL] Could not launch harmless test child process (err=" << GetLastError() << ")\n";
        return 1;
    }
    const std::uint32_t target_pid = pi.dwProcessId;
    std::cout << "[INFO] Spawned harmless dummy target PID=" << target_pid << "\n";

    // Create a harmless dummy sample file for real quarantine + restore test
    const auto dummy_file = lab_dir / "dummy_spy_sample.bin";
    {
        std::ofstream out(dummy_file, std::ios::binary | std::ios::trunc);
        out << "SYNTHETIC_NON_MALICIOUS_SENT_A03_SAMPLE_PAYLOAD";
    }
    sentinel::Sha256Digest orig_hash{};
    (void)sentinel::crypto::sha256_file(dummy_file, orig_hash);

    // 2) Run full Sentinel pipeline in Containment mode (authorized testlab)
    sentinel::correlation::SentinelCorrelationEngine engine(false, sentinel::OperatingMode::Containment);
    sentinel::enforcement::EnforcementEngine enforcer(lab_dir / "quarantine");
    auto key = sentinel::forensics::EvidenceVault::generate_key();
    sentinel::forensics::EvidenceVault vault(key);

    struct Stage { sentinel::SensorId sensor; const char* detail; std::array<double, 8> feat; double sev; };
    const std::vector<Stage> stages = {
        { sentinel::SensorId::Process, "Unsigned process launched from temp directory", {0.72, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0}, 0.72 },
        { sentinel::SensorId::Persistence, "Attempted user Run key registration (synthetic)", {0.55, 0.0, 0.0, 0.0, 0.0, 0.78, 0.0, 0.0}, 0.68 },
        { sentinel::SensorId::MemoryIntegrity, "Suspicious private RWX memory indicator (synthetic)", {0.50, 0.85, 0.0, 0.0, 0.0, 0.40, 0.0, 0.0}, 0.80 },
        { sentinel::SensorId::RemoteAdmin, "Screen-capture API hint outside maintenance window (synthetic)", {0.55, 0.70, 0.40, 0.0, 0.82, 0.40, 0.0, 0.65}, 0.84 },
        { sentinel::SensorId::Network, "Periodic outbound loopback exfiltration pattern #1 (synthetic)", {0.60, 0.75, 0.90, 0.0, 0.75, 0.40, 0.0, 0.95}, 0.92 },
        { sentinel::SensorId::Network, "Periodic outbound loopback exfiltration pattern #2 (synthetic)", {0.65, 0.78, 0.92, 0.0, 0.78, 0.45, 0.0, 0.98}, 0.95 },
    };

    bool escalated_to_defense = false;
    sentinel::PolicyAction final_authorized = sentinel::PolicyAction::Allow;
    std::uint64_t seq = 1;
    for (const auto& st : stages) {
        sentinel::SensoryEvent ev;
        ev.sequence = seq++;
        ev.timestamp_unix_ms = sentinel::clock::now_unix_ms();
        ev.monotonic_ns = sentinel::clock::now_monotonic_ns();
        ev.sensor = st.sensor;
        ev.pid = target_pid;
        ev.process_name = "sent_a03_dummy.exe";
        ev.image_path = dummy_file.string();
        ev.signature_valid = false;
        ev.authorized_by_policy = false;
        ev.authorized_context = false;
        ev.detail = st.detail;
        ev.severity_hint = st.sev;
        ev.features = st.feat;

        const auto a = engine.evaluate(ev, false, false);
        std::cout << "  Stage " << (seq - 1) << " [" << sentinel::to_string(st.sensor) << "]"
                  << " state=" << sentinel::to_string(a.immune_state)
                  << " risk=" << a.combined_risk_score
                  << " tatarus=" << a.tatarus_threat_load
                  << " authorized=" << sentinel::to_string(a.authorized_action) << "\n";

        (void)vault.append(ev.timestamp_unix_ms, "SENT_A03_STAGE", st.detail);
        if (a.immune_state == sentinel::ImmuneState::S3_Defense ||
            a.immune_state == sentinel::ImmuneState::S4_Containment) {
            escalated_to_defense = true;
            final_authorized = a.authorized_action;
        }
    }

    // 3) Real OS-level reversible containment (NtSuspendProcess) with immutable ProcessIdentity
    sentinel::ProcessIdentity target_id;
    (void)sentinel::enforcement::EnforcementEngine::query_live_process_identity(target_pid, target_id);
    const auto suspend_res = enforcer.suspend_process(target_id, "sent_a03_dummy.exe");
    const bool suspend_ok = (suspend_res.outcome == sentinel::EnforcementOutcome::Succeeded);
    std::cout << "[" << (suspend_ok ? "PASS" : "FAIL") << "] Real OS Suspend: "
              << sentinel::to_string(suspend_res.outcome) << " — " << suspend_res.detail << "\n";

    // 4) Real OS-level reversible resume (NtResumeProcess)
    const auto resume_res = enforcer.resume_process(target_pid);
    const bool resume_ok = (resume_res.outcome == sentinel::EnforcementOutcome::Succeeded);
    std::cout << "[" << (resume_ok ? "PASS" : "FAIL") << "] Real OS Resume: "
              << sentinel::to_string(resume_res.outcome) << " — " << resume_res.detail << "\n";

    // Cleanly terminate our harmless test child process
    TerminateProcess(pi.hProcess, 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    // 5) Real file quarantine + SHA-256 verified restore
    const auto q_res = enforcer.quarantine_file(dummy_file);
    const bool q_ok = (q_res.outcome == sentinel::EnforcementOutcome::Succeeded) && !std::filesystem::exists(dummy_file);
    std::cout << "[" << (q_ok ? "PASS" : "FAIL") << "] Real File Quarantine: "
              << sentinel::to_string(q_res.outcome) << " — " << q_res.detail << "\n";

    const auto r_res = enforcer.restore_file(q_res.quarantine_id);
    sentinel::Sha256Digest restored_hash{};
    const bool r_ok = (r_res.outcome == sentinel::EnforcementOutcome::Succeeded) &&
                      sentinel::crypto::sha256_file(dummy_file, restored_hash) &&
                      sentinel::crypto::constant_time_equal(orig_hash, restored_hash);
    std::cout << "[" << (r_ok ? "PASS" : "FAIL") << "] Real Quarantine Restore + SHA-256: "
              << sentinel::to_string(r_res.outcome) << " — " << r_res.detail << "\n";

    const auto vault_check = vault.verify_all();
    std::cout << "[" << (escalated_to_defense ? "PASS" : "FAIL") << "] Behavioral Escalation to S3/S4 (auth="
              << sentinel::to_string(final_authorized) << ")\n";
    std::cout << "[" << (vault_check.valid ? "PASS" : "FAIL") << "] Evidence Vault Valid ("
              << vault_check.records_checked << " records)\n";

    // Cleanup testlab temp directory
    std::error_code ec;
    std::filesystem::remove_all(lab_dir, ec);

    const bool all_pass = escalated_to_defense && suspend_ok && resume_ok && q_ok && r_ok && vault_check.valid;
    std::cout << "=== SENT-A03 TestLab Result: " << (all_pass ? "PASS" : "FAIL") << " ===\n";
    return all_pass ? 0 : 1;
}
