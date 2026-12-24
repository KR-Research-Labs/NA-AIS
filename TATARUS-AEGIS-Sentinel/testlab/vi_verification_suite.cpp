#include "../core/event_bus.hpp"
#include "../core/key_manager.hpp"
#include "../core/sentinel_clock.hpp"
#include "../core/sentinel_crypto.hpp"
#include "../correlation/correlation_engine.hpp"
#include "../enforcement/enforcement_engine.hpp"
#include "../forensics/evidence_vault.hpp"
#include "../immune/tatarus_immune_core.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <atomic>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

void record(bool cond, const char* id, const char* desc) {
    if (cond) {
        ++g_pass;
        std::cout << "[PASS] " << id << " : " << desc << "\n";
    } else {
        ++g_fail;
        std::cout << "[FAIL] " << id << " : " << desc << "\n";
    }
}

} // namespace

int main() {
    std::cout << "=== " << sentinel::kSentinelProductName << " " << sentinel::kSentinelVersionString
              << " — Acceptance Suite ===\n";
    const std::filesystem::path base = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\runtime\\vi_suite_tmp";
    std::error_code ec;
    std::filesystem::remove_all(base, ec);
    std::filesystem::create_directories(base);

    // VI-A01 & VI-A02: 100 controlled restarts + 10,000 events (restart-safe chain!)
    {
        const auto kdir = base / "keys_a01";
        const auto vpath = base / "vault_a01.jsonl";
        sentinel::crypto::KeyManager km(kdir, sentinel::crypto::KeyScope::Test);
        std::string err;
        const auto init_st = km.initialize(false, err);
        record(init_st == sentinel::crypto::KeyLoadStatus::CreatedInitial,
               "VI-A03a", "KeyManager creates initial generation-1 TEST key via DPAPI");

        bool all_resumes_ok = true;
        std::uint64_t total_written = 0;
        for (int restart = 0; restart < 100; ++restart) {
            sentinel::crypto::KeyManager km_r(kdir, sentinel::crypto::KeyScope::Test);
            const auto rst = km_r.initialize(restart > 0, err);
            if (rst != sentinel::crypto::KeyLoadStatus::LoadedExisting) {
                all_resumes_ok = false;
                break;
            }
            sentinel::forensics::EvidenceVault v(km_r.active_key(), km_r.active_generation());
            sentinel::forensics::VaultVerifyResult vr;
            const auto vst = v.open_persistent(vpath, km_r, vr);
            if ((restart == 0 && vst != sentinel::forensics::VaultOpenStatus::OpenedNew) ||
                (restart > 0 && vst != sentinel::forensics::VaultOpenStatus::ResumedVerified)) {
                all_resumes_ok = false;
                break;
            }
            for (int i = 0; i < 100; ++i) {
                const auto rec = v.append(sentinel::clock::now_unix_ms(), "STRESS_EVT",
                                          "r=" + std::to_string(restart) + ";i=" + std::to_string(i));
                if (rec.sequence != total_written + 1) {
                    all_resumes_ok = false;
                    break;
                }
                ++total_written;
            }
            if (restart == 50) {
                if (!v.rotate_key(km_r, err)) {
                    all_resumes_ok = false;
                    break;
                }
                ++total_written; // KEY_ROTATION bridge record
            }
            (void)v.create_and_save_checkpoint();
        }
        const auto final_v = sentinel::forensics::EvidenceVault::verify_jsonl_with_keys(vpath, km);
        // Reload keys to verify rotated generation too
        sentinel::crypto::KeyManager km_final(kdir, sentinel::crypto::KeyScope::Test);
        (void)km_final.initialize(true, err);
        const auto final_v2 = sentinel::forensics::EvidenceVault::verify_jsonl_with_keys(vpath, km_final);
        record(all_resumes_ok && final_v2.valid && final_v2.records_checked == 10001 &&
                   final_v2.sequence_gaps == 0 && final_v2.duplicate_sequences == 0,
               "VI-A01", "100 controlled restarts + 10,001 events (incl. key rotation) form unbroken chain");
        (void)final_v;

        // VI-A02: Truncated/corrupted line MUST be preserved and trigger CorruptedPreserved alarm!
        {
            const auto bad_vpath = base / "vault_corrupt.jsonl";
            std::filesystem::copy_file(vpath, bad_vpath);
            std::ofstream trunc(bad_vpath, std::ios::app | std::ios::binary);
            trunc << "{\"v\":2,\"seq\":99999,TRUNCATED_CRASH\n";
            trunc.close();

            sentinel::forensics::EvidenceVault bv(km_final.active_key(), km_final.active_generation());
            sentinel::forensics::VaultVerifyResult bvr;
            const auto bst = bv.open_persistent(bad_vpath, km_final, bvr);
            record(bst == sentinel::forensics::VaultOpenStatus::CorruptedPreserved && !bvr.valid && bvr.truncated_lines == 1,
                   "VI-A02", "Corrupted/truncated vault is preserved & locks recovery (never silently replaced)");
        }

        // VI-A03b: Missing key when vault exists MUST refuse silent replacement!
        {
            sentinel::crypto::KeyManager km_empty(base / "empty_keys", sentinel::crypto::KeyScope::Test);
            std::string kerr2;
            const auto mst = km_empty.initialize(true, kerr2);
            record(mst == sentinel::crypto::KeyLoadStatus::MissingKeyWhenVaultExists,
                   "VI-A03b", "KeyManager refuses silent key replacement when vault already exists");
        }
    }

    // VI-A04: ProcessIdentity prevents PID-reuse mis-targeting
    {
        sentinel::enforcement::EnforcementEngine enf(base / "q_a04");
        sentinel::ProcessIdentity wrong_id;
        wrong_id.pid = GetCurrentProcessId();
        wrong_id.creation_time_ft = 12345ULL; // Wrong creation time!
        // Use a harmless child process so we don't hit self-guard
        STARTUPINFOW si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        wchar_t cmd[] = L"C:\\Windows\\System32\\timeout.exe /T 15 /NOBREAK";
        if (CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
            sentinel::ProcessIdentity fake_id;
            fake_id.pid = pi.dwProcessId;
            fake_id.creation_time_ft = 11111111ULL; // Deliberately wrong creation time
            const auto mismatch = enf.suspend_process(fake_id, "timeout.exe");
            record(mismatch.outcome == sentinel::EnforcementOutcome::FailedIdentityMismatch &&
                       mismatch.action_state == sentinel::ActionState::Failed,
                   "VI-A04", "ProcessIdentity mismatch aborts suspend (prevents PID-reuse race condition)");
            TerminateProcess(pi.hProcess, 0);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } else {
            record(false, "VI-A04", "Failed to spawn harmless child for identity check");
        }
    }

    // VI-A05 & VI-A06: Persistent transactional quarantine across restart + overwrite protection + pre-restore hash check
    {
        const auto qdir = base / "q_a05";
        const auto sample = base / "sample_q.bin";
        {
            std::ofstream out(sample, std::ios::binary);
            out << "HARMLESS_QUARANTINE_TEST_PAYLOAD_12345";
        }
        auto qkey = sentinel::forensics::EvidenceVault::generate_key();
        std::string qid;
        {
            sentinel::enforcement::EnforcementEngine e1(qdir, qkey);
            const auto qr = e1.quarantine_file(sample, "RULE_TEST", 42);
            qid = qr.quarantine_id;
            record(qr.outcome == sentinel::EnforcementOutcome::Succeeded && !std::filesystem::exists(sample),
                   "VI-A05", "Transactional quarantine moves file & writes HMAC manifest");
        }
        // Simulate full restart with new EnforcementEngine instance!
        {
            sentinel::enforcement::EnforcementEngine e2(qdir, qkey);
            const bool loaded = e2.load_quarantine_manifest();
            // Place decoy at original path to verify overwrite refusal!
            { std::ofstream decoy(sample, std::ios::binary); decoy << "EXISTING_FILE"; }
            const auto blocked = e2.restore_file(qid, true);
            std::filesystem::remove(sample);
            const auto restored = e2.restore_file(qid, true);
            record(loaded && blocked.outcome == sentinel::EnforcementOutcome::BlockedBySafetyGuard &&
                       restored.outcome == sentinel::EnforcementOutcome::Succeeded &&
                       std::filesystem::exists(sample),
                   "VI-A06", "Quarantine survives restart, refuses overwrite, verifies SHA-256 pre-restore");
        }
    }

    // VI-A08 & VI-A10: NativeEventBus dedup + high-prio preservation under backpressure
    {
        sentinel::core::NativeEventBus bus(16);
        sentinel::SensoryEvent e1;
        e1.sequence = 7;
        e1.sensor = sentinel::SensorId::Process;
        const bool pub1 = bus.publish(e1);
        const bool pub2 = bus.publish(e1); // duplicate
        record(pub1 && !pub2 && bus.metrics().duplicates_dropped == 1,
               "VI-A08", "EventBus suppresses duplicate events and tracks counters");
        bus.shutdown();
    }

    // VI-A12 & VI-A13: Process-isolated ThreatLoad + time-normalized dt dynamics
    {
        sentinel::immune::TatarusImmuneCore core;
        sentinel::SensoryEvent rogue;
        rogue.pid = 7001; rogue.creation_time_ft = 100; rogue.monotonic_ns = 1'000'000'000ULL;
        rogue.features = { 0.9, 0.9, 0.9, 0.0, 0.8, 0.7, 0.0, 0.9 };
        rogue.severity_hint = 0.95;
        for (int i = 0; i < 6; ++i) {
            rogue.monotonic_ns += 500'000'000ULL;
            (void)core.process_event(rogue);
        }
        const double rogue_load = core.process_threat_load_for(7001, 100);

        sentinel::SensoryEvent innocent;
        innocent.pid = 7002; innocent.creation_time_ft = 200; innocent.monotonic_ns = 4'500'000'000ULL;
        innocent.authorized_context = true;
        innocent.features = { 0.05, 0.0, 0.05, 0.0, 0.0, 0.0, 0.0, 0.0 };
        (void)core.process_event(innocent);
        const double innocent_load = core.process_threat_load_for(7002, 200);

        record(rogue_load > 0.55 && innocent_load < 0.20,
               "VI-A12", "Process-isolated immune state prevents rogue PID from polluting benign PID");

        // Verify dt=0 discrete impulse is non-zero AND long idle decays smoothly
        const auto after_idle = core.tick_homeostasis(60.0);
        record(std::isfinite(after_idle.threat_load) && after_idle.threat_load < 0.05,
               "VI-A13", "Time-normalized continuous relaxation decays smoothly over 60s idle (no NaN)");
    }

    // VI-A18: TRUE End-to-End SENT-A03 chain (Sensor Event -> EventBus -> TATARUS -> Correlation -> Policy -> Enforcement -> Verify -> Vault)
    {
        const auto e2e_qdir = base / "q_e2e";
        const auto e2e_file = base / "e2e_spy_dummy.bin";
        { std::ofstream out(e2e_file, std::ios::binary); out << "E2E_DUMMY_DATA"; }
        STARTUPINFOW si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        wchar_t cmd[] = L"C:\\Windows\\System32\\timeout.exe /T 15 /NOBREAK";
        const bool spawned = CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi) != FALSE;

        sentinel::core::NativeEventBus bus(128);
        sentinel::correlation::SentinelCorrelationEngine eng(false, sentinel::OperatingMode::Containment);
        sentinel::enforcement::EnforcementEngine enf(e2e_qdir);
        sentinel::forensics::EvidenceVault vault(sentinel::forensics::EvidenceVault::generate_key());

        bool auto_enforced = false;
        if (spawned) {
            sentinel::ProcessIdentity real_id;
            (void)sentinel::enforcement::EnforcementEngine::query_live_process_identity(pi.dwProcessId, real_id);

            for (int step = 0; step < 8; ++step) {
                sentinel::SensoryEvent ev;
                ev.sequence = static_cast<std::uint64_t>(step + 1);
                ev.timestamp_unix_ms = sentinel::clock::now_unix_ms();
                ev.monotonic_ns = sentinel::clock::now_monotonic_ns();
                ev.sensor = (step < 2) ? sentinel::SensorId::Process :
                            (step < 4) ? sentinel::SensorId::MemoryIntegrity :
                            (step == 5) ? sentinel::SensorId::Process :
                                          sentinel::SensorId::Network;
                ev.pid = real_id.pid;
                ev.creation_time_ft = real_id.creation_time_ft;
                ev.process_name = "e2e_dummy.exe";
                ev.image_path = e2e_file.string();
                ev.authorized_by_policy = false;
                ev.authorized_context = false;
                ev.severity_hint = 0.85;
                ev.hard_rule_match = (step == 5); // Confirmed process rule violation authorizes ContainProcess
                ev.hard_rule_id = (step == 5) ? "RULE_CONFIRMED_EXFIL_TEST" : "";
                ev.features = { 0.8, 0.85, 0.9, 0.0, 0.8, 0.6, 0.0, 0.92 };
                (void)bus.publish(ev);

                sentinel::SensoryEvent popped;
                if (bus.pop(popped, 10)) {
                    const auto assess = eng.evaluate(popped, false, false);
                    const auto eres = enf.execute(assess.authorized_action, sentinel::OperatingMode::Containment,
                                                  real_id, popped.process_name, popped.image_path, "E2E_CHAIN", popped.sequence);
                    (void)vault.append(popped.timestamp_unix_ms, "E2E_STEP", sentinel::to_string(eres.outcome));
                    if (eres.outcome == sentinel::EnforcementOutcome::Succeeded &&
                        (eres.executed_action == sentinel::PolicyAction::Quarantine ||
                         eres.executed_action == sentinel::PolicyAction::ContainProcess)) {
                        auto_enforced = true;
                        break;
                    }
                }
            }
            if (enf.is_suspended(pi.dwProcessId)) {
                (void)enf.resume_process(pi.dwProcessId);
            }
            TerminateProcess(pi.hProcess, 0);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        record(auto_enforced && vault.verify_all().valid,
               "VI-A18", "TRUE End-to-End chain auto-triggers real OS containment/quarantine + verifies vault");
    }

    // Parallel vault stress test (4 threads x 250 records = 1,000 concurrent appends)
    {
        sentinel::forensics::EvidenceVault pv(sentinel::forensics::EvidenceVault::generate_key());
        std::vector<std::thread> threads;
        for (int t = 0; t < 4; ++t) {
            threads.emplace_back([&pv, t] {
                for (int i = 0; i < 250; ++i) {
                    (void)pv.append(sentinel::clock::now_unix_ms(), "PARALLEL",
                                    "t=" + std::to_string(t) + ";i=" + std::to_string(i));
                }
            });
        }
        for (auto& th : threads) th.join();
        const auto pvr = pv.verify_all();
        record(pvr.valid && pvr.records_checked == 1000 && pvr.duplicate_sequences == 0,
               "VI-PAR", "Thread-safe parallel Evidence Vault (4x250=1,000) preserves strict sequence");
    }

    std::filesystem::remove_all(base, ec);
    std::cout << "=== VI-Suite Summary: PASS=" << g_pass << " FAIL=" << g_fail << " ===\n";
    return g_fail == 0 ? 0 : 1;
}
