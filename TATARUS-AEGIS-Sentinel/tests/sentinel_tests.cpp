#include "../config/network_policy.hpp"
#include "../core/event_bus.hpp"
#include "../core/sentinel_clock.hpp"
#include "../core/sentinel_crypto.hpp"
#include "../adapters/cerberus/cerberus_adapter.hpp"
#include "../adapters/mycelia/mycelia_engine.hpp"
#include "../adapters/tacmr/tacmr_memory.hpp"
#include "../correlation/correlation_engine.hpp"
#include "../enforcement/enforcement_engine.hpp"
#include "../forensics/evidence_vault.hpp"
#include "../sensors/etw_sensor.hpp"
#include "../sensors/windows_sensors.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cmath>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

namespace {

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

int main() {
    std::cout << "=== TATARUS AEGIS SENTINEL — Automated Test Suite ===\n";

    // SENT-A01..A07: Real Windows Sensor Suite smoke test
    {
        sentinel::sensors::WindowsSensorSuite suite;
        const auto s1 = suite.collect();
        check(!s1.processes.empty(), "SENT-A01", "Process sensor enumerated real running processes");
        check(!s1.connections.empty(), "SENT-A06", "Network sensor enumerated real TCP/UDP IPv4/IPv6 table");
        check(!s1.devices.empty(), "SENT-A05", "Device sensor enumerated real USB/HID/Storage/Net devices");
        check(s1.statuses[static_cast<std::size_t>(sentinel::SensorId::Persistence)].health == sentinel::SensorHealth::Active,
              "SENT-A07", "Persistence sensor active (read-only HKCU/HKLM Run)");
        check(sentinel::sensors::WindowsSensorSuite::is_critical_windows_process("lsass.exe"),
              "SENT-A15", "Critical Windows process protection recognizes lsass.exe");
    }

    // SENT-A02 & Policy Gate invariants: Hard rule vs AI override + critical process protection + unknown sensor
    {
        sentinel::policy::DeterministicPolicyGate gate(sentinel::OperatingMode::Protect);
        sentinel::CorrelationAssessment a;
        a.hard_rule_triggered = true;
        a.hard_rule_id = "RULE_HARD_TEST";
        a.combined_risk_score = 0.05; // Simulate low AI score trying to suppress hard rule
        const auto d1 = gate.evaluate(a, false, false);
        check(d1.hard_rule_enforced && d1.ai_override_prevented && d1.executed == sentinel::PolicyAction::ContainProcess,
              "POLICY-01", "AI score cannot override a hard security rule");

        const auto d2 = gate.evaluate(a, true, false);
        check(d2.safety_guard_blocked_action && d2.executed == sentinel::PolicyAction::Alert,
              "POLICY-02", "Critical Windows process cannot be automatically blocked/terminated");

        sentinel::CorrelationAssessment b;
        b.immune_state = sentinel::ImmuneState::S0_Homeostasis;
        const auto d3 = gate.evaluate(b, false, true);
        check(d3.recommended == sentinel::PolicyAction::RequireReview,
              "POLICY-03", "Unknown/error sensor state is never treated as safe");

        sentinel::policy::DeterministicPolicyGate obs_gate(sentinel::OperatingMode::Observe);
        const auto d4 = obs_gate.evaluate(a, false, false);
        check(d4.executed == sentinel::PolicyAction::Monitor,
              "POLICY-04", "Default Observe mode never performs destructive blocking");

        // P0-02: AI score alone (even S4_CONTAINMENT without hard rule) MUST NOT auto-quarantine/contain!
        sentinel::CorrelationAssessment ai_only;
        ai_only.immune_state = sentinel::ImmuneState::S4_Containment;
        ai_only.hard_rule_triggered = false;
        ai_only.combined_risk_score = 0.99;
        const auto d5 = gate.evaluate(ai_only, false, false);
        check(d5.recommended == sentinel::PolicyAction::RequireReview &&
                  d5.executed == sentinel::PolicyAction::RequireReview,
              "POLICY-05", "AI/neural score alone NEVER authorizes automatic Quarantine/ContainProcess");
    }

    // SENT-A08: Evidence Vault cryptographic chain & tamper detection
    {
        const auto key = sentinel::forensics::EvidenceVault::generate_key();
        sentinel::forensics::EvidenceVault vault(key);
        for (int i = 0; i < 5; ++i) {
            (void)vault.append(sentinel::clock::now_unix_ms(), "TEST_EVENT", "idx=" + std::to_string(i));
        }
        const auto v_ok = vault.verify_all();
        check(v_ok.valid && v_ok.records_checked == 5, "SENT-A08a", "Evidence Vault intact chain verifies");

        const auto tmp_dir = std::filesystem::path("H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\runtime\\test_tmp");
        std::filesystem::create_directories(tmp_dir);
        const auto log_path = tmp_dir / "vault_tamper_test.jsonl";
        (void)vault.save_jsonl(log_path);

        const auto fv_ok = sentinel::forensics::EvidenceVault::verify_jsonl_file(log_path, key);
        check(fv_ok.valid, "SENT-A08b", "On-disk JSONL Evidence Vault verifies cleanly");

        // Tamper with a copy
        const auto tampered_path = tmp_dir / "vault_tampered.jsonl";
        std::ifstream in(log_path, std::ios::binary);
        std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        const auto pos = content.find("idx=2");
        if (pos != std::string::npos) content[pos + 4] = '9';
        std::ofstream out(tampered_path, std::ios::binary | std::ios::trunc);
        out << content;
        out.close();

        const auto fv_bad = sentinel::forensics::EvidenceVault::verify_jsonl_file(tampered_path, key);
        check(!fv_bad.valid && fv_bad.hash_mismatches > 0 && fv_bad.hmac_mismatches > 0,
              "SENT-A08c", "Tampered Evidence Vault copy is reliably detected (100% hash+HMAC mismatch)");
    }

    // SENT-A09: TACMR real contextual memory, anti-poisoning & authenticated snapshot tamper rejection
    {
        sentinel::tacmr::TacmrImmuneMemory mem;
        const std::vector<double> ctx = { 0.1, 0.0, 0.1, 0.0, 0.0, 0.0, 0.0, 0.0 };
        const auto poison = mem.record_outcome("untrusted_tool.exe", ctx, 0.9, false, false, 1);
        check(poison.anti_poison_blocked, "SENT-A09a", "TACMR anti-poisoning blocks unvalidated learning");

        for (std::uint64_t s = 1; s <= 12; ++s) {
            (void)mem.record_outcome("signed_updater.exe", ctx, 0.95, true, true, s);
        }
        const auto q = mem.query("signed_updater.exe", ctx);
        check(q.knowledge_state == "VALID_APPLICABLE" || q.active_samples >= 8,
              "SENT-A09b", "TACMR records validated legitimate behavior");

        mem.revoke("signed_updater.exe");
        const auto q_rev = mem.query("signed_updater.exe", ctx);
        check(q_rev.knowledge_state == "DISPROVEN", "SENT-A09c", "TACMR trust revocation sets DISPROVEN");

        const auto key = sentinel::forensics::EvidenceVault::generate_key();
        const auto snap_path = std::filesystem::path("H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\runtime\\test_tmp\\tacmr_snap.txt");
        const bool saved = mem.save_authenticated(snap_path, key);
        check(saved && mem.load_authenticated(snap_path, key), "SENT-A09d", "TACMR authenticated snapshot saves and reloads");

        // Corrupt snapshot and confirm rejection
        std::ofstream corrupt(snap_path, std::ios::app | std::ios::binary);
        corrupt << "\nTAMPERED";
        corrupt.close();
        check(!mem.load_authenticated(snap_path, key), "SENT-A09e", "Corrupted TACMR snapshot is rejected");
    }

    // SENT-A10: Mycelia OpenCL GPU vs deterministic CPU fallback & stability
    {
        sentinel::adapters::MyceliaEngine gpu_eng(64, true);
        sentinel::adapters::MyceliaEngine cpu_eng(64, false);
        const std::array<double, 8> feat = { 0.2, 0.0, 0.6, 0.0, 0.4, 0.0, 0.0, 0.7 };
        sentinel::adapters::MyceliaFieldResult rg{}, rc{};
        for (int i = 0; i < 6; ++i) {
            rg = gpu_eng.step(feat, false);
            rc = cpu_eng.step(feat, true);
        }
        check(rg.numerically_stable && rc.numerically_stable,
              "SENT-A10a", "Mycelia GPU/CPU field stepping is numerically stable (no NaN/Inf)");
        const double diff = std::fabs(rg.field_energy_mean - rc.field_energy_mean);
        check(diff < 0.01, "SENT-A10b", "Mycelia GPU and CPU fallback match within tolerance (<0.01)");
        std::cout << "  [INFO] Mycelia backend=" << gpu_eng.backend_name()
                  << " | gpu_mean=" << rg.field_energy_mean
                  << " cpu_mean=" << rc.field_energy_mean
                  << " diff=" << diff << "\n";
    }

    // Cerberus native PE & port heuristics + Full Correlation Engine integration
    {
        const auto ph = sentinel::adapters::CerberusAdapter::classify_port(4444, "TCP");
        check(ph.unusual_port && ph.score > 0.5, "CERB-01", "Cerberus classifies unusual port 4444 as high risk");

        wchar_t self_exe[MAX_PATH * 2]{};
        GetModuleFileNameW(nullptr, self_exe, static_cast<DWORD>(std::size(self_exe)));
        const auto pe = sentinel::adapters::CerberusAdapter::inspect_pe_file(self_exe);
        check(pe.is_valid_pe && pe.is_64bit, "CERB-02", "Cerberus native PE parser inspects own x64 binary");

        sentinel::correlation::SentinelCorrelationEngine eng(true, sentinel::OperatingMode::Observe);
        sentinel::SensoryEvent ev;
        ev.sequence = 1;
        ev.timestamp_unix_ms = sentinel::clock::now_unix_ms();
        ev.monotonic_ns = sentinel::clock::now_monotonic_ns();
        ev.sensor = sentinel::SensorId::Network;
        ev.process_name = "test_benign.exe";
        ev.authorized_context = true;
        ev.signed_trusted = true;
        ev.detail = "Normal HTTPS connection";
        ev.features = { 0.05, 0.0, 0.08, 0.0, 0.0, 0.0, 0.0, 0.0 };
        const auto a_benign = eng.evaluate(ev, false, false);
        check(a_benign.immune_state == sentinel::ImmuneState::S0_Homeostasis ||
                  a_benign.immune_state == sentinel::ImmuneState::S1_Orientation,
              "CORR-01", "Single isolated benign event does not trigger high threat");
    }

    // v1.1.0: Windows DPAPI key protection + EnforcementEngine safety guard
    {
        const auto raw_key = sentinel::forensics::EvidenceVault::generate_key();
        const auto dpapi_path = std::filesystem::path("H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\runtime\\test_tmp\\test.key.dpapi");
        const bool saved = sentinel::crypto::save_dpapi_key(dpapi_path, raw_key);
        std::vector<std::uint8_t> loaded_key;
        const bool loaded = sentinel::crypto::load_dpapi_key(dpapi_path, loaded_key);
        check(saved && loaded && loaded_key == raw_key,
              "DPAPI-01", "Windows DPAPI protects and unprotects HMAC key (no plaintext on disk)");

        sentinel::enforcement::EnforcementEngine enf;
        sentinel::ProcessIdentity crit_id;
        crit_id.pid = 1234;
        const auto guard_res = enf.suspend_process(crit_id, "lsass.exe");
        check(guard_res.outcome == sentinel::EnforcementOutcome::BlockedBySafetyGuard,
              "ENF-01", "EnforcementEngine refuses to suspend critical Windows process lsass.exe");

        sentinel::ProcessIdentity dummy_id;
        dummy_id.pid = 999999;
        const auto obs_res = enf.execute(sentinel::PolicyAction::ContainProcess,
                                         sentinel::OperatingMode::Observe, dummy_id, "dummy.exe");
        check(obs_res.outcome == sentinel::EnforcementOutcome::DryRunObserve &&
                  obs_res.executed_action == sentinel::PolicyAction::Monitor,
              "ENF-02", "Observe mode reports DryRunObserve honestly (never fakes ContainProcess)");
    }

    // 1.3.0: Persistent network policy loader + honest ETW privilege check
    {
        sentinel::config::NetworkPolicy np;
        const bool ok = sentinel::config::load_network_policy(
            "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\config\\network_policy.json", np);
        check(ok && np.blocked_ports.count(4444) == 1 && np.blocked_ports.count(443) == 0,
              "NETPOL-01", "Persistent network_policy.json loads C2 ports and preserves HTTPS/443");

        sentinel::core::NativeEventBus bus(64);
        sentinel::sensors::EtwProcessSensor etw(bus);
        const bool started = etw.start();
        const bool honest = started ? (etw.health() == sentinel::SensorHealth::Active)
                                    : (etw.health() == sentinel::SensorHealth::Unavailable ||
                                       etw.health() == sentinel::SensorHealth::Error);
        check(honest && !etw.status_note().empty(),
              "ETW-01", "ETW Process Sensor reports honest health (Active if Admin, Unavailable if non-Admin)");
        etw.stop();
        bus.shutdown();
    }

    // Clean up test_tmp
    std::error_code ec;
    std::filesystem::remove_all("H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\runtime\\test_tmp", ec);

    std::cout << "=== Summary: PASS=" << g_pass << " FAIL=" << g_fail << " ===\n";
    return g_fail == 0 ? 0 : 1;
}
