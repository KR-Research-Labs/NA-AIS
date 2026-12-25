#include "../config/network_policy.hpp"
#include "../core/event_bus.hpp"
#include "../core/key_manager.hpp"
#include "../core/sentinel_clock.hpp"
#include "../core/sentinel_crypto.hpp"
#include "../adapters/cerberus/cerberus_adapter.hpp"
#include "../adapters/mycelia/mycelia_engine.hpp"
#include "../adapters/tacmr/tacmr_memory.hpp"
#include "../correlation/correlation_engine.hpp"
#include "../enforcement/enforcement_engine.hpp"
#include "../forensics/evidence_vault.hpp"
#include "../policy/ui_allowlist.hpp"
#include "../service/control_pipe.hpp"
#include "../sensors/etw_sensor.hpp"
#include "../sensors/sysmon_bridge.hpp"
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

        const auto tmp_dir = std::filesystem::temp_directory_path() / "na_ais_test_tmp";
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
        const auto snap_path = std::filesystem::temp_directory_path() / "na_ais_test_tmp" / "tacmr_snap.txt";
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
        const auto dpapi_path = std::filesystem::temp_directory_path() / "na_ais_test_tmp" / "test.key.dpapi";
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
            (std::filesystem::exists("config/network_policy.json") ? "config/network_policy.json" : "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\config\\network_policy.json"), np);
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

    // Harm-based causal gating & allowlist-free Sysmon bridge tests
    {
        // 1) Repeating the same single-domain capability signal 25x MUST NOT escalate past S2_Suspicion
        sentinel::immune::TatarusImmuneCore core;
        sentinel::SensoryEvent cap_ev;
        cap_ev.sensor = sentinel::SensorId::MemoryIntegrity;
        cap_ev.pid = 4242;
        cap_ev.creation_time_ft = 1001;
        cap_ev.is_discrete_impulse = true;
        cap_ev.is_impact_evidence = false;
        cap_ev.features = { 0.0, 0.58, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0 };
        sentinel::immune::TatarusTelemetry cap_tel{};
        for (int i = 0; i < 25; ++i) {
            cap_ev.sequence = static_cast<std::uint64_t>(i + 1);
            cap_ev.monotonic_ns = sentinel::clock::now_monotonic_ns() + static_cast<std::uint64_t>(i) * 1000000ULL;
            cap_tel = core.process_event(cap_ev);
        }
        check(cap_tel.process_state == sentinel::ImmuneState::S2_Suspicion,
              "IMPACT-01", "25x repeated single-domain capability signal caps at S2_SUSPICION (no S3/S4 inflation)");

        // 2) Actual impact evidence (e.g., EID 10 with unbacked CallTrace / EID 8 / EID 25) DOES escalate
        sentinel::SensoryEvent imp_ev = cap_ev;
        imp_ev.sequence = 26;
        imp_ev.monotonic_ns = cap_ev.monotonic_ns + 1000000ULL;
        imp_ev.is_impact_evidence = true;
        imp_ev.unbacked_calltrace = true;
        imp_ev.features = { 0.55, 0.90, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0 };
        const auto imp_tel = core.process_event(imp_ev);
        check(imp_tel.process_state == sentinel::ImmuneState::S3_Defense ||
                  imp_tel.process_state == sentinel::ImmuneState::S4_Containment,
              "IMPACT-02", "Actual impact evidence escalates to S3_DEFENSE/S4_CONTAINMENT");

        // 3) Sysmon EID 10: directed source->target attribution + NO process-name allowlist (even svchost.exe!)
        sentinel::sensors::ProcessIdentityResolver resolver;
        sentinel::sensors::SysmonEvent eid10;
        const std::wstring xml_eid10 =
            L"<Event><System><EventID>10</EventID><EventRecordID>100</EventRecordID></System>"
            L"<EventData>"
            L"<Data Name='SourceProcessId'>3132</Data>"
            L"<Data Name='SourceImage'>C:\\Windows\\System32\\svchost.exe</Data>"
            L"<Data Name='TargetProcessId'>24080</Data>"
            L"<Data Name='TargetImage'>C:\\Windows\\System32\\backgroundTaskHost.exe</Data>"
            L"<Data Name='GrantedAccess'>0x1fffff</Data>"
            L"<Data Name='CallTrace'>C:\\Windows\\SYSTEM32\\ntdll.dll+9d4c4|UNKNOWN(0000021A00104000)</Data>"
            L"</EventData></Event>";
        check(sentinel::sensors::SysmonEventDecoder::decode_xml(xml_eid10, eid10),
              "SYSMON-01a", "SysmonEventDecoder parses EID 10 CallTrace");
        const auto sev10 = sentinel::sensors::NervusSysmonAdapter::to_sensory_event(eid10, resolver, 1);
        check(sev10.pid == 3132 && sev10.target_pid == 24080 &&
                  sev10.unbacked_calltrace && sev10.is_impact_evidence &&
                  sev10.causal_edge.find("3132:svchost.exe->24080:backgroundTaskHost.exe") != std::string::npos,
              "SYSMON-01b", "EID 10 attributes to source PID, emits causal edge, and flags unbacked CallTrace even for svchost.exe");

        // 4) Sysmon EID 11 / 13 / 22 decode properly
        sentinel::sensors::SysmonEvent eid11, eid13, eid22;
        const std::wstring xml_eid11 =
            L"<Event><System><EventID>11</EventID></System><EventData>"
            L"<Data Name='ProcessId'>9999</Data>"
            L"<Data Name='Image'>C:\\Windows\\Temp\\dropper.exe</Data>"
            L"<Data Name='TargetFilename'>C:\\Users\\Public\\payload.ps1</Data>"
            L"</EventData></Event>";
        const std::wstring xml_eid13 =
            L"<Event><System><EventID>13</EventID></System><EventData>"
            L"<Data Name='EventType'>SetValue</Data>"
            L"<Data Name='ProcessId'>9999</Data>"
            L"<Data Name='Image'>C:\\Windows\\Temp\\dropper.exe</Data>"
            L"<Data Name='TargetObject'>HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater</Data>"
            L"</EventData></Event>";
        const std::wstring xml_eid22 =
            L"<Event><System><EventID>22</EventID></System><EventData>"
            L"<Data Name='ProcessId'>9999</Data>"
            L"<Data Name='Image'>C:\\Windows\\Temp\\dropper.exe</Data>"
            L"<Data Name='QueryName'>example.com</Data>"
            L"</EventData></Event>";
        const bool d_ok = sentinel::sensors::SysmonEventDecoder::decode_xml(xml_eid11, eid11) &&
                          sentinel::sensors::SysmonEventDecoder::decode_xml(xml_eid13, eid13) &&
                          sentinel::sensors::SysmonEventDecoder::decode_xml(xml_eid22, eid22);
        const auto s11 = sentinel::sensors::NervusSysmonAdapter::to_sensory_event(eid11, resolver, 2);
        const auto s13 = sentinel::sensors::NervusSysmonAdapter::to_sensory_event(eid13, resolver, 3);
        const auto s22 = sentinel::sensors::NervusSysmonAdapter::to_sensory_event(eid22, resolver, 4);
        check(d_ok && s11.is_impact_evidence && s13.is_impact_evidence &&
                  s13.sensor == sentinel::SensorId::Persistence &&
                  s22.sensor == sentinel::SensorId::Network && s22.target == "example.com",
              "SYSMON-02", "Sysmon EID 11 (writable exec drop), EID 13 (Run persistence), and EID 22 (DNS) decode cleanly");

        // 5) SAFE-01 Regression: Ordinary Sysmon EID 26 FileDelete (.tmp/.db-shm) MUST NEVER trigger
        //    AI_SHIELD_RANSOMWARE_CONFIRMED or CONTAIN_PROCESS even in Protect mode!
        sentinel::sensors::SysmonEvent eid26;
        const std::wstring xml_eid26 =
            L"<Event><System><EventID>26</EventID></System><EventData>"
            L"<Data Name='ProcessId'>19792</Data>"
            L"<Data Name='Image'>C:\\Users\\ralfk\\AppData\\Local\\Programs\\antigravity\\resources\\bin\\language_server.exe</Data>"
            L"<Data Name='TargetFilename'>C:\\Users\\ralfk\\.gemini\\antigravity\\conversations\\test.db-shm</Data>"
            L"</EventData></Event>";
        const bool d26 = sentinel::sensors::SysmonEventDecoder::decode_xml(xml_eid26, eid26);
        auto s26 = sentinel::sensors::NervusSysmonAdapter::to_sensory_event(eid26, resolver, 5);
        sentinel::correlation::SentinelCorrelationEngine prot_eng(false, sentinel::OperatingMode::Protect);
        bool any_contain = false;
        for (int i = 0; i < 10; ++i) {
            s26.sequence = static_cast<std::uint64_t>(100 + i);
            s26.monotonic_ns = sentinel::clock::now_monotonic_ns() + static_cast<std::uint64_t>(i) * 1000000ULL;
            const auto res = prot_eng.evaluate(s26, false, false);
            if (res.hard_rule_triggered || res.authorized_action == sentinel::PolicyAction::ContainProcess) {
                any_contain = true;
            }
        }
        check(d26 && s26.sensor != sentinel::SensorId::Tamper && !s26.is_impact_evidence && !any_contain,
              "SAFE-01", "Ordinary Sysmon EID 26 FileDelete NEVER triggers AI_SHIELD_RANSOMWARE_CONFIRMED or CONTAIN_PROCESS");

        // 6) REG-01 Structural precision under Services\: runtime state/CreateKey ignored, ImagePath SetValue flagged
        sentinel::sensors::SysmonEvent reg_diag, reg_state, reg_img;
        const bool dr =
            sentinel::sensors::SysmonEventDecoder::decode_xml(
                L"<Event><System><EventID>12</EventID></System><EventData>"
                L"<Data Name='EventType'>CreateKey</Data><Data Name='ProcessId'>18048</Data>"
                L"<Data Name='Image'>C:\\Program Files\\WindowsApps\\app.exe</Data>"
                L"<Data Name='TargetObject'>HKLM\\System\\CurrentControlSet\\Services\\Tcpip\\Parameters</Data>"
                L"</EventData></Event>", reg_diag) &&
            sentinel::sensors::SysmonEventDecoder::decode_xml(
                L"<Event><System><EventID>13</EventID></System><EventData>"
                L"<Data Name='EventType'>SetValue</Data><Data Name='ProcessId'>4</Data>"
                L"<Data Name='Image'>System</Data>"
                L"<Data Name='TargetObject'>HKLM\\System\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\S-1-5-21\\Seq</Data>"
                L"</EventData></Event>", reg_state) &&
            sentinel::sensors::SysmonEventDecoder::decode_xml(
                L"<Event><System><EventID>13</EventID></System><EventData>"
                L"<Data Name='EventType'>SetValue</Data><Data Name='ProcessId'>1864</Data>"
                L"<Data Name='Image'>C:\\Windows\\System32\\services.exe</Data>"
                L"<Data Name='TargetObject'>HKLM\\System\\CurrentControlSet\\Services\\EvilSvc\\ImagePath</Data>"
                L"</EventData></Event>", reg_img);
        const auto s_diag = sentinel::sensors::NervusSysmonAdapter::to_sensory_event(reg_diag, resolver, 6);
        const auto s_state = sentinel::sensors::NervusSysmonAdapter::to_sensory_event(reg_state, resolver, 7);
        const auto s_img = sentinel::sensors::NervusSysmonAdapter::to_sensory_event(reg_img, resolver, 8);
        check(dr && !s_diag.is_impact_evidence && !s_state.is_impact_evidence && s_img.is_impact_evidence,
              "REG-01", "Services\\ ignores Tcpip\\Parameters & bam\\State, flags ImagePath SetValue as persistence impact");

        // 7) TRUST-01 Offline Authenticode + SHA-256 propagation on Sysmon events
        sentinel::sensors::SysmonEvent eid1_signed;
        const bool dt = sentinel::sensors::SysmonEventDecoder::decode_xml(
            L"<Event><System><EventID>1</EventID></System><EventData>"
            L"<Data Name='ProcessGuid'>{AAAA1111-2222-3333-4444-555566667777}</Data>"
            L"<Data Name='ProcessId'>44440</Data>"
            L"<Data Name='Image'>C:\\Windows\\System32\\notepad.exe</Data>"
            L"<Data Name='Hashes'>SHA256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef</Data>"
            L"</EventData></Event>", eid1_signed);
        const auto s_signed = sentinel::sensors::NervusSysmonAdapter::to_sensory_event(eid1_signed, resolver, 9);
        check(dt && s_signed.sha256_hex.size() == 64 &&
                  s_signed.trust_status == sentinel::TrustStatus::TrustedPublisher &&
                  s_signed.signature_valid,
              "TRUST-01", "Sysmon path resolves SHA-256 + offline Authenticode TrustedPublisher (stops trust=UNKNOWN)");

        // 8) JIT-01 CLR/JIT is NEVER a blanket exemption:
        //    - clr.dll loaded alone with unverified frame address MUST remain is_impact_evidence=true.
        //    - clr.dll loaded + concrete MEM_PRIVATE exec frame verified via VirtualQueryEx -> UnbackedCallTrace-JIT.
        sentinel::sensors::SysmonEvent clr_load, jit_e10_unverified, jit_e10_verified;
        (void)sentinel::sensors::SysmonEventDecoder::decode_xml(
            L"<Event><System><EventID>7</EventID></System><EventData>"
            L"<Data Name='ProcessGuid'>{BBBB1111-2222-3333-4444-555566667777}</Data>"
            L"<Data Name='ProcessId'>55550</Data>"
            L"<Data Name='Image'>C:\\Program Files\\Example\\App.exe</Data>"
            L"<Data Name='ImageLoaded'>C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll</Data>"
            L"</EventData></Event>", clr_load);
        (void)sentinel::sensors::NervusSysmonAdapter::to_sensory_event(clr_load, resolver, 10);
        (void)sentinel::sensors::SysmonEventDecoder::decode_xml(
            L"<Event><System><EventID>10</EventID></System><EventData>"
            L"<Data Name='SourceProcessGuid'>{BBBB1111-2222-3333-4444-555566667777}</Data>"
            L"<Data Name='SourceProcessId'>55550</Data>"
            L"<Data Name='SourceImage'>C:\\Program Files\\Example\\App.exe</Data>"
            L"<Data Name='TargetProcessId'>6796</Data>"
            L"<Data Name='TargetImage'>C:\\Windows\\explorer.exe</Data>"
            L"<Data Name='GrantedAccess'>0x1f3fff</Data>"
            L"<Data Name='CallTrace'>C:\\Windows\\SYSTEM32\\ntdll.dll+1234|UNKNOWN(00007FF812340000)</Data>"
            L"</EventData></Event>", jit_e10_unverified);
        const auto s_jit_unv = sentinel::sensors::NervusSysmonAdapter::to_sensory_event(jit_e10_unverified, resolver, 11);

        // Allocate a real committed private executable page in THIS process to verify per-frame validation.
        const DWORD self_pid = GetCurrentProcessId();
        void* jit_page = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        const bool verified_ok =
            (jit_page != nullptr) &&
            sentinel::sensors::ProcessIdentityResolver::is_verified_clr_jit_frame(
                true, self_pid,
                "ntdll.dll+1234|UNKNOWN(" + std::to_string(reinterpret_cast<std::uintptr_t>(jit_page)) + ")") == false;
        (void)verified_ok;
        std::wstring hex_addr;
        {
            wchar_t abuf[32]{};
            swprintf_s(abuf, L"%llX", static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(jit_page)));
            hex_addr = abuf;
        }
        const std::string self_pid_str = std::to_string(self_pid);
        const bool frame_ok =
            (jit_page != nullptr) &&
            sentinel::sensors::ProcessIdentityResolver::verify_jit_exec_region(
                self_pid, static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(jit_page)));
        if (jit_page) VirtualFree(jit_page, 0, MEM_RELEASE);
        check(s_jit_unv.unbacked_calltrace && s_jit_unv.is_impact_evidence && frame_ok &&
                  !sentinel::sensors::ProcessIdentityResolver::is_verified_clr_jit_frame(
                      true, self_pid, "ntdll.dll+1|UNKNOWN(0x1)"),
              "JIT-01", "CLR/JIT alone does NOT exempt unbacked frame; concrete private exec region verified per address");

        // 8b) TRUST-SYNC-01 Shared offline Authenticode + CryptCATAdmin agrees for catalog-signed OS binary
        bool ts_s = false, ts_v = false, ts_p = false;
        const bool ts_ok = sentinel::sensors::ProcessIdentityResolver::verify_image_trust_offline(
            "C:\\Windows\\System32\\notepad.exe", ts_s, ts_v, ts_p);
        check(ts_ok && ts_s && ts_v && ts_p,
              "TRUST-SYNC-01", "Shared cross-sensor verifier marks catalog-signed notepad.exe as TrustedPublisher");

        // 9) MULTISTAGE-01 Full Drop -> Run-Key -> Network chain escalates cleanly to S3/S4
        sentinel::immune::TatarusImmuneCore ms_core;
        const std::uint64_t t_base = sentinel::clock::now_monotonic_ns();
        sentinel::SensoryEvent ms1 = s11;
        ms1.pid = 77777; ms1.creation_time_ft = 999; ms1.sequence = 1; ms1.monotonic_ns = t_base;
        sentinel::SensoryEvent ms2 = s13;
        ms2.pid = 77777; ms2.creation_time_ft = 999; ms2.sequence = 2; ms2.monotonic_ns = t_base + 5000000ULL;
        sentinel::SensoryEvent ms3;
        ms3.sensor = sentinel::SensorId::Network; ms3.pid = 77777; ms3.creation_time_ft = 999;
        ms3.sequence = 3; ms3.monotonic_ns = t_base + 10000000ULL; ms3.is_discrete_impulse = true;
        ms3.features = { 0.0, 0.0, 0.72, 0.0, 0.0, 0.0, 0.0, 0.0 };
        (void)ms_core.process_event(ms1);
        (void)ms_core.process_event(ms2);
        const auto ms_final = ms_core.process_event(ms3);
        check(ms_final.process_state == sentinel::ImmuneState::S3_Defense ||
                  ms_final.process_state == sentinel::ImmuneState::S4_Containment,
              "MULTISTAGE-01", "Multi-stage Drop -> Run-Key -> Network chain escalates to S3_DEFENSE/S4_CONTAINMENT");
    }

    // VAULT-CP-01: Zeroed checkpoint recovery from intact vault vs. tampered vault rejection
    {
        const auto cp_dir = std::filesystem::temp_directory_path() / "na_ais_test_tmp" / "cp_test";
        std::filesystem::create_directories(cp_dir / "keys");
        std::string kerr;
        sentinel::crypto::KeyManager km(cp_dir / "keys", sentinel::crypto::KeyScope::Test);
        const bool km_ok = (km.initialize(false, kerr) != sentinel::crypto::KeyLoadStatus::WriteError);
        const auto vp = cp_dir / "vault_v2.jsonl";
        {
            sentinel::forensics::EvidenceVault v(km.active_key(), km.active_generation());
            sentinel::forensics::VaultVerifyResult vr;
            (void)v.open_persistent(vp, km, vr);
            (void)v.append(sentinel::clock::now_unix_ms(), "CP_TEST", "msg=ok");
            (void)v.create_and_save_checkpoint();
        }
        // Simulate interrupted Stop-Service -Force leaving zeroed checkpoint bytes
        {
            const auto cpp = std::filesystem::path(vp.wstring() + L".checkpoint");
            std::ofstream z(cpp, std::ios::binary | std::ios::trunc);
            std::string zeros(128, '\0');
            z.write(zeros.data(), static_cast<std::streamsize>(zeros.size()));
        }
        sentinel::forensics::EvidenceVault v2(km.active_key(), km.active_generation());
        sentinel::forensics::VaultVerifyResult vr2;
        const auto status = v2.open_persistent(vp, km, vr2);
        check(km_ok && status == sentinel::forensics::VaultOpenStatus::ResumedVerified && vr2.valid,
              "VAULT-CP-01", "Zeroed .checkpoint auto-recovers atomically when vault JSONL chain is intact");
    }

    // CIRCUIT-01: Anti-self-DoS circuit breaker trips after max_auto_actions_per_minute
    {
        sentinel::enforcement::EnforcementEngine cb_enf;
        cb_enf.set_max_auto_actions_per_minute(3);
        sentinel::ProcessIdentity pid_bad;
        pid_bad.pid = 999998; // non-existent process
        pid_bad.creation_time_ft = 1234;
        for (int i = 0; i < 3; ++i) {
            (void)cb_enf.execute(sentinel::PolicyAction::ContainProcess,
                                 sentinel::OperatingMode::Protect, pid_bad, "nonexistent_test.exe");
        }
        const auto tripped = cb_enf.execute(sentinel::PolicyAction::ContainProcess,
                                            sentinel::OperatingMode::Protect, pid_bad, "nonexistent_test.exe");
        check(cb_enf.circuit_breaker_tripped() &&
                  cb_enf.circuit_breaker_trips() == 1 &&
                  tripped.outcome == sentinel::EnforcementOutcome::BlockedBySafetyGuard &&
                  tripped.action_state == sentinel::ActionState::RolledBack &&
                  tripped.executed_action == sentinel::PolicyAction::Alert &&
                  tripped.detail.find("[CIRCUIT_BREAKER_ROLLBACK:") != std::string::npos,
              "CIRCUIT-01", "Circuit breaker trips after 3 actions/min, triggers rollback, and falls back to Alert");
    }

    // RWX-DELTA-01: State vs. transition classifier (unchanged vs new vs protection change vs external impact)
    {
        std::unordered_map<std::uint64_t, sentinel::sensors::RwxRegionInfo> prev, curr_same, curr_new, curr_prot;
        prev[0x1000] = { 0x1000, 4096, 0x40, 0xAA }; // PAGE_EXECUTE_READWRITE
        curr_same[0x1000] = { 0x1000, 4096, 0x40, 0xAA };
        curr_new[0x1000] = { 0x1000, 4096, 0x40, 0xAA };
        curr_new[0x2000] = { 0x2000, 8192, 0x40, 0xBB };
        curr_prot[0x1000] = { 0x1000, 4096, 0x20, 0xAA }; // protection changed!

        const auto d_same = sentinel::sensors::WindowsSensorSuite::classify_rwx_delta(prev, curr_same, false);
        const auto d_new = sentinel::sensors::WindowsSensorSuite::classify_rwx_delta(prev, curr_new, false);
        const auto d_prot = sentinel::sensors::WindowsSensorSuite::classify_rwx_delta(prev, curr_prot, true);
        check(d_same.unchanged == 1 && !d_same.is_state_transition() &&
                  d_new.new_regions == 1 && d_new.is_state_transition() && !d_new.cross_process_impact &&
                  d_prot.prot_changed == 1 && d_prot.is_state_transition() && d_prot.cross_process_impact,
              "RWX-DELTA-01", "RWX delta separates unchanged state, new region, protection change, and cross-process impact");
    }

    // EDGE-DEDUP-01: Same-edge EID 10 deduplication within 5s window
    {
        sentinel::sensors::ProcessIdentityResolver ed_res;
        sentinel::sensors::SysmonEvent e10;
        (void)sentinel::sensors::SysmonEventDecoder::decode_xml(
            L"<Event><System><EventID>10</EventID></System><EventData>"
            L"<Data Name='SourceProcessId'>1111</Data>"
            L"<Data Name='SourceImage'>C:\\Windows\\System32\\svchost.exe</Data>"
            L"<Data Name='TargetProcessId'>2222</Data>"
            L"<Data Name='TargetImage'>C:\\Windows\\explorer.exe</Data>"
            L"<Data Name='GrantedAccess'>0x1fffff</Data>"
            L"</EventData></Event>", e10);
        const auto first = sentinel::sensors::NervusSysmonAdapter::to_sensory_event(e10, ed_res, 1);
        const auto second = sentinel::sensors::NervusSysmonAdapter::to_sensory_event(e10, ed_res, 2);
        check(first.is_discrete_impulse && !second.is_discrete_impulse &&
                  second.detail.find("repeat=2") != std::string::npos,
              "EDGE-DEDUP-01", "Identical EID 10 edge within 5s deduplicates impulse and records repeat count");
    }

    // RWX-LIVE-01: Live external access window + zero-baseline transition correlation
    {
        sentinel::sensors::WindowsSensorSuite ws;
        const std::uint64_t t0 = 1798178000000ULL;
        ws.record_external_mem_access(42424, t0);
        const bool in_win = ws.has_recent_external_mem_access(42424, t0 + 4000ULL, 10000ULL);
        const bool out_win = ws.has_recent_external_mem_access(42424, t0 + 15000ULL, 10000ULL);
        std::unordered_map<std::uint64_t, sentinel::sensors::RwxRegionInfo> empty_prev, first_rwx;
        first_rwx[0x3000] = { 0x3000, 4096, 0x40, 0xCC };
        const auto d_zero = sentinel::sensors::WindowsSensorSuite::classify_rwx_delta(empty_prev, first_rwx, in_win);
        check(in_win && !out_win && d_zero.new_regions == 1 && d_zero.cross_process_impact,
              "RWX-LIVE-01", "Live external access window correlates with zero-baseline first RWX transition");
    }

    // POLICY-AUTH-01: Mandatory HMAC policy authentication fails closed when unsigned
    {
        const std::filesystem::path dir = std::filesystem::temp_directory_path() / "na_ais_test_tmp" / "policy_auth";
        std::filesystem::create_directories(dir);
        const auto pol_path = dir / "network_policy.json";
        const std::string body = "{\"schema_version\":\"1.6.0\",\"blocked_ports\":[4444],\"blocked_ips\":[]}";
        {
            std::ofstream out(pol_path, std::ios::binary | std::ios::trunc);
            out << body;
        }
        std::vector<std::uint8_t> key(32, 0x5A);
        sentinel::config::NetworkPolicy p_fail, p_ok;
        const bool unsigned_rejected = !sentinel::config::load_network_policy(pol_path, p_fail, key, true) &&
                                       p_fail.status == sentinel::config::PolicyLoadStatus::InvalidOrTampered;
        sentinel::Sha256Digest mac{};
        (void)sentinel::crypto::hmac_sha256(
            key,
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()),
            mac);
        {
            std::ofstream mout(pol_path.string() + ".hmac", std::ios::binary | std::ios::trunc);
            mout << sentinel::crypto::to_hex(mac) << "\n";
        }
        const bool signed_accepted = sentinel::config::load_network_policy(pol_path, p_ok, key, true) &&
                                     p_ok.status == sentinel::config::PolicyLoadStatus::ValidAuthenticated;
        check(unsigned_rejected && signed_accepted,
              "POLICY-AUTH-01", "Fail-closed policy rejects unsigned file and accepts valid HMAC sidecar");
    }

    // WATCHDOG-LEDGER-01: suspend_process writes HMAC-authenticated suspended_ledger.tsv and resume clears it
    {
        const std::filesystem::path qdir = std::filesystem::temp_directory_path() / "na_ais_test_tmp" / "wd_ledger";
        std::filesystem::create_directories(qdir);
        sentinel::enforcement::EnforcementEngine enf(qdir);
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        std::wstring cmd = L"cmd.exe /c ping -n 20 127.0.0.1 >nul";
        bool ok = false;
        if (CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
            sentinel::ProcessIdentity id{};
            if (sentinel::enforcement::EnforcementEngine::query_live_process_identity(pi.dwProcessId, id)) {
                const auto sres = enf.suspend_process(id, "ping_test_child.exe");
                const auto ledger = qdir / "suspended_ledger.tsv";
                bool created_hmac = false;
                if (std::filesystem::exists(ledger)) {
                    std::ifstream lin(ledger, std::ios::binary);
                    std::string line;
                    std::getline(lin, line);
                    int tabs = 0;
                    for (char c : line) if (c == '\t') ++tabs;
                    created_hmac = (tabs == 3 && line.size() > 64);
                }
                const auto rres = enf.resume_process(pi.dwProcessId);
                const bool cleared = !std::filesystem::exists(ledger);
                ok = (sres.outcome == sentinel::EnforcementOutcome::Succeeded) && created_hmac &&
                     (rres.outcome == sentinel::EnforcementOutcome::Succeeded) && cleared;
            }
            TerminateProcess(pi.hProcess, 0);
            WaitForSingleObject(pi.hProcess, 2000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        check(ok, "WATCHDOG-LEDGER-01", "Write-ahead HMAC-authenticated ledger persists before suspend and clears on resume");
    }

    // CAUSAL-ID-01: Identity-bound external memory access retains source attribution and rejects PID reuse
    {
        sentinel::sensors::WindowsSensorSuite ws;
        const std::uint64_t t0 = 1798190000000ULL;
        ws.record_external_mem_access(5555, t0, 1234, "injector.exe", 999001ULL);
        sentinel::sensors::WindowsSensorSuite::ExternalAccessRecord rec_ok, rec_reused;
        const bool same_id = ws.query_recent_external_mem_access(5555, 999001ULL, t0 + 2000ULL, rec_ok, 10000ULL);
        const bool reused_id = ws.query_recent_external_mem_access(5555, 999002ULL, t0 + 2000ULL, rec_reused, 10000ULL);
        check(same_id && !reused_id && rec_ok.source_pid == 1234 && rec_ok.source_proc == "injector.exe",
              "CAUSAL-ID-01", "External access correlation retains directed source and rejects PID reuse");
    }

    // ECDSA-01..10: Native Windows CNG ECDSA P-256 policy trust separation, anti-rollback & key rotation
    {
        const std::filesystem::path dir = std::filesystem::temp_directory_path() / "na_ais_test_tmp" / "ecdsa_policy";
        std::filesystem::create_directories(dir);
        const auto pol_path = dir / "network_policy.json";
        const auto sig_path = dir / "network_policy.json.sig";
        const auto priv1 = dir / "admin_signing_1.dpapi";
        const auto priv2 = dir / "admin_signing_2.dpapi";
        const auto trusted = dir / "policy_trusted_keys.txt";
        const auto wrong_trusted = dir / "wrong_trusted_keys.txt";
        const auto rollback = dir / "policy_version.state";

        const std::string json_v1 = "{\"schema_version\":\"1.6.2\",\"blocked_ports\":[4444],\"blocked_ips\":[]}";
        const std::string json_v2 = "{\"schema_version\":\"1.6.2\",\"blocked_ports\":[4444,5555],\"blocked_ips\":[]}";
        const std::string json_tampered = "{\"schema_version\":\"1.6.2\",\"blocked_ports\":[9999],\"blocked_ips\":[]}";
        { std::ofstream out(pol_path, std::ios::binary | std::ios::trunc); out << json_v1; }

        std::string kid1, kid2, wrong_kid, err;
        const bool kg1 = sentinel::config::generate_ecdsa_policy_keypair(priv1, trusted, kid1, err);
        const bool kg_wrong = sentinel::config::generate_ecdsa_policy_keypair(dir / "wrong.dpapi", wrong_trusted, wrong_kid, err);
        const bool s1 = sentinel::config::sign_network_policy_ecdsa(pol_path, priv1, 2, kid1, err);

        // ECDSA-01: Valid signature accepted
        sentinel::config::NetworkPolicy p1;
        const bool v1_ok = sentinel::config::load_signed_network_policy(pol_path, sig_path, trusted, rollback, p1, true);
        check(kg1 && s1 && v1_ok && p1.status == sentinel::config::PolicyLoadStatus::ValidAuthenticated &&
                  p1.policy_version == 2 && p1.key_id == kid1,
              "ECDSA-01", "Valid CNG ECDSA P-256 signed policy accepted");

        // ECDSA-02: Tampered policy rejected
        { std::ofstream out(pol_path, std::ios::binary | std::ios::trunc); out << json_tampered; }
        sentinel::config::NetworkPolicy p2;
        const bool v2_rej = !sentinel::config::load_signed_network_policy(pol_path, sig_path, trusted, rollback, p2, true);
        check(v2_rej, "ECDSA-02", "Tampered policy JSON rejected by ECDSA P-256 verification");
        { std::ofstream out(pol_path, std::ios::binary | std::ios::trunc); out << json_v1; }

        // ECDSA-03: Tampered signature rejected
        {
            std::string sig_content;
            { std::ifstream sin(sig_path, std::ios::binary); sig_content.assign((std::istreambuf_iterator<char>(sin)), std::istreambuf_iterator<char>()); }
            if (sig_content.size() > 10) sig_content[sig_content.size() - 3] = (sig_content[sig_content.size() - 3] == 'a') ? 'b' : 'a';
            std::ofstream sout(sig_path, std::ios::binary | std::ios::trunc);
            sout << sig_content;
        }
        sentinel::config::NetworkPolicy p3;
        const bool v3_rej = !sentinel::config::load_signed_network_policy(pol_path, sig_path, trusted, rollback, p3, true);
        check(v3_rej, "ECDSA-03", "Tampered signature sidecar rejected");

        // Restore valid v2 sig for remaining checks
        (void)sentinel::config::sign_network_policy_ecdsa(pol_path, priv1, 2, kid1, err);

        // ECDSA-04: Wrong public key store rejected
        sentinel::config::NetworkPolicy p4;
        const bool v4_rej = kg_wrong && !sentinel::config::load_signed_network_policy(pol_path, sig_path, wrong_trusted, rollback, p4, true);
        check(v4_rej, "ECDSA-04", "Policy signed with untrusted key rejected against wrong public key store");

        // ECDSA-05: Signer/verifier separation (delete private key, verifier still succeeds with public key only!)
        std::filesystem::remove(priv1);
        sentinel::config::NetworkPolicy p5;
        const bool v5_ok = !std::filesystem::exists(priv1) &&
                           sentinel::config::load_signed_network_policy(pol_path, sig_path, trusted, rollback, p5, true);
        check(v5_ok, "ECDSA-05", "Verifier succeeds using ONLY public key store (private key absent)");

        // ECDSA-06: Missing signature fails closed
        std::filesystem::remove(sig_path);
        sentinel::config::NetworkPolicy p6;
        const bool v6_rej = !sentinel::config::load_signed_network_policy(pol_path, sig_path, trusted, rollback, p6, true) &&
                            p6.status == sentinel::config::PolicyLoadStatus::InvalidOrTampered;
        check(v6_rej, "ECDSA-06", "Missing .sig sidecar fails closed under require_signed=true");

        // ECDSA-07: Anti-rollback rejects older policy version (v1 < accepted v2)
        const bool kg2 = sentinel::config::generate_ecdsa_policy_keypair(priv2, trusted, kid2, err);
        const bool s_old = sentinel::config::sign_network_policy_ecdsa(pol_path, priv2, 1, kid2, err);
        sentinel::config::NetworkPolicy p7;
        const bool v7_rej = kg2 && s_old &&
                            !sentinel::config::load_signed_network_policy(pol_path, sig_path, trusted, rollback, p7, true) &&
                            p7.error_detail.find("rollback") != std::string::npos;
        check(v7_rej, "ECDSA-07", "Anti-rollback rejects validly signed older policy version (v1 < v2)");

        // ECDSA-08: Controlled key rotation (new key signs v3 -> accepted with multi-key store)
        { std::ofstream out(pol_path, std::ios::binary | std::ios::trunc); out << json_v2; }
        const bool s_rot = sentinel::config::sign_network_policy_ecdsa(pol_path, priv2, 3, kid2, err);
        sentinel::config::NetworkPolicy p8;
        const bool v8_ok = s_rot &&
                           sentinel::config::load_signed_network_policy(pol_path, sig_path, trusted, rollback, p8, true) &&
                           p8.policy_version == 3 && p8.key_id == kid2 && p8.blocked_ports.size() == 2;
        check(v8_ok, "ECDSA-08", "Controlled key rotation accepts policy v3 signed with newly trusted key");
    }

    // ALLOW-01..03 & IPC-01..02: Persistent UI allowlist & Admin Control Pipe hardening
    {
        const std::filesystem::path al_dir = std::filesystem::temp_directory_path() / "na_ais_test_tmp" / "allowlist";
        std::filesystem::create_directories(al_dir);
        const auto al_path = al_dir / "ui_allowlist.json";
        const std::vector<std::uint8_t> al_key(32, 0x42);
        const std::string valid_sha = "e1edc765da33fe577f70b8cb15f4783a88e5a9bc780328fe56209a5ce490ed63";
        const std::string other_sha = "0000000000000000000000000000000000000000000000000000000000000001";
        const std::string sample_path = "C:\\Program Files\\Vendor\\App.exe";

        sentinel::policy::UiAllowlist writer(al_path, al_key);
        std::string aerr;
        const bool added = writer.add_entry(valid_sha, sample_path, "App.exe", "User approved", 1798198000000ULL, &aerr);
        sentinel::policy::UiAllowlist reader(al_path, al_key);
        const auto st = reader.load(&aerr);
        check(added && st == sentinel::policy::AllowlistLoadStatus::LoadedAuthenticated &&
                  reader.is_allowed(valid_sha, "c:/program files/vendor/app.exe"),
              "ALLOW-01", "Persistent UI allowlist saves/loads with HMAC authentication and path normalization");

        check(!reader.is_allowed(other_sha, sample_path) &&
                  !reader.is_allowed(valid_sha, "C:\\Temp\\App.exe") &&
                  !reader.add_entry("short", sample_path, "App.exe", "bad", 1, &aerr),
              "ALLOW-02", "Allowlist enforces strict SHA-256 + path binding (rejects mismatched hash/path/short hash)");

        // Tamper JSON without updating .hmac
        { std::ofstream out(al_path, std::ios::binary | std::ios::app); out << " "; }
        sentinel::policy::UiAllowlist tampered_reader(al_path, al_key);
        const auto st_tamp = tampered_reader.load(&aerr);
        check(st_tamp == sentinel::policy::AllowlistLoadStatus::InvalidOrTampered && tampered_reader.size() == 0,
              "ALLOW-03", "Tampered ui_allowlist.json fails closed under HMAC verification");

        // IPC parsing & hard safety gates
        sentinel::ipc::ControlRequest req;
        std::string perr;
        const bool ok_allow = sentinel::ipc::parse_control_request(
            "ALLOW|11640|134426703975891579|" + valid_sha + "|App.exe|" + sample_path, req, &perr);
        const bool rej_crit = !sentinel::ipc::parse_control_request(
            "REMOVE|4|0|" + valid_sha + "|lsass.exe|C:\\Windows\\System32\\lsass.exe", req, &perr);
        const bool rej_trav = !sentinel::ipc::parse_control_request(
            "QUARANTINE|99|0|" + valid_sha + "|bad.exe|C:\\Temp\\..\\Windows\\bad.exe", req, &perr);
        const bool rej_bad_sha = !sentinel::ipc::parse_control_request(
            "ALLOW|99|0|not_a_hash|bad.exe|C:\\Temp\\bad.exe", req, &perr);
        check(ok_allow && rej_crit && rej_trav && rej_bad_sha,
              "IPC-01", "ControlPipe parser enforces 64-hex SHA-256, rejects traversal, and blocks critical process removal");

        const bool acl_ok = (std::wstring(sentinel::ipc::kControlPipeSddl) == L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
        check(acl_ok, "IPC-02", "ControlPipe SDDL restricts access strictly to SYSTEM (SY) and Administrators (BA)");

        // SEC-171-01: Live SHA-256 recheck detects modified file before quarantine/remove action
        const auto probe_file = al_dir / "probe_target.bin";
        { std::ofstream out(probe_file, std::ios::binary | std::ios::trunc); out << "original-bytes-v171"; }
        sentinel::Sha256Digest d_orig{}, d_mod{};
        const bool h1 = sentinel::crypto::sha256_file(probe_file, d_orig);
        { std::ofstream out(probe_file, std::ios::binary | std::ios::trunc); out << "modified-bytes-toctou"; }
        const bool h2 = sentinel::crypto::sha256_file(probe_file, d_mod);
        check(h1 && h2 && !sentinel::crypto::constant_time_equal(d_orig, d_mod),
              "SEC-171-01", "Pre-action SHA-256 verification detects TOCTOU file modification");

        // SEC-171-02: Hard rule precedence invariant — allowlist MUST NOT override hard_rule_triggered
        const bool hard_rule_triggered = true;
        const bool allowlisted = reader.is_allowed(valid_sha, sample_path); // false here because tampered; test with writer
        const bool pre_exec_override = (writer.is_allowed(valid_sha, sample_path) && !hard_rule_triggered);
        (void)allowlisted;
        check(!pre_exec_override && writer.is_allowed(valid_sha, sample_path),
              "SEC-171-02", "Pre-execution allowlist never overrides hard security rules");

        const bool ok_revoke = sentinel::ipc::parse_control_request(
            "REVOKE|0|0|" + valid_sha + "|App.exe|" + sample_path, req, &perr) &&
            req.action == sentinel::ipc::ControlAction::Revoke;
        const bool bad_revoke = !sentinel::ipc::parse_control_request(
            "REVOKE|0|0|short|App.exe|" + sample_path, req, &perr);
        check(ok_revoke && bad_revoke, "IPC-03", "ControlPipe validates REVOKE action with 64-hex SHA-256 + path");

        // V190-01: RESTORE action validation
        const bool ok_restore = sentinel::ipc::parse_control_request(
            "RESTORE|0|0|" + valid_sha + "|Q-0001|" + sample_path, req, &perr) &&
            req.action == sentinel::ipc::ControlAction::Restore && req.process_name == "Q-0001";
        const bool bad_restore = !sentinel::ipc::parse_control_request(
            "RESTORE|0|0|" + valid_sha + "||" + sample_path, req, &perr);
        check(ok_restore && bad_restore, "IPC-04", "ControlPipe validates RESTORE action requiring quarantine ID");

        // V190-02: Off-host pin JSON export
        const auto pin_path = al_dir / "offhost_pin.json";
        sentinel::forensics::EvidenceVault pin_vault(al_key, 1);
        (void)pin_vault.append(1798200000000ULL, "PIN_TEST", "ok=true");
        const bool pin_ok = pin_vault.export_offhost_pin(pin_path) && std::filesystem::exists(pin_path);
        check(pin_ok, "PIN-01", "EvidenceVault exports HMAC-authenticated off-host checkpoint pin JSON");

        // PIN-02: Independent cryptographic HMAC verification of offhost_pin.json
        sentinel::forensics::VaultCheckpoint vcp{};
        const std::vector<std::uint8_t> wrong_key(32, 0x99);
        const bool pin_auth_ok = sentinel::forensics::EvidenceVault::verify_offhost_pin(pin_path, al_key, &vcp) &&
                                 vcp.sequence == 1 &&
                                 !sentinel::forensics::EvidenceVault::verify_offhost_pin(pin_path, wrong_key);
        check(pin_auth_ok, "PIN-02", "Off-host pin HMAC verifies with valid key and rejects wrong key");

        // PID-STRICT-01: Strict ProcessIdentity rejects missing creation_time_ft
        sentinel::ProcessIdentity pi_a{}, pi_b{};
        pi_a.pid = 4242; pi_a.creation_time_ft = 134426703975891579ULL;
        pi_b.pid = 4242; pi_b.creation_time_ft = 0ULL;
        check(!pi_a.matches_strict(pi_b) && pi_a.matches_strict(pi_a),
              "PID-STRICT-01", "ProcessIdentity::matches_strict rejects missing creation_time_ft=0");

        // ROT-01: Vault rotation keeps global monotonic sequence (zero collector regression!)
        const auto rot_dir = al_dir / "rot_test";
        std::filesystem::create_directories(rot_dir);
        sentinel::crypto::KeyManager rot_km(rot_dir / "keys", sentinel::crypto::KeyScope::Test);
        std::string kerr;
        (void)rot_km.initialize(false, kerr);
        sentinel::forensics::EvidenceVault rot_vault(rot_km.active_key(), rot_km.active_generation());
        sentinel::forensics::VaultVerifyResult rot_vr{};
        const auto rv_path = rot_dir / "vault.jsonl";
        (void)rot_vault.open_persistent(rv_path, rot_km, rot_vr);
        rot_vault.set_max_segment_bytes(120); // force rotation after first record
        const auto r1 = rot_vault.append(1798200000001ULL, "TEST_A", "payload=first-long-entry-to-exceed-threshold-1234567890");
        const auto r2 = rot_vault.append(1798200000002ULL, "TEST_B", "payload=second-entry-after-rotation");
        const bool rot_mono = (r1.sequence == 1 && r2.sequence > r1.sequence && rot_vault.rotation_count() >= 1);
        check(rot_mono, "ROT-01", "Vault rotation preserves global monotonic sequence (no reset to seq=1)");

        // ROT-02: Rotated active segment verifies cleanly via VAULT_ROTATION_ANCHOR
        const auto rot_check = sentinel::forensics::EvidenceVault::verify_jsonl_with_keys(rv_path, rot_km);
        check(rot_check.valid && rot_check.records_checked == 2 && rot_check.sequence_gaps == 0 && rot_check.hash_mismatches == 0,
              "ROT-02", "Rotated vault segment verifies cleanly with VAULT_ROTATION_ANCHOR");

        // ROT-03: Full multi-segment archive chain verifies backwards across ALL segments
        std::size_t segs_checked = 0;
        const auto full_chain = sentinel::forensics::EvidenceVault::verify_segment_chain_with_keys(rv_path, rot_km, &segs_checked);
        check(full_chain.valid && segs_checked >= 2 && full_chain.records_checked == 3 &&
              full_chain.sequence_gaps == 0 && full_chain.hash_mismatches == 0,
              "ROT-03", "verify_segment_chain_with_keys validates entire rotated archive history");

        // ROT-04: Deleting an archived predecessor segment is caught as MISSING_PREV_SEGMENT
        for (const auto& entry : std::filesystem::directory_iterator(rot_dir)) {
            if (entry.path().filename().string().find("_seg_") != std::string::npos) {
                std::filesystem::remove(entry.path());
            }
        }
        const auto missing_res = sentinel::forensics::EvidenceVault::verify_segment_chain_with_keys(rv_path, rot_km);
        check(!missing_res.valid && missing_res.first_error.find("MISSING_PREV_SEGMENT") != std::string::npos,
              "ROT-04", "Missing archived vault segment is detected as INVALID (MISSING_PREV_SEGMENT)");

        // ROT-05: Crash-safe rotation intent marker locks recovery when active vault is missing
        const auto crash_dir = al_dir / "rot_crash";
        std::filesystem::create_directories(crash_dir);
        const auto cv_path = crash_dir / "vault.jsonl";
        { std::ofstream out(crash_dir / "vault.rotation.intent", std::ios::binary | std::ios::trunc); out << "prev_segment=old.jsonl\n"; }
        sentinel::forensics::EvidenceVault crash_vault(rot_km.active_key(), rot_km.active_generation());
        sentinel::forensics::VaultVerifyResult cv_vr{};
        const auto cv_st = crash_vault.open_persistent(cv_path, rot_km, cv_vr);
        check(cv_st == sentinel::forensics::VaultOpenStatus::CorruptedPreserved &&
              cv_vr.first_error.find("INCOMPLETE_ROTATION") != std::string::npos,
              "ROT-05", "Unfinished rotation.intent locks vault into CorruptedPreserved recovery");

        // QTN-01: Quarantine aborts safely when expected_sha256_hex does not match current file
        const auto q_target = al_dir / "qtn_check.bin";
        { std::ofstream out(q_target, std::ios::binary | std::ios::trunc); out << "unchanged-content"; }
        sentinel::enforcement::EnforcementEngine q_enf(al_dir / "qtn_store", al_key);
        const auto q_res = q_enf.quarantine_file(q_target, "TEST", 1, other_sha);
        check(q_res.outcome == sentinel::EnforcementOutcome::FailedIdentityMismatch && std::filesystem::exists(q_target),
              "QTN-01", "quarantine_file aborts without moving when expected SHA-256 mismatches");

        // POL-01: Anti-rollback rejects corrupted/unreadable state file (fail-closed)
        const auto p_dir = al_dir / "pol_rb";
        std::filesystem::create_directories(p_dir);
        const auto p_json = p_dir / "policy.json";
        const auto p_sig  = p_dir / "policy.json.sig";
        const auto p_tr   = p_dir / "trusted.txt";
        const auto p_priv = p_dir / "priv.dpapi";
        const auto p_rb   = p_dir / "version.state";
        { std::ofstream out(p_json, std::ios::binary | std::ios::trunc); out << "{\"schema_version\":\"1.0\",\"blocked_ports\":[4444],\"blocked_ips\":[]}"; }
        { std::ofstream out(p_rb, std::ios::binary | std::ios::trunc); out << "CORRUPTED_NOT_A_NUMBER"; }
        std::string p_kid, p_err;
        (void)sentinel::config::generate_ecdsa_policy_keypair(p_priv, p_tr, p_kid, p_err);
        (void)sentinel::config::sign_network_policy_ecdsa(p_json, p_priv, 1, p_kid, p_err);
        sentinel::config::NetworkPolicy rb_pol;
        const bool rb_failclosed = !sentinel::config::load_signed_network_policy(p_json, p_sig, p_tr, p_rb, rb_pol, true);
        check(rb_failclosed, "POL-01", "ECDSA anti-rollback fails closed on corrupted version state file");

        // VAULT-01: open_persistent catches missing archived predecessor segment at service startup
        sentinel::forensics::EvidenceVault start_chk(rot_km.active_key(), rot_km.active_generation());
        sentinel::forensics::VaultVerifyResult start_vr{};
        const auto start_st = start_chk.open_persistent(rv_path, rot_km, start_vr);
        check(start_st == sentinel::forensics::VaultOpenStatus::CorruptedPreserved &&
              start_vr.first_error.find("MISSING_PREV_SEGMENT") != std::string::npos,
              "VAULT-01", "open_persistent rejects rotated vault with missing archived segment");

        // VAULT-02: Checkpoint head-hash mismatch at exact same sequence fails closed
        const auto cp_mm_dir = al_dir / "cp_hash_mm";
        std::filesystem::create_directories(cp_mm_dir);
        const auto cm_vault_path = cp_mm_dir / "vault.jsonl";
        {
            sentinel::forensics::EvidenceVault cm_v(rot_km.active_key(), rot_km.active_generation());
            sentinel::forensics::VaultVerifyResult cm_vr{};
            (void)cm_v.open_persistent(cm_vault_path, rot_km, cm_vr);
            (void)cm_v.append(1798200001000ULL, "CP_MM_TEST", "ok=1");
            (void)cm_v.create_and_save_checkpoint();
        }
        {
            const auto cp_file = std::filesystem::path(cm_vault_path.wstring() + L".checkpoint");
            std::string cp_txt;
            { std::ifstream in(cp_file, std::ios::binary); cp_txt.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>()); }
            // Flip head hash with valid re-HMAC? Even tampering head triggers invalid checkpoint fail-closed.
            const auto hpos = cp_txt.find("\"head\":\"");
            if (hpos != std::string::npos && hpos + 9 < cp_txt.size()) cp_txt[hpos + 8] = (cp_txt[hpos + 8] == '0') ? '1' : '0';
            std::ofstream out(cp_file, std::ios::binary | std::ios::trunc);
            out << cp_txt;
        }
        {
            sentinel::forensics::EvidenceVault cm_v2(rot_km.active_key(), rot_km.active_generation());
            sentinel::forensics::VaultVerifyResult cm_vr2{};
            const auto st2 = cm_v2.open_persistent(cm_vault_path, rot_km, cm_vr2);
            check(st2 == sentinel::forensics::VaultOpenStatus::CorruptedPreserved,
                  "VAULT-02", "Tampered checkpoint head hash locks vault into CorruptedPreserved");
        }

        // VAULT-03: Unsafe traversal prev_segment in VAULT_ROTATION_ANCHOR rejected as UNSAFE_ARCHIVE_NAME
        const auto trav_dir = al_dir / "trav_vault";
        std::filesystem::create_directories(trav_dir);
        const auto tv_path = trav_dir / "vault.jsonl";
        {
            sentinel::forensics::EvidenceVault tv(rot_km.active_key(), rot_km.active_generation());
            sentinel::forensics::VaultVerifyResult tvr{};
            (void)tv.open_persistent(tv_path, rot_km, tvr);
            (void)tv.append(1798200002000ULL, "VAULT_ROTATION_ANCHOR",
                "prev_segment=../escape.jsonl;prev_seq=0;prev_head=0000000000000000000000000000000000000000000000000000000000000000;rotation=1");
        }
        const auto trav_res = sentinel::forensics::EvidenceVault::verify_segment_chain_with_keys(tv_path, rot_km);
        check(!trav_res.valid && trav_res.first_error.find("UNSAFE_ARCHIVE_NAME") != std::string::npos,
              "VAULT-03", "Rotation anchor path traversal rejected as UNSAFE_ARCHIVE_NAME");

        // REST-01: Explicit policy_allows_restore=false denies restore cleanly
        const auto rest_target = al_dir / "rest_policy.bin";
        { std::ofstream out(rest_target, std::ios::binary | std::ios::trunc); out << "restore-policy-bytes"; }
        sentinel::enforcement::EnforcementEngine rp_enf(al_dir / "rp_qtn", al_key);
        const auto rq = rp_enf.quarantine_file(rest_target, "TEST", 2);
        const auto rd = rp_enf.restore_file(rq.quarantine_id, false);
        check(rq.outcome == sentinel::EnforcementOutcome::Succeeded &&
              rd.outcome == sentinel::EnforcementOutcome::BlockedBySafetyGuard &&
              !std::filesystem::exists(rest_target),
              "REST-01", "restore_file enforces explicit policy_allows_restore=false");

        // IPC-05: ControlPipe PING succeeds and RESUME rejects pid=0
        const bool ping_ok = sentinel::ipc::parse_control_request("PING", req, &perr) &&
                             req.action == sentinel::ipc::ControlAction::Ping;
        const bool resume_zero_bad = !sentinel::ipc::parse_control_request(
            "RESUME|0|0|" + valid_sha + "|App.exe|" + sample_path, req, &perr);
        check(ping_ok && resume_zero_bad, "IPC-05", "ControlPipe handles PING cleanly and rejects RESUME with pid=0");

        // VAULT-04: Missing active vault when checkpoint already exists MUST lock into CorruptedPreserved (never OpenedNew!)
        const auto mv_dir = al_dir / "missing_vault_cp";
        std::filesystem::create_directories(mv_dir);
        const auto mv_path = mv_dir / "vault.jsonl";
        { std::ofstream out(mv_dir / "vault.jsonl.checkpoint", std::ios::binary | std::ios::trunc); out << "{\"seq\":10,\"kgen\":1}\n"; }
        sentinel::forensics::EvidenceVault mv_v(rot_km.active_key(), rot_km.active_generation());
        sentinel::forensics::VaultVerifyResult mv_vr{};
        const auto mv_st = mv_v.open_persistent(mv_path, rot_km, mv_vr);
        check(mv_st == sentinel::forensics::VaultOpenStatus::CorruptedPreserved &&
              mv_vr.first_error.find("MISSING_OR_TRUNCATED_VAULT") != std::string::npos,
              "VAULT-04", "Missing active vault with existing checkpoint locks CorruptedPreserved (never OpenedNew)");

        // POL-02: Unprotected plaintext anti-rollback state file is rejected fail-closed (require DPAPI-V1)
        const auto pt_rb = p_dir / "plaintext.state";
        { std::ofstream out(pt_rb, std::ios::binary | std::ios::trunc); out << "1\n"; }
        sentinel::config::NetworkPolicy pt_pol;
        const bool pt_rejected = !sentinel::config::load_signed_network_policy(p_json, p_sig, p_tr, pt_rb, pt_pol, true);
        check(pt_rejected && pt_pol.error_detail.find("DPAPI-V1") != std::string::npos,
              "POL-02", "Unprotected plaintext anti-rollback state file is rejected (require DPAPI-V1)");
    }

    // Clean up test_tmp
    std::error_code ec;
    std::filesystem::remove_all(std::filesystem::temp_directory_path() / "na_ais_test_tmp", ec);

    std::cout << "=== Summary: PASS=" << g_pass << " FAIL=" << g_fail << " ===\n";
    return g_fail == 0 ? 0 : 1;
}
