#include "../config/network_policy.hpp"
#include "../core/event_bus.hpp"
#include "../core/key_manager.hpp"
#include "../core/sentinel_clock.hpp"
#include "../core/sentinel_crypto.hpp"
#include "../core/sentinel_types.hpp"
#include "../correlation/correlation_engine.hpp"
#include "../enforcement/enforcement_engine.hpp"
#include "../forensics/evidence_vault.hpp"
#include "../immune/dream_consolidator.hpp"
#include "../sensors/etw_sensor.hpp"
#include "../sensors/sysmon_bridge.hpp"
#include "../sensors/windows_sensors.hpp"
#include "scm_service.hpp"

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
#include <iomanip>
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

std::string build_live_json(const sentinel::sensors::SensorSnapshot& snap,
                            const sentinel::correlation::SentinelCorrelationEngine& eng,
                            const sentinel::enforcement::EnforcementEngine& enf,
                            const sentinel::forensics::EvidenceVault& vault,
                            const sentinel::core::NativeEventBus& bus,
                            const std::vector<sentinel::CorrelationAssessment>& recent,
                            std::uint64_t tick,
                            std::uint64_t cpu_ram_kb,
                            std::uint32_t interval_ms,
                            const std::string& vault_resume_status,
                            std::uint64_t vault_write_errors,
                            std::uint64_t checkpoint_errors,
                            const std::string& policy_status,
                            bool quarantine_manifest_ok,
                            const sentinel::sensors::EtwProcessSensor& etw,
                            const sentinel::sensors::SysmonEventReader& sysmon,
                            const sentinel::sensors::SensorFusionEngine& fusion,
                            const sentinel::immune::DreamCycleStats& dream_stats,
                            bool collector_online) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(4);
    const auto& tat = eng.tatarus().telemetry();
    const auto bmet = bus.metrics();
    const auto preview = eng.mycelia().field_preview(8);

    oss << "{\n";
    oss << "  \"product\": \"" << sentinel::kSentinelProductName << "\",\n";
    oss << "  \"version\": \"" << sentinel::kSentinelVersionNumeric << "\",\n";
    oss << "  \"codename\": \"" << sentinel::kSentinelVersionCodename << "\",\n";
    oss << "  \"organization\": \"" << sentinel::kSentinelOrg << "\",\n";
    oss << "  \"mode\": \"" << sentinel::to_string(eng.gate().mode()) << "\",\n";
    oss << "  \"operating_scope\": \"USER_MODE_VERIFIED_IMMUNITY (Kernel drivers unsigned/not installed)\",\n";
    oss << "  \"capture_cadence_ms\": " << interval_ms << ",\n";
    oss << "  \"policy_status\": \"" << policy_status << "\",\n";
    oss << "  \"quarantine_manifest_ok\": " << (quarantine_manifest_ok ? "true" : "false") << ",\n";
    oss << "  \"etw_sensor\": {\"health\":\"" << sentinel::to_string(etw.health())
        << "\",\"events\":" << etw.events_received()
        << ",\"note\":\"" << sentinel::json_escape(etw.status_note()) << "\"},\n";
    oss << "  \"sysmon_sensor\": {\"health\":\"" << sentinel::to_string(sysmon.health())
        << "\",\"events\":" << sysmon.events_received()
        << ",\"render_errors\":" << sysmon.render_errors()
        << ",\"decode_errors\":" << sysmon.decode_errors()
        << ",\"dropped\":" << sysmon.queue_dropped()
        << ",\"note\":\"" << sentinel::json_escape(sysmon.status_note()) << "\"},\n";
    oss << "  \"sensor_fusion\": {\"polling_events\":" << fusion.polling_count()
        << ",\"sysmon_events\":" << fusion.sysmon_count()
        << ",\"fusion_dropped\":" << fusion.dropped_count() << "},\n";
    oss << "  \"dream_shadow\": {\"shadow_only\":" << (dream_stats.shadow_mode ? "true" : "false")
        << ",\"native_substrate_active\":" << (dream_stats.native_substrate_active ? "true" : "false")
        << ",\"cycles_run\":" << dream_stats.cycles_run
        << ",\"episodes_analyzed\":" << dream_stats.episodes_analyzed
        << ",\"native_episodes_consolidated\":" << dream_stats.native_episodes_consolidated
        << ",\"native_total_spikes\":" << dream_stats.native_total_spikes
        << ",\"native_sleep_stage\":\"" << sentinel::json_escape(dream_stats.native_sleep_stage)
        << "\",\"last_cycle_ms\":" << dream_stats.last_cycle_ms
        << ",\"candidates_validated_benign\":" << dream_stats.candidates_validated_benign
        << ",\"candidates_avoidance\":" << dream_stats.candidates_avoidance
        << ",\"candidates_revoked\":" << dream_stats.candidates_revoked
        << ",\"poison_attempts_rejected\":" << dream_stats.poison_attempts_rejected
        << ",\"episodes_dropped\":" << dream_stats.episodes_dropped << "},\n";
    oss << "  \"key_protection\": \"KEY_MANAGER_DPAPI_VERSIONED\",\n";
    oss << "  \"key_generation\": " << vault.key_generation() << ",\n";
    oss << "  \"vault_resume_status\": \"" << vault_resume_status << "\",\n";
    oss << "  \"timestamp_unix_ms\": " << snap.timestamp_unix_ms << ",\n";
    oss << "  \"tick\": " << tick << ",\n";
    oss << "  \"working_set_kb\": " << cpu_ram_kb << ",\n";
    oss << "  \"collector_online\": " << (collector_online ? "true" : "false") << ",\n";
    oss << "  \"suspended_processes\": " << enf.suspended_count() << ",\n";
    oss << "  \"quarantined_files\": " << enf.quarantined_count() << ",\n";
    oss << "  \"firewall_rules\": " << enf.active_firewall_rules_count() << ",\n";
    oss << "  \"immune_state\": \"" << sentinel::to_string(tat.state) << "\",\n";
    oss << "  \"event_bus\": {\"published\":" << bmet.published
        << ",\"delivered\":" << bmet.delivered
        << ",\"dropped\":" << bmet.dropped_backpressure
        << ",\"duplicates\":" << bmet.duplicates_dropped
        << ",\"out_of_order\":" << bmet.out_of_order << "},\n";
    oss << "  \"tatarus\": {\n";
    oss << "    \"threat_load\": " << tat.threat_load << ",\n";
    oss << "    \"process_threat_load\": " << tat.process_threat_load << ",\n";
    oss << "    \"session_threat_load\": " << tat.session_threat_load << ",\n";
    oss << "    \"network_threat_load\": " << tat.network_threat_load << ",\n";
    oss << "    \"tracked_processes\": " << eng.tatarus().tracked_processes() << ",\n";
    oss << "    \"neural_mean_rate_hz\": " << tat.neural_mean_rate_hz << ",\n";
    oss << "    \"neural_spikes\": " << tat.neural_spikes << ",\n";
    oss << "    \"neural_step\": " << tat.neural_step << ",\n";
    oss << "    \"nervus_sympathetic\": " << tat.nervus_sympathetic << ",\n";
    oss << "    \"nervus_parasympathetic\": " << tat.nervus_parasympathetic << ",\n";
    oss << "    \"physiology_energy\": " << tat.physiology_energy << ",\n";
    oss << "    \"dale_principle_holds\": " << (tat.dale_principle_holds ? "true" : "false") << ",\n";
    oss << "    \"eval_latency_ms\": " << tat.eval_latency_ms << "\n";
    oss << "  },\n";
    oss << "  \"mycelia\": {\n";
    oss << "    \"gpu_available\": " << (eng.mycelia().gpu_available() ? "true" : "false") << ",\n";
    oss << "    \"backend\": \"" << sentinel::json_escape(eng.mycelia().backend_name()) << "\",\n";
    oss << "    \"device_info\": \"" << sentinel::json_escape(eng.mycelia().device_info()) << "\",\n";
    oss << "    \"grid_dim\": " << eng.mycelia().grid_dim() << ",\n";
    oss << "    \"vram_bytes\": " << eng.mycelia().vram_bytes() << ",\n";
    oss << "    \"preview_8x8\": [";
    for (std::size_t i = 0; i < preview.size(); ++i) {
        if (i) oss << ",";
        oss << preview[i];
    }
    oss << "]\n";
    oss << "  },\n";
    oss << "  \"ai_shield\": {\n";
    oss << "    \"audit_valid\": " << (eng.ai_shield().verify_audit_chain() ? "true" : "false") << ",\n";
    oss << "    \"audit_segments\": " << eng.ai_shield().audit_segment_count() << ",\n";
    oss << "    \"causal_nodes\": " << eng.ai_shield().causal_node_count() << ",\n";
    oss << "    \"causal_edges\": " << eng.ai_shield().causal_edge_count() << "\n";
    oss << "  },\n";
    oss << "  \"evidence_vault\": {\n";
    oss << "    \"records\": " << vault.count() << ",\n";
    oss << "    \"next_sequence\": " << vault.next_sequence() << ",\n";
    oss << "    \"key_generation\": " << vault.key_generation() << ",\n";
    oss << "    \"write_errors\": " << vault_write_errors << ",\n";
    oss << "    \"checkpoint_errors\": " << checkpoint_errors << ",\n";
    oss << "    \"integrity_status\": \"" << ((vault_write_errors == 0 && checkpoint_errors == 0) ? "OK" : "DEGRADED_WRITE_ERROR") << "\",\n";
    oss << "    \"head_hash\": \"" << vault.head_hash() << "\"\n";
    oss << "  },\n";
    oss << "  \"counts\": {\n";
    oss << "    \"processes\": " << snap.processes.size() << ",\n";
    oss << "    \"connections\": " << snap.connections.size() << ",\n";
    oss << "    \"devices\": " << snap.devices.size() << ",\n";
    oss << "    \"remote_admin_sessions\": " << snap.remote_admin_sessions.size() << ",\n";
    oss << "    \"persistence_entries\": " << snap.persistence_entries.size() << "\n";
    oss << "  },\n";
    oss << "  \"sensors\": [\n";
    for (std::size_t i = 0; i < snap.statuses.size(); ++i) {
        const auto& s = snap.statuses[i];
        if (i) oss << ",\n";
        oss << "    {\"name\":\"" << sentinel::to_string(s.sensor)
            << "\",\"health\":\"" << sentinel::to_string(s.health)
            << "\",\"events\":" << s.events_collected
            << ",\"errors\":" << s.errors
            << ",\"dropped\":" << s.dropped
            << ",\"note\":\"" << sentinel::json_escape(s.mode_note) << "\"}";
    }
    oss << "\n  ],\n";
    oss << "  \"recent_assessments\": [\n";
    for (std::size_t i = 0; i < recent.size(); ++i) {
        const auto& a = recent[i];
        if (i) oss << ",\n";
        oss << "    {\"id\":" << a.assessment_id
            << ",\"pid\":" << a.primary_pid
            << ",\"creation_time_ft\":" << a.primary_creation_time_ft
            << ",\"timestamp_ms\":" << a.timestamp_unix_ms
            << ",\"kind\":\"" << sentinel::to_string(a.kind)
            << "\",\"state\":\"" << sentinel::to_string(a.immune_state)
            << "\",\"proc_state\":\"" << sentinel::to_string(a.process_immune_state)
            << "\",\"risk\":" << a.combined_risk_score
            << ",\"tatarus\":" << a.tatarus_threat_load
            << ",\"proc_load\":" << a.process_threat_load
            << ",\"mycelia\":" << a.mycelia_field_anomaly
            << ",\"recommended\":\"" << sentinel::to_string(a.recommended_action)
            << "\",\"authorized\":\"" << sentinel::to_string(a.authorized_action)
            << "\",\"executed\":\"" << sentinel::to_string(a.executed_action)
            << "\",\"action_state\":\"" << sentinel::to_string(a.action_state)
            << "\",\"outcome\":\"" << sentinel::to_string(a.enforcement_outcome)
            << "\",\"process\":\"" << sentinel::json_escape(a.primary_process)
            << "\",\"sensors\":[";
        for (std::size_t si = 0; si < a.involved_sensors.size(); ++si) {
            if (si) oss << ",";
            oss << "\"" << sentinel::json_escape(a.involved_sensors[si]) << "\"";
        }
        oss << "],\"summary\":\"" << sentinel::json_escape(a.summary) << "\"}";
    }
    oss << "\n  ]\n";
    oss << "}\n";
    return oss.str();
}

std::uint64_t current_working_set_kb() noexcept {
    using Fn = BOOL(WINAPI*)(HANDLE, void*, DWORD);
    struct Pmc {
        DWORD cb;
        DWORD PageFaultCount;
        SIZE_T PeakWorkingSetSize;
        SIZE_T WorkingSetSize;
        SIZE_T QuotaPeakPagedPoolUsage;
        SIZE_T QuotaPagedPoolUsage;
        SIZE_T QuotaPeakNonPagedPoolUsage;
        SIZE_T QuotaNonPagedPoolUsage;
        SIZE_T PagefileUsage;
        SIZE_T PeakPagefileUsage;
    };
    Pmc pmc{};
    pmc.cb = sizeof(pmc);
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (k32) {
        auto fn = reinterpret_cast<Fn>(reinterpret_cast<void*>(GetProcAddress(k32, "K32GetProcessMemoryInfo")));
        if (fn && fn(GetCurrentProcess(), &pmc, sizeof(pmc))) {
            return static_cast<std::uint64_t>(pmc.WorkingSetSize / 1024);
        }
    }
    return 0;
}

bool forward_authenticated_envelope(const sentinel::forensics::VaultRecord& rec,
                                    std::span<const std::uint8_t> key) noexcept {
    const std::string body = std::to_string(rec.sequence) + "|" +
                             std::to_string(rec.timestamp_unix_ms) + "|" +
                             rec.event_type + "|" + rec.record_hash_hex;
    sentinel::Sha256Digest mac{};
    if (!sentinel::crypto::hmac_sha256(
            key,
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()),
            mac)) {
        return false;
    }
    const std::string envelope = body + "|" + sentinel::crypto::to_hex(mac) + "\n";

    HANDLE pipe = CreateFileW(
        L"\\\\.\\pipe\\TatarusAegisCollector",
        GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr);
    if (pipe == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD written = 0;
    const BOOL ok = WriteFile(pipe, envelope.data(), static_cast<DWORD>(envelope.size()), &written, nullptr);
    CloseHandle(pipe);
    return ok != FALSE && written == envelope.size();
}

} // namespace

int main(int argc, char* argv[]) {
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    std::uint64_t max_ticks = 0;
    std::uint32_t interval_ms = 250;
    bool prefer_gpu = false;
    bool rotate_key_now = false;
    bool run_scm = false;
    bool enable_etw = true;
    bool enable_sysmon = true;
    bool do_install_svc = false;
    bool do_uninstall_svc = false;
    sentinel::OperatingMode mode = sentinel::OperatingMode::Observe;
    std::filesystem::path runtime_dir = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\runtime";
    std::filesystem::path net_policy_path;
    std::filesystem::path sign_policy_path;
    std::filesystem::path verify_policy_path;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--ticks" && i + 1 < argc) {
            max_ticks = std::stoull(argv[++i]);
        } else if (arg == "--interval-ms" && i + 1 < argc) {
            interval_ms = static_cast<std::uint32_t>(std::stoul(argv[++i]));
        } else if (arg == "--gpu") {
            prefer_gpu = true;
        } else if (arg == "--rotate-key") {
            rotate_key_now = true;
        } else if (arg == "--scm") {
            run_scm = true;
        } else if (arg == "--no-etw") {
            enable_etw = false;
        } else if (arg == "--no-sysmon") {
            enable_sysmon = false;
        } else if (arg == "--install-service") {
            do_install_svc = true;
        } else if (arg == "--uninstall-service") {
            do_uninstall_svc = true;
        } else if (arg == "--net-policy" && i + 1 < argc) {
            net_policy_path = argv[++i];
        } else if (arg == "--sign-policy" && i + 1 < argc) {
            sign_policy_path = argv[++i];
        } else if (arg == "--verify-policy" && i + 1 < argc) {
            verify_policy_path = argv[++i];
        } else if (arg == "--runtime-dir" && i + 1 < argc) {
            runtime_dir = argv[++i];
        } else if (arg == "--mode" && i + 1 < argc) {
            const std::string m = argv[++i];
            if (m == "Alert") mode = sentinel::OperatingMode::Alert;
            else if (m == "Protect") mode = sentinel::OperatingMode::Protect;
            else if (m == "Containment") mode = sentinel::OperatingMode::Containment;
            else if (m == "Recovery") mode = sentinel::OperatingMode::Recovery;
            else mode = sentinel::OperatingMode::Observe;
        }
    }

    if (do_install_svc) {
        wchar_t self_buf[MAX_PATH * 2]{};
        GetModuleFileNameW(nullptr, self_buf, static_cast<DWORD>(std::size(self_buf)));
        std::string serr;
        if (!sentinel::service::install_scm_service(self_buf, runtime_dir, serr)) {
            std::cerr << "[SCM] Install failed: " << serr << std::endl;
            return 7;
        }
        std::cout << "[SCM] Installed service TatarusAegisSentinel (manual start)." << std::endl;
        return 0;
    }
    if (do_uninstall_svc) {
        std::string serr;
        if (!sentinel::service::uninstall_scm_service(serr)) {
            std::cerr << "[SCM] Uninstall failed: " << serr << std::endl;
            return 8;
        }
        std::cout << "[SCM] Uninstalled service TatarusAegisSentinel." << std::endl;
        return 0;
    }

    if (!sign_policy_path.empty() || !verify_policy_path.empty()) {
        const auto target_pol = !sign_policy_path.empty() ? sign_policy_path : verify_policy_path;
        const auto key_dir = runtime_dir / "keys";
        std::filesystem::create_directories(key_dir);
        sentinel::crypto::KeyManager key_mgr(key_dir, sentinel::crypto::KeyScope::Production);
        std::string kerr;
        const auto kstat = key_mgr.initialize(false, kerr);
        if (kstat == sentinel::crypto::KeyLoadStatus::MissingKeyWhenVaultExists ||
            kstat == sentinel::crypto::KeyLoadStatus::CorruptedOrUnreadable ||
            kstat == sentinel::crypto::KeyLoadStatus::ScopeMismatch ||
            kstat == sentinel::crypto::KeyLoadStatus::WriteError) {
            std::cerr << "[POLICY-HMAC] KeyManager error: " << kerr << std::endl;
            return 9;
        }

        if (!sign_policy_path.empty()) {
            std::ifstream pin(target_pol, std::ios::binary);
            if (!pin.is_open()) {
                std::cerr << "[POLICY-HMAC] Cannot open policy file: " << target_pol.string() << std::endl;
                return 10;
            }
            std::string json((std::istreambuf_iterator<char>(pin)), std::istreambuf_iterator<char>());
            sentinel::Sha256Digest mac{};
            if (!sentinel::crypto::hmac_sha256(
                    key_mgr.active_key(),
                    std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(json.data()), json.size()),
                    mac)) {
                std::cerr << "[POLICY-HMAC] HMAC computation failed." << std::endl;
                return 11;
            }
            auto mac_path = target_pol;
            mac_path += ".hmac";
            std::ofstream mout(mac_path, std::ios::binary | std::ios::trunc);
            if (!mout.is_open()) {
                std::cerr << "[POLICY-HMAC] Cannot write HMAC sidecar: " << mac_path.string() << std::endl;
                return 12;
            }
            mout << sentinel::crypto::to_hex(mac) << "\n";
            mout.close();
            std::cout << "[POLICY-HMAC] SIGNED OK: " << mac_path.string()
                      << " (kgen=" << key_mgr.active_generation() << ")" << std::endl;
        }

        sentinel::config::NetworkPolicy check;
        const bool ok = sentinel::config::load_network_policy(target_pol, check, key_mgr.active_key());
        std::cout << "[POLICY-HMAC] status=" << sentinel::config::to_string(check.status)
                  << " (" << check.blocked_ports.size() << " ports, "
                  << check.blocked_ips.size() << " IPs)"
                  << (check.error_detail.empty() ? "" : " | " + check.error_detail) << std::endl;
        return (ok && check.status == sentinel::config::PolicyLoadStatus::ValidAuthenticated) ? 0 : 13;
    }

    auto run_runtime = [&](std::atomic<bool>& active_flag) -> int {
        const auto ev_dir = runtime_dir / "evidence_v2";
        const auto key_dir = runtime_dir / "keys";
        const auto tacmr_dir = runtime_dir / "tacmr";
        const auto q_dir = runtime_dir / "quarantine";
        std::filesystem::create_directories(ev_dir);
        std::filesystem::create_directories(key_dir);
        std::filesystem::create_directories(tacmr_dir);
        std::filesystem::create_directories(q_dir);

        const auto vault_path = ev_dir / "vault_v2.jsonl";
        const auto live_path = runtime_dir / "live_state.json";
        const auto tacmr_snap_path = tacmr_dir / "state.tacmr";
        const auto stop_file = runtime_dir / "stop.flag";
        std::filesystem::remove(stop_file);

        std::error_code ec;
        const bool vault_exists = std::filesystem::exists(vault_path, ec) && std::filesystem::file_size(vault_path, ec) > 0;
        sentinel::crypto::KeyManager key_mgr(key_dir, sentinel::crypto::KeyScope::Production);
        std::string kerr;
        const auto kstat = key_mgr.initialize(vault_exists, kerr);
        if (kstat == sentinel::crypto::KeyLoadStatus::MissingKeyWhenVaultExists ||
            kstat == sentinel::crypto::KeyLoadStatus::CorruptedOrUnreadable ||
            kstat == sentinel::crypto::KeyLoadStatus::ScopeMismatch ||
            kstat == sentinel::crypto::KeyLoadStatus::WriteError) {
            std::cerr << "[CRITICAL] KeyManager initialization failed: " << kerr << std::endl;
            return 3;
        }

        sentinel::forensics::EvidenceVault vault(key_mgr.active_key(), key_mgr.active_generation());
        sentinel::forensics::VaultVerifyResult vres;
        const auto vopen = vault.open_persistent(vault_path, key_mgr, vres);
        std::string resume_status = "OPENED_NEW";
        if (vopen == sentinel::forensics::VaultOpenStatus::CorruptedPreserved) {
            std::cerr << "[INTEGRITY_ALARM] Existing Evidence Vault corrupted/tampered! Preserved intact: "
                      << vres.first_error << std::endl;
            return 4;
        } else if (vopen == sentinel::forensics::VaultOpenStatus::ResumedVerified) {
            resume_status = "RESUMED_VERIFIED_SEQ_" + std::to_string(vault.next_sequence());
        }

        if (rotate_key_now) {
            std::string rerr;
            if (!vault.rotate_key(key_mgr, rerr)) {
                std::cerr << "[ERROR] Key rotation failed: " << rerr << std::endl;
                return 5;
            }
            std::cout << "[KEY] Rotated to generation " << vault.key_generation() << std::endl;
        }

        sentinel::core::NativeEventBus bus(4096);
        sentinel::sensors::SensorFusionEngine fusion(bus);
        sentinel::sensors::WindowsSensorSuite sensors;
        sentinel::sensors::EtwProcessSensor etw(bus);
        sentinel::sensors::SysmonEventReader sysmon_reader(bus, fusion);

        if (net_policy_path.empty()) {
            net_policy_path = runtime_dir.parent_path() / "config" / "network_policy.json";
        }
        sentinel::config::NetworkPolicy net_pol;
        const bool pol_ok = sentinel::config::load_network_policy(net_policy_path, net_pol, key_mgr.active_key());
        const std::string policy_status = sentinel::config::to_string(net_pol.status);
        if (pol_ok) {
            for (const auto p : net_pol.blocked_ports) {
                sensors.add_blocked_network_port(p);
            }
            for (const auto& ip : net_pol.blocked_ips) {
                sensors.add_blocked_network_ip(ip);
            }
            std::cout << "[POLICY] status=" << policy_status
                      << " (" << net_pol.blocked_ports.size() << " ports, "
                      << net_pol.blocked_ips.size() << " IPs) from "
                      << net_policy_path.string() << "\n";
        } else if (net_pol.status == sentinel::config::PolicyLoadStatus::InvalidOrTampered) {
            std::cerr << "[INTEGRITY_ALARM] Network policy INVALID OR TAMPERED: "
                      << net_pol.error_detail << std::endl;
        } else {
            std::cout << "[POLICY] status=" << policy_status << "; running with zero blocked rules.\n";
        }

        bool etw_started = false;
        if (enable_etw) {
            etw_started = etw.start();
            std::cout << "[ETW] " << (etw_started ? "ACTIVE: " : "UNAVAILABLE: ") << etw.status_note() << "\n";
        } else {
            std::cout << "[ETW] DISABLED by --no-etw\n";
        }
        bool sysmon_started = false;
        if (enable_sysmon) {
            sysmon_started = sysmon_reader.start();
            std::cout << "[SYSMON] " << (sysmon_started ? "ACTIVE: " : "UNAVAILABLE: ") << sysmon_reader.status_note() << "\n";
        } else {
            std::cout << "[SYSMON] DISABLED by --no-sysmon\n";
        }

        sentinel::correlation::SentinelCorrelationEngine engine(prefer_gpu, mode);
        sentinel::enforcement::EnforcementEngine enforcer(q_dir, key_mgr.active_key());
        // Isolated Shadow-Mode DreamConsolidator (never mutates live policy, enforcement, or vault!)
        sentinel::tacmr::TacmrImmuneMemory shadow_tacmr;
        sentinel::immune::DreamConsolidator shadow_dream(3, 20261224ULL, true);
        sentinel::immune::DreamCycleStats dream_stats = shadow_dream.stats();
        const bool q_manifest_ok = enforcer.load_quarantine_manifest();
        if (!q_manifest_ok) {
            std::cerr << "[INTEGRITY_ALARM] Quarantine manifest/WAL integrity check FAILED; recovery entries retained!\n";
        }

        if (std::filesystem::exists(tacmr_snap_path)) {
            const bool ok = engine.tacmr().load_authenticated(tacmr_snap_path, key_mgr.active_key());
            std::cout << "[TACMR] Snapshot reload: " << (ok ? "AUTHENTICATED_OK" : "REJECTED_OR_INVALID") << "\n";
        }

        wchar_t exe_buf[MAX_PATH * 2]{};
        GetModuleFileNameW(nullptr, exe_buf, static_cast<DWORD>(std::size(exe_buf)));
        sensors.set_self_integrity_targets(exe_buf, {});

        std::cout << "[" << sentinel::kSentinelProductName << " " << sentinel::kSentinelVersionString
                  << "] Service started"
                  << " | Mode=" << sentinel::to_string(mode)
                  << " | Vault=" << resume_status
                  << " | KeyGen=" << vault.key_generation()
                  << " | Mycelia=" << engine.mycelia().backend_name() << std::endl;

        std::vector<sentinel::CorrelationAssessment> recent;
        std::uint64_t tick = 0;
        std::uint64_t vault_write_errors = 0;
        std::uint64_t checkpoint_errors = 0;

        while (active_flag.load() && g_running.load()) {
            if (std::filesystem::exists(stop_file)) {
                std::filesystem::remove(stop_file);
                break;
            }

            ++tick;
            const auto snap = sensors.collect();
            for (const auto& ev : snap.new_events) {
                (void)fusion.publish_polling(ev);
            }

            bool collector_online = false;
            sentinel::SensoryEvent ev;
            bool processed_any = false;
            while (bus.pop(ev, 0)) {
                processed_any = true;
                const bool is_crit = sentinel::sensors::WindowsSensorSuite::is_critical_windows_process(ev.process_name);
                const bool degraded = (ev.quality == sentinel::SensorHealth::Error || ev.quality == sentinel::SensorHealth::Unavailable);
                auto assessment = engine.evaluate(ev, is_crit, degraded);

                sentinel::ProcessIdentity target_id;
                target_id.pid = ev.pid;
                target_id.creation_time_ft = ev.creation_time_ft;
                target_id.session_id = ev.session_id;
                target_id.image_path = ev.image_path;
                target_id.sha256_hex = ev.sha256_hex;
                target_id.trust_status = ev.trust_status;

                std::string remote_ip;
                std::uint16_t remote_port = 0;
                std::string proto = "TCP";
                if (ev.net_endpoint.valid) {
                    remote_ip = ev.net_endpoint.remote_ip;
                    remote_port = ev.net_endpoint.remote_port;
                    proto = ev.net_endpoint.protocol.empty() ? "TCP" : ev.net_endpoint.protocol;
                }

                const auto enf_res = enforcer.execute(
                    assessment.authorized_action, mode, target_id, ev.process_name, ev.image_path,
                    assessment.hard_rule_id.empty() ? "POLICY" : assessment.hard_rule_id, ev.sequence,
                    remote_ip, remote_port, proto);
                assessment.executed_action = enf_res.executed_action;
                assessment.action_state = enf_res.action_state;
                assessment.enforcement_outcome = enf_res.outcome;
                assessment.enforcement_detail = enf_res.detail;

                recent.push_back(assessment);
                if (recent.size() > 32) recent.erase(recent.begin());

                // Feed read-only completed episode copy to Shadow-Mode DreamConsolidator
                sentinel::immune::CompletedEpisode dep;
                dep.context_key = std::string(sentinel::to_string(ev.sensor)) + ":" + ev.process_name;
                dep.sensor_name = sentinel::to_string(ev.sensor);
                dep.event_count = 1;
                dep.max_risk = assessment.combined_risk_score;
                dep.mean_risk = assessment.combined_risk_score;
                dep.signed_trusted = ev.signed_trusted && !ev.revoked;
                dep.revoked = ev.revoked;
                dep.confirmed_violations = (assessment.kind == sentinel::EvidenceKind::ConfirmedRuleViolation) ? 1u : 0u;
                dep.end_step = tick;
                shadow_dream.enqueue_episode(dep);

                std::ostringstream payload;
                payload << "sensor=" << sentinel::to_string(ev.sensor)
                        << ";pid=" << ev.pid
                        << ";ct=" << ev.creation_time_ft
                        << ";trust=" << sentinel::to_string(ev.trust_status)
                        << ";state=" << sentinel::to_string(assessment.immune_state)
                        << ";pstate=" << sentinel::to_string(assessment.process_immune_state)
                        << ";risk=" << assessment.combined_risk_score
                        << ";rec=" << sentinel::to_string(assessment.recommended_action)
                        << ";exec=" << sentinel::to_string(assessment.executed_action)
                        << ";astate=" << sentinel::to_string(assessment.action_state)
                        << ";outcome=" << sentinel::to_string(assessment.enforcement_outcome);
                const auto rec = vault.append(ev.timestamp_unix_ms, sentinel::to_string(assessment.kind), payload.str(), ev.received_unix_ms);
                if (rec.sequence > 0) {
                    collector_online = forward_authenticated_envelope(rec, key_mgr.active_key());
                } else {
                    ++vault_write_errors;
                    std::cerr << "[INTEGRITY_ALARM] Evidence Vault append FAILED at tick " << tick << std::endl;
                }
            }

            if (!processed_any) {
                (void)engine.tatarus().tick_homeostasis(static_cast<double>(interval_ms) * 0.001);
            }

            if (tick == 1) {
                const auto rec = vault.append(
                    snap.timestamp_unix_ms,
                    "SERVICE_HEARTBEAT_V131",
                    "mode=" + std::string(sentinel::to_string(mode)) +
                        ";resume=" + resume_status +
                        ";kgen=" + std::to_string(vault.key_generation()) +
                        ";procs=" + std::to_string(snap.processes.size()) +
                        ";conns=" + std::to_string(snap.connections.size()) +
                        ";devices=" + std::to_string(snap.devices.size()));
                if (rec.sequence > 0) {
                    collector_online = forward_authenticated_envelope(rec, key_mgr.active_key());
                } else {
                    ++vault_write_errors;
                    std::cerr << "[INTEGRITY_ALARM] Heartbeat vault append FAILED at tick " << tick << std::endl;
                }
            }

            if (tick == 1 || (tick % 10 == 0)) {
                bool cp_ok = false;
                (void)vault.create_and_save_checkpoint(&cp_ok);
                if (!cp_ok) {
                    ++checkpoint_errors;
                    std::cerr << "[INTEGRITY_ALARM] Checkpoint save FAILED at tick " << tick << std::endl;
                }
            }
            if (vault_write_errors > 0 || checkpoint_errors > 0) {
                std::cerr << "[INTEGRITY_ALARM] vault_write_errors=" << vault_write_errors
                          << " checkpoint_errors=" << checkpoint_errors << std::endl;
            }

            if (tick == 1 || (tick % 40 == 0)) {
                dream_stats = shadow_dream.run_consolidation_cycle(shadow_tacmr, tick);
            }

            const std::string json = build_live_json(
                snap, engine, enforcer, vault, bus, recent, tick, current_working_set_kb(),
                interval_ms, resume_status, vault_write_errors, checkpoint_errors,
                policy_status, q_manifest_ok, etw, sysmon_reader, fusion, dream_stats, collector_online);
            const auto tmp_path = runtime_dir / "live_state.json.tmp";
            {
                std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
                out << json;
            }
            std::error_code ren_ec;
            for (int retry = 0; retry < 5; ++retry) {
                std::filesystem::rename(tmp_path, live_path, ren_ec);
                if (!ren_ec) break;
                MoveFileExW(tmp_path.c_str(), live_path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
                if (!std::filesystem::exists(tmp_path)) { ren_ec.clear(); break; }
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }

            if (max_ticks > 0 && tick >= max_ticks) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(interval_ms));
        }

        sysmon_reader.stop();
        etw.stop();
        bus.shutdown();
        const bool tacmr_saved = engine.tacmr().save_authenticated(tacmr_snap_path, key_mgr.active_key());
        bool final_cp_ok = false;
        const auto cp = vault.create_and_save_checkpoint(&final_cp_ok);
        if (!final_cp_ok) {
            ++checkpoint_errors;
            std::cerr << "[INTEGRITY_ALARM] Final shutdown checkpoint save FAILED!" << std::endl;
        }
        std::cout << "[" << sentinel::kSentinelProductName << " " << sentinel::kSentinelVersionNumeric
                  << "] Service stopped cleanly"
                  << " | Ticks=" << tick
                  << " | TotalVaultRecords=" << vault.count()
                  << " | CheckpointSeq=" << cp.sequence
                  << " | FinalCheckpointOK=" << (final_cp_ok ? "true" : "false")
                  << " | VaultWriteErrors=" << vault_write_errors
                  << " | CheckpointErrors=" << checkpoint_errors
                  << " | KeyGen=" << cp.key_generation
                  << " | TACMR_Saved=" << (tacmr_saved ? "true" : "false")
                  << " | RAM_KB=" << current_working_set_kb() << std::endl;
        return (vault_write_errors == 0 && checkpoint_errors == 0) ? 0 : 6;
    };

    if (run_scm) {
        std::cout << "[SCM] Starting REAL Sentinel runtime under Windows Service Control Manager..." << std::endl;
        return sentinel::service::run_as_scm_service(run_runtime);
    }
    return run_runtime(g_running);
}
