#include "../config/network_policy.hpp"
#include "../core/event_bus.hpp"
#include "../core/key_manager.hpp"
#include "../core/sentinel_clock.hpp"
#include "../core/sentinel_crypto.hpp"
#include "../core/sentinel_types.hpp"
#include "../correlation/correlation_engine.hpp"
#include "../enforcement/enforcement_engine.hpp"
#include "../forensics/evidence_vault.hpp"
#include "../immune/tatarus_sdk_adapter.hpp"
#include "../policy/ui_allowlist.hpp"
#include "../sensors/etw_sensor.hpp"
#include "../sensors/sysmon_bridge.hpp"
#include "../sensors/windows_sensors.hpp"
#include "control_pipe.hpp"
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
#include <unordered_map>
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
                            const sentinel::immune::TatarusSdkStatus& sdk_status,
                            bool collector_online,
                            const sentinel::policy::UiAllowlist& ui_allowlist,
                            const sentinel::config::NetworkPolicy& net_pol) {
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
    std::uint32_t sensors_active = 0;
    std::uint32_t sensors_degraded = 0;
    std::uint32_t sensors_unavailable = 0;
    for (const auto& s : snap.statuses) {
        if (s.health == sentinel::SensorHealth::Active) ++sensors_active;
        else if (s.health == sentinel::SensorHealth::Degraded) ++sensors_degraded;
        else if (s.health == sentinel::SensorHealth::Unavailable || s.health == sentinel::SensorHealth::Error) ++sensors_unavailable;
    }
    oss << "  \"sensor_health_summary\": {\"active\":" << sensors_active
        << ",\"degraded\":" << sensors_degraded
        << ",\"unavailable\":" << sensors_unavailable
        << ",\"all_ok\":" << (sensors_unavailable == 0 && sensors_degraded == 0 ? "true" : "false") << "},\n";
    oss << "  \"tatarus_sdk\": {\"initialized\":" << (sdk_status.initialized ? "true" : "false")
        << ",\"shadow_only\":" << (sdk_status.shadow_only ? "true" : "false")
        << ",\"sdk_version\":\"4.0.0\""
        << ",\"observations\":" << sdk_status.observations
        << ",\"predictions\":" << sdk_status.predictions
        << ",\"actions_recorded\":" << sdk_status.actions_recorded
        << ",\"confirmed_violations\":" << sdk_status.confirmed_violations
        << ",\"validated_benign\":" << sdk_status.validated_benign
        << ",\"episodes_closed\":" << sdk_status.episodes_closed
        << ",\"rest_ticks\":" << sdk_status.rest_ticks
        << ",\"sleep_cycles\":" << sdk_status.sleep_cycles
        << ",\"mind_step\":" << sdk_status.mind_step
        << ",\"active_assembly\":" << sdk_status.active_assembly
        << ",\"active_synapses\":" << sdk_status.active_synapses
        << ",\"total_spikes\":" << sdk_status.total_spikes
        << ",\"executive_goals\":" << sdk_status.executive_goals
        << ",\"working_memory_items\":" << sdk_status.working_memory_items
        << ",\"sleep_pressure\":" << sdk_status.sleep_pressure
        << ",\"sleep_stage\":\"" << sentinel::json_escape(sdk_status.sleep_stage)
        << "\",\"cortex_status\":\"" << sentinel::json_escape(sdk_status.cortex_status)
        << "\",\"tacmr_status\":\"" << sentinel::json_escape(sdk_status.tacmr_status)
        << "\",\"last_prediction_confidence\":" << sdk_status.last_prediction_confidence
        << ",\"last_prediction_familiarity\":" << sdk_status.last_prediction_familiarity
        << ",\"snapshots_saved\":" << sdk_status.snapshots_saved
        << ",\"snapshots_loaded\":" << sdk_status.snapshots_loaded << "},\n";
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
    bool first_recent = true;
    for (std::size_t i = 0; i < recent.size(); ++i) {
        const auto& a = recent[i];
        // Hide entries that are approved in the persistent UI allowlist (unless hard rule triggered).
        if (!a.hard_rule_triggered && !a.primary_sha256.empty() && !a.primary_path.empty() &&
            ui_allowlist.is_allowed(a.primary_sha256, a.primary_path)) {
            continue;
        }
        if (!first_recent) oss << ",\n";
        first_recent = false;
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
            << "\",\"path\":\"" << sentinel::json_escape(a.primary_path)
            << "\",\"sha256\":\"" << sentinel::json_escape(a.primary_sha256)
            << "\",\"sensors\":[";
        for (std::size_t si = 0; si < a.involved_sensors.size(); ++si) {
            if (si) oss << ",";
            oss << "\"" << sentinel::json_escape(a.involved_sensors[si]) << "\"";
        }
        oss << "],\"summary\":\"" << sentinel::json_escape(a.summary) << "\"}";
    }
    oss << "\n  ],\n";
    const auto allow_entries = ui_allowlist.entries();
    oss << "  \"allowlist\": [\n";
    for (std::size_t i = 0; i < allow_entries.size(); ++i) {
        const auto& ae = allow_entries[i];
        if (i) oss << ",\n";
        oss << "    {\"sha256\":\"" << sentinel::json_escape(ae.sha256_hex)
            << "\",\"path\":\"" << sentinel::json_escape(ae.normalized_path)
            << "\",\"process\":\"" << sentinel::json_escape(ae.process_name)
            << "\",\"reason\":\"" << sentinel::json_escape(ae.reason)
            << "\",\"ts\":" << ae.timestamp_unix_ms << "}";
    }
    oss << "\n  ],\n";
    const auto q_entries = enf.list_quarantined();
    oss << "  \"quarantine\": [\n";
    for (std::size_t i = 0; i < q_entries.size(); ++i) {
        const auto& qe = q_entries[i];
        if (i) oss << ",\n";
        oss << "    {\"id\":\"" << sentinel::json_escape(qe.quarantine_id)
            << "\",\"sha256\":\"" << sentinel::json_escape(qe.sha256_hex)
            << "\",\"orig_path\":\"" << sentinel::json_escape(qe.original_path.string())
            << "\",\"rule\":\"" << sentinel::json_escape(qe.trigger_rule)
            << "\",\"size\":" << qe.file_size
            << ",\"ts\":" << qe.timestamp_unix_ms << "}";
    }
    oss << "\n  ],\n";
    oss << "  \"policy\": {\"status\":\"" << sentinel::json_escape(policy_status)
        << "\",\"version\":" << net_pol.policy_version
        << ",\"key_id\":\"" << sentinel::json_escape(net_pol.key_id)
        << "\",\"blocked_ports\":[";
    bool first_bp = true;
    for (const auto port : net_pol.blocked_ports) {
        if (!first_bp) oss << ",";
        first_bp = false;
        oss << port;
    }
    oss << "],\"blocked_ips\":[";
    bool first_bi = true;
    for (const auto& ip : net_pol.blocked_ips) {
        if (!first_bi) oss << ",";
        first_bi = false;
        oss << "\"" << sentinel::json_escape(ip) << "\"";
    }
    oss << "]}\n";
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

std::string build_authenticated_envelope(const sentinel::forensics::VaultRecord& rec,
                                         std::span<const std::uint8_t> key) noexcept {
    const std::string body = std::to_string(rec.sequence) + "|" +
                             std::to_string(rec.timestamp_unix_ms) + "|" +
                             rec.event_type + "|" + rec.record_hash_hex;
    sentinel::Sha256Digest mac{};
    if (!sentinel::crypto::hmac_sha256(
            key,
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()),
            mac)) {
        return {};
    }
    return body + "|" + sentinel::crypto::to_hex(mac);
}

bool send_raw_envelope_wait_ack(const std::string& envelope_no_nl,
                                std::uint64_t seq,
                                std::span<const std::uint8_t> key) noexcept {
    if (envelope_no_nl.empty()) return false;
    const std::string envelope = envelope_no_nl + "\n";
    HANDLE pipe = CreateFileW(
        L"\\\\.\\pipe\\NaAisCollector",
        GENERIC_READ | GENERIC_WRITE,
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
    if (!ok || written != envelope.size()) {
        CloseHandle(pipe);
        return false;
    }
    char ack_buf[512]{};
    DWORD ack_read = 0;
    const BOOL rok = ReadFile(pipe, ack_buf, sizeof(ack_buf) - 1, &ack_read, nullptr);
    CloseHandle(pipe);
    if (!rok || ack_read == 0) {
        return false;
    }
    std::string ack_line(ack_buf, ack_read);
    while (!ack_line.empty() && (ack_line.back() == '\n' || ack_line.back() == '\r')) ack_line.pop_back();
    const std::string expected_body = "ACK|" + std::to_string(seq) + "|OK";
    sentinel::Sha256Digest expected_mac{};
    if (!sentinel::crypto::hmac_sha256(
            key,
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(expected_body.data()), expected_body.size()),
            expected_mac)) {
        return false;
    }
    return ack_line == (expected_body + "|" + sentinel::crypto::to_hex(expected_mac));
}

bool append_outbox_durable(const std::filesystem::path& outbox_path,
                           const std::string& envelope_no_nl,
                           std::size_t max_entries = 4096) noexcept {
    try {
        std::vector<std::string> lines;
        std::error_code ec;
        if (std::filesystem::exists(outbox_path, ec)) {
            std::ifstream in(outbox_path, std::ios::binary);
            std::string ln;
            while (std::getline(in, ln)) {
                while (!ln.empty() && (ln.back() == '\r' || ln.back() == '\n')) ln.pop_back();
                if (!ln.empty()) lines.push_back(std::move(ln));
            }
        }
        if (lines.size() >= max_entries) {
            return false; // Bounded backpressure: never fill disk!
        }
        lines.push_back(envelope_no_nl);
        const auto tmp = std::filesystem::path(outbox_path.wstring() + L".tmp");
        HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        std::ostringstream oss;
        for (const auto& l : lines) oss << l << "\n";
        const std::string data = oss.str();
        DWORD w = 0;
        const BOOL wok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &w, nullptr);
        const BOOL fok = wok ? FlushFileBuffers(h) : FALSE;
        CloseHandle(h);
        if (!wok || !fok || w != data.size()) {
            std::filesystem::remove(tmp, ec);
            return false;
        }
        return MoveFileExW(tmp.c_str(), outbox_path.c_str(),
                           MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE;
    } catch (...) {
        return false;
    }
}

std::size_t drain_collector_outbox(const std::filesystem::path& outbox_path,
                                   std::span<const std::uint8_t> key,
                                   std::size_t max_per_tick = 16) noexcept {
    try {
        std::error_code ec;
        if (!std::filesystem::exists(outbox_path, ec)) return 0;
        std::vector<std::string> lines;
        {
            std::ifstream in(outbox_path, std::ios::binary);
            std::string ln;
            while (std::getline(in, ln)) {
                while (!ln.empty() && (ln.back() == '\r' || ln.back() == '\n')) ln.pop_back();
                if (!ln.empty()) lines.push_back(std::move(ln));
            }
        }
        if (lines.empty()) {
            std::filesystem::remove(outbox_path, ec);
            return 0;
        }
        std::size_t drained = 0;
        std::size_t idx = 0;
        while (idx < lines.size() && drained < max_per_tick) {
            const auto bar = lines[idx].find('|');
            if (bar == std::string::npos) { ++idx; continue; }
            std::uint64_t seq = 0;
            try { seq = std::stoull(lines[idx].substr(0, bar)); } catch (...) { ++idx; continue; }
            if (!send_raw_envelope_wait_ack(lines[idx], seq, key)) {
                break; // Collector still unavailable; keep remaining entries durably!
            }
            ++idx;
            ++drained;
        }
        if (idx >= lines.size()) {
            std::filesystem::remove(outbox_path, ec);
        } else if (idx > 0) {
            const auto tmp = std::filesystem::path(outbox_path.wstring() + L".tmp");
            HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                   FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
            if (h != INVALID_HANDLE_VALUE) {
                std::ostringstream oss;
                for (std::size_t i = idx; i < lines.size(); ++i) oss << lines[i] << "\n";
                const std::string data = oss.str();
                DWORD w = 0;
                const BOOL wok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &w, nullptr);
                const BOOL fok = wok ? FlushFileBuffers(h) : FALSE;
                CloseHandle(h);
                if (wok && fok && w == data.size()) {
                    (void)MoveFileExW(tmp.c_str(), outbox_path.c_str(),
                                      MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
                }
            }
        }
        return drained;
    } catch (...) {
        return 0;
    }
}

bool forward_authenticated_envelope(const sentinel::forensics::VaultRecord& rec,
                                    std::span<const std::uint8_t> key,
                                    const std::filesystem::path& outbox_path = {}) noexcept {
    const std::string env = build_authenticated_envelope(rec, key);
    if (env.empty()) return false;
    if (send_raw_envelope_wait_ack(env, rec.sequence, key)) {
        return true;
    }
    if (!outbox_path.empty()) {
        (void)append_outbox_durable(outbox_path, env);
    }
    return false;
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
    bool allow_unsigned_pilot = false;
    bool do_install_svc = false;
    bool do_uninstall_svc = false;
    sentinel::OperatingMode mode = sentinel::OperatingMode::Observe;
    std::filesystem::path runtime_dir = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\runtime";
    std::filesystem::path net_policy_path;
    std::filesystem::path sign_policy_path;
    std::filesystem::path verify_policy_path;
    std::filesystem::path keygen_priv_path;
    std::filesystem::path keygen_trusted_path;
    std::filesystem::path ecdsa_sign_policy_path;
    std::filesystem::path ecdsa_priv_key_path;
    std::uint64_t ecdsa_policy_version = 1;
    std::filesystem::path ecdsa_verify_policy_path;
    std::filesystem::path ecdsa_trusted_path;
    std::filesystem::path ecdsa_rollback_path;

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
        } else if (arg == "--allow-unsigned-pilot") {
            allow_unsigned_pilot = true;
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
        } else if (arg == "--keygen-policy" && i + 2 < argc) {
            keygen_priv_path = argv[++i];
            keygen_trusted_path = argv[++i];
        } else if (arg == "--sign-policy-ecdsa" && i + 3 < argc) {
            ecdsa_sign_policy_path = argv[++i];
            ecdsa_priv_key_path = argv[++i];
            ecdsa_policy_version = std::stoull(argv[++i]);
        } else if (arg == "--verify-policy-ecdsa" && i + 2 < argc) {
            ecdsa_verify_policy_path = argv[++i];
            ecdsa_trusted_path = argv[++i];
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                ecdsa_rollback_path = argv[++i];
            }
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
        std::cout << "[SCM] Installed service NaAisService (manual start)." << std::endl;
        return 0;
    }
    if (do_uninstall_svc) {
        std::string serr;
        if (!sentinel::service::uninstall_scm_service(serr)) {
            std::cerr << "[SCM] Uninstall failed: " << serr << std::endl;
            return 8;
        }
        std::cout << "[SCM] Uninstalled service NaAisService." << std::endl;
        return 0;
    }

    if (!keygen_priv_path.empty()) {
        std::string kid, err;
        if (!sentinel::config::generate_ecdsa_policy_keypair(keygen_priv_path, keygen_trusted_path, kid, err)) {
            std::cerr << "[POLICY-ECDSA] Keygen FAILED: " << err << std::endl;
            return 20;
        }
        std::cout << "[POLICY-ECDSA] KEYGEN OK | key_id=" << kid
                  << " | priv=" << keygen_priv_path.string()
                  << " | trusted_keys=" << keygen_trusted_path.string() << std::endl;
        return 0;
    }

    if (!ecdsa_sign_policy_path.empty()) {
        std::string kid, err;
        if (!sentinel::config::sign_network_policy_ecdsa(
                ecdsa_sign_policy_path, ecdsa_priv_key_path, ecdsa_policy_version, kid, err)) {
            std::cerr << "[POLICY-ECDSA] Sign FAILED: " << err << std::endl;
            return 21;
        }
        std::cout << "[POLICY-ECDSA] SIGNED OK | key_id=" << kid
                  << " | version=" << ecdsa_policy_version
                  << " | sig=" << ecdsa_sign_policy_path.string() << ".sig" << std::endl;
        return 0;
    }

    if (!ecdsa_verify_policy_path.empty()) {
        auto sig_p = ecdsa_verify_policy_path;
        sig_p += ".sig";
        sentinel::config::NetworkPolicy check;
        const bool ok = sentinel::config::load_signed_network_policy(
            ecdsa_verify_policy_path, sig_p, ecdsa_trusted_path, ecdsa_rollback_path, check, true);
        std::cout << "[POLICY-ECDSA] status=" << sentinel::config::to_string(check.status)
                  << " version=" << check.policy_version
                  << " key_id=" << check.key_id
                  << " (" << check.blocked_ports.size() << " ports, "
                  << check.blocked_ips.size() << " IPs)"
                  << (check.error_detail.empty() ? "" : " | " + check.error_detail) << std::endl;
        return (ok && check.status == sentinel::config::PolicyLoadStatus::ValidAuthenticated) ? 0 : 22;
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
        // Automatic 100 MiB segment rotation keeps vault files & verification fast in long runs.
        vault.set_max_segment_bytes(100ULL * 1024 * 1024);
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
        auto ecdsa_sig_path = net_policy_path;
        ecdsa_sig_path += ".sig";
        const auto trusted_keys_path = net_policy_path.parent_path() / "policy_trusted_keys.txt";
        const auto rollback_state_path = runtime_dir / "policy_version.state";
        std::error_code pol_ec;
        const bool use_ecdsa = std::filesystem::exists(trusted_keys_path, pol_ec) ||
                               std::filesystem::exists(ecdsa_sig_path, pol_ec);

        const bool require_auth_policy =
            (mode == sentinel::OperatingMode::Protect || mode == sentinel::OperatingMode::Containment) &&
            !allow_unsigned_pilot;
        sentinel::config::NetworkPolicy net_pol;
        const bool pol_ok = use_ecdsa
            ? sentinel::config::load_signed_network_policy(
                  net_policy_path, ecdsa_sig_path, trusted_keys_path, rollback_state_path, net_pol, require_auth_policy)
            : sentinel::config::load_network_policy(
                  net_policy_path, net_pol, key_mgr.active_key(), require_auth_policy);
        std::string policy_status = sentinel::config::to_string(net_pol.status);
        if (require_auth_policy && (!pol_ok || net_pol.status != sentinel::config::PolicyLoadStatus::ValidAuthenticated)) {
            std::cerr << "[INTEGRITY_ALARM] Fail-closed: " << sentinel::to_string(mode)
                      << " mode requires an authenticated policy ("
                      << (use_ecdsa ? "ECDSA-P256" : "HMAC")
                      << ", status=" << policy_status
                      << ", detail=" << net_pol.error_detail
                      << "). Downgrading to safe Observe mode!\n";
            mode = sentinel::OperatingMode::Observe;
            policy_status = "FAIL_CLOSED_OBSERVE:" + policy_status;
        } else if (pol_ok) {
            for (const auto p : net_pol.blocked_ports) {
                sensors.add_blocked_network_port(p);
            }
            for (const auto& ip : net_pol.blocked_ips) {
                sensors.add_blocked_network_ip(ip);
            }
            std::cout << "[POLICY] status=" << policy_status
                      << (use_ecdsa ? " [ECDSA-P256 v" + std::to_string(net_pol.policy_version) + " kid=" + net_pol.key_id + "]" : "")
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
        // Full official TATARUS-Research SDK v4.0.0 Shadow Adapter
        // (RobotMind + CortexOrchestrator Phase 11-15 + TACMR; never mutates live Protect enforcement)
        sentinel::immune::TatarusSdkAdapter tatarus_sdk(20261224ULL);
        const auto sdk_state_dir = runtime_dir / "tatarus_sdk_state";
        if (std::filesystem::exists(sdk_state_dir / "robot_mind")) {
            const bool loaded = tatarus_sdk.load_state(sdk_state_dir);
            std::cout << "[TATARUS-SDK] Snapshot reload: " << (loaded ? "OK" : "SKIPPED") << "\n";
        }
        sentinel::immune::TatarusSdkStatus sdk_status = tatarus_sdk.status();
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
        std::uint64_t last_collector_ok_ms = 0;

        // Persistent SHA-256 + path bound UI allowlist (HMAC-authenticated with active key)
        const auto allowlist_path = runtime_dir.parent_path() / "config" / "ui_allowlist.json";
        sentinel::policy::UiAllowlist ui_allowlist(allowlist_path, key_mgr.active_key());
        std::string allow_err;
        const auto allow_stat = ui_allowlist.load(&allow_err);
        if (allow_stat == sentinel::policy::AllowlistLoadStatus::InvalidOrTampered) {
            std::cerr << "[INTEGRITY_ALARM] ui_allowlist.json invalid/tampered (" << allow_err
                      << "); starting empty (fail-closed)!\n";
        } else {
            std::cout << "[ALLOWLIST] entries=" << ui_allowlist.size()
                      << " from " << allowlist_path.string() << "\n";
        }

        // Admin-only Named Pipe control server for UI actions (Allow / Quarantine / Remove / Resume)
        sentinel::ipc::ControlPipeServer control_pipe([&](const sentinel::ipc::ControlRequest& req) -> sentinel::ipc::ControlResponse {
            sentinel::ipc::ControlResponse resp;
            const auto now_ms = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count());
            auto audit_ui = [&](const char* act, const std::string& detail) {
                std::ostringstream ap;
                ap << "ui_action=" << act
                   << ";pid=" << req.pid
                   << ";ct=" << req.creation_time_ft
                   << ";proc=" << req.process_name
                   << ";sha256=" << req.sha256_hex
                   << ";path=" << req.path
                   << ";detail=" << detail;
                (void)vault.append(now_ms, "UI_CONTROL_ACTION", ap.str(), now_ms);
            };

            if (req.action == sentinel::ipc::ControlAction::Allow) {
                std::string aerr;
                if (!ui_allowlist.add_entry(req.sha256_hex, req.path, req.process_name,
                                            "User approved via NA-AIS UI", now_ms, &aerr)) {
                    resp.ok = false;
                    resp.detail = "Allowlist save failed: " + aerr;
                    audit_ui("ALLOW_FAILED", resp.detail);
                    return resp;
                }
                std::string extra;
                if (req.pid != 0 && enforcer.is_suspended(req.pid)) {
                    const auto rr = enforcer.resume_process(req.pid);
                    extra = " (resume=" + rr.detail + ")";
                }
                resp.ok = true;
                resp.detail = "Dauerhaft freigegeben (SHA-256 + Pfad)" + extra;
                audit_ui("ALLOW", resp.detail);
                return resp;
            }

            if (req.action == sentinel::ipc::ControlAction::Revoke) {
                std::string rerr;
                if (!ui_allowlist.remove_entry(req.sha256_hex, req.path, &rerr)) {
                    resp.ok = false;
                    resp.detail = "Widerruf fehlgeschlagen: " + rerr;
                    audit_ui("REVOKE_FAILED", resp.detail);
                    return resp;
                }
                resp.ok = true;
                resp.detail = "Freigabe widerrufen (SHA-256 + Pfad wird wieder bewertet)";
                audit_ui("REVOKE", resp.detail);
                return resp;
            }

            if (req.action == sentinel::ipc::ControlAction::Restore) {
                const bool policy_allows_restore =
                    q_manifest_ok &&
                    (engine.gate().mode() != sentinel::OperatingMode::Containment);
                const auto rr = enforcer.restore_file(req.process_name, policy_allows_restore);
                resp.ok = (rr.outcome == sentinel::EnforcementOutcome::Succeeded);
                resp.detail = rr.detail.empty() ? (resp.ok ? "Datei wiederhergestellt" : "Restore fehlgeschlagen") : rr.detail;
                audit_ui(resp.ok ? "RESTORE" : "RESTORE_FAILED", resp.detail);
                return resp;
            }

            if (req.action == sentinel::ipc::ControlAction::Resume) {
                const auto rr = enforcer.resume_process(req.pid);
                resp.ok = (rr.outcome == sentinel::EnforcementOutcome::Succeeded);
                resp.detail = rr.detail;
                audit_ui(resp.ok ? "RESUME" : "RESUME_FAILED", resp.detail);
                return resp;
            }

            auto verify_file_sha256_matches = [](const std::string& path_str, const std::string& expected_hex, std::string& err_out) -> bool {
                std::error_code f_ec;
                const std::filesystem::path p(path_str);
                if (!std::filesystem::exists(p, f_ec) || f_ec) {
                    err_out = "Datei nicht gefunden";
                    return false;
                }
                sentinel::Sha256Digest actual{};
                if (!sentinel::crypto::sha256_file(p, actual)) {
                    err_out = "SHA-256 konnte nicht gelesen werden";
                    return false;
                }
                sentinel::Sha256Digest expected{};
                if (!sentinel::crypto::from_hex(expected_hex, expected) ||
                    !sentinel::crypto::constant_time_equal(actual, expected)) {
                    err_out = "HASH_MISMATCH_ABORT: Aktueller Datei-SHA-256 stimmt nicht mit dem Fund überein";
                    return false;
                }
                return true;
            };

            auto handle_bound_verify_and_suspend = [&](const sentinel::ipc::ControlRequest& r, std::string& note_out) -> bool {
                if (r.pid == 0) return true;
                if (r.creation_time_ft == 0) {
                    note_out = "Prozess-Identität unvollständig (creation_time_ft=0) — Prozess nicht angetastet";
                    return false;
                }
                HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, r.pid);
                if (!hProc) {
                    note_out = "Prozess nicht mehr aktiv oder Zugriff verweigert (Win32=" + std::to_string(GetLastError()) + ")";
                    return true;
                }
                FILETIME ft_create{}, ft_exit{}, ft_kernel{}, ft_user{};
                const bool got_times = (GetProcessTimes(hProc, &ft_create, &ft_exit, &ft_kernel, &ft_user) != FALSE);
                const std::uint64_t live_ct = got_times
                    ? ((static_cast<std::uint64_t>(ft_create.dwHighDateTime) << 32) | ft_create.dwLowDateTime)
                    : 0ULL;
                wchar_t wpath[MAX_PATH * 4]{};
                DWORD wlen = static_cast<DWORD>(std::size(wpath));
                const bool got_path = (QueryFullProcessImageNameW(hProc, 0, wpath, &wlen) != FALSE);
                std::string live_path;
                if (got_path && wlen > 0) {
                    const int n = WideCharToMultiByte(CP_UTF8, 0, wpath, static_cast<int>(wlen), nullptr, 0, nullptr, nullptr);
                    if (n > 0) {
                        live_path.resize(static_cast<std::size_t>(n));
                        WideCharToMultiByte(CP_UTF8, 0, wpath, static_cast<int>(wlen), live_path.data(), n, nullptr, nullptr);
                    }
                }
                CloseHandle(hProc);
                const bool ct_ok = (live_ct == r.creation_time_ft);
                const bool path_ok = sentinel::policy::UiAllowlist::normalize_path(live_path) ==
                                     sentinel::policy::UiAllowlist::normalize_path(r.path);
                if (!ct_ok || !path_ok) {
                    note_out = "PROCESS_IDENTITY_MISMATCH_ABORT: PID-Reuse oder Pfadabweichung erkannt";
                    return false;
                }
                // Route suspension through EnforcementEngine so the crash-safe HMAC recovery ledger
                // (suspended_ledger.tsv) is ALWAYS persisted before suspend for NaAisWatchdog!
                sentinel::ProcessIdentity verified_id{};
                verified_id.pid = r.pid;
                verified_id.creation_time_ft = live_ct;
                verified_id.image_path = live_path;
                verified_id.sha256_hex = r.sha256_hex;
                const auto sres = enforcer.suspend_process(verified_id, r.process_name);
                if (sres.outcome == sentinel::EnforcementOutcome::Succeeded) {
                    note_out = "Prozess über EnforcementEngine + Recovery-Ledger suspendiert";
                    return true;
                }
                note_out = sres.detail.empty() ? "Suspend abgebrochen/verweigert" : sres.detail;
                return false;
            };

            if (req.action == sentinel::ipc::ControlAction::Quarantine ||
                req.action == sentinel::ipc::ControlAction::Remove) {
                const bool is_remove_req = (req.action == sentinel::ipc::ControlAction::Remove);
                std::string hash_err;
                if (!verify_file_sha256_matches(req.path, req.sha256_hex, hash_err)) {
                    resp.ok = false;
                    resp.detail = hash_err;
                    audit_ui(is_remove_req ? "REMOVE_QUARANTINE_ABORTED" : "QUARANTINE_ABORTED", resp.detail);
                    return resp;
                }
                std::string proc_note;
                if (!handle_bound_verify_and_suspend(req, proc_note)) {
                    resp.ok = false;
                    resp.detail = proc_note;
                    audit_ui(is_remove_req ? "REMOVE_QUARANTINE_ABORTED" : "QUARANTINE_ABORTED", resp.detail);
                    return resp;
                }
                const char* q_tag = is_remove_req ? "UI_MANUAL_REMOVE_QUARANTINE" : "UI_MANUAL_QUARANTINE";
                const auto qr = enforcer.quarantine_file(req.path, q_tag, 0, req.sha256_hex);
                resp.ok = (qr.outcome == sentinel::EnforcementOutcome::Succeeded);
                if (!resp.ok && req.pid != 0 && enforcer.is_suspended(req.pid)) {
                    // Rollback suspension immediately if quarantine failed so no live process stays frozen!
                    const auto rb = enforcer.resume_process(req.pid);
                    proc_note += " | Rollback-Resume=" + rb.detail;
                }
                if (is_remove_req && resp.ok) {
                    resp.detail = "Kontrolliert & reversibel in Quarantäne verschoben (SHA-256 + Handle verifiziert)";
                } else {
                    resp.detail = qr.detail.empty() ? "Quarantine action completed" : qr.detail;
                }
                if (!proc_note.empty()) {
                    resp.detail += " [" + proc_note + "]";
                }
                audit_ui(resp.ok ? (is_remove_req ? "REMOVE_VIA_QUARANTINE" : "QUARANTINE")
                                 : (is_remove_req ? "REMOVE_VIA_QUARANTINE_FAILED" : "QUARANTINE_FAILED"),
                         resp.detail);
                return resp;
            }

            resp.ok = false;
            resp.detail = "Unsupported action";
            return resp;
        });
        control_pipe.start();

        // Bounded cache bound to Win32 Volume Serial + FileIndex (not path alone!)
        struct HashCacheEntry {
            DWORD vol_serial = 0;
            DWORD idx_high = 0;
            DWORD idx_low = 0;
            std::uint64_t size = 0;
            std::uint64_t mtime = 0;
            std::string sha256;
        };
        std::unordered_map<std::string, HashCacheEntry> sha_cache;
        auto resolve_sha256_cached = [&](const std::string& raw_path) -> std::string {
            if (raw_path.empty()) return {};
            const std::string key = sentinel::policy::UiAllowlist::normalize_path(raw_path);
            std::error_code ec;
            const std::filesystem::path p(raw_path);
            if (!std::filesystem::exists(p, ec) || ec || !std::filesystem::is_regular_file(p, ec) || ec) return {};
            HANDLE hf = CreateFileW(p.c_str(), GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hf == INVALID_HANDLE_VALUE) return {};
            BY_HANDLE_FILE_INFORMATION bfi{};
            const bool got_id = (GetFileInformationByHandle(hf, &bfi) != FALSE);
            CloseHandle(hf);
            if (!got_id) return {};
            const std::uint64_t sz = (static_cast<std::uint64_t>(bfi.nFileSizeHigh) << 32) | bfi.nFileSizeLow;
            const std::uint64_t mtime = (static_cast<std::uint64_t>(bfi.ftLastWriteTime.dwHighDateTime) << 32) |
                                        bfi.ftLastWriteTime.dwLowDateTime;
            if (const auto it = sha_cache.find(key); it != sha_cache.end() &&
                it->second.vol_serial == bfi.dwVolumeSerialNumber &&
                it->second.idx_high == bfi.nFileIndexHigh &&
                it->second.idx_low == bfi.nFileIndexLow &&
                it->second.size == sz && it->second.mtime == mtime && !it->second.sha256.empty()) {
                return it->second.sha256;
            }
            sentinel::Sha256Digest dig{};
            if (!sentinel::crypto::sha256_file(p, dig)) return {};
            const std::string hex = sentinel::crypto::to_hex(dig);
            if (sha_cache.size() >= 512) sha_cache.clear();
            sha_cache[key] = HashCacheEntry{
                bfi.dwVolumeSerialNumber, bfi.nFileIndexHigh, bfi.nFileIndexLow, sz, mtime, hex};
            return hex;
        };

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
            std::size_t sdk_obs_this_tick = 0;
            constexpr std::size_t kMaxSdkObsPerTick = 4; // Keep live Protect loop deterministic & low-latency
            while (bus.pop(ev, 0)) {
                processed_any = true;
                // Enrich missing SHA-256 on service side (cached by path+size+mtime) so UI & allowlist
                // operate on verified file identity without weakening Fail-Closed checks.
                if (ev.sha256_hex.empty() && !ev.image_path.empty()) {
                    ev.sha256_hex = resolve_sha256_cached(ev.image_path);
                }
                // Tag potential screenshot-capture module loads for correlation visibility
                {
                    std::string low_det = sentinel::policy::UiAllowlist::normalize_path(ev.detail);
                    if (low_det.find("imageload") != std::string::npos &&
                        (low_det.find("dxgi.dll") != std::string::npos ||
                         low_det.find("gdi32full.dll") != std::string::npos ||
                         low_det.find("windowscodecs.dll") != std::string::npos)) {
                        ev.detail += " [ScreenCaptureContext]";
                    }
                }
                // Wire live Sysmon EID 8 / non-routine EID 10 into WindowsSensorSuite's RWX delta
                // correlator with source PID/name and target creation_time_ft (prevents PID reuse).
                if (ev.target_pid != 0 &&
                    (ev.detail.find("CreateRemoteThread") != std::string::npos ||
                     (ev.detail.find("ProcessAccess") != std::string::npos &&
                      ev.detail.find("(Routine)") == std::string::npos))) {
                    sentinel::ProcessIdentity tgt_id{};
                    (void)sentinel::enforcement::EnforcementEngine::query_live_process_identity(ev.target_pid, tgt_id);
                    sensors.record_external_mem_access(
                        ev.target_pid, ev.timestamp_unix_ms, ev.pid, ev.process_name, tgt_id.creation_time_ft);
                }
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

                // Correct security order:
                // 1. Evaluate identity & behavior (engine.evaluate above)
                // 2. Check persistent UI allowlist (SHA-256 + path)
                // 3. Hard security rules ALWAYS take precedence over user allowlist!
                // 4. Execute resulting policy decision
                // 5. Record actual unmodified outcome into Evidence Vault
                const bool allowlisted = !ev.sha256_hex.empty() && !ev.image_path.empty() &&
                                         ui_allowlist.is_allowed(ev.sha256_hex, ev.image_path);
                if (allowlisted && !assessment.hard_rule_triggered) {
                    assessment.immune_state = sentinel::ImmuneState::S1_Orientation;
                    assessment.process_immune_state = sentinel::ImmuneState::S1_Orientation;
                    assessment.recommended_action = sentinel::PolicyAction::Allow;
                    assessment.authorized_action = sentinel::PolicyAction::Allow;
                }

                const auto enf_res = enforcer.execute(
                    assessment.authorized_action, mode, target_id, ev.process_name, ev.image_path,
                    assessment.hard_rule_id.empty() ? "POLICY" : assessment.hard_rule_id, ev.sequence,
                    remote_ip, remote_port, proto);
                assessment.executed_action = enf_res.executed_action;
                assessment.action_state = enf_res.action_state;
                assessment.enforcement_outcome = enf_res.outcome;
                assessment.enforcement_detail = (allowlisted && !assessment.hard_rule_triggered && enf_res.detail.empty())
                    ? "Pre-execution allowlist match (SHA-256 + path)"
                    : enf_res.detail;
                assessment.primary_path = ev.image_path;
                assessment.primary_sha256 = ev.sha256_hex;

                const std::string low_proc = sentinel::policy::UiAllowlist::normalize_path(ev.process_name);
                const std::string low_det = sentinel::policy::UiAllowlist::normalize_path(ev.detail);
                const bool is_self_runtime_io =
                    !assessment.hard_rule_triggered &&
                    (low_proc == "na_ais_service.exe" || low_proc == "na_ais_collector.exe" || low_proc == "na_ais_watchdog.exe") &&
                    (low_det.find("eid 11 filecreate") != std::string::npos) &&
                    (low_det.find("\\programdata\\na-ais\\runtime\\") != std::string::npos);
                if (!(allowlisted && !assessment.hard_rule_triggered) && !is_self_runtime_io) {
                    recent.push_back(assessment);
                    if (recent.size() > 32) recent.erase(recent.begin());
                }

                // Feed Windows SensoryEvent through the official TATARUS SDK v4.0.0 Domain Adapter
                // Bounded per-tick budget prevents initial sensor bursts from stalling live protection!
                if (sdk_obs_this_tick < kMaxSdkObsPerTick || assessment.kind == sentinel::EvidenceKind::ConfirmedRuleViolation) {
                    (void)tatarus_sdk.observe_event(ev, assessment.combined_risk_score);
                    ++sdk_obs_this_tick;
                }
                // Strictly validated outcomes ONLY (never Sentinel's own AI hypotheses!)
                if (assessment.kind == sentinel::EvidenceKind::ConfirmedRuleViolation) {
                    tatarus_sdk.record_validated_outcome(ev, true, assessment.hard_rule_id.empty() ? "CONFIRMED_RULE_VIOLATION" : assessment.hard_rule_id);
                } else if (ev.authorized_by_policy && !ev.revoked) {
                    tatarus_sdk.record_validated_outcome(ev, false, "AUTHORIZED_POLICY_CONTEXT");
                }

                auto sanitize_kv = [](std::string_view s, std::size_t max_len) {
                    std::string out;
                    out.reserve(std::min(s.size(), max_len));
                    for (char ch : s) {
                        if (out.size() >= max_len) break;
                        if (ch == ';' || ch == '\r' || ch == '\n' || ch == '=') out.push_back('_');
                        else out.push_back(ch);
                    }
                    return out;
                };
                std::ostringstream payload;
                payload << "sensor=" << sentinel::to_string(ev.sensor)
                        << ";pid=" << ev.pid
                        << ";ct=" << ev.creation_time_ft
                        << ";proc=" << sanitize_kv(ev.process_name, 128);
                if (!ev.image_path.empty()) {
                    payload << ";path=" << sanitize_kv(ev.image_path, 260);
                }
                if (!ev.sha256_hex.empty()) {
                    payload << ";sha256=" << sanitize_kv(ev.sha256_hex, 64);
                }
                if (ev.net_endpoint.valid) {
                    payload << ";ep=" << sanitize_kv(ev.net_endpoint.protocol, 8)
                            << ":" << sanitize_kv(ev.net_endpoint.remote_ip, 64)
                            << ":" << ev.net_endpoint.remote_port;
                }
                payload << ";trust=" << sentinel::to_string(ev.trust_status)
                        << ";state=" << sentinel::to_string(assessment.immune_state)
                        << ";pstate=" << sentinel::to_string(assessment.process_immune_state)
                        << ";risk=" << assessment.combined_risk_score
                        << ";rec=" << sentinel::to_string(assessment.recommended_action)
                        << ";exec=" << sentinel::to_string(assessment.executed_action)
                        << ";astate=" << sentinel::to_string(assessment.action_state)
                        << ";outcome=" << sentinel::to_string(assessment.enforcement_outcome);
                if (!ev.detail.empty()) {
                    payload << ";detail=" << sanitize_kv(ev.detail, 160);
                }
                const auto rec = vault.append(ev.timestamp_unix_ms, sentinel::to_string(assessment.kind), payload.str(), ev.received_unix_ms);
                if (rec.sequence > 0) {
                    const auto outbox_path = runtime_dir / "collector_outbox.tsv";
                    (void)drain_collector_outbox(outbox_path, key_mgr.active_key());
                    if (forward_authenticated_envelope(rec, key_mgr.active_key(), outbox_path)) {
                        collector_online = true;
                        last_collector_ok_ms = static_cast<std::uint64_t>(GetTickCount64());
                    }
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
                    const auto outbox_path = runtime_dir / "collector_outbox.tsv";
                    (void)drain_collector_outbox(outbox_path, key_mgr.active_key());
                    if (forward_authenticated_envelope(rec, key_mgr.active_key(), outbox_path)) {
                        collector_online = true;
                        last_collector_ok_ms = static_cast<std::uint64_t>(GetTickCount64());
                    }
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

            if (!collector_online) {
                const auto check_ms = static_cast<std::uint64_t>(GetTickCount64());
                if (WaitNamedPipeW(L"\\\\.\\pipe\\NaAisCollector", 50) != FALSE) {
                    collector_online = true;
                    last_collector_ok_ms = check_ms;
                } else if (last_collector_ok_ms > 0 && check_ms >= last_collector_ok_ms &&
                           (check_ms - last_collector_ok_ms) <= 5000) {
                    // Grace window avoids false offline flaps when the pipe instance is briefly busy.
                    collector_online = true;
                }
            }

            if (tick == 1 || (tick % 40 == 0)) {
                tatarus_sdk.run_idle_cycle(8);
                (void)vault.export_offhost_pin(runtime_dir / "offhost_pin.json");
            }
            sdk_status = tatarus_sdk.status();

            const std::string json = build_live_json(
                snap, engine, enforcer, vault, bus, recent, tick, current_working_set_kb(),
                interval_ms, resume_status, vault_write_errors, checkpoint_errors,
                policy_status, q_manifest_ok, etw, sysmon_reader, fusion, sdk_status, collector_online, ui_allowlist, net_pol);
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
            // Write compact HMAC-authenticated atomic heartbeat for out-of-process sentinel_watchdog.exe
            {
                sentinel::ProcessIdentity self_id{};
                (void)sentinel::enforcement::EnforcementEngine::query_live_process_identity(GetCurrentProcessId(), self_id);
                const std::string hb_body = std::to_string(snap.timestamp_unix_ms) + "|" +
                                            std::to_string(self_id.pid) + "|" +
                                            std::to_string(self_id.creation_time_ft) + "|" +
                                            std::string(sentinel::to_string(mode)) + "|" +
                                            std::to_string(enforcer.suspended_count());
                sentinel::Sha256Digest hb_mac{};
                const bool mac_ok = sentinel::crypto::hmac_sha256(
                    key_mgr.active_key(),
                    std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(hb_body.data()), hb_body.size()),
                    hb_mac);
                const auto hb_tmp = runtime_dir / "service_heartbeat.txt.tmp";
                const auto hb_path = runtime_dir / "service_heartbeat.txt";
                std::ofstream hbout(hb_tmp, std::ios::binary | std::ios::trunc);
                if (hbout.is_open()) {
                    hbout << hb_body;
                    if (mac_ok) hbout << "|" << sentinel::crypto::to_hex(hb_mac);
                    hbout << "\n";
                    hbout.close();
                    MoveFileExW(hb_tmp.c_str(), hb_path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
                }
            }

            if (max_ticks > 0 && tick >= max_ticks) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(interval_ms));
        }

        control_pipe.stop();
        sysmon_reader.stop();
        etw.stop();
        bus.shutdown();
        const bool sdk_saved = tatarus_sdk.save_state(sdk_state_dir);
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
                  << " | SDK_Saved=" << (sdk_saved ? "true" : "false")
                  << " | RAM_KB=" << current_working_set_kb() << std::endl;
        return (vault_write_errors == 0 && checkpoint_errors == 0) ? 0 : 6;
    };

    if (run_scm) {
        std::cout << "[SCM] Starting REAL Sentinel runtime under Windows Service Control Manager..." << std::endl;
        return sentinel::service::run_as_scm_service(run_runtime);
    }
    return run_runtime(g_running);
}
