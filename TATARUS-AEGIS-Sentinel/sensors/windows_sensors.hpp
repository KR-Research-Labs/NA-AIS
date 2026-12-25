#pragma once

#include "../core/sentinel_types.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace sentinel::sensors {

struct RwxRegionInfo final {
    std::uint64_t base_addr = 0;
    std::uint64_t region_size = 0;
    std::uint32_t protect = 0;
    std::uint64_t sample_hash = 0; // FNV-1a 64-bit fingerprint of first <=4KB (computed only on transition)
};

struct RwxDeltaResult final {
    std::uint32_t total_rwx = 0;
    std::uint32_t unchanged = 0;
    std::uint32_t new_regions = 0;
    std::uint32_t prot_changed = 0;
    bool cross_process_impact = false;
    bool is_state_transition() const noexcept { return new_regions > 0 || prot_changed > 0; }
};

struct SensorSnapshot final {
    std::uint64_t timestamp_unix_ms = 0;
    std::uint64_t monotonic_ns = 0;
    std::vector<ProcessRecord> processes;
    std::vector<NetworkRecord> connections;
    std::vector<DeviceRecord> devices;
    std::vector<std::string> remote_admin_sessions;
    std::vector<std::string> persistence_entries;
    std::vector<SensoryEvent> new_events;
    std::array<SensorStatusSnapshot, static_cast<std::size_t>(SensorId::Count)> statuses{};
};

class WindowsSensorSuite final {
public:
    WindowsSensorSuite();

    // Sets the path to Sentinel's own executable and config for tamper self-checking.
    void set_self_integrity_targets(const std::filesystem::path& exe_path,
                                    const std::filesystem::path& config_path);

    // Captures one real read-only telemetry pass across all 7 NERVUS sensors.
    [[nodiscard]] SensorSnapshot collect();

    // Returns true if the given process name is a protected critical Windows process.
    [[nodiscard]] static bool is_critical_windows_process(std::string_view name) noexcept;

    // Pure state-delta classifier comparing previous vs. current private RWX regions for one PID+CT.
    [[nodiscard]] static RwxDeltaResult classify_rwx_delta(
        const std::unordered_map<std::uint64_t, RwxRegionInfo>& prev,
        const std::unordered_map<std::uint64_t, RwxRegionInfo>& curr,
        bool recent_external_access) noexcept;

    // Live cross-process memory-access correlation (fed by Sysmon EID 8 / EID 10 events).
    struct ExternalAccessRecord final {
        std::uint64_t timestamp_ms = 0;
        std::uint32_t source_pid = 0;
        std::string source_proc;
        std::uint64_t target_creation_time_ft = 0;
    };
    void record_external_mem_access(std::uint32_t target_pid,
                                    std::uint64_t ts_ms,
                                    std::uint32_t source_pid = 0,
                                    std::string source_proc = {},
                                    std::uint64_t target_creation_time_ft = 0) noexcept;
    [[nodiscard]] bool has_recent_external_mem_access(std::uint32_t target_pid,
                                                      std::uint64_t now_ms,
                                                      std::uint64_t window_ms = 10000ULL,
                                                      std::uint64_t target_creation_time_ft = 0) const noexcept;
    [[nodiscard]] bool query_recent_external_mem_access(std::uint32_t target_pid,
                                                        std::uint64_t target_creation_time_ft,
                                                        std::uint64_t now_ms,
                                                        ExternalAccessRecord& out,
                                                        std::uint64_t window_ms = 10000ULL) const noexcept;

    // Optional: authorize a device instance ID or maintenance window note.
    void set_maintenance_window_active(bool active) noexcept { maintenance_window_ = active; }
    [[nodiscard]] bool maintenance_window_active() const noexcept { return maintenance_window_; }

    // Policy-driven network rule violations detected directly by the real Windows network sensor
    void add_blocked_network_port(std::uint16_t port) { blocked_ports_.insert(port); }
    void add_blocked_network_ip(const std::string& ip) { if (!ip.empty()) blocked_ips_.insert(ip); }
    void clear_blocked_network_ports() noexcept { blocked_ports_.clear(); }
    void clear_blocked_network_ips() noexcept { blocked_ips_.clear(); }

private:
    void collect_processes(SensorSnapshot& snap);
    void collect_memory_integrity(SensorSnapshot& snap);
    void collect_network(SensorSnapshot& snap);
    void collect_devices(SensorSnapshot& snap);
    void collect_remote_admin(SensorSnapshot& snap);
    void collect_persistence(SensorSnapshot& snap);
    void collect_tamper(SensorSnapshot& snap);

    std::uint64_t next_seq_ = 1;
    std::unordered_map<std::uint32_t, ProcessRecord> known_procs_;
    std::unordered_set<std::string> known_conn_keys_;
    std::unordered_set<std::string> known_device_ids_;
    std::unordered_set<std::string> known_persistence_;
    std::unordered_set<std::uint16_t> blocked_ports_;
    std::unordered_set<std::string> blocked_ips_;
    std::unordered_map<std::string, std::uint64_t> conn_counts_;
    std::unordered_map<std::string, std::string> file_hash_cache_;
    std::unordered_map<std::string, bool> file_sig_cache_;
    // Bounded per-(pid:creation_time_ft) RWX region snapshot cache for state-delta detection.
    // rwx_baselined_ retains zero-baselines so a process scanned with 0 RWX regions is
    // accurately flagged as a new transition when its first RWX region later appears.
    std::unordered_map<std::string, std::unordered_map<std::uint64_t, RwxRegionInfo>> rwx_snapshots_;
    std::unordered_set<std::string> rwx_baselined_;
    mutable std::mutex ext_access_mu_;
    std::unordered_map<std::uint32_t, ExternalAccessRecord> recent_external_access_;
    std::array<SensorStatusSnapshot, static_cast<std::size_t>(SensorId::Count)> statuses_{};

    std::filesystem::path self_exe_path_;
    std::filesystem::path self_cfg_path_;
    std::string baseline_exe_hash_;
    std::string baseline_cfg_hash_;
    std::size_t mem_cursor_ = 0; // Fair round-robin memory scan cursor
    bool maintenance_window_ = false;
    bool initialized_ = false;
};

} // namespace sentinel::sensors
