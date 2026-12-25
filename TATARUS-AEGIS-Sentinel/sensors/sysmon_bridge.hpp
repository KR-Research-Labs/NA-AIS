#pragma once

#include "../core/event_bus.hpp"
#include "../core/sentinel_types.hpp"

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>

namespace sentinel::sensors {

// Decoded strongly-typed Sysmon Operational event
struct SysmonEvent final {
    std::uint32_t event_id = 0;         // 1, 3, 5, 7, 8, 10, 11, 12, 13, 14, 22, 23, 25, 26
    std::uint64_t record_id = 0;
    std::uint64_t timestamp_unix_ms = 0;
    std::string process_guid;
    std::uint32_t process_id = 0;
    std::string image;
    std::uint32_t parent_process_id = 0;
    std::string parent_image;
    std::string image_loaded;
    bool signed_flag = false;
    std::string signature_status;
    std::string source_process_guid;
    std::uint32_t source_process_id = 0;
    std::string source_image;
    std::string target_process_guid;
    std::uint32_t target_process_id = 0;
    std::string target_image;
    std::string granted_access;
    std::string call_trace;
    std::string start_address;
    std::string start_module;
    std::string target_filename;
    std::string target_object;
    std::string reg_details;
    std::string event_type;
    std::string query_name;
    std::string query_results;
    std::string destination_ip;
    std::uint16_t destination_port = 0;
    std::string protocol;
    std::string tamper_type;
    std::string hashes;
};

// 1. Parses Sysmon Event XML into SysmonEvent
class SysmonEventDecoder final {
public:
    [[nodiscard]] static bool decode_xml(const std::wstring& xml, SysmonEvent& out) noexcept;
};

// 2. Correlates Sysmon ProcessGuid <-> (PID, FILETIME, image_path, SHA-256, Authenticode trust, CLR/JIT state)
class ProcessIdentityResolver final {
public:
    struct CachedIdentity final {
        std::uint32_t pid = 0;
        std::uint64_t creation_time_ft = 0;
        std::string image_path;
        std::string sha256_hex;
        bool is_signed = false;
        bool signature_valid = false;
        bool trusted_publisher = false;
        TrustStatus trust_status = TrustStatus::Unknown;
        bool jit_runtime_loaded = false; // True when clr.dll / coreclr.dll / mscorwks.dll loaded
    };

    void record_from_eid1(const SysmonEvent& ev);
    void mark_jit_runtime(const std::string& guid, std::uint32_t pid) noexcept;
    [[nodiscard]] CachedIdentity resolve(const std::string& guid, std::uint32_t pid, const std::string& fallback_image);
    void forget_guid(const std::string& guid);

    // Shared cross-sensor offline trust verifier (embedded Authenticode + Windows catalog CryptCATAdmin).
    // Used by BOTH SysmonEventReader and WindowsSensorSuite so identical PID+CT never flip trust_status.
    [[nodiscard]] static bool verify_image_trust_offline(const std::string& path_utf8,
                                                         bool& is_signed,
                                                         bool& sig_valid,
                                                         bool& trusted_pub) noexcept;

    // Per-frame CLR/JIT validation: clr.dll/coreclr.dll alone is NEVER a blanket exception!
    [[nodiscard]] static std::uint64_t extract_unknown_frame_address(const std::string& trace_raw) noexcept;
    [[nodiscard]] static bool verify_jit_exec_region(std::uint32_t pid, std::uint64_t addr) noexcept;
    [[nodiscard]] static bool is_verified_clr_jit_frame(bool clr_loaded,
                                                        std::uint32_t src_pid,
                                                        const std::string& call_trace) noexcept;

    // Same-edge deduplication helper for EID 10 ProcessAccess (5000ms window)
    [[nodiscard]] std::uint32_t record_edge_hit(const std::string& edge_key, std::uint64_t ts_ms) noexcept;

private:
    static std::uint64_t query_live_creation_time_ft(std::uint32_t pid) noexcept;
    static std::string extract_sha256_from_hashes(const std::string& hashes) noexcept;
    std::mutex mu_;
    std::unordered_map<std::string, CachedIdentity> by_guid_;
    std::unordered_map<std::uint32_t, std::uint64_t> by_pid_;
    std::unordered_map<std::string, std::tuple<bool, bool, bool, std::string>> path_trust_cache_;
    std::unordered_map<std::uint32_t, bool> pid_jit_cache_;
    std::unordered_map<std::string, std::pair<std::uint64_t, std::uint32_t>> edge_dedup_;
};

// 3. Converts decoded SysmonEvent into NERVUS-compatible SensoryEvent (NO hard rule overrides!)
class NervusSysmonAdapter final {
public:
    [[nodiscard]] static SensoryEvent to_sensory_event(
        const SysmonEvent& sev,
        ProcessIdentityResolver& resolver,
        std::uint64_t seq) noexcept;
};

// 4. Evaluates sensor health, drop rates, and fusion telemetry
struct FusionStats final {
    std::uint64_t polling_events = 0;
    std::uint64_t etw_events = 0;
    std::uint64_t sysmon_events = 0;
    std::uint64_t fused_delivered = 0;
    std::uint64_t render_errors = 0;
    std::uint64_t decode_errors = 0;
    std::uint64_t bus_dropped = 0;
};

class TelemetryQualityMonitor final {
public:
    void set_sysmon_health(SensorHealth h, std::string note);
    void record_sysmon_event(bool ok) noexcept;
    void record_render_error() noexcept;
    void record_bus_drop() noexcept;
    [[nodiscard]] SensorHealth health() const noexcept { return health_.load(); }
    [[nodiscard]] std::string note() const;
    [[nodiscard]] FusionStats snapshot() const noexcept;

private:
    std::atomic<SensorHealth> health_{SensorHealth::Inactive};
    std::atomic<std::uint64_t> sysmon_events_{0};
    std::atomic<std::uint64_t> render_errors_{0};
    std::atomic<std::uint64_t> decode_errors_{0};
    std::atomic<std::uint64_t> bus_dropped_{0};
    mutable std::mutex note_mu_;
    std::string note_{"Not started"};
};

// 5. Coordinates Polling + ETW + Sysmon sensory sources into NativeEventBus
class SensorFusionEngine final {
public:
    explicit SensorFusionEngine(core::NativeEventBus& bus) noexcept : bus_(bus) {}
    bool publish_polling(const SensoryEvent& ev) noexcept;
    bool publish_sysmon(const SensoryEvent& ev) noexcept;
    [[nodiscard]] std::uint64_t polling_count() const noexcept { return polling_count_.load(); }
    [[nodiscard]] std::uint64_t sysmon_count() const noexcept { return sysmon_count_.load(); }
    [[nodiscard]] std::uint64_t dropped_count() const noexcept { return dropped_count_.load(); }

private:
    core::NativeEventBus& bus_;
    std::atomic<std::uint64_t> polling_count_{0};
    std::atomic<std::uint64_t> sysmon_count_{0};
    std::atomic<std::uint64_t> dropped_count_{0};
};

// 6. Native Windows Event Log API subscriber (EvtSubscribe -> Decoder -> Adapter -> Fusion)
class SysmonEventReader final {
public:
    SysmonEventReader(core::NativeEventBus& bus, SensorFusionEngine& fusion) noexcept;
    ~SysmonEventReader() noexcept;

    SysmonEventReader(const SysmonEventReader&) = delete;
    SysmonEventReader& operator=(const SysmonEventReader&) = delete;

    [[nodiscard]] bool start() noexcept;
    void stop() noexcept;

    [[nodiscard]] SensorHealth health() const noexcept { return monitor_.health(); }
    [[nodiscard]] std::uint64_t events_received() const noexcept { return events_received_.load(); }
    [[nodiscard]] std::uint64_t render_errors() const noexcept { return monitor_.snapshot().render_errors; }
    [[nodiscard]] std::uint64_t decode_errors() const noexcept { return monitor_.snapshot().decode_errors; }
    [[nodiscard]] std::uint64_t queue_dropped() const noexcept { return monitor_.snapshot().bus_dropped; }
    [[nodiscard]] std::string status_note() const { return monitor_.note(); }

private:
    static unsigned long __stdcall callback_trampoline(
        int action, void* user_context, void* event_handle) noexcept;
    void handle_event(void* event_handle) noexcept;

    core::NativeEventBus& bus_;
    SensorFusionEngine& fusion_;
    ProcessIdentityResolver resolver_;
    TelemetryQualityMonitor monitor_;
    void* subscription_handle_ = nullptr;
    std::atomic<bool> active_{false};
    std::atomic<std::uint64_t> seq_{1};
    std::atomic<std::uint64_t> events_received_{0};
};

} // namespace sentinel::sensors
