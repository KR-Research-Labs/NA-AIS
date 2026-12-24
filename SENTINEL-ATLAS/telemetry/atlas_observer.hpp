#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace atlas::telemetry {

struct SysmonStatus final {
    bool installed = false;
    bool operational_log_enabled = false;
    std::string note;
};

struct AssessmentEntry final {
    std::uint64_t id = 0;
    std::uint32_t pid = 0;
    std::uint64_t creation_time_ft = 0;
    std::uint64_t timestamp_ms = 0;
    std::string kind;
    std::string state;
    std::string proc_state;
    double risk = 0.0;
    double tatarus = 0.0;
    double proc_load = 0.0;
    double mycelia = 0.0;
    std::string recommended;
    std::string authorized;
    std::string executed;
    std::string action_state;
    std::string outcome;
    std::string process;
    std::vector<std::string> sensors;
    std::string summary;
};

struct SensorHealthEntry final {
    std::string name;
    std::string health;
    std::string note;
};

struct SentinelLiveObservation final {
    bool live_state_readable = false;
    bool json_strict_valid = false;
    bool schema_valid = false;
    std::string parse_error;
    std::string raw_json;
    std::string version;
    std::string mode;
    std::string etw_health;
    std::string etw_note;
    std::uint64_t max_assessment_id = 0;
    std::uint64_t vault_records = 0;
    std::uint64_t firewall_rules = 0;
    std::vector<SensorHealthEntry> sensors;
    std::vector<AssessmentEntry> assessments;
};

class AtlasObserver final {
public:
    [[nodiscard]] static SysmonStatus check_sysmon() noexcept;
    [[nodiscard]] static SentinelLiveObservation read_sentinel_live_state(
        const std::filesystem::path& live_json_path) noexcept;
    [[nodiscard]] static bool validate_json_strict(
        const std::string& json_text, std::string* error_out = nullptr) noexcept;
    [[nodiscard]] static std::string sensor_health(
        const SentinelLiveObservation& obs, const std::string& name);
};

} // namespace atlas::telemetry
