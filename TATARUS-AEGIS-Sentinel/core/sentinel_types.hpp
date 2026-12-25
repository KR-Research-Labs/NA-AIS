#pragma once

#include "sentinel_version.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace sentinel {

enum class OperatingMode : std::uint8_t {
    Observe = 0,
    Alert = 1,
    Protect = 2,
    Containment = 3,
    Recovery = 4
};

enum class ImmuneState : std::uint8_t {
    S0_Homeostasis = 0,
    S1_Orientation = 1,
    S2_Suspicion = 2,
    S3_Defense = 3,
    S4_Containment = 4,
    S5_Recovery = 5
};

enum class SensorId : std::uint8_t {
    Process = 0,
    MemoryIntegrity = 1,
    Network = 2,
    Device = 3,
    RemoteAdmin = 4,
    Persistence = 5,
    Tamper = 6,
    Count = 7
};

enum class SensorHealth : std::uint8_t {
    Active = 0,
    Degraded = 1,
    Unavailable = 2,
    Error = 3,
    Inactive = 4
};

enum class ThreatDomain : std::uint8_t {
    ProcessIntegrity = 0,
    MemoryIntegrity = 1,
    NetworkActivity = 2,
    DeviceIntegrity = 3,
    RemoteAdmin = 4,
    Persistence = 5,
    Tamper = 6,
    DataExfiltration = 7,
    Count = 8
};

enum class EvidenceKind : std::uint8_t {
    Observation = 0,
    StatisticalAnomaly = 1,
    AiHypothesis = 2,
    ConfirmedRuleViolation = 3
};

// Strict separation of digital signature from authorization (P0 Section 10)
enum class TrustStatus : std::uint8_t {
    Unknown = 0,
    Signed = 1,
    SignatureValid = 2,
    TrustedPublisher = 3,
    AuthorizedContext = 4,
    BehaviorValidated = 5,
    Revoked = 6
};

enum class PolicyAction : std::uint8_t {
    Allow = 0,
    Monitor = 1,
    Alert = 2,
    RequireReview = 3,
    Quarantine = 4,
    ContainProcess = 5,
    BlockNetwork = 6,
    RecoverySafeMode = 7
};

// Strict 8-state action lifecycle (P0 Section 6)
enum class ActionState : std::uint8_t {
    Recommended = 0,
    PolicyApproved = 1,
    ExecutionPending = 2,
    Executed = 3,
    Verified = 4,
    Failed = 5,
    RolledBack = 6,
    NotSupported = 7
};

enum class EnforcementOutcome : std::uint8_t {
    NotApplicable = 0,
    DryRunObserve = 1,
    Succeeded = 2,
    BlockedBySafetyGuard = 3,
    FailedAccessDenied = 4,
    FailedOsError = 5,
    FailedIdentityMismatch = 6,
    NotImplementedInUserMode = 7
};

using Sha256Digest = std::array<std::uint8_t, 32>;

// Immutable process identity preventing PID-reuse race conditions (P0 Section 6)
struct ProcessIdentity final {
    std::uint32_t pid = 0;
    std::uint64_t creation_time_ft = 0; // Win32 FILETIME (100-ns since 1601)
    std::uint32_t session_id = 0;
    std::string image_path;
    std::string user_context;
    std::string sha256_hex;
    TrustStatus trust_status = TrustStatus::Unknown;

    [[nodiscard]] bool matches(const ProcessIdentity& other) const noexcept {
        if (pid == 0 || pid != other.pid) return false;
        if (creation_time_ft != 0 && other.creation_time_ft != 0 &&
            creation_time_ft != other.creation_time_ft) return false;
        if (!sha256_hex.empty() && !other.sha256_hex.empty() &&
            sha256_hex != other.sha256_hex) return false;
        return true;
    }

    // Strict identity match required for enforcement actions (suspend/resume/recovery).
    // Never treats missing creation_time_ft as a match.
    [[nodiscard]] bool matches_strict(const ProcessIdentity& other) const noexcept {
        if (pid == 0 || pid != other.pid) return false;
        if (creation_time_ft == 0 || other.creation_time_ft == 0 ||
            creation_time_ft != other.creation_time_ft) return false;
        if (!sha256_hex.empty() && !other.sha256_hex.empty() &&
            sha256_hex != other.sha256_hex) return false;
        return true;
    }

    [[nodiscard]] std::string stable_key() const {
        return std::to_string(pid) + ":" + std::to_string(creation_time_ft);
    }
};

// Typed network endpoint carried directly on SensoryEvent (no string parsing hacks)
struct NetworkEndpoint final {
    bool valid = false;
    std::string protocol;   // "TCP" or "UDP"
    std::string ip_version; // "IPv4" or "IPv6"
    std::string remote_ip;
    std::uint16_t remote_port = 0;
};

struct SensoryEvent final {
    std::uint64_t sequence = 0;
    std::uint64_t timestamp_unix_ms = 0; // Event occurrence time (UTC ms)
    std::uint64_t received_unix_ms = 0;  // Event bus receive time (UTC ms)
    std::uint64_t monotonic_ns = 0;
    SensorId sensor = SensorId::Process;
    SensorHealth quality = SensorHealth::Active;
    std::uint32_t error_code = 0;
    std::uint32_t pid = 0;
    std::uint32_t parent_pid = 0;
    std::uint64_t creation_time_ft = 0;
    std::uint32_t session_id = 0;
    std::string process_name;
    std::string image_path;
    std::string user_context;
    std::string target;
    NetworkEndpoint net_endpoint{};
    std::string detail;
    std::string source_api;
    std::string sha256_hex;
    bool elevated = false;
    bool is_signed = false;
    bool signature_valid = false;
    bool trusted_publisher = false;
    bool authorized_by_policy = false;
    bool behavior_validated = false;
    bool revoked = false;
    TrustStatus trust_status = TrustStatus::Unknown;
    bool signed_trusted = false;
    bool authorized_context = false; // TRUE ONLY when authorized_by_policy && !revoked
    bool hard_rule_match = false;
    bool is_discrete_impulse = true;
    std::uint32_t target_pid = 0;     // Target PID for directed source->target edges
    std::string causal_edge;          // Directed edge "src_pid:src_img->tgt_pid:tgt_img"
    bool unbacked_calltrace = false;  // True when CallTrace includes UNKNOWN(...) frames
    bool is_impact_evidence = false;  // True only for actual mutation/impact/injection evidence
    std::string hard_rule_id;
    std::array<double, 8> features{};
    double severity_hint = 0.0;
};

struct SensorStatusSnapshot final {
    SensorId sensor = SensorId::Process;
    SensorHealth health = SensorHealth::Inactive;
    std::uint64_t events_collected = 0;
    std::uint64_t errors = 0;
    std::uint64_t dropped = 0;
    std::uint64_t last_update_ms = 0;
    std::string mode_note;
};

struct ProcessRecord final {
    std::uint32_t pid = 0;
    std::uint32_t parent_pid = 0;
    std::uint64_t creation_time_ft = 0;
    std::uint32_t session_id = 0;
    std::string name;
    std::string path;
    std::string user;
    std::string sha256_hex;
    bool elevated = false;
    bool is_signed = false;
    bool signature_valid = false;
    bool trusted_publisher = false;
    bool authorized_by_policy = false;
    bool behavior_validated = false;
    bool revoked = false;
    TrustStatus trust_status = TrustStatus::Unknown;
    bool signed_trusted = false;
    bool critical_system = false;
    std::uint64_t first_seen_ms = 0;
    std::uint64_t last_seen_ms = 0;
};

struct NetworkRecord final {
    std::string protocol;
    std::string ip_version;
    std::string local_addr;
    std::uint16_t local_port = 0;
    std::string remote_addr;
    std::uint16_t remote_port = 0;
    std::string state;
    std::uint32_t pid = 0;
    std::string process_name;
    std::uint64_t seen_count = 0;
    std::uint64_t bytes_sent = 0;
    std::uint64_t bytes_recv = 0;
    std::uint64_t first_seen_ms = 0;
    std::uint64_t last_seen_ms = 0;
};

struct DeviceRecord final {
    std::string category;
    std::string instance_id;
    std::string description;
    std::string hardware_id;
    bool present = true;
    bool authorized = false;
};

struct CorrelationAssessment final {
    std::uint64_t assessment_id = 0;
    std::uint64_t timestamp_unix_ms = 0;
    std::uint64_t monotonic_ns = 0;
    EvidenceKind kind = EvidenceKind::Observation;
    ImmuneState immune_state = ImmuneState::S0_Homeostasis;
    ImmuneState process_immune_state = ImmuneState::S0_Homeostasis;
    ImmuneState session_immune_state = ImmuneState::S0_Homeostasis;
    ImmuneState network_immune_state = ImmuneState::S0_Homeostasis;
    PolicyAction recommended_action = PolicyAction::Allow;
    PolicyAction authorized_action = PolicyAction::Allow;
    PolicyAction executed_action = PolicyAction::Allow;
    ActionState action_state = ActionState::Recommended;
    EnforcementOutcome enforcement_outcome = EnforcementOutcome::NotApplicable;
    std::string enforcement_detail;
    bool hard_rule_triggered = false;
    std::string hard_rule_id;
    std::string summary;
    std::vector<std::string> involved_sensors;
    std::vector<std::uint64_t> triggering_sequences;
    std::vector<std::string> relevant_rules;
    std::array<double, static_cast<std::size_t>(ThreatDomain::Count)> domain_scores{};
    double tatarus_threat_load = 0.0;
    double process_threat_load = 0.0;
    double mycelia_field_anomaly = 0.0;
    double statistical_score = 0.0;
    double combined_risk_score = 0.0; // Uncalibrated composite [0,1]
    double confidence = 0.0;
    double uncertainty = 1.0;
    std::string tacmr_state;
    std::string mycelia_backend;
    std::uint32_t primary_pid = 0;
    std::uint64_t primary_creation_time_ft = 0;
    std::string primary_process;
    std::string primary_path;
    std::string primary_sha256;
};

[[nodiscard]] inline const char* to_string(OperatingMode m) noexcept {
    switch (m) {
        case OperatingMode::Observe: return "Observe";
        case OperatingMode::Alert: return "Alert";
        case OperatingMode::Protect: return "Protect";
        case OperatingMode::Containment: return "Containment";
        case OperatingMode::Recovery: return "Recovery";
    }
    return "Observe";
}

[[nodiscard]] inline const char* to_string(ImmuneState s) noexcept {
    switch (s) {
        case ImmuneState::S0_Homeostasis: return "S0_HOMEOSTASIS";
        case ImmuneState::S1_Orientation: return "S1_ORIENTATION";
        case ImmuneState::S2_Suspicion: return "S2_SUSPICION";
        case ImmuneState::S3_Defense: return "S3_DEFENSE";
        case ImmuneState::S4_Containment: return "S4_CONTAINMENT";
        case ImmuneState::S5_Recovery: return "S5_RECOVERY";
    }
    return "S0_HOMEOSTASIS";
}

[[nodiscard]] inline const char* to_string(SensorId s) noexcept {
    switch (s) {
        case SensorId::Process: return "Process";
        case SensorId::MemoryIntegrity: return "MemoryIntegrity";
        case SensorId::Network: return "Network";
        case SensorId::Device: return "Device";
        case SensorId::RemoteAdmin: return "RemoteAdmin";
        case SensorId::Persistence: return "Persistence";
        case SensorId::Tamper: return "Tamper";
        case SensorId::Count: break;
    }
    return "Unknown";
}

[[nodiscard]] inline const char* to_string(SensorHealth h) noexcept {
    switch (h) {
        case SensorHealth::Active: return "ACTIVE";
        case SensorHealth::Degraded: return "DEGRADED";
        case SensorHealth::Unavailable: return "UNAVAILABLE";
        case SensorHealth::Error: return "ERROR";
        case SensorHealth::Inactive: return "INACTIVE";
    }
    return "INACTIVE";
}

[[nodiscard]] inline const char* to_string(ThreatDomain d) noexcept {
    switch (d) {
        case ThreatDomain::ProcessIntegrity: return "ProcessIntegrity";
        case ThreatDomain::MemoryIntegrity: return "MemoryIntegrity";
        case ThreatDomain::NetworkActivity: return "NetworkActivity";
        case ThreatDomain::DeviceIntegrity: return "DeviceIntegrity";
        case ThreatDomain::RemoteAdmin: return "RemoteAdmin";
        case ThreatDomain::Persistence: return "Persistence";
        case ThreatDomain::Tamper: return "Tamper";
        case ThreatDomain::DataExfiltration: return "DataExfiltration";
        case ThreatDomain::Count: break;
    }
    return "Unknown";
}

[[nodiscard]] inline const char* to_string(EvidenceKind k) noexcept {
    switch (k) {
        case EvidenceKind::Observation: return "OBSERVATION";
        case EvidenceKind::StatisticalAnomaly: return "STATISTICAL_ANOMALY";
        case EvidenceKind::AiHypothesis: return "AI_HYPOTHESIS";
        case EvidenceKind::ConfirmedRuleViolation: return "CONFIRMED_RULE_VIOLATION";
    }
    return "OBSERVATION";
}

[[nodiscard]] inline const char* to_string(TrustStatus t) noexcept {
    switch (t) {
        case TrustStatus::Unknown: return "UNKNOWN";
        case TrustStatus::Signed: return "SIGNED";
        case TrustStatus::SignatureValid: return "SIGNATURE_VALID";
        case TrustStatus::TrustedPublisher: return "TRUSTED_PUBLISHER";
        case TrustStatus::AuthorizedContext: return "AUTHORIZED_CONTEXT";
        case TrustStatus::BehaviorValidated: return "BEHAVIOR_VALIDATED";
        case TrustStatus::Revoked: return "REVOKED";
    }
    return "UNKNOWN";
}

[[nodiscard]] inline const char* to_string(PolicyAction a) noexcept {
    switch (a) {
        case PolicyAction::Allow: return "ALLOW";
        case PolicyAction::Monitor: return "MONITOR";
        case PolicyAction::Alert: return "ALERT";
        case PolicyAction::RequireReview: return "REQUIRE_REVIEW";
        case PolicyAction::Quarantine: return "QUARANTINE";
        case PolicyAction::ContainProcess: return "CONTAIN_PROCESS";
        case PolicyAction::BlockNetwork: return "BLOCK_NETWORK";
        case PolicyAction::RecoverySafeMode: return "RECOVERY_SAFE_MODE";
    }
    return "ALLOW";
}

[[nodiscard]] inline const char* to_string(ActionState s) noexcept {
    switch (s) {
        case ActionState::Recommended: return "RECOMMENDED";
        case ActionState::PolicyApproved: return "POLICY_APPROVED";
        case ActionState::ExecutionPending: return "EXECUTION_PENDING";
        case ActionState::Executed: return "EXECUTED";
        case ActionState::Verified: return "VERIFIED";
        case ActionState::Failed: return "FAILED";
        case ActionState::RolledBack: return "ROLLED_BACK";
        case ActionState::NotSupported: return "NOT_SUPPORTED";
    }
    return "RECOMMENDED";
}

[[nodiscard]] inline const char* to_string(EnforcementOutcome o) noexcept {
    switch (o) {
        case EnforcementOutcome::NotApplicable: return "NOT_APPLICABLE";
        case EnforcementOutcome::DryRunObserve: return "DRY_RUN_OBSERVE";
        case EnforcementOutcome::Succeeded: return "SUCCEEDED";
        case EnforcementOutcome::BlockedBySafetyGuard: return "BLOCKED_BY_SAFETY_GUARD";
        case EnforcementOutcome::FailedAccessDenied: return "FAILED_ACCESS_DENIED";
        case EnforcementOutcome::FailedOsError: return "FAILED_OS_ERROR";
        case EnforcementOutcome::FailedIdentityMismatch: return "FAILED_IDENTITY_MISMATCH";
        case EnforcementOutcome::NotImplementedInUserMode: return "NOT_IMPLEMENTED_USER_MODE";
    }
    return "NOT_APPLICABLE";
}

[[nodiscard]] std::string json_escape(std::string_view input);

} // namespace sentinel
