#pragma once

#include "../core/sentinel_types.hpp"

#include <cstdint>
#include <deque>
#include <filesystem>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace sentinel::enforcement {

struct EnforcementResult final {
    PolicyAction executed_action = PolicyAction::Allow;
    ActionState action_state = ActionState::Recommended;
    EnforcementOutcome outcome = EnforcementOutcome::NotApplicable;
    std::uint32_t win32_error = 0;
    std::string detail;
    std::string quarantine_id;
    std::string firewall_rule_name;
};

struct QuarantineEntry final {
    std::string quarantine_id;
    std::filesystem::path original_path;
    std::filesystem::path stored_path;
    std::string sha256_hex;
    std::uint64_t file_size = 0;
    std::uint64_t timestamp_unix_ms = 0;
    std::string trigger_rule;
    std::uint64_t event_id = 0;
    std::string status; // QUARANTINED / RESTORED / CORRUPTED
    std::string record_hmac_hex;
};

class EnforcementEngine final {
public:
    explicit EnforcementEngine(
        std::filesystem::path quarantine_dir = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\runtime\\quarantine",
        std::vector<std::uint8_t> hmac_key = {});

    // Reloads persistent authenticated quarantine manifest after restart
    [[nodiscard]] bool load_quarantine_manifest();

    // Captures live immutable process identity (PID + creation FILETIME + image path)
    [[nodiscard]] static bool query_live_process_identity(std::uint32_t pid, ProcessIdentity& out) noexcept;

    [[nodiscard]] EnforcementResult execute(PolicyAction authorized_action,
                                            OperatingMode mode,
                                            const ProcessIdentity& target_identity,
                                            const std::string& process_name,
                                            const std::filesystem::path& target_file = {},
                                            const std::string& trigger_rule = "POLICY",
                                            std::uint64_t event_id = 0,
                                            const std::string& remote_ip = {},
                                            std::uint16_t remote_port = 0,
                                            const std::string& protocol = "TCP");

    // Real, reversible OS-level process suspension with strict ProcessIdentity check
    [[nodiscard]] EnforcementResult suspend_process(const ProcessIdentity& expected_identity,
                                                    const std::string& process_name);
    [[nodiscard]] EnforcementResult resume_process(std::uint32_t pid);

    // Persistent transactional file quarantine (rejects reparse points; pre-restore hash check!)
    [[nodiscard]] EnforcementResult quarantine_file(const std::filesystem::path& path,
                                                    const std::string& trigger_rule = "POLICY",
                                                    std::uint64_t event_id = 0,
                                                    const std::string& expected_sha256_hex = {});
    [[nodiscard]] EnforcementResult restore_file(const std::string& quarantine_id,
                                                 bool policy_allows_restore = true);

    // Real reversible Windows Firewall IPv4/IPv6 blocking using Sentinel-owned tagged rules (TAS120_*)
    // Binds to program=<image_path> when supplied to avoid collateral blocking of legitimate apps!
    [[nodiscard]] EnforcementResult block_network_target(const std::string& remote_ip,
                                                         std::uint16_t remote_port,
                                                         const std::string& protocol,
                                                         const std::string& tag,
                                                         const std::filesystem::path& app_path = {});
    [[nodiscard]] EnforcementResult unblock_network_rule(const std::string& rule_name);

    [[nodiscard]] bool is_suspended(std::uint32_t pid) const noexcept;
    [[nodiscard]] std::size_t suspended_count() const noexcept;
    [[nodiscard]] std::size_t quarantined_count() const noexcept;
    [[nodiscard]] std::vector<QuarantineEntry> list_quarantined() const;
    [[nodiscard]] std::size_t active_firewall_rules_count() const noexcept;

    // Anti-self-DoS circuit breaker & rollback for automatic destructive enforcement actions
    void set_max_auto_actions_per_minute(std::size_t limit) noexcept;
    void reset_circuit_breaker() noexcept;
    [[nodiscard]] std::size_t rollback_suspended_processes() noexcept;
    [[nodiscard]] bool circuit_breaker_tripped() const noexcept;
    [[nodiscard]] std::uint64_t circuit_breaker_trips() const noexcept;
    [[nodiscard]] std::uint64_t circuit_breaker_rollbacks() const noexcept;

private:
    bool allow_auto_action_locked(std::uint64_t now_ms) noexcept;
    std::size_t rollback_all_suspended_locked() noexcept;
    bool persist_suspended_ledger_locked() const noexcept;
    bool persist_manifest_locked() const;
    bool append_wal_durable_locked(const std::string& phase,
                                   const std::string& qid,
                                   const std::string& orig,
                                   const std::string& stored,
                                   const std::string& sha256) const noexcept;
    std::string compute_entry_hmac(const QuarantineEntry& e) const;

    mutable std::mutex mutex_;
    std::filesystem::path quarantine_dir_;
    std::filesystem::path manifest_path_;
    std::filesystem::path wal_path_;
    std::filesystem::path suspended_ledger_path_;
    std::vector<std::uint8_t> hmac_key_;
    std::unordered_map<std::uint32_t, ProcessIdentity> suspended_procs_;
    std::unordered_map<std::string, QuarantineEntry> quarantined_;
    std::vector<std::string> owned_firewall_rules_;
    std::uint64_t next_q_id_ = 1;
    std::size_t max_auto_actions_per_min_ = 5;
    std::deque<std::uint64_t> recent_auto_action_ms_;
    bool circuit_breaker_tripped_ = false;
    std::uint64_t circuit_breaker_trips_ = 0;
    std::uint64_t circuit_breaker_rollbacks_ = 0;
};

} // namespace sentinel::enforcement
