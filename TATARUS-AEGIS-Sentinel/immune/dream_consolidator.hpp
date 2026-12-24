#pragma once

#include "../adapters/tacmr/tacmr_memory.hpp"
#include "../core/sentinel_types.hpp"

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace sentinel::immune {

// Completed episode snapshot passed from awake organism to isolated Dream substrate
struct CompletedEpisode final {
    std::string context_key;            // e.g. "Network:msedge.exe"
    std::string sensor_name;
    std::uint32_t event_count = 0;
    double max_risk = 0.0;
    double mean_risk = 0.0;
    bool signed_trusted = false;
    bool revoked = false;
    std::uint32_t confirmed_violations = 0;
    std::uint64_t end_step = 0;
};

enum class DreamVerdict {
    InsufficientlyVerified,
    ConsolidatedBenign,
    ConsolidatedAvoidance,
    PoisonAttemptRejected,
    Revoked
};

[[nodiscard]] inline const char* to_string(DreamVerdict v) noexcept {
    switch (v) {
        case DreamVerdict::InsufficientlyVerified: return "INSUFFICIENTLY_VERIFIED";
        case DreamVerdict::ConsolidatedBenign: return "CONSOLIDATED_BENIGN";
        case DreamVerdict::ConsolidatedAvoidance: return "CONSOLIDATED_AVOIDANCE";
        case DreamVerdict::PoisonAttemptRejected: return "POISON_ATTEMPT_REJECTED";
        case DreamVerdict::Revoked: return "REVOKED";
    }
    return "INSUFFICIENTLY_VERIFIED";
}

struct DreamCandidate final {
    std::string context_key;
    std::uint32_t total_episodes = 0;
    std::uint32_t total_violations = 0;
    bool signed_trusted = false;
    DreamVerdict verdict = DreamVerdict::InsufficientlyVerified;
    double calming_factor = 1.0; // Bounded [0.35, 1.0] ONLY for TACMR-validated benign contexts
    std::string reason;
};

struct DreamCycleStats final {
    bool shadow_mode = true;
    bool native_substrate_active = false;
    std::uint64_t cycles_run = 0;
    std::uint64_t episodes_analyzed = 0;
    std::uint64_t native_episodes_consolidated = 0;
    std::uint64_t native_state_hash = 0;
    std::uint64_t native_total_spikes = 0;
    std::string native_sleep_stage = "Wake";
    double last_cycle_ms = 0.0;
    double total_dream_ms = 0.0;
    std::uint64_t candidates_validated_benign = 0;
    std::uint64_t candidates_avoidance = 0;
    std::uint64_t candidates_revoked = 0;
    std::uint64_t poison_attempts_rejected = 0;
    std::uint64_t total_candidates = 0;
    std::uint64_t episodes_dropped = 0;
};

// Isolated Shadow-Mode Dream Consolidator backed by the REAL native
// tatarus::neuro::PersistentNervousSystem episodic consolidation substrate
// (step -> beginEmbodiedAction -> endEmbodiedAction -> endEmbodiedEpisode).
//
// Strict safety invariants (matching TATARUS cortex_arbiter.cpp):
//  - Runs on an isolated substrate copy; awake organism never sleeps.
//  - Never executes real OS enforcement (BlockNetwork/Suspend/Quarantine).
//  - Never modifies network_policy.json or Evidence Vault.
//  - Never validates repeated unverified/unsigned behavior (anti-poisoning).
//  - Explicit revoke_context() immediately drops calming back to 1.0.
class DreamConsolidator final {
public:
    explicit DreamConsolidator(std::uint32_t min_episodes_for_consolidation = 3,
                               std::uint64_t substrate_seed = 20261224ULL,
                               bool shadow_mode = true);
    ~DreamConsolidator();

    DreamConsolidator(const DreamConsolidator&) = delete;
    DreamConsolidator& operator=(const DreamConsolidator&) = delete;

    // Submit a completed episode snapshot from the awake organism (non-blocking copy).
    void enqueue_episode(const CompletedEpisode& ep);

    // Explicitly revoke a previously validated context (e.g., hash change or new violation).
    void revoke_context(const std::string& context_key, tacmr::TacmrImmuneMemory& tacmr);

    // Run one isolated consolidation cycle on the native TATARUS substrate + TACMR gate.
    [[nodiscard]] DreamCycleStats run_consolidation_cycle(
        tacmr::TacmrImmuneMemory& tacmr,
        std::uint64_t cycle_step);

    // Read-only calming factor query. Returns 1.0 for hard rules, untrusted, revoked, or unknown contexts.
    [[nodiscard]] double calming_factor_for(const std::string& context_key,
                                              bool currently_signed_trusted,
                                              bool currently_revoked,
                                              bool hard_rule_match) const noexcept;

    [[nodiscard]] DreamCycleStats stats() const noexcept;
    [[nodiscard]] std::vector<DreamCandidate> candidates_snapshot() const;

private:
    struct AggregatedContext final {
        std::uint32_t episodes = 0;
        std::uint32_t trusted_episodes = 0;
        std::uint32_t untrusted_episodes = 0;
        std::uint32_t violations = 0;
        double sum_mean_risk = 0.0;
        double max_risk = 0.0;
        bool ever_revoked = false;
    };

    class NativeDreamSubstrate;
    std::unique_ptr<NativeDreamSubstrate> substrate_;
    std::uint32_t min_episodes_ = 3;
    bool shadow_mode_ = true;
    mutable std::mutex mu_;
    std::vector<CompletedEpisode> pending_episodes_;
    std::unordered_map<std::string, AggregatedContext> aggregated_;
    std::unordered_map<std::string, DreamCandidate> consolidated_;
    DreamCycleStats stats_{};
};

} // namespace sentinel::immune
