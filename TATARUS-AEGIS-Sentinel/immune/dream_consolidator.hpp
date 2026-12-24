#pragma once

#include "../adapters/tacmr/tacmr_memory.hpp"
#include "../core/sentinel_types.hpp"

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace sentinel::immune {

// Completed episode observed by the awake organism (read-only snapshot for Dream consolidation)
struct CompletedEpisode final {
    std::string context_key;            // e.g. "Network:msedge.exe" or "MemoryIntegrity:atlas_target.exe"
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
    PoisonAttemptRejected
};

[[nodiscard]] inline const char* to_string(DreamVerdict v) noexcept {
    switch (v) {
        case DreamVerdict::InsufficientlyVerified: return "INSUFFICIENTLY_VERIFIED";
        case DreamVerdict::ConsolidatedBenign: return "CONSOLIDATED_BENIGN";
        case DreamVerdict::ConsolidatedAvoidance: return "CONSOLIDATED_AVOIDANCE";
        case DreamVerdict::PoisonAttemptRejected: return "POISON_ATTEMPT_REJECTED";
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
    std::uint64_t cycles_run = 0;
    std::uint64_t episodes_analyzed = 0;
    std::uint64_t candidates_validated_benign = 0;
    std::uint64_t candidates_avoidance = 0;
    std::uint64_t poison_attempts_rejected = 0;
    std::uint64_t total_candidates = 0;
};

// Isolated REM Dream Consolidator (ROH: Dream-Mediated Immune Regulation)
// Strict safety invariants (matching TATARUS cortex_arbiter.cpp):
//  - Never sleeps or blocks the awake immune organism.
//  - Never triggers real OS enforcement (BlockNetwork/Suspend/Quarantine).
//  - Never modifies Evidence Vault.
//  - Never validates unverified/unsigned repeated behavior (anti-poisoning).
class DreamConsolidator final {
public:
    explicit DreamConsolidator(std::uint32_t min_episodes_for_consolidation = 3) noexcept
        : min_episodes_(min_episodes_for_consolidation) {}

    // Submit a completed episode from the awake organism (non-blocking copy).
    void enqueue_episode(const CompletedEpisode& ep);

    // Run one isolated REM consolidation pass against TACMR.
    // Produces validated knowledge candidates WITHOUT altering deterministic hard rules.
    [[nodiscard]] DreamCycleStats run_consolidation_cycle(
        tacmr::TacmrImmuneMemory& tacmr,
        std::uint64_t cycle_step);

    // Query consolidated calming factor for a context (read-only).
    // Returns 1.0 (no dampening) if unknown, unverified, revoked, or marked avoidance.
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

    std::uint32_t min_episodes_ = 3;
    mutable std::mutex mu_;
    std::vector<CompletedEpisode> pending_episodes_;
    std::unordered_map<std::string, AggregatedContext> aggregated_;
    std::unordered_map<std::string, DreamCandidate> consolidated_;
    DreamCycleStats stats_{};
};

} // namespace sentinel::immune
