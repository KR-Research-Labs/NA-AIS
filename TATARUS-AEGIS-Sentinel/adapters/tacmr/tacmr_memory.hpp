#pragma once

#include "../../core/sentinel_types.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace sentinel::tacmr {

struct TacmrStatus final {
    std::string competence;
    std::string knowledge_state; // VALID_APPLICABLE / VALID_SUSPENDED / INSUFFICIENTLY_VERIFIED / DISPROVEN
    std::string last_event;      // UPDATED / REGIME_CHANGED / REACTIVATION_PROPOSED / ...
    double forecast = 0.5;
    double recent_error = 0.0;
    std::size_t active_samples = 0;
    std::size_t archived_episodes = 0;
    std::size_t validation_samples = 0;
    bool anti_poison_blocked = false;
};

class TacmrImmuneMemory final {
public:
    TacmrImmuneMemory();
    ~TacmrImmuneMemory();
    TacmrImmuneMemory(const TacmrImmuneMemory&) = delete;
    TacmrImmuneMemory& operator=(const TacmrImmuneMemory&) = delete;

    // Evaluates current context against TACMR without mutating trust (read-only view).
    [[nodiscard]] TacmrStatus query(const std::string& competence,
                                    const std::vector<double>& context) const;

    // Records a validated outcome. Unverified suspicious behavior is NEVER
    // allowed to normalize itself into VALID_APPLICABLE simply by repetition.
    [[nodiscard]] TacmrStatus record_outcome(const std::string& competence,
                                             const std::vector<double>& context,
                                             double prediction,
                                             bool benign_outcome,
                                             bool validated_by_policy,
                                             std::uint64_t step);

    // Explicitly revokes trust for a competence (e.g. after binary hash/identity change).
    void revoke(const std::string& competence);

    // Authenticated snapshot persistence: writes JSON/text state + CNG SHA-256 sidecar.
    // load_authenticated() rejects any modified/corrupted snapshot!
    [[nodiscard]] bool save_authenticated(const std::filesystem::path& path,
                                          std::span<const std::uint8_t> key) const;
    [[nodiscard]] bool load_authenticated(const std::filesystem::path& path,
                                          std::span<const std::uint8_t> key);

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace sentinel::tacmr
