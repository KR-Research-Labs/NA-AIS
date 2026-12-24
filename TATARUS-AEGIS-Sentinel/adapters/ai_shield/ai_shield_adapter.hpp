#pragma once

#include "../../core/sentinel_types.hpp"

#include <cstdint>
#include <memory>
#include <string>

namespace sentinel::adapters {

struct AiShieldEvalResult final {
    std::uint16_t risk_score = 0;      // 0..1000 from AI-Shield policy/detection
    std::uint32_t reason_mask = 0;
    std::string decision_band;         // allow / allow_monitored / deep_inspection / ...
    bool ransomware_suspicious = false;
    bool ransomware_confirmed = false;
    bool audit_appended = false;
    bool causal_node_added = false;
};

class AiShieldAdapter final {
public:
    AiShieldAdapter();
    ~AiShieldAdapter();
    AiShieldAdapter(const AiShieldAdapter&) = delete;
    AiShieldAdapter& operator=(const AiShieldAdapter&) = delete;

    [[nodiscard]] AiShieldEvalResult evaluate_event(const SensoryEvent& ev, OperatingMode mode);
    [[nodiscard]] bool verify_audit_chain() const noexcept;
    [[nodiscard]] std::size_t causal_node_count() const noexcept;
    [[nodiscard]] std::size_t causal_edge_count() const noexcept;
    [[nodiscard]] std::size_t audit_segment_count() const noexcept;
    [[nodiscard]] std::uint32_t ransomware_score_for_pid(std::uint32_t pid) const noexcept;
    [[nodiscard]] std::string mode_description() const;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace sentinel::adapters
