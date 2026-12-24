#pragma once

#include "../core/sentinel_types.hpp"

#include <cstdint>
#include <string>

namespace sentinel::policy {

struct GateDecision final {
    PolicyAction recommended = PolicyAction::Allow;
    PolicyAction executed = PolicyAction::Allow;
    bool hard_rule_enforced = false;
    bool safety_guard_blocked_action = false;
    bool ai_override_prevented = false;
    double latency_ms = 0.0;
    std::string rationale;
};

class DeterministicPolicyGate final {
public:
    explicit DeterministicPolicyGate(OperatingMode initial_mode = OperatingMode::Observe);

    void set_mode(OperatingMode mode) noexcept { mode_ = mode; }
    [[nodiscard]] OperatingMode mode() const noexcept { return mode_; }

    // Evaluates a correlation assessment and hard rule flags deterministically.
    // Safety invariants:
    //  1) AI scores can NEVER disable or override a hard rule.
    //  2) Unknown/error sensor state is never treated as "safe".
    //  3) Critical Windows system processes can never be automatically blocked/terminated.
    //  4) In Observe mode (default), executed action is ALWAYS Monitor/Allow (never destructive).
    //  5) Evidence deletion is strictly forbidden.
    [[nodiscard]] GateDecision evaluate(const CorrelationAssessment& assessment,
                                        bool is_critical_system_process,
                                        bool sensor_state_unknown) const noexcept;

private:
    OperatingMode mode_ = OperatingMode::Observe;
};

} // namespace sentinel::policy
