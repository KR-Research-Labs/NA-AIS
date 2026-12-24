#include "deterministic_policy_gate.hpp"

#include <chrono>

namespace sentinel::policy {

DeterministicPolicyGate::DeterministicPolicyGate(OperatingMode initial_mode)
    : mode_(initial_mode) {}

GateDecision DeterministicPolicyGate::evaluate(const CorrelationAssessment& assessment,
                                               bool is_critical_system_process,
                                               bool sensor_state_unknown) const noexcept {
    const auto t0 = std::chrono::steady_clock::now();
    GateDecision d;

    // 1) STRICT P0-02 SEPARATION:
    //    - Confirmed hard rule violation -> authorized containment/blocking action.
    //    - Unknown/error sensor state   -> REQUIRE_REVIEW (fail-safe, never "safe").
    //    - Neural/AI hypothesis alone   -> ALERT / REQUIRE_REVIEW ONLY (NEVER automatic Quarantine/Contain!).
    if (assessment.hard_rule_triggered) {
        d.hard_rule_enforced = true;
        if (assessment.combined_risk_score < 0.5) {
            d.ai_override_prevented = true;
        }
        bool is_network_rule = (assessment.hard_rule_id.find("NET") != std::string::npos);
        for (const auto& s : assessment.involved_sensors) {
            if (s == "Network") is_network_rule = true;
        }
        d.recommended = is_network_rule ? PolicyAction::BlockNetwork : PolicyAction::ContainProcess;
        d.rationale = "Confirmed hard security rule enforced: " + assessment.hard_rule_id;
    } else if (sensor_state_unknown) {
        d.recommended = PolicyAction::RequireReview;
        d.rationale = "Sensor health degraded/unknown; failing safe to review";
    } else if (assessment.immune_state == ImmuneState::S4_Containment ||
               assessment.immune_state == ImmuneState::S3_Defense) {
        // AI hypothesis CANNOT authorize destructive/containment actions without a confirmed rule violation!
        d.recommended = PolicyAction::RequireReview;
        d.rationale = "AI/neural hypothesis elevated (S3/S4); manual or rule confirmation required";
    } else if (assessment.immune_state == ImmuneState::S2_Suspicion) {
        d.recommended = PolicyAction::Alert;
        d.rationale = "Suspicious behavioral sequence observed (S2_SUSPICION)";
    } else if (assessment.immune_state == ImmuneState::S1_Orientation) {
        d.recommended = PolicyAction::Monitor;
        d.rationale = "Minor deviation from baseline context (S1_ORIENTATION)";
    } else {
        d.recommended = PolicyAction::Allow;
        d.rationale = "Within authorized homeostasis baseline";
    }

    // 2) Protect critical Windows system services from accidental blocking
    if (is_critical_system_process &&
        (d.recommended == PolicyAction::Quarantine ||
         d.recommended == PolicyAction::ContainProcess ||
         d.recommended == PolicyAction::BlockNetwork)) {
        d.safety_guard_blocked_action = true;
        d.recommended = PolicyAction::Alert;
        d.rationale += " [SAFETY_GUARD: critical Windows process protected from auto-block]";
    }

    // 3) Gate execution strictly by OperatingMode (Observe is pilot default)
    switch (mode_) {
        case OperatingMode::Observe:
            d.executed = (d.recommended == PolicyAction::Allow) ? PolicyAction::Allow : PolicyAction::Monitor;
            break;
        case OperatingMode::Alert:
            d.executed = (d.recommended == PolicyAction::Allow || d.recommended == PolicyAction::Monitor)
                             ? d.recommended
                             : PolicyAction::Alert;
            break;
        case OperatingMode::Protect:
            if (d.recommended == PolicyAction::ContainProcess && !d.hard_rule_enforced) {
                d.executed = PolicyAction::Quarantine;
            } else {
                d.executed = d.recommended;
            }
            break;
        case OperatingMode::Containment:
            d.executed = d.recommended;
            break;
    }

    const auto t1 = std::chrono::steady_clock::now();
    d.latency_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    return d;
}

} // namespace sentinel::policy
