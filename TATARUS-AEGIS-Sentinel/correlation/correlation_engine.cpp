#include "correlation_engine.hpp"

#include <algorithm>
#include <cmath>
#include <sstream>

namespace sentinel::correlation {

SentinelCorrelationEngine::SentinelCorrelationEngine(bool prefer_gpu, OperatingMode mode)
    : mycelia_(64, prefer_gpu), gate_(mode) {
    ewma_var_.fill(0.01);
}

double SentinelCorrelationEngine::compute_statistical_anomaly(const std::array<double, 8>& feat) {
    ++stat_samples_;
    double max_z = 0.0;
    const double alpha = (stat_samples_ < 16) ? 0.25 : 0.05;
    for (std::size_t i = 0; i < 8; ++i) {
        const double x = std::clamp(feat[i], 0.0, 1.0);
        const double diff = x - ewma_mean_[i];
        const double std_dev = std::sqrt(std::max(ewma_var_[i], 0.0025));
        const double z = std::fabs(diff) / std_dev;
        if (x > ewma_mean_[i] && z > max_z) {
            max_z = z;
        }
        ewma_mean_[i] += alpha * diff;
        ewma_var_[i] = (1.0 - alpha) * ewma_var_[i] + alpha * diff * diff;
    }
    return std::clamp((max_z - 1.5) / 5.0, 0.0, 1.0);
}

CorrelationAssessment SentinelCorrelationEngine::evaluate(const SensoryEvent& ev,
                                                          bool is_critical_system_process,
                                                          bool sensor_state_unknown) {
    CorrelationAssessment out;
    out.assessment_id = next_id_++;
    out.timestamp_unix_ms = ev.timestamp_unix_ms;
    out.monotonic_ns = ev.monotonic_ns;
    out.primary_pid = ev.pid;
    out.primary_creation_time_ft = ev.creation_time_ft;
    out.primary_process = ev.process_name;
    out.hard_rule_triggered = ev.hard_rule_match;
    out.hard_rule_id = ev.hard_rule_id;
    out.involved_sensors.emplace_back(to_string(ev.sensor));

    recent_seqs_.push_back(ev.sequence);
    if (recent_seqs_.size() > 8) recent_seqs_.pop_front();
    out.triggering_sequences.assign(recent_seqs_.begin(), recent_seqs_.end());

    // 1) AI-Shield core evaluation (always active as technical foundation)
    const auto ais = ai_shield_.evaluate_event(ev, gate_.mode());
    const double ais_score = std::clamp(static_cast<double>(ais.risk_score) / 1000.0, 0.0, 1.0);
    if (ais.ransomware_confirmed) {
        out.hard_rule_triggered = true;
        out.hard_rule_id = "AI_SHIELD_RANSOMWARE_CONFIRMED";
        out.relevant_rules.push_back(out.hard_rule_id);
    }
    if (ev.hard_rule_match) {
        out.relevant_rules.push_back(ev.hard_rule_id);
    }

    // 2) Statistical EWMA anomaly score
    if (enable_statistical) {
        out.statistical_score = compute_statistical_anomaly(ev.features);
    }

    // 3) Real TATARUS Immune Core (NERVUS + PersistentNervousSystem + Process-Isolated + dt-normalized)
    immune::TatarusTelemetry tat{};
    if (enable_tatarus) {
        tat = tatarus_.process_event(ev);
        // CRITICAL: Use process-isolated ThreatLoad for object-specific scoring so
        // interleaved rogue processes NEVER cause false positives on innocent processes!
        out.tatarus_threat_load = tat.process_threat_load;
        out.process_threat_load = tat.process_threat_load;
        out.domain_scores = tat.domain_loads;
        out.immune_state = tat.process_state;
        out.process_immune_state = tat.process_state;
        out.session_immune_state = tat.session_state;
        out.network_immune_state = tat.network_state;
    } else {
        for (std::size_t i = 0; i < 8; ++i) {
            out.domain_scores[i] = ev.features[i];
        }
    }

    // 4) Real TACMR contextual memory with multi-dimensional identity & NON-CIRCULAR validation
    out.tacmr_state = "DISABLED";
    double tacmr_modifier = 1.0;
    if (enable_tacmr) {
        const std::string comp = (ev.process_name.empty() ? std::string(to_string(ev.sensor)) : ev.process_name) +
                                 "|" + (ev.sha256_hex.empty() ? "NOHASH" : ev.sha256_hex.substr(0, 16)) +
                                 "|" + std::to_string(ev.session_id);
        const std::vector<double> ctx(ev.features.begin(), ev.features.end());

        // Automatically revoke trust if executable SHA-256 identity changes!
        const std::string base_name = ev.process_name.empty() ? std::string(to_string(ev.sensor)) : ev.process_name;
        if (!ev.sha256_hex.empty()) {
            const auto hit = known_comp_hashes_.find(base_name);
            if (hit != known_comp_hashes_.end() && hit->second != ev.sha256_hex) {
                tacmr_.revoke(comp);
                tacmr_.revoke(base_name);
            }
            known_comp_hashes_[base_name] = ev.sha256_hex;
        }

        const auto tstat = tacmr_.query(comp, ctx);
        out.tacmr_state = tstat.knowledge_state;
        if (tstat.knowledge_state == "VALID_APPLICABLE" && ev.authorized_by_policy) {
            tacmr_modifier = 0.72;
        } else if (tstat.knowledge_state == "DISPROVEN") {
            tacmr_modifier = 1.25;
        }

        // Anti-circularity rule: a low ThreatLoad alone does NOT validate benign behavior!
        // Only explicit external policy authorization + verified signature OR hard rule revocation mutates TACMR.
        if (enable_tacmr_live_learning) {
            if (out.hard_rule_triggered || ev.revoked) {
                tacmr_.revoke(comp);
            } else if (ev.authorized_by_policy && ev.behavior_validated && !ev.hard_rule_match) {
                (void)tacmr_.record_outcome(comp, ctx, 0.90, true, true, ev.sequence);
            }
        }
    }

    // 5) Real Mycelia Field Engine (OpenCL GPU or deterministic CPU fallback)
    if (enable_mycelia) {
        const auto mres = mycelia_.step(ev.features);
        out.mycelia_field_anomaly = mres.anomaly_score;
        out.mycelia_backend = mres.backend_name;
    } else {
        out.mycelia_backend = "DISABLED";
    }

    // 6) Combine scores transparently (calibrated weights)
    double w_sum = 0.0;
    double weighted = 0.0;
    weighted += weight_ai_shield * ais_score;               w_sum += weight_ai_shield;
    if (enable_statistical) {
        weighted += weight_statistical * out.statistical_score; w_sum += weight_statistical;
    }
    if (enable_tatarus) {
        weighted += weight_tatarus * out.tatarus_threat_load; w_sum += weight_tatarus;
    }
    if (enable_mycelia) {
        weighted += weight_mycelia * out.mycelia_field_anomaly; w_sum += weight_mycelia;
    }
    out.combined_risk_score = std::clamp((w_sum > 0.0 ? weighted / w_sum : ais_score) * tacmr_modifier, 0.0, 1.0);
    if (out.hard_rule_triggered) {
        out.combined_risk_score = std::max(out.combined_risk_score, 0.95);
        out.immune_state = ImmuneState::S4_Containment;
    } else if (!enable_tatarus) {
        if (out.combined_risk_score >= 0.78) out.immune_state = ImmuneState::S4_Containment;
        else if (out.combined_risk_score >= 0.58) out.immune_state = ImmuneState::S3_Defense;
        else if (out.combined_risk_score >= 0.36) out.immune_state = ImmuneState::S2_Suspicion;
        else if (out.combined_risk_score >= 0.16) out.immune_state = ImmuneState::S1_Orientation;
        else out.immune_state = ImmuneState::S0_Homeostasis;
    }

    // 7) Clear epistemological separation
    if (out.hard_rule_triggered) {
        out.kind = EvidenceKind::ConfirmedRuleViolation;
        out.confidence = 0.99;
        out.uncertainty = 0.01;
    } else if (enable_tatarus || enable_mycelia) {
        out.kind = (out.combined_risk_score >= 0.36)
                       ? EvidenceKind::AiHypothesis
                       : EvidenceKind::Observation;
        out.confidence = std::clamp(0.45 + 0.40 * out.combined_risk_score, 0.2, 0.90);
        out.uncertainty = 1.0 - out.confidence;
    } else if (enable_statistical && out.statistical_score >= 0.50) {
        out.kind = EvidenceKind::StatisticalAnomaly;
        out.confidence = 0.55;
        out.uncertainty = 0.45;
    } else {
        out.kind = EvidenceKind::Observation;
        out.confidence = 0.50;
        out.uncertainty = 0.50;
    }

    // 8) Deterministic Policy Gate makes the object-specific decision
    const auto gdec = gate_.evaluate(out, is_critical_system_process, sensor_state_unknown);
    out.recommended_action = gdec.recommended;
    out.authorized_action = gdec.executed;
    out.action_state = (gdec.executed == PolicyAction::Allow || gdec.executed == PolicyAction::Monitor)
                           ? ActionState::Recommended
                           : ActionState::PolicyApproved;
    out.executed_action = (gdec.executed == PolicyAction::Allow || gdec.executed == PolicyAction::Monitor ||
                           gdec.executed == PolicyAction::Alert || gdec.executed == PolicyAction::RequireReview)
                              ? gdec.executed
                              : PolicyAction::Monitor;
    out.enforcement_outcome = (gate_.mode() == OperatingMode::Observe && gdec.recommended != PolicyAction::Allow)
                                  ? EnforcementOutcome::DryRunObserve
                                  : EnforcementOutcome::NotApplicable;
    out.enforcement_detail = "Pending EnforcementEngine execution";
    out.summary = std::string(to_string(out.kind)) + " | " + ev.detail + " | " + gdec.rationale;
    return out;
}

} // namespace sentinel::correlation
