#include "dream_consolidator.hpp"

#include <algorithm>
#include <cmath>

namespace sentinel::immune {

void DreamConsolidator::enqueue_episode(const CompletedEpisode& ep) {
    std::lock_guard<std::mutex> lock(mu_);
    if (pending_episodes_.size() < 16384) {
        pending_episodes_.push_back(ep);
    }
}

DreamCycleStats DreamConsolidator::run_consolidation_cycle(
    tacmr::TacmrImmuneMemory& tacmr,
    std::uint64_t cycle_step) {
    std::vector<CompletedEpisode> batch;
    {
        std::lock_guard<std::mutex> lock(mu_);
        batch.swap(pending_episodes_);
    }

    for (const auto& ep : batch) {
        auto& agg = aggregated_[ep.context_key];
        ++agg.episodes;
        if (ep.signed_trusted && !ep.revoked) ++agg.trusted_episodes;
        else ++agg.untrusted_episodes;
        if (ep.revoked) agg.ever_revoked = true;
        agg.violations += ep.confirmed_violations;
        agg.sum_mean_risk += ep.mean_risk;
        if (ep.max_risk > agg.max_risk) agg.max_risk = ep.max_risk;
    }

    std::lock_guard<std::mutex> lock(mu_);
    ++stats_.cycles_run;
    stats_.episodes_analyzed += batch.size();
    stats_.candidates_validated_benign = 0;
    stats_.candidates_avoidance = 0;
    stats_.poison_attempts_rejected = 0;

    for (const auto& [key, agg] : aggregated_) {
        DreamCandidate cand;
        cand.context_key = key;
        cand.total_episodes = agg.episodes;
        cand.total_violations = agg.violations;
        cand.signed_trusted = (agg.trusted_episodes > 0 && agg.untrusted_episodes == 0 && !agg.ever_revoked);

        const double avg_risk = (agg.episodes > 0) ? (agg.sum_mean_risk / static_cast<double>(agg.episodes)) : 0.0;
        const std::vector<double> ctx = {
            std::clamp(avg_risk, 0.0, 1.0),
            std::clamp(agg.max_risk, 0.0, 1.0),
            cand.signed_trusted ? 1.0 : 0.0,
            agg.violations > 0 ? 1.0 : 0.0
        };

        // 1. Confirmed rule violations ALWAYS become avoidance engrams (never calmed!)
        if (agg.violations > 0) {
            cand.verdict = DreamVerdict::ConsolidatedAvoidance;
            cand.calming_factor = 1.0;
            cand.reason = "Confirmed rule violation -> avoidance memory consolidated";
            (void)tacmr.record_outcome(key, ctx, avg_risk, false, true, cycle_step);
            tacmr.revoke(key);
            ++stats_.candidates_avoidance;
        }
        // 2. Anti-poisoning: repeated UNSIGNED/UNTRUSTED/REVOKED episodes NEVER become benign!
        else if (!cand.signed_trusted) {
            if (agg.episodes >= min_episodes_) {
                cand.verdict = DreamVerdict::PoisonAttemptRejected;
                cand.reason = "Repetition without independent signature/trust validation rejected";
                (void)tacmr.record_outcome(key, ctx, avg_risk, true, false, cycle_step);
                ++stats_.poison_attempts_rejected;
            } else {
                cand.verdict = DreamVerdict::InsufficientlyVerified;
                cand.reason = "Unverified episode awaiting independent evidence";
            }
            cand.calming_factor = 1.0;
        }
        // 3. Validated benign context: signed, never revoked, zero violations, >= min_episodes
        else if (agg.episodes >= min_episodes_) {
            tacmr::TacmrStatus st;
            const std::uint32_t target_samples = std::min<std::uint32_t>(agg.episodes, 16u);
            for (std::uint32_t s = 0; s < target_samples; ++s) {
                st = tacmr.record_outcome(key, ctx, 1.0, true, true, cycle_step + s);
            }
            if (st.knowledge_state == "VALID_APPLICABLE" && !st.anti_poison_blocked) {
                cand.verdict = DreamVerdict::ConsolidatedBenign;
                // Smooth bounded calming factor [0.35, 1.0] as validated evidence grows
                const double extra = static_cast<double>(agg.episodes - min_episodes_);
                cand.calming_factor = std::max(0.35, 1.0 - 0.15 * std::log1p(extra));
                cand.reason = "TACMR VALID_APPLICABLE benign context (signed, 0 violations)";
                ++stats_.candidates_validated_benign;
            } else {
                cand.verdict = DreamVerdict::InsufficientlyVerified;
                cand.calming_factor = 1.0;
                cand.reason = "TACMR withheld VALID_APPLICABLE (" + st.knowledge_state + ")";
            }
        } else {
            cand.verdict = DreamVerdict::InsufficientlyVerified;
            cand.calming_factor = 1.0;
            cand.reason = "Below minimum episode threshold for consolidation";
        }
        consolidated_[key] = std::move(cand);
    }

    stats_.total_candidates = consolidated_.size();
    return stats_;
}

double DreamConsolidator::calming_factor_for(const std::string& context_key,
                                               bool currently_signed_trusted,
                                               bool currently_revoked,
                                               bool hard_rule_match) const noexcept {
    // Hard rules & untrusted/revoked identities NEVER receive dream calming!
    if (hard_rule_match || !currently_signed_trusted || currently_revoked) {
        return 1.0;
    }
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = consolidated_.find(context_key);
    if (it == consolidated_.end()) return 1.0;
    if (it->second.verdict != DreamVerdict::ConsolidatedBenign) return 1.0;
    return it->second.calming_factor;
}

DreamCycleStats DreamConsolidator::stats() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    return stats_;
}

std::vector<DreamCandidate> DreamConsolidator::candidates_snapshot() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<DreamCandidate> out;
    out.reserve(consolidated_.size());
    for (const auto& [k, v] : consolidated_) {
        out.push_back(v);
    }
    return out;
}

} // namespace sentinel::immune
