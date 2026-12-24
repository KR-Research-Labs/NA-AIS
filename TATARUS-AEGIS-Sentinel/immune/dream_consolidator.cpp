#include "dream_consolidator.hpp"

#include "tatarus_neural_network.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>

namespace sentinel::immune {

namespace {

const char* sleep_stage_name(tatarus::neuro::SleepStage st) noexcept {
    switch (st) {
        case tatarus::neuro::SleepStage::Wake: return "Wake";
        case tatarus::neuro::SleepStage::Nrem: return "Nrem";
        case tatarus::neuro::SleepStage::Rem: return "Rem";
    }
    return "Wake";
}

} // namespace

// Isolated copy of the REAL native TATARUS PersistentNervousSystem used ONLY for
// episodic consolidation (never mutated by or mutating the live immune substrate).
class DreamConsolidator::NativeDreamSubstrate final {
public:
    explicit NativeDreamSubstrate(std::uint64_t seed) {
        tatarus::neuro::NervousSystemConfig cfg;
        cfg.sensoryNeurons = 16;
        cfg.excitatoryNeurons = 32;
        cfg.inhibitoryNeurons = 10;
        cfg.contextNeurons = 12;
        cfg.motorNeurons = 8;
        cfg.modulatoryNeurons = 4;
        cfg.seed = seed;
        cfg.physiologyEnabled = true;
        cfg.homeostasisEnabled = true;
        cfg.structuralPlasticityEnabled = false;
        snn = std::make_unique<tatarus::neuro::PersistentNervousSystem>(cfg);
        tatarus::neuro::ExperimentalIntervention iv;
        iv.sleepEnabled = true;
        snn->setExperimentalIntervention(iv);
        snn->setLearningEnabled(true);
    }

    // Replays one completed episode through the native TATARUS episodic consolidation API.
    void replay_and_consolidate_episode(double avg_risk,
                                        double max_risk,
                                        bool signed_trusted,
                                        bool confirmed_violation,
                                        bool reached_benign_goal) {
        tatarus::neuro::SensorFrame frame;
        frame.touch.assign(8, 0.0);
        frame.touch[0] = std::clamp(avg_risk, 0.0, 1.0);
        frame.touch[1] = std::clamp(max_risk, 0.0, 1.0);
        frame.contextEvents.assign(4, 0.0);
        frame.contextEvents[0] = signed_trusted ? 1.0 : 0.0;
        frame.contextEvents[1] = confirmed_violation ? 1.0 : 0.0;
        frame.contextEvents[2] = reached_benign_goal ? 1.0 : 0.0;
        frame.internalEnergy = std::clamp(1.0 - 0.25 * max_risk, 0.25, 1.0);
        frame.novelty = std::clamp(max_risk, 0.0, 1.0);
        frame.reward = reached_benign_goal ? 0.25 : -0.40;

        (void)snn->step(frame);
        // Action index 0 = routine/allow trace, 1 = avoidance/alert trace
        const std::uint32_t action_idx = reached_benign_goal ? 0u : 1u;
        snn->beginEmbodiedAction(action_idx);
        snn->endEmbodiedAction(
            reached_benign_goal ? 0.25 : -0.40,
            reached_benign_goal ? 1.0 : 0.0,
            std::clamp(max_risk, 0.0, 1.0));
        // Native TATARUS episodic consolidation: failed episodes strengthen avoidance engrams;
        // validated benign episodes stabilize routine homeostasis traces.
        snn->endEmbodiedEpisode(reached_benign_goal);
    }

    std::unique_ptr<tatarus::neuro::PersistentNervousSystem> snn;
};

DreamConsolidator::DreamConsolidator(std::uint32_t min_episodes_for_consolidation,
                                     std::uint64_t substrate_seed,
                                     bool shadow_mode)
    : substrate_(std::make_unique<NativeDreamSubstrate>(substrate_seed)),
      min_episodes_(min_episodes_for_consolidation),
      shadow_mode_(shadow_mode) {
    stats_.shadow_mode = shadow_mode_;
    stats_.native_substrate_active = (substrate_ && substrate_->snn != nullptr);
}

DreamConsolidator::~DreamConsolidator() = default;

void DreamConsolidator::enqueue_episode(const CompletedEpisode& ep) {
    std::lock_guard<std::mutex> lock(mu_);
    if (pending_episodes_.size() < 16384) {
        pending_episodes_.push_back(ep);
    } else {
        ++stats_.episodes_dropped;
    }
}

void DreamConsolidator::revoke_context(const std::string& context_key,
                                       tacmr::TacmrImmuneMemory& tacmr) {
    tacmr.revoke(context_key);
    std::lock_guard<std::mutex> lock(mu_);
    auto& agg = aggregated_[context_key];
    agg.ever_revoked = true;
    auto& cand = consolidated_[context_key];
    cand.context_key = context_key;
    cand.verdict = DreamVerdict::Revoked;
    cand.calming_factor = 1.0;
    cand.signed_trusted = false;
    cand.reason = "Explicitly revoked (identity/trust invalidated)";
}

DreamCycleStats DreamConsolidator::run_consolidation_cycle(
    tacmr::TacmrImmuneMemory& tacmr,
    std::uint64_t cycle_step) {
    const auto t0 = std::chrono::steady_clock::now();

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

    std::uint64_t consolidated_now = 0;
    std::uint64_t val_benign = 0;
    std::uint64_t val_avoid = 0;
    std::uint64_t val_revoked = 0;
    std::uint64_t poison_rej = 0;

    std::unordered_map<std::string, DreamCandidate> next_consolidated;
    next_consolidated.reserve(aggregated_.size());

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

        // 1. Confirmed rule violations ALWAYS consolidate as avoidance engrams in native TATARUS
        if (agg.violations > 0) {
            substrate_->replay_and_consolidate_episode(avg_risk, agg.max_risk, cand.signed_trusted, true, false);
            ++consolidated_now;
            tacmr.revoke(key);
            (void)tacmr.record_outcome(key, ctx, 0.0, false, true, cycle_step);
            cand.verdict = DreamVerdict::ConsolidatedAvoidance;
            cand.calming_factor = 1.0;
            cand.reason = "Confirmed violation -> native TATARUS avoidance engram + TACMR revoke";
            ++val_avoid;
        }
        // 2. Explicitly revoked context stays revoked (calming_factor = 1.0)
        else if (agg.ever_revoked) {
            tacmr.revoke(key);
            cand.verdict = DreamVerdict::Revoked;
            cand.calming_factor = 1.0;
            cand.reason = "Previously validated context revoked";
            ++val_revoked;
        }
        // 3. Anti-poisoning: repeated UNSIGNED/UNTRUSTED episodes NEVER become benign!
        else if (!cand.signed_trusted) {
            if (agg.episodes >= min_episodes_) {
                substrate_->replay_and_consolidate_episode(avg_risk, agg.max_risk, false, false, false);
                ++consolidated_now;
                (void)tacmr.record_outcome(key, ctx, avg_risk, true, false, cycle_step);
                cand.verdict = DreamVerdict::PoisonAttemptRejected;
                cand.reason = "Repetition without independent signature/trust rejected by TACMR";
                ++poison_rej;
            } else {
                cand.verdict = DreamVerdict::InsufficientlyVerified;
                cand.reason = "Unverified episode awaiting independent evidence";
            }
            cand.calming_factor = 1.0;
        }
        // 4. Validated benign context: signed, never revoked, 0 violations, >= min_episodes
        else if (agg.episodes >= min_episodes_) {
            substrate_->replay_and_consolidate_episode(avg_risk, agg.max_risk, true, false, true);
            ++consolidated_now;
            tacmr::TacmrStatus st;
            const std::uint32_t target_samples = std::min<std::uint32_t>(agg.episodes, 16u);
            for (std::uint32_t s = 0; s < target_samples; ++s) {
                st = tacmr.record_outcome(key, ctx, 1.0, true, true, cycle_step + s);
            }
            if (st.knowledge_state == "VALID_APPLICABLE" && !st.anti_poison_blocked) {
                cand.verdict = DreamVerdict::ConsolidatedBenign;
                const double extra = static_cast<double>(agg.episodes - min_episodes_);
                cand.calming_factor = std::max(0.35, 1.0 - 0.15 * std::log1p(extra));
                cand.reason = "Native TATARUS episode + TACMR VALID_APPLICABLE (signed, 0 violations)";
                ++val_benign;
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
        next_consolidated[key] = std::move(cand);
    }

    const auto t1 = std::chrono::steady_clock::now();
    const double elapsed_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    std::lock_guard<std::mutex> lock(mu_);
    consolidated_ = std::move(next_consolidated);
    ++stats_.cycles_run;
    stats_.episodes_analyzed += batch.size();
    stats_.native_episodes_consolidated += consolidated_now;
    stats_.native_state_hash = substrate_->snn->stateHash();
    stats_.native_total_spikes = substrate_->snn->metrics().totalSpikes;
    stats_.native_sleep_stage = sleep_stage_name(substrate_->snn->physiologyMetrics().sleepStage);
    stats_.last_cycle_ms = elapsed_ms;
    stats_.total_dream_ms += elapsed_ms;
    stats_.candidates_validated_benign = val_benign;
    stats_.candidates_avoidance = val_avoid;
    stats_.candidates_revoked = val_revoked;
    stats_.poison_attempts_rejected = poison_rej;
    stats_.total_candidates = consolidated_.size();
    stats_.shadow_mode = shadow_mode_;
    stats_.native_substrate_active = true;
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
