#include "immune/tatarus_sdk_adapter.hpp"

#include "tatarus/cortex.hpp"
#include "tatarus/robot_mind.hpp"

#include <algorithm>
#include <cmath>
#include <exception>
#include <mutex>

namespace sentinel::immune {

namespace {

// Deterministic, 100% local, zero-LLM model client for CortexOrchestrator.
// Keeps Phase 11-15 orchestration (WAKE/NREM/REM, executive goals, working
// memory, metacognition, TACMR) completely functional without any cloud or
// external LM Studio server.
class LocalDeterministicCortexClient final : public tatarus::cortex::ICortexModelClient {
public:
    tatarus::cortex::CortexResponse complete(const tatarus::cortex::CortexRequest& request) override {
        tatarus::cortex::CortexResponse resp;
        resp.requestId = request.requestId;
        resp.sourceFingerprint = request.stateFingerprint;
        resp.summary = "Local deterministic Cortex shadow acknowledgement (no external LLM).";
        return resp;
    }
};

std::string sleep_stage_name(tatarus::SleepPhase stage) {
    switch (stage) {
        case tatarus::SleepPhase::Wake: return "Wake";
        case tatarus::SleepPhase::Nrem: return "Nrem";
        case tatarus::SleepPhase::Rem:  return "Rem";
    }
    return "Wake";
}

tatarus::Experience translate_event(const SensoryEvent& ev, double risk_score) {
    tatarus::Experience exp;
    exp.timestampNs = ev.timestamp_unix_ms * 1'000'000ULL;

    // 16-channel distributed sensory code reflecting the Windows host domain
    exp.touch.assign(16, 0.0);
    const std::size_t sensor_idx = std::min<std::size_t>(static_cast<std::size_t>(ev.sensor), 6u);
    exp.touch[sensor_idx] = std::clamp(0.25 + 0.75 * std::clamp(risk_score, 0.0, 1.0), 0.0, 1.0);
    for (std::size_t i = 0; i < 8; ++i) {
        exp.touch[8u + i] = std::clamp(ev.features[i], 0.0, 1.0);
    }

    // Compact domain context vector (separate from raw sensory channels)
    exp.context.assign(4, 0.0);
    exp.context[0] = std::clamp(risk_score, 0.0, 1.0);
    exp.context[1] = ev.signed_trusted ? 1.0 : 0.0;
    exp.context[2] = ev.authorized_context ? 1.0 : 0.0;
    exp.context[3] = ev.hard_rule_match ? 1.0 : 0.0;

    exp.environment.novelty = ev.hard_rule_match ? 0.90 : std::clamp(risk_score, 0.0, 1.0);
    exp.body.battery = 1.0;
    // Observation alone never assigns reward (strict anti-poisoning rule)
    exp.reward = 0.0;
    return exp;
}

} // namespace

struct TatarusSdkAdapter::Impl final {
    mutable std::mutex mutex;
    std::unique_ptr<tatarus::RobotMind> mind;
    std::unique_ptr<tatarus::cortex::CortexOrchestrator> cortex;
    std::uint64_t next_action_id = 1;
    TatarusSdkStatus st{};
    std::string last_competence = "sentinel_host_defense";

    explicit Impl(std::uint64_t seed) {
        try {
            tatarus::RobotMindConfig mcfg;
            mcfg.seed = seed;
            mcfg.neuronCount = 96;
            mcfg.microstepsPerObservation = 8; // Bounded latency for live host shadow pipeline
            mcfg.enableIdentity = true;
            mcfg.enableCartography = false;
            mind = std::make_unique<tatarus::RobotMind>(mcfg);

            tatarus::cortex::CortexConfig ccfg;
            ccfg.enabled = true;
            ccfg.dream.enabled = true;
            ccfg.executive.enabled = true;
            ccfg.metacognition.enabled = true;
            ccfg.learning.enabled = true;
            auto client = std::make_shared<LocalDeterministicCortexClient>();
            cortex = std::make_unique<tatarus::cortex::CortexOrchestrator>(ccfg, std::move(client));

            (void)cortex->pushGoal("Protect Windows host from unauthorized spyware and injection", 1.0, 0);
            st.initialized = true;
            st.shadow_only = true;
            st.cortex_status = "LOCAL_ZERO_LLM_SHADOW_READY";
            update_telemetry_locked();
        } catch (const std::exception& ex) {
            st.initialized = false;
            st.last_error = ex.what();
            st.cortex_status = "INIT_ERROR";
        }
    }

    void update_telemetry_locked() {
        if (!mind) return;
        const auto m = mind->metrics();
        const auto c = mind->context();
        const auto p = mind->physiology();
        st.mind_step = m.experiences;
        st.active_assembly = c.currentAssemblyId;
        st.active_synapses = m.activeSynapses;
        st.total_spikes = m.totalSpikes;
        st.sleep_pressure = p.sleepPressure;
        st.sleep_stage = sleep_stage_name(p.sleepPhase);
        if (cortex) {
            const auto exec = cortex->executiveStatus();
            st.executive_goals = exec.goals.size();
            st.working_memory_items = exec.workingMemory.size();
            const auto tacmr = cortex->contextualMemoryStatus(last_competence);
            st.tacmr_status = (tacmr.state == tatarus::cortex::KnowledgeState::ValidApplicable)
                ? "VALID_APPLICABLE"
                : (tacmr.state == tatarus::cortex::KnowledgeState::ValidSuspended
                    ? "VALID_SUSPENDED"
                    : (tacmr.state == tatarus::cortex::KnowledgeState::Disproven
                        ? "DISPROVEN"
                        : "INSUFFICIENTLY_VERIFIED"));
        }
    }
};

TatarusSdkAdapter::TatarusSdkAdapter(std::uint64_t seed)
    : impl_(std::make_unique<Impl>(seed)) {}

TatarusSdkAdapter::~TatarusSdkAdapter() = default;

bool TatarusSdkAdapter::observe_event(const SensoryEvent& ev, double risk_score) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->st.initialized || !impl_->mind) return false;
    try {
        const auto exp = translate_event(ev, risk_score);
        (void)impl_->mind->observe(exp);
        ++impl_->st.observations;

        const auto pred = impl_->mind->predict();
        ++impl_->st.predictions;
        if (pred.available) {
            impl_->st.last_prediction_confidence = pred.confidence;
            impl_->st.last_prediction_familiarity = pred.familiarity;
        }

        if (impl_->cortex) {
            if (ev.hard_rule_match || risk_score >= 0.55) {
                impl_->cortex->remember(
                    ev.process_name.empty() ? "unknown_process" : ev.process_name,
                    ev.detail.empty() ? "elevated_host_risk" : ev.detail,
                    std::clamp(risk_score, 0.0, 1.0),
                    impl_->mind->metrics().experiences,
                    ev.creation_time_ft ^ static_cast<std::uint64_t>(ev.pid));
            }
            impl_->cortex->poll(*impl_->mind);
            ++impl_->st.cortex_polls;
        }
        impl_->update_telemetry_locked();
        return true;
    } catch (const std::exception& ex) {
        impl_->st.last_error = ex.what();
        return false;
    }
}

void TatarusSdkAdapter::record_validated_outcome(
    const SensoryEvent& ev,
    bool confirmed_violation,
    const std::string& evidence_label) {

    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->st.initialized || !impl_->mind) return;
    try {
        const auto action_id = impl_->next_action_id++;
        tatarus::ActionEvent act;
        act.id = action_id;
        act.label = evidence_label;
        act.intensity = confirmed_violation ? 1.0 : 0.3;
        act.startedNs = ev.timestamp_unix_ms * 1'000'000ULL;
        act.endedNs = act.startedNs + 1'000'000ULL;
        impl_->mind->beginAction(act);

        tatarus::ActionOutcome out;
        out.id = action_id;
        out.reward = confirmed_violation ? -0.8 : 0.3;
        out.success = confirmed_violation ? 0.0 : 1.0;
        out.novelty = confirmed_violation ? 0.8 : 0.1;
        impl_->mind->endAction(out);

        ++impl_->st.actions_recorded;
        if (confirmed_violation) {
            ++impl_->st.confirmed_violations;
        } else {
            ++impl_->st.validated_benign;
        }
        impl_->update_telemetry_locked();
    } catch (const std::exception& ex) {
        impl_->st.last_error = ex.what();
    }
}

void TatarusSdkAdapter::close_episode(bool reached_benign_exit) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->st.initialized || !impl_->mind) return;
    try {
        impl_->mind->endEpisode(reached_benign_exit);
        ++impl_->st.episodes_closed;
        impl_->update_telemetry_locked();
    } catch (const std::exception& ex) {
        impl_->st.last_error = ex.what();
    }
}

void TatarusSdkAdapter::run_idle_cycle(std::uint64_t rest_ticks) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->st.initialized || !impl_->mind) return;
    try {
        const std::uint64_t bounded = std::min<std::uint64_t>(rest_ticks, 200ULL);
        impl_->mind->rest(bounded);
        impl_->st.rest_ticks += bounded;

        if (impl_->cortex) {
            tatarus::cortex::CortexImaginationState imag{};
            impl_->cortex->sleepCycle(
                *impl_->mind,
                nullptr,
                imag,
                {"imaginatio_host_review"},
                "Consolidate validated host security episodes");
            impl_->cortex->poll(*impl_->mind, nullptr, nullptr, &imag);
            ++impl_->st.sleep_cycles;
            ++impl_->st.cortex_polls;
        }
        impl_->update_telemetry_locked();
    } catch (const std::exception& ex) {
        impl_->st.last_error = ex.what();
    }
}

bool TatarusSdkAdapter::save_state(const std::filesystem::path& directory) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->st.initialized || !impl_->mind) return false;
    try {
        std::filesystem::create_directories(directory);
        impl_->mind->saveSnapshot(directory / "robot_mind");
        if (impl_->cortex) {
            impl_->cortex->saveExecutiveState(directory / "cortex_executive.bin");
            impl_->cortex->saveContextualMemoryState(directory / "cortex_tacmr.bin");
        }
        ++impl_->st.snapshots_saved;
        return true;
    } catch (const std::exception& ex) {
        impl_->st.last_error = ex.what();
        return false;
    }
}

bool TatarusSdkAdapter::load_state(const std::filesystem::path& directory) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->st.initialized || !impl_->mind) return false;
    try {
        const bool ok = impl_->mind->loadSnapshot(directory / "robot_mind");
        if (ok && impl_->cortex) {
            const auto exec_path = directory / "cortex_executive.bin";
            if (std::filesystem::exists(exec_path)) {
                impl_->cortex->loadExecutiveState(exec_path);
            }
            const auto tacmr_path = directory / "cortex_tacmr.bin";
            if (std::filesystem::exists(tacmr_path)) {
                impl_->cortex->loadContextualMemoryState(tacmr_path);
            }
        }
        if (ok) ++impl_->st.snapshots_loaded;
        impl_->update_telemetry_locked();
        return ok;
    } catch (const std::exception& ex) {
        impl_->st.last_error = ex.what();
        return false;
    }
}

TatarusSdkStatus TatarusSdkAdapter::status() const {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->st;
}

} // namespace sentinel::immune
