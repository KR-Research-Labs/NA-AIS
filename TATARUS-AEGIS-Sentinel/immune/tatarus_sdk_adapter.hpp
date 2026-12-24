#pragma once

#include "core/sentinel_types.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>

namespace sentinel::immune {

struct TatarusSdkStatus final {
    bool initialized = false;
    bool shadow_only = true; // Never alters active Protect enforcement in v1.6.0
    std::uint64_t observations = 0;
    std::uint64_t predictions = 0;
    std::uint64_t actions_recorded = 0;
    std::uint64_t confirmed_violations = 0;
    std::uint64_t validated_benign = 0;
    std::uint64_t episodes_closed = 0;
    std::uint64_t rest_ticks = 0;
    std::uint64_t sleep_cycles = 0;
    std::uint64_t cortex_polls = 0;
    std::uint64_t snapshots_saved = 0;
    std::uint64_t snapshots_loaded = 0;
    std::uint64_t mind_step = 0;
    std::uint64_t active_assembly = 0;
    std::uint64_t active_synapses = 0;
    std::uint64_t total_spikes = 0;
    std::uint64_t executive_goals = 0;
    std::uint64_t working_memory_items = 0;
    double last_prediction_confidence = 0.0;
    double last_prediction_familiarity = 0.0;
    double sleep_pressure = 0.0;
    std::string sleep_stage = "Wake";
    std::string cortex_status = "LOCAL_ZERO_LLM_SHADOW";
    std::string tacmr_status = "NOT_QUERIED";
    std::string last_error;
};

// Sentinel Domain Adapter for the FULL official TATARUS-Research SDK v4.0.0.
// Translates Windows security events (SensoryEvent) into native
// tatarus::Experience, ActionEvent, ActionOutcome, endEpisode, rest, and
// CortexOrchestrator::sleepCycle calls without duplicating learning logic.
class TatarusSdkAdapter final {
public:
    explicit TatarusSdkAdapter(std::uint64_t seed = 7411);
    ~TatarusSdkAdapter();

    TatarusSdkAdapter(const TatarusSdkAdapter&) = delete;
    TatarusSdkAdapter& operator=(const TatarusSdkAdapter&) = delete;

    // 1. Perception: translate a real Windows SensoryEvent -> RobotMind::observe + predict
    bool observe_event(const SensoryEvent& ev, double risk_score);

    // 2. Independently validated outcome ONLY (never Sentinel's own AI guess!)
    //    confirmed_violation == true  -> negative outcome (reward=-0.8, success=0.0)
    //    confirmed_violation == false -> validated benign outcome (reward=+0.3, success=1.0)
    void record_validated_outcome(
        const SensoryEvent& ev,
        bool confirmed_violation,
        const std::string& evidence_label);

    // 3. Process exit -> RobotMind::endEpisode
    void close_episode(bool reached_benign_exit);

    // 4. System idle / periodic maintenance -> RobotMind::rest + CortexOrchestrator::sleepCycle
    void run_idle_cycle(std::uint64_t rest_ticks);

    // 5. Persistence -> native RobotMind snapshot + Cortex executive + TACMR states
    bool save_state(const std::filesystem::path& directory);
    bool load_state(const std::filesystem::path& directory);

    [[nodiscard]] TatarusSdkStatus status() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace sentinel::immune
