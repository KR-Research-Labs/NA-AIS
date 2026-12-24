#pragma once

#include "../core/sentinel_types.hpp"
#include "../adapters/ai_shield/ai_shield_adapter.hpp"
#include "../adapters/mycelia/mycelia_engine.hpp"
#include "../adapters/tacmr/tacmr_memory.hpp"
#include "../immune/tatarus_immune_core.hpp"
#include "../policy/deterministic_policy_gate.hpp"

#include <array>
#include <cstdint>
#include <deque>
#include <string>
#include <unordered_map>

namespace sentinel::correlation {

class SentinelCorrelationEngine final {
public:
    // Default prefer_gpu=false for 64x64 real-time field (CPU measured 17.1x faster than OpenCL GPU)
    explicit SentinelCorrelationEngine(bool prefer_gpu = false,
                                       OperatingMode mode = OperatingMode::Observe);

    // Processes a single real sensory event through all engines:
    //   - AI-Shield Core (audit, causal graph, policy, process_guard, ransomware)
    //   - Statistical baseline (EWMA / variance anomaly score)
    //   - TATARUS Immune Core (real NERVUS + real PersistentNervousSystem)
    //   - TACMR Immune Memory (real AdaptiveContextualMemory)
    //   - Mycelia Field Engine (real OpenCL GPU or deterministic CPU fallback)
    //   - Deterministic Policy Gate
    [[nodiscard]] CorrelationAssessment evaluate(const SensoryEvent& ev,
                                                 bool is_critical_system_process = false,
                                                 bool sensor_state_unknown = false);

    [[nodiscard]] adapters::AiShieldAdapter& ai_shield() noexcept { return ai_shield_; }
    [[nodiscard]] immune::TatarusImmuneCore& tatarus() noexcept { return tatarus_; }
    [[nodiscard]] tacmr::TacmrImmuneMemory& tacmr() noexcept { return tacmr_; }
    [[nodiscard]] adapters::MyceliaEngine& mycelia() noexcept { return mycelia_; }
    [[nodiscard]] policy::DeterministicPolicyGate& gate() noexcept { return gate_; }

    [[nodiscard]] const adapters::AiShieldAdapter& ai_shield() const noexcept { return ai_shield_; }
    [[nodiscard]] const immune::TatarusImmuneCore& tatarus() const noexcept { return tatarus_; }
    [[nodiscard]] const adapters::MyceliaEngine& mycelia() const noexcept { return mycelia_; }
    [[nodiscard]] const policy::DeterministicPolicyGate& gate() const noexcept { return gate_; }

    // Ablation switches for the reproducible scientific testbench (Groups A-G)
    bool enable_statistical = true;
    bool enable_tatarus = true;
    bool enable_tacmr = true;
    bool enable_mycelia = true;

    // Live TACMR learning controls: records validated benign baselines & revokes on hash change
    bool enable_tacmr_live_learning = true;
    double weight_ai_shield = 0.28;
    double weight_statistical = 0.14;
    double weight_tatarus = 0.48;
    double weight_mycelia = 0.10; // Calibrated secondary indicator (was 0.22)

private:
    double compute_statistical_anomaly(const std::array<double, 8>& feat);

    adapters::AiShieldAdapter ai_shield_;
    immune::TatarusImmuneCore tatarus_;
    tacmr::TacmrImmuneMemory tacmr_;
    adapters::MyceliaEngine mycelia_;
    policy::DeterministicPolicyGate gate_;

    std::uint64_t next_id_ = 1;
    std::array<double, 8> ewma_mean_{};
    std::array<double, 8> ewma_var_{};
    std::uint64_t stat_samples_ = 0;
    std::deque<std::uint64_t> recent_seqs_;
    std::unordered_map<std::string, std::string> known_comp_hashes_;
};

} // namespace sentinel::correlation
