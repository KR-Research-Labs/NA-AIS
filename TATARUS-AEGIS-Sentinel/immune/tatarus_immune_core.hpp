#pragma once

#include "../core/sentinel_types.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <string>

namespace sentinel::immune {

struct TatarusTelemetry final {
    double threat_load = 0.0;              // Global threat load [0,1]
    double process_threat_load = 0.0;      // Process-isolated threat load [0,1]
    double session_threat_load = 0.0;      // Session-scoped threat load [0,1]
    double network_threat_load = 0.0;      // Network-scoped threat load [0,1]
    double neural_mean_rate_hz = 0.0;
    std::uint64_t neural_spikes = 0;
    std::uint64_t neural_step = 0;
    std::uint64_t neural_state_hash = 0;
    double nervus_sympathetic = 0.0;
    double nervus_parasympathetic = 0.0;
    double nervus_hypothalamus = 0.0;
    double physiology_energy = 1.0;
    double eval_latency_ms = 0.0;
    double last_dt_seconds = 0.0;
    bool dale_principle_holds = true;
    ImmuneState state = ImmuneState::S0_Homeostasis;
    ImmuneState process_state = ImmuneState::S0_Homeostasis;
    ImmuneState session_state = ImmuneState::S0_Homeostasis;
    ImmuneState network_state = ImmuneState::S0_Homeostasis;
    std::array<double, static_cast<std::size_t>(ThreatDomain::Count)> domain_loads{};
};

class TatarusImmuneCore final {
public:
    TatarusImmuneCore();
    ~TatarusImmuneCore();
    TatarusImmuneCore(const TatarusImmuneCore&) = delete;
    TatarusImmuneCore& operator=(const TatarusImmuneCore&) = delete;

    // Integrates a sensory event using:
    //  - Time-normalized continuous relaxation: alpha(dt) = -expm1(-dt / tau)
    //  - Discrete impulse accumulation (so dt == 0 never zeroes out real events!)
    //  - Isolated Process / Session / Network immune states (no cross-process bleed!)
    //  - Real tatarus::nervus::System + real tatarus::neuro::PersistentNervousSystem
    [[nodiscard]] TatarusTelemetry process_event(const SensoryEvent& ev);

    [[nodiscard]] TatarusTelemetry tick_homeostasis(double dt_seconds = 0.25);

    [[nodiscard]] double process_threat_load_for(std::uint32_t pid, std::uint64_t creation_time_ft) const noexcept;
    [[nodiscard]] std::size_t tracked_processes() const noexcept;
    [[nodiscard]] const TatarusTelemetry& telemetry() const noexcept { return last_; }
    [[nodiscard]] ImmuneState state() const noexcept { return last_.state; }
    void enter_recovery() noexcept;
    void reset() noexcept;

    // Ablation toggles for scientific control groups
    bool enable_snn = true;
    bool enable_nervus = true;
    double tau_seconds = 8.0; // Continuous relaxation time constant

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
    TatarusTelemetry last_{};
};

} // namespace sentinel::immune
