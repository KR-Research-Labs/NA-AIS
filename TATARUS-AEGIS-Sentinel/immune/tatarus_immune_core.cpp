#include "tatarus_immune_core.hpp"

#include "tatarus/nervus.hpp"
#include "tatarus_neural_network.hpp"

#include <algorithm>
#include <cmath>
#include <unordered_map>

namespace sentinel::immune {

namespace {

// Numerically stable continuous exponential relaxation factor:
// alpha(dt) = -expm1(-dt / tau) in [0, 1]
double alpha_dt(double dt_sec, double tau_sec) noexcept {
    if (!std::isfinite(dt_sec) || dt_sec <= 0.0) return 0.0;
    if (!std::isfinite(tau_sec) || tau_sec <= 1e-6) return 1.0;
    const double x = std::clamp(dt_sec / tau_sec, 0.0, 50.0);
    return std::clamp(-std::expm1(-x), 0.0, 1.0);
}

ImmuneState state_for_load(double load,
                             bool hard_rule,
                             bool has_impact = true,
                             std::size_t active_domains = 2) noexcept {
    if (hard_rule) return ImmuneState::S4_Containment;
    if (!std::isfinite(load)) return ImmuneState::S1_Orientation;
    // Capability-only repetitions of a single domain MUST NOT escalate past S2_Suspicion.
    // S3_Defense / S4_Containment require either actual impact/mutation evidence, a hard rule,
    // or simultaneous multi-domain causal correlation (>=2 active threat domains).
    const bool escalation_allowed = has_impact || (active_domains >= 2);
    if (load >= 0.80) return escalation_allowed ? ImmuneState::S4_Containment : ImmuneState::S2_Suspicion;
    if (load >= 0.60) return escalation_allowed ? ImmuneState::S3_Defense : ImmuneState::S2_Suspicion;
    if (load >= 0.38) return ImmuneState::S2_Suspicion;
    if (load >= 0.16) return ImmuneState::S1_Orientation;
    return ImmuneState::S0_Homeostasis;
}

struct ScopedState final {
    double threat_load = 0.0;
    std::uint64_t last_mono_ns = 0;
    bool has_impact_evidence = false;
    std::array<double, static_cast<std::size_t>(ThreatDomain::Count)> domains{};

    [[nodiscard]] std::size_t active_domain_count(double threshold = 0.35) const noexcept {
        std::size_t n = 0;
        for (double d : domains) {
            if (d >= threshold) ++n;
        }
        return n;
    }
};

} // namespace

class TatarusImmuneCore::Impl final {
public:
    tatarus::nervus::System nervus;
    std::unique_ptr<tatarus::neuro::PersistentNervousSystem> snn;
    std::array<double, static_cast<std::size_t>(ThreatDomain::Count)> global_domains{};
    std::unordered_map<std::string, ScopedState> process_states;
    std::unordered_map<std::uint32_t, ScopedState> session_states;
    ScopedState network_state;
    bool global_has_impact = false;
    double global_threat_load = 0.0;
    std::uint64_t last_global_mono_ns = 0;
    ImmuneState state = ImmuneState::S0_Homeostasis;
    std::uint32_t recovery_ticks = 0;

    Impl() {
        tatarus::neuro::NervousSystemConfig cfg;
        cfg.sensoryNeurons = 16;
        cfg.excitatoryNeurons = 32;
        cfg.inhibitoryNeurons = 10;
        cfg.contextNeurons = 12;
        cfg.motorNeurons = 8;
        cfg.modulatoryNeurons = 4;
        cfg.seed = 20261224ULL;
        cfg.physiologyEnabled = true;
        cfg.homeostasisEnabled = true;
        cfg.structuralPlasticityEnabled = false;
        snn = std::make_unique<tatarus::neuro::PersistentNervousSystem>(cfg);
        snn->setLearningEnabled(true);
    }

    static std::string proc_key(std::uint32_t pid, std::uint64_t ct) {
        return std::to_string(pid) + ":" + std::to_string(ct);
    }

    static double update_scoped(ScopedState& sc,
                                const SensoryEvent& ev,
                                double tau_sec,
                                double& max_dom_out,
                                double& mean_dom_out) noexcept {
        double dt_sec = 0.0;
        if (sc.last_mono_ns > 0 && ev.monotonic_ns >= sc.last_mono_ns) {
            dt_sec = static_cast<double>(ev.monotonic_ns - sc.last_mono_ns) * 1e-9;
            dt_sec = std::clamp(dt_sec, 0.0, 3600.0);
        }
        if (ev.monotonic_ns > sc.last_mono_ns) {
            sc.last_mono_ns = ev.monotonic_ns;
        }

        const double decay_alpha = alpha_dt(dt_sec, tau_sec);
        double max_d = 0.0;
        double sum_d = 0.0;
        for (std::size_t i = 0; i < sc.domains.size(); ++i) {
            const double raw_in = std::isfinite(ev.features[i]) ? std::clamp(ev.features[i], 0.0, 1.0) : 0.0;
            const double stimulus = ev.authorized_context ? (raw_in * 0.25) : raw_in;
            if (ev.is_discrete_impulse) {
                // Continuous relaxation over dt + discrete event impulse (never zero at dt==0!)
                const double relaxed = sc.domains[i] * (1.0 - decay_alpha);
                sc.domains[i] = std::clamp(relaxed + stimulus * 0.42, 0.0, 1.0);
            } else {
                const double a = std::max(decay_alpha, 0.10);
                sc.domains[i] = std::clamp(sc.domains[i] + a * (stimulus - sc.domains[i]), 0.0, 1.0);
            }
            if (sc.domains[i] > max_d) max_d = sc.domains[i];
            sum_d += sc.domains[i];
        }
        if (ev.is_impact_evidence || ev.hard_rule_match) {
            sc.has_impact_evidence = true;
        } else if (dt_sec > tau_sec * 3.0) {
            sc.has_impact_evidence = false;
        }
        max_dom_out = max_d;
        mean_dom_out = sum_d / static_cast<double>(sc.domains.size());
        return dt_sec;
    }
};

TatarusImmuneCore::TatarusImmuneCore() : impl_(std::make_unique<Impl>()) {}
TatarusImmuneCore::~TatarusImmuneCore() = default;

TatarusTelemetry TatarusImmuneCore::process_event(const SensoryEvent& ev) {
    const auto t0 = std::chrono::steady_clock::now();

    // 1) Update isolated Process Immune State (bounded map)
    if (impl_->process_states.size() > 1024) {
        impl_->process_states.erase(impl_->process_states.begin());
    }
    const std::string pkey = Impl::proc_key(ev.pid, ev.creation_time_ft);
    auto& pstate = impl_->process_states[pkey];
    double p_max = 0.0, p_mean = 0.0;
    const double dt_sec = Impl::update_scoped(pstate, ev, tau_seconds, p_max, p_mean);

    // 2) Update Session Immune State
    auto& sstate = impl_->session_states[ev.session_id];
    double s_max = 0.0, s_mean = 0.0;
    (void)Impl::update_scoped(sstate, ev, tau_seconds * 1.5, s_max, s_mean);

    // 3) Update Network Immune State (when network/exfil relevant)
    double n_max = 0.0, n_mean = 0.0;
    if (ev.sensor == SensorId::Network || ev.features[2] > 0.0 || ev.features[7] > 0.0) {
        (void)Impl::update_scoped(impl_->network_state, ev, tau_seconds, n_max, n_mean);
    } else {
        n_max = impl_->network_state.threat_load;
    }

    // 4) Update global domains via continuous relaxation + impulse
    double g_dt = 0.0;
    if (impl_->last_global_mono_ns > 0 && ev.monotonic_ns >= impl_->last_global_mono_ns) {
        g_dt = std::clamp(static_cast<double>(ev.monotonic_ns - impl_->last_global_mono_ns) * 1e-9, 0.0, 3600.0);
    }
    if (ev.monotonic_ns > impl_->last_global_mono_ns) {
        impl_->last_global_mono_ns = ev.monotonic_ns;
    }
    const double g_alpha = alpha_dt(g_dt, tau_seconds);
    double g_max = 0.0, g_sum = 0.0;
    for (std::size_t i = 0; i < impl_->global_domains.size(); ++i) {
        const double raw_in = std::isfinite(ev.features[i]) ? std::clamp(ev.features[i], 0.0, 1.0) : 0.0;
        const double stimulus = ev.authorized_context ? (raw_in * 0.25) : raw_in;
        impl_->global_domains[i] = std::clamp(
            impl_->global_domains[i] * (1.0 - g_alpha) + stimulus * 0.42, 0.0, 1.0);
        if (impl_->global_domains[i] > g_max) g_max = impl_->global_domains[i];
        g_sum += impl_->global_domains[i];
    }
    const double g_mean = g_sum / static_cast<double>(impl_->global_domains.size());
    std::size_t g_active_domains = 0;
    for (double d : impl_->global_domains) {
        if (d >= 0.35) ++g_active_domains;
    }
    if (ev.is_impact_evidence || ev.hard_rule_match) {
        impl_->global_has_impact = true;
    } else if (g_dt > tau_seconds * 3.0) {
        impl_->global_has_impact = false;
    }

    // 5) Real TATARUS NERVUS autonomic circuit
    double nervus_sym = 0.0, nervus_para = 0.0, nervus_hypo = 0.0;
    if (enable_nervus) {
        tatarus::nervus::Receptors rec;
        rec.socialThreatDrive = std::clamp(p_max, 0.0, 1.0);
        rec.socialSafetyDrive = ev.authorized_context ? 0.85 : (1.0 - p_max) * 0.5;
        rec.mapMmHg = 93.3 + p_max * 28.0;
        rec.atrialPressureMmHg = 3.5 + p_max * 2.5;
        impl_->nervus.advance(std::clamp(dt_sec > 0.0 ? dt_sec : 0.02, 0.005, 0.2), rec);
        const auto& circ = impl_->nervus.circuit();
        nervus_sym = circ.sympathetic;
        nervus_para = circ.parasympathetic;
        nervus_hypo = circ.hypothalamus;
    }

    // 6) Real TATARUS spiking PersistentNervousSystem
    double motor_attention = 0.0, mean_rate = 0.0, phys_energy = 1.0;
    std::uint64_t total_spikes = 0, neural_step = 0, neural_hash = 0;
    bool dale_ok = true;
    if (enable_snn) {
        tatarus::neuro::SensorFrame frame;
        frame.touch.assign(pstate.domains.begin(), pstate.domains.end());
        frame.contextEvents.assign(4, 0.0);
        frame.contextEvents[0] = ev.authorized_context ? 1.0 : 0.0;
        frame.contextEvents[1] = ev.signature_valid ? 1.0 : 0.0;
        frame.contextEvents[2] = ev.elevated ? 1.0 : 0.0;
        frame.contextEvents[3] = ev.hard_rule_match ? 1.0 : 0.0;
        frame.internalEnergy = std::clamp(1.0 - 0.3 * p_max, 0.2, 1.0);
        frame.novelty = std::clamp(ev.severity_hint, 0.0, 1.0);
        frame.reward = ev.authorized_context ? 0.1 : -0.15 * p_max;

        const auto motor = impl_->snn->step(frame);
        const auto& nmetrics = impl_->snn->metrics();
        motor_attention = motor.attention;
        mean_rate = nmetrics.meanRateHz;
        total_spikes = nmetrics.totalSpikes;
        neural_step = nmetrics.step;
        neural_hash = impl_->snn->stateHash();
        phys_energy = nmetrics.meanEnergy;
        dale_ok = impl_->snn->dalePrincipleHolds();
    }

    // 7) Update process-scoped, session-scoped, network-scoped, and global ThreatLoads
    const double neural_boost = std::clamp(motor_attention, 0.0, 1.0) * (enable_snn ? 0.14 : 0.0) +
                                std::clamp(nervus_sym, 0.0, 1.0) * (enable_nervus ? 0.14 : 0.0);
    // Genuine multi-domain kill-chain synergy (e.g., Drop + Persistence + Network on the same PID)
    // raises threat load without letting single-domain bursts escalate.
    const std::size_t p_domains = pstate.active_domain_count(0.12);
    const double multi_domain_bonus = (p_domains >= 3) ? 0.42 : ((p_domains == 2 && pstate.has_impact_evidence) ? 0.22 : 0.0);
    const double p_raw = std::clamp(p_max * 0.56 + p_mean * 0.26 + neural_boost + multi_domain_bonus, 0.0, 1.0);
    const double p_a = std::max(alpha_dt(dt_sec, tau_seconds), ev.is_discrete_impulse ? 0.35 : 0.10);
    pstate.threat_load = std::clamp(pstate.threat_load + p_a * (p_raw - pstate.threat_load), 0.0, 1.0);
    if (p_domains >= 3 && pstate.has_impact_evidence) {
        pstate.threat_load = std::max(pstate.threat_load, 0.65);
    }
    if (ev.hard_rule_match) pstate.threat_load = std::max(pstate.threat_load, 0.95);

    sstate.threat_load = std::clamp(sstate.threat_load * 0.8 + (s_max * 0.6 + s_mean * 0.4) * 0.2, 0.0, 1.0);
    impl_->network_state.threat_load = std::clamp(
        impl_->network_state.threat_load * 0.75 + (n_max * 0.7 + n_mean * 0.3) * 0.25, 0.0, 1.0);

    const double g_raw = std::clamp(g_max * 0.52 + g_mean * 0.28 + neural_boost, 0.0, 1.0);
    impl_->global_threat_load = std::clamp(
        impl_->global_threat_load + g_alpha * (g_raw - impl_->global_threat_load) +
            (ev.is_discrete_impulse ? 0.20 * (g_raw - impl_->global_threat_load) : 0.0),
        0.0, 1.0);
    if (ev.hard_rule_match) impl_->global_threat_load = std::max(impl_->global_threat_load, 0.95);

    impl_->state = state_for_load(impl_->global_threat_load,
                                  ev.hard_rule_match,
                                  impl_->global_has_impact,
                                  g_active_domains);
    const auto t1 = std::chrono::steady_clock::now();

    last_.threat_load = impl_->global_threat_load;
    last_.process_threat_load = pstate.threat_load;
    last_.session_threat_load = sstate.threat_load;
    last_.network_threat_load = impl_->network_state.threat_load;
    last_.neural_mean_rate_hz = mean_rate;
    last_.neural_spikes = total_spikes;
    last_.neural_step = neural_step;
    last_.neural_state_hash = neural_hash;
    last_.nervus_sympathetic = nervus_sym;
    last_.nervus_parasympathetic = nervus_para;
    last_.nervus_hypothalamus = nervus_hypo;
    last_.physiology_energy = phys_energy;
    last_.dale_principle_holds = dale_ok;
    last_.domain_loads = pstate.domains;
    last_.state = impl_->state;
    last_.process_state = state_for_load(pstate.threat_load,
                                         ev.hard_rule_match,
                                         pstate.has_impact_evidence,
                                         pstate.active_domain_count());
    last_.session_state = state_for_load(sstate.threat_load,
                                         false,
                                         sstate.has_impact_evidence,
                                         sstate.active_domain_count());
    last_.network_state = state_for_load(impl_->network_state.threat_load,
                                         false,
                                         impl_->network_state.has_impact_evidence,
                                         impl_->network_state.active_domain_count());
    last_.last_dt_seconds = dt_sec;
    last_.eval_latency_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    return last_;
}

TatarusTelemetry TatarusImmuneCore::tick_homeostasis(double dt_seconds) {
    const double a = alpha_dt(dt_seconds, tau_seconds);
    for (auto& d : impl_->global_domains) d *= (1.0 - a);
    impl_->global_threat_load *= (1.0 - a);
    if (impl_->global_threat_load < 0.18) impl_->global_has_impact = false;
    std::size_t g_active_domains = 0;
    for (double d : impl_->global_domains) {
        if (d >= 0.35) ++g_active_domains;
    }
    for (auto& [k, ps] : impl_->process_states) {
        ps.threat_load *= (1.0 - a);
        for (auto& d : ps.domains) d *= (1.0 - a);
        if (ps.threat_load < 0.18) ps.has_impact_evidence = false;
    }
    impl_->state = state_for_load(impl_->global_threat_load, false, impl_->global_has_impact, g_active_domains);
    last_.threat_load = impl_->global_threat_load;
    last_.state = impl_->state;
    return last_;
}

double TatarusImmuneCore::process_threat_load_for(std::uint32_t pid, std::uint64_t creation_time_ft) const noexcept {
    const auto it = impl_->process_states.find(Impl::proc_key(pid, creation_time_ft));
    return it == impl_->process_states.end() ? 0.0 : it->second.threat_load;
}

std::size_t TatarusImmuneCore::tracked_processes() const noexcept {
    return impl_->process_states.size();
}

void TatarusImmuneCore::enter_recovery() noexcept {
    impl_->state = ImmuneState::S5_Recovery;
    impl_->recovery_ticks = 0;
    last_.state = ImmuneState::S5_Recovery;
}

void TatarusImmuneCore::reset() noexcept {
    impl_->global_domains.fill(0.0);
    impl_->process_states.clear();
    impl_->session_states.clear();
    impl_->network_state = ScopedState{};
    impl_->global_has_impact = false;
    impl_->global_threat_load = 0.0;
    impl_->last_global_mono_ns = 0;
    impl_->state = ImmuneState::S0_Homeostasis;
    impl_->recovery_ticks = 0;
    last_ = {};
}

} // namespace sentinel::immune
