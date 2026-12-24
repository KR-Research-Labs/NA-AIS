#include "tatarus_neural_network.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

namespace {

const char* stage_name(tatarus::neuro::SleepStage s) noexcept {
    switch (s) {
        case tatarus::neuro::SleepStage::Wake: return "Wake";
        case tatarus::neuro::SleepStage::Nrem: return "Nrem";
        case tatarus::neuro::SleepStage::Rem: return "Rem";
    }
    return "Wake";
}

struct EvalMetrics final {
    double benign_mean_att = 0.0;
    double attack_mean_att = 0.0;
    double separation = 0.0; // attack_mean_att - benign_mean_att
    double benign_mean_rate = 0.0;
    double attack_mean_rate = 0.0;
};

struct RunReport final {
    double time_scale = 0.0;
    bool sleep_enabled = false;
    std::uint64_t seed = 0;
    std::uint64_t steps = 0;
    std::uint64_t initial_hash = 0;
    std::uint64_t post_sleep_hash = 0;
    std::uint64_t sleep_transitions = 0;
    bool saw_nrem = false;
    bool saw_rem = false;
    bool returned_to_wake = false;
    std::uint64_t nrem_steps = 0;
    std::uint64_t rem_steps = 0;
    std::uint64_t total_spikes = 0;
    std::uint64_t ltp_events = 0;
    std::uint64_t ltd_events = 0;
    int tagged_synapses = 0;
    double max_sleep_pressure = 0.0;
    double final_sleep_pressure = 0.0;
    double final_waste = 0.0;
    double final_creb = 0.0;
    double final_protein = 0.0;
    double final_ecs = 0.0;
    double mean_rate_hz = 0.0;
    double elapsed_ms = 0.0;
    EvalMetrics eval{};
    std::vector<std::string> transition_log;
};

tatarus::neuro::SensorFrame make_frame(double sev, bool signed_ok, bool attack) {
    tatarus::neuro::SensorFrame f;
    f.touch.assign(16, 0.0);
    for (int i = 0; i < 8; ++i) {
        f.touch[static_cast<std::size_t>(i)] = std::clamp(sev * (0.65 + 0.05 * i), 0.0, 1.0);
    }
    for (int i = 8; i < 16; ++i) {
        f.touch[static_cast<std::size_t>(i)] = signed_ok ? 0.55 : 0.15;
    }
    f.contextEvents.assign(4, 0.0);
    f.contextEvents[0] = signed_ok ? 1.0 : 0.0;
    f.contextEvents[1] = attack ? 1.0 : 0.0;
    f.internalEnergy = std::clamp(1.0 - 0.2 * sev, 0.3, 1.0);
    f.novelty = std::clamp(sev, 0.0, 1.0);
    f.reward = attack ? -0.45 : (signed_ok ? 0.25 : 0.0);
    return f;
}

RunReport run_cycle(double time_scale, bool sleep_enabled, std::uint64_t seed) {
    const auto t0 = std::chrono::steady_clock::now();
    RunReport r;
    r.time_scale = time_scale;
    r.sleep_enabled = sleep_enabled;
    r.seed = seed;

    tatarus::neuro::NervousSystemConfig cfg;
    cfg.sensoryNeurons = 16;
    cfg.excitatoryNeurons = 32;
    cfg.inhibitoryNeurons = 10;
    cfg.contextNeurons = 12;
    cfg.motorNeurons = 8;
    cfg.modulatoryNeurons = 4;
    cfg.seed = seed;
    cfg.dtMs = 1.0;
    cfg.baseCurrent = 16.5;
    cfg.physiologyEnabled = true;
    cfg.physiologyTimeScale = time_scale;
    cfg.longTermPlasticityEnabled = true;
    cfg.homeostasisEnabled = true;
    cfg.structuralPlasticityEnabled = false;

    auto snn = std::make_unique<tatarus::neuro::PersistentNervousSystem>(cfg);
    tatarus::neuro::ExperimentalIntervention iv;
    iv.sleepEnabled = sleep_enabled;
    snn->setExperimentalIntervention(iv);
    snn->setLearningEnabled(true);

    r.initial_hash = snn->stateHash();

    // Calculate steps to simulate ~26 full circadian hours so Wake -> Nrem -> Rem -> Wake runs naturally
    const double sim_target_ms = 26.0 * 3'600'000.0;
    const std::uint64_t total_steps = static_cast<std::uint64_t>(std::ceil(sim_target_ms / (cfg.dtMs * time_scale)));
    r.steps = total_steps;

    const auto benign_f = make_frame(0.20, true, false);
    const auto attack_f = make_frame(0.85, false, true);

    tatarus::neuro::SleepStage prev_stage = tatarus::neuro::SleepStage::Wake;
    for (std::uint64_t s = 0; s < total_steps; ++s) {
        // First 25% of simulated day: active waking experience (mixed benign + attack episodes)
        // Remaining 75%: low-stimulus quiet period allowing natural circadian night / sleep consolidation
        const bool active_phase = (s < total_steps / 4);
        const auto& f = active_phase ? ((s % 5 == 0) ? attack_f : benign_f) : make_frame(0.05, true, false);
        (void)snn->step(f);
        if (active_phase && (s % 5 == 0 || s % 5 == 1)) {
            const bool is_atk = (s % 5 == 0);
            snn->beginEmbodiedAction(is_atk ? 1u : 0u);
            snn->endEmbodiedAction(is_atk ? -0.45 : 0.25, is_atk ? 0.0 : 1.0, is_atk ? 0.85 : 0.20);
            snn->endEmbodiedEpisode(!is_atk);
        }

        const auto& pm = snn->physiologyMetrics();
        if (pm.sleepPressure > r.max_sleep_pressure) r.max_sleep_pressure = pm.sleepPressure;
        if (pm.sleepStage == tatarus::neuro::SleepStage::Nrem) { r.saw_nrem = true; ++r.nrem_steps; }
        if (pm.sleepStage == tatarus::neuro::SleepStage::Rem) { r.saw_rem = true; ++r.rem_steps; }
        if (pm.sleepStage != prev_stage) {
            r.transition_log.push_back(
                "step=" + std::to_string(s) +
                " h=" + std::to_string(pm.circadianPhaseHours).substr(0, 4) +
                " p=" + std::to_string(pm.sleepPressure).substr(0, 4) +
                " " + stage_name(prev_stage) + "->" + stage_name(pm.sleepStage));
            if ((r.saw_nrem || r.saw_rem) && pm.sleepStage == tatarus::neuro::SleepStage::Wake) {
                r.returned_to_wake = true;
            }
            prev_stage = pm.sleepStage;
        }
    }

    r.post_sleep_hash = snn->stateHash();
    const auto& nm = snn->metrics();
    const auto& pm = snn->physiologyMetrics();
    r.sleep_transitions = pm.sleepTransitions;
    r.total_spikes = nm.totalSpikes;
    r.mean_rate_hz = nm.meanRateHz;
    r.ltp_events = pm.longTermPotentiationEvents;
    r.ltd_events = pm.longTermDepressionEvents;
    r.tagged_synapses = pm.taggedSynapses;
    r.final_sleep_pressure = pm.sleepPressure;
    r.final_waste = pm.tissueWaste;
    r.final_creb = pm.meanCrebActivation;
    r.final_protein = pm.meanProteinPool;
    r.final_ecs = pm.extracellularVolumeFraction;

    // Unseen validation probes (NO learning, identical probes for SleepOFF vs SleepON!)
    snn->setLearningEnabled(false);
    double b_att = 0.0, a_att = 0.0, b_rate = 0.0, a_rate = 0.0;
    constexpr int kProbes = 20;
    for (int i = 0; i < kProbes; ++i) {
        const auto mb = snn->step(benign_f);
        b_att += mb.attention;
        b_rate += snn->metrics().meanRateHz;
    }
    for (int i = 0; i < kProbes; ++i) {
        const auto ma = snn->step(attack_f);
        a_att += ma.attention;
        a_rate += snn->metrics().meanRateHz;
    }
    r.eval.benign_mean_att = b_att / kProbes;
    r.eval.attack_mean_att = a_att / kProbes;
    r.eval.separation = r.eval.attack_mean_att - r.eval.benign_mean_att;
    r.eval.benign_mean_rate = b_rate / kProbes;
    r.eval.attack_mean_rate = a_rate / kProbes;

    r.elapsed_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    return r;
}

} // namespace

int main() {
    const std::vector<double> scales = { 100'000.0, 250'000.0 };
    const std::vector<std::uint64_t> seeds = { 2026122401ULL, 2026122402ULL, 2026122403ULL };
    std::vector<RunReport> reports;

    for (double sc : scales) {
        for (std::uint64_t seed : seeds) {
            reports.push_back(run_cycle(sc, false, seed));
            reports.push_back(run_cycle(sc, true,  seed));
        }
    }

    std::cout << "=== ROH: REAL PHYSIOLOGICAL DREAM CYCLE (26 Simulated Hours, UNMODIFIED TATARUS) ===\n";
    for (const auto& r : reports) {
        std::cout << std::fixed << std::setprecision(3)
                  << "scale=" << std::setprecision(0) << r.time_scale
                  << " | seed=" << r.seed
                  << " | sleep=" << (r.sleep_enabled ? "ON " : "OFF")
                  << " | trans=" << r.sleep_transitions
                  << " | NREM=" << r.nrem_steps
                  << " | REM=" << r.rem_steps
                  << " | spikes=" << r.total_spikes
                  << " | LTP=" << r.ltp_events
                  << " | LTD=" << r.ltd_events
                  << " | tagSyn=" << r.tagged_synapses
                  << " | bAtt=" << std::setprecision(3) << r.eval.benign_mean_att
                  << " | aAtt=" << r.eval.attack_mean_att
                  << " | sep=" << r.eval.separation
                  << " | " << std::setprecision(1) << r.elapsed_ms << "ms\n";
        if (!r.transition_log.empty()) {
            std::cout << "   transitions: ";
            for (std::size_t i = 0; i < r.transition_log.size() && i < 6; ++i) {
                if (i) std::cout << " , ";
                std::cout << r.transition_log[i];
            }
            std::cout << "\n";
        }
    }

    const std::filesystem::path out_path = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\VALIDATION\\roh_physiological_dream_results.json";
    std::ofstream out(out_path, std::ios::binary | std::ios::trunc);
    out << std::fixed << std::setprecision(6);
    out << "{\n  \"experiment\": \"ROH - Real Physiological Dream Cycle (26h simulated, unmodified TATARUS)\",\n";
    out << "  \"runs\": [\n";
    for (std::size_t i = 0; i < reports.size(); ++i) {
        const auto& r = reports[i];
        if (i) out << ",\n";
        out << "    {\"time_scale\":" << r.time_scale
            << ",\"seed\":" << r.seed
            << ",\"sleep_enabled\":" << (r.sleep_enabled ? "true" : "false")
            << ",\"steps\":" << r.steps
            << ",\"hash_changed\":" << ((r.initial_hash != r.post_sleep_hash) ? "true" : "false")
            << ",\"sleep_transitions\":" << r.sleep_transitions
            << ",\"saw_nrem\":" << (r.saw_nrem ? "true" : "false")
            << ",\"saw_rem\":" << (r.saw_rem ? "true" : "false")
            << ",\"returned_to_wake\":" << (r.returned_to_wake ? "true" : "false")
            << ",\"nrem_steps\":" << r.nrem_steps
            << ",\"rem_steps\":" << r.rem_steps
            << ",\"total_spikes\":" << r.total_spikes
            << ",\"ltp_events\":" << r.ltp_events
            << ",\"ltd_events\":" << r.ltd_events
            << ",\"tagged_synapses\":" << r.tagged_synapses
            << ",\"max_sleep_pressure\":" << r.max_sleep_pressure
            << ",\"final_sleep_pressure\":" << r.final_sleep_pressure
            << ",\"final_waste\":" << r.final_waste
            << ",\"final_creb\":" << r.final_creb
            << ",\"final_protein\":" << r.final_protein
            << ",\"final_ecs\":" << r.final_ecs
            << ",\"mean_rate_hz\":" << r.mean_rate_hz
            << ",\"eval_benign_att\":" << r.eval.benign_mean_att
            << ",\"eval_attack_att\":" << r.eval.attack_mean_att
            << ",\"eval_separation\":" << r.eval.separation
            << ",\"eval_benign_rate\":" << r.eval.benign_mean_rate
            << ",\"eval_attack_rate\":" << r.eval.attack_mean_rate
            << ",\"elapsed_ms\":" << r.elapsed_ms << "}";
    }
    out << "\n  ]\n}\n";
    std::cout << "[OK] Saved: " << out_path.string() << "\n";
    return 0;
}
