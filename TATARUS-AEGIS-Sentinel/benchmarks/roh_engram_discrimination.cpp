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
#include <random>
#include <string>
#include <vector>

namespace {

using Vec = std::vector<double>;

double cosine_sim(const Vec& a, const Vec& b) noexcept {
    const std::size_t n = std::min(a.size(), b.size());
    double dot = 0.0, na = 0.0, nb = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        dot += a[i] * b[i];
        na += a[i] * a[i];
        nb += b[i] * b[i];
    }
    if (na <= 1e-12 || nb <= 1e-12) return 0.0;
    return dot / (std::sqrt(na) * std::sqrt(nb));
}

Vec extract_rate_vector(const tatarus::neuro::RepresentationState& rs) {
    Vec v;
    v.reserve(rs.neurons.size());
    for (const auto& n : rs.neurons) v.push_back(n.filteredRateHz);
    return v;
}

Vec extract_weight_vector(const tatarus::neuro::RepresentationState& rs) {
    Vec v;
    v.reserve(rs.synapses.size());
    for (const auto& s : rs.synapses) v.push_back(s.weight);
    return v;
}

double weight_l2_delta(const Vec& a, const Vec& b) noexcept {
    const std::size_t n = std::min(a.size(), b.size());
    double sum = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        const double d = a[i] - b[i];
        sum += d * d;
    }
    return std::sqrt(sum);
}

// NO attack label passed in SensorFrame! Only distinct spatial sensory profiles + noise.
tatarus::neuro::SensorFrame make_pattern_frame(bool class_b, std::mt19937_64& rng, double noise_sd) {
    std::normal_distribution<double> nd(0.0, noise_sd);
    tatarus::neuro::SensorFrame f;
    f.touch.assign(16, 0.0);
    for (int i = 0; i < 16; ++i) {
        // Class A (routine): energy focused on channels 0..7
        // Class B (novel/anomalous): energy focused on channels 8..15
        const double base = class_b ? ((i >= 8) ? 0.78 : 0.12) : ((i < 8) ? 0.72 : 0.10);
        f.touch[static_cast<std::size_t>(i)] = std::clamp(base + nd(rng), 0.0, 1.0);
    }
    f.contextEvents.assign(4, 0.0);
    f.internalEnergy = 0.85;
    f.novelty = class_b ? 0.65 : 0.25;
    f.reward = 0.0; // Strictly neutral — no supervised label leak!
    return f;
}

struct GroupMetrics final {
    std::string group;
    double time_scale = 0.0;
    std::uint64_t seed = 0;
    std::uint64_t sleep_transitions = 0;
    std::uint64_t nrem_steps = 0;
    std::uint64_t rem_steps = 0;
    std::uint64_t total_spikes = 0;
    int assemblies = 0;
    double weight_delta_l2 = 0.0;
    double cos_between = 0.0;
    double dist_between = 0.0;   // 1.0 - cos_between (higher = better discrimination)
    double stability_a = 0.0;    // within-class cosine similarity for pattern A
    double stability_b = 0.0;    // within-class cosine similarity for pattern B
    double elapsed_ms = 0.0;
};

} // namespace

int main() {
    const std::vector<double> scales = { 25'000.0, 50'000.0 };
    const std::vector<std::uint64_t> seeds = { 2026122401ULL, 2026122402ULL, 2026122403ULL };
    const std::filesystem::path snap_dir = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\build\\engram_snaps";
    std::filesystem::create_directories(snap_dir);

    enum class G { G1_WakeFrozen, G2_WakePlastic, G3_SleepPlastic, G4_SleepFrozen };
    const std::vector<std::pair<std::string, G>> defs = {
        { "G1_WakeFrozen",   G::G1_WakeFrozen   },
        { "G2_WakePlastic",  G::G2_WakePlastic  },
        { "G3_SleepPlastic", G::G3_SleepPlastic },
        { "G4_SleepFrozen",  G::G4_SleepFrozen  },
    };

    std::vector<GroupMetrics> results;

    for (double sc : scales) {
        const double sim_target_ms = 24.0 * 3'600'000.0;
        const std::uint64_t sleep_steps = static_cast<std::uint64_t>(std::ceil(sim_target_ms / sc));

        for (std::uint64_t seed : seeds) {
            // 1. Shared waking experience snapshot (identical starting point for G1-G4!)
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
            cfg.physiologyTimeScale = sc;
            cfg.longTermPlasticityEnabled = true;
            cfg.homeostasisEnabled = true;
            cfg.structuralPlasticityEnabled = false;

            const auto snap_path = snap_dir / ("base_" + std::to_string(static_cast<int>(sc)) + "_" + std::to_string(seed) + ".bin");
            {
                auto base = std::make_unique<tatarus::neuro::PersistentNervousSystem>(cfg);
                base->setLearningEnabled(true);
                std::mt19937_64 trng(seed + 11);
                for (int ep = 0; ep < 20; ++ep) {
                    const bool cls_b = (ep % 2 == 1);
                    for (int k = 0; k < 4; ++k) {
                        (void)base->step(make_pattern_frame(cls_b, trng, 0.04));
                    }
                    base->beginEmbodiedAction(cls_b ? 1u : 0u);
                    base->endEmbodiedAction(cls_b ? -0.3 : 0.3, cls_b ? 0.0 : 1.0, cls_b ? 0.65 : 0.25);
                    base->endEmbodiedEpisode(!cls_b);
                }
                base->saveSnapshot(snap_path);
            }

            // 2. Run G1-G4 from exact same snapshot for identical simulated time
            for (const auto& [label, g] : defs) {
                const auto t0 = std::chrono::steady_clock::now();
                auto snn = std::make_unique<tatarus::neuro::PersistentNervousSystem>(cfg);
                snn->loadSnapshot(snap_path);
                const Vec w_before = extract_weight_vector(snn->inspect());

                const bool sleep_on = (g == G::G3_SleepPlastic || g == G::G4_SleepFrozen);
                const bool learn_on = (g == G::G2_WakePlastic || g == G::G3_SleepPlastic);
                tatarus::neuro::ExperimentalIntervention iv;
                iv.sleepEnabled = sleep_on;
                snn->setExperimentalIntervention(iv);
                snn->setLearningEnabled(learn_on);

                tatarus::neuro::SensorFrame quiet;
                quiet.touch.assign(16, 0.05);
                quiet.contextEvents.assign(4, 0.0);
                quiet.internalEnergy = 0.90;

                std::uint64_t nrem = 0, rem = 0;
                for (std::uint64_t s = 0; s < sleep_steps; ++s) {
                    (void)snn->step(quiet);
                    const auto st = snn->physiologyMetrics().sleepStage;
                    if (st == tatarus::neuro::SleepStage::Nrem) ++nrem;
                    else if (st == tatarus::neuro::SleepStage::Rem) ++rem;
                }

                const Vec w_after = extract_weight_vector(snn->inspect());
                const auto& pm = snn->physiologyMetrics();
                const auto& nm = snn->metrics();

                // 3. Unseen noisy probes (learning disabled; measure raw RepresentationState vectors!)
                snn->setLearningEnabled(false);
                std::mt19937_64 erng(seed + 999);
                std::vector<Vec> reps_a, reps_b;
                for (int p = 0; p < 6; ++p) {
                    for (int k = 0; k < 5; ++k) (void)snn->step(make_pattern_frame(false, erng, 0.08));
                    reps_a.push_back(extract_rate_vector(snn->inspect()));
                    for (int k = 0; k < 5; ++k) (void)snn->step(make_pattern_frame(true, erng, 0.08));
                    reps_b.push_back(extract_rate_vector(snn->inspect()));
                }

                double sum_ab = 0.0, sum_aa = 0.0, sum_bb = 0.0;
                int cnt_ab = 0, cnt_aa = 0, cnt_bb = 0;
                for (std::size_t i = 0; i < reps_a.size(); ++i) {
                    for (std::size_t j = 0; j < reps_b.size(); ++j) {
                        sum_ab += cosine_sim(reps_a[i], reps_b[j]);
                        ++cnt_ab;
                    }
                    for (std::size_t j = i + 1; j < reps_a.size(); ++j) {
                        sum_aa += cosine_sim(reps_a[i], reps_a[j]);
                        ++cnt_aa;
                        sum_bb += cosine_sim(reps_b[i], reps_b[j]);
                        ++cnt_bb;
                    }
                }

                GroupMetrics gm;
                gm.group = label;
                gm.time_scale = sc;
                gm.seed = seed;
                gm.sleep_transitions = pm.sleepTransitions;
                gm.nrem_steps = nrem;
                gm.rem_steps = rem;
                gm.total_spikes = nm.totalSpikes;
                gm.assemblies = nm.assemblyCount;
                gm.weight_delta_l2 = weight_l2_delta(w_before, w_after);
                gm.cos_between = cnt_ab ? (sum_ab / cnt_ab) : 0.0;
                gm.dist_between = 1.0 - gm.cos_between;
                gm.stability_a = cnt_aa ? (sum_aa / cnt_aa) : 0.0;
                gm.stability_b = cnt_bb ? (sum_bb / cnt_bb) : 0.0;
                gm.elapsed_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
                results.push_back(gm);
            }
            std::filesystem::remove(snap_path);
        }
    }
    std::filesystem::remove_all(snap_dir);

    std::cout << "=== ROH: NEURAL ENGRAM DISCRIMINATION (G1-G4, No Labels, Identical Snapshots) ===\n";
    for (const auto& r : results) {
        std::cout << std::fixed << std::setprecision(4)
                  << "scale=" << std::setprecision(0) << r.time_scale
                  << " | seed=" << r.seed
                  << " | " << std::setw(16) << std::left << r.group << std::right
                  << " | tr=" << std::setw(2) << r.sleep_transitions
                  << " | NREM=" << std::setw(4) << r.nrem_steps
                  << " | REM=" << std::setw(3) << r.rem_steps
                  << " | wL2=" << std::setprecision(4) << r.weight_delta_l2
                  << " | distAB=" << r.dist_between
                  << " | stabA=" << r.stability_a
                  << " | stabB=" << r.stability_b
                  << " | asm=" << r.assemblies
                  << " | " << std::setprecision(1) << r.elapsed_ms << "ms\n";
    }

    const std::filesystem::path out_path = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\VALIDATION\\roh_engram_discrimination_results.json";
    std::ofstream out(out_path, std::ios::binary | std::ios::trunc);
    out << std::fixed << std::setprecision(6);
    out << "{\n  \"experiment\": \"ROH - Neural Engram Discrimination (G1-G4, no labels, identical snapshots)\",\n";
    out << "  \"rows\": [\n";
    for (std::size_t i = 0; i < results.size(); ++i) {
        const auto& r = results[i];
        if (i) out << ",\n";
        out << "    {\"time_scale\":" << r.time_scale
            << ",\"seed\":" << r.seed
            << ",\"group\":\"" << r.group
            << "\",\"sleep_transitions\":" << r.sleep_transitions
            << ",\"nrem_steps\":" << r.nrem_steps
            << ",\"rem_steps\":" << r.rem_steps
            << ",\"total_spikes\":" << r.total_spikes
            << ",\"assemblies\":" << r.assemblies
            << ",\"weight_delta_l2\":" << r.weight_delta_l2
            << ",\"cos_between\":" << r.cos_between
            << ",\"dist_between\":" << r.dist_between
            << ",\"stability_a\":" << r.stability_a
            << ",\"stability_b\":" << r.stability_b
            << ",\"elapsed_ms\":" << r.elapsed_ms << "}";
    }
    out << "\n  ]\n}\n";
    std::cout << "[OK] Saved: " << out_path.string() << "\n";
    return 0;
}
