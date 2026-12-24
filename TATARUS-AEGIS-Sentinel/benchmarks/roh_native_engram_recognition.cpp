#include "tatarus_neural_network.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <numeric>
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

Vec extract_fast_rates(const tatarus::neuro::RepresentationState& rs) {
    Vec v;
    v.reserve(rs.neurons.size());
    for (const auto& n : rs.neurons) v.push_back(n.fastRateHz);
    return v;
}

Vec extract_filtered_rates(const tatarus::neuro::RepresentationState& rs) {
    Vec v;
    v.reserve(rs.neurons.size());
    for (const auto& n : rs.neurons) v.push_back(n.filteredRateHz);
    return v;
}

Vec vec_diff(const Vec& a, const Vec& b) {
    const std::size_t n = std::min(a.size(), b.size());
    Vec d(n, 0.0);
    for (std::size_t i = 0; i < n; ++i) d[i] = a[i] - b[i];
    return d;
}

Vec extract_weights(const tatarus::neuro::RepresentationState& rs) {
    Vec v;
    v.reserve(rs.synapses.size());
    for (const auto& s : rs.synapses) v.push_back(s.weight);
    return v;
}

double l2_delta(const Vec& a, const Vec& b) noexcept {
    const std::size_t n = std::min(a.size(), b.size());
    double sum = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        const double d = a[i] - b[i];
        sum += d * d;
    }
    return std::sqrt(sum);
}

// Truly stimulus-free rest frame (all sensory channels strictly 0.0)
tatarus::neuro::SensorFrame make_zero_rest() {
    tatarus::neuro::SensorFrame f;
    f.touch.assign(16, 0.0);
    f.contextEvents.assign(4, 0.0);
    f.internalEnergy = 0.90;
    f.novelty = 0.0;
    f.reward = 0.0;
    return f;
}

// Old quiet frame with constant 0.05 touch (for explicit hypothesis verification)
tatarus::neuro::SensorFrame make_legacy_quiet_005() {
    tatarus::neuro::SensorFrame f;
    f.touch.assign(16, 0.05);
    f.contextEvents.assign(4, 0.0);
    f.internalEnergy = 0.90;
    f.novelty = 0.0;
    f.reward = 0.0;
    return f;
}

// Episode-constant sensory frame: noise sampled ONCE per episode, NO reward/novelty label leak!
tatarus::neuro::SensorFrame make_episode_frame(bool class_b, std::mt19937_64& rng, double noise_sd) {
    std::normal_distribution<double> nd(0.0, noise_sd);
    tatarus::neuro::SensorFrame f;
    f.touch.assign(16, 0.0);
    for (int i = 0; i < 16; ++i) {
        const double base = class_b ? ((i >= 8) ? 0.78 : 0.08) : ((i < 8) ? 0.78 : 0.08);
        f.touch[static_cast<std::size_t>(i)] = std::clamp(base + nd(rng), 0.01, 1.0);
    }
    f.contextEvents.assign(4, 0.0);
    f.internalEnergy = 0.85;
    f.novelty = 0.0; // Strictly identical for A and B — zero label leak!
    f.reward = 0.0;  // Strictly identical for A and B — zero label leak!
    return f;
}

struct SeparationStats final {
    double s_aa = 0.0;
    double s_bb = 0.0;
    double s_ab = 0.0;
    double margin_m = 0.0; // M = (S_AA + S_BB)/2 - S_AB (>0 indicates class separation)
};

SeparationStats compute_margin(const std::vector<Vec>& reps_a, const std::vector<Vec>& reps_b) noexcept {
    double saa = 0.0, sbb = 0.0, sab = 0.0;
    int caa = 0, cbb = 0, cab = 0;
    for (std::size_t i = 0; i < reps_a.size(); ++i) {
        for (std::size_t j = 0; j < reps_b.size(); ++j) {
            sab += cosine_sim(reps_a[i], reps_b[j]);
            ++cab;
        }
        for (std::size_t j = i + 1; j < reps_a.size(); ++j) {
            saa += cosine_sim(reps_a[i], reps_a[j]);
            ++caa;
        }
    }
    for (std::size_t i = 0; i < reps_b.size(); ++i) {
        for (std::size_t j = i + 1; j < reps_b.size(); ++j) {
            sbb += cosine_sim(reps_b[i], reps_b[j]);
            ++cbb;
        }
    }
    SeparationStats st;
    st.s_aa = caa ? saa / caa : 0.0;
    st.s_bb = cbb ? sbb / cbb : 0.0;
    st.s_ab = cab ? sab / cab : 0.0;
    st.margin_m = 0.5 * (st.s_aa + st.s_bb) - st.s_ab;
    return st;
}

struct ProbeEvalResult final {
    int n_probes_per_class = 0;
    int assemblies_total = 0;
    int hits_a = 0;
    int hits_b = 0;
    int correct_native = 0;      // Majority-mapping recognition accuracy on unseen probes
    int recognized_total = 0;    // Probes that triggered any native assembly (activeAssembly >= 0)
    int distinct_asm_a = 0;
    int distinct_asm_b = 0;
    double native_accuracy = 0.0;
    double proto_dist_ab = -1.0; // 1 - cos(proto_A, proto_B) when both classes have a dominant assembly
    int dominant_asm_a = -1;
    int dominant_asm_b = -1;
    SeparationStats fast_evoked;
    SeparationStats filt_evoked;
};

ProbeEvalResult evaluate_probes(
    tatarus::neuro::PersistentNervousSystem& snn,
    int duration_ms,
    int gap_ms,
    int probes_per_class,
    std::uint64_t seed) {

    snn.setLearningEnabled(false);
    std::mt19937_64 rng(seed);

    // Randomized probe order
    std::vector<bool> order;
    order.reserve(static_cast<std::size_t>(probes_per_class * 2));
    for (int i = 0; i < probes_per_class; ++i) {
        order.push_back(false);
        order.push_back(true);
    }
    std::shuffle(order.begin(), order.end(), rng);

    const auto rest = make_zero_rest();
    std::vector<Vec> fast_a, fast_b, filt_a, filt_b;
    std::map<int, int> asm_counts_a, asm_counts_b;
    std::vector<std::pair<bool, int>> probe_asms;

    for (bool cls_b : order) {
        for (int g = 0; g < gap_ms; ++g) (void)snn.step(rest);
        const auto base_rs = snn.inspect();
        const Vec base_fast = extract_fast_rates(base_rs);
        const Vec base_filt = extract_filtered_rates(base_rs);

        const auto stim = make_episode_frame(cls_b, rng, 0.06);
        int fired_asm = -1;
        for (int t = 0; t < duration_ms; ++t) {
            (void)snn.step(stim);
            const int act = snn.metrics().activeAssembly;
            if (act >= 0 && fired_asm < 0) fired_asm = act;
        }
        const auto end_rs = snn.inspect();
        Vec df = vec_diff(extract_fast_rates(end_rs), base_fast);
        Vec dl = vec_diff(extract_filtered_rates(end_rs), base_filt);
        if (cls_b) {
            fast_b.push_back(std::move(df));
            filt_b.push_back(std::move(dl));
            if (fired_asm >= 0) ++asm_counts_b[fired_asm];
        } else {
            fast_a.push_back(std::move(df));
            filt_a.push_back(std::move(dl));
            if (fired_asm >= 0) ++asm_counts_a[fired_asm];
        }
        probe_asms.push_back({cls_b, fired_asm});
    }

    // Determine dominant assembly per class & compute prototype distance
    ProbeEvalResult res;
    res.n_probes_per_class = probes_per_class;
    const auto final_rs = snn.inspect();
    res.assemblies_total = static_cast<int>(final_rs.assemblies.size());
    res.distinct_asm_a = static_cast<int>(asm_counts_a.size());
    res.distinct_asm_b = static_cast<int>(asm_counts_b.size());

    int best_ca = 0;
    for (const auto& [id, c] : asm_counts_a) {
        res.hits_a += c;
        if (c > best_ca) { best_ca = c; res.dominant_asm_a = id; }
    }
    int best_cb = 0;
    for (const auto& [id, c] : asm_counts_b) {
        res.hits_b += c;
        if (c > best_cb) { best_cb = c; res.dominant_asm_b = id; }
    }
    res.recognized_total = res.hits_a + res.hits_b;

    // Assign each assembly ID to whichever class activates it more often
    std::map<int, bool> asm_label;
    for (const auto& [id, ca] : asm_counts_a) {
        const int cb = asm_counts_b.count(id) ? asm_counts_b.at(id) : 0;
        asm_label[id] = (cb > ca);
    }
    for (const auto& [id, cb] : asm_counts_b) {
        if (!asm_label.count(id)) asm_label[id] = true;
    }
    for (const auto& [cls_b, aid] : probe_asms) {
        if (aid >= 0 && asm_label.count(aid) && asm_label[aid] == cls_b) {
            ++res.correct_native;
        }
    }
    res.native_accuracy = static_cast<double>(res.correct_native) / static_cast<double>(probes_per_class * 2);

    if (res.dominant_asm_a >= 0 && res.dominant_asm_b >= 0
        && static_cast<std::size_t>(res.dominant_asm_a) < final_rs.assemblies.size()
        && static_cast<std::size_t>(res.dominant_asm_b) < final_rs.assemblies.size()) {
        const auto& pa = final_rs.assemblies[static_cast<std::size_t>(res.dominant_asm_a)].prototype;
        const auto& pb = final_rs.assemblies[static_cast<std::size_t>(res.dominant_asm_b)].prototype;
        res.proto_dist_ab = 1.0 - cosine_sim(pa, pb);
    }

    res.fast_evoked = compute_margin(fast_a, fast_b);
    res.filt_evoked = compute_margin(filt_a, filt_b);
    return res;
}

tatarus::neuro::NervousSystemConfig make_cfg(std::uint64_t seed, double time_scale) {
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
    return cfg;
}

void train_episodes(
    tatarus::neuro::PersistentNervousSystem& snn,
    int episodes_per_class,
    int duration_ms,
    int gap_ms,
    std::uint64_t seed) {

    snn.setLearningEnabled(true);
    std::mt19937_64 rng(seed);
    std::vector<bool> order;
    for (int i = 0; i < episodes_per_class; ++i) {
        order.push_back(false);
        order.push_back(true);
    }
    std::shuffle(order.begin(), order.end(), rng);
    const auto rest = make_zero_rest();
    for (bool cls_b : order) {
        for (int g = 0; g < gap_ms; ++g) (void)snn.step(rest);
        const auto stim = make_episode_frame(cls_b, rng, 0.04);
        for (int t = 0; t < duration_ms; ++t) (void)snn.step(stim);
    }
    for (int g = 0; g < gap_ms; ++g) (void)snn.step(rest);
}

} // namespace

int main() {
    const std::filesystem::path snap_dir = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\build\\native_engram_snaps";
    std::filesystem::create_directories(snap_dir);
    const std::filesystem::path out_path = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\VALIDATION\\roh_native_engram_recognition_results.json";
    std::ofstream out(out_path, std::ios::binary | std::ios::trunc);
    out << std::fixed << std::setprecision(6);
    out << "{\n  \"experiment\": \"ROH - Native Engram Recognition & Sleep Consolidation\",\n";

    // =========================================================================
    // PART 0: Verify legacy quiet=0.05 assembly-creation hypothesis
    // =========================================================================
    int quiet005_asm = 0, quiet000_asm = 0;
    {
        auto s1 = std::make_unique<tatarus::neuro::PersistentNervousSystem>(make_cfg(2026122401ULL, 25000.0));
        s1->setLearningEnabled(true);
        const auto q05 = make_legacy_quiet_005();
        for (int t = 0; t < 200; ++t) (void)s1->step(q05);
        quiet005_asm = s1->metrics().assemblyCount;

        auto s2 = std::make_unique<tatarus::neuro::PersistentNervousSystem>(make_cfg(2026122401ULL, 25000.0));
        s2->setLearningEnabled(true);
        const auto q00 = make_zero_rest();
        for (int t = 0; t < 200; ++t) (void)s2->step(q00);
        quiet000_asm = s2->metrics().assemblyCount;
    }
    std::cout << "=== PART 0: QUIET-STIMULUS HYPOTHESIS CHECK (200 ms, no training) ===\n"
              << "quiet_touch_0.05 -> assemblies=" << quiet005_asm << "\n"
              << "quiet_touch_0.00 -> assemblies=" << quiet000_asm << "\n\n";
    out << "  \"quiet_hypothesis_check\": {\"quiet_005_assemblies\":" << quiet005_asm
        << ",\"quiet_000_assemblies\":" << quiet000_asm << "},\n";

    // =========================================================================
    // PART 1: Waking Positive Control — Stimulus Duration Sweep (25/50/100/250 ms)
    // =========================================================================
    const std::vector<int> durations = { 25, 50, 100, 250 };
    const int gap_ms = 20;
    const int train_eps_per_class = 8;
    const int probe_eps_per_class = 8;

    std::cout << "=== PART 1: WAKING POSITIVE CONTROL (Stimulus Duration Sweep, no reward/novelty leak) ===\n";
    out << "  \"waking_duration_sweep\": [\n";
    int chosen_dur = 50;
    double best_score = -1.0;
    bool first_w = true;
    for (int dur : durations) {
        auto snn = std::make_unique<tatarus::neuro::PersistentNervousSystem>(make_cfg(2026122401ULL, 25000.0));
        tatarus::neuro::ExperimentalIntervention iv;
        iv.sleepEnabled = false;
        snn->setExperimentalIntervention(iv);
        train_episodes(*snn, train_eps_per_class, dur, gap_ms, 2026122411ULL);
        const auto ev = evaluate_probes(*snn, dur, gap_ms, probe_eps_per_class, 2026122499ULL);

        std::cout << std::fixed << std::setprecision(4)
                  << "dur=" << std::setw(3) << dur << "ms"
                  << " | asm=" << std::setw(2) << ev.assemblies_total
                  << " | domA=" << std::setw(2) << ev.dominant_asm_a
                  << " domB=" << std::setw(2) << ev.dominant_asm_b
                  << " | hit=" << ev.recognized_total << "/" << (probe_eps_per_class * 2)
                  << " | nativeAcc=" << ev.native_accuracy
                  << " | protoDist=" << ev.proto_dist_ab
                  << " | fastM=" << ev.fast_evoked.margin_m
                  << " | filtM=" << ev.filt_evoked.margin_m << "\n";

        if (!first_w) out << ",\n";
        first_w = false;
        out << "    {\"duration_ms\":" << dur
            << ",\"assemblies\":" << ev.assemblies_total
            << ",\"dominant_asm_a\":" << ev.dominant_asm_a
            << ",\"dominant_asm_b\":" << ev.dominant_asm_b
            << ",\"recognized\":" << ev.recognized_total
            << ",\"total_probes\":" << (probe_eps_per_class * 2)
            << ",\"native_accuracy\":" << ev.native_accuracy
            << ",\"proto_dist_ab\":" << ev.proto_dist_ab
            << ",\"fast_s_aa\":" << ev.fast_evoked.s_aa
            << ",\"fast_s_bb\":" << ev.fast_evoked.s_bb
            << ",\"fast_s_ab\":" << ev.fast_evoked.s_ab
            << ",\"fast_margin_m\":" << ev.fast_evoked.margin_m
            << ",\"filt_margin_m\":" << ev.filt_evoked.margin_m << "}";

        const double score = ev.native_accuracy + std::max(0.0, ev.fast_evoked.margin_m);
        if (score > best_score) {
            best_score = score;
            chosen_dur = dur;
        }
    }
    out << "\n  ],\n  \"chosen_duration_ms\": " << chosen_dur << ",\n";
    std::cout << "=> Selected duration for G1-G4 sleep consolidation: " << chosen_dur << " ms\n\n";

    // =========================================================================
    // PART 2: G1-G4 Sleep Consolidation (TimeScale 10k, 25k, 50k x 3 Seeds)
    // =========================================================================
    const std::vector<double> scales = { 10'000.0, 25'000.0, 50'000.0 };
    const std::vector<std::uint64_t> seeds = { 2026122401ULL, 2026122402ULL, 2026122403ULL };
    enum class G { G1_WakeFrozen, G2_WakePlastic, G3_SleepPlastic, G4_SleepFrozen };
    const std::vector<std::pair<std::string, G>> defs = {
        { "G1_WakeFrozen",   G::G1_WakeFrozen   },
        { "G2_WakePlastic",  G::G2_WakePlastic  },
        { "G3_SleepPlastic", G::G3_SleepPlastic },
        { "G4_SleepFrozen",  G::G4_SleepFrozen  },
    };

    std::cout << "=== PART 2: G1-G4 SLEEP CONSOLIDATION (dur=" << chosen_dur << "ms, zero-stimulus rest) ===\n";
    out << "  \"sleep_consolidation_rows\": [\n";
    bool first_r = true;

    for (double sc : scales) {
        const double sim_target_ms = 24.0 * 3'600'000.0;
        const std::uint64_t sleep_steps = static_cast<std::uint64_t>(std::ceil(sim_target_ms / sc));

        for (std::uint64_t seed : seeds) {
            const auto cfg = make_cfg(seed, sc);
            const auto snap_path = snap_dir / ("base_" + std::to_string(static_cast<int>(sc)) + "_" + std::to_string(seed) + ".bin");
            {
                auto base = std::make_unique<tatarus::neuro::PersistentNervousSystem>(cfg);
                tatarus::neuro::ExperimentalIntervention iv;
                iv.sleepEnabled = false;
                base->setExperimentalIntervention(iv);
                train_episodes(*base, train_eps_per_class, chosen_dur, gap_ms, seed + 17);
                base->saveSnapshot(snap_path);
            }

            const auto rest = make_zero_rest();
            for (const auto& [label, g] : defs) {
                const auto t0 = std::chrono::steady_clock::now();
                auto snn = std::make_unique<tatarus::neuro::PersistentNervousSystem>(cfg);
                snn->loadSnapshot(snap_path);
                const Vec w_before = extract_weights(snn->inspect());

                const bool sleep_on = (g == G::G3_SleepPlastic || g == G::G4_SleepFrozen);
                const bool learn_on = (g == G::G2_WakePlastic || g == G::G3_SleepPlastic);
                tatarus::neuro::ExperimentalIntervention iv;
                iv.sleepEnabled = sleep_on;
                snn->setExperimentalIntervention(iv);
                snn->setLearningEnabled(learn_on);

                std::uint64_t nrem = 0, rem = 0;
                for (std::uint64_t s = 0; s < sleep_steps; ++s) {
                    (void)snn->step(rest);
                    const auto st = snn->physiologyMetrics().sleepStage;
                    if (st == tatarus::neuro::SleepStage::Nrem) ++nrem;
                    else if (st == tatarus::neuro::SleepStage::Rem) ++rem;
                }

                const Vec w_after = extract_weights(snn->inspect());
                const double w_l2 = l2_delta(w_before, w_after);
                const auto& pm = snn->physiologyMetrics();

                const auto ev = evaluate_probes(*snn, chosen_dur, gap_ms, probe_eps_per_class, seed + 777);
                const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();

                std::cout << std::fixed
                          << "scale=" << std::setw(5) << std::setprecision(0) << sc
                          << " | seed=" << seed
                          << " | " << std::setw(16) << std::left << label << std::right
                          << " | tr=" << std::setw(2) << pm.sleepTransitions
                          << " | NREM=" << std::setw(4) << nrem
                          << " | REM=" << std::setw(3) << rem
                          << " | asm=" << std::setw(2) << ev.assemblies_total
                          << " | wL2=" << std::setprecision(4) << w_l2
                          << " | acc=" << ev.native_accuracy
                          << " | pDist=" << ev.proto_dist_ab
                          << " | fastM=" << ev.fast_evoked.margin_m
                          << " | filtM=" << ev.filt_evoked.margin_m
                          << " | " << std::setprecision(0) << ms << "ms\n";

                if (!first_r) out << ",\n";
                first_r = false;
                out << "    {\"time_scale\":" << sc
                    << ",\"seed\":" << seed
                    << ",\"group\":\"" << label
                    << "\",\"sleep_transitions\":" << pm.sleepTransitions
                    << ",\"nrem_steps\":" << nrem
                    << ",\"rem_steps\":" << rem
                    << ",\"assemblies\":" << ev.assemblies_total
                    << ",\"dominant_asm_a\":" << ev.dominant_asm_a
                    << ",\"dominant_asm_b\":" << ev.dominant_asm_b
                    << ",\"recognized\":" << ev.recognized_total
                    << ",\"native_accuracy\":" << ev.native_accuracy
                    << ",\"proto_dist_ab\":" << ev.proto_dist_ab
                    << ",\"weight_delta_l2\":" << w_l2
                    << ",\"fast_s_aa\":" << ev.fast_evoked.s_aa
                    << ",\"fast_s_bb\":" << ev.fast_evoked.s_bb
                    << ",\"fast_s_ab\":" << ev.fast_evoked.s_ab
                    << ",\"fast_margin_m\":" << ev.fast_evoked.margin_m
                    << ",\"filt_margin_m\":" << ev.filt_evoked.margin_m
                    << ",\"elapsed_ms\":" << ms << "}";
            }
            std::filesystem::remove(snap_path);
        }
    }
    std::filesystem::remove_all(snap_dir);

    out << "\n  ]\n}\n";
    std::cout << "[OK] Saved: " << out_path.string() << "\n";
    return 0;
}
