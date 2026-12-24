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

Vec extract_fast(const tatarus::neuro::RepresentationState& rs) {
    Vec v;
    v.reserve(rs.neurons.size());
    for (const auto& n : rs.neurons) v.push_back(n.fastRateHz);
    return v;
}

Vec extract_filt(const tatarus::neuro::RepresentationState& rs) {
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
    double s = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        const double d = a[i] - b[i];
        s += d * d;
    }
    return std::sqrt(s);
}

tatarus::neuro::SensorFrame make_zero_rest() {
    tatarus::neuro::SensorFrame f;
    f.touch.assign(16, 0.0);
    f.contextEvents.assign(4, 0.0);
    f.internalEnergy = 0.90;
    f.novelty = 0.0;
    f.reward = 0.0;
    return f;
}

// Episode-constant sensory frame with NO novelty/reward label leak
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
    f.novelty = 0.0;
    f.reward = 0.0;
    return f;
}

// Energy-matched random pattern control for H6
tatarus::neuro::SensorFrame make_random_frame(std::mt19937_64& rng) {
    std::uniform_real_distribution<double> ud(0.05, 0.82);
    tatarus::neuro::SensorFrame f;
    f.touch.assign(16, 0.0);
    for (int i = 0; i < 16; ++i) f.touch[static_cast<std::size_t>(i)] = ud(rng);
    f.contextEvents.assign(4, 0.0);
    f.internalEnergy = 0.85;
    f.novelty = 0.0;
    f.reward = 0.0;
    return f;
}

tatarus::neuro::NervousSystemConfig make_cfg(
    std::uint64_t seed,
    double time_scale,
    double sim_threshold,
    bool physiology_enabled = true) {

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
    cfg.assemblySimilarityThreshold = sim_threshold;
    cfg.physiologyEnabled = physiology_enabled;
    cfg.physiologyTimeScale = time_scale;
    cfg.longTermPlasticityEnabled = true;
    cfg.homeostasisEnabled = true;
    cfg.structuralPlasticityEnabled = false;
    return cfg;
}

struct SeparationStats final {
    double s_aa = 0.0;
    double s_bb = 0.0;
    double s_ab = 0.0;
    double margin_m = 0.0;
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

struct IsolatedEvalResult final {
    int assemblies = 0;
    int cal_recognized = 0;
    int test_recognized = 0;
    int test_total = 0;
    double cal_accuracy = 0.0;
    double heldout_accuracy = 0.0;
    double max_proto_dist = -1.0; // max pairwise (1 - cos) across distinct prototypes
    double mean_proto_dist = -1.0;
    int distinct_dom = 0;         // 1 if domA == domB, 2 if domA != domB and both >= 0
    SeparationStats fast_m;
    SeparationStats filt_m;
    std::uint64_t eval_sleep_transitions = 0;
};

// Runs EVERY probe from the EXACT same saved snapshot with physiology FROZEN (timeScale=1.0)
// and strictly SEPARATE calibration vs held-out test sets!
IsolatedEvalResult evaluate_isolated(
    const std::filesystem::path& snap_path,
    std::uint64_t seed,
    double sim_threshold,
    int duration_ms,
    int cal_per_class,
    int test_per_class,
    std::uint64_t eval_seed) {

    const auto eval_cfg = make_cfg(seed, 1.0, sim_threshold, false); // physiology frozen during eval!
    const auto rest = make_zero_rest();

    auto run_single_probe = [&](const tatarus::neuro::SensorFrame& stim,
                                int& fired_asm, Vec& d_fast, Vec& d_filt,
                                std::uint64_t& sleep_tr_delta) {
        auto s = std::make_unique<tatarus::neuro::PersistentNervousSystem>(eval_cfg);
        s->loadSnapshot(snap_path);
        s->setLearningEnabled(false);
        const auto tr0 = s->physiologyMetrics().sleepTransitions;
        // Brief zero-stimulus settle so stimulusAgeSteps_ starts strictly at 0
        for (int g = 0; g < 10; ++g) (void)s->step(rest);
        const auto base_rs = s->inspect();
        const Vec bf = extract_fast(base_rs);
        const Vec bl = extract_filt(base_rs);
        fired_asm = -1;
        for (int t = 0; t < duration_ms; ++t) {
            (void)s->step(stim);
            const int a = s->metrics().activeAssembly;
            if (a >= 0 && fired_asm < 0) fired_asm = a;
        }
        const auto end_rs = s->inspect();
        d_fast = vec_diff(extract_fast(end_rs), bf);
        d_filt = vec_diff(extract_filt(end_rs), bl);
        const auto tr1 = s->physiologyMetrics().sleepTransitions;
        sleep_tr_delta += (tr1 >= tr0) ? (tr1 - tr0) : 0;
    };

    // Inspect assemblies from snapshot once
    IsolatedEvalResult res;
    {
        auto s0 = std::make_unique<tatarus::neuro::PersistentNervousSystem>(eval_cfg);
        s0->loadSnapshot(snap_path);
        const auto rs = s0->inspect();
        res.assemblies = static_cast<int>(rs.assemblies.size());
        if (rs.assemblies.size() >= 2) {
            double max_d = -1.0, sum_d = 0.0;
            int pairs = 0;
            for (std::size_t i = 0; i < rs.assemblies.size(); ++i) {
                for (std::size_t j = i + 1; j < rs.assemblies.size(); ++j) {
                    const double d = 1.0 - cosine_sim(rs.assemblies[i].prototype, rs.assemblies[j].prototype);
                    if (d > max_d) max_d = d;
                    sum_d += d;
                    ++pairs;
                }
            }
            res.max_proto_dist = max_d;
            res.mean_proto_dist = pairs ? (sum_d / pairs) : -1.0;
        }
    }

    // 1. Calibration set (determines Assembly -> Class mapping)
    std::mt19937_64 crng(eval_seed + 101);
    std::map<int, int> cal_a, cal_b;
    std::vector<std::pair<bool, int>> cal_obs;
    for (int i = 0; i < cal_per_class; ++i) {
        int fa = -1, fb = -1;
        Vec df, dl;
        run_single_probe(make_episode_frame(false, crng, 0.06), fa, df, dl, res.eval_sleep_transitions);
        if (fa >= 0) { ++cal_a[fa]; ++res.cal_recognized; }
        cal_obs.push_back({false, fa});

        run_single_probe(make_episode_frame(true, crng, 0.06), fb, df, dl, res.eval_sleep_transitions);
        if (fb >= 0) { ++cal_b[fb]; ++res.cal_recognized; }
        cal_obs.push_back({true, fb});
    }

    std::map<int, bool> asm_to_class;
    for (const auto& [id, ca] : cal_a) {
        const int cb = cal_b.count(id) ? cal_b.at(id) : 0;
        asm_to_class[id] = (cb > ca);
    }
    for (const auto& [id, cb] : cal_b) {
        if (!asm_to_class.count(id)) asm_to_class[id] = true;
    }

    int cal_ok = 0;
    for (const auto& [cls_b, aid] : cal_obs) {
        if (aid >= 0 && asm_to_class.count(aid) && asm_to_class[aid] == cls_b) ++cal_ok;
    }
    res.cal_accuracy = static_cast<double>(cal_ok) / static_cast<double>(cal_per_class * 2);

    int dom_a = -1, best_ca = 0, dom_b = -1, best_cb = 0;
    for (const auto& [id, c] : cal_a) if (c > best_ca) { best_ca = c; dom_a = id; }
    for (const auto& [id, c] : cal_b) if (c > best_cb) { best_cb = c; dom_b = id; }
    if (dom_a >= 0 && dom_b >= 0) res.distinct_dom = (dom_a == dom_b) ? 1 : 2;

    // 2. Held-out test set (strictly disjoint from calibration!)
    std::mt19937_64 trng(eval_seed + 909);
    std::vector<Vec> fast_a, fast_b, filt_a, filt_b;
    int test_ok = 0;
    res.test_total = test_per_class * 2;
    for (int i = 0; i < test_per_class; ++i) {
        int fa = -1, fb = -1;
        Vec df_a, dl_a, df_b, dl_b;
        run_single_probe(make_episode_frame(false, trng, 0.06), fa, df_a, dl_a, res.eval_sleep_transitions);
        if (fa >= 0) ++res.test_recognized;
        if (fa >= 0 && asm_to_class.count(fa) && asm_to_class[fa] == false) ++test_ok;
        fast_a.push_back(std::move(df_a));
        filt_a.push_back(std::move(dl_a));

        run_single_probe(make_episode_frame(true, trng, 0.06), fb, df_b, dl_b, res.eval_sleep_transitions);
        if (fb >= 0) ++res.test_recognized;
        if (fb >= 0 && asm_to_class.count(fb) && asm_to_class[fb] == true) ++test_ok;
        fast_b.push_back(std::move(df_b));
        filt_b.push_back(std::move(dl_b));
    }
    res.heldout_accuracy = static_cast<double>(test_ok) / static_cast<double>(res.test_total);
    res.fast_m = compute_margin(fast_a, fast_b);
    res.filt_m = compute_margin(filt_a, filt_b);
    return res;
}

} // namespace

int main() {
    const std::filesystem::path snap_dir = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\build\\replay_snaps";
    std::filesystem::create_directories(snap_dir);
    const std::filesystem::path out_path = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\VALIDATION\\roh_episodic_replay_results.json";
    std::ofstream out(out_path, std::ios::binary | std::ios::trunc);
    out << std::fixed << std::setprecision(6);
    out << "{\n  \"experiment\": \"ROH - Episodic Replay (H1-H7) & Assembly Threshold Sweep\",\n";
    out << "  \"autonomous_replay_in_original_tatarus\": false,\n";
    out << "  \"replay_mechanism\": \"external_scheduled_replay_intervention\",\n";

    const int dur_ms = 100;
    const int gap_ms = 20;
    const int train_eps = 8;
    const int cal_eps = 4;
    const int test_eps = 6;

    // =========================================================================
    // PART 0: Untrained Reference (separates sensory routing from learning)
    // =========================================================================
    std::cout << "=== PART 0: UNTRAINED REFERENCE (learning=OFF, physiology frozen) ===\n";
    const auto untrained_snap = snap_dir / "untrained.bin";
    {
        auto u = std::make_unique<tatarus::neuro::PersistentNervousSystem>(make_cfg(2026122401ULL, 1.0, 0.68, false));
        u->setLearningEnabled(false);
        u->saveSnapshot(untrained_snap);
    }
    const auto u_ev = evaluate_isolated(untrained_snap, 2026122401ULL, 0.68, dur_ms, cal_eps, test_eps, 2026122500ULL);
    std::filesystem::remove(untrained_snap);
    std::cout << std::fixed << std::setprecision(4)
              << "H0_Untrained | asm=" << u_ev.assemblies
              << " | heldoutAcc=" << u_ev.heldout_accuracy
              << " | fastM=" << u_ev.fast_m.margin_m
              << " | filtM=" << u_ev.filt_m.margin_m << "\n\n";
    out << "  \"untrained_reference\": {\"assemblies\":" << u_ev.assemblies
        << ",\"fast_margin_m\":" << u_ev.fast_m.margin_m
        << ",\"filt_margin_m\":" << u_ev.filt_m.margin_m
        << ",\"heldout_accuracy\":" << u_ev.heldout_accuracy << "},\n";

    // =========================================================================
    // PART 1: Assembly Similarity Threshold Sweep (0.68 .. 0.99)
    // =========================================================================
    const std::vector<double> thresholds = { 0.68, 0.75, 0.80, 0.85, 0.90, 0.95, 0.98, 0.99 };
    std::cout << "=== PART 1: ASSEMBLY SIMILARITY THRESHOLD SWEEP (separate cal/test, isolated snapshots) ===\n";
    out << "  \"threshold_sweep\": [\n";
    bool first_t = true;
    for (double th : thresholds) {
        const auto sp = snap_dir / ("th_" + std::to_string(static_cast<int>(std::round(th * 100))) + ".bin");
        {
            auto s = std::make_unique<tatarus::neuro::PersistentNervousSystem>(make_cfg(2026122401ULL, 1.0, th, false));
            train_episodes(*s, train_eps, dur_ms, gap_ms, 2026122411ULL);
            s->saveSnapshot(sp);
        }
        const auto ev = evaluate_isolated(sp, 2026122401ULL, th, dur_ms, cal_eps, test_eps, 2026122555ULL);
        std::filesystem::remove(sp);

        std::cout << std::fixed
                  << "th=" << std::setprecision(2) << th
                  << " | asm=" << std::setw(2) << ev.assemblies
                  << " | doms=" << ev.distinct_dom
                  << " | maxPDist=" << std::setprecision(4) << ev.max_proto_dist
                  << " | calAcc=" << ev.cal_accuracy
                  << " | testAcc=" << ev.heldout_accuracy
                  << " | rec=" << ev.test_recognized << "/" << ev.test_total
                  << " | fastM=" << ev.fast_m.margin_m
                  << " | filtM=" << ev.filt_m.margin_m << "\n";

        if (!first_t) out << ",\n";
        first_t = false;
        out << "    {\"threshold\":" << th
            << ",\"assemblies\":" << ev.assemblies
            << ",\"distinct_dominant_assemblies\":" << ev.distinct_dom
            << ",\"max_proto_dist\":" << ev.max_proto_dist
            << ",\"mean_proto_dist\":" << ev.mean_proto_dist
            << ",\"cal_recognized\":" << ev.cal_recognized
            << ",\"test_recognized\":" << ev.test_recognized
            << ",\"test_total\":" << ev.test_total
            << ",\"cal_accuracy\":" << ev.cal_accuracy
            << ",\"heldout_accuracy\":" << ev.heldout_accuracy
            << ",\"fast_margin_m\":" << ev.fast_m.margin_m
            << ",\"filt_margin_m\":" << ev.filt_m.margin_m << "}";
    }
    out << "\n  ],\n";

    // =========================================================================
    // PART 2: H1-H7 Episodic Replay Experiment (timeScale=25,000, 3 Seeds)
    // =========================================================================
    enum class ReplayKind { None, AB, Random };
    struct HDef { std::string name; bool sleep; bool plastic; ReplayKind replay; };
    const std::vector<HDef> hdefs = {
        { "H1_WakeFrozen_NoReplay",   false, false, ReplayKind::None   },
        { "H2_WakePlastic_NoReplay",  false, true,  ReplayKind::None   },
        { "H3_SleepPlastic_NoReplay", true,  true,  ReplayKind::None   },
        { "H4_WakePlastic_ReplayAB",  false, true,  ReplayKind::AB     },
        { "H5_SleepPlastic_ReplayAB", true,  true,  ReplayKind::AB     },
        { "H6_SleepPlastic_ReplayRnd",true,  true,  ReplayKind::Random },
        { "H7_SleepFrozen_ReplayAB",  true,  false, ReplayKind::AB     },
    };

    const double sc = 25'000.0;
    const double sim_target_ms = 24.0 * 3'600'000.0;
    const std::uint64_t total_steps = static_cast<std::uint64_t>(std::ceil(sim_target_ms / sc));
    const std::uint64_t replay_interval = total_steps / 8; // 7 evenly spaced replay bursts
    const int replay_burst_ms = 30;
    const std::vector<std::uint64_t> seeds = { 2026122401ULL, 2026122402ULL, 2026122403ULL };

    std::cout << "\n=== PART 2: H1-H7 EPISODIC REPLAY (scale=25000, th=0.90, 3 seeds, isolated eval) ===\n";
    out << "  \"episodic_replay_rows\": [\n";
    bool first_h = true;

    for (std::uint64_t seed : seeds) {
        const auto cfg = make_cfg(seed, sc, 0.90, true);
        const auto base_snap = snap_dir / ("base_" + std::to_string(seed) + ".bin");
        {
            auto b = std::make_unique<tatarus::neuro::PersistentNervousSystem>(cfg);
            tatarus::neuro::ExperimentalIntervention iv;
            iv.sleepEnabled = false;
            b->setExperimentalIntervention(iv);
            train_episodes(*b, train_eps, dur_ms, gap_ms, seed + 17);
            b->saveSnapshot(base_snap);
        }

        const auto rest = make_zero_rest();
        for (const auto& hd : hdefs) {
            const auto t0 = std::chrono::steady_clock::now();
            auto s = std::make_unique<tatarus::neuro::PersistentNervousSystem>(cfg);
            s->loadSnapshot(base_snap);
            const Vec w0 = extract_weights(s->inspect());

            tatarus::neuro::ExperimentalIntervention iv;
            iv.sleepEnabled = hd.sleep;
            s->setExperimentalIntervention(iv);
            s->setLearningEnabled(hd.plastic);

            std::mt19937_64 rrng(seed + 313);
            std::uint64_t nrem = 0, rem = 0;
            int replay_bursts = 0;
            for (std::uint64_t step = 0; step < total_steps; ++step) {
                (void)s->step(rest);
                const auto st = s->physiologyMetrics().sleepStage;
                if (st == tatarus::neuro::SleepStage::Nrem) ++nrem;
                else if (st == tatarus::neuro::SleepStage::Rem) ++rem;

                if (hd.replay != ReplayKind::None && replay_interval > 0
                    && step > 0 && (step % replay_interval) == 0) {
                    ++replay_bursts;
                    if (hd.replay == ReplayKind::AB) {
                        const auto fa = make_episode_frame(false, rrng, 0.04);
                        const auto fb = make_episode_frame(true, rrng, 0.04);
                        for (int t = 0; t < replay_burst_ms; ++t) (void)s->step(fa);
                        for (int g = 0; g < 10; ++g) (void)s->step(rest);
                        for (int t = 0; t < replay_burst_ms; ++t) (void)s->step(fb);
                        for (int g = 0; g < 10; ++g) (void)s->step(rest);
                    } else {
                        const auto r1 = make_random_frame(rrng);
                        const auto r2 = make_random_frame(rrng);
                        for (int t = 0; t < replay_burst_ms; ++t) (void)s->step(r1);
                        for (int g = 0; g < 10; ++g) (void)s->step(rest);
                        for (int t = 0; t < replay_burst_ms; ++t) (void)s->step(r2);
                        for (int g = 0; g < 10; ++g) (void)s->step(rest);
                    }
                }
            }

            // Copy physiology metrics BY VALUE BEFORE evaluation!
            const auto pm_before = s->physiologyMetrics();
            const Vec w1 = extract_weights(s->inspect());
            const double w_l2 = l2_delta(w0, w1);

            const auto post_snap = snap_dir / ("post_" + hd.name + "_" + std::to_string(seed) + ".bin");
            s->saveSnapshot(post_snap);
            s.reset();

            const auto ev = evaluate_isolated(post_snap, seed, 0.90, dur_ms, cal_eps, test_eps, seed + 777);
            std::filesystem::remove(post_snap);
            const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();

            std::cout << std::fixed
                      << "seed=" << seed
                      << " | " << std::setw(26) << std::left << hd.name << std::right
                      << " | tr=" << std::setw(2) << pm_before.sleepTransitions
                      << " | rep=" << replay_bursts
                      << " | asm=" << std::setw(2) << ev.assemblies
                      << " | wL2=" << std::setprecision(4) << w_l2
                      << " | testAcc=" << ev.heldout_accuracy
                      << " | fastM=" << ev.fast_m.margin_m
                      << " | filtM=" << ev.filt_m.margin_m
                      << " | evalTr=" << ev.eval_sleep_transitions
                      << " | " << std::setprecision(0) << ms << "ms\n";

            if (!first_h) out << ",\n";
            first_h = false;
            out << "    {\"seed\":" << seed
                << ",\"group\":\"" << hd.name
                << "\",\"sleep_transitions_consolidation\":" << pm_before.sleepTransitions
                << ",\"sleep_transitions_eval\":" << ev.eval_sleep_transitions
                << ",\"nrem_steps\":" << nrem
                << ",\"rem_steps\":" << rem
                << ",\"replay_bursts\":" << replay_bursts
                << ",\"assemblies\":" << ev.assemblies
                << ",\"distinct_dominant_assemblies\":" << ev.distinct_dom
                << ",\"weight_delta_l2\":" << w_l2
                << ",\"cal_accuracy\":" << ev.cal_accuracy
                << ",\"heldout_accuracy\":" << ev.heldout_accuracy
                << ",\"test_recognized\":" << ev.test_recognized
                << ",\"test_total\":" << ev.test_total
                << ",\"max_proto_dist\":" << ev.max_proto_dist
                << ",\"fast_s_aa\":" << ev.fast_m.s_aa
                << ",\"fast_s_bb\":" << ev.fast_m.s_bb
                << ",\"fast_s_ab\":" << ev.fast_m.s_ab
                << ",\"fast_margin_m\":" << ev.fast_m.margin_m
                << ",\"filt_margin_m\":" << ev.filt_m.margin_m
                << ",\"elapsed_ms\":" << ms << "}";
        }
        std::filesystem::remove(base_snap);
    }
    std::filesystem::remove_all(snap_dir);

    out << "\n  ]\n}\n";
    std::cout << "[OK] Saved: " << out_path.string() << "\n";
    return 0;
}
