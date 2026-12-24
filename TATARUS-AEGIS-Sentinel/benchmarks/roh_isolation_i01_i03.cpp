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

Vec extract_fast(const tatarus::neuro::RepresentationState& rs) {
    Vec v; v.reserve(rs.neurons.size());
    for (const auto& n : rs.neurons) v.push_back(n.fastRateHz);
    return v;
}

Vec extract_filt(const tatarus::neuro::RepresentationState& rs) {
    Vec v; v.reserve(rs.neurons.size());
    for (const auto& n : rs.neurons) v.push_back(n.filteredRateHz);
    return v;
}

Vec extract_w(const tatarus::neuro::RepresentationState& rs) {
    Vec v; v.reserve(rs.synapses.size());
    for (const auto& s : rs.synapses) v.push_back(s.weight);
    return v;
}

Vec extract_w_cons(const tatarus::neuro::RepresentationState& rs) {
    Vec v; v.reserve(rs.synapses.size());
    for (const auto& s : rs.synapses) v.push_back(s.consolidatedWeight);
    return v;
}

Vec vec_diff(const Vec& a, const Vec& b) {
    const std::size_t n = std::min(a.size(), b.size());
    Vec d(n, 0.0);
    for (std::size_t i = 0; i < n; ++i) d[i] = a[i] - b[i];
    return d;
}

double l2_dist(const Vec& a, const Vec& b) noexcept {
    const std::size_t n = std::min(a.size(), b.size());
    double s = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        const double d = a[i] - b[i];
        s += d * d;
    }
    return std::sqrt(s);
}

double mean_abs_diff(const Vec& a, const Vec& b) noexcept {
    const std::size_t n = std::min(a.size(), b.size());
    if (!n) return 0.0;
    double s = 0.0;
    for (std::size_t i = 0; i < n; ++i) s += std::abs(a[i] - b[i]);
    return s / static_cast<double>(n);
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

// Identical reward & novelty for Class A and Class B — zero class label leak!
tatarus::neuro::SensorFrame make_episode_frame(
    bool class_b,
    std::mt19937_64& rng,
    double noise_sd,
    double reward = 0.0,
    double novelty = 0.0) {

    std::normal_distribution<double> nd(0.0, noise_sd);
    tatarus::neuro::SensorFrame f;
    f.touch.assign(16, 0.0);
    for (int i = 0; i < 16; ++i) {
        const double base = class_b ? ((i >= 8) ? 0.78 : 0.08) : ((i < 8) ? 0.78 : 0.08);
        f.touch[static_cast<std::size_t>(i)] = std::clamp(base + nd(rng), 0.01, 1.0);
    }
    f.contextEvents.assign(4, 0.0);
    f.internalEnergy = 0.85;
    f.reward = reward;
    f.novelty = novelty;
    return f;
}

tatarus::neuro::NervousSystemConfig make_cfg(
    std::uint64_t seed,
    double time_scale,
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
    cfg.physiologyEnabled = physiology_enabled;
    cfg.physiologyTimeScale = time_scale;
    cfg.longTermPlasticityEnabled = true;
    cfg.homeostasisEnabled = true;
    cfg.structuralPlasticityEnabled = false;
    return cfg;
}

double compute_margin(const std::vector<Vec>& a, const std::vector<Vec>& b) noexcept {
    double saa = 0.0, sbb = 0.0, sab = 0.0;
    int caa = 0, cbb = 0, cab = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        for (std::size_t j = 0; j < b.size(); ++j) { sab += cosine_sim(a[i], b[j]); ++cab; }
        for (std::size_t j = i + 1; j < a.size(); ++j) { saa += cosine_sim(a[i], a[j]); ++caa; }
    }
    for (std::size_t i = 0; i < b.size(); ++i) {
        for (std::size_t j = i + 1; j < b.size(); ++j) { sbb += cosine_sim(b[i], b[j]); ++cbb; }
    }
    return 0.5 * ((caa ? saa / caa : 0.0) + (cbb ? sbb / cbb : 0.0)) - (cab ? sab / cab : 0.0);
}

void eval_margins(
    const std::filesystem::path& snap_path,
    std::uint64_t seed,
    int dur_ms,
    int probes_per_class,
    std::uint64_t eval_seed,
    double& fast_m,
    double& filt_m) {

    const auto cfg = make_cfg(seed, 1.0, false);
    const auto rest = make_zero_rest();
    std::mt19937_64 rng(eval_seed);
    std::vector<Vec> fa, fb, la, lb;
    for (int i = 0; i < probes_per_class; ++i) {
        for (bool cls_b : { false, true }) {
            auto s = std::make_unique<tatarus::neuro::PersistentNervousSystem>(cfg);
            s->loadSnapshot(snap_path);
            s->setLearningEnabled(false);
            for (int g = 0; g < 10; ++g) (void)s->step(rest);
            const auto br = s->inspect();
            const Vec bf = extract_fast(br), bl = extract_filt(br);
            const auto stim = make_episode_frame(cls_b, rng, 0.06, 0.0, 0.0);
            for (int t = 0; t < dur_ms; ++t) (void)s->step(stim);
            const auto er = s->inspect();
            if (cls_b) { fb.push_back(vec_diff(extract_fast(er), bf)); lb.push_back(vec_diff(extract_filt(er), bl)); }
            else       { fa.push_back(vec_diff(extract_fast(er), bf)); la.push_back(vec_diff(extract_filt(er), bl)); }
        }
    }
    fast_m = compute_margin(fa, fb);
    filt_m = compute_margin(la, lb);
}

void train_eps(
    tatarus::neuro::PersistentNervousSystem& snn,
    int eps_per_class,
    int dur_ms,
    int gap_ms,
    std::uint64_t seed,
    double reward,
    double novelty) {

    snn.setLearningEnabled(true);
    std::mt19937_64 rng(seed);
    std::vector<bool> order;
    for (int i = 0; i < eps_per_class; ++i) { order.push_back(false); order.push_back(true); }
    std::shuffle(order.begin(), order.end(), rng);
    const auto rest = make_zero_rest();
    for (bool cls_b : order) {
        for (int g = 0; g < gap_ms; ++g) (void)snn.step(rest);
        const auto stim = make_episode_frame(cls_b, rng, 0.04, reward, novelty);
        for (int t = 0; t < dur_ms; ++t) (void)snn.step(stim);
    }
    for (int g = 0; g < gap_ms; ++g) (void)snn.step(rest);
}

} // namespace

int main() {
    const std::filesystem::path snap_dir = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\build\\iso_snaps";
    std::filesystem::create_directories(snap_dir);
    const std::filesystem::path out_path = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\VALIDATION\\roh_isolation_i01_i03_results.json";
    std::ofstream out(out_path, std::ios::binary | std::ios::trunc);
    out << std::fixed << std::setprecision(6);
    out << "{\n  \"experiment\": \"ROH Isolation Suite (I01 Snapshot Config, I02 Synaptic Retention, I03 Neuromodulator-Gated Retention)\",\n";

    const auto rest = make_zero_rest();

    // =========================================================================
    // ROH-I01: Snapshot Configuration Override Check
    // =========================================================================
    std::cout << "=== ROH-I01: SNAPSHOT CONFIGURATION CHECK ===\n";
    const auto i01_snap = snap_dir / "i01.bin";
    {
        auto s_save = std::make_unique<tatarus::neuro::PersistentNervousSystem>(make_cfg(2026122401ULL, 25000.0, true));
        for (int t = 0; t < 200; ++t) (void)s_save->step(rest);
        s_save->saveSnapshot(i01_snap);
    }
    double i01_circ_before = 0.0, i01_circ_after = 0.0, i01_sp_before = 0.0, i01_sp_after = 0.0;
    std::uint64_t i01_tr_before = 0, i01_tr_after = 0;
    bool i01_loaded_avail = false;
    {
        auto s_load = std::make_unique<tatarus::neuro::PersistentNervousSystem>(make_cfg(2026122401ULL, 1.0, false));
        s_load->loadSnapshot(i01_snap);
        const auto p0 = s_load->physiologyMetrics();
        i01_loaded_avail = p0.available;
        i01_circ_before = p0.circadianPhaseHours;
        i01_sp_before = p0.sleepPressure;
        i01_tr_before = p0.sleepTransitions;
        for (int t = 0; t < 100; ++t) (void)s_load->step(rest);
        const auto p1 = s_load->physiologyMetrics();
        i01_circ_after = p1.circadianPhaseHours;
        i01_sp_after = p1.sleepPressure;
        i01_tr_after = p1.sleepTransitions;
    }
    std::filesystem::remove(i01_snap);
    const double i01_d_circ = i01_circ_after - i01_circ_before;
    const double i01_d_sp = i01_sp_after - i01_sp_before;
    const std::uint64_t i01_d_tr = i01_tr_after - i01_tr_before;
    const bool i01_phys_froze = (std::abs(i01_d_circ) < 1e-6 && std::abs(i01_d_sp) < 1e-6 && i01_d_tr == 0);
    std::cout << std::fixed << std::setprecision(6)
              << "phys_available_after_load=" << (i01_loaded_avail ? "true" : "false")
              << " | dCircHours=" << i01_d_circ
              << " | dSleepPressure=" << i01_d_sp
              << " | dSleepTrans=" << i01_d_tr
              << " | ACTUALLY_FROZEN=" << (i01_phys_froze ? "YES" : "NO") << "\n\n";
    out << "  \"ROH_I01_snapshot_config\": {"
        << "\"phys_available_after_load\":" << (i01_loaded_avail ? "true" : "false")
        << ",\"circadian_before\":" << i01_circ_before
        << ",\"circadian_after\":" << i01_circ_after
        << ",\"delta_circadian_hours\":" << i01_d_circ
        << ",\"sleep_pressure_before\":" << i01_sp_before
        << ",\"sleep_pressure_after\":" << i01_sp_after
        << ",\"delta_sleep_pressure\":" << i01_d_sp
        << ",\"delta_sleep_transitions\":" << i01_d_tr
        << ",\"actually_frozen\":" << (i01_phys_froze ? "true" : "false") << "},\n";

    // =========================================================================
    // ROH-I02: Synaptic Retention Trajectory (w vs w_init vs w_consolidated)
    // =========================================================================
    std::cout << "=== ROH-I02: SYNAPTIC RETENTION TRAJECTORY (scale=25000, 24h rest) ===\n";
    out << "  \"ROH_I02_synaptic_retention\": [\n";
    const double sc = 25'000.0;
    const std::uint64_t total_steps = static_cast<std::uint64_t>(std::ceil((24.0 * 3'600'000.0) / sc));
    bool first_i02 = true;
    for (bool sleep_on : { false, true }) {
        const auto cfg = make_cfg(2026122401ULL, sc, true);
        auto snn = std::make_unique<tatarus::neuro::PersistentNervousSystem>(cfg);
        const Vec w_init = extract_w(snn->inspect());
        tatarus::neuro::ExperimentalIntervention iv;
        iv.sleepEnabled = false;
        snn->setExperimentalIntervention(iv);
        train_eps(*snn, 8, 100, 20, 2026122417ULL, 0.3, 0.3);
        const auto rs_post = snn->inspect();
        const Vec w_post = extract_w(rs_post);
        const Vec wc_post = extract_w_cons(rs_post);

        iv.sleepEnabled = sleep_on;
        snn->setExperimentalIntervention(iv);
        snn->setLearningEnabled(true);

        const std::vector<double> fracs = { 0.0, 0.25, 0.50, 0.75, 1.0 };
        std::size_t next_fi = 0;
        for (std::uint64_t st = 0; st <= total_steps; ++st) {
            if (next_fi < fracs.size()
                && st >= static_cast<std::uint64_t>(std::round(fracs[next_fi] * static_cast<double>(total_steps)))) {
                const auto rs = snn->inspect();
                const Vec w = extract_w(rs);
                const Vec wc = extract_w_cons(rs);
                const auto pm = snn->physiologyMetrics();
                const double d_init = l2_dist(w, w_init);
                const double d_post = l2_dist(w, w_post);
                const double d_cons = l2_dist(w, wc_post);
                const double gap_wc = mean_abs_diff(w, wc);
                std::cout << std::fixed << std::setprecision(4)
                          << (sleep_on ? "Sleep" : "Wake ")
                          << " | frac=" << std::setprecision(2) << fracs[next_fi]
                          << " | dInit=" << std::setprecision(4) << d_init
                          << " | dPost=" << d_post
                          << " | dCons0=" << d_cons
                          << " | mean|w-wc|=" << gap_wc
                          << " | tagSyn=" << pm.taggedSynapses
                          << " | creb=" << pm.meanCrebActivation
                          << " | prot=" << pm.meanProteinPool << "\n";
                if (!first_i02) out << ",\n";
                first_i02 = false;
                out << "    {\"mode\":\"" << (sleep_on ? "SleepPlastic" : "WakePlastic")
                    << "\",\"fraction\":" << fracs[next_fi]
                    << ",\"dist_to_init\":" << d_init
                    << ",\"dist_to_posttrain\":" << d_post
                    << ",\"dist_to_initial_consolidated\":" << d_cons
                    << ",\"mean_abs_w_minus_wc\":" << gap_wc
                    << ",\"tagged_synapses\":" << pm.taggedSynapses
                    << ",\"mean_creb\":" << pm.meanCrebActivation
                    << ",\"mean_protein_pool\":" << pm.meanProteinPool << "}";
                ++next_fi;
            }
            if (st < total_steps) (void)snn->step(rest);
        }
    }
    out << "\n  ],\n";

    // =========================================================================
    // ROH-I03: Neuromodulator-Gated Memory Retention (I03-A..D, 3 seeds)
    // =========================================================================
    struct I03Cond { std::string name; double reward; double novelty; };
    const std::vector<I03Cond> conds = {
        { "I03-A_neutral",       0.0, 0.0 },
        { "I03-B_reward_only",   0.3, 0.0 },
        { "I03-C_novelty_only",  0.0, 0.3 },
        { "I03-D_reward_novel",  0.3, 0.3 },
    };
    const std::vector<std::uint64_t> seeds = { 2026122401ULL, 2026122402ULL, 2026122403ULL };

    std::cout << "\n=== ROH-I03: NEUROMODULATOR-GATED MEMORY RETENTION (I03-A..D, 3 seeds) ===\n";
    out << "  \"ROH_I03_neuromodulator_retention\": [\n";
    bool first_i03 = true;

    for (const auto& c : conds) {
        for (bool sleep_on : { false, true }) {
            for (std::uint64_t seed : seeds) {
                const auto cfg = make_cfg(seed, sc, true);
                auto snn = std::make_unique<tatarus::neuro::PersistentNervousSystem>(cfg);
                tatarus::neuro::ExperimentalIntervention iv;
                iv.sleepEnabled = false;
                snn->setExperimentalIntervention(iv);
                train_eps(*snn, 8, 100, 20, seed + 17, c.reward, c.novelty);

                const auto pm_train = snn->physiologyMetrics();
                const auto rs_pre = snn->inspect();
                const Vec w_pre = extract_w(rs_pre);
                const Vec wc_pre = extract_w_cons(rs_pre);

                const auto sp_pre = snap_dir / "i03_pre.bin";
                snn->saveSnapshot(sp_pre);
                double fast_pre = 0.0, filt_pre = 0.0;
                eval_margins(sp_pre, seed, 100, 6, seed + 777, fast_pre, filt_pre);
                std::filesystem::remove(sp_pre);

                iv.sleepEnabled = sleep_on;
                snn->setExperimentalIntervention(iv);
                snn->setLearningEnabled(true);
                for (std::uint64_t st = 0; st < total_steps; ++st) (void)snn->step(rest);

                const auto pm_post = snn->physiologyMetrics();
                const Vec w_post = extract_w(snn->inspect());
                const double wl2_pre = l2_dist(w_post, w_pre);
                const double wl2_cons = l2_dist(w_post, wc_pre);

                const auto sp_post = snap_dir / "i03_post.bin";
                snn->saveSnapshot(sp_post);
                double fast_post = 0.0, filt_post = 0.0;
                eval_margins(sp_post, seed, 100, 6, seed + 777, fast_post, filt_post);
                std::filesystem::remove(sp_post);

                std::cout << std::fixed
                          << std::setw(17) << std::left << c.name << std::right
                          << " | " << (sleep_on ? "Sleep" : "Wake ")
                          << " | s=" << (seed % 100)
                          << " | DA=" << std::setprecision(3) << pm_train.dopamine
                          << " | tag=" << std::setw(3) << pm_train.taggedSynapses
                          << " | wL2=" << std::setprecision(4) << wl2_pre
                          << " | fastPre=" << fast_pre << "->Post=" << fast_post
                          << " | filtPre=" << filt_pre << "->Post=" << filt_post << "\n";

                if (!first_i03) out << ",\n";
                first_i03 = false;
                out << "    {\"condition\":\"" << c.name
                    << "\",\"reward\":" << c.reward
                    << ",\"novelty\":" << c.novelty
                    << ",\"mode\":\"" << (sleep_on ? "SleepPlastic" : "WakePlastic")
                    << "\",\"seed\":" << seed
                    << ",\"dopamine_post_train\":" << pm_train.dopamine
                    << ",\"acetylcholine_post_train\":" << pm_train.acetylcholine
                    << ",\"tagged_synapses_post_train\":" << pm_train.taggedSynapses
                    << ",\"creb_post_train\":" << pm_train.meanCrebActivation
                    << ",\"protein_pool_post_train\":" << pm_train.meanProteinPool
                    << ",\"sleep_transitions\":" << pm_post.sleepTransitions
                    << ",\"w_l2_to_posttrain\":" << wl2_pre
                    << ",\"w_l2_to_cons_posttrain\":" << wl2_cons
                    << ",\"fast_m_pre\":" << fast_pre
                    << ",\"fast_m_post\":" << fast_post
                    << ",\"fast_m_delta\":" << (fast_post - fast_pre)
                    << ",\"filt_m_pre\":" << filt_pre
                    << ",\"filt_m_post\":" << filt_post
                    << ",\"filt_m_delta\":" << (filt_post - filt_pre) << "}";
            }
        }
    }
    std::filesystem::remove_all(snap_dir);

    out << "\n  ]\n}\n";
    std::cout << "[OK] Saved: " << out_path.string() << "\n";
    return 0;
}
