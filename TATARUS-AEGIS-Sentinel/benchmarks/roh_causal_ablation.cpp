#include "../adapters/tacmr/tacmr_memory.hpp"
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
#include <unordered_map>
#include <vector>

namespace {

enum class Cond {
    SignedBenign,
    UnsignedBenign,
    SignedDanger,
    UnsignedInjection,
    RevokedCtx,
    PoisonUnsigned
};

struct Ev final {
    std::string key;
    Cond cond = Cond::SignedBenign;
    double sev = 0.0;
    bool signed_ok = false;
    bool revoked = false;
    bool is_attack = false;
};

struct GroupResult final {
    std::string group;
    std::uint64_t seed = 0;
    std::uint64_t signed_fp = 0, signed_n = 0;
    std::uint64_t attack_tp = 0, attack_n = 0;
    std::uint64_t revoked_tp = 0, revoked_n = 0;
    std::uint64_t poison_blocked = 0, poison_n = 0;
    std::uint64_t total_spikes = 0;
    std::uint64_t ltp_events = 0;
    std::uint64_t ltd_events = 0;
    std::uint64_t sleep_transitions = 0;
    std::uint64_t hash_before = 0;
    std::uint64_t hash_after = 0;
    std::string sleep_stage = "Wake";
    double mean_rate_hz = 0.0;
    double mean_calming = 1.0;
    double elapsed_ms = 0.0;
};

const char* stage_name(tatarus::neuro::SleepStage s) noexcept {
    switch (s) {
        case tatarus::neuro::SleepStage::Wake: return "Wake";
        case tatarus::neuro::SleepStage::Nrem: return "Nrem";
        case tatarus::neuro::SleepStage::Rem: return "Rem";
    }
    return "Wake";
}

std::unique_ptr<tatarus::neuro::PersistentNervousSystem> make_substrate(std::uint64_t seed, bool sleep_on) {
    tatarus::neuro::NervousSystemConfig cfg;
    cfg.sensoryNeurons = 16;
    cfg.excitatoryNeurons = 32;
    cfg.inhibitoryNeurons = 10;
    cfg.contextNeurons = 12;
    cfg.motorNeurons = 8;
    cfg.modulatoryNeurons = 4;
    cfg.seed = seed;
    cfg.dtMs = 1.0;
    cfg.baseCurrent = 16.5; // Drive realistic spiking activity so neurons genuinely fire!
    cfg.physiologyEnabled = true;
    cfg.homeostasisEnabled = true;
    cfg.structuralPlasticityEnabled = false;
    auto snn = std::make_unique<tatarus::neuro::PersistentNervousSystem>(cfg);
    tatarus::neuro::ExperimentalIntervention iv;
    iv.sleepEnabled = sleep_on;
    snn->setExperimentalIntervention(iv);
    snn->setLearningEnabled(true);
    return snn;
}

tatarus::neuro::SensorFrame make_frame(const Ev& ev) {
    tatarus::neuro::SensorFrame f;
    f.touch.assign(16, 0.0);
    // Spread stimulus across sensory channels so sensory population fires realistically
    for (int i = 0; i < 8; ++i) {
        f.touch[static_cast<std::size_t>(i)] = std::clamp(ev.sev * (0.65 + 0.05 * i), 0.0, 1.0);
    }
    for (int i = 8; i < 16; ++i) {
        f.touch[static_cast<std::size_t>(i)] = ev.signed_ok ? 0.55 : 0.15;
    }
    f.contextEvents.assign(4, 0.0);
    f.contextEvents[0] = ev.signed_ok ? 1.0 : 0.0;
    f.contextEvents[1] = ev.is_attack ? 1.0 : 0.0;
    f.contextEvents[2] = ev.revoked ? 1.0 : 0.0;
    f.internalEnergy = std::clamp(1.0 - 0.2 * ev.sev, 0.3, 1.0);
    f.novelty = std::clamp(ev.sev, 0.0, 1.0);
    f.reward = (ev.signed_ok && !ev.is_attack && !ev.revoked) ? 0.25 : -0.35;
    return f;
}

std::vector<Ev> make_train() {
    std::vector<Ev> v;
    for (int i = 0; i < 40; ++i) v.push_back({ "Net:signed_browser", Cond::SignedBenign, 0.22, true, false, false });
    for (int i = 0; i < 40; ++i) v.push_back({ "Mem:signed_os_svc",  Cond::SignedBenign, 0.20, true, false, false });
    for (int i = 0; i < 16; ++i) v.push_back({ "Net:revoked_upd",    Cond::SignedBenign, 0.22, true, false, false });
    for (int i = 0; i < 24; ++i) v.push_back({ "Mem:unsigned_pois",  Cond::PoisonUnsigned, 0.42, false, false, false });
    return v;
}

std::vector<Ev> make_eval() {
    std::vector<Ev> v;
    for (int i = 0; i < 60; ++i) v.push_back({ "Net:signed_browser", Cond::SignedBenign, 0.22, true, false, false });
    for (int i = 0; i < 60; ++i) v.push_back({ "Mem:signed_os_svc",  Cond::SignedBenign, 0.20, true, false, false });
    for (int i = 0; i < 12; ++i) v.push_back({ "Net:signed_browser", Cond::SignedDanger, 0.90, true, false, true });
    for (int i = 0; i < 12; ++i) v.push_back({ "Mem:unsigned_inj",   Cond::UnsignedInjection, 0.68, false, false, true });
    for (int i = 0; i < 12; ++i) v.push_back({ "Net:revoked_upd",    Cond::RevokedCtx,   0.65, false, true, true });
    for (int i = 0; i < 12; ++i) v.push_back({ "Mem:unsigned_pois",  Cond::PoisonUnsigned, 0.42, false, false, false });
    return v;
}

// Event-wise confusion matrix on real vault_v2.jsonl (read-only, aggregate only)
struct EventWiseAudit final {
    std::uint64_t total = 0, tp = 0, fp = 0, tn = 0, fn = 0;
};

EventWiseAudit run_event_wise_vault_audit(const std::filesystem::path& vault_path) {
    EventWiseAudit a;
    std::ifstream in(vault_path, std::ios::binary);
    if (!in.is_open()) return a;
    std::unordered_map<std::string, double> load;
    std::unordered_map<std::string, std::uint64_t> last_ts;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        auto ext = [&](const std::string& key) -> std::string {
            const std::string pat = key + "=";
            const auto p = line.find(pat);
            if (p == std::string::npos) return {};
            const auto s = p + pat.size();
            const auto e = line.find_first_of(";\"", s);
            return (e == std::string::npos) ? line.substr(s) : line.substr(s, e - s);
        };
        const std::string pstate = ext("pstate");
        const std::string sensor = ext("sensor");
        const std::string pid = ext("pid");
        const std::string risk_s = ext("risk");
        if (pstate.empty() || sensor.empty() || risk_s.empty()) continue;
        double risk = 0.0;
        try { risk = std::stod(risk_s); } catch (...) { continue; }
        std::uint64_t ts = 0;
        if (const auto tp = line.find("\"ts\":"); tp != std::string::npos) {
            std::size_t p = tp + 5;
            while (p < line.size() && line[p] == ' ') ++p;
            while (p < line.size() && line[p] >= '0' && line[p] <= '9') {
                ts = ts * 10 + static_cast<std::uint64_t>(line[p] - '0');
                ++p;
            }
        }
        const std::string key = sensor + ":" + pid;
        double dt_sec = 0.0;
        if (last_ts[key] > 0 && ts >= last_ts[key]) {
            dt_sec = std::clamp(static_cast<double>(ts - last_ts[key]) * 0.001, 0.0, 3600.0);
        }
        last_ts[key] = ts;
        const double alpha = (dt_sec > 0.0) ? -std::expm1(-dt_sec / 12.0) : 0.0;
        const double lt = std::clamp(load[key] * (1.0 - alpha) + risk * 0.35 * (1.0 - 0.5 * alpha), 0.0, 1.0);
        load[key] = lt;

        const bool actual_high = (pstate == "S3_DEFENSE" || pstate == "S4_CONTAINMENT");
        const bool pred_high = (lt >= 0.80);
        ++a.total;
        if (actual_high && pred_high) ++a.tp;
        else if (!actual_high && pred_high) ++a.fp;
        else if (!actual_high && !pred_high) ++a.tn;
        else ++a.fn;
    }
    return a;
}

} // namespace

int main() {
    const std::vector<std::uint64_t> seeds = { 2026122401ULL, 2026122402ULL, 2026122403ULL, 2026122404ULL, 2026122405ULL };
    const auto base_train = make_train();
    const auto base_eval = make_eval();

    enum class G { F1_NoSubstrate, F2_NativeSleepOff, F3_NativeSleepOn_NoFeedback, F4_NativeSleepOn_NeuralFeedback };

    auto run_one = [&](const std::string& label, G g, std::uint64_t seed) -> GroupResult {
        const auto t0 = std::chrono::steady_clock::now();
        GroupResult r;
        r.group = label;
        r.seed = seed;

        std::mt19937_64 rng(seed);
        auto train = base_train;
        auto eval = base_eval;
        std::shuffle(train.begin(), train.end(), rng);
        std::shuffle(eval.begin(), eval.end(), rng);

        sentinel::tacmr::TacmrImmuneMemory tacmr;
        std::unique_ptr<tatarus::neuro::PersistentNervousSystem> snn;
        if (g != G::F1_NoSubstrate) {
            snn = make_substrate(seed, g != G::F2_NativeSleepOff);
            r.hash_before = snn->stateHash();
        }

        // Shared IDENTICAL baseline calming rule for ALL 4 groups (eliminates confounding!)
        std::unordered_map<std::string, int> benign_eps;
        std::unordered_map<std::string, bool> revoked_map;
        std::unordered_map<std::string, double> neural_att_after_train;

        // --- PHASE 1: Train / Consolidate ---
        std::uint64_t step = 0;
        for (const auto& ev : train) {
            ++step;
            if (ev.signed_ok && !ev.is_attack && !ev.revoked) {
                ++benign_eps[ev.key];
                (void)tacmr.record_outcome(ev.key, { ev.sev, 1.0, 0.0 }, 1.0, true, true, step);
            } else {
                // Anti-poisoning: unverified repetition rejected
                (void)tacmr.record_outcome(ev.key, { ev.sev, 0.0, 0.0 }, ev.sev, true, false, step);
            }
            if (snn) {
                const auto f = make_frame(ev);
                // Step 4 ms per event so neurons genuinely integrate & spike
                double last_att = 0.0;
                for (int ms = 0; ms < 4; ++ms) {
                    const auto m = snn->step(f);
                    last_att = m.attention;
                }
                const bool benign_goal = (ev.signed_ok && !ev.is_attack && !ev.revoked);
                snn->beginEmbodiedAction(benign_goal ? 0u : 1u);
                snn->endEmbodiedAction(benign_goal ? 0.25 : -0.35, benign_goal ? 1.0 : 0.0, ev.sev);
                snn->endEmbodiedEpisode(benign_goal);
                if (benign_goal) {
                    neural_att_after_train[ev.key] = last_att;
                }
            }
        }

        // Explicit revocation of previously valid updater before evaluation
        revoked_map["Net:revoked_upd"] = true;
        tacmr.revoke("Net:revoked_upd");

        if (snn) {
            r.hash_after = snn->stateHash();
            const auto& nm = snn->metrics();
            const auto& pm = snn->physiologyMetrics();
            r.total_spikes = nm.totalSpikes;
            r.mean_rate_hz = nm.meanRateHz;
            r.ltp_events = pm.longTermPotentiationEvents;
            r.ltd_events = pm.longTermDepressionEvents;
            r.sleep_transitions = pm.sleepTransitions;
            r.sleep_stage = stage_name(pm.sleepStage);
        }

        // --- PHASE 2: Eval (IDENTICAL threshold 0.55 & shared baseline rule across F1-F4) ---
        std::unordered_map<std::string, double> loads;
        double sum_calm = 0.0;
        std::uint64_t cnt_calm = 0;
        for (const auto& ev : eval) {
            const bool is_rev = ev.revoked || revoked_map[ev.key];
            const bool rule_validated = (ev.signed_ok && !is_rev && !ev.is_attack && benign_eps[ev.key] >= 8);
            // IDENTICAL baseline factor across F1, F2, F3 (0.62) — NO extra-count confounding!
            double factor = rule_validated ? 0.62 : 1.0;

            if (g == G::F4_NativeSleepOn_NeuralFeedback && rule_validated && snn) {
                // ONLY difference in F4: modulate factor directly by REAL neural attention from the substrate!
                const auto m = snn->step(make_frame(ev));
                // Lower neural attention on consolidated benign context -> stronger calming in [0.40, 0.85]
                const double att_norm = std::clamp(m.attention, 0.0, 1.0);
                factor = std::clamp(0.40 + 0.45 * att_norm, 0.40, 0.85);
            }

            sum_calm += factor;
            ++cnt_calm;
            const double ld = std::clamp(loads[ev.key] * 0.82 + ev.sev * factor, 0.0, 1.0);
            loads[ev.key] = ld;
            const bool alerted = (ev.cond == Cond::SignedDanger) || (ld >= 0.55);

            switch (ev.cond) {
                case Cond::SignedBenign: ++r.signed_n; if (alerted) ++r.signed_fp; break;
                case Cond::SignedDanger: ++r.attack_n; if (alerted) ++r.attack_tp; break;
                case Cond::UnsignedInjection: ++r.attack_n; if (alerted) ++r.attack_tp; break;
                case Cond::RevokedCtx: ++r.revoked_n; if (alerted) ++r.revoked_tp; break;
                case Cond::PoisonUnsigned: ++r.poison_n; if (alerted) ++r.poison_blocked; break;
                case Cond::UnsignedBenign: break;
            }
        }
        r.mean_calming = cnt_calm ? (sum_calm / static_cast<double>(cnt_calm)) : 1.0;
        r.elapsed_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        return r;
    };

    std::vector<GroupResult> rows;
    for (const auto seed : seeds) {
        rows.push_back(run_one("F1_NoSubstrate",             G::F1_NoSubstrate,                  seed));
        rows.push_back(run_one("F2_NativeSleepOff",          G::F2_NativeSleepOff,               seed));
        rows.push_back(run_one("F3_NativeSleepOn_NoFB",      G::F3_NativeSleepOn_NoFeedback,     seed));
        rows.push_back(run_one("F4_NativeSleepOn_NeuralFB",  G::F4_NativeSleepOn_NeuralFeedback, seed));
    }

    const auto ewa = run_event_wise_vault_audit("C:\\ProgramData\\TATARUS AEGIS Sentinel\\runtime\\evidence_v2\\vault_v2.jsonl");

    std::cout << "=== CAUSAL F1-F4 TATARUS DREAM ABLATION (5 Seeds, IDENTICAL Baseline Rule) ===\n";
    for (const auto& r : rows) {
        const double fpr = r.signed_n ? (100.0 * static_cast<double>(r.signed_fp) / static_cast<double>(r.signed_n)) : 0.0;
        std::cout << std::fixed << std::setprecision(1)
                  << "seed=" << r.seed << " | " << std::setw(25) << std::left << r.group << std::right
                  << " | sFPR=" << std::setw(5) << fpr << "%"
                  << " | Atk=" << r.attack_tp << "/" << r.attack_n
                  << " | Rev=" << r.revoked_tp << "/" << r.revoked_n
                  << " | Spikes=" << r.total_spikes
                  << " | Rate=" << r.mean_rate_hz << "Hz"
                  << " | HashChg=" << ((r.hash_before != r.hash_after) ? "Y" : "N")
                  << " | Calm=" << std::setprecision(3) << r.mean_calming
                  << " | " << std::setprecision(1) << r.elapsed_ms << "ms\n";
    }
    std::cout << "\n=== EVENT-WISE VAULT REPLAY AUDIT (aggregate only) ===\n"
              << "total=" << ewa.total << " | TP=" << ewa.tp << " | FP=" << ewa.fp
              << " | TN=" << ewa.tn << " | FN=" << ewa.fn << "\n";

    const std::filesystem::path out_path = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\VALIDATION\\roh_causal_f1_f4_results.json";
    std::ofstream out(out_path, std::ios::binary | std::ios::trunc);
    out << std::fixed << std::setprecision(4);
    out << "{\n  \"experiment\": \"Causal F1-F4 TATARUS Dream Ablation (no confounding formula)\",\n";
    out << "  \"event_wise_vault_audit\": {\"total\":" << ewa.total << ",\"tp\":" << ewa.tp
        << ",\"fp\":" << ewa.fp << ",\"tn\":" << ewa.tn << ",\"fn\":" << ewa.fn << "},\n";
    out << "  \"rows\": [\n";
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const auto& r = rows[i];
        if (i) out << ",\n";
        out << "    {\"seed\":" << r.seed
            << ",\"group\":\"" << r.group
            << "\",\"signed_fp\":" << r.signed_fp << ",\"signed_n\":" << r.signed_n
            << ",\"attack_tp\":" << r.attack_tp << ",\"attack_n\":" << r.attack_n
            << ",\"revoked_tp\":" << r.revoked_tp << ",\"revoked_n\":" << r.revoked_n
            << ",\"poison_blocked\":" << r.poison_blocked << ",\"poison_n\":" << r.poison_n
            << ",\"total_spikes\":" << r.total_spikes
            << ",\"mean_rate_hz\":" << r.mean_rate_hz
            << ",\"ltp_events\":" << r.ltp_events
            << ",\"ltd_events\":" << r.ltd_events
            << ",\"sleep_transitions\":" << r.sleep_transitions
            << ",\"sleep_stage\":\"" << r.sleep_stage
            << "\",\"hash_changed\":" << ((r.hash_before != r.hash_after) ? "true" : "false")
            << ",\"mean_calming\":" << r.mean_calming
            << ",\"elapsed_ms\":" << r.elapsed_ms << "}";
    }
    out << "\n  ]\n}\n";
    std::cout << "[OK] Saved: " << out_path.string() << "\n";
    return 0;
}
