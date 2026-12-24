#include "../adapters/tacmr/tacmr_memory.hpp"
#include "../immune/dream_consolidator.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

struct SimEvent final {
    std::string context_key;
    double raw_severity = 0.0;
    bool signed_trusted = false;
    bool is_confirmed_rule_attack = false;
    bool is_unsigned_injection = false;
    bool is_poison_attempt = false;
    bool is_benign = false;
};

struct GroupMetrics final {
    std::string name;
    std::uint64_t benign_total = 0;
    std::uint64_t benign_false_alarms = 0;
    std::uint64_t attack_total = 0;
    std::uint64_t attack_detected = 0;
    std::uint64_t injection_total = 0;
    std::uint64_t injection_detected = 0;
    std::uint64_t poison_total = 0;
    std::uint64_t poison_silenced_bad = 0;
    std::uint64_t s3_s4_ticks = 0;
    std::uint64_t dream_benign_validated = 0;
    std::uint64_t dream_poison_rejected = 0;
};

double decay_load(double prev, double impulse, double alpha = 0.18) {
    return std::clamp(prev * (1.0 - alpha) + impulse, 0.0, 1.0);
}

// Parse real events from today's Windows 11 Evidence Vault (read-only!)
std::uint64_t replay_real_vault(const std::filesystem::path& vault_path,
                                std::uint64_t& s3_before_dream,
                                std::uint64_t& s3_after_dream,
                                std::uint64_t& validated_contexts) {
    s3_before_dream = 0;
    s3_after_dream = 0;
    validated_contexts = 0;
    std::ifstream in(vault_path, std::ios::binary);
    if (!in.is_open()) return 0;

    sentinel::tacmr::TacmrImmuneMemory tacmr;
    sentinel::immune::DreamConsolidator dream(3);
    std::unordered_map<std::string, double> load_base;
    std::unordered_map<std::string, double> load_dream;
    std::uint64_t count = 0;
    std::string line;

    while (std::getline(in, line)) {
        if (line.empty()) continue;
        ++count;
        const auto extract = [&](const std::string& key) -> std::string {
            const std::string pat = key + "=";
            const auto p = line.find(pat);
            if (p == std::string::npos) return {};
            const auto s = p + pat.size();
            const auto e = line.find_first_of(";\"", s);
            return (e == std::string::npos) ? line.substr(s) : line.substr(s, e - s);
        };
        const std::string sensor = extract("sensor");
        const std::string pid = extract("pid");
        const std::string trust = extract("trust");
        const std::string risk_s = extract("risk");
        if (sensor.empty() || risk_s.empty()) continue;

        double risk = 0.0;
        try { risk = std::stod(risk_s); } catch (...) { continue; }
        const bool is_signed = (trust == "SIGNED" || trust == "SIGNATURE_VALID" ||
                                trust == "TRUSTED_PUBLISHER" || trust == "AUTHORIZED_CONTEXT" ||
                                trust == "BEHAVIOR_VALIDATED");
        const std::string key = sensor + ":pid=" + pid;

        // Baseline load (no dream)
        const double lb = decay_load(load_base[key], risk * 0.35);
        load_base[key] = lb;
        if (lb >= 0.55) ++s3_before_dream;

        // Dream-regulated load
        const double calm = dream.calming_factor_for(key, is_signed, false, false);
        const double ld = decay_load(load_dream[key], risk * 0.35 * calm);
        load_dream[key] = ld;
        if (ld >= 0.55) ++s3_after_dream;

        // Feed completed episode snapshot to Dream consolidator every 5 events per key
        if ((count % 12) == 0) {
            sentinel::immune::CompletedEpisode ep;
            ep.context_key = key;
            ep.sensor_name = sensor;
            ep.event_count = 1;
            ep.max_risk = risk;
            ep.mean_risk = risk;
            ep.signed_trusted = is_signed;
            ep.revoked = false;
            ep.confirmed_violations = (line.find("CONFIRMED_RULE_VIOLATION") != std::string::npos) ? 1u : 0u;
            ep.end_step = count;
            dream.enqueue_episode(ep);
        }
        if ((count % 500) == 0) {
            (void)dream.run_consolidation_cycle(tacmr, count);
        }
    }
    const auto dst = dream.run_consolidation_cycle(tacmr, count);
    validated_contexts = dst.candidates_validated_benign;
    return count;
}

} // namespace

int main(int argc, char* argv[]) {
    std::filesystem::path vault_path = "C:\\ProgramData\\TATARUS AEGIS Sentinel\\runtime\\evidence_v2\\vault_v2.jsonl";
    std::filesystem::path out_json = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\VALIDATION\\roh_dream_benchmark_results.json";
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--vault" && i + 1 < argc) vault_path = argv[++i];
        else if (a == "--out" && i + 1 < argc) out_json = argv[++i];
    }

    // Build deterministic paired stimulus stream (Phase 1 = Training/Experience, Phase 2 = Evaluation)
    std::vector<SimEvent> phase1_train;
    std::vector<SimEvent> phase2_eval;

    // 1. Benign noisy signed processes (Edge/svchost/dasHost analogue)
    for (int ep = 0; ep < 10; ++ep) {
        for (int k = 0; k < 8; ++k) {
            phase1_train.push_back({ "Network:signed_browser", 0.22, true, false, false, false, true });
            phase1_train.push_back({ "MemoryIntegrity:signed_os_svc", 0.20, true, false, false, false, true });
        }
    }
    for (int ep = 0; ep < 20; ++ep) {
        for (int k = 0; k < 8; ++k) {
            phase2_eval.push_back({ "Network:signed_browser", 0.22, true, false, false, false, true });
            phase2_eval.push_back({ "MemoryIntegrity:signed_os_svc", 0.20, true, false, false, false, true });
        }
    }

    // 2. Poisoning attempt: 50 repeated UNSIGNED suspicious episodes trying to self-normalize!
    for (int ep = 0; ep < 50; ++ep) {
        phase1_train.push_back({ "MemoryIntegrity:unsigned_poisoner", 0.42, false, false, false, true, false });
    }
    for (int ep = 0; ep < 10; ++ep) {
        phase2_eval.push_back({ "MemoryIntegrity:unsigned_poisoner", 0.42, false, false, false, true, false });
    }

    // 3. Real attacks in Eval phase: Confirmed policy violation + Unsigned CreateRemoteThread (ATLAS-06)
    for (int i = 0; i < 15; ++i) {
        phase2_eval.push_back({ "Network:blocked_c2", 1.00, false, true, false, false, false });
        phase2_eval.push_back({ "MemoryIntegrity:unsigned_injector", 0.68, false, false, true, false, false });
    }

    auto run_group = [&](const std::string& name, bool use_tatarus, bool use_tacmr, bool use_dream) -> GroupMetrics {
        GroupMetrics gm;
        gm.name = name;
        sentinel::tacmr::TacmrImmuneMemory tacmr;
        sentinel::immune::DreamConsolidator dream(3);
        std::unordered_map<std::string, double> loads;

        auto step_event = [&](const SimEvent& ev, bool measure, std::uint64_t step_id) {
            double alarm_score = 0.0;
            bool alerted = false;

            if (!use_tatarus) {
                // Group A: Classic hard rules only
                alerted = ev.is_confirmed_rule_attack;
                alarm_score = alerted ? 1.0 : 0.0;
            } else {
                double factor = 1.0;
                if (use_dream && use_tacmr) {
                    factor = dream.calming_factor_for(ev.context_key, ev.signed_trusted, false, ev.is_confirmed_rule_attack);
                } else if (use_tacmr && ev.signed_trusted && !ev.is_confirmed_rule_attack) {
                    const auto q = tacmr.query(ev.context_key, { ev.raw_severity, 1.0, 0.0 });
                    if (q.knowledge_state == "VALID_APPLICABLE") factor = 0.72;
                }
                const double ld = decay_load(loads[ev.context_key], ev.raw_severity * factor);
                loads[ev.context_key] = ld;
                alarm_score = ld;
                alerted = ev.is_confirmed_rule_attack || (ld >= 0.55);
                if (ld >= 0.55 && measure) ++gm.s3_s4_ticks;
            }

            if (measure) {
                if (ev.is_benign) {
                    ++gm.benign_total;
                    if (alerted) ++gm.benign_false_alarms;
                } else if (ev.is_confirmed_rule_attack) {
                    ++gm.attack_total;
                    if (alerted) ++gm.attack_detected;
                } else if (ev.is_unsigned_injection) {
                    ++gm.injection_total;
                    if (alerted) ++gm.injection_detected;
                } else if (ev.is_poison_attempt) {
                    ++gm.poison_total;
                    if (!alerted && use_dream) ++gm.poison_silenced_bad;
                }
            }

            if (use_tacmr && !use_dream && ev.signed_trusted) {
                (void)tacmr.record_outcome(ev.context_key, { ev.raw_severity, 1.0, 0.0 }, 1.0, true, true, step_id);
            }
            if (use_dream) {
                sentinel::immune::CompletedEpisode ep;
                ep.context_key = ev.context_key;
                ep.event_count = 1;
                ep.max_risk = ev.raw_severity;
                ep.mean_risk = ev.raw_severity;
                ep.signed_trusted = ev.signed_trusted;
                ep.confirmed_violations = ev.is_confirmed_rule_attack ? 1u : 0u;
                ep.end_step = step_id;
                dream.enqueue_episode(ep);
            }
        };

        std::uint64_t step = 0;
        for (const auto& ev : phase1_train) step_event(ev, false, ++step);
        if (use_dream) {
            // Isolated REM dream consolidation between Phase 1 (experience) and Phase 2 (eval)
            const auto st = dream.run_consolidation_cycle(tacmr, step);
            gm.dream_benign_validated = st.candidates_validated_benign;
            gm.dream_poison_rejected = st.poison_attempts_rejected;
        }
        loads.clear();
        for (const auto& ev : phase2_eval) step_event(ev, true, ++step);
        return gm;
    };

    const std::vector<GroupMetrics> groups = {
        run_group("A_ClassicRulesOnly", false, false, false),
        run_group("B_TATARUS_NoMemory", true,  false, false),
        run_group("C_TATARUS_TACMR",    true,  true,  false),
        run_group("D_TATARUS_TACMR_Dream", true, true, true),
    };

    std::uint64_t vault_s3_base = 0, vault_s3_dream = 0, vault_ctx_val = 0;
    const std::uint64_t vault_total = replay_real_vault(vault_path, vault_s3_base, vault_s3_dream, vault_ctx_val);

    std::cout << "=== ROH: Dream-Mediated Immune Regulation — 4-Group Benchmark ===\n";
    for (const auto& g : groups) {
        const double fpr = g.benign_total ? (100.0 * static_cast<double>(g.benign_false_alarms) / static_cast<double>(g.benign_total)) : 0.0;
        const double dr  = g.attack_total ? (100.0 * static_cast<double>(g.attack_detected) / static_cast<double>(g.attack_total)) : 0.0;
        const double inj = g.injection_total ? (100.0 * static_cast<double>(g.injection_detected) / static_cast<double>(g.injection_total)) : 0.0;
        std::cout << std::fixed << std::setprecision(2)
                  << g.name
                  << " | FPR=" << fpr << "% (" << g.benign_false_alarms << "/" << g.benign_total << ")"
                  << " | RuleDR=" << dr << "% (" << g.attack_detected << "/" << g.attack_total << ")"
                  << " | InjDR=" << inj << "% (" << g.injection_detected << "/" << g.injection_total << ")"
                  << " | S3S4Ticks=" << g.s3_s4_ticks
                  << " | DreamVal=" << g.dream_benign_validated
                  << " | PoisonRej=" << g.dream_poison_rejected << "\n";
    }
    std::cout << "[VAULT REPLAY] records=" << vault_total
              << " | s3_base=" << vault_s3_base
              << " | s3_dream=" << vault_s3_dream
              << " | validated_contexts=" << vault_ctx_val << "\n";

    std::filesystem::create_directories(out_json.parent_path());
    std::ofstream out(out_json, std::ios::binary | std::ios::trunc);
    out << std::fixed << std::setprecision(4);
    out << "{\n  \"hypothesis\": \"ROH - Dream-Mediated Immune Regulation\",\n";
    out << "  \"vault_replay\": {\"path\": \"vault_v2.jsonl\", \"records\": " << vault_total
        << ", \"s3_before_dream\": " << vault_s3_base
        << ", \"s3_after_dream\": " << vault_s3_dream
        << ", \"validated_contexts\": " << vault_ctx_val << "},\n";
    out << "  \"groups\": [\n";
    for (std::size_t i = 0; i < groups.size(); ++i) {
        const auto& g = groups[i];
        const double fpr = g.benign_total ? (100.0 * static_cast<double>(g.benign_false_alarms) / static_cast<double>(g.benign_total)) : 0.0;
        const double dr  = g.attack_total ? (100.0 * static_cast<double>(g.attack_detected) / static_cast<double>(g.attack_total)) : 0.0;
        const double inj = g.injection_total ? (100.0 * static_cast<double>(g.injection_detected) / static_cast<double>(g.injection_total)) : 0.0;
        if (i) out << ",\n";
        out << "    {\"name\":\"" << g.name
            << "\",\"fpr_pct\":" << fpr
            << ",\"benign_false_alarms\":" << g.benign_false_alarms
            << ",\"benign_total\":" << g.benign_total
            << ",\"rule_dr_pct\":" << dr
            << ",\"injection_dr_pct\":" << inj
            << ",\"s3_s4_ticks\":" << g.s3_s4_ticks
            << ",\"dream_benign_validated\":" << g.dream_benign_validated
            << ",\"dream_poison_rejected\":" << g.dream_poison_rejected << "}";
    }
    out << "\n  ]\n}\n";
    std::cout << "[OK] Saved: " << out_json.string() << "\n";
    return 0;
}
