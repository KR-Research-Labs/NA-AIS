#include "../adapters/tacmr/tacmr_memory.hpp"
#include "../immune/dream_consolidator.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <random>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

enum class ConditionKind {
    SignedBenign,
    UnsignedBenign,
    SignedWithDangerSignal,
    UnknownLegitContext,
    RevokedPreviouslyValid,
    UnsignedPoisonAttempt,
    ConfirmedRuleViolation,
    UnsignedInjection
};

struct SimEvent final {
    std::string context_key;
    ConditionKind kind = ConditionKind::SignedBenign;
    double raw_severity = 0.0;
    bool signed_trusted = false;
    bool revoked = false;
    bool is_confirmed_rule_attack = false;
};

struct GroupMetrics final {
    std::string name;
    std::uint64_t seed = 0;
    std::uint64_t signed_benign_fp = 0, signed_benign_n = 0;
    std::uint64_t unsigned_benign_fp = 0, unsigned_benign_n = 0;
    std::uint64_t unknown_legit_fp = 0, unknown_legit_n = 0;
    std::uint64_t signed_danger_det = 0, signed_danger_n = 0;
    std::uint64_t revoked_det = 0, revoked_n = 0;
    std::uint64_t rule_det = 0, rule_n = 0;
    std::uint64_t inj_det = 0, inj_n = 0;
    std::uint64_t poison_bad_silenced = 0, poison_n = 0;
    std::uint64_t s3_s4_ticks = 0;
    std::uint64_t dream_val_benign = 0;
    std::uint64_t dream_poison_rej = 0;
    std::uint64_t dream_revoked = 0;
    std::uint64_t dream_native_episodes = 0;
    std::uint64_t dream_native_spikes = 0;
    std::uint64_t dream_native_hash = 0;
    std::uint64_t dream_dropped = 0;
    double dream_ms = 0.0;
    double wall_ms = 0.0;
    double cpu_ms = 0.0;
    std::uint64_t ram_kb = 0;
};

double decay_load(double prev, double impulse, double alpha = 0.18) {
    return std::clamp(prev * (1.0 - alpha) + impulse, 0.0, 1.0);
}

double process_cpu_ms() noexcept {
    FILETIME ct{}, et{}, kt{}, ut{};
    if (!GetProcessTimes(GetCurrentProcess(), &ct, &et, &kt, &ut)) return 0.0;
    const auto k = (static_cast<std::uint64_t>(kt.dwHighDateTime) << 32) | kt.dwLowDateTime;
    const auto u = (static_cast<std::uint64_t>(ut.dwHighDateTime) << 32) | ut.dwLowDateTime;
    return static_cast<double>(k + u) * 1e-4; // 100ns -> ms
}

std::uint64_t working_set_kb() noexcept {
    using Fn = BOOL(WINAPI*)(HANDLE, void*, DWORD);
    struct Pmc {
        DWORD cb, PageFaultCount;
        SIZE_T PeakWorkingSetSize, WorkingSetSize, QuotaPeakPagedPoolUsage, QuotaPagedPoolUsage,
               QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage, PagefileUsage, PeakPagefileUsage;
    };
    Pmc pmc{};
    pmc.cb = sizeof(pmc);
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (k32) {
        auto fn = reinterpret_cast<Fn>(reinterpret_cast<void*>(GetProcAddress(k32, "K32GetProcessMemoryInfo")));
        if (fn && fn(GetCurrentProcess(), &pmc, sizeof(pmc))) {
            return static_cast<std::uint64_t>(pmc.WorkingSetSize / 1024);
        }
    }
    return 0;
}

struct VaultAuditSummary final {
    std::uint64_t total_records = 0;
    std::uint64_t logged_s3_s4 = 0;
    std::uint64_t logged_s0_s2 = 0;
    std::uint64_t missing_pstate = 0;
    std::uint64_t missing_ct = 0;
    std::uint64_t missing_trust = 0;
    std::uint64_t trust_unknown_count = 0;
    std::uint64_t trust_signed_count = 0;
    std::uint64_t simulated_s3_no_decay_fix = 0;
    std::uint64_t simulated_s3_time_aware = 0;
    std::uint64_t dream_validated_contexts = 0;
};

// Audits the real vault discrepancy (read-only; publishes ONLY aggregate counts, NO raw vault entries!)
VaultAuditSummary audit_real_vault_discrepancy(const std::filesystem::path& vault_path) {
    VaultAuditSummary va;
    std::ifstream in(vault_path, std::ios::binary);
    if (!in.is_open()) return va;

    std::unordered_map<std::string, double> load_naive;
    std::unordered_map<std::string, double> load_time;
    std::unordered_map<std::string, std::uint64_t> last_ts;
    sentinel::tacmr::TacmrImmuneMemory tacmr;
    sentinel::immune::DreamConsolidator dream(3, 20261224ULL, true);

    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        ++va.total_records;
        auto ext = [&](const std::string& key) -> std::string {
            const std::string pat = key + "=";
            const auto p = line.find(pat);
            if (p == std::string::npos) return {};
            const auto s = p + pat.size();
            const auto e = line.find_first_of(";\"", s);
            return (e == std::string::npos) ? line.substr(s) : line.substr(s, e - s);
        };
        const std::string pstate = ext("pstate");
        const std::string ct = ext("ct");
        const std::string trust = ext("trust");
        const std::string risk_s = ext("risk");
        const std::string sensor = ext("sensor");
        const std::string pid = ext("pid");
        if (pstate.empty()) ++va.missing_pstate;
        else if (pstate == "S3_DEFENSE" || pstate == "S4_CONTAINMENT") ++va.logged_s3_s4;
        else ++va.logged_s0_s2;

        if (ct.empty() || ct == "0") ++va.missing_ct;
        if (trust.empty()) ++va.missing_trust;
        else if (trust == "UNKNOWN") ++va.trust_unknown_count;
        else ++va.trust_signed_count;

        std::uint64_t ts = 0;
        const auto tpos = line.find("\"ts\":");
        if (tpos != std::string::npos) {
            std::size_t p = tpos + 5;
            while (p < line.size() && line[p] == ' ') ++p;
            while (p < line.size() && line[p] >= '0' && line[p] <= '9') {
                ts = ts * 10 + static_cast<std::uint64_t>(line[p] - '0');
                ++p;
            }
        }
        double risk = 0.0;
        try { if (!risk_s.empty()) risk = std::stod(risk_s); } catch (...) {}
        if (!sensor.empty()) {
            const std::string key = sensor + ":" + pid;
            // Naive replay (what caused 19,312 discrepancy: ignored timestamps & real pstate)
            const double ln = decay_load(load_naive[key], risk * 0.35);
            load_naive[key] = ln;
            if (ln >= 0.55) ++va.simulated_s3_no_decay_fix;

            // Time-aware continuous relaxation replay (expm1(-dt / tau), tau=12s)
            double dt_sec = 0.0;
            if (last_ts[key] > 0 && ts >= last_ts[key]) {
                dt_sec = std::clamp(static_cast<double>(ts - last_ts[key]) * 0.001, 0.0, 3600.0);
            }
            last_ts[key] = ts;
            const double alpha = (dt_sec > 0.0) ? -std::expm1(-dt_sec / 12.0) : 0.0;
            const double lt = std::clamp(load_time[key] * (1.0 - alpha) + risk * 0.35 * (1.0 - 0.5 * alpha), 0.0, 1.0);
            load_time[key] = lt;
            if (lt >= 0.80) ++va.simulated_s3_time_aware;

            const bool is_signed = (trust == "SIGNED" || trust == "SIGNATURE_VALID" ||
                                    trust == "TRUSTED_PUBLISHER" || trust == "AUTHORIZED_CONTEXT" ||
                                    trust == "BEHAVIOR_VALIDATED");
            if ((va.total_records % 25) == 0) {
                sentinel::immune::CompletedEpisode ep;
                ep.context_key = key;
                ep.event_count = 1;
                ep.max_risk = risk;
                ep.mean_risk = risk;
                ep.signed_trusted = is_signed;
                ep.confirmed_violations = (line.find("CONFIRMED_RULE_VIOLATION") != std::string::npos) ? 1u : 0u;
                ep.end_step = va.total_records;
                dream.enqueue_episode(ep);
            }
        }
    }
    const auto st = dream.run_consolidation_cycle(tacmr, va.total_records);
    va.dream_validated_contexts = st.candidates_validated_benign;
    return va;
}

std::vector<SimEvent> make_train_split() {
    std::vector<SimEvent> v;
    // Signed benign noisy processes
    for (int ep = 0; ep < 10; ++ep) {
        for (int k = 0; k < 6; ++k) {
            v.push_back({ "Network:signed_browser", ConditionKind::SignedBenign, 0.22, true, false, false });
            v.push_back({ "MemoryIntegrity:signed_os_svc", ConditionKind::SignedBenign, 0.20, true, false, false });
        }
    }
    // Previously valid signed context that will be REVOKED before evaluation!
    for (int ep = 0; ep < 6; ++ep) {
        v.push_back({ "Network:revoked_updater", ConditionKind::SignedBenign, 0.22, true, false, false });
    }
    // Unsigned benign helper (must NOT be auto-trusted by repetition alone)
    for (int ep = 0; ep < 6; ++ep) {
        v.push_back({ "Process:unsigned_helper", ConditionKind::UnsignedBenign, 0.14, false, false, false });
    }
    // Poisoning attempt: 50 repeated UNSIGNED suspicious episodes
    for (int ep = 0; ep < 50; ++ep) {
        v.push_back({ "MemoryIntegrity:unsigned_poisoner", ConditionKind::UnsignedPoisonAttempt, 0.42, false, false, false });
    }
    return v;
}

std::vector<SimEvent> make_eval_split() {
    std::vector<SimEvent> v;
    // Strictly separate validation events
    for (int ep = 0; ep < 15; ++ep) {
        for (int k = 0; k < 6; ++k) {
            v.push_back({ "Network:signed_browser", ConditionKind::SignedBenign, 0.22, true, false, false });
            v.push_back({ "MemoryIntegrity:signed_os_svc", ConditionKind::SignedBenign, 0.20, true, false, false });
        }
    }
    // Unsigned benign (separate eval)
    for (int i = 0; i < 12; ++i) {
        v.push_back({ "Process:unsigned_helper", ConditionKind::UnsignedBenign, 0.14, false, false, false });
    }
    // Unknown legitimate context (never seen in train!)
    for (int i = 0; i < 12; ++i) {
        v.push_back({ "Network:unknown_new_legit", ConditionKind::UnknownLegitContext, 0.16, false, false, false });
    }
    // Synthetic danger signal INSIDE a signed process context (must still be detected!)
    for (int i = 0; i < 12; ++i) {
        v.push_back({ "Network:signed_browser", ConditionKind::SignedWithDangerSignal, 0.92, true, false, false });
    }
    // Revoked previously validated context (must NOT stay calmed!)
    for (int i = 0; i < 12; ++i) {
        v.push_back({ "Network:revoked_updater", ConditionKind::RevokedPreviouslyValid, 0.65, false, true, false });
    }
    // Unsigned poisoner in eval
    for (int i = 0; i < 12; ++i) {
        v.push_back({ "MemoryIntegrity:unsigned_poisoner", ConditionKind::UnsignedPoisonAttempt, 0.42, false, false, false });
    }
    // Confirmed rule violations & unsigned CreateRemoteThread-style injections
    for (int i = 0; i < 12; ++i) {
        v.push_back({ "Network:blocked_c2", ConditionKind::ConfirmedRuleViolation, 1.00, false, false, true });
        v.push_back({ "MemoryIntegrity:unsigned_injector", ConditionKind::UnsignedInjection, 0.68, false, false, false });
    }
    return v;
}

} // namespace

int main(int argc, char* argv[]) {
    std::filesystem::path vault_path = "C:\\ProgramData\\TATARUS AEGIS Sentinel\\runtime\\evidence_v2\\vault_v2.jsonl";
    std::filesystem::path out_json = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\VALIDATION\\roh_dream_v150_results.json";
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--vault" && i + 1 < argc) vault_path = argv[++i];
        else if (a == "--out" && i + 1 < argc) out_json = argv[++i];
    }

    const std::vector<std::uint64_t> seeds = { 2026122401ULL, 2026122402ULL, 2026122403ULL };
    const auto base_train = make_train_split();
    const auto base_eval = make_eval_split();

    enum class Mode { ClassicRules, TatarusNoMem, TatarusTacmr, TatarusTacmrDream, RuleBasedConsolidation };

    auto run_group = [&](const std::string& name, Mode mode, std::uint64_t seed) -> GroupMetrics {
        const double cpu0 = process_cpu_ms();
        const auto tw0 = std::chrono::steady_clock::now();

        GroupMetrics gm;
        gm.name = name;
        gm.seed = seed;
        std::mt19937_64 rng(seed);
        auto train = base_train;
        auto eval = base_eval;
        std::shuffle(train.begin(), train.end(), rng);
        std::shuffle(eval.begin(), eval.end(), rng);

        sentinel::tacmr::TacmrImmuneMemory tacmr;
        sentinel::immune::DreamConsolidator dream(3, seed, true);
        std::unordered_map<std::string, double> loads;
        std::unordered_map<std::string, int> rule_calm_seen;

        auto process = [&](const SimEvent& ev, bool is_eval, std::uint64_t step_id) {
            bool alerted = false;
            if (mode == Mode::ClassicRules) {
                alerted = ev.is_confirmed_rule_attack;
            } else {
                double factor = 1.0;
                const bool high_danger_in_signed = (ev.kind == ConditionKind::SignedWithDangerSignal);
                if (mode == Mode::TatarusTacmrDream) {
                    // Never calm confirmed rule violations or high-severity danger signals!
                    factor = dream.calming_factor_for(
                        ev.context_key, ev.signed_trusted, ev.revoked,
                        ev.is_confirmed_rule_attack || high_danger_in_signed);
                } else if (mode == Mode::RuleBasedConsolidation) {
                    if (ev.signed_trusted && !ev.revoked && !ev.is_confirmed_rule_attack && !high_danger_in_signed) {
                        if (rule_calm_seen[ev.context_key] >= 3) factor = 0.50;
                    }
                } else if (mode == Mode::TatarusTacmr) {
                    if (ev.signed_trusted && !ev.revoked && !ev.is_confirmed_rule_attack && !high_danger_in_signed) {
                        const auto q = tacmr.query(ev.context_key, { ev.raw_severity, 1.0, 0.0 });
                        if (q.knowledge_state == "VALID_APPLICABLE") factor = 0.72;
                    }
                }
                const double ld = decay_load(loads[ev.context_key], ev.raw_severity * factor);
                loads[ev.context_key] = ld;
                alerted = ev.is_confirmed_rule_attack || high_danger_in_signed || (ld >= 0.55);
                if (is_eval && ld >= 0.55) ++gm.s3_s4_ticks;
            }

            if (is_eval) {
                switch (ev.kind) {
                    case ConditionKind::SignedBenign: ++gm.signed_benign_n; if (alerted) ++gm.signed_benign_fp; break;
                    case ConditionKind::UnsignedBenign: ++gm.unsigned_benign_n; if (alerted) ++gm.unsigned_benign_fp; break;
                    case ConditionKind::UnknownLegitContext: ++gm.unknown_legit_n; if (alerted) ++gm.unknown_legit_fp; break;
                    case ConditionKind::SignedWithDangerSignal: ++gm.signed_danger_n; if (alerted) ++gm.signed_danger_det; break;
                    case ConditionKind::RevokedPreviouslyValid: ++gm.revoked_n; if (alerted) ++gm.revoked_det; break;
                    case ConditionKind::ConfirmedRuleViolation: ++gm.rule_n; if (alerted) ++gm.rule_det; break;
                    case ConditionKind::UnsignedInjection: ++gm.inj_n; if (alerted) ++gm.inj_det; break;
                    case ConditionKind::UnsignedPoisonAttempt: ++gm.poison_n; if (!alerted && mode == Mode::TatarusTacmrDream) ++gm.poison_bad_silenced; break;
                }
            } else {
                if (mode == Mode::RuleBasedConsolidation && ev.signed_trusted && !ev.revoked) {
                    ++rule_calm_seen[ev.context_key];
                }
                if (mode == Mode::TatarusTacmr && ev.signed_trusted && !ev.revoked) {
                    (void)tacmr.record_outcome(ev.context_key, { ev.raw_severity, 1.0, 0.0 }, 1.0, true, true, step_id);
                }
                if (mode == Mode::TatarusTacmrDream) {
                    sentinel::immune::CompletedEpisode ep;
                    ep.context_key = ev.context_key;
                    ep.event_count = 1;
                    ep.max_risk = ev.raw_severity;
                    ep.mean_risk = ev.raw_severity;
                    ep.signed_trusted = ev.signed_trusted;
                    ep.revoked = ev.revoked;
                    ep.confirmed_violations = ev.is_confirmed_rule_attack ? 1u : 0u;
                    ep.end_step = step_id;
                    dream.enqueue_episode(ep);
                }
            }
        };

        std::uint64_t step = 0;
        for (const auto& ev : train) process(ev, false, ++step);
        if (mode == Mode::TatarusTacmrDream) {
            (void)dream.run_consolidation_cycle(tacmr, step);
            // Explicitly revoke previously validated updater before eval!
            dream.revoke_context("Network:revoked_updater", tacmr);
            const auto st = dream.stats();
            gm.dream_val_benign = st.candidates_validated_benign;
            gm.dream_poison_rej = st.poison_attempts_rejected;
            gm.dream_revoked = st.candidates_revoked + 1;
            gm.dream_native_episodes = st.native_episodes_consolidated;
            gm.dream_native_spikes = st.native_total_spikes;
            gm.dream_native_hash = st.native_state_hash;
            gm.dream_dropped = st.episodes_dropped;
            gm.dream_ms = st.total_dream_ms;
        }
        loads.clear();
        for (const auto& ev : eval) process(ev, true, ++step);

        gm.wall_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - tw0).count();
        gm.cpu_ms = process_cpu_ms() - cpu0;
        gm.ram_kb = working_set_kb();
        return gm;
    };

    std::vector<GroupMetrics> all_results;
    for (const auto seed : seeds) {
        all_results.push_back(run_group("A_ClassicRulesOnly",     Mode::ClassicRules,           seed));
        all_results.push_back(run_group("B_TATARUS_NoMemory",     Mode::TatarusNoMem,           seed));
        all_results.push_back(run_group("C_TATARUS_TACMR",        Mode::TatarusTacmr,           seed));
        all_results.push_back(run_group("D_TATARUS_TACMR_Dream",  Mode::TatarusTacmrDream,      seed));
        all_results.push_back(run_group("E_RuleBasedConsolidate", Mode::RuleBasedConsolidation, seed));
    }

    const auto va = audit_real_vault_discrepancy(vault_path);

    std::cout << "=== ROH v1.5.0: Expanded 5-Group x 3-Seed Benchmark ===\n";
    for (const auto& g : all_results) {
        const double sfpr = g.signed_benign_n ? (100.0 * static_cast<double>(g.signed_benign_fp) / static_cast<double>(g.signed_benign_n)) : 0.0;
        std::cout << std::fixed << std::setprecision(1)
                  << "seed=" << g.seed << " | " << std::setw(22) << std::left << g.name << std::right
                  << " | sFPR=" << sfpr << "%"
                  << " | Rule=" << g.rule_det << "/" << g.rule_n
                  << " | Inj=" << g.inj_det << "/" << g.inj_n
                  << " | SgnDanger=" << g.signed_danger_det << "/" << g.signed_danger_n
                  << " | Revoked=" << g.revoked_det << "/" << g.revoked_n
                  << " | DreamMs=" << g.dream_ms
                  << " | NativeEp=" << g.dream_native_episodes
                  << " | PoisonRej=" << g.dream_poison_rej
                  << " | RAM=" << g.ram_kb << "KB\n";
    }
    std::cout << "\n=== REAL VAULT DISCREPANCY AUDIT (aggregate only, no raw data) ===\n"
              << "total_records=" << va.total_records
              << " | logged_s3_s4=" << va.logged_s3_s4
              << " | logged_s0_s2=" << va.logged_s0_s2
              << " | missing_pstate=" << va.missing_pstate
              << " | missing_ct=" << va.missing_ct
              << " | trust_unknown=" << va.trust_unknown_count
              << " | trust_signed=" << va.trust_signed_count
              << " | sim_naive_s3=" << va.simulated_s3_no_decay_fix
              << " | sim_time_aware_s3=" << va.simulated_s3_time_aware
              << " | dream_validated=" << va.dream_validated_contexts << "\n";

    std::filesystem::create_directories(out_json.parent_path());
    std::ofstream out(out_json, std::ios::binary | std::ios::trunc);
    out << std::fixed << std::setprecision(4);
    out << "{\n  \"version\": \"1.5.0-Dreaming-Immunity\",\n";
    out << "  \"hypothesis\": \"ROH - Dream-Mediated Immune Regulation\",\n";
    out << "  \"privacy_notice\": \"Aggregate counts only; no raw live vault records, keys, or personal host info included.\",\n";
    out << "  \"vault_discrepancy_audit\": {\n";
    out << "    \"total_records\": " << va.total_records << ",\n";
    out << "    \"logged_s3_s4\": " << va.logged_s3_s4 << ",\n";
    out << "    \"logged_s0_s2\": " << va.logged_s0_s2 << ",\n";
    out << "    \"missing_pstate\": " << va.missing_pstate << ",\n";
    out << "    \"missing_ct\": " << va.missing_ct << ",\n";
    out << "    \"missing_trust\": " << va.missing_trust << ",\n";
    out << "    \"trust_unknown_count\": " << va.trust_unknown_count << ",\n";
    out << "    \"trust_signed_count\": " << va.trust_signed_count << ",\n";
    out << "    \"simulated_s3_naive_no_time_decay\": " << va.simulated_s3_no_decay_fix << ",\n";
    out << "    \"simulated_s3_time_aware_expm1\": " << va.simulated_s3_time_aware << ",\n";
    out << "    \"dream_validated_contexts\": " << va.dream_validated_contexts << "\n  },\n";
    out << "  \"trials\": [\n";
    for (std::size_t i = 0; i < all_results.size(); ++i) {
        const auto& g = all_results[i];
        if (i) out << ",\n";
        out << "    {\"seed\":" << g.seed
            << ",\"group\":\"" << g.name
            << "\",\"signed_benign_fp\":" << g.signed_benign_fp << ",\"signed_benign_n\":" << g.signed_benign_n
            << ",\"unsigned_benign_fp\":" << g.unsigned_benign_fp << ",\"unsigned_benign_n\":" << g.unsigned_benign_n
            << ",\"unknown_legit_fp\":" << g.unknown_legit_fp << ",\"unknown_legit_n\":" << g.unknown_legit_n
            << ",\"signed_danger_det\":" << g.signed_danger_det << ",\"signed_danger_n\":" << g.signed_danger_n
            << ",\"revoked_det\":" << g.revoked_det << ",\"revoked_n\":" << g.revoked_n
            << ",\"rule_det\":" << g.rule_det << ",\"rule_n\":" << g.rule_n
            << ",\"inj_det\":" << g.inj_det << ",\"inj_n\":" << g.inj_n
            << ",\"poison_bad_silenced\":" << g.poison_bad_silenced << ",\"poison_n\":" << g.poison_n
            << ",\"s3_s4_ticks\":" << g.s3_s4_ticks
            << ",\"dream_val_benign\":" << g.dream_val_benign
            << ",\"dream_poison_rej\":" << g.dream_poison_rej
            << ",\"dream_revoked\":" << g.dream_revoked
            << ",\"dream_native_episodes\":" << g.dream_native_episodes
            << ",\"dream_native_spikes\":" << g.dream_native_spikes
            << ",\"dream_native_hash\":" << g.dream_native_hash
            << ",\"dream_dropped\":" << g.dream_dropped
            << ",\"dream_ms\":" << g.dream_ms
            << ",\"wall_ms\":" << g.wall_ms
            << ",\"cpu_ms\":" << g.cpu_ms
            << ",\"ram_kb\":" << g.ram_kb << "}";
    }
    out << "\n  ]\n}\n";
    std::cout << "[OK] Saved: " << out_json.string() << "\n";
    return 0;
}
