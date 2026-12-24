#include "../core/sentinel_clock.hpp"
#include "../adapters/mycelia/mycelia_engine.hpp"
#include "../correlation/correlation_engine.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <random>
#include <string>
#include <vector>

namespace {

struct Sample final {
    sentinel::SensoryEvent ev;
    bool is_attack = false;
};

struct Ci95 final {
    double low = 0.0;
    double high = 0.0;
};

// Wilson 95% score confidence interval for honest statistical reporting
Ci95 wilson_95(std::size_t k, std::size_t n) {
    if (n == 0) return { 0.0, 0.0 };
    constexpr double z = 1.95996398454;
    const double nd = static_cast<double>(n);
    const double p = static_cast<double>(k) / nd;
    const double denom = 1.0 + (z * z) / nd;
    const double center = (p + (z * z) / (2.0 * nd)) / denom;
    const double half = (z * std::sqrt((p * (1.0 - p) + (z * z) / (4.0 * nd)) / nd)) / denom;
    return { std::max(0.0, center - half), std::min(1.0, center + half) };
}

std::vector<Sample> build_holdout_dataset(std::uint64_t seed, std::size_t n_benign, std::size_t n_attack_seqs) {
    std::mt19937_64 rng(seed);
    std::uniform_real_distribution<double> noise(0.0, 0.14);
    std::vector<Sample> out;
    std::uint64_t seq = 1;

    for (std::size_t i = 0; i < n_benign; ++i) {
        Sample s;
        s.is_attack = false;
        s.ev.sequence = seq++;
        s.ev.timestamp_unix_ms = 1700000000000ULL + seq * 100;
        s.ev.monotonic_ns = seq * 100'000'000ULL;
        s.ev.sensor = static_cast<sentinel::SensorId>(i % 5);
        s.ev.pid = 1000 + static_cast<std::uint32_t>(i % 10);
        s.ev.process_name = "legit_app.exe";
        s.ev.signature_valid = true;
        s.ev.authorized_by_policy = true;
        s.ev.authorized_context = true;
        s.ev.detail = "Normal office/dev/browser activity";
        s.ev.severity_hint = 0.05 + noise(rng);
        s.ev.features = {
            noise(rng) * 0.6, noise(rng) * 0.3, noise(rng) * 0.8,
            noise(rng) * 0.2, noise(rng) * 0.2, noise(rng) * 0.1,
            0.0, noise(rng) * 0.4
        };
        out.push_back(std::move(s));
    }

    for (std::size_t k = 0; k < n_attack_seqs; ++k) {
        const std::uint32_t pid = 5000 + static_cast<std::uint32_t>(k);
        for (int step = 0; step < 5; ++step) {
            Sample s;
            s.is_attack = true;
            s.ev.sequence = seq++;
            s.ev.timestamp_unix_ms = 1700000000000ULL + seq * 100;
            s.ev.monotonic_ns = seq * 100'000'000ULL;
            s.ev.sensor = (step < 2) ? sentinel::SensorId::Process :
                          (step == 2) ? sentinel::SensorId::MemoryIntegrity :
                          (step == 3) ? sentinel::SensorId::RemoteAdmin :
                                        sentinel::SensorId::Network;
            s.ev.pid = pid;
            s.ev.process_name = "unknown_sequence_test.exe";
            s.ev.signature_valid = false;
            s.ev.authorized_by_policy = false;
            s.ev.authorized_context = false;
            s.ev.detail = "Behavioral multi-stage sequence step " + std::to_string(step);
            s.ev.severity_hint = 0.45 + 0.12 * step;
            s.ev.features = {
                step >= 0 ? 0.65 + noise(rng) : 0.0,
                step >= 2 ? 0.82 + noise(rng) * 0.5 : 0.0,
                step >= 4 ? 0.88 + noise(rng) * 0.5 : 0.25,
                0.0,
                step >= 3 ? 0.78 + noise(rng) * 0.5 : 0.0,
                step >= 1 ? 0.55 + noise(rng) * 0.5 : 0.0,
                0.0,
                step >= 4 ? 0.90 : 0.30
            };
            out.push_back(std::move(s));
        }
    }
    return out;
}

double percentile(std::vector<double> vals, double p) {
    if (vals.empty()) return 0.0;
    std::sort(vals.begin(), vals.end());
    const std::size_t idx = static_cast<std::size_t>(std::clamp(p, 0.0, 1.0) * static_cast<double>(vals.size() - 1));
    return vals[idx];
}

struct GroupResult final {
    std::string id;
    std::string name;
    std::size_t tp = 0, fn = 0, fp = 0, tn = 0;
    double detection_rate = 0.0;
    double fpr = 0.0;
    Ci95 dr_ci{};
    Ci95 fpr_ci{};
    double p50_ms = 0.0;
    double p99_ms = 0.0;
};

GroupResult run_group(const std::string& id,
                      const std::string& name,
                      const std::vector<Sample>& data,
                      bool stat_on,
                      bool tat_on,
                      bool snn_on,
                      bool nervus_on,
                      bool tacmr_on,
                      bool pretrain_tacmr,
                      bool myc_on,
                      double threshold) {
    sentinel::correlation::SentinelCorrelationEngine eng(false, sentinel::OperatingMode::Alert);
    eng.enable_statistical = stat_on;
    eng.enable_tatarus = tat_on;
    eng.tatarus().enable_snn = snn_on;
    eng.tatarus().enable_nervus = nervus_on;
    eng.enable_tacmr = tacmr_on;
    eng.enable_mycelia = myc_on;

    if (tacmr_on && pretrain_tacmr) {
        const std::vector<double> benign_ctx = { 0.05, 0.02, 0.06, 0.01, 0.01, 0.01, 0.0, 0.03 };
        for (std::uint64_t s = 1; s <= 12; ++s) {
            (void)eng.tacmr().record_outcome("legit_app.exe", benign_ctx, 0.95, true, true, s);
        }
    }

    GroupResult gr;
    gr.id = id;
    gr.name = name;
    std::vector<double> latencies;
    latencies.reserve(data.size());

    for (const auto& s : data) {
        const auto t0 = std::chrono::steady_clock::now();
        const auto res = eng.evaluate(s.ev, false, false);
        const auto t1 = std::chrono::steady_clock::now();
        latencies.push_back(std::chrono::duration<double, std::milli>(t1 - t0).count());

        const bool flagged = (res.combined_risk_score >= threshold) || res.hard_rule_triggered;
        if (s.is_attack) {
            if (flagged) ++gr.tp; else ++gr.fn;
        } else {
            if (flagged) ++gr.fp; else ++gr.tn;
        }
    }

    gr.detection_rate = (gr.tp + gr.fn) > 0 ? static_cast<double>(gr.tp) / static_cast<double>(gr.tp + gr.fn) : 0.0;
    gr.fpr = (gr.fp + gr.tn) > 0 ? static_cast<double>(gr.fp) / static_cast<double>(gr.fp + gr.tn) : 0.0;
    gr.dr_ci = wilson_95(gr.tp, gr.tp + gr.fn);
    gr.fpr_ci = wilson_95(gr.fp, gr.fp + gr.tn);
    gr.p50_ms = percentile(latencies, 0.50);
    gr.p99_ms = percentile(latencies, 0.99);
    return gr;
}

} // namespace

int main() {
    std::cout << "=== " << sentinel::kSentinelProductName << " " << sentinel::kSentinelVersionString
              << " — Scientific Control Benchmark ===\n";
    // Build interleaved scenarios so benign and threat events are realistically mixed
    const auto holdout = build_holdout_dataset(2026122401ULL, 500, 24); // 500 benign + 120 attack events
    auto interleaved = holdout;
    std::vector<Sample> benign_only, attack_only;
    for (const auto& s : holdout) {
        if (s.is_attack) attack_only.push_back(s);
        else benign_only.push_back(s);
    }
    interleaved.clear();
    std::size_t bi = 0, ai = 0;
    while (bi < benign_only.size() || ai < attack_only.size()) {
        for (int k = 0; k < 20 && bi < benign_only.size(); ++k) interleaved.push_back(benign_only[bi++]);
        for (int k = 0; k < 5 && ai < attack_only.size(); ++k) interleaved.push_back(attack_only[ai++]);
    }
    for (std::size_t i = 0; i < interleaved.size(); ++i) {
        interleaved[i].ev.sequence = static_cast<std::uint64_t>(i + 1);
        interleaved[i].ev.monotonic_ns = static_cast<std::uint64_t>(i + 1) * 100'000'000ULL;
    }

    auto shuffled = interleaved;
    std::mt19937_64 shuf_rng(424242ULL);
    std::shuffle(shuffled.begin(), shuffled.end(), shuf_rng);
    // FIX: Re-assign strictly monotonic timestamps after shuffle so D5 tests ORDER, not broken dt!
    for (std::size_t i = 0; i < shuffled.size(); ++i) {
        shuffled[i].ev.sequence = static_cast<std::uint64_t>(i + 1);
        shuffled[i].ev.monotonic_ns = static_cast<std::uint64_t>(i + 1) * 100'000'000ULL;
    }

    // Mycelia GPU vs CPU microbenchmark
    double gpu_avg_ms = 0.0, gpu_tx_ms = 0.0, cpu_avg_ms = 0.0;
    std::string gpu_backend = "None";
    {
        sentinel::adapters::MyceliaEngine gpu(64, true);
        sentinel::adapters::MyceliaEngine cpu(64, false);
        gpu_backend = gpu.backend_name();
        const std::array<double, 8> feat = { 0.4, 0.2, 0.7, 0.1, 0.5, 0.3, 0.0, 0.6 };
        constexpr int kSteps = 50;
        for (int i = 0; i < kSteps; ++i) {
            const auto rg = gpu.step(feat, false);
            gpu_avg_ms += rg.step_latency_ms;
            gpu_tx_ms += rg.transfer_latency_ms;
            const auto rc = cpu.step(feat, true);
            cpu_avg_ms += rc.step_latency_ms;
        }
        gpu_avg_ms /= kSteps;
        gpu_tx_ms /= kSteps;
        cpu_avg_ms /= kSteps;
    }

    const std::vector<GroupResult> results = {
        run_group("B",  "AI-Shield Core only (no adaptive AI)", interleaved, false, false, false, false, false, false, false, 0.45),
        run_group("C",  "AI-Shield + Statistical EWMA",         interleaved, true,  false, false, false, false, false, false, 0.45),
        run_group("D1", "TATARUS FULL (NERVUS + SNN + Temp)",   interleaved, false, true,  true,  true,  false, false, false, 0.45),
        run_group("D2", "TATARUS NO SNN (NERVUS + Temp only)",  interleaved, false, true,  false, true,  false, false, false, 0.45),
        run_group("D3", "TATARUS NO NERVUS (SNN + Temp only)",  interleaved, false, true,  true,  false, false, false, false, 0.45),
        run_group("D4", "TEMPORAL ONLY (no SNN, no NERVUS)",    interleaved, false, true,  false, false, false, false, false, 0.45),
        run_group("D5", "TATARUS FULL on SHUFFLED (fixed ts)",  shuffled,    false, true,  true,  true,  false, false, false, 0.45),
        run_group("E",  "TATARUS + TRAINED TACMR",              interleaved, false, true,  true,  true,  true,  true,  false, 0.45),
        run_group("F",  "AI-Shield + Mycelia Field (CPU)",      interleaved, false, false, false, false, false, false, true,  0.45),
        run_group("G",  "Full Sentinel v1.2.1 (calibrated)",    interleaved, true,  true,  true,  true,  true,  true,  true,  0.45),
    };

    std::cout << std::fixed << std::setprecision(2);
    for (const auto& r : results) {
        std::cout << "Group " << std::setw(2) << r.id
                  << " | DR=" << std::setw(6) << (r.detection_rate * 100.0) << "%"
                  << " [" << (r.dr_ci.low * 100.0) << "%.." << (r.dr_ci.high * 100.0) << "%]"
                  << " | FPR=" << (r.fpr * 100.0) << "%"
                  << " | p99=" << std::setprecision(4) << r.p99_ms << "ms"
                  << " | " << r.name << std::setprecision(2) << "\n";
    }
    std::cout << std::setprecision(4)
              << "Mycelia 64x64: GPU=" << gpu_avg_ms << "ms (tx=" << gpu_tx_ms
              << "ms) | CPU=" << cpu_avg_ms << "ms | Default=CPU | Backend=" << gpu_backend << "\n";

    const std::filesystem::path out_path = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\VALIDATION\\ablation_results_v132.json";
    std::ofstream out(out_path, std::ios::binary | std::ios::trunc);
    out << std::fixed << std::setprecision(6);
    out << "{\n";
    out << "  \"version\": \"" << sentinel::kSentinelVersionNumeric << "\",\n";
    out << "  \"dataset\": {\"type\": \"interleaved_synthetic_holdout_no_malware\", \"seed\": 2026122401, \"benign\": 500, \"attack_events\": 120, \"shuffled_timestamps_fixed\": true},\n";
    out << "  \"mycelia_default_backend\": \"CPU\",\n";
    out << "  \"mycelia_benchmark\": {\"backend\": \"" << sentinel::json_escape(gpu_backend)
        << "\", \"gpu_kernel_avg_ms\": " << gpu_avg_ms
        << ", \"gpu_transfer_avg_ms\": " << gpu_tx_ms
        << ", \"cpu_avg_ms\": " << cpu_avg_ms << "},\n";
    out << "  \"groups\": [\n";
    for (std::size_t i = 0; i < results.size(); ++i) {
        const auto& r = results[i];
        if (i) out << ",\n";
        out << "    {\"id\":\"" << r.id << "\",\"name\":\"" << r.name
            << "\",\"tp\":" << r.tp << ",\"fn\":" << r.fn
            << ",\"fp\":" << r.fp << ",\"tn\":" << r.tn
            << ",\"detection_rate\":" << r.detection_rate
            << ",\"dr_ci95_low\":" << r.dr_ci.low
            << ",\"dr_ci95_high\":" << r.dr_ci.high
            << ",\"fpr\":" << r.fpr
            << ",\"fpr_ci95_high\":" << r.fpr_ci.high
            << ",\"p50_ms\":" << r.p50_ms
            << ",\"p99_ms\":" << r.p99_ms << "}";
    }
    out << "\n  ]\n}\n";
    return 0;
}
