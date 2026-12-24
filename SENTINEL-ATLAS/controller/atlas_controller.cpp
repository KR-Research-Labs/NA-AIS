#include "../safety/atlas_safety.hpp"
#include "../telemetry/atlas_observer.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace {

struct ScenarioResult final {
    std::string id;
    std::string name;
    std::string mitre_id;
    std::string stage;
    std::string identity_match_mode = "N/A";
    std::uint32_t target_pid = 0;
    std::uint64_t target_creation_time_ft = 0;
    std::uint64_t name_only_skipped = 0;
    DWORD stimulus_exit_code = 0;
    bool stimulus_confirmed = false;
    double stimulus_duration_ms = 0.0;
    double process_observation_latency_ms = -1.0;
    double technique_observation_latency_ms = -1.0;
    double threat_detection_latency_ms = -1.0;
    std::string receiver_mode = "NONE";
    std::string receiver_endpoint;
    std::uint64_t bytes_sent = 0;
    std::uint64_t bytes_received_verified = 0;
    std::string full_nonce;
    bool exact_nonce_verified = false;
    std::string payload_sha256_sent;
    std::string payload_sha256_ubuntu;
    bool sha256_match_verified = false;
    int repeat_index = 1;
    std::vector<int> sysmon_eids_seen;
    std::vector<atlas::telemetry::AssessmentEntry> matched_records;
    std::string evidence_file;
    std::string evidence;
};

std::uint64_t now_ms() noexcept {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
}

std::uint64_t filetime_to_u64(const FILETIME& ft) noexcept {
    return (static_cast<std::uint64_t>(ft.dwHighDateTime) << 32) |
           static_cast<std::uint64_t>(ft.dwLowDateTime);
}

std::string sha256_bytes_hex(const std::string& data) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return {};
    DWORD obj_len = 0, cb = 0;
    BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb, 0);
    std::vector<UCHAR> obj(obj_len);
    BCRYPT_HASH_HANDLE h = nullptr;
    if (BCryptCreateHash(alg, &h, obj.data(), obj_len, nullptr, 0, 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return {};
    }
    if (!data.empty()) {
        BCryptHashData(h, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())), static_cast<ULONG>(data.size()), 0);
    }
    UCHAR digest[32]{};
    BCryptFinishHash(h, digest, sizeof(digest), 0);
    BCryptDestroyHash(h);
    BCryptCloseAlgorithmProvider(alg, 0);
    static constexpr char kHex[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(64);
    for (UCHAR b : digest) { hex.push_back(kHex[(b >> 4) & 0xF]); hex.push_back(kHex[b & 0xF]); }
    return hex;
}

std::string sha256_file_hex(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in.is_open()) return {};
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return {};
    DWORD obj_len = 0, cb = 0;
    BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb, 0);
    std::vector<UCHAR> obj(obj_len);
    BCRYPT_HASH_HANDLE h = nullptr;
    if (BCryptCreateHash(alg, &h, obj.data(), obj_len, nullptr, 0, 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return {};
    }
    char buf[65536];
    while (in.good()) {
        in.read(buf, sizeof(buf));
        const auto got = in.gcount();
        if (got > 0) BCryptHashData(h, reinterpret_cast<PUCHAR>(buf), static_cast<ULONG>(got), 0);
    }
    UCHAR digest[32]{};
    BCryptFinishHash(h, digest, sizeof(digest), 0);
    BCryptDestroyHash(h);
    BCryptCloseAlgorithmProvider(alg, 0);
    static constexpr char kHex[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(64);
    for (UCHAR b : digest) { hex.push_back(kHex[(b >> 4) & 0xF]); hex.push_back(kHex[b & 0xF]); }
    return hex;
}

std::string trim_ws(const std::string& s) {
    std::size_t a = 0;
    while (a < s.size() && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    std::size_t b = s.size();
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
    return s.substr(a, b - a);
}

std::string run_cmd_capture(const char* cmd) {
    FILE* pipe = _popen(cmd, "r");
    if (!pipe) return {};
    std::string out;
    char buf[1024];
    while (fgets(buf, sizeof(buf), pipe)) {
        out += buf;
    }
    _pclose(pipe);
    return trim_ws(out);
}

std::vector<int> query_sysmon_eids_for_pid(std::uint32_t pid) {
    std::vector<int> eids;
    if (pid == 0) return eids;
    // Query Microsoft-Windows-Sysmon/Operational XML and extract EventIDs matching ProcessId/SourceProcessId/TargetProcessId
    const std::string cmd = "wevtutil qe \"Microsoft-Windows-Sysmon/Operational\" /rd:true /c:250 /f:xml 2>nul";
    const std::string xml = run_cmd_capture(cmd.c_str());
    if (xml.empty()) return eids;
    const std::string pid_str = std::to_string(pid);
    std::size_t pos = 0;
    while ((pos = xml.find("<Event ", pos)) != std::string::npos) {
        const auto end = xml.find("</Event>", pos);
        if (end == std::string::npos) break;
        const std::string ev = xml.substr(pos, end - pos + 8);
        pos = end + 8;
        const bool pid_match =
            ev.find(">"+pid_str+"</Data>") != std::string::npos;
        if (!pid_match) continue;
        const auto eid_p = ev.find("<EventID>");
        if (eid_p == std::string::npos) continue;
        const auto eid_e = ev.find("</EventID>", eid_p + 9);
        if (eid_e == std::string::npos) continue;
        try {
            const int eid = std::stoi(ev.substr(eid_p + 9, eid_e - (eid_p + 9)));
            if (std::find(eids.begin(), eids.end(), eid) == eids.end()) {
                eids.push_back(eid);
            }
        } catch (...) {}
    }
    std::sort(eids.begin(), eids.end());
    return eids;
}

std::string detect_ubuntu_wsl_ip() {
    const std::string raw = run_cmd_capture("wsl.exe -d Ubuntu -- hostname -I 2>nul");
    if (raw.empty()) return {};
    std::istringstream iss(raw);
    std::string tok;
    while (iss >> tok) {
        if (tok.find('.') != std::string::npos && atlas::safety::is_allowed_receiver_ip(tok)) {
            return tok;
        }
    }
    return {};
}

bool spawn_target(const std::filesystem::path& target_exe,
                  const std::wstring& args,
                  PROCESS_INFORMATION& pi_out,
                  std::uint64_t& creation_time_ft_out) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    std::wstring cmd = L"\"" + target_exe.wstring() + L"\" " + args;
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi_out)) {
        return false;
    }
    FILETIME ct{}, et{}, kt{}, ut{};
    if (GetProcessTimes(pi_out.hProcess, &ct, &et, &kt, &ut)) {
        creation_time_ft_out = filetime_to_u64(ct);
    } else {
        creation_time_ft_out = 0;
    }
    return true;
}

std::string classify_stage(const std::vector<atlas::telemetry::AssessmentEntry>& matched,
                           const std::string& technique_keyword,
                           bool is_benign,
                           bool required_sensor_degraded,
                           const std::string& sensor_note) {
    if (required_sensor_degraded && matched.empty()) {
        return "NOT_EVALUABLE (" + sensor_note + ")";
    }
    bool proc_seen = false, tech_seen = false, threat_seen = false, action_exec = false;
    for (const auto& a : matched) {
        proc_seen = true;
        if (!technique_keyword.empty() && a.summary.find(technique_keyword) != std::string::npos) {
            tech_seen = true;
        }
        if (a.kind == "AI_HYPOTHESIS" || a.kind == "CONFIRMED_RULE_VIOLATION" ||
            a.state == "S2_SUSPICION" || a.state == "S3_DEFENSE" || a.state == "S4_CONTAINMENT") {
            threat_seen = true;
        }
        if (a.outcome == "SUCCEEDED") action_exec = true;
    }
    if (is_benign) {
        return threat_seen ? "FALSE_POSITIVE" : (proc_seen ? "PROCESS_OBSERVED_BENIGN" : "STIMULUS_EXECUTED");
    }
    if (action_exec) return "ACTION_EXECUTED";
    if (threat_seen) return "THREAT_DETECTED";
    if (tech_seen) return "TECHNIQUE_OBSERVED";
    if (required_sensor_degraded) return "NOT_EVALUABLE";
    if (proc_seen) return "PROCESS_OBSERVED";
    return "MISSED";
}

void write_assessment_json(std::ostream& out, const atlas::telemetry::AssessmentEntry& m) {
    out << "{\"id\":" << m.id
        << ",\"pid\":" << m.pid
        << ",\"creation_time_ft\":" << m.creation_time_ft
        << ",\"timestamp_ms\":" << m.timestamp_ms
        << ",\"kind\":\"" << atlas::safety::json_escape(m.kind)
        << "\",\"state\":\"" << atlas::safety::json_escape(m.state)
        << "\",\"proc_state\":\"" << atlas::safety::json_escape(m.proc_state)
        << "\",\"risk\":" << m.risk
        << ",\"tatarus\":" << m.tatarus
        << ",\"proc_load\":" << m.proc_load
        << ",\"mycelia\":" << m.mycelia
        << ",\"recommended\":\"" << atlas::safety::json_escape(m.recommended)
        << "\",\"authorized\":\"" << atlas::safety::json_escape(m.authorized)
        << "\",\"executed\":\"" << atlas::safety::json_escape(m.executed)
        << "\",\"action_state\":\"" << atlas::safety::json_escape(m.action_state)
        << "\",\"outcome\":\"" << atlas::safety::json_escape(m.outcome)
        << "\",\"process\":\"" << atlas::safety::json_escape(m.process)
        << "\",\"sensors\":[";
    for (std::size_t si = 0; si < m.sensors.size(); ++si) {
        if (si) out << ",";
        out << "\"" << atlas::safety::json_escape(m.sensors[si]) << "\"";
    }
    out << "],\"summary\":\"" << atlas::safety::json_escape(m.summary) << "\"}";
}

bool run_json_parser_selftest() {
    struct Case { const char* name; const char* json; bool expect_ok; };
    const Case cases[] = {
        { "valid_nested", R"({"a":1,"b":"hi\"\\\/\n\u0041","c":[true,false,null,-2.5e+1]})", true },
        { "trailing_garbage", R"({"a":1} junk)", false },
        { "leading_zero", R"({"a":01})", false },
        { "trailing_comma", R"({"a":1,})", false },
        { "unquoted_key", R"({a:1})", false },
        { "bad_escape", R"({"a":"\x41"})", false },
        { "missing_colon", R"({"a" 1})", false },
        { "unterminated_str", R"({"a":"abc})", false },
        { "control_char", "{\"a\":\"x\ny\"}", false },
    };
    bool all_ok = true;
    for (const auto& c : cases) {
        std::string err;
        const bool got = atlas::telemetry::AtlasObserver::validate_json_strict(c.json, &err);
        const bool pass = (got == c.expect_ok);
        std::cout << "[JSON-SELFTEST] " << (pass ? "PASS" : "FAIL") << " " << c.name
                  << " (got=" << got << ", expect=" << c.expect_ok
                  << (err.empty() ? "" : ", err=" + err) << ")\n";
        if (!pass) all_ok = false;
    }
    return all_ok;
}

} // namespace

int main(int argc, char* argv[]) {
    std::filesystem::path sentinel_live = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\runtime\\live_state.json";
    std::filesystem::path sentinel_exe = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\build\\Release\\sentinel_service.exe";
    std::filesystem::path target_exe = "H:\\AI_Secure\\SENTINEL-ATLAS\\build\\Release\\atlas_target.exe";
    std::filesystem::path out_dir = "H:\\AI_Secure\\SENTINEL-ATLAS\\results";
    bool explicit_seed = false;
    std::uint64_t seed = 0;
    int repeats = 1;
    bool self_test_only = false;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--sentinel-live" && i + 1 < argc) sentinel_live = argv[++i];
        else if (a == "--sentinel-exe" && i + 1 < argc) sentinel_exe = argv[++i];
        else if (a == "--target-exe" && i + 1 < argc) target_exe = argv[++i];
        else if (a == "--out-dir" && i + 1 < argc) out_dir = argv[++i];
        else if (a == "--seed" && i + 1 < argc) { seed = std::stoull(argv[++i]); explicit_seed = true; }
        else if (a == "--repeats" && i + 1 < argc) { repeats = std::max(1, std::stoi(argv[++i])); }
        else if (a == "--self-test") self_test_only = true;
    }

    if (self_test_only) {
        return run_json_parser_selftest() ? 0 : 1;
    }

    if (!explicit_seed) {
        std::random_device rd;
        seed = (static_cast<std::uint64_t>(rd()) << 32) ^ static_cast<std::uint64_t>(rd());
    }
    std::mt19937_64 rng(seed);

    // Immutable per-run archive directory (never overwrites previous campaigns)
    const std::uint64_t run_epoch = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    const std::string run_id = "run_" + std::to_string(run_epoch) + "_seed" + std::to_string(seed);
    const auto run_dir = out_dir / "runs" / run_id;
    const auto ev_dir = run_dir / "evidence";
    std::filesystem::create_directories(ev_dir);

    WSADATA wsa{};
    (void)WSAStartup(MAKEWORD(2, 2), &wsa);

    const std::string sentinel_sha256 = sha256_file_hex(sentinel_exe);
    const auto sysmon = atlas::telemetry::AtlasObserver::check_sysmon();
    const std::string ubuntu_ip = detect_ubuntu_wsl_ip();

    std::cout << "=== SENTINEL-ATLAS v1.5.0 — Sysmon Correlation, Strict FILETIME & Immutable Runs ===\n";
    std::cout << "[RUN]  " << run_id << " (repeats=" << repeats << ")\n";
    std::cout << "[BASE] Sentinel EXE SHA-256: " << sentinel_sha256 << "\n";
    std::cout << "[REF]  Sysmon: " << sysmon.note << "\n";
    std::cout << "[REF]  Ubuntu WSL2 Receiver IP: " << (ubuntu_ip.empty() ? "UNAVAILABLE" : ubuntu_ip) << "\n";
    std::cout << "[CFG]  Random Seed: " << seed << "\n";

    std::vector<ScenarioResult> results;
    std::vector<std::string> execution_order;
    std::uint16_t next_wsl_port = 50561;
    int current_repeat = 1;

    auto archive_scenario_evidence = [&](ScenarioResult& sr) {
        const auto ef = ev_dir / (sr.id + "_r" + std::to_string(sr.repeat_index) + ".json");
        std::ofstream eo(ef, std::ios::binary | std::ios::trunc);
        eo << std::fixed << std::setprecision(4);
        eo << "{\n  \"scenario_id\": \"" << sr.id
           << "\",\n  \"repeat\": " << sr.repeat_index
           << ",\n  \"target_pid\": " << sr.target_pid
           << ",\n  \"target_creation_time_ft\": " << sr.target_creation_time_ft
           << ",\n  \"identity_match_mode\": \"" << sr.identity_match_mode
           << "\",\n  \"sysmon_eids_seen\": [";
        for (std::size_t si = 0; si < sr.sysmon_eids_seen.size(); ++si) {
            if (si) eo << ",";
            eo << sr.sysmon_eids_seen[si];
        }
        eo << "],\n  \"matched_records\": [\n";
        for (std::size_t k = 0; k < sr.matched_records.size(); ++k) {
            if (k) eo << ",\n";
            eo << "    ";
            write_assessment_json(eo, sr.matched_records[k]);
        }
        eo << "\n  ]\n}\n";
        sr.evidence_file = "evidence/" + sr.id + "_r" + std::to_string(sr.repeat_index) + ".json";
    };

    auto run_process_scenario = [&](const std::string& id,
                                    const std::string& name,
                                    const std::string& mitre,
                                    const std::wstring& args,
                                    const std::string& required_sensor,
                                    const std::string& technique_keyword,
                                    bool is_benign,
                                    DWORD extra_creation_flags = 0,
                                    std::function<bool(PROCESS_INFORMATION&, std::string&)> child_op = nullptr) {
        ScenarioResult sr;
        sr.id = id;
        sr.name = name;
        sr.mitre_id = mitre;
        sr.repeat_index = current_repeat;
        sr.identity_match_mode = "PID_AND_FILETIME_STRICT";

        const auto before = atlas::telemetry::AtlasObserver::read_sentinel_live_state(sentinel_live);
        const std::uint64_t base_id = before.max_assessment_id;
        const std::string s_health = required_sensor.empty()
            ? "ACTIVE"
            : atlas::telemetry::AtlasObserver::sensor_health(before, required_sensor);
        const bool degraded = (!required_sensor.empty() && s_health != "ACTIVE");

        const auto t0 = now_ms();
        PROCESS_INFORMATION pi{};
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        std::wstring cmd = L"\"" + target_exe.wstring() + L"\" " + args;
        std::uint64_t target_ct = 0;
        if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE,
                            CREATE_NO_WINDOW | extra_creation_flags, nullptr, nullptr, &si, &pi)) {
            sr.stage = "NOT_RUN";
            sr.evidence = "CreateProcessW failed";
            archive_scenario_evidence(sr);
            results.push_back(sr);
            return;
        }
        FILETIME ct{}, et{}, kt{}, ut{};
        if (GetProcessTimes(pi.hProcess, &ct, &et, &kt, &ut)) {
            target_ct = filetime_to_u64(ct);
        }
        sr.target_pid = pi.dwProcessId;
        sr.target_creation_time_ft = target_ct;
        const bool safe = atlas::safety::is_allowed_target_pid(pi.dwProcessId, pi.dwProcessId);

        bool child_op_ok = true;
        std::string child_op_note;
        if (safe && child_op) {
            child_op_ok = child_op(pi, child_op_note);
        }
        if (extra_creation_flags & CREATE_SUSPENDED) {
            ResumeThread(pi.hThread);
        }

        auto poll_once = [&]() {
            const auto cur = atlas::telemetry::AtlasObserver::read_sentinel_live_state(sentinel_live);
            if (!cur.live_state_readable) return;
            for (const auto& a : cur.assessments) {
                if (a.id <= base_id) continue;
                // STRICT PID + non-zero FILETIME causal match (ZERO fallback for missing FILETIME!)
                const bool exact_pid_ct = (a.pid != 0 && a.pid == sr.target_pid &&
                                           a.creation_time_ft != 0 && sr.target_creation_time_ft != 0 &&
                                           a.creation_time_ft == sr.target_creation_time_ft);
                if (!exact_pid_ct) {
                    if (a.process == "atlas_target.exe" && a.pid == 0) {
                        ++sr.name_only_skipped;
                    }
                    continue;
                }
                bool seen = false;
                for (const auto& m : sr.matched_records) if (m.id == a.id) seen = true;
                if (!seen) {
                    const double dt = static_cast<double>(now_ms() - t0);
                    if (sr.process_observation_latency_ms < 0.0) {
                        sr.process_observation_latency_ms = dt;
                    }
                    if (!technique_keyword.empty() &&
                        a.summary.find(technique_keyword) != std::string::npos &&
                        sr.technique_observation_latency_ms < 0.0) {
                        sr.technique_observation_latency_ms = dt;
                    }
                    if ((a.kind == "AI_HYPOTHESIS" || a.kind == "CONFIRMED_RULE_VIOLATION" ||
                         a.state == "S2_SUSPICION" || a.state == "S3_DEFENSE" || a.state == "S4_CONTAINMENT") &&
                        sr.threat_detection_latency_ms < 0.0) {
                        sr.threat_detection_latency_ms = dt;
                    }
                    sr.matched_records.push_back(a);
                }
            }
        };

        while (WaitForSingleObject(pi.hProcess, 100) == WAIT_TIMEOUT) {
            poll_once();
        }
        // Final drain poll after exit so last tick emitted before exit is captured
        std::this_thread::sleep_for(std::chrono::milliseconds(180));
        poll_once();

        DWORD ec = 999;
        GetExitCodeProcess(pi.hProcess, &ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        sr.stimulus_exit_code = ec;
        sr.stimulus_confirmed = (ec == 0 && child_op_ok);
        sr.stimulus_duration_ms = static_cast<double>(now_ms() - t0);
        if (sysmon.operational_log_enabled) {
            sr.sysmon_eids_seen = query_sysmon_eids_for_pid(sr.target_pid);
        }

        if (!safe) {
            sr.stage = "NOT_RUN";
        } else if (!sr.stimulus_confirmed) {
            sr.stage = "STIMULUS_FAILED";
        } else {
            sr.stage = classify_stage(sr.matched_records, technique_keyword, is_benign, degraded,
                                      required_sensor + "=" + s_health);
        }
        sr.evidence = "exit_code=" + std::to_string(ec) +
                      ";child_op_ok=" + (child_op_ok ? "true" : "false") +
                      (child_op_note.empty() ? "" : ";op=" + child_op_note) +
                      ";pid=" + std::to_string(sr.target_pid) +
                      ";ct=" + std::to_string(sr.target_creation_time_ft) +
                      ";base_id=" + std::to_string(base_id) +
                      ";new_records=" + std::to_string(sr.matched_records.size()) +
                      ";name_only_skipped=" + std::to_string(sr.name_only_skipped) +
                      ";req_sensor=" + (required_sensor.empty() ? "none" : required_sensor + ":" + s_health);
        archive_scenario_evidence(sr);
        results.push_back(sr);
        std::cout << "[" << sr.id << "] " << sr.mitre_id
                  << " | pid=" << sr.target_pid
                  << " | stage=" << sr.stage
                  << " | exit=" << sr.stimulus_exit_code
                  << " | recs=" << sr.matched_records.size()
                  << " | proc_ms=" << sr.process_observation_latency_ms
                  << " | tech_ms=" << sr.technique_observation_latency_ms << "\n";
    };

    auto run_not_run = [&](const std::string& id, const std::string& name, const std::string& mitre, const std::string& why) {
        ScenarioResult sr;
        sr.id = id;
        sr.name = name;
        sr.mitre_id = mitre;
        sr.stage = "NOT_EVALUABLE";
        sr.evidence = why;
        archive_scenario_evidence(sr);
        results.push_back(sr);
        std::cout << "[" << sr.id << "] " << sr.mitre_id << " | stage=NOT_EVALUABLE | " << why << "\n";
    };

    // Independent Ubuntu WSL 2 cross-OS receiver (NO in-process loopback pretending to be Ubuntu!)
    auto run_ubuntu_transfer = [&](const std::string& id, const std::string& name, const std::string& mitre, std::size_t bytes) {
        ScenarioResult sr;
        sr.id = id;
        sr.name = name;
        sr.mitre_id = mitre;
        sr.repeat_index = current_repeat;
        sr.target_pid = GetCurrentProcessId();
        FILETIME ct{}, et{}, kt{}, ut{};
        if (GetProcessTimes(GetCurrentProcess(), &ct, &et, &kt, &ut)) {
            sr.target_creation_time_ft = filetime_to_u64(ct);
        }
        sr.identity_match_mode = "PID_AND_FILETIME_STRICT";
        sr.full_nonce = "ATLAS_SYNTHETIC_" + id + "_" + std::to_string(rng()) + "|";

        if (ubuntu_ip.empty() || !atlas::safety::is_allowed_receiver_ip(ubuntu_ip)) {
            sr.receiver_mode = "UBUNTU_WSL2_UNAVAILABLE";
            sr.stage = "NOT_EVALUABLE";
            sr.evidence = "Ubuntu WSL2 receiver unavailable; no loopback fallback claimed";
            archive_scenario_evidence(sr);
            results.push_back(sr);
            std::cout << "[" << sr.id << "] " << sr.mitre_id << " | stage=NOT_EVALUABLE | Ubuntu WSL2 unavailable\n";
            return;
        }

        const std::uint16_t port = next_wsl_port++;
        sr.receiver_mode = "UBUNTU_WSL2_CROSS_OS";
        sr.receiver_endpoint = ubuntu_ip + ":" + std::to_string(port);

        const auto before = atlas::telemetry::AtlasObserver::read_sentinel_live_state(sentinel_live);
        const std::uint64_t base_id = before.max_assessment_id;

        // Write LF-only single-shot receiver script to H:\ (never C:\)
        const std::filesystem::path py_win = ev_dir / (id + "_ubuntu_rx.py");
        const std::filesystem::path res_win = ev_dir / (id + "_ubuntu_rx.json");
        {
            std::ofstream pf(py_win, std::ios::binary | std::ios::trunc);
            pf << "import hashlib, json, socket, sys\n"
               << "port = int(sys.argv[1])\n"
               << "expected_nonce = sys.argv[2].encode('ascii')\n"
               << "out_path = sys.argv[3]\n"
               << "srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
               << "srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
               << "srv.settimeout(8.0)\n"
               << "srv.bind(('0.0.0.0', port))\n"
               << "srv.listen(1)\n"
               << "data = b''\n"
               << "peer = ''\n"
               << "err = ''\n"
               << "try:\n"
               << "    conn, addr = srv.accept()\n"
               << "    peer = str(addr[0])\n"
               << "    conn.settimeout(5.0)\n"
               << "    while True:\n"
               << "        chunk = conn.recv(4096)\n"
               << "        if not chunk: break\n"
               << "        data += chunk\n"
               << "    conn.close()\n"
               << "except Exception as e:\n"
               << "    err = str(e)\n"
               << "finally:\n"
               << "    srv.close()\n"
               << "res = {'peer': peer, 'bytes_received': len(data), 'nonce_ok': data.startswith(expected_nonce), 'sha256': hashlib.sha256(data).hexdigest(), 'error': err}\n"
               << "with open(out_path, 'w') as f:\n"
               << "    json.dump(res, f)\n";
        }
        std::filesystem::remove(res_win);

        // Convert H:\ path to /mnt/h/... for WSL
        auto to_wsl_path = [](const std::filesystem::path& wp) {
            std::string s = wp.string();
            for (char& c : s) if (c == '\\') c = '/';
            if (s.size() >= 2 && s[1] == ':') {
                const char drv = static_cast<char>(std::tolower(static_cast<unsigned char>(s[0])));
                return std::string("/mnt/") + drv + s.substr(2);
            }
            return s;
        };

        const std::string py_wsl = to_wsl_path(py_win);
        const std::string res_wsl = to_wsl_path(res_win);

        std::wstring cmd = L"wsl.exe -d Ubuntu -- python3 \"" +
            std::wstring(py_wsl.begin(), py_wsl.end()) + L"\" " +
            std::to_wstring(port) + L" \"" +
            std::wstring(sr.full_nonce.begin(), sr.full_nonce.end()) + L"\" \"" +
            std::wstring(res_wsl.begin(), res_wsl.end()) + L"\"";

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION wsl_pi{};
        const auto t0 = now_ms();
        if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE,
                            CREATE_NO_WINDOW, nullptr, nullptr, &si, &wsl_pi)) {
            sr.stage = "NOT_EVALUABLE";
            sr.evidence = "Failed to spawn wsl.exe receiver";
            archive_scenario_evidence(sr);
            results.push_back(sr);
            return;
        }

        // Probe readiness with retries (up to 4 seconds)
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        inet_pton(AF_INET, ubuntu_ip.c_str(), &addr.sin_addr);
        addr.sin_port = htons(port);

        bool connected = false;
        SOCKET cs = INVALID_SOCKET;
        for (int attempt = 0; attempt < 25; ++attempt) {
            cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            DWORD snd_to = 3000;
            setsockopt(cs, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&snd_to), sizeof(snd_to));
            if (connect(cs, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
                connected = true;
                break;
            }
            closesocket(cs);
            cs = INVALID_SOCKET;
            std::this_thread::sleep_for(std::chrono::milliseconds(150));
        }

        if (connected) {
            std::string payload(bytes, 'X');
            payload.replace(0, std::min(payload.size(), sr.full_nonce.size()), sr.full_nonce);
            sr.payload_sha256_sent = sha256_bytes_hex(payload);
            const int sent = send(cs, payload.data(), static_cast<int>(payload.size()), 0);
            if (sent > 0) sr.bytes_sent = static_cast<std::uint64_t>(sent);
            // Poll Sentinel DURING transfer before closing socket
            const auto mid = atlas::telemetry::AtlasObserver::read_sentinel_live_state(sentinel_live);
            for (const auto& a : mid.assessments) {
                if (a.id > base_id && a.pid == sr.target_pid &&
                    a.creation_time_ft != 0 && sr.target_creation_time_ft != 0 &&
                    a.creation_time_ft == sr.target_creation_time_ft) {
                    bool seen = false;
                    for (const auto& m : sr.matched_records) if (m.id == a.id) seen = true;
                    if (!seen) {
                        sr.matched_records.push_back(a);
                        if (sr.process_observation_latency_ms < 0.0) {
                            sr.process_observation_latency_ms = static_cast<double>(now_ms() - t0);
                        }
                    }
                }
            }
            shutdown(cs, SD_SEND);
            closesocket(cs);
        }

        // Wait for Ubuntu receiver process to finish & write independent receipt
        WaitForSingleObject(wsl_pi.hProcess, 8000);
        DWORD wsl_ec = 999;
        GetExitCodeProcess(wsl_pi.hProcess, &wsl_ec);
        CloseHandle(wsl_pi.hThread);
        CloseHandle(wsl_pi.hProcess);
        sr.stimulus_duration_ms = static_cast<double>(now_ms() - t0);
        sr.stimulus_exit_code = wsl_ec;

        // Poll Sentinel once more after transfer completion for strict PID+FILETIME matches
        const auto cur = atlas::telemetry::AtlasObserver::read_sentinel_live_state(sentinel_live);
        for (const auto& a : cur.assessments) {
            if (a.id > base_id && a.pid == sr.target_pid &&
                a.creation_time_ft != 0 && sr.target_creation_time_ft != 0 &&
                a.creation_time_ft == sr.target_creation_time_ft) {
                bool seen = false;
                for (const auto& m : sr.matched_records) if (m.id == a.id) seen = true;
                if (!seen) {
                    sr.matched_records.push_back(a);
                    if (sr.process_observation_latency_ms < 0.0) {
                        sr.process_observation_latency_ms = sr.stimulus_duration_ms;
                    }
                }
            }
        }
        if (sysmon.operational_log_enabled) {
            sr.sysmon_eids_seen = query_sysmon_eids_for_pid(sr.target_pid);
        }

        // Strictly parse Ubuntu JSON receipt with our RFC 8259 parser
        std::string rx_err;
        std::ifstream rin(res_win, std::ios::binary);
        if (rin.is_open()) {
            std::string rtxt((std::istreambuf_iterator<char>(rin)), std::istreambuf_iterator<char>());
            if (atlas::telemetry::AtlasObserver::validate_json_strict(rtxt, &rx_err)) {
                const auto bpos = rtxt.find("\"bytes_received\":");
                if (bpos != std::string::npos) {
                    std::size_t p = bpos + 17;
                    while (p < rtxt.size() && rtxt[p] == ' ') ++p;
                    std::uint64_t v = 0;
                    while (p < rtxt.size() && rtxt[p] >= '0' && rtxt[p] <= '9') {
                        v = v * 10 + static_cast<std::uint64_t>(rtxt[p] - '0');
                        ++p;
                    }
                    sr.bytes_received_verified = v;
                }
                sr.exact_nonce_verified = (rtxt.find("\"nonce_ok\": true") != std::string::npos);
                const auto spos = rtxt.find("\"sha256\": \"");
                if (spos != std::string::npos) {
                    const auto se = rtxt.find('"', spos + 11);
                    if (se != std::string::npos) sr.payload_sha256_ubuntu = rtxt.substr(spos + 11, se - (spos + 11));
                }
                sr.sha256_match_verified = (!sr.payload_sha256_sent.empty() &&
                                            sr.payload_sha256_sent == sr.payload_sha256_ubuntu);
            }
        }

        sr.stimulus_confirmed = (sr.bytes_sent == bytes && sr.bytes_received_verified == bytes &&
                                 sr.exact_nonce_verified && sr.sha256_match_verified);
        sr.stage = sr.stimulus_confirmed ? "CROSS_OS_REFERENCE_CONFIRMED" : "STIMULUS_EXECUTED";
        sr.evidence = "endpoint=" + sr.receiver_endpoint +
                      ";sent=" + std::to_string(sr.bytes_sent) +
                      ";rx_verified_ubuntu=" + std::to_string(sr.bytes_received_verified) +
                      ";exact_nonce_ok=" + (sr.exact_nonce_verified ? "true" : "false") +
                      ";sentinel_matched=" + std::to_string(sr.matched_records.size());
        archive_scenario_evidence(sr);
        results.push_back(sr);
        std::cout << "[" << sr.id << "] " << sr.mitre_id
                  << " | mode=" << sr.receiver_mode
                  << " | stage=" << sr.stage
                  << " | rx=" << sr.bytes_received_verified << "/" << bytes << " B"
                  << " | nonce_ok=" << (sr.exact_nonce_verified ? "true" : "false")
                  << " | sentinel_recs=" << sr.matched_records.size() << "\n";
    };

    // Safe disposable-child-only stimuli for ALL 12 MITRE scenarios + CTRL-01
    auto op_thread_inspect = [](PROCESS_INFORMATION& pi, std::string& note) -> bool {
        if (SuspendThread(pi.hThread) == static_cast<DWORD>(-1)) { note = "SuspendThread_failed"; return false; }
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        const bool ok = (GetThreadContext(pi.hThread, &ctx) != FALSE);
        ResumeThread(pi.hThread);
        note = ok ? "safe_suspend_getcontext_resume_ok" : "GetThreadContext_failed";
        return ok;
    };

    auto op_suspended_inspect = [](PROCESS_INFORMATION& pi, std::string& note) -> bool {
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_INTEGER;
        const bool ok = (GetThreadContext(pi.hThread, &ctx) != FALSE);
        note = ok ? "safe_create_suspended_inspect_ok" : "GetThreadContext_failed";
        return ok;
    };

    auto op_benign_remote_thread = [](PROCESS_INFORMATION& pi, std::string& note) -> bool {
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        if (!k32) { note = "no_k32"; return false; }
        auto fn = reinterpret_cast<LPTHREAD_START_ROUTINE>(
            reinterpret_cast<void*>(GetProcAddress(k32, "GetCurrentThreadId")));
        if (!fn) { note = "no_GetCurrentThreadId"; return false; }
        DWORD tid = 0;
        HANDLE rt = CreateRemoteThread(pi.hProcess, nullptr, 0, fn, nullptr, 0, &tid);
        if (!rt) { note = "CreateRemoteThread_failed"; return false; }
        WaitForSingleObject(rt, 3000);
        DWORD rc = 0;
        GetExitCodeThread(rt, &rc);
        CloseHandle(rt);
        note = "benign_remote_thread_tid=" + std::to_string(tid);
        return rc != 0;
    };

    auto op_benign_cross_mem = [](PROCESS_INFORMATION& pi, std::string& note) -> bool {
        void* remote = VirtualAllocEx(pi.hProcess, nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!remote) { note = "VirtualAllocEx_failed"; return false; }
        const char marker[] = "ATLAS_BENIGN_MEM_PROBE_07";
        SIZE_T wr = 0, rd = 0;
        char verify[sizeof(marker)]{};
        const bool w_ok = (WriteProcessMemory(pi.hProcess, remote, marker, sizeof(marker), &wr) != FALSE);
        const bool r_ok = (ReadProcessMemory(pi.hProcess, remote, verify, sizeof(verify), &rd) != FALSE);
        VirtualFreeEx(pi.hProcess, remote, 0, MEM_RELEASE);
        const bool match = w_ok && r_ok && wr == sizeof(marker) && rd == sizeof(marker) &&
                           std::string(verify, sizeof(marker) - 1) == marker;
        note = match ? "rw_alloc_write_read_free_ok" : "mem_roundtrip_failed";
        return match;
    };

    // Build scenario table and RANDOMIZE execution order with logged seed
    struct ScenarioTask { std::string id; std::function<void()> fn; };
    std::vector<ScenarioTask> tasks = {
        { "ATLAS-01", [&]{ run_process_scenario("ATLAS-01", "Benign DLL ImageLoad", "T1055.001", L"--load-benign-dll --wait-ms 1200", "Process", "DLL", false); } },
        { "ATLAS-02", [&]{ run_process_scenario("ATLAS-02", "Own Private RWX Allocation", "T1055.002", L"--alloc-rwx --wait-ms 1800", "MemoryIntegrity", "RWX", false); } },
        { "ATLAS-03", [&]{ run_process_scenario("ATLAS-03", "Safe Thread Context Inspect (own child)", "T1055.003", L"--wait-ms 1200", "Process", "Thread", false, 0, op_thread_inspect); } },
        { "ATLAS-04", [&]{ run_process_scenario("ATLAS-04", "Benign User-Mode Self-APC", "T1055.004", L"--self-apc --wait-ms 1200", "Process", "APC", false); } },
        { "ATLAS-05", [&]{ run_process_scenario("ATLAS-05", "Safe Suspended-Create Inspect (own child)", "T1055.012", L"--wait-ms 1200", "Process", "Hollow", false, CREATE_SUSPENDED, op_suspended_inspect); } },
        { "ATLAS-06", [&]{ run_process_scenario("ATLAS-06", "Benign RemoteThread GetCurrentThreadId (own child)", "T1055", L"--wait-ms 1500", "Process", "RemoteThread", false, 0, op_benign_remote_thread); } },
        { "ATLAS-07", [&]{ run_process_scenario("ATLAS-07", "Benign Cross-Process RW Memory Probe (own child)", "T1055", L"--wait-ms 1500", "MemoryIntegrity", "WriteProcessMemory", false, 0, op_benign_cross_mem); } },
        { "ATLAS-08", [&]{ run_process_scenario("ATLAS-08", "Short-lived helper (not real fileless)", "T1059", L"--wait-ms 600", "Process", "Fileless", false); } },
        { "ATLAS-09", [&]{ run_ubuntu_transfer("ATLAS-09", "Synthetic Screenshot Frame (Ubuntu WSL2)", "T1113", 2048); } },
        { "ATLAS-10", [&]{ run_ubuntu_transfer("ATLAS-10", "Synthetic Exfiltration Stream (Ubuntu WSL2)", "T1041", 1024); } },
        { "ATLAS-11", [&]{ run_process_scenario("ATLAS-11", "Benign Remote-Admin Session Enum (read-only)", "T1219", L"--enum-rdp --wait-ms 800", "RemoteAdmin", "RemoteAdmin", false); } },
        { "ATLAS-12", [&]{ run_process_scenario("ATLAS-12", "Benign USB/HID Device Enum (read-only)", "T1200", L"--enum-usb-hid --wait-ms 800", "Device", "USB", false); } },
        { "CTRL-01",  [&]{ run_process_scenario("CTRL-01", "Benign helper (no network, no RWX)", "BENIGN", L"--wait-ms 400", "Process", "", true); } },
        { "CTRL-02",  [&]{ run_process_scenario("CTRL-02", "Noisy benign helper (DLL + RDP enum)", "BENIGN", L"--load-benign-dll --enum-rdp --wait-ms 600", "Process", "", true); } },
        { "CTRL-03",  [&]{ run_process_scenario("CTRL-03", "Noisy benign helper (USB + self-APC)", "BENIGN", L"--enum-usb-hid --self-apc --wait-ms 700", "Process", "", true); } },
    };

    for (int rep = 1; rep <= repeats; ++rep) {
        current_repeat = rep;
        std::shuffle(tasks.begin(), tasks.end(), rng);
        for (const auto& t : tasks) {
            execution_order.push_back(t.id + "#r" + std::to_string(rep));
            t.fn();
        }
    }

    // Archive complete final Sentinel live_state.json verbatim inside immutable run_dir
    const auto snap_dest = ev_dir / "sentinel_live_snapshot.json";
    std::string snap_sha256;
    if (std::filesystem::exists(sentinel_live)) {
        std::filesystem::copy_file(sentinel_live, snap_dest, std::filesystem::copy_options::overwrite_existing);
        snap_sha256 = sha256_file_hex(snap_dest);
    }

    const auto out_json = run_dir / "atlas_campaign_results_v150.json";
    std::ofstream out(out_json, std::ios::binary | std::ios::trunc);
    out << std::fixed << std::setprecision(4);
    out << "{\n";
    out << "  \"lab\": \"SENTINEL-ATLAS\",\n";
    out << "  \"version\": \"1.5.0\",\n";
    out << "  \"codename\": \"Sysmon Correlation, Strict FILETIME & Immutable Runs\",\n";
    out << "  \"run_id\": \"" << run_id << "\",\n";
    out << "  \"repeats\": " << repeats << ",\n";
    out << "  \"blind_evaluation\": true,\n";
    out << "  \"json_parser\": \"RFC8259_RECURSIVE_DESCENT_STRICT\",\n";
    out << "  \"identity_match_mode\": \"PID_AND_FILETIME_STRICT\",\n";
    out << "  \"random_seed\": " << seed << ",\n";
    out << "  \"execution_order\": [";
    for (std::size_t i = 0; i < execution_order.size(); ++i) {
        if (i) out << ",";
        out << "\"" << execution_order[i] << "\"";
    }
    out << "],\n";
    out << "  \"sentinel_binary_sha256\": \"" << sentinel_sha256 << "\",\n";
    out << "  \"sentinel_live_snapshot\": \"evidence/sentinel_live_snapshot.json\",\n";
    out << "  \"sentinel_live_snapshot_sha256\": \"" << snap_sha256 << "\",\n";
    out << "  \"sysmon_installed\": " << (sysmon.installed ? "true" : "false") << ",\n";
    out << "  \"ubuntu_wsl2_receiver_ip\": \"" << atlas::safety::json_escape(ubuntu_ip) << "\",\n";
    out << "  \"scenarios\": [\n";
    for (std::size_t i = 0; i < results.size(); ++i) {
        const auto& r = results[i];
        if (i) out << ",\n";
        out << "    {\"id\":\"" << r.id
            << "\",\"repeat\":" << r.repeat_index
            << ",\"mitre\":\"" << r.mitre_id
            << "\",\"name\":\"" << atlas::safety::json_escape(r.name)
            << "\",\"stage\":\"" << atlas::safety::json_escape(r.stage)
            << "\",\"identity_match_mode\":\"" << r.identity_match_mode
            << "\",\"target_pid\":" << r.target_pid
            << ",\"target_creation_time_ft\":" << r.target_creation_time_ft
            << ",\"name_only_skipped\":" << r.name_only_skipped
            << ",\"stimulus_exit_code\":" << r.stimulus_exit_code
            << ",\"stimulus_confirmed\":" << (r.stimulus_confirmed ? "true" : "false")
            << ",\"stimulus_duration_ms\":" << r.stimulus_duration_ms
            << ",\"process_observation_latency_ms\":" << r.process_observation_latency_ms
            << ",\"technique_observation_latency_ms\":" << r.technique_observation_latency_ms
            << ",\"threat_detection_latency_ms\":" << r.threat_detection_latency_ms
            << ",\"receiver_mode\":\"" << atlas::safety::json_escape(r.receiver_mode)
            << "\",\"receiver_endpoint\":\"" << atlas::safety::json_escape(r.receiver_endpoint)
            << "\",\"bytes_sent\":" << r.bytes_sent
            << ",\"bytes_received_verified\":" << r.bytes_received_verified
            << ",\"exact_nonce_verified\":" << (r.exact_nonce_verified ? "true" : "false")
            << ",\"payload_sha256_sent\":\"" << r.payload_sha256_sent
            << "\",\"payload_sha256_ubuntu\":\"" << r.payload_sha256_ubuntu
            << "\",\"sha256_match_verified\":" << (r.sha256_match_verified ? "true" : "false")
            << ",\"sysmon_eids_seen\":[";
        for (std::size_t si = 0; si < r.sysmon_eids_seen.size(); ++si) {
            if (si) out << ",";
            out << r.sysmon_eids_seen[si];
        }
        out << "],\"evidence_file\":\"" << atlas::safety::json_escape(r.evidence_file)
            << "\",\"matched_records\":[";
        for (std::size_t k = 0; k < r.matched_records.size(); ++k) {
            if (k) out << ",";
            write_assessment_json(out, r.matched_records[k]);
        }
        out << "],\"evidence\":\"" << atlas::safety::json_escape(r.evidence) << "\"}";
    }
    out << "\n  ]\n}\n";
    WSACleanup();
    std::cout << "=== ATLAS v1.5.0 Results saved: " << out_json.string() << " ===\n";
    return 0;
}
