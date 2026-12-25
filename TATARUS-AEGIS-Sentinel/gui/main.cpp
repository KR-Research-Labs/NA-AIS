#include "../core/sentinel_version.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <psapi.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cwchar>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

constexpr UINT_PTR kRefreshTimerId = 1;
constexpr UINT kTrayMsg = WM_APP + 1;
constexpr UINT kTrayIconId = 1;
constexpr int kBtnLangId = 101;
constexpr int kBtnRefreshId = 102;
constexpr int kBtnFindingsId = 103;
constexpr int kMenuOpenId = 201;
constexpr int kMenuRefreshId = 202;
constexpr int kMenuFindingsId = 204;
constexpr int kMenuExitId = 203;
constexpr int kListFindingsId = 301;
constexpr int kBtnAllowId = 302;
constexpr int kBtnQuarantineId = 303;
constexpr int kBtnRemoveId = 304;
constexpr int kBtnCloseFindingsId = 305;
constexpr int kLblFindingStatusId = 306;
constexpr int kBtnTabFindingsId = 307;
constexpr int kBtnTabAllowlistId = 308;
constexpr int kBtnRevokeId = 309;
constexpr int kBtnTabQuarantineId = 310;
constexpr int kBtnTabPolicyId = 311;
constexpr int kBtnRestoreId = 312;

bool g_german = true;
bool g_really_exit = false;
HWND g_hwnd = nullptr;
NOTIFYICONDATAW g_nid{};

struct LiveView final {
    bool loaded = false;
    std::string mode = "Observe";
    std::string immune_state = "S0_HOMEOSTASIS";
    std::string operating_scope = "USER_MODE_PILOT";
    std::string mycelia_backend = "Unavailable";
    std::string tick = "0";
    std::string ram_kb = "0";
    std::string total_summary = "--";
    std::string threat_load = "0.0000";
    std::string process_threat_load = "0.0000";
    std::string neural_rate = "0.0000";
    std::string neural_spikes = "0";
    std::string sympathetic = "0.0000";
    std::string parasympathetic = "0.0000";
    std::string procs = "0";
    std::string conns = "0";
    std::string devices = "0";
    std::string remote_admin = "0";
    std::string persistence = "0";
    std::string vault_records = "0";
    std::string write_errors = "0";
    std::string checkpoint_errors = "0";
    std::string integrity_status = "UNKNOWN";
    std::string key_generation = "0";
    std::string version = sentinel::kSentinelVersionNumeric;
    std::string audit_valid = "false";
    std::string causal_nodes = "0";
    std::string causal_edges = "0";
    std::string collector_online = "false";
    std::string etw_health = "INACTIVE";
    std::string etw_events = "0";
    std::string sysmon_health = "INACTIVE";
    std::string sysmon_events = "0";
    std::string fusion_polling = "0";
    std::string fusion_sysmon = "0";
    std::string fusion_dropped = "0";
    std::array<float, 64> preview{};
    struct SensorLine { std::string name, health, events, note; };
    struct AlertCandidate {
        std::uint64_t id = 0;
        std::string kind, state, proc_state, process, pid, creation_time_ft, path, sha256, authorized, risk, tatarus, proc_load, mycelia, summary;
    };
    struct AllowlistItem {
        std::string sha256, path, process, reason;
    };
    struct QuarantineItem {
        std::string id, sha256, orig_path, rule;
    };
    std::string policy_status_txt = "UNKNOWN";
    std::string policy_version = "0";
    std::string policy_key_id = "-";
    std::string policy_ports = "-";
    std::string policy_ips = "-";
    std::vector<SensorLine> sensors;
    std::vector<std::string> recent_summaries;
    std::vector<AlertCandidate> alerts;
    std::vector<AllowlistItem> allowlist;
    std::vector<QuarantineItem> quarantine;
};

LiveView g_view;
HWND g_findings_hwnd = nullptr;
int g_active_tab = 0; // 0=Funde, 1=Freigaben, 2=Quarantäne, 3=Policy
std::vector<LiveView::AlertCandidate> g_dialog_items;
std::vector<LiveView::AllowlistItem> g_dialog_allowlist;
std::vector<LiveView::QuarantineItem> g_dialog_quarantine;
bool g_alerts_initialized = false;
std::uint64_t g_last_alerted_id = 0;
bool g_integrity_alerted = false;
std::unordered_map<std::string, ULONGLONG> g_last_proc_toast_ms;

std::wstring widen(const std::string& s);

void show_tray_alert(const std::wstring& title, const std::wstring& body, DWORD flags) {
    if (!g_hwnd) return;
    g_nid.uFlags = NIF_INFO;
    g_nid.dwInfoFlags = flags;
    wcsncpy_s(g_nid.szInfoTitle, title.c_str(), _TRUNCATE);
    wcsncpy_s(g_nid.szInfo, body.c_str(), _TRUNCATE);
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
}

void update_tray_tooltip() {
    if (!g_hwnd) return;
    std::wstring tip = L"NA-AIS v1.9.0 | " +
                       (g_view.loaded ? std::wstring(g_view.mode.begin(), g_view.mode.end()) + L" | " +
                                        std::wstring(g_view.immune_state.begin(), g_view.immune_state.end())
                                      : L"Dienst wird gesucht...");
    wcsncpy_s(g_nid.szTip, tip.c_str(), _TRUNCATE);
    g_nid.uFlags = NIF_TIP;
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
}

void add_tray_icon(HWND hwnd) {
    ZeroMemory(&g_nid, sizeof(g_nid));
    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = hwnd;
    g_nid.uID = kTrayIconId;
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    g_nid.uCallbackMessage = kTrayMsg;
    g_nid.hIcon = LoadIconW(nullptr, IDI_SHIELD);
    wcscpy_s(g_nid.szTip, L"NA-AIS v1.9.0 — Neurobiologically Inspired Adaptive Artificial Immune System");
    Shell_NotifyIconW(NIM_ADD, &g_nid);
}

void remove_tray_icon() {
    Shell_NotifyIconW(NIM_DELETE, &g_nid);
}

void show_tray_menu(HWND hwnd) {
    POINT pt{};
    GetCursorPos(&pt);
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, kMenuOpenId, g_german ? L"Dashboard öffnen" : L"Open Dashboard");
    AppendMenuW(menu, MF_STRING, kMenuRefreshId, g_german ? L"Aktualisieren" : L"Refresh");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, kMenuExitId, g_german ? L"Beenden" : L"Exit");
    SetForegroundWindow(hwnd);
    TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, nullptr);
    DestroyMenu(menu);
}

std::string find_val(const std::string& json, const std::string& key, bool quoted) {
    const std::string pat = "\"" + key + "\":" + (quoted ? " \"" : " ");
    const std::string pat2 = "\"" + key + "\":" + (quoted ? "\"" : "");
    auto pos = json.find(pat);
    std::size_t start = 0;
    if (pos != std::string::npos) {
        start = pos + pat.size();
    } else {
        pos = json.find(pat2);
        if (pos == std::string::npos) return {};
        start = pos + pat2.size();
    }
    if (quoted) {
        std::string out;
        for (std::size_t i = start; i < json.size(); ++i) {
            const char ch = json[i];
            if (ch == '\\' && i + 1 < json.size()) {
                const char n = json[++i];
                if (n == '\\' || n == '"' || n == '/') out.push_back(n);
                else if (n == 'n') out.push_back('\n');
                else if (n == 'r') out.push_back('\r');
                else if (n == 't') out.push_back('\t');
                else out.push_back(n);
                continue;
            }
            if (ch == '"') return out;
            out.push_back(ch);
        }
        return {};
    }
    auto end = json.find_first_of(",\r\n}", start);
    if (end == std::string::npos) return {};
    std::string v = json.substr(start, end - start);
    while (!v.empty() && v.back() == ' ') v.pop_back();
    return v;
}

std::filesystem::path resolve_live_state_path() {
    wchar_t exe_buf[MAX_PATH * 2]{};
    const DWORD n = GetModuleFileNameW(nullptr, exe_buf, static_cast<DWORD>(std::size(exe_buf)));
    if (n > 0) {
        const std::filesystem::path exe_dir = std::filesystem::path(exe_buf, exe_buf + n).parent_path();
        // 1) Portable release layout: <root>\bin\sentinel_gui.exe -> <root>\runtime\live_state.json
        const auto p1 = exe_dir.parent_path() / "runtime" / "live_state.json";
        if (std::filesystem::exists(p1)) return p1;
        // 2) MSI-installed Windows service layout: %ProgramData%\NA-AIS\runtime\live_state.json
        wchar_t pd_buf[MAX_PATH]{};
        if (GetEnvironmentVariableW(L"ProgramData", pd_buf, static_cast<DWORD>(std::size(pd_buf))) > 0) {
            const auto p_msi = std::filesystem::path(pd_buf) / L"NA-AIS" / L"runtime" / L"live_state.json";
            if (std::filesystem::exists(p_msi)) return p_msi;
        }
        // 3) Same-directory runtime layout: <dir>\sentinel_gui.exe -> <dir>\runtime\live_state.json
        const auto p2 = exe_dir / "runtime" / "live_state.json";
        if (std::filesystem::exists(p2)) return p2;
        // 4) Dev build layout: <root>\build\Release\sentinel_gui.exe -> <root>\runtime\live_state.json
        const auto p3 = exe_dir.parent_path().parent_path() / "runtime" / "live_state.json";
        if (std::filesystem::exists(p3)) return p3;
        return p1;
    }
    return std::filesystem::current_path() / "runtime" / "live_state.json";
}

void load_live_state() {
    LiveView next;
    const std::filesystem::path p = resolve_live_state_path();
    std::ifstream in(p, std::ios::binary);
    if (!in.is_open()) {
        g_view = next;
        return;
    }
    std::string j((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    next.loaded = !j.empty();
    next.mode = find_val(j, "mode", true);
    next.immune_state = find_val(j, "immune_state", true);
    next.operating_scope = find_val(j, "operating_scope", true);
    next.mycelia_backend = find_val(j, "backend", true);
    next.tick = find_val(j, "tick", false);
    next.ram_kb = find_val(j, "working_set_kb", false);
    next.threat_load = find_val(j, "threat_load", false);
    next.process_threat_load = find_val(j, "process_threat_load", false);
    next.neural_rate = find_val(j, "neural_mean_rate_hz", false);
    next.neural_spikes = find_val(j, "neural_spikes", false);
    next.sympathetic = find_val(j, "nervus_sympathetic", false);
    next.parasympathetic = find_val(j, "nervus_parasympathetic", false);
    next.procs = find_val(j, "processes", false);
    next.conns = find_val(j, "connections", false);
    next.devices = find_val(j, "devices", false);
    next.remote_admin = find_val(j, "remote_admin_sessions", false);
    next.persistence = find_val(j, "persistence_entries", false);
    next.vault_records = find_val(j, "records", false);
    next.write_errors = find_val(j, "write_errors", false);
    next.checkpoint_errors = find_val(j, "checkpoint_errors", false);
    next.integrity_status = find_val(j, "integrity_status", true);
    next.key_generation = find_val(j, "key_generation", false);
    const std::string ver = find_val(j, "version", true);
    if (!ver.empty()) next.version = ver;
    next.audit_valid = find_val(j, "audit_valid", false);
    next.causal_nodes = find_val(j, "causal_nodes", false);
    next.causal_edges = find_val(j, "causal_edges", false);
    next.collector_online = find_val(j, "collector_online", false);

    // Parse etw_sensor, sysmon_sensor, sensor_fusion objects
    auto parse_obj = [&](const std::string& key) -> std::string {
        const auto p = j.find("\"" + key + "\":");
        if (p == std::string::npos) return {};
        const auto e = j.find('}', p);
        return (e == std::string::npos) ? std::string{} : j.substr(p, e - p + 1);
    };
    if (const std::string etw_o = parse_obj("etw_sensor"); !etw_o.empty()) {
        next.etw_health = find_val(etw_o, "health", true);
        next.etw_events = find_val(etw_o, "events", false);
    }
    if (const std::string sm_o = parse_obj("sysmon_sensor"); !sm_o.empty()) {
        next.sysmon_health = find_val(sm_o, "health", true);
        next.sysmon_events = find_val(sm_o, "events", false);
    }
    if (const std::string fu_o = parse_obj("sensor_fusion"); !fu_o.empty()) {
        next.fusion_polling = find_val(fu_o, "polling_events", false);
        next.fusion_sysmon = find_val(fu_o, "sysmon_events", false);
        next.fusion_dropped = find_val(fu_o, "fusion_dropped", false);
    }

    // Parse 8x8 Mycelia field preview array
    const auto ppos = j.find("\"preview_8x8\": [");
    if (ppos != std::string::npos) {
        const auto start = ppos + 16;
        const auto end = j.find(']', start);
        if (end != std::string::npos) {
            std::istringstream iss(j.substr(start, end - start));
            std::string tok;
            std::size_t idx = 0;
            while (std::getline(iss, tok, ',') && idx < 64) {
                try { next.preview[idx++] = std::stof(tok); } catch (...) {}
            }
        }
    }

    // Parse sensors array lines
    const auto spos = j.find("\"sensors\": [");
    if (spos != std::string::npos) {
        const auto send = j.find(']', spos);
        std::size_t cur = spos;
        while (send != std::string::npos && (cur = j.find("{\"name\":", cur)) != std::string::npos && cur < send) {
            const auto line_end = j.find('}', cur);
            if (line_end == std::string::npos) break;
            const std::string obj = j.substr(cur, line_end - cur + 1);
            next.sensors.push_back({
                find_val(obj, "name", true),
                find_val(obj, "health", true),
                find_val(obj, "events", false),
                find_val(obj, "note", true)
            });
            cur = line_end + 1;
        }
    }

    // Parse recent assessments summaries (match outer array bracket respecting nested "sensors":[...])
    const auto rpos = j.find("\"recent_assessments\": [");
    if (rpos != std::string::npos) {
        const auto arr_start = j.find('[', rpos);
        std::size_t rend = std::string::npos;
        if (arr_start != std::string::npos) {
            int depth = 0;
            bool in_str = false;
            for (std::size_t i = arr_start; i < j.size(); ++i) {
                const char ch = j[i];
                if (in_str) {
                    if (ch == '\\' && i + 1 < j.size()) { ++i; continue; }
                    if (ch == '"') in_str = false;
                    continue;
                }
                if (ch == '"') in_str = true;
                else if (ch == '[') ++depth;
                else if (ch == ']') {
                    if (--depth == 0) { rend = i; break; }
                }
            }
        }
        std::size_t cur = (arr_start == std::string::npos) ? rpos : arr_start;
        while (rend != std::string::npos && (cur = j.find("{\"id\":", cur)) != std::string::npos && cur < rend) {
            const auto line_end = j.find('}', cur);
            if (line_end == std::string::npos || line_end > rend) break;
            const std::string obj = j.substr(cur, line_end - cur + 1);
            const std::string id_s = find_val(obj, "id", false);
            std::uint64_t aid = 0;
            try { aid = id_s.empty() ? 0 : std::stoull(id_s); } catch (...) {}
            const std::string kind = find_val(obj, "kind", true);
            const std::string state = find_val(obj, "state", true);
            const std::string pstate = find_val(obj, "proc_state", true);
            const std::string proc = find_val(obj, "process", true);
            const std::string pid = find_val(obj, "pid", false);
            const std::string ct_ft = find_val(obj, "creation_time_ft", false);
            const std::string fpath = find_val(obj, "path", true);
            const std::string fsha = find_val(obj, "sha256", true);
            const std::string auth = find_val(obj, "authorized", true);
            const std::string risk = find_val(obj, "risk", false);
            const std::string tatarus = find_val(obj, "tatarus", false);
            const std::string pload = find_val(obj, "proc_load", false);
            const std::string mycelia = find_val(obj, "mycelia", false);
            const std::string sum = find_val(obj, "summary", true);
            const std::string proc_label = proc + (!pid.empty() && pid != "0" ? (" (" + pid + ")") : "");
            const std::string risk_s = risk.empty() ? "0" : risk;
            const std::string tat_s = tatarus.empty() ? "0" : tatarus;
            const std::string pl_s = pload.empty() ? "0" : pload;
            const std::string myc_s = mycelia.empty() ? "0" : mycelia;
            next.recent_summaries.push_back(
                "[" + state + "] " + proc_label +
                " | risk=" + risk_s +
                " | tatarus=" + tat_s +
                " | proc=" + pl_s +
                " | mycelia=" + myc_s);
            next.alerts.push_back({ aid, kind, state, pstate, proc, pid, ct_ft, fpath, fsha, auth, risk, tatarus, pload, mycelia, sum });
            cur = line_end + 1;
        }
    }

    // Parse active persistent UI allowlist entries
    const auto apos = j.find("\"allowlist\": [");
    if (apos != std::string::npos) {
        const auto a_start = j.find('[', apos);
        const auto a_end = (a_start == std::string::npos) ? std::string::npos : j.find(']', a_start);
        std::size_t cur = (a_start == std::string::npos) ? apos : a_start;
        while (a_end != std::string::npos && (cur = j.find("{\"sha256\":", cur)) != std::string::npos && cur < a_end) {
            const auto line_end = j.find('}', cur);
            if (line_end == std::string::npos || line_end > a_end) break;
            const std::string obj = j.substr(cur, line_end - cur + 1);
            next.allowlist.push_back({
                find_val(obj, "sha256", true),
                find_val(obj, "path", true),
                find_val(obj, "process", true),
                find_val(obj, "reason", true)
            });
            cur = line_end + 1;
        }
    }

    // Parse quarantined items array
    const auto qpos = j.find("\"quarantine\": [");
    if (qpos != std::string::npos) {
        const auto q_start = j.find('[', qpos);
        const auto q_end = (q_start == std::string::npos) ? std::string::npos : j.find(']', q_start);
        std::size_t cur = (q_start == std::string::npos) ? qpos : q_start;
        while (q_end != std::string::npos && (cur = j.find("{\"id\":", cur)) != std::string::npos && cur < q_end) {
            const auto line_end = j.find('}', cur);
            if (line_end == std::string::npos || line_end > q_end) break;
            const std::string obj = j.substr(cur, line_end - cur + 1);
            next.quarantine.push_back({
                find_val(obj, "id", true),
                find_val(obj, "sha256", true),
                find_val(obj, "orig_path", true),
                find_val(obj, "rule", true)
            });
            cur = line_end + 1;
        }
    }

    // Parse policy summary object
    if (const std::string pol_o = parse_obj("policy"); !pol_o.empty()) {
        next.policy_status_txt = find_val(pol_o, "status", true);
        next.policy_version = find_val(pol_o, "version", false);
        next.policy_key_id = find_val(pol_o, "key_id", true);
        const auto bp = pol_o.find("\"blocked_ports\":[");
        if (bp != std::string::npos) {
            const auto be = pol_o.find(']', bp + 17);
            if (be != std::string::npos) next.policy_ports = pol_o.substr(bp + 17, be - (bp + 17));
        }
        const auto bi = pol_o.find("\"blocked_ips\":[");
        if (bi != std::string::npos) {
            const auto bie = pol_o.find(']', bi + 15);
            if (bie != std::string::npos) next.policy_ips = pol_o.substr(bi + 15, bie - (bi + 15));
        }
    }

    // Live resource sum across ALL na_ais_*.exe processes (service, collector, watchdog, gui)
    static std::unordered_map<DWORD, std::uint64_t> prev_cpu_100ns;
    static ULONGLONG prev_wall_ms = 0;
    {
        const ULONGLONG now_ms = GetTickCount64();
        const double dt_sec = (prev_wall_ms > 0 && now_ms > prev_wall_ms)
            ? static_cast<double>(now_ms - prev_wall_ms) * 0.001
            : 0.0;
        SYSTEM_INFO si{};
        GetSystemInfo(&si);
        const double cores = std::max(1.0, static_cast<double>(si.dwNumberOfProcessors));

        std::uint64_t sum_ws_bytes = 0;
        double sum_cpu_pct = 0.0;
        std::size_t proc_count = 0;
        std::size_t readable_count = 0;
        std::unordered_map<DWORD, std::uint64_t> next_cpu;

        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe{};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(snap, &pe)) {
                do {
                    std::wstring exe(pe.szExeFile);
                    for (wchar_t& ch : exe) ch = towlower(ch);
                    if (exe.rfind(L"na_ais_", 0) != 0) continue;
                    ++proc_count;
                    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                    if (!h) continue;
                    ++readable_count;
                    PROCESS_MEMORY_COUNTERS pmc{};
                    pmc.cb = sizeof(pmc);
                    if (GetProcessMemoryInfo(h, &pmc, sizeof(pmc))) {
                        sum_ws_bytes += static_cast<std::uint64_t>(pmc.WorkingSetSize);
                    }
                    FILETIME ft_c{}, ft_e{}, ft_k{}, ft_u{};
                    if (GetProcessTimes(h, &ft_c, &ft_e, &ft_k, &ft_u)) {
                        const std::uint64_t k = (static_cast<std::uint64_t>(ft_k.dwHighDateTime) << 32) | ft_k.dwLowDateTime;
                        const std::uint64_t u = (static_cast<std::uint64_t>(ft_u.dwHighDateTime) << 32) | ft_u.dwLowDateTime;
                        const std::uint64_t tot = k + u;
                        next_cpu[pe.th32ProcessID] = tot;
                        if (dt_sec > 0.05) {
                            const auto it = prev_cpu_100ns.find(pe.th32ProcessID);
                            if (it != prev_cpu_100ns.end() && tot >= it->second) {
                                const double d_sec = static_cast<double>(tot - it->second) * 1e-7;
                                sum_cpu_pct += (d_sec / (dt_sec * cores)) * 100.0;
                            }
                        }
                    }
                    CloseHandle(h);
                } while (Process32NextW(snap, &pe));
            }
            CloseHandle(snap);
        }
        prev_cpu_100ns = std::move(next_cpu);
        prev_wall_ms = now_ms;

        std::ostringstream ts;
        ts << std::fixed << std::setprecision(1);
        if (proc_count > 0 && readable_count == proc_count) {
            ts << (static_cast<double>(sum_ws_bytes) / (1024.0 * 1024.0)) << " MB | "
               << std::setprecision(1) << sum_cpu_pct << "% (" << proc_count << ")";
        } else {
            double svc_mb = 0.0;
            try { svc_mb = std::stod(next.ram_kb) / 1024.0; } catch (...) {}
            const double gui_mb = static_cast<double>(sum_ws_bytes) / (1024.0 * 1024.0);
            ts << "~" << (svc_mb + gui_mb) << " MB (" << readable_count << "/" << proc_count << ")";
        }
        next.total_summary = ts.str();
    }

    g_view = std::move(next);

    // Check for NEW threat / integrity alerts (deduplicated by assessment id)
    if (!g_alerts_initialized) {
        for (const auto& a : g_view.alerts) {
            if (a.id > g_last_alerted_id) g_last_alerted_id = a.id;
        }
        g_alerts_initialized = g_view.loaded;
        return;
    }

    if (g_view.loaded && !g_view.integrity_status.empty() && g_view.integrity_status != "OK") {
        if (!g_integrity_alerted) {
            g_integrity_alerted = true;
            show_tray_alert(
                L"NA-AIS — Integritätswarnung",
                L"Evidence Vault Status: " + widen(g_view.integrity_status),
                NIIF_ERROR);
        }
    } else if (g_view.integrity_status == "OK") {
        g_integrity_alerted = false;
    }

    for (const auto& a : g_view.alerts) {
        if (a.id <= g_last_alerted_id) continue;
        g_last_alerted_id = a.id;
        double risk_num = 0.0;
        try { risk_num = a.risk.empty() ? 0.0 : std::stod(a.risk); } catch (...) {}
        const bool is_confirmed = (a.kind == "CONFIRMED_RULE_VIOLATION" ||
                                   a.authorized == "BLOCK_NETWORK" ||
                                   a.authorized == "CONTAIN_PROCESS" ||
                                   a.authorized == "QUARANTINE");
        const bool is_high_hypothesis = (a.kind == "AI_HYPOTHESIS" &&
                                         (risk_num >= 0.55 ||
                                          a.state == "S3_DEFENSE" ||
                                          a.state == "S4_CONTAINMENT"));
        if (!is_confirmed && !is_high_hypothesis) continue;

        const ULONGLONG now_tick = GetTickCount64();
        if (!is_confirmed) {
            const auto it = g_last_proc_toast_ms.find(a.process);
            if (it != g_last_proc_toast_ms.end() && (now_tick - it->second) < 60000ULL) {
                continue;
            }
            g_last_proc_toast_ms[a.process] = now_tick;
        }
        const std::string proc_label = a.process + (!a.pid.empty() && a.pid != "0" ? (" (PID " + a.pid + ")") : "");
        if (is_confirmed) {
            show_tray_alert(
                g_german ? L"NA-AIS — Bedrohung / Regelverstoß" : L"NA-AIS — Threat / Rule Violation",
                widen(proc_label + " | " + a.authorized + " | risk=" + a.risk),
                NIIF_ERROR);
        } else {
            show_tray_alert(
                g_german ? L"NA-AIS — Erhöhtes Risiko" : L"NA-AIS — Elevated Risk",
                widen(proc_label + " | " + a.state + " | risk=" + a.risk),
                NIIF_WARNING);
        }
    }
}

void draw_card(HDC hdc, int x, int y, int w, int h, const wchar_t* title, HFONT ftitle) {
    HBRUSH bg = CreateSolidBrush(RGB(22, 27, 36));
    HPEN pen = CreatePen(PS_SOLID, 1, RGB(46, 58, 78));
    auto old_b = SelectObject(hdc, bg);
    auto old_p = SelectObject(hdc, pen);
    RoundRect(hdc, x, y, x + w, y + h, 10, 10);
    SelectObject(hdc, old_b);
    SelectObject(hdc, old_p);
    DeleteObject(bg);
    DeleteObject(pen);

    SelectObject(hdc, ftitle);
    SetTextColor(hdc, RGB(120, 185, 255));
    SetBkMode(hdc, TRANSPARENT);
    TextOutW(hdc, x + 14, y + 10, title, lstrlenW(title));
}

std::wstring widen(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

void paint_dashboard(HWND hwnd, HDC hdc) {
    RECT rc{};
    GetClientRect(hwnd, &rc);
    HBRUSH bg = CreateSolidBrush(RGB(13, 17, 23));
    FillRect(hdc, &rc, bg);
    DeleteObject(bg);

    HFONT f_head = CreateFontW(22, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                               0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    HFONT f_title = CreateFontW(15, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    HFONT f_body = CreateFontW(14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                               0, 0, CLEARTYPE_QUALITY, 0, L"Consolas");

    SetBkMode(hdc, TRANSPARENT);
    SelectObject(hdc, f_head);
    SetTextColor(hdc, RGB(230, 237, 243));
    const wchar_t* hdr = L"NA-AIS  v1.9.0 — Neurobiologically Inspired Adaptive Artificial Immune System";
    TextOutW(hdc, 20, 14, hdr, lstrlenW(hdr));

    SelectObject(hdc, f_body);
    SetTextColor(hdc, g_view.loaded ? RGB(63, 185, 80) : RGB(248, 81, 73));
    const std::wstring sub = g_view.loaded
        ? (g_german ? L"LIVE-TELEMETRIE AKTIV  |  " : L"LIVE TELEMETRY ACTIVE  |  ") + widen(g_view.operating_scope)
        : (g_german ? L"Dienst nicht aktiv — starte START.cmd oder na_ais_service.exe"
                    : L"Service not active — launch START.cmd or na_ais_service.exe");
    TextOutW(hdc, 20, 44, sub.c_str(), static_cast<int>(sub.size()));

    // Card 1: System Overview
    draw_card(hdc, 20, 78, 340, 210, g_german ? L"Systemübersicht" : L"System Overview", f_title);
    SelectObject(hdc, f_body);
    SetTextColor(hdc, RGB(220, 228, 238));
    std::vector<std::wstring> ov = {
        (g_german ? L"Modus:          " : L"Mode:           ") + widen(g_view.mode),
        (g_german ? L"Immunstatus:    " : L"Immune State:   ") + widen(g_view.immune_state),
        (g_german ? L"Tick:           " : L"Tick:           ") + widen(g_view.tick),
        (g_german ? L"NA-AIS Gesamt:  " : L"NA-AIS Total:   ") + widen(g_view.total_summary),
        (g_german ? L"Prozesse:       " : L"Processes:      ") + widen(g_view.procs),
        (g_german ? L"Verbindungen:   " : L"Connections:    ") + widen(g_view.conns),
        (g_german ? L"Geräte:         " : L"Devices:        ") + widen(g_view.devices),
        (g_german ? L"Fernwartung:    " : L"Remote Admin:   ") + widen(g_view.remote_admin),
        (g_german ? L"Persistenz:     " : L"Persistence:    ") + widen(g_view.persistence),
    };
    for (std::size_t i = 0; i < ov.size(); ++i) {
        TextOutW(hdc, 34, 108 + static_cast<int>(i) * 19, ov[i].c_str(), static_cast<int>(ov[i].size()));
    }

    // Card 2: TATARUS Neural Telemetry
    draw_card(hdc, 380, 78, 350, 210, g_german ? L"NA-AIS Immun-Kern & NERVUS" : L"NA-AIS Immune Core & NERVUS", f_title);
    SelectObject(hdc, f_body);
    std::vector<std::wstring> tat = {
        L"ThreatLoad:     " + widen(g_view.threat_load),
        L"ProcLoad:       " + widen(g_view.process_threat_load.empty() ? "0.0000" : g_view.process_threat_load),
        L"Spike Rate Hz:  " + widen(g_view.neural_rate),
        L"Total Spikes:   " + widen(g_view.neural_spikes),
        L"Sympathetic:    " + widen(g_view.sympathetic),
        L"Parasympath.:   " + widen(g_view.parasympathetic),
        L"AI-Shield Audit:" + widen(g_view.audit_valid),
        L"Causal Nodes:   " + widen(g_view.causal_nodes),
        L"Causal Edges:   " + widen(g_view.causal_edges),
    };
    for (std::size_t i = 0; i < tat.size(); ++i) {
        TextOutW(hdc, 394, 108 + static_cast<int>(i) * 19, tat[i].c_str(), static_cast<int>(tat[i].size()));
    }

    // Card 3: Mycelia Field Heatmap (8x8 real field preview)
    draw_card(hdc, 750, 78, 250, 210, g_german ? L"Mycelia Feld-Anomalie" : L"Mycelia Field Anomaly", f_title);
    SelectObject(hdc, f_body);
    const std::wstring mbe = widen(g_view.mycelia_backend);
    TextOutW(hdc, 764, 104, mbe.c_str(), static_cast<int>(std::min<std::size_t>(mbe.size(), 28)));
    for (int gy = 0; gy < 8; ++gy) {
        for (int gx = 0; gx < 8; ++gx) {
            const float v = std::clamp(g_view.preview[static_cast<std::size_t>(gy * 8 + gx)], 0.0f, 1.0f);
            const int r = static_cast<int>(20 + v * 220);
            const int g = static_cast<int>(60 + (1.0f - std::fabs(v - 0.5f) * 2.0f) * 140);
            const int b = static_cast<int>(130 * (1.0f - v));
            HBRUSH cell = CreateSolidBrush(RGB(r, g, b));
            RECT crc{ 766 + gx * 26, 128 + gy * 18, 766 + gx * 26 + 24, 128 + gy * 18 + 16 };
            FillRect(hdc, &crc, cell);
            DeleteObject(cell);
        }
    }

    // Card 4: NERVUS Sensor Status + Fusion Bridge (ETW + Sysmon)
    draw_card(hdc, 20, 306, 980, 175, g_german ? L"NERVUS Sensorstatus & Fusion Bridge (ETW + Sysmon)" : L"NERVUS Sensor Health & Fusion Bridge (ETW + Sysmon)", f_title);
    SelectObject(hdc, f_body);
    SetTextColor(hdc, RGB(140, 210, 255));
    const std::wstring fusion_hdr = L"ETW [" + widen(g_view.etw_health) + L"] ev=" + widen(g_view.etw_events) +
                                    L"   |   Sysmon [" + widen(g_view.sysmon_health) + L"] ev=" + widen(g_view.sysmon_events) +
                                    L"   |   Fusion poll=" + widen(g_view.fusion_polling) +
                                    L" sysmon=" + widen(g_view.fusion_sysmon) +
                                    L" drop=" + widen(g_view.fusion_dropped);
    TextOutW(hdc, 34, 332, fusion_hdr.c_str(), static_cast<int>(fusion_hdr.size()));
    for (std::size_t i = 0; i < g_view.sensors.size() && i < 6; ++i) {
        const auto& s = g_view.sensors[i];
        if (s.health == "ACTIVE") SetTextColor(hdc, RGB(63, 185, 80));
        else if (s.health == "DEGRADED") SetTextColor(hdc, RGB(210, 153, 34));
        else SetTextColor(hdc, RGB(248, 81, 73));
        const std::wstring line = widen(s.name) + L"  [" + widen(s.health) + L"]  ev=" +
                                  widen(s.events) + L"  — " + widen(s.note);
        TextOutW(hdc, 34, 354 + static_cast<int>(i) * 19, line.c_str(), static_cast<int>(line.size()));
    }

    // Card 5: Evidence Vault & Recent Events
    draw_card(hdc, 20, 498, 980, 145, g_german ? L"Evidence Vault & Aktuelle Bewertungen" : L"Evidence Vault & Recent Assessments", f_title);
    SelectObject(hdc, f_body);
    const bool int_ok = (g_view.integrity_status == "OK" || g_view.integrity_status.empty());
    SetTextColor(hdc, int_ok ? RGB(220, 228, 238) : RGB(248, 81, 73));
    const std::wstring ev_hdr = (g_german ? L"Vault: " : L"Vault: ") + widen(g_view.vault_records) +
                                L" | kgen=" + widen(g_view.key_generation) +
                                L" | status=" + widen(g_view.integrity_status.empty() ? "UNKNOWN" : g_view.integrity_status) +
                                L" | w_err=" + widen(g_view.write_errors.empty() ? "0" : g_view.write_errors) +
                                L" | cp_err=" + widen(g_view.checkpoint_errors.empty() ? "0" : g_view.checkpoint_errors) +
                                L" | Collector=" + widen(g_view.collector_online);
    TextOutW(hdc, 34, 526, ev_hdr.c_str(), static_cast<int>(ev_hdr.size()));

    const std::size_t start_idx = g_view.recent_summaries.size() > 4 ? g_view.recent_summaries.size() - 4 : 0;
    int row = 0;
    for (std::size_t i = start_idx; i < g_view.recent_summaries.size(); ++i, ++row) {
        const std::wstring s = widen(g_view.recent_summaries[i]);
        TextOutW(hdc, 34, 552 + row * 19, s.c_str(), static_cast<int>(std::min<std::size_t>(s.size(), 138)));
    }

    DeleteObject(f_head);
    DeleteObject(f_title);
    DeleteObject(f_body);
}

std::string send_control_command(const std::string& cmd, bool& ok_out) {
    ok_out = false;
    HANDLE pipe = CreateFileW(L"\\\\.\\pipe\\NaAisControl", GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) {
        const DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) {
            return "Administratorrechte fuer Aktionen erforderlich (na_ais_gui.exe als Admin starten).";
        }
        return "Steuer-Pipe nicht erreichbar (Win32=" + std::to_string(err) + ").";
    }
    const std::string wire = cmd + "\n";
    DWORD written = 0;
    if (!WriteFile(pipe, wire.data(), static_cast<DWORD>(wire.size()), &written, nullptr)) {
        CloseHandle(pipe);
        return "Senden fehlgeschlagen.";
    }
    std::array<char, 4096> buf{};
    DWORD read = 0;
    std::string reply = "Keine Antwort vom Dienst.";
    if (ReadFile(pipe, buf.data(), static_cast<DWORD>(buf.size() - 1), &read, nullptr) && read > 0) {
        reply.assign(buf.data(), read);
        while (!reply.empty() && (reply.back() == '\r' || reply.back() == '\n')) reply.pop_back();
        if (reply.rfind("OK|", 0) == 0) {
            ok_out = true;
            reply = reply.substr(3);
        } else if (reply.rfind("ERR|", 0) == 0) {
            reply = reply.substr(4);
        }
    }
    CloseHandle(pipe);
    return reply;
}

void populate_findings_list(HWND dlg) {
    HWND lb = GetDlgItem(dlg, kListFindingsId);
    if (!lb) return;
    SendMessageW(lb, LB_RESETCONTENT, 0, 0);
    g_dialog_items.clear();
    g_dialog_allowlist.clear();
    g_dialog_quarantine.clear();

    const std::wstring tab_al = L"Freigaben (" + std::to_wstring(g_view.allowlist.size()) + L")";
    const std::wstring tab_qu = L"Quarantäne (" + std::to_wstring(g_view.quarantine.size()) + L")";
    SetDlgItemTextW(dlg, kBtnTabAllowlistId, tab_al.c_str());
    SetDlgItemTextW(dlg, kBtnTabQuarantineId, tab_qu.c_str());

    ShowWindow(GetDlgItem(dlg, kBtnAllowId), g_active_tab == 0 ? SW_SHOW : SW_HIDE);
    ShowWindow(GetDlgItem(dlg, kBtnQuarantineId), g_active_tab == 0 ? SW_SHOW : SW_HIDE);
    ShowWindow(GetDlgItem(dlg, kBtnRemoveId), g_active_tab == 0 ? SW_SHOW : SW_HIDE);
    ShowWindow(GetDlgItem(dlg, kBtnRevokeId), g_active_tab == 1 ? SW_SHOW : SW_HIDE);
    ShowWindow(GetDlgItem(dlg, kBtnRestoreId), g_active_tab == 2 ? SW_SHOW : SW_HIDE);

    if (g_active_tab == 1) {
        for (const auto& ae : g_view.allowlist) {
            g_dialog_allowlist.push_back(ae);
            const std::string short_sha = ae.sha256.size() > 12 ? (ae.sha256.substr(0, 12) + "...") : ae.sha256;
            const std::string line = "[FREIGEGEBEN] " + ae.process + " | sha=" + short_sha + " | " + ae.path;
            const std::wstring wl = widen(line);
            SendMessageW(lb, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(wl.c_str()));
        }
        if (!g_dialog_allowlist.empty()) SendMessageW(lb, LB_SETCURSEL, 0, 0);
        return;
    }

    if (g_active_tab == 2) {
        for (const auto& qe : g_view.quarantine) {
            g_dialog_quarantine.push_back(qe);
            const std::string short_sha = qe.sha256.size() > 12 ? (qe.sha256.substr(0, 12) + "...") : qe.sha256;
            const std::string line = "[QUARANTÄNE] " + qe.id + " | sha=" + short_sha + " | " + qe.orig_path;
            const std::wstring wl = widen(line);
            SendMessageW(lb, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(wl.c_str()));
        }
        if (!g_dialog_quarantine.empty()) SendMessageW(lb, LB_SETCURSEL, 0, 0);
        return;
    }

    if (g_active_tab == 3) {
        const std::vector<std::string> plines = {
            "Policy Status  : " + g_view.policy_status_txt,
            "Policy Version : v" + g_view.policy_version + " (Anti-Rollback aktiv)",
            "ECDSA Key-ID   : " + g_view.policy_key_id,
            "Blocked Ports  : [" + g_view.policy_ports + "]",
            "Blocked IPs    : [" + g_view.policy_ips + "]",
            "Signierung     : Nur offline per Admin-DPAPI-Key (na_ais_service.exe --sign-policy-ecdsa)"
        };
        for (const auto& pl : plines) {
            const std::wstring wl = widen(pl);
            SendMessageW(lb, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(wl.c_str()));
        }
        return;
    }

    for (auto it = g_view.alerts.rbegin(); it != g_view.alerts.rend(); ++it) {
        if (it->process.empty()) continue;
        g_dialog_items.push_back(*it);
        const std::string short_sha = it->sha256.size() > 12 ? (it->sha256.substr(0, 12) + "...") : (it->sha256.empty() ? "-" : it->sha256);
        const std::string line = "[" + it->state + "] " + it->process + " (PID " + (it->pid.empty() ? "0" : it->pid) +
                                 ") | risk=" + (it->risk.empty() ? "0" : it->risk) +
                                 " | sha=" + short_sha + " | " + (it->path.empty() ? "(kein Pfad)" : it->path);
        const std::wstring wl = widen(line);
        SendMessageW(lb, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(wl.c_str()));
    }
    if (!g_dialog_items.empty()) {
        SendMessageW(lb, LB_SETCURSEL, 0, 0);
    }
}

LRESULT CALLBACK findings_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE:
            CreateWindowW(L"BUTTON", L"Funde", WS_VISIBLE | WS_CHILD,
                          16, 12, 110, 26,
                          hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBtnTabFindingsId)), nullptr, nullptr);
            CreateWindowW(L"BUTTON", L"Freigaben (0)", WS_VISIBLE | WS_CHILD,
                          134, 12, 140, 26,
                          hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBtnTabAllowlistId)), nullptr, nullptr);
            CreateWindowW(L"BUTTON", L"Quarantäne (0)", WS_VISIBLE | WS_CHILD,
                          282, 12, 140, 26,
                          hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBtnTabQuarantineId)), nullptr, nullptr);
            CreateWindowW(L"BUTTON", L"Policy (ECDSA)", WS_VISIBLE | WS_CHILD,
                          430, 12, 140, 26,
                          hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBtnTabPolicyId)), nullptr, nullptr);
            CreateWindowW(L"LISTBOX", nullptr,
                          WS_VISIBLE | WS_CHILD | WS_BORDER | WS_VSCROLL | WS_HSCROLL | LBS_NOTIFY,
                          16, 46, 788, 270,
                          hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kListFindingsId)), nullptr, nullptr);
            CreateWindowW(L"BUTTON", L"Freigeben (SHA-256 + Pfad)", WS_VISIBLE | WS_CHILD,
                          16, 330, 210, 32,
                          hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBtnAllowId)), nullptr, nullptr);
            CreateWindowW(L"BUTTON", L"Quarantäne", WS_VISIBLE | WS_CHILD,
                          240, 330, 140, 32,
                          hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBtnQuarantineId)), nullptr, nullptr);
            CreateWindowW(L"BUTTON", L"Quarantäne (Entfernen)", WS_VISIBLE | WS_CHILD,
                          394, 330, 175, 32,
                          hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBtnRemoveId)), nullptr, nullptr);
            CreateWindowW(L"BUTTON", L"Freigabe widerrufen", WS_CHILD,
                          16, 330, 180, 32,
                          hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBtnRevokeId)), nullptr, nullptr);
            CreateWindowW(L"BUTTON", L"Wiederherstellen", WS_CHILD,
                          16, 330, 180, 32,
                          hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBtnRestoreId)), nullptr, nullptr);
            CreateWindowW(L"BUTTON", L"Schließen", WS_VISIBLE | WS_CHILD,
                          684, 330, 120, 32,
                          hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBtnCloseFindingsId)), nullptr, nullptr);
            CreateWindowW(L"STATIC", L"Freigegebene Einträge erscheinen unter 'Freigaben' bis sie widerrufen werden.",
                          WS_VISIBLE | WS_CHILD,
                          16, 374, 788, 24,
                          hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kLblFindingStatusId)), nullptr, nullptr);
            populate_findings_list(hwnd);
            return 0;
        case WM_COMMAND: {
            const int id = LOWORD(wp);
            if (id == kBtnCloseFindingsId) {
                DestroyWindow(hwnd);
                return 0;
            }
            if (id == kBtnTabFindingsId || id == kBtnTabAllowlistId ||
                id == kBtnTabQuarantineId || id == kBtnTabPolicyId) {
                g_active_tab = (id == kBtnTabFindingsId) ? 0
                             : (id == kBtnTabAllowlistId) ? 1
                             : (id == kBtnTabQuarantineId) ? 2 : 3;
                load_live_state();
                populate_findings_list(hwnd);
                return 0;
            }
            if (id == kBtnRestoreId) {
                HWND lb = GetDlgItem(hwnd, kListFindingsId);
                const LRESULT sel = SendMessageW(lb, LB_GETCURSEL, 0, 0);
                if (sel == LB_ERR || static_cast<std::size_t>(sel) >= g_dialog_quarantine.size()) {
                    SetDlgItemTextW(hwnd, kLblFindingStatusId, L"Bitte zuerst einen Quarantäne-Eintrag auswählen.");
                    return 0;
                }
                const auto qe = g_dialog_quarantine[static_cast<std::size_t>(sel)];
                const std::string cmd = "RESTORE|0|0|" + qe.sha256 + "|" + qe.id + "|" + qe.orig_path;
                bool ok = false;
                const std::string reply = send_control_command(cmd, ok);
                const std::wstring status = (ok ? L"[OK] " : L"[FEHLER] ") + widen(reply);
                SetDlgItemTextW(hwnd, kLblFindingStatusId, status.c_str());
                if (ok) {
                    load_live_state();
                    populate_findings_list(hwnd);
                }
                return 0;
            }
            if (id == kBtnRevokeId) {
                HWND lb = GetDlgItem(hwnd, kListFindingsId);
                const LRESULT sel = SendMessageW(lb, LB_GETCURSEL, 0, 0);
                if (sel == LB_ERR || static_cast<std::size_t>(sel) >= g_dialog_allowlist.size()) {
                    SetDlgItemTextW(hwnd, kLblFindingStatusId, L"Bitte zuerst eine Freigabe auswählen.");
                    return 0;
                }
                const auto ae = g_dialog_allowlist[static_cast<std::size_t>(sel)];
                const std::string cmd = "REVOKE|0|0|" + ae.sha256 + "|" + ae.process + "|" + ae.path;
                bool ok = false;
                const std::string reply = send_control_command(cmd, ok);
                const std::wstring status = (ok ? L"[OK] " : L"[FEHLER] ") + widen(reply);
                SetDlgItemTextW(hwnd, kLblFindingStatusId, status.c_str());
                if (ok) {
                    const auto idx = static_cast<std::size_t>(sel);
                    g_view.allowlist.erase(std::remove_if(g_view.allowlist.begin(), g_view.allowlist.end(),
                        [&](const LiveView::AllowlistItem& x) {
                            return x.sha256 == ae.sha256 && x.path == ae.path;
                        }), g_view.allowlist.end());
                    (void)idx;
                    populate_findings_list(hwnd);
                }
                return 0;
            }
            if (id == kBtnAllowId || id == kBtnQuarantineId || id == kBtnRemoveId) {
                HWND lb = GetDlgItem(hwnd, kListFindingsId);
                const LRESULT sel = SendMessageW(lb, LB_GETCURSEL, 0, 0);
                if (sel == LB_ERR || static_cast<std::size_t>(sel) >= g_dialog_items.size()) {
                    SetDlgItemTextW(hwnd, kLblFindingStatusId, L"Bitte zuerst einen Eintrag auswählen.");
                    return 0;
                }
                const auto item = g_dialog_items[static_cast<std::size_t>(sel)];
                if (item.sha256.size() != 64 || item.path.empty()) {
                    SetDlgItemTextW(hwnd, kLblFindingStatusId,
                                    L"Eintrag hat keinen vollständigen SHA-256-Hash oder Pfad — Aktion verweigert.");
                    return 0;
                }
                const char* act = (id == kBtnAllowId) ? "ALLOW"
                                : (id == kBtnQuarantineId) ? "QUARANTINE"
                                : "REMOVE";
                if (id == kBtnRemoveId) {
                    const std::wstring q = L"Datei nach SHA-256- & Handle-Prüfung reversibel in die Quarantäne verschieben?\n\nProzess: " +
                                           widen(item.process) + L" (PID " + widen(item.pid) +
                                           L")\nPfad: " + widen(item.path) +
                                           L"\nSHA-256: " + widen(item.sha256);
                    if (MessageBoxW(hwnd, q.c_str(), L"NA-AIS — Kontrollierte Quarantäne bestätigen",
                                    MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) {
                        return 0;
                    }
                }
                const std::string cmd = std::string(act) + "|" +
                                        (item.pid.empty() ? "0" : item.pid) + "|" +
                                        (item.creation_time_ft.empty() ? "0" : item.creation_time_ft) + "|" +
                                        item.sha256 + "|" +
                                        item.process + "|" +
                                        item.path;
                bool ok = false;
                const std::string reply = send_control_command(cmd, ok);
                const std::wstring status = (ok ? L"[OK] " : L"[FEHLER] ") + widen(reply);
                SetDlgItemTextW(hwnd, kLblFindingStatusId, status.c_str());
                if (ok) {
                    if (id == kBtnAllowId) {
                        g_view.alerts.erase(std::remove_if(g_view.alerts.begin(), g_view.alerts.end(),
                            [&](const LiveView::AlertCandidate& x) {
                                return x.sha256 == item.sha256 && x.path == item.path;
                            }), g_view.alerts.end());
                        g_view.allowlist.push_back({ item.sha256, item.path, item.process, "User approved via NA-AIS UI" });
                    } else {
                        load_live_state();
                    }
                    populate_findings_list(hwnd);
                }
                return 0;
            }
            return 0;
        }
        case WM_DESTROY:
            g_findings_hwnd = nullptr;
            return 0;
        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

void open_findings_dialog(HWND parent) {
    if (g_findings_hwnd && IsWindow(g_findings_hwnd)) {
        SetForegroundWindow(g_findings_hwnd);
        populate_findings_list(g_findings_hwnd);
        return;
    }
    static bool registered = false;
    if (!registered) {
        WNDCLASSW wc{};
        wc.lpfnWndProc = findings_wnd_proc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.lpszClassName = L"NaAisFindingsWnd";
        wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        RegisterClassW(&wc);
        registered = true;
    }
    g_findings_hwnd = CreateWindowW(
        L"NaAisFindingsWnd",
        L"NA-AIS v1.9.0 — Funde, Freigaben, Quarantäne & Policy",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
        CW_USEDEFAULT, CW_USEDEFAULT, 836, 446,
        parent, nullptr, GetModuleHandleW(nullptr), nullptr);
    if (g_findings_hwnd) {
        ShowWindow(g_findings_hwnd, SW_SHOW);
        UpdateWindow(g_findings_hwnd);
    }
}

LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE:
            CreateWindowW(L"BUTTON", L"Funde verwalten…", WS_VISIBLE | WS_CHILD, 636, 18, 152, 28,
                          hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBtnFindingsId)), nullptr, nullptr);
            CreateWindowW(L"BUTTON", L"DE / EN", WS_VISIBLE | WS_CHILD, 800, 18, 90, 28,
                          hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBtnLangId)), nullptr, nullptr);
            CreateWindowW(L"BUTTON", L"Refresh", WS_VISIBLE | WS_CHILD, 902, 18, 90, 28,
                          hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBtnRefreshId)), nullptr, nullptr);
            SetTimer(hwnd, kRefreshTimerId, 1500, nullptr);
            load_live_state();
            add_tray_icon(hwnd);
            update_tray_tooltip();
            return 0;
        case kTrayMsg:
            if (lp == WM_LBUTTONUP || lp == WM_LBUTTONDBLCLK) {
                ShowWindow(hwnd, IsWindowVisible(hwnd) ? SW_HIDE : SW_RESTORE);
                if (IsWindowVisible(hwnd)) SetForegroundWindow(hwnd);
            } else if (lp == NIN_BALLOONUSERCLICK) {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            } else if (lp == WM_RBUTTONUP) {
                show_tray_menu(hwnd);
            }
            return 0;
        case WM_COMMAND:
            if (LOWORD(wp) == kBtnLangId) {
                g_german = !g_german;
                InvalidateRect(hwnd, nullptr, TRUE);
            } else if (LOWORD(wp) == kBtnRefreshId || LOWORD(wp) == kMenuRefreshId) {
                load_live_state();
                update_tray_tooltip();
                InvalidateRect(hwnd, nullptr, TRUE);
            } else if (LOWORD(wp) == kBtnFindingsId || LOWORD(wp) == kMenuFindingsId) {
                load_live_state();
                open_findings_dialog(hwnd);
            } else if (LOWORD(wp) == kMenuOpenId) {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            } else if (LOWORD(wp) == kMenuExitId) {
                g_really_exit = true;
                DestroyWindow(hwnd);
            }
            return 0;
        case WM_TIMER:
            if (wp == kRefreshTimerId) {
                load_live_state();
                update_tray_tooltip();
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        case WM_CLOSE:
            if (!g_really_exit) {
                ShowWindow(hwnd, SW_HIDE);
                return 0;
            }
            DestroyWindow(hwnd);
            return 0;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            paint_dashboard(hwnd, hdc);
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_DESTROY:
            remove_tray_icon();
            KillTimer(hwnd, kRefreshTimerId);
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR lpCmdLine, int nCmdShow) {
    WNDCLASSW wc{};
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = hInst;
    wc.lpszClassName = L"NaAisGui";
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(nullptr, IDI_SHIELD);
    RegisterClassW(&wc);

    g_hwnd = CreateWindowW(
        wc.lpszClassName,
        L"NA-AIS v1.9.0 — Neurobiologically Inspired Adaptive Artificial Immune System for Windows",
        WS_OVERLAPPEDWINDOW & ~WS_THICKFRAME & ~WS_MAXIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 1036, 705,
        nullptr, nullptr, hInst, nullptr);
    if (!g_hwnd) return 1;

    const bool start_minimized = (lpCmdLine && wcsstr(lpCmdLine, L"--minimized") != nullptr);
    ShowWindow(g_hwnd, start_minimized ? SW_HIDE : nCmdShow);
    UpdateWindow(g_hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
