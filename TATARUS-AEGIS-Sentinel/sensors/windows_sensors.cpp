#include "windows_sensors.hpp"
#include "sysmon_bridge.hpp"
#include "../core/sentinel_clock.hpp"
#include "../core/sentinel_crypto.hpp"
#include "../adapters/cerberus/cerberus_adapter.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <setupapi.h>
#include <devguid.h>
#include <softpub.h>
#include <wintrust.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <sstream>

namespace sentinel::sensors {

namespace {

std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    const int needed = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<std::size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

std::string format_ipv4(DWORD addr) {
    in_addr ia{};
    ia.S_un.S_addr = addr;
    char buf[INET_ADDRSTRLEN]{};
    inet_ntop(AF_INET, &ia, buf, sizeof(buf));
    return buf;
}

std::string format_ipv6(const UCHAR addr[16]) {
    in6_addr ia{};
    std::copy(addr, addr + 16, ia.u.Byte);
    char buf[INET6_ADDRSTRLEN]{};
    inet_ntop(AF_INET6, &ia, buf, sizeof(buf));
    return buf;
}

const char* tcp_state_name(DWORD s) noexcept {
    switch (s) {
        case MIB_TCP_STATE_CLOSED: return "CLOSED";
        case MIB_TCP_STATE_LISTEN: return "LISTEN";
        case MIB_TCP_STATE_SYN_SENT: return "SYN_SENT";
        case MIB_TCP_STATE_SYN_RCVD: return "SYN_RCVD";
        case MIB_TCP_STATE_ESTAB: return "ESTABLISHED";
        case MIB_TCP_STATE_FIN_WAIT1: return "FIN_WAIT1";
        case MIB_TCP_STATE_FIN_WAIT2: return "FIN_WAIT2";
        case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
        case MIB_TCP_STATE_CLOSING: return "CLOSING";
        case MIB_TCP_STATE_LAST_ACK: return "LAST_ACK";
        case MIB_TCP_STATE_TIME_WAIT: return "TIME_WAIT";
        case MIB_TCP_STATE_DELETE_TCB: return "DELETE_TCB";
        default: return "UNKNOWN";
    }
}

bool verify_authenticode_cached(const std::wstring&,
                                std::unordered_map<std::string, bool>& cache,
                                const std::string& path_utf8) {
    const auto it = cache.find(path_utf8);
    if (it != cache.end()) return it->second;

    bool is_signed = false, sig_valid = false, trusted = false;
    (void)ProcessIdentityResolver::verify_image_trust_offline(path_utf8, is_signed, sig_valid, trusted);
    if (cache.size() < 2048) {
        cache[path_utf8] = trusted;
    }
    return trusted;
}

std::string query_process_user(HANDLE proc, bool& elevated) {
    elevated = false;
    HANDLE token = nullptr;
    if (!OpenProcessToken(proc, TOKEN_QUERY, &token)) {
        return {};
    }
    TOKEN_ELEVATION elev{};
    DWORD ret = 0;
    if (GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &ret)) {
        elevated = (elev.TokenIsElevated != 0);
    }
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    std::string user_name;
    if (size > 0 && size < 4096) {
        std::vector<std::uint8_t> buf(size);
        if (GetTokenInformation(token, TokenUser, buf.data(), size, &size)) {
            const auto* tu = reinterpret_cast<const TOKEN_USER*>(buf.data());
            wchar_t name[128]{};
            wchar_t dom[128]{};
            DWORD nlen = 128;
            DWORD dlen = 128;
            SID_NAME_USE use{};
            if (LookupAccountSidW(nullptr, tu->User.Sid, name, &nlen, dom, &dlen, &use)) {
                user_name = wide_to_utf8(std::wstring(dom) + L"\\" + std::wstring(name));
            }
        }
    }
    CloseHandle(token);
    return user_name;
}

} // namespace

WindowsSensorSuite::WindowsSensorSuite() {
    for (std::size_t i = 0; i < static_cast<std::size_t>(SensorId::Count); ++i) {
        statuses_[i].sensor = static_cast<SensorId>(i);
        statuses_[i].health = SensorHealth::Inactive;
    }
}

void WindowsSensorSuite::set_self_integrity_targets(const std::filesystem::path& exe_path,
                                                    const std::filesystem::path& config_path) {
    self_exe_path_ = exe_path;
    self_cfg_path_ = config_path;
    Sha256Digest d{};
    if (!exe_path.empty() && crypto::sha256_file(exe_path, d)) {
        baseline_exe_hash_ = crypto::to_hex(d);
    }
    if (!config_path.empty() && crypto::sha256_file(config_path, d)) {
        baseline_cfg_hash_ = crypto::to_hex(d);
    }
}

bool WindowsSensorSuite::is_critical_windows_process(std::string_view name) noexcept {
    const std::string lower = to_lower(std::string(name));
    static constexpr const char* kCritical[] = {
        "system", "smss.exe", "csrss.exe", "wininit.exe", "services.exe",
        "lsass.exe", "lsm.exe", "winlogon.exe", "svchost.exe", "explorer.exe",
        "dwm.exe", "msmpeng.exe", "securityhealthservice.exe", "sentinel_service.exe"
    };
    for (const char* crit : kCritical) {
        if (lower == crit) return true;
    }
    return false;
}

SensorSnapshot WindowsSensorSuite::collect() {
    SensorSnapshot snap;
    snap.timestamp_unix_ms = clock::now_unix_ms();
    snap.monotonic_ns = clock::now_monotonic_ns();

    collect_processes(snap);
    collect_memory_integrity(snap);
    collect_network(snap);
    collect_devices(snap);
    collect_remote_admin(snap);
    collect_persistence(snap);
    collect_tamper(snap);

    snap.statuses = statuses_;
    initialized_ = true;
    return snap;
}

void WindowsSensorSuite::collect_processes(SensorSnapshot& snap) {
    auto& st = statuses_[static_cast<std::size_t>(SensorId::Process)];
    HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (h == INVALID_HANDLE_VALUE) {
        st.health = SensorHealth::Error;
        ++st.errors;
        st.mode_note = "CreateToolhelp32Snapshot failed";
        return;
    }

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    std::unordered_map<std::uint32_t, ProcessRecord> current;

    if (Process32FirstW(h, &pe)) {
        do {
            ProcessRecord rec;
            rec.pid = pe.th32ProcessID;
            rec.parent_pid = pe.th32ParentProcessID;
            rec.name = wide_to_utf8(pe.szExeFile);
            rec.critical_system = is_critical_windows_process(rec.name);
            rec.first_seen_ms = snap.timestamp_unix_ms;
            rec.last_seen_ms = snap.timestamp_unix_ms;

            const auto prev = known_procs_.find(rec.pid);
            if (prev != known_procs_.end()) {
                rec = prev->second;
                rec.last_seen_ms = snap.timestamp_unix_ms;
            } else {
                HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, rec.pid);
                if (proc) {
                    FILETIME ft_c{}, ft_e{}, ft_k{}, ft_u{};
                    if (GetProcessTimes(proc, &ft_c, &ft_e, &ft_k, &ft_u)) {
                        rec.creation_time_ft =
                            (static_cast<std::uint64_t>(ft_c.dwHighDateTime) << 32U) |
                            static_cast<std::uint64_t>(ft_c.dwLowDateTime);
                    }
                    DWORD sid = 0;
                    if (ProcessIdToSessionId(rec.pid, &sid)) {
                        rec.session_id = sid;
                    }
                    wchar_t img[MAX_PATH * 2]{};
                    DWORD len = static_cast<DWORD>(std::size(img));
                    if (QueryFullProcessImageNameW(proc, 0, img, &len)) {
                        const std::wstring wpath(img, len);
                        rec.path = wide_to_utf8(wpath);
                        const auto hit = file_hash_cache_.find(rec.path);
                        if (hit != file_hash_cache_.end()) {
                            rec.sha256_hex = hit->second;
                        } else if (file_hash_cache_.size() < 512) {
                            Sha256Digest d{};
                            if (crypto::sha256_file(std::filesystem::path(wpath), d)) {
                                rec.sha256_hex = crypto::to_hex(d);
                                file_hash_cache_[rec.path] = rec.sha256_hex;
                            }
                        }
                        rec.signed_trusted = verify_authenticode_cached(wpath, file_sig_cache_, rec.path);
                    }
                    rec.user = query_process_user(proc, rec.elevated);
                    CloseHandle(proc);
                }

                // Always populate TrustStatus even on the initial snapshot (initialized_ == false),
                // so pre-existing processes NEVER stay stuck at trust=UNKNOWN in polling sensors!
                rec.is_signed = rec.signed_trusted;
                rec.signature_valid = rec.signed_trusted;
                rec.trusted_publisher = rec.signed_trusted;
                {
                    const std::string low_name = to_lower(rec.name);
                    const bool is_remote_tool =
                        (low_name == "mstsc.exe" || low_name == "teamviewer.exe" ||
                         low_name == "anydesk.exe" || low_name == "rustdesk.exe" ||
                         low_name == "vncserver.exe");
                    rec.authorized_by_policy = rec.critical_system || (is_remote_tool && maintenance_window_);
                    rec.behavior_validated = false;
                    rec.revoked = false;
                    if (rec.authorized_by_policy) {
                        rec.trust_status = TrustStatus::AuthorizedContext;
                    } else if (rec.trusted_publisher) {
                        rec.trust_status = TrustStatus::TrustedPublisher;
                    } else if (rec.signature_valid) {
                        rec.trust_status = TrustStatus::SignatureValid;
                    } else if (rec.is_signed) {
                        rec.trust_status = TrustStatus::Signed;
                    } else {
                        rec.trust_status = TrustStatus::Unknown;
                    }
                }

                if (initialized_) {
                    SensoryEvent ev;
                    ev.sequence = next_seq_++;
                    ev.timestamp_unix_ms = snap.timestamp_unix_ms;
                    ev.monotonic_ns = snap.monotonic_ns;
                    ev.sensor = SensorId::Process;
                    ev.quality = rec.path.empty() ? SensorHealth::Degraded : SensorHealth::Active;
                    ev.pid = rec.pid;
                    ev.parent_pid = rec.parent_pid;
                    ev.creation_time_ft = rec.creation_time_ft;
                    ev.session_id = rec.session_id;
                    ev.process_name = rec.name;
                    ev.image_path = rec.path;
                    ev.user_context = rec.user;
                    ev.sha256_hex = rec.sha256_hex;
                    ev.elevated = rec.elevated;
                    ev.is_signed = rec.is_signed;
                    ev.signature_valid = rec.signature_valid;
                    ev.trusted_publisher = rec.trusted_publisher;
                    ev.authorized_by_policy = rec.authorized_by_policy;
                    ev.behavior_validated = rec.behavior_validated;
                    ev.revoked = rec.revoked;
                    ev.trust_status = rec.trust_status;
                    ev.signed_trusted = rec.signed_trusted;
                    ev.authorized_context = ev.authorized_by_policy && !ev.revoked;
                    ev.source_api = "Toolhelp32+GetProcessTimes+WinVerifyTrust";
                    ev.detail = "Process started: " + rec.name;
                    const double unsigned_f = rec.signed_trusted ? 0.05 : 0.40;
                    const double elev_f = rec.elevated ? 0.20 : 0.0;
                    ev.severity_hint = std::clamp(unsigned_f + elev_f, 0.0, 1.0);
                    ev.features[0] = ev.severity_hint;
                    if (!rec.path.empty() && to_lower(rec.path).find("\\temp\\") != std::string::npos) {
                        ev.features[0] = std::min(1.0, ev.features[0] + 0.30);
                        ev.severity_hint = std::min(1.0, ev.severity_hint + 0.30);
                        ev.detail += " (from Temp path)";
                    }
                    snap.new_events.push_back(std::move(ev));
                    ++st.events_collected;
                }
            }

            current[rec.pid] = rec;
            snap.processes.push_back(std::move(rec));
        } while (Process32NextW(h, &pe));
    }
    CloseHandle(h);

    known_procs_.swap(current);
    st.health = SensorHealth::Active;
    st.last_update_ms = snap.timestamp_unix_ms;
    st.mode_note = "User-Mode Toolhelp32 + CNG SHA-256 + WinVerifyTrust";
}

RwxDeltaResult WindowsSensorSuite::classify_rwx_delta(
    const std::unordered_map<std::uint64_t, RwxRegionInfo>& prev,
    const std::unordered_map<std::uint64_t, RwxRegionInfo>& curr,
    bool recent_external_access) noexcept {
    RwxDeltaResult res;
    res.total_rwx = static_cast<std::uint32_t>(curr.size());
    for (const auto& [base, info] : curr) {
        const auto it = prev.find(base);
        if (it == prev.end()) {
            ++res.new_regions;
        } else if (it->second.protect != info.protect) {
            ++res.prot_changed;
        } else if (it->second.region_size != info.region_size) {
            ++res.new_regions;
        } else {
            ++res.unchanged;
        }
    }
    res.cross_process_impact = recent_external_access && res.is_state_transition();
    return res;
}

void WindowsSensorSuite::record_external_mem_access(std::uint32_t target_pid,
                                                    std::uint64_t ts_ms,
                                                    std::uint32_t source_pid,
                                                    std::string source_proc,
                                                    std::uint64_t target_creation_time_ft) noexcept {
    if (target_pid == 0) return;
    try {
        std::lock_guard<std::mutex> lock(ext_access_mu_);
        if (recent_external_access_.size() > 2048) {
            recent_external_access_.clear();
        }
        auto& prev = recent_external_access_[target_pid];
        if (ts_ms >= prev.timestamp_ms) {
            prev.timestamp_ms = ts_ms;
            prev.source_pid = source_pid;
            prev.source_proc = std::move(source_proc);
            prev.target_creation_time_ft = target_creation_time_ft;
        }
    } catch (...) {}
}

bool WindowsSensorSuite::query_recent_external_mem_access(std::uint32_t target_pid,
                                                          std::uint64_t target_creation_time_ft,
                                                          std::uint64_t now_ms,
                                                          ExternalAccessRecord& out,
                                                          std::uint64_t window_ms) const noexcept {
    out = ExternalAccessRecord{};
    if (target_pid == 0) return false;
    try {
        std::lock_guard<std::mutex> lock(ext_access_mu_);
        const auto it = recent_external_access_.find(target_pid);
        if (it == recent_external_access_.end()) return false;
        const auto& rec = it->second;
        if (now_ms < rec.timestamp_ms || (now_ms - rec.timestamp_ms) > window_ms) return false;
        // Reject PID reuse when both creation times are known and differ.
        if (rec.target_creation_time_ft != 0 && target_creation_time_ft != 0 &&
            rec.target_creation_time_ft != target_creation_time_ft) {
            return false;
        }
        out = rec;
        return true;
    } catch (...) {
        return false;
    }
}

bool WindowsSensorSuite::has_recent_external_mem_access(std::uint32_t target_pid,
                                                        std::uint64_t now_ms,
                                                        std::uint64_t window_ms,
                                                        std::uint64_t target_creation_time_ft) const noexcept {
    ExternalAccessRecord rec;
    return query_recent_external_mem_access(target_pid, target_creation_time_ft, now_ms, rec, window_ms);
}

void WindowsSensorSuite::collect_memory_integrity(SensorSnapshot& snap) {
    auto& st = statuses_[static_cast<std::size_t>(SensorId::MemoryIntegrity)];
    // Prune exited PIDs cleanly when bounded cache grows large, preserving live zero-baselines.
    if (rwx_baselined_.size() > 1024) {
        std::unordered_set<std::string> alive_keys;
        alive_keys.reserve(snap.processes.size());
        for (const auto& p : snap.processes) {
            alive_keys.insert(std::to_string(p.pid) + ":" + std::to_string(p.creation_time_ft));
        }
        for (auto it = rwx_baselined_.begin(); it != rwx_baselined_.end(); ) {
            if (alive_keys.find(*it) == alive_keys.end()) {
                rwx_snapshots_.erase(*it);
                it = rwx_baselined_.erase(it);
            } else {
                ++it;
            }
        }
    }
    // Fair round-robin scan across all eligible processes (avoids starving later PIDs)
    std::uint32_t scanned = 0;
    std::uint32_t denied = 0;
    const std::size_t total_procs = snap.processes.size();
    if (total_procs > 0) {
        if (mem_cursor_ >= total_procs) mem_cursor_ = 0;
        const std::size_t max_check = std::min<std::size_t>(total_procs, 24);
        for (std::size_t step = 0; step < max_check && scanned < 16; ++step) {
            const auto& proc = snap.processes[(mem_cursor_ + step) % total_procs];
            if (proc.pid == 0 || proc.pid == 4) continue;
            if (proc.pid != GetCurrentProcessId() && proc.critical_system) continue;

        HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, proc.pid);
        if (!h) {
            ++denied;
            continue;
        }
        ++scanned;

        MEMORY_BASIC_INFORMATION mbi{};
        std::uint8_t* addr = nullptr;
        std::unordered_map<std::uint64_t, RwxRegionInfo> curr_regions;
        std::size_t regions_checked = 0;
        while (VirtualQueryEx(h, addr, &mbi, sizeof(mbi)) == sizeof(mbi) && regions_checked < 256) {
            ++regions_checked;
            if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
                (mbi.Protect == PAGE_EXECUTE_READWRITE || mbi.Protect == PAGE_EXECUTE_WRITECOPY)) {
                RwxRegionInfo ri;
                ri.base_addr = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(mbi.BaseAddress));
                ri.region_size = static_cast<std::uint64_t>(mbi.RegionSize);
                ri.protect = static_cast<std::uint32_t>(mbi.Protect);
                curr_regions[ri.base_addr] = ri;
            }
            const auto next = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
            if (next <= reinterpret_cast<std::uintptr_t>(addr)) break;
            addr = reinterpret_cast<std::uint8_t*>(next);
        }

        const std::string pkey = std::to_string(proc.pid) + ":" + std::to_string(proc.creation_time_ft);
        auto& prev_regions = rwx_snapshots_[pkey];
        const bool had_baseline = (rwx_baselined_.find(pkey) != rwx_baselined_.end());
        ExternalAccessRecord ext_rec;
        const bool ext_access = query_recent_external_mem_access(
            proc.pid, proc.creation_time_ft, snap.timestamp_unix_ms, ext_rec);
        const RwxDeltaResult delta = classify_rwx_delta(prev_regions, curr_regions, ext_access);

        // Compute lightweight FNV-1a 4KB fingerprint ONLY for newly appeared or protection-changed regions
        std::uint64_t sample_hash_for_log = 0;
        if (delta.is_state_transition()) {
            for (auto& [base, info] : curr_regions) {
                const auto pit = prev_regions.find(base);
                const bool needs_hash = (pit == prev_regions.end()) ||
                                        (pit->second.protect != info.protect) ||
                                        (pit->second.region_size != info.region_size);
                if (needs_hash) {
                    std::uint8_t buf[4096]{};
                    SIZE_T read_bytes = 0;
                    const SIZE_T to_read = static_cast<SIZE_T>(std::min<std::uint64_t>(info.region_size, sizeof(buf)));
                    if (to_read > 0 && ReadProcessMemory(h, reinterpret_cast<LPCVOID>(static_cast<std::uintptr_t>(base)),
                                                         buf, to_read, &read_bytes) && read_bytes > 0) {
                        std::uint64_t fnv = 14695981039346656037ULL;
                        for (SIZE_T i = 0; i < read_bytes; ++i) {
                            fnv ^= buf[i];
                            fnv *= 1099511628211ULL;
                        }
                        info.sample_hash = fnv;
                        sample_hash_for_log = fnv;
                    }
                } else {
                    info.sample_hash = pit->second.sample_hash;
                }
            }
        }
        CloseHandle(h);
        // Always retain zero-baseline so a process scanned with 0 RWX regions transitions
        // accurately to new_regions=1 when its first RWX region later appears.
        rwx_baselined_.insert(pkey);
        prev_regions = std::move(curr_regions);

        if (delta.total_rwx > 0 && initialized_) {
            SensoryEvent ev;
            ev.sequence = next_seq_++;
            ev.timestamp_unix_ms = snap.timestamp_unix_ms;
            ev.monotonic_ns = snap.monotonic_ns;
            ev.sensor = SensorId::MemoryIntegrity;
            ev.quality = SensorHealth::Active;
            ev.pid = proc.pid;
            ev.creation_time_ft = proc.creation_time_ft;
            ev.session_id = proc.session_id;
            ev.process_name = proc.name;
            ev.image_path = proc.path;
            ev.sha256_hex = proc.sha256_hex;
            ev.trust_status = proc.trust_status;
            ev.signed_trusted = proc.signed_trusted;
            ev.is_signed = proc.is_signed;
            ev.signature_valid = proc.signature_valid;
            ev.trusted_publisher = proc.trusted_publisher;
            ev.authorized_by_policy = proc.authorized_by_policy;
            ev.revoked = proc.revoked;
            ev.source_api = "VirtualQueryEx+DeltaTracker (User-Mode RoundRobin)";

            if (delta.cross_process_impact && had_baseline) {
                // Correlated live external EID 8/10 write/thread handle + new/changed RWX region,
                // bound to target PID+creation_time_ft and preserving directed source attribution.
                ev.is_impact_evidence = true;
                ev.target_pid = proc.pid;
                const std::string src_label = (ext_rec.source_pid != 0)
                    ? (std::to_string(ext_rec.source_pid) + ":" + (ext_rec.source_proc.empty() ? "unknown" : ext_rec.source_proc))
                    : "external";
                ev.causal_edge = "rwx_impact:" + src_label + "->" + std::to_string(proc.pid) + ":" + proc.name;
                ev.detail = "Cross-process RWX impact correlated: src=" + src_label +
                            " dst=" + std::to_string(proc.pid) + ":" + proc.name +
                            " prot_changed=" + std::to_string(delta.prot_changed) +
                            " new=" + std::to_string(delta.new_regions) +
                            " total=" + std::to_string(delta.total_rwx) +
                            (sample_hash_for_log ? (" fp=" + std::to_string(sample_hash_for_log)) : "");
                ev.severity_hint = std::min(0.95, 0.72 + 0.08 * static_cast<double>(delta.new_regions + delta.prot_changed));
                ev.is_discrete_impulse = true;
            } else if (delta.prot_changed > 0) {
                ev.detail = "Private RWX protection changed: changed=" + std::to_string(delta.prot_changed) +
                            " new=" + std::to_string(delta.new_regions) +
                            " total=" + std::to_string(delta.total_rwx) +
                            (sample_hash_for_log ? (" fp=" + std::to_string(sample_hash_for_log)) : "");
                ev.severity_hint = std::min(0.90, 0.45 + 0.12 * static_cast<double>(delta.prot_changed));
                ev.is_discrete_impulse = true;
            } else if (delta.new_regions > 0 && had_baseline) {
                ev.detail = "New private RWX memory region(s): new=" + std::to_string(delta.new_regions) +
                            " total=" + std::to_string(delta.total_rwx) +
                            (sample_hash_for_log ? (" fp=" + std::to_string(sample_hash_for_log)) : "");
                ev.severity_hint = std::min(0.85, 0.35 + 0.12 * static_cast<double>(delta.new_regions));
                ev.is_discrete_impulse = true;
            } else {
                // Metadata (BaseAddress/RegionSize/Protect) unchanged since previous scan;
                // non-cryptographic FNV-1a fingerprint is computed only on transitions.
                ev.detail = "Private RWX metadata unchanged: " + std::to_string(delta.total_rwx);
                ev.severity_hint = std::min(0.12, 0.03 + 0.015 * static_cast<double>(delta.total_rwx));
                ev.is_discrete_impulse = false;
            }
            ev.features[1] = ev.severity_hint;
            snap.new_events.push_back(std::move(ev));
            ++st.events_collected;
        }
    }
    mem_cursor_ = (mem_cursor_ + 24) % total_procs;
    }

    st.health = (scanned > 0) ? SensorHealth::Active : SensorHealth::Degraded;
    st.last_update_ms = snap.timestamp_unix_ms;
    st.mode_note = "User-Mode VirtualQueryEx+DeltaTracker (" + std::to_string(scanned) + " scanned, " +
                   std::to_string(denied) + " access-denied)";
}

void WindowsSensorSuite::collect_network(SensorSnapshot& snap) {
    auto& st = statuses_[static_cast<std::size_t>(SensorId::Network)];
    std::unordered_map<std::uint32_t, std::string> pid_names;
    std::unordered_map<std::uint32_t, const ProcessRecord*> pid_meta;
    for (const auto& p : snap.processes) {
        pid_names[p.pid] = p.name;
        pid_meta[p.pid] = &p;
    }

    std::size_t added = 0;

    // TCP IPv4
    ULONG size = 0;
    if (GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == ERROR_INSUFFICIENT_BUFFER) {
        std::vector<std::uint8_t> buf(size);
        if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
            const auto* tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                const auto& r = tbl->table[i];
                NetworkRecord nr;
                nr.protocol = "TCP";
                nr.ip_version = "IPv4";
                nr.local_addr = format_ipv4(r.dwLocalAddr);
                nr.local_port = ntohs(static_cast<u_short>(r.dwLocalPort));
                nr.remote_addr = format_ipv4(r.dwRemoteAddr);
                nr.remote_port = ntohs(static_cast<u_short>(r.dwRemotePort));
                nr.state = tcp_state_name(r.dwState);
                nr.pid = r.dwOwningPid;
                nr.process_name = pid_names[nr.pid];
                const std::string key = nr.protocol + "|" + nr.ip_version + "|" + nr.remote_addr + ":" +
                                        std::to_string(nr.remote_port) + "|" + std::to_string(nr.pid);
                nr.seen_count = ++conn_counts_[key];
                snap.connections.push_back(nr);
                const bool policy_hit = (blocked_ports_.count(nr.remote_port) > 0 ||
                                         blocked_ips_.count(nr.remote_addr) > 0);
                if (nr.state == "ESTABLISHED" && (policy_hit || initialized_) &&
                    known_conn_keys_.insert(key).second) {
                    const auto ph = adapters::CerberusAdapter::classify_port(nr.remote_port, nr.protocol);
                    SensoryEvent ev;
                    ev.sequence = next_seq_++;
                    ev.timestamp_unix_ms = snap.timestamp_unix_ms;
                    ev.monotonic_ns = snap.monotonic_ns;
                    ev.sensor = SensorId::Network;
                    ev.quality = SensorHealth::Active;
                    ev.pid = nr.pid;
                    ev.process_name = nr.process_name;
                    if (const auto mit = pid_meta.find(nr.pid); mit != pid_meta.end() && mit->second) {
                        ev.image_path = mit->second->path;
                        ev.creation_time_ft = mit->second->creation_time_ft;
                        ev.session_id = mit->second->session_id;
                        ev.trust_status = mit->second->trust_status;
                        ev.signed_trusted = mit->second->signed_trusted;
                        ev.is_signed = mit->second->is_signed;
                        ev.signature_valid = mit->second->signature_valid;
                        ev.trusted_publisher = mit->second->trusted_publisher;
                        ev.authorized_by_policy = mit->second->authorized_by_policy;
                        ev.revoked = mit->second->revoked;
                    }
                    ev.target = nr.remote_addr + ":" + std::to_string(nr.remote_port);
                    ev.net_endpoint.valid = true;
                    ev.net_endpoint.protocol = "TCP";
                    ev.net_endpoint.ip_version = "IPv4";
                    ev.net_endpoint.remote_ip = nr.remote_addr;
                    ev.net_endpoint.remote_port = nr.remote_port;
                    if (policy_hit) {
                        ev.hard_rule_match = true;
                        ev.hard_rule_id = "NET_POLICY_BLOCKED_ENDPOINT";
                        ev.severity_hint = 1.0;
                    } else if (ev.signed_trusted && !ev.revoked &&
                               (nr.remote_port == 443 || nr.remote_port == 80 || nr.remote_port == 53)) {
                        ev.severity_hint = std::min(ph.score, 0.03);
                        ev.is_discrete_impulse = false;
                    } else {
                        ev.severity_hint = ph.score;
                    }
                    ev.source_api = "GetExtendedTcpTable(IPv4)";
                    ev.detail = "TCP4 " + ph.protocol_hint + " -> " + ev.target;
                    ev.features[2] = ev.severity_hint;
                    if (ph.high_risk_remote_admin) ev.features[4] = ph.score;
                    snap.new_events.push_back(std::move(ev));
                    ++st.events_collected;
                    ++added;
                }
            }
        }
    }

    // TCP IPv6
    size = 0;
    if (GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) == ERROR_INSUFFICIENT_BUFFER) {
        std::vector<std::uint8_t> buf(size);
        if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
            const auto* tbl = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                const auto& r = tbl->table[i];
                NetworkRecord nr;
                nr.protocol = "TCP";
                nr.ip_version = "IPv6";
                nr.local_addr = format_ipv6(r.ucLocalAddr);
                nr.local_port = ntohs(static_cast<u_short>(r.dwLocalPort));
                nr.remote_addr = format_ipv6(r.ucRemoteAddr);
                nr.remote_port = ntohs(static_cast<u_short>(r.dwRemotePort));
                nr.state = tcp_state_name(r.dwState);
                nr.pid = r.dwOwningPid;
                nr.process_name = pid_names[nr.pid];
                const std::string key = nr.protocol + "|" + nr.ip_version + "|" + nr.remote_addr + ":" +
                                        std::to_string(nr.remote_port) + "|" + std::to_string(nr.pid);
                nr.seen_count = ++conn_counts_[key];
                snap.connections.push_back(nr);
                const bool policy_hit = (blocked_ports_.count(nr.remote_port) > 0 ||
                                         blocked_ips_.count(nr.remote_addr) > 0);
                if (nr.state == "ESTABLISHED" && (policy_hit || initialized_) &&
                    known_conn_keys_.insert(key).second) {
                    const auto ph = adapters::CerberusAdapter::classify_port(nr.remote_port, nr.protocol);
                    SensoryEvent ev;
                    ev.sequence = next_seq_++;
                    ev.timestamp_unix_ms = snap.timestamp_unix_ms;
                    ev.monotonic_ns = snap.monotonic_ns;
                    ev.sensor = SensorId::Network;
                    ev.quality = SensorHealth::Active;
                    ev.pid = nr.pid;
                    ev.process_name = nr.process_name;
                    if (const auto mit = pid_meta.find(nr.pid); mit != pid_meta.end() && mit->second) {
                        ev.image_path = mit->second->path;
                        ev.creation_time_ft = mit->second->creation_time_ft;
                        ev.session_id = mit->second->session_id;
                        ev.trust_status = mit->second->trust_status;
                        ev.signed_trusted = mit->second->signed_trusted;
                        ev.is_signed = mit->second->is_signed;
                        ev.signature_valid = mit->second->signature_valid;
                        ev.trusted_publisher = mit->second->trusted_publisher;
                        ev.authorized_by_policy = mit->second->authorized_by_policy;
                        ev.revoked = mit->second->revoked;
                    }
                    ev.target = nr.remote_addr + ":" + std::to_string(nr.remote_port);
                    ev.net_endpoint.valid = true;
                    ev.net_endpoint.protocol = "TCP";
                    ev.net_endpoint.ip_version = "IPv6";
                    ev.net_endpoint.remote_ip = nr.remote_addr;
                    ev.net_endpoint.remote_port = nr.remote_port;
                    if (policy_hit) {
                        ev.hard_rule_match = true;
                        ev.hard_rule_id = "NET_POLICY_BLOCKED_ENDPOINT";
                        ev.severity_hint = 1.0;
                    } else if (ev.signed_trusted && !ev.revoked &&
                               (nr.remote_port == 443 || nr.remote_port == 80 || nr.remote_port == 53)) {
                        ev.severity_hint = std::min(ph.score, 0.03);
                        ev.is_discrete_impulse = false;
                    } else {
                        ev.severity_hint = ph.score;
                    }
                    ev.source_api = "GetExtendedTcpTable(IPv6)";
                    ev.detail = "TCP6 " + ph.protocol_hint + " -> " + ev.target;
                    ev.features[2] = ev.severity_hint;
                    if (ph.high_risk_remote_admin) ev.features[4] = ph.score;
                    snap.new_events.push_back(std::move(ev));
                    ++st.events_collected;
                    ++added;
                }
            }
        }
    }

    // UDP IPv4
    size = 0;
    if (GetExtendedUdpTable(nullptr, &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == ERROR_INSUFFICIENT_BUFFER) {
        std::vector<std::uint8_t> buf(size);
        if (GetExtendedUdpTable(buf.data(), &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
            const auto* tbl = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < tbl->dwNumEntries && i < 256; ++i) {
                const auto& r = tbl->table[i];
                NetworkRecord nr;
                nr.protocol = "UDP";
                nr.ip_version = "IPv4";
                nr.local_addr = format_ipv4(r.dwLocalAddr);
                nr.local_port = ntohs(static_cast<u_short>(r.dwLocalPort));
                nr.state = "BOUND";
                nr.pid = r.dwOwningPid;
                nr.process_name = pid_names[nr.pid];
                snap.connections.push_back(std::move(nr));
            }
        }
    }

    // UDP IPv6
    size = 0;
    if (GetExtendedUdpTable(nullptr, &size, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0) == ERROR_INSUFFICIENT_BUFFER) {
        std::vector<std::uint8_t> buf(size);
        if (GetExtendedUdpTable(buf.data(), &size, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
            const auto* tbl = reinterpret_cast<const MIB_UDP6TABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < tbl->dwNumEntries && i < 256; ++i) {
                const auto& r = tbl->table[i];
                NetworkRecord nr;
                nr.protocol = "UDP";
                nr.ip_version = "IPv6";
                nr.local_addr = format_ipv6(r.ucLocalAddr);
                nr.local_port = ntohs(static_cast<u_short>(r.dwLocalPort));
                nr.state = "BOUND";
                nr.pid = r.dwOwningPid;
                nr.process_name = pid_names[nr.pid];
                snap.connections.push_back(std::move(nr));
            }
        }
    }

    (void)added;
    st.health = SensorHealth::Active;
    st.last_update_ms = snap.timestamp_unix_ms;
    st.mode_note = "IP Helper API (TCP+UDP IPv4+IPv6 with PID mapping)";
}

void WindowsSensorSuite::collect_devices(SensorSnapshot& snap) {
    auto& st = statuses_[static_cast<std::size_t>(SensorId::Device)];
    struct ClassSpec { const GUID* guid; const char* cat; };
    const ClassSpec specs[] = {
        { &GUID_DEVCLASS_USB, "USB" },
        { &GUID_DEVCLASS_HIDCLASS, "HID" },
        { &GUID_DEVCLASS_DISKDRIVE, "Storage" },
        { &GUID_DEVCLASS_NET, "NetAdapter" }
    };

    for (const auto& sp : specs) {
        HDEVINFO devs = SetupDiGetClassDevsW(sp.guid, nullptr, nullptr, DIGCF_PRESENT);
        if (devs == INVALID_HANDLE_VALUE) continue;
        SP_DEVINFO_DATA data{};
        data.cbSize = sizeof(data);
        for (DWORD idx = 0; SetupDiEnumDeviceInfo(devs, idx, &data); ++idx) {
            wchar_t id_buf[512]{};
            wchar_t desc_buf[512]{};
            SetupDiGetDeviceInstanceIdW(devs, &data, id_buf, static_cast<DWORD>(std::size(id_buf)), nullptr);
            SetupDiGetDeviceRegistryPropertyW(devs, &data, SPDRP_DEVICEDESC, nullptr,
                reinterpret_cast<PBYTE>(desc_buf), sizeof(desc_buf), nullptr);

            DeviceRecord dr;
            dr.category = sp.cat;
            dr.instance_id = wide_to_utf8(id_buf);
            dr.description = wide_to_utf8(desc_buf);
            dr.present = true;
            dr.authorized = true; // Baseline devices at startup are marked baseline-present
            if (initialized_ && known_device_ids_.find(dr.instance_id) == known_device_ids_.end()) {
                dr.authorized = false;
                SensoryEvent ev;
                ev.sequence = next_seq_++;
                ev.timestamp_unix_ms = snap.timestamp_unix_ms;
                ev.monotonic_ns = snap.monotonic_ns;
                ev.sensor = SensorId::Device;
                ev.quality = SensorHealth::Active;
                ev.target = dr.instance_id;
                ev.source_api = "SetupAPI (DIGCF_PRESENT)";
                ev.detail = std::string("New device attached [") + dr.category + "]: " + dr.description;
                ev.severity_hint = (dr.category == "HID" || dr.category == "USB") ? 0.55 : 0.35;
                ev.features[3] = ev.severity_hint;
                snap.new_events.push_back(std::move(ev));
                ++st.events_collected;
            }
            known_device_ids_.insert(dr.instance_id);
            snap.devices.push_back(std::move(dr));
        }
        SetupDiDestroyDeviceInfoList(devs);
    }

    st.health = SensorHealth::Active;
    st.last_update_ms = snap.timestamp_unix_ms;
    st.mode_note = "SetupAPI (USB / HID / Storage / NetAdapter)";
}

void WindowsSensorSuite::collect_remote_admin(SensorSnapshot& snap) {
    auto& st = statuses_[static_cast<std::size_t>(SensorId::RemoteAdmin)];
    static constexpr const char* kRemoteTools[] = {
        "mstsc.exe", "rdpclip.exe", "winrshost.exe", "wsmprovhost.exe",
        "sshd.exe", "teamviewer.exe", "anydesk.exe", "rustdesk.exe", "vncserver.exe"
    };
    for (const auto& p : snap.processes) {
        const std::string low = to_lower(p.name);
        for (const char* tool : kRemoteTools) {
            if (low == tool) {
                snap.remote_admin_sessions.push_back(p.name + " (PID " + std::to_string(p.pid) + ")");
                if (initialized_ && !maintenance_window_) {
                    SensoryEvent ev;
                    ev.sequence = next_seq_++;
                    ev.timestamp_unix_ms = snap.timestamp_unix_ms;
                    ev.monotonic_ns = snap.monotonic_ns;
                    ev.sensor = SensorId::RemoteAdmin;
                    ev.quality = SensorHealth::Active;
                    ev.pid = p.pid;
                    ev.process_name = p.name;
                    ev.authorized_context = maintenance_window_;
                    ev.source_api = "Process+MaintenanceContext";
                    ev.detail = "Remote admin tool active outside maintenance window: " + p.name;
                    ev.severity_hint = 0.48;
                    ev.features[4] = 0.48;
                    snap.new_events.push_back(std::move(ev));
                    ++st.events_collected;
                }
            }
        }
    }
    st.health = SensorHealth::Active;
    st.last_update_ms = snap.timestamp_unix_ms;
    st.mode_note = maintenance_window_ ? "Maintenance window ACTIVE" : "No maintenance window active";
}

void WindowsSensorSuite::collect_persistence(SensorSnapshot& snap) {
    auto& st = statuses_[static_cast<std::size_t>(SensorId::Persistence)];
    auto read_run_key = [&](HKEY root, const wchar_t* subkey, const char* label) {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hk) != ERROR_SUCCESS) return;
        DWORD idx = 0;
        wchar_t val_name[256]{};
        wchar_t val_data[1024]{};
        while (true) {
            DWORD nlen = static_cast<DWORD>(std::size(val_name));
            DWORD dlen = sizeof(val_data);
            DWORD type = 0;
            const LSTATUS r = RegEnumValueW(hk, idx++, val_name, &nlen, nullptr, &type,
                                            reinterpret_cast<LPBYTE>(val_data), &dlen);
            if (r != ERROR_SUCCESS) break;
            if (type == REG_SZ || type == REG_EXPAND_SZ) {
                const std::string entry = std::string(label) + "\\" + wide_to_utf8(val_name) +
                                          " = " + wide_to_utf8(val_data);
                snap.persistence_entries.push_back(entry);
                if (initialized_ && known_persistence_.find(entry) == known_persistence_.end()) {
                    SensoryEvent ev;
                    ev.sequence = next_seq_++;
                    ev.timestamp_unix_ms = snap.timestamp_unix_ms;
                    ev.monotonic_ns = snap.monotonic_ns;
                    ev.sensor = SensorId::Persistence;
                    ev.quality = SensorHealth::Active;
                    ev.target = entry;
                    ev.source_api = "RegEnumValueW (Run/RunOnce)";
                    ev.detail = "New persistence entry detected";
                    ev.severity_hint = 0.62;
                    ev.features[5] = 0.62;
                    snap.new_events.push_back(std::move(ev));
                    ++st.events_collected;
                }
                known_persistence_.insert(entry);
            }
        }
        RegCloseKey(hk);
    };

    read_run_key(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKCU\\Run");
    read_run_key(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "HKCU\\RunOnce");
    read_run_key(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM\\Run");
    read_run_key(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "HKLM\\RunOnce");

    st.health = SensorHealth::Active;
    st.last_update_ms = snap.timestamp_unix_ms;
    st.mode_note = "Read-only HKCU/HKLM Run + RunOnce inspection";
}

void WindowsSensorSuite::collect_tamper(SensorSnapshot& snap) {
    auto& st = statuses_[static_cast<std::size_t>(SensorId::Tamper)];
    bool tampered = false;
    std::string detail = "Self-integrity verified";

    if (!self_exe_path_.empty() && !baseline_exe_hash_.empty()) {
        Sha256Digest d{};
        if (crypto::sha256_file(self_exe_path_, d)) {
            const std::string now_hex = crypto::to_hex(d);
            if (now_hex != baseline_exe_hash_) {
                tampered = true;
                detail = "Sentinel executable SHA-256 mismatch!";
            }
        }
    }
    if (!tampered && !self_cfg_path_.empty() && !baseline_cfg_hash_.empty()) {
        Sha256Digest d{};
        if (crypto::sha256_file(self_cfg_path_, d)) {
            const std::string now_hex = crypto::to_hex(d);
            if (now_hex != baseline_cfg_hash_) {
                tampered = true;
                detail = "Sentinel config SHA-256 changed outside authorized reload";
            }
        }
    }

    if (tampered) {
        SensoryEvent ev;
        ev.sequence = next_seq_++;
        ev.timestamp_unix_ms = snap.timestamp_unix_ms;
        ev.monotonic_ns = snap.monotonic_ns;
        ev.sensor = SensorId::Tamper;
        ev.quality = SensorHealth::Active;
        ev.pid = GetCurrentProcessId();
        ev.hard_rule_match = true;
        ev.hard_rule_id = "RULE_HARD_TAMPER_001";
        ev.source_api = "Windows CNG BCrypt SHA-256";
        ev.detail = detail;
        ev.severity_hint = 1.0;
        ev.features[6] = 1.0;
        snap.new_events.push_back(std::move(ev));
        ++st.events_collected;
    }

    st.health = tampered ? SensorHealth::Error : SensorHealth::Active;
    st.last_update_ms = snap.timestamp_unix_ms;
    st.mode_note = detail;
}

} // namespace sentinel::sensors
