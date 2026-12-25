#include "enforcement_engine.hpp"
#include "../core/sentinel_clock.hpp"
#include "../core/sentinel_crypto.hpp"
#include "../sensors/windows_sensors.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>

#include <cstring>
#include <fstream>
#include <sstream>
#include <vector>

namespace sentinel::enforcement {

namespace {

using NtSuspendResumeFn = LONG(NTAPI*)(HANDLE);

NtSuspendResumeFn resolve_nt_fn(const char* name) noexcept {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return nullptr;
    return reinterpret_cast<NtSuspendResumeFn>(reinterpret_cast<void*>(GetProcAddress(ntdll, name)));
}

bool is_reparse_point(const std::filesystem::path& p) noexcept {
    const DWORD attrs = GetFileAttributesW(p.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return false;
    return (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

bool run_netsh_command(const std::wstring& cmd_line, DWORD& exit_code_out) noexcept {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring mutable_cmd = cmd_line;
    if (!CreateProcessW(nullptr, mutable_cmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        exit_code_out = GetLastError();
        return false;
    }
    WaitForSingleObject(pi.hProcess, 8000);
    DWORD ec = 1;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    exit_code_out = ec;
    return ec == 0;
}

std::wstring widen_ascii(const std::string& s) {
    return std::wstring(s.begin(), s.end());
}

std::string sanitize_ip_or_token(const std::string& s) {
    std::string out;
    for (char c : s) {
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') ||
            c == '.' || c == ':' || c == '_' || c == '-') {
            out.push_back(c);
        }
    }
    return out;
}

} // namespace

EnforcementEngine::EnforcementEngine(std::filesystem::path quarantine_dir,
                                     std::vector<std::uint8_t> hmac_key)
    : quarantine_dir_(std::move(quarantine_dir)),
      manifest_path_(quarantine_dir_ / "quarantine_manifest.tsv"),
      wal_path_(quarantine_dir_ / "quarantine_wal.tsv"),
      suspended_ledger_path_(quarantine_dir_ / "suspended_ledger.tsv"),
      hmac_key_(std::move(hmac_key)) {
    if (hmac_key_.empty()) {
        hmac_key_.resize(32, 0);
        (void)crypto::random_bytes(hmac_key_);
    }
}

bool EnforcementEngine::query_live_process_identity(std::uint32_t pid, ProcessIdentity& out) noexcept {
    out = ProcessIdentity{};
    if (pid == 0) return false;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;

    out.pid = pid;
    FILETIME ft_create{}, ft_exit{}, ft_kernel{}, ft_user{};
    if (GetProcessTimes(h, &ft_create, &ft_exit, &ft_kernel, &ft_user)) {
        out.creation_time_ft =
            (static_cast<std::uint64_t>(ft_create.dwHighDateTime) << 32U) |
            static_cast<std::uint64_t>(ft_create.dwLowDateTime);
    }

    DWORD sid = 0;
    if (ProcessIdToSessionId(pid, &sid)) {
        out.session_id = sid;
    }

    wchar_t img[MAX_PATH * 2]{};
    DWORD len = static_cast<DWORD>(std::size(img));
    if (QueryFullProcessImageNameW(h, 0, img, &len)) {
        const int needed = WideCharToMultiByte(CP_UTF8, 0, img, static_cast<int>(len), nullptr, 0, nullptr, nullptr);
        if (needed > 0) {
            out.image_path.resize(static_cast<std::size_t>(needed));
            WideCharToMultiByte(CP_UTF8, 0, img, static_cast<int>(len), out.image_path.data(), needed, nullptr, nullptr);
        }
    }
    CloseHandle(h);
    return out.creation_time_ft != 0;
}

std::string EnforcementEngine::compute_entry_hmac(const QuarantineEntry& e) const {
    const std::string body = e.quarantine_id + "|" + e.original_path.string() + "|" +
                             e.stored_path.string() + "|" + e.sha256_hex + "|" +
                             std::to_string(e.file_size) + "|" + std::to_string(e.timestamp_unix_ms) + "|" +
                             e.trigger_rule + "|" + std::to_string(e.event_id) + "|" + e.status;
    Sha256Digest mac{};
    (void)crypto::hmac_sha256(
        hmac_key_,
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()),
        mac);
    return crypto::to_hex(mac);
}

bool EnforcementEngine::persist_manifest_locked() const {
    try {
        std::filesystem::create_directories(quarantine_dir_);
        const auto tmp = manifest_path_.string() + ".tmp";
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) return false;
        for (const auto& [qid, e] : quarantined_) {
            const std::string mac = compute_entry_hmac(e);
            out << qid << "\t"
                << e.original_path.string() << "\t"
                << e.stored_path.string() << "\t"
                << e.sha256_hex << "\t"
                << e.file_size << "\t"
                << e.timestamp_unix_ms << "\t"
                << e.trigger_rule << "\t"
                << e.event_id << "\t"
                << e.status << "\t"
                << mac << "\n";
        }
        out.close();
        std::error_code ec;
        std::filesystem::rename(tmp, manifest_path_, ec);
        return !ec;
    } catch (...) {
        return false;
    }
}

bool EnforcementEngine::append_wal_durable_locked(const std::string& phase,
                                                  const std::string& qid,
                                                  const std::string& orig,
                                                  const std::string& stored,
                                                  const std::string& sha256) const noexcept {
    try {
        std::filesystem::create_directories(quarantine_dir_);
        HANDLE h = CreateFileW(wal_path_.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ,
                               nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        const std::string body = phase + "\t" + std::to_string(clock::now_unix_ms()) + "\t" +
                                 qid + "\t" + orig + "\t" + stored + "\t" + sha256;
        Sha256Digest mac{};
        (void)crypto::hmac_sha256(
            hmac_key_,
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()),
            mac);
        const std::string line = body + "\t" + crypto::to_hex(mac) + "\n";
        DWORD written = 0;
        const BOOL wok = WriteFile(h, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
        const BOOL fok = wok ? FlushFileBuffers(h) : FALSE;
        CloseHandle(h);
        return wok != FALSE && fok != FALSE && written == line.size();
    } catch (...) {
        return false;
    }
}

bool EnforcementEngine::load_quarantine_manifest() {
    std::lock_guard<std::mutex> lock(mutex_);
    quarantined_.clear();
    std::error_code ec;
    bool all_ok = true;
    if (std::filesystem::exists(manifest_path_, ec)) {
        std::ifstream in(manifest_path_, std::ios::binary);
        if (!in.is_open()) return false;

        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty()) continue;
            std::vector<std::string> cols;
            std::stringstream ss(line);
            std::string tok;
            while (std::getline(ss, tok, '\t')) cols.push_back(tok);
            if (cols.size() != 10) {
                all_ok = false;
                continue;
            }
            QuarantineEntry e;
            e.quarantine_id = cols[0];
            e.original_path = cols[1];
            e.stored_path = cols[2];
            e.sha256_hex = cols[3];
            try {
                e.file_size = std::stoull(cols[4]);
                e.timestamp_unix_ms = std::stoull(cols[5]);
                e.event_id = std::stoull(cols[7]);
            } catch (...) {
                all_ok = false;
                continue;
            }
            e.trigger_rule = cols[6];
            e.status = cols[8];
            e.record_hmac_hex = cols[9];

            Sha256Digest exp_mac{}, act_mac{};
            const bool hex_ok = crypto::from_hex(e.record_hmac_hex, exp_mac);
            const bool act_ok = crypto::from_hex(compute_entry_hmac(e), act_mac);
            if (!hex_ok || !act_ok || !crypto::constant_time_equal(exp_mac, act_mac)) {
                e.status = "CORRUPTED";
                all_ok = false;
            }
            quarantined_[e.quarantine_id] = std::move(e);
        }
    }

    // Replay WAL: any INTENT without a COMMIT or ROLLED_BACK is marked RECOVERY_REQUIRED!
    if (std::filesystem::exists(wal_path_, ec)) {
        std::unordered_map<std::string, std::string> wal_phase;
        std::unordered_map<std::string, std::vector<std::string>> wal_data;
        std::ifstream win(wal_path_, std::ios::binary);
        std::string wline;
        while (std::getline(win, wline)) {
            if (!wline.empty() && wline.back() == '\r') wline.pop_back();
            if (wline.empty()) continue;
            std::vector<std::string> cols;
            std::stringstream ss(wline);
            std::string tok;
            while (std::getline(ss, tok, '\t')) cols.push_back(tok);
            if (cols.size() != 7) {
                // P0-02 FIX: Reject unauthenticated legacy WAL lines (require 7 cols incl. HMAC-SHA256!)
                if (cols.size() >= 3) {
                    wal_phase[cols[2]] = "RECOVERY_REQUIRED";
                    wal_data[cols[2]] = std::move(cols);
                }
                all_ok = false;
                continue;
            }
            {
                const std::string wbody = cols[0] + "\t" + cols[1] + "\t" + cols[2] + "\t" +
                                          cols[3] + "\t" + cols[4] + "\t" + cols[5];
                Sha256Digest exp{}, act{};
                const bool ok_hex = crypto::from_hex(cols[6], exp);
                (void)crypto::hmac_sha256(
                    hmac_key_,
                    std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(wbody.data()), wbody.size()),
                    act);
                if (!ok_hex || !crypto::constant_time_equal(exp, act)) {
                    wal_phase[cols[2]] = "RECOVERY_REQUIRED";
                    wal_data[cols[2]] = std::move(cols);
                    all_ok = false;
                    continue;
                }
                wal_phase[cols[2]] = cols[0];
                wal_data[cols[2]] = std::move(cols);
            }
        }
        for (const auto& [qid, phase] : wal_phase) {
            if (phase == "INTENT" || phase == "RECOVERY_REQUIRED") {
                if (quarantined_.find(qid) == quarantined_.end()) {
                    const auto& c = wal_data[qid];
                    QuarantineEntry rec;
                    rec.quarantine_id = qid;
                    rec.original_path = c[3];
                    rec.stored_path = c[4];
                    rec.sha256_hex = c[5];
                    rec.status = "RECOVERY_REQUIRED";
                    quarantined_[qid] = std::move(rec);
                } else if (phase == "RECOVERY_REQUIRED") {
                    quarantined_[qid].status = "RECOVERY_REQUIRED";
                }
                all_ok = false;
            }
        }
    }
    return all_ok;
}

EnforcementResult EnforcementEngine::suspend_process(const ProcessIdentity& expected_identity,
                                                     const std::string& process_name) {
    std::lock_guard<std::mutex> lock(mutex_);
    EnforcementResult res;
    res.action_state = ActionState::PolicyApproved;

    const std::uint32_t pid = expected_identity.pid;
    if (pid == 0 || pid == 4 || pid == GetCurrentProcessId() ||
        sensors::WindowsSensorSuite::is_critical_windows_process(process_name)) {
        res.executed_action = PolicyAction::Alert;
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::BlockedBySafetyGuard;
        res.detail = "Refused to suspend critical/protected Windows process: " + process_name;
        return res;
    }

    // P0-03 FIX: Open the OS handle FIRST, verify creation time directly on THAT exact handle,
    // and call NtSuspendProcess on the SAME handle (zero TOCTOU window!).
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SUSPEND_RESUME, FALSE, pid);
    if (!h) {
        const DWORD err = GetLastError();
        res.win32_error = err;
        res.executed_action = PolicyAction::Alert;
        res.action_state = ActionState::Failed;
        res.outcome = (err == ERROR_ACCESS_DENIED)
                          ? EnforcementOutcome::FailedAccessDenied
                          : EnforcementOutcome::FailedOsError;
        res.detail = "OpenProcess(QUERY_LIMITED|SUSPEND_RESUME) failed: " + std::to_string(err);
        return res;
    }

    ProcessIdentity live{};
    live.pid = pid;
    FILETIME ft_c{}, ft_e{}, ft_k{}, ft_u{};
    if (GetProcessTimes(h, &ft_c, &ft_e, &ft_k, &ft_u)) {
        live.creation_time_ft =
            (static_cast<std::uint64_t>(ft_c.dwHighDateTime) << 32U) |
            static_cast<std::uint64_t>(ft_c.dwLowDateTime);
    }
    DWORD sid = 0;
    if (ProcessIdToSessionId(pid, &sid)) {
        live.session_id = sid;
    }
    if (!expected_identity.matches_strict(live)) {
        CloseHandle(h);
        res.executed_action = PolicyAction::Alert;
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::FailedIdentityMismatch;
        res.detail = "Strict handle-bound ProcessIdentity mismatch (missing CT or PID reuse); aborted safely";
        return res;
    }

    // Idempotent suspend: do not double-suspend an already suspended matching process identity.
    if (const auto sit = suspended_procs_.find(pid); sit != suspended_procs_.end() && sit->second.matches_strict(live)) {
        CloseHandle(h);
        res.executed_action = PolicyAction::ContainProcess;
        res.action_state = ActionState::Verified;
        res.outcome = EnforcementOutcome::Succeeded;
        res.detail = "Process already suspended with matching strict identity PID=" + std::to_string(pid);
        return res;
    }

    auto fn = resolve_nt_fn("NtSuspendProcess");
    if (!fn) {
        CloseHandle(h);
        res.executed_action = PolicyAction::Alert;
        res.action_state = ActionState::NotSupported;
        res.outcome = EnforcementOutcome::FailedOsError;
        res.detail = "ntdll!NtSuspendProcess not available";
        return res;
    }

    // Write-ahead durable recovery ledger BEFORE NtSuspendProcess (fail-closed: never suspend
    // a process unless its exact PID+creation_time_ft is already persisted for the watchdog).
    suspended_procs_[pid] = live;
    if (!persist_suspended_ledger_locked()) {
        suspended_procs_.erase(pid);
        CloseHandle(h);
        res.executed_action = PolicyAction::Alert;
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::BlockedBySafetyGuard;
        res.detail = "Write-ahead suspended_ledger.tsv persistence failed; aborted suspend safely";
        return res;
    }

    res.action_state = ActionState::ExecutionPending;
    const LONG status = fn(h);
    CloseHandle(h);
    if (status != 0) {
        suspended_procs_.erase(pid);
        (void)persist_suspended_ledger_locked();
        res.win32_error = static_cast<std::uint32_t>(status);
        res.executed_action = PolicyAction::Alert;
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::FailedOsError;
        res.detail = "NtSuspendProcess returned NTSTATUS " + std::to_string(status);
        return res;
    }

    res.executed_action = PolicyAction::ContainProcess;
    res.action_state = ActionState::Verified;
    res.outcome = EnforcementOutcome::Succeeded;
    res.detail = "Process suspended reversibly with verified identity PID=" + std::to_string(pid) +
                 " CT=" + std::to_string(live.creation_time_ft);
    return res;
}

EnforcementResult EnforcementEngine::resume_process(std::uint32_t pid) {
    std::lock_guard<std::mutex> lock(mutex_);
    EnforcementResult res;
    auto fn = resolve_nt_fn("NtResumeProcess");
    if (!fn) {
        res.action_state = ActionState::NotSupported;
        res.outcome = EnforcementOutcome::FailedOsError;
        res.detail = "ntdll!NtResumeProcess not available";
        return res;
    }

    // Handle-bound strict identity verification on the EXACT same handle used for NtResumeProcess!
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SUSPEND_RESUME, FALSE, pid);
    if (!h) {
        const DWORD err = GetLastError();
        res.win32_error = err;
        res.action_state = ActionState::Failed;
        res.outcome = (err == ERROR_ACCESS_DENIED)
                          ? EnforcementOutcome::FailedAccessDenied
                          : EnforcementOutcome::FailedOsError;
        res.detail = "OpenProcess(QUERY_LIMITED|SUSPEND_RESUME) failed: " + std::to_string(err);
        return res;
    }

    const auto it = suspended_procs_.find(pid);
    if (it != suspended_procs_.end()) {
        ProcessIdentity live{};
        live.pid = pid;
        FILETIME ft_c{}, ft_e{}, ft_k{}, ft_u{};
        if (GetProcessTimes(h, &ft_c, &ft_e, &ft_k, &ft_u)) {
            live.creation_time_ft =
                (static_cast<std::uint64_t>(ft_c.dwHighDateTime) << 32U) |
                static_cast<std::uint64_t>(ft_c.dwLowDateTime);
        }
        if (!it->second.matches_strict(live)) {
            CloseHandle(h);
            res.action_state = ActionState::Failed;
            res.outcome = EnforcementOutcome::FailedIdentityMismatch;
            res.detail = "Cannot resume: strict handle-bound PID identity mismatch";
            return res;
        }
    }

    const LONG status = fn(h);
    CloseHandle(h);
    if (status != 0) {
        res.win32_error = static_cast<std::uint32_t>(status);
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::FailedOsError;
        res.detail = "NtResumeProcess returned NTSTATUS " + std::to_string(status);
        return res;
    }

    suspended_procs_.erase(pid);
    (void)persist_suspended_ledger_locked();
    res.executed_action = PolicyAction::RecoverySafeMode;
    res.action_state = ActionState::RolledBack;
    res.outcome = EnforcementOutcome::Succeeded;
    res.detail = "Process resumed cleanly (PID " + std::to_string(pid) + ")";
    return res;
}

EnforcementResult EnforcementEngine::quarantine_file(const std::filesystem::path& path,
                                                     const std::string& trigger_rule,
                                                     std::uint64_t event_id,
                                                     const std::string& expected_sha256_hex) {
    std::lock_guard<std::mutex> lock(mutex_);
    EnforcementResult res;
    try {
        std::error_code ec;
        if (path.empty() || !std::filesystem::exists(path, ec)) {
            res.executed_action = PolicyAction::Alert;
            res.action_state = ActionState::Failed;
            res.outcome = EnforcementOutcome::FailedOsError;
            res.detail = "Target file does not exist for quarantine";
            return res;
        }
        if (is_reparse_point(path)) {
            res.executed_action = PolicyAction::Alert;
            res.action_state = ActionState::Failed;
            res.outcome = EnforcementOutcome::BlockedBySafetyGuard;
            res.detail = "Refused to quarantine symlink/reparse point";
            return res;
        }

        // Handle-bound quarantine: open with GENERIC_READ | DELETE and FILE_SHARE_READ ONLY
        // so no external writer/deleter can modify or swap the file between hash verification
        // and SetFileInformationByHandle(FileRenameInfo). Zero close/reopen TOCTOU window!
        HANDLE fh = CreateFileW(
            path.c_str(),
            GENERIC_READ | DELETE,
            FILE_SHARE_READ,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (fh == INVALID_HANDLE_VALUE) {
            const DWORD err = GetLastError();
            res.win32_error = err;
            res.executed_action = PolicyAction::Alert;
            res.action_state = ActionState::Failed;
            res.outcome = (err == ERROR_ACCESS_DENIED)
                              ? EnforcementOutcome::FailedAccessDenied
                              : EnforcementOutcome::FailedOsError;
            res.detail = "Cannot open target file handle for quarantine (err=" + std::to_string(err) + ")";
            return res;
        }
        BY_HANDLE_FILE_INFORMATION bfi{};
        if (!GetFileInformationByHandle(fh, &bfi) || (bfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            CloseHandle(fh);
            res.executed_action = PolicyAction::Alert;
            res.action_state = ActionState::Failed;
            res.outcome = EnforcementOutcome::BlockedBySafetyGuard;
            res.detail = "Refused to quarantine symlink/reparse point (handle-verified)";
            return res;
        }
        const std::uint64_t fsize =
            (static_cast<std::uint64_t>(bfi.nFileSizeHigh) << 32U) | static_cast<std::uint64_t>(bfi.nFileSizeLow);

        // Stream SHA-256 directly from the open locked HANDLE
        Sha256Digest digest{};
        bool hash_ok = false;
        BCRYPT_ALG_HANDLE hAlg = nullptr;
        BCRYPT_HASH_HANDLE hHash = nullptr;
        if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
            BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
            std::vector<std::uint8_t> buf(65536);
            DWORD nread = 0;
            bool read_ok = true;
            while (true) {
                if (!ReadFile(fh, buf.data(), static_cast<DWORD>(buf.size()), &nread, nullptr)) {
                    read_ok = false; // Distinguish real I/O error from EOF (TRUE + nread==0)
                    break;
                }
                if (nread == 0) break;
                if (BCryptHashData(hHash, buf.data(), nread, 0) != 0) { read_ok = false; break; }
            }
            if (read_ok && BCryptFinishHash(hHash, digest.data(), static_cast<ULONG>(digest.size()), 0) == 0) {
                hash_ok = true;
            }
        }
        if (hHash) BCryptDestroyHash(hHash);
        if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
        if (!hash_ok) {
            CloseHandle(fh);
            res.executed_action = PolicyAction::Alert;
            res.action_state = ActionState::Failed;
            res.outcome = EnforcementOutcome::FailedAccessDenied;
            res.detail = "Cannot hash open target file handle before quarantine";
            return res;
        }

        std::filesystem::create_directories(quarantine_dir_, ec);
        const std::string hex = crypto::to_hex(digest);
        if (!expected_sha256_hex.empty()) {
            Sha256Digest exp{};
            if (!crypto::from_hex(expected_sha256_hex, exp) || !crypto::constant_time_equal(digest, exp)) {
                CloseHandle(fh);
                res.executed_action = PolicyAction::Alert;
                res.action_state = ActionState::Failed;
                res.outcome = EnforcementOutcome::FailedIdentityMismatch;
                res.detail = "HASH_MISMATCH_ABORT: File SHA-256 changed before quarantine move";
                return res;
            }
        }
        const std::string qid = "QTN-" + std::to_string(clock::now_unix_ms()) + "-" +
                                std::to_string(next_q_id_++) + "-" + hex.substr(0, 8);
        const auto stored = quarantine_dir_ / (qid + ".qtn");

        // Write-Ahead Intent flushed durably BEFORE moving the file (crash-safe!)
        if (!append_wal_durable_locked("INTENT", qid, path.string(), stored.string(), hex)) {
            CloseHandle(fh);
            res.executed_action = PolicyAction::Alert;
            res.action_state = ActionState::Failed;
            res.outcome = EnforcementOutcome::FailedOsError;
            res.detail = "WAL INTENT flush failed before file move; aborted safely";
            return res;
        }

        // Rename on the EXACT SAME open HANDLE (zero TOCTOU)!
        const std::wstring dst_w = stored.wstring();
        const std::size_t rename_bytes =
            offsetof(FILE_RENAME_INFO, FileName) + (dst_w.size() + 1) * sizeof(wchar_t);
        std::vector<std::uint8_t> rbuf(rename_bytes, 0);
        auto* rinfo = reinterpret_cast<FILE_RENAME_INFO*>(rbuf.data());
        rinfo->ReplaceIfExists = FALSE;
        rinfo->RootDirectory = nullptr;
        rinfo->FileNameLength = static_cast<DWORD>(dst_w.size() * sizeof(wchar_t));
        std::memcpy(rinfo->FileName, dst_w.c_str(), dst_w.size() * sizeof(wchar_t));

        BOOL moved = SetFileInformationByHandle(fh, FileRenameInfo, rinfo, static_cast<DWORD>(rbuf.size()));
        DWORD move_err = moved ? 0 : GetLastError();
        CloseHandle(fh);
        if (!moved) {
            (void)append_wal_durable_locked("ABORTED", qid, path.string(), stored.string(), hex);
            res.win32_error = move_err;
            res.executed_action = PolicyAction::Alert;
            res.action_state = (move_err == ERROR_NOT_SAME_DEVICE) ? ActionState::NotSupported : ActionState::Failed;
            res.outcome = (move_err == ERROR_ACCESS_DENIED)
                              ? EnforcementOutcome::FailedAccessDenied
                              : (move_err == ERROR_NOT_SAME_DEVICE)
                                    ? EnforcementOutcome::BlockedBySafetyGuard
                                    : EnforcementOutcome::FailedOsError;
            res.detail = (move_err == ERROR_NOT_SAME_DEVICE)
                ? "CROSS_VOLUME_NOT_SUPPORTED: Refused unlocked path fallback; source file preserved"
                : ("Handle-bound quarantine move failed with Win32 error " + std::to_string(move_err));
            return res;
        }

        QuarantineEntry entry;
        entry.quarantine_id = qid;
        entry.original_path = path;
        entry.stored_path = stored;
        entry.sha256_hex = hex;
        entry.file_size = fsize;
        entry.timestamp_unix_ms = clock::now_unix_ms();
        entry.trigger_rule = trigger_rule;
        entry.event_id = event_id;
        entry.status = "QUARANTINED";
        entry.record_hmac_hex = compute_entry_hmac(entry);
        quarantined_[qid] = entry;
        // P0-02 FIX: Fail-closed transactionality — verify rollback MoveFileExW return value!
        if (!persist_manifest_locked()) {
            const BOOL rb_ok = MoveFileExW(
                stored.c_str(), path.c_str(), MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH);
            if (rb_ok) {
                (void)append_wal_durable_locked("ROLLED_BACK", qid, path.string(), stored.string(), hex);
                quarantined_.erase(qid);
                res.executed_action = PolicyAction::Alert;
                res.action_state = ActionState::RolledBack;
                res.outcome = EnforcementOutcome::FailedOsError;
                res.detail = "Quarantine manifest persist FAILED; file move rolled back and verified";
            } else {
                const DWORD rb_err = GetLastError();
                (void)append_wal_durable_locked("RECOVERY_REQUIRED", qid, path.string(), stored.string(), hex);
                quarantined_[qid].status = "RECOVERY_REQUIRED";
                res.win32_error = rb_err;
                res.executed_action = PolicyAction::Alert;
                res.action_state = ActionState::Failed;
                res.outcome = EnforcementOutcome::FailedOsError;
                res.quarantine_id = qid;
                res.detail = "CRITICAL: manifest persist AND rollback both failed (err=" +
                             std::to_string(rb_err) + "); persisted RECOVERY_REQUIRED in WAL";
            }
            return res;
        }
        const bool wal_committed = append_wal_durable_locked("COMMIT", qid, path.string(), stored.string(), hex);
        if (!wal_committed) {
            quarantined_[qid].status = "RECOVERY_REQUIRED";
            res.executed_action = PolicyAction::Quarantine;
            res.action_state = ActionState::Executed;
            res.outcome = EnforcementOutcome::Succeeded;
            res.quarantine_id = qid;
            res.detail = "File quarantined and manifest saved, WARNING: WAL COMMIT flush failed";
            return res;
        }

        res.executed_action = PolicyAction::Quarantine;
        res.action_state = ActionState::Verified;
        res.outcome = EnforcementOutcome::Succeeded;
        res.quarantine_id = qid;
        res.detail = "File quarantined persistently as " + qid;
        return res;
    } catch (...) {
        res.executed_action = PolicyAction::Alert;
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::FailedOsError;
        res.detail = "Exception during quarantine_file";
        return res;
    }
}

EnforcementResult EnforcementEngine::restore_file(const std::string& quarantine_id,
                                                  bool policy_allows_restore) {
    std::lock_guard<std::mutex> lock(mutex_);
    EnforcementResult res;
    if (!policy_allows_restore) {
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::BlockedBySafetyGuard;
        res.detail = "Restore denied by active security policy";
        return res;
    }
    const auto it = quarantined_.find(quarantine_id);
    if (it == quarantined_.end()) {
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::FailedOsError;
        res.detail = "Unknown quarantine ID";
        return res;
    }
    auto entry = it->second;
    if (entry.status != "QUARANTINED") {
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::FailedOsError;
        res.detail = "Quarantine entry not restorable (status=" + entry.status + ")";
        return res;
    }

    // Refuse to overwrite an existing file at the destination!
    std::error_code ec;
    if (std::filesystem::exists(entry.original_path, ec)) {
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::BlockedBySafetyGuard;
        res.detail = "Restore destination already occupied; refusing overwrite";
        return res;
    }

    // Verify integrity BEFORE moving the file back!
    Sha256Digest pre_hash{};
    if (!crypto::sha256_file(entry.stored_path, pre_hash) ||
        crypto::to_hex(pre_hash) != entry.sha256_hex) {
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::FailedOsError;
        res.detail = "Quarantined file integrity check FAILED before restore; entry preserved";
        return res;
    }

    // Write-ahead RESTORE_INTENT durably before moving file back
    if (!append_wal_durable_locked("RESTORE_INTENT", quarantine_id,
                                   entry.original_path.string(), entry.stored_path.string(), entry.sha256_hex)) {
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::FailedOsError;
        res.detail = "WAL RESTORE_INTENT flush failed; aborted safely";
        return res;
    }

    if (!MoveFileExW(entry.stored_path.c_str(), entry.original_path.c_str(), MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH)) {
        const DWORD err = GetLastError();
        res.win32_error = err;
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::FailedOsError;
        res.detail = "Restore MoveFileExW failed with Win32 error " + std::to_string(err);
        return res;
    }

    it->second.status = "RESTORED";
    it->second.record_hmac_hex = compute_entry_hmac(it->second);
    if (!persist_manifest_locked()) {
        (void)append_wal_durable_locked("RECOVERY_REQUIRED", quarantine_id,
                                        entry.original_path.string(), entry.stored_path.string(), entry.sha256_hex);
        res.executed_action = PolicyAction::Alert;
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::FailedOsError;
        res.quarantine_id = quarantine_id;
        res.detail = "Restore moved file, but manifest persist FAILED; WAL marked RECOVERY_REQUIRED";
        return res;
    }
    (void)append_wal_durable_locked("RESTORED", quarantine_id,
                                    entry.original_path.string(), entry.stored_path.string(), entry.sha256_hex);

    res.executed_action = PolicyAction::RecoverySafeMode;
    res.action_state = ActionState::RolledBack;
    res.outcome = EnforcementOutcome::Succeeded;
    res.quarantine_id = quarantine_id;
    res.detail = "Pre-restore SHA-256 verified and file restored cleanly";
    return res;
}

EnforcementResult EnforcementEngine::block_network_target(const std::string& remote_ip,
                                                          std::uint16_t remote_port,
                                                          const std::string& protocol,
                                                          const std::string& tag,
                                                          const std::filesystem::path& app_path) {
    std::lock_guard<std::mutex> lock(mutex_);
    EnforcementResult res;
    const std::string safe_ip = sanitize_ip_or_token(remote_ip);
    const std::string safe_tag = sanitize_ip_or_token(tag);
    const std::string safe_proto = (protocol == "UDP" || protocol == "udp") ? "UDP" : "TCP";
    if (safe_ip.empty() || remote_port == 0) {
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::FailedOsError;
        res.detail = "Invalid remote IP/port for network block";
        return res;
    }

    const std::string rule_name = "TAS130_" + safe_tag + "_" + std::to_string(remote_port);
    // Require application identity so broad rules cannot collateral-block benign apps!
    if (app_path.empty()) {
        res.executed_action = PolicyAction::Alert;
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::BlockedBySafetyGuard;
        res.detail = "Refused broad firewall rule without verified app_path identity";
        return res;
    }
    std::string cmd = "netsh advfirewall firewall add rule name=\"" + rule_name +
                      "\" dir=out action=block remoteip=" + safe_ip +
                      " remoteport=" + std::to_string(remote_port) +
                      " protocol=" + safe_proto +
                      " program=\"" + app_path.string() + "\"";
    DWORD ec = 0;
    if (!run_netsh_command(widen_ascii(cmd), ec)) {
        res.win32_error = ec;
        res.executed_action = PolicyAction::Alert;
        res.action_state = ActionState::Failed;
        res.outcome = (ec == 1 || ec == ERROR_ACCESS_DENIED)
                          ? EnforcementOutcome::FailedAccessDenied
                          : EnforcementOutcome::FailedOsError;
        res.detail = "Windows Firewall rule add failed (exit=" + std::to_string(ec) +
                     "; elevation required for netsh advfirewall)";
        return res;
    }

    owned_firewall_rules_.push_back(rule_name);
    // Independently check rule presence before promoting Executed -> Verified
    DWORD check_ec = 1;
    const std::string show_cmd = "netsh advfirewall firewall show rule name=\"" + rule_name + "\"";
    const bool rule_present = run_netsh_command(widen_ascii(show_cmd), check_ec);
    res.executed_action = PolicyAction::BlockNetwork;
    res.action_state = rule_present ? ActionState::Verified : ActionState::Executed;
    res.outcome = EnforcementOutcome::Succeeded;
    res.firewall_rule_name = rule_name;
    res.detail = rule_present
        ? "RULE_CONFIRMED (show-rule OK; traffic drop requires independent probe): " + rule_name
        : "RULE_CREATED (show-rule unconfirmed): " + rule_name;
    return res;
}

EnforcementResult EnforcementEngine::unblock_network_rule(const std::string& rule_name) {
    std::lock_guard<std::mutex> lock(mutex_);
    EnforcementResult res;
    // Only EVER delete Sentinel's own TAS120_* rules!
    if (rule_name.rfind("TAS130_", 0) != 0 && rule_name.rfind("TAS120_", 0) != 0) {
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::BlockedBySafetyGuard;
        res.detail = "Refused to delete non-Sentinel firewall rule: " + rule_name;
        return res;
    }
    const std::string cmd = "netsh advfirewall firewall delete rule name=\"" + rule_name + "\"";
    DWORD ec = 0;
    if (!run_netsh_command(widen_ascii(cmd), ec)) {
        res.win32_error = ec;
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::FailedOsError;
        res.detail = "Firewall rule delete failed (exit=" + std::to_string(ec) + ")";
        return res;
    }
    std::erase(owned_firewall_rules_, rule_name);
    res.action_state = ActionState::RolledBack;
    res.outcome = EnforcementOutcome::Succeeded;
    res.firewall_rule_name = rule_name;
    res.detail = "Sentinel firewall rule removed: " + rule_name;
    return res;
}

EnforcementResult EnforcementEngine::execute(PolicyAction authorized_action,
                                             OperatingMode mode,
                                             const ProcessIdentity& target_identity,
                                             const std::string& process_name,
                                             const std::filesystem::path& target_file,
                                             const std::string& trigger_rule,
                                             std::uint64_t event_id,
                                             const std::string& remote_ip,
                                             std::uint16_t remote_port,
                                             const std::string& protocol) {
    EnforcementResult res;
    if (authorized_action == PolicyAction::Allow || authorized_action == PolicyAction::Monitor ||
        authorized_action == PolicyAction::Alert || authorized_action == PolicyAction::RequireReview) {
        res.executed_action = authorized_action;
        res.action_state = ActionState::Executed;
        res.outcome = (mode == OperatingMode::Observe && authorized_action != PolicyAction::Allow)
                          ? EnforcementOutcome::DryRunObserve
                          : EnforcementOutcome::NotApplicable;
        res.detail = "Non-destructive action recorded";
        return res;
    }

    if (mode == OperatingMode::Observe || mode == OperatingMode::Alert || mode == OperatingMode::Recovery) {
        res.executed_action = PolicyAction::Monitor;
        res.action_state = ActionState::Recommended;
        res.outcome = EnforcementOutcome::DryRunObserve;
        res.detail = "Mode prevents active OS enforcement (approved: " +
                     std::string(to_string(authorized_action)) + ")";
        return res;
    }

    if (authorized_action == PolicyAction::ContainProcess ||
        authorized_action == PolicyAction::Quarantine ||
        authorized_action == PolicyAction::BlockNetwork) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!allow_auto_action_locked(clock::now_unix_ms())) {
            const std::size_t resumed = rollback_all_suspended_locked();
            res.executed_action = PolicyAction::Alert;
            res.action_state = ActionState::RolledBack;
            res.outcome = EnforcementOutcome::BlockedBySafetyGuard;
            res.detail = "[CIRCUIT_BREAKER_ROLLBACK: resumed=" + std::to_string(resumed) +
                         "] Rate limit exceeded (>" +
                         std::to_string(max_auto_actions_per_min_) +
                         " destructive actions/min); fell back to Alert to prevent self-DoS";
            return res;
        }
    }

    if (authorized_action == PolicyAction::ContainProcess) {
        return suspend_process(target_identity, process_name);
    }
    if (authorized_action == PolicyAction::Quarantine) {
        if (!target_file.empty()) {
            return quarantine_file(target_file, trigger_rule, event_id);
        }
        res.executed_action = PolicyAction::Alert;
        res.action_state = ActionState::Failed;
        res.outcome = EnforcementOutcome::NotApplicable;
        res.detail = "No target file supplied for Quarantine";
        return res;
    }
    if (authorized_action == PolicyAction::BlockNetwork) {
        if (!remote_ip.empty() && remote_port > 0) {
            return block_network_target(remote_ip, remote_port, protocol, trigger_rule, target_file);
        }
        res.executed_action = PolicyAction::Alert;
        res.action_state = ActionState::NotSupported;
        res.outcome = EnforcementOutcome::NotImplementedInUserMode;
        res.detail = "BlockNetwork requires explicit remote_ip and remote_port target";
        return res;
    }

    res.executed_action = authorized_action;
    res.action_state = ActionState::Executed;
    res.outcome = EnforcementOutcome::NotApplicable;
    return res;
}

bool EnforcementEngine::is_suspended(std::uint32_t pid) const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return suspended_procs_.find(pid) != suspended_procs_.end();
}

std::size_t EnforcementEngine::suspended_count() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return suspended_procs_.size();
}

std::size_t EnforcementEngine::quarantined_count() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    std::size_t n = 0;
    for (const auto& [id, e] : quarantined_) {
        if (e.status == "QUARANTINED") ++n;
    }
    return n;
}

std::vector<QuarantineEntry> EnforcementEngine::list_quarantined() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<QuarantineEntry> out;
    for (const auto& [id, e] : quarantined_) {
        if (e.status == "QUARANTINED") {
            out.push_back(e);
        }
    }
    return out;
}

std::size_t EnforcementEngine::active_firewall_rules_count() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return owned_firewall_rules_.size();
}

void EnforcementEngine::set_max_auto_actions_per_minute(std::size_t limit) noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    max_auto_actions_per_min_ = (limit == 0) ? 1 : limit;
}

void EnforcementEngine::reset_circuit_breaker() noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    recent_auto_action_ms_.clear();
    circuit_breaker_tripped_ = false;
}

bool EnforcementEngine::circuit_breaker_tripped() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return circuit_breaker_tripped_;
}

std::uint64_t EnforcementEngine::circuit_breaker_trips() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return circuit_breaker_trips_;
}

std::uint64_t EnforcementEngine::circuit_breaker_rollbacks() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return circuit_breaker_rollbacks_;
}

std::size_t EnforcementEngine::rollback_suspended_processes() noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return rollback_all_suspended_locked();
}

std::size_t EnforcementEngine::rollback_all_suspended_locked() noexcept {
    if (suspended_procs_.empty()) return 0;
    auto fn = resolve_nt_fn("NtResumeProcess");
    if (!fn) return 0;
    std::size_t resumed = 0;
    std::vector<std::uint32_t> done;
    for (const auto& [pid, expected] : suspended_procs_) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SUSPEND_RESUME, FALSE, pid);
        if (!h) {
            if (GetLastError() == ERROR_INVALID_PARAMETER) {
                // Confirmed exited PID: safe to drop from suspended ledger.
                done.push_back(pid);
            }
            // Transient access/OS errors: KEEP entry so watchdog/service retries!
            continue;
        }
        ProcessIdentity live{};
        live.pid = pid;
        FILETIME ft_c{}, ft_e{}, ft_k{}, ft_u{};
        if (GetProcessTimes(h, &ft_c, &ft_e, &ft_k, &ft_u)) {
            live.creation_time_ft =
                (static_cast<std::uint64_t>(ft_c.dwHighDateTime) << 32U) |
                static_cast<std::uint64_t>(ft_c.dwLowDateTime);
        }
        if (expected.matches_strict(live) && fn(h) == 0) {
            ++resumed;
            ++circuit_breaker_rollbacks_;
            done.push_back(pid);
        }
        CloseHandle(h);
    }
    for (std::uint32_t pid : done) {
        suspended_procs_.erase(pid);
    }
    if (!done.empty()) {
        (void)persist_suspended_ledger_locked();
    }
    return resumed;
}

bool EnforcementEngine::persist_suspended_ledger_locked() const noexcept {
    try {
        std::filesystem::create_directories(quarantine_dir_);
        const std::filesystem::path tmp = suspended_ledger_path_.string() + ".tmp";
        if (suspended_procs_.empty()) {
            std::error_code ec;
            std::filesystem::remove(tmp, ec);
            std::filesystem::remove(suspended_ledger_path_, ec);
            return true;
        }
        HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        const std::uint64_t now_ms = clock::now_unix_ms();
        std::ostringstream oss;
        for (const auto& [pid, id] : suspended_procs_) {
            const std::string body = std::to_string(pid) + "\t" +
                                     std::to_string(id.creation_time_ft) + "\t" +
                                     std::to_string(now_ms);
            Sha256Digest mac{};
            if (!crypto::hmac_sha256(
                    hmac_key_,
                    std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()),
                    mac)) {
                CloseHandle(h);
                return false;
            }
            oss << body << "\t" << crypto::to_hex(mac) << "\n";
        }
        const std::string data = oss.str();
        DWORD written = 0;
        const BOOL wok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr);
        const BOOL fok = wok ? FlushFileBuffers(h) : FALSE;
        CloseHandle(h);
        if (!wok || !fok || written != data.size()) return false;
        return MoveFileExW(tmp.c_str(), suspended_ledger_path_.c_str(),
                           MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE;
    } catch (...) {
        return false;
    }
}

bool EnforcementEngine::allow_auto_action_locked(std::uint64_t now_ms) noexcept {
    constexpr std::uint64_t kWindowMs = 60000ULL;
    while (!recent_auto_action_ms_.empty() &&
           (now_ms >= recent_auto_action_ms_.front()) &&
           (now_ms - recent_auto_action_ms_.front() > kWindowMs)) {
        recent_auto_action_ms_.pop_front();
    }
    if (recent_auto_action_ms_.size() >= max_auto_actions_per_min_) {
        circuit_breaker_tripped_ = true;
        ++circuit_breaker_trips_;
        return false;
    }
    recent_auto_action_ms_.push_back(now_ms);
    circuit_breaker_tripped_ = false;
    return true;
}

} // namespace sentinel::enforcement
