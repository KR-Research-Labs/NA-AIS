#include "sysmon_bridge.hpp"
#include "../core/sentinel_clock.hpp"
#include "../core/sentinel_crypto.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winevt.h>
#include <softpub.h>
#include <wintrust.h>
#include <mscat.h>

#include <cstdlib>
#include <string>
#include <tuple>
#include <vector>

#pragma comment(lib, "wevtapi.lib")
#pragma comment(lib, "wintrust.lib")

namespace sentinel::sensors {

namespace {

std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<std::size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), n, nullptr, nullptr);
    return out;
}

std::string extract_basename(const std::string& path) {
    const auto slash = path.find_last_of("\\/");
    return (slash == std::string::npos) ? path : path.substr(slash + 1);
}

std::wstring xml_tag_value(const std::wstring& xml, const wchar_t* tag) {
    const std::wstring open = std::wstring(L"<") + tag + L">";
    const std::wstring close = std::wstring(L"</") + tag + L">";
    const auto p = xml.find(open);
    if (p == std::wstring::npos) return {};
    const auto s = p + open.size();
    const auto e = xml.find(close, s);
    return (e == std::wstring::npos) ? std::wstring{} : xml.substr(s, e - s);
}

std::wstring xml_data_field(const std::wstring& xml, const wchar_t* name) {
    const std::wstring needle = std::wstring(L"<Data Name='") + name + L"'>";
    auto p = xml.find(needle);
    std::size_t len = needle.size();
    if (p == std::wstring::npos) {
        const std::wstring needle2 = std::wstring(L"<Data Name=\"") + name + L"\">";
        p = xml.find(needle2);
        len = needle2.size();
        if (p == std::wstring::npos) return {};
    }
    const auto s = p + len;
    const auto e = xml.find(L"</Data>", s);
    return (e == std::wstring::npos) ? std::wstring{} : xml.substr(s, e - s);
}

std::uint32_t parse_u32_w(const std::wstring& w) noexcept {
    if (w.empty()) return 0;
    return static_cast<std::uint32_t>(std::wcstoul(w.c_str(), nullptr, 10));
}

std::uint64_t parse_u64_w(const std::wstring& w) noexcept {
    if (w.empty()) return 0;
    return static_cast<std::uint64_t>(std::wcstoull(w.c_str(), nullptr, 10));
}

std::uint64_t filetime_to_u64(const FILETIME& ft) noexcept {
    return (static_cast<std::uint64_t>(ft.dwHighDateTime) << 32) |
           static_cast<std::uint64_t>(ft.dwLowDateTime);
}

std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

std::uint32_t parse_hex_mask(const std::string& s) noexcept {
    if (s.empty()) return 0;
    return static_cast<std::uint32_t>(std::strtoul(s.c_str(), nullptr, 16));
}

bool has_unbacked_calltrace(const std::string& trace_raw) {
    if (trace_raw.empty()) return false;
    const std::string t = to_lower_ascii(trace_raw);
    // Sysmon emits UNKNOWN(<addr>) when a stack frame originates from unbacked / manually-mapped memory.
    return t.find("unknown(") != std::string::npos;
}

bool is_valid_signature(bool signed_flag, const std::string& status_raw) {
    if (!signed_flag) return false;
    const std::string s = to_lower_ascii(status_raw);
    return s.empty() || s == "valid";
}

bool is_persistence_registry_path(std::uint32_t event_id, const std::string& key_raw) {
    const std::string k = to_lower_ascii(key_raw);
    static constexpr const char* kPersistMarkers[] = {
        "\\currentversion\\run",
        "\\currentversion\\runonce",
        "\\currentversion\\policies\\explorer\\run",
        "\\currentversion\\winlogon",
        "\\image file execution options\\",
        "\\windows\\appinit_dlls",
        "\\shell\\open\\command",
        "\\schedule\\taskcache\\tasks\\",
    };
    for (const char* m : kPersistMarkers) {
        if (k.find(m) != std::string::npos) return true;
    }
    // Under Services\, only actual execution/persistence values set via EID 13 (SetValue)
    // represent persistence impact — never runtime \State\, \Diag\, or bare CreateKey events.
    const bool in_services = (k.find("\\currentcontrolset\\services\\") != std::string::npos ||
                              k.find("\\controlset001\\services\\") != std::string::npos);
    if (in_services && event_id == 13) {
        static constexpr const char* kSvcPersistValues[] = {
            "\\imagepath", "\\servicedll", "\\start", "\\failurecommand"
        };
        for (const char* v : kSvcPersistValues) {
            const std::size_t vlen = std::char_traits<char>::length(v);
            if (k.size() >= vlen && k.compare(k.size() - vlen, vlen, v) == 0) return true;
        }
    }
    return false;
}

bool is_executable_or_script_path(const std::string& path_raw) {
    const std::string p = to_lower_ascii(path_raw);
    static constexpr const char* kExts[] = {
        ".exe", ".dll", ".sys", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".msi"
    };
    for (const char* ext : kExts) {
        const std::size_t elen = std::char_traits<char>::length(ext);
        if (p.size() >= elen && p.compare(p.size() - elen, elen, ext) == 0) return true;
    }
    return false;
}

bool is_clr_jit_module_path(const std::string& path_raw) {
    const std::string p = to_lower_ascii(path_raw);
    const std::string base = extract_basename(p);
    return base == "clr.dll" || base == "coreclr.dll" ||
           base == "mscorwks.dll" || base == "mscorjit.dll" ||
           base == "clrjit.dll";
}

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

void apply_identity_trust(SensoryEvent& ev, const ProcessIdentityResolver::CachedIdentity& id) noexcept {
    ev.sha256_hex = id.sha256_hex;
    ev.is_signed = id.is_signed;
    ev.signature_valid = id.signature_valid;
    ev.trusted_publisher = id.trusted_publisher;
    ev.signed_trusted = id.trusted_publisher;
    ev.trust_status = id.trust_status;
}

bool is_windows_system_dll_path(const std::string& path_raw) {
    const std::string p = to_lower_ascii(path_raw);
    return p.find("\\windows\\system32\\") != std::string::npos ||
           p.find("\\windows\\syswow64\\") != std::string::npos ||
           p.find("\\windows\\winsxs\\") != std::string::npos;
}

bool is_writable_user_dll_path(const std::string& path_raw) {
    const std::string p = to_lower_ascii(path_raw);
    return p.find("\\temp\\") != std::string::npos ||
           p.find("\\downloads\\") != std::string::npos ||
           p.find("\\appdata\\") != std::string::npos ||
           p.find("\\users\\public\\") != std::string::npos ||
           p.find("\\programdata\\") != std::string::npos;
}

} // namespace

// ============================================================================
// SysmonEventDecoder
// ============================================================================
bool SysmonEventDecoder::decode_xml(const std::wstring& xml, SysmonEvent& out) noexcept {
    try {
        if (xml.empty()) return false;
        out = SysmonEvent{};
        out.event_id = parse_u32_w(xml_tag_value(xml, L"EventID"));
        if (out.event_id == 0) return false;
        out.record_id = parse_u64_w(xml_tag_value(xml, L"EventRecordID"));
        out.timestamp_unix_ms = clock::now_unix_ms();

        out.process_guid = wide_to_utf8(xml_data_field(xml, L"ProcessGuid"));
        out.process_id = parse_u32_w(xml_data_field(xml, L"ProcessId"));
        out.image = wide_to_utf8(xml_data_field(xml, L"Image"));
        out.parent_process_id = parse_u32_w(xml_data_field(xml, L"ParentProcessId"));
        out.parent_image = wide_to_utf8(xml_data_field(xml, L"ParentImage"));
        out.image_loaded = wide_to_utf8(xml_data_field(xml, L"ImageLoaded"));
        const std::string signed_str = to_lower_ascii(wide_to_utf8(xml_data_field(xml, L"Signed")));
        out.signed_flag = (signed_str == "true" || signed_str == "1");
        out.signature_status = wide_to_utf8(xml_data_field(xml, L"SignatureStatus"));
        out.source_process_guid = wide_to_utf8(xml_data_field(xml, L"SourceProcessGuid"));
        out.source_process_id = parse_u32_w(xml_data_field(xml, L"SourceProcessId"));
        out.source_image = wide_to_utf8(xml_data_field(xml, L"SourceImage"));
        out.target_process_guid = wide_to_utf8(xml_data_field(xml, L"TargetProcessGuid"));
        out.target_process_id = parse_u32_w(xml_data_field(xml, L"TargetProcessId"));
        out.target_image = wide_to_utf8(xml_data_field(xml, L"TargetImage"));
        out.granted_access = wide_to_utf8(xml_data_field(xml, L"GrantedAccess"));
        out.call_trace = wide_to_utf8(xml_data_field(xml, L"CallTrace"));
        out.start_address = wide_to_utf8(xml_data_field(xml, L"StartAddress"));
        out.start_module = wide_to_utf8(xml_data_field(xml, L"StartModule"));
        out.target_filename = wide_to_utf8(xml_data_field(xml, L"TargetFilename"));
        out.target_object = wide_to_utf8(xml_data_field(xml, L"TargetObject"));
        out.reg_details = wide_to_utf8(xml_data_field(xml, L"Details"));
        out.event_type = wide_to_utf8(xml_data_field(xml, L"EventType"));
        out.query_name = wide_to_utf8(xml_data_field(xml, L"QueryName"));
        out.query_results = wide_to_utf8(xml_data_field(xml, L"QueryResults"));
        out.destination_ip = wide_to_utf8(xml_data_field(xml, L"DestinationIp"));
        out.destination_port = static_cast<std::uint16_t>(parse_u32_w(xml_data_field(xml, L"DestinationPort")));
        out.protocol = wide_to_utf8(xml_data_field(xml, L"Protocol"));
        out.tamper_type = wide_to_utf8(xml_data_field(xml, L"Type"));
        out.hashes = wide_to_utf8(xml_data_field(xml, L"Hashes"));
        return true;
    } catch (...) {
        return false;
    }
}

// ============================================================================
// ProcessIdentityResolver
// ============================================================================
std::uint64_t ProcessIdentityResolver::query_live_creation_time_ft(std::uint32_t pid) noexcept {
    if (pid == 0 || pid == 4) return 0;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    FILETIME ct{}, et{}, kt{}, ut{};
    std::uint64_t result = 0;
    if (GetProcessTimes(h, &ct, &et, &kt, &ut)) {
        result = filetime_to_u64(ct);
    }
    CloseHandle(h);
    return result;
}

std::string ProcessIdentityResolver::extract_sha256_from_hashes(const std::string& hashes) noexcept {
    try {
        const auto pos = hashes.find("SHA256=");
        if (pos == std::string::npos) return {};
        const auto start = pos + 7;
        const auto end = hashes.find_first_of(",; ", start);
        const std::string hex = hashes.substr(start, end == std::string::npos ? std::string::npos : (end - start));
        return (hex.size() == 64) ? to_lower_ascii(hex) : std::string{};
    } catch (...) {
        return {};
    }
}

std::uint64_t ProcessIdentityResolver::extract_unknown_frame_address(const std::string& trace_raw) noexcept {
    try {
        if (trace_raw.empty()) return 0;
        const std::string lower = to_lower_ascii(trace_raw);
        const auto pos = lower.find("unknown(");
        if (pos == std::string::npos) return 0;
        auto start = pos + 8;
        const auto end = lower.find(')', start);
        if (end == std::string::npos || end <= start) return 0;
        std::string hex = lower.substr(start, end - start);
        if (hex.rfind("0x", 0) == 0) hex = hex.substr(2);
        return static_cast<std::uint64_t>(std::strtoull(hex.c_str(), nullptr, 16));
    } catch (...) {
        return 0;
    }
}

bool ProcessIdentityResolver::verify_jit_exec_region(std::uint32_t pid, std::uint64_t addr) noexcept {
    if (pid == 0 || addr == 0) return false;
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    const SIZE_T got = VirtualQueryEx(h, reinterpret_cast<LPCVOID>(static_cast<std::uintptr_t>(addr)),
                                      &mbi, sizeof(mbi));
    CloseHandle(h);
    if (got != sizeof(mbi)) return false;
    if (mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE) return false;
    return (mbi.Protect == PAGE_EXECUTE_READ ||
            mbi.Protect == PAGE_EXECUTE_READWRITE ||
            mbi.Protect == PAGE_EXECUTE_WRITECOPY);
}

bool ProcessIdentityResolver::is_verified_clr_jit_frame(bool clr_loaded,
                                                        std::uint32_t src_pid,
                                                        const std::string& call_trace) noexcept {
    if (!clr_loaded) return false;
    const std::uint64_t addr = extract_unknown_frame_address(call_trace);
    if (addr == 0) return false;
    return verify_jit_exec_region(src_pid, addr);
}

bool ProcessIdentityResolver::verify_image_trust_offline(const std::string& path_utf8,
                                                         bool& is_signed,
                                                         bool& sig_valid,
                                                         bool& trusted_pub) noexcept {
    is_signed = false;
    sig_valid = false;
    trusted_pub = false;
    if (path_utf8.empty() || path_utf8 == "System") return false;
    try {
        const std::wstring wpath = utf8_to_wide(path_utf8);
        if (wpath.empty()) return false;
        WINTRUST_FILE_INFO fi{};
        fi.cbStruct = sizeof(fi);
        fi.pcwszFilePath = wpath.c_str();

        WINTRUST_DATA wd{};
        wd.cbStruct = sizeof(wd);
        wd.dwUIChoice = WTD_UI_NONE;
        wd.fdwRevocationChecks = WTD_REVOKE_NONE; // Offline, zero network latency
        wd.dwUnionChoice = WTD_CHOICE_FILE;
        wd.pFile = &fi;
        wd.dwStateAction = WTD_STATEACTION_VERIFY;
        wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

        GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        const LONG status = WinVerifyTrust(nullptr, &policy, &wd);
        wd.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nullptr, &policy, &wd);

        if (status == ERROR_SUCCESS) {
            is_signed = true;
            sig_valid = true;
            trusted_pub = true;
            return true;
        }
        if (status != TRUST_E_NOSIGNATURE) {
            // File carries a signature block, though chain/validity failed.
            is_signed = true;
            sig_valid = false;
            trusted_pub = false;
            return false;
        }

        // Windows 11 OS binaries (svchost.exe, services.exe, lsass.exe, notepad.exe, etc.)
        // are catalog-signed rather than embedded-signed. Verify via CryptCATAdmin offline.
        HCATADMIN cat_admin = nullptr;
        if (!CryptCATAdminAcquireContext(&cat_admin, nullptr, 0)) return false;
        HANDLE hf = CreateFileW(wpath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hf == INVALID_HANDLE_VALUE) {
            CryptCATAdminReleaseContext(cat_admin, 0);
            return false;
        }
        DWORD hash_len = 0;
        CryptCATAdminCalcHashFromFileHandle(hf, &hash_len, nullptr, 0);
        if (hash_len == 0 || hash_len > 128) {
            CloseHandle(hf);
            CryptCATAdminReleaseContext(cat_admin, 0);
            return false;
        }
        std::vector<BYTE> hash(hash_len);
        const BOOL hashed = CryptCATAdminCalcHashFromFileHandle(hf, &hash_len, hash.data(), 0);
        CloseHandle(hf);
        if (!hashed) {
            CryptCATAdminReleaseContext(cat_admin, 0);
            return false;
        }
        HCATINFO cat_info = CryptCATAdminEnumCatalogFromHash(cat_admin, hash.data(), hash_len, 0, nullptr);
        bool cat_ok = false;
        if (cat_info) {
            CATALOG_INFO ci{};
            ci.cbStruct = sizeof(ci);
            if (CryptCATCatalogInfoFromContext(cat_info, &ci, 0)) {
                WINTRUST_CATALOG_INFO wci{};
                wci.cbStruct = sizeof(wci);
                wci.pcwszCatalogFilePath = ci.wszCatalogFile;
                wci.pbCalculatedFileHash = hash.data();
                wci.cbCalculatedFileHash = hash_len;
                std::wstring hash_hex;
                static constexpr wchar_t kHex[] = L"0123456789ABCDEF";
                hash_hex.reserve(hash_len * 2);
                for (BYTE b : hash) {
                    hash_hex.push_back(kHex[(b >> 4) & 0xF]);
                    hash_hex.push_back(kHex[b & 0xF]);
                }
                wci.pcwszMemberTag = hash_hex.c_str();
                WINTRUST_DATA cwd{};
                cwd.cbStruct = sizeof(cwd);
                cwd.dwUIChoice = WTD_UI_NONE;
                cwd.fdwRevocationChecks = WTD_REVOKE_NONE;
                cwd.dwUnionChoice = WTD_CHOICE_CATALOG;
                cwd.pCatalog = &wci;
                cwd.dwStateAction = WTD_STATEACTION_VERIFY;
                cwd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
                const LONG cstat = WinVerifyTrust(nullptr, &policy, &cwd);
                cwd.dwStateAction = WTD_STATEACTION_CLOSE;
                WinVerifyTrust(nullptr, &policy, &cwd);
                cat_ok = (cstat == ERROR_SUCCESS);
            }
            CryptCATAdminReleaseCatalogContext(cat_admin, cat_info, 0);
        }
        CryptCATAdminReleaseContext(cat_admin, 0);
        if (cat_ok) {
            is_signed = true;
            sig_valid = true;
            trusted_pub = true;
            return true;
        }
        return false;
    } catch (...) {
        return false;
    }
}

std::uint32_t ProcessIdentityResolver::record_edge_hit(const std::string& edge_key, std::uint64_t ts_ms) noexcept {
    try {
        std::lock_guard<std::mutex> lock(mu_);
        if (edge_dedup_.size() > 4096) edge_dedup_.clear();
        auto& entry = edge_dedup_[edge_key];
        if (entry.second > 0 && ts_ms >= entry.first && (ts_ms - entry.first) <= 5000ULL) {
            ++entry.second;
            return entry.second;
        }
        entry = { ts_ms, 1U };
        return 1U;
    } catch (...) {
        return 1U;
    }
}

void ProcessIdentityResolver::mark_jit_runtime(const std::string& guid, std::uint32_t pid) noexcept {
    try {
        std::lock_guard<std::mutex> lock(mu_);
        if (!guid.empty()) {
            const auto it = by_guid_.find(guid);
            if (it != by_guid_.end()) it->second.jit_runtime_loaded = true;
        }
        if (pid != 0) {
            if (pid_jit_cache_.size() > 4096) pid_jit_cache_.clear();
            pid_jit_cache_[pid] = true;
        }
    } catch (...) {}
}

std::string make_file_id_cache_key(const std::string& path_utf8) {
    const std::string lower = to_lower_ascii(path_utf8);
    if (lower.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, path_utf8.data(), static_cast<int>(path_utf8.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring wpath(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, path_utf8.data(), static_cast<int>(path_utf8.size()), wpath.data(), n);
    HANDLE h = CreateFileW(wpath.c_str(), FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    BY_HANDLE_FILE_INFORMATION info{};
    const bool ok = GetFileInformationByHandle(h, &info) != FALSE;
    CloseHandle(h);
    if (!ok) return {};
    const std::uint64_t fidx = (static_cast<std::uint64_t>(info.nFileIndexHigh) << 32U) | info.nFileIndexLow;
    const std::uint64_t fsz  = (static_cast<std::uint64_t>(info.nFileSizeHigh) << 32U) | info.nFileSizeLow;
    const std::uint64_t mt   = (static_cast<std::uint64_t>(info.ftLastWriteTime.dwHighDateTime) << 32U) | info.ftLastWriteTime.dwLowDateTime;
    return lower + "|" + std::to_string(info.dwVolumeSerialNumber) + "|" +
           std::to_string(fidx) + "|" + std::to_string(fsz) + "|" + std::to_string(mt);
}

void ProcessIdentityResolver::record_from_eid1(const SysmonEvent& ev) {
    if (ev.process_id == 0) return;
    const std::uint64_t ct = query_live_creation_time_ft(ev.process_id);
    std::string sha = extract_sha256_from_hashes(ev.hashes);
    bool is_signed = false, sig_valid = false, trusted_pub = false;
    const std::string key_path = make_file_id_cache_key(ev.image);
    {
        std::lock_guard<std::mutex> lock(mu_);
        const auto hit = path_trust_cache_.find(key_path);
        if (hit != path_trust_cache_.end()) {
            std::tie(is_signed, sig_valid, trusted_pub, std::ignore) = hit->second;
            if (sha.empty()) sha = std::get<3>(hit->second);
        }
    }
    if (!key_path.empty() && !trusted_pub) {
        (void)verify_image_trust_offline(ev.image, is_signed, sig_valid, trusted_pub);
    }
    TrustStatus ts = TrustStatus::Unknown;
    if (trusted_pub) ts = TrustStatus::TrustedPublisher;
    else if (sig_valid) ts = TrustStatus::SignatureValid;
    else if (is_signed) ts = TrustStatus::Signed;

    std::lock_guard<std::mutex> lock(mu_);
    if (by_guid_.size() > 4096) by_guid_.clear();
    if (by_pid_.size() > 4096) by_pid_.clear();
    if (path_trust_cache_.size() > 4096) path_trust_cache_.clear();
    if (!key_path.empty()) {
        path_trust_cache_[key_path] = std::make_tuple(is_signed, sig_valid, trusted_pub, sha);
    }
    CachedIdentity cid{ ev.process_id, ct, ev.image, sha, is_signed, sig_valid, trusted_pub, ts, false };
    if (const auto jit = pid_jit_cache_.find(ev.process_id); jit != pid_jit_cache_.end()) {
        cid.jit_runtime_loaded = jit->second;
    }
    if (!ev.process_guid.empty()) {
        by_guid_[ev.process_guid] = cid;
    }
    if (ct != 0) {
        by_pid_[ev.process_id] = ct;
    }
}

ProcessIdentityResolver::CachedIdentity ProcessIdentityResolver::resolve(
    const std::string& guid, std::uint32_t pid, const std::string& fallback_image) {
    CachedIdentity res;
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (!guid.empty()) {
            const auto it = by_guid_.find(guid);
            if (it != by_guid_.end()) {
                res = it->second;
                found = true;
                if (res.creation_time_ft == 0 && res.pid != 0) {
                    res.creation_time_ft = query_live_creation_time_ft(res.pid);
                    it->second.creation_time_ft = res.creation_time_ft;
                }
                if (res.image_path.empty()) res.image_path = fallback_image;
            }
        }
        if (!found) {
            res.pid = pid;
            res.image_path = fallback_image;
            if (pid != 0) {
                const auto pit = by_pid_.find(pid);
                if (pit != by_pid_.end() && pit->second != 0) {
                    res.creation_time_ft = pit->second;
                }
            }
        }
        if (pid != 0) {
            const auto jit = pid_jit_cache_.find(pid);
            if (jit != pid_jit_cache_.end() && jit->second) res.jit_runtime_loaded = true;
        }
    }

    if (res.creation_time_ft == 0 && res.pid != 0) {
        res.creation_time_ft = query_live_creation_time_ft(res.pid);
        if (res.creation_time_ft != 0) {
            std::lock_guard<std::mutex> lock(mu_);
            if (by_pid_.size() > 4096) by_pid_.clear();
            by_pid_[res.pid] = res.creation_time_ft;
        }
    }

    // Resolve offline Authenticode trust for image paths not yet cached (eliminates 99% trust=UNKNOWN).
    if (!res.image_path.empty() && res.trust_status == TrustStatus::Unknown) {
        const std::string key_path = make_file_id_cache_key(res.image_path);
        bool cached = false;
        if (!key_path.empty()) {
            std::lock_guard<std::mutex> lock(mu_);
            const auto hit = path_trust_cache_.find(key_path);
            if (hit != path_trust_cache_.end()) {
                std::tie(res.is_signed, res.signature_valid, res.trusted_publisher, std::ignore) = hit->second;
                if (res.sha256_hex.empty()) res.sha256_hex = std::get<3>(hit->second);
                cached = true;
            }
        }
        if (!cached) {
            (void)verify_image_trust_offline(res.image_path, res.is_signed, res.signature_valid, res.trusted_publisher);
            if (!key_path.empty()) {
                std::lock_guard<std::mutex> lock(mu_);
                if (path_trust_cache_.size() > 4096) path_trust_cache_.clear();
                path_trust_cache_[key_path] = std::make_tuple(res.is_signed, res.signature_valid, res.trusted_publisher, res.sha256_hex);
            }
        }
        if (res.trusted_publisher) res.trust_status = TrustStatus::TrustedPublisher;
        else if (res.signature_valid) res.trust_status = TrustStatus::SignatureValid;
        else if (res.is_signed) res.trust_status = TrustStatus::Signed;
        if (!guid.empty()) {
            std::lock_guard<std::mutex> lock(mu_);
            const auto it = by_guid_.find(guid);
            if (it != by_guid_.end()) it->second = res;
        }
    }
    return res;
}

void ProcessIdentityResolver::forget_guid(const std::string& guid) {
    if (guid.empty()) return;
    std::lock_guard<std::mutex> lock(mu_);
    by_guid_.erase(guid);
}

// ============================================================================
// NervusSysmonAdapter
// ============================================================================
SensoryEvent NervusSysmonAdapter::to_sensory_event(
    const SysmonEvent& sev,
    ProcessIdentityResolver& resolver,
    std::uint64_t seq) noexcept {
    SensoryEvent ev;
    ev.sequence = seq;
    ev.timestamp_unix_ms = sev.timestamp_unix_ms;
    ev.received_unix_ms = clock::now_unix_ms();
    ev.monotonic_ns = clock::now_monotonic_ns();
    ev.quality = SensorHealth::Active;
    ev.source_api = "Sysmon-EvtSubscribe";
    ev.is_discrete_impulse = true;
    ev.hard_rule_match = false; // Pure sensory stimulus — let TATARUS/NERVUS evaluate honestly!

    switch (sev.event_id) {
        case 1: { // ProcessCreate
            resolver.record_from_eid1(sev);
            const auto id = resolver.resolve(sev.process_guid, sev.process_id, sev.image);
            ev.sensor = SensorId::Process;
            ev.pid = id.pid;
            ev.parent_pid = sev.parent_process_id;
            ev.creation_time_ft = id.creation_time_ft;
            ev.image_path = sev.image;
            ev.process_name = extract_basename(sev.image);
            apply_identity_trust(ev, id);
            ev.target = extract_basename(sev.parent_image);
            ev.detail = "Sysmon EID 1 ProcessCreate: " + ev.process_name + " (parent=" + ev.target + ")";
            ev.severity_hint = 0.02;
            ev.features[0] = 0.05;
            ev.is_discrete_impulse = false;
            break;
        }
        case 3: { // NetworkConnect
            const auto id = resolver.resolve(sev.process_guid, sev.process_id, sev.image);
            ev.sensor = SensorId::Network;
            ev.pid = id.pid;
            ev.creation_time_ft = id.creation_time_ft;
            ev.image_path = sev.image;
            ev.process_name = extract_basename(sev.image);
            apply_identity_trust(ev, id);
            ev.net_endpoint.valid = !sev.destination_ip.empty();
            ev.net_endpoint.protocol = sev.protocol.empty() ? "TCP" : sev.protocol;
            ev.net_endpoint.ip_version = (sev.destination_ip.find(':') != std::string::npos) ? "IPv6" : "IPv4";
            ev.net_endpoint.remote_ip = sev.destination_ip;
            ev.net_endpoint.remote_port = sev.destination_port;
            ev.target = sev.destination_ip + ":" + std::to_string(sev.destination_port);
            ev.detail = "Sysmon EID 3 NetworkConnect: " + ev.net_endpoint.protocol + " -> " + ev.target;
            ev.severity_hint = 0.14;
            ev.features[2] = 0.28;
            ev.is_discrete_impulse = true;
            break;
        }
        case 5: { // ProcessTerminate
            const auto id = resolver.resolve(sev.process_guid, sev.process_id, sev.image);
            ev.sensor = SensorId::Process;
            ev.pid = id.pid;
            ev.creation_time_ft = id.creation_time_ft;
            ev.image_path = sev.image;
            ev.process_name = extract_basename(sev.image);
            ev.detail = "Sysmon EID 5 ProcessTerminate: " + ev.process_name;
            ev.severity_hint = 0.01;
            ev.features[0] = 0.02;
            ev.is_discrete_impulse = false;
            resolver.forget_guid(sev.process_guid);
            break;
        }
        case 7: { // ImageLoad (DLL) — path + signature-based evaluation + CLR/JIT runtime detection
            if (is_clr_jit_module_path(sev.image_loaded)) {
                resolver.mark_jit_runtime(sev.process_guid, sev.process_id);
            }
            const auto id = resolver.resolve(sev.process_guid, sev.process_id, sev.image);
            ev.sensor = SensorId::MemoryIntegrity;
            ev.pid = id.pid;
            ev.creation_time_ft = id.creation_time_ft;
            ev.image_path = sev.image;
            ev.process_name = extract_basename(sev.image);
            apply_identity_trust(ev, id);
            ev.target = extract_basename(sev.image_loaded);
            const bool sig_ok = is_valid_signature(sev.signed_flag, sev.signature_status);
            ev.is_signed = sev.signed_flag;
            ev.signature_valid = sig_ok;
            if (is_windows_system_dll_path(sev.image_loaded)) {
                ev.detail = "Sysmon EID 7 ImageLoad DLL (System): " + ev.target;
                ev.severity_hint = 0.01;
                ev.features[1] = 0.02;
                ev.is_discrete_impulse = false;
            } else if (is_writable_user_dll_path(sev.image_loaded) && !sig_ok) {
                ev.detail = "Sysmon EID 7 ImageLoad DLL (WritablePath,Unsigned): " + ev.target;
                ev.severity_hint = 0.34;
                ev.features[1] = 0.58;
                ev.is_discrete_impulse = true;
            } else if (is_writable_user_dll_path(sev.image_loaded)) {
                ev.detail = "Sysmon EID 7 ImageLoad DLL (WritablePath,SignedValid): " + ev.target;
                ev.severity_hint = 0.14;
                ev.features[1] = 0.24;
                ev.is_discrete_impulse = false;
            } else {
                ev.detail = "Sysmon EID 7 ImageLoad DLL: " + ev.target;
                ev.severity_hint = 0.06;
                ev.features[1] = 0.12;
                ev.is_discrete_impulse = false;
            }
            break;
        }
        case 8: { // CreateRemoteThread — directed source->target injection impact evidence
            const auto src = resolver.resolve(sev.source_process_guid, sev.source_process_id, sev.source_image);
            const auto tgt = resolver.resolve(sev.target_process_guid, sev.target_process_id, sev.target_image);
            const bool has_src = (src.pid != 0);
            ev.sensor = SensorId::MemoryIntegrity;
            ev.pid = has_src ? src.pid : tgt.pid;
            ev.creation_time_ft = has_src ? src.creation_time_ft : tgt.creation_time_ft;
            ev.image_path = has_src ? sev.source_image : sev.target_image;
            ev.process_name = extract_basename(ev.image_path);
            ev.target_pid = tgt.pid;
            const std::string tgt_name = extract_basename(sev.target_image);
            const std::string src_name = extract_basename(sev.source_image);
            ev.target = tgt_name;
            ev.causal_edge = std::to_string(src.pid) + ":" + src_name + "->" +
                             std::to_string(tgt.pid) + ":" + tgt_name;
            ev.unbacked_calltrace = sev.start_module.empty() && !sev.start_address.empty();
            ev.is_impact_evidence = true;
            ev.detail = "Sysmon EID 8 CreateRemoteThread: edge=" + ev.causal_edge;
            ev.severity_hint = 0.72;
            ev.features[1] = 0.90;
            ev.features[0] = 0.70;
            ev.is_discrete_impulse = true;
            break;
        }
        case 10: { // ProcessAccess — directed source->target edge + CallTrace backing check (NO process allowlist!)
            const auto src = resolver.resolve(sev.source_process_guid, sev.source_process_id, sev.source_image);
            const auto tgt = resolver.resolve(sev.target_process_guid, sev.target_process_id, sev.target_image);
            const bool has_src = (src.pid != 0);
            ev.sensor = SensorId::MemoryIntegrity;
            ev.pid = has_src ? src.pid : tgt.pid;
            ev.creation_time_ft = has_src ? src.creation_time_ft : tgt.creation_time_ft;
            ev.image_path = has_src ? sev.source_image : sev.target_image;
            ev.process_name = extract_basename(ev.image_path);
            apply_identity_trust(ev, has_src ? src : tgt);
            ev.target_pid = tgt.pid;
            const std::string src_name = extract_basename(sev.source_image);
            const std::string tgt_name = extract_basename(sev.target_image);
            ev.target = tgt_name;
            ev.causal_edge = std::to_string(src.pid) + ":" + src_name + "->" +
                             std::to_string(tgt.pid) + ":" + tgt_name;
            const std::uint32_t mask = parse_hex_mask(sev.granted_access);
            // PROCESS_CREATE_THREAD (0x2) | PROCESS_VM_OPERATION (0x8) | PROCESS_VM_WRITE (0x20)
            const bool write_or_thread = (mask & (0x0002u | 0x0008u | 0x0020u)) != 0;
            const bool unbacked = has_unbacked_calltrace(sev.call_trace);
            ev.unbacked_calltrace = unbacked;
            const std::string dedup_key = ev.causal_edge + "|" + sev.granted_access + "|" + (unbacked ? "U" : "B");
            const std::uint32_t repeat_count = resolver.record_edge_hit(dedup_key, sev.timestamp_unix_ms);
            const bool is_repeat = (repeat_count > 1);
            if (write_or_thread && unbacked &&
                ProcessIdentityResolver::is_verified_clr_jit_frame(src.jit_runtime_loaded, src.pid, sev.call_trace)) {
                // Only downgraded when clr/coreclr is loaded AND the concrete UNKNOWN(<addr>) frame
                // address is verified in a committed private executable region (never a blanket exemption!).
                ev.is_impact_evidence = false;
                ev.detail = "Sysmon EID 10 ProcessAccess (UnbackedCallTrace-JIT): edge=" + ev.causal_edge +
                            " access=" + sev.granted_access +
                            (is_repeat ? (" repeat=" + std::to_string(repeat_count)) : "");
                ev.severity_hint = is_repeat ? 0.14 : 0.28;
                ev.features[1] = is_repeat ? 0.22 : 0.44;
                ev.is_discrete_impulse = !is_repeat;
            } else if (write_or_thread && unbacked) {
                // High-signal injection/impact evidence regardless of process name!
                ev.is_impact_evidence = true;
                ev.detail = "Sysmon EID 10 ProcessAccess (UnbackedCallTrace): edge=" + ev.causal_edge +
                            " access=" + sev.granted_access +
                            (is_repeat ? (" repeat=" + std::to_string(repeat_count)) : "");
                ev.severity_hint = is_repeat ? 0.42 : 0.72;
                ev.features[1] = is_repeat ? 0.55 : 0.90;
                ev.features[0] = is_repeat ? 0.30 : 0.55;
                ev.is_discrete_impulse = !is_repeat;
            } else if (write_or_thread) {
                // Capability only (handle mask granted from backed code, no proven mutation/injection).
                ev.is_impact_evidence = false;
                ev.detail = "Sysmon EID 10 ProcessAccess (CapabilityOnly): edge=" + ev.causal_edge +
                            " access=" + sev.granted_access +
                            (is_repeat ? (" repeat=" + std::to_string(repeat_count)) : "");
                ev.severity_hint = is_repeat ? 0.10 : 0.22;
                ev.features[1] = is_repeat ? 0.16 : 0.38;
                ev.is_discrete_impulse = !is_repeat;
            } else {
                ev.is_impact_evidence = false;
                ev.detail = "Sysmon EID 10 ProcessAccess (Routine): edge=" + ev.causal_edge +
                            " access=" + sev.granted_access;
                ev.severity_hint = 0.02;
                ev.features[1] = 0.04;
                ev.is_discrete_impulse = false;
            }
            break;
        }
        case 11: { // FileCreate — track executable/script drops in writable paths as mutation evidence
            const auto id = resolver.resolve(sev.process_guid, sev.process_id, sev.image);
            ev.sensor = SensorId::Persistence;
            ev.pid = id.pid;
            ev.creation_time_ft = id.creation_time_ft;
            ev.image_path = sev.image;
            ev.process_name = extract_basename(sev.image);
            apply_identity_trust(ev, id);
            ev.target = sev.target_filename;
            const bool writable = is_writable_user_dll_path(sev.target_filename);
            const bool exec_drop = is_executable_or_script_path(sev.target_filename);
            if (writable && exec_drop) {
                ev.is_impact_evidence = true;
                ev.detail = "Sysmon EID 11 FileCreate (WritableExecDrop): " + sev.target_filename;
                ev.severity_hint = 0.36;
                ev.features[5] = 0.50;
                ev.features[0] = 0.32;
                ev.is_discrete_impulse = true;
            } else {
                ev.is_impact_evidence = false;
                ev.detail = "Sysmon EID 11 FileCreate: " + sev.target_filename;
                ev.severity_hint = 0.05;
                ev.features[5] = 0.08;
                ev.is_discrete_impulse = false;
            }
            break;
        }
        case 12:
        case 13:
        case 14: { // RegistryEvent — persistence mutation detection
            const auto id = resolver.resolve(sev.process_guid, sev.process_id, sev.image);
            ev.sensor = SensorId::Persistence;
            ev.pid = id.pid;
            ev.creation_time_ft = id.creation_time_ft;
            ev.image_path = sev.image;
            ev.process_name = extract_basename(sev.image);
            apply_identity_trust(ev, id);
            ev.target = sev.target_object;
            const bool persist = is_persistence_registry_path(sev.event_id, sev.target_object);
            if (persist) {
                ev.is_impact_evidence = true;
                ev.detail = "Sysmon EID " + std::to_string(sev.event_id) +
                            " RegistryPersistence (" + sev.event_type + "): " + sev.target_object;
                ev.severity_hint = 0.42;
                ev.features[5] = 0.62;
                ev.is_discrete_impulse = true;
            } else {
                ev.is_impact_evidence = false;
                ev.detail = "Sysmon EID " + std::to_string(sev.event_id) +
                            " RegistryEvent: " + sev.target_object;
                ev.severity_hint = 0.03;
                ev.features[5] = 0.05;
                ev.is_discrete_impulse = false;
            }
            break;
        }
        case 22: { // DNSEvent — enriches network context
            const auto id = resolver.resolve(sev.process_guid, sev.process_id, sev.image);
            ev.sensor = SensorId::Network;
            ev.pid = id.pid;
            ev.creation_time_ft = id.creation_time_ft;
            ev.image_path = sev.image;
            ev.process_name = extract_basename(sev.image);
            ev.target = sev.query_name;
            ev.detail = "Sysmon EID 22 DNSQuery: " + sev.query_name;
            ev.severity_hint = 0.06;
            ev.features[2] = 0.12;
            ev.is_discrete_impulse = false;
            break;
        }
        case 23:
        case 26: { // FileDelete / FileDeleteDetected — low-severity observation ONLY (NEVER Tamper/recovery_tamper!)
            const auto id = resolver.resolve(sev.process_guid, sev.process_id, sev.image);
            ev.sensor = SensorId::Process;
            ev.pid = id.pid;
            ev.creation_time_ft = id.creation_time_ft;
            ev.image_path = sev.image;
            ev.process_name = extract_basename(sev.image);
            ev.target = sev.target_filename;
            ev.is_impact_evidence = false;
            ev.detail = "Sysmon EID " + std::to_string(sev.event_id) +
                        " FileDelete: " + sev.target_filename;
            ev.severity_hint = 0.03;
            ev.features[0] = 0.05;
            ev.is_discrete_impulse = false;
            break;
        }
        case 25: { // ProcessTampering — critical integrity impact evidence
            const auto id = resolver.resolve(sev.process_guid, sev.process_id, sev.image);
            ev.sensor = SensorId::MemoryIntegrity;
            ev.pid = id.pid;
            ev.creation_time_ft = id.creation_time_ft;
            ev.image_path = sev.image;
            ev.process_name = extract_basename(sev.image);
            ev.is_impact_evidence = true;
            ev.detail = "Sysmon EID 25 ProcessTampering: type=" + sev.tamper_type;
            ev.severity_hint = 0.78;
            ev.features[1] = 0.95;
            ev.features[6] = 0.85;
            ev.is_discrete_impulse = true;
            break;
        }
        default:
            ev.sensor = SensorId::Process;
            ev.detail = "Sysmon EID " + std::to_string(sev.event_id);
            break;
    }
    return ev;
}

// ============================================================================
// TelemetryQualityMonitor
// ============================================================================
void TelemetryQualityMonitor::set_sysmon_health(SensorHealth h, std::string note) {
    health_.store(h);
    std::lock_guard<std::mutex> lock(note_mu_);
    note_ = std::move(note);
}

void TelemetryQualityMonitor::record_sysmon_event(bool ok) noexcept {
    if (ok) sysmon_events_.fetch_add(1);
    else decode_errors_.fetch_add(1);
}

void TelemetryQualityMonitor::record_render_error() noexcept {
    render_errors_.fetch_add(1);
}

void TelemetryQualityMonitor::record_bus_drop() noexcept {
    bus_dropped_.fetch_add(1);
}

std::string TelemetryQualityMonitor::note() const {
    std::lock_guard<std::mutex> lock(note_mu_);
    return note_;
}

FusionStats TelemetryQualityMonitor::snapshot() const noexcept {
    FusionStats fs;
    fs.sysmon_events = sysmon_events_.load();
    fs.render_errors = render_errors_.load();
    fs.decode_errors = decode_errors_.load();
    fs.bus_dropped = bus_dropped_.load();
    return fs;
}

// ============================================================================
// SensorFusionEngine
// ============================================================================
bool SensorFusionEngine::publish_polling(const SensoryEvent& ev) noexcept {
    polling_count_.fetch_add(1);
    if (!bus_.publish(ev)) {
        dropped_count_.fetch_add(1);
        return false;
    }
    return true;
}

bool SensorFusionEngine::publish_sysmon(const SensoryEvent& ev) noexcept {
    sysmon_count_.fetch_add(1);
    if (!bus_.publish(ev)) {
        dropped_count_.fetch_add(1);
        return false;
    }
    return true;
}

// ============================================================================
// SysmonEventReader
// ============================================================================
SysmonEventReader::SysmonEventReader(core::NativeEventBus& bus, SensorFusionEngine& fusion) noexcept
    : bus_(bus), fusion_(fusion) {}

SysmonEventReader::~SysmonEventReader() noexcept {
    stop();
}

unsigned long __stdcall SysmonEventReader::callback_trampoline(
    int action, void* user_context, void* event_handle) noexcept {
    auto* self = static_cast<SysmonEventReader*>(user_context);
    if (!self || !self->active_.load()) return ERROR_SUCCESS;
    if (action == EvtSubscribeActionDeliver && event_handle != nullptr) {
        self->handle_event(event_handle);
    } else if (action == EvtSubscribeActionError) {
        self->monitor_.record_render_error();
    }
    return ERROR_SUCCESS;
}

void SysmonEventReader::handle_event(void* event_handle) noexcept {
    try {
        DWORD buf_used = 0;
        DWORD prop_count = 0;
        EvtRender(nullptr, static_cast<EVT_HANDLE>(event_handle), EvtRenderEventXml, 0, nullptr, &buf_used, &prop_count);
        if (buf_used == 0 || buf_used > 262144) {
            monitor_.record_render_error();
            return;
        }
        std::vector<wchar_t> buf(buf_used / sizeof(wchar_t) + 2, L'\0');
        if (!EvtRender(nullptr, static_cast<EVT_HANDLE>(event_handle), EvtRenderEventXml,
                       buf_used, buf.data(), &buf_used, &prop_count)) {
            monitor_.record_render_error();
            return;
        }
        SysmonEvent sev;
        if (!SysmonEventDecoder::decode_xml(std::wstring(buf.data()), sev)) {
            monitor_.record_sysmon_event(false);
            return;
        }
        monitor_.record_sysmon_event(true);
        events_received_.fetch_add(1);
        const SensoryEvent ev = NervusSysmonAdapter::to_sensory_event(sev, resolver_, seq_.fetch_add(1));
        if (!fusion_.publish_sysmon(ev)) {
            monitor_.record_bus_drop();
        }
    } catch (...) {
        monitor_.record_render_error();
    }
}

bool SysmonEventReader::start() noexcept {
    if (active_.load()) return true;
    static constexpr const wchar_t* kChannel = L"Microsoft-Windows-Sysmon/Operational";
    static constexpr const wchar_t* kQuery =
        L"*[System[(EventID=1 or EventID=3 or EventID=5 or EventID=7 or EventID=8 or EventID=10 "
        L"or EventID=11 or EventID=12 or EventID=13 or EventID=14 or EventID=22 or EventID=23 "
        L"or EventID=25 or EventID=26)]]";

    active_.store(true);
    EVT_HANDLE h = EvtSubscribe(
        nullptr,
        nullptr,
        kChannel,
        kQuery,
        nullptr,
        this,
        reinterpret_cast<EVT_SUBSCRIBE_CALLBACK>(callback_trampoline),
        EvtSubscribeToFutureEvents);

    if (!h) {
        active_.store(false);
        const DWORD err = GetLastError();
        if (err == ERROR_EVT_CHANNEL_NOT_FOUND) {
            monitor_.set_sysmon_health(SensorHealth::Unavailable,
                                       "Sysmon Operational channel not found (not installed)");
        } else if (err == ERROR_ACCESS_DENIED) {
            monitor_.set_sysmon_health(SensorHealth::Unavailable,
                                       "Sysmon EvtSubscribe access denied (requires Administrator)");
        } else {
            monitor_.set_sysmon_health(SensorHealth::Error,
                                       "Sysmon EvtSubscribe failed with Win32 error " + std::to_string(err));
        }
        return false;
    }

    subscription_handle_ = h;
    monitor_.set_sysmon_health(SensorHealth::Active,
                               "Real-time Sysmon bridge active (EID 1,3,5,7,8,10,11,12-14,22,23,25,26 via EvtSubscribe)");
    return true;
}

void SysmonEventReader::stop() noexcept {
    active_.store(false);
    if (subscription_handle_) {
        EvtClose(static_cast<EVT_HANDLE>(subscription_handle_));
        subscription_handle_ = nullptr;
    }
}

} // namespace sentinel::sensors
