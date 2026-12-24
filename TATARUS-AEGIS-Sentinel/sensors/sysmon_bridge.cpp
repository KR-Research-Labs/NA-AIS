#include "sysmon_bridge.hpp"
#include "../core/sentinel_clock.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winevt.h>

#include <cstdlib>
#include <string>
#include <vector>

#pragma comment(lib, "wevtapi.lib")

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

bool is_trusted_os_or_av_source(const std::string& path_raw) {
    const std::string p = to_lower_ascii(path_raw);
    static constexpr const char* kTrustedSuffixes[] = {
        "\\windows defender\\msmpeng.exe",
        "\\windows\\system32\\csrss.exe",
        "\\windows\\system32\\lsass.exe",
        "\\windows\\system32\\svchost.exe",
        "\\windows\\system32\\services.exe",
        "\\windows\\system32\\werfault.exe",
        "\\windows\\system32\\conhost.exe",
        "\\windows\\system32\\smss.exe",
        "\\windows\\system32\\wininit.exe",
    };
    for (const char* suf : kTrustedSuffixes) {
        if (p.find(suf) != std::string::npos) return true;
    }
    if (p.find("\\windowsapps\\microsoft.gamingservices_") != std::string::npos) return true;
    return false;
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
        out.source_process_guid = wide_to_utf8(xml_data_field(xml, L"SourceProcessGuid"));
        out.source_process_id = parse_u32_w(xml_data_field(xml, L"SourceProcessId"));
        out.source_image = wide_to_utf8(xml_data_field(xml, L"SourceImage"));
        out.target_process_guid = wide_to_utf8(xml_data_field(xml, L"TargetProcessGuid"));
        out.target_process_id = parse_u32_w(xml_data_field(xml, L"TargetProcessId"));
        out.target_image = wide_to_utf8(xml_data_field(xml, L"TargetImage"));
        out.granted_access = wide_to_utf8(xml_data_field(xml, L"GrantedAccess"));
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

void ProcessIdentityResolver::record_from_eid1(const SysmonEvent& ev) {
    if (ev.process_id == 0) return;
    const std::uint64_t ct = query_live_creation_time_ft(ev.process_id);
    std::lock_guard<std::mutex> lock(mu_);
    if (by_guid_.size() > 4096) by_guid_.clear();
    if (by_pid_.size() > 4096) by_pid_.clear();
    if (!ev.process_guid.empty()) {
        by_guid_[ev.process_guid] = CachedIdentity{ ev.process_id, ct, ev.image };
    }
    if (ct != 0) {
        by_pid_[ev.process_id] = ct;
    }
}

ProcessIdentityResolver::CachedIdentity ProcessIdentityResolver::resolve(
    const std::string& guid, std::uint32_t pid, const std::string& fallback_image) {
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (!guid.empty()) {
            const auto it = by_guid_.find(guid);
            if (it != by_guid_.end()) {
                CachedIdentity res = it->second;
                if (res.creation_time_ft == 0 && res.pid != 0) {
                    res.creation_time_ft = query_live_creation_time_ft(res.pid);
                    it->second.creation_time_ft = res.creation_time_ft;
                }
                if (res.image_path.empty()) res.image_path = fallback_image;
                return res;
            }
        }
        if (pid != 0) {
            const auto pit = by_pid_.find(pid);
            if (pit != by_pid_.end() && pit->second != 0) {
                return CachedIdentity{ pid, pit->second, fallback_image };
            }
        }
    }
    const std::uint64_t ct = query_live_creation_time_ft(pid);
    if (ct != 0 && pid != 0) {
        std::lock_guard<std::mutex> lock(mu_);
        if (by_pid_.size() > 4096) by_pid_.clear();
        by_pid_[pid] = ct;
    }
    return CachedIdentity{ pid, ct, fallback_image };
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
        case 7: { // ImageLoad (DLL) — context-aware path weighting
            const auto id = resolver.resolve(sev.process_guid, sev.process_id, sev.image);
            ev.sensor = SensorId::MemoryIntegrity;
            ev.pid = id.pid;
            ev.creation_time_ft = id.creation_time_ft;
            ev.image_path = sev.image;
            ev.process_name = extract_basename(sev.image);
            ev.target = extract_basename(sev.image_loaded);
            if (is_windows_system_dll_path(sev.image_loaded)) {
                ev.detail = "Sysmon EID 7 ImageLoad DLL (System): " + ev.target;
                ev.severity_hint = 0.01;
                ev.features[1] = 0.02;
                ev.is_discrete_impulse = false;
            } else if (is_writable_user_dll_path(sev.image_loaded)) {
                ev.detail = "Sysmon EID 7 ImageLoad DLL (WritablePath): " + ev.target;
                ev.severity_hint = 0.38;
                ev.features[1] = 0.62;
                ev.is_discrete_impulse = true;
            } else {
                ev.detail = "Sysmon EID 7 ImageLoad DLL: " + ev.target;
                ev.severity_hint = 0.06;
                ev.features[1] = 0.12;
                ev.is_discrete_impulse = false;
            }
            break;
        }
        case 8: { // CreateRemoteThread — high-signal cross-process injection stimulus
            const auto tgt = resolver.resolve(sev.target_process_guid, sev.target_process_id, sev.target_image);
            ev.sensor = SensorId::MemoryIntegrity;
            ev.pid = tgt.pid;
            ev.creation_time_ft = tgt.creation_time_ft;
            ev.image_path = sev.target_image;
            ev.process_name = extract_basename(sev.target_image);
            ev.target = extract_basename(sev.source_image);
            ev.detail = "Sysmon EID 8 CreateRemoteThread: source=" + ev.target + " -> target=" + ev.process_name;
            ev.severity_hint = 0.62;
            ev.features[1] = 0.85;
            ev.features[0] = 0.65;
            ev.is_discrete_impulse = true;
            break;
        }
        case 10: { // ProcessAccess — GrantedAccess bitmask + trusted OS/AV dampening
            const auto tgt = resolver.resolve(sev.target_process_guid, sev.target_process_id, sev.target_image);
            ev.sensor = SensorId::MemoryIntegrity;
            ev.pid = tgt.pid;
            ev.creation_time_ft = tgt.creation_time_ft;
            ev.image_path = sev.target_image;
            ev.process_name = extract_basename(sev.target_image);
            ev.target = extract_basename(sev.source_image);
            const std::uint32_t mask = parse_hex_mask(sev.granted_access);
            // PROCESS_CREATE_THREAD (0x2) | PROCESS_VM_OPERATION (0x8) | PROCESS_VM_WRITE (0x20)
            const bool write_or_thread = (mask & (0x0002u | 0x0008u | 0x0020u)) != 0;
            const bool trusted_src = is_trusted_os_or_av_source(sev.source_image);
            if (trusted_src || !write_or_thread) {
                ev.detail = "Sysmon EID 10 ProcessAccess (Routine): source=" + ev.target +
                            " -> target=" + ev.process_name + " access=" + sev.granted_access;
                ev.severity_hint = 0.01;
                ev.features[1] = 0.02;
                ev.is_discrete_impulse = false;
            } else {
                ev.detail = "Sysmon EID 10 ProcessAccess (WriteOrThread): source=" + ev.target +
                            " -> target=" + ev.process_name + " access=" + sev.granted_access;
                ev.severity_hint = 0.34;
                ev.features[1] = 0.58;
                ev.is_discrete_impulse = true;
            }
            break;
        }
        case 25: { // ProcessTampering — critical integrity stimulus
            const auto id = resolver.resolve(sev.process_guid, sev.process_id, sev.image);
            ev.sensor = SensorId::MemoryIntegrity;
            ev.pid = id.pid;
            ev.creation_time_ft = id.creation_time_ft;
            ev.image_path = sev.image;
            ev.process_name = extract_basename(sev.image);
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
        L"*[System[(EventID=1 or EventID=3 or EventID=5 or EventID=7 or EventID=8 or EventID=10 or EventID=25)]]";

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
                               "Real-time Sysmon bridge active (EID 1,3,5,7,8,10,25 via EvtSubscribe)");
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
