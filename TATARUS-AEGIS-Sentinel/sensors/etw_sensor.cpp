#include "etw_sensor.hpp"
#include "../core/sentinel_clock.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>

#include <cstring>
#include <vector>

namespace sentinel::sensors {

namespace {

// Microsoft-Windows-Kernel-Process provider GUID
// {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
const GUID kKernelProcessProviderGuid = {
    0x22FB2CD6, 0x0E7B, 0x422B, { 0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16 }
};

constexpr const wchar_t* kSessionName = L"TatarusAegisSentinelProcessETW";

struct EtwCallbackCtx final {
    core::NativeEventBus* bus = nullptr;
    std::atomic<std::uint64_t>* events_received = nullptr;
    std::atomic<std::uint64_t>* seq = nullptr;
};

EtwCallbackCtx g_cb_ctx;

void WINAPI etw_event_record_callback(PEVENT_RECORD record) {
    if (!record || !g_cb_ctx.bus) return;
    const USHORT event_id = record->EventHeader.EventDescriptor.Id;
    // Event ID 1 = ProcessStart, Event ID 2 = ProcessStop
    if (event_id != 1 && event_id != 2) return;

    SensoryEvent ev;
    ev.sequence = g_cb_ctx.seq->fetch_add(1);
    // Convert real ETW FILETIME (100-ns since 1601-01-01) to Unix ms instead of using receive time
    const std::uint64_t ft = static_cast<std::uint64_t>(record->EventHeader.TimeStamp.QuadPart);
    constexpr std::uint64_t kEpochDiff100ns = 116444736000000000ULL;
    ev.timestamp_unix_ms = (ft > kEpochDiff100ns) ? ((ft - kEpochDiff100ns) / 10000ULL) : clock::now_unix_ms();
    ev.received_unix_ms = clock::now_unix_ms();
    ev.monotonic_ns = clock::now_monotonic_ns();
    ev.sensor = SensorId::Process;
    ev.quality = SensorHealth::Active;
    ev.pid = record->EventHeader.ProcessId;
    ev.source_api = "ETW:Microsoft-Windows-Kernel-Process";
    ev.detail = (event_id == 1) ? "ETW ProcessStart event" : "ETW ProcessStop event";
    ev.severity_hint = (event_id == 1) ? 0.12 : 0.02;
    ev.features[0] = ev.severity_hint;

    g_cb_ctx.events_received->fetch_add(1);
    (void)g_cb_ctx.bus->publish(std::move(ev));
}

std::vector<std::uint8_t> make_trace_properties() {
    const std::size_t name_bytes = (std::wcslen(kSessionName) + 1) * sizeof(wchar_t);
    const std::size_t total = sizeof(EVENT_TRACE_PROPERTIES) + name_bytes;
    std::vector<std::uint8_t> buf(total, 0);
    auto* props = reinterpret_cast<PEVENT_TRACE_PROPERTIES>(buf.data());
    props->Wnode.BufferSize = static_cast<ULONG>(total);
    props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props->Wnode.ClientContext = 1; // QPC monotonic clock
    props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    std::memcpy(buf.data() + props->LoggerNameOffset, kSessionName, name_bytes);
    return buf;
}

} // namespace

EtwProcessSensor::EtwProcessSensor(core::NativeEventBus& bus) : bus_(bus) {}

EtwProcessSensor::~EtwProcessSensor() {
    stop();
}

bool EtwProcessSensor::start() {
    if (running_.load()) return true;

    // Clean up any stale session with the same name first
    auto stop_props_buf = make_trace_properties();
    ControlTraceW(0, kSessionName, reinterpret_cast<PEVENT_TRACE_PROPERTIES>(stop_props_buf.data()),
                  EVENT_TRACE_CONTROL_STOP);

    auto start_props_buf = make_trace_properties();
    TRACEHANDLE session = 0;
    const ULONG st = StartTraceW(&session, kSessionName,
                                 reinterpret_cast<PEVENT_TRACE_PROPERTIES>(start_props_buf.data()));
    if (st != ERROR_SUCCESS) {
        health_.store(SensorHealth::Unavailable);
        if (st == ERROR_ACCESS_DENIED) {
            status_note_ = "ETW requires Administrator privileges (ERROR_ACCESS_DENIED); 250ms polling active";
        } else {
            status_note_ = "ETW StartTraceW failed with Win32 error " + std::to_string(st);
        }
        return false;
    }
    session_handle_ = static_cast<std::uint64_t>(session);

    const ULONG en_st = EnableTraceEx2(
        session, &kKernelProcessProviderGuid, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        TRACE_LEVEL_INFORMATION, 0x10 /* WINEVENT_KEYWORD_PROCESS */, 0, 0, nullptr);
    if (en_st != ERROR_SUCCESS) {
        ControlTraceW(session, nullptr, reinterpret_cast<PEVENT_TRACE_PROPERTIES>(stop_props_buf.data()),
                      EVENT_TRACE_CONTROL_STOP);
        session_handle_ = 0;
        health_.store(SensorHealth::Error);
        status_note_ = "ETW EnableTraceEx2 failed with Win32 error " + std::to_string(en_st);
        return false;
    }

    g_cb_ctx.bus = &bus_;
    g_cb_ctx.events_received = &events_received_;
    g_cb_ctx.seq = &seq_;

    EVENT_TRACE_LOGFILEW log{};
    log.LoggerName = const_cast<LPWSTR>(kSessionName);
    log.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    log.EventRecordCallback = etw_event_record_callback;

    const TRACEHANDLE trace = OpenTraceW(&log);
    if (trace == INVALID_PROCESSTRACE_HANDLE) {
        ControlTraceW(session, nullptr, reinterpret_cast<PEVENT_TRACE_PROPERTIES>(stop_props_buf.data()),
                      EVENT_TRACE_CONTROL_STOP);
        session_handle_ = 0;
        health_.store(SensorHealth::Error);
        status_note_ = "ETW OpenTraceW failed with Win32 error " + std::to_string(GetLastError());
        return false;
    }

    trace_handle_ = static_cast<std::uint64_t>(trace);
    running_.store(true);
    health_.store(SensorHealth::Active);
    status_note_ = "Real-time ETW active (Microsoft-Windows-Kernel-Process)";
    worker_ = std::thread(&EtwProcessSensor::trace_thread_main, this);
    return true;
}

void EtwProcessSensor::trace_thread_main() {
    TRACEHANDLE th = static_cast<TRACEHANDLE>(trace_handle_);
    const ULONG rc = ProcessTrace(&th, 1, nullptr, nullptr);
    if (rc != ERROR_SUCCESS && rc != ERROR_CANCELLED) {
        health_.store(SensorHealth::Error);
        status_note_ = "ETW ProcessTrace exited with Win32 error " + std::to_string(rc);
    }
    running_.store(false);
}

void EtwProcessSensor::stop() noexcept {
    if (trace_handle_ != 0) {
        CloseTrace(static_cast<TRACEHANDLE>(trace_handle_));
        trace_handle_ = 0;
    }
    if (session_handle_ != 0) {
        auto props_buf = make_trace_properties();
        ControlTraceW(static_cast<TRACEHANDLE>(session_handle_), nullptr,
                      reinterpret_cast<PEVENT_TRACE_PROPERTIES>(props_buf.data()),
                      EVENT_TRACE_CONTROL_STOP);
        session_handle_ = 0;
    }
    if (worker_.joinable()) {
        worker_.join();
    }
    running_.store(false);
}

} // namespace sentinel::sensors
