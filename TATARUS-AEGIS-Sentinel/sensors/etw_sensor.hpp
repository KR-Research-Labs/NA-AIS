#pragma once

#include "../core/event_bus.hpp"
#include "../core/sentinel_types.hpp"

#include <atomic>
#include <cstdint>
#include <string>
#include <thread>

namespace sentinel::sensors {

// Real native Windows ETW Process Sensor (Microsoft-Windows-Kernel-Process)
// - Subscribes via StartTraceW / EnableTraceEx2 / OpenTraceW / ProcessTrace
// - Publishes real-time process start/stop events directly into NativeEventBus
// - Gracefully reports Unavailable/ERROR_ACCESS_DENIED when non-elevated (NEVER fabricates telemetry!)
class EtwProcessSensor final {
public:
    explicit EtwProcessSensor(core::NativeEventBus& bus);
    ~EtwProcessSensor();
    EtwProcessSensor(const EtwProcessSensor&) = delete;
    EtwProcessSensor& operator=(const EtwProcessSensor&) = delete;

    // Attempts to start the real ETW trace session.
    // Returns false when Administrator privileges are missing or session start fails.
    [[nodiscard]] bool start();
    void stop() noexcept;

    [[nodiscard]] bool is_running() const noexcept { return running_.load(); }
    [[nodiscard]] SensorHealth health() const noexcept { return health_.load(); }
    [[nodiscard]] std::uint64_t events_received() const noexcept { return events_received_.load(); }
    [[nodiscard]] const std::string& status_note() const noexcept { return status_note_; }

private:
    void trace_thread_main();

    core::NativeEventBus& bus_;
    std::atomic<bool> running_{false};
    std::atomic<SensorHealth> health_{SensorHealth::Inactive};
    std::atomic<std::uint64_t> events_received_{0};
    std::atomic<std::uint64_t> seq_{1};
    std::uint64_t session_handle_ = 0;
    std::uint64_t trace_handle_ = 0;
    std::thread worker_;
    std::string status_note_ = "ETW not started";
};

} // namespace sentinel::sensors
