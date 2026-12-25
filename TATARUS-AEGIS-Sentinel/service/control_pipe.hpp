#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <thread>

namespace sentinel::ipc {

inline constexpr wchar_t kControlPipeName[] = L"\\\\.\\pipe\\NaAisControl";
// Protected DACL: ONLY LocalSystem (SY) and Builtin Administrators (BA) have full access.
inline constexpr wchar_t kControlPipeSddl[] = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";

enum class ControlAction {
    Invalid,
    Ping,
    Allow,
    Revoke,
    Quarantine,
    Restore,
    Remove,
    Resume
};

struct ControlRequest final {
    ControlAction action = ControlAction::Invalid;
    std::uint32_t pid = 0;
    std::uint64_t creation_time_ft = 0;
    std::string sha256_hex;
    std::string path;
    std::string process_name;
};

struct ControlResponse final {
    bool ok = false;
    std::string detail;
};

// Wire format (single line, max 4096 bytes):
// ACTION|PID|CREATION_TIME_FT|SHA256|PROCESS|PATH
[[nodiscard]] bool parse_control_request(const std::string& line,
                                         ControlRequest& out,
                                         std::string* err_out = nullptr);

[[nodiscard]] const char* to_string(ControlAction action) noexcept;

// Checks whether a process name is a critical protected Windows system process.
[[nodiscard]] bool is_critical_protected_process_name(const std::string& process_name) noexcept;

class ControlPipeServer final {
public:
    using Handler = std::function<ControlResponse(const ControlRequest&)>;

    explicit ControlPipeServer(Handler handler);
    ~ControlPipeServer();

    ControlPipeServer(const ControlPipeServer&) = delete;
    ControlPipeServer& operator=(const ControlPipeServer&) = delete;

    void start();
    void stop();
    [[nodiscard]] bool is_running() const noexcept { return running_.load(); }

private:
    void run_loop();

    Handler handler_;
    std::atomic<bool> running_{false};
    std::thread thread_;
};

} // namespace sentinel::ipc
