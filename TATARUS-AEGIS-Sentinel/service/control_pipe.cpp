#include "control_pipe.hpp"

#include "../policy/ui_allowlist.hpp"

#include <windows.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <vector>

namespace sentinel::ipc {

namespace {

std::string lower_ascii(std::string s) {
    for (char& ch : s) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return s;
}

std::vector<std::string> split_pipe(const std::string& s) {
    std::vector<std::string> parts;
    std::size_t start = 0;
    while (true) {
        const auto pos = s.find('|', start);
        if (pos == std::string::npos) {
            parts.push_back(s.substr(start));
            break;
        }
        parts.push_back(s.substr(start, pos - start));
        start = pos + 1;
    }
    return parts;
}

std::string strip_line_end(std::string s) {
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n')) {
        s.pop_back();
    }
    return s;
}

bool contains_control_chars(const std::string& s) noexcept {
    for (unsigned char ch : s) {
        if (ch < 0x20 || ch == 0x7f) return true;
    }
    return false;
}

} // namespace

const char* to_string(ControlAction action) noexcept {
    switch (action) {
        case ControlAction::Ping: return "PING";
        case ControlAction::Allow: return "ALLOW";
        case ControlAction::Revoke: return "REVOKE";
        case ControlAction::Quarantine: return "QUARANTINE";
        case ControlAction::Restore: return "RESTORE";
        case ControlAction::Remove: return "REMOVE";
        case ControlAction::Resume: return "RESUME";
        case ControlAction::Invalid: return "INVALID";
    }
    return "INVALID";
}

bool is_critical_protected_process_name(const std::string& process_name) noexcept {
    const std::string n = lower_ascii(process_name);
    static constexpr const char* kCritical[] = {
        "system", "idle", "registry", "smss.exe", "csrss.exe",
        "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
        "lsaiso.exe", "svchost.exe", "fontdrvhost.exe", "dwm.exe",
        "msmpeng.exe", "na_ais_service.exe", "na_ais_collector.exe",
        "na_ais_watchdog.exe", "sysmon64.exe"
    };
    for (const char* c : kCritical) {
        if (n == c) return true;
    }
    return false;
}

bool parse_control_request(const std::string& raw_line,
                           ControlRequest& out,
                           std::string* err_out) {
    out = ControlRequest{};
    const std::string line = strip_line_end(raw_line);
    if (line.empty() || line.size() > 4096) {
        if (err_out) *err_out = "Request empty or too large";
        return false;
    }
    if (contains_control_chars(line)) {
        if (err_out) *err_out = "Control characters not allowed";
        return false;
    }

    const auto parts = split_pipe(line);
    if (parts.empty()) {
        if (err_out) *err_out = "Malformed request";
        return false;
    }

    const std::string act = parts[0];
    if (act == "PING") {
        out.action = ControlAction::Ping;
        if (out.action == ControlAction::Resume && out.pid == 0) {
        if (err_out) *err_out = "Valid PID required for RESUME";
        return false;
    }

    return true;
    }
    if (parts.size() < 6) {
        if (err_out) *err_out = "Expected 6 pipe-separated fields";
        return false;
    }

    if (act == "ALLOW") out.action = ControlAction::Allow;
    else if (act == "REVOKE") out.action = ControlAction::Revoke;
    else if (act == "QUARANTINE") out.action = ControlAction::Quarantine;
    else if (act == "RESTORE") out.action = ControlAction::Restore;
    else if (act == "REMOVE") out.action = ControlAction::Remove;
    else if (act == "RESUME") out.action = ControlAction::Resume;
    else {
        if (err_out) *err_out = "Unknown control action";
        return false;
    }

    try {
        out.pid = parts[1].empty() ? 0U : static_cast<std::uint32_t>(std::stoul(parts[1]));
        out.creation_time_ft = parts[2].empty() ? 0ULL : std::stoull(parts[2]);
    } catch (...) {
        if (err_out) *err_out = "Invalid numeric PID or creation_time_ft";
        return false;
    }

    out.sha256_hex = policy::UiAllowlist::normalize_sha256(parts[3]);
    out.process_name = parts[4];
    out.path = parts[5];

    if (out.action == ControlAction::Allow ||
        out.action == ControlAction::Revoke ||
        out.action == ControlAction::Quarantine ||
        out.action == ControlAction::Remove) {
        if (!policy::UiAllowlist::is_valid_sha256_hex(out.sha256_hex)) {
            if (err_out) *err_out = "Valid 64-hex SHA-256 required";
            return false;
        }
        if (out.path.empty()) {
            if (err_out) *err_out = "File path required";
            return false;
        }
        if (out.path.find("..") != std::string::npos) {
            if (err_out) *err_out = "Path traversal rejected";
            return false;
        }
    }

    if ((out.action == ControlAction::Quarantine || out.action == ControlAction::Remove) &&
        is_critical_protected_process_name(out.process_name)) {
        if (err_out) *err_out = "Protected critical Windows/NA-AIS process cannot be quarantined or removed";
        return false;
    }

    if (out.action == ControlAction::Restore && out.process_name.empty()) {
        if (err_out) *err_out = "Quarantine ID required for RESTORE";
        return false;
    }

    if (out.action == ControlAction::Resume && out.pid == 0) {
        if (err_out) *err_out = "Valid PID required for RESUME";
        return false;
    }

    return true;
}

ControlPipeServer::ControlPipeServer(Handler handler)
    : handler_(std::move(handler)) {}

ControlPipeServer::~ControlPipeServer() {
    stop();
}

void ControlPipeServer::start() {
    if (running_.exchange(true)) return;
    thread_ = std::thread([this]() { run_loop(); });
}

void ControlPipeServer::stop() {
    if (!running_.exchange(false)) return;
    // Poke our own pipe so ConnectNamedPipe wakes up promptly.
    HANDLE h = CreateFileW(kControlPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        const char ping[] = "PING\n";
        DWORD written = 0;
        WriteFile(h, ping, static_cast<DWORD>(sizeof(ping) - 1), &written, nullptr);
        CloseHandle(h);
    }
    if (thread_.joinable()) {
        thread_.join();
    }
}

void ControlPipeServer::run_loop() {
    while (running_.load()) {
        PSECURITY_DESCRIPTOR sd = nullptr;
        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = FALSE;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                kControlPipeSddl, SDDL_REVISION_1, &sd, nullptr)) {
            sa.lpSecurityDescriptor = sd;
        }

        HANDLE pipe = CreateNamedPipeW(
            kControlPipeName,
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            4,
            4096,
            4096,
            1000,
            sd ? &sa : nullptr);

        if (sd) {
            LocalFree(sd);
        }

        if (pipe == INVALID_HANDLE_VALUE) {
            Sleep(250);
            continue;
        }

        const BOOL connected = ConnectNamedPipe(pipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (connected && running_.load()) {
            std::array<char, 4096> buf{};
            DWORD bytes_read = 0;
            if (ReadFile(pipe, buf.data(), static_cast<DWORD>(buf.size() - 1), &bytes_read, nullptr) &&
                bytes_read > 0) {
                const std::string line(buf.data(), bytes_read);
                ControlRequest req;
                std::string perr;
                ControlResponse resp;
                if (!parse_control_request(line, req, &perr)) {
                    resp.ok = false;
                    resp.detail = perr;
                } else if (req.action == ControlAction::Ping) {
                    resp.ok = true;
                    resp.detail = "PONG";
                } else if (handler_) {
                    resp = handler_(req);
                } else {
                    resp.ok = false;
                    resp.detail = "No handler registered";
                }

                std::string wire = (resp.ok ? "OK|" : "ERR|") + resp.detail + "\n";
                for (char& ch : wire) {
                    if (ch == '\r') ch = ' ';
                }
                if (wire.back() != '\n') wire.push_back('\n');
                DWORD written = 0;
                WriteFile(pipe, wire.data(), static_cast<DWORD>(wire.size()), &written, nullptr);
                FlushFileBuffers(pipe);
            }
        }
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }
}

} // namespace sentinel::ipc
