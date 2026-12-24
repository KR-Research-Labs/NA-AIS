#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace atlas::safety {

[[nodiscard]] inline bool is_allowed_target_pid(std::uint32_t candidate_pid,
                                                std::uint32_t owned_child_pid) noexcept {
    return candidate_pid != 0 && candidate_pid != 4 && candidate_pid == owned_child_pid;
}

// Strict RFC 1918 + loopback check (fixed: 172.16.0.0/12 ONLY, not all 172.*!)
[[nodiscard]] inline bool is_allowed_receiver_ip(std::string_view ip) noexcept {
    if (ip == "127.0.0.1" || ip == "::1") return true;
    if (ip.rfind("10.", 0) == 0) return true;
    if (ip.rfind("192.168.", 0) == 0) return true;
    if (ip.rfind("172.", 0) == 0) {
        const auto dot2 = ip.find('.', 4);
        if (dot2 == std::string_view::npos || dot2 <= 4) return false;
        int second = 0;
        for (std::size_t i = 4; i < dot2; ++i) {
            const char c = ip[i];
            if (c < '0' || c > '9') return false;
            second = second * 10 + (c - '0');
        }
        return second >= 16 && second <= 31;
    }
    return false;
}

[[nodiscard]] inline std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

} // namespace atlas::safety
