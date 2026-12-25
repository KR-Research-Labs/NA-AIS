#pragma once

#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <unordered_set>
#include <vector>

namespace sentinel::config {

enum class PolicyLoadStatus : std::uint8_t {
    Missing = 0,
    ValidAuthenticated = 1,
    ValidUnauthenticatedPilot = 2,
    InvalidOrTampered = 3
};

struct NetworkPolicy final {
    bool enabled = true;
    std::string schema_version;
    PolicyLoadStatus status = PolicyLoadStatus::Missing;
    std::unordered_set<std::uint16_t> blocked_ports;
    std::vector<std::string> blocked_ips;
    std::string source_path;
    std::string error_detail;
};

// Loads persistent network policy with strict schema/brace/range validation
// and HMAC-SHA256 authentication via `<path>.hmac`.
// When require_authenticated is true (mandatory in Protect/Containment mode),
// missing HMAC sidecar or empty key fails closed with InvalidOrTampered.
[[nodiscard]] bool load_network_policy(const std::filesystem::path& path,
                                       NetworkPolicy& out,
                                       std::span<const std::uint8_t> hmac_key = {},
                                       bool require_authenticated = false) noexcept;

[[nodiscard]] inline const char* to_string(PolicyLoadStatus s) noexcept {
    switch (s) {
        case PolicyLoadStatus::Missing: return "MISSING";
        case PolicyLoadStatus::ValidAuthenticated: return "VALID_AUTHENTICATED";
        case PolicyLoadStatus::ValidUnauthenticatedPilot: return "VALID_UNAUTHENTICATED_PILOT";
        case PolicyLoadStatus::InvalidOrTampered: return "INVALID_OR_TAMPERED";
    }
    return "MISSING";
}

} // namespace sentinel::config
