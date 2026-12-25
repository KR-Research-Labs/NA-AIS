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
    std::uint64_t policy_version = 0;
    std::string key_id;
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

// Generates an ECDSA P-256 keypair, protects the private key via current-user DPAPI,
// and appends `<key_id>|<pub_blob_hex>` atomically to trusted_pub_keys_path.
[[nodiscard]] bool generate_ecdsa_policy_keypair(const std::filesystem::path& priv_key_dpapi_path,
                                                 const std::filesystem::path& trusted_pub_keys_path,
                                                 std::string& key_id_out,
                                                 std::string& error_out) noexcept;

// Signs policy_json with an Admin DPAPI-protected ECDSA P-256 private key and writes
// `<policy_json>.sig` atomically: `ECDSA-P256-V1|<key_id>|<policy_version>|<sig_hex>`.
[[nodiscard]] bool sign_network_policy_ecdsa(const std::filesystem::path& policy_json_path,
                                             const std::filesystem::path& priv_key_dpapi_path,
                                             std::uint64_t policy_version,
                                             std::string& key_id_out,
                                             std::string& error_out) noexcept;

// Verifies policy_json + `.sig` against trusted_pub_keys_path (supports key rotation)
// and enforces monotonic anti-rollback when rollback_state_path is supplied.
[[nodiscard]] bool load_signed_network_policy(const std::filesystem::path& policy_json_path,
                                              const std::filesystem::path& sig_path,
                                              const std::filesystem::path& trusted_pub_keys_path,
                                              const std::filesystem::path& rollback_state_path,
                                              NetworkPolicy& out,
                                              bool require_signed = true) noexcept;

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
