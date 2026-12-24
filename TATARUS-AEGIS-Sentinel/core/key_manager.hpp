#pragma once

#include "sentinel_types.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <unordered_map>
#include <vector>

namespace sentinel::crypto {

enum class KeyScope : std::uint8_t {
    Test = 0,
    Production = 1
};

enum class KeyLoadStatus : std::uint8_t {
    LoadedExisting = 0,
    CreatedInitial = 1,
    MissingKeyWhenVaultExists = 2, // CRITICAL: refuse to silently replace!
    CorruptedOrUnreadable = 3,
    ScopeMismatch = 4,
    WriteError = 5
};

struct KeyDescriptor final {
    std::uint32_t generation = 0;
    KeyScope scope = KeyScope::Production;
    std::uint64_t created_unix_ms = 0;
    std::string key_id_sha256_prefix; // First 16 hex chars of SHA-256(key) — NEVER the key itself!
    bool dpapi_protected = true;
    bool tpm_backed = false;
};

// Dedicated Key Management component (P0 Section 5)
// - Windows CNG CSPRNG
// - DPAPI-protected versioned key ring with restrictive DACL
// - Distinguishes initial creation from key-loss/corruption events
// - Supports authenticated key rotation keeping previous generations for verification
class KeyManager final {
public:
    KeyManager(std::filesystem::path key_dir, KeyScope scope);

    // Initializes or loads existing key ring.
    // If vault_already_exists is true and no valid key exists, returns MissingKeyWhenVaultExists
    // instead of silently creating a brand-new identity!
    [[nodiscard]] KeyLoadStatus initialize(bool vault_already_exists, std::string& error_out);

    // Rotates to a new generation (gen + 1), keeping old keys in ring for historical verification.
    [[nodiscard]] bool rotate_key(std::uint32_t& new_generation_out, std::string& error_out);

    [[nodiscard]] std::uint32_t active_generation() const noexcept { return active_gen_; }
    [[nodiscard]] const std::vector<std::uint8_t>* key_for_generation(std::uint32_t gen) const noexcept;
    [[nodiscard]] std::vector<std::uint8_t> active_key() const;
    [[nodiscard]] KeyDescriptor active_descriptor() const;
    [[nodiscard]] KeyScope scope() const noexcept { return scope_; }
    [[nodiscard]] static bool is_tpm_available() noexcept;

private:
    bool save_generation_file(std::uint32_t gen, const std::vector<std::uint8_t>& key, std::uint64_t ts_ms) const;
    bool apply_restrictive_dacl(const std::filesystem::path& path) const noexcept;

    std::filesystem::path key_dir_;
    KeyScope scope_;
    std::uint32_t active_gen_ = 0;
    std::unordered_map<std::uint32_t, std::vector<std::uint8_t>> keys_;
    std::unordered_map<std::uint32_t, KeyDescriptor> descriptors_;
};

} // namespace sentinel::crypto
