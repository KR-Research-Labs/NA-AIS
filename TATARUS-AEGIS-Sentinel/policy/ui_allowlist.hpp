#pragma once

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <vector>

namespace sentinel::policy {

struct AllowlistEntry final {
    std::string sha256_hex;       // 64 lowercase hex chars
    std::string normalized_path;  // lowercase, '\\' separators
    std::string process_name;
    std::string reason;
    std::uint64_t timestamp_unix_ms = 0;
};

enum class AllowlistLoadStatus {
    LoadedAuthenticated,
    LoadedUnauthenticated,
    MissingEmpty,
    InvalidOrTampered
};

// Persistent SHA-256 + path bound allowlist controlled via authenticated Admin UI actions.
// Never matches by process name alone.
class UiAllowlist final {
public:
    explicit UiAllowlist(std::filesystem::path json_path = {},
                         std::vector<std::uint8_t> hmac_key = {});

    void configure(std::filesystem::path json_path, std::vector<std::uint8_t> hmac_key = {});

    [[nodiscard]] AllowlistLoadStatus load(std::string* err_out = nullptr);
    [[nodiscard]] bool save(std::string* err_out = nullptr) const;

    // Adds or updates an entry bound strictly to (sha256_hex + path).
    // Returns false if sha256 is not 64 hex chars or path is empty.
    [[nodiscard]] bool add_entry(const std::string& sha256_hex,
                                 const std::string& path,
                                 const std::string& process_name,
                                 const std::string& reason,
                                 std::uint64_t timestamp_unix_ms,
                                 std::string* err_out = nullptr);

    [[nodiscard]] bool remove_entry(const std::string& sha256_hex,
                                    const std::string& path,
                                    std::string* err_out = nullptr);

    [[nodiscard]] bool is_allowed(const std::string& sha256_hex,
                                  const std::string& path) const noexcept;

    [[nodiscard]] std::vector<AllowlistEntry> entries() const;
    [[nodiscard]] std::size_t size() const noexcept;
    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

    [[nodiscard]] static std::string normalize_path(const std::string& raw);
    [[nodiscard]] static std::string normalize_sha256(const std::string& raw);
    [[nodiscard]] static bool is_valid_sha256_hex(const std::string& raw) noexcept;

private:
    bool save_locked(std::string* err_out) const;
    std::string serialize_locked() const;
    std::filesystem::path hmac_path() const;

    mutable std::mutex mutex_;
    std::filesystem::path path_;
    std::vector<std::uint8_t> hmac_key_;
    std::vector<AllowlistEntry> entries_;
};

} // namespace sentinel::policy
