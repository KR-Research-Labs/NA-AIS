#pragma once

#include "../core/key_manager.hpp"
#include "../core/sentinel_types.hpp"

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <span>
#include <string>
#include <vector>

namespace sentinel::forensics {

struct VaultRecord final {
    std::uint64_t sequence = 0;
    std::uint32_t key_generation = 1;
    std::uint64_t timestamp_unix_ms = 0;
    std::uint64_t received_unix_ms = 0;
    std::string event_type;
    std::string payload_json;
    std::string prev_hash_hex;
    std::string record_hash_hex;
    std::string hmac_hex;
};

struct VaultVerifyResult final {
    bool valid = false;
    std::uint64_t records_checked = 0;
    std::uint64_t sequence_gaps = 0;
    std::uint64_t duplicate_sequences = 0;
    std::uint64_t hash_mismatches = 0;
    std::uint64_t hmac_mismatches = 0;
    std::uint64_t truncated_lines = 0;
    std::uint64_t last_sequence = 0;
    std::uint32_t last_key_generation = 1;
    std::string last_hash_hex;
    std::string first_error;
};

struct VaultCheckpoint final {
    std::uint64_t sequence = 0;
    std::uint32_t key_generation = 1;
    std::uint64_t timestamp_unix_ms = 0;
    std::string head_hash_hex;
    std::string checkpoint_hmac_hex;
};

enum class VaultOpenStatus : std::uint8_t {
    OpenedNew = 0,
    ResumedVerified = 1,
    CorruptedPreserved = 2, // CRITICAL: existing vault untouched; recovery required!
    IoError = 3
};

class EvidenceVault final {
public:
    explicit EvidenceVault(std::vector<std::uint8_t> hmac_key, std::uint32_t key_generation = 1);

    [[nodiscard]] static std::vector<std::uint8_t> generate_key();

    // Restart-safe persistent open:
    // - Verifies ALL existing records on disk using KeyManager (supports key rotations!)
    // - Restores next monotonic sequence AND exact head_hash_hex
    // - Verifies checkpoint if present to detect rollback/truncation
    // - If corrupted: preserves existing file and returns CorruptedPreserved!
    [[nodiscard]] VaultOpenStatus open_persistent(const std::filesystem::path& vault_path,
                                                    const crypto::KeyManager& keys,
                                                    VaultVerifyResult& verify_out);

    // Appends a record linked by SHA-256 chain + HMAC-SHA256.
    // Thread-safe. When persistent path is active, flushes atomically with FlushFileBuffers.
    [[nodiscard]] VaultRecord append(std::uint64_t timestamp_unix_ms,
                                     std::string_view event_type,
                                     std::string_view payload_json,
                                     std::uint64_t received_unix_ms = 0);

    // Rotates active key generation and appends a signed KEY_ROTATION bridge record.
    [[nodiscard]] bool rotate_key(crypto::KeyManager& keys, std::string& error_out);

    // Verifies the entire in-memory chain.
    [[nodiscard]] VaultVerifyResult verify_all() const;

    // Creates and persists an authenticated checkpoint file alongside vault.jsonl.
    [[nodiscard]] VaultCheckpoint create_and_save_checkpoint(bool* saved_ok = nullptr) const;
    [[nodiscard]] VaultCheckpoint create_checkpoint() const;

    // Automatic segment rotation (default 0 = disabled; service sets 100 MiB).
    // Rotated segment keeps intact chain; new active vault starts at seq=1 with a signed
    // VAULT_ROTATION_ANCHOR record linking prev_segment, prev_seq, and prev_head_hash.
    void set_max_segment_bytes(std::uint64_t bytes) noexcept;
    [[nodiscard]] std::uint64_t rotation_count() const noexcept;

    // Exports an HMAC-authenticated checkpoint pin JSON (for off-host/NAS mirroring).
    [[nodiscard]] bool export_offhost_pin(const std::filesystem::path& pin_path) const;
    // Independently verifies an exported offhost_pin.json HMAC with the supplied key.
    [[nodiscard]] static bool verify_offhost_pin(const std::filesystem::path& pin_path,
                                                 std::span<const std::uint8_t> key,
                                                 VaultCheckpoint* cp_out = nullptr);

    [[nodiscard]] bool save_jsonl(const std::filesystem::path& path) const;
    [[nodiscard]] static bool append_jsonl_line(const std::filesystem::path& path, const VaultRecord& rec);

    // Independent on-disk verifier (supports both single key and KeyManager multi-gen)
    [[nodiscard]] static VaultVerifyResult verify_jsonl_file(const std::filesystem::path& path,
                                                             std::span<const std::uint8_t> key);
    [[nodiscard]] static VaultVerifyResult verify_jsonl_with_keys(const std::filesystem::path& path,
                                                                  const crypto::KeyManager& keys);
    // Multi-segment archive verifier: walks VAULT_ROTATION_ANCHOR links backwards across
    // all archived segments, detects missing/tampered predecessors, and verifies prev_seq/prev_head.
    [[nodiscard]] static VaultVerifyResult verify_segment_chain(const std::filesystem::path& active_path,
                                                                std::span<const std::uint8_t> key,
                                                                std::size_t* segments_checked_out = nullptr);
    [[nodiscard]] static VaultVerifyResult verify_segment_chain_with_keys(const std::filesystem::path& active_path,
                                                                          const crypto::KeyManager& keys,
                                                                          std::size_t* segments_checked_out = nullptr);
    [[nodiscard]] static bool verify_checkpoint_file(const std::filesystem::path& cp_path,
                                                     const crypto::KeyManager& keys,
                                                     VaultCheckpoint& cp_out);

    [[nodiscard]] std::uint64_t count() const noexcept;
    [[nodiscard]] std::uint64_t next_sequence() const noexcept;
    [[nodiscard]] std::uint32_t key_generation() const noexcept;
    [[nodiscard]] std::string head_hash() const;
    [[nodiscard]] const std::vector<VaultRecord>& records() const noexcept { return records_; }

private:
    static std::string canonical_body(const VaultRecord& rec);
    static std::string format_record_jsonl(const VaultRecord& rec);
    static bool parse_record_jsonl(const std::string& line, VaultRecord& rec);
    static bool write_line_durable(const std::filesystem::path& path, const std::string& line);
    bool save_checkpoint_locked() const;

    mutable std::mutex mutex_;
    std::vector<std::uint8_t> key_;
    std::uint32_t key_gen_ = 1;
    std::filesystem::path vault_path_;
    std::filesystem::path checkpoint_path_;
    bool persistent_ = false;
    bool recovery_locked_ = false;
    std::vector<VaultRecord> records_;
    std::uint64_t record_count_ = 0;
    std::uint64_t next_seq_ = 1;
    std::uint64_t max_segment_bytes_ = 0;
    std::uint64_t rotation_count_ = 0;
    std::string head_hash_hex_;
};

} // namespace sentinel::forensics
