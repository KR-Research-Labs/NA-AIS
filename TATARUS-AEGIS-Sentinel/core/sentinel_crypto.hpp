#pragma once

#include "sentinel_types.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <vector>

namespace sentinel::crypto {

[[nodiscard]] bool sha256_bytes(std::span<const std::uint8_t> data, Sha256Digest& out) noexcept;
[[nodiscard]] bool sha256_string(std::string_view text, Sha256Digest& out) noexcept;
[[nodiscard]] bool sha256_file(const std::filesystem::path& path, Sha256Digest& out) noexcept;
[[nodiscard]] bool hmac_sha256(std::span<const std::uint8_t> key,
                               std::span<const std::uint8_t> data,
                               Sha256Digest& out) noexcept;
[[nodiscard]] bool random_bytes(std::span<std::uint8_t> out) noexcept;
[[nodiscard]] bool constant_time_equal(const Sha256Digest& a, const Sha256Digest& b) noexcept;
[[nodiscard]] std::string to_hex(const Sha256Digest& digest);
[[nodiscard]] bool from_hex(std::string_view hex, Sha256Digest& out) noexcept;

// Windows DPAPI protection (CryptProtectData / CryptUnprotectData)
// Binds secret keys (e.g. Evidence Vault HMAC key) to the current Windows user/machine
// so no plaintext key material is ever written to disk.
[[nodiscard]] bool dpapi_protect(std::span<const std::uint8_t> plaintext,
                                 std::vector<std::uint8_t>& ciphertext_out,
                                 bool local_machine = false) noexcept;
[[nodiscard]] bool dpapi_unprotect(std::span<const std::uint8_t> ciphertext,
                                   std::vector<std::uint8_t>& plaintext_out) noexcept;
[[nodiscard]] bool save_dpapi_key(const std::filesystem::path& path,
                                  std::span<const std::uint8_t> key) noexcept;
[[nodiscard]] bool load_dpapi_key(const std::filesystem::path& path,
                                  std::vector<std::uint8_t>& key_out) noexcept;

// Generic byte-buffer hex encoding/decoding (used for ECDSA P-256 public keys & signatures).
[[nodiscard]] std::string bytes_to_hex(std::span<const std::uint8_t> bytes);
[[nodiscard]] bool bytes_from_hex(std::string_view hex, std::vector<std::uint8_t>& out) noexcept;

// Native Windows CNG ECDSA P-256 asymmetric signing & verification (zero external libraries).
// Keeps policy signing private key strictly separated from the LocalSystem verification service.
[[nodiscard]] bool ecdsa_p256_generate_keypair(std::vector<std::uint8_t>& priv_blob_out,
                                               std::vector<std::uint8_t>& pub_blob_out,
                                               std::string& key_id_hex_out) noexcept;
[[nodiscard]] bool ecdsa_p256_sign_sha256(std::span<const std::uint8_t> priv_blob,
                                          std::span<const std::uint8_t> data,
                                          std::vector<std::uint8_t>& sig_out) noexcept;
[[nodiscard]] bool ecdsa_p256_verify_sha256(std::span<const std::uint8_t> pub_blob,
                                            std::span<const std::uint8_t> data,
                                            std::span<const std::uint8_t> sig) noexcept;

} // namespace sentinel::crypto
