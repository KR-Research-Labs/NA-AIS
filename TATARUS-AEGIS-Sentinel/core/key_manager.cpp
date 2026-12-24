#include "key_manager.hpp"
#include "sentinel_clock.hpp"
#include "sentinel_crypto.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#include <ncrypt.h>

#include <fstream>
#include <sstream>

namespace sentinel::crypto {

namespace {

constexpr const char* kKeyFilePrefix = "sentinel_key_gen_";
constexpr const char* kKeyFileSuffix = ".dpapi";

std::string key_id_prefix(const std::vector<std::uint8_t>& key) {
    Sha256Digest d{};
    if (!sha256_bytes(key, d)) return "0000000000000000";
    return to_hex(d).substr(0, 16);
}

std::uint32_t parse_gen_from_name(const std::string& name) {
    const std::string prefix = kKeyFilePrefix;
    const std::string suffix = kKeyFileSuffix;
    if (name.size() <= prefix.size() + suffix.size()) return 0;
    if (name.rfind(prefix, 0) != 0) return 0;
    if (name.substr(name.size() - suffix.size()) != suffix) return 0;
    const std::string num = name.substr(prefix.size(), name.size() - prefix.size() - suffix.size());
    try {
        return static_cast<std::uint32_t>(std::stoul(num));
    } catch (...) {
        return 0;
    }
}

} // namespace

KeyManager::KeyManager(std::filesystem::path key_dir, KeyScope scope)
    : key_dir_(std::move(key_dir)), scope_(scope) {}

bool KeyManager::is_tpm_available() noexcept {
    NCRYPT_PROV_HANDLE prov = 0;
    const SECURITY_STATUS st = NCryptOpenStorageProvider(
        &prov, MS_PLATFORM_CRYPTO_PROVIDER, 0);
    if (st == ERROR_SUCCESS && prov != 0) {
        NCryptFreeObject(prov);
        return true;
    }
    return false;
}

bool KeyManager::apply_restrictive_dacl(const std::filesystem::path& path) const noexcept {
    // Allow SYSTEM and Administrators full control; restrict others where supported.
    // On non-elevated user contexts we also allow the current user via owner-only access.
    PSECURITY_DESCRIPTOR sd = nullptr;
    const wchar_t* sddl = L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, &sd, nullptr)) {
        return false;
    }
    BOOL dacl_present = FALSE;
    BOOL dacl_defaulted = FALSE;
    PACL dacl = nullptr;
    const BOOL ok = GetSecurityDescriptorDacl(sd, &dacl_present, &dacl, &dacl_defaulted) &&
                    SetFileSecurityW(path.c_str(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
    LocalFree(sd);
    return ok != FALSE;
}

bool KeyManager::save_generation_file(std::uint32_t gen,
                                      const std::vector<std::uint8_t>& key,
                                      std::uint64_t ts_ms) const {
    std::filesystem::create_directories(key_dir_);
    const std::string scope_tag = (scope_ == KeyScope::Production) ? "PROD" : "TEST";

    // Envelope format (DPAPI encrypted): "K1|<scope>|<gen>|<ts_ms>|<raw_32_bytes>"
    std::string header = "K1|" + scope_tag + "|" + std::to_string(gen) + "|" + std::to_string(ts_ms) + "|";
    std::vector<std::uint8_t> plain(header.begin(), header.end());
    plain.insert(plain.end(), key.begin(), key.end());

    const auto path = key_dir_ / (std::string(kKeyFilePrefix) + std::to_string(gen) + kKeyFileSuffix);
    const auto tmp = path.string() + ".tmp";
    const bool ok = save_dpapi_key(tmp, plain);
    SecureZeroMemory(plain.data(), plain.size());
    if (!ok) return false;

    std::error_code ec;
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        std::filesystem::remove(tmp, ec);
        return false;
    }
    (void)apply_restrictive_dacl(path);
    return true;
}

KeyLoadStatus KeyManager::initialize(bool vault_already_exists, std::string& error_out) {
    keys_.clear();
    descriptors_.clear();
    active_gen_ = 0;
    error_out.clear();

    std::error_code ec;
    if (std::filesystem::exists(key_dir_, ec)) {
        for (const auto& entry : std::filesystem::directory_iterator(key_dir_, ec)) {
            if (!entry.is_regular_file()) continue;
            const std::uint32_t gen = parse_gen_from_name(entry.path().filename().string());
            if (gen == 0) continue;

            std::vector<std::uint8_t> plain;
            if (!load_dpapi_key(entry.path(), plain)) {
                error_out = "Failed to decrypt key file generation " + std::to_string(gen);
                return KeyLoadStatus::CorruptedOrUnreadable;
            }
            const std::string s(plain.begin(), plain.end());
            // Parse "K1|<scope>|<gen>|<ts>|<32 bytes>"
            const auto p1 = s.find('|');
            const auto p2 = (p1 != std::string::npos) ? s.find('|', p1 + 1) : std::string::npos;
            const auto p3 = (p2 != std::string::npos) ? s.find('|', p2 + 1) : std::string::npos;
            const auto p4 = (p3 != std::string::npos) ? s.find('|', p3 + 1) : std::string::npos;
            if (p4 == std::string::npos || s.substr(0, p1) != "K1" || (plain.size() - (p4 + 1)) != 32) {
                SecureZeroMemory(plain.data(), plain.size());
                error_out = "Corrupted key envelope in generation " + std::to_string(gen);
                return KeyLoadStatus::CorruptedOrUnreadable;
            }

            const std::string scope_str = s.substr(p1 + 1, p2 - p1 - 1);
            const std::string expected_scope = (scope_ == KeyScope::Production) ? "PROD" : "TEST";
            if (scope_str != expected_scope) {
                SecureZeroMemory(plain.data(), plain.size());
                error_out = "Key scope mismatch (expected " + expected_scope + ", got " + scope_str + ")";
                return KeyLoadStatus::ScopeMismatch;
            }

            std::uint64_t ts_ms = 0;
            try { ts_ms = std::stoull(s.substr(p3 + 1, p4 - p3 - 1)); } catch (...) {}
            std::vector<std::uint8_t> raw_key(plain.begin() + static_cast<std::ptrdiff_t>(p4 + 1), plain.end());
            SecureZeroMemory(plain.data(), plain.size());

            KeyDescriptor desc;
            desc.generation = gen;
            desc.scope = scope_;
            desc.created_unix_ms = ts_ms;
            desc.key_id_sha256_prefix = key_id_prefix(raw_key);
            desc.dpapi_protected = true;
            desc.tpm_backed = false;

            keys_[gen] = std::move(raw_key);
            descriptors_[gen] = desc;
            if (gen > active_gen_) {
                active_gen_ = gen;
            }
        }
    }

    if (active_gen_ > 0) {
        return KeyLoadStatus::LoadedExisting;
    }

    // CRITICAL: NEVER silently generate a new identity when an existing vault is present!
    if (vault_already_exists) {
        error_out = "Existing Evidence Vault detected but no matching key found; refusing silent key replacement";
        return KeyLoadStatus::MissingKeyWhenVaultExists;
    }

    // Genuine initial key generation
    std::vector<std::uint8_t> init_key(32, 0);
    if (!random_bytes(init_key)) {
        error_out = "BCryptGenRandom failed during initial key generation";
        return KeyLoadStatus::WriteError;
    }
    const std::uint64_t ts_ms = clock::now_unix_ms();
    if (!save_generation_file(1, init_key, ts_ms)) {
        SecureZeroMemory(init_key.data(), init_key.size());
        error_out = "Failed to save DPAPI-protected initial key";
        return KeyLoadStatus::WriteError;
    }

    KeyDescriptor desc;
    desc.generation = 1;
    desc.scope = scope_;
    desc.created_unix_ms = ts_ms;
    desc.key_id_sha256_prefix = key_id_prefix(init_key);
    desc.dpapi_protected = true;
    desc.tpm_backed = false;
    keys_[1] = std::move(init_key);
    descriptors_[1] = desc;
    active_gen_ = 1;
    return KeyLoadStatus::CreatedInitial;
}

bool KeyManager::rotate_key(std::uint32_t& new_generation_out, std::string& error_out) {
    if (active_gen_ == 0) {
        error_out = "KeyManager not initialized";
        return false;
    }
    std::vector<std::uint8_t> next_key(32, 0);
    if (!random_bytes(next_key)) {
        error_out = "BCryptGenRandom failed during key rotation";
        return false;
    }
    const std::uint32_t next_gen = active_gen_ + 1;
    const std::uint64_t ts_ms = clock::now_unix_ms();
    if (!save_generation_file(next_gen, next_key, ts_ms)) {
        SecureZeroMemory(next_key.data(), next_key.size());
        error_out = "Failed to persist rotated DPAPI key generation " + std::to_string(next_gen);
        return false;
    }

    KeyDescriptor desc;
    desc.generation = next_gen;
    desc.scope = scope_;
    desc.created_unix_ms = ts_ms;
    desc.key_id_sha256_prefix = key_id_prefix(next_key);
    desc.dpapi_protected = true;
    desc.tpm_backed = false;

    keys_[next_gen] = std::move(next_key);
    descriptors_[next_gen] = desc;
    active_gen_ = next_gen;
    new_generation_out = next_gen;
    return true;
}

const std::vector<std::uint8_t>* KeyManager::key_for_generation(std::uint32_t gen) const noexcept {
    const auto it = keys_.find(gen);
    return it == keys_.end() ? nullptr : &it->second;
}

std::vector<std::uint8_t> KeyManager::active_key() const {
    const auto it = keys_.find(active_gen_);
    return it == keys_.end() ? std::vector<std::uint8_t>{} : it->second;
}

KeyDescriptor KeyManager::active_descriptor() const {
    const auto it = descriptors_.find(active_gen_);
    return it == descriptors_.end() ? KeyDescriptor{} : it->second;
}

} // namespace sentinel::crypto
