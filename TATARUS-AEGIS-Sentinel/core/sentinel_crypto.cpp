#include "sentinel_crypto.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

#include <array>
#include <fstream>
#include <limits>

namespace sentinel {

std::string json_escape(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (const char ch : input) {
        const auto uc = static_cast<unsigned char>(ch);
        switch (ch) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (uc < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(uc >> 4U) & 0x0FU]);
                    out.push_back(kHex[uc & 0x0FU]);
                } else {
                    out.push_back(ch);
                }
                break;
        }
    }
    return out;
}

} // namespace sentinel

namespace sentinel::crypto {

bool sha256_bytes(std::span<const std::uint8_t> data, Sha256Digest& out) noexcept {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
        return false;
    }

    DWORD obj_len = 0;
    DWORD cb_data = 0;
    NTSTATUS status = BCryptGetProperty(
        alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb_data, 0);
    if (status != 0 || obj_len == 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }

    std::vector<UCHAR> hash_obj(obj_len);
    BCRYPT_HASH_HANDLE hash = nullptr;
    status = BCryptCreateHash(alg, &hash, hash_obj.data(), obj_len, nullptr, 0, 0);
    if (status != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }

    if (!data.empty()) {
        if (data.size() > std::numeric_limits<ULONG>::max()) {
            BCryptDestroyHash(hash);
            BCryptCloseAlgorithmProvider(alg, 0);
            return false;
        }
        status = BCryptHashData(
            hash,
            const_cast<PUCHAR>(data.data()),
            static_cast<ULONG>(data.size()),
            0);
    }

    if (status == 0) {
        status = BCryptFinishHash(hash, out.data(), static_cast<ULONG>(out.size()), 0);
    }

    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
    return status == 0;
}

bool sha256_string(std::string_view text, Sha256Digest& out) noexcept {
    return sha256_bytes(
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()), text.size()),
        out);
}

bool sha256_file(const std::filesystem::path& path, Sha256Digest& out) noexcept {
    try {
        std::ifstream in(path, std::ios::binary);
        if (!in.is_open()) {
            return false;
        }

        BCRYPT_ALG_HANDLE alg = nullptr;
        if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
            return false;
        }

        DWORD obj_len = 0;
        DWORD cb_data = 0;
        NTSTATUS status = BCryptGetProperty(
            alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb_data, 0);
        if (status != 0 || obj_len == 0) {
            BCryptCloseAlgorithmProvider(alg, 0);
            return false;
        }

        std::vector<UCHAR> hash_obj(obj_len);
        BCRYPT_HASH_HANDLE hash = nullptr;
        status = BCryptCreateHash(alg, &hash, hash_obj.data(), obj_len, nullptr, 0, 0);
        if (status != 0) {
            BCryptCloseAlgorithmProvider(alg, 0);
            return false;
        }

        std::array<char, 65536> buf{};
        while (in.good()) {
            in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
            const std::streamsize got = in.gcount();
            if (got > 0) {
                status = BCryptHashData(
                    hash, reinterpret_cast<PUCHAR>(buf.data()), static_cast<ULONG>(got), 0);
                if (status != 0) {
                    break;
                }
            }
        }

        if (status == 0) {
            status = BCryptFinishHash(hash, out.data(), static_cast<ULONG>(out.size()), 0);
        }

        BCryptDestroyHash(hash);
        BCryptCloseAlgorithmProvider(alg, 0);
        return status == 0;
    } catch (...) {
        return false;
    }
}

bool hmac_sha256(std::span<const std::uint8_t> key,
                 std::span<const std::uint8_t> data,
                 Sha256Digest& out) noexcept {
    if (key.empty() || key.size() > std::numeric_limits<ULONG>::max() ||
        data.size() > std::numeric_limits<ULONG>::max()) {
        return false;
    }

    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(
            &alg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) {
        return false;
    }

    DWORD obj_len = 0;
    DWORD cb_data = 0;
    NTSTATUS status = BCryptGetProperty(
        alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb_data, 0);
    if (status != 0 || obj_len == 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }

    std::vector<UCHAR> hash_obj(obj_len);
    BCRYPT_HASH_HANDLE hash = nullptr;
    status = BCryptCreateHash(
        alg,
        &hash,
        hash_obj.data(),
        obj_len,
        const_cast<PUCHAR>(key.data()),
        static_cast<ULONG>(key.size()),
        0);
    if (status != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }

    if (!data.empty()) {
        status = BCryptHashData(
            hash, const_cast<PUCHAR>(data.data()), static_cast<ULONG>(data.size()), 0);
    }

    if (status == 0) {
        status = BCryptFinishHash(hash, out.data(), static_cast<ULONG>(out.size()), 0);
    }

    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
    return status == 0;
}

bool random_bytes(std::span<std::uint8_t> out) noexcept {
    if (out.empty()) {
        return true;
    }
    if (out.size() > std::numeric_limits<ULONG>::max()) {
        return false;
    }
    return BCryptGenRandom(
               nullptr, out.data(), static_cast<ULONG>(out.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

bool constant_time_equal(const Sha256Digest& a, const Sha256Digest& b) noexcept {
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<std::uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

std::string to_hex(const Sha256Digest& digest) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(digest.size() * 2);
    for (std::size_t i = 0; i < digest.size(); ++i) {
        out[i * 2] = kHex[(digest[i] >> 4U) & 0x0FU];
        out[i * 2 + 1] = kHex[digest[i] & 0x0FU];
    }
    return out;
}

bool from_hex(std::string_view hex, Sha256Digest& out) noexcept {
    if (hex.size() != out.size() * 2) {
        return false;
    }
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < out.size(); ++i) {
        const int hi = nibble(hex[i * 2]);
        const int lo = nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return true;
}

bool dpapi_protect(std::span<const std::uint8_t> plaintext,
                   std::vector<std::uint8_t>& ciphertext_out,
                   bool local_machine) noexcept {
    if (plaintext.empty() || plaintext.size() > std::numeric_limits<DWORD>::max()) {
        return false;
    }
    DATA_BLOB in_blob{};
    in_blob.cbData = static_cast<DWORD>(plaintext.size());
    in_blob.pbData = const_cast<BYTE*>(plaintext.data());

    DATA_BLOB out_blob{};
    const DWORD flags = CRYPTPROTECT_UI_FORBIDDEN | (local_machine ? CRYPTPROTECT_LOCAL_MACHINE : 0U);
    if (!CryptProtectData(&in_blob, L"TatarusAegisSentinelKey", nullptr, nullptr, nullptr, flags, &out_blob)) {
        return false;
    }
    ciphertext_out.assign(out_blob.pbData, out_blob.pbData + out_blob.cbData);
    LocalFree(out_blob.pbData);
    return true;
}

bool dpapi_unprotect(std::span<const std::uint8_t> ciphertext,
                     std::vector<std::uint8_t>& plaintext_out) noexcept {
    if (ciphertext.empty() || ciphertext.size() > std::numeric_limits<DWORD>::max()) {
        return false;
    }
    DATA_BLOB in_blob{};
    in_blob.cbData = static_cast<DWORD>(ciphertext.size());
    in_blob.pbData = const_cast<BYTE*>(ciphertext.data());

    DATA_BLOB out_blob{};
    if (!CryptUnprotectData(&in_blob, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        return false;
    }
    plaintext_out.assign(out_blob.pbData, out_blob.pbData + out_blob.cbData);
    SecureZeroMemory(out_blob.pbData, out_blob.cbData);
    LocalFree(out_blob.pbData);
    return true;
}

bool save_dpapi_key(const std::filesystem::path& path, std::span<const std::uint8_t> key) noexcept {
    try {
        std::vector<std::uint8_t> blob;
        if (!dpapi_protect(key, blob, false)) {
            return false;
        }
        if (path.has_parent_path()) {
            std::filesystem::create_directories(path.parent_path());
        }
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) return false;
        out.write(reinterpret_cast<const char*>(blob.data()), static_cast<std::streamsize>(blob.size()));
        return out.good();
    } catch (...) {
        return false;
    }
}

bool load_dpapi_key(const std::filesystem::path& path, std::vector<std::uint8_t>& key_out) noexcept {
    try {
        std::ifstream in(path, std::ios::binary);
        if (!in.is_open()) return false;
        std::vector<std::uint8_t> blob((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        if (blob.empty()) return false;
        return dpapi_unprotect(blob, key_out);
    } catch (...) {
        return false;
    }
}

} // namespace sentinel::crypto
