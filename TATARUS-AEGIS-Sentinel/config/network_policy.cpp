#include "network_policy.hpp"
#include "../core/sentinel_crypto.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cctype>
#include <fstream>
#include <sstream>
#include <unordered_map>

namespace sentinel::config {

namespace {

bool atomic_write_text(const std::filesystem::path& target, const std::string& content) noexcept {
    try {
        if (target.has_parent_path()) {
            std::filesystem::create_directories(target.parent_path());
        }
        const std::filesystem::path tmp = target.string() + ".tmp";
        HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        DWORD written = 0;
        const BOOL wok = WriteFile(h, content.data(), static_cast<DWORD>(content.size()), &written, nullptr);
        const BOOL fok = wok ? FlushFileBuffers(h) : FALSE;
        CloseHandle(h);
        if (!wok || !fok || written != content.size()) return false;
        return MoveFileExW(tmp.c_str(), target.c_str(),
                           MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE;
    } catch (...) {
        return false;
    }
}

std::string build_signed_payload(const std::string& json, std::uint64_t policy_version) {
    return json + "\nNA-AIS-POLICY-VERSION:" + std::to_string(policy_version);
}

bool parse_policy_json_fields(const std::string& json, NetworkPolicy& out) {
    int depth = 0;
    bool in_str = false;
    for (std::size_t i = 0; i < json.size(); ++i) {
        const char c = json[i];
        if (c == '"' && (i == 0 || json[i - 1] != '\\')) in_str = !in_str;
        if (!in_str) {
            if (c == '{') ++depth;
            else if (c == '}') --depth;
            if (depth < 0) {
                out.status = PolicyLoadStatus::InvalidOrTampered;
                out.error_detail = "Malformed JSON brace nesting";
                return false;
            }
        }
    }
    if (depth != 0 || in_str) {
        out.status = PolicyLoadStatus::InvalidOrTampered;
        out.error_detail = "Unclosed JSON object or string";
        return false;
    }

    const auto spos = json.find("\"schema_version\"");
    if (spos == std::string::npos) {
        out.status = PolicyLoadStatus::InvalidOrTampered;
        out.error_detail = "Missing required schema_version field";
        return false;
    }
    const auto colon = json.find(':', spos);
    const auto q1 = (colon != std::string::npos) ? json.find('"', colon + 1) : std::string::npos;
    const auto q2 = (q1 != std::string::npos) ? json.find('"', q1 + 1) : std::string::npos;
    if (q2 == std::string::npos) {
        out.status = PolicyLoadStatus::InvalidOrTampered;
        out.error_detail = "Invalid schema_version string";
        return false;
    }
    out.schema_version = json.substr(q1 + 1, q2 - q1 - 1);

    const auto ppos = json.find("\"blocked_ports\"");
    if (ppos != std::string::npos) {
        const auto lbr = json.find('[', ppos);
        const auto rbr = (lbr != std::string::npos) ? json.find(']', lbr) : std::string::npos;
        if (lbr == std::string::npos || rbr == std::string::npos) {
            out.status = PolicyLoadStatus::InvalidOrTampered;
            out.error_detail = "Malformed blocked_ports array";
            return false;
        }
        std::istringstream iss(json.substr(lbr + 1, rbr - lbr - 1));
        std::string tok;
        while (std::getline(iss, tok, ',')) {
            std::string digits;
            for (char c : tok) {
                if (std::isdigit(static_cast<unsigned char>(c))) digits.push_back(c);
                else if (!std::isspace(static_cast<unsigned char>(c))) {
                    out.status = PolicyLoadStatus::InvalidOrTampered;
                    out.error_detail = "Non-numeric entry in blocked_ports";
                    return false;
                }
            }
            if (!digits.empty()) {
                const unsigned long port = std::stoul(digits);
                if (port == 0 || port > 65535) {
                    out.status = PolicyLoadStatus::InvalidOrTampered;
                    out.error_detail = "Port out of range (1..65535) in blocked_ports";
                    return false;
                }
                out.blocked_ports.insert(static_cast<std::uint16_t>(port));
            }
        }
    }

    const auto ipos = json.find("\"blocked_ips\"");
    if (ipos != std::string::npos) {
        const auto lbr = json.find('[', ipos);
        const auto rbr = (lbr != std::string::npos) ? json.find(']', lbr) : std::string::npos;
        if (lbr == std::string::npos || rbr == std::string::npos) {
            out.status = PolicyLoadStatus::InvalidOrTampered;
            out.error_detail = "Malformed blocked_ips array";
            return false;
        }
        const std::string arr = json.substr(lbr + 1, rbr - lbr - 1);
        std::size_t cur = 0;
        while ((cur = arr.find('"', cur)) != std::string::npos) {
            const auto end = arr.find('"', cur + 1);
            if (end == std::string::npos) break;
            const std::string ip = arr.substr(cur + 1, end - cur - 1);
            if (!ip.empty()) out.blocked_ips.push_back(ip);
            cur = end + 1;
        }
    }
    return true;
}

std::unordered_map<std::string, std::vector<std::uint8_t>> load_trusted_pubkeys(
    const std::filesystem::path& trusted_path) {
    std::unordered_map<std::string, std::vector<std::uint8_t>> map;
    std::ifstream in(trusted_path, std::ios::binary);
    if (!in.is_open()) return map;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        const auto bar = line.find('|');
        if (bar == std::string::npos) continue;
        const std::string kid = line.substr(0, bar);
        const std::string pub_hex = line.substr(bar + 1);
        std::vector<std::uint8_t> pub;
        if (!kid.empty() && crypto::bytes_from_hex(pub_hex, pub)) {
            map[kid] = std::move(pub);
        }
    }
    return map;
}

} // namespace

bool load_network_policy(const std::filesystem::path& path,
                         NetworkPolicy& out,
                         std::span<const std::uint8_t> hmac_key,
                         bool require_authenticated) noexcept {
    out = NetworkPolicy{};
    out.source_path = path.string();
    try {
        std::error_code ec;
        if (!std::filesystem::exists(path, ec)) {
            out.status = PolicyLoadStatus::Missing;
            out.error_detail = "Policy file not found";
            return false;
        }
        std::ifstream in(path, std::ios::binary);
        if (!in.is_open()) {
            out.status = PolicyLoadStatus::InvalidOrTampered;
            out.error_detail = "Unable to open policy file";
            return false;
        }
        std::string json((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        if (json.empty()) {
            out.status = PolicyLoadStatus::InvalidOrTampered;
            out.error_detail = "Policy file is empty";
            return false;
        }

        // Strict brace balance check
        int depth = 0;
        bool in_str = false;
        for (std::size_t i = 0; i < json.size(); ++i) {
            const char c = json[i];
            if (c == '"' && (i == 0 || json[i - 1] != '\\')) in_str = !in_str;
            if (!in_str) {
                if (c == '{') ++depth;
                else if (c == '}') --depth;
                if (depth < 0) {
                    out.status = PolicyLoadStatus::InvalidOrTampered;
                    out.error_detail = "Malformed JSON brace nesting";
                    return false;
                }
            }
        }
        if (depth != 0 || in_str) {
            out.status = PolicyLoadStatus::InvalidOrTampered;
            out.error_detail = "Unclosed JSON object or string";
            return false;
        }

        // Verify HMAC sidecar when key is provided (mandatory when require_authenticated == true)
        bool authenticated = false;
        std::filesystem::path mac_path = path;
        mac_path += ".hmac";
        const bool mac_exists = std::filesystem::exists(mac_path, ec);
        if (!hmac_key.empty() && mac_exists) {
            std::ifstream min(mac_path, std::ios::binary);
            std::string mac_hex;
            min >> mac_hex;
            Sha256Digest exp{}, act{};
            if (!crypto::from_hex(mac_hex, exp) ||
                !crypto::hmac_sha256(
                    hmac_key,
                    std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(json.data()), json.size()),
                    act) ||
                !crypto::constant_time_equal(exp, act)) {
                out.status = PolicyLoadStatus::InvalidOrTampered;
                out.error_detail = "Policy HMAC verification FAILED (tampered policy rejected)";
                return false;
            }
            authenticated = true;
        } else if (require_authenticated) {
            out.status = PolicyLoadStatus::InvalidOrTampered;
            out.error_detail = hmac_key.empty()
                ? "Policy authentication key missing (fail-closed)"
                : "Mandatory policy HMAC sidecar missing (fail-closed)";
            return false;
        }

        // Require schema_version field
        const auto spos = json.find("\"schema_version\"");
        if (spos == std::string::npos) {
            out.status = PolicyLoadStatus::InvalidOrTampered;
            out.error_detail = "Missing required schema_version field";
            return false;
        }
        const auto colon = json.find(':', spos);
        const auto q1 = (colon != std::string::npos) ? json.find('"', colon + 1) : std::string::npos;
        const auto q2 = (q1 != std::string::npos) ? json.find('"', q1 + 1) : std::string::npos;
        if (q2 == std::string::npos) {
            out.status = PolicyLoadStatus::InvalidOrTampered;
            out.error_detail = "Invalid schema_version string";
            return false;
        }
        out.schema_version = json.substr(q1 + 1, q2 - q1 - 1);

        // Parse "blocked_ports": [4444, 5555, ...] with strict 1..65535 validation
        const auto ppos = json.find("\"blocked_ports\"");
        if (ppos != std::string::npos) {
            const auto lbr = json.find('[', ppos);
            const auto rbr = (lbr != std::string::npos) ? json.find(']', lbr) : std::string::npos;
            if (lbr == std::string::npos || rbr == std::string::npos) {
                out.status = PolicyLoadStatus::InvalidOrTampered;
                out.error_detail = "Malformed blocked_ports array";
                return false;
            }
            std::istringstream iss(json.substr(lbr + 1, rbr - lbr - 1));
            std::string tok;
            while (std::getline(iss, tok, ',')) {
                std::string digits;
                for (char c : tok) {
                    if (std::isdigit(static_cast<unsigned char>(c))) digits.push_back(c);
                    else if (!std::isspace(static_cast<unsigned char>(c))) {
                        out.status = PolicyLoadStatus::InvalidOrTampered;
                        out.error_detail = "Non-numeric entry in blocked_ports";
                        return false;
                    }
                }
                if (!digits.empty()) {
                    const unsigned long port = std::stoul(digits);
                    if (port == 0 || port > 65535) {
                        out.status = PolicyLoadStatus::InvalidOrTampered;
                        out.error_detail = "Port out of range (1..65535) in blocked_ports";
                        return false;
                    }
                    out.blocked_ports.insert(static_cast<std::uint16_t>(port));
                }
            }
        }

        // Parse "blocked_ips": ["..."]
        const auto ipos = json.find("\"blocked_ips\"");
        if (ipos != std::string::npos) {
            const auto lbr = json.find('[', ipos);
            const auto rbr = (lbr != std::string::npos) ? json.find(']', lbr) : std::string::npos;
            if (lbr == std::string::npos || rbr == std::string::npos) {
                out.status = PolicyLoadStatus::InvalidOrTampered;
                out.error_detail = "Malformed blocked_ips array";
                return false;
            }
            const std::string arr = json.substr(lbr + 1, rbr - lbr - 1);
            std::size_t cur = 0;
            while ((cur = arr.find('"', cur)) != std::string::npos) {
                const auto end = arr.find('"', cur + 1);
                if (end == std::string::npos) break;
                const std::string ip = arr.substr(cur + 1, end - cur - 1);
                if (!ip.empty()) out.blocked_ips.push_back(ip);
                cur = end + 1;
            }
        }

        out.status = authenticated ? PolicyLoadStatus::ValidAuthenticated
                                   : PolicyLoadStatus::ValidUnauthenticatedPilot;
        return true;
    } catch (...) {
        out.status = PolicyLoadStatus::InvalidOrTampered;
        out.error_detail = "Exception while parsing network policy";
        return false;
    }
}

bool generate_ecdsa_policy_keypair(const std::filesystem::path& priv_key_dpapi_path,
                                   const std::filesystem::path& trusted_pub_keys_path,
                                   std::string& key_id_out,
                                   std::string& error_out) noexcept {
    key_id_out.clear();
    error_out.clear();
    try {
        std::vector<std::uint8_t> priv_blob;
        std::vector<std::uint8_t> pub_blob;
        if (!crypto::ecdsa_p256_generate_keypair(priv_blob, pub_blob, key_id_out)) {
            error_out = "CNG ECDSA P-256 key generation failed";
            return false;
        }
        const bool priv_ok = crypto::save_dpapi_key(priv_key_dpapi_path, priv_blob);
        if (!priv_blob.empty()) SecureZeroMemory(priv_blob.data(), priv_blob.size());
        if (!priv_ok) {
            error_out = "Failed to save DPAPI-protected private key";
            return false;
        }

        std::string existing;
        std::error_code ec;
        if (std::filesystem::exists(trusted_pub_keys_path, ec)) {
            std::ifstream tin(trusted_pub_keys_path, std::ios::binary);
            existing.assign((std::istreambuf_iterator<char>(tin)), std::istreambuf_iterator<char>());
            if (!existing.empty() && existing.back() != '\n') existing.push_back('\n');
        }
        existing += key_id_out + "|" + crypto::bytes_to_hex(pub_blob) + "\n";
        if (!atomic_write_text(trusted_pub_keys_path, existing)) {
            error_out = "Failed to update trusted public key store atomically";
            return false;
        }
        return true;
    } catch (...) {
        error_out = "Exception during ECDSA P-256 key generation";
        return false;
    }
}

bool sign_network_policy_ecdsa(const std::filesystem::path& policy_json_path,
                               const std::filesystem::path& priv_key_dpapi_path,
                               std::uint64_t policy_version,
                               std::string& key_id_out,
                               std::string& error_out) noexcept {
    key_id_out.clear();
    error_out.clear();
    try {
        if (policy_version == 0) {
            error_out = "policy_version must be >= 1";
            return false;
        }
        std::ifstream pin(policy_json_path, std::ios::binary);
        if (!pin.is_open()) {
            error_out = "Cannot open policy JSON file";
            return false;
        }
        std::string json((std::istreambuf_iterator<char>(pin)), std::istreambuf_iterator<char>());
        NetworkPolicy syntax_check;
        if (!parse_policy_json_fields(json, syntax_check)) {
            error_out = syntax_check.error_detail;
            return false;
        }

        std::vector<std::uint8_t> priv_blob;
        if (!crypto::load_dpapi_key(priv_key_dpapi_path, priv_blob)) {
            error_out = "Failed to decrypt Admin ECDSA private key";
            return false;
        }
        // Derive matching public key ID from BCRYPT_ECCPRIVATE_BLOB header:
        // header (8 bytes) + X (32 bytes) + Y (32 bytes) + d (32 bytes) -> public blob is BCRYPT_ECDSA_PUBLIC_P256_MAGIC + cbKey + X + Y
        if (priv_blob.size() >= 72) {
            std::vector<std::uint8_t> pub_blob(priv_blob.begin(), priv_blob.begin() + 72);
            // BCRYPT_ECDSA_PUBLIC_P256_MAGIC = 0x31534345 ("ECS1")
            pub_blob[0] = 0x45; pub_blob[1] = 0x43; pub_blob[2] = 0x53; pub_blob[3] = 0x31;
            Sha256Digest pub_hash{};
            if (crypto::sha256_bytes(pub_blob, pub_hash)) {
                key_id_out = crypto::to_hex(pub_hash).substr(0, 16);
            }
        }
        if (key_id_out.empty()) {
            SecureZeroMemory(priv_blob.data(), priv_blob.size());
            error_out = "Invalid ECDSA P-256 private blob format";
            return false;
        }

        const std::string payload = build_signed_payload(json, policy_version);
        std::vector<std::uint8_t> sig;
        const bool sig_ok = crypto::ecdsa_p256_sign_sha256(
            priv_blob,
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(payload.data()), payload.size()),
            sig);
        SecureZeroMemory(priv_blob.data(), priv_blob.size());
        if (!sig_ok) {
            error_out = "CNG ECDSA P-256 signature failed";
            return false;
        }

        std::filesystem::path sig_path = policy_json_path;
        sig_path += ".sig";
        const std::string sig_line = "ECDSA-P256-V1|" + key_id_out + "|" +
                                     std::to_string(policy_version) + "|" +
                                     crypto::bytes_to_hex(sig) + "\n";
        if (!atomic_write_text(sig_path, sig_line)) {
            error_out = "Failed to write policy signature sidecar atomically";
            return false;
        }
        return true;
    } catch (...) {
        error_out = "Exception during ECDSA policy signing";
        return false;
    }
}

bool load_signed_network_policy(const std::filesystem::path& policy_json_path,
                                const std::filesystem::path& sig_path,
                                const std::filesystem::path& trusted_pub_keys_path,
                                const std::filesystem::path& rollback_state_path,
                                NetworkPolicy& out,
                                bool require_signed) noexcept {
    out = NetworkPolicy{};
    out.source_path = policy_json_path.string();
    try {
        std::error_code ec;
        if (!std::filesystem::exists(policy_json_path, ec)) {
            out.status = PolicyLoadStatus::Missing;
            out.error_detail = "Policy file not found";
            return false;
        }
        std::ifstream pin(policy_json_path, std::ios::binary);
        if (!pin.is_open()) {
            out.status = PolicyLoadStatus::InvalidOrTampered;
            out.error_detail = "Unable to open policy file";
            return false;
        }
        std::string json((std::istreambuf_iterator<char>(pin)), std::istreambuf_iterator<char>());
        if (json.empty() || !parse_policy_json_fields(json, out)) {
            if (out.error_detail.empty()) {
                out.status = PolicyLoadStatus::InvalidOrTampered;
                out.error_detail = "Policy file is empty";
            }
            return false;
        }

        if (!std::filesystem::exists(sig_path, ec)) {
            if (require_signed) {
                out.status = PolicyLoadStatus::InvalidOrTampered;
                out.error_detail = "Missing mandatory ECDSA policy signature (.sig) (fail-closed)";
                return false;
            }
            out.status = PolicyLoadStatus::ValidUnauthenticatedPilot;
            return true;
        }

        std::ifstream sin(sig_path, std::ios::binary);
        std::string sig_line;
        if (!std::getline(sin, sig_line)) {
            out.status = PolicyLoadStatus::InvalidOrTampered;
            out.error_detail = "Empty policy signature file";
            return false;
        }
        if (!sig_line.empty() && sig_line.back() == '\r') sig_line.pop_back();
        std::vector<std::string> parts;
        std::stringstream ss(sig_line);
        std::string tok;
        while (std::getline(ss, tok, '|')) parts.push_back(tok);
        if (parts.size() != 4 || parts[0] != "ECDSA-P256-V1") {
            out.status = PolicyLoadStatus::InvalidOrTampered;
            out.error_detail = "Malformed ECDSA-P256-V1 signature envelope";
            return false;
        }

        const std::string& key_id = parts[1];
        const std::uint64_t version = std::stoull(parts[2]);
        std::vector<std::uint8_t> sig_bytes;
        if (version == 0 || !crypto::bytes_from_hex(parts[3], sig_bytes)) {
            out.status = PolicyLoadStatus::InvalidOrTampered;
            out.error_detail = "Invalid policy version or signature hex";
            return false;
        }

        const auto trusted = load_trusted_pubkeys(trusted_pub_keys_path);
        const auto kit = trusted.find(key_id);
        if (kit == trusted.end()) {
            out.status = PolicyLoadStatus::InvalidOrTampered;
            out.error_detail = "Untrusted ECDSA key_id: " + key_id;
            return false;
        }

        const std::string payload = build_signed_payload(json, version);
        if (!crypto::ecdsa_p256_verify_sha256(
                kit->second,
                std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(payload.data()), payload.size()),
                sig_bytes)) {
            out.status = PolicyLoadStatus::InvalidOrTampered;
            out.error_detail = "ECDSA P-256 signature verification FAILED";
            return false;
        }

        // Anti-rollback protection (DPAPI-protected & strictly fail-closed):
        // reject any policy older than highest accepted version, reject tampered/unreadable state files,
        // and require durable persistence of new minimum version.
        if (!rollback_state_path.empty()) {
            std::uint64_t last_version = 0;
            std::error_code rb_ec;
            if (std::filesystem::exists(rollback_state_path, rb_ec)) {
                std::ifstream rin(rollback_state_path);
                std::string raw_rb;
                if (!rin.is_open() || !(rin >> raw_rb) || raw_rb.empty()) {
                    out.status = PolicyLoadStatus::InvalidOrTampered;
                    out.error_detail = "Anti-rollback state file unreadable or corrupted";
                    return false;
                }
                std::string plain_ver;
                if (raw_rb.rfind("DPAPI-V1:", 0) == 0) {
                    std::vector<std::uint8_t> cipher, plain;
                    if (!crypto::bytes_from_hex(raw_rb.substr(9), cipher) ||
                        !crypto::dpapi_unprotect(cipher, plain) || plain.empty()) {
                        out.status = PolicyLoadStatus::InvalidOrTampered;
                        out.error_detail = "DPAPI anti-rollback state authentication failed";
                        return false;
                    }
                    plain_ver.assign(reinterpret_cast<const char*>(plain.data()), plain.size());
                } else {
                    out.status = PolicyLoadStatus::InvalidOrTampered;
                    out.error_detail = "Unprotected plaintext anti-rollback state rejected (require DPAPI-V1)";
                    return false;
                }
                try {
                    std::size_t idx = 0;
                    last_version = std::stoull(plain_ver, &idx);
                    if (idx != plain_ver.size()) throw std::runtime_error("trailing");
                } catch (...) {
                    out.status = PolicyLoadStatus::InvalidOrTampered;
                    out.error_detail = "Anti-rollback state file unreadable or corrupted";
                    return false;
                }
            }
            if (version < last_version) {
                out.status = PolicyLoadStatus::InvalidOrTampered;
                out.error_detail = "Policy rollback rejected (got v" + std::to_string(version) +
                                   " < accepted v" + std::to_string(last_version) + ")";
                return false;
            }
            if (version > last_version) {
                const std::string vs = std::to_string(version);
                std::vector<std::uint8_t> cipher;
                std::string state_payload;
                if (crypto::dpapi_protect(
                        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(vs.data()), vs.size()),
                        cipher, /*local_machine=*/true)) {
                    state_payload = "DPAPI-V1:" + crypto::bytes_to_hex(cipher) + "\n";
                } else {
                    out.status = PolicyLoadStatus::InvalidOrTampered;
                    out.error_detail = "Failed to DPAPI-protect anti-rollback state (fail-closed)";
                    return false;
                }
                if (!atomic_write_text(rollback_state_path, state_payload)) {
                    out.status = PolicyLoadStatus::InvalidOrTampered;
                    out.error_detail = "Failed to persist anti-rollback state (fail-closed)";
                    return false;
                }
            }
        }

        out.policy_version = version;
        out.key_id = key_id;
        out.status = PolicyLoadStatus::ValidAuthenticated;
        return true;
    } catch (...) {
        out.status = PolicyLoadStatus::InvalidOrTampered;
        out.error_detail = "Exception while verifying signed network policy";
        return false;
    }
}

} // namespace sentinel::config
