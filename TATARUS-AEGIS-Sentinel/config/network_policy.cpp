#include "network_policy.hpp"
#include "../core/sentinel_crypto.hpp"

#include <cctype>
#include <fstream>
#include <sstream>

namespace sentinel::config {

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

} // namespace sentinel::config
