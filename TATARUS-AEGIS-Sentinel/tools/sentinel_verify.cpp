#include "../core/sentinel_crypto.hpp"
#include "../forensics/evidence_vault.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cout << "Usage: sentinel_verify <vault.jsonl> [vault.key]\n";
        return 2;
    }

    const std::filesystem::path vault_path = argv[1];
    std::vector<std::uint8_t> key;
    if (argc >= 3) {
        std::ifstream kin(argv[2], std::ios::binary);
        std::string hex;
        kin >> hex;
        sentinel::Sha256Digest d{};
        if (!sentinel::crypto::from_hex(hex, d)) {
            std::cerr << "ERROR: Invalid HMAC key file\n";
            return 2;
        }
        key.assign(d.begin(), d.end());
    }

    std::size_t segments = 0;
    const auto res = sentinel::forensics::EvidenceVault::verify_segment_chain(vault_path, key, &segments);
    const char* verdict = !res.valid ? "INVALID_OR_TAMPERED"
                        : key.empty() ? "VALID_HASH_CHAIN_ONLY"
                        : "VALID_AUTHENTICATED";
    std::cout << "Evidence Vault Verification: " << verdict << "\n"
              << "  Segments checked: " << segments << "\n"
              << "  Records checked : " << res.records_checked << "\n"
              << "  Sequence gaps   : " << res.sequence_gaps << "\n"
              << "  Hash mismatches : " << res.hash_mismatches << "\n";
    if (key.empty()) {
        std::cout << "  HMAC check      : SKIPPED (no key provided; chain-only check)\n";
    } else {
        std::cout << "  HMAC mismatches : " << res.hmac_mismatches << "\n";
    }
    if (!res.first_error.empty()) {
        std::cout << "  First error     : " << res.first_error << "\n";
    }
    return res.valid ? 0 : 1;
}
