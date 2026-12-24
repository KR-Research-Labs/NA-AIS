#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace sentinel::adapters {

// Deterministic native C++20 port of selected Cerberus-Guard (Apache 2.0)
// PE metadata inspection and network protocol risk heuristics.
struct PeHeuristicReport final {
    bool is_valid_pe = false;
    bool is_64bit = false;
    std::uint16_t section_count = 0;
    double max_section_entropy = 0.0;
    bool has_rwx_section = false;
    bool has_suspicious_section_name = false;
    double heuristic_score = 0.0; // [0,1]
    std::vector<std::string> findings;
};

struct PortHeuristicResult final {
    std::string protocol_hint;
    bool high_risk_remote_admin = false;
    bool unusual_port = false;
    double score = 0.0; // [0,1]
};

class CerberusAdapter final {
public:
    [[nodiscard]] static PeHeuristicReport inspect_pe_file(const std::filesystem::path& path) noexcept;
    [[nodiscard]] static PortHeuristicResult classify_port(
        std::uint16_t remote_port, std::string_view proto) noexcept;
};

} // namespace sentinel::adapters
