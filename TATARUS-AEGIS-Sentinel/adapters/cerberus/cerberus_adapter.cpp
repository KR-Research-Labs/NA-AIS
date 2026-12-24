#include "cerberus_adapter.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <fstream>

namespace sentinel::adapters {

namespace {

std::uint16_t read_u16(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>(p[0]) | (static_cast<std::uint16_t>(p[1]) << 8U);
}

std::uint32_t read_u32(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8U) |
           (static_cast<std::uint32_t>(p[2]) << 16U) |
           (static_cast<std::uint32_t>(p[3]) << 24U);
}

double shannon_entropy(const std::uint8_t* data, std::size_t size) noexcept {
    if (!data || size == 0) {
        return 0.0;
    }
    std::array<std::size_t, 256> freq{};
    for (std::size_t i = 0; i < size; ++i) {
        ++freq[data[i]];
    }
    double entropy = 0.0;
    const double inv = 1.0 / static_cast<double>(size);
    for (const auto count : freq) {
        if (count == 0) continue;
        const double p = static_cast<double>(count) * inv;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

} // namespace

PeHeuristicReport CerberusAdapter::inspect_pe_file(const std::filesystem::path& path) noexcept {
    PeHeuristicReport report;
    try {
        std::ifstream in(path, std::ios::binary);
        if (!in.is_open()) {
            return report;
        }
        // Read up to 256 KB header/section preview for fast deterministic inspection
        std::vector<std::uint8_t> buf(262144);
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        const auto bytes_read = static_cast<std::size_t>(in.gcount());
        if (bytes_read < 64) {
            return report;
        }
        buf.resize(bytes_read);

        if (buf[0] != 'M' || buf[1] != 'Z') {
            return report;
        }
        const std::uint32_t pe_off = read_u32(&buf[60]);
        if (pe_off > buf.size() - 24) {
            return report;
        }
        if (buf[pe_off] != 'P' || buf[pe_off + 1] != 'E' || buf[pe_off + 2] != 0 || buf[pe_off + 3] != 0) {
            return report;
        }

        report.is_valid_pe = true;
        report.section_count = read_u16(&buf[pe_off + 6]);
        const std::uint16_t opt_size = read_u16(&buf[pe_off + 20]);
        const std::size_t opt_off = static_cast<std::size_t>(pe_off) + 24;
        if (opt_off + 2 <= buf.size()) {
            const std::uint16_t magic = read_u16(&buf[opt_off]);
            report.is_64bit = (magic == 0x20B);
        }

        const std::size_t sec_table = opt_off + opt_size;
        constexpr std::size_t kSectionSize = 40;
        const std::size_t max_sections = std::min<std::size_t>(report.section_count, 32);

        double score = 0.0;
        for (std::size_t i = 0; i < max_sections; ++i) {
            const std::size_t s_off = sec_table + i * kSectionSize;
            if (s_off + kSectionSize > buf.size()) {
                break;
            }
            char name_buf[9]{};
            for (std::size_t c = 0; c < 8; ++c) {
                name_buf[c] = static_cast<char>(buf[s_off + c]);
            }
            const std::string name(name_buf);
            const std::uint32_t raw_size = read_u32(&buf[s_off + 16]);
            const std::uint32_t raw_ptr = read_u32(&buf[s_off + 20]);
            const std::uint32_t chars = read_u32(&buf[s_off + 36]);

            constexpr std::uint32_t kMemExec = 0x20000000U;
            constexpr std::uint32_t kMemWrite = 0x80000000U;
            if ((chars & kMemExec) != 0 && (chars & kMemWrite) != 0) {
                report.has_rwx_section = true;
                score += 0.35;
                report.findings.push_back("RWX section detected: " + name);
            }

            if (name.rfind("UPX", 0) == 0 || name.rfind(".aspack", 0) == 0 || name.rfind(".vmp", 0) == 0) {
                report.has_suspicious_section_name = true;
                score += 0.25;
                report.findings.push_back("Packer section name: " + name);
            }

            if (raw_ptr < buf.size() && raw_size > 0) {
                const std::size_t avail = std::min<std::size_t>(raw_size, buf.size() - raw_ptr);
                const std::size_t sample = std::min<std::size_t>(avail, 16384);
                const double ent = shannon_entropy(&buf[raw_ptr], sample);
                if (ent > report.max_section_entropy) {
                    report.max_section_entropy = ent;
                }
            }
        }

        if (report.max_section_entropy > 7.4) {
            score += 0.30;
            report.findings.push_back("High section entropy > 7.4");
        }
        report.heuristic_score = std::clamp(score, 0.0, 1.0);
    } catch (...) {
        return report;
    }
    return report;
}

PortHeuristicResult CerberusAdapter::classify_port(
    std::uint16_t remote_port, std::string_view proto) noexcept {
    PortHeuristicResult res;
    switch (remote_port) {
        case 22: res.protocol_hint = "SSH"; res.high_risk_remote_admin = true; res.score = 0.30; break;
        case 23: res.protocol_hint = "TELNET"; res.high_risk_remote_admin = true; res.score = 0.65; break;
        case 53: res.protocol_hint = "DNS"; res.score = 0.05; break;
        case 80: res.protocol_hint = "HTTP"; res.score = 0.12; break;
        case 443: res.protocol_hint = "HTTPS/TLS"; res.score = 0.05; break;
        case 445: res.protocol_hint = "SMB"; res.high_risk_remote_admin = true; res.score = 0.35; break;
        case 1433:
        case 3306:
        case 5432: res.protocol_hint = "SQL"; res.score = 0.25; break;
        case 3389: res.protocol_hint = "RDP"; res.high_risk_remote_admin = true; res.score = 0.45; break;
        case 4444:
        case 5555:
        case 6667:
        case 1337: res.protocol_hint = "UNUSUAL_C2_CANDIDATE"; res.unusual_port = true; res.score = 0.72; break;
        case 5900:
        case 5938: res.protocol_hint = "REMOTE_DESKTOP_ALT"; res.high_risk_remote_admin = true; res.score = 0.40; break;
        case 5985:
        case 5986: res.protocol_hint = "WINRM"; res.high_risk_remote_admin = true; res.score = 0.40; break;
        default:
            res.protocol_hint = (proto == "UDP") ? "UDP_OTHER" : "TCP_OTHER";
            res.score = (remote_port > 49152) ? 0.10 : 0.18;
            break;
    }
    return res;
}

} // namespace sentinel::adapters
