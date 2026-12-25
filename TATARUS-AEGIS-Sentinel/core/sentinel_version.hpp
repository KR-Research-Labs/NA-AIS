#pragma once

#include <cstdint>

namespace sentinel {

constexpr std::uint32_t kSentinelVersionMajor = 1;
constexpr std::uint32_t kSentinelVersionMinor = 9;
constexpr std::uint32_t kSentinelVersionPatch = 4;
constexpr const char* kSentinelVersionNumeric = "1.9.4";
constexpr const char* kSentinelVersionCodename = "Transactional Recovery & Zero-Fallback Hardening";
constexpr const char* kSentinelVersionString = "1.9.4 - Transactional Recovery & Zero-Fallback Hardening";
constexpr const char* kSentinelProductName = "NA-AIS";
constexpr const char* kSentinelFullName =
    "Neurobiologically Inspired Adaptive Artificial Immune System for Windows";
constexpr const char* kSentinelOrg = "KR Research Labs";
constexpr const char* kSentinelAuthor = "Ralf Kruemmel";

} // namespace sentinel
