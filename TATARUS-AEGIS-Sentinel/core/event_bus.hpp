#pragma once

#include "sentinel_types.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_set>

namespace sentinel::core {

struct EventBusMetrics final {
    std::uint64_t published = 0;
    std::uint64_t delivered = 0;
    std::uint64_t dropped_backpressure = 0;
    std::uint64_t duplicates_dropped = 0;
    std::uint64_t out_of_order = 0;
    std::size_t current_depth = 0;
    std::size_t capacity = 0;
};

// Bounded, prioritized, backpressure-aware native Event Bus (P0 Section 9)
// - Distinguishes event occurrence time vs receive time
// - Detects duplicate keys and out-of-order monotonic timestamps
// - Never drops high-priority (hard_rule_match / Tamper) events silently before low-priority ones
class NativeEventBus final {
public:
    explicit NativeEventBus(std::size_t capacity = 4096);

    // Publishes an event. Returns false if dropped due to duplicate or backpressure.
    bool publish(SensoryEvent ev);

    // Pops next event, waiting up to timeout_ms if empty. Returns false on timeout or shutdown.
    bool pop(SensoryEvent& out, std::uint32_t timeout_ms = 50);

    // Signals waiting consumers to exit cleanly.
    void shutdown() noexcept;

    [[nodiscard]] EventBusMetrics metrics() const noexcept;
    [[nodiscard]] bool is_shutdown() const noexcept { return shutdown_.load(); }

private:
    std::size_t capacity_;
    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::deque<SensoryEvent> high_prio_;
    std::deque<SensoryEvent> normal_prio_;
    std::unordered_set<std::string> recent_dedup_;
    std::deque<std::string> dedup_order_;
    std::uint64_t last_mono_ns_ = 0;
    std::uint64_t published_ = 0;
    std::uint64_t delivered_ = 0;
    std::uint64_t dropped_ = 0;
    std::uint64_t dupes_ = 0;
    std::uint64_t out_of_order_ = 0;
    std::atomic<bool> shutdown_{false};
};

} // namespace sentinel::core
