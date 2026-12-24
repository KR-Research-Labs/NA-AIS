#include "event_bus.hpp"
#include "sentinel_clock.hpp"

#include <chrono>

namespace sentinel::core {

NativeEventBus::NativeEventBus(std::size_t capacity)
    : capacity_(capacity < 16 ? 16 : capacity) {}

bool NativeEventBus::publish(SensoryEvent ev) {
    if (shutdown_.load()) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    if (ev.received_unix_ms == 0) {
        ev.received_unix_ms = clock::now_unix_ms();
    }
    if (ev.monotonic_ns == 0) {
        ev.monotonic_ns = clock::now_monotonic_ns();
    }

    // Track out-of-order monotonic delivery
    if (last_mono_ns_ > 0 && ev.monotonic_ns < last_mono_ns_) {
        ++out_of_order_;
    } else {
        last_mono_ns_ = ev.monotonic_ns;
    }

    // Lightweight duplicate suppression keyed by (source_api + sensor + seq) so ETW and polling never collide!
    if (ev.sequence > 0) {
        const std::string dkey = ev.source_api + "|" + std::to_string(static_cast<int>(ev.sensor)) +
                                 ":" + std::to_string(ev.sequence);
        if (!recent_dedup_.insert(dkey).second) {
            ++dupes_;
            return false;
        }
        dedup_order_.push_back(dkey);
        if (dedup_order_.size() > 2048) {
            recent_dedup_.erase(dedup_order_.front());
            dedup_order_.pop_front();
        }
    }

    const bool high = ev.hard_rule_match || ev.sensor == SensorId::Tamper || ev.severity_hint >= 0.85;
    const std::size_t total = high_prio_.size() + normal_prio_.size();
    if (total >= capacity_) {
        if (high && !normal_prio_.empty()) {
            // Evict oldest normal event so high-priority security alerts are preserved
            normal_prio_.pop_front();
            ++dropped_;
        } else {
            ++dropped_;
            return false;
        }
    }

    if (high) {
        high_prio_.push_back(std::move(ev));
    } else {
        normal_prio_.push_back(std::move(ev));
    }
    ++published_;
    cv_.notify_one();
    return true;
}

bool NativeEventBus::pop(SensoryEvent& out, std::uint32_t timeout_ms) {
    std::unique_lock<std::mutex> lock(mutex_);
    if (high_prio_.empty() && normal_prio_.empty()) {
        cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), [this] {
            return shutdown_.load() || !high_prio_.empty() || !normal_prio_.empty();
        });
    }
    if (!high_prio_.empty()) {
        out = std::move(high_prio_.front());
        high_prio_.pop_front();
        ++delivered_;
        return true;
    }
    if (!normal_prio_.empty()) {
        out = std::move(normal_prio_.front());
        normal_prio_.pop_front();
        ++delivered_;
        return true;
    }
    return false;
}

void NativeEventBus::shutdown() noexcept {
    shutdown_.store(true);
    cv_.notify_all();
}

EventBusMetrics NativeEventBus::metrics() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    EventBusMetrics m;
    m.published = published_;
    m.delivered = delivered_;
    m.dropped_backpressure = dropped_;
    m.duplicates_dropped = dupes_;
    m.out_of_order = out_of_order_;
    m.current_depth = high_prio_.size() + normal_prio_.size();
    m.capacity = capacity_;
    return m;
}

} // namespace sentinel::core
