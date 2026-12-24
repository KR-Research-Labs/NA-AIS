#include "immune/tatarus_sdk_adapter.hpp"

#include <filesystem>
#include <iostream>
#include <stdexcept>

namespace {
void require(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "[FAIL] " << msg << "\n";
        throw std::runtime_error(msg);
    }
}
} // namespace

int main() {
    sentinel::immune::TatarusSdkAdapter adapter(20261224ULL);
    auto st0 = adapter.status();
    require(st0.initialized, "adapter initialized");
    require(st0.shadow_only, "shadow_only must be true");
    require(st0.executive_goals >= 1, "executive goal pushed");

    sentinel::SensoryEvent ev1;
    ev1.sequence = 1;
    ev1.timestamp_unix_ms = 1798120000000ULL;
    ev1.sensor = sentinel::SensorId::Process;
    ev1.pid = 4242;
    ev1.creation_time_ft = 134425000000000000ULL;
    ev1.process_name = "signed_helper.exe";
    ev1.signed_trusted = true;
    ev1.authorized_by_policy = true;
    ev1.authorized_context = true;
    ev1.features = {0.1, 0.05, 0.0, 0.0, 0.1, 0.0, 0.0, 0.0};
    require(adapter.observe_event(ev1, 0.12), "observe_event ev1");
    adapter.record_validated_outcome(ev1, false, "AUTHORIZED_POLICY_CONTEXT");

    sentinel::SensoryEvent ev2;
    ev2.sequence = 2;
    ev2.timestamp_unix_ms = 1798120000500ULL;
    ev2.sensor = sentinel::SensorId::MemoryIntegrity;
    ev2.pid = 9001;
    ev2.creation_time_ft = 134425000001000000ULL;
    ev2.process_name = "suspicious_test.exe";
    ev2.detail = "Private RWX + cross-process injection indicator";
    ev2.hard_rule_match = true;
    ev2.features = {0.9, 0.8, 0.7, 0.6, 0.5, 0.4, 0.3, 0.2};
    require(adapter.observe_event(ev2, 0.88), "observe_event ev2");
    adapter.record_validated_outcome(ev2, true, "HARD_RULE_R01");

    adapter.close_episode(true);
    adapter.run_idle_cycle(16);

    auto st1 = adapter.status();
    require(st1.observations == 2, "observations == 2");
    require(st1.predictions == 2, "predictions == 2");
    require(st1.validated_benign == 1, "validated_benign == 1");
    require(st1.confirmed_violations == 1, "confirmed_violations == 1");
    require(st1.episodes_closed == 1, "episodes_closed == 1");
    require(st1.sleep_cycles == 1, "sleep_cycles == 1");
    require(st1.rest_ticks == 16, "rest_ticks == 16");
    require(st1.working_memory_items >= 1, "working_memory_items >= 1");

    const std::filesystem::path snap_dir = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\build\\sdk_adapter_test_snap";
    std::filesystem::remove_all(snap_dir);
    require(adapter.save_state(snap_dir), "save_state");

    sentinel::immune::TatarusSdkAdapter reloaded(20261224ULL);
    require(reloaded.load_state(snap_dir), "load_state");
    auto st2 = reloaded.status();
    require(st2.snapshots_loaded == 1, "snapshots_loaded == 1");
    require(st2.mind_step >= st1.mind_step, "mind_step restored");
    require(st2.executive_goals >= 1, "executive_goals restored");
    std::filesystem::remove_all(snap_dir);

    std::cout << "[PASS] tatarus_sdk_integration_test"
              << " | obs=" << st1.observations
              << " | pred=" << st1.predictions
              << " | benign=" << st1.validated_benign
              << " | violations=" << st1.confirmed_violations
              << " | sleep_cycles=" << st1.sleep_cycles
              << " | wm=" << st1.working_memory_items
              << " | mind_step=" << st1.mind_step
              << " | cortex=" << st1.cortex_status
              << " | snapshot_roundtrip=OK\n";
    return 0;
}
