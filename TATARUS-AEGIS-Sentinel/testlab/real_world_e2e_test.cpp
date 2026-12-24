#include "../core/event_bus.hpp"
#include "../core/sentinel_clock.hpp"
#include "../core/sentinel_version.hpp"
#include "../correlation/correlation_engine.hpp"
#include "../enforcement/enforcement_engine.hpp"
#include "../forensics/evidence_vault.hpp"
#include "../sensors/windows_sensors.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>

// REAL OS Sensor-to-Enforcement Proof Test (NO injected fake SensoryEvent!)
// 1. Spawns a real harmless local TCP listener on 127.0.0.1:<ephemeral>
// 2. Configures real WindowsSensorSuite with that port as policy-blocked
// 3. Opens a real outbound TCP connection from this process
// 4. Calls real WindowsSensorSuite::collect() (GetExtendedTcpTable IPv4)
// 5. Verifies real OS event -> EventBus -> TATARUS -> Correlation -> PolicyGate(BlockNetwork) -> EvidenceVault!
// 6. Also tests crash-safe Quarantine WAL replay (uncommitted INTENT -> RECOVERY_REQUIRED)
int main() {
    std::cout << "=== TATARUS AEGIS SENTINEL " << sentinel::kSentinelVersionString
              << " — REAL Sensor-to-Enforcement E2E Proof ===\n";

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::cerr << "[FAIL] WSAStartup failed\n";
        return 1;
    }

    SOCKET listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0; // ephemeral
    if (bind(listen_sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        listen(listen_sock, 1) != 0) {
        closesocket(listen_sock);
        WSACleanup();
        std::cerr << "[FAIL] Could not bind/listen local loopback test server\n";
        return 1;
    }
    int addr_len = sizeof(addr);
    getsockname(listen_sock, reinterpret_cast<sockaddr*>(&addr), &addr_len);
    const std::uint16_t test_port = ntohs(addr.sin_port);
    std::cout << "[INFO] Local harmless test server listening on 127.0.0.1:" << test_port << "\n";

    std::atomic<bool> server_done{false};
    std::thread server_thread([&] {
        sockaddr_in cli{};
        int clen = sizeof(cli);
        SOCKET accepted = accept(listen_sock, reinterpret_cast<sockaddr*>(&cli), &clen);
        if (accepted != INVALID_SOCKET) {
            char buf[128]{};
            recv(accepted, buf, sizeof(buf) - 1, 0);
            Sleep(300); // keep socket ESTABLISHED long enough for snapshot poll
            closesocket(accepted);
        }
        server_done.store(true);
    });

    sentinel::sensors::WindowsSensorSuite sensors;
    sensors.add_blocked_network_port(test_port);
    (void)sensors.collect(); // Baseline pass

    // Open a REAL outbound TCP connection with harmless synthetic payload
    SOCKET client_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    bool connected = (connect(client_sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    if (connected) {
        const char* msg = "SENTINEL_130_HARMLESS_E2E_LOOPBACK_TEST";
        send(client_sock, msg, static_cast<int>(strlen(msg)), 0);
    }

    // Capture REAL OS telemetry (NO injected fake SensoryEvent!)
    const auto snap = sensors.collect();
    sentinel::core::NativeEventBus bus(256);
    for (const auto& ev : snap.new_events) {
        (void)bus.publish(ev);
    }

    sentinel::correlation::SentinelCorrelationEngine engine(false, sentinel::OperatingMode::Protect);
    sentinel::forensics::EvidenceVault vault(sentinel::forensics::EvidenceVault::generate_key());

    bool captured_by_real_sensor = false;
    bool typed_endpoint_ok = false;
    bool policy_selected_block_network = false;

    sentinel::SensoryEvent ev;
    while (bus.pop(ev, 0)) {
        if (ev.sensor == sentinel::SensorId::Network &&
            ev.net_endpoint.valid &&
            ev.net_endpoint.remote_port == test_port) {
            captured_by_real_sensor = true;
            typed_endpoint_ok = (ev.net_endpoint.protocol == "TCP" &&
                                 ev.net_endpoint.ip_version == "IPv4" &&
                                 ev.net_endpoint.remote_ip == "127.0.0.1");
            const auto assess = engine.evaluate(ev, false, false);
            policy_selected_block_network = (assess.authorized_action == sentinel::PolicyAction::BlockNetwork);
            (void)vault.append(ev.timestamp_unix_ms, "REAL_NET_E2E",
                               "ep=" + ev.target + ";auth=" + sentinel::to_string(assess.authorized_action));
            std::cout << "[INFO] REAL OS event matched! rule=" << ev.hard_rule_id
                      << " ep=" << ev.net_endpoint.protocol << " " << ev.net_endpoint.ip_version
                      << " " << ev.net_endpoint.remote_ip << ":" << ev.net_endpoint.remote_port
                      << " authorized=" << sentinel::to_string(assess.authorized_action) << "\n";
        }
    }

    closesocket(client_sock);
    closesocket(listen_sock);
    if (server_thread.joinable()) server_thread.join();
    WSACleanup();

    // Test 2: Crash-safe Quarantine WAL replay (simulate crash after INTENT before COMMIT)
    const std::filesystem::path wal_dir = "H:\\AI_Secure\\TATARUS-AEGIS-Sentinel\\runtime\\wal_test_tmp";
    std::error_code ec;
    std::filesystem::remove_all(wal_dir, ec);
    std::filesystem::create_directories(wal_dir);
    {
        std::ofstream wal(wal_dir / "quarantine_wal.tsv", std::ios::binary | std::ios::trunc);
        wal << "INTENT\t1700000000000\tQTN-CRASH-1\tC:\\dummy\\a.bin\tC:\\dummy\\a.qtn\tdeadbeef\n";
    }
    sentinel::enforcement::EnforcementEngine enf(wal_dir);
    const bool clean_load = enf.load_quarantine_manifest(); // must return false due to uncommitted INTENT!
    std::filesystem::remove_all(wal_dir, ec);

    const bool wal_detected_crash = !clean_load;
    const bool vault_ok = vault.verify_all().valid && vault.count() >= 1;

    std::cout << "[" << (connected ? "PASS" : "FAIL") << "] Real loopback TCP connection established\n";
    std::cout << "[" << (captured_by_real_sensor ? "PASS" : "FAIL") << "] Real OS WindowsSensorSuite captured live TCP connection\n";
    std::cout << "[" << (typed_endpoint_ok ? "PASS" : "FAIL") << "] Typed NetworkEndpoint preserved (TCP/IPv4/127.0.0.1)\n";
    std::cout << "[" << (policy_selected_block_network ? "PASS" : "FAIL") << "] PolicyGate automatically chose BlockNetwork (not ContainProcess)\n";
    std::cout << "[" << (vault_ok ? "PASS" : "FAIL") << "] Evidence Vault verified real captured event\n";
    std::cout << "[" << (wal_detected_crash ? "PASS" : "FAIL") << "] Quarantine WAL detects uncommitted INTENT crash -> RECOVERY_REQUIRED\n";

    const bool all_pass = connected && captured_by_real_sensor && typed_endpoint_ok &&
                          policy_selected_block_network && vault_ok && wal_detected_crash;
    std::cout << "=== REAL E2E PROOF RESULT: " << (all_pass ? "PASS" : "FAIL") << " ===\n";
    return all_pass ? 0 : 1;
}
