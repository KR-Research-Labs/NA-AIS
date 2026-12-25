cmake_minimum_required(VERSION 3.24)
project(NaAis VERSION 1.9.4 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

# Prefer repository-relative vendored/checked-out deps (for clean CI builds),
# falling back to the local developer layout on H:/AI_Secure.
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../deps/AI-Shield/src/sha256.cpp")
    set(_DEFAULT_AI_SHIELD_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../deps/AI-Shield")
else()
    set(_DEFAULT_AI_SHIELD_DIR "H:/AI_Secure/AI-Shield")
endif()
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../deps/TATARUS-Research/CMakeLists.txt")
    set(_DEFAULT_TATARUS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../deps/TATARUS-Research")
else()
    set(_DEFAULT_TATARUS_DIR "H:/AI_Secure/TATARUS-Research")
endif()
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../deps/OpenCL/CL/cl.h")
    set(_DEFAULT_OPENCL_INC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../deps/OpenCL")
else()
    set(_DEFAULT_OPENCL_INC_DIR "H:/AI_Secure/CC_OpenCl_Enterprise")
endif()

set(AI_SHIELD_DIR "${_DEFAULT_AI_SHIELD_DIR}" CACHE PATH "Path to AI-Shield source repository")
set(TATARUS_DIR "${_DEFAULT_TATARUS_DIR}" CACHE PATH "Path to TATARUS-Research SDK v4.0.0 source repository")
set(OPENCL_INC_DIR "${_DEFAULT_OPENCL_INC_DIR}" CACHE PATH "Path to OpenCL headers directory")

foreach(_dep_var AI_SHIELD_DIR TATARUS_DIR)
    if(NOT EXISTS "${${_dep_var}}/CMakeLists.txt" AND NOT EXISTS "${${_dep_var}}/src/sha256.cpp")
        message(FATAL_ERROR "Missing external dependency ${_dep_var}='${${_dep_var}}'. Pass -D${_dep_var}=<path> to CMake.")
    endif()
endforeach()

# ==============================================================================
# 1. AI-Shield Core (Apache 2.0, compiled read-only from H:\AI_Secure\AI-Shield)
# ==============================================================================
add_library(sentinel_ai_shield_core STATIC
    "${AI_SHIELD_DIR}/src/abi2.cpp"
    "${AI_SHIELD_DIR}/src/abi_validation.cpp"
    "${AI_SHIELD_DIR}/src/audit.cpp"
    "${AI_SHIELD_DIR}/src/causal_graph.cpp"
    "${AI_SHIELD_DIR}/src/detection.cpp"
    "${AI_SHIELD_DIR}/src/policy.cpp"
    "${AI_SHIELD_DIR}/src/process_consequence.cpp"
    "${AI_SHIELD_DIR}/src/ransomware.cpp"
    "${AI_SHIELD_DIR}/src/risk.cpp"
    "${AI_SHIELD_DIR}/src/sha256.cpp"
)
target_include_directories(sentinel_ai_shield_core PUBLIC "${AI_SHIELD_DIR}/include")
if(MSVC)
    target_compile_options(sentinel_ai_shield_core PRIVATE /W4 /permissive- /sdl /GS /EHsc)
endif()

# ==============================================================================
# 2. TATARUS-Research FULL Official SDK v4.0.0 (GPLv3, read-only)
#    Includes: tatarus_neurobiology, tatarus_organism (NERVUS + Organism),
#              tatarus_sdk (RobotMind + IMAGINATIO + Cartography),
#              tatarus_cortex (CortexOrchestrator + Phase 11-15 + TACMR)
# ==============================================================================
set(TATARUS_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(TATARUS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(TATARUS_BUILD_SHARED OFF CACHE BOOL "" FORCE)
set(TATARUS_BUILD_CORTEX ON CACHE BOOL "" FORCE)
add_subdirectory("${TATARUS_DIR}" "${CMAKE_BINARY_DIR}/tatarus_sdk_build" EXCLUDE_FROM_ALL)

# ==============================================================================
# 3. Sentinel Core Library (STRICT: Warnings as Errors /W4 /WX)
# ==============================================================================
add_library(sentinel_core STATIC
    core/sentinel_crypto.cpp
    core/key_manager.cpp
    core/event_bus.cpp
    config/network_policy.cpp
    adapters/ai_shield/ai_shield_adapter.cpp
    adapters/cerberus/cerberus_adapter.cpp
    adapters/mycelia/mycelia_engine.cpp
    adapters/tacmr/tacmr_memory.cpp
    sensors/windows_sensors.cpp
    sensors/etw_sensor.cpp
    sensors/sysmon_bridge.cpp
    immune/tatarus_immune_core.cpp
    immune/dream_consolidator.cpp
    immune/tatarus_sdk_adapter.cpp
    policy/deterministic_policy_gate.cpp
    policy/ui_allowlist.cpp
    enforcement/enforcement_engine.cpp
    forensics/evidence_vault.cpp
    correlation/correlation_engine.cpp
)
target_include_directories(sentinel_core PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${OPENCL_INC_DIR}"
)
target_link_libraries(sentinel_core PUBLIC
    sentinel_ai_shield_core
    tatarus_sdk
    tatarus_cortex
    bcrypt
    ncrypt
    crypt32
    wintrust
    advapi32
    iphlpapi
    ws2_32
    setupapi
    psapi
    wevtapi
)
target_compile_definitions(sentinel_core PUBLIC WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
if(MSVC)
    target_compile_options(sentinel_core PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

# ==============================================================================
# 4. Executables
# ==============================================================================
add_executable(na_ais_service service/main.cpp service/scm_service.cpp service/control_pipe.cpp)
target_link_libraries(na_ais_service PRIVATE sentinel_core)
if(MSVC)
    target_compile_options(na_ais_service PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(na_ais_collector collector/main.cpp)
target_link_libraries(na_ais_collector PRIVATE sentinel_core)
if(MSVC)
    target_compile_options(na_ais_collector PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(na_ais_verify tools/sentinel_verify.cpp)
target_link_libraries(na_ais_verify PRIVATE sentinel_core)
if(MSVC)
    target_compile_options(na_ais_verify PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(na_ais_watchdog watchdog/main.cpp)
target_link_libraries(na_ais_watchdog PRIVATE sentinel_core)
if(MSVC)
    target_compile_options(na_ais_watchdog PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(na_ais_gui WIN32 gui/main.cpp)
target_link_libraries(na_ais_gui PRIVATE user32 gdi32 shell32 psapi)
target_compile_definitions(na_ais_gui PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX UNICODE _UNICODE)
if(MSVC)
    target_compile_options(na_ais_gui PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(na_ais_tests tests/sentinel_tests.cpp service/control_pipe.cpp)
target_link_libraries(na_ais_tests PRIVATE sentinel_core)
if(MSVC)
    target_compile_options(na_ais_tests PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(na_ais_benchmark benchmarks/sentinel_benchmark.cpp)
target_link_libraries(na_ais_benchmark PRIVATE sentinel_core)
if(MSVC)
    target_compile_options(na_ais_benchmark PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(roh_dream_benchmark benchmarks/roh_dream_benchmark.cpp)
target_link_libraries(roh_dream_benchmark PRIVATE sentinel_core)
if(MSVC)
    target_compile_options(roh_dream_benchmark PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(roh_causal_ablation benchmarks/roh_causal_ablation.cpp)
target_link_libraries(roh_causal_ablation PRIVATE sentinel_core)
if(MSVC)
    target_compile_options(roh_causal_ablation PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(roh_physiological_dream_cycle benchmarks/roh_physiological_dream_cycle.cpp)
target_link_libraries(roh_physiological_dream_cycle PRIVATE sentinel_core)
if(MSVC)
    target_compile_options(roh_physiological_dream_cycle PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(roh_engram_discrimination benchmarks/roh_engram_discrimination.cpp)
target_link_libraries(roh_engram_discrimination PRIVATE sentinel_core)
if(MSVC)
    target_compile_options(roh_engram_discrimination PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(roh_native_engram_recognition benchmarks/roh_native_engram_recognition.cpp)
target_link_libraries(roh_native_engram_recognition PRIVATE sentinel_core)
if(MSVC)
    target_compile_options(roh_native_engram_recognition PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(roh_episodic_replay benchmarks/roh_episodic_replay.cpp)
target_link_libraries(roh_episodic_replay PRIVATE sentinel_core)
if(MSVC)
    target_compile_options(roh_episodic_replay PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(roh_isolation_i01_i03 benchmarks/roh_isolation_i01_i03.cpp)
target_link_libraries(roh_isolation_i01_i03 PRIVATE sentinel_core)
if(MSVC)
    target_compile_options(roh_isolation_i01_i03 PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(tatarus_sdk_integration_test tests/tatarus_sdk_integration_test.cpp)
target_link_libraries(tatarus_sdk_integration_test PRIVATE sentinel_core)
if(MSVC)
    target_compile_options(tatarus_sdk_integration_test PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(na_ais_testlab testlab/sent_a03_testlab.cpp)
target_link_libraries(na_ais_testlab PRIVATE sentinel_core)
if(MSVC)
    target_compile_options(na_ais_testlab PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(na_ais_vi_suite testlab/vi_verification_suite.cpp)
target_link_libraries(na_ais_vi_suite PRIVATE sentinel_core)
if(MSVC)
    target_compile_options(na_ais_vi_suite PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(na_ais_real_e2e testlab/real_world_e2e_test.cpp)
target_link_libraries(na_ais_real_e2e PRIVATE sentinel_core)
if(MSVC)
    target_compile_options(na_ais_real_e2e PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(na_ais_watchdog_crash_test testlab/watchdog_crash_test.cpp)
target_link_libraries(na_ais_watchdog_crash_test PRIVATE sentinel_core)
if(MSVC)
    target_compile_options(na_ais_watchdog_crash_test PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()
