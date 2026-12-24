cmake_minimum_required(VERSION 3.24)
project(SentinelAtlas VERSION 1.5.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

add_executable(atlas_target test_targets/atlas_target.cpp)
target_link_libraries(atlas_target PRIVATE wtsapi32 setupapi)
target_compile_definitions(atlas_target PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
if(MSVC)
    target_compile_options(atlas_target PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()

add_executable(atlas_controller
    controller/atlas_controller.cpp
    telemetry/atlas_observer.cpp
)
target_include_directories(atlas_controller PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(atlas_controller PRIVATE advapi32 ws2_32)
target_compile_definitions(atlas_controller PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
if(MSVC)
    target_compile_options(atlas_controller PRIVATE /W4 /WX /permissive- /sdl /GS /EHsc)
endif()
