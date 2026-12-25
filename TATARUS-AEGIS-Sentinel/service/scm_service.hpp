#pragma once

#include <atomic>
#include <filesystem>
#include <functional>
#include <string>

namespace sentinel::service {

constexpr const wchar_t* kScmServiceName = L"NaAisService";
constexpr const wchar_t* kScmDisplayName =
    L"NA-AIS - Neurobiologically Inspired Adaptive Artificial Immune System for Windows";

// Registers the service with Windows Service Control Manager (manual start, opt-in, requires Admin).
[[nodiscard]] bool install_scm_service(const std::filesystem::path& exe_path,
                                       const std::filesystem::path& runtime_dir,
                                       std::string& error_out);

// Stops and deletes the service cleanly from Windows SCM (requires Admin).
[[nodiscard]] bool uninstall_scm_service(std::string& error_out);

// Runs the provided worker callback under Windows SCM control (StartServiceCtrlDispatcherW).
[[nodiscard]] int run_as_scm_service(std::function<int(std::atomic<bool>& running)> worker);

} // namespace sentinel::service
