#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace sentinel::adapters {

struct MyceliaFieldResult final {
    double anomaly_score = 0.0;        // [0,1] field energy deviation vs baseline
    double field_energy_mean = 0.0;
    double field_energy_max = 0.0;
    double interference_norm = 0.0;
    double step_latency_ms = 0.0;
    double transfer_latency_ms = 0.0;
    bool used_gpu = false;
    bool numerically_stable = true;
    std::string backend_name;          // e.g. "OpenCL GPU: AMD Radeon RX 6500M" or "CPU Fallback"
};

class MyceliaEngine final {
public:
    explicit MyceliaEngine(std::size_t grid_dim = 64, bool prefer_gpu = true);
    ~MyceliaEngine();
    MyceliaEngine(const MyceliaEngine&) = delete;
    MyceliaEngine& operator=(const MyceliaEngine&) = delete;

    [[nodiscard]] bool gpu_available() const noexcept { return gpu_ready_; }
    [[nodiscard]] const std::string& backend_name() const noexcept { return backend_name_; }
    [[nodiscard]] const std::string& device_info() const noexcept { return device_info_; }
    [[nodiscard]] std::size_t grid_dim() const noexcept { return grid_dim_; }
    [[nodiscard]] std::size_t vram_bytes() const noexcept { return grid_dim_ * grid_dim_ * sizeof(float) * 3; }

    // Injects an 8-D normalized feature vector [0,1] into the 2D SubQG-inspired field
    // and advances the deterministic reaction-diffusion anomaly field by one step.
    [[nodiscard]] MyceliaFieldResult step(const std::array<double, 8>& features, bool force_cpu = false);

    // Resets the field state back to calm homeostasis baseline.
    void reset() noexcept;

    // Captures a lightweight downsampled snapshot (e.g., 16x16) for GUI visualization.
    [[nodiscard]] std::vector<float> field_preview(std::size_t dim = 16) const;

private:
    bool init_opencl() noexcept;
    void release_opencl() noexcept;
    [[nodiscard]] MyceliaFieldResult step_cpu(const std::array<double, 8>& features);
    [[nodiscard]] MyceliaFieldResult step_gpu(const std::array<double, 8>& features);

    std::size_t grid_dim_ = 64;
    std::vector<float> energy_;
    std::vector<float> energy_next_;
    std::vector<float> phase_;
    std::vector<float> phase_next_;
    double baseline_energy_ = 0.05;
    bool baseline_calibrated_ = false;
    std::uint64_t step_count_ = 0;

    bool gpu_ready_ = false;
    std::string backend_name_ = "CPU Fallback (Deterministic)";
    std::string device_info_ = "Not initialized";

    // Opaque OpenCL handles (dynamically loaded from OpenCL.dll)
    void* ocl_lib_ = nullptr;
    void* ocl_ctx_ = nullptr;
    void* ocl_queue_ = nullptr;
    void* ocl_program_ = nullptr;
    void* ocl_kernel_ = nullptr;
    void* buf_energy_a_ = nullptr;
    void* buf_energy_b_ = nullptr;
    void* buf_phase_a_ = nullptr;
    void* buf_phase_b_ = nullptr;
    void* buf_features_ = nullptr;
    bool ping_pong_ = false;
};

} // namespace sentinel::adapters
