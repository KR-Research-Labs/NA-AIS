#include "mycelia_engine.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#define CL_TARGET_OPENCL_VERSION 120
#include <CL/cl.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstring>

namespace sentinel::adapters {

namespace {

// Minimal dynamic OpenCL function table so Sentinel runs cleanly on any Windows 11 host
// even when OpenCL.dll or a discrete GPU driver is unavailable.
using FnGetPlatformIDs = cl_int(CL_API_CALL*)(cl_uint, cl_platform_id*, cl_uint*);
using FnGetDeviceIDs = cl_int(CL_API_CALL*)(cl_platform_id, cl_device_type, cl_uint, cl_device_id*, cl_uint*);
using FnGetDeviceInfo = cl_int(CL_API_CALL*)(cl_device_id, cl_device_info, size_t, void*, size_t*);
using FnCreateContext = cl_context(CL_API_CALL*)(const cl_context_properties*, cl_uint, const cl_device_id*, void(CL_CALLBACK*)(const char*, const void*, size_t, void*), void*, cl_int*);
using FnCreateCommandQueue = cl_command_queue(CL_API_CALL*)(cl_context, cl_device_id, cl_command_queue_properties, cl_int*);
using FnCreateBuffer = cl_mem(CL_API_CALL*)(cl_context, cl_mem_flags, size_t, void*, cl_int*);
using FnCreateProgramWithSource = cl_program(CL_API_CALL*)(cl_context, cl_uint, const char**, const size_t*, cl_int*);
using FnBuildProgram = cl_int(CL_API_CALL*)(cl_program, cl_uint, const cl_device_id*, const char*, void(CL_CALLBACK*)(cl_program, void*), void*);
using FnCreateKernel = cl_kernel(CL_API_CALL*)(cl_program, const char*, cl_int*);
using FnSetKernelArg = cl_int(CL_API_CALL*)(cl_kernel, cl_uint, size_t, const void*);
using FnEnqueueWriteBuffer = cl_int(CL_API_CALL*)(cl_command_queue, cl_mem, cl_bool, size_t, size_t, const void*, cl_uint, const cl_event*, cl_event*);
using FnEnqueueReadBuffer = cl_int(CL_API_CALL*)(cl_command_queue, cl_mem, cl_bool, size_t, size_t, void*, cl_uint, const cl_event*, cl_event*);
using FnEnqueueNDRangeKernel = cl_int(CL_API_CALL*)(cl_command_queue, cl_kernel, cl_uint, const size_t*, const size_t*, const size_t*, cl_uint, const cl_event*, cl_event*);
using FnFinish = cl_int(CL_API_CALL*)(cl_command_queue);
using FnReleaseMemObject = cl_int(CL_API_CALL*)(cl_mem);
using FnReleaseKernel = cl_int(CL_API_CALL*)(cl_kernel);
using FnReleaseProgram = cl_int(CL_API_CALL*)(cl_program);
using FnReleaseCommandQueue = cl_int(CL_API_CALL*)(cl_command_queue);
using FnReleaseContext = cl_int(CL_API_CALL*)(cl_context);

struct OclApi final {
    FnGetPlatformIDs get_platform_ids = nullptr;
    FnGetDeviceIDs get_device_ids = nullptr;
    FnGetDeviceInfo get_device_info = nullptr;
    FnCreateContext create_context = nullptr;
    FnCreateCommandQueue create_command_queue = nullptr;
    FnCreateBuffer create_buffer = nullptr;
    FnCreateProgramWithSource create_program = nullptr;
    FnBuildProgram build_program = nullptr;
    FnCreateKernel create_kernel = nullptr;
    FnSetKernelArg set_kernel_arg = nullptr;
    FnEnqueueWriteBuffer enqueue_write = nullptr;
    FnEnqueueReadBuffer enqueue_read = nullptr;
    FnEnqueueNDRangeKernel enqueue_ndrange = nullptr;
    FnFinish finish = nullptr;
    FnReleaseMemObject release_mem = nullptr;
    FnReleaseKernel release_kernel = nullptr;
    FnReleaseProgram release_program = nullptr;
    FnReleaseCommandQueue release_queue = nullptr;
    FnReleaseContext release_context = nullptr;

    template <typename T>
    static T load_sym(HMODULE mod, const char* name) noexcept {
        return reinterpret_cast<T>(reinterpret_cast<void*>(GetProcAddress(mod, name)));
    }

    bool load(HMODULE mod) noexcept {
        if (!mod) return false;
        get_platform_ids = load_sym<FnGetPlatformIDs>(mod, "clGetPlatformIDs");
        get_device_ids = load_sym<FnGetDeviceIDs>(mod, "clGetDeviceIDs");
        get_device_info = load_sym<FnGetDeviceInfo>(mod, "clGetDeviceInfo");
        create_context = load_sym<FnCreateContext>(mod, "clCreateContext");
        create_command_queue = load_sym<FnCreateCommandQueue>(mod, "clCreateCommandQueue");
        create_buffer = load_sym<FnCreateBuffer>(mod, "clCreateBuffer");
        create_program = load_sym<FnCreateProgramWithSource>(mod, "clCreateProgramWithSource");
        build_program = load_sym<FnBuildProgram>(mod, "clBuildProgram");
        create_kernel = load_sym<FnCreateKernel>(mod, "clCreateKernel");
        set_kernel_arg = load_sym<FnSetKernelArg>(mod, "clSetKernelArg");
        enqueue_write = load_sym<FnEnqueueWriteBuffer>(mod, "clEnqueueWriteBuffer");
        enqueue_read = load_sym<FnEnqueueReadBuffer>(mod, "clEnqueueReadBuffer");
        enqueue_ndrange = load_sym<FnEnqueueNDRangeKernel>(mod, "clEnqueueNDRangeKernel");
        finish = load_sym<FnFinish>(mod, "clFinish");
        release_mem = load_sym<FnReleaseMemObject>(mod, "clReleaseMemObject");
        release_kernel = load_sym<FnReleaseKernel>(mod, "clReleaseKernel");
        release_program = load_sym<FnReleaseProgram>(mod, "clReleaseProgram");
        release_queue = load_sym<FnReleaseCommandQueue>(mod, "clReleaseCommandQueue");
        release_context = load_sym<FnReleaseContext>(mod, "clReleaseContext");
        return get_platform_ids && get_device_ids && get_device_info && create_context &&
               create_command_queue && create_buffer && create_program && build_program &&
               create_kernel && set_kernel_arg && enqueue_write && enqueue_read &&
               enqueue_ndrange && finish && release_mem && release_kernel &&
               release_program && release_queue && release_context;
    }
};

OclApi g_ocl;

// Deterministic 2D SubQG-inspired reaction-diffusion anomaly field kernel.
// Exact same math is executed in step_cpu() for numerical equivalence verification.
const char* kSubqgFieldKernel = R"CL(
__kernel void mycelia_field_step(
    __global const float* energy_in,
    __global float* energy_out,
    __global const float* phase_in,
    __global float* phase_out,
    __global const float* features,
    const int dim
) {
    const int x = get_global_id(0);
    const int y = get_global_id(1);
    if (x >= dim || y >= dim) return;

    const int idx = y * dim + x;
    const int xm = (x + dim - 1) % dim;
    const int xp = (x + 1) % dim;
    const int ym = (y + dim - 1) % dim;
    const int yp = (y + 1) % dim;

    const float e_c = energy_in[idx];
    const float e_lap = (energy_in[y * dim + xm] + energy_in[y * dim + xp] +
                         energy_in[ym * dim + x] + energy_in[yp * dim + x] - 4.0f * e_c);
    const float p_c = phase_in[idx];
    const float p_lap = (phase_in[y * dim + xm] + phase_in[y * dim + xp] +
                         phase_in[ym * dim + x] + phase_in[yp * dim + x] - 4.0f * p_c);

    // Map 8 normalized threat-domain features spatially across the field
    const float fx = (float)x / (float)dim;
    const float fy = (float)y / (float)dim;
    const int fi = (int)((fx * 4.0f) + (fy >= 0.5f ? 4.0f : 0.0f)) & 7;
    const float drive = features[fi];

    // Smooth nonlinear coupling with strict clamping for numerical stability
    const float interference = sin(p_c * 3.14159265f) * 0.08f;
    float e_next = 0.88f * e_c + 0.09f * e_lap + 0.14f * drive + 0.04f * fabs(interference);
    float p_next = 0.90f * p_c + 0.06f * p_lap + 0.12f * (drive - e_c);

    if (e_next < 0.0f) e_next = 0.0f;
    if (e_next > 4.0f) e_next = 4.0f;
    if (p_next < -3.14159265f) p_next = -3.14159265f;
    if (p_next > 3.14159265f) p_next = 3.14159265f;

    energy_out[idx] = e_next;
    phase_out[idx] = p_next;
}
)CL";

} // namespace

MyceliaEngine::MyceliaEngine(std::size_t grid_dim, bool prefer_gpu)
    : grid_dim_(std::clamp<std::size_t>(grid_dim, 16, 256)),
      energy_(grid_dim_ * grid_dim_, 0.0f),
      energy_next_(grid_dim_ * grid_dim_, 0.0f),
      phase_(grid_dim_ * grid_dim_, 0.0f),
      phase_next_(grid_dim_ * grid_dim_, 0.0f) {
    if (prefer_gpu) {
        gpu_ready_ = init_opencl();
    }
    if (!gpu_ready_) {
        backend_name_ = "CPU Fallback (Deterministic)";
        if (device_info_ == "Not initialized") {
            device_info_ = "OpenCL GPU disabled or unavailable; using deterministic CPU kernel";
        }
    }
}

MyceliaEngine::~MyceliaEngine() {
    release_opencl();
}

bool MyceliaEngine::init_opencl() noexcept {
    try {
        HMODULE lib = LoadLibraryW(L"OpenCL.dll");
        if (!lib) {
            device_info_ = "OpenCL.dll not found";
            return false;
        }
        ocl_lib_ = lib;
        if (!g_ocl.load(lib)) {
            device_info_ = "OpenCL.dll missing required OpenCL 1.2 exports";
            return false;
        }

        cl_uint num_platforms = 0;
        if (g_ocl.get_platform_ids(0, nullptr, &num_platforms) != CL_SUCCESS || num_platforms == 0) {
            device_info_ = "No OpenCL platforms available";
            return false;
        }
        std::vector<cl_platform_id> platforms(num_platforms);
        g_ocl.get_platform_ids(num_platforms, platforms.data(), nullptr);

        cl_device_id chosen_dev = nullptr;
        char chosen_name[256]{};
        for (const auto plat : platforms) {
            cl_uint num_devs = 0;
            if (g_ocl.get_device_ids(plat, CL_DEVICE_TYPE_GPU, 0, nullptr, &num_devs) != CL_SUCCESS ||
                num_devs == 0) {
                continue;
            }
            std::vector<cl_device_id> devs(num_devs);
            g_ocl.get_device_ids(plat, CL_DEVICE_TYPE_GPU, num_devs, devs.data(), nullptr);
            // Prefer discrete GPU (e.g. RX 6500M) over integrated if multiple exist
            for (const auto dev : devs) {
                char name[256]{};
                g_ocl.get_device_info(dev, CL_DEVICE_NAME, sizeof(name), name, nullptr);
                if (!chosen_dev) {
                    chosen_dev = dev;
                    std::memcpy(chosen_name, name, sizeof(name));
                }
                if (std::strstr(name, "6500") != nullptr || std::strstr(name, "gfx1034") != nullptr) {
                    chosen_dev = dev;
                    std::memcpy(chosen_name, name, sizeof(name));
                    break;
                }
            }
            if (chosen_dev) break;
        }

        if (!chosen_dev) {
            device_info_ = "No OpenCL GPU device found";
            return false;
        }

        cl_int err = CL_SUCCESS;
        cl_context ctx = g_ocl.create_context(nullptr, 1, &chosen_dev, nullptr, nullptr, &err);
        if (err != CL_SUCCESS || !ctx) {
            device_info_ = "clCreateContext failed";
            return false;
        }
        ocl_ctx_ = ctx;

        cl_command_queue queue = g_ocl.create_command_queue(ctx, chosen_dev, 0, &err);
        if (err != CL_SUCCESS || !queue) {
            device_info_ = "clCreateCommandQueue failed";
            return false;
        }
        ocl_queue_ = queue;

        const char* src = kSubqgFieldKernel;
        const size_t src_len = std::strlen(src);
        cl_program prog = g_ocl.create_program(ctx, 1, &src, &src_len, &err);
        if (err != CL_SUCCESS || !prog) {
            device_info_ = "clCreateProgramWithSource failed";
            return false;
        }
        ocl_program_ = prog;

        err = g_ocl.build_program(prog, 1, &chosen_dev, "-cl-std=CL1.2", nullptr, nullptr);
        if (err != CL_SUCCESS) {
            device_info_ = "clBuildProgram failed";
            return false;
        }

        cl_kernel kern = g_ocl.create_kernel(prog, "mycelia_field_step", &err);
        if (err != CL_SUCCESS || !kern) {
            device_info_ = "clCreateKernel failed";
            return false;
        }
        ocl_kernel_ = kern;

        const size_t field_bytes = grid_dim_ * grid_dim_ * sizeof(float);
        buf_energy_a_ = g_ocl.create_buffer(ctx, CL_MEM_READ_WRITE | CL_MEM_COPY_HOST_PTR, field_bytes, energy_.data(), &err);
        buf_energy_b_ = g_ocl.create_buffer(ctx, CL_MEM_READ_WRITE | CL_MEM_COPY_HOST_PTR, field_bytes, energy_next_.data(), &err);
        buf_phase_a_ = g_ocl.create_buffer(ctx, CL_MEM_READ_WRITE | CL_MEM_COPY_HOST_PTR, field_bytes, phase_.data(), &err);
        buf_phase_b_ = g_ocl.create_buffer(ctx, CL_MEM_READ_WRITE | CL_MEM_COPY_HOST_PTR, field_bytes, phase_next_.data(), &err);
        buf_features_ = g_ocl.create_buffer(ctx, CL_MEM_READ_ONLY, 8 * sizeof(float), nullptr, &err);
        if (!buf_energy_a_ || !buf_energy_b_ || !buf_phase_a_ || !buf_phase_b_ || !buf_features_) {
            device_info_ = "clCreateBuffer failed";
            return false;
        }

        device_info_ = std::string("OpenCL 1.2 GPU: ") + chosen_name;
        backend_name_ = std::string("OpenCL GPU (") + chosen_name + ")";
        return true;
    } catch (...) {
        device_info_ = "OpenCL init exception";
        return false;
    }
}

void MyceliaEngine::release_opencl() noexcept {
    if (ocl_lib_) {
        if (buf_energy_a_) g_ocl.release_mem(static_cast<cl_mem>(buf_energy_a_));
        if (buf_energy_b_) g_ocl.release_mem(static_cast<cl_mem>(buf_energy_b_));
        if (buf_phase_a_) g_ocl.release_mem(static_cast<cl_mem>(buf_phase_a_));
        if (buf_phase_b_) g_ocl.release_mem(static_cast<cl_mem>(buf_phase_b_));
        if (buf_features_) g_ocl.release_mem(static_cast<cl_mem>(buf_features_));
        if (ocl_kernel_) g_ocl.release_kernel(static_cast<cl_kernel>(ocl_kernel_));
        if (ocl_program_) g_ocl.release_program(static_cast<cl_program>(ocl_program_));
        if (ocl_queue_) g_ocl.release_queue(static_cast<cl_command_queue>(ocl_queue_));
        if (ocl_ctx_) g_ocl.release_context(static_cast<cl_context>(ocl_ctx_));
        FreeLibrary(static_cast<HMODULE>(ocl_lib_));
    }
    buf_energy_a_ = buf_energy_b_ = buf_phase_a_ = buf_phase_b_ = buf_features_ = nullptr;
    ocl_kernel_ = ocl_program_ = ocl_queue_ = ocl_ctx_ = ocl_lib_ = nullptr;
    gpu_ready_ = false;
}

void MyceliaEngine::reset() noexcept {
    std::fill(energy_.begin(), energy_.end(), 0.0f);
    std::fill(energy_next_.begin(), energy_next_.end(), 0.0f);
    std::fill(phase_.begin(), phase_.end(), 0.0f);
    std::fill(phase_next_.begin(), phase_next_.end(), 0.0f);
    baseline_energy_ = 0.05;
    baseline_calibrated_ = false;
    step_count_ = 0;
    if (gpu_ready_) {
        const size_t bytes = grid_dim_ * grid_dim_ * sizeof(float);
        auto q = static_cast<cl_command_queue>(ocl_queue_);
        g_ocl.enqueue_write(q, static_cast<cl_mem>(buf_energy_a_), CL_FALSE, 0, bytes, energy_.data(), 0, nullptr, nullptr);
        g_ocl.enqueue_write(q, static_cast<cl_mem>(buf_energy_b_), CL_FALSE, 0, bytes, energy_.data(), 0, nullptr, nullptr);
        g_ocl.enqueue_write(q, static_cast<cl_mem>(buf_phase_a_), CL_FALSE, 0, bytes, phase_.data(), 0, nullptr, nullptr);
        g_ocl.enqueue_write(q, static_cast<cl_mem>(buf_phase_b_), CL_FALSE, 0, bytes, phase_.data(), 0, nullptr, nullptr);
        g_ocl.finish(q);
        ping_pong_ = false;
    }
}

MyceliaFieldResult MyceliaEngine::step(const std::array<double, 8>& features, bool force_cpu) {
    if (gpu_ready_ && !force_cpu) {
        return step_gpu(features);
    }
    return step_cpu(features);
}

MyceliaFieldResult MyceliaEngine::step_cpu(const std::array<double, 8>& features) {
    const auto t0 = std::chrono::steady_clock::now();
    std::array<float, 8> feat{};
    for (std::size_t i = 0; i < 8; ++i) {
        const double v = std::isfinite(features[i]) ? std::clamp(features[i], 0.0, 1.0) : 0.0;
        feat[i] = static_cast<float>(v);
    }

    const std::size_t dim = grid_dim_;
    for (std::size_t y = 0; y < dim; ++y) {
        const std::size_t ym = (y + dim - 1) % dim;
        const std::size_t yp = (y + 1) % dim;
        const float fy = static_cast<float>(y) / static_cast<float>(dim);
        for (std::size_t x = 0; x < dim; ++x) {
            const std::size_t xm = (x + dim - 1) % dim;
            const std::size_t xp = (x + 1) % dim;
            const std::size_t idx = y * dim + x;
            const float e_c = energy_[idx];
            const float e_lap = energy_[y * dim + xm] + energy_[y * dim + xp] +
                                energy_[ym * dim + x] + energy_[yp * dim + x] - 4.0f * e_c;
            const float p_c = phase_[idx];
            const float p_lap = phase_[y * dim + xm] + phase_[y * dim + xp] +
                                phase_[ym * dim + x] + phase_[yp * dim + x] - 4.0f * p_c;

            const float fx = static_cast<float>(x) / static_cast<float>(dim);
            const std::size_t fi = (static_cast<std::size_t>(fx * 4.0f) + (fy >= 0.5f ? 4U : 0U)) & 7U;
            const float drive = feat[fi];

            const float interference = std::sin(p_c * 3.14159265f) * 0.08f;
            float e_next = 0.88f * e_c + 0.09f * e_lap + 0.14f * drive + 0.04f * std::fabs(interference);
            float p_next = 0.90f * p_c + 0.06f * p_lap + 0.12f * (drive - e_c);

            e_next = std::clamp(e_next, 0.0f, 4.0f);
            p_next = std::clamp(p_next, -3.14159265f, 3.14159265f);
            energy_next_[idx] = e_next;
            phase_next_[idx] = p_next;
        }
    }

    energy_.swap(energy_next_);
    phase_.swap(phase_next_);
    const auto t1 = std::chrono::steady_clock::now();

    double sum = 0.0;
    double max_e = 0.0;
    double int_sum = 0.0;
    bool stable = true;
    for (std::size_t i = 0; i < energy_.size(); ++i) {
        if (!std::isfinite(energy_[i]) || !std::isfinite(phase_[i])) {
            stable = false;
            continue;
        }
        sum += energy_[i];
        if (energy_[i] > max_e) max_e = energy_[i];
        int_sum += std::fabs(phase_[i]);
    }
    const double inv = 1.0 / static_cast<double>(energy_.size());
    const double mean_e = sum * inv;
    const double int_norm = int_sum * inv / 3.14159265;

    if (!baseline_calibrated_ && ++step_count_ >= 4) {
        baseline_energy_ = std::max(0.05, mean_e);
        baseline_calibrated_ = true;
    }

    MyceliaFieldResult res;
    res.field_energy_mean = mean_e;
    res.field_energy_max = max_e;
    res.interference_norm = std::clamp(int_norm, 0.0, 1.0);
    res.anomaly_score = std::clamp((mean_e - baseline_energy_) * 1.4 + (max_e * 0.15), 0.0, 1.0);
    res.step_latency_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    res.transfer_latency_ms = 0.0;
    res.used_gpu = false;
    res.numerically_stable = stable;
    res.backend_name = "CPU Fallback (Deterministic)";
    return res;
}

MyceliaFieldResult MyceliaEngine::step_gpu(const std::array<double, 8>& features) {
    std::array<float, 8> feat{};
    for (std::size_t i = 0; i < 8; ++i) {
        const double v = std::isfinite(features[i]) ? std::clamp(features[i], 0.0, 1.0) : 0.0;
        feat[i] = static_cast<float>(v);
    }

    auto q = static_cast<cl_command_queue>(ocl_queue_);
    auto k = static_cast<cl_kernel>(ocl_kernel_);
    auto e_in = static_cast<cl_mem>(ping_pong_ ? buf_energy_b_ : buf_energy_a_);
    auto e_out = static_cast<cl_mem>(ping_pong_ ? buf_energy_a_ : buf_energy_b_);
    auto p_in = static_cast<cl_mem>(ping_pong_ ? buf_phase_b_ : buf_phase_a_);
    auto p_out = static_cast<cl_mem>(ping_pong_ ? buf_phase_a_ : buf_phase_b_);
    auto f_buf = static_cast<cl_mem>(buf_features_);
    const int dim_i = static_cast<int>(grid_dim_);

    const auto tx0 = std::chrono::steady_clock::now();
    cl_int err = g_ocl.enqueue_write(q, f_buf, CL_TRUE, 0, sizeof(feat), feat.data(), 0, nullptr, nullptr);
    const auto tx1 = std::chrono::steady_clock::now();
    if (err != CL_SUCCESS) {
        return step_cpu(features);
    }

    g_ocl.set_kernel_arg(k, 0, sizeof(cl_mem), &e_in);
    g_ocl.set_kernel_arg(k, 1, sizeof(cl_mem), &e_out);
    g_ocl.set_kernel_arg(k, 2, sizeof(cl_mem), &p_in);
    g_ocl.set_kernel_arg(k, 3, sizeof(cl_mem), &p_out);
    g_ocl.set_kernel_arg(k, 4, sizeof(cl_mem), &f_buf);
    g_ocl.set_kernel_arg(k, 5, sizeof(int), &dim_i);

    const size_t global[2] = { grid_dim_, grid_dim_ };
    const auto k0 = std::chrono::steady_clock::now();
    err = g_ocl.enqueue_ndrange(q, k, 2, nullptr, global, nullptr, 0, nullptr, nullptr);
    if (err == CL_SUCCESS) {
        err = g_ocl.finish(q);
    }
    const auto k1 = std::chrono::steady_clock::now();
    if (err != CL_SUCCESS) {
        return step_cpu(features);
    }

    const size_t bytes = grid_dim_ * grid_dim_ * sizeof(float);
    const auto rx0 = std::chrono::steady_clock::now();
    err = g_ocl.enqueue_read(q, e_out, CL_TRUE, 0, bytes, energy_.data(), 0, nullptr, nullptr);
    if (err == CL_SUCCESS) {
        err = g_ocl.enqueue_read(q, p_out, CL_TRUE, 0, bytes, phase_.data(), 0, nullptr, nullptr);
    }
    const auto rx1 = std::chrono::steady_clock::now();
    if (err != CL_SUCCESS) {
        return step_cpu(features);
    }

    ping_pong_ = !ping_pong_;

    double sum = 0.0;
    double max_e = 0.0;
    double int_sum = 0.0;
    bool stable = true;
    for (std::size_t i = 0; i < energy_.size(); ++i) {
        if (!std::isfinite(energy_[i]) || !std::isfinite(phase_[i])) {
            stable = false;
            continue;
        }
        sum += energy_[i];
        if (energy_[i] > max_e) max_e = energy_[i];
        int_sum += std::fabs(phase_[i]);
    }
    const double inv = 1.0 / static_cast<double>(energy_.size());
    const double mean_e = sum * inv;
    const double int_norm = int_sum * inv / 3.14159265;

    if (!baseline_calibrated_ && ++step_count_ >= 4) {
        baseline_energy_ = std::max(0.05, mean_e);
        baseline_calibrated_ = true;
    }

    MyceliaFieldResult res;
    res.field_energy_mean = mean_e;
    res.field_energy_max = max_e;
    res.interference_norm = std::clamp(int_norm, 0.0, 1.0);
    res.anomaly_score = std::clamp((mean_e - baseline_energy_) * 1.4 + (max_e * 0.15), 0.0, 1.0);
    res.step_latency_ms = std::chrono::duration<double, std::milli>(k1 - k0).count();
    res.transfer_latency_ms = std::chrono::duration<double, std::milli>((tx1 - tx0) + (rx1 - rx0)).count();
    res.used_gpu = true;
    res.numerically_stable = stable;
    res.backend_name = backend_name_;
    return res;
}

std::vector<float> MyceliaEngine::field_preview(std::size_t dim) const {
    std::vector<float> out(dim * dim, 0.0f);
    if (dim == 0 || energy_.empty()) return out;
    const std::size_t step_sz = std::max<std::size_t>(1, grid_dim_ / dim);
    for (std::size_t y = 0; y < dim; ++y) {
        const std::size_t sy = std::min(y * step_sz, grid_dim_ - 1);
        for (std::size_t x = 0; x < dim; ++x) {
            const std::size_t sx = std::min(x * step_sz, grid_dim_ - 1);
            out[y * dim + x] = energy_[sy * grid_dim_ + sx];
        }
    }
    return out;
}

} // namespace sentinel::adapters
