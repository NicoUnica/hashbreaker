#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "opencl_backend.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace hashbreaker {
namespace {

#define HASHBREAKER_CL_CALL __stdcall
using cl_int = int32_t;
using cl_uint = uint32_t;
using cl_ulong = uint64_t;
using cl_bool = cl_uint;
using cl_bitfield = cl_ulong;
using cl_device_type = cl_bitfield;
using cl_mem_flags = cl_bitfield;
using cl_platform_info = cl_uint;
using cl_device_info = cl_uint;
using cl_program_build_info = cl_uint;
using cl_context_properties = std::intptr_t;

struct _cl_platform_id; using cl_platform_id = _cl_platform_id*;
struct _cl_device_id; using cl_device_id = _cl_device_id*;
struct _cl_context; using cl_context = _cl_context*;
struct _cl_command_queue; using cl_command_queue = _cl_command_queue*;
struct _cl_program; using cl_program = _cl_program*;
struct _cl_kernel; using cl_kernel = _cl_kernel*;
struct _cl_mem; using cl_mem = _cl_mem*;

constexpr cl_int CL_SUCCESS = 0;
constexpr cl_int CL_DEVICE_NOT_FOUND = -1;
constexpr cl_bool CL_TRUE = 1;
constexpr cl_device_type CL_DEVICE_TYPE_GPU = 1ULL << 2;
constexpr cl_device_info CL_DEVICE_NAME = 0x102B;
constexpr cl_device_info CL_DEVICE_VENDOR = 0x102C;
constexpr cl_mem_flags CL_MEM_READ_WRITE = 1ULL << 0;
constexpr cl_mem_flags CL_MEM_READ_ONLY = 1ULL << 2;
constexpr cl_program_build_info CL_PROGRAM_BUILD_LOG = 0x1183;

using context_notify = void (HASHBREAKER_CL_CALL *)(const char*, const void*, size_t, void*);
using get_platform_ids_fn = cl_int (HASHBREAKER_CL_CALL *)(cl_uint, cl_platform_id*, cl_uint*);
using get_device_ids_fn = cl_int (HASHBREAKER_CL_CALL *)(cl_platform_id, cl_device_type, cl_uint, cl_device_id*, cl_uint*);
using get_device_info_fn = cl_int (HASHBREAKER_CL_CALL *)(cl_device_id, cl_device_info, size_t, void*, size_t*);
using create_context_fn = cl_context (HASHBREAKER_CL_CALL *)(const cl_context_properties*, cl_uint, const cl_device_id*, context_notify, void*, cl_int*);
using create_queue_fn = cl_command_queue (HASHBREAKER_CL_CALL *)(cl_context, cl_device_id, cl_ulong, cl_int*);
using create_program_fn = cl_program (HASHBREAKER_CL_CALL *)(cl_context, cl_uint, const char**, const size_t*, cl_int*);
using build_program_fn = cl_int (HASHBREAKER_CL_CALL *)(cl_program, cl_uint, const cl_device_id*, const char*, void (HASHBREAKER_CL_CALL *)(cl_program, void*), void*);
using get_program_build_info_fn = cl_int (HASHBREAKER_CL_CALL *)(cl_program, cl_device_id, cl_program_build_info, size_t, void*, size_t*);
using create_kernel_fn = cl_kernel (HASHBREAKER_CL_CALL *)(cl_program, const char*, cl_int*);
using create_buffer_fn = cl_mem (HASHBREAKER_CL_CALL *)(cl_context, cl_mem_flags, size_t, void*, cl_int*);
using set_kernel_arg_fn = cl_int (HASHBREAKER_CL_CALL *)(cl_kernel, cl_uint, size_t, const void*);
using enqueue_write_buffer_fn = cl_int (HASHBREAKER_CL_CALL *)(cl_command_queue, cl_mem, cl_bool, size_t, size_t, const void*, cl_uint, const void*, void*);
using enqueue_read_buffer_fn = cl_int (HASHBREAKER_CL_CALL *)(cl_command_queue, cl_mem, cl_bool, size_t, size_t, void*, cl_uint, const void*, void*);
using enqueue_kernel_fn = cl_int (HASHBREAKER_CL_CALL *)(cl_command_queue, cl_kernel, cl_uint, const size_t*, const size_t*, const size_t*, cl_uint, const void*, void*);
using finish_fn = cl_int (HASHBREAKER_CL_CALL *)(cl_command_queue);
using release_mem_fn = cl_int (HASHBREAKER_CL_CALL *)(cl_mem);
using release_kernel_fn = cl_int (HASHBREAKER_CL_CALL *)(cl_kernel);
using release_program_fn = cl_int (HASHBREAKER_CL_CALL *)(cl_program);
using release_queue_fn = cl_int (HASHBREAKER_CL_CALL *)(cl_command_queue);
using release_context_fn = cl_int (HASHBREAKER_CL_CALL *)(cl_context);

template <typename Function>
Function load_symbol(HMODULE library, const char* name) {
    const FARPROC address = GetProcAddress(library, name);
    if (!address) throw std::runtime_error(std::string("OpenCL.dll does not export ") + name);
    return reinterpret_cast<Function>(address);
}

std::string info_string(get_device_info_fn get_info, cl_device_id device, cl_device_info field) {
    size_t size = 0;
    cl_int status = get_info(device, field, 0, nullptr, &size);
    if (status != CL_SUCCESS || size == 0) return {};
    std::string value(size, '\0');
    status = get_info(device, field, size, value.data(), nullptr);
    if (status != CL_SUCCESS) return {};
    while (!value.empty() && value.back() == '\0') value.pop_back();
    return value;
}

std::filesystem::path kernel_path() {
    std::wstring path(32768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (length == 0 || length >= path.size()) throw std::runtime_error("Could not locate the native executable for its OpenCL kernel source");
    path.resize(length);
    return std::filesystem::path(path).parent_path() / L"kernels" / L"hashbreaker.cl";
}

std::string read_kernel_source() {
    const auto path = kernel_path();
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("OpenCL kernel file is missing: " + path.u8string());
    std::ostringstream content;
    content << input.rdbuf();
    if (!input.good() && !input.eof()) throw std::runtime_error("Could not read the OpenCL kernel source");
    return content.str();
}

std::vector<unsigned char> digest_from_hex(const std::string& text) {
    auto nibble = [](char value) -> unsigned char {
        if (value >= '0' && value <= '9') return static_cast<unsigned char>(value - '0');
        if (value >= 'a' && value <= 'f') return static_cast<unsigned char>(value - 'a' + 10);
        if (value >= 'A' && value <= 'F') return static_cast<unsigned char>(value - 'A' + 10);
        throw std::runtime_error("Invalid built-in OpenCL self-check digest");
    };
    if (text.size() % 2 != 0) throw std::runtime_error("Invalid built-in OpenCL self-check digest length");
    std::vector<unsigned char> bytes;
    bytes.reserve(text.size() / 2);
    for (size_t i = 0; i < text.size(); i += 2)
        bytes.push_back(static_cast<unsigned char>((nibble(text[i]) << 4U) | nibble(text[i + 1])));
    return bytes;
}

} // namespace

struct OpenClBackend::Impl {
    HMODULE library = nullptr;
    get_platform_ids_fn get_platform_ids = nullptr;
    get_device_ids_fn get_device_ids = nullptr;
    get_device_info_fn get_device_info = nullptr;
    create_context_fn create_context = nullptr;
    create_queue_fn create_queue = nullptr;
    create_program_fn create_program = nullptr;
    build_program_fn build_program = nullptr;
    get_program_build_info_fn get_program_build_info = nullptr;
    create_kernel_fn create_kernel = nullptr;
    create_buffer_fn create_buffer = nullptr;
    set_kernel_arg_fn set_kernel_arg = nullptr;
    enqueue_write_buffer_fn enqueue_write_buffer = nullptr;
    enqueue_read_buffer_fn enqueue_read_buffer = nullptr;
    enqueue_kernel_fn enqueue_kernel = nullptr;
    finish_fn finish = nullptr;
    release_mem_fn release_mem = nullptr;
    release_kernel_fn release_kernel = nullptr;
    release_program_fn release_program = nullptr;
    release_queue_fn release_queue = nullptr;
    release_context_fn release_context = nullptr;

    cl_device_id device = nullptr;
    cl_context context = nullptr;
    cl_command_queue queue = nullptr;
    cl_program program = nullptr;
    cl_kernel kernel = nullptr;
    cl_kernel mask_kernel = nullptr;
    cl_mem candidate_buffer = nullptr;
    cl_mem length_buffer = nullptr;
    cl_mem target_buffer = nullptr;
    cl_mem found_buffer = nullptr;
    cl_mem salt_buffer = nullptr;
    cl_mem salt_length_buffer = nullptr;
    cl_mem charset_buffer = nullptr;
    cl_mem charset_length_buffer = nullptr;
    size_t candidate_capacity = 0;
    size_t length_capacity = 0;
    size_t target_capacity = 0;
    size_t found_capacity = 0;
    size_t salt_capacity = 0;
    size_t salt_length_capacity = 0;
    size_t charset_capacity = 0;
    size_t charset_length_capacity = 0;
    cl_uint digest_size = 0;
    cl_uint candidate_stride = 56;
    cl_uint candidate_limit = 55;
    bool salted_sha256 = false;
    std::string name;

    explicit Impl(const std::string& mode) {
        if (mode == "md5" || mode == "ntlm") digest_size = 16;
        else if (mode == "sha1") digest_size = 20;
        else if (mode == "sha256" || mode == "sha256-prefix" || mode == "sha256-suffix") {
            digest_size = 32;
            salted_sha256 = mode != "sha256";
        }
        else if (mode == "sha384") { digest_size = 48; candidate_stride = 112; candidate_limit = 111; }
        else if (mode == "sha512") { digest_size = 64; candidate_stride = 112; candidate_limit = 111; }
        else throw std::runtime_error("OpenCL GPU kernels are not implemented yet for " + mode);

        try {
            initialize(mode);
        } catch (...) {
            release_all();
            throw;
        }
    }

    ~Impl() { release_all(); }

    void initialize(const std::string& mode) {
        std::wstring system_directory(32768, L'\0');
        const UINT directory_length = GetSystemDirectoryW(system_directory.data(), static_cast<UINT>(system_directory.size()));
        if (directory_length == 0 || directory_length >= system_directory.size())
            throw std::runtime_error("Could not locate the Windows system directory for OpenCL.dll");
        system_directory.resize(directory_length);
        const std::filesystem::path loader_path = std::filesystem::path(system_directory) / L"OpenCL.dll";
        library = LoadLibraryW(loader_path.c_str());
        if (!library) throw std::runtime_error("OpenCL runtime not found. Install or update the GPU vendor driver.");
        get_platform_ids = load_symbol<get_platform_ids_fn>(library, "clGetPlatformIDs");
        get_device_ids = load_symbol<get_device_ids_fn>(library, "clGetDeviceIDs");
        get_device_info = load_symbol<get_device_info_fn>(library, "clGetDeviceInfo");
        create_context = load_symbol<create_context_fn>(library, "clCreateContext");
        create_queue = load_symbol<create_queue_fn>(library, "clCreateCommandQueue");
        create_program = load_symbol<create_program_fn>(library, "clCreateProgramWithSource");
        build_program = load_symbol<build_program_fn>(library, "clBuildProgram");
        get_program_build_info = load_symbol<get_program_build_info_fn>(library, "clGetProgramBuildInfo");
        create_kernel = load_symbol<create_kernel_fn>(library, "clCreateKernel");
        create_buffer = load_symbol<create_buffer_fn>(library, "clCreateBuffer");
        set_kernel_arg = load_symbol<set_kernel_arg_fn>(library, "clSetKernelArg");
        enqueue_write_buffer = load_symbol<enqueue_write_buffer_fn>(library, "clEnqueueWriteBuffer");
        enqueue_read_buffer = load_symbol<enqueue_read_buffer_fn>(library, "clEnqueueReadBuffer");
        enqueue_kernel = load_symbol<enqueue_kernel_fn>(library, "clEnqueueNDRangeKernel");
        finish = load_symbol<finish_fn>(library, "clFinish");
        release_mem = load_symbol<release_mem_fn>(library, "clReleaseMemObject");
        release_kernel = load_symbol<release_kernel_fn>(library, "clReleaseKernel");
        release_program = load_symbol<release_program_fn>(library, "clReleaseProgram");
        release_queue = load_symbol<release_queue_fn>(library, "clReleaseCommandQueue");
        release_context = load_symbol<release_context_fn>(library, "clReleaseContext");

        cl_uint platform_count = 0;
        check(get_platform_ids(0, nullptr, &platform_count), "query OpenCL platforms");
        if (platform_count == 0) throw std::runtime_error("No OpenCL platform is installed");
        std::vector<cl_platform_id> platforms(platform_count);
        check(get_platform_ids(platform_count, platforms.data(), nullptr), "enumerate OpenCL platforms");
        for (const cl_platform_id platform : platforms) {
            cl_uint device_count = 0;
            const cl_int status = get_device_ids(platform, CL_DEVICE_TYPE_GPU, 0, nullptr, &device_count);
            if (status == CL_DEVICE_NOT_FOUND || device_count == 0) continue;
            check(status, "query OpenCL GPU devices");
            std::vector<cl_device_id> devices(device_count);
            check(get_device_ids(platform, CL_DEVICE_TYPE_GPU, device_count, devices.data(), nullptr), "enumerate OpenCL GPU devices");
            device = devices.front();
            break;
        }
        if (!device) throw std::runtime_error("OpenCL is installed, but no GPU device was found");
        name = info_string(get_device_info, device, CL_DEVICE_VENDOR) + " " + info_string(get_device_info, device, CL_DEVICE_NAME);

        cl_int status = CL_SUCCESS;
        context = create_context(nullptr, 1, &device, nullptr, nullptr, &status);
        check(status, "create OpenCL context");
        if (!context) throw std::runtime_error("OpenCL returned an empty context");
        queue = create_queue(context, device, 0, &status);
        check(status, "create OpenCL command queue");
        if (!queue) throw std::runtime_error("OpenCL returned an empty command queue");

        const std::string source = read_kernel_source();
        const char* source_pointer = source.c_str();
        const size_t source_length = source.size();
        program = create_program(context, 1, &source_pointer, &source_length, &status);
        check(status, "create OpenCL program");
        if (!program) throw std::runtime_error("OpenCL returned an empty program");
        status = build_program(program, 1, &device, "-cl-std=CL1.2", nullptr, nullptr);
        if (status != CL_SUCCESS) {
            size_t log_size = 0;
            get_program_build_info(program, device, CL_PROGRAM_BUILD_LOG, 0, nullptr, &log_size);
            std::string log(log_size, '\0');
            if (log_size) get_program_build_info(program, device, CL_PROGRAM_BUILD_LOG, log_size, log.data(), nullptr);
            throw std::runtime_error("OpenCL kernel compilation failed: " + log);
        }
        const char* kernel_name = mode == "md5" ? "scan_md5"
            : mode == "ntlm" ? "scan_ntlm"
            : mode == "sha1" ? "scan_sha1"
            : mode == "sha256" ? "scan_sha256"
            : mode == "sha256-prefix" ? "scan_sha256_prefix"
            : mode == "sha256-suffix" ? "scan_sha256_suffix"
            : mode == "sha384" ? "scan_sha384" : "scan_sha512";
        kernel = create_kernel(program, kernel_name, &status);
        check(status, "create OpenCL hash kernel");
        if (!kernel) throw std::runtime_error("OpenCL returned an empty hash kernel");
        mask_kernel = create_kernel(program, "generate_mask_candidates", &status);
        check(status, "create OpenCL mask generator");
        if (!mask_kernel) throw std::runtime_error("OpenCL returned an empty mask generator");

        const std::string sample = mode == "ntlm" ? "password" : "abc";
        const std::string expected_hex = mode == "md5" ? "900150983cd24fb0d6963f7d28e17f72"
            : mode == "ntlm" ? "8846f7eaee8fb117ad06bdd830b7586c"
            : mode == "sha1" ? "a9993e364706816aba3e25717850c26c9cd0d89d"
            : mode == "sha256" ? "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            : mode == "sha256-prefix" ? "08c7fc2df3491e7415da86d834162508182d95f06221a8c7a022fc8656d23dd5"
            : mode == "sha256-suffix" ? "e14c8d254798f9374ea49a8b6d2987e18e27e29983116303dd3033475583a5bb"
            : mode == "sha384" ? "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
            : "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
        OpenClTarget self_check_target;
        self_check_target.digest = digest_from_hex(expected_hex);
        if (salted_sha256) self_check_target.salt = {'l', 'u', 'm', 'e', 'n'};
        const std::vector<OpenClTarget> self_check_targets{std::move(self_check_target)};
        const auto self_check_matches = scan({sample}, self_check_targets);
        if (self_check_matches.size() != 1 || self_check_matches[0] != 0)
            throw std::runtime_error("OpenCL GPU kernel failed its built-in correctness check for " + mode);
    }

    void check(cl_int status, const char* operation) const {
        if (status != CL_SUCCESS) throw std::runtime_error(std::string("Failed to ") + operation + " (OpenCL error " + std::to_string(status) + ")");
    }

    void ensure_buffer(cl_mem& buffer, size_t& capacity, size_t required, cl_mem_flags flags) {
        required = std::max<size_t>(required, 1);
        if (buffer && capacity >= required) return;
        if (buffer) { release_mem(buffer); buffer = nullptr; capacity = 0; }
        size_t next = 1;
        while (next < required && next <= std::numeric_limits<size_t>::max() / 2) next *= 2;
        if (next < required) next = required;
        cl_int status = CL_SUCCESS;
        buffer = create_buffer(context, flags, next, nullptr, &status);
        check(status, "allocate OpenCL buffer");
        if (!buffer) throw std::runtime_error("OpenCL returned an empty buffer");
        capacity = next;
    }

    void upload_targets(const std::vector<OpenClTarget>& targets) {
        std::vector<unsigned char> packed_targets;
        packed_targets.reserve(targets.size() * digest_size);
        for (const auto& target : targets) packed_targets.insert(packed_targets.end(), target.digest.begin(), target.digest.end());
        ensure_buffer(target_buffer, target_capacity, packed_targets.size(), CL_MEM_READ_ONLY);
        ensure_buffer(found_buffer, found_capacity, targets.size() * sizeof(int), CL_MEM_READ_WRITE);
        std::vector<int> found(targets.size(), -1);
        check(enqueue_write_buffer(queue, target_buffer, CL_TRUE, 0, packed_targets.size(), packed_targets.data(), 0, nullptr, nullptr), "upload OpenCL target hashes");
        check(enqueue_write_buffer(queue, found_buffer, CL_TRUE, 0, found.size() * sizeof(int), found.data(), 0, nullptr, nullptr), "initialize OpenCL match buffer");
        if (salted_sha256) {
            constexpr size_t salt_stride = 56;
            std::vector<unsigned char> packed_salts(targets.size() * salt_stride, 0);
            std::vector<cl_uint> salt_lengths;
            salt_lengths.reserve(targets.size());
            for (size_t i = 0; i < targets.size(); ++i) {
                salt_lengths.push_back(static_cast<cl_uint>(targets[i].salt.size()));
                std::copy(targets[i].salt.begin(), targets[i].salt.end(), packed_salts.begin() + static_cast<std::ptrdiff_t>(i * salt_stride));
            }
            ensure_buffer(salt_buffer, salt_capacity, packed_salts.size(), CL_MEM_READ_ONLY);
            ensure_buffer(salt_length_buffer, salt_length_capacity, salt_lengths.size() * sizeof(cl_uint), CL_MEM_READ_ONLY);
            check(enqueue_write_buffer(queue, salt_buffer, CL_TRUE, 0, packed_salts.size(), packed_salts.data(), 0, nullptr, nullptr), "upload OpenCL target salts");
            check(enqueue_write_buffer(queue, salt_length_buffer, CL_TRUE, 0, salt_lengths.size() * sizeof(cl_uint), salt_lengths.data(), 0, nullptr, nullptr), "upload OpenCL target salt lengths");
        }
    }

    std::vector<int> launch_hash(size_t candidate_count, size_t target_count) {
        const cl_uint target_total = static_cast<cl_uint>(target_count);
        const cl_uint candidate_total = static_cast<cl_uint>(candidate_count);
        check(set_kernel_arg(kernel, 0, sizeof(candidate_buffer), &candidate_buffer), "set OpenCL candidate argument");
        check(set_kernel_arg(kernel, 1, sizeof(length_buffer), &length_buffer), "set OpenCL length argument");
        check(set_kernel_arg(kernel, 2, sizeof(target_buffer), &target_buffer), "set OpenCL target argument");
        check(set_kernel_arg(kernel, 3, sizeof(target_total), &target_total), "set OpenCL target count");
        if (salted_sha256) {
            check(set_kernel_arg(kernel, 4, sizeof(salt_buffer), &salt_buffer), "set OpenCL target salt argument");
            check(set_kernel_arg(kernel, 5, sizeof(salt_length_buffer), &salt_length_buffer), "set OpenCL target salt lengths argument");
            check(set_kernel_arg(kernel, 6, sizeof(found_buffer), &found_buffer), "set OpenCL match argument");
            check(set_kernel_arg(kernel, 7, sizeof(candidate_total), &candidate_total), "set OpenCL candidate count");
        } else {
            check(set_kernel_arg(kernel, 4, sizeof(found_buffer), &found_buffer), "set OpenCL match argument");
            check(set_kernel_arg(kernel, 5, sizeof(candidate_total), &candidate_total), "set OpenCL candidate count");
            if (candidate_stride > 56)
                check(set_kernel_arg(kernel, 6, sizeof(candidate_stride), &candidate_stride), "set OpenCL candidate stride");
        }
        const size_t global_size = candidate_count;
        check(enqueue_kernel(queue, kernel, 1, nullptr, &global_size, nullptr, 0, nullptr, nullptr), "launch OpenCL hash kernel");
        check(finish(queue), "finish OpenCL hash batch");
        std::vector<int> found(target_count, -1);
        check(enqueue_read_buffer(queue, found_buffer, CL_TRUE, 0, found.size() * sizeof(int), found.data(), 0, nullptr, nullptr), "read OpenCL matches");
        return found;
    }

    std::vector<int> scan(const std::vector<std::string>& candidates,
                          const std::vector<OpenClTarget>& targets) {
        if (candidates.empty() || targets.empty()) return std::vector<int>(targets.size(), -1);
        if (candidates.size() > std::numeric_limits<cl_uint>::max() || targets.size() > std::numeric_limits<cl_uint>::max())
            throw std::runtime_error("OpenCL batch exceeds 32-bit indexing limits");
        const size_t stride = candidate_stride;
        std::vector<unsigned char> packed_candidates(candidates.size() * stride, 0);
        std::vector<cl_uint> lengths;
        lengths.reserve(candidates.size());
        for (size_t i = 0; i < candidates.size(); ++i) {
            lengths.push_back(static_cast<cl_uint>(candidates[i].size()));
            std::copy(candidates[i].begin(), candidates[i].end(), packed_candidates.begin() + static_cast<std::ptrdiff_t>(i * stride));
        }
        ensure_buffer(candidate_buffer, candidate_capacity, packed_candidates.size(), CL_MEM_READ_WRITE);
        ensure_buffer(length_buffer, length_capacity, lengths.size() * sizeof(cl_uint), CL_MEM_READ_WRITE);
        check(enqueue_write_buffer(queue, candidate_buffer, CL_TRUE, 0, packed_candidates.size(), packed_candidates.data(), 0, nullptr, nullptr), "upload OpenCL candidates");
        check(enqueue_write_buffer(queue, length_buffer, CL_TRUE, 0, lengths.size() * sizeof(cl_uint), lengths.data(), 0, nullptr, nullptr), "upload OpenCL candidate lengths");
        upload_targets(targets);
        return launch_hash(candidates.size(), targets.size());
    }

    std::vector<int> scan_mask(uint64_t candidate_offset, size_t candidate_count,
                               const std::vector<std::string>& charsets,
                               const std::vector<OpenClTarget>& targets) {
        if (candidate_count == 0 || targets.empty()) return std::vector<int>(targets.size(), -1);
        if (candidate_count > std::numeric_limits<cl_uint>::max() || charsets.size() > std::numeric_limits<cl_uint>::max())
            throw std::runtime_error("OpenCL mask batch exceeds 32-bit indexing limits");
        std::vector<unsigned char> packed_charsets(std::max<size_t>(charsets.size() * 256, 1), 0);
        std::vector<cl_uint> charset_lengths;
        charset_lengths.reserve(std::max<size_t>(charsets.size(), 1));
        for (size_t position = 0; position < charsets.size(); ++position) {
            charset_lengths.push_back(static_cast<cl_uint>(charsets[position].size()));
            std::copy(charsets[position].begin(), charsets[position].end(),
                      packed_charsets.begin() + static_cast<std::ptrdiff_t>(position * 256));
        }
        if (charset_lengths.empty()) charset_lengths.push_back(1);
        ensure_buffer(candidate_buffer, candidate_capacity, candidate_count * candidate_stride, CL_MEM_READ_WRITE);
        ensure_buffer(length_buffer, length_capacity, candidate_count * sizeof(cl_uint), CL_MEM_READ_WRITE);
        ensure_buffer(charset_buffer, charset_capacity, packed_charsets.size(), CL_MEM_READ_ONLY);
        ensure_buffer(charset_length_buffer, charset_length_capacity, charset_lengths.size() * sizeof(cl_uint), CL_MEM_READ_ONLY);
        check(enqueue_write_buffer(queue, charset_buffer, CL_TRUE, 0, packed_charsets.size(), packed_charsets.data(), 0, nullptr, nullptr), "upload OpenCL mask character sets");
        check(enqueue_write_buffer(queue, charset_length_buffer, CL_TRUE, 0, charset_lengths.size() * sizeof(cl_uint), charset_lengths.data(), 0, nullptr, nullptr), "upload OpenCL mask lengths");
        upload_targets(targets);

        const cl_uint mask_length = static_cast<cl_uint>(charsets.size());
        const cl_uint stride = candidate_stride;
        const cl_ulong offset = candidate_offset;
        const cl_uint count = static_cast<cl_uint>(candidate_count);
        check(set_kernel_arg(mask_kernel, 0, sizeof(charset_buffer), &charset_buffer), "set OpenCL mask character sets");
        check(set_kernel_arg(mask_kernel, 1, sizeof(charset_length_buffer), &charset_length_buffer), "set OpenCL mask lengths");
        check(set_kernel_arg(mask_kernel, 2, sizeof(mask_length), &mask_length), "set OpenCL mask length");
        check(set_kernel_arg(mask_kernel, 3, sizeof(stride), &stride), "set OpenCL candidate stride");
        check(set_kernel_arg(mask_kernel, 4, sizeof(offset), &offset), "set OpenCL candidate offset");
        check(set_kernel_arg(mask_kernel, 5, sizeof(candidate_buffer), &candidate_buffer), "set OpenCL generated candidate buffer");
        check(set_kernel_arg(mask_kernel, 6, sizeof(length_buffer), &length_buffer), "set OpenCL generated length buffer");
        check(set_kernel_arg(mask_kernel, 7, sizeof(count), &count), "set OpenCL mask candidate count");
        const size_t global_size = candidate_count;
        check(enqueue_kernel(queue, mask_kernel, 1, nullptr, &global_size, nullptr, 0, nullptr, nullptr), "generate OpenCL mask candidates");
        return launch_hash(candidate_count, targets.size());
    }

    void release_all() noexcept {
        if (release_mem) {
            if (found_buffer) release_mem(found_buffer);
            if (salt_length_buffer) release_mem(salt_length_buffer);
            if (salt_buffer) release_mem(salt_buffer);
            if (target_buffer) release_mem(target_buffer);
            if (length_buffer) release_mem(length_buffer);
            if (candidate_buffer) release_mem(candidate_buffer);
            if (charset_length_buffer) release_mem(charset_length_buffer);
            if (charset_buffer) release_mem(charset_buffer);
        }
        if (release_kernel && mask_kernel) release_kernel(mask_kernel);
        if (release_kernel && kernel) release_kernel(kernel);
        if (release_program && program) release_program(program);
        if (release_queue && queue) release_queue(queue);
        if (release_context && context) release_context(context);
        if (library) FreeLibrary(library);
        found_buffer = salt_length_buffer = salt_buffer = target_buffer = length_buffer = candidate_buffer = charset_length_buffer = charset_buffer = nullptr;
        mask_kernel = nullptr; kernel = nullptr; program = nullptr; queue = nullptr; context = nullptr; library = nullptr;
    }
};

OpenClBackend::OpenClBackend(const std::string& mode) : impl_(std::make_unique<Impl>(mode)) {}
OpenClBackend::~OpenClBackend() = default;
bool OpenClBackend::supports_batch(const std::vector<std::string>& candidates,
                                   const std::vector<OpenClTarget>& targets) const noexcept {
    if (!impl_ || candidates.empty() || targets.empty()) return false;
    if (targets.size() > std::numeric_limits<uint32_t>::max()) return false;
    size_t maximum_salt = 0;
    for (const auto& target : targets) {
        if (target.digest.size() != impl_->digest_size) return false;
        if (impl_->salted_sha256) {
            if (target.salt.size() > impl_->candidate_limit) return false;
            maximum_salt = std::max(maximum_salt, target.salt.size());
        }
    }
    for (const auto& candidate : candidates)
        if (candidate.size() > impl_->candidate_limit - maximum_salt) return false;
    return true;
}
bool OpenClBackend::supports_mask(const std::vector<std::string>& charsets,
                                  const std::vector<OpenClTarget>& targets) const noexcept {
    if (!impl_ || charsets.size() > impl_->candidate_limit || targets.empty() || targets.size() > std::numeric_limits<uint32_t>::max()) return false;
    for (const auto& charset : charsets) if (charset.empty() || charset.size() > 256) return false;
    size_t maximum_salt = 0;
    for (const auto& target : targets) {
        if (target.digest.size() != impl_->digest_size) return false;
        if (impl_->salted_sha256) {
            if (target.salt.size() > impl_->candidate_limit) return false;
            maximum_salt = std::max(maximum_salt, target.salt.size());
        }
    }
    if (charsets.size() > impl_->candidate_limit - maximum_salt) return false;
    return true;
}
std::vector<int> OpenClBackend::scan(const std::vector<std::string>& candidates,
                                    const std::vector<OpenClTarget>& targets) {
    if (!supports_batch(candidates, targets)) throw std::runtime_error("Batch is not supported by the selected OpenCL kernel");
    return impl_->scan(candidates, targets);
}
std::vector<int> OpenClBackend::scan_mask(uint64_t candidate_offset, size_t candidate_count,
                                         const std::vector<std::string>& charsets,
                                         const std::vector<OpenClTarget>& targets) {
    if (!supports_mask(charsets, targets) || candidate_count == 0)
        throw std::runtime_error("Mask is not supported by the selected OpenCL kernel");
    return impl_->scan_mask(candidate_offset, candidate_count, charsets, targets);
}
const std::string& OpenClBackend::device_name() const noexcept { return impl_->name; }

} // namespace hashbreaker
