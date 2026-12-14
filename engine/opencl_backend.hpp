#pragma once

#include <cstdint>
#include <memory>
#include <cstddef>
#include <string>
#include <vector>

namespace hashbreaker {

struct OpenClTarget {
    std::vector<unsigned char> digest;
    std::vector<unsigned char> salt;
};

class OpenClBackend {
public:
    explicit OpenClBackend(const std::string& mode);
    ~OpenClBackend();

    OpenClBackend(const OpenClBackend&) = delete;
    OpenClBackend& operator=(const OpenClBackend&) = delete;

    bool supports_batch(const std::vector<std::string>& candidates,
                       const std::vector<OpenClTarget>& targets) const noexcept;
    bool supports_mask(const std::vector<std::string>& charsets,
                       const std::vector<OpenClTarget>& targets) const noexcept;
    std::vector<int> scan(const std::vector<std::string>& candidates,
                          const std::vector<OpenClTarget>& targets);
    std::vector<int> scan_mask(uint64_t candidate_offset, size_t candidate_count,
                               const std::vector<std::string>& charsets,
                               const std::vector<OpenClTarget>& targets);
    const std::string& device_name() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace hashbreaker
