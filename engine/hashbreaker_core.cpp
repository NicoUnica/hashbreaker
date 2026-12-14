#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include "opencl_backend.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <cwchar>
#include <deque>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace {

constexpr size_t max_record_bytes = 128 * 1024;
std::atomic_bool stop_requested{false};

BOOL WINAPI console_handler(DWORD event) {
    if (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT || event == CTRL_CLOSE_EVENT) {
        stop_requested.store(true);
        return TRUE;
    }
    return FALSE;
}

std::string json_escape(const std::string& value) {
    std::ostringstream out;
    for (unsigned char ch : value) {
        switch (ch) {
            case '"': out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\b': out << "\\b"; break;
            case '\f': out << "\\f"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (ch < 0x20) {
                    out << "\\u00" << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(ch) << std::dec;
                } else {
                    out << static_cast<char>(ch);
                }
        }
    }
    return out.str();
}

void emit_error(const std::string& message) {
    std::cout << "{\"type\":\"error\",\"message\":\"" << json_escape(message) << "\"}" << std::endl;
}

std::string lower_ascii(std::string value) {
    for (char& ch : value) {
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    }
    return value;
}

std::string hex_encode(const std::vector<unsigned char>& bytes) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (unsigned char byte : bytes) out << std::setw(2) << static_cast<unsigned int>(byte);
    return out.str();
}

std::vector<unsigned char> hex_decode(const std::string& value) {
    if (value.size() % 2 != 0) throw std::runtime_error("Hexadecimal fields must have an even number of characters");
    std::vector<unsigned char> bytes;
    bytes.reserve(value.size() / 2);
    const auto nibble = [](char ch) -> unsigned char {
        if (ch >= '0' && ch <= '9') return static_cast<unsigned char>(ch - '0');
        if (ch >= 'a' && ch <= 'f') return static_cast<unsigned char>(ch - 'a' + 10);
        if (ch >= 'A' && ch <= 'F') return static_cast<unsigned char>(ch - 'A' + 10);
        throw std::runtime_error("Invalid hexadecimal input");
    };
    for (size_t i = 0; i < value.size(); i += 2)
        bytes.push_back(static_cast<unsigned char>((nibble(value[i]) << 4) | nibble(value[i + 1])));
    return bytes;
}

struct Target {
    std::string digest_hex;
    std::vector<unsigned char> digest;
    std::vector<unsigned char> salt;
    uint64_t rounds = 0;
    std::string label;
    bool found = false;
};

struct Config {
    std::string mode;
    std::string attack;
    std::string backend = "auto";
    std::filesystem::path hash_file;
    std::filesystem::path wordlist;
    std::filesystem::path rules_file;
    std::filesystem::path left_file;
    std::filesystem::path right_file;
    std::string mask;
    std::map<char, std::string> custom;
    bool reverse = false;
    uint64_t skip = 0;
    uint64_t limit = 0;
    unsigned int threads = 0;
    uint64_t benchmark_count = 0;
};

std::string canonical_label(const std::string& mode, const std::string& digest,
                            const std::vector<unsigned char>& salt, uint64_t rounds) {
    const std::string normalized = lower_ascii(digest);
    if (mode == "pbkdf2-sha256") return hex_encode(salt) + "$" + std::to_string(rounds) + "$" + normalized;
    if (mode == "sha256-prefix" || mode == "sha256-suffix") return normalized + ":" + hex_encode(salt);
    return normalized;
}

Target parse_target(std::string line, const std::string& mode) {
    Target target;
    line.erase(std::remove(line.begin(), line.end(), '\r'), line.end());
    if (line.empty()) throw std::runtime_error("Empty hash row");
    if (mode == "pbkdf2-sha256") {
        const size_t first = line.find('$');
        const size_t second = first == std::string::npos ? first : line.find('$', first + 1);
        if (first == std::string::npos || second == std::string::npos) {
            throw std::runtime_error("PBKDF2 format is salt_hex$rounds$digest_hex");
        }
        target.salt = hex_decode(line.substr(0, first));
        const std::string rounds_text = line.substr(first + 1, second - first - 1);
        if (rounds_text.empty() || !std::all_of(rounds_text.begin(), rounds_text.end(), [](char ch) {
            return ch >= '0' && ch <= '9';
        })) throw std::runtime_error("PBKDF2 rounds must be in the range 1..10000000");
        char* end = nullptr;
        target.rounds = std::strtoull(rounds_text.c_str(), &end, 10);
        if (!end || *end != '\0' || target.rounds < 1 || target.rounds > 10'000'000) {
            throw std::runtime_error("PBKDF2 rounds must be in the range 1..10000000");
        }
        target.digest_hex = lower_ascii(line.substr(second + 1));
    } else if (mode == "sha256-prefix" || mode == "sha256-suffix") {
        const size_t separator = line.find(':');
        if (separator == std::string::npos) throw std::runtime_error("Salted SHA-256 format is digest_hex:salt_hex");
        target.digest_hex = lower_ascii(line.substr(0, separator));
        target.salt = hex_decode(line.substr(separator + 1));
    } else {
        target.digest_hex = lower_ascii(line);
    }
    target.digest = hex_decode(target.digest_hex);
    if (target.digest.size() != 16 && mode == "md5") throw std::runtime_error("MD5 digest must be 32 hex characters");
    if (target.digest.size() != 20 && mode == "sha1") throw std::runtime_error("SHA-1 digest must be 40 hex characters");
    if (target.digest.size() != 32 && (mode == "sha256" || mode == "sha256-prefix" || mode == "sha256-suffix" || mode == "pbkdf2-sha256")) throw std::runtime_error("SHA-256 digest must be 64 hex characters");
    if (target.digest.size() != 48 && mode == "sha384") throw std::runtime_error("SHA-384 digest must be 96 hex characters");
    if (target.digest.size() != 64 && mode == "sha512") throw std::runtime_error("SHA-512 digest must be 128 hex characters");
    if (mode == "ntlm" && target.digest.size() != 16) throw std::runtime_error("NTLM digest must be 32 hex characters");
    target.label = canonical_label(mode, target.digest_hex, target.salt, target.rounds);
    return target;
}

uint32_t rotate_left(uint32_t value, unsigned int shift) {
    return (value << shift) | (value >> (32 - shift));
}

std::vector<unsigned char> md4(const std::vector<unsigned char>& message) {
    std::vector<unsigned char> padded = message;
    const uint64_t bit_length = static_cast<uint64_t>(message.size()) * 8;
    padded.push_back(0x80);
    while ((padded.size() % 64) != 56) padded.push_back(0);
    for (unsigned int i = 0; i < 8; ++i) padded.push_back(static_cast<unsigned char>((bit_length >> (i * 8)) & 0xFF));
    uint32_t a0 = 0x67452301, b0 = 0xEFCDAB89, c0 = 0x98BADCFE, d0 = 0x10325476;
    auto f = [](uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (~x & z); };
    auto g = [](uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (x & z) | (y & z); };
    auto h = [](uint32_t x, uint32_t y, uint32_t z) { return x ^ y ^ z; };
    for (size_t offset = 0; offset < padded.size(); offset += 64) {
        uint32_t x[16];
        for (size_t i = 0; i < 16; ++i) {
            const size_t j = offset + i * 4;
            x[i] = static_cast<uint32_t>(padded[j]) | (static_cast<uint32_t>(padded[j + 1]) << 8) |
                   (static_cast<uint32_t>(padded[j + 2]) << 16) | (static_cast<uint32_t>(padded[j + 3]) << 24);
        }
        uint32_t a = a0, b = b0, c = c0, d = d0;
        for (int i = 0; i < 16; ++i) {
            const uint32_t value = a + f(b, c, d) + x[i];
            a = rotate_left(value, static_cast<unsigned int>(std::array<int, 4>{3, 7, 11, 19}[i % 4]));
            const uint32_t old_d = d; d = c; c = b; b = a; a = old_d;
        }
        const int order2[16] = {0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15};
        for (int i = 0; i < 16; ++i) {
            const uint32_t value = a + g(b, c, d) + x[order2[i]] + 0x5A827999;
            a = rotate_left(value, static_cast<unsigned int>(std::array<int, 4>{3, 5, 9, 13}[i % 4]));
            const uint32_t old_d = d; d = c; c = b; b = a; a = old_d;
        }
        const int order3[16] = {0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15};
        for (int i = 0; i < 16; ++i) {
            const uint32_t value = a + h(b, c, d) + x[order3[i]] + 0x6ED9EBA1;
            a = rotate_left(value, static_cast<unsigned int>(std::array<int, 4>{3, 9, 11, 15}[i % 4]));
            const uint32_t old_d = d; d = c; c = b; b = a; a = old_d;
        }
        a0 += a; b0 += b; c0 += c; d0 += d;
    }
    std::vector<unsigned char> digest(16);
    const uint32_t state[4] = {a0, b0, c0, d0};
    for (size_t i = 0; i < 4; ++i) for (size_t j = 0; j < 4; ++j) digest[i * 4 + j] = static_cast<unsigned char>((state[i] >> (j * 8)) & 0xFF);
    return digest;
}

std::vector<unsigned char> ntlm_bytes(const std::string& candidate) {
    if (candidate.empty()) return {};
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, candidate.data(), static_cast<int>(candidate.size()), nullptr, 0);
    if (size == 0) throw std::runtime_error("Could not convert UTF-8 candidate to UTF-16LE");
    std::wstring wide(static_cast<size_t>(size), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, candidate.data(), static_cast<int>(candidate.size()), wide.data(), size) != size)
        throw std::runtime_error("Windows returned an incomplete Unicode conversion");
    std::vector<unsigned char> bytes;
    bytes.reserve(wide.size() * 2);
    for (wchar_t ch : wide) {
        const uint16_t unit = static_cast<uint16_t>(ch);
        bytes.push_back(static_cast<unsigned char>(unit & 0xFF));
        bytes.push_back(static_cast<unsigned char>((unit >> 8) & 0xFF));
    }
    return bytes;
}

struct CngProvider {
    BCRYPT_ALG_HANDLE handle = nullptr;
    ~CngProvider() { if (handle) BCryptCloseAlgorithmProvider(handle, 0); }
    CngProvider() = default;
    CngProvider(const CngProvider&) = delete;
    CngProvider& operator=(const CngProvider&) = delete;
};

struct CngHash {
    BCRYPT_HASH_HANDLE handle = nullptr;
    ~CngHash() { if (handle) BCryptDestroyHash(handle); }
    CngHash() = default;
    CngHash(const CngHash&) = delete;
    CngHash& operator=(const CngHash&) = delete;
};

class Hasher {
public:
    explicit Hasher(const std::string& mode) : mode_(mode) {
        if (mode_ == "md5") algorithm_ = BCRYPT_MD5_ALGORITHM;
        else if (mode_ == "sha1") algorithm_ = BCRYPT_SHA1_ALGORITHM;
        else if (mode_ == "sha256" || mode_ == "sha256-prefix" || mode_ == "sha256-suffix") algorithm_ = BCRYPT_SHA256_ALGORITHM;
        else if (mode_ == "sha384") algorithm_ = BCRYPT_SHA384_ALGORITHM;
        else if (mode_ == "sha512") algorithm_ = BCRYPT_SHA512_ALGORITHM;
        else if (mode_ == "pbkdf2-sha256") algorithm_ = BCRYPT_SHA256_ALGORITHM;
        else if (mode_ != "ntlm") throw std::runtime_error("Unsupported native hash mode: " + mode_);
        if (mode_ != "ntlm") {
            const ULONG flags = mode_ == "pbkdf2-sha256" ? BCRYPT_ALG_HANDLE_HMAC_FLAG : 0;
            const NTSTATUS status = BCryptOpenAlgorithmProvider(&provider_.handle, algorithm_, nullptr, flags);
            if (status < 0) throw std::runtime_error("Windows CNG does not provide the requested hash algorithm");
            if (mode_ != "pbkdf2-sha256") {
                ULONG bytes = 0, returned = 0;
                if (BCryptGetProperty(provider_.handle, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&bytes), sizeof(bytes), &returned, 0) < 0)
                    throw std::runtime_error("Could not query Windows CNG hash provider");
                object_.resize(bytes);
            }
        }
    }

    std::vector<unsigned char> digest(const std::string& candidate, const Target& target) {
        if (mode_ == "ntlm") return md4(ntlm_bytes(candidate));
        std::vector<unsigned char> input(candidate.begin(), candidate.end());
        if (mode_ == "sha256-prefix") input.insert(input.begin(), target.salt.begin(), target.salt.end());
        if (mode_ == "sha256-suffix") input.insert(input.end(), target.salt.begin(), target.salt.end());
        if (mode_ == "pbkdf2-sha256") {
            std::vector<unsigned char> output(32);
            const NTSTATUS status = BCryptDeriveKeyPBKDF2(provider_.handle, input.data(), static_cast<ULONG>(input.size()),
                const_cast<PUCHAR>(target.salt.data()), static_cast<ULONG>(target.salt.size()), target.rounds,
                output.data(), static_cast<ULONG>(output.size()), 0);
            if (status < 0) throw std::runtime_error("Windows CNG PBKDF2 operation failed");
            return output;
        }
        CngHash hash;
        ULONG digest_length = 0, returned = 0;
        if (BCryptGetProperty(provider_.handle, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&digest_length), sizeof(digest_length), &returned, 0) < 0)
            throw std::runtime_error("Could not query CNG digest length");
        if (BCryptCreateHash(provider_.handle, &hash.handle, object_.data(), static_cast<ULONG>(object_.size()), nullptr, 0, 0) < 0)
            throw std::runtime_error("Could not create CNG hash context");
        std::vector<unsigned char> output(digest_length);
        const NTSTATUS update_status = input.empty() ? 0 : BCryptHashData(hash.handle, input.data(), static_cast<ULONG>(input.size()), 0);
        const NTSTATUS finish_status = update_status < 0 ? update_status : BCryptFinishHash(hash.handle, output.data(), digest_length, 0);
        if (finish_status < 0) throw std::runtime_error("Windows CNG hashing failed");
        return output;
    }

private:
    std::string mode_;
    LPCWSTR algorithm_ = nullptr;
    CngProvider provider_;
    std::vector<unsigned char> object_;
};

void validate_text(const std::string& text) {
    if (text.size() > max_record_bytes) throw std::runtime_error("An input record exceeds the engine size limit");
    if (std::any_of(text.begin(), text.end(), [](unsigned char ch) { return ch >= 0x80; }) &&
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0) == 0)
        throw std::runtime_error("The input contains invalid UTF-8");
}

class TextLines {
public:
    explicit TextLines(const std::filesystem::path& path) : input_(path, std::ios::binary) {
        if (!input_) throw std::runtime_error("Cannot open file: " + path.u8string());
    }

    bool next(std::string& line) {
        if (!std::getline(input_, line)) {
            if (input_.bad() || !input_.eof()) throw std::runtime_error("Reading the input file stopped with an I/O error");
            return false;
        }
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (first_ && line.compare(0, 3, "\xEF\xBB\xBF") == 0) line.erase(0, 3);
        first_ = false;
        validate_text(line);
        return true;
    }

private:
    std::ifstream input_;
    bool first_ = true;
};

std::vector<std::string> read_lines(const std::filesystem::path& path) {
    TextLines input(path);
    std::vector<std::string> lines;
    std::string line;
    while (input.next(line)) {
        if (lines.size() >= 100000) throw std::runtime_error("Too many records in the input file");
        if (!line.empty()) lines.push_back(line);
    }
    return lines;
}

std::vector<std::string> load_rules(const std::filesystem::path& path) {
    if (path.empty()) return {":"};
    const auto lines = read_lines(path);
    std::vector<std::string> rules;
    for (const auto& line : lines) if (line[0] != '#') rules.push_back(line);
    if (rules.empty()) rules.push_back(":");
    return rules;
}

std::string apply_rule(std::string value, const std::string& rule) {
    for (size_t i = 0; i < rule.size(); ++i) {
        const char op = rule[i];
        if (op == ':') continue;
        if (op == 'l' || op == 'u' || op == 'c' || op == 'C' || op == 't') {
            for (size_t j = 0; j < value.size(); ++j) {
                unsigned char ch = static_cast<unsigned char>(value[j]);
                if (op == 'l' || op == 'c' || (op == 't' && ch >= 'A' && ch <= 'Z')) value[j] = static_cast<char>(std::tolower(ch));
                if (op == 'u' || (op == 'C' && j > 0) || (op == 't' && ch >= 'a' && ch <= 'z')) value[j] = static_cast<char>(std::toupper(ch));
            }
            if (op == 'c' && !value.empty()) value[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(value[0])));
            if (op == 'C' && !value.empty()) value[0] = static_cast<char>(std::tolower(static_cast<unsigned char>(value[0])));
        } else if (op == 'r') std::reverse(value.begin(), value.end());
        else if (op == 'd') value += value;
        else if (op == 'f') { const std::string copy = value; value += std::string(copy.rbegin(), copy.rend()); }
        else if (op == '{' && !value.empty()) { value.push_back(value.front()); value.erase(value.begin()); }
        else if (op == '}' && !value.empty()) { value.insert(value.begin(), value.back()); value.pop_back(); }
        else if (op == '[' && !value.empty()) value.erase(value.begin());
        else if (op == ']' && !value.empty()) value.pop_back();
        else if (op == '$' || op == '^') {
            if (++i >= rule.size()) throw std::runtime_error("Rule append/prepend operation needs a character");
            if (op == '$') value.push_back(rule[i]); else value.insert(value.begin(), rule[i]);
        } else if (op == 'T') {
            if (++i >= rule.size() || rule[i] < '0' || rule[i] > '9') throw std::runtime_error("Rule toggle-position needs a digit");
            const size_t pos = static_cast<size_t>(rule[i] - '0');
            if (pos < value.size()) {
                const unsigned char ch = static_cast<unsigned char>(value[pos]);
                value[pos] = static_cast<char>((ch >= 'a' && ch <= 'z') ? std::toupper(ch) : std::tolower(ch));
            }
        } else if (op == 'x') {
            if (i + 2 >= rule.size() || !std::isdigit(static_cast<unsigned char>(rule[i + 1])) || !std::isdigit(static_cast<unsigned char>(rule[i + 2])))
                throw std::runtime_error("Rule extract operation needs two digits");
            const size_t start = static_cast<size_t>(rule[++i] - '0');
            const size_t count = static_cast<size_t>(rule[++i] - '0');
            value = start < value.size() ? value.substr(start, count) : std::string();
        } else throw std::runtime_error(std::string("Unsupported rule operator: ") + op);
        if (value.size() > max_record_bytes) throw std::runtime_error("A rule exceeded the engine record size limit");
    }
    return value;
}

// Return zero for invalid UTF-8 lead bytes.
static size_t utf8_sequence_length(unsigned char first) {
    if (first < 0x80) return 1;
    if (first < 0xC2) return 0; // continuation byte or overlong 0xC0/0xC1
    if (first < 0xE0) return 2;
    if (first < 0xF0) return 3;
    if (first < 0xF5) return 4;
    return 0;
}

// Reject invalid UTF-8 and C0 controls.
static std::vector<std::string> utf8_codepoints(const std::string& s) {
    std::vector<std::string> result;
    result.reserve(s.size());
    for (size_t i = 0; i < s.size(); ) {
        const unsigned char lead = static_cast<unsigned char>(s[i]);
        const size_t len = utf8_sequence_length(lead);
        if (len == 0 || i + len > s.size())
            throw std::runtime_error("Custom charset contains invalid UTF-8");
        for (size_t j = 1; j < len; ++j) {
            const unsigned char cont = static_cast<unsigned char>(s[i + j]);
            if ((cont & 0xC0) != 0x80)
                throw std::runtime_error("Custom charset contains invalid UTF-8");
        }
        if (len == 1 && lead < 0x20)
            throw std::runtime_error("Custom charset contains non-printable characters");
        result.push_back(s.substr(i, len));
        i += len;
    }
    return result;
}

static void validate_charset_utf8(const std::string& s) {
    utf8_codepoints(s);
    if (s.empty()) throw std::runtime_error("Custom charset cannot be empty");
}

std::string charset_for(char code, const Config& config) {
    const auto custom = config.custom.find(code);
    if (custom != config.custom.end()) {
        validate_charset_utf8(custom->second);
        return custom->second;
    }
    switch (code) {
        case '_': return "abcdefghijklmnopqrstuvwxyz";
        case '+': return "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        case '#': return "0123456789";
        case 'h': return "0123456789abcdef";
        case 'H': return "0123456789ABCDEF";
        case '*': return " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
        case '~': return "\xC3\xA1\xC3\xA9\xC3\xAD\xC3\xB3\xC3\xBA\xC3\xBC\xC3\xB1\xC3\xA7"
                         "\xC3\x81\xC3\x89\xC3\x8D\xC3\x93\xC3\x9A\xC3\x9C\xC3\x91\xC3\x87";
        case '-': return charset_for('_', config) + charset_for('+', config)
                       + charset_for('#', config) + charset_for('*', config);
        default: throw std::runtime_error(std::string("Unknown mask charset: ?") + code);
    }
}

static std::string read_utf8_char(const std::string& mask, size_t& i) {
    const unsigned char lead = static_cast<unsigned char>(mask[i]);
    const size_t len = utf8_sequence_length(lead);
    if (len == 0 || i + len > mask.size())
        throw std::runtime_error("Mask contains invalid UTF-8");
    for (size_t j = 1; j < len; ++j) {
        const unsigned char cont = static_cast<unsigned char>(mask[i + j]);
        if ((cont & 0xC0) != 0x80)
            throw std::runtime_error("Mask contains invalid UTF-8");
    }
    std::string seq = mask.substr(i, len);
    i += len;
    return seq;
}

std::vector<std::string> tokenize_mask(const std::string& mask, const Config& config) {
    std::vector<std::string> tokens;
    size_t i = 0;
    while (i < mask.size()) {
        const unsigned char ch = static_cast<unsigned char>(mask[i]);
        if (ch == '\\') {
            ++i;
            if (i >= mask.size()) throw std::runtime_error("Mask ends with an escape character");
            tokens.push_back(read_utf8_char(mask, i));
        } else if (ch == '?') {
            ++i;
            if (i >= mask.size()) throw std::runtime_error("Mask ends with an incomplete charset");
            const char code = mask[i++];
            std::string chars = charset_for(code, config);
            if (chars.empty()) throw std::runtime_error("Custom charset cannot be empty");
            tokens.push_back(std::move(chars));
        } else {
            tokens.push_back(read_utf8_char(mask, i));
        }
        if (tokens.size() > 256) throw std::runtime_error("The mask exceeds the engine's position limit");
    }
    return tokens;
}

// Input is already validated as UTF-8.
static uint64_t charset_codepoint_count(const std::string& s) {
    uint64_t n = 0;
    for (unsigned char ch : s)
        if ((ch & 0xC0) != 0x80) ++n;
    return n;
}

uint64_t keyspace(const std::vector<std::string>& tokens) {
    uint64_t total = 1;
    for (const auto& token : tokens) {
        const uint64_t radix = charset_codepoint_count(token);
        if (radix && total > std::numeric_limits<uint64_t>::max() / radix)
            throw std::runtime_error("Mask size exceeds the engine's counting limit");
        total *= radix;
    }
    return total;
}

uint64_t checked_product(uint64_t left, uint64_t right) {
    if (right && left > std::numeric_limits<uint64_t>::max() / right)
        throw std::runtime_error("The job size exceeds the engine's counting limit");
    return left * right;
}

uint64_t line_count(const std::filesystem::path& path) {
    TextLines input(path);
    uint64_t count = 0;
    std::string line;
    while (input.next(line)) ++count;
    return count;
}

uint64_t estimate_total(const Config& config) {
    if (config.attack == "mask") return keyspace(tokenize_mask(config.mask, config));
    if (config.attack == "wordlist") return checked_product(line_count(config.wordlist), load_rules(config.rules_file).size());
    if (config.attack == "combinator") return checked_product(line_count(config.left_file), line_count(config.right_file));
    if (config.attack == "hybrid-prefix" || config.attack == "hybrid-suffix")
        return checked_product(line_count(config.wordlist), keyspace(tokenize_mask(config.mask, config)));
    return 0;
}

// FNV-1a, 64-bit.
struct DigestHash {
    size_t operator()(const std::vector<unsigned char>& digest) const {
        constexpr size_t FNV_OFFSET = 14695981039346656037ULL;
        constexpr size_t FNV_PRIME = 1099511628211ULL;
        
        size_t hash = FNV_OFFSET;
        for (unsigned char byte : digest) {
            hash ^= static_cast<size_t>(byte);
            hash *= FNV_PRIME;
        }
        return hash;
    }
};

class Runner {
public:
    Runner(Config config, std::vector<Target> targets)
        : config_(std::move(config)), targets_(std::move(targets)), total_(estimate_total(config_)), started_(Clock::now()), last_report_(started_) {
        remaining_ = targets_.size();
        for (size_t i = 0; i < targets_.size(); ++i) {
            digest_to_index_[targets_[i].digest] = i;
            gpu_targets_.push_back({targets_[i].digest, targets_[i].salt});
        }
        if (config_.backend != "cpu") {
            try {
                gpu_ = std::make_unique<hashbreaker::OpenClBackend>(config_.mode);
                active_backend_ = "OpenCL GPU: " + gpu_->device_name();
            } catch (const std::exception& error) {
                gpu_error_ = error.what();
                gpu_.reset();
                if (config_.backend == "gpu") throw;
            }
        }
        if (config_.backend == "gpu" && !gpu_) throw std::runtime_error(gpu_error_.empty() ? "GPU backend is not available for this hash format" : gpu_error_);
        if (!gpu_) {
            active_backend_ = gpu_error_.empty() ? "C++ CPU / Windows CNG" : "CPU fallback / Windows CNG: " + gpu_error_;
            start_cpu_workers();
        }
        
        checkpoint_thread_ = std::thread([this]() { checkpoint_loop(); });
    }

    void checkpoint_loop() {
        while (!checkpoint_stop_.load()) {
            std::this_thread::sleep_for(std::chrono::seconds(CHECKPOINT_INTERVAL_SECONDS));
            if (!checkpoint_stop_.load()) {
                save_checkpoint();
            }
        }
    }
    
    void save_checkpoint() {
        std::lock_guard<std::mutex> lock(checkpoint_mutex_);
        try {
            // Replace the file only after writing the temporary copy.
            const std::string temp_file = ".hashbreaker.checkpoint.tmp";
            std::ofstream file(temp_file);
            if (!file) return;
            
            file << "{\n";
            file << "  \"tested\": " << tested_ << ",\n";
            file << "  \"mode\": \"" << json_escape(config_.mode) << "\",\n";
            file << "  \"attack\": \"" << json_escape(config_.attack) << "\",\n";
            file << "  \"backend\": \"" << json_escape(config_.backend) << "\",\n";
            if (!config_.mask.empty())
                file << "  \"mask\": \"" << json_escape(config_.mask) << "\",\n";
            if (!config_.wordlist.empty())
                file << "  \"wordlist\": \"" << json_escape(config_.wordlist.string()) << "\",\n";
            file << "  \"target_count\": " << targets_.size() << ",\n";
            file << "  \"timestamp\": " << std::time(nullptr) << "\n";
            file << "}\n";
            file.close();
            
            if (file.good()) {
                std::filesystem::rename(temp_file, ".hashbreaker.checkpoint");
            }
        } catch (...) {
            // Checkpoint errors are nonfatal.
        }
    }
    
    void delete_checkpoint() {
        try {
            std::filesystem::remove(".hashbreaker.checkpoint");
        } catch (...) {
            // Ignore cleanup failures.
        }
    }

    ~Runner() {
        checkpoint_stop_.store(true);
        if (checkpoint_thread_.joinable()) {
            checkpoint_thread_.join();
        }
        
        {
            std::lock_guard<std::mutex> lock(worker_mutex_);
            shutting_down_ = true;
        }
        work_available_.notify_all();
        for (auto& worker : worker_threads_) if (worker.joinable()) worker.join();
        
        delete_checkpoint();
    }

    void run() {
        std::cout << "{\"type\":\"backend\",\"name\":\"" << json_escape(active_backend_) << "\"}" << std::endl;
        if (config_.attack == "wordlist") run_wordlist(config_.wordlist, config_.rules_file);
        else if (config_.attack == "mask") run_mask(config_.mask, {});
        else if (config_.attack == "combinator") run_combinator();
        else if (config_.attack == "hybrid-suffix") run_hybrid(false);
        else if (config_.attack == "hybrid-prefix") run_hybrid(true);
        else throw std::runtime_error("Unsupported candidate source: " + config_.attack);
        flush_batch();
        const std::string state = all_found_ ? "complete" : (stop_requested.load() ? "paused" : "exhausted");
        report(true);
        std::cout << "{\"type\":\"done\",\"state\":\"" << state << "\",\"tested\":" << tested_ << "}" << std::endl;
    }

    static void run_benchmark(const Config& config) {
        if (config.backend != "cpu") {
            try {
                hashbreaker::OpenClBackend gpu(config.mode);
                Hasher reference(config.mode);
                Target target;
                if (config.mode == "sha256-prefix" || config.mode == "sha256-suffix")
                    target.salt = {'l', 'u', 'm', 'e', 'n'};
                const std::string final_candidate = "hashbreaker-benchmark-" + std::to_string(config.benchmark_count - 1);
                target.digest = reference.digest(final_candidate, target);
                const std::vector<hashbreaker::OpenClTarget> targets{{target.digest, target.salt}};
                const std::string backend = "OpenCL GPU: " + gpu.device_name();
                std::cout << "{\"type\":\"backend\",\"name\":\"" << json_escape(backend) << "\"}" << std::endl;
                uint64_t tested = 0;
                const auto gpu_started = Clock::now();
                while (tested < config.benchmark_count && !stop_requested.load()) {
                    const size_t count = static_cast<size_t>(std::min<uint64_t>(8192, config.benchmark_count - tested));
                    const uint64_t batch_start = tested;
                    std::vector<std::string> candidates;
                    candidates.reserve(count);
                    for (size_t i = 0; i < count; ++i) candidates.push_back("hashbreaker-benchmark-" + std::to_string(tested + i));
                    if (!gpu.supports_batch(candidates, targets)) throw std::runtime_error("GPU benchmark candidate batch is not supported");
                    const auto matches = gpu.scan(candidates, targets);
                    const int expected_match = static_cast<int>(config.benchmark_count - 1 - batch_start);
                    if (tested + count == config.benchmark_count && (matches.empty() || matches[0] != expected_match))
                        throw std::runtime_error("OpenCL benchmark self-check did not find its reference candidate");
                    tested += count;
                    const double elapsed = std::chrono::duration<double>(Clock::now() - gpu_started).count();
                    emit_progress(tested, config.benchmark_count, 0, elapsed, 0, backend);
                }
                const double elapsed = std::chrono::duration<double>(Clock::now() - gpu_started).count();
                std::cout << "{\"type\":\"done\",\"state\":\"" << (stop_requested.load() ? "paused" : "complete")
                          << "\",\"tested\":" << tested << ",\"elapsed\":" << std::fixed << std::setprecision(3) << elapsed << "}" << std::endl;
                return;
            } catch (const std::exception& error) {
                if (config.backend == "gpu") throw;
                std::cout << "{\"type\":\"backend\",\"name\":\"CPU fallback / Windows CNG: " << json_escape(error.what()) << "\"}" << std::endl;
            }
        } else {
            std::cout << "{\"type\":\"backend\",\"name\":\"C++ CPU / Windows CNG\"}" << std::endl;
        }
        Target dummy;
        dummy.salt = {'l', 'u', 'm', 'e', 'n'};
        dummy.rounds = config.mode == "pbkdf2-sha256" ? 1000 : 0;
        unsigned int worker_count = std::thread::hardware_concurrency();
        if (worker_count == 0) worker_count = 1;
        worker_count = std::min(worker_count, 32u);
        worker_count = static_cast<unsigned int>(std::min<uint64_t>(worker_count, config.benchmark_count));
        if (worker_count == 0) worker_count = 1;
        std::vector<std::unique_ptr<Hasher>> hashers;
        hashers.reserve(worker_count);
        for (unsigned int i = 0; i < worker_count; ++i) hashers.push_back(std::make_unique<Hasher>(config.mode));
        std::atomic<uint64_t> next{0};
        std::atomic<uint64_t> completed{0};
        std::atomic_bool worker_failed{false};
        std::mutex error_mutex;
        std::condition_variable benchmark_changed;
        std::exception_ptr worker_error;
        Clock::time_point last_operation{};
        std::vector<std::thread> workers;
        workers.reserve(worker_count);
        const auto cpu_started = Clock::now();
        try {
            for (unsigned int worker = 0; worker < worker_count; ++worker) {
                workers.emplace_back([&, worker]() {
                    try {
                        while (!stop_requested.load() && !worker_failed.load()) {
                            const uint64_t index = next.fetch_add(1);
                            if (index >= config.benchmark_count) break;
                            hashers[worker]->digest("hashbreaker-benchmark-" + std::to_string(index), dummy);
                            if (completed.fetch_add(1) + 1 == config.benchmark_count) {
                                std::lock_guard<std::mutex> lock(error_mutex);
                                last_operation = Clock::now();
                                benchmark_changed.notify_one();
                            }
                        }
                    } catch (...) {
                        {
                            std::lock_guard<std::mutex> lock(error_mutex);
                            if (!worker_error) worker_error = std::current_exception();
                        }
                        worker_failed.store(true);
                        benchmark_changed.notify_one();
                    }
                });
            }
        } catch (...) {
            next.store(config.benchmark_count);
            for (auto& worker : workers) if (worker.joinable()) worker.join();
            throw;
        }
        uint64_t last_reported = 0;
        while (!stop_requested.load() && !worker_failed.load() && completed.load() < config.benchmark_count) {
            {
                std::unique_lock<std::mutex> lock(error_mutex);
                benchmark_changed.wait_for(lock, std::chrono::milliseconds(50), [&]() {
                    return worker_failed.load() || last_operation != Clock::time_point{};
                });
            }
            const uint64_t current = completed.load();
            if (current == config.benchmark_count) break;
            if (current - last_reported >= 1000) {
                const double elapsed = std::chrono::duration<double>(Clock::now() - cpu_started).count();
                emit_progress(current, config.benchmark_count, 0, elapsed, worker_count, "C++ CPU / Windows CNG");
                last_reported = current;
            }
        }
        for (auto& worker : workers) worker.join();
        if (worker_error) std::rethrow_exception(worker_error);
        const uint64_t tested = completed.load();
        const auto finished = last_operation == Clock::time_point{} ? Clock::now() : last_operation;
        const double elapsed = std::chrono::duration<double>(finished - cpu_started).count();
        if (tested != last_reported) emit_progress(tested, config.benchmark_count, 0, elapsed, worker_count, "C++ CPU / Windows CNG");
        std::cout << "{\"type\":\"done\",\"state\":\"" << (stop_requested.load() ? "paused" : "complete") << "\",\"tested\":" << tested
                  << ",\"elapsed\":" << std::fixed << std::setprecision(3) << elapsed << "}" << std::endl;
    }

private:
    using Clock = std::chrono::steady_clock;

    static void emit_progress(uint64_t tested, uint64_t total, size_t remaining, double elapsed, size_t threads = 0, const std::string& backend = {}) {
        const double rate = tested / std::max(elapsed, 0.000001);
        std::cout << "{\"type\":\"progress\",\"tested\":" << tested << ",\"total\":" << total
                  << ",\"remaining\":" << remaining << ",\"threads\":" << threads << ",\"rate\":" << std::fixed << std::setprecision(1) << rate
                  << ",\"backend\":\"" << json_escape(backend) << "\"}" << std::endl;
    }

    void report(bool force = false) {
        const auto now = Clock::now();
        if (!force && tested_ % 10000 != 0 && std::chrono::duration<double>(now - last_report_).count() < 1.0) return;
        
        rate_samples_.push_back({tested_, now});
        while (rate_samples_.size() > MAX_RATE_SAMPLES) {
            rate_samples_.pop_front();
        }
        
        const double total_elapsed = std::chrono::duration<double>(now - started_).count();
        const double instant_rate = tested_ / std::max(total_elapsed, 0.000001);
        
        double avg_rate = instant_rate;
        if (rate_samples_.size() >= 2) {
            const auto& oldest = rate_samples_.front();
            const auto& newest = rate_samples_.back();
            const double window_elapsed = std::chrono::duration<double>(newest.timestamp - oldest.timestamp).count();
            const uint64_t window_tested = newest.tested - oldest.tested;
            if (window_elapsed > 0.1) {
                avg_rate = window_tested / window_elapsed;
            }
        }
        
        double eta_seconds = 0;
        if (total_ > tested_ && avg_rate > 0) {
            eta_seconds = (total_ - tested_) / avg_rate;
        }
        
        std::cout << "{\"type\":\"progress\",\"tested\":" << tested_ << ",\"total\":" << total_
                  << ",\"remaining\":" << remaining_ << ",\"threads\":" << worker_hashers_.size()
                  << ",\"rate\":" << std::fixed << std::setprecision(1) << instant_rate
                  << ",\"rate_avg\":" << std::fixed << std::setprecision(1) << avg_rate
                  << ",\"eta\":" << std::fixed << std::setprecision(1) << eta_seconds
                  << ",\"backend\":\"" << json_escape(active_backend_) << "\"}" << std::endl;
        last_report_ = now;
    }

    void candidate(const std::string& value) {
        if (stop_requested.load()) return;
        const uint64_t position = generated_++;
        if (position < config_.skip) { tested_ = position + 1; report(); return; }
        const uint64_t limit_end = config_.skip > std::numeric_limits<uint64_t>::max() - config_.limit
            ? std::numeric_limits<uint64_t>::max() : config_.skip + config_.limit;
        if (config_.limit && position >= limit_end) { stop_requested.store(true); return; }
        validate_text(value);
        batch_.push_back(value);
        if (batch_.size() >= 8192) flush_batch();
    }

    void check_candidate(Hasher& hasher, const std::string& value) {
        std::unordered_set<size_t> checked_configs;
        for (size_t i = 0; i < targets_.size(); ++i) {
            Target snapshot;
            {
                std::lock_guard<std::mutex> lock(target_mutex_);
                if (targets_[i].found) continue;
                snapshot = targets_[i];
            }
            
            const size_t config_hash = std::hash<std::string>{}(hex_encode(snapshot.salt)) ^ snapshot.rounds;
            if (!checked_configs.insert(config_hash).second) continue;
            
            const auto computed = hasher.digest(value, snapshot);
            
            auto it = digest_to_index_.find(computed);
            if (it != digest_to_index_.end()) {
                record_match(it->second, value);
            }
        }
    }

    void record_match(size_t index, const std::string& value) {
        Target snapshot;
        bool last_match = false;
        {
            std::lock_guard<std::mutex> lock(target_mutex_);
            if (targets_[index].found) return;
            snapshot = targets_[index];
            targets_[index].found = true;
            --remaining_;
            last_match = remaining_ == 0;
            all_found_ = last_match;
        }
        {
            std::lock_guard<std::mutex> lock(output_mutex_);
            std::cout << "{\"type\":\"match\",\"target\":\"" << json_escape(snapshot.label)
                      << "\",\"candidate\":\"" << json_escape(value) << "\"}" << std::endl;
        }
        if (last_match) stop_requested.store(true);
    }

    void flush_batch() {
        if (batch_.empty()) return;
        const size_t size = batch_.size();
        if (gpu_ && gpu_->supports_batch(batch_, gpu_targets_)) {
            try {
                const auto matches = gpu_->scan(batch_, gpu_targets_);
                for (size_t i = 0; i < matches.size(); ++i)
                    if (matches[i] >= 0 && static_cast<size_t>(matches[i]) < batch_.size()) record_match(i, batch_[static_cast<size_t>(matches[i])]);
                active_backend_ = "OpenCL GPU: " + gpu_->device_name();
                tested_ += size;
                batch_.clear();
                report();
                return;
            } catch (const std::exception& error) {
                if (config_.backend == "gpu") throw;
                gpu_error_ = error.what();
                gpu_.reset();
                active_backend_ = "CPU fallback / Windows CNG: " + gpu_error_;
                start_cpu_workers();
            }
        }
        if (config_.backend == "gpu") throw std::runtime_error("GPU-only mode supports MD5/NTLM/SHA-1/SHA-256 up to 55 bytes, salted SHA-256 when candidate plus salt is at most 55 bytes, and SHA-384/SHA-512 up to 111 bytes");
        if (gpu_) {
            active_backend_ = "C++ CPU / Windows CNG (GPU kernel limit for this batch)";
            if (worker_threads_.empty()) start_cpu_workers();
        }
        {
            std::lock_guard<std::mutex> lock(worker_mutex_);
            work_size_ = size;
            active_workers_ = worker_threads_.size();
            worker_error_ = nullptr;
            next_candidate_.store(0);
            ++work_generation_;
        }
        work_available_.notify_all();
        std::unique_lock<std::mutex> lock(worker_mutex_);
        batch_finished_.wait(lock, [this]() { return active_workers_ == 0; });
        const std::exception_ptr worker_error = worker_error_;
        lock.unlock();
        if (worker_error) std::rethrow_exception(worker_error);
        tested_ += size;
        batch_.clear();
        report();
    }

    void start_cpu_workers() {
        if (!worker_threads_.empty()) return;
        unsigned int count = config_.threads ? config_.threads : std::thread::hardware_concurrency();
        if (count == 0) count = 1;
        count = std::min(count, 32u);
        for (unsigned int i = 0; i < count; ++i) worker_hashers_.push_back(std::make_unique<Hasher>(config_.mode));
        try {
            for (size_t i = 0; i < worker_hashers_.size(); ++i)
                worker_threads_.emplace_back([this, i]() { worker_loop(i); });
        } catch (...) {
            {
                std::lock_guard<std::mutex> lock(worker_mutex_);
                shutting_down_ = true;
            }
            work_available_.notify_all();
            for (auto& worker : worker_threads_) if (worker.joinable()) worker.join();
            throw;
        }
    }

    void worker_loop(size_t worker_index) {
        uint64_t observed_generation = 0;
        while (true) {
            {
                std::unique_lock<std::mutex> lock(worker_mutex_);
                work_available_.wait(lock, [this, observed_generation]() {
                    return shutting_down_ || work_generation_ != observed_generation;
                });
                if (shutting_down_) return;
                observed_generation = work_generation_;
            }
            try {
                while (true) {
                    const size_t index = next_candidate_.fetch_add(1);
                    if (index >= work_size_) break;
                    check_candidate(*worker_hashers_[worker_index], batch_[index]);
                }
            } catch (...) {
                std::lock_guard<std::mutex> lock(worker_mutex_);
                if (!worker_error_) worker_error_ = std::current_exception();
                next_candidate_.store(work_size_);
            }
            {
                std::lock_guard<std::mutex> lock(worker_mutex_);
                if (--active_workers_ == 0) batch_finished_.notify_one();
            }
        }
    }

    void run_wordlist(const std::filesystem::path& file, const std::filesystem::path& rules_path) {
        TextLines input(file);
        std::vector<std::string> rules = load_rules(rules_path);
        std::string word;
        while (!stop_requested.load() && input.next(word)) {
            for (const auto& rule : rules) {
                if (stop_requested.load()) break;
                candidate(apply_rule(word, rule));
            }
        }
    }

    void run_mask(const std::string& mask, const std::string& prefix) {
        const auto tokens = tokenize_mask(mask, config_);
        std::vector<std::vector<std::string>> charset_codepoints;
        charset_codepoints.reserve(tokens.size());
        for (const auto& token : tokens)
            charset_codepoints.push_back(utf8_codepoints(token));

        // This path assumes ASCII input.
        bool gpu_eligible = true;
        if (gpu_) {
            for (const auto& cps : charset_codepoints) {
                for (const auto& cp : cps) {
                    if (cp.size() > 1) { gpu_eligible = false; break; }
                }
                if (!gpu_eligible) break;
            }
        }
        std::vector<std::string> charsets;
        charsets.reserve(tokens.size());
        for (const auto& token : tokens) charsets.push_back(token);

        if (gpu_ && gpu_eligible && gpu_->supports_mask(charsets, gpu_targets_)) {
            uint64_t total_codepoint_keyspace = 1;
            for (const auto& cps : charset_codepoints) {
                const uint64_t radix = cps.size();
                if (radix && total_codepoint_keyspace > std::numeric_limits<uint64_t>::max() / radix)
                    throw std::runtime_error("Mask size exceeds the engine's counting limit");
                total_codepoint_keyspace *= radix;
            }
            run_mask_gpu(charsets, total_codepoint_keyspace);
            return;
        }
        std::string current = prefix;
        std::function<void(size_t)> walk = [&](size_t position) {
            if (stop_requested.load()) return;
            if (position == charset_codepoints.size()) { candidate(current); return; }
            for (const auto& cp : charset_codepoints[position]) {
                current.append(cp);
                walk(position + 1);
                current.erase(current.size() - cp.size());
                if (stop_requested.load()) return;
            }
        };
        walk(0);
    }

    std::string mask_candidate(uint64_t index, const std::vector<std::string>& charsets) const {
        std::vector<std::vector<std::string>> codepoints;
        codepoints.reserve(charsets.size());
        for (const auto& cs : charsets)
            codepoints.push_back(utf8_codepoints(cs));

        std::string value;
        value.reserve(charsets.size() * 2);
        std::vector<std::string> chosen(codepoints.size());
        for (size_t remaining = codepoints.size(); remaining > 0; --remaining) {
            const size_t position = remaining - 1;
            const auto& cps = codepoints[position];
            chosen[position] = cps[static_cast<size_t>(index % cps.size())];
            index /= cps.size();
        }
        for (const auto& cp : chosen) value.append(cp);
        return value;
    }

    void run_mask_gpu(const std::vector<std::string>& charsets, uint64_t total) {
        if (config_.limit)
            throw std::runtime_error("The GPU mask path cannot enforce --limit safely");
        active_backend_ = "OpenCL GPU mask: " + gpu_->device_name();
        uint64_t position = std::min(config_.skip, total);
        tested_ = position;
        generated_ = position;
        while (position < total && !stop_requested.load()) {
            const size_t count = static_cast<size_t>(std::min<uint64_t>(65536, total - position));
            try {
                const auto matches = gpu_->scan_mask(position, count, charsets, gpu_targets_);
                for (size_t target_index = 0; target_index < matches.size(); ++target_index) {
                    const int match = matches[target_index];
                    if (match >= 0 && static_cast<size_t>(match) < count)
                        record_match(target_index, mask_candidate(position + static_cast<uint64_t>(match), charsets));
                }
            } catch (const std::exception& error) {
                report(true);
                throw std::runtime_error(std::string("GPU mask stopped at the last confirmed batch: ") + error.what());
            }
            position += count;
            generated_ = position;
            tested_ = position;
            report();
        }
    }

    void run_combinator() {
        TextLines left(config_.left_file);
        std::string first, second;
        while (!stop_requested.load() && left.next(first)) {
            TextLines right(config_.right_file);
            while (!stop_requested.load() && right.next(second)) {
                candidate(config_.reverse ? second + first : first + second);
            }
        }
    }

    void run_hybrid(bool prefix) {
        TextLines words(config_.wordlist);
        const auto tokens = tokenize_mask(config_.mask, config_);
        
        std::vector<std::vector<std::string>> charset_codepoints;
        charset_codepoints.reserve(tokens.size());
        for (const auto& token : tokens)
            charset_codepoints.push_back(utf8_codepoints(token));
        
        uint64_t mask_keyspace = 1;
        for (const auto& cps : charset_codepoints) {
            mask_keyspace = checked_product(mask_keyspace, cps.size());
        }
        
        auto generate_mask_part = [&](uint64_t index) -> std::string {
            std::string result;
            result.reserve(charset_codepoints.size() * 2);
            std::vector<std::string> chosen(charset_codepoints.size());
            for (size_t remaining = charset_codepoints.size(); remaining > 0; --remaining) {
                const size_t position = remaining - 1;
                const auto& cps = charset_codepoints[position];
                chosen[position] = cps[static_cast<size_t>(index % cps.size())];
                index /= cps.size();
            }
            for (const auto& cp : chosen) result.append(cp);
            return result;
        };
        
        const bool use_iterative = mask_keyspace < 10000;
        
        std::string word;
        while (!stop_requested.load() && words.next(word)) {
            if (use_iterative) {
                if (prefix) {
                    std::string prefix_value;
                    std::function<void(size_t)> walk = [&](size_t position) {
                        if (stop_requested.load()) return;
                        if (position == charset_codepoints.size()) { candidate(prefix_value + word); return; }
                        for (const auto& cp : charset_codepoints[position]) {
                            prefix_value.append(cp);
                            walk(position + 1);
                            prefix_value.erase(prefix_value.size() - cp.size());
                            if (stop_requested.load()) return;
                        }
                    };
                    walk(0);
                } else {
                    std::string suffix;
                    std::function<void(size_t)> walk = [&](size_t position) {
                        if (stop_requested.load()) return;
                        if (position == charset_codepoints.size()) { candidate(word + suffix); return; }
                        for (const auto& cp : charset_codepoints[position]) {
                            suffix.append(cp);
                            walk(position + 1);
                            suffix.erase(suffix.size() - cp.size());
                            if (stop_requested.load()) return;
                        }
                    };
                    walk(0);
                }
            } else {
                for (uint64_t idx = 0; idx < mask_keyspace && !stop_requested.load(); ++idx) {
                    const std::string mask_part = generate_mask_part(idx);
                    candidate(prefix ? mask_part + word : word + mask_part);
                }
            }
        }
    }

    Config config_;
    std::vector<Target> targets_;
    std::unordered_map<std::vector<unsigned char>, size_t, DigestHash> digest_to_index_;
    std::vector<hashbreaker::OpenClTarget> gpu_targets_;
    std::unique_ptr<hashbreaker::OpenClBackend> gpu_;
    std::string gpu_error_;
    std::string active_backend_;
    std::vector<std::unique_ptr<Hasher>> worker_hashers_;
    std::vector<std::thread> worker_threads_;
    std::mutex worker_mutex_;
    std::condition_variable work_available_;
    std::condition_variable batch_finished_;
    std::atomic<size_t> next_candidate_{0};
    size_t work_size_ = 0;
    size_t active_workers_ = 0;
    uint64_t work_generation_ = 0;
    bool shutting_down_ = false;
    std::exception_ptr worker_error_;
    std::vector<std::string> batch_;
    uint64_t generated_ = 0;
    uint64_t tested_ = 0;
    uint64_t total_ = 0;
    size_t remaining_ = 0;
    bool all_found_ = false;
    std::mutex target_mutex_;
    std::mutex output_mutex_;
    Clock::time_point started_;
    Clock::time_point last_report_;
    struct RateSample {
        uint64_t tested;
        Clock::time_point timestamp;
    };
    std::deque<RateSample> rate_samples_;
    static constexpr size_t MAX_RATE_SAMPLES = 60;
    
    std::thread checkpoint_thread_;
    std::atomic<bool> checkpoint_stop_{false};
    std::mutex checkpoint_mutex_;
    static constexpr int CHECKPOINT_INTERVAL_SECONDS = 300;
};

std::wstring option_value(int& index, int argc, wchar_t** argv) {
    if (index + 1 >= argc) throw std::runtime_error("Missing value for command-line option");
    return argv[++index];
}

std::string narrow(const std::wstring& value) {
    if (value.empty()) return {};
    const int size = WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    std::string result(static_cast<size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), result.data(), size, nullptr, nullptr);
    return result;
}

uint64_t parse_uint(const std::wstring& value, const std::string& name) {
    if (value.empty() || !std::all_of(value.begin(), value.end(), [](wchar_t ch) {
        return ch >= L'0' && ch <= L'9';
    })) throw std::runtime_error("Invalid numeric value for " + name);
    wchar_t* end = nullptr;
    errno = 0;
    const unsigned long long parsed = std::wcstoull(value.c_str(), &end, 10);
    if (errno == ERANGE || !end || *end != L'\0') throw std::runtime_error("Invalid numeric value for " + name);
    return static_cast<uint64_t>(parsed);
}

Config parse_arguments(int argc, wchar_t** argv) {
    Config config;
    for (int i = 1; i < argc; ++i) {
        const std::wstring arg = argv[i];
        if (arg == L"--mode") config.mode = narrow(option_value(i, argc, argv));
        else if (arg == L"--attack") config.attack = narrow(option_value(i, argc, argv));
        else if (arg == L"--backend") config.backend = narrow(option_value(i, argc, argv));
        else if (arg == L"--hashfile") config.hash_file = option_value(i, argc, argv);
        else if (arg == L"--wordlist") config.wordlist = option_value(i, argc, argv);
        else if (arg == L"--rules") config.rules_file = option_value(i, argc, argv);
        else if (arg == L"--left") config.left_file = option_value(i, argc, argv);
        else if (arg == L"--right") config.right_file = option_value(i, argc, argv);
        else if (arg == L"--mask") config.mask = narrow(option_value(i, argc, argv));
        else if (arg == L"--skip") config.skip = parse_uint(option_value(i, argc, argv), "--skip");
        else if (arg == L"--limit") config.limit = parse_uint(option_value(i, argc, argv), "--limit");
        else if (arg == L"--threads") {
            const uint64_t threads = parse_uint(option_value(i, argc, argv), "--threads");
            if (threads > std::numeric_limits<unsigned int>::max()) throw std::runtime_error("Invalid numeric value for --threads");
            config.threads = static_cast<unsigned int>(threads);
        }
        else if (arg == L"--count") config.benchmark_count = parse_uint(option_value(i, argc, argv), "--count");
        else if (arg == L"--reverse") config.reverse = true;
        else if (arg == L"--benchmark") config.attack = "benchmark";
        else if (arg.size() == 9 && arg.substr(0, 8) == L"--custom") {
            const wchar_t digit = arg[8];
            if (digit < L'1' || digit > L'4') throw std::runtime_error("Custom charset flag must be --custom1 through --custom4");
            config.custom[static_cast<char>(digit)] = narrow(option_value(i, argc, argv));
        } else if (arg == L"--help") {
            std::cout << "HashBreaker native engine: --mode md5|sha1|sha256|sha384|sha512|ntlm|sha256-prefix|sha256-suffix|pbkdf2-sha256 --backend auto|gpu|cpu --attack wordlist|mask|combinator|hybrid-prefix|hybrid-suffix --hashfile FILE [--threads N] [--skip N]" << std::endl;
            std::exit(0);
        } else throw std::runtime_error("Unknown option: " + narrow(arg));
    }
    return config;
}

std::vector<Target> load_targets(const Config& config) {
    const auto lines = read_lines(config.hash_file);
    if (lines.empty()) throw std::runtime_error("Hash file contains no non-empty lines");
    std::vector<Target> targets;
    for (const auto& line : lines) targets.push_back(parse_target(line, config.mode));
    return targets;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc == 2 && std::wstring(argv[1]) == L"--protocol-version") {
        std::cout << "1" << std::endl;
        return 0;
    }
    SetConsoleCtrlHandler(console_handler, TRUE);
    try {
        Config config = parse_arguments(argc, argv);
        if (config.mode.empty()) throw std::runtime_error("Select a hash mode with --mode");
        if (config.backend != "auto" && config.backend != "gpu" && config.backend != "cpu")
            throw std::runtime_error("Backend must be auto, gpu, or cpu");
        if (config.attack == "benchmark") {
            if (config.benchmark_count == 0) config.benchmark_count = 1000;
            Runner::run_benchmark(config);
            return 0;
        }
        if (config.hash_file.empty()) throw std::runtime_error("Select a hash file with --hashfile");
        auto targets = load_targets(config);
        Runner runner(std::move(config), std::move(targets));
        runner.run();
        return 0;
    } catch (const std::exception& error) {
        emit_error(error.what());
        return 2;
    }
}
