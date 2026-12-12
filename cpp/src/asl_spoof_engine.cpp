#include "asl_native.h"

#include <cctype>
#include <cstdint>
#include <cstring>
#include <sstream>
#include <string>
#include <string_view>

namespace {

int luhn_check_digit(std::string_view prefix_digits) {
    int sum = 0;
    // Standard IMEI/ICCID Luhn: working right-to-left from the rightmost payload digit,
    // double every second digit starting from the rightmost payload digit (which sits at pos 2 from final check digit).
    bool double_next = true;
    for (size_t i = prefix_digits.size(); i > 0; --i) {
        int d = prefix_digits[i - 1] - '0';
        if (double_next) {
            d *= 2;
            if (d > 9) {
                d -= 9;
            }
        }
        sum += d;
        double_next = !double_next;
    }
    return (10 - (sum % 10)) % 10;
}

bool all_ascii_digits(std::string_view s) {
    if (s.empty()) {
        return false;
    }
    for (unsigned char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    return true;
}

bool verify_luhn_full(std::string_view full_digits) {
    if (full_digits.size() < 2 || !all_ascii_digits(full_digits)) {
        return false;
    }
    const int expected = luhn_check_digit(full_digits.substr(0, full_digits.size() - 1));
    const int actual = full_digits.back() - '0';
    return expected == actual;
}

uint64_t splitmix64(uint64_t& state) {
    uint64_t z = (state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

bool valid_single_line(const char* s) {
    if (s == nullptr || s[0] == '\0') {
        return false;
    }
    for (const char* p = s; *p != '\0'; ++p) {
        if (*p == '\n' || *p == '\r') {
            return false;
        }
    }
    return true;
}

char* alloc_cstr(const std::string& s) {
    char* out = new (std::nothrow) char[s.size() + 1];
    if (!out) {
        return nullptr;
    }
    std::memcpy(out, s.data(), s.size());
    out[s.size()] = '\0';
    return out;
}

} // namespace

extern "C" {

int32_t asl_validate_imei_luhn(const char* imei) {
    if (imei == nullptr) {
        return 0;
    }
    std::string_view sv(imei);
    if (sv.size() != 15) {
        return 0;
    }
    return verify_luhn_full(sv) ? 1 : 0;
}

int32_t asl_generate_imei_from_tac(const char* tac8, uint64_t seed, char* out_buf, size_t out_cap) {
    if (tac8 == nullptr || out_buf == nullptr) {
        return ASL_ERR_INVALID_ARG;
    }
    if (out_cap < 16) {
        return ASL_ERR_BUFFER_TOO_SMALL;
    }
    std::string_view tac(tac8);
    if (tac.size() != 8 || !all_ascii_digits(tac)) {
        return ASL_ERR_INVALID_ARG;
    }

    std::string payload(tac);
    uint64_t rng = seed ^ 0xA510C0DE5F00FULL;
    for (int i = 0; i < 6; ++i) {
        uint64_t r = splitmix64(rng);
        payload.push_back(static_cast<char>('0' + (r % 10)));
    }
    int check = luhn_check_digit(payload);
    payload.push_back(static_cast<char>('0' + check));

    std::memcpy(out_buf, payload.data(), 15);
    out_buf[15] = '\0';
    return ASL_OK;
}

int32_t asl_validate_iccid_luhn(const char* iccid) {
    if (iccid == nullptr) {
        return 0;
    }
    std::string_view sv(iccid);
    if (sv.size() < 18 || sv.size() > 20) {
        return 0;
    }
    return verify_luhn_full(sv) ? 1 : 0;
}

int32_t asl_generate_iccid(const char* iin6, uint64_t seed, char* out_buf, size_t out_cap) {
    if (iin6 == nullptr || out_buf == nullptr) {
        return ASL_ERR_INVALID_ARG;
    }
    if (out_cap < 20) {
        return ASL_ERR_BUFFER_TOO_SMALL;
    }
    std::string_view iin(iin6);
    if (iin.size() != 6 || !all_ascii_digits(iin)) {
        return ASL_ERR_INVALID_ARG;
    }

    std::string payload(iin);
    uint64_t rng = seed ^ 0x1CC1D5EED998877ULL;
    for (int i = 0; i < 12; ++i) {
        uint64_t r = splitmix64(rng);
        payload.push_back(static_cast<char>('0' + (r % 10)));
    }
    int check = luhn_check_digit(payload);
    payload.push_back(static_cast<char>('0' + check));

    std::memcpy(out_buf, payload.data(), 19);
    out_buf[19] = '\0';
    return ASL_OK;
}

int32_t asl_validate_mac(const char* mac, int32_t require_unicast) {
    if (mac == nullptr) {
        return 0;
    }
    std::string_view sv(mac);
    if (sv.size() != 17) {
        return 0;
    }
    int first_byte = 0;
    bool all_zero = true;
    for (size_t i = 0; i < 6; ++i) {
        const size_t idx = i * 3;
        int hi = hex_nibble(sv[idx]);
        int lo = hex_nibble(sv[idx + 1]);
        if (hi < 0 || lo < 0) {
            return 0;
        }
        int byte_val = (hi << 4) | lo;
        if (byte_val != 0) {
            all_zero = false;
        }
        if (i == 0) {
            first_byte = byte_val;
        }
        if (i < 5 && sv[idx + 2] != ':') {
            return 0;
        }
    }
    if (require_unicast != 0 && (all_zero || (first_byte & 0x01) != 0)) {
        return 0;
    }
    return 1;
}

int32_t asl_synthesize_cpuinfo(
    const char* soc_model,
    const char* hardware,
    const char* arch,
    uint32_t cores,
    const char* implementer_hex,
    const char* part_hex,
    char** out_cpuinfo
) {
    if (!valid_single_line(soc_model) || !valid_single_line(hardware) || !valid_single_line(arch) ||
        !valid_single_line(implementer_hex) || !valid_single_line(part_hex) || out_cpuinfo == nullptr) {
        return ASL_ERR_INVALID_ARG;
    }
    *out_cpuinfo = nullptr;
    if (cores == 0 || cores > 128) {
        return ASL_ERR_INVALID_ARG;
    }

    std::ostringstream oss;
    std::string arch_lower;
    arch_lower.reserve(std::strlen(arch));
    for (const char* p = arch; *p != '\0'; ++p) {
        arch_lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(*p))));
    }
    const bool is_x86 = (arch_lower.find("x86") != std::string::npos) ||
                        (arch_lower == "amd64") ||
                        (arch_lower == "x64");

    if (is_x86) {
        for (uint32_t i = 0; i < cores; ++i) {
            oss << "processor\t: " << i << "\n"
                << "vendor_id\t: GenuineIntel\n"
                << "model name\t: " << soc_model << "\n"
                << "cpu MHz\t\t: 3200.000\n"
                << "cache size\t: 12288 KB\n"
                << "physical id\t: 0\n"
                << "siblings\t: " << cores << "\n"
                << "core id\t\t: " << i << "\n"
                << "cpu cores\t: " << cores << "\n"
                << "flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht tm pbe syscall nx pdpe1gb rdtscp lm constant_tsc arch_perfmon rep_good nopl xtopology nonstop_tsc cpuid pni pclmulqdq ssse3 fma cx16 sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand\n\n";
        }
    } else {
        for (uint32_t i = 0; i < cores; ++i) {
            oss << "processor\t: " << i << "\n"
                << "BogoMIPS\t: 38.40\n"
                << "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp\n"
                << "CPU implementer\t: " << implementer_hex << "\n"
                << "CPU architecture: 8\n"
                << "CPU variant\t: 0x1\n"
                << "CPU part\t: " << part_hex << "\n"
                << "CPU revision\t: 0\n\n";
        }
        oss << "Hardware\t: " << hardware << "\n"
            << "Model\t\t: " << soc_model << "\n";
    }

    char* allocated = alloc_cstr(oss.str());
    if (!allocated) {
        return ASL_ERR_IO;
    }
    *out_cpuinfo = allocated;
    return ASL_OK;
}

int32_t asl_synthesize_meminfo(uint64_t ram_mb, char** out_meminfo) {
    if (out_meminfo == nullptr || ram_mb < 512 || ram_mb > 1048576) {
        return ASL_ERR_INVALID_ARG;
    }
    *out_meminfo = nullptr;

    const uint64_t total_kb = ram_mb * 1024ULL;
    const uint64_t free_kb = (total_kb * 42ULL) / 100ULL;
    const uint64_t avail_kb = (total_kb * 68ULL) / 100ULL;
    const uint64_t buffers_kb = (total_kb * 4ULL) / 100ULL;
    const uint64_t cached_kb = (total_kb * 22ULL) / 100ULL;
    const uint64_t swap_total_kb = (ram_mb <= 8192) ? (4096ULL * 1024ULL) : (8192ULL * 1024ULL);

    std::ostringstream oss;
    oss << "MemTotal:       " << total_kb << " kB\n"
        << "MemFree:        " << free_kb << " kB\n"
        << "MemAvailable:   " << avail_kb << " kB\n"
        << "Buffers:        " << buffers_kb << " kB\n"
        << "Cached:         " << cached_kb << " kB\n"
        << "SwapCached:            0 kB\n"
        << "Active:         " << (total_kb / 3ULL) << " kB\n"
        << "Inactive:       " << (total_kb / 4ULL) << " kB\n"
        << "SwapTotal:      " << swap_total_kb << " kB\n"
        << "SwapFree:       " << swap_total_kb << " kB\n"
        << "VmallocTotal:   263061440 kB\n"
        << "Shmem:             32768 kB\n";

    char* allocated = alloc_cstr(oss.str());
    if (!allocated) {
        return ASL_ERR_IO;
    }
    *out_meminfo = allocated;
    return ASL_OK;
}

} // extern "C"
