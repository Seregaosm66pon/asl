#include "asl_native.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

bool has_non_empty_single_line(const char* s) {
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

bool contains_nox_artifact(std::string_view lower) {
    size_t pos = 0;
    while ((pos = lower.find("nox", pos)) != std::string_view::npos) {
        if (pos > 0 && (lower[pos - 1] == 'k' || lower[pos - 1] == 'i')) {
            // Skip legitimate words like "knox" (Samsung Knox) or "equinox"
            pos += 3;
            continue;
        }
        return true;
    }
    return false;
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

std::string json_escape(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (unsigned char c : input) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string to_lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

} // namespace

extern "C" {

int32_t asl_build_fingerprint(
    const char* brand,
    const char* product,
    const char* device,
    const char* release,
    const char* build_id,
    const char* incremental,
    const char* build_type,
    const char* build_tags,
    char* out_buf,
    size_t out_cap
) {
    if (!has_non_empty_single_line(brand) || !has_non_empty_single_line(product) || !has_non_empty_single_line(device) ||
        !has_non_empty_single_line(release) || !has_non_empty_single_line(build_id) || !has_non_empty_single_line(incremental) ||
        !has_non_empty_single_line(build_type) || !has_non_empty_single_line(build_tags) || out_buf == nullptr || out_cap == 0) {
        return ASL_ERR_INVALID_ARG;
    }

    std::string fp;
    fp.reserve(160);
    fp.append(brand);
    fp.push_back('/');
    fp.append(product);
    fp.push_back('/');
    fp.append(device);
    fp.push_back(':');
    fp.append(release);
    fp.push_back('/');
    fp.append(build_id);
    fp.push_back('/');
    fp.append(incremental);
    fp.push_back(':');
    fp.append(build_type);
    fp.push_back('/');
    fp.append(build_tags);

    if (fp.size() + 1 > out_cap) {
        return ASL_ERR_BUFFER_TOO_SMALL;
    }

    std::memcpy(out_buf, fp.data(), fp.size());
    out_buf[fp.size()] = '\0';
    return ASL_OK;
}

int32_t asl_scan_emulator_leaks(const char* prop_text, char** out_findings_json) {
    if (prop_text == nullptr || out_findings_json == nullptr) {
        return ASL_ERR_INVALID_ARG;
    }
    *out_findings_json = nullptr;

    struct LeakPattern {
        const char* token;
        const char* severity;
        const char* description;
    };

    static const LeakPattern kPatterns[] = {
        {"goldfish", "critical", "Android Goldfish emulator kernel/hardware signature"},
        {"ranchu", "critical", "QEMU Ranchu virtual board signature"},
        {"qemu", "critical", "QEMU virtualized hardware indicator"},
        {"vbox", "critical", "VirtualBox virtualization indicator"},
        {"bluestacks", "critical", "BlueStacks emulator artifact"},
        {"bstk", "high", "BlueStacks property artifact"},
        {"nox", "high", "NoxPlayer artifact"},
        {"ldplayer", "high", "LDPlayer artifact"},
        {"memu", "high", "MEmu emulator artifact"},
        {"genymotion", "critical", "Genymotion VM indicator"},
        {"androvm", "critical", "AndroVM emulator indicator"},
        {"ttvm", "high", "TianTian emulator indicator"},
        {"microvirt", "high", "MEmu Microvirt indicator"},
        {"waydroid", "high", "Unmasked Waydroid container signature"},
        {"sdk_gphone", "high", "Android Studio AVD sdk_gphone signature"},
        {"generic_x86", "high", "Generic emulator x86 product signature"},
        {"test-keys", "medium", "Non-release test-keys build tag detected"},
        {"ro.debuggable=1", "medium", "Debuggable build flag exposed"},
        {"ro.kernel.qemu=1", "critical", "QEMU kernel property active"}
    };

    struct Finding {
        size_t line;
        std::string key_or_line;
        std::string token;
        std::string severity;
        std::string description;
    };

    std::vector<Finding> findings;
    std::istringstream iss(prop_text);
    std::string line;
    size_t line_no = 0;

    while (std::getline(iss, line)) {
        ++line_no;
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        auto first_non_ws = line.find_first_not_of(" \t");
        if (first_non_ws == std::string::npos || line[first_non_ws] == '#') {
            continue;
        }
        const std::string lower = to_lower_ascii(line);
        const std::string compact = [&lower]() {
            std::string c;
            c.reserve(lower.size());
            for (char ch : lower) {
                if (ch != ' ' && ch != '\t') {
                    c.push_back(ch);
                }
            }
            return c;
        }();
        const bool is_qemu_disabled_prop =
            (compact == "ro.kernel.qemu=0" || compact == "ro.boot.qemu=0");

        for (const auto& p : kPatterns) {
            if (is_qemu_disabled_prop && std::strcmp(p.token, "qemu") == 0) {
                continue;
            }
            bool matched = false;
            if (std::strcmp(p.token, "nox") == 0) {
                matched = contains_nox_artifact(lower);
            } else if (std::strcmp(p.token, "ro.debuggable=1") == 0 || std::strcmp(p.token, "ro.kernel.qemu=1") == 0) {
                matched = (compact.find(p.token) != std::string::npos);
            } else {
                matched = (lower.find(p.token) != std::string::npos);
            }
            if (matched) {
                findings.push_back(Finding{
                    line_no,
                    line,
                    p.token,
                    p.severity,
                    p.description
                });
            }
        }
    }

    std::string json = "[";
    for (size_t i = 0; i < findings.size(); ++i) {
        if (i > 0) {
            json.push_back(',');
        }
        const auto& f = findings[i];
        json += "{\"line\":";
        json += std::to_string(f.line);
        json += ",\"token\":\"";
        json += json_escape(f.token);
        json += "\",\"severity\":\"";
        json += json_escape(f.severity);
        json += "\",\"description\":\"";
        json += json_escape(f.description);
        json += "\",\"raw\":\"";
        json += json_escape(f.key_or_line);
        json += "\"}";
    }
    json += "]";

    char* allocated = alloc_cstr(json);
    if (!allocated) {
        return ASL_ERR_IO;
    }
    *out_findings_json = allocated;
    return ASL_OK;
}

void asl_free_string(char* ptr) {
    delete[] ptr;
}

} // extern "C"
