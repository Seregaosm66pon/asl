#include "asl_native.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>

#ifdef __linux__
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef BINDERFS_MAX_NAME
#define BINDERFS_MAX_NAME 255
#endif

struct asl_binderfs_device {
    char name[BINDERFS_MAX_NAME + 1];
    uint32_t major;
    uint32_t minor;
};

#ifndef BINDER_CTL_ADD
#define BINDER_CTL_ADD _IOWR('b', 1, struct asl_binderfs_device)
#endif

struct AslPipeError {
    int32_t status_code;
    char message[480];
};

static volatile sig_atomic_t g_asl_inner_pid = -1;
static volatile sig_atomic_t g_asl_stop_requested = 0;

static void asl_forward_stop_signal(int /*sig*/) {
    g_asl_stop_requested = 1;
    pid_t inner = static_cast<pid_t>(g_asl_inner_pid);
    if (inner > 0) {
        ::kill(inner, SIGTERM);
    }
}
#endif

namespace {

void copy_cstr(char* dst, size_t cap, std::string_view src) {
    if (dst == nullptr || cap == 0) {
        return;
    }
    const size_t n = std::min(cap - 1, src.size());
    if (n > 0) {
        std::memcpy(dst, src.data(), n);
    }
    dst[n] = '\0';
}

bool valid_instance_id(std::string_view id) {
    if (id.empty() || id.size() > 48) {
        return false;
    }
    for (unsigned char c : id) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool valid_hostname(std::string_view host) {
    if (host.empty() || host.size() > 64) {
        return false;
    }
    for (unsigned char c : host) {
        if (c <= 0x20 || c == 0x7f) {
            return false;
        }
    }
    return true;
}

bool valid_mount_path_arg(const char* p, bool allow_empty) {
    if (p == nullptr || p[0] == '\0') {
        return allow_empty;
    }
    for (const char* q = p; *q != '\0'; ++q) {
        if (*q == ',' || *q == '\n' || *q == '\r') {
            return false;
        }
    }
    return true;
}

std::string canonical_arch(std::string_view raw) {
    if (raw == "amd64" || raw == "x86_64") return "x86_64";
    if (raw == "arm64" || raw == "aarch64") return "aarch64";
    return std::string(raw);
}

#ifdef __linux__
bool path_exists(const char* p) {
    struct stat st {};
    return ::stat(p, &st) == 0;
}

bool path_accessible_rw(const char* p) {
    return ::access(p, R_OK | W_OK) == 0;
}

bool mkdir_p(const std::string& path) {
    if (path.empty()) return false;
    std::string cur;
    if (path.front() == '/') cur.push_back('/');
    size_t i = 0;
    while (i < path.size()) {
        while (i < path.size() && path[i] == '/') ++i;
        if (i >= path.size()) break;
        size_t j = path.find('/', i);
        if (j == std::string::npos) j = path.size();
        if (!cur.empty() && cur.back() != '/') cur.push_back('/');
        cur.append(path, i, j - i);
        if (::mkdir(cur.c_str(), 0755) != 0 && errno != EEXIST) {
            return false;
        }
        i = j;
    }
    return true;
}

bool touch_file(const std::string& path, mode_t mode = 0644) {
    size_t slash = path.rfind('/');
    if (slash != std::string::npos && slash > 0) {
        if (!mkdir_p(path.substr(0, slash))) {
            return false;
        }
    }
    int fd = ::open(path.c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, mode);
    if (fd < 0) return false;
    ::close(fd);
    return true;
}

bool bind_mount_file_rw(const char* src, const std::string& dst) {
    if (src == nullptr || src[0] == '\0' || !path_exists(src)) {
        return false;
    }
    if (!touch_file(dst, 0666)) {
        return false;
    }
    return ::mount(src, dst.c_str(), nullptr, MS_BIND, nullptr) == 0;
}

bool bind_mount_file_ro(const char* src, const std::string& dst) {
    if (src == nullptr || src[0] == '\0' || !path_exists(src)) {
        return false;
    }
    if (!touch_file(dst)) {
        return false;
    }
    if (::mount(src, dst.c_str(), nullptr, MS_BIND, nullptr) != 0) {
        return false;
    }
    (void)::mount(nullptr, dst.c_str(), nullptr, MS_BIND | MS_REMOUNT | MS_RDONLY, nullptr);
    return true;
}

bool process_alive_non_zombie(pid_t pid) {
    if (::kill(pid, 0) != 0) {
        return errno != ESRCH;
    }
    std::string stat_path = "/proc/" + std::to_string(pid) + "/stat";
    int fd = ::open(stat_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    char buf[512] = {};
    ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
    ::close(fd);
    if (n <= 0) {
        return true;
    }
    std::string_view sv(buf, static_cast<size_t>(n));
    size_t rparen = sv.rfind(')');
    if (rparen != std::string_view::npos && rparen + 2 < sv.size()) {
        char state = sv[rparen + 2];
        if (state == 'Z' || state == 'X') {
            return false;
        }
    }
    return true;
}

bool write_sysfs_file(const std::string& path, const std::string& value) {
    int fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t written = ::write(fd, value.data(), value.size());
    ::close(fd);
    return written == static_cast<ssize_t>(value.size());
}

bool allocate_binder_device(const char* binderfs_dir, const std::string& dev_name) {
    std::string ctl = std::string(binderfs_dir) + "/binder-control";
    int fd = ::open(ctl.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    asl_binderfs_device dev {};
    copy_cstr(dev.name, sizeof(dev.name), dev_name);
    int rc = ::ioctl(fd, BINDER_CTL_ADD, &dev);
    int saved = errno;
    ::close(fd);
    return rc == 0 || saved == EEXIST;
}

int pivot_root_syscall(const char* new_root, const char* put_old) {
    return static_cast<int>(::syscall(SYS_pivot_root, new_root, put_old));
}
#endif

} // namespace

extern "C" {

const char* asl_native_version(void) {
    return "asl-native/0.2.4-alpha (C++20 Zero-Emulation Runtime)";
}

int32_t asl_is_linux_native_supported(void) {
#ifdef __linux__
    return 1;
#else
    return 0;
#endif
}

int32_t asl_probe_host_environment(AslHostProbe* out_probe) {
    if (out_probe == nullptr) {
        return ASL_ERR_INVALID_ARG;
    }
    std::memset(out_probe, 0, sizeof(*out_probe));

#ifdef __linux__
    out_probe->is_linux = 1;
    out_probe->euid = static_cast<int32_t>(::geteuid());

    struct utsname uts {};
    if (::uname(&uts) == 0) {
        copy_cstr(out_probe->host_arch, sizeof(out_probe->host_arch), canonical_arch(uts.machine));
        copy_cstr(out_probe->kernel_release, sizeof(out_probe->kernel_release), uts.release);
    } else {
        copy_cstr(out_probe->host_arch, sizeof(out_probe->host_arch), "unknown");
        copy_cstr(out_probe->kernel_release, sizeof(out_probe->kernel_release), "unknown");
    }

    out_probe->user_namespaces_ok = path_exists("/proc/self/ns/user") ? 1 : 0;
    out_probe->pid_mount_net_ns_ok =
        (path_exists("/proc/self/ns/pid") &&
         path_exists("/proc/self/ns/mnt") &&
         path_exists("/proc/self/ns/net")) ? 1 : 0;

    out_probe->binderfs_available = path_exists("/dev/binderfs/binder-control") ? 1 : 0;
    out_probe->legacy_binder_available =
        (path_exists("/dev/binder") || path_exists("/dev/hwbinder") || path_exists("/dev/vndbinder")) ? 1 : 0;
    out_probe->ashmem_available = path_exists("/dev/ashmem") ? 1 : 0;

    int memfd = static_cast<int>(::syscall(SYS_memfd_create, "asl_probe", 1U /* MFD_CLOEXEC */));
    if (memfd >= 0) {
        out_probe->memfd_available = 1;
        ::close(memfd);
    }

    out_probe->cgroup_v2_available = path_exists("/sys/fs/cgroup/cgroup.controllers") ? 1 : 0;

    if (path_exists("/dev/dri/renderD128")) {
        out_probe->dri_render_available = 1;
        copy_cstr(out_probe->dri_render_node, sizeof(out_probe->dri_render_node), "/dev/dri/renderD128");
    } else {
        DIR* dri = ::opendir("/dev/dri");
        if (dri != nullptr) {
            while (struct dirent* ent = ::readdir(dri)) {
                if (std::string_view(ent->d_name).rfind("renderD", 0) == 0) {
                    out_probe->dri_render_available = 1;
                    copy_cstr(out_probe->dri_render_node, sizeof(out_probe->dri_render_node),
                              std::string("/dev/dri/") + ent->d_name);
                    break;
                }
            }
            ::closedir(dri);
        }
    }

    const char* wl_disp = std::getenv("WAYLAND_DISPLAY");
    const char* xdg_rt = std::getenv("XDG_RUNTIME_DIR");
    if (wl_disp != nullptr && wl_disp[0] != '\0') {
        copy_cstr(out_probe->wayland_display, sizeof(out_probe->wayland_display), wl_disp);
        if (xdg_rt != nullptr && xdg_rt[0] != '\0') {
            std::string sock = std::string(xdg_rt) + "/" + wl_disp;
            out_probe->wayland_socket_available = path_exists(sock.c_str()) ? 1 : 0;
        }
    }

    std::string summary = "Linux native kernel ";
    summary += out_probe->kernel_release;
    summary += " (";
    summary += out_probe->host_arch;
    summary += "); binder=";
    summary += (out_probe->binderfs_available ? "binderfs" : (out_probe->legacy_binder_available ? "dev-binder" : "missing"));
    summary += "; cgroupv2=";
    summary += (out_probe->cgroup_v2_available ? "yes" : "no");
    summary += "; dri=";
    summary += (out_probe->dri_render_available ? out_probe->dri_render_node : "none");
    copy_cstr(out_probe->summary, sizeof(out_probe->summary), summary);
    return ASL_OK;
#else
    out_probe->is_linux = 0;
    out_probe->euid = -1;
#if defined(_M_ARM64) || defined(__aarch64__)
    copy_cstr(out_probe->host_arch, sizeof(out_probe->host_arch), "aarch64");
#else
    copy_cstr(out_probe->host_arch, sizeof(out_probe->host_arch), "x86_64");
#endif
#if defined(_WIN32)
    copy_cstr(out_probe->kernel_release, sizeof(out_probe->kernel_release), "Windows-NT");
    copy_cstr(out_probe->summary, sizeof(out_probe->summary),
              "Host OS is Windows; native Linux container runtime (namespaces, binderfs, Wayland DMA-BUF) requires a Linux kernel host.");
#elif defined(__APPLE__)
    copy_cstr(out_probe->kernel_release, sizeof(out_probe->kernel_release), "Darwin");
    copy_cstr(out_probe->summary, sizeof(out_probe->summary),
              "Host OS is macOS; native Linux container runtime requires a Linux kernel host.");
#else
    copy_cstr(out_probe->kernel_release, sizeof(out_probe->kernel_release), "Non-Linux");
    copy_cstr(out_probe->summary, sizeof(out_probe->summary),
              "Native Linux container runtime requires a Linux kernel host.");
#endif
    return ASL_OK;
#endif
}

int32_t asl_launch_native_container(
    const AslContainerLaunchSpec* spec,
    AslContainerLaunchResult* out_result
) {
    if (spec == nullptr || out_result == nullptr ||
        spec->instance_id == nullptr || spec->rootfs_dir == nullptr ||
        spec->userdata_dir == nullptr || spec->overlay_merged_dir == nullptr ||
        spec->overlay_work_dir == nullptr || spec->hostname == nullptr ||
        spec->expected_arch == nullptr) {
        return ASL_ERR_INVALID_ARG;
    }

    std::memset(out_result, 0, sizeof(*out_result));
    out_result->child_pid = -1;

    if (!valid_instance_id(spec->instance_id)) {
        out_result->status_code = ASL_ERR_INVALID_ARG;
        copy_cstr(out_result->message, sizeof(out_result->message),
                  "Invalid instance_id: must match ^[a-zA-Z0-9_-]{1,48}$");
        return ASL_ERR_INVALID_ARG;
    }

    if (!valid_hostname(spec->hostname) ||
        !valid_mount_path_arg(spec->rootfs_dir, false) ||
        !valid_mount_path_arg(spec->userdata_dir, false) ||
        !valid_mount_path_arg(spec->overlay_merged_dir, false) ||
        !valid_mount_path_arg(spec->overlay_work_dir, false) ||
        !valid_mount_path_arg(spec->modules_lowerdirs_colon, true)) {
        out_result->status_code = ASL_ERR_INVALID_ARG;
        copy_cstr(out_result->message, sizeof(out_result->message),
                  "Invalid hostname or container directory path (empty or contains ',', '\\n', '\\r')");
        return ASL_ERR_INVALID_ARG;
    }

    if (spec->cpu_cores == 0 || spec->memory_mb < 512) {
        out_result->status_code = ASL_ERR_INVALID_ARG;
        copy_cstr(out_result->message, sizeof(out_result->message),
                  "Invalid resource limits: cpu_cores >= 1 and memory_mb >= 512 required");
        return ASL_ERR_INVALID_ARG;
    }

#ifndef __linux__
    out_result->status_code = ASL_ERR_UNSUPPORTED_HOST_OS;
    copy_cstr(out_result->message, sizeof(out_result->message),
              "Zero-emulation Android container execution requires a Linux host kernel with namespaces & binderfs.");
    return ASL_ERR_UNSUPPORTED_HOST_OS;
#else
    AslHostProbe probe {};
    asl_probe_host_environment(&probe);

    const std::string want_arch = canonical_arch(spec->expected_arch);
    const std::string host_arch = canonical_arch(probe.host_arch);
    if (!want_arch.empty() && want_arch != host_arch) {
        out_result->status_code = ASL_ERR_ARCH_MISMATCH;
        copy_cstr(out_result->message, sizeof(out_result->message),
                  "0% emulation mode forbids cross-architecture image launch: host=" +
                  host_arch + ", requested=" + want_arch);
        return ASL_ERR_ARCH_MISMATCH;
    }

    if (!probe.pid_mount_net_ns_ok) {
        out_result->status_code = ASL_ERR_KERNEL_PREREQ;
        copy_cstr(out_result->message, sizeof(out_result->message),
                  "Linux kernel namespaces (pid/mnt/net) unavailable");
        return ASL_ERR_KERNEL_PREREQ;
    }

    if (!probe.binderfs_available && !probe.legacy_binder_available) {
        out_result->status_code = ASL_ERR_KERNEL_PREREQ;
        copy_cstr(out_result->message, sizeof(out_result->message),
                  "Neither /dev/binderfs/binder-control nor /dev/binder is available (load binder_linux)");
        return ASL_ERR_KERNEL_PREREQ;
    }

    if (!path_exists(spec->rootfs_dir)) {
        out_result->status_code = ASL_ERR_IO;
        copy_cstr(out_result->message, sizeof(out_result->message),
                  std::string("Missing Android rootfs directory: ") + spec->rootfs_dir);
        return ASL_ERR_IO;
    }

    std::string init_bin = std::string(spec->rootfs_dir) + "/init";
    if (!path_exists(init_bin.c_str())) {
        out_result->status_code = ASL_ERR_IO;
        copy_cstr(out_result->message, sizeof(out_result->message),
                  "Missing Android /init binary inside rootfs");
        return ASL_ERR_IO;
    }

    if (spec->dry_run_only != 0) {
        out_result->status_code = ASL_OK;
        copy_cstr(out_result->message, sizeof(out_result->message),
                  "Dry-run preflight passed for zero-emulation Linux container launch");
        return ASL_OK;
    }

    if (::geteuid() != 0 && spec->rootless_user_ns == 0) {
        out_result->status_code = ASL_ERR_PERMISSION_DENIED;
        copy_cstr(out_result->message, sizeof(out_result->message),
                  "Privileged container mount requires root (or enable rootless_user_ns)");
        return ASL_ERR_PERMISSION_DENIED;
    }

    if (!mkdir_p(spec->userdata_dir) || !mkdir_p(spec->overlay_merged_dir) || !mkdir_p(spec->overlay_work_dir)) {
        out_result->status_code = ASL_ERR_IO;
        copy_cstr(out_result->message, sizeof(out_result->message),
                  "Failed to prepare container overlay/userdata directories");
        return ASL_ERR_IO;
    }

    int binder_ok = 0;
    if (probe.binderfs_available && path_accessible_rw("/dev/binderfs/binder-control")) {
        const std::string id(spec->instance_id);
        bool b1 = allocate_binder_device("/dev/binderfs", "asl-" + id + "-binder");
        bool b2 = allocate_binder_device("/dev/binderfs", "asl-" + id + "-hwbinder");
        bool b3 = allocate_binder_device("/dev/binderfs", "asl-" + id + "-vndbinder");
        binder_ok = (b1 && b2 && b3) ? 1 : 0;
    }

    std::string cg_dir;
    bool cgroup_ready = false;
    if (probe.cgroup_v2_available) {
        cg_dir = std::string("/sys/fs/cgroup/asl-") + spec->instance_id;
        if (mkdir_p(cg_dir)) {
            uint64_t quota_us = static_cast<uint64_t>(spec->cpu_cores) * 100000ULL;
            write_sysfs_file(cg_dir + "/cpu.max", std::to_string(quota_us) + " 100000\n");
            uint64_t mem_bytes = spec->memory_mb * 1024ULL * 1024ULL;
            write_sysfs_file(cg_dir + "/memory.max", std::to_string(mem_bytes) + "\n");
            cgroup_ready = true;
        }
    }

    uid_t orig_uid = ::geteuid();
    gid_t orig_gid = ::getegid();

    int err_pipe[2] = {-1, -1};
    if (::pipe(err_pipe) != 0) {
        int saved_errno = errno;
        if (cgroup_ready) {
            ::rmdir(cg_dir.c_str());
        }
        out_result->status_code = ASL_ERR_IO;
        copy_cstr(out_result->message, sizeof(out_result->message),
                  std::string("pipe() failed: ") + std::strerror(saved_errno));
        return ASL_ERR_IO;
    }
    ::fcntl(err_pipe[0], F_SETFD, FD_CLOEXEC);
    ::fcntl(err_pipe[1], F_SETFD, FD_CLOEXEC);

    auto write_pipe_err = [](int fd, int32_t code, std::string_view msg) {
        AslPipeError err {};
        err.status_code = code;
        copy_cstr(err.message, sizeof(err.message), msg);
        const char* p = reinterpret_cast<const char*>(&err);
        size_t rem = sizeof(err);
        while (rem > 0) {
            ssize_t w = ::write(fd, p, rem);
            if (w <= 0) break;
            p += w;
            rem -= static_cast<size_t>(w);
        }
    };

    sigset_t block_mask, old_mask;
    sigemptyset(&block_mask);
    sigaddset(&block_mask, SIGTERM);
    sigaddset(&block_mask, SIGINT);
    ::sigprocmask(SIG_BLOCK, &block_mask, &old_mask);

    pid_t pid = ::fork();
    if (pid < 0) {
        int saved_errno = errno;
        ::sigprocmask(SIG_SETMASK, &old_mask, nullptr);
        ::close(err_pipe[0]);
        ::close(err_pipe[1]);
        if (cgroup_ready) {
            ::rmdir(cg_dir.c_str());
        }
        out_result->status_code = ASL_ERR_IO;
        copy_cstr(out_result->message, sizeof(out_result->message),
                  std::string("fork() failed: ") + std::strerror(saved_errno));
        return ASL_ERR_IO;
    }

    if (pid == 0) {
        ::close(err_pipe[0]);
        g_asl_inner_pid = -1;
        g_asl_stop_requested = 0;

        if (cgroup_ready) {
            write_sysfs_file(cg_dir + "/cgroup.procs", std::to_string(::getpid()) + "\n");
        }

        struct sigaction sa {};
        sa.sa_handler = asl_forward_stop_signal;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;
        ::sigaction(SIGTERM, &sa, nullptr);
        ::sigaction(SIGINT, &sa, nullptr);

        int unshare_flags = CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWNET;
        if (spec->rootless_user_ns != 0) {
            unshare_flags |= CLONE_NEWUSER;
        }
        if (::unshare(unshare_flags) != 0) {
            int saved = errno;
            write_pipe_err(err_pipe[1], (saved == EPERM || saved == EACCES) ? ASL_ERR_PERMISSION_DENIED : ASL_ERR_KERNEL_PREREQ,
                           std::string("unshare() failed: ") + std::strerror(saved));
            ::close(err_pipe[1]);
            ::_exit(120);
        }

        if (spec->rootless_user_ns != 0) {
            (void)write_sysfs_file("/proc/self/setgroups", "deny\n");
            bool uid_ok = write_sysfs_file("/proc/self/uid_map", "0 " + std::to_string(orig_uid) + " 1\n");
            bool gid_ok = write_sysfs_file("/proc/self/gid_map", "0 " + std::to_string(orig_gid) + " 1\n");
            if (!uid_ok || !gid_ok) {
                write_pipe_err(err_pipe[1], ASL_ERR_PERMISSION_DENIED,
                               "Failed to write user namespace uid_map/gid_map");
                ::close(err_pipe[1]);
                ::_exit(120);
            }
        }

        pid_t monitor_pid = ::getpid();
        pid_t inner = ::fork();
        if (inner < 0) {
            write_pipe_err(err_pipe[1], ASL_ERR_IO, std::string("inner fork() failed: ") + std::strerror(errno));
            ::close(err_pipe[1]);
            ::_exit(121);
        }
        if (inner > 0) {
            g_asl_inner_pid = static_cast<sig_atomic_t>(inner);
            ::close(err_pipe[1]);
            ::sigprocmask(SIG_SETMASK, &old_mask, nullptr);
            if (g_asl_stop_requested) {
                ::kill(inner, SIGTERM);
            }
            int st = 0;
            while (::waitpid(inner, &st, 0) < 0) {
                if (errno == EINTR) {
                    if (g_asl_stop_requested) {
                        ::kill(inner, SIGTERM);
                    }
                    continue;
                }
                break;
            }
            ::_exit(WIFEXITED(st) ? WEXITSTATUS(st) : 122);
        }

        // Inner PID 1: ensure kernel terminates PID 1 if monitor dies unexpectedly
        ::prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (::getppid() != monitor_pid) {
            ::_exit(125);
        }

        // Inner PID 1: restore default signal handlers and unblock signals
        struct sigaction dfl {};
        dfl.sa_handler = SIG_DFL;
        sigemptyset(&dfl.sa_mask);
        ::sigaction(SIGTERM, &dfl, nullptr);
        ::sigaction(SIGINT, &dfl, nullptr);
        ::sigprocmask(SIG_SETMASK, &old_mask, nullptr);

        ::sethostname(spec->hostname, std::strlen(spec->hostname));
        ::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr);

        std::string lower = spec->rootfs_dir;
        if (spec->modules_lowerdirs_colon != nullptr && spec->modules_lowerdirs_colon[0] != '\0') {
            lower = std::string(spec->modules_lowerdirs_colon) + ":" + lower;
        }
        std::string ovl_opts = "lowerdir=" + lower +
                               ",upperdir=" + spec->userdata_dir +
                               ",workdir=" + spec->overlay_work_dir;
        if (::mount("overlay", spec->overlay_merged_dir, "overlay", 0, ovl_opts.c_str()) != 0) {
            int saved = errno;
            bool mounted = false;
            if (spec->rootless_user_ns != 0 && (saved == EPERM || saved == EINVAL)) {
                std::string userxattr_opts = ovl_opts + ",userxattr";
                if (::mount("overlay", spec->overlay_merged_dir, "overlay", 0, userxattr_opts.c_str()) == 0) {
                    mounted = true;
                } else {
                    saved = errno;
                }
            }
            if (!mounted) {
                write_pipe_err(err_pipe[1], ASL_ERR_IO, std::string("overlay mount failed: ") + std::strerror(saved));
                ::close(err_pipe[1]);
                ::_exit(123);
            }
        }

        const std::string merged(spec->overlay_merged_dir);
        if (binder_ok != 0) {
            const std::string id(spec->instance_id);
            const std::string b_src = "/dev/binderfs/asl-" + id + "-binder";
            const std::string hb_src = "/dev/binderfs/asl-" + id + "-hwbinder";
            const std::string vb_src = "/dev/binderfs/asl-" + id + "-vndbinder";
            if (!bind_mount_file_rw(b_src.c_str(), merged + "/dev/binder") ||
                !bind_mount_file_rw(hb_src.c_str(), merged + "/dev/hwbinder") ||
                !bind_mount_file_rw(vb_src.c_str(), merged + "/dev/vndbinder")) {
                write_pipe_err(err_pipe[1], ASL_ERR_IO,
                               std::string("binderfs RW bind-mount failed: ") + std::strerror(errno));
                ::close(err_pipe[1]);
                ::_exit(123);
            }
        } else if (probe.legacy_binder_available) {
            if (path_exists("/dev/binder") &&
                !bind_mount_file_rw("/dev/binder", merged + "/dev/binder")) {
                write_pipe_err(err_pipe[1], ASL_ERR_IO,
                               std::string("legacy /dev/binder RW bind-mount failed: ") + std::strerror(errno));
                ::close(err_pipe[1]);
                ::_exit(123);
            }
            if (path_exists("/dev/hwbinder")) {
                (void)bind_mount_file_rw("/dev/hwbinder", merged + "/dev/hwbinder");
            }
            if (path_exists("/dev/vndbinder")) {
                (void)bind_mount_file_rw("/dev/vndbinder", merged + "/dev/vndbinder");
            }
        }

        if (spec->cpuinfo_path != nullptr && path_exists(spec->cpuinfo_path)) {
            bind_mount_file_ro(spec->cpuinfo_path, merged + "/vendor/asl-cpuinfo");
        }
        if (spec->meminfo_path != nullptr && path_exists(spec->meminfo_path)) {
            bind_mount_file_ro(spec->meminfo_path, merged + "/vendor/asl-meminfo");
        }
        bind_mount_file_ro(spec->spoof_props_path, merged + "/vendor/asl-spoof.prop");
        bind_mount_file_ro(spec->init_rc_path, merged + "/vendor/etc/init/init.asl.rc");
        bind_mount_file_ro(spec->early_bind_script_path, merged + "/vendor/bin/asl-early-bind.sh");
        bind_mount_file_ro(spec->resetprop_script_path, merged + "/vendor/bin/resetprop.sh");
        bind_mount_file_ro(spec->shizuku_starter_path, merged + "/vendor/bin/shizuku_starter.sh");
        bind_mount_file_ro(spec->su_policy_path, merged + "/data/adb/asl/su_policy.json");

        if (spec->battery_dir != nullptr && path_exists(spec->battery_dir)) {
            std::string vendor_bat = merged + "/vendor/asl-battery";
            mkdir_p(vendor_bat);
            ::mount(spec->battery_dir, vendor_bat.c_str(), nullptr, MS_BIND | MS_REC | MS_RDONLY, nullptr);
        }

        std::string old_root = merged + "/.asl_old_root";
        mkdir_p(old_root);
        if (pivot_root_syscall(spec->overlay_merged_dir, old_root.c_str()) == 0) {
            ::chdir("/");
            ::umount2("/.asl_old_root", MNT_DETACH);
            ::rmdir("/.asl_old_root");
        } else if (::chroot(spec->overlay_merged_dir) != 0 || ::chdir("/") != 0) {
            write_pipe_err(err_pipe[1], ASL_ERR_IO, std::string("pivot_root/chroot failed: ") + std::strerror(errno));
            ::close(err_pipe[1]);
            ::_exit(124);
        }

        const char* argv[] = {"/init", nullptr};
        const char* envp[] = {"PATH=/sbin:/system/bin:/system/xbin:/vendor/bin", nullptr};
        ::execve("/init", const_cast<char* const*>(argv), const_cast<char* const*>(envp));
        write_pipe_err(err_pipe[1], ASL_ERR_IO, std::string("execve(/init) failed: ") + std::strerror(errno));
        ::close(err_pipe[1]);
        ::_exit(127);
    }

    ::sigprocmask(SIG_SETMASK, &old_mask, nullptr);
    ::close(err_pipe[1]);

    AslPipeError child_err {};
    size_t got = 0;
    char* dst = reinterpret_cast<char*>(&child_err);
    while (got < sizeof(child_err)) {
        ssize_t n = ::read(err_pipe[0], dst + got, sizeof(child_err) - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        got += static_cast<size_t>(n);
    }
    ::close(err_pipe[0]);

    if (got >= sizeof(int32_t) && child_err.status_code != ASL_OK) {
        int st = 0;
        ::waitpid(pid, &st, 0);
        if (cgroup_ready) {
            ::rmdir(cg_dir.c_str());
        }
        out_result->status_code = child_err.status_code;
        copy_cstr(out_result->message, sizeof(out_result->message), child_err.message);
        return child_err.status_code;
    }

    if (got == 0) {
        int st = 0;
        pid_t w = ::waitpid(pid, &st, WNOHANG);
        if (w == pid || (w < 0 && errno == ECHILD && !process_alive_non_zombie(pid))) {
            if (cgroup_ready) {
                ::rmdir(cg_dir.c_str());
            }
            out_result->status_code = ASL_ERR_IO;
            copy_cstr(out_result->message, sizeof(out_result->message),
                      "Container monitor process exited prematurely before /init exec");
            return ASL_ERR_IO;
        }
    }

    out_result->status_code = ASL_OK;
    out_result->child_pid = static_cast<int32_t>(pid);
    out_result->binder_allocated = binder_ok;
    copy_cstr(out_result->message, sizeof(out_result->message),
              "Zero-emulation Android container launched");
    return ASL_OK;
#endif
}

int32_t asl_is_native_container_alive(int32_t child_pid) {
    if (child_pid <= 0) {
        return 0;
    }
#ifndef __linux__
    return 0;
#else
    pid_t pid = static_cast<pid_t>(child_pid);
    int status = 0;
    pid_t w = ::waitpid(pid, &status, WNOHANG);
    if (w == pid) {
        return 0;
    }
    if (w == 0) {
        return 1;
    }
    if (errno == ECHILD) {
        return process_alive_non_zombie(pid) ? 1 : 0;
    }
    return process_alive_non_zombie(pid) ? 1 : 0;
#endif
}

int32_t asl_stop_native_container(int32_t child_pid) {
    if (child_pid <= 0) {
        return ASL_ERR_INVALID_ARG;
    }
#ifndef __linux__
    return ASL_ERR_UNSUPPORTED_HOST_OS;
#else
    pid_t pid = static_cast<pid_t>(child_pid);
    if (::kill(pid, SIGTERM) != 0) {
        if (errno == ESRCH) {
            return ASL_OK;
        }
        if (errno == EPERM) return ASL_ERR_PERMISSION_DENIED;
        return ASL_ERR_IO;
    }
    int status = 0;
    for (int i = 0; i < 40; ++i) {
        pid_t w = ::waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            return ASL_OK;
        }
        if (w < 0 && errno == ECHILD) {
            if (!process_alive_non_zombie(pid)) {
                return ASL_OK;
            }
        }
        struct timespec ts {0, 50 * 1000 * 1000};
        ::nanosleep(&ts, nullptr);
    }
    ::kill(pid, SIGKILL);
    if (::waitpid(pid, &status, 0) < 0 && errno == ECHILD) {
        for (int i = 0; i < 20 && process_alive_non_zombie(pid); ++i) {
            struct timespec ts {0, 25 * 1000 * 1000};
            ::nanosleep(&ts, nullptr);
        }
    }
    return ASL_OK;
#endif
}

} // extern "C"
