#ifndef ASL_NATIVE_H
#define ASL_NATIVE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum AslStatus {
    ASL_OK = 0,
    ASL_ERR_INVALID_ARG = 1,
    ASL_ERR_BUFFER_TOO_SMALL = 2,
    ASL_ERR_UNSUPPORTED_HOST_OS = 3,
    ASL_ERR_PERMISSION_DENIED = 4,
    ASL_ERR_KERNEL_PREREQ = 5,
    ASL_ERR_IO = 6,
    ASL_ERR_ARCH_MISMATCH = 7
} AslStatus;

typedef struct AslHostProbe {
    int32_t is_linux;
    int32_t user_namespaces_ok;
    int32_t pid_mount_net_ns_ok;
    int32_t binderfs_available;
    int32_t legacy_binder_available;
    int32_t ashmem_available;
    int32_t memfd_available;
    int32_t cgroup_v2_available;
    int32_t dri_render_available;
    int32_t wayland_socket_available;
    int32_t euid;
    char host_arch[32];
    char kernel_release[128];
    char wayland_display[128];
    char dri_render_node[128];
    char summary[512];
} AslHostProbe;

typedef struct AslSensorConfig {
    uint64_t seed;
    double accel_noise_std;
    double gyro_noise_std;
    double base_light_lux;
    double base_pressure_hpa;
    double latitude_deg;
    double longitude_deg;
    double altitude_m;
    double speed_mps;
    double bearing_deg;
} AslSensorConfig;

typedef struct AslSensorSample {
    double accel_x;
    double accel_y;
    double accel_z;
    double gyro_x;
    double gyro_y;
    double gyro_z;
    double mag_x;
    double mag_y;
    double mag_z;
    double light_lux;
    double proximity_cm;
    double pressure_hpa;
    double latitude_deg;
    double longitude_deg;
    double altitude_m;
} AslSensorSample;

typedef struct AslContainerLaunchSpec {
    const char* instance_id;
    const char* rootfs_dir;
    const char* userdata_dir;
    const char* overlay_merged_dir;
    const char* overlay_work_dir;
    const char* spoof_props_path;
    const char* cpuinfo_path;
    const char* meminfo_path;
    const char* battery_dir;
    const char* init_rc_path;
    const char* early_bind_script_path;
    const char* resetprop_script_path;
    const char* su_policy_path;
    const char* shizuku_starter_path;
    const char* modules_lowerdirs_colon;
    const char* hostname;
    const char* expected_arch;
    uint32_t cpu_cores;
    uint64_t memory_mb;
    uint16_t adb_port;
    int32_t enable_adb;
    int32_t enable_root;
    int32_t enable_shizuku;
    int32_t rootless_user_ns;
    int32_t dry_run_only;
} AslContainerLaunchSpec;

typedef struct AslContainerLaunchResult {
    int32_t status_code;
    int32_t child_pid;
    int32_t binder_allocated;
    char message[512];
} AslContainerLaunchResult;

const char* asl_native_version(void);
int32_t asl_is_linux_native_supported(void);
int32_t asl_probe_host_environment(AslHostProbe* out_probe);

int32_t asl_validate_imei_luhn(const char* imei);
int32_t asl_generate_imei_from_tac(const char* tac8, uint64_t seed, char* out_buf, size_t out_cap);
int32_t asl_validate_iccid_luhn(const char* iccid);
int32_t asl_generate_iccid(const char* iin6, uint64_t seed, char* out_buf, size_t out_cap);
int32_t asl_validate_mac(const char* mac, int32_t require_unicast);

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
);

int32_t asl_scan_emulator_leaks(const char* prop_text, char** out_findings_json);
int32_t asl_synthesize_cpuinfo(
    const char* soc_model,
    const char* hardware,
    const char* arch,
    uint32_t cores,
    const char* implementer_hex,
    const char* part_hex,
    char** out_cpuinfo
);
int32_t asl_synthesize_meminfo(uint64_t ram_mb, char** out_meminfo);

int32_t asl_step_sensors(
    const AslSensorConfig* cfg,
    uint64_t tick_ms,
    int32_t shake_impulse,
    AslSensorSample* out_sample
);

int32_t asl_launch_native_container(
    const AslContainerLaunchSpec* spec,
    AslContainerLaunchResult* out_result
);
int32_t asl_is_native_container_alive(int32_t child_pid);
int32_t asl_stop_native_container(int32_t child_pid);

void asl_free_string(char* ptr);

#ifdef __cplusplus
}
#endif

#endif // ASL_NATIVE_H
