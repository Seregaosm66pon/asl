#include "asl_native.h"

#include <cmath>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>

#define ASL_CHECK(expr)                                                                 \
    do {                                                                                \
        if (!(expr)) {                                                                  \
            std::cerr << "ASL_CHECK failed at " << __FILE__ << ":" << __LINE__ << ": "  \
                      << #expr << "\n";                                                 \
            std::exit(1);                                                               \
        }                                                                               \
    } while (0)

static void test_imei_and_iccid_luhn() {
    char imei[32] = {};
    ASL_CHECK(asl_generate_imei_from_tac("35982082", 42, imei, sizeof(imei)) == ASL_OK);
    ASL_CHECK(std::strlen(imei) == 15);
    ASL_CHECK(asl_validate_imei_luhn(imei) == 1);

    // Mutate check digit -> invalid
    imei[14] = (imei[14] == '0') ? '1' : '0';
    ASL_CHECK(asl_validate_imei_luhn(imei) == 0);
    ASL_CHECK(asl_validate_imei_luhn("123") == 0);
    ASL_CHECK(asl_validate_imei_luhn(nullptr) == 0);

    // Buffer too small / bad tac
    ASL_CHECK(asl_generate_imei_from_tac("3598", 1, imei, sizeof(imei)) == ASL_ERR_INVALID_ARG);
    ASL_CHECK(asl_generate_imei_from_tac("35982082", 1, imei, 10) == ASL_ERR_BUFFER_TOO_SMALL);

    char iccid[32] = {};
    ASL_CHECK(asl_generate_iccid("890126", 99, iccid, sizeof(iccid)) == ASL_OK);
    ASL_CHECK(std::strlen(iccid) == 19);
    ASL_CHECK(asl_validate_iccid_luhn(iccid) == 1);
    iccid[18] = (iccid[18] == '0') ? '1' : '0';
    ASL_CHECK(asl_validate_iccid_luhn(iccid) == 0);
}

static void test_mac_validation() {
    ASL_CHECK(asl_validate_mac("02:4A:11:9B:C0:7F", 1) == 1);
    ASL_CHECK(asl_validate_mac("01:4A:11:9B:C0:7F", 1) == 0); // multicast bit set
    ASL_CHECK(asl_validate_mac("00:00:00:00:00:00", 1) == 0); // all-zero unicast invalid
    ASL_CHECK(asl_validate_mac("00:00:00:00:00:00", 0) == 1);
    ASL_CHECK(asl_validate_mac("01:4A:11:9B:C0:7F", 0) == 1);
    ASL_CHECK(asl_validate_mac("ZZ:4A:11:9B:C0:7F", 0) == 0);
    ASL_CHECK(asl_validate_mac("02:4A:11:9B:C0", 0) == 0);
}

static void test_fingerprint_and_leak_scanner() {
    char fp[256] = {};
    ASL_CHECK(asl_build_fingerprint(
        "google", "caiman", "caiman", "15", "AP3A.241105.008", "12485168",
        "release-keys", "release-keys", fp, sizeof(fp)) == ASL_OK);
    ASL_CHECK(std::string(fp) == "google/caiman/caiman:15/AP3A.241105.008/12485168:release-keys/release-keys");

    const char* dirty_props =
        "# comment goldfish\n"
        "ro.hardware=ranchu\n"
        "ro.product.model=sdk_gphone64_x86_64\n"
        "ro.build.tags=test-keys\n"
        "ro.debuggable=1\n";
    char* json = nullptr;
    ASL_CHECK(asl_scan_emulator_leaks(dirty_props, &json) == ASL_OK);
    ASL_CHECK(json != nullptr);
    std::string findings(json);
    ASL_CHECK(findings.find("ranchu") != std::string::npos);
    ASL_CHECK(findings.find("sdk_gphone") != std::string::npos);
    ASL_CHECK(findings.find("test-keys") != std::string::npos);
    ASL_CHECK(findings.find("ro.debuggable=1") != std::string::npos);
    // Comment line must be ignored
    ASL_CHECK(findings.find("goldfish") == std::string::npos);
    asl_free_string(json);

    char* clean_json = nullptr;
    ASL_CHECK(asl_scan_emulator_leaks(
        "ro.hardware=caiman\nro.build.tags=release-keys\nro.kernel.qemu=0\nro.boot.qemu=0\nro.config.knox=v30\n",
        &clean_json) == ASL_OK);
    ASL_CHECK(clean_json != nullptr);
    ASL_CHECK(std::string(clean_json) == "[]");
    asl_free_string(clean_json);

    char* qemu_on_json = nullptr;
    ASL_CHECK(asl_scan_emulator_leaks("ro.kernel.qemu=1\nro.debuggable = 1\nro.nox.service=1\n", &qemu_on_json) == ASL_OK);
    ASL_CHECK(qemu_on_json != nullptr);
    std::string qon(qemu_on_json);
    ASL_CHECK(qon.find("ro.kernel.qemu=1") != std::string::npos);
    ASL_CHECK(qon.find("ro.debuggable=1") != std::string::npos);
    ASL_CHECK(qon.find("nox") != std::string::npos);
    asl_free_string(qemu_on_json);
}

static void test_cpuinfo_meminfo_and_sensors() {
    char* cpu = nullptr;
    ASL_CHECK(asl_synthesize_cpuinfo("Snapdragon 8 Gen 3", "qcom", "aarch64", 8, "0x41", "0xd81", &cpu) == ASL_OK);
    ASL_CHECK(cpu != nullptr);
    std::string cpu_str(cpu);
    ASL_CHECK(cpu_str.find("processor\t: 7") != std::string::npos);
    ASL_CHECK(cpu_str.find("Snapdragon 8 Gen 3") != std::string::npos);
    asl_free_string(cpu);

    char* x64_cpu = nullptr;
    ASL_CHECK(asl_synthesize_cpuinfo("Intel Core Ultra 9", "pc", "AMD64", 4, "0x00", "0x000", &x64_cpu) == ASL_OK);
    ASL_CHECK(x64_cpu != nullptr);
    ASL_CHECK(std::string(x64_cpu).find("GenuineIntel") != std::string::npos);
    asl_free_string(x64_cpu);

    char* bad_cpu = nullptr;
    ASL_CHECK(asl_synthesize_cpuinfo("Bad\nInject", "qcom", "aarch64", 4, "0x41", "0xd81", &bad_cpu) == ASL_ERR_INVALID_ARG);
    ASL_CHECK(bad_cpu == nullptr);

    char* mem = nullptr;
    ASL_CHECK(asl_synthesize_meminfo(16384, &mem) == ASL_OK);
    ASL_CHECK(mem != nullptr);
    ASL_CHECK(std::string(mem).find("16777216 kB") != std::string::npos);
    asl_free_string(mem);

    AslSensorConfig cfg {};
    cfg.seed = 777;
    cfg.accel_noise_std = 0.02;
    cfg.gyro_noise_std = 0.004;
    cfg.base_light_lux = 320.0;
    cfg.base_pressure_hpa = 1013.25;
    cfg.latitude_deg = 55.7558;
    cfg.longitude_deg = 37.6173;
    cfg.altitude_m = 156.0;
    cfg.speed_mps = 10.0;
    cfg.bearing_deg = 90.0;

    AslSensorSample s1 {}, s2 {};
    ASL_CHECK(asl_step_sensors(&cfg, 1000, 0, &s1) == ASL_OK);
    ASL_CHECK(asl_step_sensors(&cfg, 5000, 1, &s2) == ASL_OK);
    ASL_CHECK(std::abs(s1.accel_z - 9.80665) < 0.2);
    ASL_CHECK(s2.longitude_deg > s1.longitude_deg);
    ASL_CHECK(std::abs(s2.gyro_x) > 1.0);

    // Extreme altitude & high speed must remain finite and normalize longitude in O(1)
    AslSensorConfig extreme = cfg;
    extreme.altitude_m = 60000.0;
    extreme.speed_mps = 1e9;
    AslSensorSample s_ext {};
    ASL_CHECK(asl_step_sensors(&extreme, 5000, 0, &s_ext) == ASL_OK);
    ASL_CHECK(std::isfinite(s_ext.pressure_hpa) && s_ext.pressure_hpa > 0.0);
    ASL_CHECK(std::isfinite(s_ext.longitude_deg) && s_ext.longitude_deg >= -180.0 && s_ext.longitude_deg <= 180.0);

    AslSensorConfig bad_nan = cfg;
    bad_nan.latitude_deg = NAN;
    ASL_CHECK(asl_step_sensors(&bad_nan, 1000, 0, &s_ext) == ASL_ERR_INVALID_ARG);
}

static void test_probe_and_container_guard() {
    AslHostProbe probe {};
    ASL_CHECK(asl_probe_host_environment(&probe) == ASL_OK);
    ASL_CHECK(std::strlen(probe.host_arch) > 0);
    ASL_CHECK(std::strlen(probe.summary) > 0);

    AslContainerLaunchSpec bad {};
    AslContainerLaunchResult res {};
    ASL_CHECK(asl_launch_native_container(&bad, &res) == ASL_ERR_INVALID_ARG);

    AslContainerLaunchSpec spec {};
    spec.instance_id = "../escape";
    spec.rootfs_dir = "/tmp/rootfs";
    spec.userdata_dir = "/tmp/data";
    spec.overlay_merged_dir = "/tmp/merged";
    spec.overlay_work_dir = "/tmp/work";
    spec.hostname = "asl";
    spec.expected_arch = "x86_64";
    spec.cpu_cores = 4;
    spec.memory_mb = 4096;
    ASL_CHECK(asl_launch_native_container(&spec, &res) == ASL_ERR_INVALID_ARG);

    spec.instance_id = "pixel-main";
    int32_t rc = asl_launch_native_container(&spec, &res);
#ifdef __linux__
    ASL_CHECK(rc != ASL_ERR_UNSUPPORTED_HOST_OS);
#else
    ASL_CHECK(rc == ASL_ERR_UNSUPPORTED_HOST_OS);
#endif

    // Reject comma in overlay paths and whitespace in hostname
    AslContainerLaunchSpec bad_comma = spec;
    bad_comma.userdata_dir = "/tmp/bad,dir";
    ASL_CHECK(asl_launch_native_container(&bad_comma, &res) == ASL_ERR_INVALID_ARG);

    AslContainerLaunchSpec bad_host = spec;
    bad_host.hostname = "bad host";
    ASL_CHECK(asl_launch_native_container(&bad_host, &res) == ASL_ERR_INVALID_ARG);

    ASL_CHECK(asl_is_native_container_alive(0) == 0);
    ASL_CHECK(asl_is_native_container_alive(-5) == 0);
    ASL_CHECK(asl_is_native_container_alive(999999) == 0);
    ASL_CHECK(asl_stop_native_container(0) == ASL_ERR_INVALID_ARG);
    ASL_CHECK(asl_stop_native_container(-5) == ASL_ERR_INVALID_ARG);
}

int main() {
    test_imei_and_iccid_luhn();
    test_mac_validation();
    test_fingerprint_and_leak_scanner();
    test_cpuinfo_meminfo_and_sensors();
    test_probe_and_container_guard();
    std::cout << "All C++20 asl_native tests passed (" << asl_native_version() << ")\n";
    return 0;
}
