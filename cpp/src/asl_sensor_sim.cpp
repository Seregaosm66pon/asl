#include "asl_native.h"

#include <cmath>
#include <cstdint>

namespace {

constexpr double kPi = 3.14159265358979323846;

uint64_t hash_mix(uint64_t x) {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return x;
}

double uniform_signed(uint64_t seed, uint64_t tick, uint64_t channel) {
    uint64_t h = hash_mix(seed ^ (tick * 0x9e3779b97f4a7c15ULL) ^ (channel * 0xbf58476d1ce4e5b9ULL));
    // Map top 53 bits to [-1.0, 1.0]
    double unit = static_cast<double>(h >> 11) / static_cast<double>(1ULL << 53);
    return (unit * 2.0) - 1.0;
}

} // namespace

extern "C" {

int32_t asl_step_sensors(
    const AslSensorConfig* cfg,
    uint64_t tick_ms,
    int32_t shake_impulse,
    AslSensorSample* out_sample
) {
    if (cfg == nullptr || out_sample == nullptr) {
        return ASL_ERR_INVALID_ARG;
    }
    if (!std::isfinite(cfg->latitude_deg) || !std::isfinite(cfg->longitude_deg) ||
        !std::isfinite(cfg->altitude_m) || !std::isfinite(cfg->speed_mps) ||
        !std::isfinite(cfg->bearing_deg)) {
        return ASL_ERR_INVALID_ARG;
    }

    const double t_sec = static_cast<double>(tick_ms) / 1000.0;
    const double accel_std = (std::isfinite(cfg->accel_noise_std) && cfg->accel_noise_std >= 0.0)
        ? cfg->accel_noise_std
        : 0.02;
    const double gyro_std = (std::isfinite(cfg->gyro_noise_std) && cfg->gyro_noise_std >= 0.0)
        ? cfg->gyro_noise_std
        : 0.004;

    const double shake_x = (shake_impulse != 0) ? (14.5 * std::sin(t_sec * 37.0)) : 0.0;
    const double shake_y = (shake_impulse != 0) ? (11.2 * std::cos(t_sec * 41.0)) : 0.0;
    const double shake_z = (shake_impulse != 0) ? (8.4 * std::sin(t_sec * 29.0)) : 0.0;

    // Realistic resting phone slightly tilted on desk + micro-jitter
    out_sample->accel_x = 0.12 + accel_std * uniform_signed(cfg->seed, tick_ms, 1) + shake_x;
    out_sample->accel_y = 0.08 + accel_std * uniform_signed(cfg->seed, tick_ms, 2) + shake_y;
    out_sample->accel_z = 9.80665 + accel_std * uniform_signed(cfg->seed, tick_ms, 3) + shake_z;

    out_sample->gyro_x = gyro_std * uniform_signed(cfg->seed, tick_ms, 4) + (shake_impulse ? 2.4 : 0.0);
    out_sample->gyro_y = gyro_std * uniform_signed(cfg->seed, tick_ms, 5) - (shake_impulse ? 1.9 : 0.0);
    out_sample->gyro_z = gyro_std * uniform_signed(cfg->seed, tick_ms, 6) + (shake_impulse ? 3.1 : 0.0);

    // Geomagnetic microtesla components
    out_sample->mag_x = 22.4 + 0.35 * uniform_signed(cfg->seed, tick_ms, 7);
    out_sample->mag_y = -4.8 + 0.35 * uniform_signed(cfg->seed, tick_ms, 8);
    out_sample->mag_z = -41.9 + 0.35 * uniform_signed(cfg->seed, tick_ms, 9);

    const double base_lux = (std::isfinite(cfg->base_light_lux) && cfg->base_light_lux >= 0.0)
        ? cfg->base_light_lux
        : 280.0;
    out_sample->light_lux = base_lux + 3.0 * std::sin(t_sec * 0.4) + 1.5 * uniform_signed(cfg->seed, tick_ms, 10);
    if (out_sample->light_lux < 0.0) {
        out_sample->light_lux = 0.0;
    }
    out_sample->proximity_cm = 5.0;

    const double sea_hpa = (std::isfinite(cfg->base_pressure_hpa) && cfg->base_pressure_hpa > 100.0)
        ? cfg->base_pressure_hpa
        : 1013.25;
    // Barometric altitude adjustment (clamp lapse ratio to avoid NaN at extreme altitudes)
    double lapse = 1.0 - (0.0065 * cfg->altitude_m) / 288.15;
    if (lapse < 0.001) lapse = 0.001;
    if (lapse > 2.0) lapse = 2.0;
    out_sample->pressure_hpa =
        sea_hpa * std::pow(lapse, 5.255) +
        0.04 * uniform_signed(cfg->seed, tick_ms, 11);

    // Advance GPS position along bearing if speed > 0
    const double bearing_rad = cfg->bearing_deg * (kPi / 180.0);
    const double dist_m = (cfg->speed_mps > 0.0) ? (cfg->speed_mps * t_sec) : 0.0;
    constexpr double kEarthRadiusM = 6378137.0;
    const double lat_rad = cfg->latitude_deg * (kPi / 180.0);
    const double d_lat = (dist_m * std::cos(bearing_rad)) / kEarthRadiusM;
    const double cos_lat = std::cos(lat_rad);
    const double d_lon = (std::abs(cos_lat) > 1e-6)
        ? (dist_m * std::sin(bearing_rad)) / (kEarthRadiusM * cos_lat)
        : 0.0;

    double new_lat = cfg->latitude_deg + d_lat * (180.0 / kPi);
    double new_lon = cfg->longitude_deg + d_lon * (180.0 / kPi);
    if (new_lat > 90.0) new_lat = 90.0;
    if (new_lat < -90.0) new_lat = -90.0;
    new_lon = std::fmod(new_lon + 180.0, 360.0);
    if (new_lon < 0.0) new_lon += 360.0;
    new_lon -= 180.0;

    out_sample->latitude_deg = new_lat;
    out_sample->longitude_deg = new_lon;
    out_sample->altitude_m = cfg->altitude_m;
    return ASL_OK;
}

} // extern "C"
