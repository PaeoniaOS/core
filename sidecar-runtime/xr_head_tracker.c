/* SPDX-License-Identifier: Apache-2.0
 * xr_head_tracker.c - Universal Bluetooth Headset Dynamic Head-Tracking Fusion Core.
 *
 * Implements:
 *   - Standard Android HeadTracker 13-byte HID sensor report decoding (Usage 0x0544/0x0545/0x0546)
 *   - Xiaomi Buds SPP / BLE vendor quaternion+gyro frame decoding
 *   - Screen-to-head relative quaternion fusion (q_rel = conj(q_ref) * conj(q_stage) * q_head)
 *   - SLERP/NLERP low-pass smoothing with NaN/Inf Fail-Closed guards
 *   - Manual recenter + stillness auto-recenter drift decay
 *   - Headset disconnect auto-disable (Fail-Closed OHOS SENSOR_TYPE_ID_HEADPOSTURE = 268)
 *
 * Strict hygiene: ZERO abort(), assert(), exit(), fchmod().
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "xr_head_tracker.h"

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static inline struct xr_ht_quat quat_identity(void)
{
    struct xr_ht_quat q = { 1.0f, 0.0f, 0.0f, 0.0f };
    return q;
}

static inline int16_t read_le_i16(const uint8_t *p)
{
    uint16_t u = (uint16_t)p[0] | ((uint16_t)p[1] << 8);
    return (int16_t)u;
}

bool xr_ht_is_android_hid_name(const char *name)
{
    if (!name) return false;
    return (strncmp(name, "#AndroidHeadTracker#1.", 22u) == 0 ||
            strncmp(name, "#AndroidHeadTracker#2.", 22u) == 0);
}

bool xr_ht_validate_hid_descriptor(const uint8_t *desc, size_t len)
{
    if (!desc || len < 16u) return false;
    /* Must begin with Usage Page (Sensors: 0x05 0x20), Usage (0x09 0xE1) */
    if (desc[0] != 0x05u || desc[1] != 0x20u || desc[2] != 0x09u || desc[3] != 0xE1u) {
        return false;
    }
    /* Verify presence of rotation vector (0x0544 -> 0A 44 05) and angular velocity (0x0545 -> 0A 45 05) */
    bool has_rot = false;
    bool has_vel = false;
    for (size_t i = 0u; i + 2u < len; i++) {
        if (desc[i] == 0x0Au && desc[i + 1u] == 0x44u && desc[i + 2u] == 0x05u) has_rot = true;
        if (desc[i] == 0x0Au && desc[i + 1u] == 0x45u && desc[i + 2u] == 0x05u) has_vel = true;
    }
    return has_rot && has_vel;
}

bool xr_ht_quat_normalize(struct xr_ht_quat *q)
{
    if (!q) return false;
    if (!isfinite(q->w) || !isfinite(q->x) || !isfinite(q->y) || !isfinite(q->z)) {
        return false;
    }
    float n2 = q->w * q->w + q->x * q->x + q->y * q->y + q->z * q->z;
    if (!isfinite(n2) || n2 < 1.0e-8f) {
        return false;
    }
    float inv = 1.0f / sqrtf(n2);
    q->w *= inv;
    q->x *= inv;
    q->y *= inv;
    q->z *= inv;
    return true;
}

struct xr_ht_quat xr_ht_quat_conj(struct xr_ht_quat q)
{
    struct xr_ht_quat r = { q.w, -q.x, -q.y, -q.z };
    return r;
}

struct xr_ht_quat xr_ht_quat_mul(struct xr_ht_quat a, struct xr_ht_quat b)
{
    struct xr_ht_quat r;
    r.w = a.w * b.w - a.x * b.x - a.y * b.y - a.z * b.z;
    r.x = a.w * b.x + a.x * b.w + a.y * b.z - a.z * b.y;
    r.y = a.w * b.y - a.x * b.z + a.y * b.w + a.z * b.x;
    r.z = a.w * b.z + a.x * b.y - a.y * b.x + a.z * b.w;
    return r;
}

static struct xr_ht_quat quat_nlerp(struct xr_ht_quat a, struct xr_ht_quat b, float alpha)
{
    float dot = a.w * b.w + a.x * b.x + a.y * b.y + a.z * b.z;
    if (dot < 0.0f) {
        b.w = -b.w; b.x = -b.x; b.y = -b.y; b.z = -b.z;
    }
    float one_m = 1.0f - alpha;
    struct xr_ht_quat r = {
        one_m * a.w + alpha * b.w,
        one_m * a.x + alpha * b.x,
        one_m * a.y + alpha * b.y,
        one_m * a.z + alpha * b.z,
    };
    if (!xr_ht_quat_normalize(&r)) return quat_identity();
    return r;
}

struct xr_ht_quat xr_ht_rotvec_to_quat(float rx, float ry, float rz)
{
    if (!isfinite(rx) || !isfinite(ry) || !isfinite(rz)) return quat_identity();
    float angle = sqrtf(rx * rx + ry * ry + rz * rz);
    if (angle < 1.0e-6f) {
        struct xr_ht_quat q = { 1.0f, 0.5f * rx, 0.5f * ry, 0.5f * rz };
        (void)xr_ht_quat_normalize(&q);
        return q;
    }
    float half = 0.5f * angle;
    float s = sinf(half) / angle;
    struct xr_ht_quat q = { cosf(half), rx * s, ry * s, rz * s };
    (void)xr_ht_quat_normalize(&q);
    return q;
}

void xr_ht_quat_to_ypr(struct xr_ht_quat q, struct xr_ht_euler *out)
{
    if (!out) return;
    if (!xr_ht_quat_normalize(&q)) {
        out->yaw_rad = 0.0f;
        out->pitch_rad = 0.0f;
        out->roll_rad = 0.0f;
        return;
    }
    /* Aerospace / Android head-tracking Z-Y-X (yaw-pitch-roll) decomposition */
    float sinr_cosp = 2.0f * (q.w * q.x + q.y * q.z);
    float cosr_cosp = 1.0f - 2.0f * (q.x * q.x + q.y * q.y);
    out->roll_rad = atan2f(sinr_cosp, cosr_cosp);

    float sinp = 2.0f * (q.w * q.y - q.z * q.x);
    if (sinp >= 1.0f) out->pitch_rad = (float)(M_PI * 0.5);
    else if (sinp <= -1.0f) out->pitch_rad = -(float)(M_PI * 0.5);
    else out->pitch_rad = asinf(sinp);

    float siny_cosp = 2.0f * (q.w * q.z + q.x * q.y);
    float cosy_cosp = 1.0f - 2.0f * (q.y * q.y + q.z * q.z);
    out->yaw_rad = atan2f(siny_cosp, cosy_cosp);
}

int xr_ht_init(struct xr_ht_state *st, const struct xr_ht_config *cfg)
{
    if (!st) return -EINVAL;
    memset(st, 0, sizeof(*st));
    pthread_mutex_init(&st->lock, NULL);

    st->cfg.lpf_alpha               = 0.35f;
    st->cfg.stillness_gyro_rad_s    = 0.05f;
    st->cfg.stillness_dwell_ms      = 3000ull;
    st->cfg.stillness_recenter_rate = 0.08f;
    st->cfg.pose_stale_timeout_ms   = XR_HT_POSE_STALE_DEFAULT_MS;
    if (cfg) {
        if (isfinite(cfg->lpf_alpha) && cfg->lpf_alpha > 0.0f && cfg->lpf_alpha <= 1.0f) {
            st->cfg.lpf_alpha = cfg->lpf_alpha;
        }
        if (isfinite(cfg->stillness_gyro_rad_s) && cfg->stillness_gyro_rad_s >= 0.0f) {
            st->cfg.stillness_gyro_rad_s = cfg->stillness_gyro_rad_s;
        }
        if (cfg->stillness_dwell_ms > 0ull) {
            st->cfg.stillness_dwell_ms = cfg->stillness_dwell_ms;
        }
        if (isfinite(cfg->stillness_recenter_rate) &&
            cfg->stillness_recenter_rate >= 0.0f && cfg->stillness_recenter_rate <= 1.0f) {
            st->cfg.stillness_recenter_rate = cfg->stillness_recenter_rate;
        }
        if (cfg->pose_stale_timeout_ms > 0ull) {
            st->cfg.pose_stale_timeout_ms = cfg->pose_stale_timeout_ms;
        }
    }

    st->q_raw_head     = quat_identity();
    st->q_stage_ref    = quat_identity();
    st->q_recenter_ref = quat_identity();
    st->q_filtered     = quat_identity();
    st->initialized    = true;
    return 0;
}

void xr_ht_deinit(struct xr_ht_state *st)
{
    if (!st || !st->initialized) return;
    pthread_mutex_lock(&st->lock);
    st->connected = false;
    st->active = false;
    st->initialized = false;
    pthread_mutex_unlock(&st->lock);
    pthread_mutex_destroy(&st->lock);
}

int xr_ht_on_headset_connect(struct xr_ht_state *st, uint32_t source_kind, uint32_t bt_codec_type)
{
    if (!st || !st->initialized || source_kind == XR_HT_SRC_NONE) return -EINVAL;
    pthread_mutex_lock(&st->lock);
    st->connected        = true;
    st->active           = true;
    st->pose_stale       = false;
    st->source_kind      = source_kind;
    st->bt_codec_type    = bt_codec_type;
    st->q_raw_head       = quat_identity();
    st->q_recenter_ref   = quat_identity();
    st->q_filtered       = quat_identity();
    st->euler.yaw_rad    = 0.0f;
    st->euler.pitch_rad  = 0.0f;
    st->euler.roll_rad   = 0.0f;
    st->has_first_sample = false;
    st->still_since_ms   = 0ull;
    pthread_mutex_unlock(&st->lock);
    return 0;
}

int xr_ht_on_headset_disconnect(struct xr_ht_state *st)
{
    if (!st || !st->initialized) return -EINVAL;
    pthread_mutex_lock(&st->lock);
    st->connected        = false;
    st->active           = false;
    st->pose_stale       = false;
    st->source_kind      = XR_HT_SRC_NONE;
    st->bt_codec_type    = 0u;
    st->active_bt_addr[0] = '\0';
    st->q_raw_head       = quat_identity();
    st->q_recenter_ref   = quat_identity();
    st->q_filtered       = quat_identity();
    st->euler.yaw_rad    = 0.0f;
    st->euler.pitch_rad  = 0.0f;
    st->euler.roll_rad   = 0.0f;
    st->has_first_sample = false;
    st->still_since_ms   = 0ull;
    st->disconnect_count++;
    pthread_mutex_unlock(&st->lock);
    return 0;
}

int xr_ht_set_stage_orientation(struct xr_ht_state *st, struct xr_ht_quat q_stage)
{
    if (!st || !st->initialized) return -EINVAL;
    if (!xr_ht_quat_normalize(&q_stage)) return -EINVAL;
    pthread_mutex_lock(&st->lock);
    st->q_stage_ref = q_stage;
    pthread_mutex_unlock(&st->lock);
    return 0;
}

int xr_ht_recenter(struct xr_ht_state *st)
{
    if (!st || !st->initialized) return -EINVAL;
    pthread_mutex_lock(&st->lock);
    /* Capture current screen-relative head orientation as the new center reference */
    struct xr_ht_quat rel = xr_ht_quat_mul(xr_ht_quat_conj(st->q_stage_ref), st->q_raw_head);
    if (!xr_ht_quat_normalize(&rel)) rel = quat_identity();
    st->q_recenter_ref = rel;
    st->q_filtered     = quat_identity();
    st->euler.yaw_rad   = 0.0f;
    st->euler.pitch_rad = 0.0f;
    st->euler.roll_rad  = 0.0f;
    st->still_since_ms  = st->last_sample_ms;
    st->recenter_count++;
    pthread_mutex_unlock(&st->lock);
    return 0;
}

static int ht_ingest_quat_locked(struct xr_ht_state *st,
                                 struct xr_ht_quat q_head,
                                 float wx, float wy, float wz,
                                 uint64_t now_ms,
                                 struct xr_ht_euler *out_euler)
{
    if (!st->connected || !st->active) {
        st->samples_rejected++;
        return -ENODEV;
    }
    if (!xr_ht_quat_normalize(&q_head) || !isfinite(wx) || !isfinite(wy) || !isfinite(wz)) {
        st->samples_rejected++;
        return -EINVAL;
    }

    st->q_raw_head = q_head;
    st->last_sample_ms = now_ms;
    st->pose_stale = false;

    struct xr_ht_quat rel_stage = xr_ht_quat_mul(xr_ht_quat_conj(st->q_stage_ref), q_head);
    if (!xr_ht_quat_normalize(&rel_stage)) rel_stage = quat_identity();

    float gyro_norm = sqrtf(wx * wx + wy * wy + wz * wz);
    st->last_gyro_norm = gyro_norm;

    /* Stillness drift auto-recenter */
    if (gyro_norm <= st->cfg.stillness_gyro_rad_s) {
        if (st->still_since_ms == 0ull) {
            st->still_since_ms = now_ms;
        } else if (now_ms >= st->still_since_ms &&
                   (now_ms - st->still_since_ms) >= st->cfg.stillness_dwell_ms &&
                   st->cfg.stillness_recenter_rate > 0.0f) {
            st->q_recenter_ref = quat_nlerp(st->q_recenter_ref, rel_stage,
                                            st->cfg.stillness_recenter_rate);
        }
    } else {
        st->still_since_ms = 0ull;
    }

    struct xr_ht_quat q_centered = xr_ht_quat_mul(xr_ht_quat_conj(st->q_recenter_ref), rel_stage);
    if (!xr_ht_quat_normalize(&q_centered)) q_centered = quat_identity();

    if (!st->has_first_sample) {
        st->q_filtered = q_centered;
        st->has_first_sample = true;
    } else {
        st->q_filtered = quat_nlerp(st->q_filtered, q_centered, st->cfg.lpf_alpha);
    }

    xr_ht_quat_to_ypr(st->q_filtered, &st->euler);
    st->samples_accepted++;
    if (out_euler) *out_euler = st->euler;
    return 0;
}

int xr_ht_feed_quaternion(struct xr_ht_state *st,
                          struct xr_ht_quat q_head,
                          float wx, float wy, float wz,
                          uint64_t now_ms,
                          struct xr_ht_euler *out_euler)
{
    if (!st || !st->initialized) return -EINVAL;
    pthread_mutex_lock(&st->lock);
    int rc = ht_ingest_quat_locked(st, q_head, wx, wy, wz, now_ms, out_euler);
    pthread_mutex_unlock(&st->lock);
    return rc;
}

int xr_ht_feed_android_hid_report(struct xr_ht_state *st,
                                  const uint8_t report[XR_HT_HID_REPORT_LEN],
                                  size_t len,
                                  uint64_t now_ms,
                                  struct xr_ht_euler *out_euler)
{
    if (!st || !st->initialized || !report || len != XR_HT_HID_REPORT_LEN) {
        if (st && st->initialized) {
            pthread_mutex_lock(&st->lock);
            st->samples_rejected++;
            pthread_mutex_unlock(&st->lock);
        }
        return -EINVAL;
    }

    /* Standard Android Head Tracker 13-byte HID Sensor Report (OS4 libspatial.so @ 0xc080..0xc0c5):
     *   [0..5]  : 3 x int16 LE rotation vector mapped [-32767..+32767] -> [-pi, +pi] rad
     *   [6..11] : 3 x int16 LE angular velocity mapped [-32767..+32767] -> [-32, +32] rad/s
     *   [12]    : uint8 discontinuity counter */
    const float rot_scale = (float)(M_PI / 32767.0);
    const float vel_scale = 32.0f / 32767.0f;

    float rx = (float)read_le_i16(report + 0u) * rot_scale;
    float ry = (float)read_le_i16(report + 2u) * rot_scale;
    float rz = (float)read_le_i16(report + 4u) * rot_scale;
    float wx = (float)read_le_i16(report + 6u) * vel_scale;
    float wy = (float)read_le_i16(report + 8u) * vel_scale;
    float wz = (float)read_le_i16(report + 10u) * vel_scale;
    uint8_t discont = report[12];

    struct xr_ht_quat q = xr_ht_rotvec_to_quat(rx, ry, rz);

    pthread_mutex_lock(&st->lock);
    if (st->has_first_sample && discont != st->last_discont) {
        /* Discontinuity signaled by headset IMU -> reset filter smoothly to new frame */
        st->has_first_sample = false;
    }
    st->last_discont = discont;
    int rc = ht_ingest_quat_locked(st, q, wx, wy, wz, now_ms, out_euler);
    pthread_mutex_unlock(&st->lock);
    return rc;
}

int xr_ht_feed_xiaomi_buds_frame(struct xr_ht_state *st,
                                 const uint8_t *frame,
                                 size_t len,
                                 uint64_t now_ms,
                                 struct xr_ht_euler *out_euler)
{
    if (!st || !st->initialized || !frame || len < XR_HT_XIAOMI_FRAME_LEN) {
        if (st && st->initialized) {
            pthread_mutex_lock(&st->lock);
            st->samples_rejected++;
            pthread_mutex_unlock(&st->lock);
        }
        return -EINVAL;
    }
    uint16_t magic = (uint16_t)frame[0] | ((uint16_t)frame[1] << 8);
    if (magic != XR_HT_XIAOMI_FRAME_MAGIC || frame[2] != 0x01u) {
        pthread_mutex_lock(&st->lock);
        st->samples_rejected++;
        pthread_mutex_unlock(&st->lock);
        return -EBADMSG;
    }

    /* Xiaomi Buds normalized SPP/GATT payload:
     *   [0..1]   : magic 0x584D ("XM")
     *   [2]      : type 0x01 = NOTIFY_TYPE_GYRO_DATA quaternion + gyro
     *   [3]      : flags (bit0 = discont)
     *   [4..11]  : 4 x int16 LE quaternion (w,x,y,z) in Q14 (16384 = 1.0)
     *   [12..17] : 3 x int16 LE angular velocity (wx,wy,wz) in Q10 rad/s
     *   [18..19] : uint16 LE checksum (sum of bytes 0..17) */
    uint16_t csum = 0u;
    for (size_t i = 0u; i < 18u; i++) csum = (uint16_t)(csum + frame[i]);
    uint16_t wire_csum = (uint16_t)frame[18] | ((uint16_t)frame[19] << 8);
    if (csum != wire_csum) {
        pthread_mutex_lock(&st->lock);
        st->samples_rejected++;
        pthread_mutex_unlock(&st->lock);
        return -EBADMSG;
    }

    struct xr_ht_quat q;
    q.w = (float)read_le_i16(frame + 4u) / 16384.0f;
    q.x = (float)read_le_i16(frame + 6u) / 16384.0f;
    q.y = (float)read_le_i16(frame + 8u) / 16384.0f;
    q.z = (float)read_le_i16(frame + 10u) / 16384.0f;
    float wx = (float)read_le_i16(frame + 12u) / 1024.0f;
    float wy = (float)read_le_i16(frame + 14u) / 1024.0f;
    float wz = (float)read_le_i16(frame + 16u) / 1024.0f;

    pthread_mutex_lock(&st->lock);
    if ((frame[3] & 1u) != 0u) st->has_first_sample = false;
    int rc = ht_ingest_quat_locked(st, q, wx, wy, wz, now_ms, out_euler);
    pthread_mutex_unlock(&st->lock);
    return rc;
}

int xr_ht_get_ohos_headposture(struct xr_ht_state *st,
                               uint64_t timestamp_ns,
                               struct xr_ohos_headposture_evt *out_evt)
{
    if (!st || !st->initialized || !out_evt) return -EINVAL;
    memset(out_evt, 0, sizeof(*out_evt));
    pthread_mutex_lock(&st->lock);
    if (!st->connected || !st->active) {
        pthread_mutex_unlock(&st->lock);
        return -ENODEV; /* Fail-Closed: zero stale head posture emitted when headset absent */
    }
    if (st->pose_stale) {
        pthread_mutex_unlock(&st->lock);
        return -ETIMEDOUT; /* Fail-Closed: pose expired due to IMU stall */
    }
    out_evt->sensor_type_id = OHOS_SENSOR_TYPE_ID_HEADPOSTURE;
    out_evt->order          = 0u;
    out_evt->w              = st->q_filtered.w;
    out_evt->x              = st->q_filtered.x;
    out_evt->y              = st->q_filtered.y;
    out_evt->z              = st->q_filtered.z;
    out_evt->timestamp_ns   = timestamp_ns;
    pthread_mutex_unlock(&st->lock);
    return 0;
}

int xr_ht_check_pose_timeout(struct xr_ht_state *st, uint64_t now_ms, bool *out_expired_now)
{
    if (out_expired_now) *out_expired_now = false;
    if (!st || !st->initialized) return -EINVAL;
    pthread_mutex_lock(&st->lock);
    uint64_t limit = st->cfg.pose_stale_timeout_ms ? st->cfg.pose_stale_timeout_ms : XR_HT_POSE_STALE_DEFAULT_MS;
    if (st->connected && st->active && st->has_first_sample && !st->pose_stale &&
        now_ms > st->last_sample_ms && (now_ms - st->last_sample_ms) >= limit) {
        st->pose_stale      = true;
        st->q_filtered      = quat_identity();
        st->euler.yaw_rad   = 0.0f;
        st->euler.pitch_rad = 0.0f;
        st->euler.roll_rad  = 0.0f;
        st->has_first_sample = false;
        st->still_since_ms  = 0ull;
        st->stale_expirations++;
        if (out_expired_now) *out_expired_now = true;
    }
    pthread_mutex_unlock(&st->lock);
    return 0;
}

int xr_ht_on_bt_device_event(struct xr_ht_state *st,
                             uint32_t event_type,
                             uint32_t source_kind,
                             uint32_t bt_codec_type,
                             const char *bt_addr)
{
    if (!st || !st->initialized) return -EINVAL;
    int rc = 0;
    switch (event_type) {
    case XR_HT_BT_EVT_CONNECTED:
    case XR_HT_BT_EVT_A2DP_ACTIVE: {
        uint32_t sk = (source_kind != XR_HT_SRC_NONE) ? source_kind : XR_HT_SRC_ANDROID_HID_GATT;
        rc = xr_ht_on_headset_connect(st, sk, bt_codec_type);
        if (rc == 0) {
            pthread_mutex_lock(&st->lock);
            st->bt_device_events++;
            if (bt_addr && bt_addr[0] != '\0') {
                snprintf(st->active_bt_addr, sizeof(st->active_bt_addr), "%s", bt_addr);
            }
            pthread_mutex_unlock(&st->lock);
        }
        break;
    }
    case XR_HT_BT_EVT_DISCONNECTED:
    case XR_HT_BT_EVT_A2DP_SUSPENDED:
        rc = xr_ht_on_headset_disconnect(st);
        if (rc == 0) {
            pthread_mutex_lock(&st->lock);
            st->bt_device_events++;
            pthread_mutex_unlock(&st->lock);
        }
        break;
    default:
        return -EINVAL;
    }
    return rc;
}

bool xr_ht_is_active(struct xr_ht_state *st)
{
    if (!st || !st->initialized) return false;
    pthread_mutex_lock(&st->lock);
    bool a = st->connected && st->active && !st->pose_stale;
    pthread_mutex_unlock(&st->lock);
    return a;
}
