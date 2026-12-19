/* SPDX-License-Identifier: Apache-2.0
 * xr_head_tracker.h - Universal Bluetooth Headset Dynamic Head-Tracking Fusion & Sensor Bridge.
 *
 * Verified OS4.0.5.0 & OHOS .130 SP10 anchors (R4P10-R4 B04/B05):
 *   - Android HeadTracker GATT Service:  109b862f-50e3-45cc-8ea1-ac62de4846d1
 *   - Android HeadTracker Version Char:  b4eb9919-a910-46a2-a9dd-fec2525196fd
 *   - Android HeadTracker Control Char:  8584cbb5-2d58-45a3-ab9d-583e0958b067
 *   - Android HeadTracker Report Char:   e66dd173-b2ae-4f5a-ae16-0162af8038ae
 *   - HID Sensor Descriptor: Usage Page 0x20 (Sensors), Usage 0xE1, 13-byte report:
 *       0x0544: 3x int16 rotation vector (rx, ry, rz) in [-pi, +pi] rad
 *       0x0545: 3x int16 angular velocity (wx, wy, wz) in [-32, +32] rad/s
 *       0x0546: uint8 discontinuity counter
 *   - Xiaomi Buds SPP / BLE Vendor GATT: 00001101-... / 0xFD2D / 0xFE2C
 *   - OHOS .130 Head Posture Sensor ID:  SENSOR_TYPE_ID_HEADPOSTURE = 268 (0x10c)
 */
#ifndef XR_HEAD_TRACKER_H
#define XR_HEAD_TRACKER_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XR_HT_GATT_SVC_UUID      "109b862f-50e3-45cc-8ea1-ac62de4846d1"
#define XR_HT_GATT_VER_UUID      "b4eb9919-a910-46a2-a9dd-fec2525196fd"
#define XR_HT_GATT_CTL_UUID      "8584cbb5-2d58-45a3-ab9d-583e0958b067"
#define XR_HT_GATT_RPT_UUID      "e66dd173-b2ae-4f5a-ae16-0162af8038ae"
#define XR_HT_XIAOMI_SPP_UUID    "00001101-0000-1000-8000-008584d01810"
#define XR_HT_XIAOMI_BLE_FD2D    0xFD2Du
#define XR_HT_XIAOMI_BLE_FE2C    0xFE2Cu
#define XR_HT_AIRPODS_L2CAP_PSM  0x1001u

#define XR_HT_HID_REPORT_LEN     13u
#define XR_HT_XIAOMI_FRAME_MAGIC 0x584Du /* "XM" */
#define XR_HT_XIAOMI_FRAME_LEN   20u

/* OHOS .130 libsensor_service.z.so verified constant */
#define OHOS_SENSOR_TYPE_ID_HEADPOSTURE 268u /* 0x10c */

#define XR_HT_SOCK_DEFAULT       "/dev/unix/socket/dijun/headtracker.v1"
#define DIJUN_HT_SOCK_DEFAULT    XR_HT_SOCK_DEFAULT
#define XR_HT_POSE_STALE_DEFAULT_MS 1500ull

enum xr_ht_source_kind {
    XR_HT_SRC_NONE             = 0,
    XR_HT_SRC_ANDROID_HID_GATT = 1,
    XR_HT_SRC_XIAOMI_BUDS      = 2,
    XR_HT_SRC_DIRECT_QUAT      = 3,
};

struct xr_ht_quat {
    float w;
    float x;
    float y;
    float z;
};

struct xr_ht_euler {
    float yaw_rad;
    float pitch_rad;
    float roll_rad;
};

/* OHOS SENSOR_TYPE_ID_HEADPOSTURE (268) sensor event payload */
struct xr_ohos_headposture_evt {
    uint32_t sensor_type_id; /* 268 (0x10c) */
    uint32_t order;          /* 0 = standard WXYZ order */
    float    w;
    float    x;
    float    y;
    float    z;
    uint64_t timestamp_ns;
} __attribute__((packed));

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct xr_ohos_headposture_evt) == 32u, "headposture evt must be 32B");
#endif

struct xr_ht_config {
    float    lpf_alpha;             /* (0.0, 1.0], default 0.35f */
    float    stillness_gyro_rad_s;  /* below this angular speed -> stillness, default 0.05f */
    uint64_t stillness_dwell_ms;    /* continuous stillness before drift recenter, default 3000ms */
    float    stillness_recenter_rate; /* drift convergence per update [0.0..0.5], default 0.08f */
    uint64_t pose_stale_timeout_ms; /* stale pose timeout -> neutral fallback, default 1500ms */
};

struct xr_ht_state {
    pthread_mutex_t    lock;
    bool               initialized;
    bool               connected;
    bool               active;
    bool               pose_stale;
    uint32_t           source_kind;
    uint32_t           bt_codec_type;
    struct xr_ht_config cfg;
    struct xr_ht_quat  q_raw_head;     /* latest raw headset quaternion */
    struct xr_ht_quat  q_stage_ref;    /* phone screen orientation reference */
    struct xr_ht_quat  q_recenter_ref; /* user/auto recenter reference */
    struct xr_ht_quat  q_filtered;     /* low-pass filtered head-to-stage quaternion */
    struct xr_ht_euler euler;          /* filtered head-to-stage YPR (rad) */
    float              last_gyro_norm;
    uint8_t            last_discont;
    bool               has_first_sample;
    uint64_t           still_since_ms;
    uint64_t           last_sample_ms;
    uint64_t           samples_accepted;
    uint64_t           samples_rejected;
    uint64_t           stale_expirations;
    uint32_t           recenter_count;
    uint32_t           disconnect_count;
    uint32_t           bt_device_events;
    char               active_bt_addr[32];
};

/* HID device & descriptor detectors matching OS4 sensors.dynamic_sensor_hal.so @ 0x2fb7c */
bool xr_ht_is_android_hid_name(const char *name);
bool xr_ht_validate_hid_descriptor(const uint8_t *desc, size_t len);

/* Quaternion math helpers */
bool xr_ht_quat_normalize(struct xr_ht_quat *q);
struct xr_ht_quat xr_ht_quat_conj(struct xr_ht_quat q);
struct xr_ht_quat xr_ht_quat_mul(struct xr_ht_quat a, struct xr_ht_quat b);
struct xr_ht_quat xr_ht_rotvec_to_quat(float rx, float ry, float rz);
void xr_ht_quat_to_ypr(struct xr_ht_quat q, struct xr_ht_euler *out);

/* State machine lifecycle & inputs */
int  xr_ht_init(struct xr_ht_state *st, const struct xr_ht_config *cfg);
void xr_ht_deinit(struct xr_ht_state *st);
int  xr_ht_on_headset_connect(struct xr_ht_state *st, uint32_t source_kind, uint32_t bt_codec_type);
int  xr_ht_on_headset_disconnect(struct xr_ht_state *st);
int  xr_ht_set_stage_orientation(struct xr_ht_state *st, struct xr_ht_quat q_stage);
int  xr_ht_recenter(struct xr_ht_state *st);

int  xr_ht_feed_quaternion(struct xr_ht_state *st,
                           struct xr_ht_quat q_head,
                           float wx, float wy, float wz,
                           uint64_t now_ms,
                           struct xr_ht_euler *out_euler);
int  xr_ht_feed_android_hid_report(struct xr_ht_state *st,
                                   const uint8_t report[XR_HT_HID_REPORT_LEN],
                                   size_t len,
                                   uint64_t now_ms,
                                   struct xr_ht_euler *out_euler);
int  xr_ht_feed_xiaomi_buds_frame(struct xr_ht_state *st,
                                  const uint8_t *frame,
                                  size_t len,
                                  uint64_t now_ms,
                                  struct xr_ht_euler *out_euler);

/* Fail-Closed OHOS SENSOR_TYPE_ID_HEADPOSTURE = 268 exporter (-ENODEV when disconnected, -ETIMEDOUT when stale) */
int  xr_ht_get_ohos_headposture(struct xr_ht_state *st,
                                uint64_t timestamp_ns,
                                struct xr_ohos_headposture_evt *out_evt);
bool xr_ht_is_active(struct xr_ht_state *st);
int  xr_ht_check_pose_timeout(struct xr_ht_state *st, uint64_t now_ms, bool *out_expired_now);

enum xr_ht_bt_dev_event {
    XR_HT_BT_EVT_DISCONNECTED   = 0u,
    XR_HT_BT_EVT_CONNECTED      = 1u,
    XR_HT_BT_EVT_A2DP_ACTIVE    = 2u,
    XR_HT_BT_EVT_A2DP_SUSPENDED = 3u,
};

int  xr_ht_on_bt_device_event(struct xr_ht_state *st,
                              uint32_t event_type,
                              uint32_t source_kind,
                              uint32_t bt_codec_type,
                              const char *bt_addr);

/* Head-tracking daemon IPC constants & in-process harness hooks */
#define DIJUN_HT_IPC_MAGIC   0x4854524Bu /* "HTRK" */
#define DIJUN_HT_IPC_VER     1u

enum dijun_ht_ipc_op {
    DIJUN_HT_OP_CONNECT           = 1u,
    DIJUN_HT_OP_DISCONNECT        = 2u,
    DIJUN_HT_OP_FEED_HID          = 3u,
    DIJUN_HT_OP_FEED_XIAOMI       = 4u,
    DIJUN_HT_OP_FEED_QUAT         = 5u,
    DIJUN_HT_OP_RECENTER          = 6u,
    DIJUN_HT_OP_GET_POSTURE       = 7u,
    DIJUN_HT_OP_STOP              = 8u,
    DIJUN_HT_OP_BT_DEV_EVENT      = 9u,
    DIJUN_HT_OP_SUBSCRIBE_SENSOR  = 10u,
    DIJUN_HT_OP_GET_STATS         = 11u,
    DIJUN_HT_OP_SENSOR_EVENT_PUSH = 12u,
};

struct dijun_ht_ipc_hdr {
    uint32_t magic;
    uint16_t version;
    uint16_t opcode;
    uint32_t req_id;
    uint32_t payload_len;
    int32_t  status;
    uint32_t reserved;
} __attribute__((packed));

struct dijun_ht_connect_req {
    uint32_t source_kind;
    uint32_t bt_codec_type;
    uint32_t sample_rate_hz;
    uint32_t input_channels;
} __attribute__((packed));

struct dijun_ht_quat_req {
    float    w, x, y, z;
    float    wx, wy, wz;
    uint64_t now_ms;
} __attribute__((packed));

struct dijun_ht_bt_dev_event_req {
    uint32_t event_type;
    uint32_t source_kind;
    uint32_t bt_codec_type;
    uint32_t sample_rate_hz;
    uint32_t input_channels;
    char     bt_addr[32];
} __attribute__((packed));

struct dijun_ht_stats_resp {
    uint32_t connected;
    uint32_t active;
    uint32_t pose_stale;
    uint32_t active_clients;
    uint32_t sensor_subscribers;
    uint32_t bt_device_events;
    uint64_t samples_accepted;
    uint64_t stale_expirations;
    uint64_t sensor_events_pushed;
    uint32_t recenter_count;
    uint32_t disconnect_count;
} __attribute__((packed));

struct dijun_ht_daemon_ctx;
struct dijun_ht_daemon_ctx *dijun_ht_daemon_alloc(void);
void dijun_ht_daemon_free(struct dijun_ht_daemon_ctx *d);
int  dijun_ht_daemon_init(struct dijun_ht_daemon_ctx *d,
                          const char *sock_path,
                          const char *spat_sock_path,
                          const struct xr_ht_config *cfg);
int  dijun_ht_daemon_step(struct dijun_ht_daemon_ctx *d, int timeout_ms);
void dijun_ht_daemon_request_stop(struct dijun_ht_daemon_ctx *d);
void dijun_ht_daemon_deinit(struct dijun_ht_daemon_ctx *d);

#ifdef __cplusplus
}
#endif

#endif /* XR_HEAD_TRACKER_H */
