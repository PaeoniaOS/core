/* SPDX-License-Identifier: Apache-2.0
 * w45_anco_gms.h - Unified Android 17 (OS4.0.5.0) + GMS/Play
 * Seamless Native Fusion Superset Header.
 *
 * Unifies without conflict:
 *   - Daily-Driver Viewport / 240Hz Touch / 128-way Epoll Proxy / Audio
 *   - & 51-sym libselinux.so, AVB2, Stealth, sec_mux
 *   - Topic 11/12 CONFIG_FUSE_PASSTHROUGH=y & BACKED_BY_FILE EROFS
 *   - Seamless Native Fusion:
 *       1) 56B BufferHandle ('DJMD' modifier) + 4-slot DMA-BUF + acquire_fence zero-copy
 *          & Host 8.26ms (8,264,463ns) Hardware VSync Shared-Memory Phase Lock;
 *       2) Structured NOTIFY_V2 Banner + <5ms Thaw PendingIntent Jump + Read-Sync Cancel
 *          & Bidirectional Zero-Copy Hardlink Share Sheet (/data/dijun-shared/.share_staging/);
 *       3) Full-Duplex Playback + On-Demand Mic SPSC Rings, <10ms Ring-0 Call Preemption
 *          (AUDIOFOCUS_LOSS_TRANSIENT), Bionic camera.dijun_anco (ICameraProvider V2)
 *          OH_Camera NV12 DMA-BUF Borrow & MiuiCamera DIJUN_CAM_ROUTE_ANCO_B (<120ms);
 *       4) Controlled MiTEE Widevine / ChinaDRM (/dev/tee0 + xring_cpa + RO persist/data/widevine);
 *       5) Real cgroup Freezer + dijun_rekernel_hmos (<2ms Binder/Netlink Wakeup) + W46 3 P0s.
 *
 * Strictly zero fchmod/abort/__assert_fail/system/popen/emutls; zero Debian/Box64/FEX/Wine work.
 */
#ifndef DIJUN_W45_ANCO_GMS_H
#define DIJUN_W45_ANCO_GMS_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define W45_ANCO_VERSION                 "4.9.0-postw48-anco-seamless"
#define W47_OS4050_VBMETA_SIZE           "15744"
#define W47_OS4050_VBMETA_DIGEST         "06c20d28cd118c22925a7dd5b9fca467558b70ef0a0c98b9e9178066febc4d06"
#define W45_PATH_MAX                     512

#define ANCO_OK                          0
#define ANCO_ERR_ARG                    -22
#define ANCO_ERR_IO                     -5
#define ANCO_ERR_NOMEM                  -12
#define ANCO_ERR_NAMETOOLONG            -36
#define ANCO_ERR_TRAVERSAL              -13
#define ANCO_ERR_REDLINE_PATH           -95
#define ANCO_ERR_TIMEOUT                -110
#define ANCO_ERR_NOENT                  -2
#define ANCO_ERR_BUSY                   -16
#define ANCO_ERR_PROTO                  -71
#define ANCO_ERR_AUTH                   -1

/* Android standard UIDs/GIDs for host-container DAC socket alignment */
#define W45_AID_ROOT                     0u
#define W45_AID_SYSTEM                   1000u
#define W45_AID_GRAPHICS                 1003u
#define W45_AID_AUDIO                    1005u
#define W45_AID_CAMERA                   1006u
#define W45_AID_MEDIA                    1013u
#define W45_AID_MEDIADRM                 1031u
#define W45_AID_MEDIA_RW                 1023u
#define W45_AID_AUDIOSERVER              1041u
#define W45_AID_CAMERASERVER             1047u

/* Strictly isolated /data paths (super = 0 B) */
#define W45_EXT_EROFS_PATH               "/data/dijun-ext/anco_os4_gms_rootfs.erofs"
#define W45_RO_MOUNT_DIR                 "/data/virt_service/anco_os4_ro"
#define W45_CONTAINER_ROOTFS             "/data/virt_service/anco_lxc_rootfs"
#define W45_CONTAINER_DATA_DIR           "/data/virt_service/anco_data"
#define W45_VIRT_BASE_DIR                "/data/virt_service"
#define W45_IPC_RUN_DIR                  "/data/virt_service/ipc_run"
#define W45_LOG_DIR                      "/data/virt_service/logs"
#define W45_INIT_KMSG_LOG                "/data/virt_service/logs/init_kmsg.log"
#define W45_INIT_DIAG_LOG                "/data/virt_service/logs/init_boot_diag.log"
#define W45_NS_PID_FILE                  "/data/virt_service/anco_ns_init.pid"
#define W45_NS_STATE_JSON                "/data/virt_service/anco_ns_state.json"
#define W45_SHARED_HOST_DIR              "/data/dijun-shared"
#define W48_SHARE_STAGING_HOST_DIR       "/data/dijun-shared/.share_staging"
#define W48_SHARED_DCIM_CAMERA_HOST_DIR  "/data/dijun-shared/DCIM/Camera"
#define W46_THAW_LEASE_FILE              "/data/virt_service/anco_thaw_until_ms.state"
#define W46_NET_VALIDATED_STATE          "/data/virt_service/ipc_run/net_validated.state"
#define W48_VSYNC_SHM_HOST_PATH          "/data/virt_service/ipc_run/vsync_phase.shm"
#define W48_VSYNC_SHM_CONT_PATH          "/data/virt_service/vsync_phase.shm"
#define W48_NOTIF_ICONS_HOST_DIR         "/data/virt_service/ipc_run/notif_icons"
#define W48_NOTIF_ICONS_CONT_DIR         "/data/virt_service/notif_icons"
#define W48_RIL_CALL_STATE_PATH          "/data/vendor/dijun/ril_call_active.state"
#define W48_HOST_WIDEVINE_PERSIST_RO     "/mnt/vendor/persist/data/widevine"
#define W48_HOST_MALI_HYBRIS_DIR         "/vendor/lib64/mali_hybris"
#define W48_REKERNEL_DEV_PATH            "/dev/dijun_rekernel_hmos"
#define W48_SIDECAR_CAM_V1_SOCK          "/dev/unix/socket/dijun/cam.v1"

/* W47 Physically isolated security multiplexer socket directory (0750 root:1000) */
#define W47_SEC_MUX_HOST_DIR             "/data/virt_service/sec_mux_only"
#define W47_SEC_MUX_HOST_SOCK            "/data/virt_service/sec_mux_only/anco_sec_mux.sock"
#define W47_SEC_MUX_CONT_DIR             "/data/virt_sec_mux"
#define W47_SEC_MUX_CONT_SOCK            "/data/virt_sec_mux/anco_sec_mux.sock"

/* W47 Sidecar real shared mount (/data/dijun-sidecar/data_vendor <-> Sidecar /data/vendor) */
#define W47_SIDECAR_DATA_VENDOR_HOST_DIR "/data/dijun-sidecar/data_vendor"
#define W47_SIDECAR_CTL_HOST_DIR         "/data/dijun-sidecar/data_vendor/anco_sec_mux_ctl"
#define W47_SIDECAR_NS_PID_HOST_FILE     "/data/dijun-sidecar/data_vendor/anco_sec_mux_ctl/anco_ns_init.pid"
#define W47_SIDECAR_NS_PID_INNER_FILE    "/data/vendor/anco_sec_mux_ctl/anco_ns_init.pid"
#define W47_SEC_MUX_SIDECAR_HOST_DIR     "/data/dijun-sidecar/data_vendor/anco_sec_mux"
#define W47_SEC_MUX_SIDECAR_INNER_SOCK   "/data/vendor/anco_sec_mux/anco_sec_mux.sock"

/* Real kernel freezer paths */
#define W45_CGROUP2_MNT_DIR              "/sys/fs/cgroup/unified"
#define W45_CGROUP2_LEGACY_MNT_DIR       "/sys/fs/cgroup2"
#define W45_CGROUP2_DIR                  "/sys/fs/cgroup/unified/anco_hmos"
#define W45_CGROUPV1_FREEZER_MNT         "/sys/fs/cgroup/freezer"
#define W45_CGROUPV1_DIR                 "/sys/fs/cgroup/freezer/anco_hmos"
#define W45_CGROUP_DIR                   W45_CGROUP2_DIR

/* Host-side unified UDS paths under /data/virt_service/ipc_run */
#define W45_VIEWPORT_SOCK_PATH           "/data/virt_service/ipc_run/viewport.sock"
#define W46_VIEWPORT_CONSUMER_SOCK_PATH  "/data/virt_service/ipc_run/viewport_consumer.sock"
#define W45_TOUCH_SOCK_PATH              "/data/virt_service/ipc_run/viewport_touch.sock"
#define W45_IME_SOCK_PATH                "/data/virt_service/ipc_run/ime.sock"
#define W45_AUDIO_SOCK_PATH              "/data/virt_service/ipc_run/pcm.sock"
#define W48_CAMERA_BORROW_SOCK_PATH      "/data/virt_service/ipc_run/camera_borrow.sock"
#define W45_AUDIO_SOCK_COMPAT_REL        "anco_audio/pcm.sock"
#define W45_AUDIO_ACTIVE_STATE           "/data/virt_service/anco_audio_active.state"
#define W45_STORE_HELPER_SOCK            "/data/virt_service/store_helper.sock"

/* Container-visible UDS paths (via ipc_run -> /data/virt_service bind mount) */
#define W45_CONT_IPC_DIR                 "/data/virt_service"
#define W45_CONT_VIEWPORT_SOCK_PATH      "/data/virt_service/viewport.sock"
#define W45_CONT_TOUCH_SOCK_PATH         "/data/virt_service/viewport_touch.sock"
#define W45_CONT_IME_SOCK_PATH           "/data/virt_service/ime.sock"
#define W45_CONT_AUDIO_SOCK_PATH         "/data/virt_service/pcm.sock"
#define W48_CONT_CAMERA_BORROW_SOCK_PATH "/data/virt_service/camera_borrow.sock"

/* Container network & WAN/ADBD constants */
#define W45_VETH_HOST_NAME               "veth_anco_host"
#define W45_VETH_CONT_TEMP_NAME          "veth_anco_cont"
#define W45_VETH_CONT_NAME               "eth0"
#define W45_VETH_HOST_IP                 "172.31.240.1"
#define W45_VETH_CONT_IP                 "172.31.240.2"
#define W45_VETH_NETMASK                 "255.255.255.252"
#define W45_VETH_SUBNET_CIDR             "172.31.240.0/30"
#define W45_DNS_PRIMARY                  "223.5.5.5"
#define W45_DNS_SECONDARY                "8.8.8.8"
#define W45_DNS_RELAY_PORT               5353u
#define W45_HTTP_PROXY_PORT              10808u
#define W46_MTALK_FCM_PORT               5228u
#define W46_MTALK_THAW_HOLD_MS           15000ull
#define W48_NOTIF_CLICK_THAW_HOLD_MS     5000ull
#define W48_REKERNEL_THAW_HOLD_MS        5000ull
#define W46_PROXY_MAX_STREAMS            128u
#define W46_DNS_MAX_INFLIGHT             128u
#define W45_ADBD_HOST_LISTEN_IP          "127.0.0.1"
#define W45_ADBD_HOST_LISTEN_PORT        5558u
#define W45_ADBD_CONT_UPSTREAM_IP        "172.31.240.2"
#define W45_ADBD_CONT_UPSTREAM_PORT      5557u

/* W47 HarmonyOS policy routing bypass priority (above netsysnative 13000/16000) */
#define W47_IP_RULE_PREF_TO              "10000"
#define W47_IP_RULE_PREF_FROM            "10001"

/* Display constants: Xiaomi 15S Pro 1440x3200 @ 120Hz (panel real VBlank = 8.26ms) */
#define W45_DISP_WIDTH                   1440u
#define W45_DISP_HEIGHT                  3200u
#define W45_DISP_STRIDE_BYTES            5760u /* 1440 * 4 = 5760, 5760 % 64 == 0 */
#define W45_DISP_REFRESH_HZ              120u
#define W48_HOST_HW_VSYNC_PERIOD_NS      8264463ull /* 8.26 ms real panel scanout period */
#define W45_DISP_VSYNC_PERIOD_NS         W48_HOST_HW_VSYNC_PERIOD_NS
#define W45_DISP_DPI_X1000               522000u

/* ---------------- Exact 56-Byte OHOS BufferHandle & 'DJMD' Modifier ---------------- */
#define ANCO_BH_RESERVE_MOD_MAGIC_DJMD   0x444A4D44u /* 'DJMD' */
#define ANCO_DRM_MOD_LINEAR              0ULL
#define ANCO_DRM_MOD_AFBC_BASE           (0x08ULL << 56)
#define ANCO_AFBC_BLOCK_16x16            (1ULL << 0)
#define ANCO_AFBC_YTR                    (1ULL << 4)
#define ANCO_AFBC_SPLIT                  (1ULL << 5)
#define ANCO_AFBC_SPARSE                 (1ULL << 6)
#define ANCO_AFBC_CBR                    (1ULL << 7)
#define ANCO_AFBC_SC                     (1ULL << 9)

typedef struct {
    int32_t  fd;
    int32_t  width;
    int32_t  stride;
    int32_t  height;
    int32_t  size;
    int32_t  format;
    uint64_t usage;
    void    *virAddr;
    uint64_t phyAddr;
    uint32_t reserveFds;
    uint32_t reserveInts;
    int32_t  reserve[];
} anco_ohos_buffer_handle_56b_t;

typedef char anco_assert_bh_56b[(sizeof(anco_ohos_buffer_handle_56b_t) == 56) ? 1 : -1];
typedef char anco_assert_bh_vir[(offsetof(anco_ohos_buffer_handle_56b_t, virAddr) == 0x20) ? 1 : -1];
typedef char anco_assert_bh_phy[(offsetof(anco_ohos_buffer_handle_56b_t, phyAddr) == 0x28) ? 1 : -1];
typedef char anco_assert_bh_rfds[(offsetof(anco_ohos_buffer_handle_56b_t, reserveFds) == 0x30) ? 1 : -1];
typedef char anco_assert_bh_rints[(offsetof(anco_ohos_buffer_handle_56b_t, reserveInts) == 0x34) ? 1 : -1];

typedef union {
    anco_ohos_buffer_handle_56b_t hdr;
    struct {
        uint8_t pad_hdr[56];
        int32_t reserve_storage[8];
    };
} anco_ohos_bh_with_djmd_t;

/* ---------------- Lock-Free 8.26ms Host Hardware VSync Phase SHM ---------------- */
#define ANCO_VSYNC_SHM_MAGIC             0x41565359u /* 'AVSY' */

typedef struct {
    uint32_t         magic;
    uint32_t         version;
    _Atomic uint64_t seq;              /* Odd while writing, even when consistent */
    _Atomic uint64_t hw_vsync_ts_ns;   /* CLOCK_MONOTONIC ns from OHOS RenderService/DPU */
    _Atomic uint64_t period_ns;        /* Default 8,264,463 ns (8.26 ms) */
    _Atomic uint64_t host_publish_cnt;
    uint64_t         reserved[2];
} __attribute__((aligned(64))) anco_vsync_shm_t;

typedef char anco_assert_vsync_shm_64b[(sizeof(anco_vsync_shm_t) == 64) ? 1 : -1];

void anco_vsync_shm_init(anco_vsync_shm_t *shm, uint64_t period_ns);
void anco_vsync_shm_publish(anco_vsync_shm_t *shm, uint64_t hw_ts_ns, uint64_t period_ns);
bool anco_vsync_shm_read_phase(const anco_vsync_shm_t *shm, uint64_t now_ns,
                               uint64_t *out_next_vsync_ns, uint64_t *out_period_ns);
bool anco_bh_pack_djmd_56b(anco_ohos_bh_with_djmd_t *out_bh, int dmabuf_fd,
                           uint32_t width, uint32_t height, uint32_t stride,
                           int32_t ohos_fmt, uint64_t ohos_usage, uint64_t drm_modifier);
uint64_t anco_bh_extract_djmd_modifier(const anco_ohos_buffer_handle_56b_t *bh, bool *out_valid_magic);
bool anco_is_os4_dpu_mod_allowed(uint64_t drm_modifier);

/* ---------------- Safe Common Helpers ---------------- */
uint64_t w45_mono_us(void);
uint64_t w45_mono_ms(void);
uint64_t w48_mono_ns(void);
void w45_str_copy(char *dst, size_t cap, const char *src);
void w45_json_escape(const char *src, char *dst, size_t cap);
int w45_join_root(char *out, size_t cap, const char *sysroot, const char *rel_path);
int w45_validate_safe_path(const char *path, const char *required_prefix,
                           char *err_buf, size_t err_cap);
bool w45_is_allowed_container_dev(const char *rel_dev);
bool w48_is_allowed_container_dev_ext(const char *rel_dev, bool allow_mitee_drm);
int w45_mkdir_p(const char *path, unsigned int mode);
int w45_write_file_atomic(const char *path, const void *data, size_t len, unsigned int mode);
int w45_write_existing_no_creat(const char *path, const void *data, size_t len);
int w45_read_text_bounded(const char *path, char *buf, size_t cap, size_t *out_len);
void w45_sha256_bytes(const uint8_t *data, size_t len, uint8_t out_digest[32]);
void w45_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]);
pid_t w45_waitpid_retry(pid_t pid, int *status, int options);
int w45_binderfs_setup(const char *binderfs_dir, const char *dev_dir,
                       bool dry_run, uint32_t *out_created);
int w45_bind_unix_dac(const char *sock_path, int sock_type, uid_t uid, gid_t gid,
                      unsigned int mode, int backlog);
int w47_bind_unix_dac_dirmode(const char *sock_path, int sock_type, uid_t uid, gid_t gid,
                              unsigned int dir_mode, unsigned int sock_mode, int backlog);
int w47_mkdtemp_safe(const char *prefix, char *out_dir, size_t cap);
void w47_remove_tree_bounded(const char *root_dir, int max_depth);

/* ---------------- Viewport 4-Slot DMA-BUF + Fence + 240Hz Touch -> uinput ---------------- */
#define ANCO_VP_MAGIC                    0x41565034u /* 'AVP4' */
#define ANCO_VP_TOUCH_MAGIC              0x41544348u /* 'ATCH' */
#define ANCO_IME_MAGIC                   0x41494d45u /* 'AIME' */
#define ANCO_VP_MAX_SLOTS                4u
#define ANCO_VP_FENCE_MAX_WAIT_MS        2000
#define ANCO_VP_STRIDE_ALIGN_BYTES       64u
#define ANCO_VP_FLAG_HAS_DMABUF_FD       (1u << 0)
#define ANCO_VP_FLAG_HAS_FENCE_FD        (1u << 1)
#define ANCO_VP_FLAG_DJMD_ZEROCOPY       (1u << 2)
#define ANCO_DRM_FORMAT_ABGR8888         0x34324241u
#define ANCO_DRM_FORMAT_XBGR8888         0x34324258u

typedef enum {
    ANCO_VP_MSG_HELLO            = 1,
    ANCO_VP_MSG_ALLOC_SLOT       = 2,
    ANCO_VP_MSG_QUEUE_FRAME      = 3,
    ANCO_VP_MSG_RELEASE_SLOT     = 4,
    ANCO_VP_MSG_QUERY_STATS      = 5,
    ANCO_VP_MSG_SUBSCRIBE_VIEWER = 6,
    ANCO_VP_MSG_FRAME_READY      = 7
} anco_vp_msg_type_t;

typedef struct {
    uint32_t magic;
    uint16_t msg_type;
    uint16_t slot_id;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t drm_format;
    uint64_t modifier;
    uint64_t frame_seq;
    uint64_t timestamp_ns;
    int32_t  crop[4];
    uint32_t transform;
    uint32_t flags;
} __attribute__((packed)) anco_vp_wire_msg_t;

typedef enum {
    ANCO_TOUCH_DOWN         = 0,
    ANCO_TOUCH_UP           = 1,
    ANCO_TOUCH_MOVE         = 2,
    ANCO_TOUCH_CANCEL       = 3,
    ANCO_TOUCH_POINTER_DOWN = 5,
    ANCO_TOUCH_POINTER_UP   = 6
} anco_touch_action_t;

typedef struct {
    uint32_t magic;
    uint8_t  action;
    uint8_t  pointer_id;
    uint8_t  pointer_count;
    uint8_t  reserved;
    uint32_t x_q16;
    uint32_t y_q16;
    uint32_t pressure_q16;
    uint32_t flags;
    uint64_t timestamp_ns;
} __attribute__((packed)) anco_vp_touch_frame_t;

typedef char w45_assert_touch_32b[(sizeof(anco_vp_touch_frame_t) == 32) ? 1 : -1];

typedef struct {
    bool     allocated;
    bool     in_use_by_host;
    int      cached_dmabuf_fd;
    int      last_acquire_fence_fd;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t drm_format;
    uint64_t modifier;
    uint64_t last_frame_seq;
    uint64_t last_timestamp_ns;
} anco_vp_slot_t;

#define ANCO_TOUCH_RING_CAP              64u
#define ANCO_MT_MAX_SLOTS                10u

typedef struct {
    pthread_mutex_t lock;
    anco_vp_slot_t slots[ANCO_VP_MAX_SLOTS];
    uint64_t frames_imported;
    uint64_t cache_hits_o1;
    uint64_t fence_waits;
    uint64_t fence_forwarded_zerocopy;
    uint64_t fence_timeout_drops;
    uint64_t stride_rejects;
    uint64_t modifier_rejects;
    uint64_t last_ipc_latency_us;
    uint64_t max_ipc_latency_us;
    anco_vp_touch_frame_t touch_ring[ANCO_TOUCH_RING_CAP];
    uint32_t touch_head;
    uint32_t touch_count;
    uint64_t touch_enqueued;
    uint64_t touch_popped;
    uint64_t touch_move_coalesced;
    uint64_t uinput_events_written;
    uint64_t uinput_syn_reports;
    bool     mt_slot_active[ANCO_MT_MAX_SLOTS];
    int32_t  next_tracking_id;
} anco_viewport_engine_t;

/* ---------------- Banner Notification & Zero-Copy Share Hub ---------------- */
#define ANCO_MAX_NOTIF_SLOTS             64u

typedef struct {
    bool     active;
    uint32_t slot_id;
    char     key_hash[48];
    char     pkg[128];
    char     title[128];
    char     text[256];
    char     icon_rel[128];
    uint64_t posted_mono_ms;
} anco_notif_entry_t;

typedef struct {
    char     sysroot[W45_PATH_MAX];
    char     installer_bin[W45_PATH_MAX];
    char     sqlite3_bin[W45_PATH_MAX];
    char     shared_dir[W45_PATH_MAX];
    char     share_staging_dir[W45_PATH_MAX];
    char     dcim_cam_dir[W45_PATH_MAX];
    char     cam_v1_sock[W45_PATH_MAX];
    int      inotify_fd;
    int      inotify_wd;
    int      inotify_dcim_wd;
    uint8_t  inotify_buf[2048] __attribute__((aligned(8)));
    size_t   inotify_len;
    size_t   inotify_off;
    uint64_t pkg_sync_added;
    uint64_t pkg_sync_removed;
    uint64_t clip_ohos_to_android;
    uint64_t clip_android_to_ohos;
    uint64_t media_scans_emitted;
    uint64_t app_launches_forwarded;
    uint64_t notif_posted_v2;
    uint64_t notif_canceled;
    uint64_t notif_clicks_dispatched;
    uint64_t last_click_thaw_us;
    uint64_t share_in_staged;
    uint64_t share_out_relayed;
    uint64_t share_hardlink_hits;
    uint64_t hald8_color_route_b_acquires;
    uint64_t hald8_color_route_b_releases;
    uint64_t last_route_b_switch_us;
    uint64_t active_route_b_session;
    bool     route_b_owned;
    anco_notif_entry_t notifs[ANCO_MAX_NOTIF_SLOTS];
    char     last_ohos_clip[512];
    char     last_android_clip[512];
    char     last_synced_pkg[192];
    char     last_scanned_media[256];
    char     last_share_staged[256];
} w46_daily_hub_t;

void anco_vp_engine_init(anco_viewport_engine_t *vp);
void anco_vp_engine_destroy(anco_viewport_engine_t *vp);
int anco_vp_wait_fence_bounded(int fence_fd, int timeout_ms);
int anco_vp_send_packet(int sock_fd, const anco_vp_wire_msg_t *msg, int fd0, int fd1);
int anco_vp_recv_packet(int sock_fd, anco_vp_wire_msg_t *out_msg, int *out_fd0, int *out_fd1);
int anco_vp_handle_message(anco_viewport_engine_t *vp, const anco_vp_wire_msg_t *msg,
                           int in_dmabuf_fd, int in_fence_fd, int fence_timeout_ms,
                           anco_vp_wire_msg_t *out_reply, int *out_release_fence_fd);
int anco_vp_borrow_slot_dmabuf_dup(anco_viewport_engine_t *vp, uint16_t slot_id,
                                   anco_vp_wire_msg_t *out_meta);
int anco_vp_borrow_slot_with_fence(anco_viewport_engine_t *vp, uint16_t slot_id,
                                   anco_vp_wire_msg_t *out_meta, int *out_fence_fd);
int anco_vp_push_touch_240hz(anco_viewport_engine_t *vp, const anco_vp_touch_frame_t *ev);
int anco_vp_pop_touch_240hz(anco_viewport_engine_t *vp, anco_vp_touch_frame_t *out_ev);
int anco_vp_open_uinput_touch(const char *uinput_path, uint32_t width, uint32_t height);
int anco_vp_emit_uinput_frame(anco_viewport_engine_t *vp, int uinput_fd,
                              const anco_vp_touch_frame_t *ev);
int anco_vp_drain_touch_to_uinput(anco_viewport_engine_t *vp, int uinput_fd, uint32_t *out_frames);
int anco_vp_format_stats_json(anco_viewport_engine_t *vp, char *out_json, size_t cap);

int w46_daily_hub_init(w46_daily_hub_t *hub, const char *sysroot, const char *installer_bin);
void w46_daily_hub_destroy(w46_daily_hub_t *hub);
int w46_daily_hub_handle_line(w46_daily_hub_t *hub, const char *line,
                              char *out_broadcast, size_t bcast_cap);
int w46_daily_hub_poll_inotify(w46_daily_hub_t *hub, char *out_cmd, size_t cmd_cap);
int w48_share_stage_file_zerocopy(w46_daily_hub_t *hub, const char *src_path,
                                  const char *preferred_name, char *out_staged_rel,
                                  size_t rel_cap, bool *out_hardlinked);
void w48_clip_escape_newlines(const char *raw, char *out_esc, size_t cap);
void w48_clip_unescape_newlines(const char *esc, char *out_raw, size_t cap);

/* ---------------- Camera Borrow (A-Share) & Hald8Color Route-B Arbiter ---------------- */
#define ANCO_CAM_BORROW_MAGIC            0x41434D42u /* 'ACMB' */
#define ANCO_CAM_FMT_NV12                0x3231564Eu /* 'NV12' */
#define ANCO_HALD8_COLOR_WHITESPACE_PKG        "com.android.camera"

typedef enum {
    ANCO_CAM_CMD_OPEN_BORROW     = 1,
    ANCO_CAM_CMD_NEXT_FRAME      = 2,
    ANCO_CAM_CMD_CLOSE_BORROW    = 3,
    ANCO_CAM_CMD_ROUTE_B_ACQUIRE = 4,
    ANCO_CAM_CMD_ROUTE_B_RELEASE = 5
} anco_cam_borrow_cmd_t;

typedef struct {
    uint32_t magic;
    uint16_t cmd;
    uint16_t camera_id;      /* 0=back, 1=front */
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t format;         /* ANCO_CAM_FMT_NV12 */
    uint32_t byte_size;
    uint64_t frame_number;
    uint64_t timestamp_ns;
    int32_t  status;
    char     caller_pkg[64]; /* Strict guard: only com.android.camera allowed for Route-B! */
} __attribute__((packed)) anco_cam_borrow_msg_t;

int w48_cam_send_borrow_pkt(int sock_fd, const anco_cam_borrow_msg_t *msg, int dmabuf_fd, int fence_fd);
int w48_cam_recv_borrow_pkt(int sock_fd, anco_cam_borrow_msg_t *out_msg, int *out_dmabuf_fd, int *out_fence_fd);
int w48_cam_arbiter_acquire_route_b(w46_daily_hub_t *hub, const char *caller_pkg, uint32_t sensor_id);
int w48_cam_arbiter_release_route_b(w46_daily_hub_t *hub, uint32_t reason);

/* ---------------- Full-Duplex 48kHz PCM + Mic Borrow + <10ms Call Preempt ---------------- */
#define W45_AUDIO_MAGIC                  0x41415544u /* 'AAUD' */
#define W45_AUDIO_SAMPLE_RATE            48000u
#define W45_AUDIO_CHANNELS               2u
#define W45_AUDIO_BYTES_PER_FRAME        4u          /* 2ch * S16_LE */
#define W45_AUDIO_PERIOD_FRAMES          240u        /* 5 ms @ 48 kHz */
#define W45_AUDIO_PERIOD_BYTES           (W45_AUDIO_PERIOD_FRAMES * W45_AUDIO_BYTES_PER_FRAME) /* 960 B */
#define W45_AUDIO_RING_PERIODS           16u
#define W45_AUDIO_RING_FRAMES            (W45_AUDIO_PERIOD_FRAMES * W45_AUDIO_RING_PERIODS)    /* 3840 frames */
#define W45_AUDIO_RING_DATA_BYTES        (W45_AUDIO_RING_FRAMES * W45_AUDIO_BYTES_PER_FRAME)   /* 15360 B */

typedef enum {
    W45_AUDIO_CMD_REGISTER_RING   = 1,
    W45_AUDIO_CMD_START           = 2,
    W45_AUDIO_CMD_STANDBY         = 3,
    W45_AUDIO_CMD_QUERY_STATS     = 4,
    W48_AUDIO_CMD_MIC_START       = 5, /* On-demand host OHAudio Capturer start */
    W48_AUDIO_CMD_MIC_STOP        = 6, /* Immediate host OHAudio Capturer release */
    W48_AUDIO_CMD_CALL_PREEMPT_ON = 7, /* <10ms Ring-0 cellular/VoLTE call preemption */
    W48_AUDIO_CMD_CALL_PREEMPT_OFF= 8  /* Call ended -> resume audio focus */
} w45_audio_cmd_t;

typedef struct {
    uint32_t magic;
    uint16_t cmd;
    uint16_t stream_usage; /* 1=MEDIA, 2=VOICE_COMM, 3=GAME, 4=MIC_CAPTURE */
    uint32_t sample_rate;
    uint32_t channels;
    uint32_t period_frames;
    uint32_t ring_frames;
    uint64_t total_frames;
} __attribute__((packed)) w45_audio_wire_msg_t;

/* Full-duplex SPSC shared memory: preserves playback prefix and appends mic capture + Ring-0 flags */
typedef struct {
    uint32_t         magic;
    uint32_t         sample_rate;
    uint32_t         channels;
    uint32_t         period_frames;
    uint32_t         ring_frames;
    uint32_t         active;
    _Atomic uint64_t write_frames;
    _Atomic uint64_t read_frames;
    _Atomic uint64_t underruns;
    _Atomic uint64_t overruns;
    uint8_t          pcm_data[W45_AUDIO_RING_DATA_BYTES];
    /* Full-Duplex Mic Capture SPSC Ring & Ring-0 Call Preemption */
    _Atomic uint32_t mic_capture_active;
    _Atomic uint32_t call_preempt_active; /* 1 during cellular/VoLTE call: mutes & pauses <10ms */
    _Atomic uint64_t call_preempt_seq;
    _Atomic uint64_t last_preempt_ts_ns;
    _Atomic uint64_t cap_write_frames;
    _Atomic uint64_t cap_read_frames;
    _Atomic uint64_t cap_underruns;
    _Atomic uint64_t cap_overruns;
    uint8_t          cap_pcm_data[W45_AUDIO_RING_DATA_BYTES];
} w45_audio_shm_ring_t;

int w45_audio_shm_init(w45_audio_shm_ring_t *ring);
size_t w45_audio_ring_write_frames(w45_audio_shm_ring_t *ring, const int16_t *pcm, size_t frames);
size_t w45_audio_ring_read_frames(w45_audio_shm_ring_t *ring, int16_t *out_pcm, size_t max_frames);
size_t w48_audio_cap_write_frames(w45_audio_shm_ring_t *ring, const int16_t *pcm, size_t frames);
size_t w48_audio_cap_read_frames(w45_audio_shm_ring_t *ring, int16_t *out_pcm, size_t max_frames);
void w48_audio_set_call_preempt(w45_audio_shm_ring_t *ring, bool preempt_on);
bool w48_audio_is_call_preempted(const w45_audio_shm_ring_t *ring);
int w45_audio_send_ctrl(int sock_fd, const w45_audio_wire_msg_t *msg, int mem_fd, int evt_fd);
int w45_audio_recv_ctrl(int sock_fd, w45_audio_wire_msg_t *out_msg, int *out_mem_fd, int *out_evt_fd);

/* ---------------- Real Kernel Cgroup2 / v1 Freezer, Re-Kernel & Namespace ---------------- */
typedef enum {
    W45_FREEZER_NONE     = 0,
    W45_FREEZER_CGROUP2  = 1,
    W45_FREEZER_CGROUPV1 = 2
} w45_freezer_kind_t;

typedef struct {
    char sysroot[W45_PATH_MAX];
    char erofs_img[W45_PATH_MAX];
    char ro_mnt[W45_PATH_MAX];
    char rootfs_dir[W45_PATH_MAX];
    char data_dir[W45_PATH_MAX];
    char ipc_run_dir[W45_PATH_MAX];
    char sec_mux_dir[W45_PATH_MAX];
    char log_dir[W45_PATH_MAX];
    char shared_dir[W45_PATH_MAX];
    char cgroup_dir[W45_PATH_MAX];
    char upstream_http_proxy[128];
    bool enable_mitee_drm;   /* Controlled /dev/tee0 + xring_cpa + RO /mnt/vendor/persist/data/widevine */
    bool dry_run;
    bool allow_test_sysroot;
} w45_ns_init_cfg_t;

typedef struct {
    bool               ok;
    w45_freezer_kind_t freezer_kind;
    char               active_cgroup_dir[W45_PATH_MAX];
    uint32_t           binder_nodes_created;
    uint32_t           dev_nodes_bound;
    bool               cgroup_joined;
    bool               shared_media_bound;
    bool               ipc_run_bound;
    bool               sec_mux_bound;
    bool               widevine_persist_ro_bound;
    bool               mitee_drm_wired;
    bool               erofs_backed_by_file;
    bool               fuse_passthrough_available;
    bool               fuse_passthrough_fallback;
    bool               rekernel_ready;
    bool               hwc_cn_cmdline_ok;
    bool               cold_boot_done_prop_ok;
    bool               ip_rule_configured;
    bool               kmsg_log_bound;
    bool               selinuxfs_excluded;
    bool               host_mounts_clean;
    bool               veth_configured;
    bool               nat_masquerade_ready;
    bool               netns_lo_eth0_up;
    bool               net_validated_seeded;
    bool               usb_ffs_blocked;
    bool               card0_blocked;
    bool               raw_snd_blocked;
    bool               rpmb_blocked;
    bool               dt_masked_ok;
    bool               proc_modules_masked_ok;
    bool               adbd_disabled_default;
    pid_t              container_pid;
} w45_ns_boot_report_t;

/* Re-Kernel (<2ms wakeup) binary event matching dijun_rekernel_hmos.h ABI (32B) */
typedef struct {
    int32_t  caller_pid;
    uint32_t caller_uid;
    int32_t  target_pid;
    uint32_t target_uid;
    int32_t  node_debug_id;
    uint32_t flags;
    uint64_t timestamp_ns;
} w48_rekernel_event_t;

typedef char anco_assert_rekernel_ev_32b[(sizeof(w48_rekernel_event_t) == 32) ? 1 : -1];

void w45_ns_default_cfg(w45_ns_init_cfg_t *cfg, const char *sysroot);
int w45_freezer_probe_and_init(const char *sysroot, bool dry_run, bool allow_mount,
                               w45_freezer_kind_t *out_kind, char *out_dir, size_t dir_cap);
int w45_freezer_set_state(w45_freezer_kind_t kind, const char *cgroup_dir, bool frozen);
int w45_freezer_attach_pid(w45_freezer_kind_t kind, const char *cgroup_dir, pid_t pid);
int w46_freezer_mtalk_push_thaw(const char *sysroot, uint64_t hold_window_ms,
                                bool *out_was_frozen);
bool w46_freezer_is_thaw_lease_active(const char *sysroot);
bool w48_rekernel_pid_in_cgroup(const char *cgroup_dir, int32_t target_pid);
int w48_rekernel_handle_wakeup_event(const char *sysroot, const w48_rekernel_event_t *ev,
                                     uint64_t *out_latency_us, bool *out_thawed);
int w48_rekernel_parse_nl_msg(const char *msg, w48_rekernel_event_t *out_ev);

int w45_build_ipv4_default_route_nlmsg(uint32_t gw_be, int oif_index, uint32_t seq,
                                       void *out_buf, size_t buf_cap, size_t *out_len);
int w45_netns_setup_lo_and_eth0(const char *eth_name, const char *ip_str,
                                const char *mask_str, const char *gw_str, bool dry_run);
int w45_host_setup_veth_and_nat(bool enable_nat, bool dry_run, bool *out_veth_ok, bool *out_nat_ok);
int w47_host_setup_ip_rules(bool dry_run);
void w47_host_cleanup_ip_rules(bool dry_run);

int w45_ns_prepare_host(const w45_ns_init_cfg_t *cfg, w45_ns_boot_report_t *out_rep,
                        char *out_json, size_t json_cap);
int w45_ns_assemble_child_rootfs(const w45_ns_init_cfg_t *cfg, const char *child_stage_root,
                                 bool do_pivot, w45_ns_boot_report_t *io_rep);
int w45_ns_prepare_tree(const w45_ns_init_cfg_t *cfg, w45_ns_boot_report_t *out_rep,
                        char *out_json, size_t json_cap);

const char *w47_anco_container_cmdline(void);
const char *w47_anco_container_bootconfig(void);
int w47_sanitize_bootconfig(const char *raw_bc, char *out_buf, size_t out_cap);
int w47_bind_mount_file_ro(const char *src_path, const char *dst_path);

/* ---------------- Epoll Non-Blocking Concurrent Proxy (>64 Streams) + DNS + ADB ---------------- */
typedef struct {
    char     listen_ip[64];
    uint16_t listen_port;
    char     upstream_ip[64];
    uint16_t upstream_port;
    uint32_t max_sessions;     /* 0 = run until stop_flag */
    int      io_timeout_ms;
    bool     fallback_diag;
} w45_adbd_relay_cfg_t;

typedef struct {
    _Atomic uint64_t sessions_accepted;
    _Atomic uint64_t upstream_connected;
    _Atomic uint64_t bytes_client_to_cont;
    _Atomic uint64_t bytes_cont_to_client;
    _Atomic uint32_t usb_ffs_opened; /* Invariant: ALWAYS 0 */
} w45_adbd_relay_stats_t;

typedef struct {
    char     listen_ip[64];
    uint16_t listen_port;
    char     fixed_override_ip[64];
    uint16_t fixed_override_port;
    char     upstream_proxy_ip[64];
    uint16_t upstream_proxy_port;
    char     freezer_sysroot[W45_PATH_MAX];
    uint64_t mtalk_thaw_hold_ms;
    uint32_t max_sessions;
    int      idle_timeout_ms;
} w46_http_proxy_cfg_t;

typedef struct {
    _Atomic uint64_t sessions_accepted;
    _Atomic uint64_t sessions_completed;
    _Atomic uint32_t peak_concurrent_streams;
    _Atomic uint64_t bytes_tunneled;
    _Atomic uint64_t mtalk_5228_wakeups;
    _Atomic uint64_t upstream_proxy_chained;
} w46_http_proxy_stats_t;

int w45_adbd_run_relay(const w45_adbd_relay_cfg_t *cfg, volatile int *stop_flag,
                       uint16_t *out_bound_port, w45_adbd_relay_stats_t *stats);

int w45_dns_udp_relay_run(const char *listen_ip, uint16_t listen_port,
                          const char *upstream_dns_ip, uint16_t upstream_dns_port,
                          uint32_t max_queries, int timeout_ms, volatile int *stop_flag,
                          uint16_t *out_bound_port, _Atomic uint64_t *out_queries_relayed);

int w46_http_connect_epoll_run(const w46_http_proxy_cfg_t *cfg, volatile int *stop_flag,
                               uint16_t *out_bound_port, w46_http_proxy_stats_t *stats);

int w45_http_connect_proxy_run(const char *listen_ip, uint16_t listen_port,
                               const char *fixed_override_ip, uint16_t fixed_override_port,
                               uint32_t max_sessions, int timeout_ms, volatile int *stop_flag,
                               uint16_t *out_bound_port, _Atomic uint64_t *out_tunneled_bytes);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_W45_ANCO_GMS_H */
