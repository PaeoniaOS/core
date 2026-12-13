/* SPDX-License-Identifier: Apache-2.0
 * anco_r5_common.h - Addon Android Dual-Track Container Engine (4.3.0-w43)
 * Shared contracts, real BIONIC_LXC rootfs mount/binderfs/APEX/Surface/Audio/Input/DNS/sdcard
 * lifecycle APIs, freezer APIs, 4-slot DMA-BUF viewport wire protocol, and Tri-OS VFS.
 */
#ifndef DIJUN_ANCO_R5_COMMON_H
#define DIJUN_ANCO_R5_COMMON_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ANCO_R5_VERSION              "4.11.6-mod11w1"
#define ANCO_R5_PATH_MAX             512

#define ANCO_OK                      0
#define ANCO_ERR_ARG                -22
#define ANCO_ERR_IO                 -5
#define ANCO_ERR_NOMEM              -12
#define ANCO_ERR_NAMETOOLONG        -36
#define ANCO_ERR_TRAVERSAL          -13
#define ANCO_ERR_REDLINE_PATH       -95
#define ANCO_ERR_TIMEOUT            -110
#define ANCO_ERR_NOENT              -2
#define ANCO_ERR_BUSY               -16
#define ANCO_ERR_PROTO              -71
#define ANCO_ERR_AUTH               -1

/* Default isolated paths (100% under /data; zero GPT / _a / L2 / userauth_db touch) */
#define ANCO_HMOS_RO_MOUNT           "/data/virt_service/anco_os4_ro"
#define ANCO_EXT_OS4_ROOTFS_IMG      "/data/dijun-ext/anco_os4_gms_rootfs.erofs"
#define ANCO_LEASE_DIR_DEFAULT       "/data/vendor/dijun/anco_leases"
#define ANCO_VIRT_BASE_DIR           "/data/virt_service"
#define ANCO_RGM_BASE_DIR            "/data/virt_service/rgm_hmos"
#define ANCO_BIONIC_LXC_ROOT         "/data/virt_service/anco_lxc_rootfs"
#define ANCO_SHIM_DEV_DIR            "/data/virt_service/shims/dev"
#define ANCO_SHIM_PROC_DIR           "/data/virt_service/shims/proc"
#define ANCO_INSTALLED_REG_DIR       "/data/virt_service/installed"
#define ANCO_RUNTIME_STATE_JSON      "/data/virt_service/anco_runtime_state.json"
#define ANCO_ADBD_DEFAULT_HOST       "127.0.0.1"
#define ANCO_ADBD_DEFAULT_PORT       5556u
#define ANCO_ADB_KEYS_REL            "/data/virt_service/adb_keys"

#define ANCO_CGROUP_FREEZE_REL       "/sys/fs/cgroup/anco_hmos/cgroup.freeze"
#define ANCO_CGROUP_EVENTS_REL       "/sys/fs/cgroup/anco_hmos/cgroup.events"
#define ANCO_CGROUP_CPUSTAT_REL      "/sys/fs/cgroup/anco_hmos/cpu.stat"
#define ANCO_FREEZER_STATUS_REL      "/data/virt_service/anco_freezer_status.json"
#define ANCO_FREEZER_SOCK_DEFAULT    "/data/vendor/dijun/fusion/anco_freezer.sock"
#define ANCO_RING0_CTRL_REL          "/data/virt_service/ring0_audio_preempt.state"
#define ANCO_DEFAULT_GRACE_MS        30000ull

/* Aligned into appdata-sandbox.json mounted /data/virt_service tree (0666 accessible by Stage apps) */
#define ANCO_VIEWPORT_SOCK_REL       "/data/virt_service/viewport.sock"
#define ANCO_VIEWPORT_TOUCH_SOCK_REL "/data/virt_service/viewport_touch.sock"
#define ANCO_VIEWPORT_STATUS_REL     "/data/virt_service/anco_viewport_status.json"
#define ANCO_AUDIO_UDS_REL           "/data/virt_service/virt_comm/rgm_hmos/uds/anco_audio"

#define ANCO_SHARED_BASE_REL         "/data/dijun-shared"
#define ANCO_EXT_EROFS_PATH          "/data/dijun-ext/anco_engine_r5.erofs"
#define ANCO_EXT_MOUNT_DIR           "/mnt/anco_ext"
#define ANCO_MALI_EXT_MOUNT_DIR      "/mnt/mali_drv"

#define ANCO_VFS_OWNER_UID           1000u
#define ANCO_VFS_MEDIA_RW_GID        1023u

/* ---------------- Common Safe Helpers ---------------- */
uint64_t anco_mono_us(void);
uint64_t anco_mono_ms(void);
void anco_str_copy(char *dst, size_t cap, const char *src);
void anco_json_escape(const char *src, char *dst, size_t cap);
int anco_join_root(char *out, size_t cap, const char *sysroot, const char *rel_path);
int anco_validate_safe_path(const char *path, const char *required_prefix,
                            char *err_buf, size_t err_cap);
int anco_mkdir_p(const char *path, unsigned int mode);
int anco_write_text_direct(const char *path, const char *data, size_t len);
int anco_read_text_bounded(const char *path, char *buf, size_t cap, size_t *out_len);
void anco_sha256_bytes(const uint8_t *data, size_t len, uint8_t out_digest[32]);
void anco_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]);
pid_t anco_waitpid_retry(pid_t pid, int *status, int options);
int anco_mount_loop_slice_ro(const char *img_path, uint64_t offset, uint64_t sizelimit,
                             const char *mnt_point, const char *fstype,
                             bool dry_run, char *out_loop, size_t loop_cap);
int anco_binderfs_create_nodes(const char *binderfs_dir, uint32_t *out_created);

/* ---------------- Module 1: dijun-anco-ctl Dual-Track Engine (4.3.0-w43) ---------------- */
typedef enum {
    ANCO_TRACK_AUTO        = 0,
    ANCO_TRACK_BIONIC_LXC  = 1, /* Lightweight Bionic Android Runtime LXC (works on stock opt2!) */
    ANCO_TRACK_RGM_SHIMMED = 2  /* Shimmed donor rgm_hmos / isulad OCI track */
} anco_track_mode_t;

typedef struct {
    bool has_ipc_ns;
    bool has_posix_mqueue;
    bool has_cgroup_device;
    bool has_cgroup_freezer;
    bool has_binderfs;
    bool has_loop_control;
    bool has_mali_dev;
    bool has_render_node;
    bool has_dma_heap;
    bool has_mali_ext_mount;
    bool has_anco_ext_mount;
    bool has_anco_ro_mount;
} anco_kernel_caps_t;

typedef struct {
    char apex_name[64];
    uint64_t payload_offset;
    uint64_t payload_size;
    bool found;
} anco_apex_slice_t;

typedef struct {
    int (*mkdir_p)(void *ctx, const char *path, unsigned int mode);
    int (*touch_file)(void *ctx, const char *path, unsigned int mode);
    int (*symlink_op)(void *ctx, const char *target, const char *linkpath);
    int (*mount_op)(void *ctx, const char *source, const char *target,
                    const char *fstype, unsigned long flags, const char *data);
    int (*umount2_op)(void *ctx, const char *target, int flags);
    int (*loop_mount_slice_ro)(void *ctx, const char *img_path, uint64_t offset,
                               uint64_t sizelimit, const char *mnt_point,
                               const char *fstype, bool dry_run,
                               char *out_loop, size_t loop_cap);
    int (*binderfs_add_nodes)(void *ctx, const char *binderfs_dir, uint32_t *out_created);
    int (*path_exists)(void *ctx, const char *path, bool *is_dir);
    int (*read_file)(void *ctx, const char *path, char *buf, size_t cap, size_t *out_len);
    int (*write_file)(void *ctx, const char *path, const char *data, size_t len);
} anco_sys_ops_t;

typedef struct {
    bool ok;
    uint32_t system_binds;
    uint32_t apex_mounted;
    uint32_t dev_nodes_bound;
    uint32_t binder_nodes_created;
    bool surface_dmabuf_ready;
    bool audio_uds_ready;
    bool input_240hz_ready;
    bool dns_ready;
    bool sdcard_sandbox_ready;
    bool container_vendor_cam_untouched;
    uint32_t redline_blocks;
} anco_rootfs_mount_report_t;

typedef struct {
    char sysroot[ANCO_R5_PATH_MAX];
    char anco_ro_dir[ANCO_R5_PATH_MAX];
    char freezer_sock[ANCO_R5_PATH_MAX];
    char apk_installer_bin[ANCO_R5_PATH_MAX];
    anco_track_mode_t requested_mode;
    anco_track_mode_t selected_mode;
    uint16_t adbd_port;
    bool dry_run;
    bool allow_test_sysroot;
    anco_kernel_caps_t caps;
    uint32_t kirin_shims_created;
    uint32_t apex_slices_located;
    uint32_t installed_apk_count;
    bool binderfs_ready;
    bool surface_ready;
    bool audio_ready;
    bool input_ready;
    bool dns_ready;
    bool sdcard_sandbox_ready;
    bool adbd_isolated;
    bool usb_gadget_untouched;
} anco_ctl_ctx_t;

typedef struct {
    char package_name[192];
    char main_activity[256];
    char label[256];
    char version_name[64];
    uint32_t version_code;
    char apk_path[ANCO_R5_PATH_MAX];
    char apk_sha256[65];
    char packer[64];
    bool reserved_compat_flag;
    bool has_arm64;
} anco_installed_pkg_t;

typedef struct {
    int exit_code;
    bool timed_out;
    bool stdout_truncated;
    bool stderr_truncated;
    uint64_t duration_ms;
    char stdout_buf[16384];
    char stderr_buf[4096];
} anco_exec_result_t;

void anco_init_posix_ops(anco_sys_ops_t *ops);
bool anco_ctl_is_allowed_dev_node(const char *rel_dev);
bool anco_ctl_is_forbidden_target(const char *path);
int anco_ctl_probe_caps(const char *sysroot, anco_kernel_caps_t *caps);
anco_track_mode_t anco_ctl_select_track(const anco_kernel_caps_t *caps, anco_track_mode_t req);
int anco_ctl_locate_apex_payload(const char *apex_file_path, anco_apex_slice_t *out_slice);
int anco_ctl_prepare_environment(anco_ctl_ctx_t *ctx, char *out_json, size_t json_cap);
int anco_ctl_mount_bionic_lxc(anco_ctl_ctx_t *ctx, const anco_sys_ops_t *ops, void *ops_ctx,
                              anco_rootfs_mount_report_t *out_rep, char *out_json, size_t json_cap);
int anco_ctl_umount_bionic_lxc(const anco_ctl_ctx_t *ctx, const anco_sys_ops_t *ops, void *ops_ctx,
                               bool lazy_fallback, uint32_t *out_unmounted);
int anco_ctl_generate_oci_config(const anco_ctl_ctx_t *ctx, char *out_buf, size_t buf_cap);
int anco_ctl_verify_dual_debug_isolation(const char *adbd_prop_text, const char *rc_override_text,
                                         uint16_t expected_port, char *err_buf, size_t err_cap);
int anco_ctl_exec_bounded(const anco_ctl_ctx_t *ctx, char *const argv[], bool use_chroot,
                          bool enable_compat_preload, uint32_t timeout_ms,
                          anco_exec_result_t *out_res);
int anco_ctl_register_installed_pkg(const char *sysroot, const anco_installed_pkg_t *pkg);
int anco_ctl_lookup_installed_pkg(const char *sysroot, const char *pkg_name,
                                  anco_installed_pkg_t *out_pkg);
int anco_ctl_remove_installed_pkg(const char *sysroot, const char *pkg_name);
int anco_ctl_list_installed_pkgs_json(const char *sysroot, char *out_json, size_t cap,
                                      uint32_t *out_count);
int anco_ctl_wake_freezer(const char *freezer_sock, const char *cmd, char *reply_buf, size_t cap);
int anco_ctl_launch_package(const anco_ctl_ctx_t *ctx, const char *pkg_name,
                            const char *opt_activity, char *out_json, size_t json_cap);
bool anco_ctl_is_valid_pkg_name(const char *pkg);
bool anco_ctl_is_valid_component_name(const char *comp);

/* ---------------- Module 3: Stealth Sanitizer + Freezer v2 + Ring-0 ---------------- */
typedef enum {
    ANCO_FZ_FOREGROUND          = 0,
    ANCO_FZ_BG_ALLOWLIST_ACTIVE = 1,
    ANCO_FZ_BG_GRACE_COUNTDOWN  = 2,
    ANCO_FZ_FROZEN_0PCT_CPU     = 3
} anco_fz_state_t;

typedef struct {
    pthread_mutex_t lock;
    char sysroot[ANCO_R5_PATH_MAX];
    char cgroup_freeze_path[ANCO_R5_PATH_MAX];
    char cgroup_events_path[ANCO_R5_PATH_MAX];
    char cgroup_cpustat_path[ANCO_R5_PATH_MAX];
    char ring0_ctrl_path[ANCO_R5_PATH_MAX];
    char status_path[ANCO_R5_PATH_MAX];
    int freeze_fd;
    uint64_t grace_ms;
    uint64_t bg_entered_ms;
    anco_fz_state_t state;
    bool fg_focus;
    bool audio_active;
    bool saved_audio_before_ring0;
    bool nav_active;
    bool ring0_call_preempted;
    uint64_t freeze_count;
    uint64_t thaw_count;
    uint64_t ring0_yield_count;
    uint64_t last_thaw_us;
    uint64_t max_thaw_us;
    uint64_t last_ring0_yield_us;
    uint64_t frozen_cpu_delta_usec;
    uint64_t cpu_snap_at_freeze_usec;
    char active_pkg[128];
} anco_freezer_v2_t;

int anco_freezer_v2_init(anco_freezer_v2_t *fz, const char *sysroot,
                         const char *cgroup_rel, uint64_t grace_ms);
void anco_freezer_v2_destroy(anco_freezer_v2_t *fz);
int anco_freezer_v2_update_signals(anco_freezer_v2_t *fz, bool fg_focus,
                                   bool audio_active, bool nav_active,
                                   const char *pkg_name, uint64_t now_ms);
int anco_freezer_v2_on_ring0_call(anco_freezer_v2_t *fz, bool call_active,
                                  uint64_t now_ms, uint64_t *out_yield_us);
int anco_freezer_v2_tick(anco_freezer_v2_t *fz, uint64_t now_ms);
int anco_freezer_v2_wake_instant(anco_freezer_v2_t *fz, const char *reason,
                                 uint64_t now_ms, uint64_t *out_thaw_us);
int anco_freezer_v2_verify_zero_cpu(anco_freezer_v2_t *fz, bool *out_zero_cpu);
int anco_freezer_v2_format_status(anco_freezer_v2_t *fz, char *out_json, size_t cap);
int anco_freezer_v2_handle_ipc(anco_freezer_v2_t *fz, const char *cmd_line,
                               uint64_t now_ms, char *reply, size_t reply_cap);


/* ---------------- Module 4: 4-Slot Mali DMA-BUF Viewport + 240Hz Touch + VFS ---------------- */
#define ANCO_VP_MAGIC                0x41565034u /* 'AVP4' */
#define ANCO_VP_TOUCH_MAGIC          0x41544348u /* 'ATCH' */
#define ANCO_VP_MAX_SLOTS            4u
#define ANCO_VP_FENCE_MAX_WAIT_MS    2000
#define ANCO_VP_STRIDE_ALIGN_BYTES   64u
#define ANCO_VP_FLAG_HAS_DMABUF_FD   (1u << 0)
#define ANCO_VP_FLAG_HAS_FENCE_FD    (1u << 1)
#define ANCO_DRM_FORMAT_ABGR8888     0x34324241u
#define ANCO_DRM_FORMAT_XBGR8888     0x34324258u

typedef enum {
    ANCO_VP_MSG_HELLO        = 1,
    ANCO_VP_MSG_ALLOC_SLOT   = 2,
    ANCO_VP_MSG_QUEUE_FRAME  = 3,
    ANCO_VP_MSG_RELEASE_SLOT = 4,
    ANCO_VP_MSG_QUERY_STATS  = 5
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

/* Compact 32-byte 240Hz touch frame (<= 4.16ms period) */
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

typedef char anco_static_assert_touch_32b[(sizeof(anco_vp_touch_frame_t) == 32) ? 1 : -1];

typedef struct {
    bool     allocated;
    bool     in_use_by_host;
    int      cached_dmabuf_fd;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t drm_format;
    uint64_t modifier;
    uint64_t last_frame_seq;
} anco_vp_slot_t;

#define ANCO_TOUCH_RING_CAP 64u

typedef struct {
    pthread_mutex_t lock;
    anco_vp_slot_t slots[ANCO_VP_MAX_SLOTS];
    uint64_t frames_imported;
    uint64_t cache_hits_o1;
    uint64_t fence_waits;
    uint64_t fence_timeout_drops;
    uint64_t stride_rejects;
    uint64_t last_ipc_latency_us;
    uint64_t max_ipc_latency_us;
    anco_vp_touch_frame_t touch_ring[ANCO_TOUCH_RING_CAP];
    uint32_t touch_head;
    uint32_t touch_count;
    uint64_t touch_enqueued;
    uint64_t touch_move_coalesced;
} anco_viewport_engine_t;

void anco_vp_engine_init(anco_viewport_engine_t *vp);
void anco_vp_engine_destroy(anco_viewport_engine_t *vp);
int anco_vp_wait_fence_bounded(int fence_fd, int timeout_ms);
int anco_vp_send_packet(int sock_fd, const anco_vp_wire_msg_t *msg,
                        int fd0, int fd1);
int anco_vp_recv_packet(int sock_fd, anco_vp_wire_msg_t *out_msg,
                        int *out_fd0, int *out_fd1);
int anco_vp_handle_message(anco_viewport_engine_t *vp, const anco_vp_wire_msg_t *msg,
                           int in_dmabuf_fd, int in_fence_fd, int fence_timeout_ms,
                           anco_vp_wire_msg_t *out_reply);
int anco_vp_push_touch_240hz(anco_viewport_engine_t *vp, const anco_vp_touch_frame_t *ev);
int anco_vp_pop_touch_240hz(anco_viewport_engine_t *vp, anco_vp_touch_frame_t *out_ev);
int anco_vp_format_stats_json(anco_viewport_engine_t *vp, char *out_json, size_t cap);

/* Tri-OS VFS Shared Directories (/data/dijun-shared/{Download,Documents,Pictures,AncoDrop}) */
typedef struct {
    char sysroot[ANCO_R5_PATH_MAX];
    bool dry_run;
    bool allow_test_sysroot;
    uint32_t dirs_prepared;
    uint32_t mounts_applied;
} anco_tri_vfs_ctx_t;

int anco_tri_vfs_validate_subpath(const char *shared_root, const char *subpath,
                                  char *resolved_out, size_t out_cap,
                                  char *err_buf, size_t err_cap);
int anco_tri_vfs_setup(anco_tri_vfs_ctx_t *vctx, char *out_json, size_t json_cap);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_ANCO_R5_COMMON_H */
