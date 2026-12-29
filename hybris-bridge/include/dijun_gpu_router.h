/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_GPU_ROUTER_H
#define DIJUN_GPU_ROUTER_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum dijun_gpu_engine {
    DIJUN_ENGINE_AUTO = 0,
    DIJUN_ENGINE_MALI_HYBRIS = 1,
    DIJUN_ENGINE_PANVK_FALLBACK = 2,
    DIJUN_ENGINE_ANGLE_PANVK = 3
} dijun_gpu_engine_t;

typedef enum dijun_angle_triad_state {
    DIJUN_ANGLE_TRIAD_UNDECIDED = 0,
    DIJUN_ANGLE_TRIAD_READY = 1,
    DIJUN_ANGLE_TRIAD_FALLBACK_MALI = 2,
    DIJUN_ANGLE_TRIAD_FAIL_CLOSED = 3
} dijun_angle_triad_state_t;

typedef struct dijun_router_decision {
    dijun_gpu_engine_t configured_mode;
    dijun_gpu_engine_t selected_engine;
    int                auto_fallback_allowed;
    int                fallback_triggered;
    char               proc_name[128];
    char               reason[128];
    char               config_path[256];
} dijun_router_decision_t;

/* Default device paths (fallback & sentinels live under writable /data so ro EROFS /vendor works;
 * solidified /vendor/lib64 paths enable isolated_gpu sandboxes without /data/vendor to run Mali-G925) */
#define DIJUN_GPU_CONF_DEFAULT               "/data/vendor/dijun/gpu_engine.conf"
#define DIJUN_GPU_CONF_ISO_MIRROR            "/dev/dijun_gpu_conf/gpu_engine.conf"
#ifdef DIJUN_ROUTER_ENABLE_TEST_MIRROR_ENV
#define DIJUN_GPU_CONF_MIRROR_ENV            "DIJUN_GPU_CONF_MIRROR"
#endif
#define DIJUN_GPU_CONF_VENDOR                "/vendor/etc/dijun/gpu_engine.conf"
#define DIJUN_GPU_AUTO_FALLBACK_LIST_DEFAULT "/data/vendor/dijun/gpu_auto_fallback.list"
#define DIJUN_GPU_SENTINEL_DIR_DEFAULT       "/data/vendor/dijun/mali_hybris/sentinels"
#define DIJUN_GPU_FALLBACK_FLAG_DEFAULT      "/data/vendor/dijun/mali_hybris/fallback"
#define DIJUN_GPU_FALLBACK_FLAG_MAX_BYTES    64U
#define DIJUN_GPU_CONF_MAX_BYTES             65536U
#define DIJUN_EGL_FALLBACK_DEFAULT           "/data/vendor/dijun/mali_hybris/fallback/libEGL_panvk_fallback.so"
#define DIJUN_GLESV2_FALLBACK_DEFAULT        "/data/vendor/dijun/mali_hybris/fallback/libGLESv2_panvk_fallback.so"
#define DIJUN_GLESV3_FALLBACK_DEFAULT        "/data/vendor/dijun/mali_hybris/fallback/libGLESv3_panvk_fallback.so"
#define DIJUN_VK_FALLBACK_DEFAULT            "/data/vendor/dijun/mali_hybris/fallback/libvulkan_panfrost_fallback.so"
#define DIJUN_ANGLE_EGL_VENDOR_DEFAULT       "/vendor/lib64/angle/libEGL_angle.so"
#define DIJUN_ANGLE_EGL_VENDOR_HYBRIS        "/vendor/lib64/mali_hybris/angle/libEGL_angle.so"
#define DIJUN_ANGLE_EGL_VENDOR_ROOT          "/vendor/lib64/libEGL_angle.so"
#define DIJUN_ANGLE_EGL_HOTBIND_DEFAULT      "/data/vendor/dijun/mali_hybris/angle/libEGL_angle.so"
#define DIJUN_ANGLE_GLESV2_VENDOR_DEFAULT    "/vendor/lib64/angle/libGLESv2_angle.so"
#define DIJUN_ANGLE_GLESV2_VENDOR_HYBRIS     "/vendor/lib64/mali_hybris/angle/libGLESv2_angle.so"
#define DIJUN_ANGLE_GLESV2_VENDOR_ROOT       "/vendor/lib64/libGLESv2_angle.so"
#define DIJUN_ANGLE_GLESV2_HOTBIND_DEFAULT   "/data/vendor/dijun/mali_hybris/angle/libGLESv2_angle.so"
/* NOTE: /vendor/lib64/libvulkan_panfrost.so is occupied by the dual-engine router
 * libvulkan_dijun_dual.so and MUST NOT be overwritten or probed as the real PanVK ICD. */
#define DIJUN_PANVK_ICD_VENDOR_FALLBACK      "/vendor/lib64/mali_hybris/fallback/libvulkan_panfrost_fallback.so"
#define DIJUN_PANVK_ICD_HOTBIND_DEFAULT      "/data/vendor/dijun/mali_hybris/fallback/libvulkan_panfrost_fallback.so"
#define DIJUN_MALI_SO_STAGED                 "/data/vendor/dijun/mali_hybris/os4_lib64/libGLES_mali.so"
#define DIJUN_MALI_SO_STAGED_HYBRIS          "/data/vendor/dijun/mali_hybris/lib64/libGLES_mali.so"
#define DIJUN_MALI_SO_VENDOR_BIONIC          "/vendor/lib64/mali_hybris/bionic/libGLES_mali.so"
#define DIJUN_MALI_SO_VENDOR_OS4             "/vendor/lib64/mali_hybris/os4_lib64/libGLES_mali.so"
#define DIJUN_MALI_SO_VENDOR_HYBRIS          "/vendor/lib64/mali_hybris/libGLES_mali.so"
#define DIJUN_MALI_SO_VENDOR_EGL             "/vendor/lib64/egl/libGLES_mali.so"
#define DIJUN_MALI_SO_VENDOR_ROOT            "/vendor/lib64/libGLES_mali.so"
#define DIJUN_MALI_SO_DEFAULT                "/mnt/mali_drv/lib64/egl/libGLES_mali.so"
#define DIJUN_MALI_OS4_LIB_DIR               "/data/vendor/dijun/mali_hybris/os4_lib64"
#define DIJUN_MALI_HYBRIS_DIR                "/data/vendor/dijun/mali_hybris/lib64"
#define DIJUN_MALI_VENDOR_HYBRIS_DIR         "/vendor/lib64/mali_hybris"
#define DIJUN_MALI_VENDOR_BIONIC_DIR         "/vendor/lib64/mali_hybris/bionic"
#define DIJUN_MALI_VENDOR_OS4_LIB_DIR        "/vendor/lib64/mali_hybris/os4_lib64"
#define DIJUN_MALI_VENDOR_ROOT_DIR           "/vendor/lib64"

/* U-2 opt-in switch: default (unset or any value != "1") keeps the
 * W48-P1 PanVK LINEAR defense gate (DIJUN_HBM_USE_CPU_READ) 100% active to
 * protect stock W43 Mesa; setting DIJUN_PANVK_ALLOW_AFBC=1 skips injecting
 * DIJUN_HBM_USE_CPU_READ so Mesa 27.0 + Kraid can negotiate hardware AFBC. */
#define DIJUN_PANVK_ALLOW_AFBC_ENV           "DIJUN_PANVK_ALLOW_AFBC"

static inline int dijun_panvk_allow_afbc_enabled(void) {
    const char *v = getenv(DIJUN_PANVK_ALLOW_AFBC_ENV);
    return (v && v[0] == '1' && v[1] == '\0') ? 1 : 0;
}

/* Wave G2-GPU: PanVK overtake 3-move capability observation & RTUv2 guard.
 * Applies exclusively to the open-source PanVK / ANGLE-on-PanVK path;
 * closed-source Mali-Hybris behavior and default=mali baseline stay untouched. */
#define DIJUN_PANVK_RTUV2_MODE_ENV           "DIJUN_PANVK_RTUV2_MODE"

typedef enum dijun_panvk_rtuv2_mode {
    DIJUN_PANVK_RTUV2_PASSTHROUGH = 0,
    DIJUN_PANVK_RTUV2_DENY = 1
} dijun_panvk_rtuv2_mode_t;

typedef struct dijun_panvk_caps_policy {
    int                      el0_cache_sync_enabled;
    int                      monotonic_flush_id_enabled;
    int                      dvs_enabled;
    int                      hsr_prepass_enabled;
    int                      te_crc_enabled;
    int                      zero_regular_grow_on_gpf;
    int                      allow_transient_gpf;
    int                      allow_afbc;
    dijun_panvk_rtuv2_mode_t rtuv2_mode;
    int                      rtuv2_opt_in_enabled;
    int                      rtuv2_soft_rt_requested;
    uint32_t                 rtuv2_wide_width_hint;
} dijun_panvk_caps_policy_t;

static inline int dijun_panvk_debug_has_token(const char *debug_str, const char *tok) {
    if (!debug_str || !debug_str[0] || !tok || !tok[0]) return 0;
    const size_t tlen = strlen(tok);
    const char *p = debug_str;
    while (*p != '\0') {
        while (*p == ',' || *p == ' ' || *p == '\t' || *p == ':') p++;
        if (*p == '\0') break;
        const char *start = p;
        while (*p != '\0' && *p != ',' && *p != ' ' && *p != '\t' && *p != ':') p++;
        size_t len = (size_t)(p - start);
        if (len == tlen && memcmp(start, tok, tlen) == 0) {
            return 1;
        }
    }
    return 0;
}

static inline void dijun_panvk_eval_caps_policy(dijun_panvk_caps_policy_t *out_policy) {
    if (!out_policy) return;
    memset(out_policy, 0, sizeof(*out_policy));

    const char *panvk_dbg = getenv("PANVK_DEBUG");
    const char *pan_mesa_dbg = getenv("PAN_MESA_DEBUG");
    const char *enable_rtuv2 = getenv("PANVK_ENABLE_RTUV2");
    const char *user_sync = getenv("PANVK_KBASE_USER_CACHE_SYNC");
    const char *transient_gpf = getenv("PANVK_KBASE_ALLOW_TRANSIENT_GPF");
    const char *rtuv2_mode = getenv(DIJUN_PANVK_RTUV2_MODE_ENV);

    const int no_user_sync_env = (user_sync && strcmp(user_sync, "0") == 0) ? 1 : 0;
    const int no_user_sync_dbg = dijun_panvk_debug_has_token(panvk_dbg, "no_user_mmap_sync");

    out_policy->el0_cache_sync_enabled = (!no_user_sync_env && !no_user_sync_dbg) ? 1 : 0;
    out_policy->monotonic_flush_id_enabled = 1;
    out_policy->dvs_enabled = dijun_panvk_debug_has_token(panvk_dbg, "no_dvs") ? 0 : 1;
    out_policy->hsr_prepass_enabled = dijun_panvk_debug_has_token(panvk_dbg, "no_hsr_prepass") ? 0 : 1;
    out_policy->te_crc_enabled = dijun_panvk_debug_has_token(panvk_dbg, "no_crc") ? 0 : 1;
    /* Regular textures / FBOs / buffers are unconditionally GPF-free on CSF. */
    out_policy->zero_regular_grow_on_gpf = 1;
    out_policy->allow_transient_gpf =
        (transient_gpf && (strcmp(transient_gpf, "1") == 0 || strcmp(transient_gpf, "true") == 0))
            ? 1
            : 0;
    out_policy->allow_afbc = dijun_panvk_allow_afbc_enabled();

    int deny_rt = dijun_panvk_debug_has_token(panvk_dbg, "no_rt");
    if (rtuv2_mode && rtuv2_mode[0]) {
        if (strcmp(rtuv2_mode, "deny") == 0 || strcmp(rtuv2_mode, "0") == 0 ||
            strcmp(rtuv2_mode, "off") == 0 || strcmp(rtuv2_mode, "disable") == 0) {
            deny_rt = 1;
        }
    }
    out_policy->rtuv2_mode = deny_rt ? DIJUN_PANVK_RTUV2_DENY : DIJUN_PANVK_RTUV2_PASSTHROUGH;
    out_policy->rtuv2_soft_rt_requested = dijun_panvk_debug_has_token(panvk_dbg, "soft_rt");
    out_policy->rtuv2_opt_in_enabled =
        (!deny_rt &&
         (dijun_panvk_debug_has_token(panvk_dbg, "rtuv2") ||
          dijun_panvk_debug_has_token(pan_mesa_dbg, "rtuv2") ||
          (enable_rtuv2 && (strcmp(enable_rtuv2, "1") == 0 || strcmp(enable_rtuv2, "true") == 0)) ||
          out_policy->rtuv2_soft_rt_requested))
            ? 1
            : 0;

    if (dijun_panvk_debug_has_token(panvk_dbg, "rtuv2_wide16")) {
        out_policy->rtuv2_wide_width_hint = 16U;
    } else if (dijun_panvk_debug_has_token(panvk_dbg, "rtuv2_wide8")) {
        out_policy->rtuv2_wide_width_hint = 8U;
    } else if (out_policy->rtuv2_soft_rt_requested) {
        out_policy->rtuv2_wide_width_hint = 4U;
    } else {
        out_policy->rtuv2_wide_width_hint = 8U;
    }
}

static inline int dijun_panvk_is_rtuv2_extension_name(const char *ext_name) {
    if (!ext_name) return 0;
    return (strcmp(ext_name, "VK_KHR_acceleration_structure") == 0 ||
            strcmp(ext_name, "VK_KHR_ray_query") == 0 ||
            strcmp(ext_name, "VK_KHR_deferred_host_operations") == 0)
               ? 1
               : 0;
}

static inline int dijun_panvk_is_rtuv2_proc_name(const char *proc_name) {
    if (!proc_name) return 0;
    static const char *const k_rt_procs[] = {
        "vkCreateAccelerationStructureKHR",
        "vkDestroyAccelerationStructureKHR",
        "vkCmdBuildAccelerationStructuresKHR",
        "vkCmdBuildAccelerationStructuresIndirectKHR",
        "vkBuildAccelerationStructuresKHR",
        "vkCopyAccelerationStructureKHR",
        "vkCopyAccelerationStructureToMemoryKHR",
        "vkCopyMemoryToAccelerationStructureKHR",
        "vkWriteAccelerationStructuresPropertiesKHR",
        "vkCmdCopyAccelerationStructureKHR",
        "vkCmdCopyAccelerationStructureToMemoryKHR",
        "vkCmdCopyMemoryToAccelerationStructureKHR",
        "vkGetAccelerationStructureDeviceAddressKHR",
        "vkCmdWriteAccelerationStructuresPropertiesKHR",
        "vkGetDeviceAccelerationStructureCompatibilityKHR",
        "vkGetAccelerationStructureBuildSizesKHR",
        "vkCreateDeferredOperationKHR",
        "vkDestroyDeferredOperationKHR",
        "vkGetDeferredOperationMaxConcurrencyKHR",
        "vkGetDeferredOperationResultKHR",
        "vkDeferredOperationJoinKHR",
    };
    for (size_t i = 0U; i < sizeof(k_rt_procs) / sizeof(k_rt_procs[0]); ++i) {
        if (strcmp(proc_name, k_rt_procs[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static inline size_t dijun_panvk_format_caps_summary(const dijun_panvk_caps_policy_t *policy,
                                                     char *buf, size_t cap) {
    if (!policy || !buf || cap == 0U) return 0U;
    int n = snprintf(
        buf, cap,
        "el0_sync=%d flush_id=%d dvs=%d hsr=%d te=%d zero_gpf=%d "
        "afbc=%d rtuv2=%s opt_in=%d wide=%u soft_rt=%d",
        policy->el0_cache_sync_enabled,
        policy->monotonic_flush_id_enabled,
        policy->dvs_enabled,
        policy->hsr_prepass_enabled,
        policy->te_crc_enabled,
        policy->zero_regular_grow_on_gpf,
        policy->allow_afbc,
        policy->rtuv2_mode == DIJUN_PANVK_RTUV2_DENY ? "deny" : "passthrough",
        policy->rtuv2_opt_in_enabled,
        policy->rtuv2_wide_width_hint,
        policy->rtuv2_soft_rt_requested);
    return (n > 0) ? (size_t)n : 0U;
}

void dijun_router_eval(const char *opt_conf_path,
                       const char *opt_proc_override,
                       dijun_router_decision_t *out_decision);

void dijun_router_mark_fallback(dijun_router_decision_t *decision, const char *why);
void dijun_router_mark_mali_fallback(dijun_router_decision_t *decision, const char *why);

/* Process-level atomic ANGLE-on-PanVK triad latch (shared across EGL/GLESv2/GLESv3/VK)
 * so all subsystems agree strictly on READY, FALLBACK_MALI, or FAIL_CLOSED. */
int dijun_angle_triad_resolve_once(int auto_fallback_allowed,
                                   const char *self_probe_sym,
                                   const void *addr_in_self,
                                   void **out_vk_hdl,
                                   void **out_gles_hdl,
                                   void **out_egl_hdl,
                                   char *out_reason,
                                   size_t reason_cap);
void dijun_angle_triad_reset_for_test(void);

const char *dijun_router_engine_name(dijun_gpu_engine_t eng);

/* Hardened read-only regular file open via O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC
 * ancestor walk (compatible with 0771/0711 execute-only dirs like /data/vendor).
 * Rejects relative paths, "//", "/./", "/../", trailing '/', control chars, symlinks,
 * and non-regular nodes (FIFO/dir/dev/sock). Returns fd >= 0 or negative -errno. */
int dijun_router_open_reg_nofollow_ro(const char *abs_path);

/* Explicit reversible PanVK fallback flag gate (/data/vendor/dijun/mali_hybris/fallback
 * or env DIJUN_GPU_FALLBACK_FLAG). Returns 1 ONLY if target is a regular file <= 64B
 * with no embedded NUL whose trimmed text equals "1"|"true"|"panvk"|"fallback".
 * Directories (e.g. W43 backup .so dir), symlinks, FIFOs, and malformed files return 0. */
int dijun_router_check_fallback_flag(const char *opt_flag_path);

/* Persistent runtime auto-fallback list & 2-strike crash sentinel state machine */
int dijun_router_is_auto_fallback_listed(const char *opt_list_path, const char *proc_name);
int dijun_router_record_auto_fallback(const char *opt_list_path, const char *proc_name, const char *why);
int dijun_router_begin_mali_init(dijun_router_decision_t *decision);
void dijun_router_end_mali_init(dijun_router_decision_t *decision, int success, const char *why);

/* Primary /vendor/lib64/mali_hybris/ DSO & OS4 dependency path resolvers
 * (W49F BUG-GFX-00 fix: /vendor/lib64/mali_hybris/ is default primary; hotbind is
 * gated behind explicit debug env + faccessat(X_OK) + automatic vendor retry) */
const char *dijun_mali_resolve_so_path(char *out_buf, size_t cap);
void dijun_mali_resolve_dep_paths(char *p_libz, size_t zcap,
                                  char *p_libcpp, size_t ccap,
                                  char *p_shim, size_t scap,
                                  char *p_mali, size_t mcap);
void dijun_mali_resolve_vendor_dep_paths(char *p_libz, size_t zcap,
                                         char *p_libcpp, size_t ccap,
                                         char *p_shim, size_t scap,
                                         char *p_mali, size_t mcap);

/* Shared GLESv2/v3 dual-engine 358-symbol dispatch table */
#define DIJUN_GLES_DUAL_SYM_COUNT 358U
extern void *g_dijun_gles_targets[DIJUN_GLES_DUAL_SYM_COUNT];
void *dijun_gles_ensure_slot(uint32_t slot_idx, int gles_ver);
const char *dijun_gles_slot_name(uint32_t slot_idx);
void dijun_gles_reset_for_test(void);

/* Per-VkSemaphore 1024-slot / 16-bucket RESET / SIGNALED state ledger */
typedef enum dijun_sem_state {
    DIJUN_SEM_RESET = 0,
    DIJUN_SEM_PENDING_SIGNAL = 1,
    DIJUN_SEM_SIGNALED = 2
} dijun_sem_state_t;

void dijun_sem_ledger_reset_all(void);
void dijun_sem_ledger_track_create(uint64_t sem_handle, int exportable_sync_fd);
void dijun_sem_ledger_track_destroy(uint64_t sem_handle);
void dijun_sem_ledger_on_submit(const uint64_t *wait_sems, uint32_t wait_count,
                                const uint64_t *signal_sems, uint32_t signal_count);
dijun_sem_state_t dijun_sem_ledger_query(uint64_t sem_handle, int *out_exportable);
int dijun_sem_ledger_export_or_synth_fd(uint64_t sem_handle,
                                        int (*driver_get_fd)(uint64_t sem, int *out_fd, void *ctx),
                                        void *ctx,
                                        int *out_fd,
                                        int *out_was_synthesized);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_GPU_ROUTER_H */
