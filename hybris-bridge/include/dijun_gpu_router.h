/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_GPU_ROUTER_H
#define DIJUN_GPU_ROUTER_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum dijun_gpu_engine {
    DIJUN_ENGINE_AUTO = 0,
    DIJUN_ENGINE_MALI_HYBRIS = 1,
    DIJUN_ENGINE_PANVK_FALLBACK = 2
} dijun_gpu_engine_t;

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

void dijun_router_eval(const char *opt_conf_path,
                       const char *opt_proc_override,
                       dijun_router_decision_t *out_decision);

void dijun_router_mark_fallback(dijun_router_decision_t *decision, const char *why);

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
