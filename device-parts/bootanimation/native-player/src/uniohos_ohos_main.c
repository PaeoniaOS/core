/* SPDX-License-Identifier: Apache-2.0
 * uniohos_ohos_main.c - Independent Native 120Hz GPU Bootanimation for OpenHarmony / HarmonyOS.
 *
 * Design contract:
 *   - Pure C11 with DT_NEEDED = [libc.so] ONLY; zero hard link to C++ system libs.
 *   - Dynamically resolves RenderService (RSSurfaceNode + RSUIDirector), libsurface.z.so
 *     (CreateNativeWindowFromSurface + NativeWindowHandleOpt), libEGL.so, libGLESv3.so,
 *     libbegetutil.z.so (GetParameter/SetParameter), and libdm_lite.z.so (DisplayManagerLite).
 *   - Drives native screen resolution at native refresh rate (e.g., 1440x3200 @ 120.0Hz)
 *     via Mali-G925 / PanVK hardware OpenGL ES 3.0 fragment shader (<1.2ms/frame).
 *   - Automatic fail-safe fallback: if any runtime bridge/GPU step fails before frame 0,
 *     immediately execs --fallback-exec (when present) so boot never hangs or black-screens.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "uniohos_renderer_gles.h"
#include "uniohos_scene.h"
#include "uniohos_uobp.h"
#include "uniohos_wordmark.h"

/* ---------- Minimal EGL 1.4 C Types & Constants (Zero Header Dependency) ---------- */
typedef int32_t  EGLint;
typedef uint32_t EGLBoolean;
typedef uint32_t EGLenum;
typedef void    *EGLDisplay;
typedef void    *EGLConfig;
typedef void    *EGLSurface;
typedef void    *EGLContext;
typedef void    *EGLNativeDisplayType;
typedef void    *EGLNativeWindowType;

#define EGL_FALSE                 0u
#define EGL_TRUE                  1u
#define EGL_DEFAULT_DISPLAY       ((EGLNativeDisplayType)0)
#define EGL_NO_DISPLAY            ((EGLDisplay)0)
#define EGL_NO_SURFACE            ((EGLSurface)0)
#define EGL_NO_CONTEXT            ((EGLContext)0)
#define EGL_SURFACE_TYPE          0x3033
#define EGL_WINDOW_BIT            0x0004
#define EGL_RENDERABLE_TYPE       0x3040
#define EGL_OPENGL_ES3_BIT        0x0040
#define EGL_RED_SIZE              0x3024
#define EGL_GREEN_SIZE            0x3023
#define EGL_BLUE_SIZE             0x3022
#define EGL_ALPHA_SIZE            0x3021
#define EGL_NONE                  0x3038
#define EGL_CONTEXT_CLIENT_VERSION 0x3098
#define EGL_OPENGL_ES_API         0x30A0

/* ---------- Exact Disassembly-Verified OHOS ABI Structs ---------- */
typedef struct {
    void *ptr;
    void *ctrl;
} rs_shared_ptr_t;

typedef struct {
    void *ptr;
} ohos_sptr_t;

/* Exact 88-byte OHOS::Rosen::RSSurfaceNodeConfig verified from bootanimation-real 0x1724c..0x172c0 */
typedef struct {
    uint8_t surface_node_name_sso[24]; /* LLVM libc++ ABI v1 little-endian SSO std::__h::string */
    void   *additional_data;           /* +0x18 */
    uint8_t is_texture_export_node;    /* +0x20 */
    uint8_t pad_21[7];
    uint64_t surface_id;               /* +0x28 */
    uint8_t is_sync;                   /* +0x30 */
    uint8_t pad_31[7];
    uint64_t reserved_38;              /* +0x38 */
    uint64_t reserved_40;              /* +0x40 */
    uint8_t  flag_48;                  /* +0x48 = 1 */
    uint8_t  pad_49[7];
    uint64_t reserved_50;              /* +0x50 */
} rs_surface_node_config_t;

/* Exact 40-byte OHOS::Rosen::RSDisplayNodeConfig verified from bootanimation-real 0x17744..0x17838 */
typedef struct {
    uint64_t screen_id;              /* +0x00 */
    uint8_t  is_mirrored;            /* +0x08 */
    uint8_t  pad_09[7];
    uint64_t mirror_node_id;         /* +0x10 */
    uint8_t  is_sync;                /* +0x18 */
    uint8_t  pad_19[3];
    uint32_t mirror_source_rotation; /* +0x1c = 4 (INVALID/default) */
    uint64_t reserved_20;            /* +0x20 */
} rs_display_node_config_t;

_Static_assert(sizeof(rs_shared_ptr_t) == 16u, "shared_ptr must be 16B");
_Static_assert(sizeof(ohos_sptr_t) == 8u, "sptr must be 8B");
_Static_assert(sizeof(rs_display_node_config_t) == 40u, "RSDisplayNodeConfig must be 40B");
_Static_assert(offsetof(rs_display_node_config_t, mirror_source_rotation) == 0x1cu, "mirror_source_rotation @ +0x1c");
_Static_assert(sizeof(rs_surface_node_config_t) == 88u, "RSSurfaceNodeConfig must be 88B");
_Static_assert(offsetof(rs_surface_node_config_t, is_sync) == 0x30u, "is_sync @ +0x30");
_Static_assert(offsetof(rs_surface_node_config_t, flag_48) == 0x48u, "flag_48 @ +0x48");

typedef struct {
    _Alignas(16) uint8_t storage[128];
} rs_screen_mode_box_t;

/* NativeWindowOperation opcodes (OHOS external_window.h) */
enum {
    OH_NW_SET_BUFFER_GEOMETRY = 0,
    OH_NW_SET_FORMAT          = 3,
    OH_NW_SET_USAGE           = 5,
    OH_NW_FMT_RGBA_8888       = 12,
};

#define OH_USAGE_HW_RENDER  (1ull << 1)
#define OH_USAGE_HW_TEXTURE (1ull << 2)
#define OH_USAGE_MEM_DMA    (1ull << 3)

#define INVALID_SCREEN_ID   (~(uint64_t)0ull)

#if defined(__aarch64__)
static volatile sig_atomic_t g_stop_req = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_stop_req = 1;
}

static void log_msg(const char *fmt, ...)
{
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    fprintf(stderr, "[uniohos-bootanim] %s\n", buf);
    fflush(stderr);
    int kfd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (kfd >= 0) {
        char kbuf[560];
        int kn = snprintf(kbuf, sizeof(kbuf), "<6>uniohos-bootanim: %s\n", buf);
        if (kn > 0) {
            ssize_t wr = write(kfd, kbuf, (size_t)kn);
            (void)wr;
        }
        close(kfd);
    }
}

static double mono_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void sleep_ms(int ms)
{
    if (ms <= 0) return;
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
        if (g_stop_req) break;
    }
}

/* ---------- In-Process GameServicePlugin Zero-Block Fast-Path ----------
 * Both /system/lib64/libEGL.so (0x35140) and /system/lib64/libvulkan_swapchain.so (0x12b60)
 * unconditionally call dlopen("libgameservice_graphic_plugin.z.so", RTLD_NOW) via unversioned
 * R_AARCH64_JUMP_SLOT dlopen. During early coldboot (t=26s), GameServicePlugin spawns a worker
 * thread querying SAMgr SA 66006 (IGameServiceServerInterface code:7), stalling 10,745 ms.
 * Both callers fall back cleanly to a built-in 16B RefBase no-op IGameServicePlugin when
 * dlopen returns NULL. By exporting dlopen from the main PIE (dsos[0] in default_ns) and
 * forwarding all other loads with the exact stripped caller return address to musl's exported
 * dlopen_impl, bootanimation achieves 0 ms GameService stall with zero closed-source .so edits.
 */
typedef void *(*musl_dlopen_impl_fn)(const char *file, int mode,
                                     const char *ns_name,
                                     const void *caller_addr,
                                     const void *extinfo);

static int is_gameservice_graphic_plugin(const char *file)
{
    if (!file) return 0;
    if (strcmp(file, "libgameservice_graphic_plugin.z.so") == 0) return 1;
    const char *slash = strrchr(file, '/');
    return (slash != NULL && strcmp(slash + 1, "libgameservice_graphic_plugin.z.so") == 0);
}

__attribute__((visibility("default"), noinline, used))
void *dlopen(const char *file, int mode)
{
    const void *caller = __builtin_extract_return_addr(__builtin_return_address(0));
    if (is_gameservice_graphic_plugin(file)) {
        static volatile int s_bypass_logged = 0;
        if (__atomic_exchange_n(&s_bypass_logged, 1, __ATOMIC_RELAXED) == 0) {
            log_msg("bypassed %s (zero-block IGameServicePlugin fast-path)", file);
        }
        return NULL;
    }
    static musl_dlopen_impl_fn s_real_impl = NULL;
    musl_dlopen_impl_fn fn = __atomic_load_n(&s_real_impl, __ATOMIC_ACQUIRE);
    if (!fn) {
        void *p = dlsym((void *)(intptr_t)-1, "dlopen_impl");
        if (!p) p = dlsym(RTLD_DEFAULT, "dlopen_impl");
        if (p) {
            memcpy(&fn, &p, sizeof(p));
            __atomic_store_n(&s_real_impl, fn, __ATOMIC_RELEASE);
        }
    }
    return fn ? fn(file, mode, NULL, caller, NULL) : NULL;
}
#endif /* __aarch64__ */

static void make_libcxx_sso(uint8_t out[24], const char *s)
{
    memset(out, 0, 24u);
    size_t n = strlen(s);
    if (n > 22u) n = 22u;
    /* Verified from bootanimation-real 0x12138: lsl w8, w20, #1; strb w8, [x21], #1 */
    out[0] = (uint8_t)(n << 1);
    memcpy(out + 1, s, n);
    out[1 + n] = '\0';
}

/* ---------- AArch64 AAPCS64 Indirect-Return (x8) Call Helpers ---------- */
#if defined(__aarch64__)
static inline void aarch64_call_x8_1(void *fn, void *x8_out, void *a0)
{
    register void *r8 __asm__("x8") = x8_out;
    register void *r0 __asm__("x0") = a0;
    register void *r16 __asm__("x16") = fn;
    __asm__ volatile(
        "blr x16"
        : "+r"(r0), "+r"(r8), "+r"(r16)
        :
        : "x1", "x2", "x3", "x4", "x5", "x6", "x7",
          "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x17", "x30",
          "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "cc", "memory"
    );
}

static inline void aarch64_call_x8_2(void *fn, void *x8_out, void *a0, uint64_t a1)
{
    register void    *r8  __asm__("x8")  = x8_out;
    register void    *r0  __asm__("x0")  = a0;
    register uint64_t r1  __asm__("x1")  = a1;
    register void    *r16 __asm__("x16") = fn;
    __asm__ volatile(
        "blr x16"
        : "+r"(r0), "+r"(r1), "+r"(r8), "+r"(r16)
        :
        : "x2", "x3", "x4", "x5", "x6", "x7",
          "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x17", "x30",
          "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "cc", "memory"
    );
}

static inline void aarch64_call_x8_create_surface_node(void *fn,
                                                       void *x8_out,
                                                       const void *cfg_ptr,
                                                       uint32_t node_type,
                                                       uint32_t is_window,
                                                       uint32_t is_tex_export,
                                                       void *ui_ctx_ptr)
{
    register void       *r8  __asm__("x8")  = x8_out;
    register const void *r0  __asm__("x0")  = cfg_ptr;
    register uint64_t    r1  __asm__("x1")  = (uint64_t)node_type;
    register uint64_t    r2  __asm__("x2")  = (uint64_t)is_window;
    register uint64_t    r3  __asm__("x3")  = (uint64_t)is_tex_export;
    register void       *r4  __asm__("x4")  = ui_ctx_ptr;
    register void       *r16 __asm__("x16") = fn;
    __asm__ volatile(
        "blr x16"
        : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3), "+r"(r4), "+r"(r8), "+r"(r16)
        :
        : "x5", "x6", "x7",
          "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x17", "x30",
          "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "cc", "memory"
    );
}

static inline void rs_shared_ptr_addref(rs_shared_ptr_t sp)
{
    if (sp.ctrl) {
        int64_t *cnt = (int64_t *)((char *)sp.ctrl + 8);
        __atomic_fetch_add(cnt, 1, __ATOMIC_RELAXED);
    }
}

/* ---------- Dynamic Symbol Tables ---------- */
typedef struct {
    void *h_beget;
    void *h_rs_client;
    void *h_rs_base;
    void *h_surface;
    void *h_dm_lite;
    void *h_egl;
    void *h_gles;

    /* libbegetutil.z.so (pure C) */
    int (*GetParameter)(const char *key, const char *def, char *value, uint32_t len);
    int (*SetParameter)(const char *key, const char *value);

    /* librender_service_client.z.so + librender_service_base.z.so */
    void    *(*RSInterfaces_GetInstance)(void);
    uint64_t (*RSInterfaces_GetDefaultScreenId)(void *self);
    void    *RSInterfaces_GetScreenActiveMode_raw;
    int32_t  (*RSScreenModeInfo_GetScreenWidth)(const void *self);
    int32_t  (*RSScreenModeInfo_GetScreenHeight)(const void *self);
    uint32_t (*RSScreenModeInfo_GetScreenRefreshRate)(const void *self);

    void    *RSUIDirector_Create_raw;
    void    *RSUIDirector_GetRSUIContext_raw;
    void     (*RSUIDirector_SendMessages)(void *self);

    void    *RSDisplayNode_Create_raw;
    void     (*RSDisplayNode_SetBootAnimation)(void *self, uint8_t val);
    void     (*RSNode_RemoveFromTree)(void *self);

    void    *RSSurfaceNode_Create_raw;
    void    *RSSurfaceNode_GetSurface_raw;
    void     (*RSSurfaceNode_SetBootAnimation)(void *self, uint8_t val);
    void     (*RSSurfaceNode_AttachToDisplay)(void *self, uint64_t screen_id);
    void     (*RSSurfaceNode_DetachToDisplay)(void *self, uint64_t screen_id);
    void     (*RSNode_SetBounds)(void *self, float x, float y, float w, float h);
    void     (*RSNode_SetFrame)(void *self, float x, float y, float w, float h);
    void     (*RSNode_SetPositionZ)(void *self, float z);
    void     (*RSNode_SetBackgroundColor)(void *self, uint32_t argb);
    void     (*RSNode_SetFrameGravity)(void *self, int32_t gravity);

    /* libsurface.z.so / libnative_window.so */
    void    *(*CreateNativeWindowFromSurface)(void *p_surface);
    void     (*DestoryNativeWindow)(void *nw);
    int32_t  (*NativeWindowHandleOpt)(void *nw, int code, ...);

    /* libdm_lite.z.so (optional) */
    void    *(*DisplayManagerLite_GetInstance)(void);
    void     (*DisplayManagerLite_NotifyBootAnimationFinished)(void *self);

    /* libEGL.so */
    EGLDisplay (*eglGetDisplay)(EGLNativeDisplayType dpy);
    EGLBoolean (*eglInitialize)(EGLDisplay dpy, EGLint *major, EGLint *minor);
    EGLBoolean (*eglBindAPI)(EGLenum api);
    EGLBoolean (*eglChooseConfig)(EGLDisplay dpy, const EGLint *attribs,
                                  EGLConfig *configs, EGLint cfg_size, EGLint *num_cfg);
    EGLSurface (*eglCreateWindowSurface)(EGLDisplay dpy, EGLConfig cfg,
                                         EGLNativeWindowType win, const EGLint *attribs);
    EGLContext (*eglCreateContext)(EGLDisplay dpy, EGLConfig cfg,
                                   EGLContext share, const EGLint *attribs);
    EGLBoolean (*eglMakeCurrent)(EGLDisplay dpy, EGLSurface draw,
                                 EGLSurface read, EGLContext ctx);
    EGLBoolean (*eglSwapInterval)(EGLDisplay dpy, EGLint interval);
    EGLBoolean (*eglSwapBuffers)(EGLDisplay dpy, EGLSurface surface);
    EGLBoolean (*eglDestroySurface)(EGLDisplay dpy, EGLSurface surface);
    EGLBoolean (*eglDestroyContext)(EGLDisplay dpy, EGLContext ctx);
    EGLBoolean (*eglTerminate)(EGLDisplay dpy);
    void      *(*eglGetProcAddress)(const char *procname);
} ohos_rt_t;

static void *try_dlopen_any(const char *const *names, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        void *h = dlopen(names[i], RTLD_NOW | RTLD_GLOBAL);
        if (h) return h;
    }
    return NULL;
}

static int resolve_ohos_runtime(ohos_rt_t *rt, char *err_buf, size_t err_cap)
{
    memset(rt, 0, sizeof(*rt));

    static const char *const k_beget[]   = { "libbegetutil.z.so", "/system/lib64/chipset-pub-sdk/libbegetutil.z.so" };
    static const char *const k_rsc[]     = { "librender_service_client.z.so", "/system/lib64/librender_service_client.z.so" };
    static const char *const k_rsb[]     = { "librender_service_base.z.so", "/system/lib64/librender_service_base.z.so" };
    static const char *const k_surf[]    = { "libsurface.z.so", "/system/lib64/platformsdk/libsurface.z.so", "libnative_window.so" };
    static const char *const k_dml[]     = { "libdm_lite.z.so", "/system/lib64/libdm_lite.z.so" };
    static const char *const k_egl[]     = { "libEGL.so", "/system/lib64/platformsdk/libEGL.so", "/system/lib64/libEGL.so" };
    static const char *const k_gles[]    = { "libGLESv3.so", "/system/lib64/platformsdk/libGLESv3.so", "/system/lib64/libGLESv3.so" };

    rt->h_beget     = try_dlopen_any(k_beget, 2);
    rt->h_rs_client = try_dlopen_any(k_rsc, 2);
    rt->h_rs_base   = try_dlopen_any(k_rsb, 2);
    rt->h_surface   = try_dlopen_any(k_surf, 3);
    rt->h_dm_lite   = try_dlopen_any(k_dml, 2);
    rt->h_egl       = try_dlopen_any(k_egl, 3);
    rt->h_gles      = try_dlopen_any(k_gles, 3);

    if (!rt->h_rs_client || !rt->h_surface || !rt->h_egl || !rt->h_gles) {
        snprintf(err_buf, err_cap, "dlopen fail rsc=%p surf=%p egl=%p gles=%p",
                 rt->h_rs_client, rt->h_surface, rt->h_egl, rt->h_gles);
        return -1;
    }

#define REQ_SYM(h, field, sym) do { \
    void *p_ = dlsym((h), (sym)); \
    if (!p_) p_ = dlsym(RTLD_DEFAULT, (sym)); \
    if (!p_) { \
        snprintf(err_buf, err_cap, "missing sym: %s", (sym)); \
        return -1; \
    } \
    memcpy(&rt->field, &p_, sizeof(p_)); \
} while (0)

#define OPT_SYM(h, field, sym) do { \
    void *p_ = (h) ? dlsym((h), (sym)) : NULL; \
    if (!p_) p_ = dlsym(RTLD_DEFAULT, (sym)); \
    if (p_) memcpy(&rt->field, &p_, sizeof(p_)); \
} while (0)

    OPT_SYM(rt->h_beget, GetParameter, "GetParameter");
    OPT_SYM(rt->h_beget, SetParameter, "SetParameter");

    REQ_SYM(rt->h_rs_client, RSInterfaces_GetInstance,
            "_ZN4OHOS5Rosen12RSInterfaces11GetInstanceEv");
    REQ_SYM(rt->h_rs_client, RSInterfaces_GetDefaultScreenId,
            "_ZN4OHOS5Rosen12RSInterfaces18GetDefaultScreenIdEv");
    OPT_SYM(rt->h_rs_client, RSInterfaces_GetScreenActiveMode_raw,
            "_ZN4OHOS5Rosen12RSInterfaces19GetScreenActiveModeEm");
    OPT_SYM(rt->h_rs_base, RSScreenModeInfo_GetScreenWidth,
            "_ZNK4OHOS5Rosen16RSScreenModeInfo14GetScreenWidthEv");
    OPT_SYM(rt->h_rs_base, RSScreenModeInfo_GetScreenHeight,
            "_ZNK4OHOS5Rosen16RSScreenModeInfo15GetScreenHeightEv");
    OPT_SYM(rt->h_rs_base, RSScreenModeInfo_GetScreenRefreshRate,
            "_ZNK4OHOS5Rosen16RSScreenModeInfo20GetScreenRefreshRateEv");

    REQ_SYM(rt->h_rs_client, RSUIDirector_Create_raw,
            "_ZN4OHOS5Rosen12RSUIDirector6CreateENS_4sptrINS_13IRemoteObjectEEENSt3__h10shared_ptrINS0_11RSUIContextEEE");
    REQ_SYM(rt->h_rs_client, RSUIDirector_GetRSUIContext_raw,
            "_ZNK4OHOS5Rosen12RSUIDirector14GetRSUIContextEv");
    REQ_SYM(rt->h_rs_client, RSUIDirector_SendMessages,
            "_ZN4OHOS5Rosen12RSUIDirector12SendMessagesEv");

    REQ_SYM(rt->h_rs_client, RSDisplayNode_Create_raw,
            "_ZN4OHOS5Rosen13RSDisplayNode6CreateERKNS0_19RSDisplayNodeConfigENSt3__h10shared_ptrINS0_11RSUIContextEEE");
    REQ_SYM(rt->h_rs_client, RSDisplayNode_SetBootAnimation,
            "_ZN4OHOS5Rosen13RSDisplayNode16SetBootAnimationEb");
    OPT_SYM(rt->h_rs_client, RSNode_RemoveFromTree,
            "_ZN4OHOS5Rosen6RSNode14RemoveFromTreeEv");

    REQ_SYM(rt->h_rs_client, RSSurfaceNode_Create_raw,
            "_ZN4OHOS5Rosen13RSSurfaceNode6CreateERKNS0_19RSSurfaceNodeConfigENS0_17RSSurfaceNodeTypeEbbNSt3__h10shared_ptrINS0_11RSUIContextEEE");
    REQ_SYM(rt->h_rs_client, RSSurfaceNode_GetSurface_raw,
            "_ZNK4OHOS5Rosen13RSSurfaceNode10GetSurfaceEv");
    REQ_SYM(rt->h_rs_client, RSSurfaceNode_SetBootAnimation,
            "_ZN4OHOS5Rosen13RSSurfaceNode16SetBootAnimationEb");
    REQ_SYM(rt->h_rs_client, RSSurfaceNode_AttachToDisplay,
            "_ZN4OHOS5Rosen13RSSurfaceNode15AttachToDisplayEm");
    OPT_SYM(rt->h_rs_client, RSSurfaceNode_DetachToDisplay,
            "_ZN4OHOS5Rosen13RSSurfaceNode15DetachToDisplayEm");
    REQ_SYM(rt->h_rs_client, RSNode_SetBounds,
            "_ZN4OHOS5Rosen6RSNode9SetBoundsEffff");
    REQ_SYM(rt->h_rs_client, RSNode_SetFrame,
            "_ZN4OHOS5Rosen6RSNode8SetFrameEffff");
    REQ_SYM(rt->h_rs_client, RSNode_SetPositionZ,
            "_ZN4OHOS5Rosen6RSNode12SetPositionZEf");
    REQ_SYM(rt->h_rs_client, RSNode_SetBackgroundColor,
            "_ZN4OHOS5Rosen6RSNode18SetBackgroundColorEj");
    REQ_SYM(rt->h_rs_client, RSNode_SetFrameGravity,
            "_ZN4OHOS5Rosen6RSNode15SetFrameGravityENS0_7GravityE");

    REQ_SYM(rt->h_surface, CreateNativeWindowFromSurface, "CreateNativeWindowFromSurface");
    OPT_SYM(rt->h_surface, DestoryNativeWindow, "DestoryNativeWindow");
    OPT_SYM(rt->h_surface, NativeWindowHandleOpt, "NativeWindowHandleOpt");
    if (!rt->NativeWindowHandleOpt) {
        OPT_SYM(rt->h_surface, NativeWindowHandleOpt, "OH_NativeWindow_NativeWindowHandleOpt");
    }

    OPT_SYM(rt->h_dm_lite, DisplayManagerLite_GetInstance,
            "_ZN4OHOS5Rosen18DisplayManagerLite11GetInstanceEv");
    OPT_SYM(rt->h_dm_lite, DisplayManagerLite_NotifyBootAnimationFinished,
            "_ZN4OHOS5Rosen18DisplayManagerLite27NotifyBootAnimationFinishedEv");

    REQ_SYM(rt->h_egl, eglGetDisplay,          "eglGetDisplay");
    REQ_SYM(rt->h_egl, eglInitialize,          "eglInitialize");
    OPT_SYM(rt->h_egl, eglBindAPI,             "eglBindAPI");
    REQ_SYM(rt->h_egl, eglChooseConfig,        "eglChooseConfig");
    REQ_SYM(rt->h_egl, eglCreateWindowSurface, "eglCreateWindowSurface");
    REQ_SYM(rt->h_egl, eglCreateContext,       "eglCreateContext");
    REQ_SYM(rt->h_egl, eglMakeCurrent,         "eglMakeCurrent");
    OPT_SYM(rt->h_egl, eglSwapInterval,        "eglSwapInterval");
    REQ_SYM(rt->h_egl, eglSwapBuffers,         "eglSwapBuffers");
    OPT_SYM(rt->h_egl, eglDestroySurface,      "eglDestroySurface");
    OPT_SYM(rt->h_egl, eglDestroyContext,      "eglDestroyContext");
    OPT_SYM(rt->h_egl, eglTerminate,           "eglTerminate");
    OPT_SYM(rt->h_egl, eglGetProcAddress,      "eglGetProcAddress");

#undef REQ_SYM
#undef OPT_SYM
    return 0;
}

static void *ohos_gl_loader(const char *name, void *user)
{
    ohos_rt_t *rt = (ohos_rt_t *)user;
    void *p = rt->h_gles ? dlsym(rt->h_gles, name) : NULL;
    if (!p && rt->eglGetProcAddress) p = rt->eglGetProcAddress(name);
    if (!p) p = dlsym(RTLD_DEFAULT, name);
    return p;
}

static int param_is_true(const ohos_rt_t *rt, const char *key)
{
    if (!rt->GetParameter) return 0;
    char val[64];
    memset(val, 0, sizeof(val));
    int rc = rt->GetParameter(key, "false", val, (uint32_t)sizeof(val));
    if (rc < 0) return 0;
    return (strcmp(val, "true") == 0 || strcmp(val, "1") == 0);
}

static void param_set_str(const ohos_rt_t *rt, const char *key, const char *val)
{
    if (rt->SetParameter) {
        (void)rt->SetParameter(key, val);
    }
}

static void maybe_exec_fallback(const char *fallback_exec, const char *reason)
{
    log_msg("init failure (%s)", reason ? reason : "unknown");
    if (fallback_exec && fallback_exec[0] && access(fallback_exec, X_OK) == 0) {
        log_msg("invoking fail-safe fallback: %s", fallback_exec);
        execl(fallback_exec, "bootanimation", (char *)NULL);
        log_msg("fallback exec failed errno=%d", errno);
    }
}
#endif /* __aarch64__ */

typedef enum {
    UNIOHOS_THEME_15TH_UNIOHOS      = 0,
    UNIOHOS_THEME_15TH_HMOS         = 1,
    UNIOHOS_THEME_UNIOHOS           = 2,
    UNIOHOS_THEME_HMOS              = 3,
    UNIOHOS_THEME_HYPEROS           = 4,
    UNIOHOS_THEME_15TH_FULL_UNIOHOS = 5
} uniohos_theme_id_t;

#define UNIOHOS_SPLASH_SYNC_FRAME 90u

static const char *theme_id_name(int id)
{
    switch (id) {
        case UNIOHOS_THEME_15TH_UNIOHOS:      return "15th-uniohos";
        case UNIOHOS_THEME_15TH_FULL_UNIOHOS: return "15th-full-uniohos";
        case UNIOHOS_THEME_15TH_HMOS:         return "15th-hmos";
        case UNIOHOS_THEME_UNIOHOS:           return "uniohos";
        case UNIOHOS_THEME_HMOS:              return "hmos";
        case UNIOHOS_THEME_HYPEROS:           return "hyperos";
        default:                              return "uniohos";
    }
}

static int parse_theme_name(const char *s, int *out_id)
{
    if (!s || !s[0] || !out_id) return -1;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') ++s;
    char tok[48];
    size_t n = 0;
    while (s[n] && s[n] != ' ' && s[n] != '\t' && s[n] != '\r' && s[n] != '\n' &&
           s[n] != '#' && n + 1u < sizeof(tok)) {
        char c = s[n];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        if (c == '_') c = '-';
        tok[n++] = c;
    }
    tok[n] = '\0';
    if (n == 0) return -1;

    if (strcmp(tok, "15th-uniohos") == 0 || strcmp(tok, "15th-wake-uniohos") == 0) {
        *out_id = UNIOHOS_THEME_15TH_UNIOHOS;
        return 0;
    }
    if (strcmp(tok, "15th-full-uniohos") == 0) {
        *out_id = UNIOHOS_THEME_15TH_FULL_UNIOHOS;
        return 0;
    }
    if (strcmp(tok, "15th-hmos") == 0 || strcmp(tok, "15th-harmonyos") == 0) {
        *out_id = UNIOHOS_THEME_15TH_HMOS;
        return 0;
    }
    if (strcmp(tok, "uniohos") == 0 || strcmp(tok, "uniohos-74") == 0) {
        *out_id = UNIOHOS_THEME_UNIOHOS;
        return 0;
    }
    if (strcmp(tok, "hmos") == 0 || strcmp(tok, "harmonyos") == 0) {
        *out_id = UNIOHOS_THEME_HMOS;
        return 0;
    }
    if (strcmp(tok, "hyperos") == 0 || strcmp(tok, "os4") == 0) {
        *out_id = UNIOHOS_THEME_HYPEROS;
        return 0;
    }
    return -1;
}

static int read_theme_conf_file(const char *path, int *out_id)
{
    if (!path || !path[0] || !out_id) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[256];
    ssize_t r = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (r <= 0) return -1;
    buf[r] = '\0';

    const char *p = buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        if (*p == '#') {
            while (*p && *p != '\n') ++p;
            continue;
        }
        return parse_theme_name(p, out_id);
    }
    return -1;
}

static inline float smooth_01(float x)
{
    if (x <= 0.0f) return 0.0f;
    if (x >= 1.0f) return 1.0f;
    return x * x * (3.0f - 2.0f * x);
}

static double default_min_duration_for_theme(int theme_id)
{
    switch (theme_id) {
        case UNIOHOS_THEME_15TH_UNIOHOS:      return 4.65;
        case UNIOHOS_THEME_15TH_FULL_UNIOHOS: return 5.40;
        case UNIOHOS_THEME_15TH_HMOS:         return 4.85;
        case UNIOHOS_THEME_HMOS:              return 4.00;
        case UNIOHOS_THEME_HYPEROS:           return 3.75;
        case UNIOHOS_THEME_UNIOHOS:
        default:                              return 2.90;
    }
}

typedef struct {
    double anim_t;
    double min_dur;
    double wall_elapsed;
    double max_duration;
    int    boot_done;
    int    launcher_ready;
    int    lockscreen_ready;
    int    huks_ready;
    int    useriam_ready;
    int    sent_finished_early;
} bootanim_exit_input_t;

typedef struct {
    int auth_ready;
    int fail_open;
    int unlock_finished_barrier;
    int enter_exit;
} bootanim_exit_decision_t;

/* Module #02.2 dual-event exit barrier:
 * Require bootevent.huksService.ready && bootevent.useriam.fwkready before unlocking
 * bootevent.bootanimation.finished=true or entering silky exit, while retaining the
 * wall_elapsed >= max_duration - 1.5s Fail-Open anti-deadlock guard.
 */
static bootanim_exit_decision_t evaluate_exit_barrier(const bootanim_exit_input_t *in)
{
    bootanim_exit_decision_t d;
    memset(&d, 0, sizeof(d));
    if (!in) return d;

    const double fail_open_at = (in->max_duration > 1.5) ? (in->max_duration - 1.5) : in->max_duration;
    d.auth_ready = (in->huks_ready != 0 && in->useriam_ready != 0) ? 1 : 0;
    d.fail_open  = (in->wall_elapsed >= fail_open_at) ? 1 : 0;

    if (!in->sent_finished_early) {
        if (d.fail_open) {
            d.unlock_finished_barrier = 1;
        } else if (in->anim_t >= in->min_dur && d.auth_ready &&
                   (in->boot_done || (in->launcher_ready && in->lockscreen_ready))) {
            d.unlock_finished_barrier = 1;
        }
    }

    if (d.fail_open || in->wall_elapsed >= in->max_duration ||
        (in->boot_done && d.auth_ready && in->anim_t >= in->min_dur)) {
        d.enter_exit = 1;
    }
    return d;
}

typedef struct {
    uniohos_config_t scene;
    const char *wordmark_path;
    const char *asset_dir;
    const char *fallback_exec;
    int    theme_id;
    int    theme_explicit;
    int    min_dur_explicit;
    int    target_fps;     /* 0 = auto from screen mode (clamped 60..120) */
    double min_duration;   /* seconds before allowing exit */
    double max_duration;   /* hard watchdog timeout */
    double exit_duration;  /* silky spatial defocus fade-out duration */
    int    self_test;
} cli_opts_t;

static int parse_cli(int argc, char **argv, cli_opts_t *opt)
{
    memset(opt, 0, sizeof(*opt));
    uniohos_config_default(&opt->scene);
    opt->wordmark_path = "/sys_prod/etc/bootanimation/uniohos_wordmark.sdf";
    opt->asset_dir     = "/sys_prod/etc/bootanimation";
    opt->fallback_exec = "/sys_prod/etc/bootanimation/bootanimation-real.bak";
    opt->theme_id      = UNIOHOS_THEME_UNIOHOS;
    opt->target_fps    = 0;
    opt->min_duration  = 2.90;
    opt->max_duration  = 45.0;
    opt->exit_duration = 0.45;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--self-test") == 0) {
            opt->self_test = 1;
        } else if (strcmp(argv[i], "--wordmark") == 0 && i + 1 < argc) {
            opt->wordmark_path = argv[++i];
        } else if (strcmp(argv[i], "--asset-dir") == 0 && i + 1 < argc) {
            opt->asset_dir = argv[++i];
        } else if (strcmp(argv[i], "--theme") == 0 && i + 1 < argc) {
            int tid = UNIOHOS_THEME_15TH_UNIOHOS;
            if (parse_theme_name(argv[++i], &tid) == 0) {
                opt->theme_id = tid;
                opt->theme_explicit = 1;
            }
        } else if (strcmp(argv[i], "--zoom") == 0 && i + 1 < argc) {
            float z = (float)atof(argv[++i]);
            if (z >= 0.25f && z <= 1.50f) opt->scene.zoom_scale = z;
        } else if (strcmp(argv[i], "--fallback-exec") == 0 && i + 1 < argc) {
            opt->fallback_exec = argv[++i];
        } else if (strcmp(argv[i], "--fps") == 0 && i + 1 < argc) {
            opt->target_fps = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--speed") == 0 && i + 1 < argc) {
            opt->scene.speed = (float)atof(argv[++i]);
        } else if (strcmp(argv[i], "--min-duration") == 0 && i + 1 < argc) {
            opt->min_duration = atof(argv[++i]);
            opt->min_dur_explicit = 1;
        } else if (strcmp(argv[i], "--max-duration") == 0 && i + 1 < argc) {
            opt->max_duration = atof(argv[++i]);
        } else if (strcmp(argv[i], "--exit-duration") == 0 && i + 1 < argc) {
            opt->exit_duration = atof(argv[++i]);
        } else if (strcmp(argv[i], "--demo") == 0 && i + 1 < argc) {
            int d = atoi(argv[++i]);
            if (d >= 0 && d <= 2) opt->scene.demo_id = d;
        } else if (strcmp(argv[i], "--palette") == 0 && i + 1 < argc) {
            const char *p = argv[++i];
            if (strcmp(p, "silicon") == 0) opt->scene.palette_id = UNIOHOS_PALETTE_SILICON;
            else if (strcmp(p, "open") == 0) opt->scene.palette_id = UNIOHOS_PALETTE_OPEN;
            else opt->scene.palette_id = UNIOHOS_PALETTE_HARMONY;
        }
    }
    return 0;
}

static int run_self_test(const cli_opts_t *opt)
{
    uniohos_wordmark_atlas_t atlas;
    if (uniohos_wordmark_load_file(opt->wordmark_path, &atlas) != 0) {
        if (uniohos_wordmark_synth_builtin(&atlas) != 0) {
            fprintf(stderr, "SELF_TEST_FAIL: wordmark synth failed\n");
            return 1;
        }
    }
    uniohos_scene_state_t s0, s1, s2;
    uniohos_solve_scene(&opt->scene, 0.0, 0.0, atlas.base_x_upm, &s0);
    uniohos_solve_scene(&opt->scene, 1.54, 0.0, atlas.base_x_upm, &s1);
    uniohos_solve_scene(&opt->scene, 3.15, 0.5, atlas.base_x_upm, &s2);

    uint8_t sso[24];
    make_libcxx_sso(sso, "BootAnimationNode");
    rs_display_node_config_t dcfg_test;
    memset(&dcfg_test, 0, sizeof(dcfg_test));
    dcfg_test.screen_id = 0ull;
    dcfg_test.mirror_source_rotation = 4u;
    int tp0 = -1, tp_full = -1, tp1 = -1, tp2 = -1, tp_bad = -1;
    int theme_parse_ok = (parse_theme_name("15th-uniohos", &tp0) == 0 && tp0 == UNIOHOS_THEME_15TH_UNIOHOS) &&
                         (parse_theme_name("15th-wake-uniohos", &tp0) == 0 && tp0 == UNIOHOS_THEME_15TH_UNIOHOS) &&
                         (parse_theme_name("15th-full-uniohos", &tp_full) == 0 &&
                          tp_full == UNIOHOS_THEME_15TH_FULL_UNIOHOS) &&
                         (parse_theme_name("hmos", &tp1) == 0 && tp1 == UNIOHOS_THEME_HMOS) &&
                         (parse_theme_name("hyperos", &tp2) == 0 && tp2 == UNIOHOS_THEME_HYPEROS) &&
                         (strcmp(theme_id_name(tp0), "15th-uniohos") == 0) &&
                         (strcmp(theme_id_name(tp_full), "15th-full-uniohos") == 0) &&
                         (read_theme_conf_file("/nonexistent_bootanim_theme.conf", &tp_bad) == -1) &&
                         (fabsf(smooth_01(0.5f) - 0.5f) < 1e-5f) &&
                         (default_min_duration_for_theme(tp0) > 4.5 && default_min_duration_for_theme(tp0) < 5.0) &&
                         (default_min_duration_for_theme(tp_full) > 5.0) &&
                         (default_min_duration_for_theme(UNIOHOS_THEME_UNIOHOS) > 2.8 &&
                          default_min_duration_for_theme(UNIOHOS_THEME_UNIOHOS) < 3.1) &&
                         (opt->theme_explicit || opt->theme_id == UNIOHOS_THEME_UNIOHOS) &&
                         (fabsf(opt->scene.speed - 0.65f) < 1e-4f) &&
                         (fabsf(s0.zoom_scale - opt->scene.zoom_scale) < 1e-4f);
    /* Module #02.2 dual-event exit barrier unit checks */
    bootanim_exit_input_t eb_base = {
        .anim_t = 3.20, .min_dur = 2.90,
        .wall_elapsed = 8.0, .max_duration = 45.0,
        .boot_done = 0, .launcher_ready = 1, .lockscreen_ready = 1,
        .huks_ready = 0, .useriam_ready = 0, .sent_finished_early = 0,
    };
    bootanim_exit_decision_t d_no_both = evaluate_exit_barrier(&eb_base);
    bootanim_exit_input_t eb_only_huks = eb_base;
    eb_only_huks.huks_ready = 1;
    eb_only_huks.boot_done = 1;
    bootanim_exit_decision_t d_only_huks = evaluate_exit_barrier(&eb_only_huks);
    bootanim_exit_input_t eb_only_iam = eb_base;
    eb_only_iam.useriam_ready = 1;
    eb_only_iam.boot_done = 1;
    bootanim_exit_decision_t d_only_iam = evaluate_exit_barrier(&eb_only_iam);
    bootanim_exit_input_t eb_too_early = eb_base;
    eb_too_early.anim_t = 2.50;
    eb_too_early.boot_done = 1;
    eb_too_early.huks_ready = 1;
    eb_too_early.useriam_ready = 1;
    bootanim_exit_decision_t d_too_early = evaluate_exit_barrier(&eb_too_early);
    bootanim_exit_input_t eb_unlock = eb_base;
    eb_unlock.huks_ready = 1;
    eb_unlock.useriam_ready = 1;
    bootanim_exit_decision_t d_unlock = evaluate_exit_barrier(&eb_unlock);
    bootanim_exit_input_t eb_exit = eb_unlock;
    eb_exit.boot_done = 1;
    eb_exit.sent_finished_early = 1;
    bootanim_exit_decision_t d_exit = evaluate_exit_barrier(&eb_exit);
    bootanim_exit_input_t eb_pre_fo = eb_base;
    eb_pre_fo.wall_elapsed = 43.40;
    bootanim_exit_decision_t d_pre_fo = evaluate_exit_barrier(&eb_pre_fo);
    bootanim_exit_input_t eb_fo = eb_base;
    eb_fo.anim_t = 1.00;
    eb_fo.launcher_ready = 0;
    eb_fo.lockscreen_ready = 0;
    eb_fo.wall_elapsed = 43.50;
    bootanim_exit_decision_t d_fo = evaluate_exit_barrier(&eb_fo);

    int exit_barrier_ok =
        (!d_no_both.auth_ready && !d_no_both.unlock_finished_barrier && !d_no_both.enter_exit) &&
        (!d_only_huks.auth_ready && !d_only_huks.unlock_finished_barrier && !d_only_huks.enter_exit) &&
        (!d_only_iam.auth_ready && !d_only_iam.unlock_finished_barrier && !d_only_iam.enter_exit) &&
        (d_too_early.auth_ready && !d_too_early.unlock_finished_barrier && !d_too_early.enter_exit) &&
        (d_unlock.auth_ready && d_unlock.unlock_finished_barrier && !d_unlock.enter_exit) &&
        (d_exit.auth_ready && !d_exit.unlock_finished_barrier && d_exit.enter_exit) &&
        (!d_pre_fo.fail_open && !d_pre_fo.unlock_finished_barrier && !d_pre_fo.enter_exit) &&
        (d_fo.fail_open && d_fo.unlock_finished_barrier && d_fo.enter_exit);

    int ok = (sso[0] == (uint8_t)(17u << 1)) &&
             (memcmp(sso + 1, "BootAnimationNode", 18u) == 0) &&
             (sizeof(dcfg_test) == 40u) &&
             (dcfg_test.mirror_source_rotation == 4u) &&
             theme_parse_ok &&
             exit_barrier_ok &&
             (s0.ring_alpha == 0.0f) &&
             (s1.flash_amp > 0.9f) &&
             (s2.fluid_amp > 0.9f) &&
             (s2.exit_alpha < 0.6f && s2.exit_alpha > 0.4f);
    printf("UNIOHOS_NATIVE_BOOTANIM_SELF_TEST=%s atlas=%ux%u from_file=%d zoom=%.2f speed=%.2f exit_barrier=%d flash=%.3f fluid=%.3f\n",
           ok ? "PASS" : "FAIL", atlas.atlas_w, atlas.atlas_h, atlas.from_file,
           s0.zoom_scale, opt->scene.speed, exit_barrier_ok, s1.flash_amp, s2.fluid_amp);
    uniohos_wordmark_free(&atlas);
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    cli_opts_t opt;
    parse_cli(argc, argv, &opt);
    if (opt.self_test) {
        return run_self_test(&opt);
    }

#if !defined(__aarch64__)
    fprintf(stderr, "uniohos-bootanim OHOS runtime requires AArch64; use --self-test on host.\n");
    return 2;
#else
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);

    ohos_rt_t rt;
    char err_buf[256];
    memset(err_buf, 0, sizeof(err_buf));
    if (resolve_ohos_runtime(&rt, err_buf, sizeof(err_buf)) != 0) {
        maybe_exec_fallback(opt.fallback_exec, err_buf);
        return 1;
    }

    /* 1. Wait for render_service readiness (up to 15s, matching bootanimation-real) */
    for (int wait_i = 0; wait_i < 750 && !g_stop_req; ++wait_i) {
        if (param_is_true(&rt, "bootevent.renderservice.ready")) break;
        sleep_ms(20);
    }

    param_set_str(&rt, "bootevent.bootanimation.started", "true");

    /* 2. Query active screen & native resolution / refresh rate */
    void *rsi = rt.RSInterfaces_GetInstance();
    if (!rsi) {
        maybe_exec_fallback(opt.fallback_exec, "RSInterfaces::GetInstance null");
        return 1;
    }
    uint64_t screen_id = INVALID_SCREEN_ID;
    for (int wait_i = 0; wait_i < 250 && !g_stop_req; ++wait_i) {
        screen_id = rt.RSInterfaces_GetDefaultScreenId(rsi);
        if (screen_id != INVALID_SCREEN_ID) break;
        sleep_ms(20);
    }
    if (screen_id == INVALID_SCREEN_ID) screen_id = 0ull;

    int screen_w = 1440;
    int screen_h = 3200;
    int screen_hz = 120;
    if (rt.RSInterfaces_GetScreenActiveMode_raw &&
        rt.RSScreenModeInfo_GetScreenWidth &&
        rt.RSScreenModeInfo_GetScreenHeight) {
        rs_screen_mode_box_t mode_box;
        memset(&mode_box, 0, sizeof(mode_box));
        aarch64_call_x8_2(rt.RSInterfaces_GetScreenActiveMode_raw, &mode_box, rsi, screen_id);
        int32_t mw = rt.RSScreenModeInfo_GetScreenWidth(&mode_box);
        int32_t mh = rt.RSScreenModeInfo_GetScreenHeight(&mode_box);
        uint32_t mhz = rt.RSScreenModeInfo_GetScreenRefreshRate
            ? rt.RSScreenModeInfo_GetScreenRefreshRate(&mode_box)
            : 120u;
        if (mw >= 320 && mw <= 8192 && mh >= 320 && mh <= 8192) {
            screen_w = (int)mw;
            screen_h = (int)mh;
        }
        if (mhz >= 30u && mhz <= 240u) {
            screen_hz = (int)mhz;
        }
    }
    int target_fps = (opt.target_fps >= 30 && opt.target_fps <= 240) ? opt.target_fps : screen_hz;
    log_msg("screen_id=%llu mode=%dx%d@%dHz target_fps=%d",
            (unsigned long long)screen_id, screen_w, screen_h, screen_hz, target_fps);

    /* 3. Create RSUIDirector + BootAnimation RSSurfaceNode */
    ohos_sptr_t null_sptr = { NULL };
    rs_shared_ptr_t null_sp = { NULL, NULL };
    rs_shared_ptr_t director = { NULL, NULL };
    aarch64_call_x8_2(rt.RSUIDirector_Create_raw, &director, &null_sptr, (uint64_t)(uintptr_t)&null_sp);
    if (!director.ptr) {
        maybe_exec_fallback(opt.fallback_exec, "RSUIDirector::Create null");
        return 1;
    }

    rs_shared_ptr_t ui_ctx = { NULL, NULL };
    aarch64_call_x8_1(rt.RSUIDirector_GetRSUIContext_raw, &ui_ctx, director.ptr);

    /* Create bootanimation RSDisplayNode before RSSurfaceNode::AttachToDisplay (matching
     * stock bootanimation-real 0x17744..0x17958) so BootAnimationNode is on the RS render
     * tree immediately at coldboot t=26.8s before com.ohos.sceneboard starts at t=37s.
     */
    rs_display_node_config_t dcfg;
    memset(&dcfg, 0, sizeof(dcfg));
    dcfg.screen_id = screen_id;
    dcfg.mirror_source_rotation = 4u;

    rs_shared_ptr_t ui_ctx_disp = ui_ctx;
    rs_shared_ptr_addref(ui_ctx_disp);

    rs_shared_ptr_t display_node = { NULL, NULL };
    aarch64_call_x8_2(rt.RSDisplayNode_Create_raw,
                      &display_node,
                      &dcfg,
                      (uint64_t)(uintptr_t)&ui_ctx_disp);
    if (display_node.ptr) {
        rt.RSNode_SetFrame(display_node.ptr, 0.0f, 0.0f, (float)screen_w, (float)screen_h);
        rt.RSNode_SetBounds(display_node.ptr, 0.0f, 0.0f, (float)screen_w, (float)screen_h);
        rt.RSDisplayNode_SetBootAnimation(display_node.ptr, 1u);
        rt.RSNode_SetBackgroundColor(display_node.ptr, 0xFF000000u);
        rt.RSUIDirector_SendMessages(director.ptr);
        log_msg("created RSDisplayNode ptr=%p screen_id=%llu bootanim=1",
                display_node.ptr, (unsigned long long)screen_id);
    }

    rs_surface_node_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    make_libcxx_sso(cfg.surface_node_name_sso, "BootAnimationNode");
    cfg.flag_48 = 1u;

    rs_shared_ptr_t ui_ctx_arg = ui_ctx;
    rs_shared_ptr_addref(ui_ctx_arg);

    rs_shared_ptr_t surface_node = { NULL, NULL };
    aarch64_call_x8_create_surface_node(rt.RSSurfaceNode_Create_raw,
                                        &surface_node,
                                        &cfg,
                                        3u, /* SELF_DRAWING_WINDOW_NODE */
                                        1u, /* isWindow = true */
                                        0u, /* isTextureExport = false */
                                        &ui_ctx_arg);
    if (!surface_node.ptr) {
        maybe_exec_fallback(opt.fallback_exec, "RSSurfaceNode::Create null");
        return 1;
    }

    rt.RSNode_SetBounds(surface_node.ptr, 0.0f, 0.0f, (float)screen_w, (float)screen_h);
    rt.RSNode_SetFrame(surface_node.ptr, 0.0f, 0.0f, (float)screen_w, (float)screen_h);
    rt.RSNode_SetPositionZ(surface_node.ptr, 1000000.0f);
    rt.RSNode_SetBackgroundColor(surface_node.ptr, 0xFF000000u);
    rt.RSNode_SetFrameGravity(surface_node.ptr, 10); /* Gravity::RESIZE */
    rt.RSSurfaceNode_SetBootAnimation(surface_node.ptr, 1u);
    rt.RSUIDirector_SendMessages(director.ptr);
    rt.RSSurfaceNode_AttachToDisplay(surface_node.ptr, screen_id);
    rt.RSUIDirector_SendMessages(director.ptr);

    /* 4. Acquire OHNativeWindow from RSSurfaceNode::GetSurface() */
    ohos_sptr_t surf_sptr = { NULL };
    aarch64_call_x8_1(rt.RSSurfaceNode_GetSurface_raw, &surf_sptr, surface_node.ptr);
    if (!surf_sptr.ptr) {
        maybe_exec_fallback(opt.fallback_exec, "RSSurfaceNode::GetSurface null");
        return 1;
    }

    void *nw = rt.CreateNativeWindowFromSurface(&surf_sptr);
    if (!nw) {
        maybe_exec_fallback(opt.fallback_exec, "CreateNativeWindowFromSurface null");
        return 1;
    }
    if (rt.NativeWindowHandleOpt) {
        (void)rt.NativeWindowHandleOpt(nw, OH_NW_SET_BUFFER_GEOMETRY, screen_w, screen_h);
        (void)rt.NativeWindowHandleOpt(nw, OH_NW_SET_FORMAT, OH_NW_FMT_RGBA_8888);
        (void)rt.NativeWindowHandleOpt(nw, OH_NW_SET_USAGE,
                                       (uint64_t)(OH_USAGE_HW_RENDER | OH_USAGE_HW_TEXTURE | OH_USAGE_MEM_DMA));
    }

    /* 5. Initialize EGL 1.4 + OpenGL ES 3.0 on OHNativeWindow */
    EGLDisplay dpy = rt.eglGetDisplay(EGL_DEFAULT_DISPLAY);
    EGLint maj = 0, min = 0;
    if (dpy == EGL_NO_DISPLAY || !rt.eglInitialize(dpy, &maj, &min)) {
        maybe_exec_fallback(opt.fallback_exec, "eglInitialize failed");
        return 1;
    }
    if (rt.eglBindAPI) (void)rt.eglBindAPI(EGL_OPENGL_ES_API);

    static const EGLint cfg_attribs[] = {
        EGL_SURFACE_TYPE,    EGL_WINDOW_BIT,
        EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT,
        EGL_RED_SIZE,        8,
        EGL_GREEN_SIZE,      8,
        EGL_BLUE_SIZE,       8,
        EGL_ALPHA_SIZE,      8,
        EGL_NONE
    };
    EGLConfig egl_cfg = NULL;
    EGLint num_cfg = 0;
    if (!rt.eglChooseConfig(dpy, cfg_attribs, &egl_cfg, 1, &num_cfg) || num_cfg < 1) {
        maybe_exec_fallback(opt.fallback_exec, "eglChooseConfig failed");
        return 1;
    }

    EGLSurface egl_surf = rt.eglCreateWindowSurface(dpy, egl_cfg, (EGLNativeWindowType)nw, NULL);
    if (egl_surf == EGL_NO_SURFACE) {
        maybe_exec_fallback(opt.fallback_exec, "eglCreateWindowSurface failed");
        return 1;
    }

    static const EGLint ctx_attribs[] = {
        EGL_CONTEXT_CLIENT_VERSION, 3,
        EGL_NONE
    };
    EGLContext egl_ctx = rt.eglCreateContext(dpy, egl_cfg, EGL_NO_CONTEXT, ctx_attribs);
    if (egl_ctx == EGL_NO_CONTEXT || !rt.eglMakeCurrent(dpy, egl_surf, egl_surf, egl_ctx)) {
        maybe_exec_fallback(opt.fallback_exec, "eglCreateContext/MakeCurrent failed");
        return 1;
    }
    if (rt.eglSwapInterval) (void)rt.eglSwapInterval(dpy, 1);

    /* 6. Load SDF Wordmark Atlas (file or independent builtin) + Compile GLES3 Shaders */
    uniohos_wordmark_atlas_t atlas;
    if (uniohos_wordmark_load_file(opt.wordmark_path, &atlas) != 0) {
        log_msg("wordmark file not found (%s); using independent builtin SDF", opt.wordmark_path);
        if (uniohos_wordmark_synth_builtin(&atlas) != 0) {
            maybe_exec_fallback(opt.fallback_exec, "wordmark synth failed");
            return 1;
        }
    } else {
        log_msg("loaded wordmark SDF atlas %ux%u from %s", atlas.atlas_w, atlas.atlas_h, opt.wordmark_path);
    }

    uniohos_gles_renderer_t *renderer = uniohos_gles_create(
        ohos_gl_loader, &rt, &atlas, err_buf, (uint32_t)sizeof(err_buf));
    if (!renderer) {
        uniohos_wordmark_free(&atlas);
        maybe_exec_fallback(opt.fallback_exec, err_buf);
        return 1;
    }

    /* 6b. Resolve active bootanimation theme (CLI -> bootevent param -> sys_prod conf -> default) */
    int active_theme = opt.theme_id;
    if (!opt.theme_explicit) {
        int tid = active_theme;
        int resolved = 0;
        if (rt.GetParameter) {
            char tval[64];
            memset(tval, 0, sizeof(tval));
            if (rt.GetParameter("bootevent.bootanimation.theme", "", tval, (uint32_t)sizeof(tval)) > 0 &&
                parse_theme_name(tval, &tid) == 0) {
                active_theme = tid;
                resolved = 1;
            }
        }
        if (!resolved) {
            char cpath[256];
            snprintf(cpath, sizeof(cpath), "%s/bootanim_theme.conf", opt.asset_dir);
            if (read_theme_conf_file(cpath, &tid) == 0) {
                active_theme = tid;
            } else if (read_theme_conf_file("/sys_prod/etc/bootanimation_themes/bootanim_theme.conf", &tid) == 0) {
                active_theme = tid;
            } else if (read_theme_conf_file("/sys_prod/etc/bootanimation/bootanim_theme.conf", &tid) == 0) {
                active_theme = tid;
            }
        }
    }

    uniohos_uobp_pack_t pack_intro;
    uniohos_uobp_pack_t pack_main;
    memset(&pack_intro, 0, sizeof(pack_intro));
    memset(&pack_main, 0, sizeof(pack_main));
    int has_intro = 0;
    int has_main  = 0;

    const int need_intro = (active_theme == UNIOHOS_THEME_15TH_UNIOHOS ||
                            active_theme == UNIOHOS_THEME_15TH_FULL_UNIOHOS ||
                            active_theme == UNIOHOS_THEME_15TH_HMOS ||
                            active_theme == UNIOHOS_THEME_HYPEROS);
    const char *main_uobp_name = NULL;
    if (active_theme == UNIOHOS_THEME_15TH_HMOS || active_theme == UNIOHOS_THEME_HMOS) {
        main_uobp_name = "part_hmos_stardust_120fps.uobp";
    } else if (active_theme == UNIOHOS_THEME_HYPEROS) {
        main_uobp_name = "part_hyperos_loop_120fps.uobp";
    }

    const char *search_dirs[3] = {
        opt.asset_dir,
        "/sys_prod/etc/bootanimation_themes",
        "/sys_prod/etc/bootanimation"
    };
    if (need_intro) {
        for (int di = 0; di < 3 && !has_intro; ++di) {
            char upath[320];
            snprintf(upath, sizeof(upath), "%s/part_15th_120fps.uobp", search_dirs[di]);
            if (uniohos_uobp_load(upath, &pack_intro) == 0) {
                has_intro = 1;
                log_msg("loaded intro UOB1 %ux%u@%ufps frames=%u from %s",
                        pack_intro.canvas_w, pack_intro.canvas_h, pack_intro.fps,
                        pack_intro.total_frames, upath);
            }
        }
    }
    if (main_uobp_name) {
        for (int di = 0; di < 3 && !has_main; ++di) {
            char upath[320];
            snprintf(upath, sizeof(upath), "%s/%s", search_dirs[di], main_uobp_name);
            if (uniohos_uobp_load(upath, &pack_main) == 0) {
                has_main = 1;
                log_msg("loaded main UOB1 %ux%u@%ufps frames=%u from %s",
                        pack_main.canvas_w, pack_main.canvas_h, pack_main.fps,
                        pack_main.total_frames, upath);
            }
        }
    }

    if ((need_intro && !has_intro) || (main_uobp_name && !has_main)) {
        log_msg("theme '%s' UOB1 asset absent (intro=%d main=%d); falling back to procedural 'uniohos' 74%%",
                theme_id_name(active_theme), has_intro, has_main);
        uniohos_uobp_free(&pack_intro);
        uniohos_uobp_free(&pack_main);
        has_intro = 0;
        has_main = 0;
        active_theme = UNIOHOS_THEME_UNIOHOS;
    }

    double min_dur = opt.min_dur_explicit ? opt.min_duration : default_min_duration_for_theme(active_theme);

    /* zero-jump wake sync: composer_vdi cold-boot splash holds Frame 90 (t=0.750s)
     * across ~24.5s..28.0s; default 15th-* themes start Frame 0 at exact Frame 90 so the
     * 3.5s static metallic emblem wakes directly into the 90..174 specular highlight sweep!
     */
    const int intro_wake_sync = (active_theme != UNIOHOS_THEME_15TH_FULL_UNIOHOS);
    uint32_t intro_start_frame = 0u;
    double   intro_start_sec   = 0.0;
    if (has_intro && intro_wake_sync && pack_intro.total_frames > UNIOHOS_SPLASH_SYNC_FRAME) {
        intro_start_frame = UNIOHOS_SPLASH_SYNC_FRAME;
        intro_start_sec   = (double)intro_start_frame /
                            (double)(pack_intro.fps > 0u ? pack_intro.fps : 120u);
    }

    /* 7. Present Frame 0 and signal bootevent.bootanimation.ready */
    uniohos_scene_state_t st;
    if (active_theme == UNIOHOS_THEME_UNIOHOS) {
        uniohos_solve_scene(&opt.scene, 0.0, 0.0, atlas.base_x_upm, &st);
        uniohos_gles_render(renderer, screen_w, screen_h, &st, &atlas);
    } else if (has_intro) {
        uniohos_gles_render_uobp(renderer, screen_w, screen_h, &pack_intro, intro_start_frame, 1.0f);
    } else if (has_main) {
        uniohos_gles_render_uobp(renderer, screen_w, screen_h, &pack_main, 0u, 1.0f);
    } else {
        uniohos_gles_clear_black(renderer, screen_w, screen_h);
    }
    (void)rt.eglSwapBuffers(dpy, egl_surf);
    param_set_str(&rt, "bootevent.bootanimation.ready", "true");
    log_msg("native GLES3 120Hz bootanimation active theme=%s intro_f0=%u zoom=%.2f min_dur=%.2fs (EGL %d.%d)",
            theme_id_name(active_theme), intro_start_frame, opt.scene.zoom_scale, min_dur, (int)maj, (int)min);

    /* 8. Hardware-VBlank-Paced 120Hz Loop (single pacer via eglSwapInterval(1), dt <= 1/30s) */
    const double t0 = mono_sec();
    double prev_swap_t = t0;
    double anim_t = 0.0;
    double exit_elapsed = 0.0;
    const double min_frame_sec = 0.003; /* guard only when compositor does not block VBlank */
    const int    fallback_sleep_ms = (target_fps > 0) ? (1000 / target_fps) : 8;

    uint64_t frames = 1u;
    int exiting = 0;
    int sent_finished_early = 0;

    while (!g_stop_req) {
        const double wall_elapsed = prev_swap_t - t0;

        if (!exiting && (sent_finished_early || (frames % 10u) == 0u)) {
            int boot_done = param_is_true(&rt, "bootevent.boot.completed");
            int launcher_ready = param_is_true(&rt, "bootevent.launcher.ready");
            int lockscreen_ready = param_is_true(&rt, "bootevent.lockscreen.ready");
            int huks_ready = param_is_true(&rt, "bootevent.huksService.ready");
            int useriam_ready = param_is_true(&rt, "bootevent.useriam.fwkready");
            bootanim_exit_input_t ein = {
                .anim_t              = anim_t,
                .min_dur             = min_dur,
                .wall_elapsed        = wall_elapsed,
                .max_duration        = opt.max_duration,
                .boot_done           = boot_done,
                .launcher_ready      = launcher_ready,
                .lockscreen_ready    = lockscreen_ready,
                .huks_ready          = huks_ready,
                .useriam_ready       = useriam_ready,
                .sent_finished_early = sent_finished_early,
            };
            bootanim_exit_decision_t edec = evaluate_exit_barrier(&ein);
            if (edec.unlock_finished_barrier) {
                param_set_str(&rt, "bootevent.bootanimation.finished", "true");
                sent_finished_early = 1;
                log_msg("unlocked init barrier bootevent.bootanimation.finished=true anim=%.2fs wall=%.2fs huks=%d useriam=%d fail_open=%d",
                        anim_t, wall_elapsed, huks_ready, useriam_ready, edec.fail_open);
                if (!boot_done) {
                    boot_done = param_is_true(&rt, "bootevent.boot.completed");
                    ein.boot_done = boot_done;
                    ein.sent_finished_early = sent_finished_early;
                    edec = evaluate_exit_barrier(&ein);
                }
            }
            if (edec.enter_exit) {
                exiting = 1;
                exit_elapsed = 0.0;
                log_msg("entering silky exit theme=%s anim=%.2fs wall=%.2fs frames=%llu boot_done=%d huks=%d useriam=%d fail_open=%d",
                        theme_id_name(active_theme), anim_t, wall_elapsed,
                        (unsigned long long)frames, boot_done, huks_ready, useriam_ready, edec.fail_open);
            }
        }

        double exit_prog = 0.0;
        if (exiting) {
            exit_prog = (opt.exit_duration > 0.01) ? (exit_elapsed / opt.exit_duration) : 1.0;
            if (exit_prog >= 1.0) break;
        }
        const float exit_vis = 1.0f - smooth_01((float)exit_prog);

        if (active_theme == UNIOHOS_THEME_UNIOHOS) {
            const double story_t = anim_t * (double)opt.scene.speed;
            uniohos_solve_scene(&opt.scene, story_t, exit_prog, atlas.base_x_upm, &st);
            uniohos_gles_render(renderer, screen_w, screen_h, &st, &atlas);
        } else if (active_theme == UNIOHOS_THEME_HMOS) {
            uint32_t fidx = uniohos_uobp_map_time(&pack_main, anim_t, NULL);
            uniohos_gles_render_uobp(renderer, screen_w, screen_h, &pack_main, fidx, exit_vis);
        } else {
            /* Two-stage themes starting with Xiaomi 15S Pro 15th Anniversary metallic badge */
            const double t_intro        = intro_start_sec + anim_t;
            const double intro_hold_end = 1.680 - intro_start_sec;
            const double stage2_start   = 1.740 - intro_start_sec;
            if (anim_t < intro_hold_end) {
                uint32_t fidx = uniohos_uobp_map_time(&pack_intro, t_intro, NULL);
                float intro_fade = 1.0f;
                if (t_intro > 1.458) {
                    intro_fade = 1.0f - smooth_01((float)((t_intro - 1.458) / (1.680 - 1.458)));
                }
                uniohos_gles_render_uobp(renderer, screen_w, screen_h, &pack_intro,
                                         fidx, intro_fade * exit_vis);
            } else {
                if (has_intro) {
                    uniohos_uobp_free(&pack_intro);
                    has_intro = 0;
                }
                if (anim_t < stage2_start) {
                    uniohos_gles_clear_black(renderer, screen_w, screen_h);
                } else if (active_theme == UNIOHOS_THEME_15TH_UNIOHOS ||
                           active_theme == UNIOHOS_THEME_15TH_FULL_UNIOHOS) {
                    const double story_t = (anim_t - stage2_start) * (double)opt.scene.speed;
                    uniohos_solve_scene(&opt.scene, story_t, exit_prog, atlas.base_x_upm, &st);
                    uniohos_gles_render(renderer, screen_w, screen_h, &st, &atlas);
                } else if (active_theme == UNIOHOS_THEME_15TH_HMOS) {
                    const double t2 = anim_t - stage2_start;
                    uint32_t fidx = uniohos_uobp_map_time(&pack_main, t2, NULL);
                    uniohos_gles_render_uobp(renderer, screen_w, screen_h, &pack_main, fidx, exit_vis);
                } else {
                    /* UNIOHOS_THEME_HYPEROS: smooth 0.22s emerge into Xiaomi HyperOS + 3-dot loop */
                    const double t2 = anim_t - stage2_start;
                    uint32_t fidx = uniohos_uobp_map_time(&pack_main, t2, NULL);
                    float in_fade = (t2 < 0.220) ? smooth_01((float)(t2 / 0.220)) : 1.0f;
                    uniohos_gles_render_uobp(renderer, screen_w, screen_h, &pack_main,
                                             fidx, in_fade * exit_vis);
                }
            }
        }

        (void)rt.eglSwapBuffers(dpy, egl_surf);
        frames++;

        double post_swap_t = mono_sec();
        double raw_dt = post_swap_t - prev_swap_t;
        if (raw_dt < min_frame_sec) {
            sleep_ms(fallback_sleep_ms);
            post_swap_t = mono_sec();
            raw_dt = post_swap_t - prev_swap_t;
        }
        prev_swap_t = post_swap_t;
        double step_dt = raw_dt;
        if (step_dt < 0.0) step_dt = 0.0;
        if (step_dt > (1.0 / 30.0)) step_dt = (1.0 / 30.0);
        anim_t += step_dt;
        if (exiting) exit_elapsed += step_dt;
    }

    /* 9. Pure-black final frames + Anti-White-Flash RS Tree Detach BEFORE EGL Tear-down */
    uniohos_gles_clear_black(renderer, screen_w, screen_h);
    (void)rt.eglSwapBuffers(dpy, egl_surf);
    uniohos_gles_clear_black(renderer, screen_w, screen_h);
    (void)rt.eglSwapBuffers(dpy, egl_surf);

    double total_wall = mono_sec() - t0;
    log_msg("finished theme=%s frames=%llu anim=%.2fs wall=%.2fs avg_fps=%.1f",
            theme_id_name(active_theme), (unsigned long long)frames, anim_t, total_wall,
            total_wall > 0.01 ? ((double)frames / total_wall) : 0.0);

    /* Detach BootAnimationNode & DisplayNode FIRST and wait >= 4 VBlanks (~40ms) while
     * egl_surf and OHNativeWindow remain valid, preventing render_service from ever
     * compositing an unbacked surface node (eliminates 4-frame white flash on exit).
     */
    if (rt.RSSurfaceNode_DetachToDisplay) {
        rt.RSSurfaceNode_DetachToDisplay(surface_node.ptr, screen_id);
    }
    if (rt.RSNode_RemoveFromTree) {
        rt.RSNode_RemoveFromTree(surface_node.ptr);
        if (display_node.ptr) {
            rt.RSNode_RemoveFromTree(display_node.ptr);
        }
    }
    rt.RSUIDirector_SendMessages(director.ptr);
    sleep_ms(40);

    if (rt.DisplayManagerLite_GetInstance && rt.DisplayManagerLite_NotifyBootAnimationFinished) {
        void *dml = rt.DisplayManagerLite_GetInstance();
        if (dml) rt.DisplayManagerLite_NotifyBootAnimationFinished(dml);
    }
    param_set_str(&rt, "bootevent.bootanimation.finished", "true");

    uniohos_gles_destroy(renderer);
    uniohos_uobp_free(&pack_intro);
    uniohos_uobp_free(&pack_main);
    uniohos_wordmark_free(&atlas);
    (void)rt.eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    if (rt.eglDestroySurface) (void)rt.eglDestroySurface(dpy, egl_surf);
    if (rt.eglDestroyContext) (void)rt.eglDestroyContext(dpy, egl_ctx);
    if (rt.eglTerminate) (void)rt.eglTerminate(dpy);
    if (rt.DestoryNativeWindow) rt.DestoryNativeWindow(nw);
    return 0;
#endif /* __aarch64__ */
}
