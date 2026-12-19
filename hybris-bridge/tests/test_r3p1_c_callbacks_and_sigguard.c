/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
/*
 * test_r3p1_c_callbacks_and_sigguard.c
 * 3-mode (Normal / ASan+UBSan+LSan / TSan) regression suite for Batch P1 / R3.1-C:
 *   1. eglSetBlobCacheFuncsANDROID 4-arg SetBlob/GetBlob Bionic->Host TPIDR_EL0 roundtrip,
 *      musl_tp reentrancy idempotency, DIJUN_EGL_DISABLE_BLOB_CACHE=1 switch,
 *      host trampoline pool exhaustion & NULL wrap hook strict Fail-Closed.
 *   2. eglDebugMessageControlKHR (6-arg), eglGetProcAddress("glDebugMessageCallback{,KHR,ARB}")
 *      (7-arg), and static GLES router glDebugMessageCallback{,KHR} wrap + NULL clear + Fail-Closed.
 *   3. Vulkan host-callback audit & wrapping: vkCreateDebugUtilsMessengerEXT (4-arg + return),
 *      vkCreateDebugReportCallbackEXT (8-arg + return), VkInstanceCreateInfo/VkDeviceCreateInfo
 *      PROT_READ const pNext DebugUtils/DebugReport/DeviceMemoryReport wrapping, and
 *      VkAllocationCallbacks (5 callbacks) Create/Destroy symmetric wrapping + Fail-Closed.
 *   4. Bionic thread 64 KiB sigaltstack lifecycle (normal return / bionic_pthread_exit /
 *      pthread_cancel, LSan 0-leak), SA_ONSTACK preservation, late SIGSEGV backfill in
 *      dijun_tcb_ensure_current(), and 8-thread concurrent TSan race-freedom.
 */

#include "dijun_bionic_abi.h"
#include "dijun_gpu_router.h"
#include "dijun_tcb.h"

#include <assert.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define DIJUN_R3P1C_UNDER_SAN 1
#endif
#endif
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#ifndef DIJUN_R3P1C_UNDER_SAN
#define DIJUN_R3P1C_UNDER_SAN 1
#endif
#endif

/* EGL types & hooks from dijun_egl_dual_impl.c */
typedef int32_t EGLint;
typedef unsigned int EGLenum;
typedef intptr_t EGLAttrib;
typedef intptr_t EGLsizeiANDROID;
typedef void *EGLDisplay;
typedef void *EGLLabelKHR;
typedef void (*__eglMustCastToProperFunctionPointerType)(void);
typedef void (*EGLSetBlobFuncANDROID)(const void *, EGLsizeiANDROID, const void *, EGLsizeiANDROID);
typedef EGLsizeiANDROID (*EGLGetBlobFuncANDROID)(const void *, EGLsizeiANDROID, void *, EGLsizeiANDROID);
typedef void (*EGLDEBUGPROCKHR)(EGLenum, const char *, EGLint, EGLLabelKHR, EGLLabelKHR, const char *);
typedef void (*GLDEBUGPROC_T)(uint32_t, uint32_t, uint32_t, uint32_t, int32_t, const char *, const void *);

#define EGL_SUCCESS   0x3000
#define EGL_BAD_ALLOC 0x3003

extern __eglMustCastToProperFunctionPointerType eglGetProcAddress(const char *procname);
extern void eglSetBlobCacheFuncsANDROID(EGLDisplay dpy, EGLSetBlobFuncANDROID set, EGLGetBlobFuncANDROID get);
extern void dijun_egl_test_bind_panvk_mock(
    int enable_mock_panvk,
    int32_t (*nw_opt_hook)(void *window, int code, ...),
    void *(*create_win_fn)(EGLDisplay, void *, void *, const EGLint *),
    void *(*create_plat_win_fn)(EGLDisplay, void *, void *, const EGLAttrib *),
    __eglMustCastToProperFunctionPointerType (*gpa_fn)(const char *));
extern void dijun_egl_test_bind_mali_mock(
    int enable_mock_mali,
    __eglMustCastToProperFunctionPointerType (*gpa_fn)(const char *),
    int override_wrap_host,
    void *(*wrap_host_hook)(void *));

/* GLES hooks from dijun_gles_dual_router.c */
typedef void (*pfn_gl_debug_cb_reg_t)(GLDEBUGPROC_T, const void *);
extern void *dijun_gles_ensure_slot(uint32_t slot_idx, int gles_ver);
extern const char *dijun_gles_slot_name(uint32_t slot_idx);
extern void dijun_gles_reset_for_test(void);
extern void dijun_gles_test_bind_mali_debug_mock(
    pfn_gl_debug_cb_reg_t raw_core,
    pfn_gl_debug_cb_reg_t raw_khr,
    int override_wrap_host,
    void *(*wrap_host_hook)(void *));
extern void *dijun_gles_test_get_debug_khr_wrapper(void);

/* Vulkan types & hooks from dijun_vk_dual_icd.c */
typedef int32_t VkResult;
typedef uint32_t VkFlags;
typedef uint32_t VkBool32;
typedef void *VkInstance;
typedef void *VkPhysicalDevice;
typedef void *VkDevice;
typedef void *(*PFN_vkVoidFunction)(void);

#define VK_SUCCESS                   0
#define VK_ERROR_OUT_OF_HOST_MEMORY (-1)

typedef struct test_vk_alloc_callbacks {
    void *pUserData;
    void *(*pfnAllocation)(void *, size_t, size_t, uint32_t);
    void *(*pfnReallocation)(void *, void *, size_t, size_t, uint32_t);
    void  (*pfnFree)(void *, void *);
    void  (*pfnInternalAllocation)(void *, size_t, uint32_t, uint32_t);
    void  (*pfnInternalFree)(void *, size_t, uint32_t, uint32_t);
} test_vk_alloc_callbacks_t;

typedef struct test_vk_debug_utils_ci {
    int32_t     sType;
    uint32_t    pad0;
    const void *pNext;
    uint32_t    flags;
    uint32_t    messageSeverity;
    uint32_t    messageType;
    uint32_t    pad1;
    VkBool32  (*pfnUserCallback)(uint32_t, uint32_t, const void *, void *);
    void       *pUserData;
} test_vk_debug_utils_ci_t;

typedef struct test_vk_debug_report_ci {
    int32_t     sType;
    uint32_t    pad0;
    const void *pNext;
    uint32_t    flags;
    uint32_t    pad1;
    VkBool32  (*pfnCallback)(uint32_t, uint32_t, uint64_t, size_t, int32_t, const char *, const char *, void *);
    void       *pUserData;
} test_vk_debug_report_ci_t;

typedef struct test_vk_dmr_ci {
    int32_t     sType;
    uint32_t    pad0;
    const void *pNext;
    uint32_t    flags;
    uint32_t    pad1;
    void      (*pfnUserCallback)(const void *, void *);
    void       *pUserData;
} test_vk_dmr_ci_t;

typedef struct test_vk_inst_ci {
    int32_t            sType;
    uint32_t           pad0;
    const void        *pNext;
    uint32_t           flags;
    uint32_t           pad1;
    const void        *pAppInfo;
    uint32_t           enabledLayerCount;
    uint32_t           pad2;
    const char *const *ppEnabledLayerNames;
    uint32_t           enabledExtensionCount;
    uint32_t           pad3;
    const char *const *ppEnabledExtensionNames;
} test_vk_inst_ci_t;

typedef struct test_vk_dev_ci {
    int32_t            sType;
    uint32_t           pad0;
    const void        *pNext;
    uint32_t           flags;
    uint32_t           queueCreateInfoCount;
    const void        *pQueueCreateInfos;
    uint32_t           enabledLayerCount;
    uint32_t           pad1;
    const char *const *ppEnabledLayerNames;
    uint32_t           enabledExtensionCount;
    uint32_t           pad2;
    const char *const *ppEnabledExtensionNames;
    const void        *pEnabledFeatures;
} test_vk_dev_ci_t;

extern PFN_vkVoidFunction vk_icdGetInstanceProcAddr(VkInstance instance, const char *pName);
extern void dijun_vk_test_bind_panvk_fallback(
    PFN_vkVoidFunction (*fb_gipa)(VkInstance, const char *),
    int32_t (*nw_opt_hook)(void *window, int code, ...));
extern void dijun_vk_test_bind_mock_backend(
    VkResult (*mock_create_dev)(VkPhysicalDevice, const void *, const void *, VkDevice *),
    PFN_vkVoidFunction (*mock_gdpa)(VkDevice, const char *));
extern void dijun_vk_test_bind_instance_and_debug_mock(
    VkResult (*mock_create_inst)(const void *, const void *, void **),
    PFN_vkVoidFunction (*mock_gipa)(void *, const char *),
    int override_wrap_host,
    void *(*wrap_host_hook)(void *));

/* Bionic thread create/exit test exports from dijun_bionic_libc_bridge.c */
extern int dijun_test_bionic_pthread_create(pthread_t *t, const bionic_pthread_attr_t *ba,
                                            void *(*fn)(void *), void *arg);
extern __attribute__((noreturn)) void dijun_test_bionic_pthread_exit(void *retval);

/* =========================================================================
 * Type-safe host-side TPIDR_EL0 trampoline shims (UBSan -fsanitize=function clean)
 * Mirror exact dijun_tramp_host_dispatch semantics via dijun_tcb_enter/leave_host_c.
 * ========================================================================= */
static uintptr_t g_expected_musl_tp = 0;
static uintptr_t g_expected_bionic_tp = 0;

/* --- 1. EGL Blob Cache 4-arg callbacks --- */
static char g_blob_store_key[32];
static char g_blob_store_val[64];
static EGLsizeiANDROID g_blob_store_key_sz = 0;
static EGLsizeiANDROID g_blob_store_val_sz = 0;
static uintptr_t g_blob_set_seen_tp = 0;
static uintptr_t g_blob_get_seen_tp = 0;
static int g_blob_set_calls = 0;
static int g_blob_get_calls = 0;

static void host_set_blob_cb(const void *key, EGLsizeiANDROID keySize,
                             const void *value, EGLsizeiANDROID valueSize) {
    g_blob_set_seen_tp = dijun_tcb_read_tp();
    g_blob_set_calls++;
    assert(key != NULL && value != NULL);
    assert(keySize > 0 && (size_t)keySize < sizeof(g_blob_store_key));
    assert(valueSize > 0 && (size_t)valueSize < sizeof(g_blob_store_val));
    memcpy(g_blob_store_key, key, (size_t)keySize);
    g_blob_store_key[keySize] = '\0';
    memcpy(g_blob_store_val, value, (size_t)valueSize);
    g_blob_store_val[valueSize] = '\0';
    g_blob_store_key_sz = keySize;
    g_blob_store_val_sz = valueSize;
}

static EGLsizeiANDROID host_get_blob_cb(const void *key, EGLsizeiANDROID keySize,
                                        void *value, EGLsizeiANDROID valueSize) {
    g_blob_get_seen_tp = dijun_tcb_read_tp();
    g_blob_get_calls++;
    if (!key || keySize != g_blob_store_key_sz ||
        memcmp(key, g_blob_store_key, (size_t)keySize) != 0) {
        return 0;
    }
    if (value && valueSize >= g_blob_store_val_sz) {
        memcpy(value, g_blob_store_val, (size_t)g_blob_store_val_sz);
    }
    return g_blob_store_val_sz;
}

static void host_set_blob_cb_extra(const void *k, EGLsizeiANDROID ks,
                                   const void *v, EGLsizeiANDROID vs) {
    (void)k; (void)ks; (void)v; (void)vs;
}

static EGLsizeiANDROID host_get_blob_cb_extra(const void *k, EGLsizeiANDROID ks,
                                              void *v, EGLsizeiANDROID vs) {
    (void)k; (void)ks; (void)v; (void)vs;
    return 0;
}

static void sim_tramp_set_blob(const void *k, EGLsizeiANDROID ks,
                               const void *v, EGLsizeiANDROID vs) {
    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_host_c(&prev_tp);
    host_set_blob_cb(k, ks, v, vs);
    dijun_tcb_leave_host_c(prev_tp);
}

static EGLsizeiANDROID sim_tramp_get_blob(const void *k, EGLsizeiANDROID ks,
                                          void *v, EGLsizeiANDROID vs) {
    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_host_c(&prev_tp);
    EGLsizeiANDROID r = host_get_blob_cb(k, ks, v, vs);
    dijun_tcb_leave_host_c(prev_tp);
    return r;
}

/* --- 2. EGL KHR Debug 6-arg callback --- */
static int g_egl_dbg_calls = 0;
static uintptr_t g_egl_dbg_seen_tp = 0;
static EGLenum g_egl_dbg_err = 0;
static EGLint g_egl_dbg_type = 0;
static EGLLabelKHR g_egl_dbg_tlabel = NULL;
static EGLLabelKHR g_egl_dbg_olabel = NULL;
static char g_egl_dbg_cmd[64];
static char g_egl_dbg_msg[64];

static void host_egl_debug_cb(EGLenum error, const char *command, EGLint messageType,
                              EGLLabelKHR threadLabel, EGLLabelKHR objectLabel,
                              const char *message) {
    g_egl_dbg_seen_tp = dijun_tcb_read_tp();
    g_egl_dbg_calls++;
    g_egl_dbg_err = error;
    g_egl_dbg_type = messageType;
    g_egl_dbg_tlabel = threadLabel;
    g_egl_dbg_olabel = objectLabel;
    snprintf(g_egl_dbg_cmd, sizeof(g_egl_dbg_cmd), "%s", command ? command : "");
    snprintf(g_egl_dbg_msg, sizeof(g_egl_dbg_msg), "%s", message ? message : "");
}

static void sim_tramp_egl_debug(EGLenum e, const char *c, EGLint mt,
                                EGLLabelKHR tl, EGLLabelKHR ol, const char *m) {
    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_host_c(&prev_tp);
    host_egl_debug_cb(e, c, mt, tl, ol, m);
    dijun_tcb_leave_host_c(prev_tp);
}

/* --- 3. GLES Debug 7-arg callback (x0..x6) --- */
static int g_gl_dbg_calls = 0;
static uintptr_t g_gl_dbg_seen_tp = 0;
static uint32_t g_gl_dbg_src = 0, g_gl_dbg_type = 0, g_gl_dbg_id = 0, g_gl_dbg_sev = 0;
static int32_t g_gl_dbg_len = 0;
static char g_gl_dbg_msg[64];
static const void *g_gl_dbg_up = NULL;

static void host_gl_debug_cb(uint32_t source, uint32_t type, uint32_t id,
                             uint32_t severity, int32_t length,
                             const char *message, const void *userParam) {
    g_gl_dbg_seen_tp = dijun_tcb_read_tp();
    g_gl_dbg_calls++;
    g_gl_dbg_src = source;
    g_gl_dbg_type = type;
    g_gl_dbg_id = id;
    g_gl_dbg_sev = severity;
    g_gl_dbg_len = length;
    g_gl_dbg_up = userParam;
    snprintf(g_gl_dbg_msg, sizeof(g_gl_dbg_msg), "%s", message ? message : "");
}

static void sim_tramp_gl_debug(uint32_t s, uint32_t t, uint32_t id, uint32_t sev,
                               int32_t len, const char *msg, const void *up) {
    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_host_c(&prev_tp);
    host_gl_debug_cb(s, t, id, sev, len, msg, up);
    dijun_tcb_leave_host_c(prev_tp);
}

static void *sim_egl_gles_wrap_host(void *fn) {
    if (fn == (void *)host_set_blob_cb) return (void *)sim_tramp_set_blob;
    if (fn == (void *)host_get_blob_cb) return (void *)sim_tramp_get_blob;
    if (fn == (void *)host_egl_debug_cb) return (void *)sim_tramp_egl_debug;
    if (fn == (void *)host_gl_debug_cb) return (void *)sim_tramp_gl_debug;
    return NULL;
}

/* Mock Mali EGL/GL backend */
static int g_mali_blob_reg_calls = 0;
static EGLSetBlobFuncANDROID g_mali_reg_set = NULL;
static EGLGetBlobFuncANDROID g_mali_reg_get = NULL;
static int g_mali_egl_dbg_reg_calls = 0;
static EGLDEBUGPROCKHR g_mali_reg_egl_dbg = NULL;
static int g_mali_gl_dbg_reg_calls[3] = { 0, 0, 0 };
static GLDEBUGPROC_T g_mali_reg_gl_dbg[3] = { NULL, NULL, NULL };
static const void *g_mali_reg_gl_up[3] = { NULL, NULL, NULL };

static void mock_mali_set_blob_cache_funcs(EGLDisplay dpy,
                                           EGLSetBlobFuncANDROID set,
                                           EGLGetBlobFuncANDROID get) {
    (void)dpy;
    g_mali_blob_reg_calls++;
    g_mali_reg_set = set;
    g_mali_reg_get = get;
}

static EGLint mock_mali_egl_debug_ctrl(EGLDEBUGPROCKHR cb, const EGLAttrib *attribs) {
    (void)attribs;
    g_mali_egl_dbg_reg_calls++;
    g_mali_reg_egl_dbg = cb;
    return EGL_SUCCESS;
}

static void mock_mali_gl_dbg_core(GLDEBUGPROC_T cb, const void *up) {
    g_mali_gl_dbg_reg_calls[0]++;
    g_mali_reg_gl_dbg[0] = cb;
    g_mali_reg_gl_up[0] = up;
}

static void mock_mali_gl_dbg_khr(GLDEBUGPROC_T cb, const void *up) {
    g_mali_gl_dbg_reg_calls[1]++;
    g_mali_reg_gl_dbg[1] = cb;
    g_mali_reg_gl_up[1] = up;
}

static void mock_mali_gl_dbg_arb(GLDEBUGPROC_T cb, const void *up) {
    g_mali_gl_dbg_reg_calls[2]++;
    g_mali_reg_gl_dbg[2] = cb;
    g_mali_reg_gl_up[2] = up;
}

static __eglMustCastToProperFunctionPointerType mock_mali_egl_gpa(const char *name) {
    if (!name) return NULL;
    if (strcmp(name, "eglSetBlobCacheFuncsANDROID") == 0) {
        return (__eglMustCastToProperFunctionPointerType)(void *)mock_mali_set_blob_cache_funcs;
    }
    if (strcmp(name, "eglDebugMessageControlKHR") == 0) {
        return (__eglMustCastToProperFunctionPointerType)(void *)mock_mali_egl_debug_ctrl;
    }
    if (strcmp(name, "glDebugMessageCallback") == 0) {
        return (__eglMustCastToProperFunctionPointerType)(void *)mock_mali_gl_dbg_core;
    }
    if (strcmp(name, "glDebugMessageCallbackKHR") == 0) {
        return (__eglMustCastToProperFunctionPointerType)(void *)mock_mali_gl_dbg_khr;
    }
    if (strcmp(name, "glDebugMessageCallbackARB") == 0) {
        return (__eglMustCastToProperFunctionPointerType)(void *)mock_mali_gl_dbg_arb;
    }
    return NULL;
}

static void test_egl_blob_cache_and_fail_closed(void) {
    g_expected_musl_tp = dijun_tcb_read_tp();
    g_expected_bionic_tp = dijun_tcb_ensure_current();
    assert(g_expected_musl_tp != 0 && g_expected_bionic_tp != 0);
    assert(g_expected_musl_tp != g_expected_bionic_tp);

    unsetenv("DIJUN_EGL_DISABLE_BLOB_CACHE");
    g_mali_blob_reg_calls = 0;
    g_mali_reg_set = NULL;
    g_mali_reg_get = NULL;
    g_blob_set_calls = 0;
    g_blob_get_calls = 0;

    /* 1a. Normal roundtrip via eglGetProcAddress + simulated bionic_tp invocation */
    dijun_egl_test_bind_mali_mock(1, mock_mali_egl_gpa, 1, sim_egl_gles_wrap_host);
    typedef void (*pfn_set_blob_t)(EGLDisplay, EGLSetBlobFuncANDROID, EGLGetBlobFuncANDROID);
    pfn_set_blob_t fn = (pfn_set_blob_t)(void *)eglGetProcAddress("eglSetBlobCacheFuncsANDROID");
    assert(fn == eglSetBlobCacheFuncsANDROID);

    fn((EGLDisplay)(uintptr_t)0x1ULL, host_set_blob_cb, host_get_blob_cb);
    assert(g_mali_blob_reg_calls == 1);
    assert(g_mali_reg_set == sim_tramp_set_blob);
    assert(g_mali_reg_get == sim_tramp_get_blob);
    assert(g_mali_reg_set != host_set_blob_cb);
    assert(g_mali_reg_get != host_get_blob_cb);

    /* Simulate Mali invoking callbacks while TPIDR_EL0 == bionic_tp */
    uintptr_t prev_tp = 0;
    assert(dijun_tcb_enter_bionic_c(&prev_tp) == g_expected_bionic_tp);
    assert(dijun_tcb_read_tp() == g_expected_bionic_tp);

    const char k_key[] = "shader_key_01";
    const char k_val[] = "mali_g925_compiled_blob_payload";
    g_mali_reg_set(k_key, (EGLsizeiANDROID)strlen(k_key), k_val, (EGLsizeiANDROID)strlen(k_val));
    assert(g_blob_set_calls == 1);
    assert(g_blob_set_seen_tp == g_expected_musl_tp);
    assert(dijun_tcb_read_tp() == g_expected_bionic_tp);

    char out_buf[64];
    memset(out_buf, 0, sizeof(out_buf));
    EGLsizeiANDROID got = g_mali_reg_get(k_key, (EGLsizeiANDROID)strlen(k_key), out_buf, (EGLsizeiANDROID)sizeof(out_buf));
    assert(g_blob_get_calls == 1);
    assert(g_blob_get_seen_tp == g_expected_musl_tp);
    assert(got == (EGLsizeiANDROID)strlen(k_val));
    assert(memcmp(out_buf, k_val, (size_t)got) == 0);
    assert(dijun_tcb_read_tp() == g_expected_bionic_tp);

    dijun_tcb_leave_bionic_c(prev_tp);
    assert(dijun_tcb_read_tp() == g_expected_musl_tp);

    /* 1b. Reentrancy idempotency: invoking wrapped callbacks when TP is ALREADY musl_tp */
    dijun_bionic_tcb_t *tcb = (dijun_bionic_tcb_t *)g_expected_bionic_tp;
    uint32_t depth_before = tcb->depth;
    g_mali_reg_set(k_key, (EGLsizeiANDROID)strlen(k_key), "reentry_val", 11);
    assert(g_blob_set_calls == 2);
    assert(g_blob_set_seen_tp == g_expected_musl_tp);
    assert(dijun_tcb_read_tp() == g_expected_musl_tp);
    assert(tcb->depth == depth_before);

    memset(out_buf, 0, sizeof(out_buf));
    got = g_mali_reg_get(k_key, (EGLsizeiANDROID)strlen(k_key), out_buf, (EGLsizeiANDROID)sizeof(out_buf));
    assert(got == 11 && memcmp(out_buf, "reentry_val", 11) == 0);
    assert(dijun_tcb_read_tp() == g_expected_musl_tp);
    assert(tcb->depth == depth_before);

    /* 1c. DIJUN_EGL_DISABLE_BLOB_CACHE=1 switch -> strict no-op */
    setenv("DIJUN_EGL_DISABLE_BLOB_CACHE", "1", 1);
    int before_dis = g_mali_blob_reg_calls;
    eglSetBlobCacheFuncsANDROID((EGLDisplay)(uintptr_t)0x1ULL, host_set_blob_cb, host_get_blob_cb);
    assert(g_mali_blob_reg_calls == before_dis);
    unsetenv("DIJUN_EGL_DISABLE_BLOB_CACHE");

    /* 1c-ii. PanVK fallback mode also respects DIJUN_EGL_DISABLE_BLOB_CACHE=1 via eglGetProcAddress */
    dijun_egl_test_bind_panvk_mock(1, NULL, NULL, NULL, mock_mali_egl_gpa);
    pfn_set_blob_t fb_blob_fn = (pfn_set_blob_t)(void *)eglGetProcAddress("eglSetBlobCacheFuncsANDROID");
    assert(fb_blob_fn == eglSetBlobCacheFuncsANDROID);
    setenv("DIJUN_EGL_DISABLE_BLOB_CACHE", "1", 1);
    int before_fb_dis = g_mali_blob_reg_calls;
    fb_blob_fn((EGLDisplay)(uintptr_t)0x1ULL, host_set_blob_cb, host_get_blob_cb);
    assert(g_mali_blob_reg_calls == before_fb_dis);
    unsetenv("DIJUN_EGL_DISABLE_BLOB_CACHE");
    fb_blob_fn((EGLDisplay)(uintptr_t)0x1ULL, host_set_blob_cb, host_get_blob_cb);
    assert(g_mali_blob_reg_calls == before_fb_dis + 1 && g_mali_reg_set == host_set_blob_cb);

    /* 1d. Fail-Closed when tramp_wrap_host_fn == NULL */
    dijun_egl_test_bind_mali_mock(1, mock_mali_egl_gpa, 1, NULL);
    int before_fc = g_mali_blob_reg_calls;
    eglSetBlobCacheFuncsANDROID((EGLDisplay)(uintptr_t)0x1ULL, host_set_blob_cb, host_get_blob_cb);
    assert(g_mali_blob_reg_calls == before_fc);
    /* NULL, NULL still passes through safely */
    eglSetBlobCacheFuncsANDROID((EGLDisplay)(uintptr_t)0x1ULL, NULL, NULL);
    assert(g_mali_blob_reg_calls == before_fc + 1);
    assert(g_mali_reg_set == NULL && g_mali_reg_get == NULL);

    /* 1e. Real host trampoline pool deduplication + exhaustion Fail-Closed */
    dijun_egl_test_bind_mali_mock(1, mock_mali_egl_gpa, 0, NULL);
    size_t saved_host_used = dijun_tramp_host_used();
    void *w1 = dijun_tramp_wrap_host_fn((void *)host_set_blob_cb);
    void *w2 = dijun_tramp_wrap_host_fn((void *)host_set_blob_cb);
    assert(w1 != NULL && w1 == w2);
    size_t after_dedup = dijun_tramp_host_used();
    /* Re-wrapping same fn 100 times consumes 0 additional slots */
    for (int i = 0; i < 100; ++i) {
        assert(dijun_tramp_wrap_host_fn((void *)host_set_blob_cb) == w1);
    }
    assert(dijun_tramp_host_used() == after_dedup);

    /* Fill remaining slots up to DIJUN_HOST_TRAMP_CAP (1024) */
    uintptr_t synthetic_base = 0x10000000ULL;
    size_t k = 0;
    while (dijun_tramp_host_used() < DIJUN_HOST_TRAMP_CAP) {
        void *s = (void *)(synthetic_base + k * 16ULL);
        assert(dijun_tramp_wrap_host_fn(s) != NULL);
        k++;
    }
    assert(dijun_tramp_host_used() == DIJUN_HOST_TRAMP_CAP);
    /* Existing fn still deduplicates cleanly even when pool is full */
    assert(dijun_tramp_wrap_host_fn((void *)host_set_blob_cb) == w1);
    /* New unwrapped fn MUST return NULL (never raw musl pointer!) */
    assert(dijun_tramp_wrap_host_fn((void *)host_set_blob_cb_extra) == NULL);
    assert(dijun_tramp_wrap_host_fn((void *)host_get_blob_cb_extra) == NULL);

    int before_full = g_mali_blob_reg_calls;
    eglSetBlobCacheFuncsANDROID((EGLDisplay)(uintptr_t)0x1ULL, host_set_blob_cb_extra, host_get_blob_cb);
    assert(g_mali_blob_reg_calls == before_full);
    eglSetBlobCacheFuncsANDROID((EGLDisplay)(uintptr_t)0x1ULL, host_set_blob_cb, host_get_blob_cb_extra);
    assert(g_mali_blob_reg_calls == before_full);

    dijun_tramp_host_restore_for_test(saved_host_used);
    dijun_egl_test_bind_mali_mock(0, NULL, 0, NULL);
    printf("[OK] test_egl_blob_cache_and_fail_closed (4-arg roundtrip, musl reentry, env disable, pool-full/NULL Fail-Closed)\n");
}

static void test_egl_and_gles_debug_callbacks(void) {
    g_mali_egl_dbg_reg_calls = 0;
    g_mali_reg_egl_dbg = NULL;
    g_egl_dbg_calls = 0;
    memset(g_mali_gl_dbg_reg_calls, 0, sizeof(g_mali_gl_dbg_reg_calls));
    memset(g_mali_reg_gl_dbg, 0, sizeof(g_mali_reg_gl_dbg));
    memset(g_mali_reg_gl_up, 0, sizeof(g_mali_reg_gl_up));

    dijun_egl_test_bind_mali_mock(1, mock_mali_egl_gpa, 1, sim_egl_gles_wrap_host);

    /* 2a. eglDebugMessageControlKHR (6-arg) */
    typedef EGLint (*pfn_egl_dbg_ctrl_t)(EGLDEBUGPROCKHR, const EGLAttrib *);
    pfn_egl_dbg_ctrl_t fn_ctrl = (pfn_egl_dbg_ctrl_t)(void *)eglGetProcAddress("eglDebugMessageControlKHR");
    assert(fn_ctrl != NULL && fn_ctrl != mock_mali_egl_debug_ctrl);

    assert(fn_ctrl(host_egl_debug_cb, NULL) == EGL_SUCCESS);
    assert(g_mali_egl_dbg_reg_calls == 1);
    assert(g_mali_reg_egl_dbg == sim_tramp_egl_debug);

    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_bionic_c(&prev_tp);
    g_mali_reg_egl_dbg(0x3005, "eglSwapBuffers", 0x33B9,
                       (EGLLabelKHR)(uintptr_t)0xAA01ULL,
                       (EGLLabelKHR)(uintptr_t)0xBB02ULL,
                       "egl_dbg_6args_ok");
    assert(g_egl_dbg_calls == 1);
    assert(g_egl_dbg_seen_tp == g_expected_musl_tp);
    assert(g_egl_dbg_err == 0x3005 && g_egl_dbg_type == 0x33B9);
    assert(g_egl_dbg_tlabel == (EGLLabelKHR)(uintptr_t)0xAA01ULL);
    assert(g_egl_dbg_olabel == (EGLLabelKHR)(uintptr_t)0xBB02ULL);
    assert(strcmp(g_egl_dbg_cmd, "eglSwapBuffers") == 0);
    assert(strcmp(g_egl_dbg_msg, "egl_dbg_6args_ok") == 0);
    assert(dijun_tcb_read_tp() == g_expected_bionic_tp);
    dijun_tcb_leave_bionic_c(prev_tp);

    /* NULL callback clears cleanly */
    assert(fn_ctrl(NULL, NULL) == EGL_SUCCESS);
    assert(g_mali_egl_dbg_reg_calls == 2 && g_mali_reg_egl_dbg == NULL);

    /* Fail-Closed when wrap returns NULL -> EGL_BAD_ALLOC and backend untouched */
    dijun_egl_test_bind_mali_mock(1, mock_mali_egl_gpa, 1, NULL);
    fn_ctrl = (pfn_egl_dbg_ctrl_t)(void *)eglGetProcAddress("eglDebugMessageControlKHR");
    assert(fn_ctrl != NULL);
    int dbg_before = g_mali_egl_dbg_reg_calls;
    assert(fn_ctrl(host_egl_debug_cb, NULL) == EGL_BAD_ALLOC);
    assert(g_mali_egl_dbg_reg_calls == dbg_before);

    /* 2b. eglGetProcAddress("glDebugMessageCallback{,KHR,ARB}") (7-arg x0..x6) */
    dijun_egl_test_bind_mali_mock(1, mock_mali_egl_gpa, 1, sim_egl_gles_wrap_host);
    const char *gl_names[3] = {
        "glDebugMessageCallback",
        "glDebugMessageCallbackKHR",
        "glDebugMessageCallbackARB"
    };
    for (int k = 0; k < 3; ++k) {
        pfn_gl_debug_cb_reg_t fn_gl = (pfn_gl_debug_cb_reg_t)(void *)eglGetProcAddress(gl_names[k]);
        assert(fn_gl != NULL);
        const void *up = (const void *)(uintptr_t)(0x7000ULL + (uintptr_t)k);
        fn_gl(host_gl_debug_cb, up);
        assert(g_mali_gl_dbg_reg_calls[k] == 1);
        assert(g_mali_reg_gl_dbg[k] == sim_tramp_gl_debug);
        assert(g_mali_reg_gl_up[k] == up);

        g_gl_dbg_calls = 0;
        (void)dijun_tcb_enter_bionic_c(&prev_tp);
        g_mali_reg_gl_dbg[k](0x8246U + (uint32_t)k, 0x824CU, 42U + (uint32_t)k,
                             0x9146U, 15, "gles_7arg_check", up);
        assert(g_gl_dbg_calls == 1);
        assert(g_gl_dbg_seen_tp == g_expected_musl_tp);
        assert(g_gl_dbg_src == 0x8246U + (uint32_t)k);
        assert(g_gl_dbg_type == 0x824CU && g_gl_dbg_id == 42U + (uint32_t)k);
        assert(g_gl_dbg_sev == 0x9146U && g_gl_dbg_len == 15);
        assert(strcmp(g_gl_dbg_msg, "gles_7arg_check") == 0);
        assert(g_gl_dbg_up == up);
        assert(dijun_tcb_read_tp() == g_expected_bionic_tp);
        dijun_tcb_leave_bionic_c(prev_tp);

        /* NULL clear */
        fn_gl(NULL, NULL);
        assert(g_mali_gl_dbg_reg_calls[k] == 2 && g_mali_reg_gl_dbg[k] == NULL);
    }

    /* Fail-Closed on eglGetProcAddress glDebugMessageCallback* when wrap returns NULL */
    dijun_egl_test_bind_mali_mock(1, mock_mali_egl_gpa, 1, NULL);
    for (int k = 0; k < 3; ++k) {
        pfn_gl_debug_cb_reg_t fn_gl = (pfn_gl_debug_cb_reg_t)(void *)eglGetProcAddress(gl_names[k]);
        assert(fn_gl != NULL);
        int before = g_mali_gl_dbg_reg_calls[k];
        fn_gl(host_gl_debug_cb, NULL);
        assert(g_mali_gl_dbg_reg_calls[k] == before);
    }
    dijun_egl_test_bind_mali_mock(0, NULL, 0, NULL);

    /* 2c. Static GLES dual router path (dijun_gles_dual_router.c) */
    g_mali_gl_dbg_reg_calls[0] = 0;
    g_mali_gl_dbg_reg_calls[1] = 0;
    g_mali_reg_gl_dbg[0] = NULL;
    g_mali_reg_gl_dbg[1] = NULL;
    dijun_gles_test_bind_mali_debug_mock(mock_mali_gl_dbg_core, mock_mali_gl_dbg_khr, 1, sim_egl_gles_wrap_host);

    uint32_t dbg_slot = UINT32_MAX;
    for (uint32_t i = 0; i < DIJUN_GLES_DUAL_SYM_COUNT; ++i) {
        if (strcmp(dijun_gles_slot_name(i), "glDebugMessageCallback") == 0) {
            dbg_slot = i;
            break;
        }
    }
    assert(dbg_slot != UINT32_MAX);
    pfn_gl_debug_cb_reg_t slot_fn = (pfn_gl_debug_cb_reg_t)dijun_gles_ensure_slot(dbg_slot, 3);
    assert(slot_fn != NULL && slot_fn != mock_mali_gl_dbg_core);

    const void *static_up = (const void *)(uintptr_t)0x57A71CULL;
    slot_fn(host_gl_debug_cb, static_up);
    assert(g_mali_gl_dbg_reg_calls[0] == 1 && g_mali_reg_gl_dbg[0] == sim_tramp_gl_debug);
    g_gl_dbg_calls = 0;
    (void)dijun_tcb_enter_bionic_c(&prev_tp);
    g_mali_reg_gl_dbg[0](0x8246U, 0x824DU, 99U, 0x9147U, 11, "static_gles", static_up);
    assert(g_gl_dbg_calls == 1 && g_gl_dbg_seen_tp == g_expected_musl_tp);
    assert(g_gl_dbg_id == 99U && g_gl_dbg_up == static_up && strcmp(g_gl_dbg_msg, "static_gles") == 0);
    dijun_tcb_leave_bionic_c(prev_tp);

    slot_fn(NULL, NULL);
    assert(g_mali_gl_dbg_reg_calls[0] == 2 && g_mali_reg_gl_dbg[0] == NULL);

    /* KHR wrapper in GLES router */
    pfn_gl_debug_cb_reg_t khr_fn = (pfn_gl_debug_cb_reg_t)dijun_gles_test_get_debug_khr_wrapper();
    khr_fn(host_gl_debug_cb, static_up);
    assert(g_mali_gl_dbg_reg_calls[1] == 1 && g_mali_reg_gl_dbg[1] == sim_tramp_gl_debug);

    /* Fail-Closed when wrap returns NULL in GLES router */
    dijun_gles_test_bind_mali_debug_mock(mock_mali_gl_dbg_core, mock_mali_gl_dbg_khr, 1, NULL);
    slot_fn(host_gl_debug_cb, static_up);
    assert(g_mali_gl_dbg_reg_calls[0] == 2);
    khr_fn(host_gl_debug_cb, static_up);
    assert(g_mali_gl_dbg_reg_calls[1] == 1);

    dijun_gles_reset_for_test();
    printf("[OK] test_egl_and_gles_debug_callbacks (6-arg EGLKHR, 7-arg GLES core/KHR/ARB, Fail-Closed)\n");
}

/* =========================================================================
 * 3. Vulkan DebugUtils / DebugReport (8-arg) / DeviceMemoryReport / Allocator
 * ========================================================================= */
static int g_vk_du_calls = 0;
static uintptr_t g_vk_du_seen_tp = 0;
static int g_vk_dr_calls = 0;
static uintptr_t g_vk_dr_seen_tp = 0;
static int g_vk_dmr_calls = 0;
static uintptr_t g_vk_dmr_seen_tp = 0;
static int g_vk_alloc_calls = 0;
static uintptr_t g_vk_alloc_seen_tp = 0;
static int g_vk_free_calls = 0;
static uintptr_t g_vk_free_seen_tp = 0;

static VkBool32 host_vk_du_cb(uint32_t sev, uint32_t types, const void *data, void *ud) {
    g_vk_du_seen_tp = dijun_tcb_read_tp();
    g_vk_du_calls++;
    assert(sev == 0x1000U && types == 0x2U && data != NULL && ud == (void *)(uintptr_t)0xD00DULL);
    return 1U;
}

static VkBool32 sim_tramp_vk_du_cb(uint32_t sev, uint32_t types, const void *data, void *ud) {
    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_host_c(&prev_tp);
    VkBool32 r = host_vk_du_cb(sev, types, data, ud);
    dijun_tcb_leave_host_c(prev_tp);
    return r;
}

static VkBool32 host_vk_dr_cb(uint32_t fl, uint32_t ot, uint64_t obj, size_t loc,
                              int32_t code, const char *layer, const char *msg, void *ud) {
    g_vk_dr_seen_tp = dijun_tcb_read_tp();
    g_vk_dr_calls++;
    assert(fl == 0x8U && ot == 3U && obj == 0xCAFEBABEULL && loc == 77U && code == -13);
    assert(strcmp(layer, "VK_LAYER_TEST") == 0 && strcmp(msg, "8arg_ok") == 0);
    assert(ud == (void *)(uintptr_t)0xFEEDULL);
    return 1U;
}

static VkBool32 sim_tramp_vk_dr_cb(uint32_t fl, uint32_t ot, uint64_t obj, size_t loc,
                                   int32_t code, const char *layer, const char *msg, void *ud) {
    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_host_c(&prev_tp);
    VkBool32 r = host_vk_dr_cb(fl, ot, obj, loc, code, layer, msg, ud);
    dijun_tcb_leave_host_c(prev_tp);
    return r;
}

static void host_vk_dmr_cb(const void *data, void *ud) {
    g_vk_dmr_seen_tp = dijun_tcb_read_tp();
    g_vk_dmr_calls++;
    assert(data != NULL && ud == (void *)(uintptr_t)0x4321ULL);
}

static void sim_tramp_vk_dmr_cb(const void *data, void *ud) {
    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_host_c(&prev_tp);
    host_vk_dmr_cb(data, ud);
    dijun_tcb_leave_host_c(prev_tp);
}

static void *host_vk_alloc_fn(void *ud, size_t sz, size_t align, uint32_t scope) {
    (void)ud; (void)align; (void)scope;
    g_vk_alloc_seen_tp = dijun_tcb_read_tp();
    g_vk_alloc_calls++;
    return malloc(sz ? sz : 16U);
}

static void *sim_tramp_vk_alloc_fn(void *ud, size_t sz, size_t align, uint32_t scope) {
    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_host_c(&prev_tp);
    void *p = host_vk_alloc_fn(ud, sz, align, scope);
    dijun_tcb_leave_host_c(prev_tp);
    return p;
}

static void host_vk_free_fn(void *ud, void *mem) {
    (void)ud;
    g_vk_free_seen_tp = dijun_tcb_read_tp();
    g_vk_free_calls++;
    free(mem);
}

static void sim_tramp_vk_free_fn(void *ud, void *mem) {
    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_host_c(&prev_tp);
    host_vk_free_fn(ud, mem);
    dijun_tcb_leave_host_c(prev_tp);
}

static void *sim_vk_wrap_host(void *fn) {
    if (fn == (void *)host_vk_du_cb) return (void *)sim_tramp_vk_du_cb;
    if (fn == (void *)host_vk_dr_cb) return (void *)sim_tramp_vk_dr_cb;
    if (fn == (void *)host_vk_dmr_cb) return (void *)sim_tramp_vk_dmr_cb;
    if (fn == (void *)host_vk_alloc_fn) return (void *)sim_tramp_vk_alloc_fn;
    if (fn == (void *)host_vk_free_fn) return (void *)sim_tramp_vk_free_fn;
    return NULL;
}

static int g_mali_vk_ci_calls = 0;
static int g_mali_vk_cd_calls = 0;
static int g_mali_vk_cdu_calls = 0;
static int g_mali_vk_ddu_calls = 0;
static int g_mali_vk_cdr_calls = 0;
static int g_mali_vk_ddr_calls = 0;
static const void *g_mali_vk_last_destroy_alloc = (const void *)(uintptr_t)1ULL;

static VkResult mock_mali_vk_create_inst(const void *ci_raw, const void *alloc_raw, void **out_inst) {
    g_mali_vk_ci_calls++;
    const test_vk_inst_ci_t *ci = (const test_vk_inst_ci_t *)ci_raw;
    const test_vk_alloc_callbacks_t *al = (const test_vk_alloc_callbacks_t *)alloc_raw;

    /* Run callbacks from simulated bionic_tp */
    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_bionic_c(&prev_tp);
    if (al) {
        assert(al->pfnAllocation == sim_tramp_vk_alloc_fn);
        assert(al->pfnFree == sim_tramp_vk_free_fn);
        void *tmp = al->pfnAllocation(al->pUserData, 32U, 8U, 0U);
        assert(tmp != NULL);
        assert(dijun_tcb_read_tp() == g_expected_bionic_tp);
        al->pfnFree(al->pUserData, tmp);
        assert(dijun_tcb_read_tp() == g_expected_bionic_tp);
    }
    const struct { int32_t sType; uint32_t pad; const void *pNext; } *n = ci->pNext;
    while (n) {
        if (n->sType == 1000128004) {
            const test_vk_debug_utils_ci_t *du = (const test_vk_debug_utils_ci_t *)n;
            assert(du->pfnUserCallback == sim_tramp_vk_du_cb);
            assert(du->pfnUserCallback(0x1000U, 0x2U, (const void *)du, du->pUserData) == 1U);
            assert(dijun_tcb_read_tp() == g_expected_bionic_tp);
        } else if (n->sType == 1000011000) {
            const test_vk_debug_report_ci_t *dr = (const test_vk_debug_report_ci_t *)n;
            assert(dr->pfnCallback == sim_tramp_vk_dr_cb);
            assert(dr->pfnCallback(0x8U, 3U, 0xCAFEBABEULL, 77U, -13,
                                   "VK_LAYER_TEST", "8arg_ok", dr->pUserData) == 1U);
            assert(dijun_tcb_read_tp() == g_expected_bionic_tp);
        }
        n = n->pNext;
    }
    dijun_tcb_leave_bionic_c(prev_tp);
    *out_inst = (void *)(uintptr_t)0x564B1001ULL;
    return VK_SUCCESS;
}

static VkResult mock_mali_vk_create_dev(VkPhysicalDevice pd, const void *ci_raw,
                                        const void *alloc_raw, VkDevice *out_dev) {
    (void)pd;
    g_mali_vk_cd_calls++;
    const test_vk_dev_ci_t *ci = (const test_vk_dev_ci_t *)ci_raw;
    const test_vk_alloc_callbacks_t *al = (const test_vk_alloc_callbacks_t *)alloc_raw;
    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_bionic_c(&prev_tp);
    if (al) {
        assert(al->pfnAllocation == sim_tramp_vk_alloc_fn);
    }
    const struct { int32_t sType; uint32_t pad; const void *pNext; } *n = ci->pNext;
    while (n) {
        if (n->sType == 1000284001) {
            const test_vk_dmr_ci_t *dm = (const test_vk_dmr_ci_t *)n;
            assert(dm->pfnUserCallback == sim_tramp_vk_dmr_cb);
            dm->pfnUserCallback((const void *)dm, dm->pUserData);
            assert(dijun_tcb_read_tp() == g_expected_bionic_tp);
        }
        n = n->pNext;
    }
    dijun_tcb_leave_bionic_c(prev_tp);
    *out_dev = (VkDevice)(uintptr_t)0x564B2002ULL;
    return VK_SUCCESS;
}

static VkResult mock_mali_vk_create_du(VkInstance inst, const test_vk_debug_utils_ci_t *ci,
                                       const void *alloc_raw, uint64_t *out_m) {
    (void)inst;
    g_mali_vk_cdu_calls++;
    const test_vk_alloc_callbacks_t *al = (const test_vk_alloc_callbacks_t *)alloc_raw;
    assert(ci && ci->pfnUserCallback == sim_tramp_vk_du_cb);
    if (al) assert(al->pfnAllocation == sim_tramp_vk_alloc_fn);
    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_bionic_c(&prev_tp);
    assert(ci->pfnUserCallback(0x1000U, 0x2U, (const void *)ci, ci->pUserData) == 1U);
    assert(dijun_tcb_read_tp() == g_expected_bionic_tp);
    dijun_tcb_leave_bionic_c(prev_tp);
    *out_m = 0xAA11ULL;
    return VK_SUCCESS;
}

static void mock_mali_vk_destroy_du(VkInstance inst, uint64_t m, const void *alloc_raw) {
    (void)inst; (void)m;
    g_mali_vk_ddu_calls++;
    g_mali_vk_last_destroy_alloc = alloc_raw;
}

static VkResult mock_mali_vk_create_dr(VkInstance inst, const test_vk_debug_report_ci_t *ci,
                                       const void *alloc_raw, uint64_t *out_cb) {
    (void)inst; (void)alloc_raw;
    g_mali_vk_cdr_calls++;
    assert(ci && ci->pfnCallback == sim_tramp_vk_dr_cb);
    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_bionic_c(&prev_tp);
    assert(ci->pfnCallback(0x8U, 3U, 0xCAFEBABEULL, 77U, -13,
                           "VK_LAYER_TEST", "8arg_ok", ci->pUserData) == 1U);
    assert(dijun_tcb_read_tp() == g_expected_bionic_tp);
    dijun_tcb_leave_bionic_c(prev_tp);
    *out_cb = 0xBB22ULL;
    return VK_SUCCESS;
}

static void mock_mali_vk_destroy_dr(VkInstance inst, uint64_t cb, const void *alloc_raw) {
    (void)inst; (void)cb;
    g_mali_vk_ddr_calls++;
    g_mali_vk_last_destroy_alloc = alloc_raw;
}

static PFN_vkVoidFunction mock_mali_vk_gipa(void *inst, const char *name) {
    (void)inst;
    if (!name) return NULL;
    if (strcmp(name, "vkCreateDebugUtilsMessengerEXT") == 0) {
        return (PFN_vkVoidFunction)(void *)mock_mali_vk_create_du;
    }
    if (strcmp(name, "vkDestroyDebugUtilsMessengerEXT") == 0) {
        return (PFN_vkVoidFunction)(void *)mock_mali_vk_destroy_du;
    }
    if (strcmp(name, "vkCreateDebugReportCallbackEXT") == 0) {
        return (PFN_vkVoidFunction)(void *)mock_mali_vk_create_dr;
    }
    if (strcmp(name, "vkDestroyDebugReportCallbackEXT") == 0) {
        return (PFN_vkVoidFunction)(void *)mock_mali_vk_destroy_dr;
    }
    return NULL;
}

static PFN_vkVoidFunction mock_mali_vk_gdpa(VkDevice dev, const char *name) {
    (void)dev; (void)name;
    return NULL;
}

static void test_vulkan_callbacks_and_allocators(void) {
    g_vk_du_calls = 0;
    g_vk_dr_calls = 0;
    g_vk_dmr_calls = 0;
    g_vk_alloc_calls = 0;
    g_vk_free_calls = 0;
    g_mali_vk_ci_calls = 0;
    g_mali_vk_cd_calls = 0;
    g_mali_vk_cdu_calls = 0;
    g_mali_vk_ddu_calls = 0;
    g_mali_vk_cdr_calls = 0;
    g_mali_vk_ddr_calls = 0;

    dijun_vk_test_bind_mock_backend(mock_mali_vk_create_dev, mock_mali_vk_gdpa);
    dijun_vk_test_bind_instance_and_debug_mock(mock_mali_vk_create_inst, mock_mali_vk_gipa, 1, sim_vk_wrap_host);

    /* Place pNext debug structs in a PROT_READ page to prove const-safe cloning (0 SIGSEGV) */
    long ps = sysconf(_SC_PAGESIZE);
    size_t page_sz = (ps > 0) ? (size_t)ps : 4096U;
    void *ro_page = mmap(NULL, page_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(ro_page != MAP_FAILED);

    test_vk_debug_report_ci_t *ro_dr = (test_vk_debug_report_ci_t *)ro_page;
    memset(ro_dr, 0, sizeof(*ro_dr));
    ro_dr->sType = 1000011000;
    ro_dr->flags = 0x8U;
    ro_dr->pfnCallback = host_vk_dr_cb;
    ro_dr->pUserData = (void *)(uintptr_t)0xFEEDULL;

    test_vk_debug_utils_ci_t *ro_du = (test_vk_debug_utils_ci_t *)((uint8_t *)ro_page + 128U);
    memset(ro_du, 0, sizeof(*ro_du));
    ro_du->sType = 1000128004;
    ro_du->pNext = ro_dr;
    ro_du->messageSeverity = 0x1000U;
    ro_du->messageType = 0x2U;
    ro_du->pfnUserCallback = host_vk_du_cb;
    ro_du->pUserData = (void *)(uintptr_t)0xD00DULL;

    test_vk_dmr_ci_t *ro_dmr = (test_vk_dmr_ci_t *)((uint8_t *)ro_page + 256U);
    memset(ro_dmr, 0, sizeof(*ro_dmr));
    ro_dmr->sType = 1000284001;
    ro_dmr->pfnUserCallback = host_vk_dmr_cb;
    ro_dmr->pUserData = (void *)(uintptr_t)0x4321ULL;

    assert(mprotect(ro_page, page_sz, PROT_READ) == 0);

    test_vk_alloc_callbacks_t alloc;
    memset(&alloc, 0, sizeof(alloc));
    alloc.pUserData = (void *)(uintptr_t)0x1234ULL;
    alloc.pfnAllocation = host_vk_alloc_fn;
    alloc.pfnFree = host_vk_free_fn;

    /* 3a. vkCreateInstance with PROT_READ pNext (DebugUtils + DebugReport) + pAllocator */
    typedef VkResult (*pfn_ci_t)(const test_vk_inst_ci_t *, const void *, VkInstance *);
    pfn_ci_t fn_ci = (pfn_ci_t)(void *)vk_icdGetInstanceProcAddr(NULL, "vkCreateInstance");
    assert(fn_ci != NULL);
    test_vk_inst_ci_t ici;
    memset(&ici, 0, sizeof(ici));
    ici.sType = 1;
    ici.pNext = ro_du;
    VkInstance inst = NULL;
    assert(fn_ci(&ici, &alloc, &inst) == VK_SUCCESS && inst != NULL);
    assert(g_mali_vk_ci_calls == 1);
    assert(g_vk_du_calls == 1 && g_vk_du_seen_tp == g_expected_musl_tp);
    assert(g_vk_dr_calls == 1 && g_vk_dr_seen_tp == g_expected_musl_tp);
    assert(g_vk_alloc_calls == 1 && g_vk_alloc_seen_tp == g_expected_musl_tp);
    assert(g_vk_free_calls == 1 && g_vk_free_seen_tp == g_expected_musl_tp);

    /* 3a-ii. R2 Adversarial: Deep pNext chain (>16 dummy nodes before DebugUtils) MUST Fail-Closed */
    {
        struct { int32_t sType; uint32_t pad; const void *pNext; } dummy[18];
        for (int i = 0; i < 18; ++i) {
            dummy[i].sType = 999900 + i;
            dummy[i].pad = 0;
            dummy[i].pNext = (i + 1 < 18) ? (const void *)&dummy[i + 1] : (const void *)ro_du;
        }
        test_vk_inst_ci_t ici_deep = ici;
        ici_deep.pNext = &dummy[0];
        VkInstance dummy_inst = NULL;
        assert(fn_ci(&ici_deep, NULL, &dummy_inst) == VK_ERROR_OUT_OF_HOST_MEMORY);
        assert(g_mali_vk_ci_calls == 1);
    }

    /* 3b. vkCreateDevice with PROT_READ pNext DeviceMemoryReport + pAllocator */
    typedef VkResult (*pfn_cd_t)(VkPhysicalDevice, const test_vk_dev_ci_t *, const void *, VkDevice *);
    pfn_cd_t fn_cd = (pfn_cd_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkCreateDevice");
    assert(fn_cd != NULL);
    test_vk_dev_ci_t dci;
    memset(&dci, 0, sizeof(dci));
    dci.sType = 3;
    dci.pNext = ro_dmr;
    VkDevice dev = NULL;
    assert(fn_cd((VkPhysicalDevice)(uintptr_t)1ULL, &dci, &alloc, &dev) == VK_SUCCESS && dev != NULL);
    assert(g_mali_vk_cd_calls == 1);
    assert(g_vk_dmr_calls == 1 && g_vk_dmr_seen_tp == g_expected_musl_tp);

    /* 3c. Direct vkCreateDebugUtilsMessengerEXT + vkCreateDebugReportCallbackEXT */
    typedef VkResult (*pfn_cdu_t)(VkInstance, const test_vk_debug_utils_ci_t *, const void *, uint64_t *);
    typedef void (*pfn_ddu_t)(VkInstance, uint64_t, const void *);
    typedef VkResult (*pfn_cdr_t)(VkInstance, const test_vk_debug_report_ci_t *, const void *, uint64_t *);
    typedef void (*pfn_ddr_t)(VkInstance, uint64_t, const void *);
    pfn_cdu_t fn_cdu = (pfn_cdu_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkCreateDebugUtilsMessengerEXT");
    pfn_ddu_t fn_ddu = (pfn_ddu_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkDestroyDebugUtilsMessengerEXT");
    pfn_cdr_t fn_cdr = (pfn_cdr_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkCreateDebugReportCallbackEXT");
    pfn_ddr_t fn_ddr = (pfn_ddr_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkDestroyDebugReportCallbackEXT");
    assert(fn_cdu && fn_ddu && fn_cdr && fn_ddr);

    uint64_t m_hdl = 0, r_hdl = 0;
    assert(fn_cdu(inst, ro_du, &alloc, &m_hdl) == VK_SUCCESS && m_hdl == 0xAA11ULL);
    assert(g_mali_vk_cdu_calls == 1 && g_vk_du_calls == 2);
    assert(fn_cdr(inst, ro_dr, &alloc, &r_hdl) == VK_SUCCESS && r_hdl == 0xBB22ULL);
    assert(g_mali_vk_cdr_calls == 1 && g_vk_dr_calls == 2);
    fn_ddu(inst, m_hdl, &alloc);
    assert(g_mali_vk_ddu_calls == 1 && g_mali_vk_last_destroy_alloc != NULL &&
           g_mali_vk_last_destroy_alloc != &alloc);

    /* 3d. Fail-Closed when wrap returns NULL on CreateInstance, CreateDevice, CreateDebug*, Destroy* */
    dijun_vk_test_bind_instance_and_debug_mock(mock_mali_vk_create_inst, mock_mali_vk_gipa, 1, NULL);
    fn_ci = (pfn_ci_t)(void *)vk_icdGetInstanceProcAddr(NULL, "vkCreateInstance");
    fn_cdu = (pfn_cdu_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkCreateDebugUtilsMessengerEXT");
    fn_ddu = (pfn_ddu_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkDestroyDebugUtilsMessengerEXT");
    fn_cdr = (pfn_cdr_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkCreateDebugReportCallbackEXT");
    fn_ddr = (pfn_ddr_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkDestroyDebugReportCallbackEXT");

    assert(fn_ci(&ici, NULL, &inst) == VK_ERROR_OUT_OF_HOST_MEMORY);
    assert(g_mali_vk_ci_calls == 1);
    test_vk_inst_ci_t ici_no_pnext = ici;
    ici_no_pnext.pNext = NULL;
    assert(fn_ci(&ici_no_pnext, &alloc, &inst) == VK_ERROR_OUT_OF_HOST_MEMORY);
    assert(g_mali_vk_ci_calls == 1);

    assert(fn_cd((VkPhysicalDevice)(uintptr_t)1ULL, &dci, NULL, &dev) == VK_ERROR_OUT_OF_HOST_MEMORY);
    assert(g_mali_vk_cd_calls == 1);
    assert(fn_cdu(inst, ro_du, NULL, &m_hdl) == VK_ERROR_OUT_OF_HOST_MEMORY);
    assert(g_mali_vk_cdu_calls == 1);
    assert(fn_cdr(inst, ro_dr, NULL, &r_hdl) == VK_ERROR_OUT_OF_HOST_MEMORY);
    assert(g_mali_vk_cdr_calls == 1);

    /* Destroy downgrades unwrappable allocator to NULL (never leaks raw musl fn ptr) */
    g_mali_vk_last_destroy_alloc = (const void *)(uintptr_t)1ULL;
    fn_ddr(inst, r_hdl, &alloc);
    assert(g_mali_vk_ddr_calls == 1 && g_mali_vk_last_destroy_alloc == NULL);

    munmap(ro_page, page_sz);
    dijun_vk_test_bind_mock_backend(NULL, NULL);
    printf("[OK] test_vulkan_callbacks_and_allocators (DebugUtils, 8-arg DebugReport, DMR pNext, Allocator, Fail-Closed)\n");
}

/* =========================================================================
 * 4. Bionic Thread 64 KiB sigaltstack + SA_ONSTACK + Late SIGSEGV Backfill
 * ========================================================================= */
typedef struct altstack_worker_arg {
    int mode; /* 0 = normal return, 1 = bionic_pthread_exit, 2 = wait for cancel */
    int saw_active_altstack;
    size_t saw_size;
    pthread_mutex_t mtx;
    pthread_cond_t cv;
    int ready;
} altstack_worker_arg_t;

static void *altstack_worker_fn(void *p) {
    altstack_worker_arg_t *a = (altstack_worker_arg_t *)p;
    stack_t cur;
    memset(&cur, 0, sizeof(cur));
    assert(sigaltstack(NULL, &cur) == 0);
    a->saw_active_altstack = ((cur.ss_flags & SS_DISABLE) == 0) ? 1 : 0;
    a->saw_size = cur.ss_size;
    if (a->mode == 1) {
        dijun_test_bionic_pthread_exit((void *)(uintptr_t)0xE117ULL);
    }
    if (a->mode == 2) {
        /* Switch back to musl_tp before calling host pthread sync primitives */
        uintptr_t prev_tp = 0;
        (void)dijun_tcb_enter_host_c(&prev_tp);
        pthread_mutex_lock(&a->mtx);
        a->ready = 1;
        pthread_cond_signal(&a->cv);
        pthread_mutex_unlock(&a->mtx);
        for (;;) {
            /* Cancellation point */
            usleep(10000);
        }
        dijun_tcb_leave_host_c(prev_tp);
    }
    return (void *)(uintptr_t)0x0A0AULL;
}

static void host_usr1_onstack_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig; (void)info; (void)uctx;
}

#ifndef DIJUN_R3P1C_UNDER_SAN
static sigjmp_buf g_late_segv_jmp;
static volatile uintptr_t g_late_segv_seen_tp = 0;
static volatile int g_late_segv_ver = 0;

static void host_late_dfx_segv_v1(int sig, siginfo_t *info, void *uctx) {
    (void)info; (void)uctx;
    if (sig == SIGSEGV) {
        g_late_segv_seen_tp = dijun_tcb_read_tp();
        g_late_segv_ver = 1;
        siglongjmp(g_late_segv_jmp, 1);
    }
}

static void host_late_dfx_segv_v2(int sig, siginfo_t *info, void *uctx) {
    (void)info; (void)uctx;
    if (sig == SIGSEGV) {
        g_late_segv_seen_tp = dijun_tcb_read_tp();
        g_late_segv_ver = 2;
        siglongjmp(g_late_segv_jmp, 2);
    }
}

static void *cold_thread_ensure_worker(void *arg) {
    (void)arg;
    uintptr_t btp = dijun_tcb_ensure_current();
    assert(btp != 0);
    return NULL;
}
#endif

static void *concurrent_sigguard_and_wrap_worker(void *arg) {
    uintptr_t tid = (uintptr_t)arg;
    for (int i = 0; i < 32; ++i) {
        assert(dijun_tcb_ensure_current() != 0);
        (void)dijun_tcb_install_host_signal_guard_for_sig(SIGUSR1);
        void *w = dijun_tramp_wrap_host_fn((void *)host_set_blob_cb);
        assert(w != NULL);
        (void)tid;
    }
    return NULL;
}

static void test_sigaltstack_and_sigguard_backfill(void) {
    /* 4a. Bionic thread 64 KiB sigaltstack lifecycle: normal return + pthread_exit + cancel */
    for (int iter = 0; iter < 8; ++iter) {
        altstack_worker_arg_t a0, a1;
        memset(&a0, 0, sizeof(a0));
        memset(&a1, 0, sizeof(a1));
        a0.mode = 0;
        a1.mode = 1;

        pthread_t t0, t1;
        assert(dijun_test_bionic_pthread_create(&t0, NULL, altstack_worker_fn, &a0) == 0);
        assert(dijun_test_bionic_pthread_create(&t1, NULL, altstack_worker_fn, &a1) == 0);
        void *r0 = NULL, *r1 = NULL;
        assert(pthread_join(t0, &r0) == 0 && (uintptr_t)r0 == 0x0A0AULL);
        assert(pthread_join(t1, &r1) == 0 && (uintptr_t)r1 == 0xE117ULL);
        assert(a0.saw_active_altstack == 1 && a0.saw_size >= DIJUN_BIONIC_SIGALTSTACK_BYTES);
        assert(a1.saw_active_altstack == 1 && a1.saw_size >= DIJUN_BIONIC_SIGALTSTACK_BYTES);
    }

    /* Cancellation path must also unwind pthread_cleanup_push and free sigaltstack (LSan 0-leak) */
    {
        altstack_worker_arg_t ac;
        memset(&ac, 0, sizeof(ac));
        ac.mode = 2;
        pthread_mutex_init(&ac.mtx, NULL);
        pthread_cond_init(&ac.cv, NULL);
        pthread_t tc;
        assert(dijun_test_bionic_pthread_create(&tc, NULL, altstack_worker_fn, &ac) == 0);
        pthread_mutex_lock(&ac.mtx);
        while (!ac.ready) {
            pthread_cond_wait(&ac.cv, &ac.mtx);
        }
        pthread_mutex_unlock(&ac.mtx);
        assert(pthread_cancel(tc) == 0);
        void *rc = NULL;
        assert(pthread_join(tc, &rc) == 0 && rc == PTHREAD_CANCELED);
        assert(ac.saw_active_altstack == 1 && ac.saw_size >= DIJUN_BIONIC_SIGALTSTACK_BYTES);
        pthread_cond_destroy(&ac.cv);
        pthread_mutex_destroy(&ac.mtx);
    }

    /* R2 Adversarial: thread switches to its own custom sigaltstack -> release MUST NOT clobber it & 0-leak */
    {
        dijun_tcb_thread_altstack_t st;
        assert(dijun_tcb_thread_altstack_install(&st, DIJUN_BIONIC_SIGALTSTACK_BYTES) == 1);
        void *custom_buf = malloc(DIJUN_BIONIC_SIGALTSTACK_BYTES);
        assert(custom_buf != NULL);
        stack_t custom_ss, cur_ss, dis_ss;
        memset(&custom_ss, 0, sizeof(custom_ss));
        custom_ss.ss_sp = custom_buf;
        custom_ss.ss_size = DIJUN_BIONIC_SIGALTSTACK_BYTES;
        assert(sigaltstack(&custom_ss, NULL) == 0);

        dijun_tcb_thread_altstack_release(&st);
        memset(&cur_ss, 0, sizeof(cur_ss));
        assert(sigaltstack(NULL, &cur_ss) == 0);
        assert(cur_ss.ss_sp == custom_buf && (cur_ss.ss_flags & SS_DISABLE) == 0);

        memset(&dis_ss, 0, sizeof(dis_ss));
        dis_ss.ss_flags = SS_DISABLE;
        assert(sigaltstack(&dis_ss, NULL) == 0);
        free(custom_buf);
    }

    /* 4b. SA_ONSTACK flag preservation on host signal guard install */
    struct sigaction sa_u1, old_u1, chk_u1;
    memset(&sa_u1, 0, sizeof(sa_u1));
    sa_u1.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sa_u1.sa_sigaction = host_usr1_onstack_handler;
    assert(sigaction(SIGUSR1, &sa_u1, &old_u1) == 0);
    assert(dijun_tcb_install_host_signal_guard_for_sig(SIGUSR1) == 1);
    memset(&chk_u1, 0, sizeof(chk_u1));
    assert(sigaction(SIGUSR1, NULL, &chk_u1) == 0);
    assert((chk_u1.sa_flags & SA_ONSTACK) != 0);
    assert((chk_u1.sa_flags & SA_SIGINFO) != 0);

    /* 4c. 8-thread concurrent ensure_current + signal guard + host wrap (TSan 0-race) */
    pthread_t workers[8];
    for (int i = 0; i < 8; ++i) {
        assert(pthread_create(&workers[i], NULL, concurrent_sigguard_and_wrap_worker, (void *)(uintptr_t)i) == 0);
    }
    for (int i = 0; i < 8; ++i) {
        assert(pthread_join(workers[i], NULL) == 0);
    }
    assert(sigaction(SIGUSR1, &old_u1, NULL) == 0);

#ifndef DIJUN_R3P1C_UNDER_SAN
    /* 4d. Late SIGSEGV (DFX_SignalHandler) backfill in dijun_tcb_ensure_current() */
    struct sigaction orig_segv, dfl_segv, late_sa, cur_segv;
    memset(&dfl_segv, 0, sizeof(dfl_segv));
    dfl_segv.sa_handler = SIG_DFL;
    assert(sigaction(SIGSEGV, &dfl_segv, &orig_segv) == 0);
    dijun_tcb_reset_sig_guard_for_test(SIGSEGV);
    assert(dijun_tcb_signal_guard_prev_fn(SIGSEGV) == NULL);

    /* Ensure current while SIGSEGV is SIG_DFL -> stays NULL */
    assert(dijun_tcb_ensure_current() == g_expected_bionic_tp);
    assert(dijun_tcb_signal_guard_prev_fn(SIGSEGV) == NULL);

    /* Simulate host installing DFX_SignalHandler AFTER runtime acquire */
    memset(&late_sa, 0, sizeof(late_sa));
    late_sa.sa_flags = SA_SIGINFO;
    late_sa.sa_sigaction = host_late_dfx_segv_v1;
    assert(sigaction(SIGSEGV, &late_sa, NULL) == 0);

    /* Next dijun_tcb_ensure_current() in musl_tp MUST backfill SIGSEGV guard & enable SA_ONSTACK */
    assert(dijun_tcb_ensure_current() == g_expected_bionic_tp);
    assert(dijun_tcb_signal_guard_prev_fn(SIGSEGV) == (void *)host_late_dfx_segv_v1);
    memset(&cur_segv, 0, sizeof(cur_segv));
    assert(sigaction(SIGSEGV, NULL, &cur_segv) == 0);
    assert((cur_segv.sa_flags & SA_ONSTACK) != 0);
    assert((cur_segv.sa_flags & SA_SIGINFO) != 0);

    /* Deliver SIGSEGV inside bionic_tp -> late DFX v1 MUST see musl_tp */
    g_late_segv_seen_tp = 0;
    g_late_segv_ver = 0;
    if (sigsetjmp(g_late_segv_jmp, 1) == 0) {
        uintptr_t p2 = 0;
        (void)dijun_tcb_enter_bionic_c(&p2);
        assert(dijun_tcb_read_tp() == g_expected_bionic_tp);
        raise(SIGSEGV);
        assert(0 && "unreachable");
    }
    assert(g_late_segv_ver == 1 && g_late_segv_seen_tp == g_expected_musl_tp);
    assert(dijun_tcb_read_tp() == g_expected_musl_tp);
    dijun_tcb_prepare_thread_exit();

    /* Simulate host OVERWRITING SIGSEGV handler with v2 after v1 was guarded;
     * new thread cold ensure_current() must re-capture v2 automatically! */
    memset(&late_sa, 0, sizeof(late_sa));
    late_sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    late_sa.sa_sigaction = host_late_dfx_segv_v2;
    assert(sigaction(SIGSEGV, &late_sa, NULL) == 0);

    pthread_t th_cold;
    assert(pthread_create(&th_cold, NULL, cold_thread_ensure_worker, NULL) == 0);
    assert(pthread_join(th_cold, NULL) == 0);
    assert(dijun_tcb_signal_guard_prev_fn(SIGSEGV) == (void *)host_late_dfx_segv_v2);

    assert(sigaction(SIGSEGV, &orig_segv, NULL) == 0);
#endif
    printf("[OK] test_sigaltstack_and_sigguard_backfill (64KiB altstack return/exit/cancel 0-leak, SA_ONSTACK, late SIGSEGV backfill)\n");
}

typedef VkResult (*pfn_vk_set_front_win_huawei_t)(VkDevice, uint32_t, const char *);

static PFN_vkVoidFunction mock_huawei_raw_gdpa(VkDevice dev, const char *pName) {
    (void)dev;
    (void)pName;
    /* Stock Mali-G925 and PanVK return NULL for Huawei Maleoon extension proc */
    return NULL;
}

static VkResult mock_huawei_raw_create_dev(VkPhysicalDevice pd, const void *ci,
                                           const void *alloc, VkDevice *out_dev) {
    (void)pd; (void)ci; (void)alloc;
    if (out_dev) *out_dev = (VkDevice)(uintptr_t)0x564B4445ULL;
    return VK_SUCCESS;
}

static PFN_vkVoidFunction mock_huawei_fb_gipa(VkInstance inst, const char *pName) {
    (void)inst;
    if (pName && strcmp(pName, "vkGetDeviceProcAddr") == 0) {
        return (PFN_vkVoidFunction)mock_huawei_raw_gdpa;
    }
    return NULL;
}

static void *huawei_front_win_worker(void *arg) {
    pfn_vk_set_front_win_huawei_t fn = (pfn_vk_set_front_win_huawei_t)arg;
    VkDevice dev = (VkDevice)(uintptr_t)0x564B4445ULL;
    for (uint32_t i = 0; i < 64; ++i) {
        assert(fn(dev, i & 1U, (i & 2U) ? "com.ohos.sceneboard" : NULL) == VK_SUCCESS);
    }
    return NULL;
}

static void test_vk_set_front_window_status_huawei(void) {
    VkInstance fake_inst = (VkInstance)(uintptr_t)0x494E5354ULL;
    VkDevice fake_dev = (VkDevice)(uintptr_t)0x564B4445ULL;

    /* 1. Mali primary path: both GetInstanceProcAddr and GetDeviceProcAddr resolve */
    dijun_vk_test_bind_mock_backend(mock_huawei_raw_create_dev, mock_huawei_raw_gdpa);
    PFN_vkVoidFunction p_gipa = vk_icdGetInstanceProcAddr(fake_inst, "vkSetFrontWindowStatusHUAWEI");
    assert(p_gipa != NULL);
    PFN_vkVoidFunction (*mali_gdpa)(VkDevice, const char *) =
        (PFN_vkVoidFunction (*)(VkDevice, const char *))vk_icdGetInstanceProcAddr(fake_inst, "vkGetDeviceProcAddr");
    assert(mali_gdpa != NULL);
    PFN_vkVoidFunction p_gdpa = mali_gdpa(fake_dev, "vkSetFrontWindowStatusHUAWEI");
    assert(p_gdpa != NULL && p_gdpa == p_gipa);
    /* Unknown HUAWEI proc must still return NULL (no wildcard spoofing) */
    assert(mali_gdpa(fake_dev, "vkNonExistentHUAWEI") == NULL);

    pfn_vk_set_front_win_huawei_t fn = (pfn_vk_set_front_win_huawei_t)p_gdpa;
    assert(fn(fake_dev, 1U, "com.ohos.sceneboard") == VK_SUCCESS);
    assert(fn(fake_dev, 0U, "com.huawei.hmsapp.totemweather") == VK_SUCCESS);
    assert(fn(NULL, 0U, NULL) == VK_SUCCESS);

    /* Concurrent 8-thread invocation check (TSan race-freedom) */
    pthread_t th[8];
    for (int i = 0; i < 8; ++i) {
        assert(pthread_create(&th[i], NULL, huawei_front_win_worker, (void *)fn) == 0);
    }
    for (int i = 0; i < 8; ++i) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    dijun_vk_test_bind_mock_backend(NULL, NULL);

    /* 2. PanVK fallback path: both GetInstanceProcAddr and fb_wrapped_GetDeviceProcAddr resolve */
    dijun_vk_test_bind_panvk_fallback(mock_huawei_fb_gipa, NULL);
    PFN_vkVoidFunction fb_p_gipa = vk_icdGetInstanceProcAddr(fake_inst, "vkSetFrontWindowStatusHUAWEI");
    assert(fb_p_gipa != NULL);
    PFN_vkVoidFunction (*fb_gdpa)(VkDevice, const char *) =
        (PFN_vkVoidFunction (*)(VkDevice, const char *))vk_icdGetInstanceProcAddr(fake_inst, "vkGetDeviceProcAddr");
    assert(fb_gdpa != NULL);
    PFN_vkVoidFunction fb_p_gdpa = fb_gdpa(fake_dev, "vkSetFrontWindowStatusHUAWEI");
    assert(fb_p_gdpa != NULL && fb_p_gdpa == fb_p_gipa);
    assert(fb_gdpa(fake_dev, "vkNonExistentHUAWEI") == NULL);
    assert(((pfn_vk_set_front_win_huawei_t)fb_p_gdpa)(fake_dev, 1U, "com.ohos.sceneboard") == VK_SUCCESS);
    dijun_vk_test_bind_panvk_fallback(NULL, NULL);

    printf("[OK] test_vk_set_front_window_status_huawei (Mali+PanVK GIPA/GDPA, NULL-safe, 8-thread TSan, unknown-proc NULL)\n");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    test_egl_blob_cache_and_fail_closed();
    test_egl_and_gles_debug_callbacks();
    test_vulkan_callbacks_and_allocators();
    test_vk_set_front_window_status_huawei();
    test_sigaltstack_and_sigguard_backfill();
    printf("TEST_R3P1_C_CALLBACKS_AND_SIGGUARD=PASS\n");
    return 0;
}
