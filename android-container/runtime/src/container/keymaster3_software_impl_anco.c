/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun XRING O1 AnCo /vendor_spec/lib64/hw/android.hardware.keymaster@3.0-impl.so
 *
 * Compliant, non-blocking SecurityLevel::SOFTWARE Keymaster 3.0 HIDL impl:
 * - Eliminates Kirin "keystore_anco" / ro.tee.anco.hwkeymaster.enbale crash loop.
 * - Eliminates WaitForPropertyCreation("ro.vendor.build.security_patch", INT64_MAX)
 *   infinite hang discovered during real .130 qemu-aarch64 verification.
 * - Uses genuine stock AOSP BoringSSL PureSoftKeymasterContext(KEYMASTER_3, SOFTWARE)
 *   + AndroidKeymaster3Device(ctx, SOFTWARE), honestly reporting isSecure=false.
 * - Preserves stock libkeymaster_portable.so host virt_keymaster_broker UDS
 *   root-key wrapping (/dev/cross/uds/virt_keymaster_broker/virtkeymaster.sock).
 * - Strictly ZERO TEE, StrongBox, Keybox, or hardware attestation forgery.
 */

#include "keymaster3_software_impl_anco.h"

#include <ctype.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __ANDROID__
#include <android/log.h>
#include <sys/system_properties.h>
#define KM3_LOG_INFO ANDROID_LOG_INFO
#define KM3_LOG_WARN ANDROID_LOG_WARN
#define KM3_LOG_ERROR ANDROID_LOG_ERROR
#define KM3_PROP_VALUE_MAX PROP_VALUE_MAX
#else
#define KM3_LOG_INFO 4
#define KM3_LOG_WARN 5
#define KM3_LOG_ERROR 6
#define KM3_PROP_VALUE_MAX 92
#endif

#define KM3_LOG_TAG "dijun_km3_sw"

typedef void *(*km3_op_new_nothrow_fn)(size_t size, const void *nothrow_tag);
typedef void *(*km3_op_new_fn)(size_t size);
typedef void (*km3_op_del_fn)(void *ptr);
typedef void (*km3_ctx_ctor_fn)(void *ctx, int32_t km_version, int32_t security_level);
typedef void (*km3_ctx_dtor_fn)(void *ctx);
typedef int32_t (*km3_ctx_set_sys_ver_fn)(void *ctx, uint32_t os_version, uint32_t os_patchlevel);
typedef int32_t (*km3_ctx_set_u32_fn)(void *ctx, uint32_t val);
typedef void (*km3_dev_ctor_fn)(void *dev, void *ctx, int32_t hw_profile);

typedef struct km3_resolved_syms {
    void *dev_lib_handle;
    void *ctx_lib_handle;
    km3_op_new_nothrow_fn op_new_nothrow;
    const void *nothrow_tag;
    km3_op_new_fn op_new;
    km3_op_del_fn op_del;
    km3_ctx_ctor_fn ctx_ctor;
    km3_ctx_dtor_fn ctx_dtor;
    km3_ctx_set_sys_ver_fn ctx_set_sys_ver;
    km3_ctx_set_u32_fn ctx_set_vendor_pl;
    km3_ctx_set_u32_fn ctx_set_boot_pl;
    km3_dev_ctor_fn dev_ctor;
    bool ready;
} km3_resolved_syms_t;

static pthread_mutex_t g_km3_lock = PTHREAD_MUTEX_INITIALIZER;
static km3_resolved_syms_t g_km3_syms;

#ifdef DIJUN_KM3_TEST_HOOKS
static dijun_km3_ops_t g_km3_ops;
#endif

static void km3_log_fmt(int prio, const char *fmt, ...)
{
    char buf[384];
    va_list ap;

    va_start(ap, fmt);
    (void)vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    buf[sizeof(buf) - 1] = '\0';

#ifdef DIJUN_KM3_TEST_HOOKS
    if (g_km3_ops.log_fn != NULL) {
        g_km3_ops.log_fn(prio, KM3_LOG_TAG, buf);
        return;
    }
#endif

#ifdef __ANDROID__
    (void)__android_log_write(prio, KM3_LOG_TAG, buf);
#else
    (void)fprintf(stderr, "[%s][%d] %s\n", KM3_LOG_TAG, prio, buf);
#endif
}

static void *km3_call_dlopen(const char *path, int flags)
{
#ifdef DIJUN_KM3_TEST_HOOKS
    if (g_km3_ops.dlopen_fn != NULL) {
        return g_km3_ops.dlopen_fn(path, flags);
    }
#endif
    return dlopen(path, flags);
}

static void *km3_call_dlsym(void *handle, const char *sym)
{
#ifdef DIJUN_KM3_TEST_HOOKS
    if (g_km3_ops.dlsym_fn != NULL) {
        return g_km3_ops.dlsym_fn(handle, sym);
    }
#endif
    return dlsym(handle, sym);
}

static int km3_call_dlclose(void *handle)
{
#ifdef DIJUN_KM3_TEST_HOOKS
    if (g_km3_ops.dlclose_fn != NULL) {
        return g_km3_ops.dlclose_fn(handle);
    }
#endif
    return dlclose(handle);
}

static const char *km3_call_dlerror(void)
{
    const char *err = NULL;
#ifdef DIJUN_KM3_TEST_HOOKS
    if (g_km3_ops.dlerror_fn != NULL) {
        err = g_km3_ops.dlerror_fn();
    } else {
        err = dlerror();
    }
#else
    err = dlerror();
#endif
    return (err != NULL) ? err : "unknown dlerror";
}

static int km3_prop_get(const char *key, char *out, size_t out_sz)
{
    if (key == NULL || out == NULL || out_sz < (size_t)KM3_PROP_VALUE_MAX) {
        return 0;
    }
    out[0] = '\0';
#ifdef DIJUN_KM3_TEST_HOOKS
    if (g_km3_ops.prop_get_fn != NULL) {
        int n = g_km3_ops.prop_get_fn(key, out);
        out[out_sz - 1] = '\0';
        return (n > 0) ? n : 0;
    }
#endif
#ifdef __ANDROID__
    {
        int n = __system_property_get(key, out);
        out[out_sz - 1] = '\0';
        return (n > 0) ? n : 0;
    }
#else
    return 0;
#endif
}

static bool km3_parse_u32_digits(const char **p, size_t min_d, size_t max_d, uint32_t *out)
{
    const char *s = *p;
    uint32_t v = 0;
    size_t n = 0;

    while (n < max_d && isdigit((unsigned char)s[n])) {
        v = v * 10u + (uint32_t)(s[n] - '0');
        n++;
    }
    if (n < min_d) {
        return false;
    }
    *p = s + n;
    *out = v;
    return true;
}

static uint32_t km3_parse_os_version_impl(const char *s)
{
    uint32_t major = 0, minor = 0, sub = 0;
    const char *p = s;

    if (s == NULL || s[0] == '\0') {
        return DIJUN_KM3_DEFAULT_OS_VERSION;
    }
    if (!km3_parse_u32_digits(&p, 1, 2, &major)) {
        return DIJUN_KM3_DEFAULT_OS_VERSION;
    }
    if (*p == '.') {
        p++;
        if (!km3_parse_u32_digits(&p, 1, 2, &minor)) {
            return DIJUN_KM3_DEFAULT_OS_VERSION;
        }
        if (*p == '.') {
            p++;
            if (!km3_parse_u32_digits(&p, 1, 2, &sub)) {
                return DIJUN_KM3_DEFAULT_OS_VERSION;
            }
        }
    }
    if (*p != '\0') {
        return DIJUN_KM3_DEFAULT_OS_VERSION;
    }
    return major * 10000u + minor * 100u + sub;
}

static bool km3_parse_ymd_parts(const char *s, uint32_t *year_out, uint32_t *month_out, uint32_t *day_out)
{
    const char *p = s;
    uint32_t y = 0, m = 0, d = 1;

    if (s == NULL || s[0] == '\0') {
        return false;
    }
    if (!km3_parse_u32_digits(&p, 4, 4, &y)) {
        return false;
    }
    if (*p != '-') {
        return false;
    }
    p++;
    if (!km3_parse_u32_digits(&p, 2, 2, &m) || m < 1u || m > 12u) {
        return false;
    }
    if (*p == '-') {
        p++;
        if (!km3_parse_u32_digits(&p, 2, 2, &d) || d < 1u || d > 31u) {
            return false;
        }
    }
    if (*p != '\0') {
        return false;
    }
    if (y < 2000u || y > 2099u) {
        return false;
    }
    *year_out = y;
    *month_out = m;
    *day_out = d;
    return true;
}

static uint32_t km3_parse_patchlevel_ym_impl(const char *s)
{
    uint32_t y = 0, m = 0, d = 0;
    if (!km3_parse_ymd_parts(s, &y, &m, &d)) {
        return DIJUN_KM3_DEFAULT_OS_PATCHLEVEL;
    }
    return y * 100u + m;
}

static uint32_t km3_parse_patchlevel_ymd_impl(const char *s)
{
    uint32_t y = 0, m = 0, d = 0;
    if (!km3_parse_ymd_parts(s, &y, &m, &d)) {
        return DIJUN_KM3_DEFAULT_VENDOR_PATCHLEVEL;
    }
    return y * 10000u + m * 100u + d;
}

static void *km3_open_lib(const char *primary, const char *fallback, int flags)
{
    void *h = km3_call_dlopen(primary, flags);
    if (h == NULL && fallback != NULL && fallback[0] != '\0' && strcmp(primary, fallback) != 0) {
        km3_log_fmt(KM3_LOG_WARN, "dlopen(%s) failed (%s); retrying %s",
                    primary, km3_call_dlerror(), fallback);
        h = km3_call_dlopen(fallback, flags);
    }
    return h;
}

static bool km3_resolve_all_locked(void)
{
    const char *dev_prim = DIJUN_KM3_DEVICE_LIB_PRIMARY;
    const char *dev_fb = DIJUN_KM3_DEVICE_LIB_FALLBACK;
    const char *ctx_prim = DIJUN_KM3_PURESOFT_LIB_PRIMARY;
    const char *ctx_fb = DIJUN_KM3_PURESOFT_LIB_FALLBACK;
    int dl_flags = RTLD_NOW | RTLD_LOCAL;
    void *dev_h = NULL;
    void *ctx_h = NULL;
    void *s_dev_ctor = NULL;
    void *s_ctx_ctor = NULL;
    void *s_ctx_dtor = NULL;
    void *s_set_sys = NULL;
    void *s_set_vpl = NULL;
    void *s_set_bpl = NULL;
    void *s_new_nt = NULL;
    void *s_nt_tag = NULL;
    void *s_new = NULL;
    void *s_del = NULL;

    if (g_km3_syms.ready) {
        return true;
    }

#ifdef RTLD_NODELETE
    dl_flags |= RTLD_NODELETE;
#endif

#ifdef DIJUN_KM3_TEST_HOOKS
    if (g_km3_ops.device_lib_primary != NULL) {
        dev_prim = g_km3_ops.device_lib_primary;
    }
    if (g_km3_ops.device_lib_fallback != NULL) {
        dev_fb = g_km3_ops.device_lib_fallback;
    }
    if (g_km3_ops.puresoft_lib_primary != NULL) {
        ctx_prim = g_km3_ops.puresoft_lib_primary;
    }
    if (g_km3_ops.puresoft_lib_fallback != NULL) {
        ctx_fb = g_km3_ops.puresoft_lib_fallback;
    }
#endif

    dev_h = km3_open_lib(dev_prim, dev_fb, dl_flags);
    if (dev_h == NULL) {
        km3_log_fmt(KM3_LOG_ERROR, "failed to load %s: %s", dev_prim, km3_call_dlerror());
        return false;
    }
    ctx_h = km3_open_lib(ctx_prim, ctx_fb, dl_flags);
    if (ctx_h == NULL) {
        km3_log_fmt(KM3_LOG_ERROR, "failed to load %s: %s", ctx_prim, km3_call_dlerror());
        (void)km3_call_dlclose(dev_h);
        return false;
    }

    s_dev_ctor = km3_call_dlsym(dev_h, DIJUN_KM3_DEV_CTOR_SYM);
    s_ctx_ctor = km3_call_dlsym(ctx_h, DIJUN_KM3_CTX_CTOR_SYM);
    s_ctx_dtor = km3_call_dlsym(ctx_h, DIJUN_KM3_CTX_DTOR_SYM);
    s_set_sys  = km3_call_dlsym(ctx_h, DIJUN_KM3_CTX_SET_SYS_VER_SYM);
    s_set_vpl  = km3_call_dlsym(ctx_h, DIJUN_KM3_CTX_SET_VENDOR_PL_SYM);
    s_set_bpl  = km3_call_dlsym(ctx_h, DIJUN_KM3_CTX_SET_BOOT_PL_SYM);
    s_new_nt   = km3_call_dlsym(dev_h, DIJUN_KM3_OP_NEW_NOTHROW_SYM);
    if (s_new_nt == NULL) {
        s_new_nt = km3_call_dlsym(ctx_h, DIJUN_KM3_OP_NEW_NOTHROW_SYM);
    }
    if (s_new_nt != NULL) {
        s_nt_tag = km3_call_dlsym(dev_h, DIJUN_KM3_STD_NOTHROW_SYM);
        if (s_nt_tag == NULL) {
            s_nt_tag = km3_call_dlsym(ctx_h, DIJUN_KM3_STD_NOTHROW_SYM);
        }
    } else {
        s_new = km3_call_dlsym(dev_h, DIJUN_KM3_OP_NEW_SYM);
        if (s_new == NULL) {
            s_new = km3_call_dlsym(ctx_h, DIJUN_KM3_OP_NEW_SYM);
        }
    }
    s_del = km3_call_dlsym(dev_h, DIJUN_KM3_OP_DEL_SYM);
    if (s_del == NULL) {
        s_del = km3_call_dlsym(ctx_h, DIJUN_KM3_OP_DEL_SYM);
    }

    if (s_dev_ctor == NULL || s_ctx_ctor == NULL || s_ctx_dtor == NULL ||
        s_set_sys == NULL || s_set_vpl == NULL || s_set_bpl == NULL ||
        s_del == NULL || (s_new_nt == NULL && s_new == NULL)) {
        km3_log_fmt(KM3_LOG_ERROR, "missing required stock keymaster or C++ allocator symbols (%s)", km3_call_dlerror());
        (void)km3_call_dlclose(ctx_h);
        (void)km3_call_dlclose(dev_h);
        return false;
    }

    memset(&g_km3_syms, 0, sizeof(g_km3_syms));
    g_km3_syms.dev_lib_handle = dev_h;
    g_km3_syms.ctx_lib_handle = ctx_h;
    memcpy(&g_km3_syms.dev_ctor, &s_dev_ctor, sizeof(g_km3_syms.dev_ctor));
    memcpy(&g_km3_syms.ctx_ctor, &s_ctx_ctor, sizeof(g_km3_syms.ctx_ctor));
    memcpy(&g_km3_syms.ctx_dtor, &s_ctx_dtor, sizeof(g_km3_syms.ctx_dtor));
    memcpy(&g_km3_syms.ctx_set_sys_ver, &s_set_sys, sizeof(g_km3_syms.ctx_set_sys_ver));
    memcpy(&g_km3_syms.ctx_set_vendor_pl, &s_set_vpl, sizeof(g_km3_syms.ctx_set_vendor_pl));
    memcpy(&g_km3_syms.ctx_set_boot_pl, &s_set_bpl, sizeof(g_km3_syms.ctx_set_boot_pl));
    if (s_new_nt != NULL) {
        memcpy(&g_km3_syms.op_new_nothrow, &s_new_nt, sizeof(g_km3_syms.op_new_nothrow));
        g_km3_syms.nothrow_tag = s_nt_tag;
    } else {
        memcpy(&g_km3_syms.op_new, &s_new, sizeof(g_km3_syms.op_new));
    }
    memcpy(&g_km3_syms.op_del, &s_del, sizeof(g_km3_syms.op_del));
    g_km3_syms.ready = true;
    return true;
}

static void *km3_alloc_cxx_obj(const km3_resolved_syms_t *syms, size_t size)
{
    static const uint8_t k_km3_nothrow_dummy = 0u;
    if (syms->op_new_nothrow != NULL) {
        const void *tag = (syms->nothrow_tag != NULL)
            ? syms->nothrow_tag
            : (const void *)&k_km3_nothrow_dummy;
        return syms->op_new_nothrow(size, tag);
    }
    if (syms->op_new != NULL) {
        return syms->op_new(size);
    }
    return NULL;
}

static void km3_read_patch_levels_nonblocking(uint32_t *os_ver_out,
                                              uint32_t *os_pl_out,
                                              uint32_t *vendor_pl_out,
                                              uint32_t *boot_pl_out)
{
    char rel_buf[KM3_PROP_VALUE_MAX];
    char hw_flag[KM3_PROP_VALUE_MAX];
    char os_pl_buf[KM3_PROP_VALUE_MAX];
    char vendor_pl_buf[KM3_PROP_VALUE_MAX];
    uint32_t os_ver = DIJUN_KM3_DEFAULT_OS_VERSION;
    uint32_t os_pl = DIJUN_KM3_DEFAULT_OS_PATCHLEVEL;
    uint32_t vendor_pl = DIJUN_KM3_DEFAULT_VENDOR_PATCHLEVEL;
    uint32_t boot_pl = DIJUN_KM3_DEFAULT_BOOT_PATCHLEVEL;

    if (km3_prop_get("ro.build.version.release", rel_buf, sizeof(rel_buf)) > 0) {
        os_ver = km3_parse_os_version_impl(rel_buf);
    }

    os_pl_buf[0] = '\0';
    if (km3_prop_get("ro.config.use_hw_security_patch", hw_flag, sizeof(hw_flag)) > 0 &&
        strcmp(hw_flag, "true") == 0) {
        (void)km3_prop_get("ro.huawei.build.version.security_patch", os_pl_buf, sizeof(os_pl_buf));
    }
    if (os_pl_buf[0] == '\0') {
        (void)km3_prop_get("ro.build.version.security_patch", os_pl_buf, sizeof(os_pl_buf));
    }
    if (os_pl_buf[0] != '\0') {
        os_pl = km3_parse_patchlevel_ym_impl(os_pl_buf);
    }

    vendor_pl_buf[0] = '\0';
    if (km3_prop_get("ro.vendor.build.security_patch", vendor_pl_buf, sizeof(vendor_pl_buf)) <= 0 &&
        os_pl_buf[0] != '\0') {
        (void)snprintf(vendor_pl_buf, sizeof(vendor_pl_buf), "%s", os_pl_buf);
    }
    if (vendor_pl_buf[0] != '\0') {
        vendor_pl = km3_parse_patchlevel_ymd_impl(vendor_pl_buf);
    }

    /* Matches stock libkeymaster3device.so:0x196ac..0x196c0 (os_patchlevel * 100 | 1) */
    boot_pl = (os_pl * 100u) | 1u;

    *os_ver_out = os_ver;
    *os_pl_out = os_pl;
    *vendor_pl_out = vendor_pl;
    *boot_pl_out = boot_pl;
}

__attribute__((visibility("default")))
void *HIDL_FETCH_IKeymasterDevice(const char *name)
{
    km3_resolved_syms_t syms;
    void *ctx = NULL;
    void *dev = NULL;
    uint32_t os_ver = 0, os_pl = 0, vendor_pl = 0, boot_pl = 0;

    if (name == NULL || strcmp(name, DIJUN_KM3_DEFAULT_INSTANCE) != 0) {
        km3_log_fmt(KM3_LOG_ERROR,
                    "rejecting unsupported keymaster@3.0 instance '%s' (only 'default' allowed)",
                    (name != NULL) ? name : "<null>");
        return NULL;
    }

    if (pthread_mutex_lock(&g_km3_lock) != 0) {
        km3_log_fmt(KM3_LOG_ERROR, "failed to acquire keymaster loader lock");
        return NULL;
    }
    if (!km3_resolve_all_locked()) {
        (void)pthread_mutex_unlock(&g_km3_lock);
        return NULL;
    }
    syms = g_km3_syms;
    (void)pthread_mutex_unlock(&g_km3_lock);

    km3_read_patch_levels_nonblocking(&os_ver, &os_pl, &vendor_pl, &boot_pl);
    km3_log_fmt(KM3_LOG_INFO,
                "creating non-blocking SecurityLevel::SOFTWARE Keymaster 3.0 "
                "(os=%u os_pl=%u vendor_pl=%u boot_pl=%u)",
                os_ver, os_pl, vendor_pl, boot_pl);

    ctx = km3_alloc_cxx_obj(&syms, DIJUN_KM3_PURESOFT_CTX_OBJ_SIZE);
    if (ctx == NULL) {
        km3_log_fmt(KM3_LOG_ERROR, "failed to allocate PureSoftKeymasterContext");
        return NULL;
    }
    memset(ctx, 0, DIJUN_KM3_PURESOFT_CTX_OBJ_SIZE);
    syms.ctx_ctor(ctx, DIJUN_KM_VERSION_3, DIJUN_SECURITY_LEVEL_SOFTWARE);
    {
        int32_t rc_sys = syms.ctx_set_sys_ver(ctx, os_ver, os_pl);
        if (rc_sys != 0) {
            km3_log_fmt(KM3_LOG_WARN, "SetSystemVersion(%u, %u) returned err=%d", os_ver, os_pl, rc_sys);
        }
        int32_t rc_vpl = syms.ctx_set_vendor_pl(ctx, vendor_pl);
        if (rc_vpl != 0) {
            km3_log_fmt(KM3_LOG_WARN, "SetVendorPatchlevel(%u) returned err=%d", vendor_pl, rc_vpl);
        }
        int32_t rc_bpl = syms.ctx_set_boot_pl(ctx, boot_pl);
        if (rc_bpl != 0) {
            km3_log_fmt(KM3_LOG_WARN, "SetBootPatchlevel(%u) returned err=%d", boot_pl, rc_bpl);
        }
    }

    dev = km3_alloc_cxx_obj(&syms, DIJUN_KM3_DEVICE_OBJ_SIZE);
    if (dev == NULL) {
        km3_log_fmt(KM3_LOG_ERROR, "failed to allocate AndroidKeymaster3Device");
        syms.ctx_dtor(ctx);
        syms.op_del(ctx);
        return NULL;
    }
    memset(dev, 0, DIJUN_KM3_DEVICE_OBJ_SIZE);
    /* AndroidKeymaster3Device takes ownership of ctx via AndroidKeymaster(ctx, 16, 3). */
    syms.dev_ctor(dev, ctx, DIJUN_KM3_PROFILE_SOFTWARE);

    km3_log_fmt(KM3_LOG_INFO,
                "Keymaster 3.0 SOFTWARE HAL ready for instance '%s' (isSecure=false)",
                name);
    return dev;
}

#ifdef DIJUN_KM3_TEST_HOOKS
__attribute__((visibility("default")))
void dijun_km3_test_set_ops(const dijun_km3_ops_t *ops)
{
    if (pthread_mutex_lock(&g_km3_lock) != 0) {
        return;
    }
    if (ops != NULL) {
        g_km3_ops = *ops;
    } else {
        memset(&g_km3_ops, 0, sizeof(g_km3_ops));
    }
    (void)pthread_mutex_unlock(&g_km3_lock);
}

__attribute__((visibility("default")))
void dijun_km3_test_reset(void)
{
    if (pthread_mutex_lock(&g_km3_lock) != 0) {
        return;
    }
    memset(&g_km3_syms, 0, sizeof(g_km3_syms));
    memset(&g_km3_ops, 0, sizeof(g_km3_ops));
    (void)pthread_mutex_unlock(&g_km3_lock);
}

__attribute__((visibility("default")))
uint32_t dijun_km3_parse_os_version(const char *s)
{
    return km3_parse_os_version_impl(s);
}

__attribute__((visibility("default")))
uint32_t dijun_km3_parse_patchlevel_ym(const char *s)
{
    return km3_parse_patchlevel_ym_impl(s);
}

__attribute__((visibility("default")))
uint32_t dijun_km3_parse_patchlevel_ymd(const char *s)
{
    return km3_parse_patchlevel_ymd_impl(s);
}

__attribute__((visibility("default")))
bool dijun_km3_compat_skips_module_hash_gate(int32_t keymint_version,
                                             int32_t security_level,
                                             int32_t set_additional_info_err)
{
    if (security_level != DIJUN_SECURITY_LEVEL_SOFTWARE) {
        return false;
    }
    if (keymint_version <= 0 || keymint_version >= DIJUN_KEYSTORE2_MIN_MODULE_HASH_VERSION) {
        return false;
    }
    return (set_additional_info_err == DIJUN_KM_ERR_UNIMPLEMENTED || set_additional_info_err == 0);
}
#endif
