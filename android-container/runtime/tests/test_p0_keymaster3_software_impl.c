/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Host 3-mode (Normal / ASan+UBSan / TSan) unit & concurrency test suite for
 * bsp/anco-runtime/src/container/keymaster3_software_impl_anco.c.
 */

#define _POSIX_C_SOURCE 200809L

#include "keymaster3_software_impl_anco.h"

#include <assert.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct fake_ctx {
    uint32_t magic;
    int32_t km_version;
    int32_t security_level;
    uint32_t os_ver;
    uint32_t os_pl;
    uint32_t vendor_pl;
    uint32_t boot_pl;
} fake_ctx_t;

typedef struct fake_dev {
    uint32_t magic;
    fake_ctx_t *ctx;
    int32_t hw_profile;
} fake_dev_t;

static atomic_int g_dlopen_calls = 0;
static atomic_int g_dlsym_calls = 0;
static atomic_int g_dlclose_calls = 0;
static atomic_int g_ctx_ctor_calls = 0;
static atomic_int g_ctx_dtor_calls = 0;
static atomic_int g_dev_ctor_calls = 0;
static atomic_int g_alloc_calls = 0;
static atomic_int g_nothrow_alloc_calls = 0;
static atomic_int g_free_calls = 0;
static atomic_int g_warn_logs = 0;
static int g_dev_lib_tag = 0x1111;
static int g_ctx_lib_tag = 0x2222;
static const uint8_t g_fake_nothrow_tag = 0x5Au;
static bool g_fail_dev_primary = false;
static bool g_fail_dev_fallback = false;
static bool g_fail_ctx_lib = false;
static bool g_fail_dlsym = false;
static bool g_provide_nothrow_new = false;
static bool g_hide_op_new = false;
static bool g_hide_op_del = false;
static int32_t g_set_sys_rc = 0;
static int32_t g_set_vpl_rc = 0;
static int32_t g_set_bpl_rc = 0;
static int g_fail_alloc_on_nth = 0;
static bool g_use_hw_patch = false;
static bool g_set_vendor_patch = false;

static void *fake_op_new_nothrow(size_t sz, const void *tag)
{
    int n = atomic_fetch_add(&g_nothrow_alloc_calls, 1) + 1;
    assert(tag != NULL);
    if (g_fail_alloc_on_nth > 0 && n == g_fail_alloc_on_nth) {
        return NULL;
    }
    return malloc(sz);
}

static void *fake_op_new(size_t sz)
{
    int n = atomic_fetch_add(&g_alloc_calls, 1) + 1;
    if (g_fail_alloc_on_nth > 0 && n == g_fail_alloc_on_nth) {
        return NULL;
    }
    return malloc(sz);
}

static void fake_op_del(void *ptr)
{
    atomic_fetch_add(&g_free_calls, 1);
    free(ptr);
}

static void fake_ctx_ctor(void *mem, int32_t km_ver, int32_t sec_level)
{
    fake_ctx_t *c = (fake_ctx_t *)mem;
    atomic_fetch_add(&g_ctx_ctor_calls, 1);
    c->magic = 0x43545833u;
    c->km_version = km_ver;
    c->security_level = sec_level;
}

static void fake_ctx_dtor(void *mem)
{
    fake_ctx_t *c = (fake_ctx_t *)mem;
    atomic_fetch_add(&g_ctx_dtor_calls, 1);
    c->magic = 0u;
}

static int32_t fake_ctx_set_sys(void *mem, uint32_t os_ver, uint32_t os_pl)
{
    fake_ctx_t *c = (fake_ctx_t *)mem;
    c->os_ver = os_ver;
    c->os_pl = os_pl;
    return g_set_sys_rc;
}

static int32_t fake_ctx_set_vendor_pl(void *mem, uint32_t vpl)
{
    fake_ctx_t *c = (fake_ctx_t *)mem;
    c->vendor_pl = vpl;
    return g_set_vpl_rc;
}

static int32_t fake_ctx_set_boot_pl(void *mem, uint32_t bpl)
{
    fake_ctx_t *c = (fake_ctx_t *)mem;
    c->boot_pl = bpl;
    return g_set_bpl_rc;
}

static void fake_dev_ctor(void *mem, void *ctx, int32_t hw_profile)
{
    fake_dev_t *d = (fake_dev_t *)mem;
    atomic_fetch_add(&g_dev_ctor_calls, 1);
    d->magic = 0x44455633u;
    d->ctx = (fake_ctx_t *)ctx;
    d->hw_profile = hw_profile;
}

static void *mock_dlopen(const char *path, int flags)
{
    (void)flags;
    atomic_fetch_add(&g_dlopen_calls, 1);
    if (path == NULL) return NULL;
    if (strcmp(path, DIJUN_KM3_DEVICE_LIB_PRIMARY) == 0) {
        return g_fail_dev_primary ? NULL : &g_dev_lib_tag;
    }
    if (strcmp(path, DIJUN_KM3_DEVICE_LIB_FALLBACK) == 0) {
        return g_fail_dev_fallback ? NULL : &g_dev_lib_tag;
    }
    if (strcmp(path, DIJUN_KM3_PURESOFT_LIB_PRIMARY) == 0 ||
        strcmp(path, DIJUN_KM3_PURESOFT_LIB_FALLBACK) == 0) {
        return g_fail_ctx_lib ? NULL : &g_ctx_lib_tag;
    }
    return NULL;
}

static void *fn_to_voidp(void (*fn)(void))
{
    void *p = NULL;
    memcpy(&p, &fn, sizeof(p));
    return p;
}

static void *mock_dlsym(void *handle, const char *sym)
{
    atomic_fetch_add(&g_dlsym_calls, 1);
    if (sym == NULL || g_fail_dlsym) return NULL;
    if (handle == &g_dev_lib_tag) {
        if (strcmp(sym, DIJUN_KM3_DEV_CTOR_SYM) == 0) return fn_to_voidp((void (*)(void))fake_dev_ctor);
        if (g_provide_nothrow_new && strcmp(sym, DIJUN_KM3_OP_NEW_NOTHROW_SYM) == 0) {
            return fn_to_voidp((void (*)(void))fake_op_new_nothrow);
        }
        if (g_provide_nothrow_new && strcmp(sym, DIJUN_KM3_STD_NOTHROW_SYM) == 0) {
            return (void *)&g_fake_nothrow_tag;
        }
        if (!g_hide_op_new && strcmp(sym, DIJUN_KM3_OP_NEW_SYM) == 0) {
            return fn_to_voidp((void (*)(void))fake_op_new);
        }
        if (!g_hide_op_del && strcmp(sym, DIJUN_KM3_OP_DEL_SYM) == 0) {
            return fn_to_voidp((void (*)(void))fake_op_del);
        }
    }
    if (handle == &g_ctx_lib_tag) {
        if (strcmp(sym, DIJUN_KM3_CTX_CTOR_SYM) == 0) return fn_to_voidp((void (*)(void))fake_ctx_ctor);
        if (strcmp(sym, DIJUN_KM3_CTX_DTOR_SYM) == 0) return fn_to_voidp((void (*)(void))fake_ctx_dtor);
        if (strcmp(sym, DIJUN_KM3_CTX_SET_SYS_VER_SYM) == 0) return fn_to_voidp((void (*)(void))fake_ctx_set_sys);
        if (strcmp(sym, DIJUN_KM3_CTX_SET_VENDOR_PL_SYM) == 0) return fn_to_voidp((void (*)(void))fake_ctx_set_vendor_pl);
        if (strcmp(sym, DIJUN_KM3_CTX_SET_BOOT_PL_SYM) == 0) return fn_to_voidp((void (*)(void))fake_ctx_set_boot_pl);
    }
    return NULL;
}

static int mock_dlclose(void *handle)
{
    (void)handle;
    atomic_fetch_add(&g_dlclose_calls, 1);
    return 0;
}

static const char *mock_dlerror(void)
{
    return "mock dlerror";
}

static int mock_prop_get(const char *key, char *out)
{
    if (strcmp(key, "ro.build.version.release") == 0) {
        return snprintf(out, 92, "16");
    }
    if (strcmp(key, "ro.config.use_hw_security_patch") == 0) {
        return snprintf(out, 92, "%s", g_use_hw_patch ? "true" : "false");
    }
    if (strcmp(key, "ro.huawei.build.version.security_patch") == 0) {
        return snprintf(out, 92, "2026-11-01");
    }
    if (strcmp(key, "ro.build.version.security_patch") == 0) {
        return snprintf(out, 92, "2025-06-05");
    }
    if (strcmp(key, "ro.vendor.build.security_patch") == 0 && g_set_vendor_patch) {
        return snprintf(out, 92, "2025-07-01");
    }
    return 0;
}

static void mock_log(int prio, const char *tag, const char *msg)
{
    if (prio == 5) {
        atomic_fetch_add(&g_warn_logs, 1);
    }
    assert(tag != NULL && strcmp(tag, "dijun_km3_sw") == 0);
    assert(msg != NULL && msg[0] != '\0');
}

static void free_fake_dev(fake_dev_t *d)
{
    if (d != NULL) {
        if (d->ctx != NULL) {
            fake_ctx_dtor(d->ctx);
            free(d->ctx);
        }
        free(d);
    }
}

static void reset_mocks(void)
{
    dijun_km3_ops_t ops;
    dijun_km3_test_reset();
    atomic_store(&g_dlopen_calls, 0);
    atomic_store(&g_dlsym_calls, 0);
    atomic_store(&g_dlclose_calls, 0);
    atomic_store(&g_ctx_ctor_calls, 0);
    atomic_store(&g_ctx_dtor_calls, 0);
    atomic_store(&g_dev_ctor_calls, 0);
    atomic_store(&g_alloc_calls, 0);
    atomic_store(&g_nothrow_alloc_calls, 0);
    atomic_store(&g_free_calls, 0);
    atomic_store(&g_warn_logs, 0);
    g_fail_dev_primary = false;
    g_fail_dev_fallback = false;
    g_fail_ctx_lib = false;
    g_fail_dlsym = false;
    g_provide_nothrow_new = false;
    g_hide_op_new = false;
    g_hide_op_del = false;
    g_set_sys_rc = 0;
    g_set_vpl_rc = 0;
    g_set_bpl_rc = 0;
    g_fail_alloc_on_nth = 0;
    g_use_hw_patch = false;
    g_set_vendor_patch = false;

    memset(&ops, 0, sizeof(ops));
    ops.dlopen_fn = mock_dlopen;
    ops.dlsym_fn = mock_dlsym;
    ops.dlclose_fn = mock_dlclose;
    ops.dlerror_fn = mock_dlerror;
    ops.prop_get_fn = mock_prop_get;
    ops.log_fn = mock_log;
    dijun_km3_test_set_ops(&ops);
}

static void test_parsers(void)
{
    assert(dijun_km3_parse_os_version("16") == 160000u);
    assert(dijun_km3_parse_os_version("16.1.2") == 160102u);
    assert(dijun_km3_parse_os_version("bad") == DIJUN_KM3_DEFAULT_OS_VERSION);
    assert(dijun_km3_parse_os_version("16abc") == DIJUN_KM3_DEFAULT_OS_VERSION);
    assert(dijun_km3_parse_os_version("16.") == DIJUN_KM3_DEFAULT_OS_VERSION);
    assert(dijun_km3_parse_os_version("16.1.") == DIJUN_KM3_DEFAULT_OS_VERSION);
    assert(dijun_km3_parse_os_version("16.1x") == DIJUN_KM3_DEFAULT_OS_VERSION);
    assert(dijun_km3_parse_os_version("16.1.2.3") == DIJUN_KM3_DEFAULT_OS_VERSION);
    assert(dijun_km3_parse_os_version("160") == DIJUN_KM3_DEFAULT_OS_VERSION);
    assert(dijun_km3_parse_patchlevel_ym("2025-06-05") == 202506u);
    assert(dijun_km3_parse_patchlevel_ym("2026-11-01") == 202611u);
    assert(dijun_km3_parse_patchlevel_ym("2026-11") == 202611u);
    assert(dijun_km3_parse_patchlevel_ym("invalid") == DIJUN_KM3_DEFAULT_OS_PATCHLEVEL);
    assert(dijun_km3_parse_patchlevel_ym("2025-06-05xyz") == DIJUN_KM3_DEFAULT_OS_PATCHLEVEL);
    assert(dijun_km3_parse_patchlevel_ym("2025-06foo") == DIJUN_KM3_DEFAULT_OS_PATCHLEVEL);
    assert(dijun_km3_parse_patchlevel_ymd("2025-06-05") == 20250605u);
    assert(dijun_km3_parse_patchlevel_ymd("2026-11-01") == 20261101u);
    assert(dijun_km3_parse_patchlevel_ymd("2025-99-01") == DIJUN_KM3_DEFAULT_VENDOR_PATCHLEVEL);
    assert(dijun_km3_parse_patchlevel_ymd("2025-06-050") == DIJUN_KM3_DEFAULT_VENDOR_PATCHLEVEL);
    assert(dijun_km3_parse_patchlevel_ymd("2025-06-") == DIJUN_KM3_DEFAULT_VENDOR_PATCHLEVEL);
    printf("[PASS] test_parsers\n");
}

static void test_rejects_invalid_instances(void)
{
    reset_mocks();
    assert(HIDL_FETCH_IKeymasterDevice(NULL) == NULL);
    assert(HIDL_FETCH_IKeymasterDevice("") == NULL);
    assert(HIDL_FETCH_IKeymasterDevice("strongbox") == NULL);
    assert(HIDL_FETCH_IKeymasterDevice("tee") == NULL);
    assert(HIDL_FETCH_IKeymasterDevice("default ") == NULL);
    assert(atomic_load(&g_dlopen_calls) == 0);
    printf("[PASS] test_rejects_invalid_instances\n");
}

static void test_nonblocking_software_creation_missing_vendor_patch(void)
{
    fake_dev_t *d = NULL;
    reset_mocks();
    /* Explicitly test donor .130 condition: ro.vendor.build.security_patch absent, hw_patch=true */
    g_use_hw_patch = true;
    g_set_vendor_patch = false;
    d = (fake_dev_t *)HIDL_FETCH_IKeymasterDevice("default");
    assert(d != NULL);
    assert(d->magic == 0x44455633u);
    assert(d->hw_profile == DIJUN_KM3_PROFILE_SOFTWARE);
    assert(d->ctx != NULL);
    assert(d->ctx->magic == 0x43545833u);
    assert(d->ctx->km_version == DIJUN_KM_VERSION_3);
    assert(d->ctx->security_level == DIJUN_SECURITY_LEVEL_SOFTWARE);
    assert(d->ctx->os_ver == 160000u);
    assert(d->ctx->os_pl == 202611u);
    assert(d->ctx->vendor_pl == 20261101u);
    assert(d->ctx->boot_pl == 20261101u);
    free_fake_dev(d);

    /* Explicit vendor patch overrides fallback */
    g_set_vendor_patch = true;
    d = (fake_dev_t *)HIDL_FETCH_IKeymasterDevice("default");
    assert(d != NULL);
    assert(d->ctx->vendor_pl == 20250701u);
    assert(atomic_load(&g_dlopen_calls) == 2); /* cached after first fetch */
    assert(atomic_load(&g_dlclose_calls) == 0);
    free_fake_dev(d);
    printf("[PASS] test_nonblocking_software_creation_missing_vendor_patch\n");
}

static void test_fallback_lib_and_fail_closed_cleanup(void)
{
    fake_dev_t *d = NULL;

    /* Fallback path succeeds when primary fails */
    reset_mocks();
    g_fail_dev_primary = true;
    d = (fake_dev_t *)HIDL_FETCH_IKeymasterDevice("default");
    assert(d != NULL);
    assert(atomic_load(&g_dlopen_calls) == 3); /* dev_prim fail + dev_fb ok + ctx_prim ok */
    free_fake_dev(d);

    /* Fail-closed on missing ctx lib (dev lib closed cleanly) */
    reset_mocks();
    g_fail_ctx_lib = true;
    assert(HIDL_FETCH_IKeymasterDevice("default") == NULL);
    assert(atomic_load(&g_dlclose_calls) == 1);

    /* Fail-closed on missing symbol (both libs closed cleanly) */
    reset_mocks();
    g_fail_dlsym = true;
    assert(HIDL_FETCH_IKeymasterDevice("default") == NULL);
    assert(atomic_load(&g_dlclose_calls) == 2);

    /* OOM on 2nd allocation destroys and frees ctx cleanly (ASan leak check!) */
    reset_mocks();
    g_fail_alloc_on_nth = 2;
    assert(HIDL_FETCH_IKeymasterDevice("default") == NULL);
    assert(atomic_load(&g_ctx_ctor_calls) == 1);
    assert(atomic_load(&g_ctx_dtor_calls) == 1);
    assert(atomic_load(&g_free_calls) == 1);
    assert(atomic_load(&g_dev_ctor_calls) == 0);

    /* P2-2: Prefer nothrow operator new (_ZnwmRKSt9nothrow_t) over throwing _Znwm */
    reset_mocks();
    g_provide_nothrow_new = true;
    d = (fake_dev_t *)HIDL_FETCH_IKeymasterDevice("default");
    assert(d != NULL);
    assert(atomic_load(&g_nothrow_alloc_calls) == 2);
    assert(atomic_load(&g_alloc_calls) == 0);
    free_fake_dev(d);

    /* P2-2: Missing operator delete or operator new MUST Fail-Closed (ZERO malloc/free fallback) */
    reset_mocks();
    g_hide_op_del = true;
    assert(HIDL_FETCH_IKeymasterDevice("default") == NULL);
    assert(atomic_load(&g_dlclose_calls) == 2);

    reset_mocks();
    g_hide_op_new = true;
    assert(HIDL_FETCH_IKeymasterDevice("default") == NULL);
    assert(atomic_load(&g_dlclose_calls) == 2);

    /* P2-2: Non-zero SetSystemVersion/SetVendorPatchlevel/SetBootPatchlevel return codes emit warnings */
    reset_mocks();
    g_provide_nothrow_new = true;
    g_set_sys_rc = -1;
    g_set_vpl_rc = -2;
    g_set_bpl_rc = -3;
    d = (fake_dev_t *)HIDL_FETCH_IKeymasterDevice("default");
    assert(d != NULL);
    assert(atomic_load(&g_warn_logs) == 3);
    free_fake_dev(d);

    printf("[PASS] test_fallback_lib_and_fail_closed_cleanup\n");
}

static void *worker_fetch(void *arg)
{
    int i;
    (void)arg;
    for (i = 0; i < 64; ++i) {
        fake_dev_t *d = (fake_dev_t *)HIDL_FETCH_IKeymasterDevice("default");
        assert(d != NULL && d->hw_profile == DIJUN_KM3_PROFILE_SOFTWARE);
        free_fake_dev(d);
    }
    return NULL;
}

static void test_concurrent_fetch_tsan_safe(void)
{
    enum { NTHREADS = 16 };
    pthread_t tids[NTHREADS];
    int i;

    reset_mocks();
    for (i = 0; i < NTHREADS; ++i) {
        assert(pthread_create(&tids[i], NULL, worker_fetch, NULL) == 0);
    }
    for (i = 0; i < NTHREADS; ++i) {
        assert(pthread_join(tids[i], NULL) == 0);
    }
    assert(atomic_load(&g_dlopen_calls) == 2);
    assert(atomic_load(&g_dev_ctor_calls) == NTHREADS * 64);
    printf("[PASS] test_concurrent_fetch_tsan_safe (16 threads x 64 calls)\n");
}

static void test_real_dlopen_mock_libs(const char *mock_dev_so, const char *mock_ctx_so)
{
    dijun_km3_ops_t ops;
    fake_dev_t *d = NULL;
    if (!mock_dev_so || !mock_ctx_so || !mock_dev_so[0] || !mock_ctx_so[0]) {
        return;
    }
    dijun_km3_test_reset();
    memset(&ops, 0, sizeof(ops));
    ops.log_fn = mock_log;
    ops.prop_get_fn = mock_prop_get;
    ops.device_lib_primary = mock_dev_so;
    ops.device_lib_fallback = "";
    ops.puresoft_lib_primary = mock_ctx_so;
    ops.puresoft_lib_fallback = "";
    dijun_km3_test_set_ops(&ops);

    d = (fake_dev_t *)HIDL_FETCH_IKeymasterDevice("default");
    assert(d != NULL);
    assert(d->magic == 0x534F4654u);
    assert(d->hw_profile == 0);
    assert(d->ctx != NULL && d->ctx->km_version == 30 && d->ctx->security_level == 0);
    free(d->ctx);
    free(d);
    printf("[PASS] test_real_dlopen_mock_libs\n");
}

static void test_keystore2_module_hash_gate_contract(void)
{
    assert(dijun_km3_compat_skips_module_hash_gate(
        DIJUN_KM3_COMPAT_VERSION_NUMBER,
        DIJUN_SECURITY_LEVEL_SOFTWARE,
        DIJUN_KM_ERR_UNIMPLEMENTED) == true);
    assert(dijun_km3_compat_skips_module_hash_gate(30, 1, DIJUN_KM_ERR_UNIMPLEMENTED) == false);
    assert(dijun_km3_compat_skips_module_hash_gate(30, 2, DIJUN_KM_ERR_UNIMPLEMENTED) == false);
    assert(dijun_km3_compat_skips_module_hash_gate(400, 0, DIJUN_KM_ERR_UNIMPLEMENTED) == false);
    assert(dijun_km3_compat_skips_module_hash_gate(30, 0, -33) == false);
    printf("[PASS] test_keystore2_module_hash_gate_contract\n");
}

int main(int argc, char **argv)
{
    test_parsers();
    test_rejects_invalid_instances();
    test_nonblocking_software_creation_missing_vendor_patch();
    test_fallback_lib_and_fail_closed_cleanup();
    test_concurrent_fetch_tsan_safe();
    if (argc > 2) {
        test_real_dlopen_mock_libs(argv[1], argv[2]);
    }
    test_keystore2_module_hash_gate_contract();
    printf("ALL_KM3_HOST_TESTS_PASS=1\n");
    return 0;
}
