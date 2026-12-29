/* SPDX-License-Identifier: Apache-2.0
 * test_local_backup_napi_stub.c - Host N-API stub suite for the 3 LocalBackup
 * `--pass-fd` exports in control_napi.c (R1 P1-1):
 *   - localBackupStartAsync
 *   - localBackupRestoreAsync
 *   - localBackupInspectRecoveryAsync
 *
 * Verifies exact structured `errorCode` emission (LB_ERR_POLICY /
 * LB_ERR_BAD_PASSPHRASE / LB_ERR_INVALID_ARG / LB_ERR_RECOVERY_META),
 * exact binary-length handling (embedded NUL, CR, LF, <8B, >511B),
 * `-EACCES` JSON secret-key injection denial, async/promise failure cleanup,
 * and strict fd_delta == 0 across GCC / ASan+UBSan+LSan / TSan.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct napi_env__ *napi_env;
typedef enum {
    napi_undefined = 0,
    napi_null = 1,
    napi_boolean = 2,
    napi_number = 3,
    napi_string = 4,
    napi_object = 6
} napi_valuetype;

typedef struct napi_value__ {
    napi_valuetype type;
    uint32_t u32;
    int32_t i32;
    int b;
    size_t slen;
    char s[4608];
} mock_napi_val_t;
typedef mock_napi_val_t *napi_value;

typedef struct napi_callback_info__ {
    size_t argc;
    napi_value argv[16];
} mock_cb_info_t;
typedef mock_cb_info_t *napi_callback_info;
typedef void *napi_deferred;
typedef void *napi_async_work;
typedef enum { napi_ok = 0, napi_invalid_arg = 1, napi_generic_failure = 2, napi_number_expected = 6 } napi_status;
typedef enum { napi_default = 0 } napi_property_attributes;
typedef napi_value (*napi_callback)(napi_env, napi_callback_info);
typedef void (*napi_async_execute_callback)(napi_env, void *);
typedef void (*napi_async_complete_callback)(napi_env, napi_status, void *);

typedef struct {
    const char *utf8name;
    napi_value name;
    napi_callback method;
    napi_callback getter;
    napi_callback setter;
    napi_value value;
    napi_property_attributes attributes;
    void *data;
} napi_property_descriptor;

typedef struct {
    int nm_version;
    unsigned int nm_flags;
    const char *nm_filename;
    napi_value (*nm_register_func)(napi_env, napi_value);
    const char *nm_modname;
    void *nm_priv;
    void *reserved[4];
} napi_module;

#define NAPI_AUTO_LENGTH ((size_t)-1)

static mock_napi_val_t g_pool[64];
static size_t g_pool_idx = 0U;
static napi_value alloc_val(void) {
    mock_napi_val_t *v = &g_pool[g_pool_idx++ % 64U];
    memset(v, 0, sizeof(*v));
    return v;
}

static char g_last_resolved[4608];
static int g_async_queued = 0;
static int g_fail_create_promise = 0;
static int g_fail_queue_work = 0;

typedef struct {
    napi_async_execute_callback exec_cb;
    napi_async_complete_callback comp_cb;
    void *data;
} mock_work_t;

static napi_module *g_mod = NULL;
static napi_callback g_fn_lb_start = NULL;
static napi_callback g_fn_lb_restore = NULL;
static napi_callback g_fn_lb_inspect = NULL;

static napi_status napi_get_cb_info(napi_env e, napi_callback_info info, size_t *argc,
                                    napi_value *argv, napi_value *this_arg, void **data) {
    (void)e; (void)this_arg; (void)data;
    size_t cap = *argc;
    size_t n = (info->argc < cap) ? info->argc : cap;
    for (size_t i = 0; i < n; ++i) argv[i] = info->argv[i];
    *argc = info->argc;
    return napi_ok;
}
static napi_status napi_typeof(napi_env e, napi_value v, napi_valuetype *res) {
    (void)e;
    if (!v) { *res = napi_undefined; return napi_ok; }
    *res = v->type;
    return napi_ok;
}
static napi_status napi_get_value_uint32(napi_env e, napi_value v, uint32_t *out) {
    (void)e;
    if (!v || v->type != napi_number) return napi_number_expected;
    *out = v->u32;
    return napi_ok;
}
static napi_status napi_get_value_int32(napi_env e, napi_value v, int32_t *out) {
    (void)e;
    if (!v || v->type != napi_number) return napi_number_expected;
    *out = v->i32;
    return napi_ok;
}
static napi_status napi_get_value_bool(napi_env e, napi_value v, bool *out) {
    (void)e;
    if (!v || v->type != napi_boolean) return napi_invalid_arg;
    *out = v->b ? true : false;
    return napi_ok;
}
static napi_status napi_is_array(napi_env e, napi_value v, bool *out) {
    (void)e; (void)v;
    *out = false;
    return napi_ok;
}
static napi_status napi_get_array_length(napi_env e, napi_value v, uint32_t *out) {
    (void)e; (void)v;
    *out = 0U;
    return napi_invalid_arg;
}
static napi_status napi_get_element(napi_env e, napi_value v, uint32_t idx, napi_value *out) {
    (void)e; (void)v; (void)idx; (void)out;
    return napi_invalid_arg;
}
static napi_status napi_get_value_string_utf8(napi_env e, napi_value v, char *buf, size_t cap, size_t *res) {
    (void)e;
    if (!v || v->type != napi_string) return napi_invalid_arg;
    size_t slen = v->slen;
    if (!buf) {
        if (res) *res = slen;
        return napi_ok;
    }
    if (cap == 0U) {
        if (res) *res = 0U;
        return napi_ok;
    }
    size_t copy = (slen >= cap) ? (cap - 1U) : slen;
    memcpy(buf, v->s, copy);
    buf[copy] = '\0';
    if (res) *res = copy;
    return napi_ok;
}
static napi_status napi_create_string_utf8(napi_env e, const char *s, size_t len, napi_value *res) {
    (void)e;
    napi_value v = alloc_val();
    v->type = napi_string;
    if (len == NAPI_AUTO_LENGTH) len = strlen(s);
    if (len >= sizeof(v->s)) len = sizeof(v->s) - 1U;
    memcpy(v->s, s, len);
    v->s[len] = '\0';
    v->slen = len;
    *res = v;
    return napi_ok;
}
static napi_status napi_get_boolean(napi_env e, bool b, napi_value *res) {
    (void)e;
    napi_value v = alloc_val();
    v->type = napi_boolean;
    v->b = b ? 1 : 0;
    *res = v;
    return napi_ok;
}
static napi_status napi_create_promise(napi_env e, napi_deferred *d, napi_value *p) {
    (void)e;
    g_last_resolved[0] = '\0';
    if (g_fail_create_promise) return napi_generic_failure;
    *d = (void *)1;
    *p = alloc_val();
    return napi_ok;
}
static napi_status napi_resolve_deferred(napi_env e, napi_deferred d, napi_value v) {
    (void)e; (void)d;
    if (v && v->type == napi_string) {
        snprintf(g_last_resolved, sizeof(g_last_resolved), "%s", v->s);
    }
    return napi_ok;
}
static napi_status napi_create_async_work(napi_env e, napi_value r, napi_value n,
                                          napi_async_execute_callback ex,
                                          napi_async_complete_callback cp, void *d,
                                          napi_async_work *w) {
    (void)e; (void)r; (void)n;
    mock_work_t *mw = (mock_work_t *)calloc(1U, sizeof(*mw));
    mw->exec_cb = ex;
    mw->comp_cb = cp;
    mw->data = d;
    *w = mw;
    return napi_ok;
}
static napi_status napi_queue_async_work(napi_env e, napi_async_work w) {
    if (g_fail_queue_work) return napi_generic_failure;
    mock_work_t *mw = (mock_work_t *)w;
    g_async_queued++;
    mw->exec_cb(e, mw->data);
    mw->comp_cb(e, napi_ok, mw->data);
    return napi_ok;
}
static napi_status napi_delete_async_work(napi_env e, napi_async_work w) {
    (void)e;
    free(w);
    return napi_ok;
}
static napi_status napi_define_properties(napi_env e, napi_value obj, size_t cnt,
                                          const napi_property_descriptor *desc) {
    (void)e; (void)obj;
    for (size_t i = 0; i < cnt; ++i) {
        if (strcmp(desc[i].utf8name, "localBackupStartAsync") == 0) g_fn_lb_start = desc[i].method;
        if (strcmp(desc[i].utf8name, "localBackupRestoreAsync") == 0) g_fn_lb_restore = desc[i].method;
        if (strcmp(desc[i].utf8name, "localBackupInspectRecoveryAsync") == 0) g_fn_lb_inspect = desc[i].method;
    }
    return napi_ok;
}
static void napi_module_register(napi_module *m) { g_mod = m; }

#include "control_bridge.h"
#include "control_napi.c"

static int g_pass = 0;
static int g_fail = 0;

#define CHK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[LB_NAPI_STUB_FAIL] line=%d: %s (got=%s)\n", __LINE__, (msg), g_last_resolved); } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    while (readdir(d) != NULL) cnt++;
    closedir(d);
    return cnt - 3;
}

static mock_napi_val_t mk_str_len(const char *s, size_t len) {
    mock_napi_val_t v;
    memset(&v, 0, sizeof(v));
    v.type = napi_string;
    if (len >= sizeof(v.s)) len = sizeof(v.s) - 1U;
    memcpy(v.s, s, len);
    v.s[len] = '\0';
    v.slen = len;
    return v;
}

static mock_napi_val_t mk_str(const char *s) {
    return mk_str_len(s, strlen(s));
}

int main(void) {
    int fd_base = count_open_fds();
    ctrl_bridge_set_local_backup_socket_path("/nonexistent/dijun_lb_napi_stub.sock");

    CHK(g_mod != NULL, "NAPI module registered");
    g_mod->nm_register_func(NULL, alloc_val());
    CHK(g_fn_lb_start && g_fn_lb_restore && g_fn_lb_inspect, "All 3 LocalBackup NAPI exports registered");

    mock_napi_val_t v_ok_bk = mk_str("{\"medium\":\"hdc\",\"userFilesEnabled\":true}");
    mock_napi_val_t v_ok_rs = mk_str("{\"archivePath\":\"/data/bk/a.pabk\",\"restoreDir\":\"/data/rst\",\"verifyOnly\":false}");
    mock_napi_val_t v_bad_notobj = mk_str("not-json");
    mock_napi_val_t v_inj_pw = mk_str("{\"medium\":\"hdc\",\"passphrase\":\"leak1234\"}");
    mock_napi_val_t v_inj_pw2 = mk_str("{\"archivePath\":\"/a.pabk\",\"Password\":\"leak1234\"}");
    mock_napi_val_t v_inj_u = mk_str("{\"medium\":\"hdc\",\"\\u0070assphrase\":\"leak1234\"}");
    mock_napi_val_t v_inj_U = mk_str("{\"medium\":\"hdc\",\"\\U00000070\":\"leak\"}");
    mock_napi_val_t v_pw_ok = mk_str("Paeonia#Valid!2026");
    mock_napi_val_t v_pw_short = mk_str("1234567");
    mock_napi_val_t v_pw_lf = mk_str("Paeonia\nValid!2026");
    mock_napi_val_t v_pw_cr = mk_str("Paeonia\rValid!2026");
    char nul_pw[12] = { 'a', 'b', 'c', 'd', '\0', 'e', 'f', 'g', 'h', 'i', 'j', 'k' };
    mock_napi_val_t v_pw_nul = mk_str_len(nul_pw, sizeof(nul_pw));
    char over512[513];
    memset(over512, 'A', 512U);
    over512[512] = '\0';
    mock_napi_val_t v_pw_over512 = mk_str_len(over512, 512U);
    char over4100[4105];
    memset(over4100, 'x', 4100U);
    over4100[0] = '{';
    over4100[4100] = '\0';
    mock_napi_val_t v_params_over = mk_str_len(over4100, 4100U);
    mock_napi_val_t v_num = { .type = napi_number, .u32 = 42U };
    mock_napi_val_t v_empty = mk_str("");
    mock_napi_val_t v_rdir = mk_str("/data/recovery_bk");

    /* 1. Missing args -> LB_ERR_INVALID_ARG / LB_ERR_RECOVERY_META */
    g_async_queued = 0;
    {
        mock_cb_info_t ci = { .argc = 1, .argv = { &v_ok_bk } };
        (void)g_fn_lb_start(NULL, &ci);
        CHK(strstr(g_last_resolved, "\"errorCode\":\"LB_ERR_INVALID_ARG\"") != NULL && g_async_queued == 0,
            "start argc<2 returns LB_ERR_INVALID_ARG");
    }
    {
        mock_cb_info_t ci = { .argc = 1, .argv = { &v_ok_rs } };
        (void)g_fn_lb_restore(NULL, &ci);
        CHK(strstr(g_last_resolved, "\"errorCode\":\"LB_ERR_INVALID_ARG\"") != NULL && g_async_queued == 0,
            "restore argc<2 returns LB_ERR_INVALID_ARG");
    }
    {
        mock_cb_info_t ci = { .argc = 0, .argv = { NULL } };
        (void)g_fn_lb_inspect(NULL, &ci);
        CHK(strstr(g_last_resolved, "\"errorCode\":\"LB_ERR_RECOVERY_META\"") != NULL && g_async_queued == 0,
            "inspect argc<1 returns LB_ERR_RECOVERY_META");
    }
    {
        mock_cb_info_t ci = { .argc = 1, .argv = { &v_empty } };
        (void)g_fn_lb_inspect(NULL, &ci);
        CHK(strstr(g_last_resolved, "\"errorCode\":\"LB_ERR_RECOVERY_META\"") != NULL && g_async_queued == 0,
            "inspect empty path returns LB_ERR_RECOVERY_META");
    }

    /* 2. Malformed / oversized paramsJson -> LB_ERR_INVALID_ARG */
    {
        mock_cb_info_t ci = { .argc = 2, .argv = { &v_bad_notobj, &v_pw_ok } };
        (void)g_fn_lb_start(NULL, &ci);
        CHK(strstr(g_last_resolved, "\"errorCode\":\"LB_ERR_INVALID_ARG\"") != NULL && g_async_queued == 0,
            "start non-object JSON returns LB_ERR_INVALID_ARG");
    }
    {
        mock_cb_info_t ci = { .argc = 2, .argv = { &v_params_over, &v_pw_ok } };
        (void)g_fn_lb_start(NULL, &ci);
        CHK(strstr(g_last_resolved, "\"errorCode\":\"LB_ERR_INVALID_ARG\"") != NULL &&
            strstr(g_last_resolved, "\"code\":-90") != NULL && g_async_queued == 0,
            "start >4096B paramsJson returns LB_ERR_INVALID_ARG (-EMSGSIZE)");
    }

    /* 3. -EACCES policy injection gates -> LB_ERR_POLICY */
    {
        mock_napi_val_t *injs[4] = { &v_inj_pw, &v_inj_pw2, &v_inj_u, &v_inj_U };
        for (int i = 0; i < 4; ++i) {
            mock_cb_info_t ci = { .argc = 2, .argv = { injs[i], &v_pw_ok } };
            (void)g_fn_lb_start(NULL, &ci);
            CHK(strstr(g_last_resolved, "\"errorCode\":\"LB_ERR_POLICY\"") != NULL &&
                strstr(g_last_resolved, "\"code\":-13") != NULL && g_async_queued == 0,
                "secret-key / unicode injection returns LB_ERR_POLICY (-EACCES)");
        }
        mock_cb_info_t ci = { .argc = 2, .argv = { &v_inj_pw2, &v_pw_ok } };
        (void)g_fn_lb_restore(NULL, &ci);
        CHK(strstr(g_last_resolved, "\"errorCode\":\"LB_ERR_POLICY\"") != NULL && g_async_queued == 0,
            "restore Password key injection returns LB_ERR_POLICY");
    }

    /* 4. Passphrase validation gates -> LB_ERR_BAD_PASSPHRASE */
    {
        struct { mock_napi_val_t *pw; const char *name; } cases[] = {
            { &v_num,        "non-string passphrase" },
            { &v_pw_short,   "7-byte passphrase" },
            { &v_pw_over512, "512-byte passphrase (>511B)" },
            { &v_pw_nul,     "embedded NUL passphrase" },
            { &v_pw_lf,      "LF passphrase" },
            { &v_pw_cr,      "CR passphrase" },
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            mock_cb_info_t ci = { .argc = 2, .argv = { &v_ok_bk, cases[i].pw } };
            (void)g_fn_lb_start(NULL, &ci);
            CHK(strstr(g_last_resolved, "\"errorCode\":\"LB_ERR_BAD_PASSPHRASE\"") != NULL &&
                g_async_queued == 0,
                cases[i].name);
        }
    }

    /* 5. Exact 511B boundary passes pre-validation and reaches offline IPC (LB_ERR_CRYPTO) */
    {
        char exact511[512];
        memset(exact511, 'B', 511U);
        exact511[511] = '\0';
        mock_napi_val_t v_pw_511 = mk_str_len(exact511, 511U);
        mock_cb_info_t ci = { .argc = 2, .argv = { &v_ok_bk, &v_pw_511 } };
        (void)g_fn_lb_start(NULL, &ci);
        CHK(g_async_queued == 1 && strstr(g_last_resolved, "\"errorCode\":\"LB_ERR_CRYPTO\"") != NULL,
            "exact 511B passphrase reaches offline IPC (LB_ERR_CRYPTO)");
    }

    /* 6. Valid restore & inspect offline IPC roundtrip */
    {
        mock_cb_info_t ci = { .argc = 2, .argv = { &v_ok_rs, &v_pw_ok } };
        (void)g_fn_lb_restore(NULL, &ci);
        CHK(g_async_queued == 2 && strstr(g_last_resolved, "\"errorCode\":\"LB_ERR_CRYPTO\"") != NULL,
            "restore offline IPC returns LB_ERR_CRYPTO");
    }
    {
        mock_cb_info_t ci = { .argc = 1, .argv = { &v_rdir } };
        (void)g_fn_lb_inspect(NULL, &ci);
        CHK(g_async_queued == 3 && strstr(g_last_resolved, "\"errorCode\":\"LB_ERR_CRYPTO\"") != NULL,
            "inspect offline IPC returns LB_ERR_CRYPTO");
    }

    /* 7. Promise / async queue failure paths close pass_rfd (zero fd leak) */
    {
        g_fail_create_promise = 1;
        mock_cb_info_t ci = { .argc = 2, .argv = { &v_ok_bk, &v_pw_ok } };
        napi_value rv = g_fn_lb_start(NULL, &ci);
        g_fail_create_promise = 0;
        CHK(rv && rv->type == napi_string && strstr(rv->s, "\"LB_ERR_CRYPTO\"") != NULL,
            "napi_create_promise failure returns LB_ERR_CRYPTO and closes pipe");
    }
    {
        g_fail_queue_work = 1;
        mock_cb_info_t ci = { .argc = 2, .argv = { &v_ok_bk, &v_pw_ok } };
        (void)g_fn_lb_start(NULL, &ci);
        g_fail_queue_work = 0;
        CHK(strstr(g_last_resolved, "\"errorCode\":\"LB_ERR_BUSY\"") != NULL,
            "napi_queue_async_work failure returns LB_ERR_BUSY and closes pipe");
    }

    int fd_end = count_open_fds();
    int fd_delta = fd_end - fd_base;
    CHK(fd_delta == 0, "fd_delta == 0 (zero fd leak)");
    printf("TEST_LOCAL_BACKUP_NAPI_STUB=%s pass=%d fail=%d fd_delta=%d\n",
           g_fail == 0 ? "PASS" : "FAIL", g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
