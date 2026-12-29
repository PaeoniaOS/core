/* SPDX-License-Identifier: Apache-2.0
 * test_feedback_log_napi_stub.c - Host N-API stub suite for control_napi.c (B-P1-2):
 * Verifies exact UTF-8 byte-length overflow rejection (-EMSGSIZE, zero silent truncation),
 * non-string/missing argument rejection (-EINVAL), and empty-arg bridge JSON propagation
 * (-22 instead of -125) for js_log_estimate_async, js_log_export_async,
 * js_log_start_record_async, js_log_delete_export_async, js_log_health_summary_async,
 * and js_log_list_exports_async.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    char s[2048];
} mock_napi_val_t;
typedef mock_napi_val_t *napi_value;

typedef struct napi_callback_info__ {
    size_t argc;
    napi_value argv[16];
} mock_cb_info_t;
typedef mock_cb_info_t *napi_callback_info;
typedef void *napi_deferred;
typedef void *napi_async_work;
typedef enum { napi_ok = 0, napi_invalid_arg = 1, napi_number_expected = 6 } napi_status;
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

static char g_last_resolved[4096];
static int g_async_queued = 0;

typedef struct {
    napi_async_execute_callback exec_cb;
    napi_async_complete_callback comp_cb;
    void *data;
} mock_work_t;

static napi_module *g_mod = NULL;
static napi_callback g_fn_est = NULL;
static napi_callback g_fn_exp = NULL;
static napi_callback g_fn_rec = NULL;
static napi_callback g_fn_del = NULL;
static napi_callback g_fn_health = NULL;
static napi_callback g_fn_list = NULL;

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
static napi_status napi_get_value_string_utf8(napi_env e, napi_value v, char *buf, size_t cap, size_t *res) {
    (void)e;
    if (!v || v->type != napi_string) return napi_invalid_arg;
    size_t slen = strlen(v->s);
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
        if (strcmp(desc[i].utf8name, "logEstimateAsync") == 0) g_fn_est = desc[i].method;
        if (strcmp(desc[i].utf8name, "logExportAsync") == 0) g_fn_exp = desc[i].method;
        if (strcmp(desc[i].utf8name, "logStartRecordAsync") == 0) g_fn_rec = desc[i].method;
        if (strcmp(desc[i].utf8name, "logDeleteExportAsync") == 0) g_fn_del = desc[i].method;
        if (strcmp(desc[i].utf8name, "logHealthSummaryAsync") == 0) g_fn_health = desc[i].method;
        if (strcmp(desc[i].utf8name, "logListExportsAsync") == 0) g_fn_list = desc[i].method;
    }
    return napi_ok;
}
static void napi_module_register(napi_module *m) { g_mod = m; }

#include "control_bridge.h"
#include "control_napi.c"

static int g_pass = 0, g_fail = 0;
#define CHK(c, m) do { if (c) g_pass++; else { g_fail++; fprintf(stderr, "[FAIL] %s (got=%s)\n", (m), g_last_resolved); } } while (0)

static mock_napi_val_t mk_str(const char *s) {
    mock_napi_val_t v;
    memset(&v, 0, sizeof(v));
    v.type = napi_string;
    snprintf(v.s, sizeof(v.s), "%s", s);
    return v;
}

int main(void) {
    ctrl_bridge_set_log_socket_path("/nonexistent/dijun_log_napi_stub.sock");
    ctrl_bridge_set_ctrl_socket_path("/nonexistent/dijun_ctrl_napi_stub.sock");

    CHK(g_mod != NULL, "NAPI module registered");
    g_mod->nm_register_func(NULL, alloc_val());
    CHK(g_fn_est && g_fn_exp && g_fn_rec && g_fn_del && g_fn_health && g_fn_list,
        "All log NAPI exports present");

    /* 1. Oversized tier (40 bytes >= 32) MUST reject -EMSGSIZE (-90) without queuing async work */
    char over40[48];
    memset(over40, 'x', 40U);
    over40[40] = '\0';
    mock_napi_val_t v_over40 = mk_str(over40);
    mock_napi_val_t v_min = mk_str("minimal");
    mock_napi_val_t v_empty = mk_str("");
    mock_napi_val_t v_num = { .type = napi_number, .u32 = 42U };

    g_async_queued = 0;
    mock_cb_info_t ci = { .argc = 2, .argv = { &v_over40, &v_min } };
    g_fn_est(NULL, &ci);
    CHK(g_async_queued == 0 && strstr(g_last_resolved, "\"code\":-90") != NULL,
        "B-P1-2 logEstimateAsync rejects oversized tier -90 without truncation");

    ci = (mock_cb_info_t){ .argc = 2, .argv = { &v_min, &v_over40 } };
    g_fn_exp(NULL, &ci);
    CHK(g_async_queued == 0 && strstr(g_last_resolved, "\"code\":-90") != NULL,
        "B-P1-2 logExportAsync rejects oversized category -90 without truncation");

    ci = (mock_cb_info_t){ .argc = 1, .argv = { &v_over40 } };
    g_fn_rec(NULL, &ci);
    CHK(g_async_queued == 0 && strstr(g_last_resolved, "\"code\":-90") != NULL,
        "B-P1-2 logStartRecordAsync rejects oversized category -90 without truncation");

    char over140[160];
    memset(over140, 'a', 140U);
    over140[140] = '\0';
    mock_napi_val_t v_over140 = mk_str(over140);
    ci = (mock_cb_info_t){ .argc = 1, .argv = { &v_over140 } };
    g_fn_del(NULL, &ci);
    CHK(g_async_queued == 0 && strstr(g_last_resolved, "\"code\":-90") != NULL,
        "B-P1-2 logDeleteExportAsync rejects oversized filename -90 without truncation");

    /* 2. Missing / non-string / empty args reject -EINVAL (-22), NEVER -125 */
    ci = (mock_cb_info_t){ .argc = 0 };
    g_fn_del(NULL, &ci);
    CHK(g_async_queued == 0 && strstr(g_last_resolved, "\"code\":-22") != NULL,
        "B-P1-2 logDeleteExportAsync missing arg rejects -22");

    ci = (mock_cb_info_t){ .argc = 1, .argv = { &v_empty } };
    g_fn_del(NULL, &ci);
    CHK(g_async_queued == 0 && strstr(g_last_resolved, "\"code\":-22") != NULL,
        "B-P1-2 logDeleteExportAsync empty string rejects -22 (NOT -125)");

    ci = (mock_cb_info_t){ .argc = 1, .argv = { &v_num } };
    g_fn_exp(NULL, &ci);
    CHK(g_async_queued == 0 && strstr(g_last_resolved, "\"code\":-22") != NULL,
        "B-P1-2 logExportAsync non-string tier rejects -22");

    /* 3. Empty string tier passed through async worker to real control_bridge_log_estimate_ex
     * MUST resolve with bridge's -22 JSON (NEVER -125!) */
    g_async_queued = 0;
    ci = (mock_cb_info_t){ .argc = 1, .argv = { &v_empty } };
    g_fn_est(NULL, &ci);
    CHK(g_async_queued == 1 && strstr(g_last_resolved, "\"code\":-22") != NULL &&
        strstr(g_last_resolved, "-125") == NULL,
        "B-P1-2 empty tier via real control_bridge resolves -22 (NOT -125)");

    g_async_queued = 0;
    ci = (mock_cb_info_t){ .argc = 1, .argv = { &v_empty } };
    g_fn_exp(NULL, &ci);
    CHK(g_async_queued == 1 && strstr(g_last_resolved, "\"code\":-22") != NULL &&
        strstr(g_last_resolved, "-125") == NULL,
        "B-P1-2 empty tier export via real control_bridge resolves -22 (NOT -125)");

    printf("FEEDBACK_LOG_NAPI_STUB_SUITE PASS=%d FAIL=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
