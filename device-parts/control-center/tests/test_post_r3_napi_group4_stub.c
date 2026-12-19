/* SPDX-License-Identifier: Apache-2.0
 * test_post_r3_napi_group4_stub.c - Host stub test for control_napi.c js_set_group4
 * verifying safe default offline_nlp=0U, 8-arg compat, 9-arg dirty_mask dispatch,
 * and Fail-Closed rejection of non-uint32 9th argument.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Provide minimal OHOS node_api.h-compatible types before including control_napi.c */
typedef struct napi_env__ *napi_env;
typedef struct napi_value__ {
    int kind; /* 0 = undef, 1 = u32, 2 = i32, 3 = str, 4 = bool, 5 = bad */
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

static mock_napi_val_t g_ret_pool[32];
static size_t g_ret_idx = 0;
static napi_value alloc_val(void) {
    mock_napi_val_t *v = &g_ret_pool[g_ret_idx++ % 32U];
    memset(v, 0, sizeof(*v));
    return v;
}

static napi_module *g_reg_mod = NULL;
static napi_callback g_fn_set_group4 = NULL;
static napi_callback g_fn_get_state_json = NULL;

static napi_status napi_get_cb_info(napi_env e, napi_callback_info info, size_t *argc,
                                    napi_value *argv, napi_value *this_arg, void **data) {
    (void)e; (void)this_arg; (void)data;
    size_t cap = *argc;
    size_t n = (info->argc < cap) ? info->argc : cap;
    for (size_t i = 0; i < n; ++i) argv[i] = info->argv[i];
    *argc = info->argc;
    return napi_ok;
}
static napi_status napi_get_value_uint32(napi_env e, napi_value v, uint32_t *out) {
    (void)e;
    if (!v || v->kind != 1) return napi_number_expected;
    *out = v->u32;
    return napi_ok;
}
static napi_status napi_get_value_int32(napi_env e, napi_value v, int32_t *out) {
    (void)e;
    if (!v || (v->kind != 2 && v->kind != 1)) return napi_number_expected;
    *out = (v->kind == 2) ? v->i32 : (int32_t)v->u32;
    return napi_ok;
}
static napi_status napi_get_value_string_utf8(napi_env e, napi_value v, char *buf, size_t cap, size_t *res) {
    (void)e;
    if (!v || v->kind != 3) return napi_invalid_arg;
    size_t l = strlen(v->s);
    if (l >= cap) l = cap - 1U;
    memcpy(buf, v->s, l);
    buf[l] = '\0';
    if (res) *res = l;
    return napi_ok;
}
static napi_value make_mock_str(const char *s, size_t len) {
    napi_value v = alloc_val();
    v->kind = 3;
    if (len >= sizeof(v->s)) len = sizeof(v->s) - 1U;
    memcpy(v->s, s, len);
    v->s[len] = '\0';
    return v;
}
static napi_status napi_create_string_utf8(napi_env e, const char *s, size_t len, napi_value *res) {
    (void)e;
    if (len == (size_t)-1) len = strlen(s);
    *res = make_mock_str(s, len);
    return napi_ok;
}
static napi_status napi_get_boolean(napi_env e, bool b, napi_value *res) {
    (void)e;
    napi_value v = alloc_val();
    v->kind = 4;
    v->b = b ? 1 : 0;
    *res = v;
    return napi_ok;
}
static napi_status napi_create_promise(napi_env e, napi_deferred *d, napi_value *p) {
    (void)e; *d = (void *)1; *p = alloc_val(); return napi_ok;
}
static napi_status napi_resolve_deferred(napi_env e, napi_deferred d, napi_value v) {
    (void)e; (void)d; (void)v; return napi_ok;
}
static napi_status napi_create_async_work(napi_env e, napi_value r, napi_value n,
                                          napi_async_execute_callback ex,
                                          napi_async_complete_callback cp, void *d,
                                          napi_async_work *w) {
    (void)e; (void)r; (void)n; (void)ex; (void)cp; (void)d; *w = (void *)1; return napi_ok;
}
static napi_status napi_queue_async_work(napi_env e, napi_async_work w) { (void)e; (void)w; return napi_ok; }
static napi_status napi_delete_async_work(napi_env e, napi_async_work w) { (void)e; (void)w; return napi_ok; }
static napi_status napi_define_properties(napi_env e, napi_value obj, size_t cnt,
                                          const napi_property_descriptor *desc) {
    (void)e; (void)obj;
    for (size_t i = 0; i < cnt; ++i) {
        if (strcmp(desc[i].utf8name, "setGroup4") == 0) g_fn_set_group4 = desc[i].method;
        if (strcmp(desc[i].utf8name, "getStateJson") == 0) g_fn_get_state_json = desc[i].method;
    }
    return napi_ok;
}
static void napi_module_register(napi_module *m) { g_reg_mod = m; }

#define NAPI_AUTO_LENGTH ((size_t)-1)

/* Intercept control_bridge group4 calls to inspect exact arguments */
static struct {
    int called_legacy;
    int called_masked;
    uint32_t fp, st, pm, hb, cid, rec, nlp, wake, mask;
    int ret_rc;
} g_spy;

#include "control_bridge.h"

int ctrl_bridge_state_to_json(char *out, size_t cap) {
    snprintf(out, cap, "{\"offlineNlp\":false,\"legacyGnssNlpOrphan\":true,\"cap\":%zu}", cap);
    return 0;
}
void ctrl_bridge_get_last_error(char *out, size_t cap) { if (out && cap > 0U) out[0] = '\0'; }
int ctrl_bridge_get_rom_version(char *out, size_t cap) { snprintf(out, cap, "r3"); return 0; }
int ctrl_bridge_set_group1_perf_display(uint32_t a,uint32_t b,uint32_t c,uint32_t d,uint32_t e,uint32_t f,uint32_t g,uint32_t h){(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;return 0;}
int ctrl_bridge_set_group2_charging(uint32_t a,uint32_t b,uint32_t c,uint32_t d,uint32_t e,uint32_t f){(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;return 0;}
int ctrl_bridge_set_group3_haptics_audio(uint32_t a,uint32_t b,uint32_t c,uint32_t d,uint32_t e,int32_t f,uint32_t g,uint32_t h,uint32_t i,uint32_t j){(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i;(void)j;return 0;}
int ctrl_bridge_set_group3_masked(uint32_t a,uint32_t b,uint32_t c,uint32_t d,uint32_t e,int32_t f,uint32_t g,uint32_t h,uint32_t i,uint32_t j,uint32_t k){(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i;(void)j;(void)k;return 0;}
int ctrl_bridge_set_group5_system_maint(uint32_t a,uint32_t b,uint32_t c,uint32_t d,uint32_t e,uint32_t f,uint32_t g){(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;return 0;}
int ctrl_bridge_arm_reboot_target(uint32_t a,const char *b,char *c,size_t d){(void)a;(void)b;(void)c;(void)d;return 0;}
int ctrl_bridge_dispatch_package_install(const char *a,char *b,size_t c){(void)a;(void)b;(void)c;return 0;}
int ctrl_bridge_log_ping(char *a,size_t b){(void)a;(void)b;return 0;}
int ctrl_bridge_log_estimate(const char *a,char *b,size_t c){(void)a;(void)b;(void)c;return 0;}
int ctrl_bridge_log_export(const char *a,char *b,size_t c){(void)a;(void)b;(void)c;return 0;}
int ctrl_bridge_log_start_record(char *a,size_t b){(void)a;(void)b;return 0;}
int ctrl_bridge_log_record_status(char *a,size_t b){(void)a;(void)b;return 0;}
int ctrl_bridge_log_stop_and_pack(char *a,size_t b){(void)a;(void)b;return 0;}
int ctrl_bridge_log_cancel_record(char *a,size_t b){(void)a;(void)b;return 0;}
int ctrl_bridge_anco_validate_apk_uri(const char *a,char *b,size_t c,char *d,size_t e){(void)a;(void)b;(void)c;(void)d;(void)e;return 0;}
int ctrl_bridge_anco_get_status(char *a,size_t b){(void)a;(void)b;return 0;}
int ctrl_bridge_anco_ctl(const char *a,const char *b,char *c,size_t d){(void)a;(void)b;(void)c;(void)d;return 0;}
int ctrl_bridge_anco_install_apk(const char *a,char *b,size_t c){(void)a;(void)b;(void)c;return 0;}
int ctrl_bridge_anco_uninstall_apk(const char *a,char *b,size_t c){(void)a;(void)b;(void)c;return 0;}
int ctrl_bridge_anco_list_apks(char *a,size_t b){(void)a;(void)b;return 0;}

int ctrl_bridge_set_group4_sec_purity_comms(uint32_t fp, uint32_t st, uint32_t pm, uint32_t hb,
                                            uint32_t cid, uint32_t rec, uint32_t nlp, uint32_t wake) {
    g_spy.called_legacy++;
    g_spy.fp = fp; g_spy.st = st; g_spy.pm = pm; g_spy.hb = hb;
    g_spy.cid = cid; g_spy.rec = rec; g_spy.nlp = nlp; g_spy.wake = wake;
    return g_spy.ret_rc;
}

int ctrl_bridge_set_group4_masked(uint32_t fp, uint32_t st, uint32_t pm, uint32_t hb,
                                  uint32_t cid, uint32_t rec, uint32_t nlp, uint32_t wake,
                                  uint32_t mask) {
    g_spy.called_masked++;
    g_spy.fp = fp; g_spy.st = st; g_spy.pm = pm; g_spy.hb = hb;
    g_spy.cid = cid; g_spy.rec = rec; g_spy.nlp = nlp; g_spy.wake = wake;
    g_spy.mask = mask;
    return g_spy.ret_rc;
}

/* Pull in real control_napi.c using our mock NAPI shim header directory */
#include "control_napi.c"

static int g_pass = 0, g_fail = 0;
#define CHK(c, m) do { if (c) g_pass++; else { g_fail++; fprintf(stderr, "[FAIL] %s\n", (m)); } } while (0)

int main(void) {
    CHK(g_reg_mod != NULL, "NAPI constructor registered module");
    g_reg_mod->nm_register_func(NULL, alloc_val());
    CHK(g_fn_set_group4 != NULL && g_fn_get_state_json != NULL, "NAPI exports resolved");

    /* 1. getStateJson uses >= 2048B buffer */
    mock_cb_info_t ci0;
    memset(&ci0, 0, sizeof(ci0));
    napi_value js = g_fn_get_state_json(NULL, &ci0);
    CHK(js && strstr(js->s, "\"cap\":2048") != NULL && strstr(js->s, "\"offlineNlp\":false") != NULL,
        "js_get_state_json allocates 2048B and preserves offlineNlp=false");

    /* 2. 0-arg call defaults offline_nlp to 0U (NOT 1U!) */
    memset(&g_spy, 0, sizeof(g_spy));
    napi_value r0 = g_fn_set_group4(NULL, &ci0);
    CHK(r0->b == 1 && g_spy.called_legacy == 1 && g_spy.nlp == 0U,
        "js_set_group4() 0-arg safe default offline_nlp=0U");

    /* 3. 8-arg call with non-numeric arg[6] defaults offline_nlp to 0U */
    mock_napi_val_t v1 = { .kind = 1, .u32 = 1U };
    mock_napi_val_t v0 = { .kind = 1, .u32 = 0U };
    mock_napi_val_t vbad = { .kind = 5 };
    mock_napi_val_t vmask = { .kind = 1, .u32 = CTRL_G4_FIELD_NLP_PRIVACY };
    mock_cb_info_t ci8 = { .argc = 8, .argv = { &v1, &v1, &v1, &v0, &v1, &v0, &vbad, &v0 } };
    memset(&g_spy, 0, sizeof(g_spy));
    napi_value r8 = g_fn_set_group4(NULL, &ci8);
    CHK(r8->b == 1 && g_spy.called_legacy == 1 && g_spy.nlp == 0U,
        "js_set_group4 8-arg bad arg[6] defaults offline_nlp=0U");

    /* 4. 9-arg call dispatches to ctrl_bridge_set_group4_masked with exact dirty_mask */
    mock_cb_info_t ci9 = { .argc = 9, .argv = { &v1, &v0, &v1, &v0, &v1, &v0, &v1, &v0, &vmask } };
    memset(&g_spy, 0, sizeof(g_spy));
    napi_value r9 = g_fn_set_group4(NULL, &ci9);
    CHK(r9->b == 1 && g_spy.called_masked == 1 && g_spy.called_legacy == 0 &&
        g_spy.nlp == 1U && g_spy.mask == CTRL_G4_FIELD_NLP_PRIVACY,
        "js_set_group4 9-arg dispatches masked with exact bit");

    /* 5. 9-arg call with non-numeric 9th argument returns false Fail-Closed without calling bridge */
    mock_cb_info_t ci9_bad = { .argc = 9, .argv = { &v1, &v0, &v1, &v0, &v1, &v0, &v1, &v0, &vbad } };
    memset(&g_spy, 0, sizeof(g_spy));
    napi_value r9b = g_fn_set_group4(NULL, &ci9_bad);
    CHK(r9b->b == 0 && g_spy.called_masked == 0 && g_spy.called_legacy == 0,
        "js_set_group4 9-arg non-uint32 mask rejected Fail-Closed");

    /* 6. Bridge negative rc returns false */
    memset(&g_spy, 0, sizeof(g_spy));
    g_spy.ret_rc = -13;
    napi_value r9e = g_fn_set_group4(NULL, &ci9);
    CHK(r9e->b == 0 && g_spy.called_masked == 1, "js_set_group4 negative rc -> false");

    /* 7. 9-arg explicit NLP_PRIVACY with non-numeric arg[6] fails closed (never writes silent 0) */
    mock_cb_info_t ci9_bad_nlp = { .argc = 9, .argv = { &v1, &v0, &v1, &v0, &v1, &v0, &vbad, &v0, &vmask } };
    memset(&g_spy, 0, sizeof(g_spy));
    napi_value r9bn = g_fn_set_group4(NULL, &ci9_bad_nlp);
    CHK(r9bn->b == 0 && g_spy.called_masked == 0 && g_spy.called_legacy == 0,
        "js_set_group4 9-arg NLP_PRIVACY with non-uint32 arg[6] rejected Fail-Closed");

    /* 8. 9-arg unrelated field mask with non-numeric arg[6] still succeeds */
    mock_napi_val_t vfp = { .kind = 1, .u32 = CTRL_G4_FIELD_FP_BLIND };
    mock_cb_info_t ci9_fp = { .argc = 9, .argv = { &v1, &v0, &v1, &v0, &v1, &v0, &vbad, &v0, &vfp } };
    memset(&g_spy, 0, sizeof(g_spy));
    napi_value r9fp = g_fn_set_group4(NULL, &ci9_fp);
    CHK(r9fp->b == 1 && g_spy.called_masked == 1 && g_spy.mask == CTRL_G4_FIELD_FP_BLIND,
        "js_set_group4 9-arg non-NLP field tolerates non-numeric arg[6]");

    printf("POST_R3_NAPI_GROUP4_STUB PASS=%d FAIL=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
