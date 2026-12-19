/* SPDX-License-Identifier: Apache-2.0
 * test_wo_p2_03_anco_napi_stub.c - Host stub test for control_napi.c AnCo Plan B
 * exports (ancoGetStatusAsync, ancoControlAsync, ancoInstallApkAsync,
 * ancoUninstallApkAsync, ancoListApksAsync, ancoValidateApkPath).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct napi_env__ *napi_env;
typedef struct napi_value__ {
    int kind; /* 0=undef, 1=u32, 2=i32, 3=str, 4=bool */
    uint32_t u32;
    int32_t i32;
    int b;
    char s[4096];
} mock_napi_val_t;
typedef mock_napi_val_t *napi_value;
typedef struct napi_callback_info__ {
    size_t argc;
    napi_value argv[16];
} mock_cb_info_t;
typedef mock_cb_info_t *napi_callback_info;
typedef void *napi_deferred;
typedef enum { napi_ok = 0, napi_invalid_arg = 1, napi_number_expected = 6 } napi_status;
typedef struct mock_work_s {
    void (*exec_cb)(napi_env, void *);
    void (*comp_cb)(napi_env, napi_status, void *);
    void *data;
} mock_work_t;
typedef mock_work_t *napi_async_work;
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
static char g_last_resolved[4096] = "";
static napi_module *g_reg_mod = NULL;
static napi_callback g_fn_status = NULL;
static napi_callback g_fn_ctl = NULL;
static napi_callback g_fn_install = NULL;
static napi_callback g_fn_uninstall = NULL;
static napi_callback g_fn_list = NULL;
static napi_callback g_fn_validate = NULL;

static napi_value alloc_v(void) {
    mock_napi_val_t *v = &g_pool[g_pool_idx++ % 64U];
    memset(v, 0, sizeof(*v));
    return v;
}
static napi_status napi_get_cb_info(napi_env e, napi_callback_info info, size_t *argc,
                                    napi_value *argv, napi_value *t, void **d) {
    (void)e; (void)t; (void)d;
    size_t cap = *argc;
    size_t n = (info->argc < cap) ? info->argc : cap;
    for (size_t i = 0U; i < n; ++i) argv[i] = info->argv[i];
    *argc = info->argc;
    return napi_ok;
}
static napi_status napi_get_value_uint32(napi_env e, napi_value v, uint32_t *out) {
    (void)e; if (!v || v->kind != 1) return napi_number_expected; *out = v->u32; return napi_ok;
}
static napi_status napi_get_value_int32(napi_env e, napi_value v, int32_t *out) {
    (void)e; if (!v || (v->kind != 2 && v->kind != 1)) return napi_number_expected;
    *out = (v->kind == 2) ? v->i32 : (int32_t)v->u32; return napi_ok;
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
static napi_status napi_create_string_utf8(napi_env e, const char *s, size_t len, napi_value *res) {
    (void)e;
    if (len == NAPI_AUTO_LENGTH) len = strlen(s);
    napi_value v = alloc_v();
    v->kind = 3;
    if (len >= sizeof(v->s)) len = sizeof(v->s) - 1U;
    memcpy(v->s, s, len);
    v->s[len] = '\0';
    *res = v;
    return napi_ok;
}
static napi_status napi_get_boolean(napi_env e, bool b, napi_value *res) {
    (void)e; napi_value v = alloc_v(); v->kind = 4; v->b = b ? 1 : 0; *res = v; return napi_ok;
}
static napi_status napi_create_promise(napi_env e, napi_deferred *d, napi_value *p) {
    (void)e; *d = (void *)1; *p = alloc_v(); return napi_ok;
}
static napi_status napi_resolve_deferred(napi_env e, napi_deferred d, napi_value v) {
    (void)e; (void)d;
    snprintf(g_last_resolved, sizeof(g_last_resolved), "%s", (v && v->kind == 3) ? v->s : "");
    return napi_ok;
}
static napi_status napi_create_async_work(napi_env e, napi_value r, napi_value n,
                                          napi_async_execute_callback ex,
                                          napi_async_complete_callback cp, void *data,
                                          napi_async_work *w) {
    (void)e; (void)r; (void)n;
    mock_work_t *mw = (mock_work_t *)calloc(1U, sizeof(*mw));
    if (!mw) return napi_invalid_arg;
    mw->exec_cb = ex;
    mw->comp_cb = cp;
    mw->data = data;
    *w = mw;
    return napi_ok;
}
static napi_status napi_queue_async_work(napi_env e, napi_async_work w) {
    if (!w) return napi_invalid_arg;
    w->exec_cb(e, w->data);
    w->comp_cb(e, napi_ok, w->data);
    return napi_ok;
}
static napi_status napi_delete_async_work(napi_env e, napi_async_work w) {
    (void)e; free(w); return napi_ok;
}
static napi_status napi_define_properties(napi_env e, napi_value obj, size_t cnt,
                                          const napi_property_descriptor *desc) {
    (void)e; (void)obj;
    for (size_t i = 0U; i < cnt; ++i) {
        if (strcmp(desc[i].utf8name, "ancoGetStatusAsync") == 0) g_fn_status = desc[i].method;
        else if (strcmp(desc[i].utf8name, "ancoControlAsync") == 0) g_fn_ctl = desc[i].method;
        else if (strcmp(desc[i].utf8name, "ancoInstallApkAsync") == 0) g_fn_install = desc[i].method;
        else if (strcmp(desc[i].utf8name, "ancoUninstallApkAsync") == 0) g_fn_uninstall = desc[i].method;
        else if (strcmp(desc[i].utf8name, "ancoListApksAsync") == 0) g_fn_list = desc[i].method;
        else if (strcmp(desc[i].utf8name, "ancoValidateApkPath") == 0) g_fn_validate = desc[i].method;
    }
    return napi_ok;
}
static void napi_module_register(napi_module *m) { g_reg_mod = m; }

#include "control_bridge.h"

static char g_spy_action[64] = "";
static char g_spy_arg[1024] = "";

int ctrl_bridge_state_to_json(char *out, size_t cap) { snprintf(out, cap, "{}"); return 0; }
void ctrl_bridge_get_last_error(char *out, size_t cap) { if (out && cap) out[0] = '\0'; }
int ctrl_bridge_get_rom_version(char *out, size_t cap) { snprintf(out, cap, "r3p3"); return 0; }
int ctrl_bridge_set_group1_perf_display(uint32_t a,uint32_t b,uint32_t c,uint32_t d,uint32_t e,uint32_t f,uint32_t g,uint32_t h){(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;return 0;}
int ctrl_bridge_set_group2_charging(uint32_t a,uint32_t b,uint32_t c,uint32_t d,uint32_t e,uint32_t f){(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;return 0;}
int ctrl_bridge_set_group3_haptics_audio(uint32_t a,uint32_t b,uint32_t c,uint32_t d,uint32_t e,int32_t f,uint32_t g,uint32_t h,uint32_t i,uint32_t j){(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i;(void)j;return 0;}
int ctrl_bridge_set_group3_masked(uint32_t a,uint32_t b,uint32_t c,uint32_t d,uint32_t e,int32_t f,uint32_t g,uint32_t h,uint32_t i,uint32_t j,uint32_t k){(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i;(void)j;(void)k;return 0;}
int ctrl_bridge_set_group4_sec_purity_comms(uint32_t a,uint32_t b,uint32_t c,uint32_t d,uint32_t e,uint32_t f,uint32_t g,uint32_t h){(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;return 0;}
int ctrl_bridge_set_group4_masked(uint32_t a,uint32_t b,uint32_t c,uint32_t d,uint32_t e,uint32_t f,uint32_t g,uint32_t h,uint32_t i){(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i;return 0;}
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

int ctrl_bridge_anco_validate_apk_uri(const char *u, char *norm, size_t ncap, char *err, size_t ecap) {
    if (!u || strstr(u, "..") != NULL) {
        snprintf(err, ecap, "traversal");
        return -13;
    }
    snprintf(norm, ncap, "%s", u);
    return 0;
}
int ctrl_bridge_anco_get_status(char *out, size_t cap) {
    snprintf(out, cap, "{\"ok\":true,\"source\":\"stub_direct\"}");
    return 0;
}
int ctrl_bridge_anco_ctl(const char *act, const char *arg, char *out, size_t cap) {
    snprintf(g_spy_action, sizeof(g_spy_action), "%s", act ? act : "");
    snprintf(g_spy_arg, sizeof(g_spy_arg), "%s", arg ? arg : "");
    snprintf(out, cap, "{\"ok\":true,\"action\":\"%s\"}", g_spy_action);
    return 0;
}
int ctrl_bridge_anco_install_apk(const char *uri, char *out, size_t cap) {
    snprintf(g_spy_arg, sizeof(g_spy_arg), "%s", uri ? uri : "");
    snprintf(out, cap, "{\"ok\":true,\"action\":\"install_apk\"}");
    return 0;
}
int ctrl_bridge_anco_uninstall_apk(const char *pkg, char *out, size_t cap) {
    snprintf(g_spy_arg, sizeof(g_spy_arg), "%s", pkg ? pkg : "");
    snprintf(out, cap, "{\"ok\":true,\"action\":\"uninstall\"}");
    return 0;
}
int ctrl_bridge_anco_list_apks(char *out, size_t cap) {
    snprintf(out, cap, "{\"ok\":true,\"count\":0,\"apps\":[]}");
    return 0;
}

#define NAPI_HEADER_ALREADY_MOCKED 1
#include "../app/native/control_napi.c"

static int g_pass = 0;
static int g_fail = 0;
#define CHECK(c, m) do { if (c) g_pass++; else { g_fail++; fprintf(stderr, "FAIL: %s\n", m); } } while (0)

int main(void) {
    CHECK(g_reg_mod != NULL && g_reg_mod->nm_register_func != NULL, "NAPI module registered");
    napi_value exports = alloc_v();
    g_reg_mod->nm_register_func(NULL, exports);
    CHECK(g_fn_status && g_fn_ctl && g_fn_install && g_fn_uninstall && g_fn_list && g_fn_validate,
          "All 6 AnCo NAPI methods exported");

    mock_cb_info_t ci0 = { .argc = 0 };
    (void)g_fn_status(NULL, &ci0);
    CHECK(strstr(g_last_resolved, "\"stub_direct\"") != NULL, "ancoGetStatusAsync resolves JSON");

    mock_napi_val_t s_frz = { .kind = 3, .s = "freeze" };
    mock_cb_info_t ci1 = { .argc = 1, .argv = { &s_frz } };
    (void)g_fn_ctl(NULL, &ci1);
    CHECK(strcmp(g_spy_action, "freeze") == 0 && strstr(g_last_resolved, "\"freeze\"") != NULL,
          "ancoControlAsync forwards action");

    mock_napi_val_t s_apk = { .kind = 3, .s = "/storage/Users/currentUser/Download/demo.apk" };
    mock_cb_info_t ci2 = { .argc = 1, .argv = { &s_apk } };
    (void)g_fn_install(NULL, &ci2);
    CHECK(strcmp(g_spy_arg, "/storage/Users/currentUser/Download/demo.apk") == 0,
          "ancoInstallApkAsync forwards path");

    mock_napi_val_t s_pkg = { .kind = 3, .s = "com.example.demo" };
    mock_cb_info_t ci3 = { .argc = 1, .argv = { &s_pkg } };
    (void)g_fn_uninstall(NULL, &ci3);
    CHECK(strcmp(g_spy_arg, "com.example.demo") == 0, "ancoUninstallApkAsync forwards pkg");

    (void)g_fn_list(NULL, &ci0);
    CHECK(strstr(g_last_resolved, "\"apps\":[]") != NULL, "ancoListApksAsync resolves JSON");

    napi_value v_ok = g_fn_validate(NULL, &ci2);
    CHECK(v_ok && v_ok->kind == 3 && strstr(v_ok->s, "\"ok\":true") != NULL,
          "ancoValidateApkPath accepts valid path");

    mock_napi_val_t s_bad = { .kind = 3, .s = "/storage/Users/currentUser/Download/../x.apk" };
    mock_cb_info_t ci4 = { .argc = 1, .argv = { &s_bad } };
    napi_value v_bad = g_fn_validate(NULL, &ci4);
    CHECK(v_bad && v_bad->kind == 3 && strstr(v_bad->s, "\"ok\":false") != NULL,
          "ancoValidateApkPath rejects traversal");

    mock_napi_val_t v_num = { .kind = 1, .u32 = 42U };
    mock_cb_info_t ci5 = { .argc = 1, .argv = { &v_num } };
    napi_value v_type = g_fn_validate(NULL, &ci5);
    CHECK(v_type && v_type->kind == 3 && strstr(v_type->s, "\"ok\":false") != NULL,
          "ancoValidateApkPath rejects non-string Fail-Closed");

    printf("WO_P2_03_NAPI_STUB PASS=%d FAIL=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
