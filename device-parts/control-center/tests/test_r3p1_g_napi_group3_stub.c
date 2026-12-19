/* SPDX-License-Identifier: Apache-2.0
 * test_r3p1_g_napi_group3_stub.c - Host stub test for control_napi.c js_set_group3
 * verifying 10-arg legacy compat, 11-arg dirty_mask dispatch, and Fail-Closed rejection
 * of non-uint32 11th arg or non-uint32 torchGear when CTRL_G3_FIELD_TORCH is set.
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
static napi_callback g_fn_set_group3 = NULL;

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
static napi_status napi_create_string_utf8(napi_env e, const char *s, size_t len, napi_value *res) {
    (void)e;
    if (len == (size_t)-1) len = strlen(s);
    napi_value v = alloc_val();
    v->kind = 3;
    if (len >= sizeof(v->s)) len = sizeof(v->s) - 1U;
    memcpy(v->s, s, len);
    v->s[len] = '\0';
    *res = v;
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
static napi_status napi_create_promise(napi_env e, napi_deferred *d, napi_value *p) { (void)e; *d = (void *)1; *p = alloc_val(); return napi_ok; }
static napi_status napi_resolve_deferred(napi_env e, napi_deferred d, napi_value v) { (void)e; (void)d; (void)v; return napi_ok; }
static napi_status napi_create_async_work(napi_env e, napi_value r, napi_value n, napi_async_execute_callback ex, napi_async_complete_callback cp, void *d, napi_async_work *w) {
    (void)e; (void)r; (void)n; (void)ex; (void)cp; (void)d; *w = (void *)1; return napi_ok;
}
static napi_status napi_queue_async_work(napi_env e, napi_async_work w) { (void)e; (void)w; return napi_ok; }
static napi_status napi_delete_async_work(napi_env e, napi_async_work w) { (void)e; (void)w; return napi_ok; }
static napi_status napi_define_properties(napi_env e, napi_value obj, size_t cnt, const napi_property_descriptor *desc) {
    (void)e; (void)obj;
    for (size_t i = 0; i < cnt; ++i) {
        if (strcmp(desc[i].utf8name, "setGroup3") == 0) g_fn_set_group3 = desc[i].method;
    }
    return napi_ok;
}
static void napi_module_register(napi_module *m) { g_reg_mod = m; }

#define NAPI_AUTO_LENGTH ((size_t)-1)

static struct {
    int called_legacy;
    int called_masked;
    uint32_t preset, tap, kbd, ring, clab, v200, spat, dac, torch, mask;
    int32_t f0;
    int ret_rc;
} g_spy;

#include "control_bridge.h"

int ctrl_bridge_state_to_json(char *out, size_t cap) { snprintf(out, cap, "{}"); return 0; }
void ctrl_bridge_get_last_error(char *out, size_t cap) { if (out && cap) out[0] = '\0'; }
int ctrl_bridge_get_rom_version(char *out, size_t cap) { snprintf(out, cap, "r3p1"); return 0; }
int ctrl_bridge_set_group1_perf_display(uint32_t a,uint32_t b,uint32_t c,uint32_t d,uint32_t e,uint32_t f,uint32_t g,uint32_t h){(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;return 0;}
int ctrl_bridge_set_group2_charging(uint32_t a,uint32_t b,uint32_t c,uint32_t d,uint32_t e,uint32_t f){(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;return 0;}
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
int ctrl_bridge_anco_validate_apk_uri(const char *a,char *b,size_t c,char *d,size_t e){(void)a;(void)b;(void)c;(void)d;(void)e;return 0;}
int ctrl_bridge_anco_get_status(char *a,size_t b){(void)a;(void)b;return 0;}
int ctrl_bridge_anco_ctl(const char *a,const char *b,char *c,size_t d){(void)a;(void)b;(void)c;(void)d;return 0;}
int ctrl_bridge_anco_install_apk(const char *a,char *b,size_t c){(void)a;(void)b;(void)c;return 0;}
int ctrl_bridge_anco_uninstall_apk(const char *a,char *b,size_t c){(void)a;(void)b;(void)c;return 0;}
int ctrl_bridge_anco_list_apks(char *a,size_t b){(void)a;(void)b;return 0;}

int ctrl_bridge_set_group3_haptics_audio(uint32_t p, uint32_t tp, uint32_t kp, uint32_t rp,
                                         uint32_t cb, int32_t f0, uint32_t v2, uint32_t sp,
                                         uint32_t dac, uint32_t tg) {
    g_spy.called_legacy++;
    g_spy.preset = p; g_spy.tap = tp; g_spy.kbd = kp; g_spy.ring = rp;
    g_spy.clab = cb; g_spy.f0 = f0; g_spy.v200 = v2; g_spy.spat = sp;
    g_spy.dac = dac; g_spy.torch = tg;
    return g_spy.ret_rc;
}

int ctrl_bridge_set_group3_masked(uint32_t p, uint32_t tp, uint32_t kp, uint32_t rp,
                                  uint32_t cb, int32_t f0, uint32_t v2, uint32_t sp,
                                  uint32_t dac, uint32_t tg, uint32_t mask) {
    g_spy.called_masked++;
    g_spy.preset = p; g_spy.tap = tp; g_spy.kbd = kp; g_spy.ring = rp;
    g_spy.clab = cb; g_spy.f0 = f0; g_spy.v200 = v2; g_spy.spat = sp;
    g_spy.dac = dac; g_spy.torch = tg; g_spy.mask = mask;
    return g_spy.ret_rc;
}

#include "control_napi.c"

static int g_pass = 0, g_fail = 0;
#define CHK(c, m) do { if (c) { g_pass++; } else { g_fail++; fprintf(stderr, "[FAIL] %s:%d %s\n", __FILE__, __LINE__, (m)); } } while (0)

int main(void) {
    mock_napi_val_t exports = {0};
    if (!g_reg_mod) register_dijun_control_napi();
    CHK(g_reg_mod != NULL && g_reg_mod->nm_register_func != NULL, "NAPI module registered");
    (void)g_reg_mod->nm_register_func(NULL, &exports);
    CHK(g_fn_set_group3 != NULL, "setGroup3 exported");

    mock_napi_val_t u0 = { .kind = 1, .u32 = 0 }, u1 = { .kind = 1, .u32 = 1 };
    mock_napi_val_t u3 = { .kind = 1, .u32 = 3 }, u52 = { .kind = 1, .u32 = 52 };
    mock_napi_val_t u46 = { .kind = 1, .u32 = 46 }, u58 = { .kind = 1, .u32 = 58 };
    mock_napi_val_t u60 = { .kind = 1, .u32 = 60 }, i_neg2 = { .kind = 2, .i32 = -2 };
    mock_napi_val_t m_torch = { .kind = 1, .u32 = CTRL_G3_FIELD_TORCH };
    mock_napi_val_t m_audio = { .kind = 1, .u32 = CTRL_G3_FIELD_AUDIO };
    mock_napi_val_t bad = { .kind = 5 };

    /* 1. 10-arg legacy dispatches to ctrl_bridge_set_group3_haptics_audio */
    memset(&g_spy, 0, sizeof(g_spy));
    mock_cb_info_t ci10 = { 10, { &u1, &u52, &u46, &u58, &u60, &i_neg2, &u1, &u0, &u1, &u3 } };
    napi_value r10 = g_fn_set_group3(NULL, &ci10);
    CHK(r10->b == 1 && g_spy.called_legacy == 1 && g_spy.called_masked == 0 &&
        g_spy.f0 == -2 && g_spy.torch == 3U,
        "10-arg legacy dispatches cleanly");

    /* 2. 11-arg valid mask dispatches to ctrl_bridge_set_group3_masked */
    memset(&g_spy, 0, sizeof(g_spy));
    mock_cb_info_t ci11 = { 11, { &u0, &u52, &u46, &u58, &u60, &i_neg2, &u0, &u1, &u0, &u3, &m_torch } };
    napi_value r11 = g_fn_set_group3(NULL, &ci11);
    CHK(r11->b == 1 && g_spy.called_masked == 1 && g_spy.called_legacy == 0 &&
        g_spy.torch == 3U && g_spy.mask == CTRL_G3_FIELD_TORCH,
        "11-arg masked torch dispatches with exact bit");

    /* 3. 11-arg non-uint32 mask rejected Fail-Closed */
    memset(&g_spy, 0, sizeof(g_spy));
    mock_cb_info_t ci11_bad_mask = { 11, { &u0, &u52, &u46, &u58, &u60, &i_neg2, &u0, &u1, &u0, &u3, &bad } };
    napi_value r11bm = g_fn_set_group3(NULL, &ci11_bad_mask);
    CHK(r11bm->b == 0 && g_spy.called_masked == 0 && g_spy.called_legacy == 0,
        "11-arg non-uint32 mask rejected Fail-Closed");

    /* 4. 11-arg CTRL_G3_FIELD_TORCH with non-uint32 torchGear rejected Fail-Closed */
    memset(&g_spy, 0, sizeof(g_spy));
    mock_cb_info_t ci11_bad_tg = { 11, { &u0, &u52, &u46, &u58, &u60, &i_neg2, &u0, &u1, &u0, &bad, &m_torch } };
    napi_value r11bt = g_fn_set_group3(NULL, &ci11_bad_tg);
    CHK(r11bt->b == 0 && g_spy.called_masked == 0,
        "11-arg TORCH mask with non-uint32 torchGear rejected Fail-Closed");

    /* 5. 11-arg non-TORCH mask (AUDIO) tolerates non-numeric arg[9] */
    memset(&g_spy, 0, sizeof(g_spy));
    mock_cb_info_t ci11_aud = { 11, { &u0, &u52, &u46, &u58, &u60, &i_neg2, &u1, &u0, &u1, &bad, &m_audio } };
    napi_value r11a = g_fn_set_group3(NULL, &ci11_aud);
    CHK(r11a->b == 1 && g_spy.called_masked == 1 && g_spy.mask == CTRL_G3_FIELD_AUDIO,
        "11-arg AUDIO mask tolerates non-numeric torchGear");

    /* 6. Negative bridge rc propagates as false */
    memset(&g_spy, 0, sizeof(g_spy));
    g_spy.ret_rc = -16; /* -EBUSY */
    napi_value r11e = g_fn_set_group3(NULL, &ci11);
    CHK(r11e->b == 0 && g_spy.called_masked == 1, "negative rc maps to boolean false");

    printf("R3P1_G_NAPI_GROUP3_STUB PASS=%d FAIL=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
