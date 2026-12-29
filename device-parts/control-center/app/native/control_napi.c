/* SPDX-License-Identifier: Apache-2.0
 * control_napi.c - OpenHarmony N-API Module ("dijuncontrolnapi") v3.0.0 (R4P10-W4)
 * Asynchronous Promise-based IPC workers prevent ArkUI main-thread AppFreeze.
 * Strictly zero new N-API dynamic symbols beyond verified donor libace_napi.z.so.
 */
#include "control_bridge.h"

#include <errno.h>
#include <fcntl.h>
#include <napi/native_api.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NAPI_LOG_JSON_CAP 24576U

static uint32_t arg_u32(napi_env env, napi_value val, uint32_t def_val) {
    uint32_t out = def_val;
    if (napi_get_value_uint32(env, val, &out) != napi_ok) {
        int32_t s = 0;
        if (napi_get_value_int32(env, val, &s) == napi_ok && s >= 0) {
            out = (uint32_t)s;
        }
    }
    return out;
}

static int32_t arg_i32(napi_env env, napi_value val, int32_t def_val) {
    int32_t out = def_val;
    if (napi_get_value_int32(env, val, &out) != napi_ok) {
        return def_val;
    }
    return out;
}

static napi_value make_str(napi_env env, const char *s) {
    napi_value v = NULL;
    napi_create_string_utf8(env, s ? s : "", NAPI_AUTO_LENGTH, &v);
    return v;
}

static napi_value make_bool(napi_env env, int ok) {
    napi_value v = NULL;
    napi_get_boolean(env, ok ? true : false, &v);
    return v;
}

static void json_esc(const char *src, char *out, size_t cap) {
    size_t oi = 0U;
    if (!out || cap == 0U) return;
    if (!src) { out[0] = '\0'; return; }
    for (size_t i = 0U; src[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (oi + 2U >= cap) break;
            out[oi++] = '\\';
            out[oi++] = (char)c;
        } else if (c == '\n') {
            if (oi + 2U >= cap) break;
            out[oi++] = '\\';
            out[oi++] = 'n';
        } else if (c >= 0x20U) {
            if (oi + 1U >= cap) break;
            out[oi++] = (char)c;
        }
    }
    out[oi] = '\0';
}

typedef enum {
    ASYNC_OP_PING = 1,
    ASYNC_OP_ESTIMATE,
    ASYNC_OP_EXPORT,
    ASYNC_OP_START_RECORD,
    ASYNC_OP_RECORD_STATUS,
    ASYNC_OP_STOP_AND_PACK,
    ASYNC_OP_CANCEL_RECORD,
    ASYNC_OP_HEALTH_SUMMARY,
    ASYNC_OP_LIST_EXPORTS,
    ASYNC_OP_DELETE_EXPORT,
    ASYNC_OP_INSTALL_PKG,
    ASYNC_OP_INSTALL_STAGED_FDS,
    ASYNC_OP_ANCO_STATUS,
    ASYNC_OP_ANCO_CTL,
    ASYNC_OP_ANCO_INSTALL_APK,
    ASYNC_OP_ANCO_UNINSTALL_APK,
    ASYNC_OP_ANCO_LIST_APKS,
    ASYNC_OP_LB_BACKUP_FD,
    ASYNC_OP_LB_RESTORE_FD,
    ASYNC_OP_LB_INSPECT_RECOVERY
} async_op_kind_t;

typedef struct {
    async_op_kind_t op;
    char            arg[4096];
    char            extra_arg[64];
    int             pass_rfd;
    int             stage_fds[CTRL_STAGE_MAX_FILES];
    char          (*stage_names)[192];
    size_t          stage_count;
    char           *result_json;
    size_t          result_cap;
    napi_deferred   deferred;
    napi_async_work work;
} async_ipc_ctx_t;

static void async_ipc_execute(napi_env env, void *data) {
    (void)env;
    async_ipc_ctx_t *ctx = (async_ipc_ctx_t *)data;
    if (!ctx || !ctx->result_json) return;

    switch (ctx->op) {
    case ASYNC_OP_PING:
        (void)ctrl_bridge_log_ping(ctx->result_json, ctx->result_cap);
        break;
    case ASYNC_OP_ESTIMATE:
        (void)ctrl_bridge_log_estimate_ex(ctx->arg,
                                          ctx->extra_arg[0] ? ctx->extra_arg : NULL,
                                          ctx->result_json, ctx->result_cap);
        break;
    case ASYNC_OP_EXPORT:
        (void)ctrl_bridge_log_export_ex(ctx->arg,
                                        ctx->extra_arg[0] ? ctx->extra_arg : NULL,
                                        ctx->result_json, ctx->result_cap);
        break;
    case ASYNC_OP_START_RECORD:
        (void)ctrl_bridge_log_start_record_ex(ctx->arg[0] ? ctx->arg : NULL,
                                              ctx->result_json, ctx->result_cap);
        break;
    case ASYNC_OP_RECORD_STATUS:
        (void)ctrl_bridge_log_record_status(ctx->result_json, ctx->result_cap);
        break;
    case ASYNC_OP_STOP_AND_PACK:
        (void)ctrl_bridge_log_stop_and_pack(ctx->result_json, ctx->result_cap);
        break;
    case ASYNC_OP_CANCEL_RECORD:
        (void)ctrl_bridge_log_cancel_record(ctx->result_json, ctx->result_cap);
        break;
    case ASYNC_OP_HEALTH_SUMMARY:
        (void)ctrl_bridge_log_health_summary(ctx->result_json, ctx->result_cap);
        break;
    case ASYNC_OP_LIST_EXPORTS:
        (void)ctrl_bridge_log_list_exports(ctx->result_json, ctx->result_cap);
        break;
    case ASYNC_OP_DELETE_EXPORT:
        (void)ctrl_bridge_log_delete_export(ctx->arg, ctx->result_json, ctx->result_cap);
        break;
    case ASYNC_OP_INSTALL_PKG: {
        char msg[256] = "";
        int rc = ctrl_bridge_dispatch_package_install(ctx->arg, msg, sizeof(msg));
        char esc[512];
        json_esc(msg, esc, sizeof(esc));
        snprintf(ctx->result_json, ctx->result_cap,
                 "{\"ok\":%s,\"code\":%d,\"message\":\"%s\"}",
                 (rc == 0) ? "true" : "false", rc, esc);
        break;
    }
    case ASYNC_OP_INSTALL_STAGED_FDS: {
        const char *name_ptrs[CTRL_STAGE_MAX_FILES];
        for (size_t i = 0U; i < ctx->stage_count && i < CTRL_STAGE_MAX_FILES; ++i) {
            name_ptrs[i] = ctx->stage_names ? ctx->stage_names[i] : "";
        }
        char msg[512] = "";
        int rc = ctrl_bridge_install_staged_fds(ctx->stage_fds, name_ptrs, ctx->stage_count,
                                                msg, sizeof(msg));
        char esc[1024];
        json_esc(msg, esc, sizeof(esc));
        snprintf(ctx->result_json, ctx->result_cap,
                 "{\"ok\":%s,\"code\":%d,\"message\":\"%s\"}",
                 (rc == 0) ? "true" : "false", rc, esc);
        break;
    }
    case ASYNC_OP_ANCO_STATUS:
        (void)ctrl_bridge_anco_get_status(ctx->result_json, ctx->result_cap);
        break;
    case ASYNC_OP_ANCO_CTL:
        (void)ctrl_bridge_anco_ctl(ctx->arg,
                                   ctx->extra_arg[0] ? ctx->extra_arg : NULL,
                                   ctx->result_json, ctx->result_cap);
        break;
    case ASYNC_OP_ANCO_INSTALL_APK:
        (void)ctrl_bridge_anco_install_apk(ctx->arg, ctx->result_json, ctx->result_cap);
        break;
    case ASYNC_OP_ANCO_UNINSTALL_APK:
        (void)ctrl_bridge_anco_uninstall_apk(ctx->arg, ctx->result_json, ctx->result_cap);
        break;
    case ASYNC_OP_ANCO_LIST_APKS:
        (void)ctrl_bridge_anco_list_apks(ctx->result_json, ctx->result_cap);
        break;
    case ASYNC_OP_LB_BACKUP_FD:
        (void)ctrl_bridge_local_backup_backup_json_fd(ctx->arg, ctx->pass_rfd,
                                                      ctx->result_json, ctx->result_cap);
        break;
    case ASYNC_OP_LB_RESTORE_FD:
        (void)ctrl_bridge_local_backup_restore_json_fd(ctx->arg, ctx->pass_rfd,
                                                       ctx->result_json, ctx->result_cap);
        break;
    case ASYNC_OP_LB_INSPECT_RECOVERY:
        (void)ctrl_bridge_local_backup_inspect_recovery(ctx->arg,
                                                        ctx->result_json, ctx->result_cap);
        break;
    default:
        snprintf(ctx->result_json, ctx->result_cap,
                 "{\"ok\":false,\"code\":-38,\"error\":\"unknown async op\"}");
        break;
    }
}

static void async_ipc_complete(napi_env env, napi_status status, void *data) {
    async_ipc_ctx_t *ctx = (async_ipc_ctx_t *)data;
    if (!ctx) return;
    napi_value val = NULL;
    if (status == napi_ok && ctx->result_json && ctx->result_json[0]) {
        val = make_str(env, ctx->result_json);
    } else {
        val = make_str(env, "{\"ok\":false,\"code\":-125,\"error\":\"异步任务已取消或失败\"}");
    }
    napi_resolve_deferred(env, ctx->deferred, val);
    napi_delete_async_work(env, ctx->work);
    if (ctx->pass_rfd >= 0) {
        close(ctx->pass_rfd);
        ctx->pass_rfd = -1;
    }
    for (size_t i = 0U; i < ctx->stage_count && i < CTRL_STAGE_MAX_FILES; ++i) {
        if (ctx->stage_fds[i] >= 0) close(ctx->stage_fds[i]);
    }
    free(ctx->stage_names);
    free(ctx->result_json);
    free(ctx);
}

static napi_value launch_async_ipc_ex(napi_env env, async_op_kind_t op,
                                      const char *res_name, const char *arg_str,
                                      const char *extra_arg_str) {
    napi_value promise = NULL;
    napi_deferred deferred = NULL;
    if (napi_create_promise(env, &deferred, &promise) != napi_ok) {
        return make_str(env, "{\"ok\":false,\"code\":-12,\"error\":\"创建 Promise 失败\"}");
    }

    async_ipc_ctx_t *ctx = (async_ipc_ctx_t *)calloc(1U, sizeof(*ctx));
    char *buf = (char *)calloc(1U, NAPI_LOG_JSON_CAP);
    if (!ctx || !buf) {
        free(buf);
        free(ctx);
        napi_resolve_deferred(env, deferred,
                              make_str(env, "{\"ok\":false,\"code\":-12,\"error\":\"内存分配失败\"}"));
        return promise;
    }
    ctx->op = op;
    ctx->pass_rfd = -1;
    ctx->result_json = buf;
    ctx->result_cap = NAPI_LOG_JSON_CAP;
    ctx->deferred = deferred;
    if (arg_str) {
        snprintf(ctx->arg, sizeof(ctx->arg), "%s", arg_str);
    }
    if (extra_arg_str) {
        snprintf(ctx->extra_arg, sizeof(ctx->extra_arg), "%s", extra_arg_str);
    }

    napi_value rname = make_str(env, res_name);
    if (napi_create_async_work(env, NULL, rname, async_ipc_execute,
                               async_ipc_complete, ctx, &ctx->work) != napi_ok ||
        napi_queue_async_work(env, ctx->work) != napi_ok) {
        if (ctx->work) napi_delete_async_work(env, ctx->work);
        free(buf);
        free(ctx);
        napi_resolve_deferred(env, deferred,
                              make_str(env, "{\"ok\":false,\"code\":-11,\"error\":\"异步工作队列提交失败\"}"));
    }
    return promise;
}

static napi_value launch_async_ipc(napi_env env, async_op_kind_t op,
                                   const char *res_name, const char *arg_str) {
    return launch_async_ipc_ex(env, op, res_name, arg_str, NULL);
}

static napi_value js_get_state_json(napi_env env, napi_callback_info info) {
    (void)info;
    char buf[6144];
    if (ctrl_bridge_state_to_json(buf, sizeof(buf)) != 0) {
        return make_str(env, "{}");
    }
    return make_str(env, buf);
}

static napi_value js_get_last_error(napi_env env, napi_callback_info info) {
    (void)info;
    char buf[256] = "";
    ctrl_bridge_get_last_error(buf, sizeof(buf));
    return make_str(env, buf);
}

static napi_value js_get_rom_version(napi_env env, napi_callback_info info) {
    (void)info;
    char buf[128] = "";
    (void)ctrl_bridge_get_rom_version(buf, sizeof(buf));
    return make_str(env, buf);
}

static napi_value js_set_battery(napi_env env, napi_callback_info info) {
    size_t argc = 8;
    napi_value a[8] = {0};
    napi_get_cb_info(env, info, &argc, a, NULL, NULL);
    int rc = 0;
    if (argc >= 8) {
        rc = ctrl_bridge_set_battery_v2(
            arg_u32(env, a[0], 100U),
            arg_u32(env, a[1], 0U),
            arg_u32(env, a[2], 1U),
            arg_u32(env, a[3], 90U),
            arg_u32(env, a[4], 1U),
            arg_u32(env, a[5], 0U),
            arg_u32(env, a[6], 0U),
            arg_u32(env, a[7], 80U));
    } else {
        rc = ctrl_bridge_set_battery(
            (argc > 0) ? arg_u32(env, a[0], 100U) : 100U,
            (argc > 1) ? arg_u32(env, a[1], 0U)   : 0U,
            (argc > 2) ? arg_u32(env, a[2], 1U)   : 1U,
            (argc > 3) ? arg_u32(env, a[3], 90U)  : 90U,
            (argc > 4) ? arg_u32(env, a[4], 1U)   : 1U,
            (argc > 5) ? arg_u32(env, a[5], 0U)   : 0U);
    }
    return make_bool(env, rc == 0);
}

static napi_value js_set_audio_haptics(napi_env env, napi_callback_info info) {
    size_t argc = 13;
    napi_value a[13] = {0};
    napi_get_cb_info(env, info, &argc, a, NULL, NULL);
    uint32_t mask = CTRL_AH_FIELD_ALL;
    if (argc >= 10) {
        if (napi_get_value_uint32(env, a[9], &mask) != napi_ok || (mask & ~CTRL_AH_FIELD_ALL) != 0U) {
            return make_bool(env, 0);
        }
    }
    int rc = 0;
    if (argc >= 13) {
        rc = ctrl_bridge_set_audio_haptics_v2(
            arg_u32(env, a[0], 0U),
            arg_u32(env, a[1], 52U),
            arg_u32(env, a[2], 46U),
            arg_u32(env, a[3], 58U),
            arg_u32(env, a[4], 60U),
            arg_i32(env, a[5], 0),
            arg_u32(env, a[6], 0U),
            arg_u32(env, a[7], 1U),
            arg_u32(env, a[8], 0U),
            arg_u32(env, a[10], 0U),
            arg_u32(env, a[11], 0U),
            arg_u32(env, a[12], 0U),
            mask);
    } else {
        rc = ctrl_bridge_set_audio_haptics(
            (argc > 0) ? arg_u32(env, a[0], 0U)  : 0U,
            (argc > 1) ? arg_u32(env, a[1], 52U) : 52U,
            (argc > 2) ? arg_u32(env, a[2], 46U) : 46U,
            (argc > 3) ? arg_u32(env, a[3], 58U) : 58U,
            (argc > 4) ? arg_u32(env, a[4], 60U) : 60U,
            (argc > 5) ? arg_i32(env, a[5], 0)   : 0,
            (argc > 6) ? arg_u32(env, a[6], 0U)  : 0U,
            (argc > 7) ? arg_u32(env, a[7], 1U)  : 1U,
            (argc > 8) ? arg_u32(env, a[8], 0U)  : 0U,
            mask);
    }
    return make_bool(env, rc == 0);
}

static napi_value js_set_touch_assist(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value a[3] = {0};
    napi_get_cb_info(env, info, &argc, a, NULL, NULL);
    int rc = ctrl_bridge_set_touch_assist(
        (argc > 0) ? arg_u32(env, a[0], 2U) : 2U,
        (argc > 1) ? arg_u32(env, a[1], 1U) : 1U,
        (argc > 2) ? arg_u32(env, a[2], 0U) : 0U);
    return make_bool(env, rc == 0);
}

static napi_value js_set_privacy_purify(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value a[3] = {0};
    napi_get_cb_info(env, info, &argc, a, NULL, NULL);
    uint32_t mask = CTRL_PRIV_FIELD_ALL;
    if (argc >= 3) {
        if (napi_get_value_uint32(env, a[2], &mask) != napi_ok || (mask & ~CTRL_PRIV_FIELD_ALL) != 0U) {
            return make_bool(env, 0);
        }
    }
    uint32_t nlp = 0U;
    if (mask & CTRL_PRIV_FIELD_NLP) {
        if (argc < 2 || napi_get_value_uint32(env, a[1], &nlp) != napi_ok || nlp > 1U) {
            return make_bool(env, 0);
        }
    }
    int rc = ctrl_bridge_set_privacy_purify(
        (argc > 0) ? arg_u32(env, a[0], 0x07U) : 0x07U,
        nlp,
        mask);
    return make_bool(env, rc == 0);
}

static napi_value js_set_privacy_purify_ex(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value a[3] = {0};
    napi_get_cb_info(env, info, &argc, a, NULL, NULL);
    uint32_t mask = CTRL_PRIV_FIELD_ALL;
    if (argc >= 3) {
        if (napi_get_value_uint32(env, a[2], &mask) != napi_ok || (mask & ~CTRL_PRIV_FIELD_ALL) != 0U) {
            return make_str(env, "{\"ok\":false,\"code\":-22,\"configSaved\":false,\"privacyApplied\":false}");
        }
    }
    uint32_t nlp = 0U;
    if (mask & CTRL_PRIV_FIELD_NLP) {
        if (argc < 2 || napi_get_value_uint32(env, a[1], &nlp) != napi_ok || nlp > 1U) {
            return make_str(env, "{\"ok\":false,\"code\":-22,\"configSaved\":false,\"privacyApplied\":false}");
        }
    }
    char resp[768] = "";
    int rc = ctrl_bridge_set_privacy_purify_ex(
        (argc > 0) ? arg_u32(env, a[0], 0x07U) : 0x07U,
        nlp,
        mask,
        resp, sizeof(resp));
    if (resp[0]) return make_str(env, resp);
    return make_str(env, (rc == 0)
                             ? "{\"ok\":true,\"configSaved\":true,\"privacyApplied\":false}"
                             : "{\"ok\":false,\"configSaved\":false,\"privacyApplied\":false}");
}

static napi_value js_set_android_compat(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value a[3] = {0};
    napi_get_cb_info(env, info, &argc, a, NULL, NULL);
    int rc = ctrl_bridge_set_android_compat(
        (argc > 0) ? arg_u32(env, a[0], 1U) : 1U,
        (argc > 1) ? arg_u32(env, a[1], 0U) : 0U,
        (argc > 2) ? arg_u32(env, a[2], 1U) : 1U);
    return make_bool(env, rc == 0);
}

static napi_value js_set_power_menu_advanced(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value a[1] = {0};
    napi_get_cb_info(env, info, &argc, a, NULL, NULL);
    uint32_t en = 0U;
    if (argc < 1 || napi_get_value_uint32(env, a[0], &en) != napi_ok || en > 1U) {
        return make_bool(env, 0);
    }
    return make_bool(env, ctrl_bridge_set_power_menu_advanced(en) == 0);
}

static napi_value js_set_display_color(napi_env env, napi_callback_info info) {
    size_t argc = 11;
    napi_value a[11] = {0};
    napi_get_cb_info(env, info, &argc, a, NULL, NULL);
    uint32_t cie_d75      = (argc > 0) ? arg_u32(env, a[0], 0U) : 0U;
    uint32_t dc_en        = (argc > 1) ? arg_u32(env, a[1], 0U) : 0U;
    uint32_t dc_bl        = (argc > 2) ? arg_u32(env, a[2], 0U) : 0U;
    uint32_t gir_pol      = (argc > 3) ? arg_u32(env, a[3], 2U) : 2U;
    uint32_t dbi_en       = (argc > 4) ? arg_u32(env, a[4], 1U) : 1U;
    uint32_t dbi_raw      = (argc > 5) ? arg_u32(env, a[5], 0U) : 0U;
    uint32_t floor_hw     = (argc > 6) ? arg_u32(env, a[6], 0U) : 0U;
    uint32_t tt_en        = (argc > 7) ? arg_u32(env, a[7], 0U) : 0U;
    uint32_t pm_en        = (argc > 8) ? arg_u32(env, a[8], 0U) : 0U;
    uint32_t multi_screen = (argc > 9) ? arg_u32(env, a[9], 1U) : 1U;
    uint32_t color_preset = (argc > 10) ? arg_u32(env, a[10], 0U) : 0U;
    char resp[1024] = "";
    int rc = ctrl_bridge_set_display_color_v2(
        cie_d75, dc_en, dc_bl, gir_pol, dbi_en, dbi_raw, floor_hw, tt_en, pm_en,
        multi_screen, color_preset, resp, sizeof(resp));
    if (resp[0]) return make_str(env, resp);
    return make_str(env, (rc == 0)
                             ? "{\"ok\":true,\"configSaved\":true}"
                             : "{\"ok\":false,\"code\":-5,\"error\":\"显示策略保存失败\"}");
}

static napi_value js_set_wave_h2_display_feature(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value a[2] = {0, 0};
    napi_get_cb_info(env, info, &argc, a, NULL, NULL);
    uint32_t feat = 0U;
    int32_t val = 0;
    if (argc < 2 || napi_get_value_uint32(env, a[0], &feat) != napi_ok ||
        napi_get_value_int32(env, a[1], &val) != napi_ok) {
        return make_str(env, "{\"ok\":false,\"code\":-22,\"error\":\"显示特性参数无效\"}");
    }
    char resp[1024] = "";
    int rc = ctrl_bridge_set_wave_h2_feature(feat, val, resp, sizeof(resp));
    if (resp[0]) return make_str(env, resp);
    return make_str(env, (rc == 0)
                             ? "{\"ok\":true,\"configSaved\":true}"
                             : "{\"ok\":false,\"code\":-5,\"error\":\"显示特性更新失败\"}");
}

static napi_value js_set_torch(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value a[3] = {0, 0, 0};
    napi_get_cb_info(env, info, &argc, a, NULL, NULL);
    uint32_t lvl = 0U, cct = 50U;
    if (argc < 1 || napi_get_value_uint32(env, a[0], &lvl) != napi_ok) {
        return make_str(env, "{\"ok\":false,\"code\":-22,\"error\":\"无效手电筒挡位\"}");
    }
    if (argc >= 2 && napi_get_value_uint32(env, a[1], &cct) != napi_ok) {
        return make_str(env, "{\"ok\":false,\"code\":-22,\"error\":\"无效手电筒色温\"}");
    }
    char sync_mode[24] = "";
    if (argc >= 3) {
        napi_valuetype vt = napi_undefined;
        if (napi_typeof(env, a[2], &vt) == napi_ok && vt == napi_string) {
            size_t got = 0;
            if (napi_get_value_string_utf8(env, a[2], sync_mode, sizeof(sync_mode), &got) != napi_ok) {
                return make_str(env, "{\"ok\":false,\"code\":-22,\"error\":\"无效手电筒同步模式\"}");
            }
        } else if (vt != napi_undefined && vt != napi_null) {
            return make_str(env, "{\"ok\":false,\"code\":-22,\"error\":\"无效手电筒同步模式\"}");
        }
    }
    char resp[640] = "";
    (void)ctrl_bridge_set_torch_ex(lvl, cct, sync_mode[0] ? sync_mode : NULL, resp, sizeof(resp));
    return make_str(env, resp[0] ? resp : "{\"ok\":false,\"code\":-5,\"error\":\"手电筒控制失败\"}");
}

static napi_value js_set_torch_gear(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value a[1] = {0};
    napi_get_cb_info(env, info, &argc, a, NULL, NULL);
    uint32_t gear = 0U;
    if (argc < 1 || napi_get_value_uint32(env, a[0], &gear) != napi_ok) {
        return make_str(env, "{\"ok\":false,\"code\":-22,\"error\":\"无效兼容挡位\"}");
    }
    char resp[512] = "";
    (void)ctrl_bridge_set_torch_gear(gear, resp, sizeof(resp));
    return make_str(env, resp[0] ? resp : "{\"ok\":false,\"code\":-5,\"error\":\"手电筒控制失败\"}");
}

static napi_value js_exec_power_action(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value a[2] = {0};
    napi_get_cb_info(env, info, &argc, a, NULL, NULL);
    char act[32] = "";
    if (argc >= 1) {
        size_t got = 0;
        napi_get_value_string_utf8(env, a[0], act, sizeof(act), &got);
    }
    uint32_t conf = 0U;
    if (argc >= 2) {
        (void)napi_get_value_uint32(env, a[1], &conf);
    }
    char resp[512] = "";
    (void)ctrl_bridge_exec_power_action(act, (conf == 1U) ? 1 : 0, resp, sizeof(resp));
    return make_str(env, resp[0] ? resp : "{\"ok\":false,\"code\":-13,\"error\":\"电源动作被拒绝\"}");
}

static napi_value js_sync_game_bridge(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value a[1] = {0};
    napi_get_cb_info(env, info, &argc, a, NULL, NULL);
    char kv[1024] = "";
    if (argc >= 1) {
        size_t got = 0;
        napi_get_value_string_utf8(env, a[0], kv, sizeof(kv), &got);
    }
    char resp[768] = "";
    (void)ctrl_bridge_sync_game_bridge(kv, resp, sizeof(resp));
    return make_str(env, resp[0] ? resp : "{\"ok\":false,\"code\":-22,\"error\":\"游戏桥接同步失败\"}");
}

static napi_value js_arm_reboot_target(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2] = {0};
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    uint32_t mode = (argc >= 1) ? arg_u32(env, args[0], 1U) : 1U;
    char pkg[64] = "";
    if (argc >= 2) {
        size_t got = 0;
        napi_get_value_string_utf8(env, args[1], pkg, sizeof(pkg), &got);
    }
    char err[192] = "";
    int rc = ctrl_bridge_arm_reboot_target(mode, pkg, err, sizeof(err));
    return make_bool(env, rc == 0);
}

static napi_value js_install_package(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1] = {0};
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    char uri[1024] = "";
    if (argc >= 1) {
        size_t got = 0;
        napi_get_value_string_utf8(env, args[0], uri, sizeof(uri), &got);
    }
    char msg[256] = "";
    int rc = ctrl_bridge_dispatch_package_install(uri, msg, sizeof(msg));
    if (rc != 0 && msg[0] == '\0') {
        snprintf(msg, sizeof(msg), "安装失败 (rc=%d)", rc);
    }
    return make_str(env, msg);
}

static napi_value js_install_package_async(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1] = {0};
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    char uri[1024] = "";
    if (argc >= 1) {
        size_t got = 0;
        napi_get_value_string_utf8(env, args[0], uri, sizeof(uri), &got);
    }
    return launch_async_ipc(env, ASYNC_OP_INSTALL_PKG, "dijun_install_pkg", uri);
}

/* Check exact UTF-8 byte length BEFORE copying into fixed buffer (prevents silent truncation).
 * Returns: 0 = copied, 1 = optional arg absent/undefined/null,
 *         -EINVAL = invalid type/missing required, -EMSGSIZE = UTF-8 length >= cap. */
static int read_utf8_arg_checked(napi_env env, napi_value val,
                                 char *buf, size_t cap, int optional) {
    napi_valuetype vt = napi_undefined;
    if (napi_typeof(env, val, &vt) != napi_ok) return -EINVAL;
    if (vt == napi_undefined || vt == napi_null) {
        return optional ? 1 : -EINVAL;
    }
    if (vt != napi_string) return -EINVAL;
    size_t need = 0U;
    if (napi_get_value_string_utf8(env, val, NULL, 0U, &need) != napi_ok) {
        return -EINVAL;
    }
    if (need >= cap) return -EMSGSIZE;
    size_t got = 0U;
    if (napi_get_value_string_utf8(env, val, buf, cap, &got) != napi_ok) {
        return -EINVAL;
    }
    buf[got] = '\0';
    return 0;
}

static napi_value resolved_error_promise(napi_env env, int code, const char *msg) {
    napi_value promise = NULL;
    napi_deferred deferred = NULL;
    char esc[256], jbuf[384];
    json_esc(msg, esc, sizeof(esc));
    snprintf(jbuf, sizeof(jbuf), "{\"ok\":false,\"code\":%d,\"error\":\"%s\"}", code, esc);
    if (napi_create_promise(env, &deferred, &promise) != napi_ok) {
        return make_str(env, jbuf);
    }
    napi_resolve_deferred(env, deferred, make_str(env, jbuf));
    return promise;
}

static napi_value js_install_staged_fds_async(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2] = {0, 0};
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 2) {
        return resolved_error_promise(env, -EINVAL, "缺少暂存安装文件句柄或文件名数组");
    }
    bool is_fd_arr = false, is_name_arr = false;
    if (napi_is_array(env, args[0], &is_fd_arr) != napi_ok || !is_fd_arr ||
        napi_is_array(env, args[1], &is_name_arr) != napi_ok || !is_name_arr) {
        return resolved_error_promise(env, -EINVAL, "暂存安装参数必须为数组");
    }
    uint32_t fd_len = 0U, name_len = 0U;
    if (napi_get_array_length(env, args[0], &fd_len) != napi_ok ||
        napi_get_array_length(env, args[1], &name_len) != napi_ok ||
        fd_len == 0U || fd_len != name_len || fd_len > CTRL_STAGE_MAX_FILES) {
        return resolved_error_promise(env, -EINVAL, "暂存安装文件句柄与文件名数量不匹配或超出上限");
    }

    napi_value promise = NULL;
    napi_deferred deferred = NULL;
    if (napi_create_promise(env, &deferred, &promise) != napi_ok) {
        return make_str(env, "{\"ok\":false,\"code\":-12,\"error\":\"创建 Promise 失败\"}");
    }

    async_ipc_ctx_t *ctx = (async_ipc_ctx_t *)calloc(1U, sizeof(*ctx));
    char *buf = (char *)calloc(1U, NAPI_LOG_JSON_CAP);
    char (*names)[192] = (char (*)[192])calloc((size_t)fd_len, sizeof(*names));
    if (!ctx || !buf || !names) {
        free(names);
        free(buf);
        free(ctx);
        napi_resolve_deferred(env, deferred,
                              make_str(env, "{\"ok\":false,\"code\":-12,\"error\":\"内存分配失败\"}"));
        return promise;
    }
    for (size_t i = 0U; i < CTRL_STAGE_MAX_FILES; ++i) ctx->stage_fds[i] = -1;
    ctx->pass_rfd = -1;
    ctx->op = ASYNC_OP_INSTALL_STAGED_FDS;
    ctx->stage_names = names;
    ctx->result_json = buf;
    ctx->result_cap = NAPI_LOG_JSON_CAP;
    ctx->deferred = deferred;

    int dup_err = 0;
    const char *dup_err_msg = "校验暂存安装参数失败";
    for (uint32_t i = 0U; i < fd_len; ++i) {
        napi_value fdv = NULL, nmv = NULL;
        int32_t raw_fd = -1;
        if (napi_get_element(env, args[0], i, &fdv) != napi_ok ||
            napi_get_value_int32(env, fdv, &raw_fd) != napi_ok || raw_fd < 0) {
            dup_err = -EBADF;
            dup_err_msg = "授权安装包文件句柄无效";
            break;
        }
        if (napi_get_element(env, args[1], i, &nmv) != napi_ok) {
            dup_err = -EINVAL;
            dup_err_msg = "读取安装包文件名失败";
            break;
        }
        int nrc = read_utf8_arg_checked(env, nmv, names[i], sizeof(names[i]), 0);
        if (nrc != 0 || !names[i][0]) {
            dup_err = (nrc == -EMSGSIZE) ? -EMSGSIZE : -EINVAL;
            dup_err_msg = "安装包文件名无效或超长";
            break;
        }
        int dfd = fcntl((int)raw_fd, F_DUPFD_CLOEXEC, 0);
        if (dfd < 0) {
            dup_err = errno ? -errno : -EBADF;
            dup_err_msg = "复制授权安装包文件句柄失败";
            break;
        }
        ctx->stage_fds[ctx->stage_count++] = dfd;
    }

    if (dup_err != 0) {
        for (size_t i = 0U; i < ctx->stage_count; ++i) {
            if (ctx->stage_fds[i] >= 0) close(ctx->stage_fds[i]);
        }
        free(names);
        free(buf);
        free(ctx);
        char esc[256], jbuf[384];
        json_esc(dup_err_msg, esc, sizeof(esc));
        snprintf(jbuf, sizeof(jbuf), "{\"ok\":false,\"code\":%d,\"error\":\"%s\"}", dup_err, esc);
        napi_resolve_deferred(env, deferred, make_str(env, jbuf));
        return promise;
    }

    napi_value rname = make_str(env, "dijun_install_staged_fds");
    if (napi_create_async_work(env, NULL, rname, async_ipc_execute,
                               async_ipc_complete, ctx, &ctx->work) != napi_ok ||
        napi_queue_async_work(env, ctx->work) != napi_ok) {
        if (ctx->work) napi_delete_async_work(env, ctx->work);
        for (size_t i = 0U; i < ctx->stage_count; ++i) {
            if (ctx->stage_fds[i] >= 0) close(ctx->stage_fds[i]);
        }
        free(names);
        free(buf);
        free(ctx);
        napi_resolve_deferred(env, deferred,
                              make_str(env, "{\"ok\":false,\"code\":-11,\"error\":\"异步工作队列提交失败\"}"));
    }
    return promise;
}

static napi_value js_log_ping_async(napi_env env, napi_callback_info info) {
    (void)info;
    return launch_async_ipc(env, ASYNC_OP_PING, "dijun_log_ping", NULL);
}

static napi_value js_log_estimate_async(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2] = {0, 0};
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    char tier[32] = "minimal";
    char cat[32] = "";
    if (argc >= 1) {
        int r0 = read_utf8_arg_checked(env, args[0], tier, sizeof(tier), 1);
        if (r0 == -EMSGSIZE) return resolved_error_promise(env, -EMSGSIZE, "日志档位参数超长");
        if (r0 < 0) return resolved_error_promise(env, -EINVAL, "日志档位参数无效");
    }
    if (argc >= 2) {
        int r1 = read_utf8_arg_checked(env, args[1], cat, sizeof(cat), 1);
        if (r1 == -EMSGSIZE) return resolved_error_promise(env, -EMSGSIZE, "问题分类参数超长");
        if (r1 < 0) return resolved_error_promise(env, -EINVAL, "问题分类参数无效");
    }
    return launch_async_ipc_ex(env, ASYNC_OP_ESTIMATE, "dijun_log_estimate",
                               tier, cat[0] ? cat : NULL);
}

static napi_value js_log_export_async(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2] = {0, 0};
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    char tier[32] = "minimal";
    char cat[32] = "";
    if (argc >= 1) {
        int r0 = read_utf8_arg_checked(env, args[0], tier, sizeof(tier), 1);
        if (r0 == -EMSGSIZE) return resolved_error_promise(env, -EMSGSIZE, "日志档位参数超长");
        if (r0 < 0) return resolved_error_promise(env, -EINVAL, "日志档位参数无效");
    }
    if (argc >= 2) {
        int r1 = read_utf8_arg_checked(env, args[1], cat, sizeof(cat), 1);
        if (r1 == -EMSGSIZE) return resolved_error_promise(env, -EMSGSIZE, "问题分类参数超长");
        if (r1 < 0) return resolved_error_promise(env, -EINVAL, "问题分类参数无效");
    }
    return launch_async_ipc_ex(env, ASYNC_OP_EXPORT, "dijun_log_export",
                               tier, cat[0] ? cat : NULL);
}

static napi_value js_log_start_record_async(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1] = {0};
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    char cat[32] = "";
    if (argc >= 1) {
        int r0 = read_utf8_arg_checked(env, args[0], cat, sizeof(cat), 1);
        if (r0 == -EMSGSIZE) return resolved_error_promise(env, -EMSGSIZE, "录制分类参数超长");
        if (r0 < 0) return resolved_error_promise(env, -EINVAL, "录制分类参数无效");
    }
    return launch_async_ipc(env, ASYNC_OP_START_RECORD, "dijun_log_start_rec",
                            cat[0] ? cat : NULL);
}

static napi_value js_log_record_status_async(napi_env env, napi_callback_info info) {
    (void)info;
    return launch_async_ipc(env, ASYNC_OP_RECORD_STATUS, "dijun_log_rec_status", NULL);
}

static napi_value js_log_stop_and_pack_async(napi_env env, napi_callback_info info) {
    (void)info;
    return launch_async_ipc(env, ASYNC_OP_STOP_AND_PACK, "dijun_log_stop_pack", NULL);
}

static napi_value js_log_cancel_record_async(napi_env env, napi_callback_info info) {
    (void)info;
    return launch_async_ipc(env, ASYNC_OP_CANCEL_RECORD, "dijun_log_cancel_rec", NULL);
}

static napi_value js_log_health_summary_async(napi_env env, napi_callback_info info) {
    (void)info;
    return launch_async_ipc(env, ASYNC_OP_HEALTH_SUMMARY, "dijun_log_health", NULL);
}

static napi_value js_log_list_exports_async(napi_env env, napi_callback_info info) {
    (void)info;
    return launch_async_ipc(env, ASYNC_OP_LIST_EXPORTS, "dijun_log_list", NULL);
}

static napi_value js_log_delete_export_async(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1] = {0};
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    char fname[128] = "";
    if (argc < 1) {
        return resolved_error_promise(env, -EINVAL, "缺少要删除的日志包文件名");
    }
    int r0 = read_utf8_arg_checked(env, args[0], fname, sizeof(fname), 0);
    if (r0 == -EMSGSIZE) return resolved_error_promise(env, -EMSGSIZE, "待删除日志包文件名超长");
    if (r0 < 0 || !fname[0]) return resolved_error_promise(env, -EINVAL, "待删除日志包文件名无效");
    return launch_async_ipc(env, ASYNC_OP_DELETE_EXPORT, "dijun_log_delete", fname);
}

static napi_value js_anco_get_status_async(napi_env env, napi_callback_info info) {
    (void)info;
    return launch_async_ipc(env, ASYNC_OP_ANCO_STATUS, "dijun_anco_status", NULL);
}

static napi_value js_anco_control_async(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2] = {0, 0};
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    char action[64] = "";
    char extra[64] = "";
    if (argc >= 1) {
        size_t got = 0;
        if (napi_get_value_string_utf8(env, args[0], action, sizeof(action), &got) != napi_ok) {
            action[0] = '\0';
        }
    }
    if (argc >= 2) {
        size_t got = 0;
        if (napi_get_value_string_utf8(env, args[1], extra, sizeof(extra), &got) != napi_ok) {
            extra[0] = '\0';
        }
    }
    return launch_async_ipc_ex(env, ASYNC_OP_ANCO_CTL, "dijun_anco_ctl",
                               action, extra[0] ? extra : NULL);
}

static napi_value js_anco_install_apk_async(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1] = {0};
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    char uri[1024] = "";
    if (argc >= 1) {
        size_t got = 0;
        if (napi_get_value_string_utf8(env, args[0], uri, sizeof(uri), &got) != napi_ok) {
            uri[0] = '\0';
        }
    }
    return launch_async_ipc(env, ASYNC_OP_ANCO_INSTALL_APK, "dijun_anco_install_apk", uri);
}

static napi_value js_anco_uninstall_apk_async(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1] = {0};
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    char pkg[256] = "";
    if (argc >= 1) {
        size_t got = 0;
        if (napi_get_value_string_utf8(env, args[0], pkg, sizeof(pkg), &got) != napi_ok) {
            pkg[0] = '\0';
        }
    }
    return launch_async_ipc(env, ASYNC_OP_ANCO_UNINSTALL_APK, "dijun_anco_uninstall_apk", pkg);
}

static napi_value js_anco_list_apks_async(napi_env env, napi_callback_info info) {
    (void)info;
    return launch_async_ipc(env, ASYNC_OP_ANCO_LIST_APKS, "dijun_anco_list_apks", NULL);
}

static napi_value js_anco_validate_apk_path(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1] = {0};
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    char uri[1024] = "";
    if (argc >= 1) {
        size_t got = 0;
        if (napi_get_value_string_utf8(env, args[0], uri, sizeof(uri), &got) != napi_ok) {
            return make_str(env, "{\"ok\":false,\"code\":-22,\"normalizedPath\":\"\",\"error\":\"APK 路径参数非字符串\"}");
        }
    }
    char norm[1024] = "";
    char err[192] = "";
    int rc = ctrl_bridge_anco_validate_apk_uri(uri, norm, sizeof(norm), err, sizeof(err));
    char esc_norm[1200], esc_err[384], out[1792];
    json_esc(norm, esc_norm, sizeof(esc_norm));
    json_esc(err, esc_err, sizeof(esc_err));
    snprintf(out, sizeof(out),
             "{\"ok\":%s,\"code\":%d,\"normalizedPath\":\"%s\",\"error\":\"%s\"}",
             (rc == 0) ? "true" : "false", rc, esc_norm, esc_err);
    return make_str(env, out);
}

static napi_value js_get_5stage_state(napi_env env, napi_callback_info info) {
    (void)info;
    char resp[4096] = "";
    int rc = ctrl_bridge_get_5stage_state(resp, sizeof(resp));
    if (resp[0]) return make_str(env, resp);
    return make_str(env, (rc == 0)
                             ? "{\"ok\":true}"
                             : "{\"ok\":false,\"code\":-5,\"error\":\"获取五阶段开关状态失败\"}");
}

static napi_value js_set_5stage_switch(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2] = {0, 0};
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 2) {
        return make_str(env, "{\"ok\":false,\"code\":-22,\"error\":\"缺少五阶段开关名或参数\"}");
    }
    char sw[32] = "";
    char kv[1536] = "";
    int r0 = read_utf8_arg_checked(env, args[0], sw, sizeof(sw), 0);
    if (r0 != 0 || !sw[0]) {
        return make_str(env, "{\"ok\":false,\"code\":-22,\"error\":\"五阶段开关名无效或超长\"}");
    }
    int r1 = read_utf8_arg_checked(env, args[1], kv, sizeof(kv), 0);
    if (r1 == -EMSGSIZE) {
        return make_str(env, "{\"ok\":false,\"code\":-90,\"error\":\"五阶段开关参数超长\"}");
    }
    if (r1 != 0 || !kv[0]) {
        return make_str(env, "{\"ok\":false,\"code\":-22,\"error\":\"五阶段开关参数无效\"}");
    }
    char resp[1024] = "";
    (void)ctrl_bridge_set_5stage_switch(sw, kv, resp, sizeof(resp));
    return make_str(env, resp[0] ? resp : "{\"ok\":false,\"code\":-5,\"error\":\"设置五阶段开关失败\"}");
}

static napi_value js_rollback_5stage(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2] = {0, 0};
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    char sw[32] = "all";
    int force_baseline = 0;
    if (argc >= 1) {
        int r0 = read_utf8_arg_checked(env, args[0], sw, sizeof(sw), 1);
        if (r0 < 0) {
            return make_str(env, "{\"ok\":false,\"code\":-22,\"error\":\"五阶段回退目标无效\"}");
        }
        if (r0 == 1 || !sw[0]) snprintf(sw, sizeof(sw), "all");
    }
    if (argc >= 2) {
        napi_valuetype vt = napi_undefined;
        if (napi_typeof(env, args[1], &vt) == napi_ok && vt == napi_boolean) {
            bool b = false;
            if (napi_get_value_bool(env, args[1], &b) == napi_ok && b) force_baseline = 1;
        } else if (vt == napi_number) {
            uint32_t u = 0U;
            if (napi_get_value_uint32(env, args[1], &u) == napi_ok && u != 0U) force_baseline = 1;
        }
    }
    char resp[1024] = "";
    (void)ctrl_bridge_rollback_5stage(sw, force_baseline, resp, sizeof(resp));
    return make_str(env, resp[0] ? resp : "{\"ok\":false,\"code\":-5,\"error\":\"五阶段开关回退失败\"}");
}

static int napi_ascii_ci_contains(const char *hay, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0U) return 1;
    for (size_t i = 0U; hay[i] != '\0'; ++i) {
        size_t j = 0U;
        while (j < nlen && hay[i + j] != '\0') {
            unsigned char a = (unsigned char)hay[i + j];
            unsigned char b = (unsigned char)needle[j];
            if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + ('a' - 'A'));
            if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + ('a' - 'A'));
            if (a != b) break;
            j++;
        }
        if (j == nlen) return 1;
    }
    return 0;
}

static napi_value resolved_lb_error_promise(napi_env env, int code,
                                            const char *err_code, const char *msg) {
    napi_value promise = NULL;
    napi_deferred deferred = NULL;
    char ec_esc[64], msg_esc[256], jbuf[512];
    json_esc((err_code && err_code[0]) ? err_code : "LB_ERR_UNKNOWN", ec_esc, sizeof(ec_esc));
    json_esc(msg ? msg : "", msg_esc, sizeof(msg_esc));
    snprintf(jbuf, sizeof(jbuf),
             "{\"ok\":false,\"code\":%d,\"errorCode\":\"%s\",\"error\":\"%s\"}",
             code, ec_esc, msg_esc);
    if (napi_create_promise(env, &deferred, &promise) != napi_ok) {
        return make_str(env, jbuf);
    }
    napi_resolve_deferred(env, deferred, make_str(env, jbuf));
    return promise;
}

static napi_value launch_local_backup_pass_fd_async(napi_env env, napi_callback_info info,
                                                    async_op_kind_t op, const char *res_name) {
    size_t argc = 2;
    napi_value args[2] = {0, 0};
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 2) {
        return resolved_lb_error_promise(env, -EINVAL, "LB_ERR_INVALID_ARG", "缺少备份参数或加密口令");
    }

    char params_json[4096];
    int prc = read_utf8_arg_checked(env, args[0], params_json, sizeof(params_json), 0);
    if (prc != 0 || params_json[0] != '{') {
        return resolved_lb_error_promise(env, prc ? prc : -EINVAL, "LB_ERR_INVALID_ARG",
                                         "备份请求参数格式无效或超长");
    }
    if (strstr(params_json, "\\u") != NULL || strstr(params_json, "\\U") != NULL ||
        napi_ascii_ci_contains(params_json, "\"passphrase\"") ||
        napi_ascii_ci_contains(params_json, "\"password\"")) {
        return resolved_lb_error_promise(env, -EACCES, "LB_ERR_POLICY",
                                         "安全拦截：严禁通过参数报文传递明文口令");
    }

    /* Read passphrase strictly into a short-lived stack buffer, push into an
     * O_CLOEXEC anonymous pipe, and immediately wipe via ctrl_bridge_explicit_bzero().
     * Plaintext passphrase NEVER enters async heap state, argv, or logs. */
    uint8_t pw[512];
    size_t pw_len = 0U;
    napi_valuetype pvt = napi_undefined;
    if (napi_typeof(env, args[1], &pvt) != napi_ok || pvt != napi_string) {
        return resolved_lb_error_promise(env, -EINVAL, "LB_ERR_BAD_PASSPHRASE", "口令参数必须为字符串");
    }
    size_t pw_need = 0U;
    if (napi_get_value_string_utf8(env, args[1], NULL, 0U, &pw_need) != napi_ok ||
        pw_need < CTRL_LOCAL_BACKUP_PASS_MIN || pw_need > CTRL_LOCAL_BACKUP_PASS_MAX) {
        return resolved_lb_error_promise(env, -EINVAL, "LB_ERR_BAD_PASSPHRASE",
                                         "口令长度不符合要求（需 8..511 字节）");
    }
    if (napi_get_value_string_utf8(env, args[1], (char *)pw, sizeof(pw), &pw_len) != napi_ok ||
        pw_len != pw_need) {
        ctrl_bridge_explicit_bzero(pw, sizeof(pw));
        return resolved_lb_error_promise(env, -EINVAL, "LB_ERR_BAD_PASSPHRASE", "读取口令失败");
    }
    int pass_rfd = -1;
    int pipe_rc = ctrl_bridge_prepare_pass_pipe(pw, pw_len, &pass_rfd);
    ctrl_bridge_explicit_bzero(pw, sizeof(pw));
    if (pipe_rc != 0 || pass_rfd < 0) {
        if (pass_rfd >= 0) close(pass_rfd);
        return resolved_lb_error_promise(env, pipe_rc ? pipe_rc : -EIO, "LB_ERR_BAD_PASSPHRASE",
                                         "创建口令内存管道失败");
    }

    napi_value promise = NULL;
    napi_deferred deferred = NULL;
    if (napi_create_promise(env, &deferred, &promise) != napi_ok) {
        close(pass_rfd);
        return make_str(env, "{\"ok\":false,\"errorCode\":\"LB_ERR_CRYPTO\",\"error\":\"创建 Promise 失败\"}");
    }
    async_ipc_ctx_t *ctx = (async_ipc_ctx_t *)calloc(1U, sizeof(*ctx));
    char *buf = (char *)calloc(1U, NAPI_LOG_JSON_CAP);
    if (!ctx || !buf) {
        close(pass_rfd);
        free(buf);
        free(ctx);
        napi_resolve_deferred(env, deferred,
                              make_str(env, "{\"ok\":false,\"errorCode\":\"LB_ERR_CRYPTO\",\"error\":\"内存分配失败\"}"));
        return promise;
    }
    ctx->op = op;
    ctx->pass_rfd = pass_rfd;
    snprintf(ctx->arg, sizeof(ctx->arg), "%s", params_json);
    ctx->result_json = buf;
    ctx->result_cap = NAPI_LOG_JSON_CAP;
    ctx->deferred = deferred;

    napi_value rname = make_str(env, res_name);
    if (napi_create_async_work(env, NULL, rname, async_ipc_execute,
                               async_ipc_complete, ctx, &ctx->work) != napi_ok ||
        napi_queue_async_work(env, ctx->work) != napi_ok) {
        if (ctx->work) napi_delete_async_work(env, ctx->work);
        close(ctx->pass_rfd);
        ctx->pass_rfd = -1;
        free(buf);
        free(ctx);
        napi_resolve_deferred(env, deferred,
                              make_str(env, "{\"ok\":false,\"errorCode\":\"LB_ERR_BUSY\",\"error\":\"异步工作队列提交失败\"}"));
    }
    return promise;
}

static napi_value js_local_backup_start_async(napi_env env, napi_callback_info info) {
    return launch_local_backup_pass_fd_async(env, info, ASYNC_OP_LB_BACKUP_FD,
                                             "dijun_local_backup_start");
}

static napi_value js_local_backup_restore_async(napi_env env, napi_callback_info info) {
    return launch_local_backup_pass_fd_async(env, info, ASYNC_OP_LB_RESTORE_FD,
                                             "dijun_local_backup_restore");
}

static napi_value js_local_backup_inspect_recovery_async(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1] = {0};
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 1) {
        return resolved_lb_error_promise(env, -EINVAL, "LB_ERR_RECOVERY_META", "缺少 Recovery 备份目录路径");
    }
    char rdir[420] = "";
    int rc = read_utf8_arg_checked(env, args[0], rdir, sizeof(rdir), 0);
    if (rc != 0 || !rdir[0]) {
        return resolved_lb_error_promise(env, rc ? rc : -EINVAL, "LB_ERR_RECOVERY_META",
                                         "Recovery 备份目录路径无效或超长");
    }
    return launch_async_ipc(env, ASYNC_OP_LB_INSPECT_RECOVERY,
                            "dijun_local_backup_inspect_recovery", rdir);
}

static napi_value init_module(napi_env env, napi_value exports) {
    napi_property_descriptor desc[] = {
        { "getStateJson",          NULL, js_get_state_json,          NULL, NULL, NULL, napi_default, NULL },
        { "getLastError",          NULL, js_get_last_error,          NULL, NULL, NULL, napi_default, NULL },
        { "getRomVersion",         NULL, js_get_rom_version,         NULL, NULL, NULL, napi_default, NULL },
        { "setBattery",            NULL, js_set_battery,             NULL, NULL, NULL, napi_default, NULL },
        { "setAudioHaptics",       NULL, js_set_audio_haptics,       NULL, NULL, NULL, napi_default, NULL },
        { "setTouchAssist",        NULL, js_set_touch_assist,        NULL, NULL, NULL, napi_default, NULL },
        { "setPrivacyPurify",      NULL, js_set_privacy_purify,      NULL, NULL, NULL, napi_default, NULL },
        { "setPrivacyPurifyEx",    NULL, js_set_privacy_purify_ex,   NULL, NULL, NULL, napi_default, NULL },
        { "setAndroidCompat",      NULL, js_set_android_compat,      NULL, NULL, NULL, napi_default, NULL },
        { "setPowerMenuAdvanced",  NULL, js_set_power_menu_advanced, NULL, NULL, NULL, napi_default, NULL },
        { "setDisplayColor",       NULL, js_set_display_color,       NULL, NULL, NULL, napi_default, NULL },
        { "setWaveH2DisplayFeature", NULL, js_set_wave_h2_display_feature, NULL, NULL, NULL, napi_default, NULL },
        { "setTorch",              NULL, js_set_torch,               NULL, NULL, NULL, napi_default, NULL },
        { "setTorchGear",          NULL, js_set_torch_gear,          NULL, NULL, NULL, napi_default, NULL },
        { "execPowerAction",       NULL, js_exec_power_action,       NULL, NULL, NULL, napi_default, NULL },
        { "syncGameBridge",        NULL, js_sync_game_bridge,        NULL, NULL, NULL, napi_default, NULL },
        { "armRebootTarget",       NULL, js_arm_reboot_target,       NULL, NULL, NULL, napi_default, NULL },
        { "installPackage",        NULL, js_install_package,         NULL, NULL, NULL, napi_default, NULL },
        { "installPackageAsync",   NULL, js_install_package_async,   NULL, NULL, NULL, napi_default, NULL },
        { "installStagedFdsAsync", NULL, js_install_staged_fds_async,NULL, NULL, NULL, napi_default, NULL },
        { "logPingAsync",          NULL, js_log_ping_async,          NULL, NULL, NULL, napi_default, NULL },
        { "logEstimateAsync",      NULL, js_log_estimate_async,      NULL, NULL, NULL, napi_default, NULL },
        { "logExportAsync",        NULL, js_log_export_async,        NULL, NULL, NULL, napi_default, NULL },
        { "logStartRecordAsync",   NULL, js_log_start_record_async,  NULL, NULL, NULL, napi_default, NULL },
        { "logRecordStatusAsync",  NULL, js_log_record_status_async, NULL, NULL, NULL, napi_default, NULL },
        { "logStopAndPackAsync",   NULL, js_log_stop_and_pack_async, NULL, NULL, NULL, napi_default, NULL },
        { "logCancelRecordAsync",  NULL, js_log_cancel_record_async, NULL, NULL, NULL, napi_default, NULL },
        { "logHealthSummaryAsync", NULL, js_log_health_summary_async,NULL, NULL, NULL, napi_default, NULL },
        { "logListExportsAsync",   NULL, js_log_list_exports_async,  NULL, NULL, NULL, napi_default, NULL },
        { "logDeleteExportAsync",  NULL, js_log_delete_export_async, NULL, NULL, NULL, napi_default, NULL },
        { "ancoGetStatusAsync",    NULL, js_anco_get_status_async,    NULL, NULL, NULL, napi_default, NULL },
        { "ancoControlAsync",      NULL, js_anco_control_async,       NULL, NULL, NULL, napi_default, NULL },
        { "ancoInstallApkAsync",   NULL, js_anco_install_apk_async,   NULL, NULL, NULL, napi_default, NULL },
        { "ancoUninstallApkAsync", NULL, js_anco_uninstall_apk_async, NULL, NULL, NULL, napi_default, NULL },
        { "ancoListApksAsync",     NULL, js_anco_list_apks_async,     NULL, NULL, NULL, napi_default, NULL },
        { "ancoValidateApkPath",   NULL, js_anco_validate_apk_path,   NULL, NULL, NULL, napi_default, NULL },
        { "get5StageState",        NULL, js_get_5stage_state,         NULL, NULL, NULL, napi_default, NULL },
        { "set5StageSwitch",       NULL, js_set_5stage_switch,        NULL, NULL, NULL, napi_default, NULL },
        { "rollback5Stage",        NULL, js_rollback_5stage,          NULL, NULL, NULL, napi_default, NULL },
        { "localBackupStartAsync", NULL, js_local_backup_start_async, NULL, NULL, NULL, napi_default, NULL },
        { "localBackupRestoreAsync", NULL, js_local_backup_restore_async, NULL, NULL, NULL, napi_default, NULL },
        { "localBackupInspectRecoveryAsync", NULL, js_local_backup_inspect_recovery_async, NULL, NULL, NULL, napi_default, NULL },
    };
    napi_define_properties(env, exports, sizeof(desc) / sizeof(desc[0]), desc);
    return exports;
}

static napi_module g_dijun_control_module = {
    .nm_version = 1,
    .nm_flags = 0,
    .nm_filename = NULL,
    .nm_register_func = init_module,
    .nm_modname = "dijuncontrolnapi",
    .nm_priv = NULL,
    .reserved = { 0 },
};

__attribute__((constructor)) static void register_dijun_control_napi(void) {
    napi_module_register(&g_dijun_control_module);
}
