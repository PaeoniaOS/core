/* SPDX-License-Identifier: Apache-2.0
 * xr_spatializer_engine.c - Isolated SpatialDap Bluetooth Spatializer + Dynamic Head-Tracking Engine.
 *
 * Loads ONLY OS4.0.5.0 libswspatializeraidl.so (explicitly rejects libswdapaidl.so/libswdap.so
 * to guarantee zero symbol collisions), validates ro.product.brand=Xiaomi compatibility, parses
 * dax-default-spatializer.xml, and drives the real dap_cpdp_* head-tracking binaural renderer.
 *
 * Strict hygiene: ZERO abort(), assert(), exit(), fchmod(), or host path leaks.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "xr_spatializer_engine.h"

#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __ANDROID__
#include <sys/system_properties.h>
#endif

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static bool spat_rate_supported(uint32_t sr)
{
    return (sr == 44100u || sr == 48000u || sr == 96000u);
}

static bool spat_channels_supported(uint32_t ch)
{
    return (ch == 2u || ch == 6u);
}

static uint32_t spat_block_frames_for_sr(uint32_t sr)
{
    return (sr > 48000u) ? XR_SPAT_BLOCK_96K : XR_SPAT_BLOCK_48K;
}

static bool spat_path_is_forbidden_dax3(const char *path)
{
    if (!path) return true;
    /* Hard structural isolation guard: NEVER allow spatial audio effect libswdapaidl.so in spatializer process */
    if (strstr(path, "libswdapaidl") != NULL) return true;
    if (strstr(path, "libswdap.so") != NULL) return true;
    return false;
}

static void spat_xml_seed_defaults(struct xr_spat_xml_cfg *cfg)
{
    static const int32_t k_default_adv_cfg[8] = {
        103, 32603, 11305, 5079, 0, 3, 3, 3
    };
    memset(cfg, 0, sizeof(*cfg));
    cfg->format_major = 3u;
    cfg->format_minor = 9u;
    cfg->hp_virt_mode = 2;
    memcpy(cfg->adv_hp_render_cfg, k_default_adv_cfg, sizeof(k_default_adv_cfg));
    cfg->adv_hp_lr_angle = 45;
    cfg->hp_steerer_source_dist = 4;
    cfg->surround_decoder_enable = 1;
    cfg->de_enable = 1;
    cfg->de_amount = 2;
    cfg->vl_enable = 1;
    cfg->vl_amount = 0;
    cfg->volmax_boost = 16;
}

static bool spat_parse_xml_tag_value(const char *hay, size_t hay_len,
                                     const char *tag, char *out_val, size_t out_cap)
{
    if (!hay || !tag || !out_val || out_cap == 0u) return false;
    size_t tlen = strlen(tag);
    const char *p = hay;
    const char *end = hay + hay_len;
    while (p < end) {
        const char *hit = strstr(p, tag);
        if (!hit || hit >= end) return false;
        const char *q = hit + tlen;
        if (q >= end) return false;
        if (*q != ' ' && *q != '\t' && *q != '/' && *q != '>') {
            p = hit + 1;
            continue;
        }
        const char *gt = strchr(q, '>');
        if (!gt || gt >= end) return false;
        const char *vk = strstr(q, "value=\"");
        if (!vk || vk >= gt) {
            p = gt + 1;
            continue;
        }
        vk += 7u;
        const char *ve = strchr(vk, '"');
        if (!ve || ve >= gt) return false;
        size_t vlen = (size_t)(ve - vk);
        if (vlen >= out_cap) vlen = out_cap - 1u;
        memcpy(out_val, vk, vlen);
        out_val[vlen] = '\0';
        return true;
    }
    return false;
}

static bool spat_parse_i32_strict(const char *s, int32_t *out)
{
    if (!s || !out || s[0] == '\0') return false;
    if (strcmp(s, "true") == 0) { *out = 1; return true; }
    if (strcmp(s, "false") == 0) { *out = 0; return true; }
    char *ep = NULL;
    errno = 0;
    long v = strtol(s, &ep, 10);
    if (errno != 0 || ep == s || *ep != '\0') return false;
    if (v < INT32_MIN || v > INT32_MAX) return false;
    *out = (int32_t)v;
    return true;
}

int xr_spat_parse_xml_buffer(const char *buf, size_t len, struct xr_spat_xml_cfg *out)
{
    if (!buf || len == 0u || len > XR_SPAT_XML_MAX_BYTES || !out) return -EINVAL;
    spat_xml_seed_defaults(out);

    /* Ensure NUL-terminated working copy */
    char *copy = (char *)malloc(len + 1u);
    if (!copy) return -ENOMEM;
    memcpy(copy, buf, len);
    copy[len] = '\0';

    /* Locate Dynamic spatializer profile block */
    const char *prof = strstr(copy, "group=\"spatializer\"");
    if (!prof) {
        free(copy);
        return -EBADMSG;
    }
    const char *prof_end = strstr(prof, "</profile>");
    size_t prof_len = prof_end ? (size_t)(prof_end - prof) : strlen(prof);

    /* Parse format_version major/minor if present */
    const char *fv = strstr(copy, "<format_version");
    if (fv && fv < prof) {
        const char *maj = strstr(fv, "major=\"");
        const char *min = strstr(fv, "minor=\"");
        if (maj) out->format_major = (uint32_t)strtoul(maj + 7, NULL, 10);
        if (min) out->format_minor = (uint32_t)strtoul(min + 7, NULL, 10);
    }

    char vbuf[128];
    int32_t iv = 0;
    if (spat_parse_xml_tag_value(prof, prof_len, "<headphone-virtualizer-mode", vbuf, sizeof(vbuf)) &&
        spat_parse_i32_strict(vbuf, &iv) && (iv == 1 || iv == 2)) {
        out->hp_virt_mode = iv;
    }
    if (spat_parse_xml_tag_value(prof, prof_len, "<advanced-headphone-virtualizer-lr-angle", vbuf, sizeof(vbuf)) &&
        spat_parse_i32_strict(vbuf, &iv) && iv >= 0 && iv <= 90) {
        out->adv_hp_lr_angle = iv;
    }
    if (spat_parse_xml_tag_value(prof, prof_len, "<advanced-headphone-virtualizer-rendering-config", vbuf, sizeof(vbuf))) {
        int32_t parsed[8];
        int cnt = 0;
        const char *cur = vbuf;
        while (*cur && cnt < 8) {
            char *ep = NULL;
            long v = strtol(cur, &ep, 10);
            if (ep == cur) break;
            parsed[cnt++] = (int32_t)v;
            while (*ep == ',' || *ep == ' ' || *ep == '\t') ep++;
            cur = ep;
        }
        if (cnt == 8) {
            memcpy(out->adv_hp_render_cfg, parsed, sizeof(parsed));
        }
    }

    /* Parse headphone endpoint tuning inside the spatializer profile */
    const char *hp = strstr(prof, "<endpoint_type id=\"headphone\"");
    if (hp && (!prof_end || hp < prof_end)) {
        const char *hp_end = strstr(hp, "</endpoint_type>");
        size_t hp_len = hp_end ? (size_t)(hp_end - hp) : (prof_len - (size_t)(hp - prof));
        if (spat_parse_xml_tag_value(hp, hp_len, "<headphone-virtualizer-steerer-source-distance", vbuf, sizeof(vbuf)) &&
            spat_parse_i32_strict(vbuf, &iv) && iv >= 4 && iv <= 64) {
            out->hp_steerer_source_dist = iv;
        }
        if (spat_parse_xml_tag_value(hp, hp_len, "<surround-decoder-enable", vbuf, sizeof(vbuf)) &&
            spat_parse_i32_strict(vbuf, &iv)) {
            out->surround_decoder_enable = iv ? 1 : 0;
        }
        if (spat_parse_xml_tag_value(hp, hp_len, "<dialog-enhancer-enable", vbuf, sizeof(vbuf)) &&
            spat_parse_i32_strict(vbuf, &iv)) {
            out->de_enable = iv ? 1 : 0;
        }
        if (spat_parse_xml_tag_value(hp, hp_len, "<dialog-enhancer-amount", vbuf, sizeof(vbuf)) &&
            spat_parse_i32_strict(vbuf, &iv) && iv >= 0 && iv <= 16) {
            out->de_amount = iv;
        }
        if (spat_parse_xml_tag_value(hp, hp_len, "<volume-leveler-enable", vbuf, sizeof(vbuf)) &&
            spat_parse_i32_strict(vbuf, &iv)) {
            out->vl_enable = iv ? 1 : 0;
        }
        if (spat_parse_xml_tag_value(hp, hp_len, "<volume-leveler-amount", vbuf, sizeof(vbuf)) &&
            spat_parse_i32_strict(vbuf, &iv) && iv >= 0 && iv <= 10) {
            out->vl_amount = iv;
        }
        if (spat_parse_xml_tag_value(hp, hp_len, "<volmax-boost", vbuf, sizeof(vbuf)) &&
            spat_parse_i32_strict(vbuf, &iv) && iv >= 0 && iv <= 80) {
            out->volmax_boost = iv;
        }
    }

    out->loaded = true;
    free(copy);
    return 0;
}

static int spat_load_xml_file_locked(struct xr_spat_ctx *ctx, const char *path)
{
    if (!path || path[0] == '\0') return -EINVAL;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size <= 0 || (size_t)st.st_size > XR_SPAT_XML_MAX_BYTES) {
        close(fd);
        return -EINVAL;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = (char *)malloc(sz);
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }
    size_t got = 0u;
    while (got < sz) {
        ssize_t n = read(fd, buf + got, sz - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            free(buf);
            close(fd);
            return e;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    int rc = xr_spat_parse_xml_buffer(buf, got, &ctx->xml_cfg);
    free(buf);
    if (rc == 0) {
        snprintf(ctx->xml_cfg.loaded_path, sizeof(ctx->xml_cfg.loaded_path), "%s", path);
    }
    return rc;
}

bool xr_spat_verify_xiaomi_compat(char *out_brand, size_t out_cap)
{
    if (out_brand && out_cap > 0u) out_brand[0] = '\0';

    /* 1. Explicit test/sidecar env override (allows strict negative Fail-Closed verification) */
    const char *env_brand = getenv("DIJUN_SPATIALIZER_BRAND");
    if (env_brand && env_brand[0] != '\0') {
        if (out_brand && out_cap > 0u) snprintf(out_brand, out_cap, "%s", env_brand);
        return (strcmp(env_brand, "Xiaomi") == 0);
    }

#ifdef __ANDROID__
    /* 2. Authentic Bionic /dev/__properties__ lookup matching DlbGenClass2::check() */
    char prop_val[PROP_VALUE_MAX] = {0};
    if (__system_property_get("ro.product.brand", prop_val) > 0) {
        if (out_brand && out_cap > 0u) snprintf(out_brand, out_cap, "%s", prop_val);
        if (strcmp(prop_val, "Xiaomi") == 0) return true;
    }
    memset(prop_val, 0, sizeof(prop_val));
    if (__system_property_get("ro.product.manufacturer", prop_val) > 0) {
        if (out_brand && out_cap > 0u && out_brand[0] == '\0') {
            snprintf(out_brand, out_cap, "%s", prop_val);
        }
        if (strcmp(prop_val, "Xiaomi") == 0) return true;
    }
    /* When running inside offline ARM64 QEMU without /dev/__properties__, verify env fallback */
    const char *q_brand = getenv("RO_PRODUCT_BRAND");
    if (q_brand && q_brand[0] != '\0') {
        if (out_brand && out_cap > 0u) snprintf(out_brand, out_cap, "%s", q_brand);
        return (strcmp(q_brand, "Xiaomi") == 0);
    }
    return false;
#else
    /* Host offline test environment: accept Xiaomi compat prop via RO_PRODUCT_BRAND or default Xiaomi */
    const char *q_brand = getenv("RO_PRODUCT_BRAND");
    const char *eff = (q_brand && q_brand[0] != '\0') ? q_brand : "Xiaomi";
    if (out_brand && out_cap > 0u) snprintf(out_brand, out_cap, "%s", eff);
    return (strcmp(eff, "Xiaomi") == 0);
#endif
}

void xr_spat_ypr_rad_to_q7(float yaw_rad, float pitch_rad, float roll_rad, int32_t out_q7[3])
{
    if (!out_q7) return;
    if (!isfinite(yaw_rad) || !isfinite(pitch_rad) || !isfinite(roll_rad)) {
        out_q7[0] = 0;
        out_q7[1] = 0;
        out_q7[2] = 0;
        return;
    }
    const float rad2deg = (float)(180.0 / M_PI);
    float yaw_deg   = yaw_rad * rad2deg;
    float pitch_deg = pitch_rad * rad2deg;
    float roll_deg  = roll_rad * rad2deg;

    /* Clamp to physical head rotation bounds [-180, +180] / [-90, +90] */
    if (yaw_deg > 180.0f) yaw_deg = 180.0f;
    if (yaw_deg < -180.0f) yaw_deg = -180.0f;
    if (pitch_deg > 90.0f) pitch_deg = 90.0f;
    if (pitch_deg < -90.0f) pitch_deg = -90.0f;
    if (roll_deg > 180.0f) roll_deg = 180.0f;
    if (roll_deg < -180.0f) roll_deg = -180.0f;

    /* Exact sign & Q7 scale verified against OS4 libswspatializeraidl.so @ 0x259ca0..0x259cc4:
     *   q7_yaw   = (int32_t)(-yaw_deg   * 128.0f)
     *   q7_pitch = (int32_t)(+pitch_deg * 128.0f)
     *   q7_roll  = (int32_t)(-roll_deg  * 128.0f) */
    out_q7[0] = (int32_t)lroundf(-yaw_deg * XR_SPAT_HT_Q7_SCALE);
    out_q7[1] = (int32_t)lroundf(pitch_deg * XR_SPAT_HT_Q7_SCALE);
    out_q7[2] = (int32_t)lroundf(-roll_deg * XR_SPAT_HT_Q7_SCALE);
}

static void spat_reset_fifos_locked(struct xr_spat_ctx *ctx)
{
    ctx->fifo_in_frames = 0u;
    ctx->fifo_out_frames = 0u;
    ctx->fifo_out_pos = 0u;
    ctx->fifo_primed = false;
    memset(ctx->fifo_in, 0, sizeof(ctx->fifo_in));
    memset(ctx->fifo_out, 0, sizeof(ctx->fifo_out));
}

static void spat_destroy_instance_locked(struct xr_spat_ctx *ctx)
{
    if (ctx->dap_state && ctx->syms.shutdown) {
        ctx->syms.shutdown(ctx->dap_state);
    }
    ctx->dap_state = NULL;
    free(ctx->dap_raw_mem);
    ctx->dap_raw_mem = NULL;
    ctx->dap_state_bytes = 0u;
    free(ctx->dap_scratch_mem);
    ctx->dap_scratch_mem = NULL;
    ctx->dap_scratch_bytes = 0u;
    ctx->dap_active_sr = 0u;
    spat_reset_fifos_locked(ctx);
}

static bool spat_try_dlopen_path_locked(struct xr_spat_ctx *ctx, const char *path)
{
    if (!path || path[0] == '\0') return false;
    if (spat_path_is_forbidden_dax3(path)) return false;

    /* Verify regular file via O_NOFOLLOW before dlopen */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    bool ok_reg = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode));
    close(fd);
    if (!ok_reg) return false;

#ifdef __ANDROID__
    /* Android Bionic libswspatializeraidl.so pulls liblog.so whose constructor opens a
     * process-wide log socket; RTLD_NODELETE prevents repeated reload fd leaks. */
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
#else
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
#endif
    if (!h) return false;

    struct xr_spat_syms s;
    memset(&s, 0, sizeof(s));
    s.get_version                 = (fn_spat_get_version_t)dlsym(h, "dap_cpdp_get_version");
    s.query_memory                = (fn_spat_query_mem_t)dlsym(h, "dap_cpdp_query_memory");
    s.query_scratch               = (fn_spat_query_mem_t)dlsym(h, "dap_cpdp_query_scratch");
    s.init                        = (fn_spat_init_t)dlsym(h, "dap_cpdp_init");
    s.shutdown                    = (fn_spat_shutdown_t)dlsym(h, "dap_cpdp_shutdown");
    s.clear                       = (fn_spat_clear_t)dlsym(h, "dap_cpdp_clear");
    s.prepare                     = (fn_spat_prepare_t)dlsym(h, "dap_cpdp_prepare");
    s.process                     = (fn_spat_process_t)dlsym(h, "dap_cpdp_process");
    s.output_mode_set             = (fn_spat_output_mode_set_t)dlsym(h, "dap_cpdp_output_mode_set");
    s.hp_virt_mode_set            = (fn_spat_set_i32_t)dlsym(h, "dap_cpdp_headphone_virtualizer_mode_set");
    s.adv_hp_render_cfg_set       = (fn_spat_adv_hp_cfg_set_t)dlsym(h, "dap_cpdp_advanced_headphone_virtualizer_rendering_config_set");
    s.adv_hp_lr_angle_set         = (fn_spat_set_i32_t)dlsym(h, "dap_cpdp_advanced_headphone_virtualizer_lr_angle_set");
    s.hp_steerer_dist_set         = (fn_spat_set_i32_t)dlsym(h, "dap_cpdp_headphone_virtualizer_steerer_source_distance_set");
    s.surround_decoder_enable_set = (fn_spat_set_i32_t)dlsym(h, "dap_cpdp_surround_decoder_enable_set");
    s.de_enable_set               = (fn_spat_set_i32_t)dlsym(h, "dap_cpdp_de_enable_set");
    s.de_amount_set               = (fn_spat_set_i32_t)dlsym(h, "dap_cpdp_de_amount_set");
    s.vl_enable_set               = (fn_spat_set_i32_t)dlsym(h, "dap_cpdp_volume_leveler_enable_set");
    s.vl_amount_set               = (fn_spat_set_i32_t)dlsym(h, "dap_cpdp_volume_leveler_amount_set");
    s.volmax_boost_set            = (fn_spat_set_i32_t)dlsym(h, "dap_cpdp_volmax_boost_set");
    s.regulator_enable_set        = (fn_spat_set_i32_t)dlsym(h, "dap_cpdp_regulator_enable_set");

    if (!s.query_memory || !s.query_scratch || !s.init || !s.shutdown ||
        !s.prepare || !s.process || !s.output_mode_set) {
        dlclose(h);
        return false;
    }

    ctx->dl_handle = h;
    ctx->syms = s;
    snprintf(ctx->loaded_lib_path, sizeof(ctx->loaded_lib_path), "%s", path);
    if (s.get_version) {
        const char *ver = s.get_version();
        if (ver && ver[0] != '\0') {
            snprintf(ctx->dap_version, sizeof(ctx->dap_version), "%s", ver);
        }
    }
    return true;
}

static void spat_apply_tuning_locked(struct xr_spat_ctx *ctx)
{
    if (!ctx->dap_state) return;
    const struct xr_spat_xml_cfg *x = &ctx->xml_cfg;
    if (ctx->syms.output_mode_set) {
        ctx->syms.output_mode_set(ctx->dap_state, XR_SPAT_OUT_MODE_HEADPHONE, 0u, NULL);
    }
    if (ctx->syms.hp_virt_mode_set) {
        ctx->syms.hp_virt_mode_set(ctx->dap_state, x->hp_virt_mode);
    }
    if (ctx->syms.adv_hp_render_cfg_set) {
        ctx->syms.adv_hp_render_cfg_set(ctx->dap_state, x->adv_hp_render_cfg);
    }
    if (ctx->syms.adv_hp_lr_angle_set) {
        ctx->syms.adv_hp_lr_angle_set(ctx->dap_state, x->adv_hp_lr_angle);
    }
    if (ctx->syms.hp_steerer_dist_set) {
        ctx->syms.hp_steerer_dist_set(ctx->dap_state, x->hp_steerer_source_dist);
    }
    if (ctx->syms.surround_decoder_enable_set) {
        ctx->syms.surround_decoder_enable_set(ctx->dap_state, x->surround_decoder_enable);
    }
    if (ctx->syms.de_enable_set) {
        ctx->syms.de_enable_set(ctx->dap_state, x->de_enable);
    }
    if (ctx->syms.de_amount_set) {
        ctx->syms.de_amount_set(ctx->dap_state, x->de_amount);
    }
    if (ctx->syms.vl_enable_set) {
        ctx->syms.vl_enable_set(ctx->dap_state, x->vl_enable);
    }
    if (ctx->syms.vl_amount_set) {
        ctx->syms.vl_amount_set(ctx->dap_state, x->vl_amount);
    }
    if (ctx->syms.volmax_boost_set) {
        ctx->syms.volmax_boost_set(ctx->dap_state, x->volmax_boost);
    }
    if (ctx->syms.regulator_enable_set) {
        ctx->syms.regulator_enable_set(ctx->dap_state, 1);
    }
}

static bool spat_ensure_instance_locked(struct xr_spat_ctx *ctx, uint32_t sr)
{
    if (!ctx->dl_handle || !spat_rate_supported(sr)) return false;
    if (ctx->dap_state && ctx->dap_active_sr == sr) return true;

    spat_destroy_instance_locked(ctx);

    struct xr_spat_cpdp_init_info info;
    memset(&info, 0, sizeof(info));
    info.sample_rate = (int64_t)sr;
    info.mode        = 1u; /* Headphone binaural virtualization mode */
    info.field_10    = 19u;
    info.license_str = XR_SPAT_LICENSE_STR;
    info.mode_dup    = 1u;
    info.virt_flag   = 1u; /* Verified OS4 Dap2Process::open @ 0x27b3c8 + 0x22968: enable virtualizer/HT */
    info.field_34    = 12u;

    size_t mem_sz = ctx->syms.query_memory(&info);
    size_t scr_sz = ctx->syms.query_scratch(&info);
    if (mem_sz == 0u || mem_sz > (32u * 1024u * 1024u) ||
        scr_sz == 0u || scr_sz > (16u * 1024u * 1024u)) {
        return false;
    }

    void *raw_mem = NULL;
    void *scr_mem = NULL;
    if (posix_memalign(&raw_mem, 64u, mem_sz) != 0 || !raw_mem) {
        return false;
    }
    if (posix_memalign(&scr_mem, 64u, scr_sz) != 0 || !scr_mem) {
        free(raw_mem);
        return false;
    }
    memset(raw_mem, 0, mem_sz);
    memset(scr_mem, 0, scr_sz);

    void *st = ctx->syms.init(&info, raw_mem);
    if (!st) {
        free(scr_mem);
        free(raw_mem);
        return false;
    }

    ctx->dap_raw_mem       = raw_mem;
    ctx->dap_state         = st;
    ctx->dap_state_bytes   = mem_sz;
    ctx->dap_scratch_mem   = scr_mem;
    ctx->dap_scratch_bytes = scr_sz;
    ctx->dap_active_sr     = sr;
    ctx->dap_block_frames  = spat_block_frames_for_sr(sr);

    spat_apply_tuning_locked(ctx);
    return true;
}

static bool spat_run_blocks_locked(struct xr_spat_ctx *ctx,
                                   const int16_t *in_pcm,
                                   int16_t *out_stereo,
                                   size_t frames,
                                   uint32_t in_ch)
{
    uint32_t blk = ctx->dap_block_frames ? ctx->dap_block_frames : XR_SPAT_BLOCK_48K;
    if (frames == 0u || (frames % blk) != 0u) return false;
    unsigned int num_blocks = (unsigned int)(frames / blk);
    if (num_blocks == 0u || num_blocks > XR_SPAT_MAX_BLOCKS) return false;

    void *in_ptrs[XR_SPAT_MAX_CHANNELS];
    for (uint32_t c = 0u; c < in_ch; c++) {
        in_ptrs[c] = (void *)(in_pcm + c);
    }
    void *out_ptrs[2];
    out_ptrs[0] = (void *)(out_stereo + 0);
    out_ptrs[1] = (void *)(out_stereo + 1);

    struct xr_spat_dlb_buffer ibuf;
    memset(&ibuf, 0, sizeof(ibuf));
    ibuf.nchannel  = in_ch;
    ibuf.nstride   = (ptrdiff_t)in_ch;
    ibuf.data_type = XR_SPAT_DLB_TYPE_S16;
    ibuf.ppdata    = in_ptrs;

    struct xr_spat_dlb_buffer obuf;
    memset(&obuf, 0, sizeof(obuf));
    obuf.nchannel  = 2u;
    obuf.nstride   = 2;
    obuf.data_type = XR_SPAT_DLB_TYPE_S16;
    obuf.ppdata    = out_ptrs;

    int in_fmt = XR_SPAT_IN_FMT_STEREO;
    if (in_ch == 6u) {
        in_fmt = XR_SPAT_IN_FMT_5P1;
    } else if (ctx->head_tracking_on) {
        in_fmt = XR_SPAT_IN_FMT_STEREO_HT;
    }

    const int32_t *ht_ptr = ctx->head_tracking_on ? ctx->ht_q7_ypr : NULL;
    int out_ch = ctx->syms.prepare(ctx->dap_state, num_blocks, &ibuf, in_fmt,
                                   NULL, NULL, NULL, ht_ptr, NULL, 0, 0);
    if (out_ch != 2) {
        /* Fallback for builds where 0x8022 is rejected on 2ch: retry standard 0x22 stereo format */
        if (in_fmt == XR_SPAT_IN_FMT_STEREO_HT) {
            out_ch = ctx->syms.prepare(ctx->dap_state, num_blocks, &ibuf, XR_SPAT_IN_FMT_STEREO,
                                       NULL, NULL, NULL, ht_ptr, NULL, 0, 0);
        }
        if (out_ch != 2) {
            ctx->cpdp_errors++;
            return false;
        }
    }

    (void)ctx->syms.process(ctx->dap_state, &obuf, ctx->dap_scratch_mem);
    return true;
}

static void spat_downmix_passthrough(const int16_t *in_pcm, int16_t *out_stereo,
                                     size_t frames, uint32_t in_ch)
{
    if (in_ch == 2u) {
        if (out_stereo != in_pcm) {
            memcpy(out_stereo, in_pcm, frames * 2u * sizeof(int16_t));
        }
        return;
    }
    /* Standard ITU-R BS.775 5.1 -> 2.0 safe downmix (L, R, C, LFE, Ls, Rs) */
    for (size_t i = 0u; i < frames; i++) {
        const int16_t *f = in_pcm + i * 6u;
        int32_t l = (int32_t)f[0] + ((int32_t)f[2] * 707) / 1000 + ((int32_t)f[4] * 707) / 1000;
        int32_t r = (int32_t)f[1] + ((int32_t)f[2] * 707) / 1000 + ((int32_t)f[5] * 707) / 1000;
        if (l > 32767) l = 32767;
        if (l < -32768) l = -32768;
        if (r > 32767) r = 32767;
        if (r < -32768) r = -32768;
        out_stereo[i * 2u + 0u] = (int16_t)l;
        out_stereo[i * 2u + 1u] = (int16_t)r;
    }
}

int xr_spat_init(struct xr_spat_ctx *ctx, const char *lib_path_override, const char *xml_path_override)
{
    if (!ctx) return -EINVAL;
    memset(ctx, 0, sizeof(*ctx));
    pthread_mutex_init(&ctx->lock, NULL);
    spat_xml_seed_defaults(&ctx->xml_cfg);
    ctx->sample_rate_hz = 48000u;
    ctx->input_channels = 2u;
    ctx->bt_codec_type  = DIJUN_BT_CODEC_LDAC;
    ctx->engine_state   = XR_SPAT_STATE_BYPASS;

    char brand[64] = {0};
    ctx->brand_verified = xr_spat_verify_xiaomi_compat(brand, sizeof(brand));
    if (!ctx->brand_verified) {
        ctx->initialized = true;
        ctx->engine_state = XR_SPAT_STATE_PASSTHROUGH_FALLBACK;
        return -EACCES;
    }

    /* Load dax-default-spatializer.xml if available */
    if (xml_path_override && xml_path_override[0] != '\0') {
        (void)spat_load_xml_file_locked(ctx, xml_path_override);
    } else {
        const char *env_xml = getenv("DIJUN_SPATIALIZER_XML_PATH");
        if (env_xml && env_xml[0] != '\0') {
            (void)spat_load_xml_file_locked(ctx, env_xml);
        } else if (spat_load_xml_file_locked(ctx, XR_SPAT_XML_PRIMARY) != 0) {
            (void)spat_load_xml_file_locked(ctx, XR_SPAT_XML_FALLBACK);
        }
    }

    /* Load ONLY libswspatializeraidl.so (strictly rejecting libswdapaidl.so) */
    bool loaded = false;
    if (lib_path_override && lib_path_override[0] != '\0') {
        loaded = spat_try_dlopen_path_locked(ctx, lib_path_override);
    } else {
        const char *env_lib = getenv("DIJUN_SPATIALIZER_LIB_PATH");
        if (env_lib && env_lib[0] != '\0') {
            loaded = spat_try_dlopen_path_locked(ctx, env_lib);
        } else {
            loaded = spat_try_dlopen_path_locked(ctx, XR_SPAT_LIB_PRIMARY) ||
                     spat_try_dlopen_path_locked(ctx, XR_SPAT_LIB_FALLBACK);
        }
    }

    if (loaded) {
        if (spat_ensure_instance_locked(ctx, ctx->sample_rate_hz)) {
            ctx->engine_state = XR_SPAT_STATE_LIBSWSPATIALIZERAIDL;
        } else {
            ctx->engine_state = XR_SPAT_STATE_PASSTHROUGH_FALLBACK;
        }
    } else {
        ctx->engine_state = XR_SPAT_STATE_PASSTHROUGH_FALLBACK;
    }

    ctx->initialized = true;
    return loaded ? 0 : -ENOENT;
}

void xr_spat_deinit(struct xr_spat_ctx *ctx)
{
    if (!ctx || !ctx->initialized) return;
    pthread_mutex_lock(&ctx->lock);
    spat_destroy_instance_locked(ctx);
    if (ctx->dl_handle) {
        dlclose(ctx->dl_handle);
        ctx->dl_handle = NULL;
    }
    ctx->active = false;
    ctx->head_tracking_on = false;
    ctx->initialized = false;
    pthread_mutex_unlock(&ctx->lock);
    pthread_mutex_destroy(&ctx->lock);
}

int xr_spat_configure(struct xr_spat_ctx *ctx,
                      uint32_t sample_rate_hz,
                      uint32_t input_channels,
                      uint32_t bt_codec_type,
                      bool enable_spatial,
                      bool enable_head_track)
{
    if (!ctx || !ctx->initialized) return -EINVAL;
    if (!spat_rate_supported(sample_rate_hz) || !spat_channels_supported(input_channels)) {
        return -EINVAL;
    }

    pthread_mutex_lock(&ctx->lock);
    if (ctx->sample_rate_hz != sample_rate_hz || ctx->input_channels != input_channels) {
        spat_reset_fifos_locked(ctx);
        if (ctx->dap_state && ctx->syms.clear) {
            ctx->syms.clear(ctx->dap_state);
        }
    }
    ctx->sample_rate_hz   = sample_rate_hz;
    ctx->input_channels   = input_channels;
    ctx->bt_codec_type    = bt_codec_type;
    ctx->active           = enable_spatial && ctx->brand_verified;
    ctx->head_tracking_on = ctx->active && enable_head_track;
    if (!ctx->head_tracking_on) {
        ctx->yaw_rad = 0.0f;
        ctx->pitch_rad = 0.0f;
        ctx->roll_rad = 0.0f;
        ctx->ht_q7_ypr[0] = 0;
        ctx->ht_q7_ypr[1] = 0;
        ctx->ht_q7_ypr[2] = 0;
    }

    if (ctx->active && ctx->dl_handle) {
        if (spat_ensure_instance_locked(ctx, sample_rate_hz)) {
            ctx->engine_state = XR_SPAT_STATE_LIBSWSPATIALIZERAIDL;
        } else {
            ctx->engine_state = XR_SPAT_STATE_PASSTHROUGH_FALLBACK;
        }
    } else if (!ctx->active) {
        ctx->engine_state = XR_SPAT_STATE_BYPASS;
    }
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int xr_spat_set_head_pose(struct xr_spat_ctx *ctx,
                          float yaw_rad,
                          float pitch_rad,
                          float roll_rad,
                          bool valid)
{
    if (!ctx || !ctx->initialized) return -EINVAL;
    if (valid && (!isfinite(yaw_rad) || !isfinite(pitch_rad) || !isfinite(roll_rad))) {
        return -EINVAL;
    }

    pthread_mutex_lock(&ctx->lock);
    if (!valid) {
        ctx->yaw_rad = 0.0f;
        ctx->pitch_rad = 0.0f;
        ctx->roll_rad = 0.0f;
        ctx->ht_q7_ypr[0] = 0;
        ctx->ht_q7_ypr[1] = 0;
        ctx->ht_q7_ypr[2] = 0;
    } else {
        ctx->yaw_rad   = yaw_rad;
        ctx->pitch_rad = pitch_rad;
        ctx->roll_rad  = roll_rad;
        xr_spat_ypr_rad_to_q7(yaw_rad, pitch_rad, roll_rad, ctx->ht_q7_ypr);
    }
    ctx->pose_updates++;
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int xr_spat_recenter(struct xr_spat_ctx *ctx)
{
    return xr_spat_set_head_pose(ctx, 0.0f, 0.0f, 0.0f, false);
}

int xr_spat_process_s16(struct xr_spat_ctx *ctx,
                        const int16_t *in_samples,
                        int16_t *out_stereo_samples,
                        size_t frames,
                        uint32_t sample_rate_hz,
                        uint32_t input_channels)
{
    if (!ctx || !ctx->initialized || !in_samples || !out_stereo_samples || frames == 0u) {
        return -EINVAL;
    }
    if (!spat_channels_supported(input_channels)) return -EINVAL;

    pthread_mutex_lock(&ctx->lock);
    if (!ctx->active || !ctx->brand_verified ||
        ctx->engine_state != XR_SPAT_STATE_LIBSWSPATIALIZERAIDL ||
        !spat_rate_supported(sample_rate_hz)) {
        spat_downmix_passthrough(in_samples, out_stereo_samples, frames, input_channels);
        ctx->frames_bypassed += frames;
        pthread_mutex_unlock(&ctx->lock);
        return 0;
    }

    if (ctx->dap_active_sr != sample_rate_hz || !ctx->dap_state) {
        if (!spat_ensure_instance_locked(ctx, sample_rate_hz)) {
            ctx->engine_state = XR_SPAT_STATE_PASSTHROUGH_FALLBACK;
            spat_downmix_passthrough(in_samples, out_stereo_samples, frames, input_channels);
            ctx->frames_bypassed += frames;
            pthread_mutex_unlock(&ctx->lock);
            return 0;
        }
    }

    uint32_t blk = ctx->dap_block_frames ? ctx->dap_block_frames : XR_SPAT_BLOCK_48K;
    if (blk > XR_SPAT_BLOCK_96K || frames > (SIZE_MAX / (2u * sizeof(int16_t)))) {
        spat_downmix_passthrough(in_samples, out_stereo_samples, frames, input_channels);
        ctx->frames_bypassed += frames;
        pthread_mutex_unlock(&ctx->lock);
        return 0;
    }

    int16_t *heap_out = NULL;
    int16_t *tx_out = ctx->stage_out;
    if (frames > XR_SPAT_MAX_CHUNK_FRAMES) {
        heap_out = (int16_t *)malloc(frames * 2u * sizeof(int16_t));
        if (!heap_out) {
            spat_downmix_passthrough(in_samples, out_stereo_samples, frames, input_channels);
            ctx->frames_bypassed += frames;
            pthread_mutex_unlock(&ctx->lock);
            return 0;
        }
        tx_out = heap_out;
    }

    /* Fast path: exact multiple of block size and FIFO not primed.
     * Transactional: commit out_stereo_samples only if every block succeeds. */
    if (!ctx->fifo_primed && ctx->fifo_in_frames == 0u && ctx->fifo_out_frames == 0u &&
        (frames % blk) == 0u) {
        size_t pos = 0u;
        while (pos < frames) {
            size_t chunk = frames - pos;
            size_t max_chunk = (size_t)blk * XR_SPAT_MAX_BLOCKS;
            if (max_chunk > XR_SPAT_MAX_CHUNK_FRAMES) max_chunk = XR_SPAT_MAX_CHUNK_FRAMES;
            if (chunk > max_chunk) chunk = max_chunk;
            chunk -= (chunk % blk);
            if (!spat_run_blocks_locked(ctx,
                                        in_samples + pos * input_channels,
                                        tx_out + pos * 2u,
                                        chunk, input_channels)) {
                free(heap_out);
                spat_reset_fifos_locked(ctx);
                ctx->engine_state = XR_SPAT_STATE_PASSTHROUGH_FALLBACK;
                spat_downmix_passthrough(in_samples, out_stereo_samples, frames, input_channels);
                ctx->frames_bypassed += frames;
                pthread_mutex_unlock(&ctx->lock);
                return 0;
            }
            pos += chunk;
        }
        memcpy(out_stereo_samples, tx_out, frames * 2u * sizeof(int16_t));
        free(heap_out);
        ctx->frames_rendered += frames;
        pthread_mutex_unlock(&ctx->lock);
        return 0;
    }

    /* Fixed-latency (blk-frame) sample-conserving carry FIFO for arbitrary periods (480 / 960). */
    int16_t sh_in[XR_SPAT_BLOCK_96K * XR_SPAT_MAX_CHANNELS];
    int16_t sh_out[XR_SPAT_BLOCK_96K * 2u];
    uint32_t sh_in_frames = 0u;
    uint32_t sh_out_frames = 0u;
    uint32_t sh_out_pos = 0u;

    if (!ctx->fifo_primed) {
        memset(sh_in, 0, (size_t)blk * input_channels * sizeof(int16_t));
        memset(sh_out, 0, (size_t)blk * 2u * sizeof(int16_t));
        sh_in_frames = 0u;
        sh_out_pos = 0u;
        sh_out_frames = blk;
    } else {
        memcpy(sh_in, ctx->fifo_in, (size_t)blk * input_channels * sizeof(int16_t));
        memcpy(sh_out, ctx->fifo_out, (size_t)blk * 2u * sizeof(int16_t));
        sh_in_frames = ctx->fifo_in_frames;
        sh_out_frames = ctx->fifo_out_frames;
        sh_out_pos = ctx->fifo_out_pos;
        uint32_t avail_check = (sh_out_frames >= sh_out_pos) ? (sh_out_frames - sh_out_pos) : 0u;
        if (sh_in_frames >= blk || sh_out_frames > blk || (sh_in_frames + avail_check) != blk) {
            memset(sh_in, 0, (size_t)blk * input_channels * sizeof(int16_t));
            memset(sh_out, 0, (size_t)blk * 2u * sizeof(int16_t));
            sh_in_frames = 0u;
            sh_out_pos = 0u;
            sh_out_frames = blk;
        }
    }

    size_t pos = 0u;
    while (pos < frames) {
        uint32_t space_in = blk - sh_in_frames;
        uint32_t avail_out = sh_out_frames - sh_out_pos;
        size_t take = frames - pos;
        if (take > (size_t)space_in) take = (size_t)space_in;
        if (take > (size_t)avail_out) take = (size_t)avail_out;
        if (take == 0u) {
            free(heap_out);
            spat_reset_fifos_locked(ctx);
            ctx->engine_state = XR_SPAT_STATE_PASSTHROUGH_FALLBACK;
            spat_downmix_passthrough(in_samples, out_stereo_samples, frames, input_channels);
            ctx->frames_bypassed += frames;
            pthread_mutex_unlock(&ctx->lock);
            return 0;
        }

        memcpy(tx_out + pos * 2u,
               sh_out + sh_out_pos * 2u,
               take * 2u * sizeof(int16_t));
        sh_out_pos += (uint32_t)take;
        if (sh_out_pos >= sh_out_frames) {
            sh_out_pos = 0u;
            sh_out_frames = 0u;
        }

        memcpy(sh_in + sh_in_frames * input_channels,
               in_samples + pos * input_channels,
               take * input_channels * sizeof(int16_t));
        sh_in_frames += (uint32_t)take;

        if (sh_in_frames == blk) {
            int16_t block_out[XR_SPAT_BLOCK_96K * 2u];
            if (!spat_run_blocks_locked(ctx, sh_in, block_out, blk, input_channels)) {
                free(heap_out);
                spat_reset_fifos_locked(ctx);
                ctx->engine_state = XR_SPAT_STATE_PASSTHROUGH_FALLBACK;
                spat_downmix_passthrough(in_samples, out_stereo_samples, frames, input_channels);
                ctx->frames_bypassed += frames;
                pthread_mutex_unlock(&ctx->lock);
                return 0;
            }
            sh_in_frames = 0u;
            memcpy(sh_out, block_out, (size_t)blk * 2u * sizeof(int16_t));
            sh_out_pos = 0u;
            sh_out_frames = blk;
        }
        pos += take;
    }

    memcpy(out_stereo_samples, tx_out, frames * 2u * sizeof(int16_t));
    memcpy(ctx->fifo_in, sh_in, (size_t)blk * input_channels * sizeof(int16_t));
    memcpy(ctx->fifo_out, sh_out, (size_t)blk * 2u * sizeof(int16_t));
    ctx->fifo_in_frames = sh_in_frames;
    ctx->fifo_out_frames = sh_out_frames;
    ctx->fifo_out_pos = sh_out_pos;
    ctx->fifo_primed = true;
    free(heap_out);
    ctx->frames_rendered += frames;
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

void xr_spat_get_state(struct xr_spat_ctx *ctx, struct dijun_spat_state_resp *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!ctx || !ctx->initialized) return;
    pthread_mutex_lock(&ctx->lock);
    out->engine_state     = ctx->engine_state;
    out->active           = ctx->active ? 1u : 0u;
    out->head_tracking_on = ctx->head_tracking_on ? 1u : 0u;
    out->sample_rate_hz   = ctx->sample_rate_hz;
    out->input_channels   = ctx->input_channels;
    out->bt_codec_type    = ctx->bt_codec_type;
    out->brand_verified   = ctx->brand_verified ? 1u : 0u;
    out->xml_loaded       = ctx->xml_cfg.loaded ? 1u : 0u;
    out->ht_q7_ypr[0]     = ctx->ht_q7_ypr[0];
    out->ht_q7_ypr[1]     = ctx->ht_q7_ypr[1];
    out->ht_q7_ypr[2]     = ctx->ht_q7_ypr[2];
    out->frames_rendered  = ctx->frames_rendered;
    out->frames_bypassed  = ctx->frames_bypassed;
    out->pose_updates     = ctx->pose_updates;
    out->cpdp_errors      = ctx->cpdp_errors;
    out->worker_pid       = (uint32_t)getpid();
    snprintf(out->dap_version, sizeof(out->dap_version), "%s", ctx->dap_version);
    pthread_mutex_unlock(&ctx->lock);
}
