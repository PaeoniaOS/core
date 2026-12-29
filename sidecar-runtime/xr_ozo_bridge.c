/* SPDX-License-Identifier: Apache-2.0
 * xr_ozo_bridge.c - Direct Nokia OZO core library bridge (Track B inside audio.v1).
 *
 * Uses RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE to load libozoaudio.so only (zero AIDL shells,
 * zero strong symbol conflicts vs libswdapaidl.so), never calls dlclose(), passes unmodified
 * device-local ozosdk.license via Itanium-ABI DataReader adapter, and maps exact FourCC
 * control keys to AudioControl vtable slots 1..5. Seamlessly falls back to Track A on any
 * missing asset or initialization failure.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "xr_ozo_bridge.h"

#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t ozo_mono_us(void)
{
    struct timespec ts = { 0, 0 };
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)(ts.tv_nsec / 1000l);
}

static uint32_t ozo_rms_q16_s16(const int16_t *pcm, size_t samples)
{
    if (!pcm || samples == 0u) return 0u;
    double acc = 0.0;
    for (size_t i = 0u; i < samples; i++) {
        double v = (double)pcm[i] / 32768.0;
        acc += v * v;
    }
    double rms = dijun_cd_sqrt_d(acc / (double)samples);
    if (!(rms >= 0.0)) return 0u;
    if (rms > 1.0) rms = 1.0;
    return (uint32_t)(rms * 65536.0 + 0.5);
}

bool xr_ozo_is_forbidden_lib_path(const char *path)
{
    if (!path || path[0] == '\0') return true;
    static const char *const k_deny[] = {
        "libozoaidl",
        "libav_ozoencoder",
        "libmisoundfx_aidl_ext",
        "libmisoundsa",
        "libspatializeraidl",
        "libswspatializeraidl",
    };
    for (size_t i = 0u; i < sizeof(k_deny) / sizeof(k_deny[0]); i++) {
        if (strstr(path, k_deny[i]) != NULL) return true;
    }
    return false;
}

/* Exact Itanium C++ ABI DataReader / OzoLicenseReaderAsFile layout verified from:
 *   - libozocapability.so .data.rel.ro 0x8030..0x8070 (vptr = 0x8040, 7 virtual slots)
 *   - libozocapability.so OzoCapabilityManager::init @ 0x40e8..0x4198 (fields +0x00..+0x20)
 *   - libozocapability.so OzoLicenseReaderAsFile::read @ 0x4340, getSize @ 0x42ec,
 *     D1 dtor @ 0x42f4, D0 deleting dtor @ 0x4390, .rodata+0xc80 (chunk_cap=0x80000)
 *   - libozoaudio.so setLicense @ 0x23bfb4..0x23c004 (calls vptr[4]=+0x20, returns bool)
 *     and @ 0x23c538..0x23c560 (calls vptr[0]=+0x00 with size_t *io_len=0x7d000) */
#define XR_OZO_READER_CHUNK_CAP 0x80000u /* 524288 B, libozocapability.so .rodata+0xc80 */

struct ozo_data_reader_adapter {
    const void *const *vptr;        /* +0x00: &k_ozo_reader_vtbl[2] */
    FILE              *fp;          /* +0x08 */
    size_t             total_bytes; /* +0x10: returned by vptr[4] getSize() */
    size_t             chunk_cap;   /* +0x18: max read chunk (0x80000) */
    uint8_t           *buf;         /* +0x20: heap chunk buffer (freed after setLicense) */
};

static uint8_t *ozo_reader_read(struct ozo_data_reader_adapter *self, size_t *io_bytes)
{
    if (!self || !self->fp || !self->buf || !io_bytes) {
        if (io_bytes) *io_bytes = 0u;
        return NULL;
    }
    size_t want = (*io_bytes > 0u && *io_bytes <= self->chunk_cap) ? *io_bytes : self->chunk_cap;
    size_t n = fread(self->buf, 1u, want, self->fp);
    *io_bytes = n;
    return (n > 0u) ? self->buf : NULL;
}

static int64_t ozo_reader_ret_zero(struct ozo_data_reader_adapter *self)
{
    (void)self;
    return 0;
}

static int64_t ozo_reader_ret_eio(struct ozo_data_reader_adapter *self)
{
    (void)self;
    return -5; /* matches libozocapability.so @ 0x4388: mov w0, #-5 */
}

static size_t ozo_reader_size(struct ozo_data_reader_adapter *self)
{
    return self ? self->total_bytes : 0u;
}

static void ozo_reader_dtor_d1(struct ozo_data_reader_adapter *self)
{
    (void)self; /* stack-allocated; explicit cleanup runs right after setLicense() */
}

static void ozo_reader_dtor_d0(struct ozo_data_reader_adapter *self)
{
    (void)self; /* never delete stack-owned adapter */
}

static const void *const k_ozo_reader_vtbl[9] = {
    NULL,                               /* vtbl+0x00: offset-to-top */
    NULL,                               /* vtbl+0x08: typeinfo */
    (const void *)ozo_reader_read,      /* vptr[0] (+0x00, 0x4340): uint8_t* read(size_t*) */
    (const void *)ozo_reader_ret_zero,  /* vptr[1] (+0x08, 0x4380) */
    (const void *)ozo_reader_ret_eio,   /* vptr[2] (+0x10, 0x4388) */
    (const void *)ozo_reader_ret_eio,   /* vptr[3] (+0x18, 0x4388) */
    (const void *)ozo_reader_size,      /* vptr[4] (+0x20, 0x42ec): size_t getSize() */
    (const void *)ozo_reader_dtor_d1,   /* vptr[5] (+0x28, 0x42f4): ~OzoLicenseReaderAsFile D1 */
    (const void *)ozo_reader_dtor_d0,   /* vptr[6] (+0x30, 0x4390): ~OzoLicenseReaderAsFile D0 */
};

/* OzoAudioEncoder vtable slot helpers (verified libozoaudio.so 0x3c1548 / libav_ozoencoder.so 0x997c, 0x9a18) */
typedef int   (*ozo_enc_init_fn)(void *self, const struct xr_ozo_init_cfg *cfg, void *ext);
typedef int   (*ozo_enc_encode_fn)(void *self, uint8_t *in_pcm, struct xr_ozo_data_container *out);
typedef void *(*ozo_enc_get_ctrl_fn)(void *self);
typedef void  (*ozo_enc_dtor_fn)(void *self);

/* AudioControl vtable slot helpers (spec 3.1.3) */
typedef int  (*ozo_ctrl_set_vv_fn)(void *self, uint32_t ctrl_id, uint32_t val_id);
typedef int  (*ozo_ctrl_set_sd_fn)(void *self, uint32_t ctrl_id, uint32_t sel_id, double val);
typedef int  (*ozo_ctrl_set_si_fn)(void *self, uint32_t ctrl_id, uint32_t sel_id, int32_t val);
typedef int  (*ozo_ctrl_set_dual_d_fn)(void *self, uint32_t ctrl_id, int32_t sector, uint32_t sel_id, double val);
typedef int  (*ozo_ctrl_set_dual_i_fn)(void *self, uint32_t ctrl_id, int32_t sector, uint32_t sel_id, int32_t val);
/* OzoAudioCapabilityManager vtable[+0x10] = slot[2]: verified libozocapability.so 0x40a4..0x40b8 */
typedef bool (*ozo_cap_query_i_fn)(void *self, size_t key, int *out_val);

static void *ozo_vtable_slot(void *obj, size_t slot)
{
    if (!obj) return NULL;
    void *const *vptr = *(void *const *const *)obj;
    if (!vptr) return NULL;
    return vptr[slot];
}

static void ozo_destroy_encoder_locked(struct xr_ozo_ctx *ctx)
{
    if (!ctx || !ctx->enc_obj) return;
    if (ctx->fn_enc_destroy) {
        ctx->fn_enc_destroy(ctx->enc_obj);
    } else {
        ozo_enc_dtor_fn dtor = (ozo_enc_dtor_fn)ozo_vtable_slot(ctx->enc_obj, 7u);
        if (dtor) dtor(ctx->enc_obj);
    }
    ctx->enc_obj = NULL;
    ctx->ctrl_obj = NULL;
    ctx->enc_ready = false;
}

static int ozo_load_library_and_license_locked(struct xr_ozo_ctx *ctx)
{
    if (!ctx->lib_loaded) {
        if (xr_ozo_is_forbidden_lib_path(ctx->lib_path)) {
            ctx->last_err = -EPERM;
            return -EPERM;
        }
        /* RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE: never dlclose() */
        void *h = dlopen(ctx->lib_path, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
        if (!h) {
            ctx->last_err = -ENOENT;
            return -ENOENT;
        }
        ctx->dl_handle = h;
        /* Verified exact symbol length 25 from syms_libozoaudio.so.txt:5 */
        ctx->fn_cap_create = (void *(*)(void))dlsym(h, "_ZN13ozoaudiocodec25OzoAudioCapabilityManager6createEv");
        ctx->fn_set_license = (bool (*)(void *))dlsym(h, "_ZN13ozoaudiocodec10setLicenseERNS_10DataReaderE");
        ctx->fn_enc_create = (void *(*)(const char *))dlsym(h, "_ZN15ozoaudioencoder15OzoAudioEncoder6createEPKc");
        ctx->fn_enc_destroy = (void (*)(void *))dlsym(h, "_ZN15ozoaudioencoder15OzoAudioEncoder7destroyEv");
        if (!ctx->fn_enc_create) {
            ctx->last_err = -ELIBBAD;
            return -ELIBBAD;
        }
        ctx->lib_loaded = true;
    }

    if (!ctx->license_loaded) {
        /* Check if capability manager already reports license loaded (key 4, 3-arg slot[2] +0x10) */
        if (ctx->fn_cap_create) {
            void *cap = ctx->fn_cap_create();
            if (cap) {
                ozo_cap_query_i_fn qfn = (ozo_cap_query_i_fn)ozo_vtable_slot(cap, 2u);
                int lic_flag = 0;
                if (qfn && qfn(cap, 4u, &lic_flag) && lic_flag != 0) {
                    ctx->license_loaded = true;
                    return 0;
                }
            }
        }
        if (!ctx->fn_set_license) {
            ctx->last_err = -ENOENT;
            return -ENOENT;
        }
        FILE *fp = fopen(ctx->lic_path, "rb");
        if (!fp) {
            ctx->last_err = -ENOENT;
            return -ENOENT;
        }
        if (fseek(fp, 0, SEEK_END) != 0) {
            fclose(fp);
            ctx->last_err = -EIO;
            return -EIO;
        }
        long fsz = ftell(fp);
        if (fsz <= 0 || fseek(fp, 0, SEEK_SET) != 0) {
            fclose(fp);
            ctx->last_err = -EINVAL;
            return -EINVAL;
        }
        uint8_t *chunk_buf = (uint8_t *)malloc(XR_OZO_READER_CHUNK_CAP);
        if (!chunk_buf) {
            fclose(fp);
            ctx->last_err = -ENOMEM;
            return -ENOMEM;
        }
        struct ozo_data_reader_adapter reader;
        memset(&reader, 0, sizeof(reader));
        reader.vptr = &k_ozo_reader_vtbl[2];
        reader.fp = fp;
        reader.total_bytes = (size_t)fsz;
        reader.chunk_cap = XR_OZO_READER_CHUNK_CAP;
        reader.buf = chunk_buf;
        /* libozoaudio.so 0x23c004 returns bool (1=accepted, 0=rejected) */
        bool accepted = ctx->fn_set_license(&reader);
        free(chunk_buf);
        fclose(fp);
        if (!accepted) {
            ctx->last_err = -EACCES;
            return -EACCES;
        }
        ctx->license_loaded = true;
    }
    return 0;
}

static int ozo_apply_ctrl_locked(struct xr_ozo_ctx *ctx, const struct dijun_ozo_cfg_v1 *cfg)
{
    if (!ctx->enc_ready || !ctx->ctrl_obj || !cfg) return -ENODEV;
    void *c = ctx->ctrl_obj;
    ozo_ctrl_set_vv_fn     fn_vv     = (ozo_ctrl_set_vv_fn)ozo_vtable_slot(c, 1u);
    ozo_ctrl_set_sd_fn     fn_sd     = (ozo_ctrl_set_sd_fn)ozo_vtable_slot(c, 2u);
    ozo_ctrl_set_si_fn     fn_si     = (ozo_ctrl_set_si_fn)ozo_vtable_slot(c, 3u);
    ozo_ctrl_set_dual_d_fn fn_dual_d = (ozo_ctrl_set_dual_d_fn)ozo_vtable_slot(c, 4u);
    ozo_ctrl_set_dual_i_fn fn_dual_i = (ozo_ctrl_set_dual_i_fn)ozo_vtable_slot(c, 5u);

    bool bypass = ((cfg->flags & DIJUN_OZO_FLAG_ENABLE) == 0u) ||
                  ((cfg->flags & DIJUN_OZO_FLAG_BYPASS) != 0u);
    int32_t sector = (int32_t)cfg->sector_id;

    if (fn_vv) {
        (void)fn_vv(c, XR_OZO_CC_MODC, bypass ? XR_OZO_CC_MOD1 : XR_OZO_CC_MOD0);
        uint32_t ns_val = XR_OZO_CC_ANS0;
        if (cfg->flags & DIJUN_OZO_FLAG_NS_SMART) ns_val = XR_OZO_CC_ANS2;
        else if (cfg->flags & DIJUN_OZO_FLAG_NS) ns_val = XR_OZO_CC_ANS1;
        (void)fn_vv(c, XR_OZO_CC_ANSC, ns_val);
        (void)fn_vv(c, XR_OZO_CC_AGCC,
                    (cfg->flags & DIJUN_OZO_FLAG_AGC_USER) ? XR_OZO_CC_AGCU : XR_OZO_CC_AGCA);
    }
    if (fn_si) {
        (void)fn_si(c, XR_OZO_CC_WNRC, XR_OZO_CC_WNRT,
                    (int32_t)((cfg->flags & DIJUN_OZO_FLAG_WNR) ? XR_OZO_CC_WNR1 : XR_OZO_CC_WNR0));
    }
    if (fn_sd) {
        double agc_g = (double)cfg->agc_usergain;
        if (agc_g < -1.0) agc_g = -1.0;
        if (agc_g > 1.0) agc_g = 1.0;
        (void)fn_sd(c, XR_OZO_CC_CHOC, XR_OZO_CC_CHCG, agc_g);
        (void)fn_sd(c, XR_OZO_CC_ANSC, XR_OZO_CC_ANSG, (double)cfg->ns_gain);
    }
    if (fn_dual_i) {
        (void)fn_dual_i(c, XR_OZO_CC_FOCC, sector, XR_OZO_CC_FOCM,
                        (int32_t)((cfg->flags & DIJUN_OZO_FLAG_FOCUS) ? XR_OZO_CC_FOM1 : XR_OZO_CC_FOM0));
    }
    if (fn_dual_d) {
        double zg = (double)cfg->zoom_gain;
        if (zg < 0.0) zg = 0.0;
        if (zg > 5.0) zg = 5.0;
        double az = (double)cfg->focus_azimuth;
        if (az < -180.0) az = -180.0;
        if (az > 180.0) az = 180.0;
        double el = (double)cfg->focus_elevation;
        if (el < -90.0) el = -90.0;
        if (el > 90.0) el = 90.0;
        (void)fn_dual_d(c, XR_OZO_CC_FOCC, sector, XR_OZO_CC_FOCG, zg);
        (void)fn_dual_d(c, XR_OZO_CC_FOCC, sector, XR_OZO_CC_FOCA, az);
        (void)fn_dual_d(c, XR_OZO_CC_FOCC, sector, XR_OZO_CC_FOCE, el);
        if (cfg->focus_width > 0.0f) {
            (void)fn_dual_d(c, XR_OZO_CC_FOCC, sector, XR_OZO_CC_FOCW, (double)cfg->focus_width);
        }
        if (cfg->focus_height > 0.0f) {
            (void)fn_dual_d(c, XR_OZO_CC_FOCC, sector, XR_OZO_CC_FOCH, (double)cfg->focus_height);
        }
    }
    return 0;
}

static int ozo_ensure_encoder_locked(struct xr_ozo_ctx *ctx, uint32_t sr, uint32_t ch)
{
    int lrc = ozo_load_library_and_license_locked(ctx);
    if (lrc != 0) return lrc;

    if (ctx->enc_ready && ctx->sample_rate == sr && ctx->channels == ch) {
        return 0;
    }
    ozo_destroy_encoder_locked(ctx);

    void *enc = ctx->fn_enc_create(XR_OZO_MODE_NOMETA);
    if (!enc) {
        ctx->last_err = -ENOMEM;
        return -ENOMEM;
    }
    ozo_enc_init_fn init_fn = (ozo_enc_init_fn)ozo_vtable_slot(enc, 1u);
    ozo_enc_get_ctrl_fn ctrl_fn = (ozo_enc_get_ctrl_fn)ozo_vtable_slot(enc, 3u);
    if (!init_fn) {
        ctx->enc_obj = enc;
        ozo_destroy_encoder_locked(ctx);
        ctx->last_err = -ELIBBAD;
        return -ELIBBAD;
    }

    struct xr_ozo_input_cfg in_cfg;
    struct xr_ozo_output_cfg out_cfg;
    memset(&in_cfg, 0, sizeof(in_cfg));
    memset(&out_cfg, 0, sizeof(out_cfg));
    in_cfg.in_ch = (uint16_t)ch;
    in_cfg.sample_fmt = 1u; /* S16 */
    in_cfg.sample_rate = sr;
    in_cfg.out_ch = (uint16_t)ch;
    in_cfg.device_id = "dijun";
    out_cfg.bitrate_kbps = 256u;

    struct xr_ozo_init_cfg init_cfg = { .in_cfg = &in_cfg, .out_cfg = &out_cfg };
    int irc = init_fn(enc, &init_cfg, NULL);
    if (irc != 0) {
        ctx->enc_obj = enc;
        ozo_destroy_encoder_locked(ctx);
        ctx->last_err = irc;
        return irc;
    }
    ctx->enc_obj = enc;
    ctx->ctrl_obj = ctrl_fn ? ctrl_fn(enc) : NULL;
    ctx->sample_rate = sr;
    ctx->channels = ch;
    ctx->enc_ready = true;
    ctx->last_err = 0;
    (void)ozo_apply_ctrl_locked(ctx, &ctx->cfg);
    return 0;
}

int xr_ozo_init(struct xr_ozo_ctx *ctx, const char *lib_override, const char *lic_override)
{
    if (!ctx) return -EINVAL;
    memset(ctx, 0, sizeof(*ctx));
    pthread_mutex_init(&ctx->lock, NULL);
    ctx->inited = true;
    ctx->sample_rate = 48000u;
    ctx->channels = 2u;
    ctx->cfg.version = 1u;
    ctx->cfg.track_mode = DIJUN_B11_TRACK_AUTO;

    const char *env_lib = getenv("DIJUN_OZO_LIB_PATH");
    const char *env_lic = getenv("DIJUN_OZO_LICENSE_PATH");
    const char *lp = (lib_override && lib_override[0]) ? lib_override :
                     ((env_lib && env_lib[0]) ? env_lib : XR_OZO_LIB_DEFAULT);
    const char *cp = (lic_override && lic_override[0]) ? lic_override :
                     ((env_lic && env_lic[0]) ? env_lic : XR_OZO_LICENSE_DEFAULT);
    snprintf(ctx->lib_path, sizeof(ctx->lib_path), "%s", lp);
    snprintf(ctx->lic_path, sizeof(ctx->lic_path), "%s", cp);

    dijun_capture_dsp_init(&ctx->track_a, 48000u);
    return 0;
}

void xr_ozo_deinit(struct xr_ozo_ctx *ctx)
{
    if (!ctx || !ctx->inited) return;
    pthread_mutex_lock(&ctx->lock);
    ozo_destroy_encoder_locked(ctx);
    /* NEVER dlclose(ctx->dl_handle) because RTLD_NODELETE protects static singletons/threads */
    ctx->inited = false;
    pthread_mutex_unlock(&ctx->lock);
    pthread_mutex_destroy(&ctx->lock);
}

int xr_ozo_set_cfg(struct xr_ozo_ctx *ctx, const struct dijun_ozo_cfg_v1 *cfg)
{
    if (!ctx || !ctx->inited || !cfg) return -EINVAL;
    if (cfg->version != 0u && cfg->version != 1u) return -EINVAL;
    if (cfg->track_mode > DIJUN_B11_TRACK_FORCE_SEED) return -EINVAL;

    pthread_mutex_lock(&ctx->lock);
    ctx->cfg = *cfg;
    ctx->cfg.version = 1u;
    dijun_capture_dsp_apply_ozo_cfg(&ctx->track_a, &ctx->cfg);

    bool enabled = ((ctx->cfg.flags & DIJUN_OZO_FLAG_ENABLE) != 0u) &&
                   ((ctx->cfg.flags & DIJUN_OZO_FLAG_BYPASS) == 0u);
    int rc = 0;
    if (!enabled) {
        ctx->active_track = DIJUN_B11_ACTIVE_TRACK_OFF;
        if (ctx->enc_ready) (void)ozo_apply_ctrl_locked(ctx, &ctx->cfg);
    } else if (ctx->cfg.track_mode == DIJUN_B11_TRACK_FORCE_OPEN) {
        ctx->active_track = DIJUN_B11_ACTIVE_TRACK_A;
    } else {
        int brc = ozo_ensure_encoder_locked(ctx, ctx->sample_rate, ctx->channels);
        if (brc == 0) {
            (void)ozo_apply_ctrl_locked(ctx, &ctx->cfg);
            ctx->active_track = DIJUN_B11_ACTIVE_TRACK_B;
        } else if (ctx->cfg.track_mode == DIJUN_B11_TRACK_FORCE_SEED) {
            ctx->active_track = DIJUN_B11_ACTIVE_TRACK_OFF;
            rc = brc;
        } else {
            ctx->fallback_count++;
            ctx->active_track = DIJUN_B11_ACTIVE_TRACK_A;
            rc = 0; /* AUTO fail-open to Track A */
        }
    }
    pthread_mutex_unlock(&ctx->lock);
    return rc;
}

void xr_ozo_get_state(struct xr_ozo_ctx *ctx, struct dijun_ozo_state_v1 *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->version = 1u;
    if (!ctx || !ctx->inited) return;

    pthread_mutex_lock(&ctx->lock);
    out->active_track = ctx->active_track;
    out->lib_loaded = ctx->lib_loaded ? 1u : 0u;
    out->license_loaded = ctx->license_loaded ? 1u : 0u;
    out->fallback_count = ctx->fallback_count;
    out->wnr_active = ((ctx->cfg.flags & DIJUN_OZO_FLAG_WNR) != 0u &&
                       (ctx->cfg.flags & DIJUN_OZO_FLAG_ENABLE) != 0u) ? 1u : 0u;
    out->focus_active = ((ctx->cfg.flags & DIJUN_OZO_FLAG_FOCUS) != 0u &&
                         (ctx->cfg.flags & DIJUN_OZO_FLAG_ENABLE) != 0u) ? 1u : 0u;
    out->last_err = ctx->last_err;
    out->frames_processed = ctx->frames_track_a + ctx->frames_track_b;
    out->frames_fallback = ctx->frames_fallback;
    out->last_frame_us = (ctx->active_track == DIJUN_B11_ACTIVE_TRACK_B) ? ctx->last_us_b : ctx->last_us_a;
    out->rtf_q16 = ctx->rtf_q16_b;
    out->wind_conf_q16 = (uint32_t)(ctx->track_a.ozo.wind_conf * 65536.0f + 0.5f);
    pthread_mutex_unlock(&ctx->lock);
}

int xr_ozo_process_s16(struct xr_ozo_ctx *ctx,
                        const int16_t *in_pcm,
                        int16_t *out_pcm,
                        uint32_t frames,
                        uint32_t sample_rate,
                        uint32_t channels,
                        uint32_t track_mode_override,
                        struct dijun_b11_pcm_resp_hdr *out_hdr)
{
    if (!ctx || !ctx->inited || !in_pcm || !out_pcm) return -EINVAL;
    if (frames == 0u || frames > XR_OZO_MAX_BLOCK_FRAMES) return -EINVAL;
    if (channels < 1u || channels > 2u) return -EINVAL;
    if (sample_rate < 8000u || sample_rate > 96000u) return -EINVAL;

    size_t n_samp = (size_t)frames * (size_t)channels;
    size_t n_bytes = n_samp * sizeof(int16_t);
    if (out_hdr) memset(out_hdr, 0, sizeof(*out_hdr));

    pthread_mutex_lock(&ctx->lock);
    uint32_t mode = (track_mode_override <= DIJUN_B11_TRACK_FORCE_SEED)
                        ? track_mode_override
                        : ctx->cfg.track_mode;
    bool enabled = ((ctx->cfg.flags & DIJUN_OZO_FLAG_ENABLE) != 0u) &&
                   ((ctx->cfg.flags & DIJUN_OZO_FLAG_BYPASS) == 0u);
    if (!enabled) {
        if (in_pcm != out_pcm) memcpy(out_pcm, in_pcm, n_bytes);
        if (out_hdr) {
            out_hdr->frames = frames;
            out_hdr->channels = channels;
            out_hdr->active_track = DIJUN_B11_ACTIVE_TRACK_OFF;
        }
        pthread_mutex_unlock(&ctx->lock);
        return 0;
    }

    uint64_t t0 = ozo_mono_us();
    bool try_b = (mode != DIJUN_B11_TRACK_FORCE_OPEN);
    bool fallback_triggered = false;

    if (try_b) {
        int brc = ozo_ensure_encoder_locked(ctx, sample_rate, channels);
        if (brc == 0 && ctx->enc_ready) {
            ozo_enc_encode_fn enc_fn = (ozo_enc_encode_fn)ozo_vtable_slot(ctx->enc_obj, 2u);
            if (enc_fn) {
                int16_t in_stage[XR_OZO_MAX_BLOCK_FRAMES * 2u];
                memcpy(in_stage, in_pcm, n_bytes);
                /* AudioDataContainer is 88B (0x58), zeroed before encode() per libozoaidl.so 0x4598c */
                struct xr_ozo_data_container out_c;
                memset(&out_c, 0, sizeof(out_c));
                int erc = enc_fn(ctx->enc_obj, (uint8_t *)in_stage, &out_c);
                if (erc == 0 && out_c.data != NULL && out_c.size > 0u && out_c.size <= n_bytes) {
                    memcpy(out_pcm, out_c.data, out_c.size);
                    if (out_c.size < n_bytes) {
                        memset(((uint8_t *)out_pcm) + out_c.size, 0, n_bytes - out_c.size);
                    }
                    uint32_t dt = (uint32_t)(ozo_mono_us() - t0);
                    uint32_t frame_dur_us = (uint32_t)(((uint64_t)frames * 1000000ull) / (uint64_t)sample_rate);
                    ctx->last_us_b = dt;
                    ctx->rtf_q16_b = frame_dur_us ? (uint32_t)(((uint64_t)dt << 16) / frame_dur_us) : 0u;
                    ctx->rms_q16_b = ozo_rms_q16_s16(out_pcm, n_samp);
                    ctx->frames_track_b += frames;
                    ctx->active_track = DIJUN_B11_ACTIVE_TRACK_B;
                    if (out_hdr) {
                        out_hdr->frames = frames;
                        out_hdr->channels = channels;
                        out_hdr->active_track = DIJUN_B11_ACTIVE_TRACK_B;
                        out_hdr->proc_us = dt;
                    }
                    pthread_mutex_unlock(&ctx->lock);
                    return 0;
                }
                if (erc == 0) erc = -EIO;
                ctx->last_err = erc;
                brc = erc;
            } else {
                brc = -ELIBBAD;
                ctx->last_err = brc;
            }
        }
        if (mode == DIJUN_B11_TRACK_FORCE_SEED) {
            pthread_mutex_unlock(&ctx->lock);
            return brc ? brc : -ENOENT;
        }
        ctx->fallback_count++;
        ctx->frames_fallback += frames;
        fallback_triggered = true;
    }

    /* Track A open-source fallback / FORCE_OPEN */
    if (ctx->track_a.ozo.sample_rate != sample_rate) {
        dijun_ozo_track_a_init(&ctx->track_a.ozo, sample_rate);
        dijun_capture_dsp_apply_ozo_cfg(&ctx->track_a, &ctx->cfg);
    }
    if (in_pcm != out_pcm) memcpy(out_pcm, in_pcm, n_bytes);
    dijun_capture_dsp_process_s16(&ctx->track_a, out_pcm, frames, channels);
    uint32_t dt_a = (uint32_t)(ozo_mono_us() - t0);
    ctx->last_us_a = dt_a;
    ctx->rms_q16_a = ozo_rms_q16_s16(out_pcm, n_samp);
    ctx->frames_track_a += frames;
    ctx->active_track = DIJUN_B11_ACTIVE_TRACK_A;
    if (out_hdr) {
        out_hdr->frames = frames;
        out_hdr->channels = channels;
        out_hdr->active_track = DIJUN_B11_ACTIVE_TRACK_A;
        out_hdr->fallback_triggered = fallback_triggered ? 1u : 0u;
        out_hdr->proc_us = dt_a;
    }
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}
