/* SPDX-License-Identifier: Apache-2.0
 * mock_ozoaudio.c - Dynamic mock of vendor:/lib64/libozoaudio.so exporting exact
 * Itanium C++ ABI symbols & vtable layouts verified in WAVE_A3_B11_INVERX_SPEC.md 3.1.
 */
#include "xr_ozo_bridge.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct mock_ozo_reader {
    const void *const *vptr;
};

typedef uint8_t *(*mock_reader_read_fn)(void *self, size_t *io_len);
typedef size_t   (*mock_reader_size_fn)(void *self);

struct mock_ozo_ctrl_state {
    uint32_t last_ctrl_vv;
    uint32_t last_val_vv;
    uint32_t last_wnr_val;
    uint32_t last_focus_val;
    double   last_zoom_gain;
    double   last_azimuth;
    uint32_t focw_calls;
    uint32_t foch_calls;
    uint32_t calls;
};

struct mock_ozo_ctrl {
    const void *const *vptr;
    struct mock_ozo_ctrl_state *st;
};

struct mock_ozo_enc {
    const void *const *vptr;
    uint32_t sample_rate;
    uint16_t channels;
    uint32_t frames_encoded;
    uint8_t  out_buf[XR_OZO_MAX_BLOCK_FRAMES * 2u * sizeof(int16_t)];
    struct mock_ozo_ctrl ctrl;
};

static int g_lic_loaded = 0;
static size_t g_lic_bytes = 0;
static struct mock_ozo_ctrl_state g_ctrl_st;

static int mock_ctrl_set_vv(void *self, uint32_t ctrl_id, uint32_t val_id)
{
    struct mock_ozo_ctrl *c = (struct mock_ozo_ctrl *)self;
    c->st->last_ctrl_vv = ctrl_id;
    c->st->last_val_vv = val_id;
    c->st->calls++;
    return 0;
}

static int mock_ctrl_set_sd(void *self, uint32_t ctrl_id, uint32_t sel_id, double val)
{
    (void)ctrl_id; (void)sel_id; (void)val;
    struct mock_ozo_ctrl *c = (struct mock_ozo_ctrl *)self;
    c->st->calls++;
    return 0;
}

static int mock_ctrl_set_si(void *self, uint32_t ctrl_id, uint32_t sel_id, int32_t val)
{
    struct mock_ozo_ctrl *c = (struct mock_ozo_ctrl *)self;
    if (ctrl_id == XR_OZO_CC_WNRC && sel_id == XR_OZO_CC_WNRT) {
        c->st->last_wnr_val = (uint32_t)val;
    }
    c->st->calls++;
    return 0;
}

static int mock_ctrl_set_dual_d(void *self, uint32_t ctrl_id, int32_t sector, uint32_t sel_id, double val)
{
    (void)sector;
    struct mock_ozo_ctrl *c = (struct mock_ozo_ctrl *)self;
    if (ctrl_id == XR_OZO_CC_FOCC && sel_id == XR_OZO_CC_FOCG) c->st->last_zoom_gain = val;
    if (ctrl_id == XR_OZO_CC_FOCC && sel_id == XR_OZO_CC_FOCA) c->st->last_azimuth = val;
    if (ctrl_id == XR_OZO_CC_FOCC && sel_id == XR_OZO_CC_FOCW) c->st->focw_calls++;
    if (ctrl_id == XR_OZO_CC_FOCC && sel_id == XR_OZO_CC_FOCH) c->st->foch_calls++;
    c->st->calls++;
    return 0;
}

static int mock_ctrl_set_dual_i(void *self, uint32_t ctrl_id, int32_t sector, uint32_t sel_id, int32_t val)
{
    (void)sector;
    struct mock_ozo_ctrl *c = (struct mock_ozo_ctrl *)self;
    if (ctrl_id == XR_OZO_CC_FOCC && sel_id == XR_OZO_CC_FOCM) c->st->last_focus_val = (uint32_t)val;
    c->st->calls++;
    return 0;
}

static const void *const k_ctrl_vtbl[8] = {
    NULL,
    (const void *)mock_ctrl_set_vv,
    (const void *)mock_ctrl_set_sd,
    (const void *)mock_ctrl_set_si,
    (const void *)mock_ctrl_set_dual_d,
    (const void *)mock_ctrl_set_dual_i,
    NULL,
    NULL,
};

static int mock_enc_init(void *self, const struct xr_ozo_init_cfg *cfg, void *ext)
{
    (void)ext;
    if (!self || !cfg || !cfg->in_cfg || !g_lic_loaded) return -1;
    struct mock_ozo_enc *e = (struct mock_ozo_enc *)self;
    e->sample_rate = cfg->in_cfg->sample_rate;
    e->channels = cfg->in_cfg->in_ch;
    return 0;
}

static int mock_enc_encode(void *self, uint8_t *in_pcm, struct xr_ozo_data_container *out)
{
    if (!self || !in_pcm || !out) return -1;
    struct mock_ozo_enc *e = (struct mock_ozo_enc *)self;
    /* Verify caller zeroed the 88B AudioDataContainer per libozoaidl.so 0x4598c */
    if (out->data != NULL || out->size != 0u) return -2;
    size_t frames = 960u;
    size_t n_samp = frames * (size_t)(e->channels ? e->channels : 2u);
    size_t n_bytes = n_samp * sizeof(int16_t);
    if (n_bytes > sizeof(e->out_buf)) return -3;
    const int16_t *in_s = (const int16_t *)in_pcm;
    int16_t *out_s = (int16_t *)e->out_buf;
    /* Deterministic acoustic zoom transform for A/B comparison */
    double boost = (g_ctrl_st.last_zoom_gain > 0.0) ? (1.0 + 0.1 * g_ctrl_st.last_zoom_gain) : 1.0;
    for (size_t i = 0u; i < n_samp; i++) {
        double v = (double)in_s[i] * boost;
        if (v > 32767.0) v = 32767.0;
        if (v < -32768.0) v = -32768.0;
        out_s[i] = (int16_t)v;
    }
    /* Exact real libozoaudio.so 0x2354e8..0x2354f0 contract: populate +0x00 data & +0x08 size */
    out->data = e->out_buf;
    out->size = (uint32_t)n_bytes;
    e->frames_encoded += (uint32_t)frames;
    return 0;
}

static void *mock_enc_get_ctrl(void *self)
{
    struct mock_ozo_enc *e = (struct mock_ozo_enc *)self;
    return &e->ctrl;
}

static void mock_enc_dtor(void *self)
{
    free(self);
}

static const void *const k_enc_vtbl[8] = {
    NULL,
    (const void *)mock_enc_init,
    (const void *)mock_enc_encode,
    (const void *)mock_enc_get_ctrl,
    NULL,
    NULL,
    NULL,
    (const void *)mock_enc_dtor,
};

static bool mock_cap_query(void *self, size_t key, int *out_val)
{
    (void)self;
    if (key != 4u || !out_val) return false;
    *out_val = g_lic_loaded;
    return true;
}

static const void *const k_cap_vtbl[4] = {
    NULL,
    NULL,
    (const void *)mock_cap_query,
    NULL,
};

struct mock_cap_mgr {
    const void *const *vptr;
};

static struct mock_cap_mgr g_cap_mgr = { .vptr = k_cap_vtbl };

/* Exact 25-length mangled symbol verified from syms_libozoaudio.so.txt:5 */
void *_ZN13ozoaudiocodec25OzoAudioCapabilityManager6createEv(void)
{
    return &g_cap_mgr;
}

/* Returns bool matching libozoaudio.so 0x23c004 (and w0, w0, #1) */
bool _ZN13ozoaudiocodec10setLicenseERNS_10DataReaderE(void *reader_ref)
{
    if (!reader_ref) return false;
    struct mock_ozo_reader *r = (struct mock_ozo_reader *)reader_ref;
    /* Verify full 7-slot OzoLicenseReaderAsFile vtable (read@0, getSize@4, D1@5, D0@6) */
    if (!r->vptr || !r->vptr[0] || !r->vptr[4] || !r->vptr[5] || !r->vptr[6]) return false;
    mock_reader_size_fn fn_sz = (mock_reader_size_fn)r->vptr[4];
    mock_reader_read_fn fn_rd = (mock_reader_read_fn)r->vptr[0];
    size_t total = fn_sz(r);
    if (total == 0u) return false;
    size_t io_len = 0x7d000u; /* matches libozoaudio.so 0x23c538 */
    uint8_t *ptr = fn_rd(r, &io_len);
    if (!ptr || io_len == 0u) return false;
    if (io_len < 4u || memcmp(ptr, "BAD!", 4u) == 0) return false;
    g_lic_bytes = total;
    g_lic_loaded = 1;
    return true;
}

void *_ZN15ozoaudioencoder15OzoAudioEncoder6createEPKc(const char *mode)
{
    if (!mode || strcmp(mode, "ozoaudio-nometa") != 0) return NULL;
    struct mock_ozo_enc *e = (struct mock_ozo_enc *)calloc(1u, sizeof(*e));
    if (!e) return NULL;
    e->vptr = k_enc_vtbl;
    e->ctrl.vptr = k_ctrl_vtbl;
    e->ctrl.st = &g_ctrl_st;
    return e;
}

void _ZN15ozoaudioencoder15OzoAudioEncoder7destroyEv(void *enc)
{
    free(enc);
}

/* Test inspection hooks */
int mock_ozo_test_get_stats(uint32_t *out_wnr, uint32_t *out_focus, double *out_zoom,
                            uint32_t *out_calls, size_t *out_lic_bytes)
{
    if (out_wnr) *out_wnr = g_ctrl_st.last_wnr_val;
    if (out_focus) *out_focus = g_ctrl_st.last_focus_val;
    if (out_zoom) *out_zoom = g_ctrl_st.last_zoom_gain;
    if (out_calls) *out_calls = g_ctrl_st.calls;
    if (out_lic_bytes) *out_lic_bytes = g_lic_bytes;
    return g_lic_loaded;
}

void mock_ozo_test_get_focus_dims_calls(uint32_t *out_focw_calls, uint32_t *out_foch_calls)
{
    if (out_focw_calls) *out_focw_calls = g_ctrl_st.focw_calls;
    if (out_foch_calls) *out_foch_calls = g_ctrl_st.foch_calls;
}
