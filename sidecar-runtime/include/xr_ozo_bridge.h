/* SPDX-License-Identifier: Apache-2.0
 * xr_ozo_bridge.h - Direct Nokia OZO core library bridge (Track B inside audio.v1)
 * with Track A open-source beamformer + coherence WNR fail-open fallback.
 *
 * Symbol isolation invariants (Wave H4 B-11):
 *   - Loads ONLY libozoaudio.so (0 strong symbol clashes vs libswdapaidl.so) using
 *     RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE. NEVER calls dlclose().
 *   - Explicitly rejects libozoaidl.so, libav_ozoencoder.so, libmisoundfx_aidl_ext.so,
 *     libmisoundsa.so, and libspatializeraidl*.so.
 *   - Passes legal device-local /odm/etc/ozosdk.license unmodified via DataReader to
 *     ozoaudiocodec::setLicense(). Missing license cleanly falls back to Track A.
 */
#ifndef XR_OZO_BRIDGE_H
#define XR_OZO_BRIDGE_H

#include "dijun_sidecar_protocol.h"
#if defined(__has_include)
#  if __has_include("dijun_capture_dsp.h")
#    include "dijun_capture_dsp.h"
#  else
#    include "../../audio-bt-dac/include/dijun_capture_dsp.h"
#  endif
#else
#  include "../../audio-bt-dac/include/dijun_capture_dsp.h"
#endif

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XR_OZO_LIB_DEFAULT       "/vendor/lib64/libozoaudio.so"
#define XR_OZO_LICENSE_DEFAULT   "/odm/etc/ozosdk.license"
#define XR_OZO_MODE_NOMETA       "ozoaudio-nometa"
#define XR_OZO_MAX_BLOCK_FRAMES  1024u
#define XR_OZO_DEF_BLOCK_FRAMES  960u

/* Exact FourCC control & value identifiers verified from OS 4.0.5.0 libav_ozoencoder.so */
#define XR_OZO_CC_MODC           0x6d6f6443u /* 'modC' */
#define XR_OZO_CC_MOD0           0x6d6f6430u /* 'mod0' */
#define XR_OZO_CC_MOD1           0x6d6f6431u /* 'mod1' */
#define XR_OZO_CC_WNRC           0x776e7243u /* 'wnrC' */
#define XR_OZO_CC_WNRT           0x776e7274u /* 'wnrt' */
#define XR_OZO_CC_WNR0           0x776e7230u /* 'wnr0' */
#define XR_OZO_CC_WNR1           0x776e7231u /* 'wnr1' */
#define XR_OZO_CC_AGCC           0x61676343u /* 'agcC' */
#define XR_OZO_CC_AGCA           0x61676361u /* 'agca' */
#define XR_OZO_CC_AGCU           0x61676375u /* 'agcu' */
#define XR_OZO_CC_CHOC           0x63686f43u /* 'choC' */
#define XR_OZO_CC_CHCG           0x63686367u /* 'chcg' */
#define XR_OZO_CC_ANSC           0x616e7343u /* 'ansC' */
#define XR_OZO_CC_ANSG           0x616e7367u /* 'ansg' */
#define XR_OZO_CC_ANS0           0x616e7330u /* 'ans0' */
#define XR_OZO_CC_ANS1           0x616e7331u /* 'ans1' */
#define XR_OZO_CC_ANS2           0x616e7332u /* 'ans2' */
#define XR_OZO_CC_FOCC           0x666f6343u /* 'focC' */
#define XR_OZO_CC_FOCG           0x666f6367u /* 'focg' */
#define XR_OZO_CC_FOCM           0x666f636du /* 'focm' */
#define XR_OZO_CC_FOM0           0x666f6d30u /* 'fom0' */
#define XR_OZO_CC_FOM1           0x666f6d31u /* 'fom1' */
#define XR_OZO_CC_FOCA           0x666f6361u /* 'foca' */
#define XR_OZO_CC_FOCE           0x666f6365u /* 'foce' */
#define XR_OZO_CC_FOCW           0x666f6377u /* 'focw' */
#define XR_OZO_CC_FOCH           0x666f6368u /* 'foch' */

/* Verified OzoInputCfg / OzoOutputCfg / OzoInitConfig layout (spec 3.1.2) */
struct xr_ozo_input_cfg {
    uint16_t    in_ch;        /* +0x00 */
    uint8_t     pad0[14];
    uint32_t    sample_fmt;   /* +0x10: 1=S16, 2=S24, 3=S32 */
    uint32_t    sample_rate;  /* +0x14: 48000 */
    uint16_t    out_ch;       /* +0x18: 2 */
    uint8_t     pad1[14];
    uint32_t    flags;        /* +0x28 */
    uint32_t    pad2;
    const char *device_id;    /* +0x30 */
};

struct xr_ozo_output_cfg {
    uint16_t bitrate_kbps;    /* +0x00: e.g. 256 */
    uint16_t pad0;
    uint32_t pad1;
};

struct xr_ozo_init_cfg {
    const struct xr_ozo_input_cfg  *in_cfg;
    const struct xr_ozo_output_cfg *out_cfg;
};

/* Verified ozoaudiocodec::AudioDataContainer layout (88 bytes = 0x58):
 *   - libozoaidl.so OzoProcessor::process2 @ 0x4598c..0x4599c zeroes 0x58B at sp+0x40..0x98
 *   - libozoaudio.so OzoAudioSpacNoMetaEncoder::encode @ 0x2354e8..0x2354f0 writes:
 *       +0x00: uint8_t *data  (str x8, [x21])     read by libozoaidl.so @ 0x45a64
 *       +0x08: uint32_t size  (str w8, [x21,#0x8]) read by libozoaidl.so @ 0x45a5c
 *   - Remaining 72 bytes (+0x10..0x57) are opaque codec metadata storage (zeroed on call). */
struct xr_ozo_data_container {
    uint8_t *data;        /* +0x00 */
    uint32_t size;        /* +0x08: encoded byte length */
    uint32_t reserved0;   /* +0x0c */
    uint8_t  opaque[72];  /* +0x10..0x57 */
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(offsetof(struct xr_ozo_input_cfg, sample_fmt) == 0x10u, "ozo in sample_fmt offset");
_Static_assert(offsetof(struct xr_ozo_input_cfg, sample_rate) == 0x14u, "ozo in sample_rate offset");
_Static_assert(offsetof(struct xr_ozo_input_cfg, out_ch) == 0x18u, "ozo in out_ch offset");
_Static_assert(offsetof(struct xr_ozo_input_cfg, flags) == 0x28u, "ozo in flags offset");
_Static_assert(offsetof(struct xr_ozo_input_cfg, device_id) == 0x30u, "ozo in device_id offset");
_Static_assert(sizeof(struct xr_ozo_init_cfg) == 16u, "ozo init_cfg size");
_Static_assert(offsetof(struct xr_ozo_data_container, data) == 0x00u, "ozo container data offset");
_Static_assert(offsetof(struct xr_ozo_data_container, size) == 0x08u, "ozo container size offset");
_Static_assert(sizeof(struct xr_ozo_data_container) == 88u, "ozo container size 0x58");
#endif

struct xr_ozo_ctx {
    pthread_mutex_t lock;
    bool            inited;
    bool            lib_loaded;
    bool            license_loaded;
    bool            enc_ready;
    uint32_t        active_track;    /* DIJUN_B11_ACTIVE_TRACK_* */
    uint32_t        sample_rate;
    uint32_t        channels;
    int32_t         last_err;
    void           *dl_handle;       /* NEVER dlclose()d (RTLD_NODELETE) */
    void           *enc_obj;         /* OzoAudioEncoder* */
    void           *ctrl_obj;        /* AudioControl* */
    void           *(*fn_cap_create)(void);
    bool            (*fn_set_license)(void *data_reader_ref);
    void           *(*fn_enc_create)(const char *mode);
    void            (*fn_enc_destroy)(void *enc);
    char            lib_path[256];
    char            lic_path[256];
    struct dijun_ozo_cfg_v1      cfg;
    struct dijun_capture_dsp_ctx track_a;
    /* A/B telemetry */
    uint64_t        frames_track_a;
    uint64_t        frames_track_b;
    uint64_t        frames_fallback;
    uint32_t        fallback_count;
    uint32_t        last_us_a;
    uint32_t        last_us_b;
    uint32_t        rtf_q16_b;
    uint32_t        rms_q16_a;
    uint32_t        rms_q16_b;
};

bool xr_ozo_is_forbidden_lib_path(const char *path);
int  xr_ozo_init(struct xr_ozo_ctx *ctx, const char *lib_override, const char *lic_override);
void xr_ozo_deinit(struct xr_ozo_ctx *ctx);
int  xr_ozo_set_cfg(struct xr_ozo_ctx *ctx, const struct dijun_ozo_cfg_v1 *cfg);
void xr_ozo_get_state(struct xr_ozo_ctx *ctx, struct dijun_ozo_state_v1 *out);
int  xr_ozo_process_s16(struct xr_ozo_ctx *ctx,
                        const int16_t *in_pcm,
                        int16_t *out_pcm,
                        uint32_t frames,
                        uint32_t sample_rate,
                        uint32_t channels,
                        uint32_t track_mode_override,
                        struct dijun_b11_pcm_resp_hdr *out_hdr);

#ifdef __cplusplus
}
#endif

#endif /* XR_OZO_BRIDGE_H */
