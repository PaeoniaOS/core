/* SPDX-License-Identifier: Apache-2.0
 * xr_spatializer_engine.h - Isolated SpatialDap Bluetooth Spatializer + Dynamic Head-Tracking Engine.
 *
 * STRICT SYMBOL ISOLATION CONTRACT (R4P10-R4 B04:1426):
 *   libswspatializeraidl.so (1,504 exports) and libswdapaidl.so (1,531 exports) collide on
 *   1,452 global ELF symbols (96.5%) and share singleton deps (libdapparamstorage.so,
 *   libdlbpreg.so, libdmshal.so). Android Bionic lacks RTLD_DEEPBIND.
 *   Therefore this engine MUST run ONLY in the dedicated isolated process
 *   `dijun_spatializer_worker` and MUST NEVER load libswdapaidl.so or libswdap.so.
 *
 * Verified OS4.0.5.0 libswspatializeraidl.so ABI (disassembled R4P10-R4/W6):
 *   - Zero MiTEE, zero Keybox, zero Arxan; loadLicense/validateLicense return 0.
 *   - DlbGenClass2::check() checks Xiaomi brand/manufacturer property (ro.product.brand=Xiaomi).
 *   - dap_cpdp_prepare(..., const int32_t ht_q7_ypr[3], ...) takes 3 signed Q7-degree integers
 *     (128 = 1.0 deg: ht_q7 = { -yaw_deg*128, +pitch_deg*128, -roll_deg*128 }), verified in
 *     dap_cpdp_prepare_cqmf @ 0x163f54 and SpatializerEffectContext::setParamImpl @ 0x259ca0.
 */
#ifndef XR_SPATIALIZER_ENGINE_H
#define XR_SPATIALIZER_ENGINE_H

#include "dijun_sidecar_protocol.h"
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XR_SPAT_LIB_PRIMARY            "/vendor/lib64/soundfx/libswspatializeraidl.so"
#define XR_SPAT_LIB_FALLBACK           "/vendor/lib64/libswspatializeraidl_ext.so"
#define XR_SPAT_XML_PRIMARY            "/odm/etc/spatial_dap/dax-default-spatializer.xml"
#define XR_SPAT_XML_FALLBACK           "/vendor/etc/spatial_dap/dax-default-spatializer.xml"
#define XR_SPAT_XML_MAX_BYTES          (256u * 1024u)
#define XR_SPAT_SOCK_DEFAULT           "/dev/unix/socket/dijun/spatializer.v1"

#define XR_SPAT_BLOCK_48K              256u
#define XR_SPAT_BLOCK_96K              512u
#define XR_SPAT_MAX_BLOCKS             8u
#define XR_SPAT_MAX_CHANNELS           6u   /* Stereo (2ch) or 5.1 surround (6ch) -> 2ch binaural */
#define XR_SPAT_MAX_CHUNK_FRAMES       (XR_SPAT_BLOCK_96K * 4u)
#define XR_SPAT_DLB_TYPE_S16           4
#define XR_SPAT_IN_FMT_STEREO          0x0022
#define XR_SPAT_IN_FMT_STEREO_HT       0x8022
#define XR_SPAT_IN_FMT_5P1             0x0156
#define XR_SPAT_OUT_MODE_HEADPHONE     9 /* Verified OS4 Dap2Process::updateOutputMode @ 0x27ba0c: Adv HP Virt + HT */
#define XR_SPAT_LICENSE_STR            "full\n3608723181,0\n"
#define XR_SPAT_HT_Q7_SCALE            128.0f

/* Isolated Worker IPC Protocol (/dev/unix/socket/dijun/spatializer.v1) */
#define DIJUN_SPAT_IPC_MAGIC           0x53504154u /* "SPAT" */
#define DIJUN_SPAT_IPC_VERSION         1u
#define DIJUN_SPAT_MAX_PCM_FRAMES      2048u

enum dijun_spat_ipc_opcode {
    DIJUN_SPAT_OP_PING           = 0x0001u,
    DIJUN_SPAT_OP_GET_STATE      = 0x0002u,
    DIJUN_SPAT_OP_CONFIGURE      = 0x0003u,
    DIJUN_SPAT_OP_SET_HEAD_POSE  = 0x0004u,
    DIJUN_SPAT_OP_RECENTER       = 0x0005u,
    DIJUN_SPAT_OP_PROCESS_PCM    = 0x0006u,
    DIJUN_SPAT_OP_SET_BYPASS     = 0x0007u,
    DIJUN_SPAT_OP_STOP           = 0x0008u,
};

struct dijun_spat_ipc_hdr {
    uint32_t magic;       /* DIJUN_SPAT_IPC_MAGIC */
    uint16_t version;     /* DIJUN_SPAT_IPC_VERSION */
    uint16_t opcode;      /* enum dijun_spat_ipc_opcode */
    uint32_t req_id;
    uint32_t payload_len;
    int32_t  status;      /* 0 on OK, negative -errno on error */
    uint32_t reserved;
} __attribute__((packed));

struct dijun_spat_cfg_req {
    uint32_t sample_rate_hz;     /* 44100 / 48000 / 96000 */
    uint32_t input_channels;     /* 2 (stereo) or 6 (5.1) */
    uint32_t bt_codec_type;      /* DIJUN_BT_CODEC_LDAC / LHDC_V5 / AAC / SBC */
    uint32_t enable_spatial;     /* 0=off, 1=on */
    uint32_t enable_head_track;  /* 0=fixed stage, 1=dynamic head tracking */
    uint32_t flags;              /* reserved */
} __attribute__((packed));

struct dijun_spat_pose_req {
    float    yaw_rad;            /* Head-to-stage yaw in radians [-pi, +pi] */
    float    pitch_rad;          /* Head-to-stage pitch in radians [-pi/2, +pi/2] */
    float    roll_rad;           /* Head-to-stage roll in radians [-pi, +pi] */
    uint32_t valid;              /* 1=pose valid, 0=recenter/neutral */
    uint64_t timestamp_ns;
    uint32_t seq_num;
    uint32_t flags;              /* bit0=1: force recenter */
} __attribute__((packed));

struct dijun_spat_pcm_req_hdr {
    uint32_t frames;             /* <= DIJUN_SPAT_MAX_PCM_FRAMES */
    uint32_t input_channels;     /* 2 or 6 */
    uint32_t sample_rate_hz;     /* 44100 / 48000 / 96000 */
    uint32_t flags;              /* reserved */
} __attribute__((packed));

struct dijun_spat_pcm_resp_hdr {
    uint32_t frames;
    uint32_t output_channels;    /* always 2 (binaural L/R) */
    int32_t  ht_q7_yaw;
    int32_t  ht_q7_pitch;
    int32_t  ht_q7_roll;
    uint32_t engine_state;
} __attribute__((packed));

struct dijun_spat_state_resp {
    uint32_t engine_state;       /* 0=bypass, 1=libswspatializeraidl, 2=fallback */
    uint32_t active;
    uint32_t head_tracking_on;
    uint32_t dax3_mutex_held;    /* 1 iff dax3_spatial_bypass=1 synced to audio.v1 */
    uint32_t sample_rate_hz;
    uint32_t input_channels;
    uint32_t bt_codec_type;
    uint32_t brand_verified;     /* 1 iff ro.product.brand/manufacturer=Xiaomi passed */
    uint32_t xml_loaded;
    int32_t  ht_q7_ypr[3];
    uint64_t frames_rendered;
    uint64_t frames_bypassed;
    uint64_t pose_updates;
    uint32_t cpdp_errors;
    uint32_t worker_pid;
    char     dap_version[48];
} __attribute__((packed));

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_spat_ipc_hdr) == 24u, "dijun_spat_ipc_hdr must be 24B");
_Static_assert(sizeof(struct dijun_spat_cfg_req) == 24u, "dijun_spat_cfg_req must be 24B");
_Static_assert(sizeof(struct dijun_spat_pose_req) == 32u, "dijun_spat_pose_req must be 32B");
_Static_assert(sizeof(struct dijun_spat_pcm_req_hdr) == 16u, "dijun_spat_pcm_req_hdr must be 16B");
_Static_assert(sizeof(struct dijun_spat_pcm_resp_hdr) == 24u, "dijun_spat_pcm_resp_hdr must be 24B");
_Static_assert(sizeof(struct dijun_spat_state_resp) == 128u, "dijun_spat_state_resp must be 128B");
#endif

enum xr_spat_engine_state {
    XR_SPAT_STATE_BYPASS               = 0,
    XR_SPAT_STATE_LIBSWSPATIALIZERAIDL = 1,
    XR_SPAT_STATE_PASSTHROUGH_FALLBACK = 2,
};

struct xr_spat_cpdp_init_info {
    int64_t     sample_rate; /* +0x00: 32000/44100/48000/96000 */
    uint32_t    mode;        /* +0x08: 1 = headphone */
    uint32_t    field_0c;    /* +0x0c: 0 */
    uint32_t    field_10;    /* +0x10: 19 */
    uint32_t    field_14;    /* +0x14: 0 */
    const char *license_str; /* +0x18: "full\n3608723181,0\n" */
    uint64_t    field_20;    /* +0x20: 0 */
    uint32_t    field_28;    /* +0x28: 0 */
    uint32_t    mode_dup;    /* +0x2c: mirrors mode (1) */
    uint32_t    virt_flag;   /* +0x30: 0 */
    uint32_t    field_34;    /* +0x34: 12 */
    uint32_t    field_38;    /* +0x38: 0 */
    uint32_t    field_3c;    /* +0x3c: 0 */
};

struct xr_spat_dlb_buffer {
    unsigned int nchannel;
    uint32_t     pad0;
    ptrdiff_t    nstride;
    int          data_type;
    uint32_t     pad1;
    void       **ppdata;
};

struct xr_spat_cpdp_metadata {
    uint64_t words[5];
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct xr_spat_cpdp_init_info) == 0x40u, "xr_spat_cpdp_init_info must be 64B");
_Static_assert(sizeof(struct xr_spat_dlb_buffer) == 0x20u, "xr_spat_dlb_buffer must be 32B");
_Static_assert(sizeof(struct xr_spat_cpdp_metadata) == 0x28u, "xr_spat_cpdp_metadata must be 40B");
#endif

typedef const char *(*fn_spat_get_version_t)(void);
typedef size_t (*fn_spat_query_mem_t)(const struct xr_spat_cpdp_init_info *init_info);
typedef void *(*fn_spat_init_t)(const struct xr_spat_cpdp_init_info *init_info, void *mem);
typedef void (*fn_spat_shutdown_t)(void *state);
typedef void (*fn_spat_clear_t)(void *state);
typedef void (*fn_spat_output_mode_set_t)(void *state, int output_mode,
                                          unsigned int nb_output_channels,
                                          const int *mix_matrix);
typedef void (*fn_spat_set_i32_t)(void *state, int val);
typedef void (*fn_spat_adv_hp_cfg_set_t)(void *state, const int32_t *cfg8);
typedef int (*fn_spat_prepare_t)(void *state,
                                 unsigned int num_blocks,
                                 const struct xr_spat_dlb_buffer *in_buf,
                                 int in_format,
                                 const void *oamd,
                                 const void *mix_matrix,
                                 const void *mave,
                                 const int32_t *ht_q7_ypr,
                                 const void *arg8_null,
                                 int arg9_zero,
                                 int arg10_zero);
typedef struct xr_spat_cpdp_metadata (*fn_spat_process_t)(void *state,
                                                          const struct xr_spat_dlb_buffer *out_buf,
                                                          void *scratch);

struct xr_spat_syms {
    fn_spat_get_version_t     get_version;
    fn_spat_query_mem_t       query_memory;
    fn_spat_query_mem_t       query_scratch;
    fn_spat_init_t            init;
    fn_spat_shutdown_t        shutdown;
    fn_spat_clear_t           clear;
    fn_spat_prepare_t         prepare;
    fn_spat_process_t         process;
    fn_spat_output_mode_set_t output_mode_set;
    fn_spat_set_i32_t         hp_virt_mode_set;
    fn_spat_adv_hp_cfg_set_t  adv_hp_render_cfg_set;
    fn_spat_set_i32_t         adv_hp_lr_angle_set;
    fn_spat_set_i32_t         hp_steerer_dist_set;
    fn_spat_set_i32_t         surround_decoder_enable_set;
    fn_spat_set_i32_t         de_enable_set;
    fn_spat_set_i32_t         de_amount_set;
    fn_spat_set_i32_t         vl_enable_set;
    fn_spat_set_i32_t         vl_amount_set;
    fn_spat_set_i32_t         volmax_boost_set;
    fn_spat_set_i32_t         regulator_enable_set;
};

struct xr_spat_xml_cfg {
    bool     loaded;
    uint32_t format_major;
    uint32_t format_minor;
    int32_t  hp_virt_mode;
    int32_t  adv_hp_render_cfg[8];
    int32_t  adv_hp_lr_angle;
    int32_t  hp_steerer_source_dist;
    int32_t  surround_decoder_enable;
    int32_t  de_enable;
    int32_t  de_amount;
    int32_t  vl_enable;
    int32_t  vl_amount;
    int32_t  volmax_boost;
    char     loaded_path[256];
};

struct xr_spat_ctx {
    pthread_mutex_t lock;
    bool            initialized;
    bool            active;
    bool            head_tracking_on;
    bool            brand_verified;
    uint32_t        engine_state;
    uint32_t        sample_rate_hz;
    uint32_t        input_channels;
    uint32_t        bt_codec_type;
    void           *dl_handle;
    char            loaded_lib_path[256];
    char            dap_version[48];
    struct xr_spat_syms    syms;
    struct xr_spat_xml_cfg xml_cfg;
    void           *dap_raw_mem;
    void           *dap_state;
    size_t          dap_state_bytes;
    void           *dap_scratch_mem;
    size_t          dap_scratch_bytes;
    uint32_t        dap_active_sr;
    uint32_t        dap_block_frames;
    /* Head-to-stage orientation (radians & exact Q7 degrees for dap_cpdp_prepare) */
    float           yaw_rad;
    float           pitch_rad;
    float           roll_rad;
    int32_t         ht_q7_ypr[3];
    /* Carry FIFO for arbitrary ALSA/BT frame period sizes */
    int16_t         fifo_in[XR_SPAT_BLOCK_96K * XR_SPAT_MAX_CHANNELS];
    int16_t         fifo_out[XR_SPAT_BLOCK_96K * 2u];
    uint32_t        fifo_in_frames;
    uint32_t        fifo_out_frames;
    uint32_t        fifo_out_pos;
    bool            fifo_primed;
    int16_t         stage_in[XR_SPAT_MAX_CHUNK_FRAMES * XR_SPAT_MAX_CHANNELS];
    int16_t         stage_out[XR_SPAT_MAX_CHUNK_FRAMES * 2u];
    uint64_t        frames_rendered;
    uint64_t        frames_bypassed;
    uint64_t        pose_updates;
    uint32_t        cpdp_errors;
};

/* Helper: verify Xiaomi device compatibility property (ro.product.brand / manufacturer == "Xiaomi") */
bool xr_spat_verify_xiaomi_compat(char *out_brand, size_t out_cap);

/* Helper: parse OS4 dax-default-spatializer.xml tuning */
int  xr_spat_parse_xml_buffer(const char *buf, size_t len, struct xr_spat_xml_cfg *out);

/* Helper: convert head-to-stage YPR (radians) -> verified OS4 libswspatializeraidl Q7 degrees */
void xr_spat_ypr_rad_to_q7(float yaw_rad, float pitch_rad, float roll_rad, int32_t out_q7[3]);

int  xr_spat_init(struct xr_spat_ctx *ctx, const char *lib_path_override, const char *xml_path_override);
void xr_spat_deinit(struct xr_spat_ctx *ctx);
int  xr_spat_configure(struct xr_spat_ctx *ctx,
                       uint32_t sample_rate_hz,
                       uint32_t input_channels,
                       uint32_t bt_codec_type,
                       bool enable_spatial,
                       bool enable_head_track);
int  xr_spat_set_head_pose(struct xr_spat_ctx *ctx,
                           float yaw_rad,
                           float pitch_rad,
                           float roll_rad,
                           bool valid);
int  xr_spat_recenter(struct xr_spat_ctx *ctx);
int  xr_spat_process_s16(struct xr_spat_ctx *ctx,
                         const int16_t *in_samples,
                         int16_t *out_stereo_samples,
                         size_t frames,
                         uint32_t sample_rate_hz,
                         uint32_t input_channels);
void xr_spat_get_state(struct xr_spat_ctx *ctx, struct dijun_spat_state_resp *out);

/* Optional in-process test harness hooks for dijun_spatializer_worker */
struct dijun_spat_worker;
struct dijun_spat_worker *dijun_spat_worker_alloc(void);
void dijun_spat_worker_free(struct dijun_spat_worker *w);
int  dijun_spat_worker_init(struct dijun_spat_worker *w,
                            const char *sock_path,
                            const char *audio_sock_path,
                            const char *lib_path_override,
                            const char *xml_path_override);
int  dijun_spat_worker_step(struct dijun_spat_worker *w, int timeout_ms);
void dijun_spat_worker_request_stop(struct dijun_spat_worker *w);
void dijun_spat_worker_deinit(struct dijun_spat_worker *w);
void dijun_spat_worker_drop_audio_link_for_test(struct dijun_spat_worker *w);

#ifdef __cplusplus
}
#endif

#endif /* XR_SPATIALIZER_ENGINE_H */
