/* SPDX-License-Identifier: Apache-2.0
 * dijun_sidecar_protocol.h - 24B fixed-header SOCK_SEQPACKET + SCM_RIGHTS + SO_PEERCRED
 * cross-runtime IPC protocol, zero-copy memfd audio ring, W47 BT Audio Offload/LHDC V5 ABI,
 * Post-W48 ADSP incall-rec compatibility, and Full-Power Acoustics / SpatialDap / USB DAC Bit-Perfect ABI.
 */
#ifndef DIJUN_SIDECAR_PROTOCOL_H
#define DIJUN_SIDECAR_PROTOCOL_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#if defined(__has_include)
#  if __has_include("dijun_r4p10_contracts.h")
#    include "dijun_r4p10_contracts.h"
#  else
#    include "../../include/dijun_r4p10_contracts.h"
#  endif
#else
#  include "dijun_r4p10_contracts.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_SC_MAGIC        0x444A5343u /* "DJSC" */
#define DIJUN_SC_VERSION      0x0001u
#define DIJUN_SC_MAX_PAYLOAD  65536u
#define DIJUN_SC_MAX_FDS      16u
#define DIJUN_SC_SOCK_DIR     "/dev/unix/socket/dijun"

enum dijun_sc_subsys {
    DIJUN_SUBSYS_CORE  = 0,
    DIJUN_SUBSYS_KM    = 1,
    DIJUN_SUBSYS_GK    = 2,
    DIJUN_SUBSYS_FP    = 3,
    DIJUN_SUBSYS_AUDIO = 4,
    DIJUN_SUBSYS_RIL   = 5,
    DIJUN_SUBSYS_CAM   = 6,
};

enum dijun_sc_msg_type {
    DIJUN_MSG_REQ       = 1,
    DIJUN_MSG_RESP      = 2,
    DIJUN_MSG_ASYNC_EVT = 3,
    DIJUN_MSG_CANCEL    = 4,
    DIJUN_MSG_PING_PONG = 5,
};

/* Little-endian fixed 24-byte frame header */
struct dijun_sc_hdr {
    uint32_t magic;        /* 0x444A5343 ("DJSC") */
    uint16_t version;      /* 0x0001 */
    uint8_t  subsys;       /* enum dijun_sc_subsys */
    uint8_t  msg_type;     /* enum dijun_sc_msg_type */
    uint16_t opcode;       /* subsystem method opcode */
    uint16_t fd_count;     /* exact SCM_RIGHTS fd count (0..16) */
    uint32_t req_id;       /* client monotonic request id (0 for async evt) */
    uint32_t payload_len;  /* payload byte length (<= 65536) */
    int32_t  status;       /* 0 on REQ/OK, negative POSIX errno on error */
} __attribute__((packed));

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_sc_hdr) == 24, "dijun_sc_hdr must be 24 bytes");
#endif

struct dijun_ping_resp {
    uint32_t bridge_pid;
    uint32_t active_sessions;
    uint32_t reaped_sessions;
    uint32_t stage_mask;
    uint64_t uptime_ms;
    char     build_tag[40];
} __attribute__((packed));

/* ---------------- Audio Subsystem (audio.v1, subsys == 4) ---------------- */

enum dijun_audio_opcode {
    DIJUN_AUDIO_OP_STATUS         = 0x0001,
    DIJUN_AUDIO_OP_OPEN_RENDER    = 0x0002, /* returns SCM_RIGHTS: [0]=memfd, [1]=eventfd */
    DIJUN_AUDIO_OP_START_RENDER   = 0x0003,
    DIJUN_AUDIO_OP_STOP_RENDER    = 0x0004,
    DIJUN_AUDIO_OP_PAUSE_RENDER   = 0x0005,
    DIJUN_AUDIO_OP_RESUME_RENDER  = 0x0006,
    DIJUN_AUDIO_OP_FLUSH_RENDER   = 0x0007,
    DIJUN_AUDIO_OP_CLOSE_RENDER   = 0x0008,
    DIJUN_AUDIO_OP_SET_VOLUME     = 0x0009,
    DIJUN_AUDIO_OP_SET_MUTE       = 0x000A,
    DIJUN_AUDIO_OP_COMMIT_RENDER  = 0x000B, /* zero-copy drain commit from memfd ring */

    DIJUN_AUDIO_OP_OPEN_CAPTURE   = 0x0010, /* returns SCM_RIGHTS: [0]=memfd, [1]=eventfd */
    DIJUN_AUDIO_OP_START_CAPTURE  = 0x0011,
    DIJUN_AUDIO_OP_STOP_CAPTURE   = 0x0012,
    DIJUN_AUDIO_OP_CLOSE_CAPTURE  = 0x0013,
    DIJUN_AUDIO_OP_SET_MIC_MUTE   = 0x0014,
    DIJUN_AUDIO_OP_GET_MIC_MUTE   = 0x0015,
    DIJUN_AUDIO_OP_PULL_CAPTURE   = 0x0016, /* zero-copy fill into memfd ring */

    DIJUN_AUDIO_OP_SET_ROUTE      = 0x0020,
    DIJUN_AUDIO_OP_SET_CALL_MODE  = 0x0021,
    DIJUN_AUDIO_OP_SET_VOICE_VOL  = 0x0022,

    /* W47 BT A2DP Hardware Offload + HFP SWB/LC3 + ASHA + Experimental LE Audio LC3 */
    DIJUN_AUDIO_OP_BT_OFFLOAD_START         = 0x0030,
    DIJUN_AUDIO_OP_BT_OFFLOAD_SUSPEND       = 0x0031,
    DIJUN_AUDIO_OP_BT_OFFLOAD_STOP          = 0x0032,
    DIJUN_AUDIO_OP_BT_OFFLOAD_UPDATE_CONFIG = 0x0033,
    DIJUN_AUDIO_OP_BT_OFFLOAD_GET_STATE     = 0x0034,
    DIJUN_AUDIO_OP_BT_OFFLOAD_SET_EXT_CFG   = 0x0035,
    /* W47 v2 backward-compatible extensions */
    DIJUN_AUDIO_OP_BT_SET_LEA_EXPERIMENTAL  = 0x0036,
    DIJUN_AUDIO_OP_BT_ISO_SETUP             = 0x0037,
    DIJUN_AUDIO_OP_BT_SET_HFP_AT_BAC        = 0x0038,
    DIJUN_AUDIO_OP_BT_GET_DSP_INFO          = 0x0039,
    /* W47 v3 backward-compatible LHDC V5 Sidecar software encoder bridge */
    DIJUN_AUDIO_OP_BT_LHDCV5_OPEN           = 0x003A,
    DIJUN_AUDIO_OP_BT_LHDCV5_ENCODE         = 0x003B,
    DIJUN_AUDIO_OP_BT_LHDCV5_SET_BITRATE    = 0x003C,
    DIJUN_AUDIO_OP_BT_LHDCV5_CLOSE          = 0x003D,
    DIJUN_AUDIO_OP_BT_LHDCV5_GET_STATE      = 0x003E,

    /* Post-W48 Acoustics, SpatialDap Spatial, Landscape Rotation, Anti-Pop & USB DAC Bit-Perfect */
    DIJUN_AUDIO_OP_SET_AUDIO_PROFILE        = 0x0040,
    DIJUN_AUDIO_OP_GET_AUDIO_PROFILE        = 0x0041,
    DIJUN_AUDIO_OP_PRE_ROUTE_MUTE           = 0x0042,
    DIJUN_AUDIO_OP_GET_USB_DAC_STATE        = 0x0043,

    /* R4P10-W6: Cross-process BT Spatializer (libswspatializeraidl.so) <-> spatial audio effect acoustic mutex */
    DIJUN_AUDIO_OP_SET_SPATIAL_MUTEX        = 0x0044,
    DIJUN_AUDIO_OP_GET_SPATIAL_MUTEX        = 0x0045,

    /* Wave H4 B-11: Flagship Audio Trio (MiSound + Nokia OZO + seaaudio) 2A dual-track */
    DIJUN_AUDIO_OP_MISOUND_SET_CFG          = 0x0050,
    DIJUN_AUDIO_OP_MISOUND_GET_STATE        = 0x0051,
    DIJUN_AUDIO_OP_OZO_SET_CFG              = 0x0052,
    DIJUN_AUDIO_OP_OZO_GET_STATE            = 0x0053,
    DIJUN_AUDIO_OP_OZO_PROCESS_PCM          = 0x0054,
    DIJUN_AUDIO_OP_SEAAUDIO_SET_CFG         = 0x0055,
    DIJUN_AUDIO_OP_SEAAUDIO_GET_STATE       = 0x0056,
    DIJUN_AUDIO_OP_SEAAUDIO_PROCESS_PCM     = 0x0057,
    DIJUN_AUDIO_OP_B11_AB_TELEMETRY         = 0x0058,
};

enum dijun_audio_route_id {
    DIJUN_AUDIO_ROUTE_SPEAKER       = 1, /* XR_TDM7_RX dual CS35L43 */
    DIJUN_AUDIO_ROUTE_EARPIECE      = 2, /* XR_TDM7_RX receiver */
    DIJUN_AUDIO_ROUTE_WIRED_HEADSET = 3, /* fsa4480/hl5281 Type-C analog 4-pole */
    DIJUN_AUDIO_ROUTE_WIRED_HEADPHN = 4, /* fsa4480/hl5281 Type-C analog 3-pole */
    DIJUN_AUDIO_ROUTE_USB_HEADSET   = 5, /* Type-C digital headset / external USB DAC */
    DIJUN_AUDIO_ROUTE_BT_SCO        = 6, /* HFP / SCO */
    DIJUN_AUDIO_ROUTE_BT_A2DP       = 7, /* A2DP (XR_I2S1_RX) */
    DIJUN_AUDIO_ROUTE_DP_AUX        = 8, /* XR_MI2S0_RX DisplayPort LPCM */
    DIJUN_AUDIO_ROUTE_BUILTIN_MIC   = 101,
    DIJUN_AUDIO_ROUTE_BACK_MIC      = 102,
    DIJUN_AUDIO_ROUTE_HEADSET_MIC   = 103,
    DIJUN_AUDIO_ROUTE_USB_MIC       = 104,
    DIJUN_AUDIO_ROUTE_BT_SCO_MIC    = 105,
};

enum dijun_audio_call_mode {
    DIJUN_AUDIO_MODE_NORMAL           = 0,
    DIJUN_AUDIO_MODE_RINGTONE         = 1,
    DIJUN_AUDIO_MODE_IN_CALL          = 2, /* Activates XRING ADSP fk-incall (pcm15/pcm6) */
    DIJUN_AUDIO_MODE_IN_COMMUNICATION = 3, /* Activates VoIP (pcm8) */
};

enum dijun_audio_stream_flags {
    DIJUN_AUDIO_FLAG_NONE             = 0,
    DIJUN_AUDIO_FLAG_LOW_LATENCY      = (1u << 0), /* pcmC0D0p / pcmC0D1c */
    DIJUN_AUDIO_FLAG_PRIMARY          = (1u << 1), /* pcmC0D1p / pcmC0D2c */
    DIJUN_AUDIO_FLAG_INCALL_REC       = (1u << 2), /* pcmC0D15c XRING ADSP bidirectional incall-rec */
    DIJUN_AUDIO_FLAG_USB_BIT_PERFECT  = (1u << 3), /* Direct USB DAC ALSA hw_params bypass 48kHz resampler */
    DIJUN_AUDIO_FLAG_USB_DOP_DSD      = (1u << 4), /* DoP DSD64/128 stream over 24/32-bit USB DAC */
    DIJUN_AUDIO_FLAG_SPATIAL_DAP_SPATIAL    = (1u << 5), /* SpatialDap spatial audio spatial mode active */
    DIJUN_AUDIO_FLAG_OUTDOOR_200      = (1u << 6), /* 200% outdoor vocal boost mode active */
    DIJUN_AUDIO_FLAG_DP_BIT_EXACT     = (1u << 7), /* MOD11-W5: DP-1 MI2S0 raw s16/s24/s32 & up to 8ch LPCM passthrough */
    DIJUN_AUDIO_FLAG_SMARTPA_OK       = (1u << 8), /* libaudioserviceimpl.so + libcrussp.so active */
    DIJUN_AUDIO_FLAG_LIMITER_12DB     = (1u << 9), /* -12 dB speaker coil guard enforced */
    DIJUN_AUDIO_FLAG_VDI_SPEAKER_COND = (1u << 10), /* VDI RenderFrame applied HPF+soft-limiter */
    DIJUN_AUDIO_FLAG_VDI_SPEAKER_HPF  = (1u << 11), /* VDI RenderFrame applied linear HPF */
    DIJUN_AUDIO_FLAG_INCALL_SILENT    = (1u << 12), /* Silent hardware ADSP mix, zero remote beep tone */
    DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP = (1u << 13), /* Single-stage DSP owned cleanly by Sidecar bridge */
    DIJUN_AUDIO_FLAG_VOICE_COMM       = (1u << 14), /* Voice communication uplink mic (captureId 4097 / VOIP) */
    DIJUN_AUDIO_FLAG_MULTICHANNEL     = (1u << 15), /* pcmC0D2p XR_media2 deepbuffer concurrent playback */
    DIJUN_AUDIO_FLAG_USB_NATIVE_DSD   = (1u << 16), /* Explicit Native DSD_U32_BE stream (NEVER auto-selected for PCM) */
    DIJUN_AUDIO_FLAG_POP_GUARD_REOPEN = (1u << 17), /* R3.5.7-C: one-shot OPEN_RENDER flag set by VDI Ring 3 recovery
                                                     * reopen; sidecar resets SpatialDap + arms zero pre-roll + fade-in
                                                     * and never echoes this bit in stream_flags. */
    /* Wave H4 B-11 audio feature active & policy flags (bits 18..21) */
    DIJUN_AUDIO_FLAG_MISOUND_ACTIVE   = (1u << 18),
    DIJUN_AUDIO_FLAG_OZO_ACTIVE       = (1u << 19),
    DIJUN_AUDIO_FLAG_SEAAUDIO_ACTIVE  = (1u << 20),
    DIJUN_AUDIO_FLAG_B11_SEEDED_PREFER = (1u << 21),
};

enum dijun_sound_effect_mode {
    DIJUN_SOUND_MODE_ORIGINAL = 0, /* Pure Hi-Fi bit-transparent pass-through */
    DIJUN_SOUND_MODE_SPATIAL_DAP    = 1, /* HyperOS SpatialDap spatial audio Spatial (libswdapaidl.so + fallback) */
};

#define DIJUN_AUDIO_RING_MAGIC         0x444A4152u /* "DJAR" */
#define DIJUN_AUDIO_DEFAULT_RING_FRAMES 4096u      /* 4096 frames */
#define DIJUN_AUDIO_SHM_HEADER_BYTES   128u

/* Shared lock-free SPSC ring header placed at offset 0 of the SCM_RIGHTS memfd.
 * Interleaved PCM frames (S16_LE, S24_3LE, S24_LE, or S32_LE per bytes_per_frame)
 * follow immediately at byte offset 128.
 */
struct dijun_audio_shm_ring {
    uint32_t magic;            /* DIJUN_AUDIO_RING_MAGIC */
    uint32_t version;          /* 1 */
    uint32_t sample_rate;      /* 8000..384000 */
    uint32_t channels;         /* 1..2 (or 1..8 on DP_AUX bit-exact) */
    uint32_t bytes_per_frame;  /* 2..8 (or up to 32 on DP_AUX 8ch s32le) */
    uint32_t capacity_frames;  /* power-of-two frames (e.g. 4096) */
    uint32_t stream_flags;     /* enum dijun_audio_stream_flags */
    uint32_t route_id;         /* active enum dijun_audio_route_id */
    /* Cacheline 1 (offset 64): producer/consumer monotonic frame counters */
    uint8_t  pad0[32];
    volatile uint64_t write_frames;    /* atomic monotonic frames produced */
    volatile uint64_t read_frames;     /* atomic monotonic frames consumed */
    volatile uint64_t total_clipped;   /* cumulative samples clamped by -12 dB guard */
    volatile uint32_t peak_abs_s16;    /* observed post-guard peak [0..32767] */
    volatile uint32_t xrun_count;      /* underrun/overrun counter */
    uint8_t  pad1[32];
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_audio_shm_ring) == 128, "shm ring header must be 128 bytes");
#endif

struct dijun_audio_status_resp {
    uint32_t backend_ready;
    uint32_t smartpa_protected; /* 1 iff libaudioserviceimpl.so + libcrussp.so active */
    uint32_t capture_ready;
    uint32_t call_mode;         /* enum dijun_audio_call_mode */
    uint32_t active_out_route;
    uint32_t active_in_route;
    uint32_t fk_incall_active;  /* 1 iff fk-incall DAI active */
    uint32_t mic_muted;
};

struct dijun_audio_open_req {
    uint32_t sample_rate;
    uint32_t channels;
    uint32_t bit_width;         /* 16 / 24 / 32 (0 => 16) */
    uint32_t stream_flags;
    uint32_t initial_route;
    uint32_t ring_frames;
};

struct dijun_audio_open_resp {
    uint32_t stream_id;
    uint32_t pcm_device_id;     /* XRING FE PCM id (0=ull, 1=primary, 2=cap, 15=incall-rec, 0x100+card=USB DAC) */
    uint32_t ring_bytes;        /* total memfd mmap size */
    uint32_t capacity_frames;
    uint32_t stream_flags;
};

struct dijun_audio_stream_cmd {
    uint32_t stream_id;
    uint32_t arg_u32;           /* volume_q20 (0..1000000), mute (0/1), frame_count, etc. */
};

struct dijun_audio_xfer_resp {
    uint32_t processed_frames;
    uint32_t avail_frames;
    uint64_t total_frames;
};

struct dijun_audio_route_req {
    uint32_t route_id;
    uint32_t call_mode;
};

/* Post-W48 Audio Profile Control & Telemetry (0x0040..0x0043) */
struct dijun_audio_profile_cfg {
    uint32_t speaker_full_power;  /* 1=restore 18dB/409 + 28000/18860 when SmartPA+CAL_R valid */
    uint32_t outdoor_boost_200;   /* 0=normal, 1=200% outdoor vocal boost (800Hz..3.5kHz) */
    uint32_t sound_mode;          /* enum dijun_sound_effect_mode: 0=original, 1=spatial_dap */
    uint32_t auto_rotate_lr;      /* 1=enable 180-deg landscape L/R pre-crossover swap */
    uint32_t rotation_deg;        /* 0 / 90 / 180 / 270 */
    uint32_t usb_dac_bit_perfect; /* 1=bypass 48kHz resampling & DSP on external USB DAC */
    uint32_t usb_dac_dop_dsd;     /* 1=enable DoP DSD64/128 passthrough on USB DAC */
    uint32_t headset_mute_ramp_ms;/* default 15 ms pre-mute anti-pop ramp (0..100 ms) */
    uint32_t spatial_dap_engine_state;  /* read-only: 0=bypass, 1=libswdapaidl, 2=builtin_spatial */
    uint32_t active_b_amp_gain;   /* read-only: effective Bottom CS35L43 Amp Gain (10/15/18) */
    uint32_t active_t_amp_gain;   /* read-only: effective Top CS35L43 Amp Gain (10/13/18) */
    uint32_t active_b_dig_vol;    /* read-only: effective Bottom Digital PCM Vol (401/409) */
    uint32_t active_t_dig_vol;    /* read-only: effective Top Digital PCM Vol (393/409) */
    uint32_t calr_valid;          /* read-only: 1 iff CS35L43 CAL_R verified in [6500..14000] */
    uint32_t lr_swapped_active;   /* read-only: 1 iff landscape 270-deg L/R swap active */
    uint32_t spatial_dap_dax3_profile;  /* Contract B: 0=OFF, 1=DYNAMIC(dsp0), 2=MOVIE(dsp1), 3=MUSIC(dsp2), 4=VOICE(dsp3) */
} __attribute__((packed));

struct dijun_audio_preroute_mute_req {
    uint32_t ramp_ms;             /* default 15 ms */
    uint32_t next_route_id;       /* target enum dijun_audio_route_id */
    uint32_t flags;               /* bit0=1: mute before switch, bit0=0: unmute fade-in */
    uint32_t reserved;
} __attribute__((packed));

struct dijun_usb_dac_state_resp {
    uint32_t connected;           /* 1 iff external snd-usb-audio DAC card >= 1 detected */
    int32_t  card_idx;            /* ALSA card index (>= 1) or -1 */
    uint32_t bit_perfect_active;  /* 1 iff stream running in Bit-Perfect hardware passthrough */
    uint32_t active_rate_hz;      /* hardware configured sample rate (44100..384000) */
    uint32_t active_bits;         /* 16 / 24 / 32 */
    uint32_t active_alsa_fmt;     /* SNDRV_PCM_FORMAT_* (2=S16_LE, 6=S24_LE, 10=S32_LE, 32=S24_3LE, 52=DSD_U32_BE) */
    uint32_t dop_dsd_active;      /* 0=PCM, 64=DSD64 DoP, 128=DSD128 DoP, 256=Native DSD */
    uint32_t supported_rate_mask; /* bitmask of DIJUN_DAC_RATE_* */
    uint32_t supported_fmt_mask;  /* bitmask of DIJUN_DAC_FMT_* */
    uint32_t max_rate_hz;         /* highest probed hardware rate */
    char     card_name[48];       /* USB DAC product name */
    char     usb_id[16];          /* VID:PID string */
} __attribute__((packed));

#define DIJUN_SPAT_MUTEX_FLAG_FORCE_CLEAR (1u << 0)

struct dijun_audio_spatial_mutex_cfg {
    uint32_t dax3_spatial_bypass; /* 1=BT spatializer active -> bypass spatial audio effect to avoid double virtualization */
    uint32_t spatial_active;      /* 1=isolated dijun_spatializer_worker rendering active */
    uint32_t head_tracking_active;/* 1=dynamic head tracking active */
    uint32_t bt_codec_type;       /* enum dijun_bt_offload_codec_type (LDAC/LHDC_V5/AAC/SBC) */
    uint32_t owner_pid;           /* isolated worker PID or VDI PID (0=auto from SO_PEERCRED) */
    uint32_t mutex_transitions;   /* read-only: monotonic count of spatial audio effect bypass state transitions */
    uint32_t active_out_route;    /* read-only: current active output route */
    uint32_t flags;               /* bit0=1: force_clear on unplug/teardown */
} __attribute__((packed));

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_audio_profile_cfg) == 64, "audio profile cfg must be 64B");
_Static_assert(sizeof(struct dijun_audio_preroute_mute_req) == 16, "preroute mute req must be 16B");
_Static_assert(sizeof(struct dijun_usb_dac_state_resp) == 104, "usb dac state resp must be 104B");
_Static_assert(sizeof(struct dijun_audio_spatial_mutex_cfg) == 32, "spatial mutex cfg must be 32B");
#endif

/* ---------------- Wave H4 B-11 Flagship Audio Trio (0x0050..0x0058) ---------------- */

enum dijun_b11_track_mode {
    DIJUN_B11_TRACK_AUTO        = 0, /* Prefer Track B when SEEDED assets valid; auto-fallback to Track A */
    DIJUN_B11_TRACK_FORCE_OPEN  = 1, /* Force Track A pure open-source DSP (CLEAN or A/B baseline) */
    DIJUN_B11_TRACK_FORCE_SEED  = 2, /* Force Track B private bridge (returns -ENOENT if assets missing) */
};

#define DIJUN_B11_ACTIVE_TRACK_OFF   0u
#define DIJUN_B11_ACTIVE_TRACK_A     1u
#define DIJUN_B11_ACTIVE_TRACK_B     2u

/* MiSound enable_mask bits */
#define DIJUN_MISOUND_EN_TGEQ        (1u << 0)
#define DIJUN_MISOUND_EN_TECP_AGE    (1u << 1)
#define DIJUN_MISOUND_EN_TECP_CUSTOM (1u << 2)
#define DIJUN_MISOUND_EN_TSID        (1u << 3)
#define DIJUN_MISOUND_EN_SPK_PEQ     (1u << 4)

/* OZO flags bits */
#define DIJUN_OZO_FLAG_ENABLE        (1u << 0)
#define DIJUN_OZO_FLAG_BYPASS        (1u << 1)
#define DIJUN_OZO_FLAG_WNR           (1u << 2)
#define DIJUN_OZO_FLAG_NS            (1u << 3)
#define DIJUN_OZO_FLAG_NS_SMART      (1u << 4)
#define DIJUN_OZO_FLAG_FOCUS         (1u << 5)
#define DIJUN_OZO_FLAG_AGC_USER      (1u << 6)

/* Mandatory bit-exact bypass mask for MiSound / post-processing render DSP */
#define DIJUN_AUDIO_BIT_EXACT_BYPASS_MASK \
    (DIJUN_AUDIO_FLAG_USB_BIT_PERFECT | DIJUN_AUDIO_FLAG_USB_DOP_DSD | \
     DIJUN_AUDIO_FLAG_USB_NATIVE_DSD  | DIJUN_AUDIO_FLAG_DP_BIT_EXACT)

/* Maximum inline PCM payload bytes for 0x0054 / 0x0057 (960 frames * 2ch * 4B = 7680B <= 65536) */
#define DIJUN_B11_MAX_INLINE_PCM_BYTES 8192u

struct dijun_misound_cfg_v1 {
    uint32_t version;           /* = 1 */
    uint32_t enable_mask;       /* DIJUN_MISOUND_EN_* */
    uint32_t age_preset;        /* 0=off, 1=<30(6.5k/+5.5dB), 2=30-60(6k/+6dB), 3=>60(4k/+8dB) */
    uint32_t headset_type;      /* Aligned with MISOUND_PARAM_HEADSET_TYPE */
    float    tgeq_db[10];       /* 10-band graphic EQ [-6, +6] dB */
    float    tecp_left_db[6];   /* 250/500/1k/2k/4k/8k Hz left ear compensation */
    float    tecp_right_db[6];  /* 250/500/1k/2k/4k/8k Hz right ear compensation */
    float    tsid_db[6];        /* [0..2]: 300-3000Hz; [3..5]: 500-5000Hz */
} __attribute__((packed));

struct dijun_misound_state_v1 {
    uint32_t version;           /* = 1 */
    uint32_t active;            /* 1 if any MiSound DSP stage enabled */
    uint64_t frames_processed;
    uint64_t frames_bypassed;
    uint64_t config_gen;
    struct dijun_misound_cfg_v1 cfg;
} __attribute__((packed));

struct dijun_ozo_cfg_v1 {
    uint32_t version;           /* = 1 */
    uint32_t track_mode;        /* enum dijun_b11_track_mode */
    uint32_t flags;             /* DIJUN_OZO_FLAG_* */
    uint32_t sector_id;         /* default 0 */
    float    zoom_gain;         /* [0.0, 5.0] -> ('focC','focg') */
    float    focus_azimuth;     /* [-180.0, +180.0] -> ('focC','foca') */
    float    focus_elevation;   /* [-90.0, +90.0] -> ('focC','foce') */
    float    focus_width;       /* ('focC','focw') */
    float    focus_height;      /* ('focC','foch') */
    float    agc_usergain;      /* [-1.0, +1.0] -> ('choC','chcg') */
    float    ns_gain;           /* ('ansC','ansg') */
    uint32_t reserved;
} __attribute__((packed));

struct dijun_ozo_state_v1 {
    uint32_t version;           /* = 1 */
    uint32_t active_track;      /* DIJUN_B11_ACTIVE_TRACK_* */
    uint32_t lib_loaded;        /* 1 iff libozoaudio.so loaded in audio.v1 */
    uint32_t license_loaded;    /* 1 iff legal ozosdk.license loaded via setLicense() */
    uint32_t fallback_count;
    uint32_t wnr_active;
    uint32_t focus_active;
    int32_t  last_err;
    uint64_t frames_processed;
    uint64_t frames_fallback;
    uint32_t last_frame_us;
    uint32_t rtf_q16;           /* Real-Time Factor * 65536 */
    uint32_t wind_conf_q16;     /* Wind noise confidence [0..65536] */
    uint32_t reserved;
} __attribute__((packed));

struct dijun_seaaudio_cfg_v1 {
    uint32_t version;           /* = 1 */
    uint32_t track_mode;        /* enum dijun_b11_track_mode */
    uint32_t enable;            /* 0/1 */
    uint32_t sample_rate;       /* 8000/16000/24000/32000/44100/48000 */
    uint32_t channels;          /* 1 or 2 */
    uint32_t bit_width_flags;   /* 16/24/32 or 0x10020 (F32) */
    uint32_t backend_pref;      /* 0=AUTO, 1=CPU, 2=GPU, 3=NPU */
    uint32_t reserved;
} __attribute__((packed));

struct dijun_seaaudio_state_v1 {
    uint32_t version;           /* = 1 */
    uint32_t active_track;      /* DIJUN_B11_ACTIVE_TRACK_* */
    uint32_t worker_alive;      /* 1 iff seaaudio.v1 worker reachable */
    uint32_t worker_pid;
    uint32_t lib_loaded;
    uint32_t model_loaded;
    uint32_t backend_active;    /* 0=OFF, 1=CPU, 2=GPU, 3=NPU */
    int32_t  last_err;
    uint64_t frames_processed;
    uint64_t frames_fallback;
    uint32_t fallback_count;
    uint32_t last_frame_us;
    uint32_t rtf_q16;
    uint32_t rss_kib;
} __attribute__((packed));

struct dijun_b11_pcm_req_hdr {
    uint32_t sample_rate;
    uint32_t channels;
    uint32_t frames;
    uint32_t bit_width_flags;   /* 16 / 24 / 32 or 0x10020 (F32) */
    uint32_t track_mode;        /* enum dijun_b11_track_mode */
    uint32_t flags;             /* bit0=1: SCM_RIGHTS memfd[0] carries in/out PCM */
} __attribute__((packed));

struct dijun_b11_pcm_resp_hdr {
    uint32_t frames;
    uint32_t channels;
    uint32_t active_track;      /* DIJUN_B11_ACTIVE_TRACK_* */
    uint32_t fallback_triggered;/* 1 if Track B failed and Track A served frame */
    uint32_t proc_us;
    uint32_t status_flags;
} __attribute__((packed));

struct dijun_b11_ab_telemetry_v1 {
    uint32_t version;           /* = 1 */
    uint32_t active_flags;      /* DIJUN_AUDIO_FLAG_MISOUND/OZO/SEAAUDIO/SEEDED_PREFER */
    uint64_t misound_frames;
    uint64_t misound_bypassed;
    uint64_t ozo_track_a_frames;
    uint64_t ozo_track_b_frames;
    uint32_t ozo_fallbacks;
    uint32_t ozo_last_us_a;
    uint32_t ozo_last_us_b;
    uint32_t ozo_rtf_q16_b;
    uint32_t ozo_rms_q16_a;
    uint32_t ozo_rms_q16_b;
    uint64_t sea_track_a_frames;
    uint64_t sea_track_b_frames;
    uint32_t sea_fallbacks;
    uint32_t sea_last_us_a;
    uint32_t sea_last_us_b;
    uint32_t sea_rtf_q16_b;
    uint32_t sea_rms_q16_a;
    uint32_t sea_rms_q16_b;
    uint32_t sea_worker_restarts;
    uint32_t sea_worker_alive;
    uint32_t misound_last_us;
    uint32_t misound_rms_q16;
    uint32_t sea_rss_kib;
    uint32_t reserved;
} __attribute__((packed));

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_misound_cfg_v1) == 128, "misound_cfg_v1 size");
_Static_assert(sizeof(struct dijun_misound_state_v1) == 160, "misound_state_v1 size");
_Static_assert(sizeof(struct dijun_ozo_cfg_v1) == 48, "ozo_cfg_v1 size");
_Static_assert(sizeof(struct dijun_ozo_state_v1) == 64, "ozo_state_v1 size");
_Static_assert(sizeof(struct dijun_seaaudio_cfg_v1) == 32, "seaaudio_cfg_v1 size");
_Static_assert(sizeof(struct dijun_seaaudio_state_v1) == 64, "seaaudio_state_v1 size");
_Static_assert(sizeof(struct dijun_b11_pcm_req_hdr) == 24, "b11_pcm_req_hdr size");
_Static_assert(sizeof(struct dijun_b11_pcm_resp_hdr) == 24, "b11_pcm_resp_hdr size");
_Static_assert(sizeof(struct dijun_b11_ab_telemetry_v1) == 128, "b11_ab_telemetry_v1 size");
#endif

/* ---------------- W47 BT Audio Offload v2/v3 Contract (A2DP + HFP-SWB/LC3 + ASHA + LEA + LHDC V5) ---------------- */
#include "bt_audio_offload_abi.h"

/* Mandatory -12.00 dB peak limiter for dual CS35L43 speaker protection when not
 * routed through verified libaudioserviceimpl.so + libcrussp.so SmartPA DSP protection.
 * Scale factor: 10^(-12/20) = 0.25118864 -> Q15 = 8231 (8231 / 32768 = 0.251190, peak <= 8231).
 */
#define DIJUN_SMARTPA_FALLBACK_Q15     8231
#define DIJUN_SMARTPA_FALLBACK_MAX_S16 8231

static inline uint64_t dijun_audio_apply_minus12db_guard_s16(
    int16_t *samples, size_t sample_count, uint32_t *out_peak)
{
    uint64_t clamped = 0;
    uint32_t peak = 0;
    for (size_t i = 0; i < sample_count; i++) {
        int32_t s = samples[i];
        int32_t scaled = (s * DIJUN_SMARTPA_FALLBACK_Q15) >> 15;
        if (scaled > DIJUN_SMARTPA_FALLBACK_MAX_S16) {
            scaled = DIJUN_SMARTPA_FALLBACK_MAX_S16;
            clamped++;
        } else if (scaled < -DIJUN_SMARTPA_FALLBACK_MAX_S16) {
            scaled = -DIJUN_SMARTPA_FALLBACK_MAX_S16;
            clamped++;
        }
        if (s != scaled) {
            clamped++;
        }
        int32_t mag = scaled < 0 ? -scaled : scaled;
        if ((uint32_t)mag > peak) peak = (uint32_t)mag;
        samples[i] = (int16_t)scaled;
    }
    if (out_peak) *out_peak = peak;
    return clamped;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_SIDECAR_PROTOCOL_H */
