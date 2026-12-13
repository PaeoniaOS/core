/* SPDX-License-Identifier: Apache-2.0
 * bt_audio_offload_abi.h - Backward-compatible versioned Sidecar IPC ABI (v2/v3 + Post-W48 Grand Slam):
 *   1. W47 A2DP Hardware Offload (SessionType=2: SBC / AAC / LDAC)
 *   2. W47 HFP mSBC (16kHz) & SWB LC3 (32kHz) Hardware Offload (SessionType=14) & SW (12/13)
 *      with donor .115 AT+BAC / LC3_ASYMMETRY / LC3_ANTIJAM parameter pass-through
 *   3. W47 ASHA Hearing Aid (SessionType=3: 16kHz/24kHz PCM over BLE L2CAP CoC)
 *   4. W47 Experimental LE Audio LC3 Offload (SessionType=6/7/9, 14 OS4 LC3 profiles + ISO 0x05)
 *   5. W47 v3 + Post-W48 Grand Slam: Native HiResBt LHDC V5 (0x053A / 0x4C35) + Huawei L2HC (0x027D / 0x4C37)
 *      + Sony LDAC (0x012D / 0x00AA) + LC3 + AAC + SBC unified AVDTP IE negotiation & RTP framing.
 *
 * Strictly preserves ALL W47 struct sizes (64B codec_cfg, 64B state_resp, 256B ext_cfg_req,
 * 64B lhdcv5_state_resp, 64B dsp_info_resp) and existing opcodes (0x0030..0x003E).
 */
#ifndef BT_AUDIO_OFFLOAD_ABI_H
#define BT_AUDIO_OFFLOAD_ABI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_BT_OFFLOAD_ABI_VER            2u
#define DIJUN_BT_OFFLOAD_DEFAULT_TIMEOUT_MS 500u
#define DIJUN_BT_OFFLOAD_MIN_TIMEOUT_MS     10u
#define DIJUN_BT_OFFLOAD_MAX_TIMEOUT_MS     5000u

#define DIJUN_BT_LEA_EXP_CONF_DEFAULT "/data/vendor/dijun/bt_lea_experimental.conf"

/* Exact OS4.0.5.0 SessionType values verified in android.hardware.bluetooth.audio-impl.so:0x1033c */
enum dijun_bt_offload_session_type {
    DIJUN_BT_SESS_UNKNOWN                         = 0,
    DIJUN_BT_SESS_A2DP_SW_ENC                     = 1,
    DIJUN_BT_SESS_A2DP_HW_OFFLOAD_ENC             = 2,
    DIJUN_BT_SESS_HEARING_AID_SW_ENC              = 3,  /* ASHA HearingAidAudioProvider */
    DIJUN_BT_SESS_LE_AUDIO_SW_ENC                 = 4,
    DIJUN_BT_SESS_LE_AUDIO_SW_DEC                 = 5,
    DIJUN_BT_SESS_LE_AUDIO_HW_OFFLOAD_ENC         = 6,  /* Experimental LE Audio Unicast TX */
    DIJUN_BT_SESS_LE_AUDIO_HW_OFFLOAD_DEC         = 7,  /* Experimental LE Audio Unicast RX */
    DIJUN_BT_SESS_LE_AUDIO_BCAST_SW_ENC           = 8,
    DIJUN_BT_SESS_LE_AUDIO_BCAST_HW_OFFLOAD_ENC   = 9,  /* Experimental LE Audio Broadcast */
    DIJUN_BT_SESS_A2DP_SW_DEC                     = 10,
    DIJUN_BT_SESS_A2DP_HW_OFFLOAD_DEC             = 11,
    DIJUN_BT_SESS_HFP_SW_ENC                      = 12, /* HFP SW Output (8/16/32kHz MONO 7.5ms) */
    DIJUN_BT_SESS_HFP_SW_DEC                      = 13, /* HFP SW Input  (8/16/32kHz MONO 7.5ms) */
    DIJUN_BT_SESS_HFP_HW_OFFLOAD                  = 14, /* HFP HW Offload (CVSD / mSBC / LC3 SWB) */
};

/* Exact OS4.0.5.0 CodecType values (1..9) + W47 HFP/ASHA/LHDC V5/L2HC logical extensions (10..15) */
enum dijun_bt_offload_codec_type {
    DIJUN_BT_CODEC_UNKNOWN      = 0,
    DIJUN_BT_CODEC_SBC          = 1,
    DIJUN_BT_CODEC_AAC          = 2,
    DIJUN_BT_CODEC_APTX         = 3,
    DIJUN_BT_CODEC_APTX_HD      = 4,
    DIJUN_BT_CODEC_LDAC         = 5,
    DIJUN_BT_CODEC_LC3_RESERVED = 6, /* Backward-compat alias for LC3 */
    DIJUN_BT_CODEC_LC3          = 6, /* OS4 AIDL V4 CodecType::LC3 */
    DIJUN_BT_CODEC_OPUS         = 9,
    /* W47 v2 extensions for ASHA PCM and HFP NB/WBS/SWB */
    DIJUN_BT_CODEC_PCM          = 10, /* ASHA / HFP SW PCM */
    DIJUN_BT_CODEC_HFP_CVSD     = 11, /* HFP 8 kHz NB (CodecId::Core 0x02) */
    DIJUN_BT_CODEC_HFP_MSBC     = 12, /* HFP 16 kHz WBS (CodecId::Core 0x05) */
    DIJUN_BT_CODEC_HFP_LC3_SWB  = 13, /* HFP 32 kHz SWB (CodecId::Core 0x06) */
    /* W47 v3 extension for HiResBt LHDC V5 Sidecar software encoder */
    DIJUN_BT_CODEC_LHDC_V5      = 14, /* HiResBt 0x053A / 0x4C35 */
    /* Post-W48 Grand Slam logical codec entry for Huawei L2HC (0x027D / 0x4C37) */
    DIJUN_BT_CODEC_L2HC         = 15, /* Huawei 0x027D / 0x4C37 */
};

/* Bluetooth SIG Core Assigned Numbers §2.11 / OS4 AIDL V4 CodecId::Core */
enum dijun_bt_hfp_core_codec_id {
    DIJUN_BT_CORE_CODEC_CVSD = 0x02,
    DIJUN_BT_CORE_CODEC_MSBC = 0x05,
    DIJUN_BT_CORE_CODEC_LC3  = 0x06,
};

enum dijun_bt_offload_state {
    DIJUN_BT_OFFLOAD_STATE_IDLE        = 0,
    DIJUN_BT_OFFLOAD_STATE_ACTIVE      = 1,
    DIJUN_BT_OFFLOAD_STATE_SUSPENDED   = 2,
    DIJUN_BT_OFFLOAD_STATE_FALLBACK_SW = 3,
};

enum dijun_bt_offload_fallback_reason {
    DIJUN_BT_FALLBACK_NONE              = 0,
    DIJUN_BT_FALLBACK_INVALID_CODEC     = 1,
    DIJUN_BT_FALLBACK_BINDER_UNAVAIL    = 2,
    DIJUN_BT_FALLBACK_OPEN_PROVIDER_ERR = 3,
    DIJUN_BT_FALLBACK_START_SESSION_ERR = 4,
    DIJUN_BT_FALLBACK_UPDATE_CFG_ERR    = 5,
    DIJUN_BT_FALLBACK_ADSP_TIMEOUT      = 6,
    DIJUN_BT_FALLBACK_IN_CALL_BUSY      = 7,
    DIJUN_BT_FALLBACK_LE_AUDIO_RESERVED = 8,
    DIJUN_BT_FALLBACK_CLIENT_DISCONNECT = 9,
    DIJUN_BT_FALLBACK_ISO_PATH_ERR      = 10,
    DIJUN_BT_FALLBACK_HFP_SW_MSBC       = 11,
    DIJUN_BT_FALLBACK_ASHA_SW_PCM       = 12,
    DIJUN_BT_FALLBACK_LHDCV5_ERR        = 13,
};

/* SBC ChannelMode (OS4 libaudioserviceimpl.so:0x23eac0: 1..3=stereo, 4=mono) */
enum dijun_bt_sbc_channel_mode {
    DIJUN_BT_SBC_CH_UNKNOWN      = 0,
    DIJUN_BT_SBC_CH_JOINT_STEREO = 1,
    DIJUN_BT_SBC_CH_STEREO       = 2,
    DIJUN_BT_SBC_CH_DUAL         = 3,
    DIJUN_BT_SBC_CH_MONO         = 4,
};

/* SBC Allocation Method (OS4 AIDL V4 SbcAllocMethod) */
enum dijun_bt_sbc_alloc_method {
    DIJUN_BT_SBC_ALLOC_SNR      = 0,
    DIJUN_BT_SBC_ALLOC_LOUDNESS = 1,
};

/* AAC ObjectType (OS4 AIDL V4 AacObjectType) */
enum dijun_bt_aac_object_type {
    DIJUN_BT_AAC_OBJ_MPEG2_LC       = 0,
    DIJUN_BT_AAC_OBJ_MPEG4_LC       = 1,
    DIJUN_BT_AAC_OBJ_MPEG4_LTP      = 2,
    DIJUN_BT_AAC_OBJ_MPEG4_SCALABLE = 3,
};

/* AAC ChannelMode (OS4 libaudioserviceimpl.so:0x23e958: 1=mono, 2=stereo) */
enum dijun_bt_aac_channel_mode {
    DIJUN_BT_AAC_CH_UNKNOWN = 0,
    DIJUN_BT_AAC_CH_MONO    = 1,
    DIJUN_BT_AAC_CH_STEREO  = 2,
};

/* LDAC ChannelMode (OS4 libaudioserviceimpl.so:0x23ebc4: 1=stereo, 2=dual, 3=mono) */
enum dijun_bt_ldac_channel_mode {
    DIJUN_BT_LDAC_CH_UNKNOWN = 0,
    DIJUN_BT_LDAC_CH_STEREO  = 1,
    DIJUN_BT_LDAC_CH_DUAL    = 2,
    DIJUN_BT_LDAC_CH_MONO    = 3,
};

/* LDAC QualityIndex (OS4 AIDL V4 LdacQualityIndex) */
enum dijun_bt_ldac_quality {
    DIJUN_BT_LDAC_Q_HIGH     = 0,
    DIJUN_BT_LDAC_Q_MID      = 1,
    DIJUN_BT_LDAC_Q_LOW      = 2,
    DIJUN_BT_LDAC_Q_ABR      = 3,
};

/* LC3 / PCM ChannelMode (OS4 libaudioserviceimpl.so:0x2472e0: 1=MONO, 2=STEREO, 3=DUAL_MONO) */
enum dijun_bt_lc3_channel_mode {
    DIJUN_BT_LC3_CH_UNKNOWN   = 0,
    DIJUN_BT_LC3_CH_MONO      = 1,
    DIJUN_BT_LC3_CH_STEREO    = 2,
    DIJUN_BT_LC3_CH_DUAL_MONO = 3,
};

/* Audio channel allocation bitmasks (Bluetooth Assigned Numbers) */
#define DIJUN_BT_LOC_MONO        0x00000000u
#define DIJUN_BT_LOC_FRONT_LEFT  0x00000001u
#define DIJUN_BT_LOC_FRONT_RIGHT 0x00000002u
#define DIJUN_BT_LOC_STEREO      (DIJUN_BT_LOC_FRONT_LEFT | DIJUN_BT_LOC_FRONT_RIGHT)

/* Feature / behavior flags in dijun_bt_offload_codec_cfg.flags */
#define DIJUN_BT_OFFLOAD_FLAG_SCMS_T            (1u << 0)
#define DIJUN_BT_OFFLOAD_FLAG_LOW_LATENCY       (1u << 1)
#define DIJUN_BT_OFFLOAD_FLAG_LE_AUDIO          (1u << 2)
#define DIJUN_BT_OFFLOAD_FLAG_LEA_EXPERIMENTAL  (1u << 3) /* Explicit opt-in for experimental LEA LC3 */
#define DIJUN_BT_OFFLOAD_FLAG_HFP_NREC          (1u << 4) /* HFP Noise Reduction / Echo Cancel */
#define DIJUN_BT_OFFLOAD_FLAG_HFP_CTRL_CODEC    (1u << 5) /* HFP Controller/ADSP HW Codec */
#define DIJUN_BT_OFFLOAD_FLAG_HFP_LC3_ASYMMETRY (1u << 6) /* Donor .115 AT+BAC LC3_ASYMMETRY */
#define DIJUN_BT_OFFLOAD_FLAG_HFP_LC3_ANTIJAM   (1u << 7) /* Donor .115 AT+BAC LC3_ANTIJAM */
#define DIJUN_BT_OFFLOAD_FLAG_ASHA_BINAURAL     (1u << 8) /* ASHA binaural L+R synced stream */
#define DIJUN_BT_OFFLOAD_FLAG_ISO_DATA_PATH     (1u << 9) /* Enable btmtk HCI_ISO_PKT 0x05 control */
#define DIJUN_BT_OFFLOAD_FLAG_LEA_VOICE_CTX     (1u << 10)/* Conversational LE Audio (allowed in call) */

/* HFP call direction bitmask */
#define DIJUN_BT_HFP_DIR_RX     (1u << 0) /* Downlink -> XR_I2S1_RX */
#define DIJUN_BT_HFP_DIR_TX     (1u << 1) /* Uplink   <- XR_I2S1_TX */
#define DIJUN_BT_HFP_DIR_DUPLEX (DIJUN_BT_HFP_DIR_RX | DIJUN_BT_HFP_DIR_TX)

/* ASHA side bitmask */
#define DIJUN_BT_ASHA_SIDE_LEFT     (1u << 0)
#define DIJUN_BT_ASHA_SIDE_RIGHT    (1u << 1)
#define DIJUN_BT_ASHA_SIDE_BINAURAL (DIJUN_BT_ASHA_SIDE_LEFT | DIJUN_BT_ASHA_SIDE_RIGHT)

/* 14 OS4.0.5.0 standard LC3 profiles (from /vendor/etc/le_audio_codec_capabilities.xml:322-335) */
#define DIJUN_BT_LC3_PROFILE_COUNT 14u

struct dijun_bt_lc3_profile_desc {
    uint8_t  profile_id;        /* 1..14 */
    uint8_t  blocks_per_sdu;    /* 1 */
    uint16_t octets_per_frame;  /* 26..155 */
    uint32_t sample_rate_hz;    /* 8000..48000 */
    uint32_t frame_duration_us; /* 7500 or 10000 */
    uint32_t bitrate_bps;       /* nominal per-channel bps */
    const char *name;           /* "LC3_8k_1".."LC3_48k_6" */
};

static inline const struct dijun_bt_lc3_profile_desc *dijun_bt_lc3_get_profile(uint8_t profile_id) {
    static const struct dijun_bt_lc3_profile_desc k_profiles[DIJUN_BT_LC3_PROFILE_COUNT] = {
        {  1u, 1u,  26u,  8000u,  7500u,  27733u, "LC3_8k_1"  },
        {  2u, 1u,  30u,  8000u, 10000u,  24000u, "LC3_8k_2"  },
        {  3u, 1u,  30u, 16000u,  7500u,  32000u, "LC3_16k_1" },
        {  4u, 1u,  40u, 16000u, 10000u,  32000u, "LC3_16k_2" },
        {  5u, 1u,  45u, 24000u,  7500u,  48000u, "LC3_24k_1" },
        {  6u, 1u,  60u, 24000u, 10000u,  48000u, "LC3_24k_2" },
        {  7u, 1u,  60u, 32000u,  7500u,  64000u, "LC3_32k_1" },
        {  8u, 1u,  80u, 32000u, 10000u,  64000u, "LC3_32k_2" },
        {  9u, 1u,  75u, 48000u,  7500u,  80000u, "LC3_48k_1" },
        { 10u, 1u, 100u, 48000u, 10000u,  80000u, "LC3_48k_2" },
        { 11u, 1u,  90u, 48000u,  7500u,  96000u, "LC3_48k_3" },
        { 12u, 1u, 120u, 48000u, 10000u,  96000u, "LC3_48k_4" },
        { 13u, 1u, 117u, 48000u,  7500u, 124800u, "LC3_48k_5" },
        { 14u, 1u, 155u, 48000u, 10000u, 124000u, "LC3_48k_6" },
    };
    if (profile_id < 1u || profile_id > DIJUN_BT_LC3_PROFILE_COUNT) return NULL;
    return &k_profiles[profile_id - 1u];
}

static inline uint8_t dijun_bt_lc3_match_profile(uint32_t sample_rate_hz,
                                                 uint32_t frame_duration_us,
                                                 uint16_t octets_per_frame) {
    for (uint8_t i = 1u; i <= DIJUN_BT_LC3_PROFILE_COUNT; i++) {
        const struct dijun_bt_lc3_profile_desc *p = dijun_bt_lc3_get_profile(i);
        if (p && p->sample_rate_hz == sample_rate_hz &&
            p->frame_duration_us == frame_duration_us &&
            p->octets_per_frame == octets_per_frame) {
            return i;
        }
    }
    return 0u;
}

struct dijun_bt_offload_sbc_cfg {
    uint32_t sample_rate_hz;  /* 44100 / 48000 / 32000 / 16000 */
    uint8_t  channel_mode;    /* enum dijun_bt_sbc_channel_mode */
    uint8_t  num_subbands;    /* 4 or 8 */
    uint8_t  block_length;    /* 4, 8, 12, or 16 */
    uint8_t  alloc_method;    /* enum dijun_bt_sbc_alloc_method */
    uint8_t  bits_per_sample; /* 16 / 24 / 32 */
    uint8_t  pad0[3];
    uint32_t min_bitpool;     /* 2..250 */
    uint32_t max_bitpool;     /* min_bitpool..250 */
} __attribute__((packed));

struct dijun_bt_offload_aac_cfg {
    uint32_t sample_rate_hz;  /* 44100 / 48000 / 88200 / 96000 */
    uint8_t  object_type;     /* enum dijun_bt_aac_object_type */
    uint8_t  channel_mode;    /* enum dijun_bt_aac_channel_mode */
    uint8_t  vbr_enabled;     /* 0 or 1 */
    uint8_t  bits_per_sample; /* 16 / 24 / 32 */
    uint8_t  drc_enabled;     /* 0 or 1 */
    uint8_t  pad0[11];
} __attribute__((packed));

struct dijun_bt_offload_ldac_cfg {
    uint32_t sample_rate_hz;  /* 44100 / 48000 / 88200 / 96000 */
    uint8_t  channel_mode;    /* enum dijun_bt_ldac_channel_mode */
    uint8_t  quality_index;   /* enum dijun_bt_ldac_quality */
    uint8_t  bits_per_sample; /* 16 / 24 / 32 */
    uint8_t  pad0[13];
} __attribute__((packed));

/* LE Audio LC3 core config (20B, backward-compatible layout with W47 A2DP lc3_reserved) */
struct dijun_bt_offload_lc3_reserved_cfg {
    uint32_t sample_rate_hz;     /* 8000/16000/24000/32000/48000 */
    uint32_t frame_duration_us;  /* 7500 or 10000 */
    uint16_t octets_per_frame;   /* 26..155 */
    uint8_t  blocks_per_sdu;     /* 1 or 2 */
    uint8_t  cig_id;             /* CIG or BIG id */
    uint32_t channel_allocation; /* DIJUN_BT_LOC_* */
    uint8_t  cis_id;             /* CIS or BIS index */
    uint8_t  reserved[3];        /* [0]=subgroup_idx, [1..2]=reserved */
} __attribute__((packed));

/* W47 v2 HFP mSBC (16kHz) / SWB LC3 (32kHz) / CVSD (8kHz) config (20B) */
struct dijun_bt_offload_hfp_cfg {
    uint32_t sample_rate_hz;     /* DL rate: 8000 / 16000 / 32000 */
    uint32_t ul_sample_rate_hz;  /* UL rate: 0 => same as DL; or 16000 when LC3_ASYMMETRY */
    uint32_t data_interval_us;   /* 7500 (HFP SW/eSCO standard) */
    uint8_t  codec_core_id;      /* 0x02=CVSD, 0x05=mSBC, 0x06=LC3 */
    uint8_t  call_dir_mask;      /* DIJUN_BT_HFP_DIR_RX/TX/DUPLEX */
    uint8_t  bits_per_sample;    /* 16 */
    uint8_t  channel_mode;       /* 1=MONO */
    uint8_t  nrec_enabled;       /* 0 or 1 */
    uint8_t  controller_codec;   /* 1=HW ADSP/Controller offload, 0=SW PCM */
    uint8_t  lc3_asymmetry;      /* 1=donor .115 LC3_ASYMMETRY negotiated */
    uint8_t  lc3_antijam;        /* 1=donor .115 LC3_ANTIJAM negotiated */
} __attribute__((packed));

/* W47 v2 ASHA Hearing Aid config (20B) */
struct dijun_bt_offload_asha_cfg {
    uint32_t sample_rate_hz;     /* 16000 (standard) or 24000 */
    uint32_t data_interval_us;   /* 20000 (20ms ASHA CoC) or 10000 */
    uint16_t render_delay_ms;    /* HearingAidRenderDelay hint */
    uint16_t coc_psm;            /* BLE L2CAP CoC PSM */
    uint8_t  bits_per_sample;    /* 16 (or 24) */
    uint8_t  channel_mode;       /* 1=MONO, 2=STEREO (binaural) */
    uint8_t  side_flags;         /* DIJUN_BT_ASHA_SIDE_* */
    int8_t   volume_db;          /* -128..0 dB ASHA volume step */
    uint32_t hi_sync_id_lo;      /* Low 32-bit of HearingAidSyncId */
} __attribute__((packed));

/* W47 v3 HiResBt LHDC V5 (0x053A / 0x4C35) config (20B) */
#define DIJUN_BT_LHDCV5_ABI_VER          1u
#define DIJUN_BT_LHDCV5_VENDOR_ID        0x0000053Au
#define DIJUN_BT_LHDCV5_CODEC_ID         0x4C35u
#define DIJUN_BT_LDAC_VENDOR_ID          0x0000012Du
#define DIJUN_BT_LDAC_CODEC_ID           0x00AAu
#define DIJUN_BT_L2HC_VENDOR_ID          0x0000027Du
#define DIJUN_BT_L2HC_CODEC_ID           0x4C37u
#define DIJUN_BT_LHDCV5_VERSION_1        1u
#define DIJUN_BT_LHDCV5_FRAME_DUR_5MS    50u
#define DIJUN_BT_LHDCV5_MAX_BITRATE_INX  13u /* 0..12 fixed, 13=ABR */
#define DIJUN_BT_LHDCV5_BITRATE_INX_ABR  13u
#define DIJUN_BT_LHDCV5_MAX_PCM_BYTES    16384u
#define DIJUN_BT_LHDCV5_MAX_OUT_BYTES    8192u
#define DIJUN_BT_LHDCV5_LIB_DEFAULT_VENDOR "/vendor/etc/sidecar/bt-codecs/liblhdcv5.so"
#define DIJUN_BT_LHDCV5_LIB_DEFAULT_SYS    "/system/lib64/liblhdcv5.so"
#define DIJUN_BT_LHDCV5_LIB_DEFAULT_EXT    "/data/dijun-ext/bt-codecs/liblhdcv5.so"

#define DIJUN_BT_LHDCV5_FLAG_LOSSLESS    (1u << 0)
#define DIJUN_BT_LHDCV5_FLAG_LOW_LATENCY (1u << 1)
#define DIJUN_BT_LHDCV5_FLAG_ABR         (1u << 2)
#define DIJUN_BT_LHDCV5_FLAG_AR          (1u << 3)

struct dijun_bt_offload_lhdcv5_cfg {
    uint32_t sample_rate_hz;  /* 44100 / 48000 / 96000 / 192000 */
    uint8_t  bits_per_sample; /* 16 / 24 / 32 */
    uint8_t  bitrate_inx;     /* 0..13 (7=900kbps, 8=1000kbps, 12=1400kbps, 13=ABR) */
    uint8_t  max_bitrate_inx; /* 4..12 (0 => 12) */
    uint8_t  min_bitrate_inx; /* 0..5  (0 => 1) */
    uint8_t  frame_dur_01ms;  /* 50 (5.0ms) */
    uint8_t  interval_ms;     /* 10 or 20 */
    uint8_t  lossless_enable; /* 0 or 1 */
    uint8_t  low_latency;     /* 0 or 1 */
    uint16_t peer_mtu;        /* 300..4096 (0 => 990) */
    uint16_t version;         /* 1 (LHDC V5) */
    uint32_t flags;           /* DIJUN_BT_LHDCV5_FLAG_* */
} __attribute__((packed));

/* W47 v2 12-byte extension overlaying le_audio_ext_reserved[12] */
struct dijun_bt_offload_lea_ext {
    uint16_t iso_handle_r;       /* Secondary CIS/BIS handle (0 if single-CIS/mono) */
    uint16_t peer_delay_us;      /* Peer presentation delay in us (0 => 40000 capped 60000) */
    uint8_t  pcm_bit_depth;      /* 16 / 24 / 32 (0 => 16) */
    uint8_t  channel_mode;       /* 1=MONO, 2=STEREO, 3=DUAL_MONO */
    uint8_t  profile_id;         /* 0=match by params, 1..14=LC3_8k_1..LC3_48k_6 */
    uint8_t  iso_data_path_id;   /* 0=HCI(0x00), 1=ADSP_XR_I2S1(0x01) */
    uint32_t audio_context_mask; /* BAP AudioContext / call usage hint */
} __attribute__((packed));

struct dijun_bt_offload_codec_cfg {
    uint32_t session_type;     /* enum dijun_bt_offload_session_type (default 2) */
    uint32_t codec_type;       /* enum dijun_bt_offload_codec_type */
    uint32_t encoded_bitrate;  /* bps */
    uint32_t peer_mtu;         /* bytes (A2DP/ASHA/ISO SDU MTU) */
    uint32_t flags;            /* DIJUN_BT_OFFLOAD_FLAG_* */
    uint32_t timeout_ms;       /* 0 => 500 ms default watchdog */
    uint16_t acl_handle;       /* ACL / SCO / primary CIS/BIS handle */
    uint16_t l2c_rcid;         /* L2CAP RCID (A2DP/ASHA CoC CID) */
    uint16_t max_latency_ms;   /* max codec latency hint */
    uint16_t reserved_slot;    /* Broadcast subgroup/bis index or HFP call state */
    union {
        struct dijun_bt_offload_sbc_cfg          sbc;
        struct dijun_bt_offload_aac_cfg          aac;
        struct dijun_bt_offload_ldac_cfg         ldac;
        struct dijun_bt_offload_lc3_reserved_cfg lc3_reserved;
        struct dijun_bt_offload_lc3_reserved_cfg lc3;
        struct dijun_bt_offload_hfp_cfg          hfp;
        struct dijun_bt_offload_asha_cfg         asha;
        struct dijun_bt_offload_lhdcv5_cfg       lhdcv5;
        uint8_t                                  raw[20];
    } specific;
    union {
        uint8_t                         le_audio_ext_reserved[12];
        struct dijun_bt_offload_lea_ext lea_ext;
    };
} __attribute__((packed));

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_bt_offload_sbc_cfg) == 20, "sbc cfg must be 20B");
_Static_assert(sizeof(struct dijun_bt_offload_aac_cfg) == 20, "aac cfg must be 20B");
_Static_assert(sizeof(struct dijun_bt_offload_ldac_cfg) == 20, "ldac cfg must be 20B");
_Static_assert(sizeof(struct dijun_bt_offload_lc3_reserved_cfg) == 20, "lc3 cfg must be 20B");
_Static_assert(sizeof(struct dijun_bt_offload_hfp_cfg) == 20, "hfp cfg must be 20B");
_Static_assert(sizeof(struct dijun_bt_offload_asha_cfg) == 20, "asha cfg must be 20B");
_Static_assert(sizeof(struct dijun_bt_offload_lhdcv5_cfg) == 20, "lhdcv5 cfg must be 20B");
_Static_assert(sizeof(struct dijun_bt_offload_lea_ext) == 12, "lea ext must be 12B");
_Static_assert(sizeof(struct dijun_bt_offload_codec_cfg) == 64, "bt offload codec cfg must be 64B");
#endif

struct dijun_bt_offload_state_resp {
    uint32_t state;                /* enum dijun_bt_offload_state */
    uint32_t active_session_type;  /* enum dijun_bt_offload_session_type */
    uint32_t active_codec_type;    /* enum dijun_bt_offload_codec_type */
    uint32_t fallback_sw_a2dp;     /* 1 => safe SW fallback engaged (A2DP PCM / HFP mSBC / ASHA PCM) */
    uint32_t fallback_reason;      /* enum dijun_bt_offload_fallback_reason */
    int32_t  last_aidl_status;     /* 0 or negative errno / binder status */
    uint32_t last_latency_ms;      /* measured AIDL/ADSP latency of last op */
    uint32_t xr_i2s1_active;       /* 1 => XR_I2S1_RX (and/or TX) ADSP path active */
    uint32_t start_count;
    uint32_t update_count;
    uint32_t suspend_count;
    uint32_t fallback_count;
    uint32_t port_cb_start_count;
    uint32_t port_cb_suspend_count;
    uint32_t port_cb_stop_count;
    uint32_t le_audio_reserved_ver;/* 1 => backward-compatible W47 slot marker */
} __attribute__((packed));

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_bt_offload_state_resp) == 64, "bt offload state resp must be 64B");
#endif

struct dijun_bt_offload_ext_cfg_req {
    uint32_t timeout_ms;
    uint32_t flags;
    char     csv[248]; /* AUDIO_EXT_PARAM_KEY_A2DP_OFFLOAD_CONFIG 23-field CSV payload */
} __attribute__((packed));

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_bt_offload_ext_cfg_req) == 256, "bt offload ext cfg req must be 256B");
#endif

/* ---------------- W47 v2 Control / Telemetry Structures (0x0036..0x0039) ---------------- */

struct dijun_bt_lea_toggle_req {
    uint32_t enable;   /* 0=disable experimental LEA, 1=enable experimental LEA */
    uint32_t flags;    /* reserved (0) */
    uint32_t reserved[2];
} __attribute__((packed));

/* HCI_LE_Setup_ISO_Data_Path (0x206E) / Remove (0x206F) & H4 0x05 ISO packet control */
#define DIJUN_BT_HCI_PKT_COMMAND             0x01u
#define DIJUN_BT_HCI_PKT_EVENT               0x04u
#define DIJUN_BT_HCI_PKT_ISO                 0x05u
#define DIJUN_BT_HCI_OP_LE_SETUP_ISO_PATH    0x206Eu
#define DIJUN_BT_HCI_OP_LE_REMOVE_ISO_PATH   0x206Fu
#define DIJUN_BT_ISO_OP_SETUP                1u
#define DIJUN_BT_ISO_OP_REMOVE               2u
#define DIJUN_BT_ISO_OP_PING_FRAME           3u /* Encode/verify H4 0x05 ISO header */

struct dijun_bt_iso_setup_req {
    uint32_t op;               /* DIJUN_BT_ISO_OP_SETUP / REMOVE / PING_FRAME */
    uint16_t conn_handle;      /* 12-bit CIS/BIS handle (0x0001..0x0EFF) */
    uint16_t conn_handle_r;    /* Optional secondary CIS/BIS handle */
    uint8_t  data_path_dir;    /* 0=Input(Host->Ctrl TX), 1=Output(Ctrl->Host RX) */
    uint8_t  data_path_id;     /* 0x00=HCI, 0x01=ADSP XR_I2S1 */
    uint8_t  codec_core_id;    /* 0x06=LC3 */
    uint8_t  pb_flag;          /* 2-bit Packet Boundary flag (0..3) */
    uint8_t  ts_flag;          /* 1-bit Timestamp flag (0..1) */
    uint8_t  profile_id;       /* 1..14 LC3 profile */
    uint16_t sdu_len;          /* ISO data load length (<= 0x3FFF) */
    uint32_t controller_delay; /* 24-bit controller delay in us */
    uint32_t flags;            /* reserved */
    uint32_t reserved[2];
} __attribute__((packed));

struct dijun_bt_hfp_atbac_req {
    uint32_t timeout_ms;
    uint32_t flags;            /* Optional DIJUN_BT_OFFLOAD_FLAG_HFP_* override */
    uint16_t sco_handle;       /* eSCO/SCO connection handle */
    uint16_t reserved0;
    char     at_cmd[116];      /* e.g. "AT+BAC=1,2,4;LC3_ASYMMETRY;LC3_ANTIJAM" */
} __attribute__((packed));

/* Detailed DSP / HFP / ASHA / LEA / ISO telemetry (64B) */
struct dijun_bt_dsp_info_resp {
    uint32_t abi_ver;                  /* DIJUN_BT_OFFLOAD_ABI_VER (2) */
    uint32_t lea_experimental_enabled; /* 0 or 1 */
    uint32_t xr_i2s1_rx_active;        /* 1 if XR_I2S1_RX route enabled */
    uint32_t xr_i2s1_tx_active;        /* 1 if XR_I2S1_TX route enabled */
    uint32_t active_session_type;      /* enum dijun_bt_offload_session_type */
    uint32_t active_codec_type;        /* enum dijun_bt_offload_codec_type */
    uint32_t sample_rate_hz;           /* active DL/primary sample rate */
    uint32_t ul_sample_rate_hz;        /* active UL sample rate (for HFP LC3_ASYMMETRY) */
    uint16_t hci_handle;               /* primary ACL/SCO/CIS/BIS handle */
    uint16_t hci_handle_r;             /* secondary CIS/BIS handle */
    uint16_t octets_per_frame;         /* LC3 octets/frame */
    uint16_t frame_duration_us;        /* LC3/HFP/ASHA interval us */
    uint8_t  lc3_profile_id;           /* 1..14 when LC3 active */
    uint8_t  channel_mode;             /* 1=MONO, 2=STEREO, 3=DUAL_MONO */
    uint8_t  bits_per_sample;          /* 16/24/32 */
    uint8_t  hfp_core_codec_id;        /* 0x02/0x05/0x06 */
    uint8_t  hfp_lc3_asymmetry;        /* 0 or 1 */
    uint8_t  hfp_lc3_antijam;          /* 0 or 1 */
    uint8_t  asha_binaural;            /* 0 or 1 */
    uint8_t  iso_data_path_active;     /* 0 or 1 */
    uint32_t dsp_lea_ctl_synced;       /* 1 if setLeaInfoToDsp/lc3_config metadata prepared */
    uint32_t dsp_sco_ctl_synced;       /* 1 if setScoInfo metadata prepared */
    uint32_t iso_frames_verified;      /* monotonic H4 0x05 ISO packets validated */
    uint32_t hfp_fallback_msbc_count;  /* HFP LC3->mSBC/PCM fallback count */
} __attribute__((packed));

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_bt_lea_toggle_req) == 16, "lea toggle req must be 16B");
_Static_assert(sizeof(struct dijun_bt_iso_setup_req) == 32, "iso setup req must be 32B");
_Static_assert(sizeof(struct dijun_bt_hfp_atbac_req) == 128, "hfp atbac req must be 128B");
_Static_assert(sizeof(struct dijun_bt_dsp_info_resp) == 64, "dsp info resp must be 64B");
#endif

/* Pure C11 BT 5.4 HCI_ISO_PKT (0x05) H4 5-byte header encoder/decoder */
static inline int dijun_bt_iso_encode_h4_hdr(uint8_t out_hdr[5],
                                             uint16_t conn_handle,
                                             uint8_t pb_flag,
                                             uint8_t ts_flag,
                                             uint16_t data_len) {
    if (!out_hdr || conn_handle == 0u || conn_handle > 0x0EFFu ||
        pb_flag > 3u || ts_flag > 1u || data_len > 0x3FFFu) {
        return -22; /* -EINVAL */
    }
    uint16_t hword = (uint16_t)((conn_handle & 0x0FFFu) |
                                ((uint16_t)(pb_flag & 0x03u) << 12) |
                                ((uint16_t)(ts_flag & 0x01u) << 14));
    uint16_t dword = (uint16_t)(data_len & 0x3FFFu);
    out_hdr[0] = DIJUN_BT_HCI_PKT_ISO;
    out_hdr[1] = (uint8_t)(hword & 0xFFu);
    out_hdr[2] = (uint8_t)((hword >> 8) & 0xFFu);
    out_hdr[3] = (uint8_t)(dword & 0xFFu);
    out_hdr[4] = (uint8_t)((dword >> 8) & 0xFFu);
    return 0;
}

static inline int dijun_bt_iso_decode_h4_hdr(const uint8_t hdr[5],
                                             uint16_t *out_handle,
                                             uint8_t *out_pb,
                                             uint8_t *out_ts,
                                             uint16_t *out_dlen) {
    if (!hdr || hdr[0] != DIJUN_BT_HCI_PKT_ISO) return -74; /* -EBADMSG */
    uint16_t hword = (uint16_t)hdr[1] | ((uint16_t)hdr[2] << 8);
    uint16_t dword = (uint16_t)hdr[3] | ((uint16_t)hdr[4] << 8);
    uint16_t handle = (uint16_t)(hword & 0x0FFFu);
    if (handle == 0u || handle > 0x0EFFu) return -22;
    if ((hword & 0x8000u) != 0u || (dword & 0xC000u) != 0u) return -74; /* RFU bits must be 0 */
    if (out_handle) *out_handle = handle;
    if (out_pb)     *out_pb     = (uint8_t)((hword >> 12) & 0x03u);
    if (out_ts)     *out_ts     = (uint8_t)((hword >> 14) & 0x01u);
    if (out_dlen)   *out_dlen   = (uint16_t)(dword & 0x3FFFu);
    return 0;
}

/* Build BT Core 5.4 HCI_LE_Setup_ISO_Data_Path (0x206E) H4 Command (17 bytes total) */
static inline int dijun_bt_iso_build_setup_cmd(uint8_t out_cmd[17],
                                               uint16_t conn_handle,
                                               uint8_t data_path_dir,
                                               uint8_t data_path_id,
                                               uint8_t codec_core_id,
                                               uint32_t controller_delay_us) {
    if (!out_cmd || conn_handle == 0u || conn_handle > 0x0EFFu ||
        data_path_dir > 1u || controller_delay_us > 0x00FFFFFFu) {
        return -22;
    }
    out_cmd[0]  = DIJUN_BT_HCI_PKT_COMMAND;
    out_cmd[1]  = (uint8_t)(DIJUN_BT_HCI_OP_LE_SETUP_ISO_PATH & 0xFFu);
    out_cmd[2]  = (uint8_t)((DIJUN_BT_HCI_OP_LE_SETUP_ISO_PATH >> 8) & 0xFFu);
    out_cmd[3]  = 13u; /* param len */
    out_cmd[4]  = (uint8_t)(conn_handle & 0xFFu);
    out_cmd[5]  = (uint8_t)((conn_handle >> 8) & 0xFFu);
    out_cmd[6]  = data_path_dir;
    out_cmd[7]  = data_path_id;
    out_cmd[8]  = codec_core_id; /* Coding Format (0x06=LC3 or 0x03=Transparent) */
    out_cmd[9]  = 0u; /* Company ID lo */
    out_cmd[10] = 0u; /* Company ID hi */
    out_cmd[11] = 0u; /* Vendor Codec ID lo */
    out_cmd[12] = 0u; /* Vendor Codec ID hi */
    out_cmd[13] = (uint8_t)(controller_delay_us & 0xFFu);
    out_cmd[14] = (uint8_t)((controller_delay_us >> 8) & 0xFFu);
    out_cmd[15] = (uint8_t)((controller_delay_us >> 16) & 0xFFu);
    out_cmd[16] = 0u; /* Codec_Configuration_Length = 0 */
    return 17;
}

/* Build BT Core 5.4 HCI_LE_Remove_ISO_Data_Path (0x206F) H4 Command (7 bytes total) */
static inline int dijun_bt_iso_build_remove_cmd(uint8_t out_cmd[7],
                                                uint16_t conn_handle,
                                                uint8_t dir_mask) {
    if (!out_cmd || conn_handle == 0u || conn_handle > 0x0EFFu ||
        dir_mask == 0u || (dir_mask & ~0x03u) != 0u) {
        return -22;
    }
    out_cmd[0] = DIJUN_BT_HCI_PKT_COMMAND;
    out_cmd[1] = (uint8_t)(DIJUN_BT_HCI_OP_LE_REMOVE_ISO_PATH & 0xFFu);
    out_cmd[2] = (uint8_t)((DIJUN_BT_HCI_OP_LE_REMOVE_ISO_PATH >> 8) & 0xFFu);
    out_cmd[3] = 3u;
    out_cmd[4] = (uint8_t)(conn_handle & 0xFFu);
    out_cmd[5] = (uint8_t)((conn_handle >> 8) & 0xFFu);
    out_cmd[6] = dir_mask;
    return 7;
}

/* ---------------- W47 v3 LHDC V5 Sidecar Encoder IPC & HiResBt IE ---------------- */

struct dijun_bt_lhdcv5_open_req {
    struct dijun_bt_offload_lhdcv5_cfg cfg; /* 20B */
    uint32_t timeout_ms;                    /* 4B */
    uint32_t fallback_codec_hint;           /* 4B: 5=LDAC(default), 2=AAC, 1=SBC */
    uint32_t reserved;                      /* 4B */
} __attribute__((packed));

struct dijun_bt_lhdcv5_state_resp {
    uint32_t abi_ver;                /* DIJUN_BT_LHDCV5_ABI_VER (1) */
    uint32_t active;                 /* 1 if encoder handle live */
    uint32_t lib_loaded;             /* 1 if liblhdcv5.so dlopen succeeded */
    uint32_t fallback_engaged;       /* 1 if fallback to LDAC/AAC/SBC engaged */
    uint32_t fallback_reason;        /* enum dijun_bt_offload_fallback_reason */
    uint32_t fallback_target_codec;  /* DIJUN_BT_CODEC_LDAC / AAC / SBC */
    uint32_t sample_rate_hz;
    uint16_t bits_per_sample;
    uint16_t samples_per_frame;
    uint8_t  target_bitrate_inx;
    uint8_t  lossless_enabled;
    uint8_t  interval_ms;
    uint8_t  pad0;
    uint16_t peer_mtu;
    uint16_t pad1;
    uint32_t effective_bitrate_kbps;
    uint32_t frames_encoded;
    uint32_t bytes_encoded;
    uint32_t encode_errors;
    uint32_t fallback_count;
    int32_t  last_err;
} __attribute__((packed));

struct dijun_bt_lhdcv5_bitrate_req {
    uint32_t bitrate_inx;      /* 0..13 */
    uint32_t set_user_target;  /* 0 or 1 */
    uint32_t lossless_enable;  /* 0, 1, or 0xFF=unchanged */
    uint32_t reserved;
} __attribute__((packed));

struct dijun_bt_lhdcv5_encode_req_hdr {
    uint32_t pcm_bytes;        /* byte length following this header (<= 16384) */
    uint32_t max_out_bytes;    /* caller output cap (<= 8192) */
    uint32_t seq_no;           /* caller RTP/frame sequence counter */
    uint32_t flags;            /* reserved */
} __attribute__((packed));

struct dijun_bt_lhdcv5_encode_resp_hdr {
    uint32_t encoded_bytes;          /* byte length following this header */
    uint32_t encoded_frames;         /* LHDC V5 frame count */
    uint32_t effective_bitrate_kbps; /* current target kbps */
    uint32_t lossless_active;        /* 0 or 1 */
    uint32_t samples_per_frame;      /* 240 / 480 / 960 */
    uint32_t fallback_engaged;       /* 0 or 1 */
    uint32_t fallback_reason;        /* enum dijun_bt_offload_fallback_reason */
    uint32_t reserved;
} __attribute__((packed));

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_bt_lhdcv5_open_req) == 32, "lhdcv5 open req must be 32B");
_Static_assert(sizeof(struct dijun_bt_lhdcv5_state_resp) == 64, "lhdcv5 state resp must be 64B");
_Static_assert(sizeof(struct dijun_bt_lhdcv5_bitrate_req) == 16, "lhdcv5 bitrate req must be 16B");
_Static_assert(sizeof(struct dijun_bt_lhdcv5_encode_req_hdr) == 16, "lhdcv5 encode req hdr must be 16B");
_Static_assert(sizeof(struct dijun_bt_lhdcv5_encode_resp_hdr) == 32, "lhdcv5 encode resp hdr must be 32B");
#endif

/* HiResBt LHDC V5 (0x053A / 0x4C35) 11-byte AVDTP Media Codec Capabilities IE */
#define DIJUN_BT_LHDCV5_AVDTP_IE_LEN 11u

/* Post-W48 Grand Slam Codec Capability Bitmask */
#define DIJUN_BT_GRANDSLAM_CAP_SBC     (1u << 0)
#define DIJUN_BT_GRANDSLAM_CAP_AAC     (1u << 1)
#define DIJUN_BT_GRANDSLAM_CAP_LDAC    (1u << 2)
#define DIJUN_BT_GRANDSLAM_CAP_L2HC    (1u << 3)
#define DIJUN_BT_GRANDSLAM_CAP_LHDCV5  (1u << 4)
#define DIJUN_BT_GRANDSLAM_CAP_LC3     (1u << 5)
#define DIJUN_BT_GRANDSLAM_CAP_ALL     0x3Fu

static inline int dijun_bt_lhdcv5_build_avdtp_ie(
    const struct dijun_bt_offload_lhdcv5_cfg *cfg, uint8_t out_ie[11]) {
    if (!cfg || !out_ie) return -22;
    uint8_t sr_mask = 0u;
    if (cfg->sample_rate_hz == 192000u) sr_mask = 0x01u;
    else if (cfg->sample_rate_hz == 96000u) sr_mask = 0x04u;
    else if (cfg->sample_rate_hz == 48000u) sr_mask = 0x10u;
    else if (cfg->sample_rate_hz == 44100u) sr_mask = 0x20u;
    else return -22;

    uint8_t bps_mask = 0u;
    if (cfg->bits_per_sample == 32u) bps_mask = 0x01u;
    else if (cfg->bits_per_sample == 24u) bps_mask = 0x02u;
    else if (cfg->bits_per_sample == 16u) bps_mask = 0x04u;
    else return -22;

    uint8_t max_br = cfg->max_bitrate_inx ? cfg->max_bitrate_inx : 12u;
    uint8_t max_bits = 0x00u; /* 1000..1400 kbps */
    if (max_br <= 5u) max_bits = 0x30u;
    else if (max_br <= 6u) max_bits = 0x20u;
    else if (max_br <= 7u) max_bits = 0x10u;

    uint8_t min_bits = 0x00u;
    if (cfg->min_bitrate_inx >= 5u) min_bits = 0xC0u;
    else if (cfg->min_bitrate_inx >= 3u) min_bits = 0x80u;
    else if (cfg->min_bitrate_inx >= 1u) min_bits = 0x40u;

    out_ie[0] = (uint8_t)(DIJUN_BT_LHDCV5_VENDOR_ID & 0xFFu);
    out_ie[1] = (uint8_t)((DIJUN_BT_LHDCV5_VENDOR_ID >> 8) & 0xFFu);
    out_ie[2] = (uint8_t)((DIJUN_BT_LHDCV5_VENDOR_ID >> 16) & 0xFFu);
    out_ie[3] = (uint8_t)((DIJUN_BT_LHDCV5_VENDOR_ID >> 24) & 0xFFu);
    out_ie[4] = (uint8_t)(DIJUN_BT_LHDCV5_CODEC_ID & 0xFFu);
    out_ie[5] = (uint8_t)((DIJUN_BT_LHDCV5_CODEC_ID >> 8) & 0xFFu);
    out_ie[6] = sr_mask;
    out_ie[7] = (uint8_t)(min_bits | max_bits | bps_mask);
    out_ie[8] = (uint8_t)(0x10u | (cfg->version ? (cfg->version & 0x0Fu) : 0x01u));
    out_ie[9] = (uint8_t)((cfg->low_latency ? 0x40u : 0x00u) |
                          (cfg->lossless_enable ? 0x80u : 0x00u) |
                          ((cfg->flags & DIJUN_BT_LHDCV5_FLAG_AR) ? 0x01u : 0x00u));
    out_ie[10] = (uint8_t)((cfg->lossless_enable && cfg->sample_rate_hz == 96000u) ? 0x01u : 0x00u);
    return 0;
}

static inline int dijun_bt_lhdcv5_parse_avdtp_ie(
    const uint8_t ie[11], struct dijun_bt_offload_lhdcv5_cfg *out_cfg) {
    if (!ie || !out_cfg) return -22;
    uint32_t vid = (uint32_t)ie[0] | ((uint32_t)ie[1] << 8) |
                   ((uint32_t)ie[2] << 16) | ((uint32_t)ie[3] << 24);
    uint16_t cid = (uint16_t)((uint16_t)ie[4] | ((uint16_t)ie[5] << 8));
    if (vid != DIJUN_BT_LHDCV5_VENDOR_ID || cid != DIJUN_BT_LHDCV5_CODEC_ID) return -95;

    uint32_t sr = 0u;
    if (ie[6] & 0x01u) sr = 192000u;
    else if (ie[6] & 0x04u) sr = 96000u;
    else if (ie[6] & 0x10u) sr = 48000u;
    else if (ie[6] & 0x20u) sr = 44100u;
    else return -22;

    uint8_t bps = 0u;
    if (ie[7] & 0x02u) bps = 24u;
    else if (ie[7] & 0x01u) bps = 32u;
    else if (ie[7] & 0x04u) bps = 16u;
    else return -22;

    uint8_t ver = (uint8_t)(ie[8] & 0x0Fu);
    if (ver != DIJUN_BT_LHDCV5_VERSION_1) return -95;
    if ((ie[8] & 0x10u) == 0u) return -22;

    uint8_t max_br = 12u;
    uint8_t max_code = (uint8_t)(ie[7] & 0x30u);
    if (max_code == 0x30u) max_br = 5u;
    else if (max_code == 0x20u) max_br = 6u;
    else if (max_code == 0x10u) max_br = 7u;

    uint8_t min_br = 0u;
    uint8_t min_code = (uint8_t)(ie[7] & 0xC0u);
    if (min_code == 0xC0u) min_br = 5u;
    else if (min_code == 0x80u) min_br = 3u;
    else if (min_code == 0x40u) min_br = 1u;

    out_cfg->sample_rate_hz  = sr;
    out_cfg->bits_per_sample = bps;
    out_cfg->bitrate_inx     = (max_br >= 8u) ? 8u : max_br;
    out_cfg->max_bitrate_inx = max_br;
    out_cfg->min_bitrate_inx = min_br;
    out_cfg->frame_dur_01ms  = DIJUN_BT_LHDCV5_FRAME_DUR_5MS;
    out_cfg->interval_ms     = 20u;
    out_cfg->lossless_enable = (ie[9] & 0x80u) ? 1u : 0u;
    out_cfg->low_latency     = (ie[9] & 0x40u) ? 1u : 0u;
    out_cfg->peer_mtu        = 990u;
    out_cfg->version         = ver;
    out_cfg->flags           = (out_cfg->lossless_enable ? DIJUN_BT_LHDCV5_FLAG_LOSSLESS : 0u) |
                               (out_cfg->low_latency ? DIJUN_BT_LHDCV5_FLAG_LOW_LATENCY : 0u) |
                               ((ie[9] & 0x01u) ? DIJUN_BT_LHDCV5_FLAG_AR : 0u);
    return 0;
}

static inline int dijun_bt_lhdcv5_negotiate_ie(
    const uint8_t local_ie[11], const uint8_t peer_ie[11],
    struct dijun_bt_offload_lhdcv5_cfg *out_cfg) {
    if (!local_ie || !peer_ie || !out_cfg) return -22;
    for (int i = 0; i < 6; i++) {
        if (local_ie[i] != peer_ie[i]) return -95;
    }
    uint8_t common[11];
    for (int i = 0; i < 6; i++) common[i] = local_ie[i];
    common[6] = (uint8_t)(local_ie[6] & peer_ie[6]);
    uint8_t bps_common = (uint8_t)((local_ie[7] & peer_ie[7]) & 0x07u);
    uint8_t l_max = (uint8_t)(local_ie[7] & 0x30u);
    uint8_t p_max = (uint8_t)(peer_ie[7] & 0x30u);
    uint8_t eff_max = (l_max > p_max) ? l_max : p_max; /* larger code = lower cap */
    uint8_t l_min = (uint8_t)(local_ie[7] & 0xC0u);
    uint8_t p_min = (uint8_t)(peer_ie[7] & 0xC0u);
    uint8_t eff_min = (l_min > p_min) ? l_min : p_min;
    common[7] = (uint8_t)(eff_min | eff_max | bps_common);
    common[8] = (uint8_t)(local_ie[8] & peer_ie[8]);
    common[9] = (uint8_t)(local_ie[9] & peer_ie[9]);
    common[10] = (uint8_t)(local_ie[10] & peer_ie[10]);
    return dijun_bt_lhdcv5_parse_avdtp_ie(common, out_cfg);
}

/* Full local source capability IE advertisement for HiResBt LHDC V5 (44.1/48/96/192kHz, 16/24/32b, LL+Lossless) */
static inline void dijun_bt_lhdcv5_get_local_caps_ie(uint8_t out_ie[11]) {
    if (!out_ie) return;
    out_ie[0]  = (uint8_t)(DIJUN_BT_LHDCV5_VENDOR_ID & 0xFFu);
    out_ie[1]  = (uint8_t)((DIJUN_BT_LHDCV5_VENDOR_ID >> 8) & 0xFFu);
    out_ie[2]  = (uint8_t)((DIJUN_BT_LHDCV5_VENDOR_ID >> 16) & 0xFFu);
    out_ie[3]  = (uint8_t)((DIJUN_BT_LHDCV5_VENDOR_ID >> 24) & 0xFFu);
    out_ie[4]  = (uint8_t)(DIJUN_BT_LHDCV5_CODEC_ID & 0xFFu);
    out_ie[5]  = (uint8_t)((DIJUN_BT_LHDCV5_CODEC_ID >> 8) & 0xFFu);
    out_ie[6]  = 0x35u; /* 192k (0x01) | 96k (0x04) | 48k (0x10) | 44.1k (0x20) */
    out_ie[7]  = 0x07u; /* max=1400kbps (0x00) | min=64kbps (0x00) | 32b|24b|16b (0x07) */
    out_ie[8]  = 0x11u; /* 5ms frame (0x10) | LHDC V5 v1 (0x01) */
    out_ie[9]  = 0xC1u; /* Lossless (0x80) | LowLatency (0x40) | AR (0x01) */
    out_ie[10] = 0x01u; /* 96kHz Lossless capable */
}

/* Identify vendor AVDTP Media Codec IE (returns DIJUN_BT_CODEC_LHDC_V5 / LDAC / L2HC / UNKNOWN) */
static inline uint32_t dijun_bt_identify_vendor_avdtp_ie(const uint8_t *ie, size_t len) {
    if (!ie || len < 6u) return DIJUN_BT_CODEC_UNKNOWN;
    uint32_t vid = (uint32_t)ie[0] | ((uint32_t)ie[1] << 8) |
                   ((uint32_t)ie[2] << 16) | ((uint32_t)ie[3] << 24);
    uint16_t cid = (uint16_t)((uint16_t)ie[4] | ((uint16_t)ie[5] << 8));
    if (vid == DIJUN_BT_LHDCV5_VENDOR_ID && cid == DIJUN_BT_LHDCV5_CODEC_ID) {
        return DIJUN_BT_CODEC_LHDC_V5;
    }
    if (vid == DIJUN_BT_LDAC_VENDOR_ID && cid == DIJUN_BT_LDAC_CODEC_ID) {
        return DIJUN_BT_CODEC_LDAC;
    }
    if (vid == DIJUN_BT_L2HC_VENDOR_ID && cid == DIJUN_BT_L2HC_CODEC_ID) {
        return DIJUN_BT_CODEC_L2HC;
    }
    return DIJUN_BT_CODEC_UNKNOWN;
}

#ifdef __cplusplus
}
#endif

#endif /* BT_AUDIO_OFFLOAD_ABI_H */
