/* SPDX-License-Identifier: Apache-2.0
 * audio_service_dijun_anco.c - Container Android 17 (OS4.0.5.0)
 * Full-Duplex True AIDL Audio Core V2 + Audio Effect V2 HAL Service
 * (/vendor/bin/hw/android.hardware.audio.service.dijun_anco):
 *   - Strictly 0.0 dB linear pass-through in container (ZERO -6.00 dB headroom
 *     attenuation, ZERO x^1.5 nonlinear volume curve);
 *   - Forwards linear master/stream volume to host OH_AudioRenderer_SetVolume;
 *   - Full device & mix port topology (SPEAKER, EARPIECE, WIRED_HEADSET,
 *     WIRED_HEADPHONE, USB_HEADSET, BT_SCO + PRIMARY/VOIP_RX/FAST/MIC);
 *   - Proper setAudioPortConfig -> portConfigId table lookup in openOutputStream
 *     and setAudioPatch (replaces buggy 3rd-int32 misread);
 *   - Implements updateAudioMode (0x1c) + setAudioPatch (0x11) route forwarding.
 *
 * Strictly zero fchmod/abort/__assert_fail/system/popen/emutls.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"
#include "w45_binder_aidl_compat.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define AUDIO_CORE_VERSION               2
#define AUDIO_CORE_HASH                  "daed2ce165b383deb25a388fb04396a6b53746f3"
#define AUDIO_EFFECT_VERSION             2
#define AUDIO_EFFECT_HASH                "54d5a2e1d59066b57e35eb7bcb5ebc72a1259c1c"

#define DESC_IMODULE                     "android.hardware.audio.core.IModule"
#define DESC_ICONFIG                     "android.hardware.audio.core.IConfig"
#define DESC_ISTREAM_OUT                 "android.hardware.audio.core.IStreamOut"
#define DESC_ISTREAM_IN                  "android.hardware.audio.core.IStreamIn"
#define DESC_ISTREAM_COMMON              "android.hardware.audio.core.IStreamCommon"
#define DESC_IEFACTORY                   "android.hardware.audio.effect.IFactory"

#define SVC_IMODULE                      "android.hardware.audio.core.IModule/default"
#define SVC_ICONFIG                      "android.hardware.audio.core.IConfig/default"
#define SVC_IEFACTORY                    "android.hardware.audio.effect.IFactory/default"

#define AIDL_TX_GET_HASH                 0xfffffeu
#define AIDL_TX_GET_VERSION              0xffffffu

/* Auxiliary control commands over pcm.sock (backward-compatible with w45_audio_cmd_t 1..8) */
#define W49B_ANCO_CMD_SET_VOLUME         9u
#define W49B_ANCO_CMD_SET_MODE           10u
#define W49B_ANCO_CMD_SET_ROUTE          11u
#define W49B_ANCO_CMD_SET_OUT_USAGE      12u

/* Host Sidecar route IDs matching enum dijun_audio_route_id */
#define ANCO_ROUTE_SPEAKER               1u
#define ANCO_ROUTE_EARPIECE              2u
#define ANCO_ROUTE_WIRED_HEADSET         3u
#define ANCO_ROUTE_WIRED_HEADPHN         4u
#define ANCO_ROUTE_USB_HEADSET           5u
#define ANCO_ROUTE_BT_SCO                6u

/* Port IDs exposed by IModule::getAudioPorts */
enum anco_port_id {
    ANCO_PORT_DEV_OUT_SPEAKER        = 1,
    ANCO_PORT_MIX_OUT_PRIMARY        = 2,
    ANCO_PORT_DEV_IN_BUILTIN_MIC     = 3,
    ANCO_PORT_MIX_IN_PRIMARY         = 4,
    ANCO_PORT_DEV_OUT_EARPIECE       = 5,
    ANCO_PORT_DEV_OUT_WIRED_HEADSET  = 6,
    ANCO_PORT_DEV_OUT_WIRED_HEADPHN  = 7,
    ANCO_PORT_DEV_OUT_USB_HEADSET    = 8,
    ANCO_PORT_DEV_OUT_BT_SCO         = 9,
    ANCO_PORT_DEV_IN_WIRED_HEADSET   = 10,
    ANCO_PORT_DEV_IN_USB_HEADSET     = 11,
    ANCO_PORT_DEV_IN_BT_SCO          = 12,
    ANCO_PORT_MIX_OUT_VOIP_RX        = 13,
    ANCO_PORT_MIX_OUT_FAST           = 14,
};

/* Android AIDL AudioDeviceType values (android.media.audio.common.AudioDeviceType) */
#define AIDL_DEV_IN_MICROPHONE           4
#define AIDL_DEV_IN_SCO_HEADSET          7
#define AIDL_DEV_IN_HEADSET              17
#define AIDL_DEV_IN_USB_HEADSET          25
#define AIDL_DEV_OUT_BT_SCO              133
#define AIDL_DEV_OUT_HEADPHONE           136
#define AIDL_DEV_OUT_HEADSET             137
#define AIDL_DEV_OUT_SPEAKER             140
#define AIDL_DEV_OUT_EARPIECE            141
#define AIDL_DEV_OUT_USB_HEADSET         145

/* Android AIDL AudioOutputFlags bit positions & legacy masks */
#define AIDL_OUT_FLAG_FAST               (1 << 0)  /* 0x1 */
#define AIDL_OUT_FLAG_PRIMARY            (1 << 1)  /* 0x2 */
#define AIDL_OUT_FLAG_VOIP_RX            (1 << 13) /* 0x2000 */
#define LEGACY_OUT_FLAG_FAST             0x4
#define LEGACY_OUT_FLAG_VOIP_RX          0x800

struct legacy_hw_module_t;
struct legacy_hw_device_t;
typedef struct legacy_stream_out {
    uint32_t (*get_sample_rate)(const struct legacy_stream_out *s);
    int (*set_sample_rate)(struct legacy_stream_out *s, uint32_t rate);
    size_t (*get_buffer_size)(const struct legacy_stream_out *s);
    uint32_t (*get_channels)(const struct legacy_stream_out *s);
    uint32_t (*get_format)(const struct legacy_stream_out *s);
    int (*set_format)(struct legacy_stream_out *s, uint32_t fmt);
    int (*standby)(struct legacy_stream_out *s);
    int (*dump)(const struct legacy_stream_out *s, int fd);
    uint32_t (*get_latency)(const struct legacy_stream_out *s);
    ssize_t (*write)(struct legacy_stream_out *s, const void *buf, size_t bytes);
} legacy_stream_out_t;

typedef struct legacy_stream_in {
    uint32_t (*get_sample_rate)(const struct legacy_stream_in *s);
    int (*set_sample_rate)(struct legacy_stream_in *s, uint32_t rate);
    size_t (*get_buffer_size)(const struct legacy_stream_in *s);
    uint32_t (*get_channels)(const struct legacy_stream_in *s);
    uint32_t (*get_format)(const struct legacy_stream_in *s);
    int (*set_format)(struct legacy_stream_in *s, uint32_t fmt);
    int (*standby)(struct legacy_stream_in *s);
    int (*dump)(const struct legacy_stream_in *s, int fd);
    ssize_t (*read)(struct legacy_stream_in *s, void *buf, size_t bytes);
    uint32_t (*get_input_frames_lost)(struct legacy_stream_in *s);
} legacy_stream_in_t;

typedef struct legacy_hw_module_methods {
    int (*open)(const struct legacy_hw_module_t *mod, const char *id, struct legacy_hw_device_t **dev);
} legacy_hw_module_methods_t;

typedef struct legacy_hw_module_t {
    uint32_t tag;
    uint16_t module_api_version;
    uint16_t hal_api_version;
    const char *id;
    const char *name;
    const char *author;
    legacy_hw_module_methods_t *methods;
    void *dso;
    uint64_t reserved[32 - 7];
} legacy_hw_module_t;

typedef struct legacy_hw_device_t {
    uint32_t tag;
    uint32_t version;
    legacy_hw_module_t *module;
    uint64_t reserved[12];
    int (*close)(struct legacy_hw_device_t *dev);
} legacy_hw_device_t;

typedef struct legacy_audio_device {
    legacy_hw_device_t common;
    int (*init_check)(const struct legacy_audio_device *dev);
    int (*set_voice_volume)(struct legacy_audio_device *dev, float v);
    int (*set_master_volume)(struct legacy_audio_device *dev, float v);
    int (*set_mode)(struct legacy_audio_device *dev, int mode);
    int (*set_mic_mute)(struct legacy_audio_device *dev, bool st);
    int (*get_mic_mute)(const struct legacy_audio_device *dev, bool *st);
    int (*open_output_stream)(struct legacy_audio_device *dev, int handle, uint32_t devices,
                              uint32_t flags, void *config, legacy_stream_out_t **out,
                              const char *address);
    void (*close_output_stream)(struct legacy_audio_device *dev, legacy_stream_out_t *s);
    int (*open_input_stream)(struct legacy_audio_device *dev, int handle, uint32_t devices,
                             void *config, legacy_stream_in_t **in_s, uint32_t flags,
                             const char *address, int source);
    void (*close_input_stream)(struct legacy_audio_device *dev, legacy_stream_in_t *s);
} legacy_audio_device_t;

#define W45_FMQ_MEMFD_BYTES              65536u
#define W45_FMQ_RING_OFF                 4096u
#define W45_FMQ_RING_BYTES               32768u
#define ANCO_MAX_PORT_CFGS               64u

typedef struct {
    bool     in_use;
    int32_t  cfg_id;
    int32_t  port_id;
    int32_t  io_flags;
    uint32_t stream_usage; /* 1=MEDIA, 2=VOICE_COMM, 3=LOW_LATENCY, 4=CAPTURE */
} anco_port_cfg_entry_t;

typedef struct {
    int32_t     port_id;
    const char *name;
    bool        is_device;
    bool        is_input;
    int32_t     io_flags;
    int32_t     dev_type;
    const char *conn;
} anco_port_spec_t;

static const anco_port_spec_t kAncoPorts[14] = {
    { ANCO_PORT_DEV_OUT_SPEAKER,       "anco_speaker",           true,  false, 0,                    AIDL_DEV_OUT_SPEAKER,     "" },
    { ANCO_PORT_MIX_OUT_PRIMARY,       "anco_primary_out",       false, false, AIDL_OUT_FLAG_PRIMARY, 0,                       "" },
    { ANCO_PORT_DEV_IN_BUILTIN_MIC,    "anco_builtin_mic",       true,  true,  0,                    AIDL_DEV_IN_MICROPHONE,   "" },
    { ANCO_PORT_MIX_IN_PRIMARY,        "anco_primary_in",        false, true,  0,                    0,                        "" },
    { ANCO_PORT_DEV_OUT_EARPIECE,      "anco_earpiece",          true,  false, 0,                    AIDL_DEV_OUT_EARPIECE,    "" },
    { ANCO_PORT_DEV_OUT_WIRED_HEADSET, "anco_wired_headset",     true,  false, 0,                    AIDL_DEV_OUT_HEADSET,     "analog" },
    { ANCO_PORT_DEV_OUT_WIRED_HEADPHN, "anco_wired_headphone",   true,  false, 0,                    AIDL_DEV_OUT_HEADPHONE,   "analog" },
    { ANCO_PORT_DEV_OUT_USB_HEADSET,   "anco_usb_headset",       true,  false, 0,                    AIDL_DEV_OUT_USB_HEADSET, "usb" },
    { ANCO_PORT_DEV_OUT_BT_SCO,        "anco_bt_sco",            true,  false, 0,                    AIDL_DEV_OUT_BT_SCO,      "bt-sco" },
    { ANCO_PORT_DEV_IN_WIRED_HEADSET,  "anco_wired_headset_mic", true,  true,  0,                    AIDL_DEV_IN_HEADSET,      "analog" },
    { ANCO_PORT_DEV_IN_USB_HEADSET,    "anco_usb_headset_mic",   true,  true,  0,                    AIDL_DEV_IN_USB_HEADSET,  "usb" },
    { ANCO_PORT_DEV_IN_BT_SCO,         "anco_bt_sco_mic",        true,  true,  0,                    AIDL_DEV_IN_SCO_HEADSET,  "bt-sco" },
    { ANCO_PORT_MIX_OUT_VOIP_RX,       "anco_voip_rx",           false, false, AIDL_OUT_FLAG_VOIP_RX, 0,                       "" },
    { ANCO_PORT_MIX_OUT_FAST,          "anco_fast_out",          false, false, AIDL_OUT_FLAG_FAST,   0,                        "" },
};

static volatile sig_atomic_t g_aud_stop = 0;

__attribute__((unused))
static void on_aud_sig(int sig) {
    (void)sig;
    g_aud_stop = 1;
}

static inline uint32_t f32_to_bits(float v) {
    uint32_t b = 0u;
    memcpy(&b, &v, sizeof(b));
    return b;
}

static inline float bits_to_f32(uint32_t b) {
    float v = 0.0f;
    memcpy(&v, &b, sizeof(v));
    return v;
}

/* Linear Q20 conversion [0.0f..1.0f] -> [0..1000000].
 * Strictly linear: 1.0f -> 1000000 (0.00 dB), 0.5f -> 500000 (-6.02 dB), 0.0f -> 0.
 * Zero -6 dB headroom attenuation, zero x^1.5 curve! */
static inline uint32_t linear_vol_to_q20(float master_vol, bool master_mute, float stream_vol) {
    if (master_mute) return 0u;
    float prod = master_vol * stream_vol;
    if (prod <= 0.0f || prod != prod) return 0u;
    if (prod >= 1.0f) return 1000000u;
    return (uint32_t)(prod * 1000000.0f + 0.5f);
}

typedef struct {
    pthread_mutex_t lock;
    void *hal_dl;
    legacy_audio_device_t *adev;
    _Atomic bool master_mute;
    _Atomic bool mic_mute;
    _Atomic uint32_t master_vol_bits;
    _Atomic uint32_t last_stream_vol_l_bits;
    _Atomic uint32_t last_stream_vol_r_bits;
    _Atomic int32_t audio_mode;
    _Atomic uint32_t active_route_id;
    int32_t next_patch_id;
    int32_t next_port_cfg_id;
    anco_port_cfg_entry_t port_cfgs[ANCO_MAX_PORT_CFGS];
    _Atomic uint64_t streams_opened;
    _Atomic uint64_t input_streams_opened;
    _Atomic uint64_t pcm_bytes_bridged;
} audio_aidl_svc_t;

typedef struct {
    audio_aidl_svc_t *svc;
    legacy_stream_out_t *hal_out;
    legacy_stream_in_t  *hal_in;
    bool is_input;
    int fmq_fd;
    uint8_t *fmq_map;
    _Atomic uint32_t hw_vol_l_bits;
    _Atomic uint32_t hw_vol_r_bits;
    _Atomic uint32_t stream_usage;
    int32_t port_cfg_id;
    _Atomic bool closed;
    pthread_t worker_thr;
    bool worker_started;
} aidl_stream_ctx_t;

static AIBinder_Class *g_imodule_cls = NULL;
static AIBinder_Class *g_iconfig_cls = NULL;
static AIBinder_Class *g_iefactory_cls = NULL;
static AIBinder_Class *g_istream_out_cls = NULL;
static AIBinder_Class *g_istream_in_cls = NULL;
static AIBinder_Class *g_istream_common_cls = NULL;

static int send_bridge_ctrl_msg(uint16_t cmd, uint16_t usage,
                                uint32_t sample_rate, uint32_t channels,
                                uint32_t period_frames) {
    const char *sp = getenv("ANCO_AUDIO_SOCK");
    if (!sp || !sp[0]) sp = W45_CONT_AUDIO_SOCK_PATH;
    if (strlen(sp) >= sizeof(((struct sockaddr_un *)0)->sun_path)) return -ENAMETOOLONG;

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    w45_str_copy(addr.sun_path, sizeof(addr.sun_path), sp);
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    w45_audio_wire_msg_t msg, rep;
    memset(&msg, 0, sizeof(msg));
    msg.magic = W45_AUDIO_MAGIC;
    msg.cmd = cmd;
    msg.stream_usage = usage;
    msg.sample_rate = sample_rate;
    msg.channels = channels;
    msg.period_frames = period_frames;
    msg.ring_frames = W45_AUDIO_RING_FRAMES;

    int rc = w45_audio_send_ctrl(fd, &msg, -1, -1);
    if (rc == ANCO_OK) {
        rc = w45_audio_recv_ctrl(fd, &rep, NULL, NULL);
    }
    close(fd);
    return rc;
}

static void sync_bridge_linear_volume(audio_aidl_svc_t *svc) {
    if (!svc) return;
    float mv = bits_to_f32(atomic_load_explicit(&svc->master_vol_bits, memory_order_acquire));
    bool mm = atomic_load_explicit(&svc->master_mute, memory_order_acquire);
    float vl = bits_to_f32(atomic_load_explicit(&svc->last_stream_vol_l_bits, memory_order_acquire));
    float vr = bits_to_f32(atomic_load_explicit(&svc->last_stream_vol_r_bits, memory_order_acquire));
    uint32_t ql = linear_vol_to_q20(mv, mm, vl);
    uint32_t qr = linear_vol_to_q20(mv, mm, vr);
    (void)send_bridge_ctrl_msg(W49B_ANCO_CMD_SET_VOLUME, 1u, ql, qr, 0u);
}

static const anco_port_spec_t *find_port_spec(int32_t port_id) {
    for (size_t i = 0; i < sizeof(kAncoPorts) / sizeof(kAncoPorts[0]); ++i) {
        if (kAncoPorts[i].port_id == port_id) return &kAncoPorts[i];
    }
    return NULL;
}

static uint32_t classify_port_usage(int32_t port_id, int32_t io_flags) {
    if (port_id == ANCO_PORT_MIX_IN_PRIMARY || port_id == ANCO_PORT_DEV_IN_BUILTIN_MIC ||
        port_id == ANCO_PORT_DEV_IN_WIRED_HEADSET || port_id == ANCO_PORT_DEV_IN_USB_HEADSET ||
        port_id == ANCO_PORT_DEV_IN_BT_SCO) {
        return 4u;
    }
    if (port_id == ANCO_PORT_MIX_OUT_VOIP_RX ||
        (io_flags & (AIDL_OUT_FLAG_VOIP_RX | LEGACY_OUT_FLAG_VOIP_RX)) != 0) {
        return 2u; /* VOICE_COMMUNICATION */
    }
    if (port_id == ANCO_PORT_MIX_OUT_FAST ||
        (io_flags == AIDL_OUT_FLAG_FAST) ||
        ((io_flags & LEGACY_OUT_FLAG_FAST) != 0 && (io_flags & AIDL_OUT_FLAG_PRIMARY) == 0)) {
        return 3u; /* LOW_LATENCY */
    }
    return 1u; /* MEDIA / MUSIC */
}

static uint32_t port_id_to_host_route(int32_t port_id) {
    switch (port_id) {
        case ANCO_PORT_DEV_OUT_SPEAKER:       return ANCO_ROUTE_SPEAKER;
        case ANCO_PORT_DEV_OUT_EARPIECE:      return ANCO_ROUTE_EARPIECE;
        case ANCO_PORT_DEV_OUT_WIRED_HEADSET: return ANCO_ROUTE_WIRED_HEADSET;
        case ANCO_PORT_DEV_OUT_WIRED_HEADPHN: return ANCO_ROUTE_WIRED_HEADPHN;
        case ANCO_PORT_DEV_OUT_USB_HEADSET:   return ANCO_ROUTE_USB_HEADSET;
        case ANCO_PORT_DEV_OUT_BT_SCO:        return ANCO_ROUTE_BT_SCO;
        default:                              return 0u;
    }
}

static int32_t upsert_port_cfg_locked(audio_aidl_svc_t *svc, int32_t req_cfg_id,
                                      int32_t port_id, int32_t io_flags) {
    if (!find_port_spec(port_id)) {
        port_id = ANCO_PORT_MIX_OUT_PRIMARY;
    }
    const anco_port_spec_t *sp = find_port_spec(port_id);
    if (io_flags == 0 && sp) {
        io_flags = sp->io_flags;
    }
    int32_t cfg_id = (req_cfg_id > 0) ? req_cfg_id : (++svc->next_port_cfg_id);
    if (cfg_id > svc->next_port_cfg_id) {
        svc->next_port_cfg_id = cfg_id;
    }
    uint32_t usage = classify_port_usage(port_id, io_flags);

    int free_idx = -1;
    for (size_t i = 0; i < ANCO_MAX_PORT_CFGS; ++i) {
        if (svc->port_cfgs[i].in_use && svc->port_cfgs[i].cfg_id == cfg_id) {
            svc->port_cfgs[i].port_id = port_id;
            svc->port_cfgs[i].io_flags = io_flags;
            svc->port_cfgs[i].stream_usage = usage;
            return cfg_id;
        }
        if (!svc->port_cfgs[i].in_use && free_idx < 0) {
            free_idx = (int)i;
        }
    }
    int idx = (free_idx >= 0) ? free_idx : (int)((uint32_t)cfg_id % ANCO_MAX_PORT_CFGS);
    svc->port_cfgs[idx].in_use = true;
    svc->port_cfgs[idx].cfg_id = cfg_id;
    svc->port_cfgs[idx].port_id = port_id;
    svc->port_cfgs[idx].io_flags = io_flags;
    svc->port_cfgs[idx].stream_usage = usage;
    return cfg_id;
}

static const anco_port_cfg_entry_t *lookup_port_cfg_locked(const audio_aidl_svc_t *svc,
                                                           int32_t cfg_id) {
    if (cfg_id <= 0) return NULL;
    for (size_t i = 0; i < ANCO_MAX_PORT_CFGS; ++i) {
        if (svc->port_cfgs[i].in_use && svc->port_cfgs[i].cfg_id == cfg_id) {
            return &svc->port_cfgs[i];
        }
    }
    return NULL;
}

static void load_primary_hal_locked(audio_aidl_svc_t *svc, const char *override_so) {
    if (svc->adev) return;
    const char *so_path = (override_so && override_so[0]) ? override_so :
                          getenv("ANCO_PRIMARY_AUDIO_SO");
    if (!so_path || !so_path[0]) so_path = "/vendor/lib64/hw/audio.primary.anco.so";

    void *dl = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    if (!dl) return;
    const legacy_hw_module_t *hmi = (const legacy_hw_module_t *)dlsym(dl, "HMI");
    if (!hmi || !hmi->methods || !hmi->methods->open) {
        dlclose(dl);
        return;
    }
    legacy_hw_device_t *dev = NULL;
    if (hmi->methods->open(hmi, "audio_hw_if", &dev) != 0 || !dev) {
        dlclose(dl);
        return;
    }
    svc->hal_dl = dl;
    svc->adev = (legacy_audio_device_t *)dev;
}

static void *fmq_pcm_drain_worker(void *arg) {
    aidl_stream_ctx_t *sc = (aidl_stream_ctx_t *)arg;
    uint8_t period_buf[W45_AUDIO_PERIOD_BYTES];

    while (!atomic_load(&sc->closed) && !g_aud_stop) {
        if (!sc->fmq_map) break;
        _Atomic uint64_t *rptr = (_Atomic uint64_t *)(void *)(sc->fmq_map + 0x00u);
        _Atomic uint64_t *wptr = (_Atomic uint64_t *)(void *)(sc->fmq_map + 0x40u);
        uint64_t r = atomic_load_explicit(rptr, memory_order_relaxed);
        uint64_t w = atomic_load_explicit(wptr, memory_order_acquire);
        if (w <= r) {
            usleep(2000);
            continue;
        }
        uint64_t avail = w - r;
        if (avail > W45_FMQ_RING_BYTES) {
            r = w - W45_FMQ_RING_BYTES;
            avail = W45_FMQ_RING_BYTES;
        }
        size_t chunk = (avail > sizeof(period_buf)) ? sizeof(period_buf) : (size_t)avail;
        chunk &= ~(size_t)3u;
        if (chunk == 0) {
            usleep(1000);
            continue;
        }
        size_t pos = (size_t)(r % W45_FMQ_RING_BYTES);
        size_t first = W45_FMQ_RING_BYTES - pos;
        if (first >= chunk) {
            memcpy(period_buf, sc->fmq_map + W45_FMQ_RING_OFF + pos, chunk);
        } else {
            memcpy(period_buf, sc->fmq_map + W45_FMQ_RING_OFF + pos, first);
            memcpy(period_buf + first, sc->fmq_map + W45_FMQ_RING_OFF, chunk - first);
        }
        atomic_store_explicit(rptr, r + chunk, memory_order_release);

        /* Strictly 0.0 dB bit-transparent pass-through: host HPAE + CS35L43 Halo DSP
         * and OH_AudioRenderer_SetVolume own loudness & speaker protection! */
        if (sc->hal_out && sc->hal_out->write) {
            ssize_t wr = sc->hal_out->write(sc->hal_out, period_buf, chunk);
            if (wr > 0 && sc->svc) {
                atomic_fetch_add(&sc->svc->pcm_bytes_bridged, (uint64_t)wr);
            }
        }
    }
    return NULL;
}

static void *fmq_pcm_capture_worker(void *arg) {
    aidl_stream_ctx_t *sc = (aidl_stream_ctx_t *)arg;
    uint8_t period_buf[W45_AUDIO_PERIOD_BYTES];

    while (!atomic_load(&sc->closed) && !g_aud_stop) {
        if (!sc->fmq_map) break;
        _Atomic uint64_t *rptr = (_Atomic uint64_t *)(void *)(sc->fmq_map + 0x00u);
        _Atomic uint64_t *wptr = (_Atomic uint64_t *)(void *)(sc->fmq_map + 0x40u);
        uint64_t r = atomic_load_explicit(rptr, memory_order_acquire);
        uint64_t w = atomic_load_explicit(wptr, memory_order_relaxed);
        uint64_t used = (w >= r) ? (w - r) : 0ull;
        if (used + sizeof(period_buf) > W45_FMQ_RING_BYTES) {
            /* Only pull from host mic when client is actively consuming FMQ! */
            usleep(5000);
            continue;
        }
        memset(period_buf, 0, sizeof(period_buf));
        if (sc->hal_in && sc->hal_in->read) {
            (void)sc->hal_in->read(sc->hal_in, period_buf, sizeof(period_buf));
        } else {
            usleep(5000);
        }
        size_t pos = (size_t)(w % W45_FMQ_RING_BYTES);
        size_t first = W45_FMQ_RING_BYTES - pos;
        if (first >= sizeof(period_buf)) {
            memcpy(sc->fmq_map + W45_FMQ_RING_OFF + pos, period_buf, sizeof(period_buf));
        } else {
            memcpy(sc->fmq_map + W45_FMQ_RING_OFF + pos, period_buf, first);
            memcpy(sc->fmq_map + W45_FMQ_RING_OFF, period_buf + first, sizeof(period_buf) - first);
        }
        atomic_store_explicit(wptr, w + sizeof(period_buf), memory_order_release);
    }
    return NULL;
}

static void stream_ctx_close(aidl_stream_ctx_t *sc) {
    if (!sc) return;
    bool prev = atomic_exchange(&sc->closed, true);
    if (!prev && sc->worker_started) {
        pthread_join(sc->worker_thr, NULL);
        sc->worker_started = false;
    }
    if (sc->hal_out && sc->svc) {
        if (sc->hal_out->standby) (void)sc->hal_out->standby(sc->hal_out);
        pthread_mutex_lock(&sc->svc->lock);
        if (sc->svc->adev && sc->svc->adev->close_output_stream) {
            sc->svc->adev->close_output_stream(sc->svc->adev, sc->hal_out);
        }
        pthread_mutex_unlock(&sc->svc->lock);
        sc->hal_out = NULL;
    }
    if (sc->hal_in && sc->svc) {
        if (sc->hal_in->standby) (void)sc->hal_in->standby(sc->hal_in);
        pthread_mutex_lock(&sc->svc->lock);
        if (sc->svc->adev && sc->svc->adev->close_input_stream) {
            sc->svc->adev->close_input_stream(sc->svc->adev, sc->hal_in);
        }
        pthread_mutex_unlock(&sc->svc->lock);
        sc->hal_in = NULL;
    }
    if (sc->fmq_map && sc->fmq_map != MAP_FAILED) {
        munmap(sc->fmq_map, W45_FMQ_MEMFD_BYTES);
        sc->fmq_map = NULL;
    }
    if (sc->fmq_fd >= 0) {
        close(sc->fmq_fd);
        sc->fmq_fd = -1;
    }
}

static void write_fmq_descriptor(AParcel *out, int fmq_fd, int32_t data_off,
                                 int64_t data_ext, int32_t quantum) {
    int32_t ms = w45_parcelable_begin(out);
    const int32_t offsets[4] = { 0x00, 0x40, data_off, 0x80 };
    const int64_t extents[4] = { 8, 8, data_ext, 4 };
    (void)AParcel_writeInt32(out, 4);
    for (int i = 0; i < 4; ++i) {
        int32_t gs = w45_parcelable_begin(out);
        (void)AParcel_writeInt32(out, 0);
        (void)AParcel_writeInt32(out, 0);
        (void)AParcel_writeInt32(out, offsets[i]);
        (void)AParcel_writeInt64(out, extents[i]);
        w45_parcelable_end(out, gs);
    }
    int32_t nhs = w45_parcelable_begin(out);
    (void)AParcel_writeInt32(out, 1);
    (void)AParcel_writeParcelFileDescriptor(out, fmq_fd);
    (void)AParcel_writeInt32(out, 0);
    w45_parcelable_end(out, nhs);

    (void)AParcel_writeInt32(out, quantum);
    (void)AParcel_writeInt32(out, 1);
    w45_parcelable_end(out, ms);
}

static void write_audio_port_spec(AParcel *out, const anco_port_spec_t *sp) {
    int32_t ps = w45_parcelable_begin(out);
    (void)AParcel_writeInt32(out, sp->port_id);
    (void)AParcel_writeString(out, sp->name, (int32_t)strlen(sp->name));
    (void)AParcel_writeInt32(out, 1);
    {
        int32_t prs = w45_parcelable_begin(out);
        int32_t fs = w45_parcelable_begin(out);
        (void)AParcel_writeByte(out, 1);
        (void)AParcel_writeByte(out, 1);
        (void)AParcel_writeString(out, "", 0);
        w45_parcelable_end(out, fs);
        (void)AParcel_writeInt32(out, 1);
        (void)AParcel_writeInt32(out, 3);
        (void)AParcel_writeInt32(out, 3); /* LAYOUT_STEREO */
        (void)AParcel_writeInt32(out, 1);
        (void)AParcel_writeInt32(out, (int32_t)W45_AUDIO_SAMPLE_RATE);
        w45_parcelable_end(out, prs);
    }
    /* AudioIoFlags union: tag=0 (input), tag=1 (output) */
    (void)AParcel_writeInt32(out, sp->is_input ? 0 : 1);
    (void)AParcel_writeInt32(out, sp->is_device ? 0 : sp->io_flags);
    (void)AParcel_writeInt32(out, 0);
    (void)AParcel_writeInt32(out, 0);
    if (sp->is_device) {
        (void)AParcel_writeInt32(out, 1);
        int32_t ds = w45_parcelable_begin(out);
        int32_t dds = w45_parcelable_begin(out);
        int32_t desc_s = w45_parcelable_begin(out);
        (void)AParcel_writeInt32(out, sp->dev_type);
        (void)AParcel_writeString(out, sp->conn, (int32_t)strlen(sp->conn));
        w45_parcelable_end(out, desc_s);
        (void)AParcel_writeInt32(out, 0);
        (void)AParcel_writeString(out, "", 0);
        w45_parcelable_end(out, dds);
        (void)AParcel_writeInt32(out, (sp->port_id == ANCO_PORT_DEV_OUT_SPEAKER ||
                                       sp->port_id == ANCO_PORT_DEV_OUT_EARPIECE ||
                                       sp->port_id == ANCO_PORT_DEV_IN_BUILTIN_MIC) ? 1 : 0);
        (void)AParcel_writeInt32(out, 0);
        w45_parcelable_end(out, ds);
    } else {
        (void)AParcel_writeInt32(out, 2);
        int32_t mxs = w45_parcelable_begin(out);
        (void)AParcel_writeInt32(out, 0);
        (void)AParcel_writeInt32(out, 4);
        (void)AParcel_writeInt32(out, 4);
        (void)AParcel_writeInt32(out, 0);
        w45_parcelable_end(out, mxs);
    }
    w45_parcelable_end(out, ps);
}

static void write_audio_port_config_v2(AParcel *out, int32_t cfg_id,
                                       const anco_port_spec_t *sp, int32_t io_flags) {
    int32_t ps = w45_parcelable_begin(out);
    (void)AParcel_writeInt32(out, cfg_id);
    (void)AParcel_writeInt32(out, sp->port_id);
    /* sampleRate: Int { value = 48000 } */
    (void)AParcel_writeInt32(out, 1);
    {
        int32_t srs = w45_parcelable_begin(out);
        (void)AParcel_writeInt32(out, (int32_t)W45_AUDIO_SAMPLE_RATE);
        w45_parcelable_end(out, srs);
    }
    /* channelMask: AudioChannelLayout union (tag=3 layoutMask, LAYOUT_STEREO=3) */
    (void)AParcel_writeInt32(out, 1);
    (void)AParcel_writeInt32(out, 3);
    (void)AParcel_writeInt32(out, 3);
    /* format: AudioFormatDescription { type=PCM(1), pcm=PCM_16_BIT(1), encoding="" } */
    (void)AParcel_writeInt32(out, 1);
    {
        int32_t fs = w45_parcelable_begin(out);
        (void)AParcel_writeByte(out, 1);
        (void)AParcel_writeByte(out, 1);
        (void)AParcel_writeString(out, "", 0);
        w45_parcelable_end(out, fs);
    }
    /* gain: null */
    (void)AParcel_writeInt32(out, 0);
    /* flags: AudioIoFlags union */
    (void)AParcel_writeInt32(out, 1);
    (void)AParcel_writeInt32(out, sp->is_input ? 0 : 1);
    (void)AParcel_writeInt32(out, sp->is_device ? 0 : io_flags);
    /* ext: AudioPortExt union */
    if (sp->is_device) {
        (void)AParcel_writeInt32(out, 1);
        int32_t dds = w45_parcelable_begin(out);
        int32_t desc_s = w45_parcelable_begin(out);
        (void)AParcel_writeInt32(out, sp->dev_type);
        (void)AParcel_writeString(out, sp->conn, (int32_t)strlen(sp->conn));
        w45_parcelable_end(out, desc_s);
        (void)AParcel_writeInt32(out, 0);
        (void)AParcel_writeString(out, "", 0);
        w45_parcelable_end(out, dds);
    } else {
        (void)AParcel_writeInt32(out, 2);
        int32_t mxs = w45_parcelable_begin(out);
        (void)AParcel_writeInt32(out, cfg_id);
        (void)AParcel_writeInt32(out, 0);
        (void)AParcel_writeInt32(out, 0);
        w45_parcelable_end(out, mxs);
    }
    w45_parcelable_end(out, ps);
}

static void skip_nested_parcelable(const AParcel *in) {
    int32_t start = AParcel_getDataPosition(in);
    int32_t sub_sz = 0;
    if (AParcel_readInt32(in, &sub_sz) == STATUS_OK && sub_sz >= 4) {
        (void)AParcel_setDataPosition(in, start + sub_sz);
    }
}

static void parse_audio_port_config_req(const AParcel *in, int32_t *out_cfg_id,
                                        int32_t *out_port_id, int32_t *out_io_flags) {
    *out_cfg_id = 0;
    *out_port_id = ANCO_PORT_MIX_OUT_PRIMARY;
    *out_io_flags = 0;
    if (!in) return;

    int32_t start = AParcel_getDataPosition(in);
    int32_t p_sz = 0;
    if (AParcel_readInt32(in, &p_sz) != STATUS_OK || p_sz < 12) return;
    int32_t end_pos = start + p_sz;

    (void)AParcel_readInt32(in, out_cfg_id);
    (void)AParcel_readInt32(in, out_port_id);

    /* Optional Int sampleRate */
    int32_t has_sr = 0;
    if (AParcel_getDataPosition(in) + 4 <= end_pos && AParcel_readInt32(in, &has_sr) == STATUS_OK && has_sr != 0) {
        skip_nested_parcelable(in);
    }
    /* Optional AudioChannelLayout union (tag + int32) */
    int32_t has_ch = 0;
    if (AParcel_getDataPosition(in) + 4 <= end_pos && AParcel_readInt32(in, &has_ch) == STATUS_OK && has_ch != 0) {
        int32_t tag = 0, val = 0;
        (void)AParcel_readInt32(in, &tag);
        (void)AParcel_readInt32(in, &val);
    }
    /* Optional AudioFormatDescription parcelable */
    int32_t has_fmt = 0;
    if (AParcel_getDataPosition(in) + 4 <= end_pos && AParcel_readInt32(in, &has_fmt) == STATUS_OK && has_fmt != 0) {
        skip_nested_parcelable(in);
    }
    /* Optional AudioGainConfig parcelable */
    int32_t has_gain = 0;
    if (AParcel_getDataPosition(in) + 4 <= end_pos && AParcel_readInt32(in, &has_gain) == STATUS_OK && has_gain != 0) {
        skip_nested_parcelable(in);
    }
    /* Optional AudioIoFlags union (tag + flags) */
    int32_t has_fl = 0;
    if (AParcel_getDataPosition(in) + 4 <= end_pos && AParcel_readInt32(in, &has_fl) == STATUS_OK && has_fl != 0) {
        int32_t fl_tag = 0, fl_val = 0;
        if (AParcel_readInt32(in, &fl_tag) == STATUS_OK &&
            AParcel_readInt32(in, &fl_val) == STATUS_OK) {
            *out_io_flags = fl_val;
        }
    }
    (void)AParcel_setDataPosition(in, end_pos);
}

static void *passthrough_create(void *args) { return args; }
static void passthrough_destroy(void *ud) { (void)ud; }

static void stream_ctx_destroy(void *ud) {
    aidl_stream_ctx_t *sc = (aidl_stream_ctx_t *)ud;
    if (sc) {
        stream_ctx_close(sc);
        free(sc);
    }
}

static binder_status_t stream_common_transact(AIBinder *b, transaction_code_t code,
                                              const AParcel *in, AParcel *out) {
    (void)in;
    aidl_stream_ctx_t *sc = (aidl_stream_ctx_t *)AIBinder_getUserData(b);
    switch (code) {
        case AIDL_TX_GET_VERSION:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, AUDIO_CORE_VERSION);
        case AIDL_TX_GET_HASH:
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, AUDIO_CORE_HASH, (int32_t)strlen(AUDIO_CORE_HASH));
        case 0x01u:
            stream_ctx_close(sc);
            return w45_write_ok_header(out);
        case 0x05u:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 0);
        default:
            return w45_write_ok_header(out);
    }
}

static binder_status_t stream_out_transact(AIBinder *b, transaction_code_t code,
                                           const AParcel *in, AParcel *out) {
    aidl_stream_ctx_t *sc = (aidl_stream_ctx_t *)AIBinder_getUserData(b);
    switch (code) {
        case AIDL_TX_GET_VERSION:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, AUDIO_CORE_VERSION);
        case AIDL_TX_GET_HASH:
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, AUDIO_CORE_HASH, (int32_t)strlen(AUDIO_CORE_HASH));
        case 0x01u: {
            AIBinder *cmn = AIBinder_new(g_istream_common_cls, sc);
            if (!cmn) return -12;
            w45_binder_mark_vintf(cmn);
            (void)w45_write_ok_header(out);
            binder_status_t rc = AParcel_writeStrongBinder(out, cmn);
            AIBinder_decStrong(cmn);
            return rc;
        }
        case 0x04u: { /* getHwVolume() -> float[2] */
            float vl = sc ? bits_to_f32(atomic_load_explicit(&sc->hw_vol_l_bits, memory_order_acquire)) : 1.0f;
            float vr = sc ? bits_to_f32(atomic_load_explicit(&sc->hw_vol_r_bits, memory_order_acquire)) : 1.0f;
            (void)w45_write_ok_header(out);
            (void)AParcel_writeInt32(out, 2);
            (void)AParcel_writeFloat(out, vl);
            return AParcel_writeFloat(out, vr);
        }
        case 0x05u: { /* setHwVolume(in float[] channelVolumes) */
            if (!sc || !in) return STATUS_BAD_VALUE;
            int32_t cnt = 0;
            if (AParcel_readInt32(in, &cnt) != STATUS_OK || cnt <= 0 || cnt > 8) {
                (void)AParcel_writeInt32(out, -3 /* EX_ILLEGAL_ARGUMENT */);
                (void)AParcel_writeString(out, "bad_hw_vol_cnt", 14);
                return STATUS_OK;
            }
            float vl = 1.0f, vr = 1.0f;
            if (AParcel_readFloat(in, &vl) != STATUS_OK) return STATUS_BAD_VALUE;
            vr = vl;
            if (cnt >= 2 && AParcel_readFloat(in, &vr) != STATUS_OK) return STATUS_BAD_VALUE;
            if (vl != vl || vr != vr || vl < 0.0f || vl > 1.0f || vr < 0.0f || vr > 1.0f) {
                (void)AParcel_writeInt32(out, -3 /* EX_ILLEGAL_ARGUMENT */);
                (void)AParcel_writeString(out, "hw_vol_out_of_range", 19);
                return STATUS_OK;
            }
            atomic_store_explicit(&sc->hw_vol_l_bits, f32_to_bits(vl), memory_order_release);
            atomic_store_explicit(&sc->hw_vol_r_bits, f32_to_bits(vr), memory_order_release);
            if (sc->svc) {
                atomic_store_explicit(&sc->svc->last_stream_vol_l_bits, f32_to_bits(vl), memory_order_release);
                atomic_store_explicit(&sc->svc->last_stream_vol_r_bits, f32_to_bits(vr), memory_order_release);
                sync_bridge_linear_volume(sc->svc);
            }
            return w45_write_ok_header(out);
        }
        case 0x06u:
        case 0x08u:
        case 0x0au:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 0);
        case 0x0cu: {
            (void)w45_write_ok_header(out);
            int32_t ps = w45_parcelable_begin(out);
            (void)AParcel_writeFloat(out, 1.0f);
            (void)AParcel_writeFloat(out, 1.0f);
            (void)AParcel_writeInt32(out, 0);
            (void)AParcel_writeInt32(out, 0);
            w45_parcelable_end(out, ps);
            return STATUS_OK;
        }
        default:
            return w45_write_ok_header(out);
    }
}

static binder_status_t stream_in_transact(AIBinder *b, transaction_code_t code,
                                          const AParcel *in, AParcel *out) {
    (void)in;
    aidl_stream_ctx_t *sc = (aidl_stream_ctx_t *)AIBinder_getUserData(b);
    switch (code) {
        case AIDL_TX_GET_VERSION:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, AUDIO_CORE_VERSION);
        case AIDL_TX_GET_HASH:
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, AUDIO_CORE_HASH, (int32_t)strlen(AUDIO_CORE_HASH));
        case 0x01u: { /* getStreamCommon() -> IStreamCommon */
            AIBinder *cmn = AIBinder_new(g_istream_common_cls, sc);
            if (!cmn) return -12;
            w45_binder_mark_vintf(cmn);
            (void)w45_write_ok_header(out);
            binder_status_t rc = AParcel_writeStrongBinder(out, cmn);
            AIBinder_decStrong(cmn);
            return rc;
        }
        case 0x03u: /* getMicrophoneDirection -> UNSPECIFIED (0) */
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 0);
        case 0x05u: /* getMicrophoneFieldDimension -> 0.0f */
            (void)w45_write_ok_header(out);
            return AParcel_writeFloat(out, 0.0f);
        case 0x08u: /* getActiveMicrophones -> [] */
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 0);
        case 0x09u: /* getHwGain -> float[2] {1.0f, 1.0f} */
            (void)w45_write_ok_header(out);
            (void)AParcel_writeInt32(out, 2);
            (void)AParcel_writeFloat(out, 1.0f);
            return AParcel_writeFloat(out, 1.0f);
        default:
            return w45_write_ok_header(out);
    }
}

static binder_status_t imodule_open_stream_common(audio_aidl_svc_t *svc, bool is_input,
                                                  const AParcel *in, AParcel *out) {
    aidl_stream_ctx_t *sc = (aidl_stream_ctx_t *)calloc(1, sizeof(*sc));
    if (!sc) return -12;
    sc->svc = svc;
    sc->is_input = is_input;

    int32_t port_cfg_id = 0;
    if (in) {
        int32_t p_sz = 0;
        if (AParcel_readInt32(in, &p_sz) == STATUS_OK && p_sz >= 8) {
            (void)AParcel_readInt32(in, &port_cfg_id);
        }
    }
    sc->port_cfg_id = port_cfg_id;

    uint32_t stream_usage = is_input ? 4u : 1u;
    uint32_t hal_flags = 0u;
    int32_t cur_mode = atomic_load_explicit(&svc->audio_mode, memory_order_acquire);

    pthread_mutex_lock(&svc->lock);
    const anco_port_cfg_entry_t *pcfg = lookup_port_cfg_locked(svc, port_cfg_id);
    if (!is_input) {
        if (pcfg && pcfg->stream_usage >= 1u && pcfg->stream_usage <= 3u) {
            stream_usage = pcfg->stream_usage;
        } else if (port_cfg_id == ANCO_PORT_MIX_OUT_VOIP_RX) {
            stream_usage = 2u;
        } else if (port_cfg_id == ANCO_PORT_MIX_OUT_FAST) {
            stream_usage = 3u;
        }
        if (cur_mode == 2 || cur_mode == 3) {
            stream_usage = 2u;
        }
        if (stream_usage == 2u) hal_flags = LEGACY_OUT_FLAG_VOIP_RX;
        else if (stream_usage == 3u) hal_flags = LEGACY_OUT_FLAG_FAST;
    }
    load_primary_hal_locked(svc, NULL);
    if (svc->adev) {
        int input_src = (cur_mode == 2 || cur_mode == 3) ? 7 /* AUDIO_SOURCE_VOICE_COMMUNICATION */ : 1;
        if (is_input && svc->adev->open_input_stream) {
            (void)svc->adev->open_input_stream(svc->adev, 2, 0x80000004u, NULL, &sc->hal_in, 0u, "", input_src);
        } else if (!is_input && svc->adev->open_output_stream) {
            (void)svc->adev->open_output_stream(svc->adev, 1, 0x2u, hal_flags, NULL, &sc->hal_out, "");
        }
    }
    pthread_mutex_unlock(&svc->lock);

    atomic_init(&sc->hw_vol_l_bits, f32_to_bits(1.0f));
    atomic_init(&sc->hw_vol_r_bits, f32_to_bits(1.0f));
    atomic_init(&sc->stream_usage, stream_usage);

    if (!is_input) {
        (void)send_bridge_ctrl_msg(W49B_ANCO_CMD_SET_OUT_USAGE, (uint16_t)stream_usage, 0u, 0u, 0u);
        sync_bridge_linear_volume(svc);
    }

    sc->fmq_fd = memfd_create(is_input ? "anco_aidl_fmq_in" : "anco_aidl_fmq_out", MFD_CLOEXEC);
    if (sc->fmq_fd < 0 || ftruncate(sc->fmq_fd, W45_FMQ_MEMFD_BYTES) != 0) {
        if (sc->fmq_fd >= 0) close(sc->fmq_fd);
        stream_ctx_close(sc);
        free(sc);
        return -12;
    }
    void *mp = mmap(NULL, W45_FMQ_MEMFD_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, sc->fmq_fd, 0);
    if (mp == MAP_FAILED) {
        close(sc->fmq_fd);
        sc->fmq_fd = -1;
        stream_ctx_close(sc);
        free(sc);
        return -12;
    }
    sc->fmq_map = (uint8_t *)mp;
    memset(sc->fmq_map, 0, W45_FMQ_MEMFD_BYTES);

    void *(*wfn)(void *) = is_input ? fmq_pcm_capture_worker : fmq_pcm_drain_worker;
    if (pthread_create(&sc->worker_thr, NULL, wfn, sc) == 0) {
        sc->worker_started = true;
    }
    atomic_fetch_add(&svc->streams_opened, 1u);
    if (is_input) atomic_fetch_add(&svc->input_streams_opened, 1u);

    AIBinder *sbinder = AIBinder_new(is_input ? g_istream_in_cls : g_istream_out_cls, sc);
    if (!sbinder) {
        stream_ctx_close(sc);
        free(sc);
        return -12;
    }
    w45_binder_mark_vintf(sbinder);

    (void)w45_write_ok_header(out);
    int32_t rs = w45_parcelable_begin(out);
    (void)AParcel_writeStrongBinder(out, sbinder);
    int32_t ds = w45_parcelable_begin(out);
    write_fmq_descriptor(out, sc->fmq_fd, 0x100, 64, 32);
    write_fmq_descriptor(out, sc->fmq_fd, 0x200, 64, 64);
    (void)AParcel_writeInt32(out, (int32_t)W45_AUDIO_BYTES_PER_FRAME);
    (void)AParcel_writeInt32(out, (int32_t)(W45_AUDIO_PERIOD_FRAMES * 4u));
    (void)AParcel_writeInt32(out, 0);
    write_fmq_descriptor(out, sc->fmq_fd, (int32_t)W45_FMQ_RING_OFF, W45_FMQ_RING_BYTES, 1);
    w45_parcelable_end(out, ds);
    w45_parcelable_end(out, rs);

    AIBinder_decStrong(sbinder);
    return STATUS_OK;
}

static binder_status_t imodule_transact(AIBinder *b, transaction_code_t code,
                                        const AParcel *in, AParcel *out) {
    audio_aidl_svc_t *svc = (audio_aidl_svc_t *)AIBinder_getUserData(b);
    if (!svc) return STATUS_BAD_VALUE;

    switch (code) {
        case AIDL_TX_GET_VERSION:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, AUDIO_CORE_VERSION);

        case AIDL_TX_GET_HASH:
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, AUDIO_CORE_HASH, (int32_t)strlen(AUDIO_CORE_HASH));

        case 0x02u:
        case 0x03u:
        case 0x04u:
        case 0x05u:
        case 0x20u:
            (void)w45_write_ok_header(out);
            return AParcel_writeStrongBinder(out, NULL);

        case 0x08u:
        case 0x0au:
        case 0x22u:
        case 0x26u:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 0);

        case 0x09u: { /* getAudioPort(int32 portId) */
            int32_t pid = ANCO_PORT_DEV_OUT_SPEAKER;
            if (in) (void)AParcel_readInt32(in, &pid);
            const anco_port_spec_t *sp = find_port_spec(pid);
            if (!sp) sp = &kAncoPorts[0];
            (void)w45_write_ok_header(out);
            write_audio_port_spec(out, sp);
            return STATUS_OK;
        }

        case 0x0bu: { /* getAudioPorts() -> AudioPort[14] */
            const int32_t cnt = (int32_t)(sizeof(kAncoPorts) / sizeof(kAncoPorts[0]));
            (void)w45_write_ok_header(out);
            (void)AParcel_writeInt32(out, cnt);
            for (int32_t i = 0; i < cnt; ++i) {
                write_audio_port_spec(out, &kAncoPorts[i]);
            }
            return STATUS_OK;
        }

        case 0x0cu:
        case 0x0du: { /* getAudioRoutes() / getAudioRoutesForAudioPort() */
            static const int32_t kOutDevPorts[6] = {
                ANCO_PORT_DEV_OUT_SPEAKER, ANCO_PORT_DEV_OUT_EARPIECE,
                ANCO_PORT_DEV_OUT_WIRED_HEADSET, ANCO_PORT_DEV_OUT_WIRED_HEADPHN,
                ANCO_PORT_DEV_OUT_USB_HEADSET, ANCO_PORT_DEV_OUT_BT_SCO,
            };
            static const int32_t kInDevPorts[4] = {
                ANCO_PORT_DEV_IN_BUILTIN_MIC, ANCO_PORT_DEV_IN_WIRED_HEADSET,
                ANCO_PORT_DEV_IN_USB_HEADSET, ANCO_PORT_DEV_IN_BT_SCO,
            };
            (void)w45_write_ok_header(out);
            (void)AParcel_writeInt32(out, 7);
            for (int i = 0; i < 6; ++i) {
                int32_t r = w45_parcelable_begin(out);
                (void)AParcel_writeInt32(out, 3);
                (void)AParcel_writeInt32(out, ANCO_PORT_MIX_OUT_PRIMARY);
                (void)AParcel_writeInt32(out, ANCO_PORT_MIX_OUT_VOIP_RX);
                (void)AParcel_writeInt32(out, ANCO_PORT_MIX_OUT_FAST);
                (void)AParcel_writeInt32(out, kOutDevPorts[i]);
                (void)AParcel_writeBool(out, false);
                w45_parcelable_end(out, r);
            }
            {
                int32_t r = w45_parcelable_begin(out);
                (void)AParcel_writeInt32(out, 4);
                for (int i = 0; i < 4; ++i) {
                    (void)AParcel_writeInt32(out, kInDevPorts[i]);
                }
                (void)AParcel_writeInt32(out, ANCO_PORT_MIX_IN_PRIMARY);
                (void)AParcel_writeBool(out, false);
                w45_parcelable_end(out, r);
            }
            return STATUS_OK;
        }

        case 0x0eu: /* openInputStream */
            return imodule_open_stream_common(svc, true, in, out);

        case 0x0fu: /* openOutputStream */
            return imodule_open_stream_common(svc, false, in, out);

        case 0x10u: { /* resetAudioPortConfig(int32 portConfigId) */
            int32_t cid = 0;
            if (in) (void)AParcel_readInt32(in, &cid);
            pthread_mutex_lock(&svc->lock);
            for (size_t i = 0; i < ANCO_MAX_PORT_CFGS; ++i) {
                if (svc->port_cfgs[i].in_use && svc->port_cfgs[i].cfg_id == cid) {
                    svc->port_cfgs[i].in_use = false;
                }
            }
            pthread_mutex_unlock(&svc->lock);
            return w45_write_ok_header(out);
        }

        case 0x11u: { /* setAudioPatch(in AudioPatch requested) -> AudioPatch */
            int32_t req_pid = 0;
            int32_t src_cnt = 0, sink_cnt = 0;
            int32_t src_ids[8] = { ANCO_PORT_MIX_OUT_PRIMARY };
            int32_t sink_ids[8] = { ANCO_PORT_DEV_OUT_SPEAKER };
            if (in) {
                int32_t p_sz = 0;
                if (AParcel_readInt32(in, &p_sz) == STATUS_OK && p_sz >= 16) {
                    (void)AParcel_readInt32(in, &req_pid);
                    if (AParcel_readInt32(in, &src_cnt) == STATUS_OK && src_cnt > 0 && src_cnt <= 8) {
                        for (int32_t i = 0; i < src_cnt; ++i) {
                            (void)AParcel_readInt32(in, &src_ids[i]);
                        }
                    } else {
                        src_cnt = 1;
                    }
                    if (AParcel_readInt32(in, &sink_cnt) == STATUS_OK && sink_cnt > 0 && sink_cnt <= 8) {
                        for (int32_t i = 0; i < sink_cnt; ++i) {
                            (void)AParcel_readInt32(in, &sink_ids[i]);
                        }
                    } else {
                        sink_cnt = 1;
                    }
                }
            }
            if (src_cnt <= 0) src_cnt = 1;
            if (sink_cnt <= 0) sink_cnt = 1;

            uint32_t resolved_route = 0u;
            pthread_mutex_lock(&svc->lock);
            int32_t pid = (req_pid > 0) ? req_pid : (++svc->next_patch_id);
            for (int32_t i = 0; i < sink_cnt; ++i) {
                const anco_port_cfg_entry_t *scfg = lookup_port_cfg_locked(svc, sink_ids[i]);
                int32_t sink_port = scfg ? scfg->port_id : sink_ids[i];
                uint32_t rt = port_id_to_host_route(sink_port);
                if (rt != 0u) {
                    resolved_route = rt;
                    break;
                }
            }
            pthread_mutex_unlock(&svc->lock);

            if (resolved_route != 0u) {
                atomic_store_explicit(&svc->active_route_id, resolved_route, memory_order_release);
                (void)send_bridge_ctrl_msg(W49B_ANCO_CMD_SET_ROUTE, 0u, 0u, 0u, resolved_route);
            }

            (void)w45_write_ok_header(out);
            int32_t ps = w45_parcelable_begin(out);
            (void)AParcel_writeInt32(out, pid);
            (void)AParcel_writeInt32(out, src_cnt);
            for (int32_t i = 0; i < src_cnt; ++i) (void)AParcel_writeInt32(out, src_ids[i]);
            (void)AParcel_writeInt32(out, sink_cnt);
            for (int32_t i = 0; i < sink_cnt; ++i) (void)AParcel_writeInt32(out, sink_ids[i]);
            (void)AParcel_writeInt32(out, (int32_t)W45_AUDIO_PERIOD_FRAMES);
            (void)AParcel_writeInt32(out, sink_cnt);
            for (int32_t i = 0; i < sink_cnt; ++i) (void)AParcel_writeInt32(out, 10);
            w45_parcelable_end(out, ps);
            return STATUS_OK;
        }

        case 0x12u: { /* setAudioPortConfig(in AudioPortConfig req, out AudioPortConfig suggested) -> bool */
            int32_t req_cfg_id = 0, port_id = ANCO_PORT_MIX_OUT_PRIMARY, io_flags = 0;
            parse_audio_port_config_req(in, &req_cfg_id, &port_id, &io_flags);
            pthread_mutex_lock(&svc->lock);
            int32_t cfg_id = upsert_port_cfg_locked(svc, req_cfg_id, port_id, io_flags);
            const anco_port_cfg_entry_t *ent = lookup_port_cfg_locked(svc, cfg_id);
            int32_t eff_port_id = ent ? ent->port_id : port_id;
            int32_t eff_flags = ent ? ent->io_flags : io_flags;
            pthread_mutex_unlock(&svc->lock);

            const anco_port_spec_t *sp = find_port_spec(eff_port_id);
            if (!sp) sp = &kAncoPorts[1];

            (void)w45_write_ok_header(out);
            (void)AParcel_writeBool(out, true);
            write_audio_port_config_v2(out, cfg_id, sp, eff_flags);
            return STATUS_OK;
        }

        case 0x15u: /* getMasterMute() -> bool */
            (void)w45_write_ok_header(out);
            return AParcel_writeBool(out, atomic_load_explicit(&svc->master_mute, memory_order_acquire));

        case 0x16u: { /* setMasterMute(bool mute) */
            bool m = false;
            if (!in || AParcel_readBool(in, &m) != STATUS_OK) return STATUS_BAD_VALUE;
            atomic_store_explicit(&svc->master_mute, m, memory_order_release);
            sync_bridge_linear_volume(svc);
            return w45_write_ok_header(out);
        }

        case 0x17u: { /* getMasterVolume() -> float */
            float mv = bits_to_f32(atomic_load_explicit(&svc->master_vol_bits, memory_order_acquire));
            (void)w45_write_ok_header(out);
            return AParcel_writeFloat(out, mv);
        }

        case 0x18u: { /* setMasterVolume(float volume) */
            float v = 1.0f;
            if (!in || AParcel_readFloat(in, &v) != STATUS_OK) return STATUS_BAD_VALUE;
            if (v != v || v < 0.0f || v > 1.0f) {
                (void)AParcel_writeInt32(out, -3 /* EX_ILLEGAL_ARGUMENT */);
                (void)AParcel_writeString(out, "master_vol_out_of_range", 23);
                return STATUS_OK;
            }
            atomic_store_explicit(&svc->master_vol_bits, f32_to_bits(v), memory_order_release);
            pthread_mutex_lock(&svc->lock);
            if (svc->adev && svc->adev->set_master_volume) {
                (void)svc->adev->set_master_volume(svc->adev, v);
            }
            pthread_mutex_unlock(&svc->lock);
            sync_bridge_linear_volume(svc);
            return w45_write_ok_header(out);
        }

        case 0x19u: /* getMicMute() -> bool */
            (void)w45_write_ok_header(out);
            return AParcel_writeBool(out, atomic_load_explicit(&svc->mic_mute, memory_order_acquire));

        case 0x1au:
        case 0x1bu: {
            bool m = false;
            if (in) (void)AParcel_readBool(in, &m);
            atomic_store_explicit(&svc->mic_mute, m, memory_order_release);
            pthread_mutex_lock(&svc->lock);
            if (svc->adev && svc->adev->set_mic_mute) {
                (void)svc->adev->set_mic_mute(svc->adev, m);
            }
            pthread_mutex_unlock(&svc->lock);
            return w45_write_ok_header(out);
        }

        case 0x1cu: { /* updateAudioMode(AudioMode mode) */
            int32_t mode = 0;
            if (!in || AParcel_readInt32(in, &mode) != STATUS_OK || mode < 0 || mode > 4) {
                (void)AParcel_writeInt32(out, -3 /* EX_ILLEGAL_ARGUMENT */);
                (void)AParcel_writeString(out, "invalid_audio_mode", 18);
                return STATUS_OK;
            }
            atomic_store_explicit(&svc->audio_mode, mode, memory_order_release);
            pthread_mutex_lock(&svc->lock);
            load_primary_hal_locked(svc, NULL);
            if (svc->adev && svc->adev->set_mode) {
                (void)svc->adev->set_mode(svc->adev, (int)mode);
            }
            pthread_mutex_unlock(&svc->lock);
            (void)send_bridge_ctrl_msg(W49B_ANCO_CMD_SET_MODE, 0u, 0u, (uint32_t)mode, 0u);
            return w45_write_ok_header(out);
        }

        case 0x26u + 1u:
            (void)w45_write_ok_header(out);
            return AParcel_writeBool(out, false);

        case 0x28u:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 2);

        case 0x29u:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 5000);

        default:
            return w45_write_ok_header(out);
    }
}

static binder_status_t iconfig_transact(AIBinder *b, transaction_code_t code,
                                        const AParcel *in, AParcel *out) {
    (void)b;
    (void)in;
    switch (code) {
        case AIDL_TX_GET_VERSION:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, AUDIO_CORE_VERSION);
        case AIDL_TX_GET_HASH:
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, AUDIO_CORE_HASH, (int32_t)strlen(AUDIO_CORE_HASH));
        case 0x01u: {
            (void)w45_write_ok_header(out);
            int32_t ps = w45_parcelable_begin(out);
            (void)AParcel_writeInt32(out, 0);
            w45_parcelable_end(out, ps);
            return STATUS_OK;
        }
        case 0x02u: {
            (void)w45_write_ok_header(out);
            int32_t ps = w45_parcelable_begin(out);
            (void)AParcel_writeInt32(out, -1);
            (void)AParcel_writeInt32(out, 0);
            (void)AParcel_writeInt32(out, 0);
            (void)AParcel_writeInt32(out, 0);
            w45_parcelable_end(out, ps);
            return STATUS_OK;
        }
        default:
            return STATUS_UNKNOWN_TRANSACTION;
    }
}

static binder_status_t iefactory_transact(AIBinder *b, transaction_code_t code,
                                          const AParcel *in, AParcel *out) {
    (void)b;
    (void)in;
    switch (code) {
        case AIDL_TX_GET_VERSION:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, AUDIO_EFFECT_VERSION);
        case AIDL_TX_GET_HASH:
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, AUDIO_EFFECT_HASH, (int32_t)strlen(AUDIO_EFFECT_HASH));
        case 0x01u:
        case 0x02u:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 0);
        default:
            return w45_write_service_err(out, 4);
    }
}

static void ensure_audio_classes_defined(void) {
    if (!g_istream_common_cls) {
        g_istream_common_cls = AIBinder_Class_define(
            DESC_ISTREAM_COMMON, passthrough_create, passthrough_destroy, stream_common_transact);
    }
    if (!g_istream_out_cls) {
        g_istream_out_cls = AIBinder_Class_define(
            DESC_ISTREAM_OUT, passthrough_create, stream_ctx_destroy, stream_out_transact);
    }
    if (!g_istream_in_cls) {
        g_istream_in_cls = AIBinder_Class_define(
            DESC_ISTREAM_IN, passthrough_create, stream_ctx_destroy, stream_in_transact);
    }
    if (!g_imodule_cls) {
        g_imodule_cls = AIBinder_Class_define(
            DESC_IMODULE, passthrough_create, passthrough_destroy, imodule_transact);
    }
    if (!g_iconfig_cls) {
        g_iconfig_cls = AIBinder_Class_define(
            DESC_ICONFIG, passthrough_create, passthrough_destroy, iconfig_transact);
    }
    if (!g_iefactory_cls) {
        g_iefactory_cls = AIBinder_Class_define(
            DESC_IEFACTORY, passthrough_create, passthrough_destroy, iefactory_transact);
    }
}

static void audio_svc_init(audio_aidl_svc_t *svc) {
    memset(svc, 0, sizeof(*svc));
    pthread_mutex_init(&svc->lock, NULL);
    atomic_init(&svc->master_mute, false);
    atomic_init(&svc->mic_mute, false);
    atomic_init(&svc->master_vol_bits, f32_to_bits(1.0f));
    atomic_init(&svc->last_stream_vol_l_bits, f32_to_bits(1.0f));
    atomic_init(&svc->last_stream_vol_r_bits, f32_to_bits(1.0f));
    atomic_init(&svc->audio_mode, 0);
    atomic_init(&svc->active_route_id, ANCO_ROUTE_SPEAKER);
    svc->next_port_cfg_id = 100;
}

static void audio_svc_destroy(audio_aidl_svc_t *svc) {
    pthread_mutex_lock(&svc->lock);
    if (svc->adev && svc->adev->common.close) {
        (void)svc->adev->common.close(&svc->adev->common);
        svc->adev = NULL;
    }
    if (svc->hal_dl) {
        dlclose(svc->hal_dl);
        svc->hal_dl = NULL;
    }
    pthread_mutex_unlock(&svc->lock);
    pthread_mutex_destroy(&svc->lock);
}

__attribute__((visibility("default")))
int dijun_anco_audio_aidl_self_test(void) {
    ensure_audio_classes_defined();
    audio_aidl_svc_t svc;
    audio_svc_init(&svc);

    AIBinder *mod = AIBinder_new(g_imodule_cls, &svc);
    AIBinder *cfg = AIBinder_new(g_iconfig_cls, &svc);
    AIBinder *eff = AIBinder_new(g_iefactory_cls, &svc);
    bool ok = false;

#ifndef __ANDROID__
    AParcel *in = NULL, *out = NULL;
    int32_t ports_cnt = 0, eff_cnt = -1;

    if (mod && AIBinder_prepareTransaction(mod, &in) == STATUS_OK &&
        AIBinder_transact(mod, 0x0bu, &in, &out, 0) == STATUS_OK && out) {
        AStatus *s = NULL;
        if (AParcel_readStatusHeader(out, &s) == STATUS_OK && AStatus_isOk(s)) {
            (void)AParcel_readInt32(out, &ports_cnt);
        }
        AStatus_delete(s);
        AParcel_delete(out);
    }

    if (eff && AIBinder_prepareTransaction(eff, &in) == STATUS_OK &&
        AIBinder_transact(eff, 0x01u, &in, &out, 0) == STATUS_OK && out) {
        AStatus *s = NULL;
        if (AParcel_readStatusHeader(out, &s) == STATUS_OK && AStatus_isOk(s)) {
            (void)AParcel_readInt32(out, &eff_cnt);
        }
        AStatus_delete(s);
        AParcel_delete(out);
    }

    /* Test BOTH openOutputStream (0x0f) and on-demand openInputStream (0x0e) + clean close (0 FD leak) */
    const uint32_t tx_ops[2] = { 0x0fu, 0x0eu };
    for (int k = 0; k < 2; ++k) {
        AIBinder *s_io = NULL;
        if (mod && AIBinder_prepareTransaction(mod, &in) == STATUS_OK &&
            AIBinder_transact(mod, tx_ops[k], &in, &out, 0) == STATUS_OK && out) {
            AStatus *s = NULL;
            if (AParcel_readStatusHeader(out, &s) == STATUS_OK && AStatus_isOk(s)) {
                int32_t rsize = 0;
                (void)AParcel_readInt32(out, &rsize);
                (void)AParcel_readStrongBinder(out, &s_io);
            }
            AStatus_delete(s);
            AParcel_delete(out);
        }
        if (s_io) {
            AIBinder *scmn = NULL;
            if (AIBinder_prepareTransaction(s_io, &in) == STATUS_OK &&
                AIBinder_transact(s_io, 0x01u, &in, &out, 0) == STATUS_OK && out) {
                AStatus *s = NULL;
                if (AParcel_readStatusHeader(out, &s) == STATUS_OK && AStatus_isOk(s)) {
                    (void)AParcel_readStrongBinder(out, &scmn);
                }
                AStatus_delete(s);
                AParcel_delete(out);
            }
            if (scmn) {
                if (AIBinder_prepareTransaction(scmn, &in) == STATUS_OK &&
                    AIBinder_transact(scmn, 0x01u, &in, &out, 0) == STATUS_OK && out) {
                    AParcel_delete(out);
                }
                AIBinder_decStrong(scmn);
            }
            AIBinder_decStrong(s_io);
        }
    }

    ok = (ports_cnt == 14 && eff_cnt == 0 &&
          atomic_load(&svc.streams_opened) == 2u &&
          atomic_load(&svc.input_streams_opened) == 1u);
#else
    AParcel *p_in = AParcel_create();
    AParcel *p_out = AParcel_create();
    if (p_in && p_out) {
        ok = (imodule_transact(mod, AIDL_TX_GET_VERSION, p_in, p_out) == STATUS_OK &&
              iconfig_transact(cfg, 0x02u, p_in, p_out) == STATUS_OK &&
              iefactory_transact(eff, 0x01u, p_in, p_out) == STATUS_OK);
    }
    if (p_in) AParcel_delete(p_in);
    if (p_out) AParcel_delete(p_out);
#endif

    if (eff) AIBinder_decStrong(eff);
    if (cfg) AIBinder_decStrong(cfg);
    if (mod) AIBinder_decStrong(mod);
    audio_svc_destroy(&svc);
    return ok ? 0 : 1;
}

#ifndef W45_EMBED_AUDIO_IN_SUITE
int main(int argc, char **argv) {
    bool self_test = false;
    bool print_info = false;
    const char *hal_so = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--self-test") == 0) self_test = true;
        else if (strcmp(argv[i], "--info") == 0) print_info = true;
        else if (strcmp(argv[i], "--hal-so") == 0 && i + 1 < argc) hal_so = argv[++i];
    }

    if (self_test) {
        int rc = dijun_anco_audio_aidl_self_test();
        printf("{\"ok\":%s,\"service\":\"%s\",\"core_version\":%d,\"effect_version\":%d,"
               "\"full_duplex_mic_ondemand\":true,\"linear_0db_passthrough\":true}\n",
               (rc == 0) ? "true" : "false", SVC_IMODULE, AUDIO_CORE_VERSION, AUDIO_EFFECT_VERSION);
        return rc;
    }

    if (print_info) {
        printf("{\"ok\":true,\"services\":[\"%s\",\"%s\",\"%s\"],\"core_hash\":\"%s\","
               "\"effect_hash\":\"%s\",\"sample_rate\":48000,\"channels\":2,"
               "\"full_duplex_mic_ondemand\":true,\"linear_0db_passthrough\":true}\n",
               SVC_IMODULE, SVC_ICONFIG, SVC_IEFACTORY, AUDIO_CORE_HASH, AUDIO_EFFECT_HASH);
        return 0;
    }

    signal(SIGINT, on_aud_sig);
    signal(SIGTERM, on_aud_sig);
    signal(SIGPIPE, SIG_IGN);

    ensure_audio_classes_defined();
    audio_aidl_svc_t svc;
    audio_svc_init(&svc);
    pthread_mutex_lock(&svc.lock);
    load_primary_hal_locked(&svc, hal_so);
    pthread_mutex_unlock(&svc.lock);

    w45_binder_start_pool(4u);
    AIBinder *b_mod = AIBinder_new(g_imodule_cls, &svc);
    AIBinder *b_cfg = AIBinder_new(g_iconfig_cls, &svc);
    AIBinder *b_eff = AIBinder_new(g_iefactory_cls, &svc);

    binder_status_t r1 = -1, r2 = -1, r3 = -1;
    for (int attempt = 0; attempt < 80 && !g_aud_stop; ++attempt) {
        if (r1 != STATUS_OK) r1 = w45_service_manager_add(b_mod, SVC_IMODULE);
        if (r2 != STATUS_OK) r2 = w45_service_manager_add(b_cfg, SVC_ICONFIG);
        if (r3 != STATUS_OK) r3 = w45_service_manager_add(b_eff, SVC_IEFACTORY);
        if (r1 == STATUS_OK && r2 == STATUS_OK && r3 == STATUS_OK) break;
        usleep(100000);
    }

    if (r1 == STATUS_OK) {
        w45_binder_join_pool();
    }
    while (!g_aud_stop && r1 == STATUS_OK) {
        pause();
    }

    if (b_eff) AIBinder_decStrong(b_eff);
    if (b_cfg) AIBinder_decStrong(b_cfg);
    if (b_mod) AIBinder_decStrong(b_mod);
    audio_svc_destroy(&svc);
    return (r1 == STATUS_OK) ? 0 : 3;
}
#endif
