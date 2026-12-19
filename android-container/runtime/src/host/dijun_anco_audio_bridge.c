/* SPDX-License-Identifier: Apache-2.0
 * dijun_anco_audio_bridge.c - Host OHOS musl PIE Full-Duplex Audio
 * Bridge Daemon:
 *   1. 0.0 dB bit-transparent 48kHz S16_LE stereo playback SPSC ring -> OHOS
 *      OH_AudioRenderer with LATENCY_MODE_NORMAL(0) for Media/Voice so streams
 *      traverse host HPAE + AudioLimiter + CS35L43 Halo DSP (zero -6dB, zero x^1.5);
 *   2. Linear volume control via OH_AudioRenderer_SetVolume (linear fallback only
 *      when SetVolume symbol is absent);
 *   3. On-demand microphone borrow: switches to SOURCE_TYPE_VOICE_COMMUNICATION(7)
 *      with LATENCY_MODE_NORMAL(0) during container IN_COMMUNICATION/IN_CALL to
 *      activate host AEC + NS;
 *   4. Multi-client pcm.sock control plane forwarding container updateAudioMode &
 *      setAudioPatch (EARPIECE / SPEAKER / WIRED_HEADSET / USB_HEADSET / BT_SCO)
 *      to Sidecar audio.v1 whenever host cellular preemption is inactive;
 *   5. BH13 zero-idle CPU: pure blocking poll(-1) with signal self-pipe & basename
 *      inotify filtering, ZERO direct /dev/snd touch!
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define W49B_ANCO_CMD_SET_VOLUME         9u
#define W49B_ANCO_CMD_SET_MODE           10u
#define W49B_ANCO_CMD_SET_ROUTE          11u
#define W49B_ANCO_CMD_SET_OUT_USAGE      12u
#define ANCO_MAX_AUD_CLIENTS             8u

/* Sidecar audio.v1 wire constants (matching dijun_sidecar_protocol.h) */
#define SC_MAGIC_DJSC                    0x444A5343u
#define SC_SUBSYS_AUDIO                  4u
#define SC_MSG_REQ                       1u
#define SC_AUDIO_OP_SET_ROUTE            0x0020u
#define SC_AUDIO_OP_SET_CALL_MODE        0x0021u
#define SC_AUDIO_SOCK_DEF                "/dev/unix/socket/dijun/audio.v1"

struct sc_wire_hdr {
    uint32_t magic;
    uint16_t version;
    uint8_t  subsys;
    uint8_t  msg_type;
    uint16_t opcode;
    uint16_t fd_count;
    uint32_t req_id;
    uint32_t payload_len;
    int32_t  status;
} __attribute__((packed));

struct sc_route_payload {
    uint32_t route_id;
    uint32_t call_mode;
} __attribute__((packed));

typedef struct OH_AudioStreamBuilderStruct OH_AudioStreamBuilder;
typedef struct OH_AudioRendererStruct OH_AudioRenderer;
typedef struct OH_AudioCapturerStruct OH_AudioCapturer;

typedef struct {
    int32_t (*OnWriteData)(OH_AudioRenderer *renderer, void *userData, void *buffer, int32_t length);
    int32_t (*OnStreamEvent)(OH_AudioRenderer *renderer, void *userData, int32_t event);
    int32_t (*OnInterruptEvent)(OH_AudioRenderer *renderer, void *userData, int32_t type, int32_t hint);
    int32_t (*OnError)(OH_AudioRenderer *renderer, void *userData, int32_t error);
} ohos_renderer_cbs_t;

typedef struct {
    int32_t (*OnReadData)(OH_AudioCapturer *capturer, void *userData, void *buffer, int32_t length);
    int32_t (*OnStreamEvent)(OH_AudioCapturer *capturer, void *userData, int32_t event);
    int32_t (*OnInterruptEvent)(OH_AudioCapturer *capturer, void *userData, int32_t type, int32_t hint);
    int32_t (*OnError)(OH_AudioCapturer *capturer, void *userData, int32_t error);
} ohos_capturer_cbs_t;

typedef struct ohaudio_dyn_s {
    void *handle;
    int32_t (*Create)(OH_AudioStreamBuilder **b, int32_t type);
    int32_t (*Destroy)(OH_AudioStreamBuilder *b);
    int32_t (*SetSamplingRate)(OH_AudioStreamBuilder *b, int32_t rate);
    int32_t (*SetChannelCount)(OH_AudioStreamBuilder *b, int32_t ch);
    int32_t (*SetSampleFormat)(OH_AudioStreamBuilder *b, int32_t fmt);
    int32_t (*SetEncodingType)(OH_AudioStreamBuilder *b, int32_t enc);
    int32_t (*SetLatencyMode)(OH_AudioStreamBuilder *b, int32_t lat);
    int32_t (*SetRendererInfo)(OH_AudioStreamBuilder *b, int32_t usage);
    int32_t (*SetRendererCallback)(OH_AudioStreamBuilder *b, ohos_renderer_cbs_t cbs, void *ud);
    int32_t (*GenerateRenderer)(OH_AudioStreamBuilder *b, OH_AudioRenderer **r);
    int32_t (*Start)(OH_AudioRenderer *r);
    int32_t (*Stop)(OH_AudioRenderer *r);
    int32_t (*Release)(OH_AudioRenderer *r);
    int32_t (*SetVolume)(OH_AudioRenderer *r, float volume);
    /* On-demand OH_AudioCapturer symbols */
    int32_t (*SetCapturerInfo)(OH_AudioStreamBuilder *b, int32_t source);
    int32_t (*SetCapturerCallback)(OH_AudioStreamBuilder *b, ohos_capturer_cbs_t cbs, void *ud);
    int32_t (*GenerateCapturer)(OH_AudioStreamBuilder *b, OH_AudioCapturer **c);
    int32_t (*CapStart)(OH_AudioCapturer *c);
    int32_t (*CapStop)(OH_AudioCapturer *c);
    int32_t (*CapRelease)(OH_AudioCapturer *c);
    OH_AudioStreamBuilder *builder;
    OH_AudioRenderer *renderer;
    OH_AudioStreamBuilder *cap_builder;
    OH_AudioCapturer *capturer;
    w45_audio_shm_ring_t *ring;
    char ime_sock_path[W45_PATH_MAX];
    _Atomic uint32_t vol_l_q20;
    _Atomic uint32_t vol_r_q20;
    _Atomic bool host_vol_handled;
    uint16_t desired_usage;
    uint16_t active_usage;
    int32_t audio_mode;
    int32_t active_oh_usage;
    int32_t active_cap_source;
    uint32_t active_route_id;
    bool active;
    bool cap_active;
} ohaudio_dyn_t;

static volatile sig_atomic_t g_aud_stop = 0;
static int g_stop_wfd = -1;

static void on_aud_sig(int sig) {
    (void)sig;
    g_aud_stop = 1;
    if (g_stop_wfd >= 0) {
        uint8_t one = 1u;
        ssize_t w = write(g_stop_wfd, &one, 1u);
        (void)w;
    }
}

static void notify_ime_call_preempt(const char *ime_sock, bool preempt_on) {
    if (!ime_sock || !ime_sock[0] || strlen(ime_sock) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    w45_str_copy(addr.sun_path, sizeof(addr.sun_path), ime_sock);
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0) {
        const char *cmd = preempt_on ? "CALL_PREEMPT:1\n" : "CALL_PREEMPT:0\n";
        (void)send(fd, cmd, strlen(cmd), MSG_NOSIGNAL);
    }
    close(fd);
}

static void forward_sidecar_audio_op(const char *sc_sock, uint16_t opcode,
                                     uint32_t route_id, uint32_t call_mode) {
    if (!sc_sock || !sc_sock[0] || strlen(sc_sock) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return;
    }
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    w45_str_copy(addr.sun_path, sizeof(addr.sun_path), sc_sock);
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0) {
        struct sc_wire_hdr hdr;
        struct sc_route_payload pl;
        static _Atomic uint32_t s_req_seq = 1u;
        memset(&hdr, 0, sizeof(hdr));
        hdr.magic = SC_MAGIC_DJSC;
        hdr.version = 1u;
        hdr.subsys = SC_SUBSYS_AUDIO;
        hdr.msg_type = SC_MSG_REQ;
        hdr.opcode = opcode;
        hdr.req_id = atomic_fetch_add(&s_req_seq, 1u);
        hdr.payload_len = (uint32_t)sizeof(pl);
        pl.route_id = route_id;
        pl.call_mode = call_mode;

        struct iovec iov[2] = {
            { .iov_base = &hdr, .iov_len = sizeof(hdr) },
            { .iov_base = &pl,  .iov_len = sizeof(pl)  },
        };
        struct msghdr mh;
        memset(&mh, 0, sizeof(mh));
        mh.msg_iov = iov;
        mh.msg_iovlen = 2;
        if (sendmsg(fd, &mh, MSG_NOSIGNAL) > 0) {
            uint8_t rbuf[64];
            struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
            if (poll(&pfd, 1, 25) > 0 && (pfd.revents & POLLIN)) {
                (void)recv(fd, rbuf, sizeof(rbuf), MSG_DONTWAIT);
            }
        }
    }
    close(fd);
}

static void ohaudio_apply_renderer_volume(ohaudio_dyn_t *oh) {
    if (!oh) return;
    uint32_t ql = atomic_load_explicit(&oh->vol_l_q20, memory_order_acquire);
    uint32_t qr = atomic_load_explicit(&oh->vol_r_q20, memory_order_acquire);
    if (ql > 1000000u) ql = 1000000u;
    if (qr > 1000000u) qr = 1000000u;
    if (oh->renderer && oh->SetVolume && ql == qr) {
        float v = (float)ql / 1000000.0f;
        if (oh->SetVolume(oh->renderer, v) == 0) {
            atomic_store_explicit(&oh->host_vol_handled, true, memory_order_release);
            return;
        }
    }
    atomic_store_explicit(&oh->host_vol_handled, false, memory_order_release);
}

static void ohaudio_capturer_close(ohaudio_dyn_t *oh) {
    if (!oh) return;
    if (oh->ring) {
        atomic_store_explicit(&oh->ring->mic_capture_active, 0u, memory_order_release);
    }
    if (oh->capturer) {
        if (oh->CapStop) (void)oh->CapStop(oh->capturer);
        if (oh->CapRelease) (void)oh->CapRelease(oh->capturer);
        oh->capturer = NULL;
    }
    if (oh->cap_builder && oh->Destroy) {
        (void)oh->Destroy(oh->cap_builder);
        oh->cap_builder = NULL;
    }
    oh->cap_active = false;
}

static int32_t ohaudio_on_write_cb(OH_AudioRenderer *renderer, void *userData, void *buffer, int32_t length) {
    (void)renderer;
    if (!buffer || length <= 0) return 0;
    ohaudio_dyn_t *oh = (ohaudio_dyn_t *)userData;
    w45_audio_shm_ring_t *ring = oh ? oh->ring : NULL;
    size_t req_frames = (size_t)length / W45_AUDIO_BYTES_PER_FRAME;
    int16_t *pcm = (int16_t *)buffer;
    size_t got = ring ? w45_audio_ring_read_frames(ring, pcm, req_frames) : 0;

    /* Linear Q20 fallback ONLY when OH_AudioRenderer_SetVolume is absent or L!=R balance:
     * At 100% (1000000), PCM is strictly untouched (0.0 dB bit-exact pass-through). */
    if (got > 0 && oh && !atomic_load_explicit(&oh->host_vol_handled, memory_order_acquire)) {
        uint32_t ql = atomic_load_explicit(&oh->vol_l_q20, memory_order_relaxed);
        uint32_t qr = atomic_load_explicit(&oh->vol_r_q20, memory_order_relaxed);
        if (ql != 1000000u || qr != 1000000u) {
            for (size_t i = 0; i < got; ++i) {
                int64_t sl = (int64_t)pcm[i * 2u] * (int64_t)ql;
                int64_t sr = (int64_t)pcm[i * 2u + 1u] * (int64_t)qr;
                sl = (sl >= 0) ? ((sl + 500000LL) / 1000000LL) : ((sl - 500000LL) / 1000000LL);
                sr = (sr >= 0) ? ((sr + 500000LL) / 1000000LL) : ((sr - 500000LL) / 1000000LL);
                if (sl > 32767LL) sl = 32767LL;
                else if (sl < -32768LL) sl = -32768LL;
                if (sr > 32767LL) sr = 32767LL;
                else if (sr < -32768LL) sr = -32768LL;
                pcm[i * 2u] = (int16_t)sl;
                pcm[i * 2u + 1u] = (int16_t)sr;
            }
        }
    }

    if (got < req_frames) {
        memset((uint8_t *)buffer + got * W45_AUDIO_BYTES_PER_FRAME, 0,
               (req_frames - got) * W45_AUDIO_BYTES_PER_FRAME);
    }
    return 0;
}

/* OHAudio Ring-0 Interrupt Callback: hint 2=PAUSE, 3=STOP, 1=RESUME */
static int32_t ohaudio_on_interrupt_cb(OH_AudioRenderer *renderer, void *userData, int32_t type, int32_t hint) {
    (void)renderer;
    (void)type;
    ohaudio_dyn_t *oh = (ohaudio_dyn_t *)userData;
    if (!oh || !oh->ring) return 0;
    if (hint == 2 || hint == 3) {
        w48_audio_set_call_preempt(oh->ring, true);
        ohaudio_capturer_close(oh);
        if (oh->renderer && oh->Stop) (void)oh->Stop(oh->renderer);
        notify_ime_call_preempt(oh->ime_sock_path, true);
    } else if (hint == 1) {
        w48_audio_set_call_preempt(oh->ring, false);
        if (oh->renderer && oh->Start) (void)oh->Start(oh->renderer);
        notify_ime_call_preempt(oh->ime_sock_path, false);
    }
    return 0;
}

static int32_t ohaudio_on_read_cb(OH_AudioCapturer *capturer, void *userData, void *buffer, int32_t length) {
    (void)capturer;
    if (!buffer || length <= 0) return 0;
    ohaudio_dyn_t *oh = (ohaudio_dyn_t *)userData;
    if (!oh || !oh->ring) return 0;
    size_t frames = (size_t)length / W45_AUDIO_BYTES_PER_FRAME;
    (void)w48_audio_cap_write_frames(oh->ring, (const int16_t *)buffer, frames);
    return 0;
}

static bool ohaudio_ensure_lib(ohaudio_dyn_t *oh) {
    if (oh->handle) return true;
    const char *override_lib = getenv("DIJUN_OHAUDIO_SO");
    if (override_lib && override_lib[0]) {
        oh->handle = dlopen(override_lib, RTLD_NOW | RTLD_LOCAL);
    }
    if (!oh->handle) oh->handle = dlopen("libohaudio.z.so", RTLD_NOW | RTLD_LOCAL);
    if (!oh->handle) oh->handle = dlopen("libohaudio.so", RTLD_NOW | RTLD_LOCAL);
    if (!oh->handle) return false;

    oh->Create = (int32_t (*)(OH_AudioStreamBuilder **, int32_t))dlsym(oh->handle, "OH_AudioStreamBuilder_Create");
    oh->Destroy = (int32_t (*)(OH_AudioStreamBuilder *))dlsym(oh->handle, "OH_AudioStreamBuilder_Destroy");
    oh->SetSamplingRate = (int32_t (*)(OH_AudioStreamBuilder *, int32_t))dlsym(oh->handle, "OH_AudioStreamBuilder_SetSamplingRate");
    oh->SetChannelCount = (int32_t (*)(OH_AudioStreamBuilder *, int32_t))dlsym(oh->handle, "OH_AudioStreamBuilder_SetChannelCount");
    oh->SetSampleFormat = (int32_t (*)(OH_AudioStreamBuilder *, int32_t))dlsym(oh->handle, "OH_AudioStreamBuilder_SetSampleFormat");
    oh->SetEncodingType = (int32_t (*)(OH_AudioStreamBuilder *, int32_t))dlsym(oh->handle, "OH_AudioStreamBuilder_SetEncodingType");
    oh->SetLatencyMode = (int32_t (*)(OH_AudioStreamBuilder *, int32_t))dlsym(oh->handle, "OH_AudioStreamBuilder_SetLatencyMode");
    oh->SetRendererInfo = (int32_t (*)(OH_AudioStreamBuilder *, int32_t))dlsym(oh->handle, "OH_AudioStreamBuilder_SetRendererInfo");
    oh->SetRendererCallback = (int32_t (*)(OH_AudioStreamBuilder *, ohos_renderer_cbs_t, void *))dlsym(oh->handle, "OH_AudioStreamBuilder_SetRendererCallback");
    oh->GenerateRenderer = (int32_t (*)(OH_AudioStreamBuilder *, OH_AudioRenderer **))dlsym(oh->handle, "OH_AudioStreamBuilder_GenerateRenderer");
    oh->Start = (int32_t (*)(OH_AudioRenderer *))dlsym(oh->handle, "OH_AudioRenderer_Start");
    oh->Stop = (int32_t (*)(OH_AudioRenderer *))dlsym(oh->handle, "OH_AudioRenderer_Stop");
    oh->Release = (int32_t (*)(OH_AudioRenderer *))dlsym(oh->handle, "OH_AudioRenderer_Release");
    oh->SetVolume = (int32_t (*)(OH_AudioRenderer *, float))dlsym(oh->handle, "OH_AudioRenderer_SetVolume");

    oh->SetCapturerInfo = (int32_t (*)(OH_AudioStreamBuilder *, int32_t))dlsym(oh->handle, "OH_AudioStreamBuilder_SetCapturerInfo");
    oh->SetCapturerCallback = (int32_t (*)(OH_AudioStreamBuilder *, ohos_capturer_cbs_t, void *))dlsym(oh->handle, "OH_AudioStreamBuilder_SetCapturerCallback");
    oh->GenerateCapturer = (int32_t (*)(OH_AudioStreamBuilder *, OH_AudioCapturer **))dlsym(oh->handle, "OH_AudioStreamBuilder_GenerateCapturer");
    oh->CapStart = (int32_t (*)(OH_AudioCapturer *))dlsym(oh->handle, "OH_AudioCapturer_Start");
    oh->CapStop = (int32_t (*)(OH_AudioCapturer *))dlsym(oh->handle, "OH_AudioCapturer_Stop");
    oh->CapRelease = (int32_t (*)(OH_AudioCapturer *))dlsym(oh->handle, "OH_AudioCapturer_Release");

    if (!oh->Create || !oh->Destroy || !oh->SetSamplingRate || !oh->SetChannelCount ||
        !oh->SetSampleFormat || !oh->SetRendererCallback || !oh->GenerateRenderer || !oh->Start) {
        dlclose(oh->handle);
        oh->handle = NULL;
        return false;
    }
    return true;
}

static void ohaudio_renderer_close_only(ohaudio_dyn_t *oh) {
    if (!oh) return;
    if (oh->renderer) {
        if (oh->Stop) (void)oh->Stop(oh->renderer);
        if (oh->Release) (void)oh->Release(oh->renderer);
        oh->renderer = NULL;
    }
    if (oh->builder && oh->Destroy) {
        (void)oh->Destroy(oh->builder);
        oh->builder = NULL;
    }
    oh->active = false;
    atomic_store_explicit(&oh->host_vol_handled, false, memory_order_release);
}

static int32_t compute_target_oh_usage(uint16_t usage, int32_t audio_mode) {
    if (audio_mode == 2 || audio_mode == 3 || usage == 2u) {
        return 2; /* AUDIOSTREAM_USAGE_VOICE_COMMUNICATION */
    }
    if (audio_mode == 1) {
        return 6; /* AUDIOSTREAM_USAGE_RINGTONE */
    }
    if (usage == 3u) {
        return 13; /* AUDIOSTREAM_USAGE_GAME */
    }
    return 1; /* AUDIOSTREAM_USAGE_MUSIC */
}

static bool ohaudio_try_open(ohaudio_dyn_t *oh, w45_audio_shm_ring_t *ring,
                             uint16_t usage, const char *ime_sock) {
    uint16_t eff_usage = (usage > 0u) ? usage : 1u;
    /* BUG-AUD-1B: Both MEDIA(1) and VOICE_COMMUNICATION(2) use LATENCY_MODE_NORMAL(0)
     * so streams pass through host HPAE + AudioLimiter + CS35L43 Halo DSP.
     * Only explicit low-latency game/UI stream (usage==3) selects FAST(1). */
    int32_t target_lat = (eff_usage == 3u && oh->audio_mode != 2 && oh->audio_mode != 3) ? 1 : 0;
    int32_t oh_usage = compute_target_oh_usage(eff_usage, oh->audio_mode);

    oh->ring = ring;
    oh->desired_usage = eff_usage;
    w45_str_copy(oh->ime_sock_path, sizeof(oh->ime_sock_path), ime_sock ? ime_sock : W45_IME_SOCK_PATH);
    if (!ohaudio_ensure_lib(oh)) return false;
    if (oh->Create(&oh->builder, 1 /* RENDERER */) != 0 || !oh->builder) return false;

    (void)oh->SetSamplingRate(oh->builder, (int32_t)W45_AUDIO_SAMPLE_RATE);
    (void)oh->SetChannelCount(oh->builder, (int32_t)W45_AUDIO_CHANNELS);
    (void)oh->SetSampleFormat(oh->builder, 1 /* S16LE */);
    if (oh->SetEncodingType) (void)oh->SetEncodingType(oh->builder, 0);
    if (oh->SetLatencyMode) (void)oh->SetLatencyMode(oh->builder, target_lat);
    if (oh->SetRendererInfo) (void)oh->SetRendererInfo(oh->builder, oh_usage);

    ohos_renderer_cbs_t cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.OnWriteData = ohaudio_on_write_cb;
    cbs.OnInterruptEvent = ohaudio_on_interrupt_cb;
    (void)oh->SetRendererCallback(oh->builder, cbs, oh);
    if (oh->GenerateRenderer(oh->builder, &oh->renderer) != 0 || !oh->renderer) {
        if (oh->renderer && oh->Release) (void)oh->Release(oh->renderer);
        oh->renderer = NULL;
        (void)oh->Destroy(oh->builder);
        oh->builder = NULL;
        return false;
    }
    ohaudio_apply_renderer_volume(oh);
    if (!w48_audio_is_call_preempted(ring)) {
        if (oh->Start(oh->renderer) != 0) {
            if (oh->Release) (void)oh->Release(oh->renderer);
            oh->renderer = NULL;
            (void)oh->Destroy(oh->builder);
            oh->builder = NULL;
            return false;
        }
    }
    oh->active_usage = eff_usage;
    oh->active_oh_usage = oh_usage;
    oh->active = true;
    return true;
}

static bool ohaudio_capturer_open_ondemand(ohaudio_dyn_t *oh) {
    if (!oh || !oh->ring || w48_audio_is_call_preempted(oh->ring)) return false;
    atomic_store_explicit(&oh->ring->mic_capture_active, 1u, memory_order_release);

    /* BUG-AUD-1H: Switch to SOURCE_TYPE_VOICE_COMMUNICATION(7) + LATENCY_MODE_NORMAL(0)
     * during container voice/VoIP call so host HPAE enables AEC + NS! */
    bool is_voice_comm = (oh->audio_mode == 2 || oh->audio_mode == 3 || oh->desired_usage == 2u);
    int32_t want_src = is_voice_comm ? 7 /* SOURCE_TYPE_VOICE_COMMUNICATION */ : 1 /* SOURCE_TYPE_MIC */;
    int32_t want_lat = is_voice_comm ? 0 /* LATENCY_MODE_NORMAL (HPAE AEC+NS) */ : 1;

    if (oh->cap_active && oh->active_cap_source == want_src) return true;
    if (oh->cap_active) {
        ohaudio_capturer_close(oh);
        atomic_store_explicit(&oh->ring->mic_capture_active, 1u, memory_order_release);
    }
    if (!ohaudio_ensure_lib(oh) || !oh->SetCapturerCallback || !oh->GenerateCapturer || !oh->CapStart) {
        return false;
    }
    if (oh->Create(&oh->cap_builder, 2 /* CAPTURER */) != 0 || !oh->cap_builder) return false;
    (void)oh->SetSamplingRate(oh->cap_builder, (int32_t)W45_AUDIO_SAMPLE_RATE);
    (void)oh->SetChannelCount(oh->cap_builder, (int32_t)W45_AUDIO_CHANNELS);
    (void)oh->SetSampleFormat(oh->cap_builder, 1 /* S16LE */);
    if (oh->SetLatencyMode) (void)oh->SetLatencyMode(oh->cap_builder, want_lat);
    if (oh->SetCapturerInfo) (void)oh->SetCapturerInfo(oh->cap_builder, want_src);

    ohos_capturer_cbs_t cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.OnReadData = ohaudio_on_read_cb;
    (void)oh->SetCapturerCallback(oh->cap_builder, cbs, oh);
    if (oh->GenerateCapturer(oh->cap_builder, &oh->capturer) != 0 || !oh->capturer ||
        oh->CapStart(oh->capturer) != 0) {
        ohaudio_capturer_close(oh);
        atomic_store_explicit(&oh->ring->mic_capture_active, 1u, memory_order_release);
        return false;
    }
    oh->active_cap_source = want_src;
    oh->cap_active = true;
    return true;
}

static void ohaudio_close(ohaudio_dyn_t *oh) {
    if (!oh) return;
    ohaudio_capturer_close(oh);
    ohaudio_renderer_close_only(oh);
    if (oh->handle) {
        dlclose(oh->handle);
        oh->handle = NULL;
    }
}

static void apply_call_preempt_transition(ohaudio_dyn_t *oh, w45_audio_shm_ring_t *ring,
                                          const char *ime_sock, bool preempt_on, bool *io_prev) {
    if (*io_prev == preempt_on) return;
    *io_prev = preempt_on;
    if (ring) {
        w48_audio_set_call_preempt(ring, preempt_on);
    }
    if (preempt_on) {
        ohaudio_capturer_close(oh);
        if (oh && oh->renderer && oh->Stop) (void)oh->Stop(oh->renderer);
    } else {
        if (oh && oh->renderer && oh->Start) (void)oh->Start(oh->renderer);
    }
    notify_ime_call_preempt(ime_sock, preempt_on);
}

static bool read_ril_call_state_file(const char *path) {
    char buf[16] = {0};
    if (w45_read_text_bounded(path, buf, sizeof(buf), NULL) != ANCO_OK) return false;
    return (buf[0] == '1');
}

typedef struct {
    w45_audio_shm_ring_t *ring;
    int evt_fd;
    uint32_t periods;
} audio_prod_arg_t;

static void *self_test_producer_thr(void *arg) {
    audio_prod_arg_t *a = (audio_prod_arg_t *)arg;
    int16_t pcm[W45_AUDIO_PERIOD_FRAMES * W45_AUDIO_CHANNELS];
    for (uint32_t p = 0; p < a->periods; ++p) {
        for (size_t i = 0; i < W45_AUDIO_PERIOD_FRAMES * W45_AUDIO_CHANNELS; ++i) {
            pcm[i] = (int16_t)((p * 131u + i * 17u) & 0x3FFFu);
        }
        while (w45_audio_ring_write_frames(a->ring, pcm, W45_AUDIO_PERIOD_FRAMES) == 0) {
            usleep(200);
        }
        uint64_t one = 1ull;
        (void)write(a->evt_fd, &one, sizeof(one));
    }
    return NULL;
}

static int run_audio_self_test(void) {
    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) return 1;

    int mfd = memfd_create("w48_pcm_ring", MFD_CLOEXEC);
    int efd = eventfd(0u, EFD_CLOEXEC | EFD_NONBLOCK);
    if (mfd < 0 || efd < 0 || ftruncate(mfd, (off_t)sizeof(w45_audio_shm_ring_t)) != 0) {
        if (mfd >= 0) close(mfd);
        if (efd >= 0) close(efd);
        close(sv[0]); close(sv[1]);
        return 1;
    }

    w45_audio_shm_ring_t *prod_ring = (w45_audio_shm_ring_t *)mmap(
        NULL, sizeof(w45_audio_shm_ring_t), PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    if (prod_ring == MAP_FAILED) return 1;
    (void)w45_audio_shm_init(prod_ring);

    w45_audio_wire_msg_t reg;
    memset(&reg, 0, sizeof(reg));
    reg.magic = W45_AUDIO_MAGIC;
    reg.cmd = W45_AUDIO_CMD_REGISTER_RING;
    reg.stream_usage = 1u;
    reg.sample_rate = W45_AUDIO_SAMPLE_RATE;
    reg.channels = W45_AUDIO_CHANNELS;
    reg.period_frames = W45_AUDIO_PERIOD_FRAMES;
    reg.ring_frames = W45_AUDIO_RING_FRAMES;
    if (w45_audio_send_ctrl(sv[0], &reg, mfd, efd) != ANCO_OK) return 1;

    w45_audio_wire_msg_t rx;
    int rx_mfd = -1, rx_efd = -1;
    if (w45_audio_recv_ctrl(sv[1], &rx, &rx_mfd, &rx_efd) != ANCO_OK || rx_mfd < 0 || rx_efd < 0) {
        return 1;
    }
    w45_audio_shm_ring_t *cons_ring = (w45_audio_shm_ring_t *)mmap(
        NULL, sizeof(w45_audio_shm_ring_t), PROT_READ | PROT_WRITE, MAP_SHARED, rx_mfd, 0);
    if (cons_ring == MAP_FAILED) return 1;

    audio_prod_arg_t pa = { .ring = prod_ring, .evt_fd = efd, .periods = 64u };
    pthread_t thr;
    if (pthread_create(&thr, NULL, self_test_producer_thr, &pa) != 0) return 1;

    int16_t out_pcm[W45_AUDIO_PERIOD_FRAMES * W45_AUDIO_CHANNELS];
    size_t consumed_frames = 0;
    uint64_t nonzero_samples = 0;
    const size_t target_frames = 64u * W45_AUDIO_PERIOD_FRAMES;
    while (consumed_frames < target_frames) {
        size_t got = w45_audio_ring_read_frames(cons_ring, out_pcm, W45_AUDIO_PERIOD_FRAMES);
        if (got == 0) {
            struct pollfd pfd = { .fd = rx_efd, .events = POLLIN, .revents = 0 };
            (void)poll(&pfd, 1, 10);
            uint64_t v = 0;
            (void)read(rx_efd, &v, sizeof(v));
            continue;
        }
        for (size_t i = 0; i < got * W45_AUDIO_CHANNELS; ++i) {
            if (out_pcm[i] != 0) nonzero_samples++;
        }
        consumed_frames += got;
    }
    pthread_join(thr, NULL);

    /* Verify on-demand mic capture SPSC + <10ms Ring-0 call preemption */
    atomic_store_explicit(&cons_ring->mic_capture_active, 1u, memory_order_release);
    int16_t mic_in[W45_AUDIO_PERIOD_FRAMES * W45_AUDIO_CHANNELS];
    int16_t mic_out[W45_AUDIO_PERIOD_FRAMES * W45_AUDIO_CHANNELS];
    for (size_t i = 0; i < W45_AUDIO_PERIOD_FRAMES * W45_AUDIO_CHANNELS; ++i) {
        mic_in[i] = (int16_t)(1200 + (int)(i % 97u));
    }
    size_t cap_wr = w48_audio_cap_write_frames(cons_ring, mic_in, W45_AUDIO_PERIOD_FRAMES);
    size_t cap_rd = w48_audio_cap_read_frames(prod_ring, mic_out, W45_AUDIO_PERIOD_FRAMES);

    uint64_t t0_us = w45_mono_us();
    w48_audio_set_call_preempt(cons_ring, true);
    size_t blocked_cap = w48_audio_cap_write_frames(cons_ring, mic_in, W45_AUDIO_PERIOD_FRAMES);
    size_t muted_pb = w45_audio_ring_read_frames(cons_ring, out_pcm, W45_AUDIO_PERIOD_FRAMES);
    uint64_t preempt_us = w45_mono_us() - t0_us;
    bool mic_stopped_on_call = (atomic_load_explicit(&cons_ring->mic_capture_active, memory_order_acquire) == 0u);
    w48_audio_set_call_preempt(cons_ring, false);

    munmap(cons_ring, sizeof(w45_audio_shm_ring_t));
    munmap(prod_ring, sizeof(w45_audio_shm_ring_t));
    close(rx_mfd); close(rx_efd);
    close(mfd); close(efd);
    close(sv[0]); close(sv[1]);

    bool ok = (consumed_frames == target_frames && nonzero_samples > 0ull &&
               cap_wr == W45_AUDIO_PERIOD_FRAMES && cap_rd == W45_AUDIO_PERIOD_FRAMES &&
               mic_out[0] == mic_in[0] && blocked_cap == 0u && muted_pb == 0u &&
               mic_stopped_on_call && preempt_us < 10000ull);
    printf("{\"ok\":%s,\"self_test\":\"%s\",\"sample_rate\":%u,\"channels\":%u,"
           "\"period_frames\":%u,\"consumed_frames\":%zu,\"cap_frames\":%zu,"
           "\"call_preempt_us\":%llu,\"raw_snd_touched\":0}\n",
           ok ? "true" : "false", ok ? "PASS" : "FAIL",
           W45_AUDIO_SAMPLE_RATE, W45_AUDIO_CHANNELS, W45_AUDIO_PERIOD_FRAMES,
           consumed_frames, cap_rd, (unsigned long long)preempt_us);
    return ok ? 0 : 1;
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    const char *sock_path = W45_AUDIO_SOCK_PATH;
    const char *state_path = W45_AUDIO_ACTIVE_STATE;
    const char *ime_sock_path = W45_IME_SOCK_PATH;
    const char *call_state_path = W48_RIL_CALL_STATE_PATH;
    const char *sc_audio_sock = getenv("DIJUN_SC_AUDIO_SOCK");
    const char *metrics_out = NULL;
    bool self_test = false;
    bool daemon_mode = false;

    if (!sc_audio_sock || !sc_audio_sock[0]) sc_audio_sock = SC_AUDIO_SOCK_DEF;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--self-test") == 0) self_test = true;
        else if (strcmp(argv[i], "--daemon") == 0) daemon_mode = true;
        else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) sock_path = argv[++i];
        else if (strcmp(argv[i], "--state-file") == 0 && i + 1 < argc) state_path = argv[++i];
        else if (strcmp(argv[i], "--ime-sock") == 0 && i + 1 < argc) ime_sock_path = argv[++i];
        else if (strcmp(argv[i], "--call-state-file") == 0 && i + 1 < argc) call_state_path = argv[++i];
        else if (strcmp(argv[i], "--sc-audio-sock") == 0 && i + 1 < argc) sc_audio_sock = argv[++i];
        else if (strcmp(argv[i], "--metrics-out") == 0 && i + 1 < argc) metrics_out = argv[++i];
    }

    if (self_test) return run_audio_self_test();

    if (!daemon_mode) {
        printf("{\"ok\":true,\"bridge\":\"dijun_anco_audio_bridge\",\"version\":\"%s\","
               "\"host_sock\":\"%s\",\"cont_sock\":\"%s\",\"sample_rate\":48000,"
               "\"channels\":2,\"period_frames\":240,\"full_duplex_mic_ondemand\":true,"
               "\"linear_0db_passthrough\":true,\"latency_mode_media\":0,"
               "\"call_preempt_budget_ms\":10,\"raw_snd_access\":\"BLOCKED\"}\n",
               W45_ANCO_VERSION, sock_path, W45_CONT_AUDIO_SOCK_PATH);
        return 0;
    }

    int lfd = w45_bind_unix_dac(sock_path, SOCK_SEQPACKET,
                                W45_AID_AUDIOSERVER, W45_AID_AUDIO, 0660u, 8);
    if (lfd < 0) return 1;

    const char *sl = strrchr(sock_path, '/');
    if (sl && sl > sock_path) {
        char compat_dir[W45_PATH_MAX], compat_lnk[W45_PATH_MAX];
        size_t dl = (size_t)(sl - sock_path);
        if (dl + 32 < sizeof(compat_dir)) {
            snprintf(compat_dir, sizeof(compat_dir), "%.*s/anco_audio", (int)dl, sock_path);
            snprintf(compat_lnk, sizeof(compat_lnk), "%s/pcm.sock", compat_dir);
            (void)w45_mkdir_p(compat_dir, 0755);
            (void)unlink(compat_lnk);
            (void)symlink("../pcm.sock", compat_lnk);
        }
    }

    int stop_pipe[2] = { -1, -1 };
    if (pipe2(stop_pipe, O_NONBLOCK | O_CLOEXEC) == 0) {
        g_stop_wfd = stop_pipe[1];
    }

    int call_ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    const char *call_base = "ril_call_active.state";
    if (call_ifd >= 0) {
        const char *csl = strrchr(call_state_path, '/');
        if (csl && csl > call_state_path) {
            call_base = csl + 1;
            char cdir[W45_PATH_MAX];
            size_t cl = (size_t)(csl - call_state_path);
            if (cl < sizeof(cdir)) {
                memcpy(cdir, call_state_path, cl);
                cdir[cl] = '\0';
                (void)w45_mkdir_p(cdir, 0755);
                (void)inotify_add_watch(call_ifd, cdir, IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE);
            }
        }
    }

    struct sigaction sa_sig;
    memset(&sa_sig, 0, sizeof(sa_sig));
    sa_sig.sa_handler = on_aud_sig;
    (void)sigaction(SIGINT, &sa_sig, NULL);
    (void)sigaction(SIGTERM, &sa_sig, NULL);
    signal(SIGPIPE, SIG_IGN);

    int cfds[ANCO_MAX_AUD_CLIENTS];
    for (size_t i = 0; i < ANCO_MAX_AUD_CLIENTS; ++i) cfds[i] = -1;
    int ring_owner_slot = -1;
    int shm_fd = -1, evt_fd = -1;
    w45_audio_shm_ring_t *shm_ring = NULL;
    ohaudio_dyn_t ohaud;
    memset(&ohaud, 0, sizeof(ohaud));
    atomic_init(&ohaud.vol_l_q20, 1000000u);
    atomic_init(&ohaud.vol_r_q20, 1000000u);
    atomic_init(&ohaud.host_vol_handled, false);
    ohaud.desired_usage = 1u;
    ohaud.active_route_id = 1u; /* SPEAKER */

    uint64_t total_drained = 0;
    uint64_t loop_iters = 0ull;
    bool prev_call_preempt = read_ril_call_state_file(call_state_path);

    while (!g_aud_stop) {
        loop_iters++;
        struct pollfd pfds[4 + ANCO_MAX_AUD_CLIENTS];
        int slot_for_pfd[4 + ANCO_MAX_AUD_CLIENTS];
        nfds_t nf = 0;

        pfds[nf] = (struct pollfd){ .fd = lfd, .events = POLLIN, .revents = 0 };
        slot_for_pfd[nf++] = -1;

        int stop_idx = -1, evt_idx = -1, call_idx = -1;
        if (stop_pipe[0] >= 0) {
            stop_idx = (int)nf;
            pfds[nf] = (struct pollfd){ .fd = stop_pipe[0], .events = POLLIN, .revents = 0 };
            slot_for_pfd[nf++] = -1;
        }
        if (evt_fd >= 0 && !ohaud.active) {
            evt_idx = (int)nf;
            pfds[nf] = (struct pollfd){ .fd = evt_fd, .events = POLLIN, .revents = 0 };
            slot_for_pfd[nf++] = -1;
        }
        if (call_ifd >= 0) {
            call_idx = (int)nf;
            pfds[nf] = (struct pollfd){ .fd = call_ifd, .events = POLLIN, .revents = 0 };
            slot_for_pfd[nf++] = -1;
        }
        for (size_t i = 0; i < ANCO_MAX_AUD_CLIENTS; ++i) {
            if (cfds[i] >= 0) {
                pfds[nf] = (struct pollfd){ .fd = cfds[i], .events = POLLIN, .revents = 0 };
                slot_for_pfd[nf++] = (int)i;
            }
        }

        /* BH13 zero-idle power invariant: pure blocking poll(-1) */
        int prc = 0;
        bool call_file_touched = false;
        for (;;) {
            if (g_aud_stop) break;
            for (nfds_t j = 0; j < nf; ++j) pfds[j].revents = 0;
            prc = poll(pfds, nf, -1);
            if (prc <= 0) break;
            if (stop_idx >= 0 && (pfds[stop_idx].revents & POLLIN)) {
                uint8_t dbuf[16];
                while (read(stop_pipe[0], dbuf, sizeof(dbuf)) > 0) {}
                break;
            }

            bool other_ready = (pfds[0].revents != 0) ||
                               (evt_idx >= 0 && pfds[evt_idx].revents != 0);
            for (nfds_t j = 0; j < nf && !other_ready; ++j) {
                if (slot_for_pfd[j] >= 0 && pfds[j].revents != 0) other_ready = true;
            }
            if (call_idx >= 0 && (pfds[call_idx].revents & POLLIN)) {
                char ibuf[1024] __attribute__((aligned(__alignof__(struct inotify_event))));
                ssize_t ir;
                while ((ir = read(call_ifd, ibuf, sizeof(ibuf))) > 0) {
                    ssize_t off = 0;
                    while (off + (ssize_t)sizeof(struct inotify_event) <= ir) {
                        const struct inotify_event *ie = (const struct inotify_event *)(ibuf + off);
                        if (ie->len > 0 && strcmp(ie->name, call_base) == 0) {
                            call_file_touched = true;
                        }
                        off += (ssize_t)sizeof(struct inotify_event) + (ssize_t)ie->len;
                    }
                }
            }
            if (other_ready || call_file_touched) break;
        }

        if (g_aud_stop) break;
        if (call_file_touched) {
            bool file_call_on = read_ril_call_state_file(call_state_path);
            apply_call_preempt_transition(&ohaud, shm_ring, ime_sock_path, file_call_on, &prev_call_preempt);
        }
        if (prc <= 0) continue;

        if (pfds[0].revents & POLLIN) {
            int nfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
            if (nfd >= 0) {
                int placed = -1;
                for (size_t i = 0; i < ANCO_MAX_AUD_CLIENTS; ++i) {
                    if (cfds[i] < 0) {
                        cfds[i] = nfd;
                        placed = (int)i;
                        break;
                    }
                }
                if (placed < 0) {
                    /* Evict a non-ring-owner control connection first */
                    for (size_t i = 0; i < ANCO_MAX_AUD_CLIENTS; ++i) {
                        if ((int)i != ring_owner_slot) {
                            close(cfds[i]);
                            cfds[i] = nfd;
                            placed = (int)i;
                            break;
                        }
                    }
                }
                if (placed < 0) close(nfd);
            }
        }

        for (nfds_t j = 0; j < nf; ++j) {
            int cslot = slot_for_pfd[j];
            if (cslot < 0 || cfds[cslot] < 0) continue;
            if ((pfds[j].revents & (POLLIN | POLLHUP | POLLERR)) == 0) continue;

            int cfd = cfds[cslot];
            w45_audio_wire_msg_t msg, rep;
            int mfd = -1, efd = -1;
            if (w45_audio_recv_ctrl(cfd, &msg, &mfd, &efd) != ANCO_OK) {
                if (cslot == ring_owner_slot) {
                    /* Prev-3 P1-09: stop callbacks & immediately release renderer, capturer, ring mmap, shm_fd & evt_fd */
                    ohaudio_capturer_close(&ohaud);
                    ohaudio_renderer_close_only(&ohaud);
                    ohaud.ring = NULL;
                    if (shm_ring) {
                        munmap(shm_ring, sizeof(*shm_ring));
                        shm_ring = NULL;
                    }
                    if (shm_fd >= 0) {
                        close(shm_fd);
                        shm_fd = -1;
                    }
                    if (evt_fd >= 0) {
                        close(evt_fd);
                        evt_fd = -1;
                    }
                    evt_idx = -1;
                    ring_owner_slot = -1;
                    (void)w45_write_file_atomic(state_path, "0\n", 2, 0644);
                }
                close(cfd);
                cfds[cslot] = -1;
                continue;
            }
            if (msg.magic != W45_AUDIO_MAGIC) {
                if (mfd >= 0) close(mfd);
                if (efd >= 0) close(efd);
                continue;
            }

            memset(&rep, 0, sizeof(rep));
            rep.magic = W45_AUDIO_MAGIC;
            rep.cmd = msg.cmd;

            if (msg.cmd == W45_AUDIO_CMD_REGISTER_RING && mfd >= 0 && efd >= 0) {
                ohaudio_capturer_close(&ohaud);
                ohaudio_renderer_close_only(&ohaud);
                ohaud.ring = NULL;
                if (shm_ring) { munmap(shm_ring, sizeof(*shm_ring)); shm_ring = NULL; }
                if (shm_fd >= 0) { close(shm_fd); shm_fd = -1; }
                if (evt_fd >= 0) { close(evt_fd); evt_fd = -1; }
                evt_idx = -1;
                shm_fd = mfd;
                evt_fd = efd;
                ring_owner_slot = cslot;
                void *mp = mmap(NULL, sizeof(*shm_ring), PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
                if (mp != MAP_FAILED) {
                    shm_ring = (w45_audio_shm_ring_t *)mp;
                    if (prev_call_preempt) w48_audio_set_call_preempt(shm_ring, true);
                    uint16_t open_u = (ohaud.desired_usage > 0u) ? ohaud.desired_usage :
                                      ((msg.stream_usage > 0u) ? msg.stream_usage : 1u);
                    (void)ohaudio_try_open(&ohaud, shm_ring, open_u, ime_sock_path);
                    (void)w45_write_file_atomic(state_path, "1\n", 2, 0644);
                } else {
                    close(shm_fd); shm_fd = -1;
                    close(evt_fd); evt_fd = -1;
                    ring_owner_slot = -1;
                }
            } else {
                if (mfd >= 0) close(mfd);
                if (efd >= 0) close(efd);
                switch (msg.cmd) {
                    case W45_AUDIO_CMD_STANDBY:
                        (void)w45_write_file_atomic(state_path, "0\n", 2, 0644);
                        break;

                    case W45_AUDIO_CMD_START: {
                        uint16_t req_u = (ohaud.desired_usage > 0u) ? ohaud.desired_usage :
                                         ((msg.stream_usage > 0u) ? msg.stream_usage : 1u);
                        int32_t want_oh_u = compute_target_oh_usage(req_u, ohaud.audio_mode);
                        if (shm_ring && ohaud.active &&
                            (ohaud.active_usage != req_u || ohaud.active_oh_usage != want_oh_u)) {
                            ohaudio_renderer_close_only(&ohaud);
                            (void)ohaudio_try_open(&ohaud, shm_ring, req_u, ime_sock_path);
                        }
                        (void)w45_write_file_atomic(state_path, "1\n", 2, 0644);
                        break;
                    }

                    case W48_AUDIO_CMD_MIC_START:
                        (void)ohaudio_capturer_open_ondemand(&ohaud);
                        break;

                    case W48_AUDIO_CMD_MIC_STOP:
                        ohaudio_capturer_close(&ohaud);
                        break;

                    case W48_AUDIO_CMD_CALL_PREEMPT_ON:
                        apply_call_preempt_transition(&ohaud, shm_ring, ime_sock_path, true, &prev_call_preempt);
                        break;

                    case W48_AUDIO_CMD_CALL_PREEMPT_OFF:
                        apply_call_preempt_transition(&ohaud, shm_ring, ime_sock_path, false, &prev_call_preempt);
                        break;

                    case W49B_ANCO_CMD_SET_VOLUME: {
                        uint32_t ql = (msg.sample_rate <= 1000000u) ? msg.sample_rate : 1000000u;
                        uint32_t qr = (msg.channels <= 1000000u) ? msg.channels : ql;
                        atomic_store_explicit(&ohaud.vol_l_q20, ql, memory_order_release);
                        atomic_store_explicit(&ohaud.vol_r_q20, qr, memory_order_release);
                        ohaudio_apply_renderer_volume(&ohaud);
                        break;
                    }

                    case W49B_ANCO_CMD_SET_MODE: {
                        int32_t new_mode = (int32_t)msg.channels;
                        if (new_mode >= 0 && new_mode <= 4 && ohaud.audio_mode != new_mode) {
                            ohaud.audio_mode = new_mode;
                            if (new_mode == 2 || new_mode == 3) {
                                ohaud.desired_usage = 2u;
                                if (ohaud.active_route_id == 0u || ohaud.active_route_id == 1u) {
                                    ohaud.active_route_id = 2u; /* Default VoIP/call to EARPIECE */
                                }
                            } else if (new_mode == 0) {
                                if (ohaud.desired_usage == 2u) ohaud.desired_usage = 1u;
                                if (ohaud.active_route_id == 2u) ohaud.active_route_id = 1u;
                            }
                            if (shm_ring && ohaud.active) {
                                ohaudio_renderer_close_only(&ohaud);
                                (void)ohaudio_try_open(&ohaud, shm_ring, ohaud.desired_usage, ime_sock_path);
                            }
                            if (ohaud.cap_active) {
                                (void)ohaudio_capturer_open_ondemand(&ohaud);
                            }
                            if (!prev_call_preempt) {
                                uint32_t sc_mode = (new_mode >= 0 && new_mode <= 3) ? (uint32_t)new_mode : 0u;
                                forward_sidecar_audio_op(sc_audio_sock, SC_AUDIO_OP_SET_CALL_MODE,
                                                         ohaud.active_route_id, sc_mode);
                                forward_sidecar_audio_op(sc_audio_sock, SC_AUDIO_OP_SET_ROUTE,
                                                         ohaud.active_route_id, sc_mode);
                            }
                        }
                        break;
                    }

                    case W49B_ANCO_CMD_SET_ROUTE: {
                        uint32_t rt = msg.period_frames;
                        if (rt >= 1u && rt <= 8u) {
                            ohaud.active_route_id = rt;
                            if (!prev_call_preempt) {
                                uint32_t sc_mode = (ohaud.audio_mode >= 0 && ohaud.audio_mode <= 3)
                                                       ? (uint32_t)ohaud.audio_mode : 0u;
                                forward_sidecar_audio_op(sc_audio_sock, SC_AUDIO_OP_SET_ROUTE, rt, sc_mode);
                            }
                        }
                        break;
                    }

                    case W49B_ANCO_CMD_SET_OUT_USAGE: {
                        uint16_t u = (msg.stream_usage >= 1u && msg.stream_usage <= 3u) ? msg.stream_usage : 1u;
                        ohaud.desired_usage = u;
                        int32_t want_oh_u = compute_target_oh_usage(u, ohaud.audio_mode);
                        if (shm_ring && ohaud.active &&
                            (ohaud.active_usage != u || ohaud.active_oh_usage != want_oh_u)) {
                            ohaudio_renderer_close_only(&ohaud);
                            (void)ohaudio_try_open(&ohaud, shm_ring, u, ime_sock_path);
                        }
                        break;
                    }

                    default:
                        break;
                }
            }
            rep.total_frames = total_drained;
            (void)w45_audio_send_ctrl(cfd, &rep, -1, -1);
        }

        if (evt_idx >= 0 && evt_fd >= 0 && shm_ring && !ohaud.active && (pfds[evt_idx].revents & POLLIN)) {
            uint64_t val = 0;
            (void)read(evt_fd, &val, sizeof(val));
            int16_t sink[W45_AUDIO_PERIOD_FRAMES * W45_AUDIO_CHANNELS];
            size_t g;
            while ((g = w45_audio_ring_read_frames(shm_ring, sink, W45_AUDIO_PERIOD_FRAMES)) > 0) {
                total_drained += g;
            }
        }
    }

    g_stop_wfd = -1;
    if (stop_pipe[0] >= 0) close(stop_pipe[0]);
    if (stop_pipe[1] >= 0) close(stop_pipe[1]);
    if (call_ifd >= 0) close(call_ifd);
    ohaudio_close(&ohaud);
    if (shm_ring) munmap(shm_ring, sizeof(*shm_ring));
    if (shm_fd >= 0) close(shm_fd);
    if (evt_fd >= 0) close(evt_fd);
    for (size_t i = 0; i < ANCO_MAX_AUD_CLIENTS; ++i) {
        if (cfds[i] >= 0) close(cfds[i]);
    }
    close(lfd);
    (void)unlink(sock_path);
    (void)w45_write_file_atomic(state_path, "0\n", 2, 0644);
    if (metrics_out && metrics_out[0] != '\0') {
        struct timespec cput = {0, 0};
        (void)clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cput);
        double cpu_ms = (double)cput.tv_sec * 1000.0 + (double)cput.tv_nsec / 1000000.0;
        char mbuf[160];
        int mn = snprintf(mbuf, sizeof(mbuf),
                          "loop_iterations=%llu\ncpu_time_ms=%.3f\n",
                          (unsigned long long)loop_iters, cpu_ms);
        if (mn > 0) (void)w45_write_file_atomic(metrics_out, mbuf, (size_t)mn, 0644);
    }
    return 0;
}
