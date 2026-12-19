/* SPDX-License-Identifier: Apache-2.0
 * paeonia_audio.c - Non-blocking RIFF/WAVE PCM16 boot sound player via dlopen(libohaudio).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "paeonia_audio.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static inline uint16_t wav_u16(const uint8_t *p)
{
    return (uint16_t)((unsigned)p[0] | ((unsigned)p[1] << 8));
}

static inline uint32_t wav_u32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

void paeonia_wav_free(paeonia_wav_t *wav)
{
    if (!wav) return;
    free(wav->pcm);
    memset(wav, 0, sizeof(*wav));
}

int paeonia_wav_parse_mem(const uint8_t *buf, size_t len, paeonia_wav_t *out)
{
    if (!buf || !out || len < 44u || len > PAEONIA_WAV_MAX_BYTES) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    if (memcmp(buf, "RIFF", 4u) != 0 || memcmp(buf + 8, "WAVE", 4u) != 0) {
        return -1;
    }
    const uint32_t riff_sz = wav_u32(buf + 4);
    if (riff_sz < 36u || (size_t)riff_sz + 8u > len) {
        return -1;
    }
    const size_t limit = (size_t)riff_sz + 8u;

    int has_fmt = 0;
    int has_data = 0;
    uint16_t audio_fmt = 0;
    uint16_t channels = 0;
    uint32_t sample_rate = 0;
    uint16_t block_align = 0;
    uint16_t bits_per_sample = 0;
    size_t data_off = 0u;
    uint32_t data_len = 0u;

    size_t pos = 12u;
    while (pos + 8u <= limit) {
        const uint8_t *ck = buf + pos;
        const uint32_t ck_sz = wav_u32(ck + 4);
        pos += 8u;
        if (ck_sz > limit - pos) {
            return -1; /* truncated or overflowing chunk */
        }

        if (memcmp(ck, "fmt ", 4u) == 0) {
            if (ck_sz < 16u) return -1;
            audio_fmt       = wav_u16(buf + pos + 0);
            channels        = wav_u16(buf + pos + 2);
            sample_rate     = wav_u32(buf + pos + 4);
            block_align     = wav_u16(buf + pos + 12);
            bits_per_sample = wav_u16(buf + pos + 14);
            has_fmt = 1;
        } else if (memcmp(ck, "data", 4u) == 0) {
            data_off = pos;
            data_len = ck_sz;
            has_data = 1;
        }

        pos += (size_t)ck_sz;
        if ((ck_sz & 1u) != 0u) {
            if (pos < limit) pos += 1u;
        }
    }

    if (!has_fmt || !has_data) return -1;
    if (audio_fmt != 1u || bits_per_sample != 16u) return -1;
    if (channels != 1u && channels != 2u) return -1;
    if (sample_rate != 44100u && sample_rate != 48000u) return -1;
    const uint16_t exp_align = (uint16_t)(channels * 2u);
    if (block_align != exp_align || data_len == 0u || (data_len % exp_align) != 0u) {
        return -1;
    }

    const uint32_t nframes = data_len / exp_align;
    const size_t nsamples = (size_t)nframes * (size_t)channels;
    int16_t *pcm = (int16_t *)malloc(nsamples * sizeof(int16_t));
    if (!pcm) return -1;

    const uint8_t *dp = buf + data_off;
    for (size_t i = 0; i < nsamples; ++i) {
        uint16_t u = wav_u16(dp + i * 2u);
        int16_t s = 0;
        memcpy(&s, &u, sizeof(s));
        pcm[i] = s;
    }

    out->sample_rate  = sample_rate;
    out->channels     = channels;
    out->total_frames = nframes;
    out->pcm          = pcm;
    return 0;
}

int paeonia_wav_load_file(const char *path, paeonia_wav_t *out)
{
    if (!path || !path[0] || !out) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 44 || (uint64_t)st.st_size > PAEONIA_WAV_MAX_BYTES) {
        close(fd);
        return -1;
    }
    const size_t flen = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(flen);
    if (!buf) {
        close(fd);
        return -1;
    }
    size_t got = 0u;
    while (got < flen) {
        ssize_t n = read(fd, buf + got, flen - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0) {
            free(buf);
            close(fd);
            return -1;
        }
        got += (size_t)n;
    }
    close(fd);

    int rc = paeonia_wav_parse_mem(buf, flen, out);
    free(buf);
    return rc;
}

size_t paeonia_audio_fill_pcm(const paeonia_wav_t *wav,
                              size_t *cursor_frames,
                              int fading,
                              size_t *fade_pos_frames,
                              size_t fade_total_frames,
                              int16_t *dst_pcm,
                              size_t req_frames)
{
    if (!wav || !wav->pcm || !cursor_frames || !dst_pcm || req_frames == 0u) {
        return 0u;
    }
    const size_t ch = (size_t)wav->channels;
    const size_t cur = *cursor_frames;
    size_t avail = (cur < (size_t)wav->total_frames) ? ((size_t)wav->total_frames - cur) : 0u;
    size_t copy_n = (avail < req_frames) ? avail : req_frames;

    if (copy_n > 0u) {
        const int16_t *src = wav->pcm + cur * ch;
        if (!fading || fade_total_frames == 0u || !fade_pos_frames) {
            memcpy(dst_pcm, src, copy_n * ch * sizeof(int16_t));
        } else {
            size_t fp = *fade_pos_frames;
            for (size_t i = 0u; i < copy_n; ++i) {
                float gain = 0.0f;
                if (fp < fade_total_frames) {
                    gain = 1.0f - ((float)fp / (float)fade_total_frames);
                    fp++;
                }
                for (size_t c = 0u; c < ch; ++c) {
                    float v = (float)src[i * ch + c] * gain;
                    if (v > 32767.0f) v = 32767.0f;
                    if (v < -32768.0f) v = -32768.0f;
                    dst_pcm[i * ch + c] = (int16_t)v;
                }
            }
            *fade_pos_frames = fp;
        }
        *cursor_frames = cur + copy_n;
    }

    if (copy_n < req_frames) {
        memset(dst_pcm + copy_n * ch, 0, (req_frames - copy_n) * ch * sizeof(int16_t));
    }
    return copy_n;
}

/* ---------- Dynamic libohaudio.z.so / libohaudio.so Worker ---------- */
typedef struct OH_AudioStreamBuilder OH_AudioStreamBuilder;
typedef struct OH_AudioRenderer OH_AudioRenderer;

typedef struct {
    int32_t (*OnWriteData)(OH_AudioRenderer *renderer, void *userData, void *buffer, int32_t length);
    int32_t (*OnStreamEvent)(OH_AudioRenderer *renderer, void *userData, int32_t event);
    int32_t (*OnInterruptEvent)(OH_AudioRenderer *renderer, void *userData, int32_t type, int32_t hint);
    int32_t (*OnError)(OH_AudioRenderer *renderer, void *userData, int32_t error);
} paeonia_oh_renderer_cbs_t;

typedef struct {
    void *handle;
    int32_t (*Create)(OH_AudioStreamBuilder **builder, int32_t type);
    int32_t (*Destroy)(OH_AudioStreamBuilder *builder);
    int32_t (*SetSamplingRate)(OH_AudioStreamBuilder *builder, int32_t rate);
    int32_t (*SetChannelCount)(OH_AudioStreamBuilder *builder, int32_t ch);
    int32_t (*SetSampleFormat)(OH_AudioStreamBuilder *builder, int32_t fmt);
    int32_t (*SetEncodingType)(OH_AudioStreamBuilder *builder, int32_t enc);
    int32_t (*SetLatencyMode)(OH_AudioStreamBuilder *builder, int32_t mode);
    int32_t (*SetRendererInfo)(OH_AudioStreamBuilder *builder, int32_t usage);
    int32_t (*SetRendererCallback)(OH_AudioStreamBuilder *builder, paeonia_oh_renderer_cbs_t cbs, void *userData);
    int32_t (*GenerateRenderer)(OH_AudioStreamBuilder *builder, OH_AudioRenderer **renderer);
    int32_t (*Start)(OH_AudioRenderer *renderer);
    int32_t (*Stop)(OH_AudioRenderer *renderer);
    int32_t (*Release)(OH_AudioRenderer *renderer);
} paeonia_ohaudio_api_t;

struct paeonia_audio_player {
    paeonia_wav_t wav;
    char override_so[256];
    pthread_t thread;
    int thread_started;

    int    stop_req;
    int    done;
    int    fade_active;
    size_t cursor_frames;
    size_t fade_pos_frames;
    size_t fade_total_frames;
};

static int load_ohaudio_api(const char *override_so, paeonia_ohaudio_api_t *api)
{
    memset(api, 0, sizeof(*api));
    void *h = NULL;
    if (override_so && override_so[0]) {
        h = dlopen(override_so, RTLD_NOW | RTLD_LOCAL);
    }
    if (!h) h = dlopen("libohaudio.z.so", RTLD_NOW | RTLD_LOCAL);
    if (!h) h = dlopen("libohaudio.so", RTLD_NOW | RTLD_LOCAL);
    if (!h) h = dlopen("/system/lib64/ndk/libohaudio.so", RTLD_NOW | RTLD_LOCAL);
    if (!h) return -1;

    api->handle = h;
#define OH_REQ(field, sym) do { \
    void *p_ = dlsym(h, (sym)); \
    if (!p_) { dlclose(h); memset(api, 0, sizeof(*api)); return -1; } \
    memcpy(&api->field, &p_, sizeof(p_)); \
} while (0)
#define OH_OPT(field, sym) do { \
    void *p_ = dlsym(h, (sym)); \
    if (p_) memcpy(&api->field, &p_, sizeof(p_)); \
} while (0)

    OH_REQ(Create,              "OH_AudioStreamBuilder_Create");
    OH_REQ(Destroy,             "OH_AudioStreamBuilder_Destroy");
    OH_REQ(SetSamplingRate,     "OH_AudioStreamBuilder_SetSamplingRate");
    OH_REQ(SetChannelCount,     "OH_AudioStreamBuilder_SetChannelCount");
    OH_REQ(SetSampleFormat,     "OH_AudioStreamBuilder_SetSampleFormat");
    OH_OPT(SetEncodingType,     "OH_AudioStreamBuilder_SetEncodingType");
    OH_OPT(SetLatencyMode,      "OH_AudioStreamBuilder_SetLatencyMode");
    OH_OPT(SetRendererInfo,     "OH_AudioStreamBuilder_SetRendererInfo");
    OH_REQ(SetRendererCallback, "OH_AudioStreamBuilder_SetRendererCallback");
    OH_REQ(GenerateRenderer,    "OH_AudioStreamBuilder_GenerateRenderer");
    OH_REQ(Start,               "OH_AudioRenderer_Start");
    OH_REQ(Stop,                "OH_AudioRenderer_Stop");
    OH_REQ(Release,             "OH_AudioRenderer_Release");
#undef OH_REQ
#undef OH_OPT
    return 0;
}

static int32_t cb_on_write(OH_AudioRenderer *renderer, void *userData, void *buffer, int32_t length)
{
    (void)renderer;
    paeonia_audio_player_t *pl = (paeonia_audio_player_t *)userData;
    if (!pl || !buffer || length <= 0) return 0;

    const size_t bytes_per_frame = (size_t)pl->wav.channels * sizeof(int16_t);
    if (bytes_per_frame == 0u) return 0;
    const size_t req_frames = (size_t)length / bytes_per_frame;
    if (req_frames == 0u) return 0;

    size_t cur = __atomic_load_n(&pl->cursor_frames, __ATOMIC_ACQUIRE);
    int fading = __atomic_load_n(&pl->fade_active, __ATOMIC_ACQUIRE);
    size_t fpos = __atomic_load_n(&pl->fade_pos_frames, __ATOMIC_ACQUIRE);

    size_t got = paeonia_audio_fill_pcm(&pl->wav, &cur, fading, &fpos,
                                        pl->fade_total_frames, (int16_t *)buffer, req_frames);

    __atomic_store_n(&pl->cursor_frames, cur, __ATOMIC_RELEASE);
    __atomic_store_n(&pl->fade_pos_frames, fpos, __ATOMIC_RELEASE);

    if (got == 0u || (fading && fpos >= pl->fade_total_frames)) {
        __atomic_store_n(&pl->done, 1, __ATOMIC_RELEASE);
    }
    return 0;
}

static void sleep_ms_interruptible(int ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
}

static void *audio_worker_main(void *arg)
{
    paeonia_audio_player_t *pl = (paeonia_audio_player_t *)arg;
    paeonia_ohaudio_api_t api;
    if (load_ohaudio_api(pl->override_so, &api) != 0) {
        __atomic_store_n(&pl->done, 1, __ATOMIC_RELEASE);
        return NULL;
    }

    OH_AudioStreamBuilder *builder = NULL;
    OH_AudioRenderer *renderer = NULL;
    int started = 0;

    /* Bounded cold-boot audio service warm-up retry: up to 2.0s (40 x 50ms) */
    for (int retry = 0; retry < 40; ++retry) {
        if (__atomic_load_n(&pl->stop_req, __ATOMIC_ACQUIRE)) {
            break;
        }
        builder = NULL;
        renderer = NULL;
        /* AUDIOSTREAM_TYPE_RENDERER=1, S16LE=1, RAW=0, LATENCY_NORMAL=0, USAGE_MUSIC=1 */
        if (api.Create(&builder, 1) == 0 && builder != NULL) {
            paeonia_oh_renderer_cbs_t cbs;
            memset(&cbs, 0, sizeof(cbs));
            cbs.OnWriteData = cb_on_write;
            int cfg_ok =
                (api.SetSamplingRate(builder, (int32_t)pl->wav.sample_rate) == 0) &&
                (api.SetChannelCount(builder, (int32_t)pl->wav.channels) == 0) &&
                (api.SetSampleFormat(builder, 1) == 0) &&
                (api.SetRendererCallback(builder, cbs, pl) == 0);
            if (cfg_ok && api.SetEncodingType) {
                (void)api.SetEncodingType(builder, 0);
            }
            if (cfg_ok && api.SetLatencyMode) {
                (void)api.SetLatencyMode(builder, 0);
            }
            if (cfg_ok && api.SetRendererInfo) {
                (void)api.SetRendererInfo(builder, 1);
            }
            if (cfg_ok && api.GenerateRenderer(builder, &renderer) == 0 && renderer != NULL) {
                if (api.Start(renderer) == 0) {
                    started = 1;
                    break;
                }
                (void)api.Release(renderer);
                renderer = NULL;
            }
            (void)api.Destroy(builder);
            builder = NULL;
        }
        sleep_ms_interruptible(50);
    }

    if (started) {
        int fade_wait_ms = 0;
        while (!__atomic_load_n(&pl->done, __ATOMIC_ACQUIRE)) {
            const int stop_now = __atomic_load_n(&pl->stop_req, __ATOMIC_ACQUIRE);
            const int fade_now = __atomic_load_n(&pl->fade_active, __ATOMIC_ACQUIRE);
            if (stop_now) {
                __atomic_store_n(&pl->fade_active, 1, __ATOMIC_RELEASE);
                fade_wait_ms += 10;
                if (fade_wait_ms >= 95) {
                    break; /* guaranteed bounded exit after 80ms fade window */
                }
            } else if (fade_now) {
                fade_wait_ms += 10;
                if (fade_wait_ms >= 95) {
                    break; /* E2 parallel fade finished cleanly */
                }
            }
            sleep_ms_interruptible(10);
        }
        (void)api.Stop(renderer);
        (void)api.Release(renderer);
    }
    if (builder) {
        (void)api.Destroy(builder);
    }
    if (api.handle) {
        dlclose(api.handle);
    }
    __atomic_store_n(&pl->done, 1, __ATOMIC_RELEASE);
    return NULL;
}

paeonia_audio_player_t *paeonia_audio_start(const char *wav_path, const char *override_so)
{
    if (!wav_path || !wav_path[0]) return NULL;

    paeonia_audio_player_t *pl = (paeonia_audio_player_t *)calloc(1u, sizeof(*pl));
    if (!pl) return NULL;

    if (paeonia_wav_load_file(wav_path, &pl->wav) != 0) {
        free(pl);
        return NULL;
    }
    if (override_so && override_so[0]) {
        strncpy(pl->override_so, override_so, sizeof(pl->override_so) - 1u);
    }
    __atomic_store_n(&pl->stop_req, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&pl->done, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&pl->fade_active, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&pl->cursor_frames, 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&pl->fade_pos_frames, 0u, __ATOMIC_RELAXED);
    pl->fade_total_frames = (size_t)((pl->wav.sample_rate * 80u) / 1000u); /* 80ms linear fade-out */

    if (pthread_create(&pl->thread, NULL, audio_worker_main, pl) != 0) {
        paeonia_wav_free(&pl->wav);
        free(pl);
        return NULL;
    }
    pl->thread_started = 1;
    return pl;
}

void paeonia_audio_begin_fade(paeonia_audio_player_t *player)
{
    if (!player) return;
    __atomic_store_n(&player->fade_active, 1, __ATOMIC_RELEASE);
}

void paeonia_audio_stop_and_free(paeonia_audio_player_t *player)
{
    if (!player) return;
    __atomic_store_n(&player->fade_active, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&player->stop_req, 1, __ATOMIC_RELEASE);
    if (player->thread_started) {
        (void)pthread_join(player->thread, NULL);
        player->thread_started = 0;
    }
    paeonia_wav_free(&player->wav);
    free(player);
}
