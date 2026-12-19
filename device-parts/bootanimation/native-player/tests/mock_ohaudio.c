/* SPDX-License-Identifier: Apache-2.0
 * mock_ohaudio.c - Lightweight host mock libohaudio.so for TSan audio thread race testing.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct OH_AudioStreamBuilder OH_AudioStreamBuilder;
typedef struct OH_AudioRenderer OH_AudioRenderer;

typedef struct {
    int32_t (*OnWriteData)(OH_AudioRenderer *, void *, void *, int32_t);
    int32_t (*OnStreamEvent)(OH_AudioRenderer *, void *, int32_t);
    int32_t (*OnInterruptEvent)(OH_AudioRenderer *, void *, int32_t, int32_t);
    int32_t (*OnError)(OH_AudioRenderer *, void *, int32_t);
} mock_cbs_t;

struct OH_AudioStreamBuilder {
    int32_t rate;
    int32_t ch;
    mock_cbs_t cbs;
    void *user;
};

struct OH_AudioRenderer {
    mock_cbs_t cbs;
    void *user;
    int32_t ch;
    pthread_t th;
    atomic_int run;
    int th_started;
};

static void *mock_cb_thread(void *arg)
{
    OH_AudioRenderer *r = (OH_AudioRenderer *)arg;
    int16_t pcm[480 * 2]; /* 10ms @ 48kHz stereo */
    const int32_t bytes = (int32_t)(480 * (r->ch > 0 ? r->ch : 2) * 2);
    struct timespec ts = { 0, 5000000L };
    while (atomic_load_explicit(&r->run, memory_order_acquire)) {
        if (r->cbs.OnWriteData) {
            (void)r->cbs.OnWriteData(r, r->user, pcm, bytes);
        }
        nanosleep(&ts, NULL);
    }
    return NULL;
}

int32_t OH_AudioStreamBuilder_Create(OH_AudioStreamBuilder **out, int32_t type)
{
    (void)type;
    if (!out) return -1;
    *out = (OH_AudioStreamBuilder *)calloc(1, sizeof(OH_AudioStreamBuilder));
    return *out ? 0 : -1;
}

int32_t OH_AudioStreamBuilder_Destroy(OH_AudioStreamBuilder *b) { free(b); return 0; }
int32_t OH_AudioStreamBuilder_SetSamplingRate(OH_AudioStreamBuilder *b, int32_t r) { if (b) b->rate = r; return 0; }
int32_t OH_AudioStreamBuilder_SetChannelCount(OH_AudioStreamBuilder *b, int32_t c) { if (b) b->ch = c; return 0; }
int32_t OH_AudioStreamBuilder_SetSampleFormat(OH_AudioStreamBuilder *b, int32_t f) { (void)b; (void)f; return 0; }
int32_t OH_AudioStreamBuilder_SetEncodingType(OH_AudioStreamBuilder *b, int32_t e) { (void)b; (void)e; return 0; }
int32_t OH_AudioStreamBuilder_SetLatencyMode(OH_AudioStreamBuilder *b, int32_t m) { (void)b; (void)m; return 0; }
int32_t OH_AudioStreamBuilder_SetRendererInfo(OH_AudioStreamBuilder *b, int32_t u) { (void)b; (void)u; return 0; }
int32_t OH_AudioStreamBuilder_SetRendererCallback(OH_AudioStreamBuilder *b, mock_cbs_t cbs, void *u)
{
    if (!b) return -1;
    b->cbs = cbs;
    b->user = u;
    return 0;
}

int32_t OH_AudioStreamBuilder_GenerateRenderer(OH_AudioStreamBuilder *b, OH_AudioRenderer **out)
{
    if (!b || !out) return -1;
    OH_AudioRenderer *r = (OH_AudioRenderer *)calloc(1, sizeof(OH_AudioRenderer));
    if (!r) return -1;
    r->cbs = b->cbs;
    r->user = b->user;
    r->ch = b->ch;
    atomic_init(&r->run, 0);
    *out = r;
    return 0;
}

int32_t OH_AudioRenderer_Start(OH_AudioRenderer *r)
{
    if (!r) return -1;
    atomic_store_explicit(&r->run, 1, memory_order_release);
    if (pthread_create(&r->th, NULL, mock_cb_thread, r) != 0) return -1;
    r->th_started = 1;
    return 0;
}

int32_t OH_AudioRenderer_Stop(OH_AudioRenderer *r)
{
    if (!r) return -1;
    atomic_store_explicit(&r->run, 0, memory_order_release);
    if (r->th_started) {
        (void)pthread_join(r->th, NULL);
        r->th_started = 0;
    }
    return 0;
}

int32_t OH_AudioRenderer_Release(OH_AudioRenderer *r)
{
    if (!r) return -1;
    (void)OH_AudioRenderer_Stop(r);
    free(r);
    return 0;
}
