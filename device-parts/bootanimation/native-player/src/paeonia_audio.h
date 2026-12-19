/* SPDX-License-Identifier: Apache-2.0
 * paeonia_audio.h - Non-blocking RIFF/WAVE PCM16 boot sound player (zero DT_NEEDED).
 *
 * Dynamically resolves libohaudio.z.so -> libohaudio.so -> /system/lib64/ndk/libohaudio.so
 * at runtime inside a dedicated worker thread. Never blocks rendering or boot progress;
 * fails silently when audio service or WAV file is unavailable.
 */
#ifndef PAEONIA_AUDIO_H
#define PAEONIA_AUDIO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PAEONIA_WAV_MAX_BYTES (4u * 1024u * 1024u)

typedef struct {
    uint32_t sample_rate;   /* 44100 or 48000 */
    uint16_t channels;      /* 1 or 2 */
    uint32_t total_frames;  /* PCM sample frames */
    int16_t *pcm;           /* owned heap buffer: total_frames * channels */
} paeonia_wav_t;

typedef struct paeonia_audio_player paeonia_audio_player_t;

/* Strict bounds-checked RIFF/WAVE PCM16 parser (44.1k/48kHz, 1/2ch, <= 4 MiB). */
int  paeonia_wav_parse_mem(const uint8_t *buf, size_t len, paeonia_wav_t *out);
int  paeonia_wav_load_file(const char *path, paeonia_wav_t *out);
void paeonia_wav_free(paeonia_wav_t *wav);

/* Fill one callback buffer from PCM source with atomic cursor & optional 80ms linear fade-out.
 * Exposed for deterministic unit & TSan race tests.
 */
size_t paeonia_audio_fill_pcm(const paeonia_wav_t *wav,
                              size_t *cursor_frames,
                              int fading,
                              size_t *fade_pos_frames,
                              size_t fade_total_frames,
                              int16_t *dst_pcm,
                              size_t req_frames);

/* Start asynchronous playback of wav_path. Always non-blocking; returns NULL if
 * path is empty/missing/invalid or OOM. Caller must call paeonia_audio_stop_and_free().
 * Optional override_so allows injecting a mock libohaudio.so during host tests.
 */
paeonia_audio_player_t *paeonia_audio_start(const char *wav_path, const char *override_so);

/* Non-blocking signal to start 80ms smooth linear fade-out (safe to call on E2 entry). */
void paeonia_audio_begin_fade(paeonia_audio_player_t *player);

/* Ensure fade-out/stop flag is set, join worker (bounded ~95ms fade window if started),
 * and release all audio & memory resources. Safe on NULL or already-faded handles. */
void paeonia_audio_stop_and_free(paeonia_audio_player_t *player);

#ifdef __cplusplus
}
#endif

#endif /* PAEONIA_AUDIO_H */
