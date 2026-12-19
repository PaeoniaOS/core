/* SPDX-License-Identifier: Apache-2.0
 * uniodeck_tap_v1.h - Versioned C11/C++ Dev Tap ABI for dijun Tier-1 integration.
 *
 * Security & Retail Isolation Contract:
 *   - Default (retail build, DIJUN_DEV_TAP undefined or 0):
 *     Every hook macro/inline compiles away completely with ZERO emitted tap symbols,
 *     ZERO runtime overhead, and ZERO sockets opened.
 *   - Development build (-DDIJUN_DEV_TAP=1):
 *     Hooks forward strictly read-only, non-blocking Drop-Oldest frames/samples over
 *     a local 0600 Unix Domain Socket to device-agent (24-byte TAP1 header matching
 *     device-agent/include/dev_tap_ingest.h). External processes NEVER open
 *     /dev/dri/card0 or /dev/snd directly.
 */
#ifndef UNIODECK_TAP_V1_H
#define UNIODECK_TAP_V1_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define UNIODECK_TAP_ABI_VERSION      1U
#define UNIODECK_TAP_WIRE_MAGIC       0x54415031U /* "TAP1" */
#define UNIODECK_TAP_WIRE_HDR_SIZE    24U

#define UNIODECK_TAP_STREAM_DSI1      1U
#define UNIODECK_TAP_STREAM_DP1       2U
#define UNIODECK_TAP_STREAM_AUDIO_48K 3U

#define UNIODECK_TAP_FLAG_KEYFRAME    0x01U
#define UNIODECK_TAP_FLAG_SECURE      0x02U

typedef struct uniodeck_tap_wire_hdr_v1 {
    uint32_t magic;
    uint8_t  stream_kind;
    uint8_t  flags;
    uint16_t reserved;
    uint32_t payload_len;
    uint32_t meta;
    uint64_t pts_us;
} uniodeck_tap_wire_hdr_v1_t;

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(sizeof(uniodeck_tap_wire_hdr_v1_t) == UNIODECK_TAP_WIRE_HDR_SIZE,
               "uniodeck_tap_wire_hdr_v1_t must be exactly 24 bytes");
#endif

#if defined(DIJUN_DEV_TAP) && (DIJUN_DEV_TAP != 0)

/*
 * Development build declarations (exported ONLY when DIJUN_DEV_TAP == 1).
 * All functions MUST be strictly non-blocking (Drop-Oldest on consumer stall/disconnect).
 */
int uniodeck_dev_tap_emit_display_frame(uint32_t dev_id,
                                        uint32_t width,
                                        uint32_t height,
                                        uint32_t flags,
                                        uint64_t pts_us,
                                        const uint8_t *payload,
                                        uint32_t payload_len);

int uniodeck_dev_tap_emit_audio_pcm(uint32_t sample_rate,
                                    uint32_t channels,
                                    uint64_t pts_us,
                                    const uint8_t *pcm,
                                    uint32_t pcm_len);

int uniodeck_dev_tap_recovery_shadow_rect(int32_t x1,
                                          int32_t y1,
                                          int32_t x2,
                                          int32_t y2,
                                          const uint32_t *shadow_fb,
                                          uint32_t fb_width,
                                          uint32_t fb_height);

int uniodeck_dev_tap_recovery_pin_socket_poll(void *pin_state, int is_configured);

int uniodeck_dev_tap_is_consumer_attached(void);

#define UNIODECK_TAP_EMIT_DISPLAY(dev_id, w, h, flags, pts_us, buf, len) \
    uniodeck_dev_tap_emit_display_frame((dev_id), (w), (h), (flags), (pts_us), (buf), (len))

#define UNIODECK_TAP_EMIT_AUDIO(sr, ch, pts_us, buf, len) \
    uniodeck_dev_tap_emit_audio_pcm((sr), (ch), (pts_us), (buf), (len))

#define UNIODECK_TAP_RECOVERY_RECT(x1, y1, x2, y2, fb, fbw, fbh) \
    uniodeck_dev_tap_recovery_shadow_rect((x1), (y1), (x2), (y2), (fb), (fbw), (fbh))

#define UNIODECK_TAP_RECOVERY_PIN_POLL(pin_state, configured) \
    uniodeck_dev_tap_recovery_pin_socket_poll((pin_state), (configured))

#else /* Retail build (DIJUN_DEV_TAP == 0 or undefined): compile to zero-symbol no-ops */

#define UNIODECK_TAP_EMIT_DISPLAY(dev_id, w, h, flags, pts_us, buf, len) \
    ((void)(dev_id), (void)(w), (void)(h), (void)(flags), (void)(pts_us), (void)(buf), (void)(len), 0)

#define UNIODECK_TAP_EMIT_AUDIO(sr, ch, pts_us, buf, len) \
    ((void)(sr), (void)(ch), (void)(pts_us), (void)(buf), (void)(len), 0)

#define UNIODECK_TAP_RECOVERY_RECT(x1, y1, x2, y2, fb, fbw, fbh) \
    ((void)(x1), (void)(y1), (void)(x2), (void)(y2), (void)(fb), (void)(fbw), (void)(fbh), 0)

#define UNIODECK_TAP_RECOVERY_PIN_POLL(pin_state, configured) \
    ((void)(pin_state), (void)(configured), 0)

#endif /* DIJUN_DEV_TAP */

#ifdef __cplusplus
}
#endif

#endif /* UNIODECK_TAP_V1_H */
