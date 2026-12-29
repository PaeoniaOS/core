/* SPDX-License-Identifier: Apache-2.0
 * mock_recordcnn.c - Dynamic mock of vendor:/lib64/libRecordCNN.so exporting the exact
 * 3 C ABI functions verified in WAVE_A3_B11_INVERX_SPEC.md 3.2.1.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct mock_rec_ctx {
    int sample_rate;
    int channels;
    int bit_width_flags;
    uint32_t calls;
};

void *mirecord_api_init(const char *model_path, int sample_rate, int channels, int bit_width_flags)
{
    if (!model_path || model_path[0] == '\0') return NULL;
    if (sample_rate != 8000 && sample_rate != 16000 && sample_rate != 24000 &&
        sample_rate != 32000 && sample_rate != 44100 && sample_rate != 48000) {
        return NULL;
    }
    if (channels != 1 && channels != 2) return NULL;
    struct mock_rec_ctx *c = (struct mock_rec_ctx *)calloc(1u, sizeof(*c));
    if (!c) return NULL;
    c->sample_rate = sample_rate;
    c->channels = channels;
    c->bit_width_flags = bit_width_flags;
    return c;
}

void mirecord_api_process(void *handle, const void *in_buf, void *out_buf, size_t byte_len)
{
    if (!in_buf || !out_buf || byte_len == 0u) return;
    struct mock_rec_ctx *c = (struct mock_rec_ctx *)handle;
    if (!c) {
        memcpy(out_buf, in_buf, byte_len);
        return;
    }
    c->calls++;
    /* Deterministic -12 dB attenuation simulating neural noise suppression */
    if ((c->bit_width_flags & 0xFFFF) == 16 && (c->bit_width_flags & 0x10000) == 0) {
        const int16_t *in_s = (const int16_t *)in_buf;
        int16_t *out_s = (int16_t *)out_buf;
        size_t n = byte_len / sizeof(int16_t);
        for (size_t i = 0u; i < n; i++) {
            out_s[i] = (int16_t)(in_s[i] / 4);
        }
    } else {
        memcpy(out_buf, in_buf, byte_len);
    }
}

void mirecord_api_deinit(void *handle)
{
    free(handle);
}
