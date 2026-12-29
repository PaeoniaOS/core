/* SPDX-License-Identifier: Apache-2.0
 * test_paeonia_option_c.c - Comprehensive Host Sanitizer Suite (ASan+UBSan / TSan / FORTIFY=3)
 *
 * Covers:
 *   1. paeonia_lz4: round-trip decompression + malformed/overflow/truncated/zero-offset rejection.
 *   2. paeonia_vec_raster: all 143 Bloom frames zero-crash, bounds/malformed rejection, zero holes.
 *   3. paeonia_colorspace: sRGB->P3 matrix row sums==1.000000, D65 white identity, OETF/EOTF roundtrip,
 *      EGL extension token matching, full 3-tier fallback state machine.
 *   4. paeonia_kinematics: exact layout, L1 C1 loop seam, E2 exit zero-alpha convergence.
 *   5. paeonia_audio: strict RIFF/WAVE PCM16 parser (valid 44.1k/48k 1/2ch + malformed rejection),
 *      80ms linear fade-out monotonicity, concurrent TSan worker start/stop & mock libohaudio lifecycle.
 *   6. paeonia_uobp: malformed UOB1 container rejection.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "paeonia_assets_data.h"
#include "paeonia_audio.h"
#include "paeonia_bloom_vec_data.h"
#include "paeonia_colorspace.h"
#include "paeonia_kinematics.h"
#include "paeonia_lz4.h"
#include "paeonia_uobp.h"
#include "paeonia_vec_raster.h"

static int g_checks = 0;
static int g_fails = 0;

#define CHK(cond, msg) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [line %d]: %s\n", __LINE__, (msg)); \
        g_fails++; \
    } \
} while (0)

static void wr_u16_le(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v & 0xffu); p[1] = (uint8_t)(v >> 8); }
static void wr_u32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static size_t build_test_wav(uint8_t *buf, uint32_t rate, uint16_t ch, uint32_t frames,
                             uint16_t audio_fmt, uint16_t bps, uint16_t block_align)
{
    uint32_t data_bytes = frames * (uint32_t)block_align;
    uint32_t riff_sz = 36u + data_bytes;
    memcpy(buf + 0, "RIFF", 4);
    wr_u32_le(buf + 4, riff_sz);
    memcpy(buf + 8, "WAVE", 4);
    memcpy(buf + 12, "fmt ", 4);
    wr_u32_le(buf + 16, 16u);
    wr_u16_le(buf + 20, audio_fmt);
    wr_u16_le(buf + 22, ch);
    wr_u32_le(buf + 24, rate);
    wr_u32_le(buf + 28, rate * (uint32_t)block_align);
    wr_u16_le(buf + 32, block_align);
    wr_u16_le(buf + 34, bps);
    memcpy(buf + 36, "data", 4);
    wr_u32_le(buf + 40, data_bytes);
    for (uint32_t i = 0; i < data_bytes / 2u; ++i) {
        int16_t s = (int16_t)(16000);
        wr_u16_le(buf + 44u + i * 2u, (uint16_t)s);
    }
    return 44u + (size_t)data_bytes;
}

static void test_lz4(void)
{
    uint8_t *raw = (uint8_t *)malloc(PAEONIA_BLOOM_RAW_BYTES);
    uint8_t *peony = (uint8_t *)malloc(PAEONIA_PEONY_RAW_BYTES);
    uint8_t *atlas = (uint8_t *)malloc(PAEONIA_ATLAS_RAW_BYTES);
    CHK(raw && peony && atlas, "lz4 test alloc");
    if (raw) {
        int n = paeonia_lz4_decompress_safe(k_paeonia_bloom_lz4, PAEONIA_BLOOM_LZ4_BYTES,
                                            raw, PAEONIA_BLOOM_RAW_BYTES);
        CHK(n == (int)PAEONIA_BLOOM_RAW_BYTES, "bloom LZ4 exact decompress");
        CHK(paeonia_lz4_decompress_safe(k_paeonia_bloom_lz4, PAEONIA_BLOOM_LZ4_BYTES,
                                        raw, PAEONIA_BLOOM_RAW_BYTES - 1u) == -1,
            "bloom LZ4 rejects undersized dst");
        CHK(paeonia_lz4_decompress_safe(k_paeonia_bloom_lz4, PAEONIA_BLOOM_LZ4_BYTES - 3u,
                                        raw, PAEONIA_BLOOM_RAW_BYTES) == -1,
            "bloom LZ4 rejects truncated src");
    }
    if (peony) {
        CHK(paeonia_lz4_decompress_safe(k_paeonia_peony_sdf_lz4, PAEONIA_PEONY_LZ4_BYTES,
                                        peony, PAEONIA_PEONY_RAW_BYTES) == (int)PAEONIA_PEONY_RAW_BYTES,
            "peony 3ch SDF LZ4 exact decompress");
    }
    if (atlas) {
        CHK(paeonia_lz4_decompress_safe(k_paeonia_atlas_sdf_lz4, PAEONIA_ATLAS_LZ4_BYTES,
                                        atlas, PAEONIA_ATLAS_RAW_BYTES) == (int)PAEONIA_ATLAS_RAW_BYTES,
            "atlas SDF LZ4 exact decompress");
    }

    /* Malformed LZ4 vectors */
    uint8_t dst[32];
    const uint8_t bad_zero_off[] = { 0x10, 'A', 0x00, 0x00 };
    const uint8_t bad_oob_off[]  = { 0x10, 'A', 0x05, 0x00 };
    const uint8_t bad_trunc_lit[] = { 0x50, 'A', 'B' };
    const uint8_t bad_lit_ext[]  = { 0xF0, 0xFF, 0xFF };
    const uint8_t bad_match_len[] = { 0x1F, 'A', 0x01, 0x00, 0xFF };
    const uint8_t good_rle[]     = { 0x14, 'Z', 0x01, 0x00, 0x00 }; /* 'Z' + 8x overlapping 'Z' + empty end literal -> 9 bytes */
    CHK(paeonia_lz4_decompress_safe(NULL, 4, dst, 4) == -1, "lz4 NULL src");
    CHK(paeonia_lz4_decompress_safe(good_rle, 0, dst, 4) == -1, "lz4 zero src_len");
    CHK(paeonia_lz4_decompress_safe(bad_zero_off, sizeof(bad_zero_off), dst, sizeof(dst)) == -1, "lz4 zero offset");
    CHK(paeonia_lz4_decompress_safe(bad_oob_off, sizeof(bad_oob_off), dst, sizeof(dst)) == -1, "lz4 OOB offset");
    CHK(paeonia_lz4_decompress_safe(bad_trunc_lit, sizeof(bad_trunc_lit), dst, sizeof(dst)) == -1, "lz4 truncated literal");
    CHK(paeonia_lz4_decompress_safe(bad_lit_ext, sizeof(bad_lit_ext), dst, sizeof(dst)) == -1, "lz4 truncated ext literal");
    CHK(paeonia_lz4_decompress_safe(bad_match_len, sizeof(bad_match_len), dst, sizeof(dst)) == -1, "lz4 truncated ext match");
    CHK(paeonia_lz4_decompress_safe(good_rle, sizeof(good_rle), dst, 9u) == 9, "lz4 overlapping RLE match");
    int all_z = 1;
    for (int i = 0; i < 9; ++i) if (dst[i] != 'Z') all_z = 0;
    CHK(all_z, "lz4 RLE output bytes exact");

    free(raw);
    free(peony);
    free(atlas);
}

static void test_vec_raster(void)
{
    uint8_t *raw = (uint8_t *)malloc(PAEONIA_BLOOM_RAW_BYTES);
    CHK(raw && paeonia_lz4_decompress_safe(k_paeonia_bloom_lz4, PAEONIA_BLOOM_LZ4_BYTES,
                                           raw, PAEONIA_BLOOM_RAW_BYTES) == (int)PAEONIA_BLOOM_RAW_BYTES,
        "bloom decompress for raster test");
    const int sz = 256;
    uint8_t *rgba = (uint8_t *)calloc((size_t)sz * (size_t)sz * 4u, 1u);
    paeonia_vec_raster_t vr;
    CHK(paeonia_vec_raster_init(&vr, sz, sz, 4096) == 0, "vec_raster_init");

    for (uint32_t f = 0; f < PAEONIA_BLOOM_FRAME_COUNT; ++f) {
        int rc = paeonia_vec_raster_bloom_frame(&vr, raw, PAEONIA_BLOOM_RAW_BYTES,
                                                PAEONIA_BLOOM_FRAME_COUNT, f,
                                                PAEONIA_BLOOM_COORD_SCALE,
                                                510.5f - 380.0f, 510.5f - 380.0f, 760.0f,
                                                rgba);
        CHK(rc == 0, "rasterize bloom frame ok");
    }
    /* Last frame must have non-zero green/red/pink coverage */
    int has_r = 0, has_g = 0, has_p = 0;
    for (int i = 0; i < sz * sz; ++i) {
        const uint8_t *px = rgba + i * 4;
        if (px[3] > 200) {
            if (px[0] > 180 && px[1] < 80) has_r = 1;
            if (px[1] > 80 && px[0] < 70) has_g = 1;
            if (px[0] > 200 && px[1] > 120) has_p = 1;
        }
    }
    CHK(has_r && has_g && has_p, "bloom frame 142 contains crimson, blush pink and pine green");

    /* Malformed layer inputs */
    uint8_t bad_cmd[] = { 0x01, 0x00, 0x09, 0x00 }; /* invalid opcode 9 */
    uint8_t bad_trunc[] = { 0x01, 0x00, 0x00, 0x00 }; /* M without coords */
    size_t used = 0;
    CHK(paeonia_vec_raster_layer_delta(&vr, bad_cmd, sizeof(bad_cmd), &used, 16.0f, 0, 0, 100.0f, 255, 0, 0, rgba) == -1,
        "reject invalid vector opcode");
    CHK(paeonia_vec_raster_layer_delta(&vr, bad_trunc, sizeof(bad_trunc), &used, 16.0f, 0, 0, 100.0f, 255, 0, 0, rgba) == -1,
        "reject truncated vector coords");
    CHK(paeonia_vec_raster_bloom_frame(&vr, raw, 10u, 143u, 0u, 16.0f, 0, 0, 760.0f, rgba) == -1,
        "reject truncated bloom header");

    paeonia_vec_raster_free(&vr);
    free(rgba);
    free(raw);
}

static void test_colorspace(void)
{
    /* Row sum == 1.000000 */
    for (int r = 0; r < 3; ++r) {
        float sum = k_paeonia_srgb_to_p3[r * 3 + 0] +
                    k_paeonia_srgb_to_p3[r * 3 + 1] +
                    k_paeonia_srgb_to_p3[r * 3 + 2];
        CHK(fabsf(sum - 1.0f) < 1e-6f, "sRGB->P3 matrix row sum == 1.000000");
    }
    /* White/black point identity */
    float white_in[3] = { 1.0f, 1.0f, 1.0f }, white_out[3];
    float black_in[3] = { 0.0f, 0.0f, 0.0f }, black_out[3];
    paeonia_linear_srgb_to_p3(white_in, white_out);
    paeonia_linear_srgb_to_p3(black_in, black_out);
    CHK(fabsf(white_out[0] - 1.0f) < 1e-5f &&
        fabsf(white_out[1] - 1.0f) < 1e-5f &&
        fabsf(white_out[2] - 1.0f) < 1e-5f, "D65 white identity");
    CHK(black_out[0] == 0.0f && black_out[1] == 0.0f && black_out[2] == 0.0f, "black identity");

    /* Brand colors mapped to P3 stay strictly within [0, 1] without clipping/oversaturation */
    const float brands[3][3] = {
        { 214.0f/255.0f,  40.0f/255.0f,  70.0f/255.0f },
        { 243.0f/255.0f, 143.0f/255.0f, 163.0f/255.0f },
        {  35.0f/255.0f, 100.0f/255.0f,  76.0f/255.0f },
    };
    for (int i = 0; i < 3; ++i) {
        float lin[3], p3[3];
        for (int c = 0; c < 3; ++c) lin[c] = paeonia_srgb_to_linear_eotf(brands[i][c]);
        paeonia_linear_srgb_to_p3(lin, p3);
        for (int c = 0; c < 3; ++c) {
            CHK(p3[c] >= 0.0f && p3[c] <= 1.0f, "brand color stays inside P3 gamut");
            float rt = paeonia_linear_to_srgb_oetf(lin[c]);
            CHK(fabsf(rt - brands[i][c]) < 1e-4f, "EOTF/OETF roundtrip exact");
        }
    }

    /* EGL extension exact token matching (no prefix false-positive!) */
    const char *exts = "EGL_KHR_gl_colorspace EGL_EXT_gl_colorspace_display_p3";
    CHK(paeonia_has_egl_ext(exts, "EGL_EXT_gl_colorspace_display_p3") == 1, "ext exact match");
    CHK(paeonia_has_egl_ext(exts, "EGL_EXT_gl_colorspace_display_p3_passthrough") == 0, "ext no false positive");
    CHK(paeonia_has_egl_ext(exts, "EGL_EXT_gl_colorspace") == 0, "ext no prefix match");

    /* Full 3-tier negotiation matrix */
    paeonia_cs_decision_t d;
    paeonia_cs_probe_t p = { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 };
    paeonia_negotiate_color_mode(&p, &d);
    CHK(d.mode == PAEONIA_COLOR_MODE_10BIT_P3 && d.nw_format == 34 &&
        d.oh_colorspace == 26 && d.egl_colorspace == 0x3490, "Mode 2 prefers passthrough P3");

    p.has_egl_p3_passthrough = 0;
    paeonia_negotiate_color_mode(&p, &d);
    CHK(d.mode == PAEONIA_COLOR_MODE_10BIT_SRGB && d.nw_format == 34 &&
        d.oh_colorspace == 11 && d.egl_colorspace == 0 &&
        strcmp(d.fallback_reason, "p3-srgb-only-no-passthrough") == 0,
        "Mode 1 fallback when only non-passthrough 0x3363 is exposed (no double-gamma)");

    p.egl_surface_p3_ok = 0;
    p.has_egl_p3_passthrough = 1;
    paeonia_negotiate_color_mode(&p, &d);
    CHK(d.mode == PAEONIA_COLOR_MODE_10BIT_SRGB && d.nw_format == 34 &&
        strcmp(d.fallback_reason, "p3-surface-fail") == 0, "Mode 1 on P3 passthrough surface fail");

    p.has_egl_p3_passthrough = 0;
    p.has_egl_p3 = 0;
    paeonia_negotiate_color_mode(&p, &d);
    CHK(d.mode == PAEONIA_COLOR_MODE_10BIT_SRGB && strcmp(d.fallback_reason, "no-p3-ext") == 0,
        "Mode 1 on missing P3 ext");

    p.egl_surface_10bit_ok = 0;
    paeonia_negotiate_color_mode(&p, &d);
    CHK(d.mode == PAEONIA_COLOR_MODE_8BIT_SRGB && d.nw_format == 12 &&
        strcmp(d.fallback_reason, "10bit-surface-fail") == 0, "Mode 0 on 10-bit surface fail");

    p.egl_config_verified_1010102 = 0;
    paeonia_negotiate_color_mode(&p, &d);
    CHK(d.mode == PAEONIA_COLOR_MODE_8BIT_SRGB && strcmp(d.fallback_reason, "no-r10g10b10a2-config") == 0,
        "Mode 0 when config is not true 10-10-10-2");

    p.egl_config_verified_1010102 = 1;
    p.nw_set_fmt_10bit_ok = 0;
    paeonia_negotiate_color_mode(&p, &d);
    CHK(d.mode == PAEONIA_COLOR_MODE_8BIT_SRGB && strcmp(d.fallback_reason, "nw-set-fmt34-fail") == 0,
        "Mode 0 on SET_FORMAT(34) failure");

    p.allow_10bit = 0;
    paeonia_negotiate_color_mode(&p, &d);
    CHK(d.mode == PAEONIA_COLOR_MODE_8BIT_SRGB && strcmp(d.fallback_reason, "disabled-by-flag") == 0,
        "Mode 0 when disabled by --force-8bit / param");
}

static void test_kinematics(void)
{
    double tx = 0, ty = 0, ix = 0, iy = 0;
    pk_solve_layout(PAEONIA_LOCK_MID_X, &tx, &ty, &ix, &iy);
    CHK(fabs(tx - 82.892) < 0.05 && fabs(ty - 168.4) < 0.05, "V23 layout TX/TY exact");

    double b0 = 0, b1 = 0;
    paeonia_sheen_state_t s0, s1;
    pk_solve_l1_sheen(PAEONIA_PART0_DUR, &b0, &s0);
    pk_solve_l1_sheen(PAEONIA_PART0_DUR + PAEONIA_PART1_DUR, &b1, &s1);
    CHK(fabs(b0 - b1) < 1e-6 && fabs(s0.wave_env - s1.wave_env) < 1e-6, "L1 loop C1 seamless closure");

    paeonia_exit_state_t ex0, ex1;
    pk_solve_e2_exit(0.0, &ex0);
    pk_solve_e2_exit(1.0, &ex1);
    CHK(ex0.alpha == 1.0 && ex0.scale == 1.0 && ex0.blur_px == 0.0, "E2 start identity");
    CHK(ex1.alpha == 0.0 && fabs(ex1.scale - 0.95) < 1e-5 && fabs(ex1.blur_px - 6.0) < 1e-5, "E2 end exact");
}

static void test_audio(const char *tmp_dir)
{
    uint8_t buf[2048];
    paeonia_wav_t w;
    size_t len = build_test_wav(buf, 48000u, 2u, 200u, 1u, 16u, 4u);
    CHK(paeonia_wav_parse_mem(buf, len, &w) == 0 && w.sample_rate == 48000u && w.channels == 2u && w.total_frames == 200u,
        "valid 48kHz stereo PCM16 WAV");
    /* Test 80ms linear fade-out monotonicity */
    size_t cur = 0, fpos = 0;
    int16_t out[400];
    size_t got = paeonia_audio_fill_pcm(&w, &cur, 1, &fpos, 200u, out, 200u);
    CHK(got == 200u && cur == 200u && fpos == 200u, "fade fill frame count");
    CHK(out[0] == 16000 && out[398] < out[200] && out[398] <= 100, "linear fade-out descends monotonically");
    paeonia_wav_free(&w);

    /* Valid 44.1kHz mono */
    len = build_test_wav(buf, 44100u, 1u, 100u, 1u, 16u, 2u);
    CHK(paeonia_wav_parse_mem(buf, len, &w) == 0 && w.sample_rate == 44100u && w.channels == 1u,
        "valid 44.1kHz mono PCM16 WAV");
    paeonia_wav_free(&w);

    /* Reject malformed WAV headers */
    CHK(paeonia_wav_parse_mem(buf, 20u, &w) == -1, "reject tiny WAV");
    len = build_test_wav(buf, 32000u, 2u, 100u, 1u, 16u, 4u);
    CHK(paeonia_wav_parse_mem(buf, len, &w) == -1, "reject unsupported 32kHz");
    len = build_test_wav(buf, 48000u, 2u, 100u, 3u, 16u, 4u);
    CHK(paeonia_wav_parse_mem(buf, len, &w) == -1, "reject float format 3");
    len = build_test_wav(buf, 48000u, 2u, 100u, 1u, 24u, 6u);
    CHK(paeonia_wav_parse_mem(buf, len, &w) == -1, "reject 24-bit WAV");
    len = build_test_wav(buf, 48000u, 2u, 100u, 1u, 16u, 4u);
    wr_u32_le(buf + 40, 0x7FFFFFF0u); /* overflowing data chunk size */
    CHK(paeonia_wav_parse_mem(buf, len, &w) == -1, "reject overflowing data chunk");
    len = build_test_wav(buf, 48000u, 2u, 100u, 1u, 16u, 4u);
    buf[0] = 'X';
    CHK(paeonia_wav_parse_mem(buf, len, &w) == -1, "reject bad RIFF magic");

    /* Write temp WAV & stress async start/stop (silent libohaudio missing path -> instant clean join) */
    char wav_path[512];
    snprintf(wav_path, sizeof(wav_path), "%s/test_boot.wav", tmp_dir);
    uint8_t *big = (uint8_t *)malloc(44u + 4800u * 4u);
    if (big) {
        size_t blen = build_test_wav(big, 48000u, 2u, 4800u, 1u, 16u, 4u);
        FILE *fp = fopen(wav_path, "wb");
        if (fp) {
            fwrite(big, 1, blen, fp);
            fclose(fp);
        }
        free(big);
        for (int i = 0; i < 4; ++i) {
            paeonia_audio_player_t *pl = paeonia_audio_start(wav_path, "/nonexistent_libohaudio.so");
            CHK(pl != NULL, "async audio_start returns handle even without libohaudio");
            paeonia_audio_begin_fade(pl);
            paeonia_audio_stop_and_free(pl);
        }
        paeonia_audio_begin_fade(NULL);
        (void)unlink(wav_path);
    }
    CHK(paeonia_audio_start("/nonexistent_boot.wav", NULL) == NULL, "missing WAV returns NULL silently");
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    while (readdir(d) != NULL) cnt++;
    closedir(d);
    return cnt;
}

static void write_uob1_1x1_header(uint8_t u[52], uint16_t max_tw, uint16_t max_th, uint32_t st_off)
{
    memset(u, 0, 52u);
    memcpy(u, "UOB1", 4);
    wr_u16_le(u + 4, 16u);  wr_u16_le(u + 6, 16u);
    wr_u16_le(u + 8, 120u); wr_u16_le(u + 10, 0u);
    wr_u32_le(u + 12, 1u);  wr_u32_le(u + 16, 0u);
    wr_u16_le(u + 20, max_tw); wr_u16_le(u + 22, max_th);
    wr_u32_le(u + 24, st_off);
    wr_u16_le(u + 36, 1u);  wr_u16_le(u + 38, 1u);
    wr_u32_le(u + 40, 48u); wr_u32_le(u + 44, 4u);
    u[48] = 0xFEu; u[49] = 0x10u; u[50] = 0x20u; u[51] = 0x30u;
}

static int write_file_exact(const char *path, const void *buf, size_t len)
{
    FILE *fp = fopen(path, "wb");
    if (!fp) return -1;
    int ok = 1;
    if (len > 0u && fwrite(buf, 1u, len, fp) != len) ok = 0;
    if (fflush(fp) != 0) ok = 0;
    if (fclose(fp) != 0) ok = 0;
    return ok ? 0 : -1;
}

static int write_sparse_uob1_exact(const char *path, const uint8_t *hdr, size_t hdr_len, uint64_t target_size)
{
    if (target_size == 0u || target_size < (uint64_t)hdr_len) return -1;
    FILE *fp = fopen(path, "wb");
    if (!fp) return -1;
    int ok = 1;
    if (hdr_len > 0u && fwrite(hdr, 1u, hdr_len, fp) != hdr_len) ok = 0;
    if (ok && fseeko(fp, (off_t)(target_size - 1u), SEEK_SET) != 0) ok = 0;
    uint8_t z = 0;
    if (ok && fwrite(&z, 1u, 1u, fp) != 1u) ok = 0;
    if (fflush(fp) != 0) ok = 0;
    if (fclose(fp) != 0) ok = 0;
    if (!ok) return -1;
    struct stat st;
    if (stat(path, &st) != 0 || (uint64_t)st.st_size != target_size) return -1;
    return 0;
}

static void test_uobp_malformed(const char *tmp_dir)
{
    int fd_base = count_open_fds();
    CHK(fd_base >= 0, "count_open_fds baseline readable");
    char p[512];
    paeonia_uobp_pack_t pk;
    struct stat st;
    int w_ok = 0;

    /* Macro bounds sanity */
    CHK(PAEONIA_UOBP_MAX_FILE_BYTES == (256u * 1024u * 1024u), "max file bytes == 256 MiB");
    CHK(PAEONIA_UOBP_MAX_SCRATCH_BYTES == (48u * 1024u * 1024u), "max scratch bytes == 48 MiB");

    /* Non-regular files (!S_ISREG): directory and FIFO must be rejected without blocking or leaking fd */
    CHK(paeonia_uobp_load(tmp_dir, &pk) == -1 && pk.file_buf == NULL && pk.is_mmap == 0,
        "reject directory (!S_ISREG)");
    snprintf(p, sizeof(p), "%s/not_regular.fifo", tmp_dir);
    (void)unlink(p);
    int fifo_rc = mkfifo(p, 0600);
    CHK(fifo_rc == 0, "create FIFO fixture");
    if (fifo_rc == 0) {
        CHK(paeonia_uobp_load(p, &pk) == -1 && pk.file_buf == NULL && pk.is_mmap == 0,
            "reject FIFO (!S_ISREG) without blocking");
        (void)unlink(p);
    }

    /* Empty (0-byte) and tiny (<32-byte) files must be rejected cleanly */
    snprintf(p, sizeof(p), "%s/empty.uobp", tmp_dir);
    w_ok = (write_file_exact(p, NULL, 0u) == 0 && stat(p, &st) == 0 && st.st_size == 0);
    CHK(w_ok, "write empty 0-byte fixture");
    if (w_ok) {
        CHK(paeonia_uobp_load(p, &pk) == -1 && pk.file_buf == NULL && pk.is_mmap == 0,
            "reject empty 0-byte file");
    }
    (void)unlink(p);

    snprintf(p, sizeof(p), "%s/tiny.uobp", tmp_dir);
    {
        const char tiny[17] = "UOB1123456789012";
        w_ok = (write_file_exact(p, tiny, 16u) == 0 && stat(p, &st) == 0 && st.st_size == 16);
    }
    CHK(w_ok, "write tiny 16-byte fixture");
    if (w_ok) {
        CHK(paeonia_uobp_load(p, &pk) == -1 && pk.file_buf == NULL && pk.is_mmap == 0,
            "reject tiny <32-byte file");
    }
    (void)unlink(p);

    snprintf(p, sizeof(p), "%s/bad.uobp", tmp_dir);
    {
        const char bad[40] = "BAD!12345678901234567890123456789012345";
        w_ok = (write_file_exact(p, bad, sizeof(bad)) == 0);
    }
    CHK(w_ok, "write bad magic fixture");
    if (w_ok) {
        CHK(paeonia_uobp_load(p, &pk) == -1, "reject invalid UOB1 magic");
    }
    (void)unlink(p);

    /* Valid 1-frame UOB1 header with OOB boff+blen must be rejected AT LOAD TIME */
    snprintf(p, sizeof(p), "%s/bad_oob.uobp", tmp_dir);
    {
        uint8_t u[48];
        memset(u, 0, sizeof(u));
        memcpy(u, "UOB1", 4);
        wr_u16_le(u + 4, 16u);  wr_u16_le(u + 6, 16u);
        wr_u16_le(u + 8, 120u); wr_u16_le(u + 10, 0u);
        wr_u32_le(u + 12, 1u);  wr_u32_le(u + 16, 0u);
        wr_u16_le(u + 20, 16u); wr_u16_le(u + 22, 16u);
        wr_u16_le(u + 36, 4u);  wr_u16_le(u + 38, 4u);
        wr_u32_le(u + 40, 0xFFFFFFF0u); wr_u32_le(u + 44, 32u);
        w_ok = (write_file_exact(p, u, sizeof(u)) == 0);
    }
    CHK(w_ok, "write OOB fixture");
    if (w_ok) {
        CHK(paeonia_uobp_load(p, &pk) == -1, "reject OOB/overflowing frame blob offset at load time");
    }
    (void)unlink(p);

    /* Scratch > 48 MiB and uint64_t/uint32_t multiplication overflow dimensions must be rejected */
    snprintf(p, sizeof(p), "%s/bad_scratch_48m.uobp", tmp_dir);
    {
        uint8_t u[52];
        write_uob1_1x1_header(u, 4097u, 4096u, 0u);
        w_ok = (write_file_exact(p, u, sizeof(u)) == 0);
    }
    CHK(w_ok, "write scratch >48 MiB fixture");
    if (w_ok) {
        CHK(paeonia_uobp_load(p, &pk) == -1, "reject scratch > 48 MiB (4097x4096)");
    }
    (void)unlink(p);

    snprintf(p, sizeof(p), "%s/bad_scratch_u32ovf.uobp", tmp_dir);
    {
        uint8_t u[52];
        write_uob1_1x1_header(u, 65535u, 65535u, 0u);
        w_ok = (write_file_exact(p, u, sizeof(u)) == 0);
    }
    CHK(w_ok, "write scratch overflow fixture");
    if (w_ok) {
        CHK(paeonia_uobp_load(p, &pk) == -1, "reject overflowing max_tw*max_th*3 (65535x65535)");
    }
    (void)unlink(p);

    /* Static image > 48 MiB / overflow dimensions must be rejected cleanly */
    snprintf(p, sizeof(p), "%s/bad_static_48m.uobp", tmp_dir);
    {
        uint8_t u[68];
        memset(u, 0, sizeof(u));
        write_uob1_1x1_header(u, 16u, 16u, 52u);
        wr_u16_le(u + 56, 4097u); wr_u16_le(u + 58, 4096u);
        wr_u32_le(u + 60, 4u);
        w_ok = (write_file_exact(p, u, sizeof(u)) == 0);
    }
    CHK(w_ok, "write static >48 MiB fixture");
    if (w_ok) {
        CHK(paeonia_uobp_load(p, &pk) == -1, "reject static image > 48 MiB (4097x4096)");
    }
    (void)unlink(p);

    snprintf(p, sizeof(p), "%s/bad_static_u32ovf.uobp", tmp_dir);
    {
        uint8_t u[68];
        memset(u, 0, sizeof(u));
        write_uob1_1x1_header(u, 16u, 16u, 52u);
        wr_u16_le(u + 56, 65535u); wr_u16_le(u + 58, 65535u);
        wr_u32_le(u + 60, 4u);
        w_ok = (write_file_exact(p, u, sizeof(u)) == 0);
    }
    CHK(w_ok, "write static overflow fixture");
    if (w_ok) {
        CHK(paeonia_uobp_load(p, &pk) == -1, "reject static image overflow (65535x65535)");
    }
    (void)unlink(p);

    /* Truncated/corrupt first non-empty QOI payload must be rejected at load time */
    snprintf(p, sizeof(p), "%s/bad_qoi.uobp", tmp_dir);
    {
        uint8_t u[50];
        memset(u, 0, sizeof(u));
        memcpy(u, "UOB1", 4);
        wr_u16_le(u + 4, 16u);  wr_u16_le(u + 6, 16u);
        wr_u16_le(u + 8, 120u); wr_u16_le(u + 10, 0u);
        wr_u32_le(u + 12, 1u);  wr_u32_le(u + 16, 0u);
        wr_u16_le(u + 20, 16u); wr_u16_le(u + 22, 16u);
        wr_u16_le(u + 36, 4u);  wr_u16_le(u + 38, 4u);
        wr_u32_le(u + 40, 48u); wr_u32_le(u + 44, 2u);
        u[48] = 0xFEu; u[49] = 0x11u; /* truncated RGB literal */
        w_ok = (write_file_exact(p, u, sizeof(u)) == 0);
    }
    CHK(w_ok, "write bad QOI fixture");
    if (w_ok) {
        CHK(paeonia_uobp_load(p, &pk) == -1, "reject truncated/corrupt QOI payload at load time");
    }
    (void)unlink(p);

    /* Odd dimensions with sdiv=2 flag must be rejected at load time */
    snprintf(p, sizeof(p), "%s/bad_sdiv.uobp", tmp_dir);
    {
        uint8_t u[52];
        memset(u, 0, sizeof(u));
        memcpy(u, "UOB1", 4);
        wr_u16_le(u + 4, 16u);  wr_u16_le(u + 6, 16u);
        wr_u16_le(u + 8, 120u); wr_u16_le(u + 10, 0u);
        wr_u32_le(u + 12, 1u);  wr_u32_le(u + 16, 0u);
        wr_u16_le(u + 20, 16u); wr_u16_le(u + 22, 16u);
        wr_u16_le(u + 36, 0x8003u); wr_u16_le(u + 38, 4u); /* dw=3, sdiv=2 */
        wr_u32_le(u + 40, 48u); wr_u32_le(u + 44, 4u);
        w_ok = (write_file_exact(p, u, sizeof(u)) == 0);
    }
    CHK(w_ok, "write bad sdiv=2 fixture");
    if (w_ok) {
        CHK(paeonia_uobp_load(p, &pk) == -1, "reject odd dimension with sdiv=2 at load time");
    }
    (void)unlink(p);

    /* Valid 1-frame UOB1 (1x1 RGB pixel) must load via mmap cleanly and tolerate double-free */
    snprintf(p, sizeof(p), "%s/good_1x1.uobp", tmp_dir);
    {
        uint8_t u[52];
        write_uob1_1x1_header(u, 16u, 16u, 0u);
        w_ok = (write_file_exact(p, u, sizeof(u)) == 0 && stat(p, &st) == 0 && st.st_size == 52);
    }
    CHK(w_ok, "write valid 1x1 UOB1 fixture");
    paeonia_uobp_frame_t fr;
    int need = 0;
    if (w_ok) {
        CHK(paeonia_uobp_load(p, &pk) == 0, "load valid 1x1 QOI UOB1");
        CHK(pk.is_mmap == 1 && pk.file_buf != NULL && pk.file_len == 52u, "valid load uses mmap");
        CHK(paeonia_uobp_get_frame(&pk, 0u, &fr, &need) == 0 && need == 1 &&
            pk.scratch_rgb[0] == 0x10u && pk.scratch_rgb[1] == 0x20u && pk.scratch_rgb[2] == 0x30u,
            "decode valid 1x1 QOI frame via mmap");
        paeonia_uobp_free(&pk);
        CHK(pk.file_buf == NULL && pk.is_mmap == 0 && pk.file_len == 0u, "free zeroes mmap pack");
        paeonia_uobp_free(&pk);
        paeonia_uobp_free(NULL);
    }
    (void)unlink(p);

    /* Legacy heap-backed pack (is_mmap == 0) must still free cleanly */
    memset(&pk, 0, sizeof(pk));
    pk.file_buf = (uint8_t *)malloc(16u);
    pk.file_len = 16u;
    pk.is_mmap  = 0;
    CHK(pk.file_buf != NULL, "alloc heap-backed compat pack");
    paeonia_uobp_free(&pk);
    CHK(pk.file_buf == NULL && pk.file_len == 0u, "free heap-backed compat pack");

    /* Valid 130 MiB (>128 MiB old limit, <=256 MiB new limit) sparse UOB1 must load via mmap */
    snprintf(p, sizeof(p), "%s/ok_130m.uobp", tmp_dir);
    {
        const uint64_t sz_130m = 130ull * 1024ull * 1024ull;
        uint8_t u[52];
        write_uob1_1x1_header(u, 16u, 16u, 0u);
        w_ok = (write_sparse_uob1_exact(p, u, sizeof(u), sz_130m) == 0);
        CHK(w_ok, "write sparse 130 MiB UOB1 fixture with exact stat size");
        if (w_ok) {
            CHK(paeonia_uobp_load(p, &pk) == 0 && pk.is_mmap == 1 &&
                pk.file_len == (size_t)sz_130m,
                "load 130 MiB sparse UOB1 via mmap");
            need = 0;
            CHK(paeonia_uobp_get_frame(&pk, 0u, &fr, &need) == 0 && need == 1 &&
                pk.scratch_rgb[0] == 0x10u, "decode 130 MiB mmap frame");
            paeonia_uobp_free(&pk);
            paeonia_uobp_free(&pk);
        }
        (void)unlink(p);
    }

    /* Oversized (> 256 MiB) valid-header sparse file must be rejected cleanly */
    snprintf(p, sizeof(p), "%s/too_big.uobp", tmp_dir);
    {
        const uint64_t sz_over = 256ull * 1024ull * 1024ull + 1ull;
        uint8_t u[52];
        write_uob1_1x1_header(u, 16u, 16u, 0u);
        w_ok = (write_sparse_uob1_exact(p, u, sizeof(u), sz_over) == 0);
        CHK(w_ok, "write sparse 256 MiB + 1 UOB1 fixture with exact stat size");
        if (w_ok) {
            CHK(paeonia_uobp_load(p, &pk) == -1 && pk.file_buf == NULL && pk.is_mmap == 0,
                "reject UOB1 file > 256 MiB");
        }
        (void)unlink(p);
    }

    /* paeonia_uobp_map_time boundary & NaN/Inf/negative/+1e-6 debounce checks */
    paeonia_uobp_pack_t mp;
    memset(&mp, 0, sizeof(mp));
    mp.fps = 120u;
    mp.total_frames = 120u;
    mp.loop_start = 20u;
    mp.flags = 0u;
    int fin = -1;
    CHK(paeonia_uobp_map_time(NULL, 1.0, &fin) == 0u && fin == 0, "map_time NULL pack");
    CHK(paeonia_uobp_map_time(&mp, NAN, &fin) == 0u && fin == 0, "map_time non-loop NaN");
    CHK(paeonia_uobp_map_time(&mp, INFINITY, &fin) == 119u && fin == 1, "map_time non-loop +Inf");
    CHK(paeonia_uobp_map_time(&mp, -INFINITY, &fin) == 0u && fin == 0, "map_time non-loop -Inf");
    CHK(paeonia_uobp_map_time(&mp, -0.5, &fin) == 0u && fin == 0, "map_time non-loop negative");
    CHK(paeonia_uobp_map_time(&mp, -0.0, &fin) == 0u && fin == 0, "map_time non-loop -0.0");
    CHK(paeonia_uobp_map_time(&mp, 0.0, &fin) == 0u && fin == 0, "map_time non-loop 0.0");
    CHK(paeonia_uobp_map_time(&mp, (3.0 / 120.0) - 5e-9, &fin) == 3u && fin == 0,
        "map_time non-loop +1e-6 debounce snaps to frame 3");
    CHK(paeonia_uobp_map_time(&mp, 1.0, &fin) == 119u && fin == 1, "map_time non-loop exact end");
    CHK(paeonia_uobp_map_time(&mp, (119.0 / 120.0) + (0.999999 / 120.0), &fin) == 119u && fin == 1,
        "map_time non-loop debounce near end clamps safely");
    CHK(paeonia_uobp_map_time(&mp, 1e20, &fin) == 119u && fin == 1, "map_time non-loop huge finite");

    mp.flags = 1u;
    CHK(paeonia_uobp_map_time(&mp, NAN, &fin) == 0u && fin == 0, "map_time loop NaN");
    CHK(paeonia_uobp_map_time(&mp, INFINITY, &fin) == 0u && fin == 0, "map_time loop +Inf");
    CHK(paeonia_uobp_map_time(&mp, -INFINITY, &fin) == 0u && fin == 0, "map_time loop -Inf");
    CHK(paeonia_uobp_map_time(&mp, -1.25, &fin) == 0u && fin == 0, "map_time loop negative");
    CHK(paeonia_uobp_map_time(&mp, (3.0 / 120.0) - 5e-9, &fin) == 3u && fin == 0,
        "map_time loop pre-total +1e-6 debounce");
    CHK(paeonia_uobp_map_time(&mp, 1.0 + (5.0 / 120.0) - 5e-9, &fin) == 25u && fin == 0,
        "map_time loop wrap +1e-6 debounce");
    {
        uint32_t lf = paeonia_uobp_map_time(&mp, 1e20, &fin);
        CHK(lf >= 20u && lf < 120u && fin == 0, "map_time loop huge finite stays in loop range");
    }
    mp.loop_start = 119u;
    CHK(paeonia_uobp_map_time(&mp, 2.5, &fin) == 119u && fin == 0, "map_time loop span==1");
    mp.loop_start = 200u;
    CHK(paeonia_uobp_map_time(&mp, 2.5, &fin) == 119u && fin == 0, "map_time loop_start>=total");
    mp.fps = 0u;
    CHK(paeonia_uobp_map_time(&mp, 0.5, &fin) == 0u && fin == 0, "map_time fps==0");

    /* Confirm zero leaked file descriptors across all UOB1 tests */
    int fd_after = count_open_fds();
    CHK(fd_base >= 0 && fd_after == fd_base, "zero leaked file descriptors across UOB1 load/error/free paths");
}

int main(int argc, char **argv)
{
    const char *tmp_dir = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    test_lz4();
    test_vec_raster();
    test_colorspace();
    test_kinematics();
    test_audio(tmp_dir);
    test_uobp_malformed(tmp_dir);
    printf("PAEONIA_OPTION_C_UNIT_TEST=%s checks=%d fails=%d\n",
           g_fails ? "FAIL" : "PASS", g_checks, g_fails);
    return g_fails ? 1 : 0;
}
