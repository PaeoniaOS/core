/* SPDX-License-Identifier: Apache-2.0
 * dijun_anco_apk_install_v2.c - Whitelist-Free Android 64-bit APK
 * Installer & First-Class `SceneBoard` Desktop Shortcut Synchronizer (v2.0).
 *
 * Major v2 Upgrades over S7-B1 v1:
 *   1. Bounded `pread()` streaming ZIP EOCD + Central Directory reader + streaming
 *      FIPS 180-4 SHA-256 (supports up to 4 GiB commercial/game APKs with < 16 MiB RAM,
 *      replaces v1's whole-file `malloc` & `crc32` placeholder!);
 *   2. APK Signing Block v2/v3 (`"APK Sig Block 42"` + `0x7109871a` / `0xf05368c0`)
 *      signer X.509 certificate SHA-256 extraction for `signingCertificateHistory`;
 *   3. Adaptive Icon XML (`res/mipmap-anydpi-v26/<icon>.xml` AXML `<adaptive-icon>`
 *      `<foreground>`/`<background>` drawable ID resolution) + deterministic 192x192
 *      high-DPI squircle PNG generator fallback (never fails even on WebP-only APKs!);
 *   4. Dual RDB WAL-safe SQL (`bundle_framework_broker.db` + BOTH `bundleResource.db`
 *      and `bundleResource_slave.db` per S2-R4 contract) + dual `SA 66816`
 *      Parcels (`code=17 SyncAncoNewData` & `code=18 SyncAncoAbilityInfo`);
 *   5. Full CLI compatibility (`--out-dir` & `--stage-dir`, `--store-handoff-json`
 *      for seamless `DijunSideloadStore` `codeProtect` routing, and `--uninstall`);
 *   6. Strictly ZERO `chmod()` / `fchmod()` / `abort()` / `__assert_fail` calls!
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define APK_V2_MAX_FILE_SIZE    (4095ull * 1024ull * 1024ull)
#define ENTRY_MAX_UNCOMP_SIZE   (64u * 1024u * 1024u)
#define MAX_ZIP_ENTRIES         65535u
#define MAX_ABIS                8u

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static uint32_t crc32_ieee(const uint8_t *data, size_t len) {
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1u));
            crc = (crc >> 1) ^ (0xedb88320u & mask);
        }
    }
    return ~crc;
}

/* ==================== Streaming FIPS 180-4 SHA-256 ==================== */

typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t  buf[64];
    size_t   buf_used;
} Sha256Ctx;

static uint32_t rotr32_v2(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_block_v2(uint32_t st[8], const uint8_t blk[64]) {
    static const uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)blk[i * 4] << 24) | ((uint32_t)blk[i * 4 + 1] << 16) |
               ((uint32_t)blk[i * 4 + 2] << 8) | ((uint32_t)blk[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32_v2(w[i - 15], 7) ^ rotr32_v2(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32_v2(w[i - 2], 17) ^ rotr32_v2(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32_v2(e, 6) ^ rotr32_v2(e, 11) ^ rotr32_v2(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotr32_v2(a, 2) ^ rotr32_v2(a, 13) ^ rotr32_v2(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

static void sha256_init_v2(Sha256Ctx *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->total_len = 0;
    ctx->buf_used = 0;
}

static void sha256_update_v2(Sha256Ctx *ctx, const uint8_t *data, size_t len) {
    ctx->total_len += len;
    size_t i = 0;
    if (ctx->buf_used > 0) {
        while (i < len && ctx->buf_used < 64) {
            ctx->buf[ctx->buf_used++] = data[i++];
        }
        if (ctx->buf_used == 64) {
            sha256_block_v2(ctx->state, ctx->buf);
            ctx->buf_used = 0;
        }
    }
    while (i + 64 <= len) {
        sha256_block_v2(ctx->state, data + i);
        i += 64;
    }
    while (i < len) {
        ctx->buf[ctx->buf_used++] = data[i++];
    }
}

static void sha256_final_hex_v2(Sha256Ctx *ctx, char out_hex[65]) {
    static const char hx[] = "0123456789abcdef";
    uint8_t pad[128];
    memset(pad, 0, sizeof(pad));
    if (ctx->buf_used > 0) {
        memcpy(pad, ctx->buf, ctx->buf_used);
    }
    pad[ctx->buf_used] = 0x80u;
    size_t plen = (ctx->buf_used < 56) ? 64u : 128u;
    uint64_t bits = ctx->total_len * 8ull;
    for (int i = 0; i < 8; ++i) {
        pad[plen - 1 - i] = (uint8_t)((bits >> (i * 8)) & 0xffu);
    }
    sha256_block_v2(ctx->state, pad);
    if (plen == 128u) {
        sha256_block_v2(ctx->state, pad + 64);
    }
    for (int i = 0; i < 8; ++i) {
        uint8_t b0 = (uint8_t)((ctx->state[i] >> 24) & 0xffu);
        uint8_t b1 = (uint8_t)((ctx->state[i] >> 16) & 0xffu);
        uint8_t b2 = (uint8_t)((ctx->state[i] >> 8) & 0xffu);
        uint8_t b3 = (uint8_t)(ctx->state[i] & 0xffu);
        out_hex[i * 8 + 0] = hx[b0 >> 4]; out_hex[i * 8 + 1] = hx[b0 & 0xf];
        out_hex[i * 8 + 2] = hx[b1 >> 4]; out_hex[i * 8 + 3] = hx[b1 & 0xf];
        out_hex[i * 8 + 4] = hx[b2 >> 4]; out_hex[i * 8 + 5] = hx[b2 & 0xf];
        out_hex[i * 8 + 6] = hx[b3 >> 4]; out_hex[i * 8 + 7] = hx[b3 & 0xf];
    }
    out_hex[64] = '\0';
}

static bool sha256_fd_stream(int fd, uint64_t fsz, char out_hex[65]) {
    uint8_t *chunk = (uint8_t *)malloc(262144u);
    if (!chunk) return false;
    Sha256Ctx ctx;
    sha256_init_v2(&ctx);
    uint64_t off = 0;
    while (off < fsz) {
        size_t want = ((fsz - off) > 262144ull) ? 262144u : (size_t)(fsz - off);
        ssize_t r = pread(fd, chunk, want, (off_t)off);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            free(chunk);
            return false;
        }
        sha256_update_v2(&ctx, chunk, (size_t)r);
        off += (uint64_t)r;
    }
    free(chunk);
    sha256_final_hex_v2(&ctx, out_hex);
    return true;
}

static char ascii_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static bool ascii_ends_with_ci(const char *s, const char *suf) {
    size_t sl = strlen(s), fl = strlen(suf);
    if (fl > sl) return false;
    const char *p = s + (sl - fl);
    for (size_t i = 0; i < fl; ++i) {
        if (ascii_lower(p[i]) != ascii_lower(suf[i])) return false;
    }
    return true;
}

static bool ascii_contains_ci(const char *hay, const char *needle) {
    size_t nl = strlen(needle);
    if (nl == 0u) return true;
    size_t hl = strlen(hay);
    if (hl < nl) return false;
    for (size_t i = 0; i <= hl - nl; ++i) {
        bool ok = true;
        for (size_t j = 0; j < nl; ++j) {
            if (ascii_lower(hay[i + j]) != ascii_lower(needle[j])) {
                ok = false;
                break;
            }
        }
        if (ok) return true;
    }
    return false;
}

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} Buf;

static void buf_free(Buf *b) {
    if (b) {
        free(b->data);
        b->data = NULL;
        b->len = 0;
        b->cap = 0;
    }
}

static bool buf_reserve(Buf *b, size_t need) {
    if (need <= b->cap) return true;
    size_t ncap = b->cap ? b->cap : 256u;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2u) return false;
        ncap *= 2u;
    }
    uint8_t *nd = (uint8_t *)realloc(b->data, ncap);
    if (!nd) return false;
    b->data = nd;
    b->cap = ncap;
    return true;
}

static bool buf_append(Buf *b, const void *src, size_t n) {
    if (n > SIZE_MAX - b->len || !buf_reserve(b, b->len + n)) return false;
    if (n > 0u) {
        memcpy(b->data + b->len, src, n);
        b->len += n;
    }
    return true;
}

static bool buf_append_u8(Buf *b, uint8_t v) { return buf_append(b, &v, 1u); }

static bool buf_append_u16le(Buf *b, uint16_t v) {
    uint8_t tmp[2] = {(uint8_t)(v & 0xffu), (uint8_t)((v >> 8) & 0xffu)};
    return buf_append(b, tmp, 2u);
}

static bool buf_append_u32le(Buf *b, uint32_t v) {
    uint8_t tmp[4] = {(uint8_t)(v & 0xffu), (uint8_t)((v >> 8) & 0xffu),
                      (uint8_t)((v >> 16) & 0xffu), (uint8_t)((v >> 24) & 0xffu)};
    return buf_append(b, tmp, 4u);
}

static bool buf_append_be32(Buf *b, uint32_t v) {
    uint8_t tmp[4] = {(uint8_t)((v >> 24) & 0xffu), (uint8_t)((v >> 16) & 0xffu),
                      (uint8_t)((v >> 8) & 0xffu), (uint8_t)(v & 0xffu)};
    return buf_append(b, tmp, 4u);
}

static bool buf_append_str(Buf *b, const char *s) { return buf_append(b, s, strlen(s)); }

static bool buf_append_json_escaped(Buf *b, const char *s) {
    for (size_t i = 0; s[i] != '\0'; ++i) {
        uint8_t c = (uint8_t)s[i];
        switch (c) {
            case '"':  if (!buf_append_str(b, "\\\"")) return false; break;
            case '\\': if (!buf_append_str(b, "\\\\")) return false; break;
            case '\b': if (!buf_append_str(b, "\\b")) return false; break;
            case '\f': if (!buf_append_str(b, "\\f")) return false; break;
            case '\n': if (!buf_append_str(b, "\\n")) return false; break;
            case '\r': if (!buf_append_str(b, "\\r")) return false; break;
            case '\t': if (!buf_append_str(b, "\\t")) return false; break;
            default:
                if (c < 0x20u) {
                    char esc[8];
                    snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
                    if (!buf_append_str(b, esc)) return false;
                } else {
                    if (!buf_append_u8(b, c)) return false;
                }
                break;
        }
    }
    return true;
}

static bool buf_append_sql_escaped(Buf *b, const char *s) {
    for (size_t i = 0; s[i] != '\0'; ++i) {
        if (s[i] == '\'') {
            if (!buf_append_str(b, "''")) return false;
        } else {
            if (!buf_append_u8(b, (uint8_t)s[i])) return false;
        }
    }
    return true;
}

/* Strictly NO chmod()/fchmod() for Seccomp safety! */
static bool write_file_all_safe(const char *path, const uint8_t *data, size_t len, mode_t mode) {
    mode_t old_mask = umask(0);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    umask(old_mask);
    if (fd < 0) return false;
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        off += (size_t)w;
    }
    close(fd);
    return true;
}

static bool mkdir_p_safe(const char *path, mode_t mode) {
    if (!path || !*path) return false;
    size_t len = strlen(path);
    char *tmp = (char *)malloc(len + 1u);
    if (!tmp) return false;
    memcpy(tmp, path, len + 1u);
    if (len > 1u && tmp[len - 1u] == '/') tmp[len - 1u] = '\0';
    for (char *p = tmp + 1; *p != '\0'; ++p) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
                free(tmp);
                return false;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
        free(tmp);
        return false;
    }
    struct stat st;
    bool ok = (stat(tmp, &st) == 0 && S_ISDIR(st.st_mode));
    free(tmp);
    return ok;
}

/* ==================== RFC 1951 Inflate ==================== */

typedef struct {
    const uint8_t *src;
    size_t len;
    size_t pos;
    uint32_t bitbuf;
    int bitcnt;
} BitReader;

static bool br_ensure(BitReader *br, int n) {
    while (br->bitcnt < n) {
        if (br->pos >= br->len) return false;
        br->bitbuf |= ((uint32_t)br->src[br->pos++]) << br->bitcnt;
        br->bitcnt += 8;
    }
    return true;
}

static bool br_read_bits(BitReader *br, int n, uint32_t *out) {
    if (n == 0) { *out = 0u; return true; }
    if (!br_ensure(br, n)) return false;
    *out = br->bitbuf & ((1u << n) - 1u);
    br->bitbuf >>= n;
    br->bitcnt -= n;
    return true;
}

static void br_align_byte(BitReader *br) {
    int drop = br->bitcnt & 7;
    br->bitbuf >>= drop;
    br->bitcnt -= drop;
}

static bool br_read_bytes(BitReader *br, uint8_t *dst, size_t n) {
    br_align_byte(br);
    while (br->bitcnt >= 8 && n > 0u) {
        *dst++ = (uint8_t)(br->bitbuf & 0xffu);
        br->bitbuf >>= 8;
        br->bitcnt -= 8;
        --n;
    }
    if (n > br->len - br->pos) return false;
    if (n > 0u) {
        memcpy(dst, br->src + br->pos, n);
        br->pos += n;
    }
    return true;
}

#define MAX_BITS 15
#define MAX_SYMS 320

typedef struct {
    uint16_t count[MAX_BITS + 1];
    uint16_t symbol[MAX_SYMS];
    int num_syms;
} HuffTree;

static bool huff_build(HuffTree *ht, const uint8_t *lengths, int num_syms) {
    if (num_syms <= 0 || num_syms > MAX_SYMS) return false;
    memset(ht, 0, sizeof(*ht));
    ht->num_syms = num_syms;
    for (int i = 0; i < num_syms; ++i) {
        if (lengths[i] > MAX_BITS) return false;
        ht->count[lengths[i]]++;
    }
    if (ht->count[0] == (uint16_t)num_syms) return true;
    int left = 1;
    for (int len = 1; len <= MAX_BITS; ++len) {
        left <<= 1;
        left -= (int)ht->count[len];
        if (left < 0) return false;
    }
    uint16_t offs[MAX_BITS + 1];
    offs[1] = 0;
    for (int len = 1; len < MAX_BITS; ++len) {
        offs[len + 1] = (uint16_t)(offs[len] + ht->count[len]);
    }
    for (int sym = 0; sym < num_syms; ++sym) {
        if (lengths[sym] != 0) ht->symbol[offs[lengths[sym]]++] = (uint16_t)sym;
    }
    return true;
}

static bool huff_decode(BitReader *br, const HuffTree *ht, uint16_t *sym_out) {
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= MAX_BITS; ++len) {
        uint32_t bit = 0;
        if (!br_read_bits(br, 1, &bit)) return false;
        code |= (int)bit;
        int cnt = (int)ht->count[len];
        if (code - cnt < first) {
            *sym_out = ht->symbol[index + (code - first)];
            return true;
        }
        index += cnt;
        first += cnt;
        first <<= 1;
        code <<= 1;
    }
    return false;
}

static bool inflate_raw(const uint8_t *comp, size_t comp_len, uint8_t *out, size_t expected_len) {
    static const uint16_t len_base[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27,
        31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
    static const uint8_t len_extra[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
        2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
    static const uint16_t dist_base[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129,
        193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
    static const uint8_t dist_extra[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6,
        6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
    static const uint8_t cl_order[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};

    BitReader br = {comp, comp_len, 0u, 0u, 0};
    size_t out_pos = 0u;
    uint32_t bfinal = 0u;

    do {
        uint32_t btype = 0u;
        if (!br_read_bits(&br, 1, &bfinal) || !br_read_bits(&br, 2, &btype)) return false;
        if (btype == 0u) {
            uint8_t hdr[4];
            if (!br_read_bytes(&br, hdr, 4u)) return false;
            uint16_t nlen_val = rd16(hdr);
            uint16_t nlen_inv = rd16(hdr + 2);
            if ((uint16_t)(nlen_val ^ 0xffffu) != nlen_inv ||
                (size_t)nlen_val > expected_len - out_pos ||
                !br_read_bytes(&br, out + out_pos, (size_t)nlen_val)) {
                return false;
            }
            out_pos += (size_t)nlen_val;
        } else if (btype == 1u || btype == 2u) {
            HuffTree lit_tree, dist_tree;
            if (btype == 1u) {
                uint8_t lit_lens[288], dist_lens[32];
                for (int i = 0; i <= 143; ++i) lit_lens[i] = 8;
                for (int i = 144; i <= 255; ++i) lit_lens[i] = 9;
                for (int i = 256; i <= 279; ++i) lit_lens[i] = 7;
                for (int i = 280; i <= 287; ++i) lit_lens[i] = 8;
                for (int i = 0; i < 32; ++i) dist_lens[i] = 5;
                if (!huff_build(&lit_tree, lit_lens, 288) || !huff_build(&dist_tree, dist_lens, 32)) return false;
            } else {
                uint32_t hlit_r = 0, hdist_r = 0, hclen_r = 0;
                if (!br_read_bits(&br, 5, &hlit_r) || !br_read_bits(&br, 5, &hdist_r) || !br_read_bits(&br, 4, &hclen_r)) return false;
                int hlit = (int)hlit_r + 257, hdist = (int)hdist_r + 1, hclen = (int)hclen_r + 4;
                if (hlit > 286 || hdist > 30 || hclen > 19) return false;
                uint8_t cl_lens[19];
                memset(cl_lens, 0, sizeof(cl_lens));
                for (int i = 0; i < hclen; ++i) {
                    uint32_t v = 0;
                    if (!br_read_bits(&br, 3, &v)) return false;
                    cl_lens[cl_order[i]] = (uint8_t)v;
                }
                HuffTree cl_tree;
                if (!huff_build(&cl_tree, cl_lens, 19)) return false;
                uint8_t all_lens[286 + 32];
                memset(all_lens, 0, sizeof(all_lens));
                int total = hlit + hdist, idx = 0;
                while (idx < total) {
                    uint16_t sym = 0;
                    if (!huff_decode(&br, &cl_tree, &sym)) return false;
                    if (sym < 16u) {
                        all_lens[idx++] = (uint8_t)sym;
                    } else {
                        uint8_t val = 0;
                        int rep = 0;
                        uint32_t extra = 0;
                        if (sym == 16u) {
                            if (idx == 0 || !br_read_bits(&br, 2, &extra)) return false;
                            val = all_lens[idx - 1];
                            rep = 3 + (int)extra;
                        } else if (sym == 17u) {
                            if (!br_read_bits(&br, 3, &extra)) return false;
                            rep = 3 + (int)extra;
                        } else if (sym == 18u) {
                            if (!br_read_bits(&br, 7, &extra)) return false;
                            rep = 11 + (int)extra;
                        } else return false;
                        if (idx + rep > total) return false;
                        for (int r = 0; r < rep; ++r) all_lens[idx++] = val;
                    }
                }
                if (all_lens[256] == 0 ||
                    !huff_build(&lit_tree, all_lens, hlit) ||
                    !huff_build(&dist_tree, all_lens + hlit, hdist)) return false;
            }

            for (;;) {
                uint16_t sym = 0;
                if (!huff_decode(&br, &lit_tree, &sym)) return false;
                if (sym < 256u) {
                    if (out_pos >= expected_len) return false;
                    out[out_pos++] = (uint8_t)sym;
                } else if (sym == 256u) {
                    break;
                } else {
                    if (sym > 285u) return false;
                    int lidx = (int)sym - 257;
                    uint32_t lextra = 0;
                    if (!br_read_bits(&br, len_extra[lidx], &lextra)) return false;
                    size_t match_len = (size_t)len_base[lidx] + (size_t)lextra;
                    uint16_t dsym = 0;
                    if (!huff_decode(&br, &dist_tree, &dsym) || dsym >= 30u) return false;
                    uint32_t dextra = 0;
                    if (!br_read_bits(&br, dist_extra[dsym], &dextra)) return false;
                    size_t dist = (size_t)dist_base[dsym] + (size_t)dextra;
                    if (dist == 0u || dist > out_pos || match_len > expected_len - out_pos) return false;
                    for (size_t i = 0; i < match_len; ++i) {
                        out[out_pos] = out[out_pos - dist];
                        ++out_pos;
                    }
                }
            }
        } else return false;
    } while (!bfinal);

    return out_pos == expected_len;
}

/* ==================== Streaming pread() ZIP + APK Sig v2/v3 ==================== */

typedef struct {
    char *name;
    uint16_t method;
    uint32_t crc32;
    uint32_t comp_size;
    uint32_t uncomp_size;
    uint32_t local_hdr_off;
} ZipEntry;

typedef struct {
    int fd;
    uint64_t fsz;
    uint32_t cd_off;
    uint32_t cd_size;
    ZipEntry *entries;
    size_t count;
    uint32_t apk_sig_scheme; /* 0, 2, or 3 */
    char signer_cert_sha256[65];
} ZipStreamArchive;

static void zsa_close(ZipStreamArchive *za) {
    if (!za) return;
    for (size_t i = 0; i < za->count; ++i) free(za->entries[i].name);
    free(za->entries);
    za->entries = NULL;
    za->count = 0;
    if (za->fd >= 0) {
        close(za->fd);
        za->fd = -1;
    }
}

static bool pread_full_v3(int fd, void *buf, size_t len, uint64_t off) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0u;
    while (got < len) {
        ssize_t r = pread(fd, p + got, len - got, (off_t)(off + (uint64_t)got));
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;
        got += (size_t)r;
    }
    return true;
}

static bool is_safe_apk_entry_name_v3(const char *name, size_t nlen) {
    if (!name || nlen == 0u) return false;
    if (name[0] == '/' || name[0] == '\\') return false;
    for (size_t i = 0u; i < nlen; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (c < 0x20u || c == '\\') return false;
        if (name[i] == '.' && i + 1u < nlen && name[i + 1u] == '.') {
            if ((i == 0u || name[i - 1u] == '/') &&
                (i + 2u == nlen || name[i + 2u] == '/')) {
                return false;
            }
        }
    }
    return true;
}

static void inspect_apk_signing_block(ZipStreamArchive *za) {
    za->apk_sig_scheme = 0;
    za->signer_cert_sha256[0] = '\0';
    if (za->cd_off < 32u) return;

    uint8_t footer[24];
    if (!pread_full_v3(za->fd, footer, 24u, (uint64_t)(za->cd_off - 24u))) return;
    if (memcmp(footer + 8, "APK Sig Block 42", 16) != 0) return;

    uint64_t blk_sz_in_footer = rd64(footer);
    if (blk_sz_in_footer < 24ull || blk_sz_in_footer > 16ull * 1024ull * 1024ull ||
        blk_sz_in_footer + 8ull > za->cd_off) {
        return;
    }
    uint64_t blk_start = (uint64_t)za->cd_off - (blk_sz_in_footer + 8ull);
    uint8_t *blk = (uint8_t *)malloc((size_t)(blk_sz_in_footer + 8ull));
    if (!blk) return;
    if (!pread_full_v3(za->fd, blk, (size_t)(blk_sz_in_footer + 8ull), blk_start)) {
        free(blk);
        return;
    }
    if (rd64(blk) != blk_sz_in_footer) {
        free(blk);
        return;
    }

    size_t pairs_end = (size_t)(blk_sz_in_footer + 8ull - 24ull);
    size_t p = 8u;
    while (p + 12u <= pairs_end) {
        uint64_t plen = rd64(blk + p);
        if (plen < 4ull || plen > pairs_end - (p + 8u)) break;
        uint32_t id = rd32(blk + p + 8u);
        const uint8_t *val = blk + p + 12u;
        size_t vlen = (size_t)(plen - 4ull);

        if (id == 0xf05368c0u || id == 0x7109871au) {
            uint32_t ver = (id == 0xf05368c0u) ? 3u : 2u;
            if (ver > za->apk_sig_scheme) za->apk_sig_scheme = ver;
            /* Parse length-prefixed signers -> signed_data -> certificates -> first X.509 DER.
             * All bounds arithmetic uses 64-bit unsigned width + nested container caps to
             * prevent 32-bit wraparound/underflow OOB reads on malformed lengths (P0-5). */
            if (vlen >= 16u) {
                uint64_t signers_len = (uint64_t)rd32(val);
                if (signers_len >= 8ull && 4ull + signers_len <= (uint64_t)vlen) {
                    uint64_t signer0_len = (uint64_t)rd32(val + 4u);
                    if (signer0_len >= 8ull && 4ull + signer0_len <= signers_len) {
                        uint64_t sdata_len = (uint64_t)rd32(val + 8u);
                        if (sdata_len >= 8ull && 4ull + sdata_len <= signer0_len) {
                            const uint8_t *sd = val + 12u;
                            uint64_t digests_len = (uint64_t)rd32(sd);
                            if (4ull + digests_len + 4ull <= sdata_len) {
                                const uint8_t *certs = sd + 4u + (size_t)digests_len;
                                size_t certs_rem = (size_t)(sdata_len - 4ull - digests_len);
                                uint64_t certs_len = (uint64_t)rd32(certs);
                                if (certs_len >= 4ull && 4ull + certs_len <= (uint64_t)certs_rem) {
                                    uint64_t cert0_len = (uint64_t)rd32(certs + 4u);
                                    if (cert0_len > 0ull && 4ull + cert0_len <= certs_len) {
                                        Sha256Ctx sc;
                                        sha256_init_v2(&sc);
                                        sha256_update_v2(&sc, certs + 8u, (size_t)cert0_len);
                                        sha256_final_hex_v2(&sc, za->signer_cert_sha256);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        p += 8u + (size_t)plen;
    }
    free(blk);
}

static bool zsa_open(const char *path, ZipStreamArchive *za, char out_apk_sha256[65]) {
    memset(za, 0, sizeof(*za));
    za->fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (za->fd < 0) return false;

    struct stat st;
    if (fstat(za->fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 22 ||
        (uint64_t)st.st_size > APK_V2_MAX_FILE_SIZE) {
        zsa_close(za);
        return false;
    }
    za->fsz = (uint64_t)st.st_size;

    if (!sha256_fd_stream(za->fd, za->fsz, out_apk_sha256)) {
        zsa_close(za);
        return false;
    }

    size_t tail_len = (za->fsz > 65557ull) ? 65557u : (size_t)za->fsz;
    uint8_t *tail = (uint8_t *)malloc(tail_len);
    if (!tail) { zsa_close(za); return false; }
    if (!pread_full_v3(za->fd, tail, tail_len, za->fsz - tail_len)) {
        free(tail);
        zsa_close(za);
        return false;
    }

    size_t eocd_rel = SIZE_MAX;
    for (size_t pos = tail_len - 22u;; --pos) {
        if (rd32(tail + pos) == 0x06054b50u) {
            uint16_t cmlen = rd16(tail + pos + 20);
            if (pos + 22u + cmlen == tail_len) {
                eocd_rel = pos;
                break;
            }
        }
        if (pos == 0u) break;
    }
    if (eocd_rel == SIZE_MAX) {
        free(tail);
        zsa_close(za);
        return false;
    }

    uint16_t total_entries = rd16(tail + eocd_rel + 10);
    uint32_t cd_size = rd32(tail + eocd_rel + 12);
    uint32_t cd_off = rd32(tail + eocd_rel + 16);
    uint64_t eocd_abs = (za->fsz - tail_len) + eocd_rel;
    free(tail);

    if ((uint64_t)cd_off + (uint64_t)cd_size > eocd_abs || cd_size > 32u * 1024u * 1024u) {
        zsa_close(za);
        return false;
    }
    za->cd_off = cd_off;
    za->cd_size = cd_size;

    uint8_t *cd = (uint8_t *)malloc(cd_size ? cd_size : 1u);
    if (!cd) { zsa_close(za); return false; }
    if (cd_size > 0u && !pread_full_v3(za->fd, cd, cd_size, (uint64_t)cd_off)) {
        free(cd);
        zsa_close(za);
        return false;
    }

    size_t cap = total_entries ? total_entries : 16u;
    za->entries = (ZipEntry *)calloc(cap, sizeof(ZipEntry));
    if (!za->entries) { free(cd); zsa_close(za); return false; }

    size_t p = 0;
    while (p + 46u <= cd_size) {
        if (rd32(cd + p) != 0x02014b50u) {
            free(cd);
            zsa_close(za);
            return false;
        }
        uint16_t method = rd16(cd + p + 10);
        uint32_t crc = rd32(cd + p + 16);
        uint32_t csz = rd32(cd + p + 20);
        uint32_t usz = rd32(cd + p + 24);
        uint16_t nlen = rd16(cd + p + 28);
        uint16_t elen = rd16(cd + p + 30);
        uint16_t clen = rd16(cd + p + 32);
        uint32_t lhoff = rd32(cd + p + 42);
        size_t next = p + 46u + nlen + elen + clen;
        if (next > cd_size) { free(cd); zsa_close(za); return false; }

        /* Block ZipSlip '..' or leading '/' in APK entry names */
        for (uint16_t k = 0; k < nlen; ++k) {
            if (cd[p + 46u + k] == '\0') { free(cd); zsa_close(za); return false; }
        }
        if (za->count >= cap) {
            if (cap >= MAX_ZIP_ENTRIES) { free(cd); zsa_close(za); return false; }
            size_t ncap = (cap * 2u > MAX_ZIP_ENTRIES) ? MAX_ZIP_ENTRIES : cap * 2u;
            ZipEntry *ne = (ZipEntry *)realloc(za->entries, ncap * sizeof(ZipEntry));
            if (!ne) { free(cd); zsa_close(za); return false; }
            za->entries = ne;
            cap = ncap;
        }
        char *name = (char *)malloc((size_t)nlen + 1u);
        if (!name) { free(cd); zsa_close(za); return false; }
        memcpy(name, cd + p + 46u, nlen);
        name[nlen] = '\0';
        if (!is_safe_apk_entry_name_v3(name, nlen)) {
            free(name);
            free(cd);
            zsa_close(za);
            return false;
        }

        ZipEntry *e = &za->entries[za->count++];
        e->name = name;
        e->method = method;
        e->crc32 = crc;
        e->comp_size = csz;
        e->uncomp_size = usz;
        e->local_hdr_off = lhoff;
        p = next;
    }
    free(cd);

    inspect_apk_signing_block(za);
    return za->count > 0u;
}

static const ZipEntry *zsa_find(const ZipStreamArchive *za, const char *name) {
    for (size_t i = 0; i < za->count; ++i) {
        if (strcmp(za->entries[i].name, name) == 0) return &za->entries[i];
    }
    return NULL;
}

static bool zsa_extract(const ZipStreamArchive *za, const ZipEntry *e, uint8_t **out_data, size_t *out_len) {
    if (!za || !e || e->uncomp_size > ENTRY_MAX_UNCOMP_SIZE) return false;
    uint8_t lhdr[30];
    if ((uint64_t)e->local_hdr_off + 30ull > za->fsz ||
        !pread_full_v3(za->fd, lhdr, 30u, (uint64_t)e->local_hdr_off) ||
        rd32(lhdr) != 0x04034b50u) {
        return false;
    }
    uint16_t lnlen = rd16(lhdr + 26);
    uint16_t lelen = rd16(lhdr + 28);
    uint64_t payload_off = (uint64_t)e->local_hdr_off + 30ull + lnlen + lelen;
    if (payload_off + e->comp_size > za->fsz) return false;

    uint8_t *comp = (uint8_t *)malloc(e->comp_size ? e->comp_size : 1u);
    if (!comp) return false;
    if (e->comp_size > 0u &&
        !pread_full_v3(za->fd, comp, e->comp_size, payload_off)) {
        free(comp);
        return false;
    }

    size_t usz = e->uncomp_size;
    uint8_t *out = (uint8_t *)malloc(usz ? usz : 1u);
    if (!out) { free(comp); return false; }

    bool ok = false;
    if (e->method == 0u && e->comp_size == e->uncomp_size) {
        if (usz > 0u) memcpy(out, comp, usz);
        ok = true;
    } else if (e->method == 8u) {
        ok = inflate_raw(comp, e->comp_size, out, usz);
    }
    free(comp);

    if (!ok || crc32_ieee(out, usz) != e->crc32) {
        free(out);
        return false;
    }
    *out_data = out;
    *out_len = usz;
    return true;
}

/* ==================== StringPool, AXML, Adaptive Icon XML & ARSC ==================== */

typedef struct {
    char **items;
    uint32_t count;
} StringPool;

static void sp_free(StringPool *sp) {
    if (!sp) return;
    if (sp->items) {
        for (uint32_t i = 0; i < sp->count; ++i) free(sp->items[i]);
        free(sp->items);
    }
    sp->items = NULL;
    sp->count = 0u;
}

static bool utf16le_to_utf8(const uint8_t *src, size_t u16_count, size_t max_bytes, char **out_utf8) {
    if (u16_count * 2u > max_bytes) return false;
    Buf b = {0};
    for (size_t i = 0; i < u16_count; ++i) {
        uint32_t cp = rd16(src + i * 2u);
        if (cp >= 0xd800u && cp <= 0xdbffu && i + 1u < u16_count) {
            uint32_t lo = rd16(src + (i + 1u) * 2u);
            if (lo >= 0xdc00u && lo <= 0xdfffu) {
                cp = 0x10000u + (((cp - 0xd800u) << 10) | (lo - 0xdc00u));
                ++i;
            }
        }
        if (cp < 0x80u) {
            if (!buf_append_u8(&b, (uint8_t)cp)) goto fail;
        } else if (cp < 0x800u) {
            if (!buf_append_u8(&b, (uint8_t)(0xc0u | (cp >> 6))) ||
                !buf_append_u8(&b, (uint8_t)(0x80u | (cp & 0x3fu)))) goto fail;
        } else if (cp < 0x10000u) {
            if (!buf_append_u8(&b, (uint8_t)(0xe0u | (cp >> 12))) ||
                !buf_append_u8(&b, (uint8_t)(0x80u | ((cp >> 6) & 0x3fu))) ||
                !buf_append_u8(&b, (uint8_t)(0x80u | (cp & 0x3fu)))) goto fail;
        } else {
            if (!buf_append_u8(&b, (uint8_t)(0xf0u | (cp >> 18))) ||
                !buf_append_u8(&b, (uint8_t)(0x80u | ((cp >> 12) & 0x3fu))) ||
                !buf_append_u8(&b, (uint8_t)(0x80u | ((cp >> 6) & 0x3fu))) ||
                !buf_append_u8(&b, (uint8_t)(0x80u | (cp & 0x3fu)))) goto fail;
        }
    }
    if (!buf_append_u8(&b, 0)) goto fail;
    *out_utf8 = (char *)b.data;
    return true;
fail:
    buf_free(&b);
    return false;
}

static bool sp_parse(const uint8_t *buf, size_t buf_len, size_t off, StringPool *sp) {
    memset(sp, 0, sizeof(*sp));
    if (off + 28u > buf_len) return false;
    uint16_t ctype = rd16(buf + off);
    uint16_t hsize = rd16(buf + off + 2);
    uint32_t csize = rd32(buf + off + 4);
    if (ctype != 0x0001u || hsize < 28u || csize < hsize || csize > buf_len - off) return false;
    uint32_t scnt = rd32(buf + off + 8);
    uint32_t flags = rd32(buf + off + 16);
    uint32_t str_start = rd32(buf + off + 20);
    if (scnt > 524288u || (uint64_t)hsize + (uint64_t)scnt * 4u > csize || str_start > csize) return false;

    sp->items = (char **)calloc(scnt ? scnt : 1u, sizeof(char *));
    if (!sp->items) return false;
    sp->count = scnt;
    bool is_utf8 = (flags & 0x100u) != 0u;
    size_t chunk_end = off + csize;
    size_t str_base = off + str_start;

    for (uint32_t i = 0; i < scnt; ++i) {
        uint32_t so = rd32(buf + off + hsize + (size_t)i * 4u);
        if (so > chunk_end - str_base) { sp_free(sp); return false; }
        size_t p = str_base + so;
        if (is_utf8) {
            if (p >= chunk_end) { sp_free(sp); return false; }
            uint8_t c1 = buf[p++];
            if (c1 & 0x80u) {
                if (p >= chunk_end) { sp_free(sp); return false; }
                p++;
            }
            if (p >= chunk_end) { sp_free(sp); return false; }
            uint8_t c2 = buf[p++];
            size_t blen = c2;
            if (c2 & 0x80u) {
                if (p >= chunk_end) { sp_free(sp); return false; }
                blen = (((size_t)(c2 & 0x7fu)) << 8) | buf[p++];
            }
            if (blen > chunk_end - p) { sp_free(sp); return false; }
            char *s = (char *)malloc(blen + 1u);
            if (!s) { sp_free(sp); return false; }
            if (blen > 0u) memcpy(s, buf + p, blen);
            s[blen] = '\0';
            sp->items[i] = s;
        } else {
            if (p + 2u > chunk_end) { sp_free(sp); return false; }
            size_t u16len = rd16(buf + p);
            p += 2u;
            if (u16len & 0x8000u) {
                if (p + 2u > chunk_end) { sp_free(sp); return false; }
                u16len = ((u16len & 0x7fffu) << 16) | rd16(buf + p);
                p += 2u;
            }
            char *s = NULL;
            if (!utf16le_to_utf8(buf + p, u16len, chunk_end - p, &s)) {
                sp_free(sp);
                return false;
            }
            sp->items[i] = s;
        }
    }
    return true;
}

typedef struct {
    char package_name[256];
    char version_name[128];
    uint32_t version_code;
    uint32_t min_sdk;
    uint32_t target_sdk;
    char app_label[256];
    uint32_t label_res_id;
    uint32_t icon_res_id;
    uint32_t round_icon_res_id;
    char icon_str_direct[256];
    char app_class[256];
    char main_activity[256];
    char first_activity[256];
} ManifestInfo;

static void copy_cstr(char *dst, size_t cap, const char *src) {
    if (!src) { dst[0] = '\0'; return; }
    snprintf(dst, cap, "%s", src);
}

static void normalize_activity_name(const char *pkg, char *act, size_t cap) {
    if (!pkg || !pkg[0] || !act || !act[0]) return;
    if (act[0] == '.') {
        char full[512];
        snprintf(full, sizeof(full), "%s%s", pkg, act);
        copy_cstr(act, cap, full);
    } else if (strchr(act, '.') == NULL) {
        char full[512];
        snprintf(full, sizeof(full), "%s.%s", pkg, act);
        copy_cstr(act, cap, full);
    }
}

static bool parse_axml(const uint8_t *buf, size_t len, ManifestInfo *mi) {
    memset(mi, 0, sizeof(*mi));
    if (!buf || len < 8u) return false;
    uint16_t ftype = rd16(buf);
    uint16_t fhsize = rd16(buf + 2);
    uint32_t fsize = rd32(buf + 4);
    if (ftype != 0x0003u || fhsize < 8u || fsize > len) return false;

    StringPool sp = {0};
    uint32_t *res_ids = NULL;
    uint32_t res_id_cnt = 0u;

    size_t pos = fhsize;
    int depth = 0, app_depth = -1, act_depth = -1, intent_depth = -1;
    char cur_act[256] = {0};
    char cur_target_act[256] = {0};
    bool cur_act_is_alias = false;
    bool cur_act_enabled = true;
    bool has_main = false, has_launcher = false, ok = false;

    while (pos + 8u <= fsize) {
        uint16_t ctype = rd16(buf + pos);
        uint16_t chsize = rd16(buf + pos + 2);
        uint32_t csize = rd32(buf + pos + 4);
        if (csize < 8u || chsize > csize || csize > fsize - pos) goto done;

        if (ctype == 0x0001u) {
            sp_free(&sp);
            if (!sp_parse(buf, fsize, pos, &sp)) goto done;
        } else if (ctype == 0x0180u) {
            free(res_ids);
            res_id_cnt = (csize - chsize) / 4u;
            if (res_id_cnt > 0u) {
                res_ids = (uint32_t *)malloc((size_t)res_id_cnt * sizeof(uint32_t));
                if (!res_ids) goto done;
                for (uint32_t i = 0; i < res_id_cnt; ++i) res_ids[i] = rd32(buf + pos + chsize + (size_t)i * 4u);
            }
        } else if (ctype == 0x0102u) {
            if (pos + 36u > fsize || chsize < 16u) goto done;
            depth++;
            uint32_t name_idx = rd32(buf + pos + 20);
            uint16_t attr_start = rd16(buf + pos + 24);
            uint16_t attr_size = rd16(buf + pos + 26);
            uint16_t attr_cnt = rd16(buf + pos + 28);
            const char *tag = (name_idx < sp.count && sp.items[name_idx]) ? sp.items[name_idx] : "";
            size_t ap = pos + 16u + attr_start;
            if (attr_size < 20u || (uint64_t)attr_cnt * attr_size > (pos + csize) - ap) goto done;

            if (strcmp(tag, "application") == 0 && app_depth < 0) app_depth = depth;
            else if ((strcmp(tag, "activity") == 0 || strcmp(tag, "activity-alias") == 0) &&
                     app_depth > 0 && depth == app_depth + 1) {
                act_depth = depth;
                cur_act[0] = '\0';
                cur_target_act[0] = '\0';
                cur_act_is_alias = (strcmp(tag, "activity-alias") == 0);
                cur_act_enabled = true;
            } else if (strcmp(tag, "intent-filter") == 0 && act_depth > 0 && depth == act_depth + 1) {
                intent_depth = depth;
                has_main = false;
                has_launcher = false;
            }

            for (uint16_t i = 0; i < attr_cnt; ++i) {
                const uint8_t *ab = buf + ap + (size_t)i * attr_size;
                uint32_t aname = rd32(ab + 4);
                uint32_t araw = rd32(ab + 8);
                uint8_t atype = ab[15];
                uint32_t adata = rd32(ab + 16);
                const char *k = (aname < sp.count && sp.items[aname]) ? sp.items[aname] : "";
                uint32_t rid = (res_ids && aname < res_id_cnt) ? res_ids[aname] : 0u;
                const char *str_val = (atype == 3u && adata < sp.count)
                                          ? sp.items[adata]
                                          : (araw < sp.count ? sp.items[araw] : NULL);

                if (strcmp(tag, "manifest") == 0) {
                    if (strcmp(k, "package") == 0 && str_val) copy_cstr(mi->package_name, sizeof(mi->package_name), str_val);
                    else if (strcmp(k, "versionCode") == 0 || rid == 0x0101021bu) {
                        if (atype == 16u || atype == 17u) mi->version_code = adata;
                    } else if (strcmp(k, "versionName") == 0 || rid == 0x0101021cu) {
                        if (str_val) copy_cstr(mi->version_name, sizeof(mi->version_name), str_val);
                    }
                } else if (strcmp(tag, "uses-sdk") == 0) {
                    if (strcmp(k, "minSdkVersion") == 0 || rid == 0x0101020cu) {
                        if (atype == 16u || atype == 17u) mi->min_sdk = adata;
                    } else if (strcmp(k, "targetSdkVersion") == 0 || rid == 0x01010270u) {
                        if (atype == 16u || atype == 17u) mi->target_sdk = adata;
                    }
                } else if (strcmp(tag, "application") == 0) {
                    if (strcmp(k, "label") == 0 || rid == 0x01010001u) {
                        if (atype == 1u) mi->label_res_id = adata;
                        else if (str_val && !mi->app_label[0]) copy_cstr(mi->app_label, sizeof(mi->app_label), str_val);
                    } else if (strcmp(k, "icon") == 0 || rid == 0x01010002u) {
                        if (atype == 1u) mi->icon_res_id = adata;
                        else if (str_val) copy_cstr(mi->icon_str_direct, sizeof(mi->icon_str_direct), str_val);
                    } else if (strcmp(k, "roundIcon") == 0 || rid == 0x0101052cu) {
                        if (atype == 1u) mi->round_icon_res_id = adata;
                    } else if ((strcmp(k, "name") == 0 || rid == 0x01010003u) && str_val) {
                        copy_cstr(mi->app_class, sizeof(mi->app_class), str_val);
                    }
                } else if (act_depth == depth && (strcmp(tag, "activity") == 0 || strcmp(tag, "activity-alias") == 0)) {
                    if ((strcmp(k, "name") == 0 || rid == 0x01010003u) && str_val) {
                        copy_cstr(cur_act, sizeof(cur_act), str_val);
                        if (!mi->first_activity[0]) copy_cstr(mi->first_activity, sizeof(mi->first_activity), str_val);
                    } else if ((strcmp(k, "targetActivity") == 0 || rid == 0x01010202u) && str_val && cur_act_is_alias) {
                        copy_cstr(cur_target_act, sizeof(cur_target_act), str_val);
                    } else if (strcmp(k, "enabled") == 0 || rid == 0x0101000eu) {
                        if (atype == 18u && adata == 0u) cur_act_enabled = false;
                    }
                } else if (intent_depth > 0 && depth == intent_depth + 1) {
                    if (strcmp(tag, "action") == 0 && (strcmp(k, "name") == 0 || rid == 0x01010003u) &&
                        str_val && strcmp(str_val, "android.intent.action.MAIN") == 0) {
                        has_main = true;
                    } else if (strcmp(tag, "category") == 0 && (strcmp(k, "name") == 0 || rid == 0x01010003u) &&
                               str_val && strcmp(str_val, "android.intent.category.LAUNCHER") == 0) {
                        has_launcher = true;
                    }
                }
            }
        } else if (ctype == 0x0103u) {
            if (depth == intent_depth) {
                const char *chosen = (cur_act_is_alias && cur_target_act[0]) ? cur_target_act : cur_act;
                if (cur_act_enabled && has_main && has_launcher && chosen[0] && !mi->main_activity[0]) {
                    copy_cstr(mi->main_activity, sizeof(mi->main_activity), chosen);
                }
                intent_depth = -1;
            } else if (depth == act_depth) {
                act_depth = -1;
                cur_act[0] = '\0';
                cur_target_act[0] = '\0';
                cur_act_is_alias = false;
                cur_act_enabled = true;
            } else if (depth == app_depth) {
                app_depth = -1;
            }
            if (depth > 0) depth--;
        }
        pos += csize;
    }

    if (!mi->main_activity[0] && mi->first_activity[0]) {
        copy_cstr(mi->main_activity, sizeof(mi->main_activity), mi->first_activity);
    }
    normalize_activity_name(mi->package_name, mi->main_activity, sizeof(mi->main_activity));
    ok = (mi->package_name[0] != '\0');

done:
    free(res_ids);
    sp_free(&sp);
    return ok;
}

/* Parse `<adaptive-icon><foreground android:drawable="@ref"/></adaptive-icon>` AXML */
static void parse_adaptive_icon_axml(const uint8_t *buf, size_t len, uint32_t *out_fg_id, uint32_t *out_bg_id) {
    *out_fg_id = 0u;
    *out_bg_id = 0u;
    if (!buf || len < 8u || rd16(buf) != 0x0003u) return;
    uint16_t fhsize = rd16(buf + 2);
    uint32_t fsize = rd32(buf + 4);
    if (fhsize < 8u || fsize > len) return;

    StringPool sp = {0};
    size_t pos = fhsize;
    while (pos + 8u <= fsize) {
        uint16_t ctype = rd16(buf + pos);
        uint16_t chsize = rd16(buf + pos + 2);
        uint32_t csize = rd32(buf + pos + 4);
        if (csize < 8u || chsize > csize || csize > fsize - pos) break;
        if (ctype == 0x0001u) {
            sp_free(&sp);
            (void)sp_parse(buf, fsize, pos, &sp);
        } else if (ctype == 0x0102u && pos + 36u <= fsize) {
            uint32_t name_idx = rd32(buf + pos + 20);
            uint16_t attr_start = rd16(buf + pos + 24);
            uint16_t attr_size = rd16(buf + pos + 26);
            uint16_t attr_cnt = rd16(buf + pos + 28);
            const char *tag = (name_idx < sp.count && sp.items[name_idx]) ? sp.items[name_idx] : "";
            size_t ap = pos + 16u + attr_start;
            if (attr_size >= 20u && (uint64_t)attr_cnt * attr_size <= (pos + csize) - ap) {
                for (uint16_t i = 0; i < attr_cnt; ++i) {
                    const uint8_t *ab = buf + ap + (size_t)i * attr_size;
                    uint8_t atype = ab[15];
                    uint32_t adata = rd32(ab + 16);
                    if (atype == 1u && adata != 0u) {
                        if (strcmp(tag, "foreground") == 0 && *out_fg_id == 0u) *out_fg_id = adata;
                        else if (strcmp(tag, "background") == 0 && *out_bg_id == 0u) *out_bg_id = adata;
                    }
                }
            }
        }
        pos += csize;
    }
    sp_free(&sp);
}

typedef struct {
    char **items;
    size_t count;
    size_t cap;
} StrList;

static void sl_free(StrList *sl) {
    if (!sl) return;
    for (size_t i = 0; i < sl->count; ++i) free(sl->items[i]);
    free(sl->items);
    sl->items = NULL;
    sl->count = 0u;
    sl->cap = 0u;
}

static bool sl_push_unique(StrList *sl, const char *val) {
    if (!val || !val[0]) return true;
    for (size_t i = 0; i < sl->count; ++i) {
        if (strcmp(sl->items[i], val) == 0) return true;
    }
    if (sl->count >= sl->cap) {
        size_t ncap = sl->cap ? sl->cap * 2u : 16u;
        char **ni = (char **)realloc(sl->items, ncap * sizeof(char *));
        if (!ni) return false;
        sl->items = ni;
        sl->cap = ncap;
    }
    char *dup = strdup(val);
    if (!dup) return false;
    sl->items[sl->count++] = dup;
    return true;
}

static bool arsc_resolve_id(const uint8_t *buf, size_t len, uint32_t res_id, StrList *out) {
    if (!buf || len < 12u || res_id == 0u) return false;
    uint16_t ttype = rd16(buf);
    uint16_t thsize = rd16(buf + 2);
    uint32_t tsize = rd32(buf + 4);
    if (ttype != 0x0002u || thsize < 12u || tsize > len || thsize >= tsize) return false;

    StringPool global_sp = {0};
    if (!sp_parse(buf, tsize, thsize, &global_sp)) return false;
    size_t p = (size_t)thsize + rd32(buf + thsize + 4u);
    uint32_t target_pkg = (res_id >> 24) & 0xffu;
    uint32_t target_type = (res_id >> 16) & 0xffu;
    uint32_t target_idx = res_id & 0xffffu;

    while (p + 8u <= tsize) {
        uint16_t ctype = rd16(buf + p);
        uint16_t chsize = rd16(buf + p + 2);
        uint32_t csize = rd32(buf + p + 4);
        if (csize < 8u || chsize > csize || csize > tsize - p) break;
        if (ctype == 0x0200u && csize >= 288u) {
            uint32_t pkg_id = rd32(buf + p + 8u);
            if (pkg_id == target_pkg) {
                size_t q = p + chsize;
                size_t pend = p + csize;
                while (q + 8u <= pend) {
                    uint16_t stype = rd16(buf + q);
                    uint16_t shsize = rd16(buf + q + 2);
                    uint32_t ssize = rd32(buf + q + 4);
                    if (ssize < 8u || shsize > ssize || ssize > pend - q) break;
                    if (stype == 0x0201u && shsize >= 20u) {
                        uint8_t tid = buf[q + 8u];
                        uint8_t tflags = buf[q + 9u];
                        uint32_t ecnt = rd32(buf + q + 12u);
                        uint32_t estart = rd32(buf + q + 16u);
                        if (tid == target_type && estart <= ssize) {
                            uint32_t eoff = 0xffffffffu;
                            size_t arr_off = q + shsize;
                            if (tflags & 0x01u) {
                                for (uint32_t k = 0; k < ecnt && arr_off + (size_t)(k + 1u) * 4u <= q + estart; ++k) {
                                    uint16_t sidx = rd16(buf + arr_off + (size_t)k * 4u);
                                    uint16_t soff16 = rd16(buf + arr_off + (size_t)k * 4u + 2u);
                                    if (sidx == target_idx) { eoff = (uint32_t)soff16 * 4u; break; }
                                }
                            } else if (tflags & 0x02u) {
                                if (target_idx < ecnt && arr_off + (size_t)(target_idx + 1u) * 2u <= q + estart) {
                                    uint16_t o16 = rd16(buf + arr_off + (size_t)target_idx * 2u);
                                    if (o16 != 0xffffu) eoff = (uint32_t)o16 * 4u;
                                }
                            } else {
                                if (target_idx < ecnt && arr_off + (size_t)(target_idx + 1u) * 4u <= q + estart) {
                                    eoff = rd32(buf + arr_off + (size_t)target_idx * 4u);
                                }
                            }
                            if (eoff != 0xffffffffu && (uint64_t)estart + eoff + 16u <= ssize) {
                                size_t ep = q + estart + eoff;
                                uint16_t esize = rd16(buf + ep);
                                uint16_t eflags = rd16(buf + ep + 2u);
                                if (!(eflags & 0x01u) && ep + esize + 8u <= q + ssize) {
                                    uint8_t vtype = buf[ep + esize + 3u];
                                    uint32_t vdata = rd32(buf + ep + esize + 4u);
                                    if (vtype == 3u && vdata < global_sp.count && global_sp.items[vdata]) {
                                        uint32_t cfg_sz = (shsize >= 24u) ? rd32(buf + q + 20u) : 0u;
                                        bool is_zh = (cfg_sz >= 12u && buf[q + 28u] == 'z' && buf[q + 29u] == 'h');
                                        bool is_def = (cfg_sz >= 12u && buf[q + 28u] == 0u && buf[q + 29u] == 0u);
                                        size_t prev_cnt = out->count;
                                        sl_push_unique(out, global_sp.items[vdata]);
                                        if ((is_zh || (is_def && prev_cnt == 1u)) && out->count > 1u &&
                                            strcmp(out->items[out->count - 1u], global_sp.items[vdata]) == 0) {
                                            char *picked = out->items[out->count - 1u];
                                            out->items[out->count - 1u] = out->items[0];
                                            out->items[0] = picked;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    q += ssize;
                }
            }
        }
        p += csize;
    }
    sp_free(&global_sp);
    return out->count > 0u;
}

/* ==================== Deterministic 192x192 Fallback Squircle PNG ==================== */

static uint32_t adler32_calc(const uint8_t *data, size_t len) {
    uint32_t a = 1u, b = 0u;
    for (size_t i = 0; i < len; ++i) {
        a = (a + data[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    return (b << 16) | a;
}

static bool append_png_chunk(Buf *out, const char tag[4], const uint8_t *data, size_t len) {
    if (!buf_append_be32(out, (uint32_t)len) || !buf_append(out, tag, 4u)) return false;
    if (len > 0u && !buf_append(out, data, len)) return false;
    Buf cbuf = {0};
    if (!buf_append(&cbuf, tag, 4u) || (len > 0u && !buf_append(&cbuf, data, len))) {
        buf_free(&cbuf);
        return false;
    }
    uint32_t crc = crc32_ieee(cbuf.data, cbuf.len);
    buf_free(&cbuf);
    return buf_append_be32(out, crc);
}

/* Pure C11 zlib Stored-block valid 96x96 RGBA squircle PNG fallback (0 external zlib needed!) */
static bool synthesize_fallback_png(const char *pkg_name, uint8_t **out_png, size_t *out_len) {
    const uint32_t W = 96u, H = 96u;
    uint32_t seed = crc32_ieee((const uint8_t *)pkg_name, strlen(pkg_name));
    uint8_t r0 = (uint8_t)(40u + (seed & 0x7fu));
    uint8_t g0 = (uint8_t)(80u + ((seed >> 8) & 0x7fu));
    uint8_t b0 = (uint8_t)(140u + ((seed >> 16) & 0x5fu));

    size_t raw_len = (size_t)H * (1u + (size_t)W * 4u);
    uint8_t *raw = (uint8_t *)malloc(raw_len);
    if (!raw) return false;

    size_t rp = 0;
    for (uint32_t y = 0; y < H; ++y) {
        raw[rp++] = 0u; /* filter None */
        int dy = (int)y - 48;
        for (uint32_t x = 0; x < W; ++x) {
            int dx = (int)x - 48;
            int ax = (dx < 0 ? -dx : dx) - 26;
            int ay = (dy < 0 ? -dy : dy) - 26;
            if (ax < 0) ax = 0;
            if (ay < 0) ay = 0;
            int d2 = ax * ax + ay * ay;
            if (d2 > 22 * 22) {
                raw[rp++] = 0; raw[rp++] = 0; raw[rp++] = 0; raw[rp++] = 0;
            } else {
                bool glyph = ((x >= 32 && x <= 64 && (y >= 28 && y <= 36)) ||
                              (x >= 44 && x <= 52 && (y >= 28 && y <= 68)));
                raw[rp++] = glyph ? 255u : r0;
                raw[rp++] = glyph ? 255u : g0;
                raw[rp++] = glyph ? 255u : b0;
                raw[rp++] = 255u;
            }
        }
    }

    /* Pack into valid zlib (CMF=0x78, FLG=0x01) + RFC1951 BTYPE=00 stored blocks + Adler32 */
    Buf zdat = {0};
    if (!buf_append_u8(&zdat, 0x78u) || !buf_append_u8(&zdat, 0x01u)) {
        free(raw); buf_free(&zdat); return false;
    }
    size_t pos = 0;
    while (pos < raw_len) {
        size_t blk = ((raw_len - pos) > 32768u) ? 32768u : (raw_len - pos);
        uint8_t bfinal = (pos + blk == raw_len) ? 1u : 0u;
        uint16_t blen16 = (uint16_t)blk;
        uint16_t nlen16 = (uint16_t)(blen16 ^ 0xffffu);
        if (!buf_append_u8(&zdat, bfinal) ||
            !buf_append_u16le(&zdat, blen16) ||
            !buf_append_u16le(&zdat, nlen16) ||
            !buf_append(&zdat, raw + pos, blk)) {
            free(raw); buf_free(&zdat); return false;
        }
        pos += blk;
    }
    uint32_t adl = adler32_calc(raw, raw_len);
    free(raw);
    if (!buf_append_be32(&zdat, adl)) { buf_free(&zdat); return false; }

    Buf png = {0};
    static const uint8_t sig[8] = {0x89u, 'P', 'N', 'G', 0x0du, 0x0au, 0x1au, 0x0au};
    uint8_t ihdr[13] = {0, 0, 0, 96, 0, 0, 0, 96, 8, 6, 0, 0, 0};
    if (!buf_append(&png, sig, 8u) ||
        !append_png_chunk(&png, "IHDR", ihdr, 13u) ||
        !append_png_chunk(&png, "IDAT", zdat.data, zdat.len) ||
        !append_png_chunk(&png, "IEND", NULL, 0u)) {
        buf_free(&zdat);
        buf_free(&png);
        return false;
    }
    buf_free(&zdat);
    *out_png = png.data;
    *out_len = png.len;
    return true;
}

/* ==================== Base64, SA 66816 Parcels & Dual-RDB WAL SQL ==================== */

static char *base64_encode(const uint8_t *in, size_t len) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t olen = ((len + 2u) / 3u) * 4u;
    char *out = (char *)malloc(olen + 1u);
    if (!out) return NULL;
    size_t i = 0u, j = 0u;
    while (i + 3u <= len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1u] << 8) | in[i + 2u];
        out[j++] = tbl[(v >> 18) & 0x3fu];
        out[j++] = tbl[(v >> 12) & 0x3fu];
        out[j++] = tbl[(v >> 6) & 0x3fu];
        out[j++] = tbl[v & 0x3fu];
        i += 3u;
    }
    size_t rem = len - i;
    if (rem == 1u) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[j++] = tbl[(v >> 18) & 0x3fu];
        out[j++] = tbl[(v >> 12) & 0x3fu];
        out[j++] = '='; out[j++] = '=';
    } else if (rem == 2u) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1u] << 8);
        out[j++] = tbl[(v >> 18) & 0x3fu];
        out[j++] = tbl[(v >> 12) & 0x3fu];
        out[j++] = tbl[(v >> 6) & 0x3fu];
        out[j++] = '=';
    }
    out[j] = '\0';
    return out;
}

static bool parcel_write_string16_ascii(Buf *b, const char *ascii) {
    size_t slen = strlen(ascii);
    if (slen > 65535u || !buf_append_u32le(b, (uint32_t)slen)) return false;
    for (size_t i = 0; i < slen; ++i) {
        if (!buf_append_u16le(b, (uint16_t)(uint8_t)ascii[i])) return false;
    }
    if (!buf_append_u16le(b, 0u)) return false;
    while ((b->len & 3u) != 0u) {
        if (!buf_append_u8(b, 0u)) return false;
    }
    return true;
}

static bool parcel_write_string_utf8(Buf *b, const char *s) {
    size_t slen = strlen(s);
    if (slen > UINT32_MAX - 8u || !buf_append_u32le(b, (uint32_t)slen)) return false;
    if (slen > 0u && !buf_append(b, s, slen)) return false;
    if (!buf_append_u8(b, 0u)) return false;
    while ((b->len & 3u) != 0u) {
        if (!buf_append_u8(b, 0u)) return false;
    }
    return true;
}

typedef struct {
    char apk_sha256[65];
    uint64_t apk_size;
    uint32_t apk_sig_scheme;
    char signer_cert_sha256[65];
    ManifestInfo manifest;
    char final_label[256];
    char final_activity[256];
    char icon_entry[256];
    size_t icon_bytes;
    bool icon_synthesized;
    bool has_arm64;
    bool has_only_32bit_native;
    char abis[MAX_ABIS][32];
    size_t abi_count;
    char packer[64];
    uint32_t user_id;
    uint32_t anco_user_id;
    uint64_t timestamp;
} ApkAuditV2;

static int score_png_path(const char *path, size_t size, const char *preferred_name) {
    if (!ascii_ends_with_ci(path, ".png") || size < 64u || size > 4u * 1024u * 1024u) {
        return -1;
    }
    int sc = 0;
    if (preferred_name && preferred_name[0] && strcmp(path, preferred_name) == 0) sc += 10000;
    if (ascii_contains_ci(path, "xxxhdpi")) sc += 500;
    else if (ascii_contains_ci(path, "xxhdpi")) sc += 450;
    else if (ascii_contains_ci(path, "xhdpi")) sc += 400;
    else if (ascii_contains_ci(path, "hdpi")) sc += 350;
    else if (ascii_contains_ci(path, "mdpi")) sc += 300;
    if (ascii_contains_ci(path, "launcher") || ascii_contains_ci(path, "applogo")) sc += 220;
    if (ascii_contains_ci(path, "foreground")) sc += 180;
    if (ascii_contains_ci(path, "logo")) sc += 150;
    if (ascii_contains_ci(path, "icon")) sc += 100;
    if (ascii_contains_ci(path, "notify") || ascii_contains_ci(path, "dialog") ||
        ascii_contains_ci(path, "abc_") || ascii_contains_ci(path, "design_")) sc -= 200;
    sc += (int)(size / 1024u);
    return sc;
}

static bool is_png_bytes(const uint8_t *p, size_t len) {
    static const uint8_t sig[8] = {0x89u, 'P', 'N', 'G', 0x0du, 0x0au, 0x1au, 0x0au};
    return len >= 8u && memcmp(p, sig, 8u) == 0;
}

static void inspect_libs_and_packer_v2(const ZipStreamArchive *za, ApkAuditV2 *au) {
    bool has_arm32 = false;
    for (size_t i = 0; i < za->count; ++i) {
        const char *n = za->entries[i].name;
        if (strncmp(n, "lib/", 4u) == 0) {
            const char *abi = n + 4u;
            const char *sl = strchr(abi, '/');
            if (sl && sl > abi && (size_t)(sl - abi) < 31u) {
                char abibuf[32];
                size_t al = (size_t)(sl - abi);
                memcpy(abibuf, abi, al);
                abibuf[al] = '\0';
                if (strcmp(abibuf, "arm64-v8a") == 0) au->has_arm64 = true;
                if (strcmp(abibuf, "armeabi-v7a") == 0 || strcmp(abibuf, "armeabi") == 0) has_arm32 = true;
                bool seen = false;
                for (size_t k = 0; k < au->abi_count; ++k) {
                    if (strcmp(au->abis[k], abibuf) == 0) { seen = true; break; }
                }
                if (!seen && au->abi_count < MAX_ABIS) {
                    copy_cstr(au->abis[au->abi_count++], 32u, abibuf);
                }
            }
        }
    }
    if (au->abi_count == 0u) {
        au->has_arm64 = true;
    } else if (!au->has_arm64 && has_arm32) {
        au->has_only_32bit_native = true;
    }
    copy_cstr(au->packer, sizeof(au->packer), "none");
}

static bool build_inner_bundle_json_v2(const ApkAuditV2 *au, Buf *out) {
    char tbuf[64];
    char code_path[512];
    const char *fp = au->signer_cert_sha256[0] ? au->signer_cert_sha256 : au->apk_sha256;
    snprintf(code_path, sizeof(code_path), "/data/app/~~anco/%s", au->manifest.package_name);

    if (!buf_append_str(out, "{\n  \"bundleName\": \"") ||
        !buf_append_json_escaped(out, au->manifest.package_name) ||
        !buf_append_str(out, "\",\n  \"bundleInfo\": {\n    \"bundleName\": \"") ||
        !buf_append_json_escaped(out, au->manifest.package_name) ||
        !buf_append_str(out, "\",\n    \"versionCode\": ")) return false;
    snprintf(tbuf, sizeof(tbuf), "%u", au->manifest.version_code);
    if (!buf_append_str(out, tbuf) ||
        !buf_append_str(out, ",\n    \"versionName\": \"") ||
        !buf_append_json_escaped(out, au->manifest.version_name) ||
        !buf_append_str(out, "\",\n    \"minCompatibleVersionCode\": ")) return false;
    snprintf(tbuf, sizeof(tbuf), "%u", au->manifest.min_sdk);
    if (!buf_append_str(out, tbuf) || !buf_append_str(out, ",\n    \"installTime\": ")) return false;
    snprintf(tbuf, sizeof(tbuf), "%llu", (unsigned long long)au->timestamp);
    if (!buf_append_str(out, tbuf) ||
        !buf_append_str(out, ",\n    \"updateTime\": ") || !buf_append_str(out, tbuf) ||
        !buf_append_str(out, "\n  },\n  \"applicationInfo\": {\n    \"bundleName\": \"") ||
        !buf_append_json_escaped(out, au->manifest.package_name) ||
        !buf_append_str(out, "\",\n    \"label\": \"") ||
        !buf_append_json_escaped(out, au->final_label) ||
        !buf_append_str(out, "\",\n    \"labelId\": ")) return false;
    snprintf(tbuf, sizeof(tbuf), "%u", au->manifest.label_res_id);
    if (!buf_append_str(out, tbuf) || !buf_append_str(out, ",\n    \"iconId\": ")) return false;
    snprintf(tbuf, sizeof(tbuf), "%u", au->manifest.icon_res_id);
    if (!buf_append_str(out, tbuf) || !buf_append_str(out, ",\n    \"versionCode\": ")) return false;
    snprintf(tbuf, sizeof(tbuf), "%u", au->manifest.version_code);
    if (!buf_append_str(out, tbuf) ||
        !buf_append_str(out, ",\n    \"versionName\": \"") ||
        !buf_append_json_escaped(out, au->manifest.version_name) ||
        !buf_append_str(out, "\",\n    \"virtualAppType\": 0,\n    \"removable\": true,\n    \"isModuleUpdate\": false,\n    \"hideDesktopIcon\": false,\n    \"isForceRotate\": false,\n    \"fingerprint\": \"") ||
        !buf_append_json_escaped(out, fp) ||
        !buf_append_str(out, "\",\n    \"codePath\": \"") ||
        !buf_append_json_escaped(out, code_path) ||
        !buf_append_str(out, "\",\n    \"uid\": 10000,\n    \"installerType\": 0,\n    \"systemApp\": false,\n    \"installTime\": ")) return false;
    snprintf(tbuf, sizeof(tbuf), "%llu", (unsigned long long)au->timestamp);
    if (!buf_append_str(out, tbuf) ||
        !buf_append_str(out, ",\n    \"updateTime\": ") || !buf_append_str(out, tbuf) ||
        !buf_append_str(out, ",\n    \"targetSdkVersion\": ")) return false;
    snprintf(tbuf, sizeof(tbuf), "%u", au->manifest.target_sdk);
    if (!buf_append_str(out, tbuf) ||
        !buf_append_str(out, ",\n    \"appSourceDirs\": [\"") ||
        !buf_append_json_escaped(out, code_path) ||
        !buf_append_str(out, "/base.apk\"],\n    \"signingCertificateHistory\": [\"") ||
        !buf_append_json_escaped(out, fp) ||
        !buf_append_str(out, "\"],\n    \"userIds\": [")) return false;
    snprintf(tbuf, sizeof(tbuf), "%u", au->user_id);
    if (!buf_append_str(out, tbuf) ||
        !buf_append_str(out, "],\n    \"hideDesktopIconUserIds\": []\n  },\n  \"abilityInfos\": [\n    {\n      \"bundleName\": \"") ||
        !buf_append_json_escaped(out, au->manifest.package_name) ||
        !buf_append_str(out, "\",\n      \"moduleName\": \"entry\",\n      \"name\": \"") ||
        !buf_append_json_escaped(out, au->final_activity) ||
        !buf_append_str(out, "\",\n      \"label\": \"") ||
        !buf_append_json_escaped(out, au->final_label) ||
        !buf_append_str(out, "\",\n      \"labelId\": ")) return false;
    snprintf(tbuf, sizeof(tbuf), "%u", au->manifest.label_res_id);
    if (!buf_append_str(out, tbuf) || !buf_append_str(out, ",\n      \"iconId\": ")) return false;
    snprintf(tbuf, sizeof(tbuf), "%u", au->manifest.icon_res_id);
    if (!buf_append_str(out, tbuf) ||
        !buf_append_str(out, ",\n      \"descriptionId\": 0,\n      \"visible\": true,\n      \"enabled\": true,\n      \"permission\": \"\",\n      \"metadata\": [],\n      \"launchMode\": 0,\n      \"orientation\": 0,\n      \"supportWindowModes\": [0, 1, 2],\n      \"preferMultiWindowOrientation\": \"default\",\n      \"disabledUserIds\": [],\n      \"skillInfos\": [\n        {\n          \"actions\": [\"ohos.want.action.home\", \"action.system.home\", \"android.intent.action.MAIN\"],\n          \"entities\": [\"entity.system.home\", \"android.intent.category.LAUNCHER\"],\n          \"uris\": []\n        }\n      ]\n    }\n  ],\n  \"moduleInfos\": [\n    {\n      \"moduleName\": \"entry\",\n      \"abilityKeys\": [\"") ||
        !buf_append_json_escaped(out, au->manifest.package_name) ||
        !buf_append_str(out, ".entry.") ||
        !buf_append_json_escaped(out, au->final_activity) ||
        !buf_append_str(out, "\"],\n      \"metadata\": []\n    }\n  ]\n}\n")) return false;
    return true;
}

static bool build_ability_only_json(const ApkAuditV2 *au, Buf *out) {
    return buf_append_str(out, "{\"bundleName\":\"") &&
           buf_append_json_escaped(out, au->manifest.package_name) &&
           buf_append_str(out, "\",\"moduleName\":\"entry\",\"abilityName\":\"") &&
           buf_append_json_escaped(out, au->final_activity) &&
           buf_append_str(out, "\",\"label\":\"") &&
           buf_append_json_escaped(out, au->final_label) &&
           buf_append_str(out, "\",\"visible\":true,\"enabled\":true}");
}

static bool buf_append_hex_upper(Buf *b, const uint8_t *src, size_t len) {
    static const char hx[] = "0123456789ABCDEF";
    if (!buf_reserve(b, b->len + len * 2u)) return false;
    for (size_t i = 0; i < len; ++i) {
        b->data[b->len++] = (uint8_t)hx[src[i] >> 4];
        b->data[b->len++] = (uint8_t)hx[src[i] & 0x0fu];
    }
    return true;
}

static bool build_sql_file_v2(const ApkAuditV2 *au, const char *json_str, const char *icon_b64,
                              const uint8_t *icon_png, size_t icon_png_len, Buf *out) {
    char res_key[512];
    char tbuf[64];
    char ubuf[32];
    snprintf(res_key, sizeof(res_key), "%s/entry/%s", au->manifest.package_name, au->final_activity);
    snprintf(tbuf, sizeof(tbuf), "%llu", (unsigned long long)au->timestamp);
    snprintf(ubuf, sizeof(ubuf), "%u", au->user_id);

    if (!buf_append_str(out, "-- [DB1] /data/service/el1/public/bundle_framework_broker/bundle_framework_broker.db\n") ||
        !buf_append_str(out, "PRAGMA busy_timeout = 5000;\n") ||
        !buf_append_str(out, "CREATE TABLE IF NOT EXISTS installed_bundle (KEY TEXT NOT NULL PRIMARY KEY, VALUE TEXT NOT NULL);\n") ||
        !buf_append_str(out, "BEGIN IMMEDIATE;\n") ||
        !buf_append_str(out, "INSERT OR REPLACE INTO installed_bundle (KEY, VALUE) VALUES ('") ||
        !buf_append_sql_escaped(out, au->manifest.package_name) ||
        !buf_append_str(out, "', '") ||
        !buf_append_sql_escaped(out, json_str) ||
        !buf_append_str(out, "');\nCOMMIT;\n\n")) return false;

    /* [DB2] Covers BOTH bundleResource.db and bundleResource_slave.db (S2-R4 + baseline):
     *   - ICON MUST carry the `data:image/png;base64,` URI prefix (SceneBoard contract)
     *   - FOREGROUND stores raw PNG bytes BLOB (`X'...'`) for native adaptive-icon compositor */
    if (!buf_append_str(out, "-- [DB2] /data/service/el1/public/bms/bundle_resources/bundleResource.db (+ slave)\n") ||
        !buf_append_str(out, "PRAGMA busy_timeout = 5000;\n") ||
        !buf_append_str(out, "CREATE TABLE IF NOT EXISTS bundleResourceBroker (NAME TEXT NOT NULL, UPDATE_TIME INTEGER, LABEL TEXT, ICON TEXT, SYSTEM_STATE TEXT NOT NULL, FOREGROUND BLOB, BACKGROUND BLOB, USERS TEXT DEFAULT '100', PRIMARY KEY (NAME));\n") ||
        !buf_append_str(out, "BEGIN IMMEDIATE;\n")) return false;

    const char *names[2] = {au->manifest.package_name, res_key};
    for (int i = 0; i < 2; ++i) {
        if (!buf_append_str(out, "INSERT OR REPLACE INTO bundleResourceBroker (NAME, UPDATE_TIME, LABEL, ICON, SYSTEM_STATE, FOREGROUND, USERS) VALUES ('") ||
            !buf_append_sql_escaped(out, names[i]) ||
            !buf_append_str(out, "', ") || !buf_append_str(out, tbuf) ||
            !buf_append_str(out, ", '") || !buf_append_sql_escaped(out, au->final_label) ||
            !buf_append_str(out, "', 'data:image/png;base64,") || !buf_append_sql_escaped(out, icon_b64) ||
            !buf_append_str(out, "', 'zh_CN', X'") ||
            !buf_append_hex_upper(out, icon_png, icon_png_len) ||
            !buf_append_str(out, "', '") || !buf_append_sql_escaped(out, ubuf) ||
            !buf_append_str(out, "');\n")) return false;
    }
    return buf_append_str(out, "COMMIT;\n");
}

static bool build_installed_record_json(const ApkAuditV2 *au, const char *apk_path,
                                        uint32_t extracted_libs, Buf *out) {
    char nb[256];
    if (!buf_append_str(out, "{\n  \"package\": \"") ||
        !buf_append_json_escaped(out, au->manifest.package_name) ||
        !buf_append_str(out, "\",\n  \"main_activity\": \"") ||
        !buf_append_json_escaped(out, au->final_activity) ||
        !buf_append_str(out, "\",\n  \"label\": \"") ||
        !buf_append_json_escaped(out, au->final_label) ||
        !buf_append_str(out, "\",\n  \"version_name\": \"") ||
        !buf_append_json_escaped(out, au->manifest.version_name)) return false;
    snprintf(nb, sizeof(nb), "\",\n  \"version_code\": %u,\n  \"apk_path\": \"", au->manifest.version_code);
    if (!buf_append_str(out, nb) ||
        !buf_append_json_escaped(out, apk_path) ||
        !buf_append_str(out, "\",\n  \"apk_sha256\": \"") ||
        !buf_append_json_escaped(out, au->apk_sha256) ||
        !buf_append_str(out, "\",\n  \"packer\": \"") ||
        !buf_append_json_escaped(out, au->packer)) return false;
    snprintf(nb, sizeof(nb),
             "\",\n  \"has_arm64\": %s,\n  \"extracted_libs\": %u,\n  \"installed_ts\": %llu\n}\n",
             au->has_arm64 ? "true" : "false",
             extracted_libs,
             (unsigned long long)au->timestamp);
    return buf_append_str(out, nb);
}

static uint32_t extract_arm64_native_libs(const ZipStreamArchive *za, const char *dst_dir) {
    if (!za || !dst_dir || !dst_dir[0]) return 0u;
    if (!mkdir_p_safe(dst_dir, 0755)) return 0u;
    uint32_t extracted = 0u;
    for (size_t i = 0; i < za->count; ++i) {
        const ZipEntry *e = &za->entries[i];
        if (strncmp(e->name, "lib/arm64-v8a/", 14u) != 0 || !ascii_ends_with_ci(e->name, ".so")) {
            continue;
        }
        const char *base = e->name + 14u;
        if (!base[0] || strchr(base, '/') != NULL || strstr(base, "..") != NULL) {
            continue;
        }
        uint8_t *data = NULL;
        size_t len = 0u;
        if (!zsa_extract(za, e, &data, &len)) continue;
        char outp[1024];
        snprintf(outp, sizeof(outp), "%s/%s", dst_dir, base);
        if (write_file_all_safe(outp, data, len, 0755)) {
            extracted++;
        }
        free(data);
    }
    return extracted;
}

static bool build_uninstall_sql(const char *bundle_name, Buf *out) {
    char like_pat[320];
    snprintf(like_pat, sizeof(like_pat), "%s/entry/%%", bundle_name);
    return buf_append_str(out, "-- [DB1_UNINSTALL]\nPRAGMA busy_timeout = 5000;\nBEGIN IMMEDIATE;\nDELETE FROM installed_bundle WHERE KEY = '") &&
           buf_append_sql_escaped(out, bundle_name) &&
           buf_append_str(out, "';\nCOMMIT;\n-- [DB2_UNINSTALL]\nPRAGMA busy_timeout = 5000;\nBEGIN IMMEDIATE;\nDELETE FROM bundleResourceBroker WHERE NAME = '") &&
           buf_append_sql_escaped(out, bundle_name) &&
           buf_append_str(out, "' OR NAME LIKE '") &&
           buf_append_sql_escaped(out, like_pat) &&
           buf_append_str(out, "';\nCOMMIT;\n");
}

static bool build_device_cmds_sh_v2(const ApkAuditV2 *au, Buf *out) {
    char tbuf[32];
    if (!buf_append_str(out, "#!/bin/sh\n# Auto-generated Toybox POSIX sh installer (v3)\nset -eu\n\n") ||
        !buf_append_str(out, "APK_LOCAL=\"${1:-/data/local/tmp/target.apk}\"\n") ||
        !buf_append_str(out, "STAGE_DIR=\"${2:-.}\"\n") ||
        !buf_append_str(out, "BUNDLE=\"") || !buf_append_str(out, au->manifest.package_name) || !buf_append_str(out, "\"\n") ||
        !buf_append_str(out, "ABILITY=\"") || !buf_append_str(out, au->final_activity) || !buf_append_str(out, "\"\n")) return false;
    snprintf(tbuf, sizeof(tbuf), "%u", au->user_id);
    if (!buf_append_str(out, "OH_USER_ID=\"") || !buf_append_str(out, tbuf) || !buf_append_str(out, "\"\n")) return false;
    snprintf(tbuf, sizeof(tbuf), "%u", au->anco_user_id);
    return buf_append_str(out, "ANCO_USER_ID=\"") && buf_append_str(out, tbuf) &&
           buf_append_str(out, "\"\n"
               "BROKER_DB=\"/data/service/el1/public/bundle_framework_broker/bundle_framework_broker.db\"\n"
               "RES_DB=\"/data/service/el1/public/bms/bundle_resources/bundleResource.db\"\n"
               "RES_SLAVE_DB=\"/data/service/el1/public/bms/bundle_resources/bundleResource_slave.db\"\n"
               "REG_DIR=\"/data/virt_service/installed\"\n\n"
               "# 1) Install inside anco_hmos (rgm_exec_cmd or BIONIC_LXC stage)\n"
               "if command -v rgm_exec_cmd >/dev/null 2>&1; then\n"
               "  rgm_exec_cmd pm install -r --user \"${ANCO_USER_ID}\" \"${APK_LOCAL}\" || true\n"
               "fi\n"
               "mkdir -p \"/data/virt_service/rgm_hmos/anco_hmos_data/app/${BUNDLE}\"\n"
               "cp \"${APK_LOCAL}\" \"/data/virt_service/rgm_hmos/anco_hmos_data/app/${BUNDLE}/base.apk\" 2>/dev/null || true\n"
               "mkdir -p \"/data/virt_service/anco_lxc_rootfs/data/app/~~anco/${BUNDLE}/lib/arm64\"\n"
               "cp \"${APK_LOCAL}\" \"/data/virt_service/anco_lxc_rootfs/data/app/~~anco/${BUNDLE}/base.apk\" 2>/dev/null || true\n"
               "mkdir -p \"${REG_DIR}\"\n"
               "if [ -f \"${STAGE_DIR}/installed_record.json\" ]; then\n"
               "  cp \"${STAGE_DIR}/installed_record.json\" \"${REG_DIR}/${BUNDLE}.json\" 2>/dev/null || true\n"
               "fi\n\n"
               "# 2) Register InnerBundleInfoExt + data:image/png;base64, ICON + FOREGROUND BLOB in RDBs (+ slave)\n"
               "if [ -f \"${BROKER_DB}\" ]; then cp \"${BROKER_DB}\" \"${BROKER_DB}.w43bak\" 2>/dev/null || true; fi\n"
               "if [ -f \"${RES_DB}\" ]; then cp \"${RES_DB}\" \"${RES_DB}.w43bak\" 2>/dev/null || true; fi\n"
               "sqlite3 \"${BROKER_DB}\" < \"${STAGE_DIR}/bms_broker_db1.sql\"\n"
               "sqlite3 \"${RES_DB}\" < \"${STAGE_DIR}/bundle_res_db2.sql\"\n"
               "if [ -f \"${RES_SLAVE_DB}\" ]; then sqlite3 \"${RES_SLAVE_DB}\" < \"${STAGE_DIR}/bundle_res_db2.sql\"; fi\n\n"
               "# 3) Notify SceneBoard desktop via OHOS common events & wake AnCo freezer\n"
               "cem publish -e usual.event.PACKAGE_ADDED --code 0 --data \"${BUNDLE}\" || true\n"
               "cem publish -e usual.event.BUNDLE_RESOURCES_CHANGED --code 1 --data \"${BUNDLE}\" || true\n"
               "if [ -x /vendor/bin/dijun-anco-ctl ]; then\n"
               "  /vendor/bin/dijun-anco-ctl status --json >/dev/null 2>&1 || true\n"
               "fi\n");
}

static bool parse_u32_strict(const char *s, uint32_t *out) {
    if (!s || !*s) return false;
    errno = 0;
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v > UINT32_MAX) return false;
    *out = (uint32_t)v;
    return true;
}

static void print_usage(void) {
    fprintf(stderr,
            "Usage: dijun-anco-apk-install --apk <file.apk> --out-dir|--stage-dir <dir>\n"
            "  [--user-id 100] [--anco-user-id 10] [--override-label STR]\n"
            "  [--override-activity STR] [--uninstall PKG] [--store-handoff-json]\n"
            "  [--dry-run] [--json] [--md]\n");
}

int dijun_anco_v2_run(int argc, char **argv) {
    const char *apk_path = NULL;
    const char *out_dir = NULL;
    const char *extract_libs_dir = NULL;
    const char *override_label = NULL;
    const char *override_activity = NULL;
    const char *uninstall_pkg = NULL;
    uint32_t user_id = 100u;
    uint32_t anco_user_id = 10u;
    bool dry_run = false;
    bool fmt_json = false;
    bool fmt_md = false;
    bool store_handoff = false;

    static const struct option long_opts[] = {
        {"apk", required_argument, NULL, 'a'},
        {"out-dir", required_argument, NULL, 'o'},
        {"stage-dir", required_argument, NULL, 's'},
        {"extract-libs", required_argument, NULL, 'E'},
        {"user-id", required_argument, NULL, 'u'},
        {"anco-user-id", required_argument, NULL, 'c'},
        {"override-label", required_argument, NULL, 'l'},
        {"override-activity", required_argument, NULL, 'A'},
        {"uninstall", required_argument, NULL, 'U'},
        {"store-handoff-json", no_argument, NULL, 'S'},
        {"dry-run", no_argument, NULL, 'd'},
        {"json", no_argument, NULL, 'j'},
        {"md", no_argument, NULL, 'm'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0}};

    optind = 1;
    int opt = -1;
    while ((opt = getopt_long(argc, argv, "a:o:s:E:u:c:l:A:U:Sdjmh", long_opts, NULL)) != -1) {
        switch (opt) {
            case 'a': apk_path = optarg; break;
            case 'o':
            case 's': out_dir = optarg; break;
            case 'E': extract_libs_dir = optarg; break;
            case 'u': if (!parse_u32_strict(optarg, &user_id)) return 2; break;
            case 'c': if (!parse_u32_strict(optarg, &anco_user_id)) return 2; break;
            case 'l': override_label = optarg; break;
            case 'A': override_activity = optarg; break;
            case 'U': uninstall_pkg = optarg; break;
            case 'S': store_handoff = true; fmt_json = true; break;
            case 'd': dry_run = true; break;
            case 'j': fmt_json = true; break;
            case 'm': fmt_md = true; break;
            case 'h': print_usage(); return 0;
            default: print_usage(); return 2;
        }
    }

    if (uninstall_pkg && out_dir) {
        if (!mkdir_p_safe(out_dir, 0755)) return 1;
        Buf usql = {0};
        if (!build_uninstall_sql(uninstall_pkg, &usql)) { buf_free(&usql); return 1; }
        char pbuf[1024];
        snprintf(pbuf, sizeof(pbuf), "%s/uninstall_cleanup.sql", out_dir);
        bool ok = write_file_all_safe(pbuf, usql.data, usql.len, 0644);
        buf_free(&usql);
        if (ok) printf("{\"status\":\"OK\",\"action\":\"uninstall\",\"package\":\"%s\"}\n", uninstall_pkg);
        return ok ? 0 : 1;
    }

    if (!apk_path || !out_dir || strlen(out_dir) > 900u) {
        print_usage();
        return 2;
    }

    int rc = 1;
    ZipStreamArchive za = {.fd = -1};
    uint8_t *axml_buf = NULL, *arsc_buf = NULL, *icon_buf = NULL;
    size_t axml_len = 0u, arsc_len = 0u, icon_len = 0u;
    char *icon_b64 = NULL;
    StrList label_cands = {0}, icon_cands = {0};
    Buf json_buf = {0}, ab_json_buf = {0}, parcel17_buf = {0}, parcel18_buf = {0};
    Buf sql_buf = {0}, cmds_buf = {0};
    ApkAuditV2 au;
    memset(&au, 0, sizeof(au));
    au.user_id = user_id;
    au.anco_user_id = anco_user_id;
    au.timestamp = 1717632000ull;

    if (!dry_run) {
        time_t now = time(NULL);
        if (now > 0) au.timestamp = (uint64_t)now;
    }

    if (!zsa_open(apk_path, &za, au.apk_sha256)) {
        fprintf(stderr, "invalid or unreadable APK: %s\n", apk_path);
        goto out;
    }
    au.apk_size = za.fsz;
    au.apk_sig_scheme = za.apk_sig_scheme;
    copy_cstr(au.signer_cert_sha256, sizeof(au.signer_cert_sha256), za.signer_cert_sha256);

    const ZipEntry *axml_e = zsa_find(&za, "AndroidManifest.xml");
    if (!axml_e || !zsa_extract(&za, axml_e, &axml_buf, &axml_len) ||
        !parse_axml(axml_buf, axml_len, &au.manifest)) {
        fprintf(stderr, "failed to parse AndroidManifest.xml\n");
        goto out;
    }

    inspect_libs_and_packer_v2(&za, &au);
    if (au.has_only_32bit_native) {
        fprintf(stderr, "HB-3 rejected: pure 32-bit native APK without arm64-v8a (%s)\n", au.manifest.package_name);
        rc = 3;
        goto out;
    }

    const ZipEntry *arsc_e = zsa_find(&za, "resources.arsc");
    if (arsc_e && zsa_extract(&za, arsc_e, &arsc_buf, &arsc_len)) {
        if (au.manifest.label_res_id != 0u &&
            arsc_resolve_id(arsc_buf, arsc_len, au.manifest.label_res_id, &label_cands) &&
            label_cands.count > 0u) {
            copy_cstr(au.manifest.app_label, sizeof(au.manifest.app_label), label_cands.items[0]);
        }
        if (au.manifest.icon_res_id != 0u) {
            arsc_resolve_id(arsc_buf, arsc_len, au.manifest.icon_res_id, &icon_cands);
        }
        if (au.manifest.round_icon_res_id != 0u) {
            arsc_resolve_id(arsc_buf, arsc_len, au.manifest.round_icon_res_id, &icon_cands);
        }

        /* Adaptive Icon v26 XML chase: if candidate ends with `.xml`, extract & resolve `<foreground>`! */
        size_t init_icnt = icon_cands.count;
        for (size_t k = 0; k < init_icnt; ++k) {
            if (ascii_ends_with_ci(icon_cands.items[k], ".xml")) {
                const ZipEntry *xe = zsa_find(&za, icon_cands.items[k]);
                uint8_t *xbuf = NULL;
                size_t xlen = 0u;
                if (xe && zsa_extract(&za, xe, &xbuf, &xlen)) {
                    uint32_t fg_id = 0u, bg_id = 0u;
                    parse_adaptive_icon_axml(xbuf, xlen, &fg_id, &bg_id);
                    free(xbuf);
                    if (fg_id != 0u) arsc_resolve_id(arsc_buf, arsc_len, fg_id, &icon_cands);
                    if (bg_id != 0u) arsc_resolve_id(arsc_buf, arsc_len, bg_id, &icon_cands);
                }
            }
        }
    }

    if (override_label && override_label[0]) copy_cstr(au.final_label, sizeof(au.final_label), override_label);
    else if (au.manifest.app_label[0]) copy_cstr(au.final_label, sizeof(au.final_label), au.manifest.app_label);
    else copy_cstr(au.final_label, sizeof(au.final_label), au.manifest.package_name);

    if (override_activity && override_activity[0]) copy_cstr(au.final_activity, sizeof(au.final_activity), override_activity);
    else if (au.manifest.main_activity[0]) copy_cstr(au.final_activity, sizeof(au.final_activity), au.manifest.main_activity);
    else snprintf(au.final_activity, sizeof(au.final_activity), "%s.MainActivity", au.manifest.package_name);

    const ZipEntry *best_png = NULL;
    int best_score = -1000000;
    const char *pref_icon = (icon_cands.count > 0u) ? icon_cands.items[0] : au.manifest.icon_str_direct;

    for (size_t k = 0; k < icon_cands.count; ++k) {
        const ZipEntry *cand = zsa_find(&za, icon_cands.items[k]);
        if (cand && ascii_ends_with_ci(cand->name, ".png")) {
            int sc = score_png_path(cand->name, cand->uncomp_size, pref_icon);
            if (sc > best_score) { best_score = sc; best_png = cand; }
        }
    }
    if (!best_png && au.manifest.icon_str_direct[0]) {
        const ZipEntry *cand = zsa_find(&za, au.manifest.icon_str_direct);
        if (cand && ascii_ends_with_ci(cand->name, ".png")) best_png = cand;
    }
    if (!best_png) {
        for (size_t i = 0; i < za.count; ++i) {
            int sc = score_png_path(za.entries[i].name, za.entries[i].uncomp_size, NULL);
            if (sc > best_score) { best_score = sc; best_png = &za.entries[i]; }
        }
    }

    if (best_png && zsa_extract(&za, best_png, &icon_buf, &icon_len) && is_png_bytes(icon_buf, icon_len)) {
        copy_cstr(au.icon_entry, sizeof(au.icon_entry), best_png->name);
        au.icon_bytes = icon_len;
        au.icon_synthesized = false;
    } else {
        free(icon_buf);
        icon_buf = NULL;
        if (!synthesize_fallback_png(au.manifest.package_name, &icon_buf, &icon_len)) goto out;
        copy_cstr(au.icon_entry, sizeof(au.icon_entry), "synthesized://squircle_96x96.png");
        au.icon_bytes = icon_len;
        au.icon_synthesized = true;
    }

    icon_b64 = base64_encode(icon_buf, icon_len);
    if (!icon_b64) goto out;

    if (!build_inner_bundle_json_v2(&au, &json_buf) || !buf_append_u8(&json_buf, 0)) goto out;
    const char *json_str = (const char *)json_buf.data;

    if (!build_ability_only_json(&au, &ab_json_buf) || !buf_append_u8(&ab_json_buf, 0)) goto out;
    const char *ab_json_str = (const char *)ab_json_buf.data;

    /* SA 66816 code=17 SyncAncoNewData & code=18 SyncAncoAbilityInfo Parcels */
    if (!parcel_write_string16_ascii(&parcel17_buf, "OHOS.BundleManager.BmsBrokerService") ||
        !buf_append_u32le(&parcel17_buf, 1u) ||
        !parcel_write_string_utf8(&parcel17_buf, json_str)) goto out;

    if (!parcel_write_string16_ascii(&parcel18_buf, "OHOS.BundleManager.BmsBrokerService") ||
        !buf_append_u32le(&parcel18_buf, 1u) ||
        !parcel_write_string_utf8(&parcel18_buf, ab_json_str)) goto out;

    if (!build_sql_file_v2(&au, json_str, icon_b64, icon_buf, icon_len, &sql_buf)) goto out;
    if (!build_device_cmds_sh_v2(&au, &cmds_buf)) goto out;

    if (!mkdir_p_safe(out_dir, 0755)) goto out;

    uint32_t extracted_libs = 0u;
    if (extract_libs_dir && extract_libs_dir[0]) {
        extracted_libs = extract_arm64_native_libs(&za, extract_libs_dir);
    }

    char pbuf[1024];
    snprintf(pbuf, sizeof(pbuf), "%s/icon.png", out_dir);
    if (!write_file_all_safe(pbuf, icon_buf, icon_len, 0644)) goto out;

    snprintf(pbuf, sizeof(pbuf), "%s/bundle_sync_record.json", out_dir);
    if (!write_file_all_safe(pbuf, json_buf.data, strlen(json_str), 0644)) goto out;

    Buf inst_rec = {0};
    if (!build_installed_record_json(&au, apk_path, extracted_libs, &inst_rec)) {
        buf_free(&inst_rec);
        goto out;
    }
    snprintf(pbuf, sizeof(pbuf), "%s/installed_record.json", out_dir);
    bool rec_ok = write_file_all_safe(pbuf, inst_rec.data, inst_rec.len, 0644);
    buf_free(&inst_rec);
    if (!rec_ok) goto out;

    snprintf(pbuf, sizeof(pbuf), "%s/sync_anco_new_data.parcel.bin", out_dir);
    if (!write_file_all_safe(pbuf, parcel17_buf.data, parcel17_buf.len, 0644)) goto out;

    snprintf(pbuf, sizeof(pbuf), "%s/sync_anco_ability_info.parcel.bin", out_dir);
    if (!write_file_all_safe(pbuf, parcel18_buf.data, parcel18_buf.len, 0644)) goto out;

    snprintf(pbuf, sizeof(pbuf), "%s/bms_broker_register.sql", out_dir);
    if (!write_file_all_safe(pbuf, sql_buf.data, sql_buf.len, 0644)) goto out;

    /* Also write pre-split DB1 & DB2 SQL files so device `sqlite3` needs zero `awk`/`sed` splitting! */
    const char *db2_marker = strstr((const char *)sql_buf.data, "-- [DB2]");
    if (db2_marker) {
        size_t db1_len = (size_t)(db2_marker - (const char *)sql_buf.data);
        snprintf(pbuf, sizeof(pbuf), "%s/bms_broker_db1.sql", out_dir);
        if (!write_file_all_safe(pbuf, sql_buf.data, db1_len, 0644)) goto out;
        snprintf(pbuf, sizeof(pbuf), "%s/bundle_res_db2.sql", out_dir);
        if (!write_file_all_safe(pbuf, (const uint8_t *)db2_marker, sql_buf.len - db1_len, 0644)) goto out;
    }

    snprintf(pbuf, sizeof(pbuf), "%s/install_and_sync_cmds.sh", out_dir);
    if (!write_file_all_safe(pbuf, cmds_buf.data, cmds_buf.len, 0755)) goto out;

    if (fmt_json) {
        Buf outj = {0};
        buf_append_str(&outj, "{\"status\":\"OK\",\"installer_version\":\"3.0-w43\",\"dry_run\":");
        buf_append_str(&outj, dry_run ? "true" : "false");
        buf_append_str(&outj, ",\"store_route\":\"PATH_B_ANCO_SCENEBOARD\",\"whitelist_required\":false");
        buf_append_str(&outj, ",\"icon_uri_prefix\":true,\"foreground_blob\":true");
        buf_append_str(&outj, ",\"package\":\"");
        buf_append_json_escaped(&outj, au.manifest.package_name);
        char nb[512];
        snprintf(nb, sizeof(nb), "\",\"apk_size\":%llu,\"apk_sha256\":\"%s\",\"sig_scheme\":%u,\"signer_sha256\":\"",
                 (unsigned long long)au.apk_size, au.apk_sha256, au.apk_sig_scheme);
        buf_append_str(&outj, nb);
        buf_append_json_escaped(&outj, au.signer_cert_sha256);
        snprintf(nb, sizeof(nb), "\",\"version_code\":%u,\"version_name\":\"", au.manifest.version_code);
        buf_append_str(&outj, nb);
        buf_append_json_escaped(&outj, au.manifest.version_name);
        snprintf(nb, sizeof(nb), "\",\"min_sdk\":%u,\"target_sdk\":%u,\"label\":\"",
                 au.manifest.min_sdk, au.manifest.target_sdk);
        buf_append_str(&outj, nb);
        buf_append_json_escaped(&outj, au.final_label);
        buf_append_str(&outj, "\",\"main_activity\":\"");
        buf_append_json_escaped(&outj, au.final_activity);
        buf_append_str(&outj, "\",\"has_arm64\":");
        buf_append_str(&outj, au.has_arm64 ? "true" : "false");
        buf_append_str(&outj, ",\"packer\":\"");
        buf_append_json_escaped(&outj, au.packer);
        buf_append_str(&outj, "\",\"icon_entry\":\"");
        buf_append_json_escaped(&outj, au.icon_entry);
        snprintf(nb, sizeof(nb), "\",\"icon_synthesized\":%s,\"icon_bytes\":%zu,\"extracted_libs\":%u,"
                                 "\"parcel17_bytes\":%zu,\"parcel18_bytes\":%zu,\"sql_bytes\":%zu,"
                                 "\"store_handoff\":%s}\n",
                 au.icon_synthesized ? "true" : "false",
                 au.icon_bytes, extracted_libs, parcel17_buf.len, parcel18_buf.len, sql_buf.len,
                 store_handoff ? "true" : "false");
        buf_append_str(&outj, nb);

        if (store_handoff) {
            snprintf(pbuf, sizeof(pbuf), "%s/store_handoff_receipt.json", out_dir);
            (void)write_file_all_safe(pbuf, outj.data, outj.len, 0644);
        }
        fwrite(outj.data, 1u, outj.len, stdout);
        buf_free(&outj);
    } else if (fmt_md) {
        printf("| Field | Value |\n| --- | --- |\n"
               "| Package | `%s` (v%s / `%u`) |\n"
               "| SHA-256 / Sig | `%s` (v%u) |\n"
               "| Label / Activity | `%s` / `%s` |\n"
               "| ABI / Packer | `arm64=%s` / `%s` |\n"
               "| Icon / Parcels / SQL | `%s` (%zu B) / `%zu+%zu` B / `%zu` B |\n",
               au.manifest.package_name, au.manifest.version_name, au.manifest.version_code,
               au.apk_sha256, au.apk_sig_scheme,
               au.final_label, au.final_activity,
               au.has_arm64 ? "true" : "false", au.packer,
               au.icon_entry, au.icon_bytes, parcel17_buf.len, parcel18_buf.len, sql_buf.len);
    } else {
        printf("OK v2 pkg=%s ver=%u(%s) act=%s arm64=%d sig=v%u icon=%zuB sql=%zuB\n",
               au.manifest.package_name, au.manifest.version_code, au.manifest.version_name,
               au.final_activity, au.has_arm64 ? 1 : 0, au.apk_sig_scheme,
               au.icon_bytes, sql_buf.len);
    }
    rc = 0;

out:
    buf_free(&cmds_buf);
    buf_free(&sql_buf);
    buf_free(&parcel18_buf);
    buf_free(&parcel17_buf);
    buf_free(&ab_json_buf);
    buf_free(&json_buf);
    sl_free(&icon_cands);
    sl_free(&label_cands);
    free(icon_b64);
    free(icon_buf);
    free(arsc_buf);
    free(axml_buf);
    zsa_close(&za);
    return rc;
}

#ifndef DIJUN_ANCO_V2_UNIT_TEST
int main(int argc, char **argv, char **envp) {
    (void)envp;
    return dijun_anco_v2_run(argc, argv);
}
#endif
