/* SPDX-License-Identifier: Apache-2.0
 * dijun_prop_area.c — Exact Bionic /dev/__properties__ serializer & socket server.
 * Verified instruction-by-instruction against OS4.0.5.0 com.android.runtime.apex libc.so:
 *   - PropertyInfoAreaFile::LoadPath @ 0x78838
 *   - PropertyInfoArea::GetPropertyInfoIndexes @ 0x785a4
 *   - prop_area::map_prop_area_rw @ 0x79d48 (bytes_used_ = 0x70, magic = 0x504f5250, ver = 0xfc6ed0ab)
 *   - prop_area::find_prop_trie_node @ 0x7a008 & find_property @ 0x7a174
 *   - __system_property_set @ 0x99b7c (PROP_MSG_SETPROP2 = 0x00020001 + PROP_MSG_SETPROP = 0x00010001)
 */
#define _GNU_SOURCE
#include "dijun_prop_area.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

struct prop_area_hdr {
    uint32_t bytes_used;
    volatile uint32_t serial;
    uint32_t magic;
    uint32_t version;
    uint32_t reserved[28];
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct prop_area_hdr) == 128, "prop_area_hdr must be 128 bytes");
#endif

struct prop_trie_node {
    uint32_t namelen;
    volatile uint32_t prop;
    volatile uint32_t left;
    volatile uint32_t right;
    volatile uint32_t children;
    char name[];
};

struct prop_info_rec {
    volatile uint32_t serial;
    char value[DIJUN_PROP_VALUE_MAX];
    char name[];
};

/* Serialized /dev/__properties__/property_info binary image:
 * Maps all properties to context[0] = "u:object_r:default_prop:s0", type[0] = "string".
 * Layout (all uint32_t offsets relative to base 0):
 *   0x00..0x17: PropertyInfoAreaHeader (ver=1, min_ver=1, size=128, ctx_off=24, typ_off=32, root_off=40)
 *   0x18..0x1f: Contexts table: count=1, off[0]=84 ("u:object_r:default_prop:s0")
 *   0x20..0x27: Types table:    count=1, off[0]=112 ("string")
 *   0x28..0x43: Root TrieNodeInternal (7 * u32 = 28B): entry_off=68, others=0
 *   0x44..0x53: Root PropertyEntry (4 * u32 = 16B): name_off=119 (""), namelen=0, ctx_idx=0, type_idx=0
 *   0x54..0x6e: "u:object_r:default_prop:s0\0" (27B -> padded to 0x70)
 *   0x70..0x7f: "string\0\0..." (padded to total size 128B)
 */
static int write_property_info_file(const char *dir_path) {
    uint8_t buf[128];
    memset(buf, 0, sizeof(buf));
    uint32_t *u = (uint32_t *)buf;
    u[0] = 1u;   /* current_version */
    u[1] = 1u;   /* minimum_supported_version (<= 1 checked at libc.so:0x7891c) */
    u[2] = 128u; /* exact file size (checked at libc.so:0x78928) */
    u[3] = 24u;  /* contexts_offset */
    u[4] = 32u;  /* types_offset */
    u[5] = 40u;  /* root_offset */

    /* contexts table @ 24 */
    u[6] = 1u;
    u[7] = 84u;

    /* types table @ 32 */
    u[8] = 1u;
    u[9] = 112u;

    /* root TrieNodeInternal @ 40 (7 * u32) */
    u[10] = 68u; /* property_entry_offset */
    u[11] = 0u;  /* num_child_nodes */
    u[12] = 0u;  /* child_nodes_offset */
    u[13] = 0u;  /* num_prefixes */
    u[14] = 0u;  /* prefixes_offset */
    u[15] = 0u;  /* num_exact_matches */
    u[16] = 0u;  /* exact_matches_offset */

    /* root PropertyEntry @ 68 (4 * u32) */
    u[17] = 120u; /* name_offset -> NUL byte */
    u[18] = 0u;   /* namelen */
    u[19] = 0u;   /* context_index -> 0 */
    u[20] = 0u;   /* type_index -> 0 */

    memcpy(buf + 84, "u:object_r:default_prop:s0", 27);
    memcpy(buf + 112, "string", 7);

    char path[320];
    snprintf(path, sizeof(path), "%s/property_info", dir_path);
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0444);
    if (fd < 0) return -errno;
    ssize_t wr = write(fd, buf, sizeof(buf));
    close(fd);
    (void)chmod(path, 0444);
    return (wr == (ssize_t)sizeof(buf)) ? 0 : -EIO;
}

static uint8_t *create_prop_area_file(const char *path) {
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0444);
    if (fd < 0) return NULL;
    if (ftruncate(fd, DIJUN_PROP_AREA_SIZE) != 0) {
        close(fd);
        return NULL;
    }
    (void)chmod(path, 0444);
    uint8_t *map = mmap(NULL, DIJUN_PROP_AREA_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (map == MAP_FAILED) return NULL;
    memset(map, 0, DIJUN_PROP_HEADER_SIZE + DIJUN_PROP_INIT_USED);
    struct prop_area_hdr *hdr = (struct prop_area_hdr *)map;
    hdr->bytes_used = DIJUN_PROP_INIT_USED;
    hdr->serial = 0;
    hdr->magic = DIJUN_PROP_AREA_MAGIC;
    hdr->version = DIJUN_PROP_AREA_VERSION;
    return map;
}

static void futex_wake_u32(volatile uint32_t *addr) {
    (void)syscall(SYS_futex, addr, FUTEX_WAKE, INT32_MAX, NULL, NULL, 0);
}

static int cmp_prop_name(const char *one, uint32_t one_len, const char *two, uint32_t two_len) {
    if (one_len < two_len) return -1;
    if (one_len > two_len) return 1;
    return strncmp(one, two, one_len);
}

static uint32_t alloc_prop_obj(struct prop_area_hdr *hdr, size_t size, uint32_t *out_off) {
    size_t aligned = (size + 3u) & ~3u;
    if ((uint64_t)hdr->bytes_used + aligned > DIJUN_PROP_DATA_SIZE) return 0;
    uint32_t off = hdr->bytes_used;
    hdr->bytes_used += (uint32_t)aligned;
    memset((uint8_t *)hdr + DIJUN_PROP_HEADER_SIZE + off, 0, aligned);
    *out_off = off;
    return 1;
}

static struct prop_trie_node *node_at(uint8_t *area, uint32_t off) {
    return (struct prop_trie_node *)(area + DIJUN_PROP_HEADER_SIZE + off);
}

static struct prop_trie_node *find_trie_bst(uint8_t *area, struct prop_trie_node *bt,
                                            const char *seg, uint32_t seg_len, bool alloc) {
    struct prop_area_hdr *hdr = (struct prop_area_hdr *)area;
    struct prop_trie_node *cur = bt;
    while (cur) {
        int ret = cmp_prop_name(seg, seg_len, cur->name, cur->namelen);
        if (ret == 0) return cur;
        if (ret < 0) {
            uint32_t left = __atomic_load_n(&cur->left, __ATOMIC_ACQUIRE);
            if (left != 0) {
                cur = node_at(area, left);
            } else {
                if (!alloc) return NULL;
                uint32_t new_off = 0;
                if (!alloc_prop_obj(hdr, sizeof(struct prop_trie_node) + seg_len + 1u, &new_off))
                    return NULL;
                struct prop_trie_node *nn = node_at(area, new_off);
                nn->namelen = seg_len;
                memcpy(nn->name, seg, seg_len);
                nn->name[seg_len] = '\0';
                __atomic_store_n(&cur->left, new_off, __ATOMIC_RELEASE);
                return nn;
            }
        } else {
            uint32_t right = __atomic_load_n(&cur->right, __ATOMIC_ACQUIRE);
            if (right != 0) {
                cur = node_at(area, right);
            } else {
                if (!alloc) return NULL;
                uint32_t new_off = 0;
                if (!alloc_prop_obj(hdr, sizeof(struct prop_trie_node) + seg_len + 1u, &new_off))
                    return NULL;
                struct prop_trie_node *nn = node_at(area, new_off);
                nn->namelen = seg_len;
                memcpy(nn->name, seg, seg_len);
                nn->name[seg_len] = '\0';
                __atomic_store_n(&cur->right, new_off, __ATOMIC_RELEASE);
                return nn;
            }
        }
    }
    return NULL;
}

static struct prop_info_rec *find_or_add_prop(uint8_t *area, const char *name,
                                              const char *val, bool alloc, bool *created) {
    if (!area || !name || name[0] == '\0' || name[0] == '.') return NULL;
    struct prop_area_hdr *hdr = (struct prop_area_hdr *)area;
    struct prop_trie_node *cur = node_at(area, 0);
    const char *rem = name;

    for (;;) {
        const char *sep = strchr(rem, '.');
        uint32_t seg_len = sep ? (uint32_t)(sep - rem) : (uint32_t)strlen(rem);
        if (seg_len == 0) return NULL;

        uint32_t child_off = __atomic_load_n(&cur->children, __ATOMIC_ACQUIRE);
        if (child_off == 0) {
            if (!alloc) return NULL;
            uint32_t new_off = 0;
            if (!alloc_prop_obj(hdr, sizeof(struct prop_trie_node) + seg_len + 1u, &new_off))
                return NULL;
            struct prop_trie_node *nn = node_at(area, new_off);
            nn->namelen = seg_len;
            memcpy(nn->name, rem, seg_len);
            nn->name[seg_len] = '\0';
            __atomic_store_n(&cur->children, new_off, __ATOMIC_RELEASE);
            child_off = new_off;
        }
        cur = find_trie_bst(area, node_at(area, child_off), rem, seg_len, alloc);
        if (!cur) return NULL;
        if (!sep) break;
        rem = sep + 1;
    }

    uint32_t prop_off = __atomic_load_n(&cur->prop, __ATOMIC_ACQUIRE);
    if (prop_off != 0) {
        if (created) *created = false;
        return (struct prop_info_rec *)(area + DIJUN_PROP_HEADER_SIZE + prop_off);
    }
    if (!alloc || !val) return NULL;

    size_t namelen = strlen(name);
    size_t vallen = strlen(val);
    uint32_t new_prop_off = 0;
    if (!alloc_prop_obj(hdr, sizeof(struct prop_info_rec) + namelen + 1u, &new_prop_off))
        return NULL;
    struct prop_info_rec *pi = (struct prop_info_rec *)(area + DIJUN_PROP_HEADER_SIZE + new_prop_off);
    memcpy(pi->name, name, namelen + 1u);

    if (vallen >= DIJUN_PROP_VALUE_MAX && strncmp(name, "ro.", 3) == 0) {
        /* Long read-only property support (libc.so:0x7a354..0x7a3a8, kLongFlag = 1<<16) */
        uint32_t long_off = 0;
        if (!alloc_prop_obj(hdr, vallen + 1u, &long_off)) return NULL;
        memcpy(area + DIJUN_PROP_HEADER_SIZE + long_off, val, vallen + 1u);
        const char *err = "Must use __system_property_read_callback() to read";
        size_t elen = strlen(err);
        memcpy(pi->value, err, elen + 1u);
        uint32_t rel_off = long_off - new_prop_off;
        memcpy(pi->value + 56, &rel_off, sizeof(rel_off));
        __atomic_store_n(&pi->serial, (uint32_t)((elen << 24) | (1u << 16)), __ATOMIC_RELEASE);
    } else {
        if (vallen >= DIJUN_PROP_VALUE_MAX) vallen = DIJUN_PROP_VALUE_MAX - 1u;
        memcpy(pi->value, val, vallen);
        pi->value[vallen] = '\0';
        __atomic_store_n(&pi->serial, (uint32_t)(vallen << 24), __ATOMIC_RELEASE);
    }
    __atomic_store_n(&cur->prop, new_prop_off, __ATOMIC_RELEASE);
    if (created) *created = true;
    return pi;
}

int dijun_prop_init(struct dijun_prop_ctx *ctx, const char *prop_dir) {
    if (!ctx || !prop_dir) return -EINVAL;
    memset(ctx, 0, sizeof(*ctx));
    ctx->sock_std = -1;
    ctx->sock_sys = -1;
    snprintf(ctx->dir_path, sizeof(ctx->dir_path), "%s", prop_dir);

    if (mkdir(prop_dir, 0755) != 0 && errno != EEXIST) return -errno;
    (void)chmod(prop_dir, 0755);

    int rc = write_property_info_file(prop_dir);
    if (rc != 0) return rc;

    char path[320];
    snprintf(path, sizeof(path), "%s/properties_serial", prop_dir);
    ctx->serial_map = create_prop_area_file(path);
    if (!ctx->serial_map) return -ENOMEM;

    snprintf(path, sizeof(path), "%s/u:object_r:default_prop:s0", prop_dir);
    ctx->area_map = create_prop_area_file(path);
    if (!ctx->area_map) {
        munmap(ctx->serial_map, DIJUN_PROP_AREA_SIZE);
        ctx->serial_map = NULL;
        return -ENOMEM;
    }
    return 0;
}

int dijun_prop_set(struct dijun_prop_ctx *ctx, const char *name, const char *value) {
    if (!ctx || !ctx->area_map || !name || !value) return -EINVAL;
    size_t vlen = strlen(value);
    if (vlen >= DIJUN_PROP_VALUE_MAX && strncmp(name, "ro.", 3) != 0) return -E2BIG;

    bool created = false;
    struct prop_info_rec *pi = find_or_add_prop(ctx->area_map, name, value, true, &created);
    if (!pi) return -ENOMEM;

    if (!created) {
        if (vlen >= DIJUN_PROP_VALUE_MAX) vlen = DIJUN_PROP_VALUE_MAX - 1u;
        uint32_t orig = __atomic_load_n(&pi->serial, __ATOMIC_RELAXED);
        if (orig & (1u << 16)) {
            /* Already a long ro.* property; keep immutable */
            return 0;
        }
        /* Copy current 92B into dirty_backup at data_[20..111] before setting dirty bit 0 */
        memcpy(ctx->area_map + DIJUN_PROP_HEADER_SIZE + 20, pi->value, DIJUN_PROP_VALUE_MAX);
        __atomic_store_n(&pi->serial, orig | 1u, __ATOMIC_RELEASE);
        memcpy(pi->value, value, vlen);
        pi->value[vlen] = '\0';
        uint32_t next_seq = ((orig + 2u) & 0x00ffffffu) & ~(1u << 16);
        __atomic_store_n(&pi->serial, ((uint32_t)vlen << 24) | next_seq, __ATOMIC_RELEASE);
        futex_wake_u32(&pi->serial);
    } else {
        ctx->prop_count++;
    }

    if (ctx->serial_map) {
        struct prop_area_hdr *sh = (struct prop_area_hdr *)ctx->serial_map;
        uint32_t gs = __atomic_load_n(&sh->serial, __ATOMIC_RELAXED);
        __atomic_store_n(&sh->serial, gs + 2u, __ATOMIC_RELEASE);
        futex_wake_u32(&sh->serial);
    }
    struct prop_area_hdr *ah = (struct prop_area_hdr *)ctx->area_map;
    uint32_t as = __atomic_load_n(&ah->serial, __ATOMIC_RELAXED);
    __atomic_store_n(&ah->serial, as + 2u, __ATOMIC_RELEASE);
    futex_wake_u32(&ah->serial);
    return 0;
}

int dijun_prop_get(const struct dijun_prop_ctx *ctx, const char *name, char *out_val, size_t cap) {
    if (!ctx || !ctx->area_map || !name || !out_val || cap == 0) return -EINVAL;
    out_val[0] = '\0';
    struct prop_info_rec *pi = find_or_add_prop(ctx->area_map, name, NULL, false, NULL);
    if (!pi) return -ENOENT;
    uint32_t s = __atomic_load_n(&pi->serial, __ATOMIC_ACQUIRE);
    if (s & (1u << 16)) {
        uint32_t rel_off = 0;
        memcpy(&rel_off, pi->value + 56, sizeof(rel_off));
        const char *long_str = (const char *)pi + rel_off;
        snprintf(out_val, cap, "%s", long_str);
        return (int)strlen(out_val);
    }
    uint32_t len = s >> 24;
    if (len >= DIJUN_PROP_VALUE_MAX) len = DIJUN_PROP_VALUE_MAX - 1u;
    if (len >= cap) len = (uint32_t)(cap - 1u);
    memcpy(out_val, pi->value, len);
    out_val[len] = '\0';
    return (int)len;
}

int dijun_prop_load_file(struct dijun_prop_ctx *ctx, const char *file_path, bool allow_ro_override) {
    FILE *fp = fopen(file_path, "re");
    if (!fp) return -errno;
    char line[2048];
    int count = 0;
    while (fgets(line, sizeof(line), fp)) {
        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '\0' || *p == '#') continue;
        char *nl = strpbrk(p, "\r\n");
        if (nl) *nl = '\0';
        char *eq = strchr(p, '=');
        if (!eq) continue;
        *eq = '\0';
        char *key = p;
        char *val = eq + 1;
        char *kend = eq - 1;
        while (kend >= key && isspace((unsigned char)*kend)) *kend-- = '\0';
        while (*val && isspace((unsigned char)*val)) val++;
        if (key[0] == '\0' || strncmp(key, "import ", 7) == 0) continue;
        if (!allow_ro_override && strncmp(key, "ro.", 3) == 0) {
            char existing[16];
            if (dijun_prop_get(ctx, key, existing, sizeof(existing)) >= 0) continue;
        }
        if (dijun_prop_set(ctx, key, val) == 0) count++;
    }
    fclose(fp);
    return count;
}

static int bind_unix_stream(const char *path, mode_t mode, gid_t gid) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -ENAMETOOLONG;
    }
    (void)unlink(path);
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    (void)chown(path, 0, gid);
    (void)chmod(path, mode);
    if (listen(fd, 32) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

int dijun_prop_open_sockets(struct dijun_prop_ctx *ctx,
                            const char *sock_std_path,
                            const char *sock_sys_path) {
    if (!ctx) return -EINVAL;
    if (sock_std_path) {
        ctx->sock_std = bind_unix_stream(sock_std_path, 0666, 0);
        if (ctx->sock_std < 0) return ctx->sock_std;
    }
    if (sock_sys_path) {
        ctx->sock_sys = bind_unix_stream(sock_sys_path, 0660, 1000);
        if (ctx->sock_sys < 0) return ctx->sock_sys;
    }
    return 0;
}

#define DIJUN_PROP_CLIENT_TIMEOUT_MS 100ULL

static uint64_t prop_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int recv_exact_bounded(int fd, void *buf, size_t len, uint64_t deadline_ms) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, p + got, len - got, MSG_DONTWAIT);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n == 0) return -ECONNRESET;
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            return -errno;
        }
        uint64_t now = prop_mono_ms();
        if (now >= deadline_ms) {
            return -ETIMEDOUT;
        }
        int rem_ms = (int)((deadline_ms - now > 1000ULL) ? 1000ULL : (deadline_ms - now));
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, rem_ms);
        if (prc == 0) return -ETIMEDOUT;
        if (prc < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0) {
            return -EIO;
        }
        if ((pfd.revents & POLLHUP) != 0 && (pfd.revents & POLLIN) == 0) {
            return -ECONNRESET;
        }
    }
    return 0;
}

static void send_status_bounded(int fd, int32_t status, uint64_t deadline_ms) {
    const uint8_t *p = (const uint8_t *)&status;
    size_t sent = 0;
    while (sent < sizeof(status)) {
        ssize_t n = send(fd, p + sent, sizeof(status) - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            uint64_t now = prop_mono_ms();
            if (now >= deadline_ms) break;
            int rem_ms = (int)((deadline_ms - now > 20ULL) ? 20ULL : (deadline_ms - now));
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            if (poll(&pfd, 1, rem_ms) <= 0) break;
            continue;
        }
        break;
    }
}

int dijun_prop_handle_client(struct dijun_prop_ctx *ctx, int client_fd,
                             void (*on_change)(const char *key, const char *val, void *user),
                             void *user) {
    if (!ctx || client_fd < 0) return -EINVAL;
    int fl = fcntl(client_fd, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK) == 0) {
        (void)fcntl(client_fd, F_SETFL, fl | O_NONBLOCK);
    }
    uint64_t deadline_ms = prop_mono_ms() + DIJUN_PROP_CLIENT_TIMEOUT_MS;

    uint32_t cmd = 0;
    int rc = recv_exact_bounded(client_fd, &cmd, sizeof(cmd), deadline_ms);
    if (rc != 0) return rc;

    if (cmd == DIJUN_PROP_MSG_SETPROP2) {
        uint32_t nlen = 0, vlen = 0;
        rc = recv_exact_bounded(client_fd, &nlen, sizeof(nlen), deadline_ms);
        if (rc != 0) return rc;
        if (nlen == 0 || nlen > 512) return -EPROTO;
        char name[516];
        rc = recv_exact_bounded(client_fd, name, nlen, deadline_ms);
        if (rc != 0) return rc;
        name[nlen] = '\0';

        rc = recv_exact_bounded(client_fd, &vlen, sizeof(vlen), deadline_ms);
        if (rc != 0) return rc;
        if (vlen > 1024) return -EPROTO;
        char val[1028];
        if (vlen > 0) {
            rc = recv_exact_bounded(client_fd, val, vlen, deadline_ms);
            if (rc != 0) return rc;
        }
        val[vlen] = '\0';

        int32_t status = (dijun_prop_set(ctx, name, val) == 0) ? DIJUN_PROP_SUCCESS : 0x18;
        send_status_bounded(client_fd, status, deadline_ms);
        if (status == DIJUN_PROP_SUCCESS && on_change) on_change(name, val, user);
        return 0;
    } else if (cmd == DIJUN_PROP_MSG_SETPROP) {
        struct {
            char name[32];
            char val[92];
        } legacy;
        rc = recv_exact_bounded(client_fd, &legacy, sizeof(legacy), deadline_ms);
        if (rc != 0) return rc;
        legacy.name[31] = '\0';
        legacy.val[91] = '\0';
        if (dijun_prop_set(ctx, legacy.name, legacy.val) == 0 && on_change)
            on_change(legacy.name, legacy.val, user);
        return 0;
    }
    return -EOPNOTSUPP;
}

void dijun_prop_close(struct dijun_prop_ctx *ctx) {
    if (!ctx) return;
    if (ctx->sock_std >= 0) { close(ctx->sock_std); ctx->sock_std = -1; }
    if (ctx->sock_sys >= 0) { close(ctx->sock_sys); ctx->sock_sys = -1; }
    if (ctx->area_map) { munmap(ctx->area_map, DIJUN_PROP_AREA_SIZE); ctx->area_map = NULL; }
    if (ctx->serial_map) { munmap(ctx->serial_map, DIJUN_PROP_AREA_SIZE); ctx->serial_map = NULL; }
}
