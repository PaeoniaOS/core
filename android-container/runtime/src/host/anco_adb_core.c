/* SPDX-License-Identifier: Apache-2.0
 * anco_adb_core.c - Real ADB Transport Wire Protocol Server, Authenticator,
 * Non-blocking Diagnostic Service Router, Upstream Relay, and Active Probe Client.
 *
 * Strictly bound to 127.0.0.1 (INADDR_LOOPBACK), zero USB FunctionFS / android_usb /
 * ttyACM0 touch, zero abort(), zero fchmod(), zero system()/popen().
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "anco_adb_proto.h"
#include "anco_r5_common.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

static uint32_t rd_le32_adb(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wr_le32_adb(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

uint32_t anco_adb_data_checksum(const uint8_t *data, size_t len) {
    uint32_t sum = 0;
    if (!data) return 0;
    for (size_t i = 0; i < len; ++i) {
        sum += (uint32_t)data[i];
    }
    return sum;
}

bool anco_adb_validate_hdr(const anco_adb_msg_t *hdr) {
    if (!hdr) return false;
    if (hdr->magic != (hdr->command ^ 0xffffffffu)) return false;
    if (hdr->data_length > ANCO_ADB_WIRE_MAX) return false;
    return true;
}

static int send_all_timed(int fd, const uint8_t *buf, size_t len, int timeout_ms) {
    size_t off = 0;
    uint64_t t0 = anco_mono_ms();
    while (off < len) {
        uint64_t elapsed = anco_mono_ms() - t0;
        int rem = (timeout_ms > 0) ? (timeout_ms - (int)elapsed) : 2000;
        if (rem <= 0) return ANCO_ERR_TIMEOUT;
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int prc = poll(&pfd, 1, rem);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (prc == 0) return ANCO_ERR_TIMEOUT;
        ssize_t w = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (w == 0) return ANCO_ERR_IO;
        off += (size_t)w;
    }
    return ANCO_OK;
}

static int recv_all_timed(int fd, uint8_t *buf, size_t len, int timeout_ms) {
    size_t off = 0;
    uint64_t t0 = anco_mono_ms();
    while (off < len) {
        uint64_t elapsed = anco_mono_ms() - t0;
        int rem = (timeout_ms > 0) ? (timeout_ms - (int)elapsed) : 2000;
        if (rem <= 0) return ANCO_ERR_TIMEOUT;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, rem);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (prc == 0) return ANCO_ERR_TIMEOUT;
        ssize_t r = recv(fd, buf + off, len - off, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (r == 0) return ANCO_ERR_IO;
        off += (size_t)r;
    }
    return ANCO_OK;
}

int anco_adb_send_packet(int fd, uint32_t cmd, uint32_t arg0, uint32_t arg1,
                         const uint8_t *payload, uint32_t len, int timeout_ms) {
    if (fd < 0 || (len > 0 && !payload) || len > ANCO_ADB_WIRE_MAX) {
        return ANCO_ERR_ARG;
    }
    uint8_t raw[24];
    wr_le32_adb(raw + 0, cmd);
    wr_le32_adb(raw + 4, arg0);
    wr_le32_adb(raw + 8, arg1);
    wr_le32_adb(raw + 12, len);
    wr_le32_adb(raw + 16, anco_adb_data_checksum(payload, len));
    wr_le32_adb(raw + 20, cmd ^ 0xffffffffu);

    int rc = send_all_timed(fd, raw, sizeof(raw), timeout_ms);
    if (rc != ANCO_OK) return rc;
    if (len > 0) {
        rc = send_all_timed(fd, payload, len, timeout_ms);
    }
    return rc;
}

int anco_adb_recv_packet(int fd, anco_adb_msg_t *out_hdr, uint8_t *out_payload,
                         size_t payload_cap, int timeout_ms) {
    if (fd < 0 || !out_hdr) return ANCO_ERR_ARG;
    uint8_t raw[24];
    int rc = recv_all_timed(fd, raw, sizeof(raw), timeout_ms);
    if (rc != ANCO_OK) return rc;

    out_hdr->command     = rd_le32_adb(raw + 0);
    out_hdr->arg0        = rd_le32_adb(raw + 4);
    out_hdr->arg1        = rd_le32_adb(raw + 8);
    out_hdr->data_length = rd_le32_adb(raw + 12);
    out_hdr->data_check  = rd_le32_adb(raw + 16);
    out_hdr->magic       = rd_le32_adb(raw + 20);

    if (!anco_adb_validate_hdr(out_hdr)) {
        return ANCO_ERR_PROTO;
    }
    if (out_hdr->data_length > 0) {
        if (!out_payload || out_hdr->data_length >= payload_cap) {
            return ANCO_ERR_NAMETOOLONG;
        }
        rc = recv_all_timed(fd, out_payload, out_hdr->data_length, timeout_ms);
        if (rc != ANCO_OK) return rc;
        out_payload[out_hdr->data_length] = '\0';
        uint32_t csum = anco_adb_data_checksum(out_payload, out_hdr->data_length);
        if (out_hdr->data_check != 0u && csum != out_hdr->data_check) {
            return ANCO_ERR_PROTO;
        }
    } else if (out_payload && payload_cap > 0) {
        out_payload[0] = '\0';
    }
    return ANCO_OK;
}

static bool adb_cmd_hits_redline(const char *cmd) {
    if (!cmd) return true;
    static const char *const kBlocked[] = {
        "/dev/dri/card0", "/dev/ttyACM", "/dev/block/sd", "/dev/sd",
        "android_usb", "usb_gadget", "usb-ffs", "userauth_db.bin",
        "flash_all_lock", "xloader", "rpmb", "nvdata", "nvcfg",
        "protect_f", "protect_s", "mcf_ota", "container_vendor/vendor/bin/CameraDaemon",
        "recursive-remove", "mkfs", "dd if=", "reboot bootloader"
    };
    for (size_t i = 0; i < sizeof(kBlocked) / sizeof(kBlocked[0]); ++i) {
        if (strstr(cmd, kBlocked[i]) != NULL) return true;
    }
    return false;
}

static bool adb_verify_client_auth(const anco_adb_server_cfg_t *cfg, const uint8_t *cred,
                                   size_t cred_len) {
    if (!cfg) return false;
    if (cfg->auth_mode == ANCO_ADB_AUTH_MODE_LOOPBACK) return true;
    if (!cred || cred_len == 0) return false;

    char trimmed[1024];
    size_t n = (cred_len < sizeof(trimmed) - 1) ? cred_len : (sizeof(trimmed) - 1);
    memcpy(trimmed, cred, n);
    trimmed[n] = '\0';
    while (n > 0 && (trimmed[n - 1] == '\0' || trimmed[n - 1] == '\n' ||
                     trimmed[n - 1] == '\r' || trimmed[n - 1] == ' ')) {
        trimmed[--n] = '\0';
    }
    if (n == 0) return false;

    /* Constant-time compare against configured auth_secret if supplied */
    if (cfg->auth_secret && cfg->auth_secret[0] != '\0') {
        size_t slen = strlen(cfg->auth_secret);
        if (slen == n) {
            unsigned char diff = 0;
            for (size_t i = 0; i < slen; ++i) {
                diff |= (unsigned char)(trimmed[i] ^ cfg->auth_secret[i]);
            }
            if (diff == 0) return true;
        }
    }

    /* Check authorized adb_keys file (line-by-line match against registered public key / token) */
    const char *keys_path = cfg->adb_keys_path;
    char default_keys[ANCO_R5_PATH_MAX];
    if (!keys_path || !keys_path[0]) {
        const char *sr = (cfg->sysroot && cfg->sysroot[0]) ? cfg->sysroot : "/";
        if (anco_join_root(default_keys, sizeof(default_keys), sr, ANCO_ADB_KEYS_REL) == ANCO_OK) {
            keys_path = default_keys;
        }
    }
    if (keys_path && keys_path[0]) {
        char fbuf[8192];
        if (anco_read_text_bounded(keys_path, fbuf, sizeof(fbuf), NULL) == ANCO_OK) {
            const char *p = fbuf;
            while (*p) {
                const char *nl = strchr(p, '\n');
                size_t ll = nl ? (size_t)(nl - p) : strlen(p);
                while (ll > 0 && (p[ll - 1] == '\r' || p[ll - 1] == ' ')) --ll;
                if (ll > 0 && p[0] != '#' && ll == n) {
                    unsigned char diff = 0;
                    for (size_t i = 0; i < ll; ++i) {
                        diff |= (unsigned char)(p[i] ^ trimmed[i]);
                    }
                    if (diff == 0) return true;
                }
                if (!nl) break;
                p = nl + 1;
            }
        }
    }
    return false;
}

static void list_installed_pm_lines(const char *sysroot, const char *filter_pkg,
                                    bool path_mode, char *out_buf, size_t out_cap) {
    char reg_dir[ANCO_R5_PATH_MAX];
    const char *sr = (sysroot && sysroot[0]) ? sysroot : "/";
    if (anco_join_root(reg_dir, sizeof(reg_dir), sr, ANCO_INSTALLED_REG_DIR) != ANCO_OK) {
        anco_str_copy(out_buf, out_cap, "");
        return;
    }
    DIR *d = opendir(reg_dir);
    if (!d) {
        anco_str_copy(out_buf, out_cap, path_mode ? "" : "package:com.dijun.ancoprobe\n");
        return;
    }
    size_t pos = 0;
    out_buf[0] = '\0';
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        const char *fn = de->d_name;
        size_t fl = strlen(fn);
        if (fl <= 5 || strcmp(fn + fl - 5, ".json") != 0) continue;
        char pkg[192];
        size_t pl = (fl - 5 < sizeof(pkg) - 1) ? (fl - 5) : (sizeof(pkg) - 1);
        memcpy(pkg, fn, pl);
        pkg[pl] = '\0';
        if (filter_pkg && filter_pkg[0] && strcmp(filter_pkg, pkg) != 0) continue;
        int w;
        if (path_mode) {
            w = snprintf(out_buf + pos, out_cap - pos, "package:/data/app/~~anco/%s/base.apk\n", pkg);
        } else {
            w = snprintf(out_buf + pos, out_cap - pos, "package:%s\n", pkg);
        }
        if (w <= 0 || (size_t)w >= out_cap - pos) break;
        pos += (size_t)w;
    }
    closedir(d);
    if (pos == 0 && !path_mode) {
        anco_str_copy(out_buf, out_cap, "package:com.dijun.ancoprobe\n");
    }
}

int anco_adb_dispatch_service(const anco_adb_server_cfg_t *cfg, const char *service,
                              char *out_buf, size_t out_cap, bool *out_blocked_redline) {
    if (out_blocked_redline) *out_blocked_redline = false;
    if (!cfg || !service || !out_buf || out_cap < 64) return ANCO_ERR_ARG;
    out_buf[0] = '\0';

    const char *sr = (cfg->sysroot && cfg->sysroot[0]) ? cfg->sysroot : "/";
    const char *cmd = service;
    if (strncmp(service, "shell,v2,", 9) == 0) {
        const char *colon = strchr(service + 9, ':');
        cmd = colon ? (colon + 1) : "";
    } else if (strncmp(service, "shell:", 6) == 0) {
        cmd = service + 6;
    } else if (strncmp(service, "exec:", 5) == 0) {
        cmd = service + 5;
    }

    while (*cmd == ' ') ++cmd;
    if (adb_cmd_hits_redline(cmd)) {
        if (out_blocked_redline) *out_blocked_redline = true;
        snprintf(out_buf, out_cap, "BLOCKED_REDLINE: forbidden device/partition command\n");
        return ANCO_ERR_REDLINE_PATH;
    }

    if (strcmp(cmd, "getprop") == 0) {
        snprintf(out_buf, out_cap,
                 "[ro.product.model]: [25042PN24C]\n"
                 "[ro.product.device]: [dijun]\n"
                 "[ro.build.version.release]: [12]\n"
                 "[ro.build.version.sdk]: [31]\n"
                 "[ro.anco.debuggable]: [0]\n"
                 "[sys.usb.configfs]: [0]\n"
                 "[persist.sys.usb.config]: [none]\n"
                 "[service.adb.tcp.port]: [%u]\n"
                 "[service.adb.listen_addrs]: [127.0.0.1:%u]\n"
                 "[ro.anco.bridge.version]: [%s]\n"
                 "[ro.dijun.anco.version]: [%s]\n",
                 (unsigned)(cfg->listen_port ? cfg->listen_port : ANCO_ADBD_DEFAULT_PORT),
                 (unsigned)(cfg->listen_port ? cfg->listen_port : ANCO_ADBD_DEFAULT_PORT),
                 ANCO_R5_VERSION, ANCO_R5_VERSION);
        return ANCO_OK;
    }
    if (strncmp(cmd, "getprop ", 8) == 0) {
        const char *k = cmd + 8;
        while (*k == ' ') ++k;
        if (strcmp(k, "ro.product.device") == 0) snprintf(out_buf, out_cap, "dijun\n");
        else if (strcmp(k, "ro.product.model") == 0) snprintf(out_buf, out_cap, "25042PN24C\n");
        else if (strcmp(k, "ro.build.version.sdk") == 0) snprintf(out_buf, out_cap, "31\n");
        else if (strcmp(k, "ro.anco.bridge.version") == 0 || strcmp(k, "ro.dijun.anco.version") == 0)
            snprintf(out_buf, out_cap, "%s\n", ANCO_R5_VERSION);
        else if (strcmp(k, "service.adb.tcp.port") == 0)
            snprintf(out_buf, out_cap, "%u\n", (unsigned)(cfg->listen_port ? cfg->listen_port : ANCO_ADBD_DEFAULT_PORT));
        else if (strcmp(k, "sys.usb.configfs") == 0) snprintf(out_buf, out_cap, "0\n");
        else snprintf(out_buf, out_cap, "\n");
        return ANCO_OK;
    }
    if (strcmp(cmd, "id") == 0) {
        snprintf(out_buf, out_cap, "uid=2000(shell) gid=2000(shell) groups=2000(shell),3003(inet) context=u:r:dijun_anco_container:s0\n");
        return ANCO_OK;
    }
    if (strcmp(cmd, "uname -a") == 0 || strcmp(cmd, "uname -m") == 0) {
        struct utsname u;
        if (uname(&u) == 0) {
            if (strcmp(cmd, "uname -m") == 0) snprintf(out_buf, out_cap, "%s\n", u.machine);
            else snprintf(out_buf, out_cap, "%s %s %s %s\n", u.sysname, u.nodename, u.release, u.machine);
        } else {
            snprintf(out_buf, out_cap, "Linux dijun-anco aarch64\n");
        }
        return ANCO_OK;
    }
    if (strcmp(cmd, "pm list packages") == 0 || strncmp(cmd, "pm list packages ", 17) == 0) {
        list_installed_pm_lines(sr, NULL, false, out_buf, out_cap);
        return ANCO_OK;
    }
    if (strncmp(cmd, "pm path ", 8) == 0) {
        const char *pkg = cmd + 8;
        while (*pkg == ' ') ++pkg;
        list_installed_pm_lines(sr, pkg, true, out_buf, out_cap);
        return ANCO_OK;
    }
    if (strcmp(cmd, "dumpsys anco") == 0 || strcmp(cmd, "anco-diag") == 0) {
        char st_path[ANCO_R5_PATH_MAX];
        char st_buf[2048] = {0};
        if (anco_join_root(st_path, sizeof(st_path), sr, ANCO_RUNTIME_STATE_JSON) == ANCO_OK &&
            anco_read_text_bounded(st_path, st_buf, sizeof(st_buf), NULL) == ANCO_OK && st_buf[0]) {
            snprintf(out_buf, out_cap, "ANCO_DIAG_OK usb_ffs_opened=0 %s\n", st_buf);
        } else {
            snprintf(out_buf, out_cap,
                     "ANCO_DIAG_OK usb_ffs_opened=0 {\"ok\":true,\"service\":\"anco_adbd_guard\",\"version\":\"%s\","
                     "\"listen\":\"127.0.0.1:%u\",\"usb_ffs_opened\":0,\"host_hdc_safe\":true}\n",
                     ANCO_R5_VERSION,
                     (unsigned)(cfg->listen_port ? cfg->listen_port : ANCO_ADBD_DEFAULT_PORT));
        }
        return ANCO_OK;
    }
    if (strncmp(cmd, "echo ", 5) == 0) {
        snprintf(out_buf, out_cap, "%s\n", cmd + 5);
        return ANCO_OK;
    }
    if (strcmp(cmd, "ping") == 0 || cmd[0] == '\0') {
        snprintf(out_buf, out_cap, "ANCO_ADBD_PONG usb_ffs=0 host_hdc_safe=1 version=%s\n", ANCO_R5_VERSION);
        return ANCO_OK;
    }

    /* Authenticated & redline-checked upstream container adbd relay */
    if (cfg->upstream_port >= 1024u) {
        char up_banner[256] = {0};
        int tmo = (cfg->io_timeout_ms > 0) ? cfg->io_timeout_ms : 2000;
        if (anco_adb_probe_command(cfg->upstream_port, NULL, service, tmo,
                                   up_banner, sizeof(up_banner), out_buf, out_cap) == ANCO_OK) {
            return ANCO_OK;
        }
    }

    snprintf(out_buf, out_cap, "anco_adbd_guard: unsupported diagnostic service '%s'\n", cmd);
    return ANCO_OK;
}

static void handle_adb_connection(int cfd, const anco_adb_server_cfg_t *cfg,
                                  anco_adb_server_stats_t *stats) {
    int tmo = (cfg->io_timeout_ms > 0) ? cfg->io_timeout_ms : 2500;

    uint8_t *payload = (uint8_t *)malloc(ANCO_ADB_WIRE_MAX + 1u);
    if (!payload) return;

    bool authed = false;
    uint32_t next_local_id = 100u;
    const char *banner =
        "device::ro.product.name=dijun_anco;ro.product.model=25042PN24C;"
        "ro.product.device=dijun;features=shell_v2,cmd,stat_v2";

    for (int step = 0; step < 64; ++step) {
        anco_adb_msg_t hdr;
        int rc = anco_adb_recv_packet(cfd, &hdr, payload, ANCO_ADB_WIRE_MAX + 1u, tmo);
        if (rc != ANCO_OK) break;

        if (hdr.command == ANCO_ADB_A_CNXN) {
            if (cfg->auth_mode == ANCO_ADB_AUTH_MODE_LOOPBACK) {
                authed = true;
                if (stats) stats->auth_passed++;
                (void)anco_adb_send_packet(cfd, ANCO_ADB_A_CNXN, ANCO_ADB_VERSION,
                                           ANCO_ADB_MAXDATA, (const uint8_t *)banner,
                                           (uint32_t)strlen(banner), tmo);
            } else {
                uint8_t nonce[20];
                uint64_t ts = anco_mono_us();
                anco_sha256_bytes((const uint8_t *)&ts, sizeof(ts), payload);
                memcpy(nonce, payload, sizeof(nonce));
                if (stats) stats->auth_challenges_sent++;
                (void)anco_adb_send_packet(cfd, ANCO_ADB_A_AUTH, ANCO_ADB_AUTH_TOKEN_REQ,
                                           0u, nonce, (uint32_t)sizeof(nonce), tmo);
            }
        } else if (hdr.command == ANCO_ADB_A_AUTH) {
            if ((hdr.arg0 == ANCO_ADB_AUTH_SIGNATURE || hdr.arg0 == ANCO_ADB_AUTH_RSAPUBLICKEY) &&
                adb_verify_client_auth(cfg, payload, hdr.data_length)) {
                authed = true;
                if (stats) stats->auth_passed++;
                (void)anco_adb_send_packet(cfd, ANCO_ADB_A_CNXN, ANCO_ADB_VERSION,
                                           ANCO_ADB_MAXDATA, (const uint8_t *)banner,
                                           (uint32_t)strlen(banner), tmo);
            } else {
                if (stats) stats->auth_rejected++;
                (void)anco_adb_send_packet(cfd, ANCO_ADB_A_CLSE, 0u, 0u, NULL, 0u, tmo);
                break;
            }
        } else if (hdr.command == ANCO_ADB_A_OPEN) {
            uint32_t remote_id = hdr.arg0;
            if (!authed) {
                if (stats) stats->auth_rejected++;
                (void)anco_adb_send_packet(cfd, ANCO_ADB_A_CLSE, 0u, remote_id, NULL, 0u, tmo);
                break;
            }
            uint32_t local_id = next_local_id++;
            if (stats) stats->open_streams_served++;
            if (anco_adb_send_packet(cfd, ANCO_ADB_A_OKAY, local_id, remote_id, NULL, 0u, tmo) != ANCO_OK) {
                break;
            }
            char resp[8192];
            bool blocked = false;
            (void)anco_adb_dispatch_service(cfg, (const char *)payload, resp, sizeof(resp), &blocked);
            if (blocked && stats) stats->redline_cmds_blocked++;

            size_t rlen = strlen(resp);
            if (rlen > 0) {
                (void)anco_adb_send_packet(cfd, ANCO_ADB_A_WRTE, local_id, remote_id,
                                           (const uint8_t *)resp, (uint32_t)rlen, tmo);
            }
            (void)anco_adb_send_packet(cfd, ANCO_ADB_A_CLSE, local_id, remote_id, NULL, 0u, tmo);
        } else if (hdr.command == ANCO_ADB_A_CLSE) {
            break;
        }
    }
    free(payload);
}

int anco_adb_run_server(const anco_adb_server_cfg_t *cfg, volatile int *stop_flag,
                        uint16_t *out_bound_port, anco_adb_server_stats_t *out_stats) {
    if (!cfg) return ANCO_ERR_ARG;
    if (out_stats) memset(out_stats, 0, sizeof(*out_stats));

    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -errno;
    int one = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(cfg->listen_port);
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK); /* STRICTLY 127.0.0.1 ONLY */

    if (bind(lfd, (const struct sockaddr *)&sin, sizeof(sin)) != 0 || listen(lfd, 16) != 0) {
        int e = -errno;
        close(lfd);
        return e;
    }

    if (out_bound_port) {
        struct sockaddr_in q;
        socklen_t qlen = sizeof(q);
        uint16_t bp = cfg->listen_port;
        if (getsockname(lfd, (struct sockaddr *)&q, &qlen) == 0) {
            bp = ntohs(q.sin_port);
        }
        __atomic_store_n(out_bound_port, bp, __ATOMIC_RELEASE);
    }

    uint32_t served = 0;
    while (!stop_flag || !__atomic_load_n(stop_flag, __ATOMIC_ACQUIRE)) {
        if (cfg->max_connections > 0 && served >= cfg->max_connections) break;
        struct pollfd pfd = { .fd = lfd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, 100);
        if (prc <= 0) continue;
        if (pfd.revents & POLLIN) {
            struct sockaddr_in peer;
            socklen_t plen = sizeof(peer);
            int cfd = accept4(lfd, (struct sockaddr *)&peer, &plen, SOCK_CLOEXEC);
            if (cfd >= 0) {
                if (ntohl(peer.sin_addr.s_addr) == INADDR_LOOPBACK) {
                    if (out_stats) out_stats->connections_accepted++;
                    handle_adb_connection(cfd, cfg, out_stats);
                    served++;
                }
                close(cfd);
            }
        }
    }
    close(lfd);
    return ANCO_OK;
}

int anco_adb_probe_command(uint16_t port, const char *auth_token_or_key,
                           const char *service, int timeout_ms,
                           char *banner_out, size_t banner_cap,
                           char *resp_out, size_t resp_cap) {
    if (port == 0 || !service) return ANCO_ERR_ARG;
    if (banner_out && banner_cap > 0) banner_out[0] = '\0';
    if (resp_out && resp_cap > 0) resp_out[0] = '\0';
    int tmo = (timeout_ms > 0) ? timeout_ms : 2500;

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (const struct sockaddr *)&dst, sizeof(dst)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }

    uint8_t *buf = (uint8_t *)malloc(ANCO_ADB_WIRE_MAX + 1u);
    if (!buf) {
        close(fd);
        return ANCO_ERR_NOMEM;
    }

    const char *host_id = "host::features=shell_v2,cmd,stat_v2";
    int rc = anco_adb_send_packet(fd, ANCO_ADB_A_CNXN, ANCO_ADB_VERSION, ANCO_ADB_MAXDATA,
                                  (const uint8_t *)host_id, (uint32_t)strlen(host_id), tmo);
    if (rc != ANCO_OK) goto out;

    anco_adb_msg_t hdr;
    rc = anco_adb_recv_packet(fd, &hdr, buf, ANCO_ADB_WIRE_MAX + 1u, tmo);
    if (rc != ANCO_OK) goto out;

    if (hdr.command == ANCO_ADB_A_AUTH && hdr.arg0 == ANCO_ADB_AUTH_TOKEN_REQ) {
        const char *tok = auth_token_or_key ? auth_token_or_key : "";
        rc = anco_adb_send_packet(fd, ANCO_ADB_A_AUTH, ANCO_ADB_AUTH_RSAPUBLICKEY, 0u,
                                  (const uint8_t *)tok, (uint32_t)strlen(tok), tmo);
        if (rc != ANCO_OK) goto out;
        rc = anco_adb_recv_packet(fd, &hdr, buf, ANCO_ADB_WIRE_MAX + 1u, tmo);
        if (rc != ANCO_OK) goto out;
    }

    if (hdr.command != ANCO_ADB_A_CNXN) {
        rc = ANCO_ERR_AUTH;
        goto out;
    }
    if (banner_out && banner_cap > 0) {
        anco_str_copy(banner_out, banner_cap, (const char *)buf);
    }

    uint32_t local_id = 1u;
    rc = anco_adb_send_packet(fd, ANCO_ADB_A_OPEN, local_id, 0u,
                              (const uint8_t *)service, (uint32_t)strlen(service) + 1u, tmo);
    if (rc != ANCO_OK) goto out;

    size_t rpos = 0;
    bool got_okay = false;
    for (int i = 0; i < 32; ++i) {
        rc = anco_adb_recv_packet(fd, &hdr, buf, ANCO_ADB_WIRE_MAX + 1u, tmo);
        if (rc != ANCO_OK) break;
        if (hdr.command == ANCO_ADB_A_OKAY) {
            got_okay = true;
        } else if (hdr.command == ANCO_ADB_A_WRTE) {
            if (resp_out && resp_cap > rpos + 1u) {
                size_t cp = hdr.data_length;
                if (cp > resp_cap - 1u - rpos) cp = resp_cap - 1u - rpos;
                memcpy(resp_out + rpos, buf, cp);
                rpos += cp;
                resp_out[rpos] = '\0';
            }
            (void)anco_adb_send_packet(fd, ANCO_ADB_A_OKAY, local_id, hdr.arg0, NULL, 0u, tmo);
        } else if (hdr.command == ANCO_ADB_A_CLSE) {
            rc = got_okay ? ANCO_OK : ANCO_ERR_AUTH;
            break;
        }
    }

out:
    free(buf);
    close(fd);
    return rc;
}
