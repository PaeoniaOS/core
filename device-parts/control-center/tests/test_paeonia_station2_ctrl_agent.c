/* SPDX-License-Identifier: Apache-2.0
 * test_paeonia_station2_ctrl_agent.c - Offline test suite for DIJUN_OP_INSTALL_PKG
 * directory allowlist validation and --in vs --in-dir execv forwarding.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_ctrl_agent.h"
#include "dijun_log_ipc.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] line %d: %s\n", __LINE__, (msg)); } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') n++;
    }
    closedir(d);
    return n > 0 ? (n - 1) : 0;
}

static int write_str(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t len = strlen(s), off = 0U;
    while (off < len) {
        ssize_t w = write(fd, s + off, len - off);
        if (w <= 0) { close(fd); return -1; }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static void clean_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISLNK(st.st_mode) && S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            char sub[1024];
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                if (snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name) < (int)sizeof(sub)) {
                    clean_tree(sub);
                }
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static void *srv_thread(void *arg) {
    (void)dijun_ctrl_server_run((dijun_ctrl_server_t *)arg);
    return NULL;
}

static int send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        ssize_t w = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else return -1;
    }
    return 0;
}

static int recv_all(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        ssize_t r = recv(fd, p + off, len - off, 0);
        if (r > 0) off += (size_t)r;
        else if (r < 0 && errno == EINTR) continue;
        else return -1;
    }
    return 0;
}

static int ipc_stage_commit(const char *sock_path, const char *mode,
                            const char *const *names, const char *const *payloads, size_t count,
                            char *resp_out, size_t resp_cap, int32_t *status_out) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    uint64_t total = 0ULL;
    for (size_t i = 0U; i < count; ++i) total += (uint64_t)strlen(payloads[i]);

    dijun_ipc_hdr_t h;
    char req[256], rb[2048];
    int n = snprintf(req, sizeof(req), "file_count=%zu\ntotal_bytes=%llu\nmode=%s\n",
                     count, (unsigned long long)total, mode);
    if (n <= 0) { close(fd); return -EINVAL; }

    int rc = -1;
    memset(&h, 0, sizeof(h));
    h.magic = DIJUN_IPC_MAGIC;
    h.version = DIJUN_IPC_VERSION;
    h.opcode = DIJUN_OP_STAGE_PKG_BEGIN;
    h.payload_len = (uint32_t)n;
    if (send_all(fd, &h, sizeof(h)) != 0 || send_all(fd, req, h.payload_len) != 0 ||
        recv_all(fd, &h, sizeof(h)) != 0 || h.payload_len >= sizeof(rb) ||
        (h.payload_len > 0U && recv_all(fd, rb, h.payload_len) != 0) || h.status != 0) {
        goto done;
    }
    for (size_t i = 0U; i < count; ++i) {
        uint32_t plen = (uint32_t)strlen(payloads[i]);
        n = snprintf(req, sizeof(req), "name=%s\nsize=%u\n", names[i], plen);
        if (n <= 0) goto done;
        memset(&h, 0, sizeof(h));
        h.magic = DIJUN_IPC_MAGIC;
        h.version = DIJUN_IPC_VERSION;
        h.opcode = DIJUN_OP_STAGE_PKG_FILE;
        h.payload_len = (uint32_t)n;
        if (send_all(fd, &h, sizeof(h)) != 0 || send_all(fd, req, h.payload_len) != 0 ||
            recv_all(fd, &h, sizeof(h)) != 0 || h.payload_len >= sizeof(rb) ||
            (h.payload_len > 0U && recv_all(fd, rb, h.payload_len) != 0) || h.status != 0) {
            goto done;
        }
        memset(&h, 0, sizeof(h));
        h.magic = DIJUN_IPC_MAGIC;
        h.version = DIJUN_IPC_VERSION;
        h.opcode = DIJUN_OP_STAGE_PKG_CHUNK;
        h.payload_len = plen;
        if (send_all(fd, &h, sizeof(h)) != 0 || send_all(fd, payloads[i], plen) != 0 ||
            recv_all(fd, &h, sizeof(h)) != 0 || h.payload_len >= sizeof(rb) ||
            (h.payload_len > 0U && recv_all(fd, rb, h.payload_len) != 0) || h.status != 0) {
            goto done;
        }
    }
    memset(&h, 0, sizeof(h));
    h.magic = DIJUN_IPC_MAGIC;
    h.version = DIJUN_IPC_VERSION;
    h.opcode = DIJUN_OP_STAGE_PKG_COMMIT;
    h.payload_len = 0U;
    if (send_all(fd, &h, sizeof(h)) == 0 && recv_all(fd, &h, sizeof(h)) == 0 &&
        h.payload_len < resp_cap) {
        if (status_out) *status_out = h.status;
        if (h.payload_len == 0U || recv_all(fd, resp_out, h.payload_len) == 0) {
            resp_out[h.payload_len] = '\0';
            rc = 0;
        }
    }
done:
    close(fd);
    return rc;
}

static int count_dir_entries_simple(const char *dir_path) {
    DIR *d = opendir(dir_path);
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        n++;
    }
    closedir(d);
    return n;
}

static int ipc_install(const char *sock_path, const char *req_path,
                       char *resp_out, size_t resp_cap, int32_t *status_out) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    dijun_ipc_hdr_t h;
    memset(&h, 0, sizeof(h));
    h.magic = DIJUN_IPC_MAGIC;
    h.version = DIJUN_IPC_VERSION;
    h.opcode = DIJUN_OP_INSTALL_PKG;
    h.payload_len = (uint32_t)strlen(req_path);
    int rc = -1;
    if (send_all(fd, &h, sizeof(h)) == 0 &&
        send_all(fd, req_path, h.payload_len) == 0 &&
        recv_all(fd, &h, sizeof(h)) == 0 &&
        h.payload_len < resp_cap) {
        if (status_out) *status_out = h.status;
        if (h.payload_len == 0U || recv_all(fd, resp_out, h.payload_len) == 0) {
            resp_out[h.payload_len] = '\0';
            rc = 0;
        }
    }
    close(fd);
    return rc;
}

int main(void) {
    const char *base_tmp = getenv("DIJUN_TEST_TMP");
    if (!base_tmp || !base_tmp[0]) base_tmp = getenv("TMPDIR");
    if (!base_tmp || base_tmp[0] != '/') return 2;

    int fd_before = count_open_fds();
    char root_tmpl[90];
    if (strlen(base_tmp) > 76U) return 2;
    snprintf(root_tmpl, sizeof(root_tmpl), "%s/st2c_XXXXXX", base_tmp);
    char *root = mkdtemp(root_tmpl);
    CHK(root != NULL, "mkdtemp root");
    if (!root) return 1;

    char allow[128], outside[128], good_dir[160], good_hap[160], sym_dir[160];
    char bad_sym[160], bad_sub[160], bad_fifo[160], bad_empty[160], bad_65[160];
    char mid_out_sym[160], mid_in_sym[160], parent_ok[160], nested_bundle[192], leaf_fifo[160];
    char sock_p[108], mock_bin[128], vdir[128], pbuf[512], err[160];
    snprintf(allow, sizeof(allow), "%s/a", root);
    snprintf(outside, sizeof(outside), "%s/o", root);
    snprintf(vdir, sizeof(vdir), "%s/v", root);
    snprintf(good_dir, sizeof(good_dir), "%s/bundle_a", allow);
    snprintf(good_hap, sizeof(good_hap), "%s/single.hap", allow);
    snprintf(sym_dir, sizeof(sym_dir), "%s/sym_bundle", allow);
    snprintf(bad_sym, sizeof(bad_sym), "%s/bad_sym", allow);
    snprintf(bad_sub, sizeof(bad_sub), "%s/bad_sub", allow);
    snprintf(bad_fifo, sizeof(bad_fifo), "%s/bad_fifo", allow);
    snprintf(bad_empty, sizeof(bad_empty), "%s/bad_empty", allow);
    snprintf(bad_65, sizeof(bad_65), "%s/bad_65", allow);
    snprintf(mid_out_sym, sizeof(mid_out_sym), "%s/mid_out_sym", allow);
    snprintf(mid_in_sym, sizeof(mid_in_sym), "%s/mid_in_sym", allow);
    snprintf(parent_ok, sizeof(parent_ok), "%s/parent_ok", allow);
    snprintf(nested_bundle, sizeof(nested_bundle), "%s/child_bundle", parent_ok);
    snprintf(leaf_fifo, sizeof(leaf_fifo), "%s/leaf_fifo.hap", allow);
    snprintf(sock_p, sizeof(sock_p), "%s/c.sock", root);
    snprintf(mock_bin, sizeof(mock_bin), "%s/m.sh", root);

    CHK(mkdir(allow, 0755) == 0 && mkdir(outside, 0755) == 0 && mkdir(vdir, 0755) == 0, "mkdir base");
    CHK(mkdir(good_dir, 0755) == 0 && mkdir(bad_sym, 0755) == 0 &&
        mkdir(bad_sub, 0755) == 0 && mkdir(bad_fifo, 0755) == 0 &&
        mkdir(bad_empty, 0755) == 0 && mkdir(bad_65, 0755) == 0 &&
        mkdir(parent_ok, 0755) == 0 && mkdir(nested_bundle, 0755) == 0, "mkdir test dirs");

    char fp[512];
    CHK(write_str(good_hap, "012345678901234567890123456789") == 0, "write good_hap");
    snprintf(fp, sizeof(fp), "%s/entry.hap", good_dir);
    CHK(write_str(fp, "012345678901234567890123456789") == 0, "write good_dir/entry.hap");
    snprintf(fp, sizeof(fp), "%s/feat.hsp", good_dir);
    CHK(write_str(fp, "012345678901234567890123456789") == 0, "write good_dir/feat.hsp");
    snprintf(fp, sizeof(fp), "%s/entry.hap", nested_bundle);
    CHK(write_str(fp, "012345678901234567890123456789") == 0, "write nested_bundle/entry.hap");

    CHK(symlink(good_dir, sym_dir) == 0, "symlink dir");
    CHK(symlink(outside, mid_out_sym) == 0, "intermediate symlink to outside");
    CHK(symlink(parent_ok, mid_in_sym) == 0, "intermediate symlink to inside");
    CHK(mkfifo(leaf_fifo, 0644) == 0, "writerless leaf fifo");
    snprintf(fp, sizeof(fp), "%s/link.hap", bad_sym);
    CHK(symlink(good_hap, fp) == 0, "symlink inside dir");
    snprintf(fp, sizeof(fp), "%s/nested", bad_sub);
    CHK(mkdir(fp, 0755) == 0, "nested subdir");
    snprintf(fp, sizeof(fp), "%s/f.hap", bad_fifo);
    CHK(mkfifo(fp, 0644) == 0, "fifo inside dir");
    for (int i = 0; i < 65; ++i) {
        snprintf(fp, sizeof(fp), "%s/m_%02d.hap", bad_65, i);
        CHK(write_str(fp, "012345678901234567890123456789") == 0, "write bad_65 file");
    }
    snprintf(fp, sizeof(fp), "%s/entry.hap", outside);
    CHK(write_str(fp, "012345678901234567890123456789") == 0, "write outside/entry.hap");

    dijun_ctrl_cfg_t cfg;
    dijun_ctrl_cfg_defaults(&cfg);
    snprintf(cfg.vendor_dir, sizeof(cfg.vendor_dir), "%s", vdir);
    snprintf(cfg.pkg_allowed_root, sizeof(cfg.pkg_allowed_root), "%s", allow);

    CHK(dijun_ctrl_resolve_pkg_path(&cfg, good_hap, pbuf, sizeof(pbuf), err, sizeof(err)) == 0,
        "regular .hap accepted");
    CHK(dijun_ctrl_resolve_pkg_path(&cfg, good_dir, pbuf, sizeof(pbuf), err, sizeof(err)) == 0,
        "valid staging dir accepted");
    char good_dir_slash[260];
    snprintf(good_dir_slash, sizeof(good_dir_slash), "%s/", good_dir);
    CHK(dijun_ctrl_resolve_pkg_path(&cfg, good_dir_slash, pbuf, sizeof(pbuf), err, sizeof(err)) == 0,
        "valid staging dir with trailing slash accepted");
    CHK(dijun_ctrl_resolve_pkg_path(&cfg, allow, pbuf, sizeof(pbuf), err, sizeof(err)) == -EACCES,
        "allowed root dir itself rejected -EACCES");
    CHK(dijun_ctrl_resolve_pkg_path(&cfg, outside, pbuf, sizeof(pbuf), err, sizeof(err)) == -EACCES,
        "outside dir rejected -EACCES");
    CHK(dijun_ctrl_resolve_pkg_path(&cfg, sym_dir, pbuf, sizeof(pbuf), err, sizeof(err)) == -ELOOP,
        "symlinked dir rejected -ELOOP");
    CHK(dijun_ctrl_resolve_pkg_path(&cfg, bad_sym, pbuf, sizeof(pbuf), err, sizeof(err)) == -ELOOP,
        "dir containing symlink rejected -ELOOP");
    CHK(dijun_ctrl_resolve_pkg_path(&cfg, bad_sub, pbuf, sizeof(pbuf), err, sizeof(err)) == -EINVAL,
        "dir containing subdir rejected -EINVAL");
    CHK(dijun_ctrl_resolve_pkg_path(&cfg, bad_fifo, pbuf, sizeof(pbuf), err, sizeof(err)) == -EINVAL,
        "dir containing FIFO rejected -EINVAL");
    CHK(dijun_ctrl_resolve_pkg_path(&cfg, bad_empty, pbuf, sizeof(pbuf), err, sizeof(err)) == -EINVAL,
        "empty dir rejected -EINVAL");
    CHK(dijun_ctrl_resolve_pkg_path(&cfg, bad_65, pbuf, sizeof(pbuf), err, sizeof(err)) == -EINVAL,
        "dir with 65 modules rejected -EINVAL");
    char trav[280];
    snprintf(trav, sizeof(trav), "%s/bundle_a/../bundle_a", allow);
    CHK(dijun_ctrl_resolve_pkg_path(&cfg, trav, pbuf, sizeof(pbuf), err, sizeof(err)) == -EACCES,
        "dotdot traversal rejected -EACCES");

    /* P0-1: intermediate symlink escape, empty/dot segments, FIFO leaf, and pinned-fd TOCTOU immunity */
    char mid_out_file[220], mid_in_dir[220], empty_seg[220], dot_seg[220];
    snprintf(mid_out_file, sizeof(mid_out_file), "%s/entry.hap", mid_out_sym);
    snprintf(mid_in_dir, sizeof(mid_in_dir), "%s/child_bundle", mid_in_sym);
    snprintf(empty_seg, sizeof(empty_seg), "%s//single.hap", allow);
    snprintf(dot_seg, sizeof(dot_seg), "%s/./single.hap", allow);

    int is_dir = -1, pfd = -1;
    CHK(dijun_ctrl_resolve_pkg_path_pinned(&cfg, mid_out_file, pbuf, sizeof(pbuf), &is_dir, &pfd, err, sizeof(err)) == -ELOOP &&
        pfd == -1, "intermediate parent symlink escaping allowlist rejected -ELOOP");
    CHK(dijun_ctrl_resolve_pkg_path_pinned(&cfg, mid_in_dir, pbuf, sizeof(pbuf), &is_dir, &pfd, err, sizeof(err)) == -ELOOP &&
        pfd == -1, "intermediate parent symlink inside allowlist rejected -ELOOP");
    CHK(dijun_ctrl_resolve_pkg_path_pinned(&cfg, empty_seg, pbuf, sizeof(pbuf), &is_dir, &pfd, err, sizeof(err)) == -EINVAL &&
        pfd == -1, "empty path segment rejected -EINVAL");
    CHK(dijun_ctrl_resolve_pkg_path_pinned(&cfg, dot_seg, pbuf, sizeof(pbuf), &is_dir, &pfd, err, sizeof(err)) == -EINVAL &&
        pfd == -1, "dot path segment rejected -EINVAL");
    CHK(dijun_ctrl_resolve_pkg_path_pinned(&cfg, leaf_fifo, pbuf, sizeof(pbuf), &is_dir, &pfd, err, sizeof(err)) == -ELOOP &&
        pfd == -1, "writerless FIFO leaf rejected -ELOOP without blocking");
    CHK(dijun_ctrl_resolve_pkg_path_pinned(&cfg, nested_bundle, pbuf, sizeof(pbuf), &is_dir, &pfd, err, sizeof(err)) == 0 &&
        is_dir == 1 && pfd >= 0, "legitimate nested real directory accepted and pinned");
    if (pfd >= 0) { close(pfd); pfd = -1; }

    /* Prove zero TOCTOU on pinned regular file fd after path replacement with symlink to outside */
    char toctou_hap[192], toctou_bak[192], out_hap[192];
    snprintf(toctou_hap, sizeof(toctou_hap), "%s/toctou.hap", allow);
    snprintf(toctou_bak, sizeof(toctou_bak), "%s/toctou.hap.moved", root);
    snprintf(out_hap, sizeof(out_hap), "%s/entry.hap", outside);
    CHK(write_str(toctou_hap, "PINNED_ORIGINAL_PAYLOAD_123456") == 0, "write toctou_hap");
    CHK(dijun_ctrl_resolve_pkg_path_pinned(&cfg, toctou_hap, pbuf, sizeof(pbuf), &is_dir, &pfd, err, sizeof(err)) == 0 &&
        is_dir == 0 && pfd >= 0, "pin toctou_hap");
    if (pfd >= 0) {
        CHK(unlink(toctou_hap) == 0 && symlink(out_hap, toctou_hap) == 0, "swap file with outside symlink");
        char rbuf[64] = "";
        ssize_t rn = pread(pfd, rbuf, sizeof(rbuf) - 1U, 0);
        CHK(rn == 30 && strcmp(rbuf, "PINNED_ORIGINAL_PAYLOAD_123456") == 0,
            "pinned regular file fd reads original inode after path swap");
        close(pfd);
        pfd = -1;
        (void)unlink(toctou_hap);
    }

    /* Prove zero TOCTOU on pinned directory fd after directory rename+symlink swap */
    char toctou_dir[192];
    snprintf(toctou_dir, sizeof(toctou_dir), "%s/toctou_dir", allow);
    CHK(mkdir(toctou_dir, 0755) == 0, "mkdir toctou_dir");
    snprintf(fp, sizeof(fp), "%s/orig.hap", toctou_dir);
    CHK(write_str(fp, "ORIG_DIR_MOD_01234567890123456") == 0, "write toctou_dir/orig.hap");
    CHK(dijun_ctrl_resolve_pkg_path_pinned(&cfg, toctou_dir, pbuf, sizeof(pbuf), &is_dir, &pfd, err, sizeof(err)) == 0 &&
        is_dir == 1 && pfd >= 0, "pin toctou_dir");
    if (pfd >= 0) {
        CHK(rename(toctou_dir, toctou_bak) == 0 && symlink(outside, toctou_dir) == 0,
            "swap dir with outside symlink");
        int mfd = openat(pfd, "orig.hap", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        char rbuf[64] = "";
        ssize_t rn = (mfd >= 0) ? pread(mfd, rbuf, sizeof(rbuf) - 1U, 0) : -1;
        CHK(mfd >= 0 && rn == 30 && strcmp(rbuf, "ORIG_DIR_MOD_01234567890123456") == 0,
            "pinned dir fd opens original module after path swap");
        if (mfd >= 0) close(mfd);
        close(pfd);
        pfd = -1;
        (void)unlink(toctou_dir);
        clean_tree(toctou_bak);
    }

    /* End-to-end IPC forwarding verification (--in-fd 3 vs --in-dir-fd 3) */
    CHK(write_str(mock_bin,
                  "#!/bin/sh\n"
                  "if [ \"$1\" = \"--in-fd\" ] && [ \"$2\" = \"3\" ]; then\n"
                  "  DATA=$(cat <&3)\n"
                  "  LEAK=$( [ -n \"$GUARD_FD\" ] && [ -e \"/proc/self/fd/$GUARD_FD\" ] && echo 1 || echo 0 )\n"
                  "  printf 'ARGV:%s|%s|REG:%s|LEAK:%s\\n' \"$1\" \"$2\" \"$DATA\" \"$LEAK\"\n"
                  "  case \"$DATA\" in *FAIL_NOW*) exit 7;; esac\n"
                  "  exit 0\n"
                  "elif [ \"$1\" = \"--in-dir-fd\" ] && [ \"$2\" = \"3\" ]; then\n"
                  "  CNT=$(ls -1 /proc/self/fd/3 2>/dev/null | wc -l | tr -d ' ')\n"
                  "  LEAK=$( [ -n \"$GUARD_FD\" ] && [ -e \"/proc/self/fd/$GUARD_FD\" ] && echo 1 || echo 0 )\n"
                  "  printf 'ARGV:%s|%s|DIRCNT:%s|LEAK:%s\\n' \"$1\" \"$2\" \"$CNT\" \"$LEAK\"\n"
                  "  if grep -q FAIL_NOW /proc/self/fd/3/* 2>/dev/null; then exit 7; fi\n"
                  "  exit 0\n"
                  "fi\n"
                  "printf 'BAD_ARGV:%s|%s\\n' \"$1\" \"$2\"\n"
                  "exit 9\n") == 0 &&
        chmod(mock_bin, 0755) == 0, "write mock installer");
    char stage_root[128];
    snprintf(stage_root, sizeof(stage_root), "%s/s", root);
    CHK(mkdir(stage_root, 0755) == 0, "mkdir stage_root");
    snprintf(cfg.pkg_stage_root, sizeof(cfg.pkg_stage_root), "%s", stage_root);
    snprintf(cfg.pkg_installer_bin, sizeof(cfg.pkg_installer_bin), "%s", mock_bin);
    cfg.idle_timeout_ms = 5000U;
    cfg.policy.allow_root_uid = 1;
    cfg.policy.has_explicit_uid = 1;
    cfg.policy.explicit_uid = getuid();
    cfg.policy.require_cmdline_for_explicit = 0;
    cfg.policy.require_peersec = 0;

    int lfd = dijun_ctrl_bind_unix_socket(sock_p, 0660);
    CHK(lfd >= 0, "bind ctrl socket");
    dijun_ctrl_server_t *srv = dijun_ctrl_server_create(&cfg, lfd, 1);
    CHK(srv != NULL, "create ctrl server");
    pthread_t th;
    CHK(pthread_create(&th, NULL, srv_thread, srv) == 0, "start ctrl server thread");

    int guard_fd = open(good_hap, O_RDONLY | O_CLOEXEC);
    CHK(guard_fd > 3, "open O_CLOEXEC guard fd (>3)");
    if (guard_fd > 3) {
        char gbuf[32];
        snprintf(gbuf, sizeof(gbuf), "%d", guard_fd);
        setenv("GUARD_FD", gbuf, 1);
    }

    char resp[2048] = "";
    int32_t st = -1;
    CHK(ipc_install(sock_p, good_hap, resp, sizeof(resp), &st) == 0 && st == 0 &&
        strstr(resp, "ARGV:--in-fd|3|REG:012345678901234567890123456789|LEAK:0") != NULL,
        "IPC regular file forwards pinned --in-fd 3 with zero extra fd leak");
    resp[0] = '\0'; st = -1;
    CHK(ipc_install(sock_p, good_dir, resp, sizeof(resp), &st) == 0 && st == 0 &&
        strstr(resp, "ARGV:--in-dir-fd|3|DIRCNT:2|LEAK:0") != NULL,
        "IPC directory forwards pinned --in-dir-fd 3 with 2 entries and zero extra fd leak");

    /* P0-D1: STAGE_PKG_COMMIT without hooks MUST pin fd & pass --in-fd 3 / --in-dir-fd 3 */
    {
        const char *one_names[1] = { "staged_one.hap" };
        const char *one_data[1] = { "012345678901234567890123456789" };
        resp[0] = '\0'; st = -1;
        CHK(ipc_stage_commit(sock_p, "single", one_names, one_data, 1U, resp, sizeof(resp), &st) == 0 &&
            st == 0 &&
            strstr(resp, "ARGV:--in-fd|3|REG:012345678901234567890123456789|LEAK:0") != NULL &&
            count_dir_entries_simple(stage_root) == 0,
            "STAGE_PKG_COMMIT single file (no hook) forwards pinned --in-fd 3, LEAK:0, cleaned");

        const char *multi_names[2] = { "entry.hap", "feat.hsp" };
        const char *multi_data[2] = { "012345678901234567890123456789", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123" };
        resp[0] = '\0'; st = -1;
        CHK(ipc_stage_commit(sock_p, "indir", multi_names, multi_data, 2U, resp, sizeof(resp), &st) == 0 &&
            st == 0 &&
            strstr(resp, "ARGV:--in-dir-fd|3|DIRCNT:2|LEAK:0") != NULL &&
            count_dir_entries_simple(stage_root) == 0,
            "STAGE_PKG_COMMIT multi-module (no hook) forwards pinned --in-dir-fd 3, DIRCNT:2, LEAK:0, cleaned");

        const char *one_indir_names[1] = { "solo.hap" };
        const char *one_indir_data[1] = { "012345678901234567890123456789" };
        resp[0] = '\0'; st = -1;
        CHK(ipc_stage_commit(sock_p, "indir", one_indir_names, one_indir_data, 1U, resp, sizeof(resp), &st) == 0 &&
            st == 0 &&
            strstr(resp, "ARGV:--in-dir-fd|3|DIRCNT:1|LEAK:0") != NULL &&
            count_dir_entries_simple(stage_root) == 0,
            "STAGE_PKG_COMMIT 1-file mode=indir forwards pinned --in-dir-fd 3, DIRCNT:1, LEAK:0, cleaned");

        const char *fail_names[1] = { "fail_one.hap" };
        const char *fail_data[1] = { "FAIL_NOW_012345678901234567890" };
        resp[0] = '\0'; st = 0;
        CHK(ipc_stage_commit(sock_p, "single", fail_names, fail_data, 1U, resp, sizeof(resp), &st) == 0 &&
            st != 0 && count_dir_entries_simple(stage_root) == 0,
            "STAGE_PKG_COMMIT single failure cleans staging and returns error");
        resp[0] = '\0'; st = -1;
        CHK(ipc_stage_commit(sock_p, "indir", one_indir_names, one_indir_data, 1U, resp, sizeof(resp), &st) == 0 &&
            st == 0 && count_dir_entries_simple(stage_root) == 0,
            "STAGE_PKG_COMMIT releases stage_busy after failure so next session succeeds");
    }
    if (guard_fd >= 0) {
        close(guard_fd);
        unsetenv("GUARD_FD");
    }
    resp[0] = '\0'; st = -1;
    CHK(ipc_install(sock_p, bad_sym, resp, sizeof(resp), &st) == 0 && st == -ELOOP,
        "IPC dir with symlink rejected -ELOOP");
    resp[0] = '\0'; st = -1;
    CHK(ipc_install(sock_p, mid_out_file, resp, sizeof(resp), &st) == 0 && st == -ELOOP,
        "IPC intermediate parent symlink rejected -ELOOP");
    resp[0] = '\0'; st = -1;
    CHK(ipc_install(sock_p, empty_seg, resp, sizeof(resp), &st) == 0 && st == -EINVAL,
        "IPC empty segment rejected -EINVAL");
    resp[0] = '\0'; st = -1;
    CHK(ipc_install(sock_p, dot_seg, resp, sizeof(resp), &st) == 0 && st == -EINVAL,
        "IPC dot segment rejected -EINVAL");
    resp[0] = '\0'; st = -1;
    CHK(ipc_install(sock_p, leaf_fifo, resp, sizeof(resp), &st) == 0 && st == -ELOOP,
        "IPC FIFO leaf rejected -ELOOP");

    dijun_ctrl_server_stop(srv);
    pthread_join(th, NULL);
    dijun_ctrl_server_destroy(srv);
    (void)unlink(sock_p);
    clean_tree(root);

    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -999;
    CHK(fd_delta == 0, "fd_delta == 0");
    printf("PAEONIA_STATION2_CTRL_AGENT PASS=%d FAIL=%d fd_before=%d fd_after=%d fd_delta=%d\n",
           g_pass, g_fail, fd_before, fd_after, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
