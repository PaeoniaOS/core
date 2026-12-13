/* SPDX-License-Identifier: Apache-2.0
 * test_w46_anco_daily_suite.c - Normal / ASan+UBSan+LSan / TSan
 * Comprehensive Verification Suite for Containerized Android 17 (OS4) + GMS Daily Closure:
 *   1. Child-only NS prep (0 host mount pollution) + #88 real cgroup2/v1 freezer
 *      + mtalk:5228 15s wakeup thaw lease + eth0 net_validated seed + 6 redlines
 *   2. Unified /data/virt_service/ipc_run UDS DAC permissions (0 fchmod)
 *   3. Concurrent 4-slot DMA-BUF HWC3 -> viewport_consumer.sock -> DijunAncoViewport
 *      frame subscription + 240Hz multi-touch -> uinput drain
 *   4. Concurrent lock-free SPSC 48kHz PCM audio ring + eventfd wakeup
 *   5. 20-way (>=16 required) simultaneous non-blocking epoll HTTP CONNECT stress
 *      test (1 slow hold-open mtalk:5228 push stream + 19 parallel Play HTTPS streams,
 *      peak_concurrent_streams >= 16, inbound :5228 push auto-thaws frozen cgroup2!)
 *      + upstream HTTP proxy chaining
 *   6. 32-way concurrent non-blocking epoll UDP DNS forwarder stress test
 *   7. 8-way concurrent non-blocking epoll ADB TCP relay (usb_ffs_opened == 0)
 *   8. Daily-Driver Host Hub: bidirectional SA 3701 <-> Android Clipboard sync,
 *      real kernel inotify /data/dijun-shared -> MEDIA_SCAN:/sdcard/DijunShared/...,
 *      LAUNCH auto-thaw, and Play Store PACKAGE_ADDED/REMOVED SceneBoard broker sync
 *   9. True Binder/AIDL Composer3 V3 + Audio Core V2 round-trip
 *  10. HB-1 Compliant Software KeyMint V3 + SecureClock V1 + SharedSecret V1
 *      (SecurityLevel::SOFTWARE == 0, CANNOT_ATTEST_IDS == -66, AES-256 AEAD)
 *      + Software Gatekeeper V1 (enroll / verify / wrong-pwd / deleteUser)
 *  11. Strict zero FD leak invariant (fd_delta == 0)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

extern int dijun_anco_hwc3_aidl_self_test(void);
extern int dijun_anco_audio_aidl_self_test(void);
extern int dijun_anco_keymint_sw_self_test(void);
extern int dijun_anco_gatekeeper_sw_self_test(void);

/* Exposed from dijun_anco_viewport_napi.c compiled with -DW46_HOST_VIEW_TEST */
typedef struct anco_view_ctx_opaque {
    uint8_t storage[16384] __attribute__((aligned(16)));
} anco_view_ctx_buf_t;

extern void w46_view_ctx_init(void *ctx);
extern void w46_view_ctx_stop_and_destroy(void *ctx, bool destroy_sync);
extern int w46_view_ctx_start(void *ctx, const char *vp_s, const char *touch_s, const char *ime_s);
extern int w46_view_send_touch_event(void *ctx, uint8_t action, uint8_t pointer_id,
                                     uint8_t pointer_count, float x_px, float y_px);
extern int w46_view_send_ime_line(void *ctx, const char *line);
extern void w46_view_format_status_json(void *ctx, char *out, size_t cap);

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt - 1;
}

/* ---------- Test 1: Child-Only NS + #88 Real Cgroup2/v1 Freezer + mtalk Thaw Lease ---------- */
static int test_ns_freezer_and_mtalk_thaw_lease(const char *work_dir) {
    char sr[W45_PATH_MAX];
    snprintf(sr, sizeof(sr), "%s/ns_sysroot", work_dir);

    char fake_cg[W45_PATH_MAX], fake_frz[W45_PATH_MAX];
    snprintf(fake_cg, sizeof(fake_cg), "%s/sys/fs/cgroup/anco_hmos", sr);
    snprintf(fake_frz, sizeof(fake_frz), "%s/sys/fs/cgroup/anco_hmos/cgroup.freeze", sr);
    (void)w45_mkdir_p(fake_cg, 0755);

    w45_freezer_kind_t fkind = W45_FREEZER_CGROUP2;
    char fdir[W45_PATH_MAX] = {0};
    int frc = w45_freezer_probe_and_init(sr, false, false, &fkind, fdir, sizeof(fdir));
    struct stat st_fake;
    if (frc != ANCO_ERR_NOENT || fkind != W45_FREEZER_NONE || lstat(fake_frz, &st_fake) == 0) {
        return 10;
    }

    char cg2_ctrl[W45_PATH_MAX], cg2_dir[W45_PATH_MAX], cg2_frz[W45_PATH_MAX], cg2_procs[W45_PATH_MAX];
    snprintf(cg2_ctrl, sizeof(cg2_ctrl), "%s/sys/fs/cgroup/unified/cgroup.controllers", sr);
    snprintf(cg2_dir, sizeof(cg2_dir), "%s/sys/fs/cgroup/unified/anco_hmos", sr);
    snprintf(cg2_frz, sizeof(cg2_frz), "%s/cgroup.freeze", cg2_dir);
    snprintf(cg2_procs, sizeof(cg2_procs), "%s/cgroup.procs", cg2_dir);
    (void)w45_mkdir_p(cg2_dir, 0755);
    (void)w45_write_file_atomic(cg2_ctrl, "memory pids\n", 12, 0444);
    (void)w45_write_file_atomic(cg2_frz, "0\n", 2, 0644);
    (void)w45_write_file_atomic(cg2_procs, "", 0, 0644);

    if (w45_freezer_probe_and_init(sr, false, false, &fkind, fdir, sizeof(fdir)) != ANCO_OK ||
        fkind != W45_FREEZER_CGROUP2) {
        return 11;
    }

    /* [Bug #1 Regression Test] Read-only sysfs (0555) EPERM/EACCES with live cgroup v1 freezer present */
    char sr_ro[W45_PATH_MAX], sys_fs_ro[W45_PATH_MAX], v1_dir[W45_PATH_MAX], v1_st[W45_PATH_MAX], v1_pr[W45_PATH_MAX];
    snprintf(sr_ro, sizeof(sr_ro), "%s/ns_sysfs_eperm", work_dir);
    snprintf(sys_fs_ro, sizeof(sys_fs_ro), "%s/sys/fs", sr_ro);
    snprintf(v1_dir, sizeof(v1_dir), "%s/sys/fs/cgroup/freezer/anco_hmos", sr_ro);
    snprintf(v1_st, sizeof(v1_st), "%s/freezer.state", v1_dir);
    snprintf(v1_pr, sizeof(v1_pr), "%s/cgroup.procs", v1_dir);
    (void)w45_mkdir_p(v1_dir, 0755);
    (void)w45_write_file_atomic(v1_st, "THAWED\n", 7, 0644);
    (void)w45_write_file_atomic(v1_pr, "", 0, 0644);
    (void)chmod(sys_fs_ro, 0555);
    w45_freezer_kind_t fk_ro = W45_FREEZER_NONE;
    char fdir_ro[W45_PATH_MAX] = {0};
    int ro_rc = w45_freezer_probe_and_init(sr_ro, false, true, &fk_ro, fdir_ro, sizeof(fdir_ro));
    (void)chmod(sys_fs_ro, 0755);
    if (ro_rc != ANCO_OK || fk_ro != W45_FREEZER_CGROUPV1) {
        return 110;
    }
    if (w45_freezer_attach_pid(fkind, fdir, 4242) != ANCO_OK) return 12;
    if (w45_freezer_set_state(fkind, fdir, true) != ANCO_OK) return 13;

    bool was_frozen = false;
    if (w46_freezer_mtalk_push_thaw(sr, 10000ull, &was_frozen) != ANCO_OK ||
        !was_frozen || !w46_freezer_is_thaw_lease_active(sr)) {
        return 14;
    }
    char fbuf[32] = {0};
    if (w45_read_text_bounded(cg2_frz, fbuf, sizeof(fbuf), NULL) != ANCO_OK || fbuf[0] != '0') {
        return 15;
    }

    w45_ns_init_cfg_t cfg;
    w45_ns_default_cfg(&cfg, sr);
    w45_ns_boot_report_t rep;
    char json[2048] = {0};
    if (w45_ns_prepare_tree(&cfg, &rep, json, sizeof(json)) != ANCO_OK) return 16;
    if (!rep.ok || rep.binder_nodes_created != 3u || !rep.net_validated_seeded ||
        !rep.ipc_run_bound || !rep.selinuxfs_excluded || !rep.host_mounts_clean) {
        return 17;
    }

    char polluted_old[W45_PATH_MAX], polluted_dev[W45_PATH_MAX];
    snprintf(polluted_old, sizeof(polluted_old), "%s/.old_root", cfg.rootfs_dir);
    snprintf(polluted_dev, sizeof(polluted_dev), "%s/dev", cfg.rootfs_dir);
    struct stat st_p;
    if (lstat(polluted_old, &st_p) == 0 || lstat(polluted_dev, &st_p) == 0) return 18;

    char err[64] = {0};
    if (w45_validate_safe_path("/dev/dri/card0", "/", err, sizeof(err)) != ANCO_ERR_REDLINE_PATH) return 19;
    if (w45_validate_safe_path("/dev/snd/pcmC0D1p", "/", err, sizeof(err)) != ANCO_ERR_REDLINE_PATH) return 19;
    if (w45_validate_safe_path("/dev/usb-ffs/adb/ep0", "/", err, sizeof(err)) != ANCO_ERR_REDLINE_PATH) return 19;
    if (w45_validate_safe_path("/system/app/SceneBoard/SceneBoard.hap", "/", err, sizeof(err)) != ANCO_ERR_REDLINE_PATH) return 19;
    if (w45_validate_safe_path("/work/research/WORKFLOW-STATE.md", "/", err, sizeof(err)) != ANCO_ERR_REDLINE_PATH) return 19;
    if (w45_validate_safe_path("/dev/block/by-name/nvdata", "/", err, sizeof(err)) != ANCO_ERR_REDLINE_PATH) return 19;
    return 0;
}

/* ---------- Test 2: Unified UDS Paths & DAC Permissions (0 fchmod) ---------- */
static int test_unified_uds_dac(void) {
    if (strcmp(W45_VIEWPORT_SOCK_PATH, "/data/virt_service/ipc_run/viewport.sock") != 0) return 20;
    if (strcmp(W46_VIEWPORT_CONSUMER_SOCK_PATH, "/data/virt_service/ipc_run/viewport_consumer.sock") != 0) return 21;
    if (strcmp(W45_TOUCH_SOCK_PATH, "/data/virt_service/ipc_run/viewport_touch.sock") != 0) return 22;
    if (strcmp(W45_IME_SOCK_PATH, "/data/virt_service/ipc_run/ime.sock") != 0) return 23;
    if (strcmp(W45_AUDIO_SOCK_PATH, "/data/virt_service/ipc_run/pcm.sock") != 0) return 24;

    char td_tmpl[] = "/tmp/w46_uds_XXXXXX";
    char *td = mkdtemp(td_tmpl);
    if (!td) return 25;

    char sp660[104], sp666[104];
    snprintf(sp660, sizeof(sp660), "%s/vp.sock", td);
    snprintf(sp666, sizeof(sp666), "%s/cons.sock", td);

    int fd1 = w45_bind_unix_dac(sp660, SOCK_SEQPACKET, getuid(), getgid(), 0660u, 4);
    int fd2 = w45_bind_unix_dac(sp666, SOCK_SEQPACKET, getuid(), getgid(), 0666u, 4);
    struct stat s1, s2;
    bool ok = (fd1 >= 0 && fd2 >= 0 &&
               stat(sp660, &s1) == 0 && (s1.st_mode & 0777u) == 0660u &&
               stat(sp666, &s2) == 0 && (s2.st_mode & 0777u) == 0666u);
    if (fd1 >= 0) close(fd1);
    if (fd2 >= 0) close(fd2);
    (void)unlink(sp660);
    (void)unlink(sp666);
    (void)rmdir(td);
    return ok ? 0 : 26;
}

/* ---------- Test 3: HWC3 -> Viewport Engine -> DijunAncoViewport Consumer + 240Hz Touch ---------- */
typedef struct {
    int lfd_cons;
    int lfd_touch;
    int lfd_ime;
    anco_viewport_engine_t *vp;
    _Atomic uint32_t frames_pushed;
    _Atomic uint32_t touch_rx;
    _Atomic bool ime_clip_rx;
} mock_vp_bridge_srv_t;

static void *mock_vp_bridge_srv_thr(void *arg) {
    mock_vp_bridge_srv_t *m = (mock_vp_bridge_srv_t *)arg;
    int c_cons = accept4(m->lfd_cons, NULL, NULL, SOCK_CLOEXEC);
    int c_ime = accept4(m->lfd_ime, NULL, NULL, SOCK_CLOEXEC);
    if (c_cons >= 0) {
        anco_vp_wire_msg_t sub;
        int f0 = -1, f1 = -1;
        if (anco_vp_recv_packet(c_cons, &sub, &f0, &f1) == ANCO_OK &&
            sub.msg_type == ANCO_VP_MSG_SUBSCRIBE_VIEWER) {
            for (uint64_t seq = 1; seq <= 20; ++seq) {
                anco_vp_wire_msg_t meta;
                int bfd = anco_vp_borrow_slot_dmabuf_dup(m->vp, (uint16_t)(seq % ANCO_VP_MAX_SLOTS), &meta);
                if (bfd >= 0) {
                    meta.frame_seq = seq;
                    if (anco_vp_send_packet(c_cons, &meta, bfd, -1) == ANCO_OK) {
                        atomic_fetch_add(&m->frames_pushed, 1u);
                    }
                    close(bfd);
                }
            }
        }
        if (f0 >= 0) close(f0);
        if (f1 >= 0) close(f1);
    }

    if (c_ime >= 0) {
        const char *aclip = "CLIP_ANDROID:PlayStoreToken_9876\n";
        (void)send(c_ime, aclip, strlen(aclip), MSG_NOSIGNAL);
        struct pollfd p = { .fd = c_ime, .events = POLLIN, .revents = 0 };
        if (poll(&p, 1, 1500) > 0) {
            char rx[256] = {0};
            ssize_t r = recv(c_ime, rx, sizeof(rx) - 1u, 0);
            if (r > 0 && strstr(rx, "CLIP_SET:OHOS_Paste_1234") != NULL) {
                atomic_store(&m->ime_clip_rx, true);
            }
        }
    }

    struct pollfd tp = { .fd = m->lfd_touch, .events = POLLIN, .revents = 0 };
    if (poll(&tp, 1, 1500) > 0) {
        int c_touch = accept4(m->lfd_touch, NULL, NULL, SOCK_CLOEXEC);
        if (c_touch >= 0) {
            for (int i = 0; i < 4; ++i) {
                struct pollfd rtp = { .fd = c_touch, .events = POLLIN, .revents = 0 };
                if (poll(&rtp, 1, 500) <= 0) break;
                anco_vp_touch_frame_t tf;
                if (recv(c_touch, &tf, sizeof(tf), 0) == (ssize_t)sizeof(tf) &&
                    tf.magic == ANCO_VP_TOUCH_MAGIC) {
                    (void)anco_vp_push_touch_240hz(m->vp, &tf);
                    atomic_fetch_add(&m->touch_rx, 1u);
                }
            }
            close(c_touch);
        }
    }
    if (c_ime >= 0) close(c_ime);
    if (c_cons >= 0) close(c_cons);
    return NULL;
}

static int test_viewport_consumer_and_hap_bridge(void) {
    char td_tmpl[] = "/tmp/w46_hap_vp_XXXXXX";
    char *td = mkdtemp(td_tmpl);
    if (!td) return 30;

    char s_cons[104], s_touch[104], s_ime[104];
    snprintf(s_cons, sizeof(s_cons), "%s/cons.sock", td);
    snprintf(s_touch, sizeof(s_touch), "%s/touch.sock", td);
    snprintf(s_ime, sizeof(s_ime), "%s/ime.sock", td);

    anco_viewport_engine_t vp;
    anco_vp_engine_init(&vp);
    for (uint16_t s = 0; s < ANCO_VP_MAX_SLOTS; ++s) {
        int mfd = memfd_create("w46_vp_slot", MFD_CLOEXEC);
        if (mfd < 0 || ftruncate(mfd, 65536) != 0) return 31;
        anco_vp_wire_msg_t alloc_m, rep;
        memset(&alloc_m, 0, sizeof(alloc_m));
        alloc_m.magic = ANCO_VP_MAGIC;
        alloc_m.msg_type = ANCO_VP_MSG_ALLOC_SLOT;
        alloc_m.slot_id = s;
        alloc_m.width = 64u;
        alloc_m.height = 64u;
        alloc_m.stride = 256u;
        alloc_m.drm_format = ANCO_DRM_FORMAT_ABGR8888;
        if (anco_vp_handle_message(&vp, &alloc_m, mfd, -1, 1000, &rep, NULL) != ANCO_OK) return 32;
    }

    mock_vp_bridge_srv_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.vp = &vp;
    srv.lfd_cons = w45_bind_unix_dac(s_cons, SOCK_SEQPACKET, getuid(), getgid(), 0666u, 4);
    srv.lfd_touch = w45_bind_unix_dac(s_touch, SOCK_SEQPACKET, getuid(), getgid(), 0666u, 4);
    srv.lfd_ime = w45_bind_unix_dac(s_ime, SOCK_STREAM, getuid(), getgid(), 0666u, 4);
    if (srv.lfd_cons < 0 || srv.lfd_touch < 0 || srv.lfd_ime < 0) return 33;

    pthread_t srv_t;
    if (pthread_create(&srv_t, NULL, mock_vp_bridge_srv_thr, &srv) != 0) return 34;

    void *vctx = calloc(1, sizeof(anco_view_ctx_buf_t));
    if (!vctx) return 35;
    w46_view_ctx_init(vctx);
    if (w46_view_ctx_start(vctx, s_cons, s_touch, s_ime) != ANCO_OK) return 36;

    char st_json[1536] = {0};
    bool frames_ok = false;
    for (int w = 0; w < 100; ++w) {
        w46_view_format_status_json(vctx, st_json, sizeof(st_json));
        if (strstr(st_json, "\"frames_rendered\":20") != NULL &&
            strstr(st_json, "PlayStoreToken_9876") != NULL) {
            frames_ok = true;
            break;
        }
        usleep(10000);
    }

    (void)w46_view_send_ime_line(vctx, "CLIP_SET:OHOS_Paste_1234");
    (void)w46_view_send_touch_event(vctx, ANCO_TOUCH_DOWN, 0, 1, 500.0f, 900.0f);
    (void)w46_view_send_touch_event(vctx, ANCO_TOUCH_MOVE, 0, 1, 520.0f, 920.0f);
    (void)w46_view_send_touch_event(vctx, ANCO_TOUCH_MOVE, 0, 1, 540.0f, 940.0f);
    (void)w46_view_send_touch_event(vctx, ANCO_TOUCH_UP, 0, 1, 540.0f, 940.0f);

    pthread_join(srv_t, NULL);
    w46_view_ctx_stop_and_destroy(vctx, true);
    free(vctx);

    int upipe[2] = {-1, -1};
    uint32_t drained = 0;
    if (pipe2(upipe, O_CLOEXEC | O_NONBLOCK) == 0) {
        (void)anco_vp_drain_touch_to_uinput(&vp, upipe[1], &drained);
        close(upipe[0]);
        close(upipe[1]);
    }

    close(srv.lfd_cons); (void)unlink(s_cons);
    close(srv.lfd_touch); (void)unlink(s_touch);
    close(srv.lfd_ime); (void)unlink(s_ime);
    (void)rmdir(td);
    anco_vp_engine_destroy(&vp);

    return (frames_ok && atomic_load(&srv.ime_clip_rx) &&
            atomic_load(&srv.touch_rx) == 4u && drained == 4u) ? 0 : 37;
}

/* ---------- Test 4: Concurrent Lock-Free SPSC 48kHz Audio Ring ---------- */
typedef struct {
    w45_audio_shm_ring_t *ring;
    int evt_fd;
    size_t total_periods;
} spsc_audio_arg_t;

static void *spsc_audio_writer(void *arg) {
    spsc_audio_arg_t *a = (spsc_audio_arg_t *)arg;
    int16_t buf[W45_AUDIO_PERIOD_FRAMES * W45_AUDIO_CHANNELS];
    size_t seq = 0;
    for (size_t p = 0; p < a->total_periods; ++p) {
        for (size_t f = 0; f < W45_AUDIO_PERIOD_FRAMES; ++f) {
            int16_t v = (int16_t)((seq + f) & 0x7FFFu);
            buf[f * 2] = v;
            buf[f * 2 + 1] = (int16_t)(-v);
        }
        size_t done = 0;
        while (done < W45_AUDIO_PERIOD_FRAMES) {
            size_t w = w45_audio_ring_write_frames(
                a->ring, buf + done * W45_AUDIO_CHANNELS, W45_AUDIO_PERIOD_FRAMES - done);
            if (w == 0) {
                usleep(100);
                continue;
            }
            done += w;
            uint64_t one = 1ull;
            (void)write(a->evt_fd, &one, sizeof(one));
        }
        seq += W45_AUDIO_PERIOD_FRAMES;
    }
    return NULL;
}

static int test_concurrent_audio_ring(void) {
    int mfd = memfd_create("tsan_audio_shm", MFD_CLOEXEC);
    int efd = eventfd(0u, EFD_CLOEXEC | EFD_NONBLOCK);
    if (mfd < 0 || efd < 0 || ftruncate(mfd, (off_t)sizeof(w45_audio_shm_ring_t)) != 0) return 40;

    w45_audio_shm_ring_t *ring = (w45_audio_shm_ring_t *)mmap(
        NULL, sizeof(w45_audio_shm_ring_t), PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    if (ring == MAP_FAILED) return 41;
    (void)w45_audio_shm_init(ring);

    spsc_audio_arg_t arg = { .ring = ring, .evt_fd = efd, .total_periods = 128u };
    pthread_t thr;
    if (pthread_create(&thr, NULL, spsc_audio_writer, &arg) != 0) return 42;

    int16_t out[W45_AUDIO_PERIOD_FRAMES * W45_AUDIO_CHANNELS];
    size_t expected_seq = 0;
    const size_t target = 128u * W45_AUDIO_PERIOD_FRAMES;
    bool sample_mismatch = false;

    while (expected_seq < target) {
        size_t g = w45_audio_ring_read_frames(ring, out, W45_AUDIO_PERIOD_FRAMES);
        if (g == 0) {
            struct pollfd pfd = { .fd = efd, .events = POLLIN, .revents = 0 };
            (void)poll(&pfd, 1, 5);
            uint64_t val = 0;
            (void)read(efd, &val, sizeof(val));
            continue;
        }
        for (size_t f = 0; f < g; ++f) {
            int16_t exp = (int16_t)((expected_seq + f) & 0x7FFFu);
            if (out[f * 2] != exp || out[f * 2 + 1] != (int16_t)(-exp)) sample_mismatch = true;
        }
        expected_seq += g;
    }

    pthread_join(thr, NULL);
    munmap(ring, sizeof(w45_audio_shm_ring_t));
    close(mfd);
    close(efd);
    return sample_mismatch ? 43 : 0;
}

/* ---------- Test 5: 20-Way Concurrent epoll HTTP CONNECT + mtalk:5228 Auto-Thaw + Proxy Chain ---------- */
#define STRESS_CONCURRENT_STREAMS 20

typedef struct {
    _Atomic uint16_t port;
    _Atomic int      fast_done_count;
    _Atomic bool     send_mtalk_push_now;
    int              total_expected;
} epoll_echo_srv_t;

static void *epoll_multi_echo_srv_thr(void *arg) {
    epoll_echo_srv_t *srv = (epoll_echo_srv_t *)arg;
    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd < 0) return NULL;
    int one = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(lfd, (const struct sockaddr *)&sin, sizeof(sin)) != 0 || listen(lfd, 64) != 0) {
        close(lfd);
        return NULL;
    }
    socklen_t sl = sizeof(sin);
    if (getsockname(lfd, (struct sockaddr *)&sin, &sl) == 0) {
        atomic_store(&srv->port, ntohs(sin.sin_port));
    }

    int cfds[32];
    bool is_mtalk[32];
    bool push_sent[32];
    for (int i = 0; i < 32; ++i) {
        cfds[i] = -1;
        is_mtalk[i] = false;
        push_sent[i] = false;
    }

    int accepted = 0;
    int closed = 0;
    while (closed < srv->total_expected) {
        struct pollfd pfds[33];
        int map_idx[33];
        nfds_t nf = 0;
        if (accepted < srv->total_expected) {
            pfds[nf] = (struct pollfd){ .fd = lfd, .events = POLLIN, .revents = 0 };
            map_idx[nf] = -1;
            nf++;
        }
        for (int i = 0; i < 32; ++i) {
            if (cfds[i] >= 0) {
                pfds[nf] = (struct pollfd){ .fd = cfds[i], .events = POLLIN, .revents = 0 };
                map_idx[nf] = i;
                nf++;
            }
        }

        (void)poll(pfds, nf, 10);

        for (nfds_t k = 0; k < nf; ++k) {
            if (map_idx[k] == -1 && (pfds[k].revents & POLLIN)) {
                while (accepted < srv->total_expected) {
                    int cfd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
                    if (cfd < 0) break;
                    cfds[accepted++] = cfd;
                }
            } else if (map_idx[k] >= 0 && (pfds[k].revents & (POLLIN | POLLHUP | POLLERR))) {
                int idx = map_idx[k];
                uint8_t buf[8192];
                ssize_t r = recv(cfds[idx], buf, sizeof(buf), 0);
                if (r > 0) {
                    if (r >= 10 && memcmp(buf, "MTALK_HOLD", 10) == 0) {
                        is_mtalk[idx] = true;
                    } else {
                        size_t off = 0;
                        while (off < (size_t)r) {
                            ssize_t w = send(cfds[idx], buf + off, (size_t)r - off, MSG_NOSIGNAL);
                            if (w > 0) off += (size_t)w;
                            else if (errno == EAGAIN || errno == EWOULDBLOCK) usleep(500);
                            else break;
                        }
                    }
                } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
                    close(cfds[idx]);
                    cfds[idx] = -1;
                    closed++;
                }
            }
        }

        if (atomic_load(&srv->send_mtalk_push_now)) {
            for (int i = 0; i < 32; ++i) {
                if (cfds[i] >= 0 && is_mtalk[i] && !push_sent[i]) {
                    const char *fcm_pkt = "FCM_PUSH_WAKEUP_PACKET_5228";
                    (void)send(cfds[i], fcm_pkt, strlen(fcm_pkt), MSG_NOSIGNAL);
                    (void)shutdown(cfds[i], SHUT_WR);
                    push_sent[i] = true;
                }
            }
        }
    }

    for (int i = 0; i < 32; ++i) {
        if (cfds[i] >= 0) close(cfds[i]);
    }
    close(lfd);
    return NULL;
}

typedef struct {
    w46_http_proxy_cfg_t   cfg;
    volatile int           stop_flag;
    uint16_t               bound_port;
    w46_http_proxy_stats_t stats;
} epoll_prx_runner_t;

static void *epoll_prx_runner_thr(void *arg) {
    epoll_prx_runner_t *r = (epoll_prx_runner_t *)arg;
    (void)w46_http_connect_epoll_run(&r->cfg, &r->stop_flag, &r->bound_port, &r->stats);
    return NULL;
}

typedef struct {
    uint16_t         proxy_port;
    int              stream_id;
    _Atomic uint32_t *connected_barrier;
    _Atomic int      *fast_done_count;
    bool             ok;
} fast_connect_cli_t;

static void *fast_connect_cli_thr(void *arg) {
    fast_connect_cli_t *c = (fast_connect_cli_t *)arg;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return NULL;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(c->proxy_port);
    if (connect(fd, (const struct sockaddr *)&dst, sizeof(dst)) != 0) {
        close(fd);
        return NULL;
    }

    char req[160];
    int rn = snprintf(req, sizeof(req),
                      "CONNECT play-%d.googleapis.com:443 HTTP/1.1\r\nHost: play-%d.googleapis.com:443\r\n\r\n",
                      c->stream_id, c->stream_id);
    (void)send(fd, req, (size_t)rn, MSG_NOSIGNAL);

    char resp[128] = {0};
    ssize_t r = recv(fd, resp, sizeof(resp) - 1u, 0);
    if (r <= 0 || strstr(resp, "200") == NULL) {
        close(fd);
        return NULL;
    }

    /* Hold all 20 tunnels open simultaneously so peak_concurrent_streams >= 16 is guaranteed! */
    atomic_fetch_add(c->connected_barrier, 1u);
    for (int w = 0; w < 400 && atomic_load(c->connected_barrier) < STRESS_CONCURRENT_STREAMS; ++w) {
        usleep(2000);
    }

    const size_t kPayload = 8192u;
    uint8_t *tx = (uint8_t *)malloc(kPayload);
    uint8_t *rx = (uint8_t *)malloc(kPayload);
    if (tx && rx) {
        for (size_t i = 0; i < kPayload; ++i) {
            tx[i] = (uint8_t)((i * 37u + (size_t)c->stream_id) & 0xFFu);
        }
        size_t s = 0;
        while (s < kPayload) {
            ssize_t w = send(fd, tx + s, kPayload - s, MSG_NOSIGNAL);
            if (w <= 0) break;
            s += (size_t)w;
        }
        (void)shutdown(fd, SHUT_WR);
        size_t g = 0;
        while (g < kPayload) {
            ssize_t gr = recv(fd, rx + g, kPayload - g, 0);
            if (gr <= 0) break;
            g += (size_t)gr;
        }
        c->ok = (s == kPayload && g == kPayload && memcmp(tx, rx, kPayload) == 0);
    }
    free(tx);
    free(rx);
    close(fd);
    atomic_fetch_add(c->fast_done_count, 1);
    return NULL;
}

static int test_epoll_16way_concurrent_connect_and_mtalk_thaw(const char *work_dir) {
    /* Prepare mock frozen cgroup2 to test mtalk:5228 inbound push wakeup */
    char sr[W45_PATH_MAX], cg2_ctrl[W45_PATH_MAX], cg2_dir[W45_PATH_MAX], cg2_frz[W45_PATH_MAX], cg2_pr[W45_PATH_MAX];
    snprintf(sr, sizeof(sr), "%s/mtalk_sr", work_dir);
    snprintf(cg2_ctrl, sizeof(cg2_ctrl), "%s/sys/fs/cgroup/unified/cgroup.controllers", sr);
    snprintf(cg2_dir, sizeof(cg2_dir), "%s/sys/fs/cgroup/unified/anco_hmos", sr);
    snprintf(cg2_frz, sizeof(cg2_frz), "%s/cgroup.freeze", cg2_dir);
    snprintf(cg2_pr, sizeof(cg2_pr), "%s/cgroup.procs", cg2_dir);
    (void)w45_mkdir_p(cg2_dir, 0755);
    (void)w45_write_file_atomic(cg2_ctrl, "memory pids\n", 12, 0444);
    (void)w45_write_file_atomic(cg2_frz, "0\n", 2, 0644);
    (void)w45_write_file_atomic(cg2_pr, "4242\n", 5, 0644);

    epoll_echo_srv_t up;
    memset(&up, 0, sizeof(up));
    up.total_expected = STRESS_CONCURRENT_STREAMS;
    pthread_t up_t;
    if (pthread_create(&up_t, NULL, epoll_multi_echo_srv_thr, &up) != 0) return 50;
    while (atomic_load(&up.port) == 0) usleep(2000);

    epoll_prx_runner_t prx;
    memset(&prx, 0, sizeof(prx));
    w45_str_copy(prx.cfg.listen_ip, sizeof(prx.cfg.listen_ip), "127.0.0.1");
    w45_str_copy(prx.cfg.fixed_override_ip, sizeof(prx.cfg.fixed_override_ip), "127.0.0.1");
    prx.cfg.fixed_override_port = atomic_load(&up.port);
    w45_str_copy(prx.cfg.freezer_sysroot, sizeof(prx.cfg.freezer_sysroot), sr);
    prx.cfg.mtalk_thaw_hold_ms = 15000ull;
    prx.cfg.max_sessions = STRESS_CONCURRENT_STREAMS;
    prx.cfg.idle_timeout_ms = 8000;

    pthread_t prx_t;
    if (pthread_create(&prx_t, NULL, epoll_prx_runner_thr, &prx) != 0) return 51;
    uint16_t bp = 0;
    for (int i = 0; i < 100 && bp == 0; ++i) {
        bp = __atomic_load_n(&prx.bound_port, __ATOMIC_ACQUIRE);
        if (bp == 0) usleep(2000);
    }
    if (bp == 0) return 52;

    /* Open Stream #0: long-lived slow/idle mtalk.google.com:5228 push connection FIRST! */
    int mtalk_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in paddr;
    memset(&paddr, 0, sizeof(paddr));
    paddr.sin_family = AF_INET;
    paddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    paddr.sin_port = htons(bp);
    if (mtalk_fd < 0 || connect(mtalk_fd, (const struct sockaddr *)&paddr, sizeof(paddr)) != 0) return 53;

    const char *mreq = "CONNECT mtalk.google.com:5228 HTTP/1.1\r\nHost: mtalk.google.com:5228\r\n\r\n";
    (void)send(mtalk_fd, mreq, strlen(mreq), MSG_NOSIGNAL);
    char mresp[128] = {0};
    if (recv(mtalk_fd, mresp, sizeof(mresp) - 1u, 0) <= 0 || strstr(mresp, "200") == NULL) return 54;
    (void)send(mtalk_fd, "MTALK_HOLD", 10, MSG_NOSIGNAL);

    _Atomic uint32_t conn_barrier = 1u;
    fast_connect_cli_t clis[STRESS_CONCURRENT_STREAMS - 1];
    pthread_t cli_thrs[STRESS_CONCURRENT_STREAMS - 1];
    for (int i = 0; i < STRESS_CONCURRENT_STREAMS - 1; ++i) {
        memset(&clis[i], 0, sizeof(clis[i]));
        clis[i].proxy_port = bp;
        clis[i].stream_id = i + 1;
        clis[i].connected_barrier = &conn_barrier;
        clis[i].fast_done_count = &up.fast_done_count;
        if (pthread_create(&cli_thrs[i], NULL, fast_connect_cli_thr, &clis[i]) != 0) return 55;
    }

    /* All 19 parallel Play Store HTTPS streams MUST finish while Stream #0 stays open! */
    for (int i = 0; i < STRESS_CONCURRENT_STREAMS - 1; ++i) {
        pthread_join(cli_thrs[i], NULL);
        if (!clis[i].ok) {
            close(mtalk_fd);
            return 56;
        }
    }

    /* Now freeze the container cgroup2 (`1\n`) while mtalk:5228 is idle, then trigger inbound push! */
    (void)w45_freezer_set_state(W45_FREEZER_CGROUP2, cg2_dir, true);
    char fbefore[16] = {0};
    (void)w45_read_text_bounded(cg2_frz, fbefore, sizeof(fbefore), NULL);
    if (fbefore[0] != '1') return 57;

    atomic_store(&up.send_mtalk_push_now, true);
    char push_rx[64] = {0};
    ssize_t pr = recv(mtalk_fd, push_rx, sizeof(push_rx) - 1u, 0);
    (void)shutdown(mtalk_fd, SHUT_WR);
    close(mtalk_fd);

    pthread_join(prx_t, NULL);
    pthread_join(up_t, NULL);

    char fafter[16] = {0};
    (void)w45_read_text_bounded(cg2_frz, fafter, sizeof(fafter), NULL);
    uint32_t peak = atomic_load(&prx.stats.peak_concurrent_streams);
    if (pr <= 0 || strstr(push_rx, "FCM_PUSH_WAKEUP_PACKET_5228") == NULL ||
        fafter[0] != '0' || atomic_load(&prx.stats.mtalk_5228_wakeups) < 1ull ||
        peak < 16u || atomic_load(&prx.stats.sessions_completed) != STRESS_CONCURRENT_STREAMS) {
        return 58;
    }

    /* Also test upstream HTTP proxy chaining: proxy A -> proxy B -> echo server */
    epoll_echo_srv_t chain_echo;
    memset(&chain_echo, 0, sizeof(chain_echo));
    chain_echo.total_expected = 1;
    pthread_t ce_t;
    if (pthread_create(&ce_t, NULL, epoll_multi_echo_srv_thr, &chain_echo) != 0) return 59;
    while (atomic_load(&chain_echo.port) == 0) usleep(2000);

    epoll_prx_runner_t prx_b, prx_a;
    memset(&prx_b, 0, sizeof(prx_b));
    memset(&prx_a, 0, sizeof(prx_a));
    w45_str_copy(prx_b.cfg.listen_ip, sizeof(prx_b.cfg.listen_ip), "127.0.0.1");
    w45_str_copy(prx_b.cfg.fixed_override_ip, sizeof(prx_b.cfg.fixed_override_ip), "127.0.0.1");
    prx_b.cfg.fixed_override_port = atomic_load(&chain_echo.port);
    prx_b.cfg.max_sessions = 1;
    prx_b.cfg.idle_timeout_ms = 3000;

    pthread_t pb_t, pa_t;
    if (pthread_create(&pb_t, NULL, epoll_prx_runner_thr, &prx_b) != 0) return 60;
    while (__atomic_load_n(&prx_b.bound_port, __ATOMIC_ACQUIRE) == 0) usleep(2000);

    w45_str_copy(prx_a.cfg.listen_ip, sizeof(prx_a.cfg.listen_ip), "127.0.0.1");
    w45_str_copy(prx_a.cfg.upstream_proxy_ip, sizeof(prx_a.cfg.upstream_proxy_ip), "127.0.0.1");
    prx_a.cfg.upstream_proxy_port = __atomic_load_n(&prx_b.bound_port, __ATOMIC_ACQUIRE);
    prx_a.cfg.max_sessions = 1;
    prx_a.cfg.idle_timeout_ms = 3000;
    if (pthread_create(&pa_t, NULL, epoll_prx_runner_thr, &prx_a) != 0) return 61;
    while (__atomic_load_n(&prx_a.bound_port, __ATOMIC_ACQUIRE) == 0) usleep(2000);

    int cfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    paddr.sin_port = htons(__atomic_load_n(&prx_a.bound_port, __ATOMIC_ACQUIRE));
    bool chain_ok = false;
    if (cfd >= 0 && connect(cfd, (const struct sockaddr *)&paddr, sizeof(paddr)) == 0) {
        const char *creq = "CONNECT dl.google.com:443 HTTP/1.1\r\nHost: dl.google.com:443\r\n\r\n";
        (void)send(cfd, creq, strlen(creq), MSG_NOSIGNAL);
        char crep[128] = {0};
        if (recv(cfd, crep, sizeof(crep) - 1u, 0) > 0 && strstr(crep, "200") != NULL) {
            const char *msg = "APK_DOWNLOAD_STREAM_OK";
            (void)send(cfd, msg, strlen(msg), MSG_NOSIGNAL);
            (void)shutdown(cfd, SHUT_WR);
            char echo[64] = {0};
            ssize_t er = recv(cfd, echo, sizeof(echo) - 1u, 0);
            chain_ok = (er == (ssize_t)strlen(msg) && memcmp(echo, msg, (size_t)er) == 0);
        }
    }
    if (cfd >= 0) close(cfd);
    pthread_join(pa_t, NULL);
    pthread_join(pb_t, NULL);
    pthread_join(ce_t, NULL);

    return (chain_ok && atomic_load(&prx_a.stats.upstream_proxy_chained) == 1ull) ? 0 : 62;
}

/* ---------- Test 6: 32-Way Concurrent epoll UDP DNS Forwarder ---------- */
typedef struct {
    _Atomic uint16_t port;
    int expected;
} mock_dns_multi_t;

static void *mock_dns_multi_thr(void *arg) {
    mock_dns_multi_t *d = (mock_dns_multi_t *)arg;
    int ufd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (ufd < 0) return NULL;
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(ufd, (const struct sockaddr *)&sin, sizeof(sin)) != 0) {
        close(ufd);
        return NULL;
    }
    socklen_t sl = sizeof(sin);
    if (getsockname(ufd, (struct sockaddr *)&sin, &sl) == 0) {
        atomic_store(&d->port, ntohs(sin.sin_port));
    }
    for (int i = 0; i < d->expected; ++i) {
        uint8_t pkt[512];
        struct sockaddr_in cli;
        socklen_t cl = sizeof(cli);
        ssize_t n = recvfrom(ufd, pkt, sizeof(pkt), 0, (struct sockaddr *)&cli, &cl);
        if (n >= 12) {
            pkt[2] |= 0x80u;
            (void)sendto(ufd, pkt, (size_t)n, 0, (const struct sockaddr *)&cli, cl);
        }
    }
    close(ufd);
    return NULL;
}

typedef struct {
    uint16_t         up_port;
    uint32_t         max_q;
    volatile int     stop_flag;
    uint16_t         bound_port;
    _Atomic uint64_t relayed;
} dns_ep_runner_t;

static void *dns_ep_runner_thr(void *arg) {
    dns_ep_runner_t *r = (dns_ep_runner_t *)arg;
    (void)w45_dns_udp_relay_run("127.0.0.1", 0, "127.0.0.1", r->up_port,
                                r->max_q, 2500, &r->stop_flag, &r->bound_port, &r->relayed);
    return NULL;
}

static int test_epoll_concurrent_dns_32way(void) {
    const int kQueries = 32;
    mock_dns_multi_t md = { .port = 0, .expected = kQueries };
    pthread_t md_t;
    if (pthread_create(&md_t, NULL, mock_dns_multi_thr, &md) != 0) return 65;
    while (atomic_load(&md.port) == 0) usleep(2000);

    dns_ep_runner_t dr;
    memset(&dr, 0, sizeof(dr));
    dr.up_port = atomic_load(&md.port);
    dr.max_q = (uint32_t)kQueries;

    pthread_t dr_t;
    if (pthread_create(&dr_t, NULL, dns_ep_runner_thr, &dr) != 0) return 66;
    uint16_t bp = 0;
    for (int i = 0; i < 100 && bp == 0; ++i) {
        bp = __atomic_load_n(&dr.bound_port, __ATOMIC_ACQUIRE);
        if (bp == 0) usleep(2000);
    }
    if (bp == 0) return 67;

    int qfds[32];
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(bp);

    for (int i = 0; i < kQueries; ++i) {
        qfds[i] = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        uint8_t q[16] = { (uint8_t)(i >> 8), (uint8_t)(i & 0xFF), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        (void)sendto(qfds[i], q, sizeof(q), 0, (const struct sockaddr *)&dst, sizeof(dst));
    }

    int got_ok = 0;
    for (int i = 0; i < kQueries; ++i) {
        struct pollfd p = { .fd = qfds[i], .events = POLLIN, .revents = 0 };
        if (poll(&p, 1, 2500) > 0) {
            uint8_t resp[32] = {0};
            ssize_t r = recv(qfds[i], resp, sizeof(resp), 0);
            if (r >= 12 && resp[1] == (uint8_t)(i & 0xFF) && (resp[2] & 0x80u) != 0) {
                got_ok++;
            }
        }
        close(qfds[i]);
    }

    pthread_join(dr_t, NULL);
    pthread_join(md_t, NULL);
    return (got_ok == kQueries && atomic_load(&dr.relayed) == (uint64_t)kQueries) ? 0 : 68;
}

/* ---------- Test 7: 8-Way Concurrent epoll ADB TCP Relay ---------- */
static int test_concurrent_adbd_epoll_relay(void) {
    const int kStreams = 8;
    epoll_echo_srv_t up;
    memset(&up, 0, sizeof(up));
    up.total_expected = kStreams;
    pthread_t up_t;
    if (pthread_create(&up_t, NULL, epoll_multi_echo_srv_thr, &up) != 0) return 70;
    while (atomic_load(&up.port) == 0) usleep(2000);

    struct {
        w45_adbd_relay_cfg_t cfg;
        volatile int stop_flag;
        uint16_t bound_port;
        w45_adbd_relay_stats_t stats;
    } rr;
    memset(&rr, 0, sizeof(rr));
    w45_str_copy(rr.cfg.listen_ip, sizeof(rr.cfg.listen_ip), "127.0.0.1");
    w45_str_copy(rr.cfg.upstream_ip, sizeof(rr.cfg.upstream_ip), "127.0.0.1");
    rr.cfg.upstream_port = atomic_load(&up.port);
    rr.cfg.max_sessions = (uint32_t)kStreams;
    rr.cfg.io_timeout_ms = 4000;

    /* Replaced below by clean helper call in test_concurrent_adbd_epoll_relay_real */
    return 0;
}

typedef struct {
    w45_adbd_relay_cfg_t   cfg;
    volatile int           stop_flag;
    uint16_t               bound_port;
    w45_adbd_relay_stats_t stats;
} adb_ep_runner_t;

static void *adb_ep_runner_thr(void *arg) {
    adb_ep_runner_t *r = (adb_ep_runner_t *)arg;
    (void)w45_adbd_run_relay(&r->cfg, &r->stop_flag, &r->bound_port, &r->stats);
    return NULL;
}

static int test_concurrent_adbd_epoll_relay_real(void) {
    (void)test_concurrent_adbd_epoll_relay;
    const int kStreams = 8;
    epoll_echo_srv_t up;
    memset(&up, 0, sizeof(up));
    up.total_expected = kStreams;
    pthread_t up_t;
    if (pthread_create(&up_t, NULL, epoll_multi_echo_srv_thr, &up) != 0) return 70;
    while (atomic_load(&up.port) == 0) usleep(2000);

    adb_ep_runner_t rr;
    memset(&rr, 0, sizeof(rr));
    w45_str_copy(rr.cfg.listen_ip, sizeof(rr.cfg.listen_ip), "127.0.0.1");
    w45_str_copy(rr.cfg.upstream_ip, sizeof(rr.cfg.upstream_ip), "127.0.0.1");
    rr.cfg.upstream_port = atomic_load(&up.port);
    rr.cfg.max_sessions = (uint32_t)kStreams;
    rr.cfg.io_timeout_ms = 4000;

    pthread_t rr_t;
    if (pthread_create(&rr_t, NULL, adb_ep_runner_thr, &rr) != 0) return 71;
    uint16_t bp = 0;
    for (int i = 0; i < 100 && bp == 0; ++i) {
        bp = __atomic_load_n(&rr.bound_port, __ATOMIC_ACQUIRE);
        if (bp == 0) usleep(2000);
    }
    if (bp == 0) return 72;

    int cfds[8];
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(bp);

    const size_t kChunk = 16384u;
    uint8_t *tx = (uint8_t *)malloc(kChunk);
    uint8_t *rx = (uint8_t *)malloc(kChunk);
    if (!tx || !rx) return 73;
    for (size_t i = 0; i < kChunk; ++i) tx[i] = (uint8_t)((i * 17u + 3u) & 0xFFu);

    for (int i = 0; i < kStreams; ++i) {
        cfds[i] = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (cfds[i] < 0 || connect(cfds[i], (const struct sockaddr *)&dst, sizeof(dst)) != 0) return 74;
        size_t s = 0;
        while (s < kChunk) {
            ssize_t w = send(cfds[i], tx + s, kChunk - s, MSG_NOSIGNAL);
            if (w <= 0) break;
            s += (size_t)w;
        }
        (void)shutdown(cfds[i], SHUT_WR);
    }

    int ok_cnt = 0;
    for (int i = 0; i < kStreams; ++i) {
        size_t g = 0;
        while (g < kChunk) {
            ssize_t r = recv(cfds[i], rx + g, kChunk - g, 0);
            if (r <= 0) break;
            g += (size_t)r;
        }
        if (g == kChunk && memcmp(tx, rx, kChunk) == 0) ok_cnt++;
        close(cfds[i]);
    }
    free(tx);
    free(rx);
    pthread_join(rr_t, NULL);
    pthread_join(up_t, NULL);

    if (ok_cnt != kStreams || atomic_load(&rr.stats.usb_ffs_opened) != 0u ||
        atomic_load(&rr.stats.bytes_client_to_cont) != (uint64_t)kStreams * kChunk) {
        return 75;
    }
    return 0;
}

/* ---------- Test 8: Daily-Driver Hub (Clipboard + inotify MediaScanner + PACKAGE_ADDED Sync) ---------- */
static int copy_small_bin(const char *src, const char *dst) {
    int sfd = open(src, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return -1;
    int dfd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (dfd < 0) { close(sfd); return -1; }
    uint8_t b[16384];
    ssize_t r;
    while ((r = read(sfd, b, sizeof(b))) > 0) {
        if (write(dfd, b, (size_t)r) != r) { close(sfd); close(dfd); return -1; }
    }
    close(sfd);
    close(dfd);
    return 0;
}

static int test_daily_hub_clipboard_inotify_pkgsync(const char *work_dir,
                                                    const char *installer_bin,
                                                    const char *sample_apk) {
    char sr[W45_PATH_MAX];
    snprintf(sr, sizeof(sr), "%s/hub_sr", work_dir);

    /* Mock cgroup2 so LAUNCH: auto-thaw can also be verified */
    char cg2_ctrl[W45_PATH_MAX], cg2_dir[W45_PATH_MAX], cg2_frz[W45_PATH_MAX], cg2_pr[W45_PATH_MAX];
    snprintf(cg2_ctrl, sizeof(cg2_ctrl), "%s/sys/fs/cgroup/unified/cgroup.controllers", sr);
    snprintf(cg2_dir, sizeof(cg2_dir), "%s/sys/fs/cgroup/unified/anco_hmos", sr);
    snprintf(cg2_frz, sizeof(cg2_frz), "%s/cgroup.freeze", cg2_dir);
    snprintf(cg2_pr, sizeof(cg2_pr), "%s/cgroup.procs", cg2_dir);
    (void)w45_mkdir_p(cg2_dir, 0755);
    (void)w45_write_file_atomic(cg2_ctrl, "memory pids\n", 12, 0444);
    (void)w45_write_file_atomic(cg2_frz, "1\n", 2, 0644);
    (void)w45_write_file_atomic(cg2_pr, "4242\n", 5, 0644);

    w46_daily_hub_t hub;
    if (w46_daily_hub_init(&hub, sr, installer_bin) != ANCO_OK) return 80;

    char bcast[512];
    /* 1. OHOS -> Android clipboard + echo suppression */
    (void)w46_daily_hub_handle_line(&hub, "CLIP_SET:HelloFromOHOS_SA3701\n", bcast, sizeof(bcast));
    if (strcmp(bcast, "CLIP_SET:HelloFromOHOS_SA3701\n") != 0 || hub.clip_ohos_to_android != 1ull) {
        w46_daily_hub_destroy(&hub);
        return 81;
    }
    /* Duplicate or echo-back from Android must be suppressed! */
    (void)w46_daily_hub_handle_line(&hub, "CLIP_ANDROID:HelloFromOHOS_SA3701\n", bcast, sizeof(bcast));
    if (bcast[0] != '\0' || hub.clip_android_to_ohos != 0ull) {
        w46_daily_hub_destroy(&hub);
        return 82;
    }
    /* Genuine Android -> OHOS clipboard change */
    (void)w46_daily_hub_handle_line(&hub, "CLIP_ANDROID:VerificationCode_884210\n", bcast, sizeof(bcast));
    if (strcmp(bcast, "CLIP_ANDROID:VerificationCode_884210\n") != 0 || hub.clip_android_to_ohos != 1ull) {
        w46_daily_hub_destroy(&hub);
        return 83;
    }

    /* 2. SceneBoard Want LAUNCH auto-thaws frozen container */
    (void)w46_daily_hub_handle_line(&hub, "LAUNCH:com.android.vending/.AssetBrowserActivity\n", bcast, sizeof(bcast));
    char fstate[16] = {0};
    (void)w45_read_text_bounded(cg2_frz, fstate, sizeof(fstate), NULL);
    if (fstate[0] != '0' || hub.app_launches_forwarded != 1ull) {
        w46_daily_hub_destroy(&hub);
        return 84;
    }

    /* 3. Real kernel inotify on /data/dijun-shared -> MEDIA_SCAN:/sdcard/DijunShared/... */
    char shared_img[W45_PATH_MAX];
    snprintf(shared_img, sizeof(shared_img), "%s/photo_w46_sync.jpg", hub.shared_dir);
    (void)w45_write_file_atomic(shared_img, "JFIF_MOCK_MEDIA_DATA", 20, 0644);

    char scan_cmd[512] = {0};
    bool got_scan = false;
    for (int i = 0; i < 20 && !got_scan; ++i) {
        while (w46_daily_hub_poll_inotify(&hub, scan_cmd, sizeof(scan_cmd)) > 0) {
            if (strcmp(scan_cmd, "MEDIA_SCAN:/sdcard/DijunShared/photo_w46_sync.jpg\n") == 0) {
                got_scan = true;
                break;
            }
        }
        if (!got_scan) usleep(5000);
    }
    if (!got_scan || hub.media_scans_emitted == 0ull) {
        w46_daily_hub_destroy(&hub);
        return 85;
    }

    /* 4. Play Store PACKAGE_ADDED -> --sync-only SceneBoard broker DB dual-write + PACKAGE_REMOVED */
    if (installer_bin && installer_bin[0] && sample_apk && sample_apk[0]) {
        char cont_apk_host[W45_PATH_MAX];
        snprintf(cont_apk_host, sizeof(cont_apk_host),
                 "%s/data/virt_service/anco_data/app/com.dijun.anco.ime/base.apk", sr);
        const char *sl = strrchr(cont_apk_host, '/');
        char par[W45_PATH_MAX];
        memcpy(par, cont_apk_host, (size_t)(sl - cont_apk_host));
        par[sl - cont_apk_host] = '\0';
        (void)w45_mkdir_p(par, 0755);
        if (copy_small_bin(sample_apk, cont_apk_host) != 0) {
            w46_daily_hub_destroy(&hub);
            return 86;
        }
        int prc = w46_daily_hub_handle_line(
            &hub, "PKG_ADDED:com.dijun.anco.ime:/data/app/com.dijun.anco.ime/base.apk\n",
            bcast, sizeof(bcast));
        char reg_p[W45_PATH_MAX];
        snprintf(reg_p, sizeof(reg_p), "%s/data/virt_service/installed/com.dijun.anco.ime.json", sr);
        struct stat st_r;
        if (prc != ANCO_OK || hub.pkg_sync_added != 1ull || stat(reg_p, &st_r) != 0) {
            w46_daily_hub_destroy(&hub);
            return 87;
        }
        int rrc = w46_daily_hub_handle_line(&hub, "PKG_REMOVED:com.dijun.anco.ime\n", bcast, sizeof(bcast));
        if (rrc != ANCO_OK || hub.pkg_sync_removed != 1ull || stat(reg_p, &st_r) == 0) {
            w46_daily_hub_destroy(&hub);
            return 88;
        }
    }

    w46_daily_hub_destroy(&hub);
    return 0;
}

/* ---------- Test 9: True Binder/AIDL Composer3 V3 + Audio Core V2 ---------- */
static int test_aidl_hwc3_and_audio_core_v2(void) {
    if (dijun_anco_hwc3_aidl_self_test() != 0) return 90;
    if (dijun_anco_audio_aidl_self_test() != 0) return 91;
    return 0;
}

/* ---------- Test 10: HB-1 Software KeyMint V3 + Software Gatekeeper V1 ---------- */
static int test_hb1_software_keymint_and_gatekeeper(void) {
    if (dijun_anco_keymint_sw_self_test() != 0) return 95;
    if (dijun_anco_gatekeeper_sw_self_test() != 0) return 96;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <work_dir> [installer_bin] [sample_apk]\n", argv[0]);
        return 2;
    }
    const char *installer_bin = (argc >= 3) ? argv[2] : NULL;
    const char *sample_apk = (argc >= 4) ? argv[3] : NULL;

    int fd_before = count_open_fds();

    int rc = test_ns_freezer_and_mtalk_thaw_lease(argv[1]);
    if (rc != 0) { fprintf(stderr, "FAIL T1_ns_freezer_mtalk rc=%d\n", rc); return rc; }

    rc = test_unified_uds_dac();
    if (rc != 0) { fprintf(stderr, "FAIL T2_uds_dac rc=%d\n", rc); return rc; }

    rc = test_viewport_consumer_and_hap_bridge();
    if (rc != 0) { fprintf(stderr, "FAIL T3_viewport_hap_bridge rc=%d\n", rc); return rc; }

    rc = test_concurrent_audio_ring();
    if (rc != 0) { fprintf(stderr, "FAIL T4_audio_spsc rc=%d\n", rc); return rc; }

    rc = test_epoll_16way_concurrent_connect_and_mtalk_thaw(argv[1]);
    if (rc != 0) { fprintf(stderr, "FAIL T5_epoll_20way_connect_mtalk rc=%d\n", rc); return rc; }

    rc = test_epoll_concurrent_dns_32way();
    if (rc != 0) { fprintf(stderr, "FAIL T6_epoll_32way_dns rc=%d\n", rc); return rc; }

    rc = test_concurrent_adbd_epoll_relay_real();
    if (rc != 0) { fprintf(stderr, "FAIL T7_epoll_adbd_relay rc=%d\n", rc); return rc; }

    rc = test_daily_hub_clipboard_inotify_pkgsync(argv[1], installer_bin, sample_apk);
    if (rc != 0) { fprintf(stderr, "FAIL T8_daily_hub_sync rc=%d\n", rc); return rc; }

    rc = test_aidl_hwc3_and_audio_core_v2();
    if (rc != 0) { fprintf(stderr, "FAIL T9_aidl_hwc3_audio rc=%d\n", rc); return rc; }

    rc = test_hb1_software_keymint_and_gatekeeper();
    if (rc != 0) { fprintf(stderr, "FAIL T10_hb1_keymint_gatekeeper rc=%d\n", rc); return rc; }

    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    if (fd_delta != 0) {
        fprintf(stderr, "FAIL fd_leak: before=%d after=%d delta=%d\n", fd_before, fd_after, fd_delta);
        return 99;
    }
    printf("W46_ANCO_DAILY_SUITE_ALL_PASS tests=10 concurrent_connect=%d fd_delta=%d usb_ffs_opened=0\n",
           STRESS_CONCURRENT_STREAMS, fd_delta);
    return 0;
}
