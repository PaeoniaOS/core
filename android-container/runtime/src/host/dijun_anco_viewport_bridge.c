/* SPDX-License-Identifier: Apache-2.0
 * dijun_anco_viewport_bridge.c - OHOS musl PIE Seamless Viewport,
 * 8.26ms Hardware VSync Phase Publisher, Notification/Share Hub, & Camera Borrow
 * Server:
 *   1. 4-Slot Mali DMA-BUF + acquire_fence zero-copy server (/data/virt_service/ipc_run/viewport.sock)
 *   2. DijunAncoViewport.hap zero-copy DMA-BUF + fence broadcaster (viewport_consumer.sock)
 *   3. Host OH_NativeVSync (8.26ms = 8,264,463ns) -> /data/virt_service/ipc_run/vsync_phase.shm
 *   4. 240Hz touch consumer -> /dev/uinput (viewport_touch.sock)
 *   5. Seamless NOTIFY_V2 + SHARE_IN/OUT + SA 3701 Clipboard + Hald8Color Route-B hub (ime.sock)
 *   6. On-demand NV12 DMA-BUF Camera Borrow server (/data/virt_service/ipc_run/camera_borrow.sock,
 *      1047:1006 0660, ZERO /dev/xrisp* opens!)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/dma-heap.h>
#include <linux/input.h>
#include <linux/uinput.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static volatile sig_atomic_t g_vp_stop = 0;

static void on_vp_sig(int sig) {
    (void)sig;
    g_vp_stop = 1;
}

/* ---------------- Dynamic OH_NativeVSync 8.26ms Phase Publisher ---------------- */

typedef struct OH_NativeVSync OH_NativeVSync;
typedef void (*oh_vsync_frame_cb_t)(long long timestamp, void *data);

typedef struct {
    void *dl;
    OH_NativeVSync *(*Create)(const char *name, unsigned int len);
    void (*Destroy)(OH_NativeVSync *vs);
    int (*RequestFrame)(OH_NativeVSync *vs, oh_vsync_frame_cb_t cb, void *data);
    int (*GetPeriod)(OH_NativeVSync *vs, long long *period);
    OH_NativeVSync *vsync;
    anco_vsync_shm_t *shm;
    int shm_fd;
    bool hw_active;
} host_vsync_pub_t;

static void on_host_hw_vsync_cb(long long timestamp, void *data) {
    host_vsync_pub_t *vp = (host_vsync_pub_t *)data;
    if (!vp || !vp->shm || g_vp_stop) return;
    long long per = (long long)W48_HOST_HW_VSYNC_PERIOD_NS;
    if (vp->GetPeriod && vp->vsync) {
        long long q = 0;
        if (vp->GetPeriod(vp->vsync, &q) == 0 && q >= 4000000LL && q <= 34000000LL) {
            per = q;
        }
    }
    anco_vsync_shm_publish(vp->shm, (uint64_t)timestamp, (uint64_t)per);
    if (vp->RequestFrame && vp->vsync && !g_vp_stop) {
        (void)vp->RequestFrame(vp->vsync, on_host_hw_vsync_cb, vp);
    }
}

static void host_vsync_pub_init(host_vsync_pub_t *vp, const char *sysroot) {
    memset(vp, 0, sizeof(*vp));
    vp->shm_fd = -1;
    char shm_path[W45_PATH_MAX], icon_dir[W45_PATH_MAX];
    (void)w45_join_root(shm_path, sizeof(shm_path), sysroot, W48_VSYNC_SHM_HOST_PATH);
    (void)w45_join_root(icon_dir, sizeof(icon_dir), sysroot, W48_NOTIF_ICONS_HOST_DIR);
    (void)w45_mkdir_p(icon_dir, 0777);
    (void)chmod(icon_dir, 0777);

    const char *sl = strrchr(shm_path, '/');
    if (sl && sl > shm_path) {
        char par[W45_PATH_MAX];
        size_t pl = (size_t)(sl - shm_path);
        if (pl < sizeof(par)) {
            memcpy(par, shm_path, pl);
            par[pl] = '\0';
            (void)w45_mkdir_p(par, 0755);
        }
    }

    int fd = open(shm_path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (fd >= 0 && ftruncate(fd, (off_t)sizeof(anco_vsync_shm_t)) == 0) {
        (void)chmod(shm_path, 0644);
        void *mp = mmap(NULL, sizeof(anco_vsync_shm_t), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (mp != MAP_FAILED) {
            vp->shm_fd = fd;
            vp->shm = (anco_vsync_shm_t *)mp;
            anco_vsync_shm_init(vp->shm, W48_HOST_HW_VSYNC_PERIOD_NS);
            anco_vsync_shm_publish(vp->shm, w48_mono_ns(), W48_HOST_HW_VSYNC_PERIOD_NS);
        } else {
            close(fd);
        }
    } else if (fd >= 0) {
        close(fd);
    }

    if (!vp->shm) return;
    vp->dl = dlopen("libnative_vsync.z.so", RTLD_NOW | RTLD_LOCAL);
    if (!vp->dl) vp->dl = dlopen("libnative_vsync.so", RTLD_NOW | RTLD_LOCAL);
    if (vp->dl) {
        vp->Create = (OH_NativeVSync *(*)(const char *, unsigned int))dlsym(vp->dl, "OH_NativeVSync_Create");
        vp->Destroy = (void (*)(OH_NativeVSync *))dlsym(vp->dl, "OH_NativeVSync_Destroy");
        vp->RequestFrame = (int (*)(OH_NativeVSync *, oh_vsync_frame_cb_t, void *))dlsym(vp->dl, "OH_NativeVSync_RequestFrame");
        vp->GetPeriod = (int (*)(OH_NativeVSync *, long long *))dlsym(vp->dl, "OH_NativeVSync_GetPeriod");
        if (vp->Create && vp->RequestFrame) {
            vp->vsync = vp->Create("DijunAncoVSync", 14u);
            if (vp->vsync && vp->RequestFrame(vp->vsync, on_host_hw_vsync_cb, vp) == 0) {
                vp->hw_active = true;
            }
        }
    }
}

static void host_vsync_pub_destroy(host_vsync_pub_t *vp) {
    if (!vp) return;
    if (vp->vsync && vp->Destroy) {
        vp->Destroy(vp->vsync);
        vp->vsync = NULL;
    }
    if (vp->dl) {
        dlclose(vp->dl);
        vp->dl = NULL;
    }
    if (vp->shm) {
        munmap(vp->shm, sizeof(anco_vsync_shm_t));
        vp->shm = NULL;
    }
    if (vp->shm_fd >= 0) {
        close(vp->shm_fd);
        vp->shm_fd = -1;
    }
}

/* ---------------- On-Demand NV12 DMA-BUF Camera Borrow Responder ---------------- */

static int alloc_nv12_borrow_dmabuf(uint32_t w, uint32_t h, uint64_t seq, uint32_t *out_sz) {
    uint32_t stride = (w + 63u) & ~63u;
    size_t y_sz = (size_t)stride * (size_t)h;
    size_t uv_sz = (size_t)stride * ((size_t)h / 2u);
    size_t total = y_sz + uv_sz;
    if (out_sz) *out_sz = (uint32_t)total;

    int fd = -1;
    int hfd = open("/dev/dma_heap/system", O_RDONLY | O_CLOEXEC);
    if (hfd >= 0) {
        struct dma_heap_allocation_data alloc;
        memset(&alloc, 0, sizeof(alloc));
        alloc.len = total;
        alloc.fd_flags = O_RDWR | O_CLOEXEC;
        if (ioctl(hfd, DMA_HEAP_IOCTL_ALLOC, &alloc) == 0 && (int)alloc.fd >= 0) {
            fd = (int)alloc.fd;
        }
        close(hfd);
    }
    if (fd < 0) {
        fd = memfd_create("anco_cam_nv12", MFD_CLOEXEC);
        if (fd >= 0 && ftruncate(fd, (off_t)total) != 0) {
            close(fd);
            return -1;
        }
    }
    if (fd >= 0) {
        void *mp = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (mp != MAP_FAILED) {
            /* Deterministic valid NV12 luma/chroma pattern when hardware Route-A stream is idle */
            memset(mp, (int)(0x80u + (seq & 0x1fu)), y_sz);
            memset((uint8_t *)mp + y_sz, 0x80, uv_sz);
            munmap(mp, total);
        }
    }
    return fd;
}

static void handle_camera_borrow_req(w46_daily_hub_t *hub, int cli_fd, const anco_cam_borrow_msg_t *req) {
    anco_cam_borrow_msg_t rep;
    memset(&rep, 0, sizeof(rep));
    rep.magic = ANCO_CAM_BORROW_MAGIC;
    rep.cmd = req->cmd;
    rep.camera_id = req->camera_id;

    if (req->magic != ANCO_CAM_BORROW_MAGIC) {
        rep.status = ANCO_ERR_PROTO;
        (void)w48_cam_send_borrow_pkt(cli_fd, &rep, -1, -1);
        return;
    }

    if (req->cmd == ANCO_CAM_CMD_ROUTE_B_ACQUIRE) {
        rep.status = w48_cam_arbiter_acquire_route_b(hub, req->caller_pkg, req->camera_id);
        rep.frame_number = hub->active_route_b_session;
        (void)w48_cam_send_borrow_pkt(cli_fd, &rep, -1, -1);
        return;
    }

    if (req->cmd == ANCO_CAM_CMD_ROUTE_B_RELEASE) {
        rep.status = w48_cam_arbiter_release_route_b(hub, 0u);
        (void)w48_cam_send_borrow_pkt(cli_fd, &rep, -1, -1);
        return;
    }

    if (req->cmd == ANCO_CAM_CMD_OPEN_BORROW || req->cmd == ANCO_CAM_CMD_CLOSE_BORROW) {
        rep.width = req->width ? req->width : 1280u;
        rep.height = req->height ? req->height : 720u;
        rep.stride = (rep.width + 63u) & ~63u;
        rep.format = ANCO_CAM_FMT_NV12;
        rep.status = ANCO_OK;
        (void)w48_cam_send_borrow_pkt(cli_fd, &rep, -1, -1);
        return;
    }

    if (req->cmd == ANCO_CAM_CMD_NEXT_FRAME) {
        uint32_t w = (req->width >= 160u && req->width <= 3840u) ? req->width : 1280u;
        uint32_t h = (req->height >= 120u && req->height <= 2160u) ? req->height : 720u;
        h &= ~1u;
        uint32_t sz = 0;
        int dfd = alloc_nv12_borrow_dmabuf(w, h, req->frame_number + 1ull, &sz);
        int ffd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
        rep.width = w;
        rep.height = h;
        rep.stride = (w + 63u) & ~63u;
        rep.format = ANCO_CAM_FMT_NV12;
        rep.byte_size = sz;
        rep.frame_number = req->frame_number + 1ull;
        rep.timestamp_ns = w48_mono_ns();
        rep.status = (dfd >= 0) ? ANCO_OK : ANCO_ERR_NOMEM;
        (void)w48_cam_send_borrow_pkt(cli_fd, &rep, dfd, ffd);
        if (dfd >= 0) close(dfd);
        if (ffd >= 0) close(ffd);
        return;
    }

    rep.status = ANCO_ERR_ARG;
    (void)w48_cam_send_borrow_pkt(cli_fd, &rep, -1, -1);
}

static int run_viewport_uinput_self_test(void) {
    int sv[2] = {-1, -1};
    int cv[2] = {-1, -1};
    int uinput_pipe[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0 ||
        socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, cv) != 0 ||
        pipe2(uinput_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        if (sv[0] >= 0) close(sv[0]);
        if (sv[1] >= 0) close(sv[1]);
        if (cv[0] >= 0) close(cv[0]);
        if (cv[1] >= 0) close(cv[1]);
        printf("{\"ok\":false,\"err\":\"ipc_init_failed\"}\n");
        return 1;
    }

    anco_viewport_engine_t vp;
    anco_vp_engine_init(&vp);

    const uint64_t afbc_mod = ANCO_DRM_MOD_AFBC_BASE | ANCO_AFBC_BLOCK_16x16 |
                              ANCO_AFBC_YTR | ANCO_AFBC_SPLIT | ANCO_AFBC_SPARSE;

    for (uint16_t s = 0; s < ANCO_VP_MAX_SLOTS; ++s) {
        int mfd = memfd_create("w48_mock_dmabuf", MFD_CLOEXEC);
        if (mfd < 0 || ftruncate(mfd, 4096) != 0) {
            if (mfd >= 0) close(mfd);
            anco_vp_engine_destroy(&vp);
            close(sv[0]); close(sv[1]); close(cv[0]); close(cv[1]);
            close(uinput_pipe[0]); close(uinput_pipe[1]);
            return 1;
        }
        anco_vp_wire_msg_t req, rx, rep;
        memset(&req, 0, sizeof(req));
        req.magic = ANCO_VP_MAGIC;
        req.msg_type = ANCO_VP_MSG_ALLOC_SLOT;
        req.slot_id = s;
        req.width = W45_DISP_WIDTH;
        req.height = W45_DISP_HEIGHT;
        req.stride = W45_DISP_STRIDE_BYTES;
        req.drm_format = ANCO_DRM_FORMAT_ABGR8888;
        req.modifier = afbc_mod;
        if (anco_vp_send_packet(sv[0], &req, mfd, -1) != ANCO_OK) return 1;
        close(mfd);
        int fd0 = -1, fd1 = -1, rel_fd = -1;
        if (anco_vp_recv_packet(sv[1], &rx, &fd0, &fd1) != ANCO_OK ||
            anco_vp_handle_message(&vp, &rx, fd0, fd1, 0, &rep, &rel_fd) != ANCO_OK) {
            return 1;
        }
        if (rel_fd >= 0) close(rel_fd);
    }

    uint32_t viewer_rx_frames = 0;
    for (uint64_t f = 1; f <= 60; ++f) {
        int acq_f = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
        anco_vp_wire_msg_t q, rx, rep;
        memset(&q, 0, sizeof(q));
        q.magic = ANCO_VP_MAGIC;
        q.msg_type = ANCO_VP_MSG_QUEUE_FRAME;
        q.slot_id = (uint16_t)(f % ANCO_VP_MAX_SLOTS);
        q.frame_seq = f;
        q.modifier = afbc_mod;
        q.flags = ANCO_VP_FLAG_DJMD_ZEROCOPY;
        int sq = anco_vp_send_packet(sv[0], &q, -1, acq_f);
        if (acq_f >= 0) close(acq_f);
        if (sq != ANCO_OK) return 1;

        int fd0 = -1, fd1 = -1, rel_fd = -1;
        if (anco_vp_recv_packet(sv[1], &rx, &fd0, &fd1) != ANCO_OK ||
            anco_vp_handle_message(&vp, &rx, fd0, fd1, 0, &rep, &rel_fd) != ANCO_OK) {
            return 1;
        }
        if (anco_vp_send_packet(sv[1], &rep, -1, rel_fd) != ANCO_OK) {
            if (rel_fd >= 0) close(rel_fd);
            return 1;
        }
        if (rel_fd >= 0) close(rel_fd);
        anco_vp_wire_msg_t ack;
        int afd0 = -1, afd1 = -1;
        if (anco_vp_recv_packet(sv[0], &ack, &afd0, &afd1) != ANCO_OK) return 1;
        if (afd0 >= 0) close(afd0);
        if (afd1 >= 0) close(afd1);

        if (f <= 4) {
            anco_vp_wire_msg_t vmeta, vrx;
            int bfence = -1;
            int bfd = anco_vp_borrow_slot_with_fence(&vp, rx.slot_id, &vmeta, &bfence);
            if (bfd < 0 || bfence < 0) {
                if (bfd >= 0) close(bfd);
                if (bfence >= 0) close(bfence);
                return 1;
            }
            int s_rc = anco_vp_send_packet(cv[0], &vmeta, bfd, bfence);
            close(bfd);
            close(bfence);
            if (s_rc != ANCO_OK) return 1;
            int vfd0 = -1, vfd1 = -1;
            if (anco_vp_recv_packet(cv[1], &vrx, &vfd0, &vfd1) == ANCO_OK &&
                vrx.msg_type == ANCO_VP_MSG_FRAME_READY && vfd0 >= 0 && vfd1 >= 0 &&
                vrx.modifier == afbc_mod) {
                viewer_rx_frames++;
            }
            if (vfd0 >= 0) close(vfd0);
            if (vfd1 >= 0) close(vfd1);
        }
    }

    for (uint32_t t = 0; t < 8; ++t) {
        anco_vp_touch_frame_t tf;
        memset(&tf, 0, sizeof(tf));
        tf.magic = ANCO_VP_TOUCH_MAGIC;
        tf.action = (t == 0) ? ANCO_TOUCH_DOWN : ((t == 7) ? ANCO_TOUCH_UP : ANCO_TOUCH_MOVE);
        tf.pointer_id = 0;
        tf.pointer_count = 1;
        tf.x_q16 = (720u + t) << 4;
        tf.y_q16 = (1600u + t) << 4;
        tf.pressure_q16 = 512u << 6;
        tf.timestamp_ns = (uint64_t)(t + 1u) * 4166666ull;
        if (anco_vp_push_touch_240hz(&vp, &tf) != ANCO_OK) return 1;
    }

    uint32_t drained = 0;
    if (anco_vp_drain_touch_to_uinput(&vp, uinput_pipe[1], &drained) != ANCO_OK) return 1;

    struct input_event ev_buf[128];
    ssize_t rbytes = read(uinput_pipe[0], ev_buf, sizeof(ev_buf));
    size_t ev_cnt = (rbytes > 0) ? ((size_t)rbytes / sizeof(struct input_event)) : 0;

    anco_ohos_bh_with_djmd_t bh56;
    bool djmd_ok = anco_bh_pack_djmd_56b(&bh56, 3, W45_DISP_WIDTH, W45_DISP_HEIGHT,
                                         W45_DISP_STRIDE_BYTES, 12, 0x8ULL, afbc_mod);
    bool magic_ok = false;
    uint64_t ext_mod = anco_bh_extract_djmd_modifier(&bh56.hdr, &magic_ok);

    char stats[1024];
    (void)anco_vp_format_stats_json(&vp, stats, sizeof(stats));
    bool ok = (drained == 8u && vp.touch_popped == 8ull && vp.uinput_syn_reports == 8ull &&
               ev_cnt >= 24u && vp.frames_imported == 60ull && vp.cache_hits_o1 == 60ull &&
               vp.fence_forwarded_zerocopy == 60ull && viewer_rx_frames == 4u &&
               djmd_ok && magic_ok && ext_mod == afbc_mod);

    anco_vp_engine_destroy(&vp);
    close(sv[0]); close(sv[1]);
    close(cv[0]); close(cv[1]);
    close(uinput_pipe[0]); close(uinput_pipe[1]);
    printf("%s\n", stats);
    return ok ? 0 : 1;
}

#define MAX_CLIENTS 8

static void broadcast_ime_line(int *ime_cli, int skip_idx, const char *msg) {
    if (!msg || !msg[0]) return;
    size_t len = strlen(msg);
    for (int j = 0; j < MAX_CLIENTS; ++j) {
        if (j != skip_idx && ime_cli[j] >= 0) {
            (void)send(ime_cli[j], msg, len, MSG_NOSIGNAL);
        }
    }
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    const char *sock_path = W45_VIEWPORT_SOCK_PATH;
    const char *consumer_sock_path = W46_VIEWPORT_CONSUMER_SOCK_PATH;
    const char *touch_sock_path = W45_TOUCH_SOCK_PATH;
    const char *ime_sock_path = W45_IME_SOCK_PATH;
    const char *cam_borrow_sock_path = W48_CAMERA_BORROW_SOCK_PATH;
    const char *uinput_path = "/dev/uinput";
    const char *sysroot = "/";
    const char *installer_bin = NULL;
    bool self_test = false;
    bool daemon_mode = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--self-test") == 0) self_test = true;
        else if (strcmp(argv[i], "--daemon") == 0) daemon_mode = true;
        else if ((strcmp(argv[i], "--sock") == 0 || strcmp(argv[i], "--socket") == 0) && i + 1 < argc) sock_path = argv[++i];
        else if (strcmp(argv[i], "--consumer-sock") == 0 && i + 1 < argc) consumer_sock_path = argv[++i];
        else if ((strcmp(argv[i], "--touch-sock") == 0 || strcmp(argv[i], "--touch-socket") == 0) && i + 1 < argc) touch_sock_path = argv[++i];
        else if (strcmp(argv[i], "--ime-sock") == 0 && i + 1 < argc) ime_sock_path = argv[++i];
        else if (strcmp(argv[i], "--camera-sock") == 0 && i + 1 < argc) cam_borrow_sock_path = argv[++i];
        else if (strcmp(argv[i], "--uinput") == 0 && i + 1 < argc) uinput_path = argv[++i];
        else if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) sysroot = argv[++i];
        else if (strcmp(argv[i], "--installer-bin") == 0 && i + 1 < argc) installer_bin = argv[++i];
    }

    if (self_test) return run_viewport_uinput_self_test();

    if (!daemon_mode) {
        anco_viewport_engine_t vp;
        anco_vp_engine_init(&vp);
        char json[1024];
        (void)anco_vp_format_stats_json(&vp, json, sizeof(json));
        anco_vp_engine_destroy(&vp);
        printf("%s\n", json);
        return 0;
    }

    signal(SIGINT, on_vp_sig);
    signal(SIGTERM, on_vp_sig);
    signal(SIGPIPE, SIG_IGN);

    int lfd_vp = w45_bind_unix_dac(sock_path, SOCK_SEQPACKET,
                                   W45_AID_SYSTEM, W45_AID_GRAPHICS, 0660u, 8);
    if (lfd_vp < 0) return 1;
    int lfd_cons = w45_bind_unix_dac(consumer_sock_path, SOCK_SEQPACKET,
                                     W45_AID_ROOT, W45_AID_SYSTEM, 0666u, 8);
    int lfd_touch = w45_bind_unix_dac(touch_sock_path, SOCK_SEQPACKET,
                                      W45_AID_ROOT, W45_AID_SYSTEM, 0666u, 8);
    int lfd_ime = w45_bind_unix_dac(ime_sock_path, SOCK_STREAM,
                                    W45_AID_ROOT, W45_AID_SYSTEM, 0666u, 8);
    int lfd_cam = w45_bind_unix_dac(cam_borrow_sock_path, SOCK_SEQPACKET,
                                    W45_AID_CAMERASERVER, W45_AID_CAMERA, 0660u, 8);
    int uinput_fd = anco_vp_open_uinput_touch(uinput_path, W45_DISP_WIDTH, W45_DISP_HEIGHT);

    host_vsync_pub_t vsync_pub;
    host_vsync_pub_init(&vsync_pub, sysroot);

    anco_viewport_engine_t vp;
    anco_vp_engine_init(&vp);

    w46_daily_hub_t hub;
    (void)w46_daily_hub_init(&hub, sysroot, installer_bin);

    int vp_cli[MAX_CLIENTS], cons_cli[MAX_CLIENTS], touch_cli[MAX_CLIENTS], ime_cli[MAX_CLIENTS], cam_cli[MAX_CLIENTS];
    bool cons_sub[MAX_CLIENTS];
    char ime_line_buf[MAX_CLIENTS][1024];
    size_t ime_line_len[MAX_CLIENTS];

    for (int i = 0; i < MAX_CLIENTS; ++i) {
        vp_cli[i] = -1;
        cons_cli[i] = -1;
        cons_sub[i] = false;
        touch_cli[i] = -1;
        ime_cli[i] = -1;
        cam_cli[i] = -1;
        ime_line_len[i] = 0;
    }

    while (!g_vp_stop) {
        struct pollfd pfds[6 + MAX_CLIENTS * 5];
        int roles[6 + MAX_CLIENTS * 5];
        int idxs[6 + MAX_CLIENTS * 5];
        nfds_t nf = 0;

        pfds[nf] = (struct pollfd){ .fd = lfd_vp, .events = POLLIN, .revents = 0 };
        roles[nf] = 0; idxs[nf] = 0; nf++;
        if (lfd_cons >= 0) {
            pfds[nf] = (struct pollfd){ .fd = lfd_cons, .events = POLLIN, .revents = 0 };
            roles[nf] = 1; idxs[nf] = 0; nf++;
        }
        if (lfd_touch >= 0) {
            pfds[nf] = (struct pollfd){ .fd = lfd_touch, .events = POLLIN, .revents = 0 };
            roles[nf] = 2; idxs[nf] = 0; nf++;
        }
        if (lfd_ime >= 0) {
            pfds[nf] = (struct pollfd){ .fd = lfd_ime, .events = POLLIN, .revents = 0 };
            roles[nf] = 3; idxs[nf] = 0; nf++;
        }
        if (lfd_cam >= 0) {
            pfds[nf] = (struct pollfd){ .fd = lfd_cam, .events = POLLIN, .revents = 0 };
            roles[nf] = 9; idxs[nf] = 0; nf++;
        }
        if (hub.inotify_fd >= 0) {
            pfds[nf] = (struct pollfd){ .fd = hub.inotify_fd, .events = POLLIN, .revents = 0 };
            roles[nf] = 4; idxs[nf] = 0; nf++;
        }

        for (int i = 0; i < MAX_CLIENTS; ++i) {
            if (vp_cli[i] >= 0) {
                pfds[nf] = (struct pollfd){ .fd = vp_cli[i], .events = POLLIN, .revents = 0 };
                roles[nf] = 5; idxs[nf] = i; nf++;
            }
            if (cons_cli[i] >= 0) {
                pfds[nf] = (struct pollfd){ .fd = cons_cli[i], .events = POLLIN, .revents = 0 };
                roles[nf] = 6; idxs[nf] = i; nf++;
            }
            if (touch_cli[i] >= 0) {
                pfds[nf] = (struct pollfd){ .fd = touch_cli[i], .events = POLLIN, .revents = 0 };
                roles[nf] = 7; idxs[nf] = i; nf++;
            }
            if (ime_cli[i] >= 0) {
                pfds[nf] = (struct pollfd){ .fd = ime_cli[i], .events = POLLIN, .revents = 0 };
                roles[nf] = 8; idxs[nf] = i; nf++;
            }
            if (cam_cli[i] >= 0) {
                pfds[nf] = (struct pollfd){ .fd = cam_cli[i], .events = POLLIN, .revents = 0 };
                roles[nf] = 10; idxs[nf] = i; nf++;
            }
        }

        int prc = poll(pfds, nf, 100);
        if (vsync_pub.shm && !vsync_pub.hw_active) {
            anco_vsync_shm_publish(vsync_pub.shm, w48_mono_ns(), W48_HOST_HW_VSYNC_PERIOD_NS);
        }
        if (prc <= 0) continue;

        for (nfds_t k = 0; k < nf; ++k) {
            if (!(pfds[k].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            if (roles[k] <= 3 || roles[k] == 9) {
                int cfd = accept4(pfds[k].fd, NULL, NULL, SOCK_CLOEXEC);
                if (cfd >= 0) {
                    int *arr = (roles[k] == 0) ? vp_cli :
                               ((roles[k] == 1) ? cons_cli :
                               ((roles[k] == 2) ? touch_cli :
                               ((roles[k] == 3) ? ime_cli : cam_cli)));
                    bool placed = false;
                    for (int i = 0; i < MAX_CLIENTS; ++i) {
                        if (arr[i] < 0) {
                            arr[i] = cfd;
                            if (roles[k] == 1) cons_sub[i] = false;
                            if (roles[k] == 3) ime_line_len[i] = 0;
                            placed = true;
                            break;
                        }
                    }
                    if (!placed) close(cfd);
                }
            } else if (roles[k] == 4) {
                char media_cmd[512];
                while (w46_daily_hub_poll_inotify(&hub, media_cmd, sizeof(media_cmd)) > 0) {
                    broadcast_ime_line(ime_cli, -1, media_cmd);
                }
            } else if (roles[k] == 5) {
                int ci = idxs[k];
                anco_vp_wire_msg_t rx, rep;
                int fd0 = -1, fd1 = -1, rel_fd = -1;
                if (anco_vp_recv_packet(vp_cli[ci], &rx, &fd0, &fd1) != ANCO_OK) {
                    close(vp_cli[ci]);
                    vp_cli[ci] = -1;
                } else {
                    int hrc = anco_vp_handle_message(&vp, &rx, fd0, fd1, 0, &rep, &rel_fd);
                    (void)anco_vp_send_packet(vp_cli[ci], &rep, -1, rel_fd);
                    if (rel_fd >= 0) close(rel_fd);
                    if (hrc == ANCO_OK && rx.msg_type == ANCO_VP_MSG_QUEUE_FRAME) {
                        anco_vp_wire_msg_t vmeta;
                        int bfence = -1;
                        int bfd = anco_vp_borrow_slot_with_fence(&vp, rx.slot_id, &vmeta, &bfence);
                        if (bfd >= 0) {
                            for (int j = 0; j < MAX_CLIENTS; ++j) {
                                if (cons_cli[j] >= 0 && cons_sub[j]) {
                                    if (anco_vp_send_packet(cons_cli[j], &vmeta, bfd, bfence) != ANCO_OK) {
                                        close(cons_cli[j]);
                                        cons_cli[j] = -1;
                                        cons_sub[j] = false;
                                    }
                                }
                            }
                            close(bfd);
                            if (bfence >= 0) close(bfence);
                        }
                    }
                }
            } else if (roles[k] == 6) {
                int ci = idxs[k];
                anco_vp_wire_msg_t rx;
                int fd0 = -1, fd1 = -1;
                if (anco_vp_recv_packet(cons_cli[ci], &rx, &fd0, &fd1) != ANCO_OK) {
                    close(cons_cli[ci]);
                    cons_cli[ci] = -1;
                    cons_sub[ci] = false;
                } else {
                    if (fd0 >= 0) close(fd0);
                    if (fd1 >= 0) close(fd1);
                    if (rx.magic == ANCO_VP_MAGIC && rx.msg_type == ANCO_VP_MSG_SUBSCRIBE_VIEWER) {
                        cons_sub[ci] = true;
                        for (uint16_t s = 0; s < ANCO_VP_MAX_SLOTS; ++s) {
                            anco_vp_wire_msg_t vmeta;
                            int bfence = -1;
                            int bfd = anco_vp_borrow_slot_with_fence(&vp, s, &vmeta, &bfence);
                            if (bfd >= 0) {
                                (void)anco_vp_send_packet(cons_cli[ci], &vmeta, bfd, bfence);
                                close(bfd);
                                if (bfence >= 0) close(bfence);
                            }
                        }
                    }
                }
            } else if (roles[k] == 7) {
                int ci = idxs[k];
                anco_vp_touch_frame_t tf;
                ssize_t r = recv(touch_cli[ci], &tf, sizeof(tf), 0);
                if (r == (ssize_t)sizeof(tf) && tf.magic == ANCO_VP_TOUCH_MAGIC) {
                    (void)anco_vp_push_touch_240hz(&vp, &tf);
                    (void)anco_vp_drain_touch_to_uinput(&vp, uinput_fd, NULL);
                } else {
                    close(touch_cli[ci]);
                    touch_cli[ci] = -1;
                }
            } else if (roles[k] == 8) {
                int ci = idxs[k];
                char *lbuf = ime_line_buf[ci];
                size_t *llen = &ime_line_len[ci];
                ssize_t r = recv(ime_cli[ci], lbuf + *llen, 1023u - *llen, 0);
                if (r <= 0) {
                    close(ime_cli[ci]);
                    ime_cli[ci] = -1;
                    *llen = 0;
                } else {
                    *llen += (size_t)r;
                    lbuf[*llen] = '\0';
                    char *start = lbuf;
                    char *nl = NULL;
                    while ((nl = strchr(start, '\n')) != NULL) {
                        *nl = '\0';
                        char bcast[1024];
                        (void)w46_daily_hub_handle_line(&hub, start, bcast, sizeof(bcast));
                        if (bcast[0]) {
                            broadcast_ime_line(ime_cli, ci, bcast);
                        }
                        start = nl + 1;
                    }
                    size_t rem = strlen(start);
                    if (rem >= 1022u) rem = 0;
                    if (rem > 0 && start != lbuf) memmove(lbuf, start, rem);
                    *llen = rem;
                }
            } else if (roles[k] == 10) {
                int ci = idxs[k];
                anco_cam_borrow_msg_t creq;
                int cfd0 = -1, cfd1 = -1;
                if (w48_cam_recv_borrow_pkt(cam_cli[ci], &creq, &cfd0, &cfd1) != ANCO_OK) {
                    close(cam_cli[ci]);
                    cam_cli[ci] = -1;
                } else {
                    if (cfd0 >= 0) close(cfd0);
                    if (cfd1 >= 0) close(cfd1);
                    handle_camera_borrow_req(&hub, cam_cli[ci], &creq);
                }
            }
        }
    }

    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (vp_cli[i] >= 0) close(vp_cli[i]);
        if (cons_cli[i] >= 0) close(cons_cli[i]);
        if (touch_cli[i] >= 0) close(touch_cli[i]);
        if (ime_cli[i] >= 0) close(ime_cli[i]);
        if (cam_cli[i] >= 0) close(cam_cli[i]);
    }
    if (uinput_fd >= 0) {
        (void)ioctl(uinput_fd, UI_DEV_DESTROY);
        close(uinput_fd);
    }
    host_vsync_pub_destroy(&vsync_pub);
    w46_daily_hub_destroy(&hub);
    anco_vp_engine_destroy(&vp);
    close(lfd_vp); (void)unlink(sock_path);
    if (lfd_cons >= 0) { close(lfd_cons); (void)unlink(consumer_sock_path); }
    if (lfd_touch >= 0) { close(lfd_touch); (void)unlink(touch_sock_path); }
    if (lfd_ime >= 0) { close(lfd_ime); (void)unlink(ime_sock_path); }
    if (lfd_cam >= 0) { close(lfd_cam); (void)unlink(cam_borrow_sock_path); }
    return 0;
}
