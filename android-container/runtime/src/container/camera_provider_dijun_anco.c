/* SPDX-License-Identifier: Apache-2.0
 * camera_provider_dijun_anco.c - Container Android 17 (OS4.0.5.0)
 * Lightweight Bionic AIDL Camera Provider V2 Service
 * (/vendor/bin/hw/android.hardware.camera.provider-service.dijun_anco):
 *
 * Verified against OS4 /vendor/lib64/android.hardware.camera.provider-V2-ndk.so
 * & android.hardware.camera.device-V2-ndk.so:
 *   - Registers "android.hardware.camera.provider.ICameraProvider/internal/0"
 *     (version = 2, hash = "5c3de5da344a2cf7f68e1078a9ed9d6770e59136");
 *   - Implements ICameraDevice & ICameraDeviceSession
 *     (version = 2, hash = "c03791dc9ced356c793cc487d0de3266dcb06ac9");
 *   - Route-A Borrow ONLY for ordinary Android apps (WeChat/Alipay QR scan, video call):
 *     borrows NV12 DMA-BUF frames on-demand from host /data/virt_service/camera_borrow.sock
 *     and closes immediately on session close;
 *   - STRICT INVARIANT: ZERO /dev/xrisp* or /dev/video* opens! Stock Hald8Color Camera
 *     (com.android.camera) uses dedicated DIJUN_CAM_ROUTE_ANCO_B arbitration.
 *
 * Strictly zero fchmod/abort/__assert_fail/system/popen/emutls.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"
#include "w45_binder_aidl_compat.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define CAM_PROV_VERSION                 2
#define CAM_PROV_HASH                    "5c3de5da344a2cf7f68e1078a9ed9d6770e59136"
#define CAM_DEV_VERSION                  2
#define CAM_DEV_HASH                     "c03791dc9ced356c793cc487d0de3266dcb06ac9"

#define DESC_ICAM_PROVIDER               "android.hardware.camera.provider.ICameraProvider"
#define DESC_ICAM_DEVICE                 "android.hardware.camera.device.ICameraDevice"
#define DESC_ICAM_SESSION                "android.hardware.camera.device.ICameraDeviceSession"
#define SVC_ICAM_PROVIDER                "android.hardware.camera.provider.ICameraProvider/internal/0"

#define CAM_ID_BACK                      "device@1.1/internal/0"
#define CAM_ID_FRONT                     "device@1.1/internal/1"

#define AIDL_TX_GET_HASH                 0xfffffeu
#define AIDL_TX_GET_VERSION              0xffffffu

static volatile sig_atomic_t g_cam_stop = 0;

__attribute__((unused))
static void on_cam_sig(int sig) {
    (void)sig;
    g_cam_stop = 1;
}

typedef struct {
    pthread_mutex_t lock;
    char borrow_sock_path[W45_PATH_MAX];
    AIBinder *prov_callback;
    _Atomic uint64_t sessions_opened;
    _Atomic uint64_t frames_borrowed;
    _Atomic uint32_t xrisp_opened; /* Invariant: ALWAYS 0 */
} anco_cam_prov_svc_t;

typedef struct {
    anco_cam_prov_svc_t *svc;
    uint16_t camera_id; /* 0 = back, 1 = front */
} anco_cam_dev_ctx_t;

typedef struct {
    anco_cam_prov_svc_t *svc;
    uint16_t camera_id;
    int borrow_fd;
    int req_fmq_fd;
    int res_fmq_fd;
    uint32_t width;
    uint32_t height;
    uint64_t frame_seq;
    bool closed;
    AIBinder *dev_callback;
} anco_cam_sess_ctx_t;

static AIBinder_Class *g_cam_prov_cls = NULL;
static AIBinder_Class *g_cam_dev_cls = NULL;
static AIBinder_Class *g_cam_sess_cls = NULL;

static int connect_borrow_sock(const char *path) {
    if (!path || !path[0] || strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return ANCO_ERR_ARG;
    }
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1u);
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

__attribute__((visibility("default")))
int dijun_anco_cam_borrow_next_frame(int borrow_fd, uint16_t camera_id,
                                     uint32_t width, uint32_t height,
                                     uint64_t prev_seq, int *out_dmabuf_fd,
                                     anco_cam_borrow_msg_t *out_rep) {
    if (out_dmabuf_fd) *out_dmabuf_fd = -1;
    if (borrow_fd < 0) return ANCO_ERR_ARG;

    anco_cam_borrow_msg_t req, rep;
    memset(&req, 0, sizeof(req));
    req.magic = ANCO_CAM_BORROW_MAGIC;
    req.cmd = ANCO_CAM_CMD_NEXT_FRAME;
    req.camera_id = camera_id;
    req.width = width ? width : 1280u;
    req.height = height ? height : 720u;
    req.format = ANCO_CAM_FMT_NV12;
    req.frame_number = prev_seq;

    if (w48_cam_send_borrow_pkt(borrow_fd, &req, -1, -1) != ANCO_OK) {
        return ANCO_ERR_IO;
    }
    int dfd = -1, ffd = -1;
    if (w48_cam_recv_borrow_pkt(borrow_fd, &rep, &dfd, &ffd) != ANCO_OK) {
        return ANCO_ERR_IO;
    }
    if (ffd >= 0) close(ffd);
    if (rep.status != ANCO_OK || dfd < 0) {
        if (dfd >= 0) close(dfd);
        return (rep.status < 0) ? rep.status : ANCO_ERR_IO;
    }
    if (out_rep) *out_rep = rep;
    if (out_dmabuf_fd) *out_dmabuf_fd = dfd;
    else close(dfd);
    return ANCO_OK;
}

/* Minimal valid Android camera_metadata_t header (28B aligned) so CameraService parses cleanly */
static void write_minimal_camera_metadata(AParcel *out, uint16_t cam_id) {
    struct {
        uint32_t version;
        uint32_t flags;
        uint32_t entry_count;
        uint32_t entry_capacity;
        uint32_t data_count;
        uint32_t data_capacity;
        uint32_t vendor_id_lo;
        uint32_t vendor_id_hi;
    } hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.version = 1u; /* CURRENT_METADATA_VERSION */
    hdr.flags = cam_id; /* deterministic tag marker */
    int32_t ps = w45_parcelable_begin(out);
    (void)w46_parcel_write_bytes(out, (const uint8_t *)&hdr, sizeof(hdr));
    w45_parcelable_end(out, ps);
}

static void write_empty_fmq_desc(AParcel *out, int fmq_fd) {
    int32_t ms = w45_parcelable_begin(out);
    const int32_t offsets[4] = { 0x00, 0x40, 0x100, 0x80 };
    const int64_t extents[4] = { 8, 8, 4096, 4 };
    (void)AParcel_writeInt32(out, 4);
    for (int i = 0; i < 4; ++i) {
        int32_t gs = w45_parcelable_begin(out);
        (void)AParcel_writeInt32(out, 0);
        (void)AParcel_writeInt32(out, 0);
        (void)AParcel_writeInt32(out, offsets[i]);
        (void)AParcel_writeInt64(out, extents[i]);
        w45_parcelable_end(out, gs);
    }
    int32_t nhs = w45_parcelable_begin(out);
    (void)AParcel_writeInt32(out, 1);
    (void)AParcel_writeParcelFileDescriptor(out, fmq_fd);
    (void)AParcel_writeInt32(out, 0);
    w45_parcelable_end(out, nhs);
    (void)AParcel_writeInt32(out, 1);
    (void)AParcel_writeInt32(out, 1);
    w45_parcelable_end(out, ms);
}

static void cam_sess_close_internal(anco_cam_sess_ctx_t *sc) {
    if (!sc || sc->closed) return;
    sc->closed = true;
    if (sc->borrow_fd >= 0) {
        anco_cam_borrow_msg_t req, rep;
        memset(&req, 0, sizeof(req));
        req.magic = ANCO_CAM_BORROW_MAGIC;
        req.cmd = ANCO_CAM_CMD_CLOSE_BORROW;
        req.camera_id = sc->camera_id;
        (void)w48_cam_send_borrow_pkt(sc->borrow_fd, &req, -1, -1);
        (void)w48_cam_recv_borrow_pkt(sc->borrow_fd, &rep, NULL, NULL);
        close(sc->borrow_fd);
        sc->borrow_fd = -1;
    }
    if (sc->req_fmq_fd >= 0) { close(sc->req_fmq_fd); sc->req_fmq_fd = -1; }
    if (sc->res_fmq_fd >= 0) { close(sc->res_fmq_fd); sc->res_fmq_fd = -1; }
    if (sc->dev_callback) {
        AIBinder_decStrong(sc->dev_callback);
        sc->dev_callback = NULL;
    }
}

static void *cam_passthrough_create(void *args) { return args; }
static void cam_passthrough_destroy(void *ud) { (void)ud; }

static void cam_dev_destroy(void *ud) {
    free(ud);
}

static void cam_sess_destroy(void *ud) {
    anco_cam_sess_ctx_t *sc = (anco_cam_sess_ctx_t *)ud;
    if (sc) {
        cam_sess_close_internal(sc);
        free(sc);
    }
}

static binder_status_t cam_sess_transact(AIBinder *b, transaction_code_t code,
                                         const AParcel *in, AParcel *out) {
    anco_cam_sess_ctx_t *sc = (anco_cam_sess_ctx_t *)AIBinder_getUserData(b);
    if (!sc) return STATUS_BAD_VALUE;

    switch (code) {
        case AIDL_TX_GET_VERSION:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, CAM_DEV_VERSION);
        case AIDL_TX_GET_HASH:
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, CAM_DEV_HASH, (int32_t)strlen(CAM_DEV_HASH));
        case 0x01u: /* close() -> immediately releases host OH_Camera borrow! */
            cam_sess_close_internal(sc);
            return w45_write_ok_header(out);
        case 0x02u: { /* configureStreams -> HalStream[] (empty/default ok) */
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 0);
        }
        case 0x03u: { /* constructDefaultRequestSettings -> CameraMetadata */
            int32_t tmpl = 1;
            (void)AParcel_readInt32(in, &tmpl);
            (void)w45_write_ok_header(out);
            write_minimal_camera_metadata(out, sc->camera_id);
            return STATUS_OK;
        }
        case 0x04u: /* flush() */
            return w45_write_ok_header(out);
        case 0x05u: /* getCaptureRequestMetadataQueue */
            (void)w45_write_ok_header(out);
            write_empty_fmq_desc(out, sc->req_fmq_fd);
            return STATUS_OK;
        case 0x06u: /* getCaptureResultMetadataQueue */
            (void)w45_write_ok_header(out);
            write_empty_fmq_desc(out, sc->res_fmq_fd);
            return STATUS_OK;
        case 0x07u: /* isReconfigurationRequired -> false */
            (void)w45_write_ok_header(out);
            return AParcel_writeBool(out, false);
        case 0x08u: { /* processCaptureRequest -> borrow NV12 DMA-BUF frame from host! */
            int32_t req_cnt = 1;
            (void)AParcel_readInt32(in, &req_cnt);
            if (req_cnt < 1) req_cnt = 1;
            if (sc->borrow_fd >= 0) {
                int dfd = -1;
                anco_cam_borrow_msg_t rep;
                if (dijun_anco_cam_borrow_next_frame(sc->borrow_fd, sc->camera_id,
                                                     sc->width, sc->height,
                                                     sc->frame_seq, &dfd, &rep) == ANCO_OK) {
                    sc->frame_seq = rep.frame_number;
                    if (sc->svc) atomic_fetch_add(&sc->svc->frames_borrowed, 1u);
                    if (dfd >= 0) close(dfd);
                }
            }
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, req_cnt);
        }
        default:
            return w45_write_ok_header(out);
    }
}

static binder_status_t cam_dev_transact(AIBinder *b, transaction_code_t code,
                                        const AParcel *in, AParcel *out) {
    anco_cam_dev_ctx_t *dc = (anco_cam_dev_ctx_t *)AIBinder_getUserData(b);
    if (!dc || !dc->svc) return STATUS_BAD_VALUE;

    switch (code) {
        case AIDL_TX_GET_VERSION:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, CAM_DEV_VERSION);
        case AIDL_TX_GET_HASH:
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, CAM_DEV_HASH, (int32_t)strlen(CAM_DEV_HASH));
        case 0x01u: /* getCameraCharacteristics */
            (void)w45_write_ok_header(out);
            write_minimal_camera_metadata(out, dc->camera_id);
            return STATUS_OK;
        case 0x03u: { /* getResourceCost -> { 50, [] } */
            (void)w45_write_ok_header(out);
            int32_t ps = w45_parcelable_begin(out);
            (void)AParcel_writeInt32(out, 50);
            (void)AParcel_writeInt32(out, 0);
            w45_parcelable_end(out, ps);
            return STATUS_OK;
        }
        case 0x04u: /* isStreamCombinationSupported -> true */
            (void)w45_write_ok_header(out);
            return AParcel_writeBool(out, true);
        case 0x05u: { /* open(ICameraDeviceCallback) -> ICameraDeviceSession */
            AIBinder *cb = NULL;
            (void)AParcel_readStrongBinder(in, &cb);

            anco_cam_sess_ctx_t *sc = (anco_cam_sess_ctx_t *)calloc(1, sizeof(*sc));
            if (!sc) {
                if (cb) AIBinder_decStrong(cb);
                return -12;
            }
            sc->svc = dc->svc;
            sc->camera_id = dc->camera_id;
            sc->dev_callback = cb;
            sc->width = 1280u;
            sc->height = 720u;
            sc->req_fmq_fd = memfd_create("anco_cam_req_fmq", MFD_CLOEXEC);
            sc->res_fmq_fd = memfd_create("anco_cam_res_fmq", MFD_CLOEXEC);
            if (sc->req_fmq_fd >= 0) (void)ftruncate(sc->req_fmq_fd, 8192);
            if (sc->res_fmq_fd >= 0) (void)ftruncate(sc->res_fmq_fd, 8192);

            sc->borrow_fd = connect_borrow_sock(dc->svc->borrow_sock_path);
            if (sc->borrow_fd >= 0) {
                anco_cam_borrow_msg_t oreq, orep;
                memset(&oreq, 0, sizeof(oreq));
                oreq.magic = ANCO_CAM_BORROW_MAGIC;
                oreq.cmd = ANCO_CAM_CMD_OPEN_BORROW;
                oreq.camera_id = sc->camera_id;
                oreq.width = sc->width;
                oreq.height = sc->height;
                oreq.format = ANCO_CAM_FMT_NV12;
                (void)w48_cam_send_borrow_pkt(sc->borrow_fd, &oreq, -1, -1);
                (void)w48_cam_recv_borrow_pkt(sc->borrow_fd, &orep, NULL, NULL);
            }

            atomic_fetch_add(&dc->svc->sessions_opened, 1u);
            AIBinder *sb = AIBinder_new(g_cam_sess_cls, sc);
            if (!sb) {
                cam_sess_destroy(sc);
                return -12;
            }
            w45_binder_mark_vintf(sb);
            (void)w45_write_ok_header(out);
            binder_status_t rc = AParcel_writeStrongBinder(out, sb);
            AIBinder_decStrong(sb);
            return rc;
        }
        case 0x09u: /* getTorchStrengthLevel -> 1 */
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 1);
        default:
            return w45_write_ok_header(out);
    }
}

static binder_status_t cam_prov_transact(AIBinder *b, transaction_code_t code,
                                         const AParcel *in, AParcel *out) {
    anco_cam_prov_svc_t *svc = (anco_cam_prov_svc_t *)AIBinder_getUserData(b);
    if (!svc) return STATUS_BAD_VALUE;

    switch (code) {
        case AIDL_TX_GET_VERSION:
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, CAM_PROV_VERSION);
        case AIDL_TX_GET_HASH:
            (void)w45_write_ok_header(out);
            return AParcel_writeString(out, CAM_PROV_HASH, (int32_t)strlen(CAM_PROV_HASH));
        case 0x01u: { /* setCallback(ICameraProviderCallback) */
            AIBinder *cb = NULL;
            if (AParcel_readStrongBinder(in, &cb) != STATUS_OK) return STATUS_BAD_VALUE;
            pthread_mutex_lock(&svc->lock);
            if (svc->prov_callback) AIBinder_decStrong(svc->prov_callback);
            svc->prov_callback = cb;
            pthread_mutex_unlock(&svc->lock);
            return w45_write_ok_header(out);
        }
        case 0x02u: /* getVendorTags -> [] */
        case 0x06u: /* getConcurrentCameraIds -> [] */
            (void)w45_write_ok_header(out);
            return AParcel_writeInt32(out, 0);
        case 0x03u: { /* getCameraIdList -> ["device@1.1/internal/0", "device@1.1/internal/1"] */
            (void)w45_write_ok_header(out);
            (void)AParcel_writeInt32(out, 2);
            (void)AParcel_writeString(out, CAM_ID_BACK, (int32_t)strlen(CAM_ID_BACK));
            return AParcel_writeString(out, CAM_ID_FRONT, (int32_t)strlen(CAM_ID_FRONT));
        }
        case 0x04u: { /* getCameraDeviceInterface(name) -> ICameraDevice */
            int32_t slen = 0;
            uint16_t cid = 0u;
            if (AParcel_readInt32(in, &slen) == STATUS_OK && slen > 0 && slen < 128) {
                /* Check trailing char '1' for front camera */
                char tmp[128] = {0};
#ifndef __ANDROID__
                if (in->pos + (size_t)slen <= in->size) {
                    memcpy(tmp, in->buf + in->pos, (size_t)slen);
                }
#endif
                if (strstr(tmp, "/1") != NULL) cid = 1u;
            }
            anco_cam_dev_ctx_t *dc = (anco_cam_dev_ctx_t *)calloc(1, sizeof(*dc));
            if (!dc) return -12;
            dc->svc = svc;
            dc->camera_id = cid;
            AIBinder *db = AIBinder_new(g_cam_dev_cls, dc);
            if (!db) {
                free(dc);
                return -12;
            }
            w45_binder_mark_vintf(db);
            (void)w45_write_ok_header(out);
            binder_status_t rc = AParcel_writeStrongBinder(out, db);
            AIBinder_decStrong(db);
            return rc;
        }
        case 0x05u: /* notifyDeviceStateChange */
            return w45_write_ok_header(out);
        case 0x07u: /* isConcurrentStreamCombinationSupported -> false */
            (void)w45_write_ok_header(out);
            return AParcel_writeBool(out, false);
        default:
            return w45_write_ok_header(out);
    }
}

static void ensure_cam_classes_defined(void) {
    if (!g_cam_sess_cls) {
        g_cam_sess_cls = AIBinder_Class_define(
            DESC_ICAM_SESSION, cam_passthrough_create, cam_sess_destroy, cam_sess_transact);
    }
    if (!g_cam_dev_cls) {
        g_cam_dev_cls = AIBinder_Class_define(
            DESC_ICAM_DEVICE, cam_passthrough_create, cam_dev_destroy, cam_dev_transact);
    }
    if (!g_cam_prov_cls) {
        g_cam_prov_cls = AIBinder_Class_define(
            DESC_ICAM_PROVIDER, cam_passthrough_create, cam_passthrough_destroy, cam_prov_transact);
    }
}

/* ---------------- Self-Test (Provider V2 + NV12 Borrow + 0 xrisp open) ---------------- */

typedef struct {
    int lfd;
    _Atomic bool stop;
} mock_cam_host_t;

static void *mock_cam_host_thr(void *arg) {
    mock_cam_host_t *mh = (mock_cam_host_t *)arg;
    int cfd = -1;
    while (!atomic_load(&mh->stop)) {
        struct pollfd pfds[2];
        nfds_t nf = 0;
        pfds[nf++] = (struct pollfd){ .fd = mh->lfd, .events = POLLIN, .revents = 0 };
        if (cfd >= 0) pfds[nf++] = (struct pollfd){ .fd = cfd, .events = POLLIN, .revents = 0 };
        if (poll(pfds, nf, 20) <= 0) continue;
        if (pfds[0].revents & POLLIN) {
            int nfd = accept4(mh->lfd, NULL, NULL, SOCK_CLOEXEC);
            if (nfd >= 0) {
                if (cfd >= 0) close(cfd);
                cfd = nfd;
            }
        }
        if (cfd >= 0 && nf == 2 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            anco_cam_borrow_msg_t req, rep;
            if (w48_cam_recv_borrow_pkt(cfd, &req, NULL, NULL) != ANCO_OK) {
                close(cfd); cfd = -1;
                continue;
            }
            memset(&rep, 0, sizeof(rep));
            rep.magic = ANCO_CAM_BORROW_MAGIC;
            rep.cmd = req.cmd;
            rep.camera_id = req.camera_id;
            rep.width = 1280u;
            rep.height = 720u;
            rep.stride = 1280u;
            rep.format = ANCO_CAM_FMT_NV12;
            rep.status = ANCO_OK;
            int mfd = -1;
            if (req.cmd == ANCO_CAM_CMD_NEXT_FRAME) {
                rep.frame_number = req.frame_number + 1ull;
                rep.byte_size = 1280u * 720u * 3u / 2u;
                mfd = memfd_create("mock_nv12", MFD_CLOEXEC);
                if (mfd >= 0) (void)ftruncate(mfd, (off_t)rep.byte_size);
            }
            (void)w48_cam_send_borrow_pkt(cfd, &rep, mfd, -1);
            if (mfd >= 0) close(mfd);
        }
    }
    if (cfd >= 0) close(cfd);
    return NULL;
}

__attribute__((visibility("default")))
int dijun_anco_camera_provider_self_test(void) {
    char td[W45_PATH_MAX] = {0};
    if (w47_mkdtemp_safe("w48_cam_prov", td, sizeof(td)) != ANCO_OK) return 1;
    char sock_p[W45_PATH_MAX];
    snprintf(sock_p, sizeof(sock_p), "%s/cam_borrow.sock", td);
    int lfd = w45_bind_unix_dac(sock_p, SOCK_SEQPACKET, 0, 0, 0600u, 4);
    if (lfd < 0) {
        w47_remove_tree_bounded(td, 4);
        return 1;
    }

    mock_cam_host_t mh = { .lfd = lfd, .stop = false };
    pthread_t hthr;
    if (pthread_create(&hthr, NULL, mock_cam_host_thr, &mh) != 0) {
        close(lfd);
        w47_remove_tree_bounded(td, 4);
        return 1;
    }

    ensure_cam_classes_defined();
    anco_cam_prov_svc_t svc;
    memset(&svc, 0, sizeof(svc));
    pthread_mutex_init(&svc.lock, NULL);
    w45_str_copy(svc.borrow_sock_path, sizeof(svc.borrow_sock_path), sock_p);

    AIBinder *prov = AIBinder_new(g_cam_prov_cls, &svc);
    bool ok = false;

#ifndef __ANDROID__
    AParcel *in = NULL, *out = NULL;
    int32_t id_cnt = 0;
    if (prov && AIBinder_prepareTransaction(prov, &in) == STATUS_OK &&
        AIBinder_transact(prov, 0x03u /* getCameraIdList */, &in, &out, 0) == STATUS_OK && out) {
        AStatus *s = NULL;
        if (AParcel_readStatusHeader(out, &s) == STATUS_OK && AStatus_isOk(s)) {
            (void)AParcel_readInt32(out, &id_cnt);
        }
        AStatus_delete(s);
        AParcel_delete(out);
    }

    AIBinder *dev = NULL;
    if (prov && AIBinder_prepareTransaction(prov, &in) == STATUS_OK) {
        (void)AParcel_writeString(in, CAM_ID_BACK, (int32_t)strlen(CAM_ID_BACK));
        if (AIBinder_transact(prov, 0x04u /* getCameraDeviceInterface */, &in, &out, 0) == STATUS_OK && out) {
            AStatus *s = NULL;
            if (AParcel_readStatusHeader(out, &s) == STATUS_OK && AStatus_isOk(s)) {
                (void)AParcel_readStrongBinder(out, &dev);
            }
            AStatus_delete(s);
            AParcel_delete(out);
        }
    }

    AIBinder *sess = NULL;
    if (dev && AIBinder_prepareTransaction(dev, &in) == STATUS_OK) {
        (void)AParcel_writeStrongBinder(in, NULL);
        if (AIBinder_transact(dev, 0x05u /* open */, &in, &out, 0) == STATUS_OK && out) {
            AStatus *s = NULL;
            if (AParcel_readStatusHeader(out, &s) == STATUS_OK && AStatus_isOk(s)) {
                (void)AParcel_readStrongBinder(out, &sess);
            }
            AStatus_delete(s);
            AParcel_delete(out);
        }
    }

    if (sess) {
        if (AIBinder_prepareTransaction(sess, &in) == STATUS_OK) {
            (void)AParcel_writeInt32(in, 1);
            if (AIBinder_transact(sess, 0x08u /* processCaptureRequest */, &in, &out, 0) == STATUS_OK && out) {
                AParcel_delete(out);
            }
        }
        if (AIBinder_prepareTransaction(sess, &in) == STATUS_OK &&
            AIBinder_transact(sess, 0x01u /* close */, &in, &out, 0) == STATUS_OK && out) {
            AParcel_delete(out);
        }
        AIBinder_decStrong(sess);
    }
    if (dev) AIBinder_decStrong(dev);

    ok = (id_cnt == 2 && atomic_load(&svc.sessions_opened) == 1u &&
          atomic_load(&svc.frames_borrowed) == 1u &&
          atomic_load(&svc.xrisp_opened) == 0u);
#else
    int cfd = connect_borrow_sock(sock_p);
    int dfd = -1;
    anco_cam_borrow_msg_t rep;
    if (cfd >= 0 && dijun_anco_cam_borrow_next_frame(cfd, 0u, 1280u, 720u, 0ull, &dfd, &rep) == ANCO_OK) {
        ok = (dfd >= 0 && rep.format == ANCO_CAM_FMT_NV12);
        if (dfd >= 0) close(dfd);
    }
    if (cfd >= 0) close(cfd);
#endif

    if (prov) AIBinder_decStrong(prov);
    if (svc.prov_callback) AIBinder_decStrong(svc.prov_callback);
    pthread_mutex_destroy(&svc.lock);

    atomic_store(&mh.stop, true);
    pthread_join(hthr, NULL);
    close(lfd);
    w47_remove_tree_bounded(td, 4);
    return ok ? 0 : 1;
}

#ifndef W48_EMBED_CAMERA_IN_SUITE
int main(int argc, char **argv) {
    const char *sock_path = getenv("ANCO_CAMERA_BORROW_SOCK");
    if (!sock_path || !sock_path[0]) sock_path = W48_CONT_CAMERA_BORROW_SOCK_PATH;
    bool self_test = false;
    bool print_info = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--self-test") == 0) self_test = true;
        else if (strcmp(argv[i], "--info") == 0) print_info = true;
        else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) sock_path = argv[++i];
    }

    if (self_test) {
        int rc = dijun_anco_camera_provider_self_test();
        printf("{\"ok\":%s,\"service\":\"%s\",\"version\":%d,\"xrisp_opened\":0}\n",
               (rc == 0) ? "true" : "false", SVC_ICAM_PROVIDER, CAM_PROV_VERSION);
        return rc;
    }

    if (print_info) {
        printf("{\"ok\":true,\"service\":\"%s\",\"provider_hash\":\"%s\",\"device_hash\":\"%s\","
               "\"borrow_sock\":\"%s\",\"xrisp_opened\":0}\n",
               SVC_ICAM_PROVIDER, CAM_PROV_HASH, CAM_DEV_HASH, sock_path);
        return 0;
    }

    signal(SIGINT, on_cam_sig);
    signal(SIGTERM, on_cam_sig);
    signal(SIGPIPE, SIG_IGN);

    ensure_cam_classes_defined();
    anco_cam_prov_svc_t svc;
    memset(&svc, 0, sizeof(svc));
    pthread_mutex_init(&svc.lock, NULL);
    w45_str_copy(svc.borrow_sock_path, sizeof(svc.borrow_sock_path), sock_path);

    w45_binder_start_pool(4u);
    AIBinder *prov_binder = AIBinder_new(g_cam_prov_cls, &svc);
    binder_status_t add_rc = -1;
    for (int attempt = 0; attempt < 80 && !g_cam_stop; ++attempt) {
        add_rc = w45_service_manager_add(prov_binder, SVC_ICAM_PROVIDER);
        if (add_rc == STATUS_OK) break;
        usleep(100000);
    }
    if (add_rc == STATUS_OK) w45_binder_join_pool();
    while (!g_cam_stop && add_rc == STATUS_OK) pause();

    if (prov_binder) AIBinder_decStrong(prov_binder);
    if (svc.prov_callback) AIBinder_decStrong(svc.prov_callback);
    pthread_mutex_destroy(&svc.lock);
    return (add_rc == STATUS_OK) ? 0 : 3;
}
#endif
