/* SPDX-License-Identifier: Apache-2.0
 * anco_fuse_passthrough.h - Android 17 Container Storage Layer Wiring for
 * Linux 6.18.32 Built-in CONFIG_FUSE_PASSTHROUGH=y.
 *
 * Matches Linux 6.18.32 include/uapi/linux/fuse.h ABI exactly:
 *   - FUSE_PASSTHROUGH            = (1ULL << 37)
 *   - FOPEN_PASSTHROUGH           = (1U << 7)
 *   - struct fuse_backing_map     = { int32_t fd; uint32_t flags; uint64_t padding; } (16B)
 *   - FUSE_DEV_IOC_BACKING_OPEN   = _IOW(229, 1, struct anco_fuse_backing_map)
 *   - FUSE_DEV_IOC_BACKING_CLOSE  = _IOW(229, 2, uint32_t)
 *
 * Strictly zero fchmod/abort/__assert_fail/emutls; fail-safe fallback to standard
 * FUSE or MS_BIND when kernel support is absent or restricted.
 */
#ifndef DIJUN_ANCO_FUSE_PASSTHROUGH_H
#define DIJUN_ANCO_FUSE_PASSTHROUGH_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ANCO_FUSE_DEV_IOC_MAGIC          229U
#define ANCO_FUSE_CAP_PASSTHROUGH        (1ULL << 37)
#define ANCO_FUSE_FOPEN_PASSTHROUGH      (1U << 7)
#define ANCO_FUSE_PT_MAX_STACK_DEPTH     2U
#define ANCO_FUSE_PT_MAX_BACKINGS        64U
#define ANCO_FUSE_PT_CONF_REL            "/data/virt_service/ipc_run/fuse_passthrough.conf"

#define ANCO_FUSE_PT_OK                  0
#define ANCO_FUSE_PT_FALLBACK            1

struct anco_fuse_backing_map {
    int32_t  fd;
    uint32_t flags;
    uint64_t padding;
};

typedef char anco_assert_fuse_backing_16b[(sizeof(struct anco_fuse_backing_map) == 16) ? 1 : -1];

#define ANCO_FUSE_DEV_IOC_BACKING_OPEN   _IOW(ANCO_FUSE_DEV_IOC_MAGIC, 1, struct anco_fuse_backing_map)
#define ANCO_FUSE_DEV_IOC_BACKING_CLOSE  _IOW(ANCO_FUSE_DEV_IOC_MAGIC, 2, uint32_t)

typedef enum {
    ANCO_FUSE_FB_NONE = 0,
    ANCO_FUSE_FB_KERNEL_UNSUPPORTED = 1,
    ANCO_FUSE_FB_STACK_DEPTH_ZERO = 2,
    ANCO_FUSE_FB_IOCTL_ENOTTY = 3,
    ANCO_FUSE_FB_IOCTL_EOPNOTSUPP = 4,
    ANCO_FUSE_FB_IOCTL_EPERM = 5,
    ANCO_FUSE_FB_SLOTS_FULL = 6,
    ANCO_FUSE_FB_DISABLED = 7,
} anco_fuse_fb_reason_t;

typedef int (*anco_fuse_ioctl_fn_t)(int fd, unsigned long req, void *arg, void *user);

typedef struct {
    bool     dev_fuse_present;
    bool     fuse_fs_registered;
    bool     passthrough_param_enabled;
    uint32_t max_stack_depth;
} anco_fuse_pt_caps_t;

typedef struct {
    bool     active;
    uint32_t backing_id;
    int32_t  backing_fd;
} anco_fuse_pt_slot_t;

typedef struct {
    pthread_mutex_t       lock;
    bool                  initialized;
    bool                  passthrough_active;
    uint32_t              negotiated_stack_depth;
    anco_fuse_fb_reason_t last_fallback;
    anco_fuse_pt_slot_t   slots[ANCO_FUSE_PT_MAX_BACKINGS];
    uint32_t              active_backings;
    uint64_t              open_ok_count;
    uint64_t              close_ok_count;
    uint64_t              fallback_count;
    uint64_t              rejected_path_count;
    anco_fuse_ioctl_fn_t  ioctl_fn;
    void                 *ioctl_user;
} anco_fuse_pt_session_t;

int anco_fuse_pt_probe_kernel(const char *sysroot, anco_fuse_pt_caps_t *out_caps);
int anco_fuse_pt_session_init(anco_fuse_pt_session_t *sess,
                              anco_fuse_ioctl_fn_t custom_ioctl, void *user);
void anco_fuse_pt_session_destroy(anco_fuse_pt_session_t *sess, int fuse_dev_fd);

int anco_fuse_pt_negotiate_init(anco_fuse_pt_session_t *sess,
                                uint64_t kernel_in_flags,
                                uint32_t kernel_max_stack_depth,
                                uint64_t *out_reply_flags,
                                uint32_t *out_reply_stack_depth);

int anco_fuse_pt_backing_open(anco_fuse_pt_session_t *sess,
                              int fuse_dev_fd,
                              const char *backing_path,
                              const char *allowed_prefix,
                              int backing_fd,
                              uint32_t *out_backing_id);

int anco_fuse_pt_backing_close(anco_fuse_pt_session_t *sess,
                               int fuse_dev_fd,
                               uint32_t backing_id);

int anco_fuse_pt_write_runtime_conf(const char *sysroot,
                                    const anco_fuse_pt_caps_t *caps);

const char *anco_fuse_fb_reason_str(anco_fuse_fb_reason_t r);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_ANCO_FUSE_PASSTHROUGH_H */
