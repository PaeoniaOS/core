/* SPDX-License-Identifier: Apache-2.0
 * anco_fuse_passthrough.c - Android 17 Container Storage Layer Wiring for
 * Linux 6.18.32 Built-in CONFIG_FUSE_PASSTHROUGH=y with Strict Fail-Safe Fallback.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "anco_fuse_passthrough.h"
#include "w45_anco_gms.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int default_fuse_ioctl(int fd, unsigned long req, void *arg, void *user)
{
    (void)user;
    int rc = ioctl(fd, req, arg);
    return (rc < 0) ? -errno : rc;
}

const char *anco_fuse_fb_reason_str(anco_fuse_fb_reason_t r)
{
    switch (r) {
    case ANCO_FUSE_FB_NONE:               return "none";
    case ANCO_FUSE_FB_KERNEL_UNSUPPORTED: return "kernel_unsupported";
    case ANCO_FUSE_FB_STACK_DEPTH_ZERO:   return "stack_depth_zero";
    case ANCO_FUSE_FB_IOCTL_ENOTTY:       return "ioctl_enotty";
    case ANCO_FUSE_FB_IOCTL_EOPNOTSUPP:   return "ioctl_eopnotsupp";
    case ANCO_FUSE_FB_IOCTL_EPERM:        return "ioctl_eperm";
    case ANCO_FUSE_FB_SLOTS_FULL:         return "slots_full";
    case ANCO_FUSE_FB_DISABLED:           return "disabled";
    default:                              return "unknown";
    }
}

int anco_fuse_pt_probe_kernel(const char *sysroot, anco_fuse_pt_caps_t *out_caps)
{
    if (!out_caps) return ANCO_ERR_ARG;
    memset(out_caps, 0, sizeof(*out_caps));
    const char *sr = (sysroot && sysroot[0]) ? sysroot : "/";

    char p_dev[W45_PATH_MAX], p_fs[W45_PATH_MAX], p_param[W45_PATH_MAX], p_stack[W45_PATH_MAX];
    (void)w45_join_root(p_dev, sizeof(p_dev), sr, "/dev/fuse");
    (void)w45_join_root(p_fs, sizeof(p_fs), sr, "/proc/filesystems");
    (void)w45_join_root(p_param, sizeof(p_param), sr, "/sys/module/fuse/parameters/passthrough");
    (void)w45_join_root(p_stack, sizeof(p_stack), sr, "/sys/fs/fuse/max_stack_depth");

    struct stat st;
    if (stat(p_dev, &st) == 0) {
        out_caps->dev_fuse_present = true;
    }

    char buf[4096];
    size_t len = 0;
    if (w45_read_text_bounded(p_fs, buf, sizeof(buf), &len) == ANCO_OK && len > 0) {
        if (strstr(buf, "\tfuse\n") != NULL || strstr(buf, "nodev\tfuse") != NULL) {
            out_caps->fuse_fs_registered = true;
        }
    }

    char pbuf[64] = {0};
    if (w45_read_text_bounded(p_param, pbuf, sizeof(pbuf), NULL) == ANCO_OK) {
        if (pbuf[0] == 'Y' || pbuf[0] == 'y' || pbuf[0] == '1') {
            out_caps->passthrough_param_enabled = true;
        }
    } else if (out_caps->dev_fuse_present && out_caps->fuse_fs_registered) {
        /* Linux 6.18.32 built-in CONFIG_FUSE_PASSTHROUGH=y enables passthrough without sysfs param */
        out_caps->passthrough_param_enabled = true;
    }

    char sbuf[32] = {0};
    if (w45_read_text_bounded(p_stack, sbuf, sizeof(sbuf), NULL) == ANCO_OK) {
        unsigned long d = strtoul(sbuf, NULL, 10);
        if (d > ANCO_FUSE_PT_MAX_STACK_DEPTH) d = ANCO_FUSE_PT_MAX_STACK_DEPTH;
        out_caps->max_stack_depth = (uint32_t)d;
    } else if (out_caps->passthrough_param_enabled) {
        out_caps->max_stack_depth = ANCO_FUSE_PT_MAX_STACK_DEPTH;
    }

    return ANCO_OK;
}

int anco_fuse_pt_session_init(anco_fuse_pt_session_t *sess,
                              anco_fuse_ioctl_fn_t custom_ioctl, void *user)
{
    if (!sess) return ANCO_ERR_ARG;
    memset(sess, 0, sizeof(*sess));
    pthread_mutex_init(&sess->lock, NULL);
    sess->initialized = true;
    sess->ioctl_fn = custom_ioctl ? custom_ioctl : default_fuse_ioctl;
    sess->ioctl_user = user;
    return ANCO_OK;
}

void anco_fuse_pt_session_destroy(anco_fuse_pt_session_t *sess, int fuse_dev_fd)
{
    if (!sess || !sess->initialized) return;
    pthread_mutex_lock(&sess->lock);
    for (uint32_t i = 0; i < ANCO_FUSE_PT_MAX_BACKINGS; ++i) {
        if (sess->slots[i].active) {
            if (fuse_dev_fd >= 0 && sess->ioctl_fn) {
                uint32_t id = sess->slots[i].backing_id;
                (void)sess->ioctl_fn(fuse_dev_fd, ANCO_FUSE_DEV_IOC_BACKING_CLOSE,
                                     &id, sess->ioctl_user);
                sess->close_ok_count++;
            }
            sess->slots[i].active = false;
            sess->slots[i].backing_id = 0;
            sess->slots[i].backing_fd = -1;
        }
    }
    sess->active_backings = 0;
    sess->passthrough_active = false;
    sess->initialized = false;
    pthread_mutex_unlock(&sess->lock);
    pthread_mutex_destroy(&sess->lock);
}

int anco_fuse_pt_negotiate_init(anco_fuse_pt_session_t *sess,
                                uint64_t kernel_in_flags,
                                uint32_t kernel_max_stack_depth,
                                uint64_t *out_reply_flags,
                                uint32_t *out_reply_stack_depth)
{
    if (!sess || !sess->initialized || !out_reply_flags || !out_reply_stack_depth) {
        return ANCO_ERR_ARG;
    }
    pthread_mutex_lock(&sess->lock);
    *out_reply_flags = 0ULL;
    *out_reply_stack_depth = 0U;

    if ((kernel_in_flags & ANCO_FUSE_CAP_PASSTHROUGH) == 0ULL) {
        sess->passthrough_active = false;
        sess->negotiated_stack_depth = 0U;
        sess->last_fallback = ANCO_FUSE_FB_KERNEL_UNSUPPORTED;
        sess->fallback_count++;
        pthread_mutex_unlock(&sess->lock);
        return ANCO_FUSE_PT_FALLBACK;
    }

    if (kernel_max_stack_depth == 0U) {
        sess->passthrough_active = false;
        sess->negotiated_stack_depth = 0U;
        sess->last_fallback = ANCO_FUSE_FB_STACK_DEPTH_ZERO;
        sess->fallback_count++;
        pthread_mutex_unlock(&sess->lock);
        return ANCO_FUSE_PT_FALLBACK;
    }

    uint32_t depth = kernel_max_stack_depth;
    if (depth > ANCO_FUSE_PT_MAX_STACK_DEPTH) {
        depth = ANCO_FUSE_PT_MAX_STACK_DEPTH;
    }
    sess->passthrough_active = true;
    sess->negotiated_stack_depth = depth;
    sess->last_fallback = ANCO_FUSE_FB_NONE;
    *out_reply_flags = ANCO_FUSE_CAP_PASSTHROUGH;
    *out_reply_stack_depth = depth;
    pthread_mutex_unlock(&sess->lock);
    return ANCO_FUSE_PT_OK;
}

int anco_fuse_pt_backing_open(anco_fuse_pt_session_t *sess,
                              int fuse_dev_fd,
                              const char *backing_path,
                              const char *allowed_prefix,
                              int backing_fd,
                              uint32_t *out_backing_id)
{
    if (!sess || !sess->initialized || !out_backing_id || fuse_dev_fd < 0 || backing_fd < 0) {
        return ANCO_ERR_ARG;
    }
    *out_backing_id = 0U;

    if (backing_path && allowed_prefix) {
        char err[128] = {0};
        if (w45_validate_safe_path(backing_path, allowed_prefix, err, sizeof(err)) != ANCO_OK) {
            pthread_mutex_lock(&sess->lock);
            sess->rejected_path_count++;
            pthread_mutex_unlock(&sess->lock);
            return ANCO_ERR_REDLINE_PATH;
        }
    }

    pthread_mutex_lock(&sess->lock);
    if (!sess->passthrough_active) {
        sess->last_fallback = ANCO_FUSE_FB_DISABLED;
        sess->fallback_count++;
        pthread_mutex_unlock(&sess->lock);
        return ANCO_FUSE_PT_FALLBACK;
    }

    int free_idx = -1;
    for (int i = 0; i < (int)ANCO_FUSE_PT_MAX_BACKINGS; ++i) {
        if (!sess->slots[i].active) {
            free_idx = i;
            break;
        }
    }
    if (free_idx < 0) {
        sess->last_fallback = ANCO_FUSE_FB_SLOTS_FULL;
        sess->fallback_count++;
        pthread_mutex_unlock(&sess->lock);
        return ANCO_FUSE_PT_FALLBACK;
    }

    struct anco_fuse_backing_map bmap;
    memset(&bmap, 0, sizeof(bmap));
    bmap.fd = (int32_t)backing_fd;
    bmap.flags = 0U;
    bmap.padding = 0ULL;

    int rc = sess->ioctl_fn(fuse_dev_fd, ANCO_FUSE_DEV_IOC_BACKING_OPEN, &bmap, sess->ioctl_user);
    if (rc <= 0) {
        if (rc == -ENOTTY || rc == -ENOSYS) {
            sess->last_fallback = ANCO_FUSE_FB_IOCTL_ENOTTY;
            sess->passthrough_active = false;
        } else if (rc == -EOPNOTSUPP) {
            sess->last_fallback = ANCO_FUSE_FB_IOCTL_EOPNOTSUPP;
            sess->passthrough_active = false;
        } else if (rc == -EPERM || rc == -EACCES) {
            sess->last_fallback = ANCO_FUSE_FB_IOCTL_EPERM;
        } else {
            sess->last_fallback = ANCO_FUSE_FB_KERNEL_UNSUPPORTED;
        }
        sess->fallback_count++;
        pthread_mutex_unlock(&sess->lock);
        return ANCO_FUSE_PT_FALLBACK;
    }

    sess->slots[free_idx].active = true;
    sess->slots[free_idx].backing_id = (uint32_t)rc;
    sess->slots[free_idx].backing_fd = (int32_t)backing_fd;
    sess->active_backings++;
    sess->open_ok_count++;
    *out_backing_id = (uint32_t)rc;
    pthread_mutex_unlock(&sess->lock);
    return ANCO_FUSE_PT_OK;
}

int anco_fuse_pt_backing_close(anco_fuse_pt_session_t *sess,
                               int fuse_dev_fd,
                               uint32_t backing_id)
{
    if (!sess || !sess->initialized || fuse_dev_fd < 0 || backing_id == 0U) {
        return ANCO_ERR_ARG;
    }
    pthread_mutex_lock(&sess->lock);
    int idx = -1;
    for (int i = 0; i < (int)ANCO_FUSE_PT_MAX_BACKINGS; ++i) {
        if (sess->slots[i].active && sess->slots[i].backing_id == backing_id) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        pthread_mutex_unlock(&sess->lock);
        return ANCO_ERR_NOENT;
    }

    uint32_t id = backing_id;
    int rc = sess->ioctl_fn(fuse_dev_fd, ANCO_FUSE_DEV_IOC_BACKING_CLOSE, &id, sess->ioctl_user);
    sess->slots[idx].active = false;
    sess->slots[idx].backing_id = 0U;
    sess->slots[idx].backing_fd = -1;
    if (sess->active_backings > 0U) sess->active_backings--;
    if (rc == 0) {
        sess->close_ok_count++;
    }
    pthread_mutex_unlock(&sess->lock);
    return (rc < 0) ? rc : ANCO_FUSE_PT_OK;
}

int anco_fuse_pt_write_runtime_conf(const char *sysroot,
                                    const anco_fuse_pt_caps_t *caps)
{
    if (!caps) return ANCO_ERR_ARG;
    const char *sr = (sysroot && sysroot[0]) ? sysroot : "/";
    char conf_p[W45_PATH_MAX];
    (void)w45_join_root(conf_p, sizeof(conf_p), sr, ANCO_FUSE_PT_CONF_REL);

    bool enabled = (caps->dev_fuse_present && caps->fuse_fs_registered &&
                    caps->passthrough_param_enabled && caps->max_stack_depth > 0U);
    char body[256];
    int n = snprintf(body, sizeof(body),
                     "persist.sys.fuse.passthrough.enable=%s\n"
                     "fuse_passthrough_available=%d\n"
                     "fuse_max_stack_depth=%u\n"
                     "fallback_mode=ms_bind_or_std_fuse\n",
                     enabled ? "true" : "false",
                     enabled ? 1 : 0,
                     enabled ? caps->max_stack_depth : 0U);
    if (n <= 0 || (size_t)n >= sizeof(body)) return ANCO_ERR_PROTO;
    return w45_write_file_atomic(conf_p, body, (size_t)n, 0644);
}
