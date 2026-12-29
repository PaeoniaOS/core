/* SPDX-License-Identifier: Apache-2.0
 * bsp/common/dijun_common_contract.h
 *
 * Pure C11 shared architecture contract header for Xiaomi 15S Pro (dijun / XRING O1).
 * Zero external library dependencies; safe for OHOS musl, Bionic Sidecar, and host tests.
 */
#ifndef DIJUN_COMMON_CONTRACT_H
#define DIJUN_COMMON_CONTRACT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_COMMON_CONTRACT_VERSION 1U

/* Four-layer private userspace driver taxonomy (R8-r10 / PLAN-ANCHORS) */
enum dijun_runtime_layer {
    DIJUN_LAYER_NATIVE_MUSL      = 1, /* Pure OHOS musl drivers and bridges */
    DIJUN_LAYER_INPROC_HYBRIS    = 2, /* In-process Mali-Hybris / dual GPU ICD */
    DIJUN_LAYER_CORE_SIDECAR     = 3, /* Unified resident Bionic Sidecar (RIL/Audio/Sensor/GNSS/FP/eSE) */
    DIJUN_LAYER_ONDEMAND_ISLAND  = 4, /* On-demand isolated Sidecar workers (target: 0 idle residents) */
};

/* Canonical paths for common runtime sockets and storage anchors */
#define DIJUN_UNIX_SOCK_DIR          "/dev/unix/socket/dijun"
#define DIJUN_SIDECAR_AUDIO_PAD_VOICE_REL  "vendor/etc/audio/pad/acData/default/voice.xml"
#define DIJUN_SIDECAR_AUDIO_PAD_VOIP_REL   "vendor/etc/audio/pad/acData/default/voip.xml"

/* Five Layer-4 isolated workers subject to idle-zero-resident accounting */
#define DIJUN_L4_ISLAND_COUNT 5U
#if defined(__GNUC__) || defined(__clang__)
#define DIJUN_COMMON_UNUSED __attribute__((unused))
#else
#define DIJUN_COMMON_UNUSED
#endif
static inline DIJUN_COMMON_UNUSED const char *const *dijun_l4_island_names(size_t *out_count)
{
    static const char *const k_names[DIJUN_L4_ISLAND_COUNT] = {
        "xring_cam_host",
        "dijun_vpu_bridge",
        "dijun_mali_cl_daemon",
        "misa_sidecar",
        "dijun_npu_bridge",
    };
    if (out_count) {
        *out_count = DIJUN_L4_ISLAND_COUNT;
    }
    return k_names;
}

/* Redundant tablet audio XML files forbidden inside phone Sidecar EROFS */
#define DIJUN_SIDECAR_FORBIDDEN_PAD_XML_COUNT 2U
static inline DIJUN_COMMON_UNUSED const char *const *dijun_sidecar_forbidden_pad_xmls(size_t *out_count)
{
    static const char *const k_pad_xmls[DIJUN_SIDECAR_FORBIDDEN_PAD_XML_COUNT] = {
        DIJUN_SIDECAR_AUDIO_PAD_VOICE_REL,
        DIJUN_SIDECAR_AUDIO_PAD_VOIP_REL,
    };
    if (out_count) {
        *out_count = DIJUN_SIDECAR_FORBIDDEN_PAD_XML_COUNT;
    }
    return k_pad_xmls;
}

/* Reject relative paths, empty strings, NUL-free traversal segments, and double slashes */
static inline DIJUN_COMMON_UNUSED bool dijun_common_is_safe_abs_path(const char *path)
{
    if (!path || path[0] != '/') {
        return false;
    }
    for (const char *p = path; *p != '\0'; ++p) {
        if (p[0] == '/' && p[1] == '/') {
            return false;
        }
        if (p[0] == '/') {
            const char *seg = p + 1;
            if (seg[0] == '\0') {
                return false;
            }
            if (seg[0] == '.' && (seg[1] == '\0' || seg[1] == '/')) {
                return false;
            }
            if (seg[0] == '.' && seg[1] == '.' && (seg[2] == '\0' || seg[2] == '/')) {
                return false;
            }
        }
    }
    return true;
}

/* Standard byte-size guard helper for bounded IPC / config buffers */
static inline DIJUN_COMMON_UNUSED bool dijun_common_len_in_range(size_t len, size_t min_len, size_t max_len)
{
    return (len >= min_len) && (len <= max_len);
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_COMMON_CONTRACT_H */
