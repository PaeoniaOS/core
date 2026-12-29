/* SPDX-License-Identifier: Apache-2.0
 * dijun_seaaudio_protocol.h - Isolated seaaudio.v1 worker IPC protocol.
 *
 * Isolation invariant (Wave H4 B-11):
 *   libRecordCNN.so links libc++_shared.so (402 strong symbol clashes vs platform libc++.so)
 *   and transitively dlopens libxnn.so (-> libNPURuntime.so / libmnne_crypto.so).
 *   Therefore it MUST run solely inside the dedicated dijun_seaaudio_worker process
 *   supervised by dijun_sidecar_init under the existing dijun_sidecar_bridge domain
 *   (zero new SELinux domains, zero neverallow delta).
 */
#ifndef DIJUN_SEAAUDIO_PROTOCOL_H
#define DIJUN_SEAAUDIO_PROTOCOL_H

#include "dijun_sidecar_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_SEAAUDIO_SOCK_PATH       "/dev/unix/socket/dijun/seaaudio.v1"
#define DIJUN_SEAAUDIO_LIB_DEFAULT     "/vendor/lib64/libRecordCNN.so"
#define DIJUN_SEAAUDIO_MODEL_DEFAULT   "/odm/etc/TcnRecordmodel_F1_w8a16pcq_xnn0_5_4_nhwc.minn"
#define DIJUN_SEAAUDIO_MODEL_PROP      "ro.vendor.seaaudio.model"
#define DIJUN_SEAAUDIO_WORKER_BIN      "/vendor/bin/dijun_seaaudio_worker"

#define DIJUN_SEAAUDIO_IPC_MAGIC       0x53454141u /* "SEAA" */
#define DIJUN_SEAAUDIO_IPC_VERSION     1u
#define DIJUN_SEAAUDIO_MODEL_PATH_MAX  256u
#define DIJUN_SEAAUDIO_MAX_MEMFD_BYTES (256u * 1024u)

#define DIJUN_SEAAUDIO_BIT_FLOAT_FLAG  0x10000u

enum dijun_sea_ipc_opcode {
    DIJUN_SEA_OP_PING          = 0x0001u,
    DIJUN_SEA_OP_GET_STATE     = 0x0002u,
    DIJUN_SEA_OP_CONFIGURE     = 0x0003u, /* sr, ch, bit_width_flags, model_path -> mirecord_api_init */
    DIJUN_SEA_OP_PROCESS_MEMFD = 0x0004u, /* SCM_RIGHTS shared memfd + frame_bytes -> mirecord_api_process */
    DIJUN_SEA_OP_STOP          = 0x0005u, /* mirecord_api_deinit */
};

struct dijun_sea_ipc_hdr {
    uint32_t magic;       /* DIJUN_SEAAUDIO_IPC_MAGIC */
    uint16_t version;     /* DIJUN_SEAAUDIO_IPC_VERSION */
    uint16_t opcode;      /* enum dijun_sea_ipc_opcode */
    uint32_t req_id;
    uint32_t payload_len;
    int32_t  status;      /* 0 on OK, negative -errno on error */
    uint32_t reserved;
} __attribute__((packed));

struct dijun_sea_cfg_req {
    uint32_t sample_rate;
    uint32_t channels;
    uint32_t bit_width_flags; /* 16/24/32 or 0x10020 (F32) */
    uint32_t backend_pref;    /* 0=AUTO, 1=CPU, 2=GPU, 3=NPU */
    uint32_t flags;           /* bit0=1: force model reload */
    uint32_t model_path_len;  /* 0 => worker default / env override */
    char     model_path[DIJUN_SEAAUDIO_MODEL_PATH_MAX];
    uint64_t reserved;
} __attribute__((packed));

struct dijun_sea_memfd_req {
    uint32_t frame_bytes;     /* exact byte_len = channels * frame_samples * (bit_width/8) */
    uint32_t sample_rate;
    uint32_t channels;
    uint32_t flags;
} __attribute__((packed));

struct dijun_sea_memfd_resp {
    uint32_t out_bytes;
    uint32_t proc_us;
    uint32_t fallback_used;   /* 1 if worker failed-open via memcpy */
    uint32_t reserved;
} __attribute__((packed));

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct dijun_sea_ipc_hdr) == 24u, "dijun_sea_ipc_hdr must be 24B");
_Static_assert(sizeof(struct dijun_sea_cfg_req) == 288u, "dijun_sea_cfg_req must be 288B");
_Static_assert(sizeof(struct dijun_sea_memfd_req) == 16u, "dijun_sea_memfd_req must be 16B");
_Static_assert(sizeof(struct dijun_sea_memfd_resp) == 16u, "dijun_sea_memfd_resp must be 16B");
#endif

static inline uint32_t dijun_sea_frame_samples_20ms(uint32_t sample_rate)
{
    switch (sample_rate) {
    case 8000u:  return 160u;
    case 16000u: return 320u;
    case 24000u: return 480u;
    case 32000u: return 640u;
    case 44100u: return 882u;
    case 48000u: return 960u;
    default:     return 0u;
    }
}

static inline uint32_t dijun_sea_bit_width_bytes(uint32_t bit_width_flags)
{
    uint32_t bits = bit_width_flags & 0xFFFFu;
    bool is_float = (bit_width_flags & DIJUN_SEAAUDIO_BIT_FLOAT_FLAG) != 0u;
    if (is_float) return (bits == 32u) ? 4u : 0u;
    if (bits == 16u) return 2u;
    if (bits == 24u) return 3u;
    if (bits == 32u) return 4u;
    return 0u;
}

static inline bool dijun_sea_is_forbidden_lib_path(const char *path)
{
    if (!path || path[0] == '\0') return true;
    /* Reject conflicting AIDL/SpatialDap/MiSound/OZO libraries inside seaaudio worker */
    static const char *const k_deny[] = {
        "libswdapaidl",
        "libswdap.so",
        "libswspatializeraidl",
        "libspatializeraidl",
        "libozoaidl",
        "libav_ozoencoder",
        "libmisoundfx_aidl_ext",
        "libmisoundsa",
    };
    for (size_t i = 0u; i < sizeof(k_deny) / sizeof(k_deny[0]); i++) {
        const char *p = path;
        const char *needle = k_deny[i];
        size_t nlen = 0u;
        while (needle[nlen] != '\0') nlen++;
        while (*p != '\0') {
            size_t k = 0u;
            while (k < nlen && p[k] == needle[k]) k++;
            if (k == nlen) return true;
            p++;
        }
    }
    return false;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_SEAAUDIO_PROTOCOL_H */
