/* SPDX-License-Identifier: Apache-2.0
 * dijun_log_ipc.h - Explicit binary framed Unix Domain Socket protocol
 * shared between DijunControl (libdijuncontrolnapi.so) and the on-demand
 * oneshot read-only log collector agent (dijun_log_collector_agent).
 *
 * Security invariants:
 *   - AF_UNIX SOCK_STREAM only (zero AF_INET/AF_INET6 networking)
 *   - Explicit Little-Endian header (24 bytes), zero struct-padding UB
 *   - Server MUST verify peer identity via SO_PEERCRED + /proc/<pid> check
 *   - Strict Fail-Closed negative status codes on all error/denied paths
 */
#ifndef DIJUN_LOG_IPC_H
#define DIJUN_LOG_IPC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_LOG_SOCKET_NAME        "dijun_log_agent"
#define DIJUN_LOG_SOCKET_PATH        "/dev/unix/socket/dijun_log_agent"
#define DIJUN_LOG_SOCKET_ENV         "OHOS_SOCKET_dijun_log_agent"

/* Dedicated on-demand privileged control agent socket (flat AF_UNIX SOCK_STREAM,
 * isolated via SELinux dijun_ctrl_socket + SO_PEERCRED + /proc/<pid> + SO_PEERSEC). */
#define DIJUN_CTRL_SOCKET_NAME       "dijun_ctrl_agent"
#define DIJUN_CTRL_SOCKET_PATH       "/dev/unix/socket/dijun_ctrl_agent"
#define DIJUN_CTRL_SOCKET_ENV        "OHOS_SOCKET_dijun_ctrl_agent"
#define DIJUN_CTRL_DEFAULT_IDLE_SEC  30U

#define DIJUN_IPC_MAGIC              0x474C4A44U /* "DJLG" little-endian */
#define DIJUN_IPC_VERSION            1U
#define DIJUN_IPC_HDR_BYTES          24U
#define DIJUN_IPC_MAX_REQ_PAYLOAD    (16U * 1024U)
#define DIJUN_IPC_MAX_RESP_PAYLOAD   (128U * 1024U)

/* Bounded streaming package staging limits (DIJUN_OP_STAGE_PKG_* over AF_UNIX) */
#define DIJUN_IPC_MAX_STAGE_CHUNK_BYTES (256U * 1024U)
#define DIJUN_IPC_STAGE_MAX_FILES       64U
#define DIJUN_IPC_STAGE_MAX_FILE_BYTES  (2ULL * 1024ULL * 1024ULL * 1024ULL)
#define DIJUN_IPC_STAGE_MAX_BATCH_BYTES (4ULL * 1024ULL * 1024ULL * 1024ULL)

/* Lossless 5-stage controlled switch config & snapshot size ceiling (64 KiB) */
#define DIJUN_5STAGE_MAX_CONF_BYTES     65536U

/* Default agent idle auto-exit timeout (seconds) for zero resident polling */
#define DIJUN_LOG_DEFAULT_IDLE_SEC   30U

/* Hard cap for reproduction recording window (10 minutes = 600 seconds) */
#define DIJUN_LOG_RECORD_MAX_SEC     600U

/* Default Download/ free space safety floor (256 MiB) */
#define DIJUN_LOG_MIN_FREE_BYTES     (256ULL * 1024ULL * 1024ULL)

typedef enum {
    DIJUN_OP_PING           = 1U,
    DIJUN_OP_ESTIMATE_SIZE  = 2U,
    DIJUN_OP_EXPORT_LOGS    = 3U,
    DIJUN_OP_START_RECORD   = 4U,
    DIJUN_OP_RECORD_STATUS  = 5U,
    DIJUN_OP_STOP_AND_PACK  = 6U,
    DIJUN_OP_CANCEL_RECORD  = 7U,

    /* Privileged control operations routed away from HAP sandbox;
     * strictly rejected (-ENOTSUP) by the read-only log collector agent. */
    DIJUN_OP_GET_STATE        = 10U,
    DIJUN_OP_WRITE_CONF       = 11U,
    DIJUN_OP_ARM_REBOOT       = 12U,
    DIJUN_OP_INSTALL_PKG      = 13U,
    DIJUN_OP_F2F3_LUT_CTL     = 14U,
    DIJUN_OP_ANCO_CTL         = 15U,
    DIJUN_OP_SET_TORCH        = 16U,
    DIJUN_OP_POWER_ACTION     = 17U,
    DIJUN_OP_GAME_BRIDGE_SYNC = 18U,
    DIJUN_OP_WAVE_H2_DISPLAY  = 19U,

    /* Read-only local health & strictly scoped export history management */
    DIJUN_OP_HEALTH_SUMMARY   = 20U,
    DIJUN_OP_LIST_EXPORTS     = 21U,
    DIJUN_OP_DELETE_EXPORT    = 22U,

    /* Bounded streaming package staging opcodes (privileged control agent ONLY;
     * strictly rejected -ENOTSUP by read-only dijun_log_collector_agent). */
    DIJUN_OP_STAGE_PKG_BEGIN  = 23U,
    DIJUN_OP_STAGE_PKG_FILE   = 24U,
    DIJUN_OP_STAGE_PKG_CHUNK  = 25U,
    DIJUN_OP_STAGE_PKG_COMMIT = 26U,
    DIJUN_OP_STAGE_PKG_ABORT  = 27U,

    /* Step 3 five-stage controlled allowlist switches & lossless snapshot rollback
     * (privileged dijun_ctrl_agent ONLY; strictly rejected -ENOTSUP by log agent). */
    DIJUN_OP_GET_5STAGE_STATE  = 28U,
    DIJUN_OP_SET_5STAGE_SWITCH = 29U,
    DIJUN_OP_ROLLBACK_5STAGE   = 30U
} dijun_ipc_opcode_t;

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t opcode;
    uint32_t flags;
    uint32_t payload_len;
    int32_t  status;
    uint32_t reserved;
} dijun_ipc_hdr_t;

static inline void dijun_wr_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline void dijun_wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline uint16_t dijun_rd_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t dijun_rd_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void dijun_ipc_encode_hdr(uint8_t raw[DIJUN_IPC_HDR_BYTES],
                                        const dijun_ipc_hdr_t *h) {
    dijun_wr_le32(raw + 0,  h->magic);
    dijun_wr_le16(raw + 4,  h->version);
    dijun_wr_le16(raw + 6,  h->opcode);
    dijun_wr_le32(raw + 8,  h->flags);
    dijun_wr_le32(raw + 12, h->payload_len);
    dijun_wr_le32(raw + 16, (uint32_t)h->status);
    dijun_wr_le32(raw + 20, h->reserved);
}

static inline int dijun_ipc_decode_hdr(const uint8_t raw[DIJUN_IPC_HDR_BYTES],
                                       dijun_ipc_hdr_t *h) {
    if (!raw || !h) return -1;
    h->magic       = dijun_rd_le32(raw + 0);
    h->version     = dijun_rd_le16(raw + 4);
    h->opcode      = dijun_rd_le16(raw + 6);
    h->flags       = dijun_rd_le32(raw + 8);
    h->payload_len = dijun_rd_le32(raw + 12);
    h->status      = (int32_t)dijun_rd_le32(raw + 16);
    h->reserved    = dijun_rd_le32(raw + 20);
    if (h->magic != DIJUN_IPC_MAGIC || h->version != DIJUN_IPC_VERSION) {
        return -1;
    }
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_LOG_IPC_H */
