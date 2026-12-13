/* SPDX-License-Identifier: Apache-2.0
 * anco_adb_proto.h - Real ADB Transport Wire Protocol (A_CNXN/A_AUTH/A_OPEN/A_OKAY/A_WRTE/A_CLSE)
 * Strictly loopback-only (127.0.0.1:5556) with auth token / adb_keys verification,
 * non-blocking diagnostic command router, and optional upstream adbd relay.
 *
 * Zero USB FunctionFS (/dev/usb-ffs/adb), zero /sys/class/android_usb, zero ttyACM0 touch.
 */
#ifndef DIJUN_ANCO_ADB_PROTO_H
#define DIJUN_ANCO_ADB_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ANCO_ADB_A_SYNC        0x434e5953u /* "SYNC" */
#define ANCO_ADB_A_CNXN        0x4e584e43u /* "CNXN" */
#define ANCO_ADB_A_AUTH        0x48545541u /* "AUTH" */
#define ANCO_ADB_A_OPEN        0x4e45504fu /* "OPEN" */
#define ANCO_ADB_A_OKAY        0x59414b4fu /* "OKAY" */
#define ANCO_ADB_A_CLSE        0x45534c43u /* "CLSE" */
#define ANCO_ADB_A_WRTE        0x45545257u /* "WRTE" */

#define ANCO_ADB_VERSION       0x01000001u
#define ANCO_ADB_MAXDATA       (256u * 1024u)
#define ANCO_ADB_WIRE_MAX      (64u * 1024u)

#define ANCO_ADB_AUTH_TOKEN_REQ      1u
#define ANCO_ADB_AUTH_SIGNATURE      2u
#define ANCO_ADB_AUTH_RSAPUBLICKEY   3u

typedef struct {
    uint32_t command;
    uint32_t arg0;
    uint32_t arg1;
    uint32_t data_length;
    uint32_t data_check;
    uint32_t magic;
} anco_adb_msg_t;

typedef char anco_adb_assert_hdr_24b[(sizeof(anco_adb_msg_t) == 24) ? 1 : -1];

typedef enum {
    ANCO_ADB_AUTH_MODE_LOOPBACK = 0, /* Loopback-trusted (still verifies 127.0.0.1 origin) */
    ANCO_ADB_AUTH_MODE_TOKEN    = 1, /* Requires A_AUTH handshake with matching adb_keys/token */
    ANCO_ADB_AUTH_MODE_ADBKEYS  = 2  /* Requires client RSAPUBLICKEY registered in adb_keys */
} anco_adb_auth_mode_t;

typedef struct {
    uint16_t listen_port;           /* Default: 5556, 0 for ephemeral in tests */
    uint16_t upstream_port;         /* Optional internal container adbd TCP port (0 = built-in) */
    const char *sysroot;            /* Default: "/" */
    const char *adb_keys_path;      /* Optional authorized keys/tokens file */
    const char *auth_secret;        /* Optional direct auth secret for token mode */
    anco_adb_auth_mode_t auth_mode;
    uint32_t max_connections;       /* 0 = unlimited until stop_flag */
    int io_timeout_ms;              /* Default: 2500 ms */
    bool enable_shell_exec;         /* Bounded exec for safe non-builtin shell commands */
} anco_adb_server_cfg_t;

typedef struct {
    uint64_t connections_accepted;
    uint64_t auth_challenges_sent;
    uint64_t auth_passed;
    uint64_t auth_rejected;
    uint64_t open_streams_served;
    uint64_t redline_cmds_blocked;
    uint32_t usb_ffs_opened;        /* Invariant: ALWAYS 0 */
} anco_adb_server_stats_t;

uint32_t anco_adb_data_checksum(const uint8_t *data, size_t len);
bool anco_adb_validate_hdr(const anco_adb_msg_t *hdr);
int anco_adb_send_packet(int fd, uint32_t cmd, uint32_t arg0, uint32_t arg1,
                         const uint8_t *payload, uint32_t len, int timeout_ms);
int anco_adb_recv_packet(int fd, anco_adb_msg_t *out_hdr, uint8_t *out_payload,
                         size_t payload_cap, int timeout_ms);

/* Non-blocking diagnostic service dispatcher (shell:getprop / pm list / dumpsys anco / etc.) */
int anco_adb_dispatch_service(const anco_adb_server_cfg_t *cfg, const char *service,
                              char *out_buf, size_t out_cap, bool *out_blocked_redline);

/* Run strictly loopback (127.0.0.1) ADB server loop */
int anco_adb_run_server(const anco_adb_server_cfg_t *cfg, volatile int *stop_flag,
                        uint16_t *out_bound_port, anco_adb_server_stats_t *out_stats);

/* Active loopback ADB wire client probe: CNXN (+ optional AUTH) -> OPEN(service) -> WRTE -> CLSE */
int anco_adb_probe_command(uint16_t port, const char *auth_token_or_key,
                           const char *service, int timeout_ms,
                           char *banner_out, size_t banner_cap,
                           char *resp_out, size_t resp_cap);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_ANCO_ADB_PROTO_H */
