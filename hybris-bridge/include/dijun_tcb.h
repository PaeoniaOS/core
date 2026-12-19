/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_TCB_H
#define DIJUN_TCB_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_TCB_MAGIC          0x44494A554E544342ULL /* "DIJUNTCB" */
#define DIJUN_TCB_SHADOW_BYTES   0x200U
#define DIJUN_TCB_MAX_DEPTH      64U
#define DIJUN_TCB_MAX_MOD_TLS    16U
#define DIJUN_TCB_MAP_CAP        4096U /* power of 2 */
#define DIJUN_TCB_MAP_TOMBSTONE  1ULL

/* Bionic AArch64 fixed TPIDR_EL0 slot indices */
#define DIJUN_BIONIC_SLOT_SELF         0
#define DIJUN_BIONIC_SLOT_THREAD_ID    1
#define DIJUN_BIONIC_SLOT_ERRNO        2
#define DIJUN_BIONIC_SLOT_OPENGL       3 /* +0x18 */
#define DIJUN_BIONIC_SLOT_OPENGL_API   4 /* +0x20 */
#define DIJUN_BIONIC_SLOT_STACK_GUARD  5 /* +0x28 */
#define DIJUN_BIONIC_SLOT_TSAN         6 /* +0x30 */

typedef struct dijun_bionic_tcb {
    void     *slots[16];                           /* +0x000..+0x07f */
    uintptr_t musl_tp;                             /* +0x080 */
    uintptr_t bionic_tp;                           /* +0x088 */
    uint64_t  magic;                               /* +0x090 */
    uint32_t  depth;                               /* +0x098 */
    int32_t   bionic_errno;                        /* +0x09c */
    uintptr_t ret_lr[DIJUN_TCB_MAX_DEPTH];         /* +0x0a0..+0x29f */
    uintptr_t ret_tp[DIJUN_TCB_MAX_DEPTH];         /* +0x2a0..+0x49f */
    void     *mod_tls[DIJUN_TCB_MAX_MOD_TLS];      /* +0x4a0..+0x51f */
    size_t    mod_tls_sizes[DIJUN_TCB_MAX_MOD_TLS];
    uint64_t  tlsdesc_alloc_count;
    uintptr_t host_stack_guard;
    char      dlerror_buf[256];
} dijun_bionic_tcb_t;

typedef struct dijun_tcb_block {
    uint8_t            musl_pthread_shadow[DIJUN_TCB_SHADOW_BYTES];
    dijun_bionic_tcb_t bionic;
    uint32_t           dtor_defer_passes;
    uint32_t           bionic_dtor_epoch;
    uint32_t           dtor_last_epoch;
    uint32_t           _dtor_pad;
} dijun_tcb_block_t;

typedef struct dijun_tcb_map_slot {
    uintptr_t key_tp;
    uintptr_t bionic_tp;
} dijun_tcb_map_slot_t;

typedef void (*dijun_tls_template_cb_t)(uint32_t mod_id,
                                        const void **out_init_img,
                                        size_t *out_filesz,
                                        size_t *out_memsz,
                                        size_t *out_align);

/* Global lock-free lookup table for assembly dispatchers */
extern dijun_tcb_map_slot_t g_dijun_tcb_map[DIJUN_TCB_MAP_CAP];

/* Trampoline target tables (populated by dijun_tramp_wrap_*) */
#define DIJUN_BIONIC_TRAMP_CAP 4096U
#define DIJUN_HOST_TRAMP_CAP   1024U
extern void *g_dijun_bionic_targets[DIJUN_BIONIC_TRAMP_CAP];
extern void *g_dijun_host_targets[DIJUN_HOST_TRAMP_CAP];

void dijun_tcb_init_once(void);
void dijun_tcb_register_tls_provider(dijun_tls_template_cb_t cb);

uintptr_t dijun_tcb_read_tp(void);
void dijun_tcb_write_tp(uintptr_t tp);

/* Returns bionic_tp for the calling thread, lazily creating & registering it. */
uintptr_t dijun_tcb_ensure_current(void);
dijun_bionic_tcb_t *dijun_tcb_lookup_current(void);

/* Host/test C helpers mirroring exact assembly enter/exit nesting rules */
uintptr_t dijun_tcb_enter_bionic_c(uintptr_t *out_prev_tp);
void dijun_tcb_leave_bionic_c(uintptr_t prev_tp);
uintptr_t dijun_tcb_enter_host_c(uintptr_t *out_prev_tp);
void dijun_tcb_leave_host_c(uintptr_t prev_tp);
void dijun_tcb_prepare_thread_exit(void);
void dijun_tcb_notify_process_exiting(void);
int dijun_tcb_is_process_exiting(void);
void dijun_tcb_set_process_exiting_for_test(int val);

/* R_AARCH64_TLSDESC C resolver and descriptor allocator */
typedef struct dijun_tlsdesc_arg {
    uint32_t mod_id;
    uint32_t reserved;
    uint64_t offset;
} dijun_tlsdesc_arg_t;

intptr_t dijun_tlsdesc_resolve_c(const dijun_tlsdesc_arg_t *arg);
size_t dijun_tcb_active_count(void);
void dijun_tcb_reset_for_test(void);
void dijun_tcb_install_host_signal_guards(void);
int dijun_tcb_install_host_signal_guard_for_sig(int sig);
void *dijun_tcb_signal_guard_unwrap(int sig, void *host_fn);
void *dijun_tcb_signal_guard_prev_fn(int sig);
size_t dijun_tcb_tombstone_count_for_test(void);
void dijun_tcb_register_bionic_dtor_hook(void);
void dijun_tcb_note_bionic_dtor_ran(void);

#define DIJUN_BIONIC_SIGALTSTACK_BYTES (64U * 1024U)
typedef struct dijun_tcb_thread_altstack {
    void  *buf;
    size_t size;
    void  *prev_sp;
    size_t prev_size;
    int    prev_flags;
    int    installed;
    int    have_prev;
} dijun_tcb_thread_altstack_t;

int dijun_tcb_thread_altstack_install(dijun_tcb_thread_altstack_t *st, size_t bytes);
void dijun_tcb_thread_altstack_release(dijun_tcb_thread_altstack_t *st);

/* Static read-only AArch64 trampoline allocators */
void *dijun_tramp_wrap_bionic_fn(void *raw_bionic_fn);
void *dijun_tramp_wrap_host_fn(void *raw_host_fn);
size_t dijun_tramp_bionic_used(void);
size_t dijun_tramp_host_used(void);
#if !defined(__aarch64__)
void dijun_tramp_host_restore_for_test(size_t prev_used);
void dijun_tcb_reset_sig_guard_for_test(int sig);
#endif

#ifdef __aarch64__
/* AArch64 assembly R_AARCH64_TLSDESC entry (expects ptrdiff_t in x0, preserves x1..x18,q0..q31) */
extern intptr_t dijun_tlsdesc_resolver(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_TCB_H */
