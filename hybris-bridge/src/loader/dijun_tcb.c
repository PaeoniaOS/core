/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "dijun_tcb.h"

#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(__aarch64__) || defined(__linux__)
#include <sys/syscall.h>
#include <unistd.h>
#endif

_Static_assert(offsetof(dijun_bionic_tcb_t, musl_tp) == 0x080, "musl_tp offset");
_Static_assert(offsetof(dijun_bionic_tcb_t, bionic_tp) == 0x088, "bionic_tp offset");
_Static_assert(offsetof(dijun_bionic_tcb_t, magic) == 0x090, "magic offset");
_Static_assert(offsetof(dijun_bionic_tcb_t, depth) == 0x098, "depth offset");
_Static_assert(offsetof(dijun_bionic_tcb_t, bionic_errno) == 0x09c, "bionic_errno offset");
_Static_assert(offsetof(dijun_bionic_tcb_t, ret_lr) == 0x0a0, "ret_lr offset");
_Static_assert(offsetof(dijun_bionic_tcb_t, ret_tp) == 0x2a0, "ret_tp offset");
_Static_assert(offsetof(dijun_bionic_tcb_t, mod_tls) == 0x4a0, "mod_tls offset");
_Static_assert(sizeof(dijun_tcb_map_slot_t) == 16, "tcb_map_slot size");

dijun_tcb_map_slot_t g_dijun_tcb_map[DIJUN_TCB_MAP_CAP];
void *g_dijun_bionic_targets[DIJUN_BIONIC_TRAMP_CAP];
void *g_dijun_host_targets[DIJUN_HOST_TRAMP_CAP];

static pthread_once_t g_tcb_once = PTHREAD_ONCE_INIT;
static int g_tcb_inited = 0;
static int g_process_exiting = 0;
static pthread_key_t g_tcb_key;
static pthread_mutex_t g_tcb_map_lock = PTHREAD_MUTEX_INITIALIZER;
static size_t g_active_tcb_count = 0;

static pthread_mutex_t g_tramp_alloc_lock = PTHREAD_MUTEX_INITIALIZER;
static size_t g_bionic_tramp_next = 0;
static size_t g_host_tramp_next = 0;

static dijun_tls_template_cb_t g_tls_provider = NULL;

#if defined(__aarch64__)
extern void *const g_dijun_bionic_tramp_stubs[DIJUN_BIONIC_TRAMP_CAP];
extern void *const g_dijun_host_tramp_stubs[DIJUN_HOST_TRAMP_CAP];

uintptr_t dijun_tcb_read_tp(void) {
    uintptr_t tp = 0;
    __asm__ __volatile__("mrs %0, tpidr_el0" : "=r"(tp));
    return tp;
}

void dijun_tcb_write_tp(uintptr_t tp) {
    __asm__ __volatile__("msr tpidr_el0, %0\nisb" : : "r"(tp) : "memory");
}
#else
/* Host simulation fallback: allows full ASan/LSan/TSan unit testing on x86_64.
 * Zero-heap static per-thread TLS block prevents exit-order leaks in LSan. */
static __thread uintptr_t g_sim_cur_tp = 0;
static __thread dijun_tcb_block_t g_sim_host_dummy __attribute__((aligned(16)));

uintptr_t dijun_tcb_read_tp(void) {
    if (g_sim_cur_tp == 0) {
        g_sim_cur_tp = (uintptr_t)&g_sim_host_dummy + DIJUN_TCB_SHADOW_BYTES;
    }
    return g_sim_cur_tp;
}

void dijun_tcb_write_tp(uintptr_t tp) {
    g_sim_cur_tp = tp;
}
#endif

static uint32_t tcb_hash_tp(uintptr_t tp) {
    uint64_t x = (uint64_t)tp;
    return (uint32_t)(((x >> 4) ^ (x >> 15)) & (DIJUN_TCB_MAP_CAP - 1U));
}

static void tcb_map_insert_locked(uintptr_t key_tp, uintptr_t bionic_tp) {
    uint32_t idx = tcb_hash_tp(key_tp);
    uint32_t first_tomb = UINT32_MAX;
    for (uint32_t i = 0; i < DIJUN_TCB_MAP_CAP; ++i) {
        uint32_t pos = (idx + i) & (DIJUN_TCB_MAP_CAP - 1U);
        uintptr_t cur = __atomic_load_n(&g_dijun_tcb_map[pos].key_tp, __ATOMIC_RELAXED);
        if (cur == key_tp) {
            __atomic_store_n(&g_dijun_tcb_map[pos].bionic_tp, bionic_tp, __ATOMIC_RELAXED);
            return;
        }
        if (cur == DIJUN_TCB_MAP_TOMBSTONE && first_tomb == UINT32_MAX) {
            first_tomb = pos;
        } else if (cur == 0) {
            uint32_t target = (first_tomb != UINT32_MAX) ? first_tomb : pos;
            __atomic_store_n(&g_dijun_tcb_map[target].bionic_tp, bionic_tp, __ATOMIC_RELAXED);
            __atomic_store_n(&g_dijun_tcb_map[target].key_tp, key_tp, __ATOMIC_RELEASE);
            return;
        }
    }
    if (first_tomb != UINT32_MAX) {
        __atomic_store_n(&g_dijun_tcb_map[first_tomb].bionic_tp, bionic_tp, __ATOMIC_RELAXED);
        __atomic_store_n(&g_dijun_tcb_map[first_tomb].key_tp, key_tp, __ATOMIC_RELEASE);
    }
}

static void tcb_map_remove_locked(uintptr_t key_tp) {
    uint32_t idx = tcb_hash_tp(key_tp);
    for (uint32_t i = 0; i < DIJUN_TCB_MAP_CAP; ++i) {
        uint32_t pos = (idx + i) & (DIJUN_TCB_MAP_CAP - 1U);
        uintptr_t cur = __atomic_load_n(&g_dijun_tcb_map[pos].key_tp, __ATOMIC_RELAXED);
        if (cur == 0) {
            return;
        }
        if (cur == key_tp) {
            /* Clear bionic_tp BEFORE clearing/tombstoning key_tp so concurrent lock-free
             * readers either see NULL (0) or miss, never a stale pointer after free(blk). */
            __atomic_store_n(&g_dijun_tcb_map[pos].bionic_tp, 0, __ATOMIC_RELEASE);
            uint32_t next_pos = (pos + 1U) & (DIJUN_TCB_MAP_CAP - 1U);
            if (__atomic_load_n(&g_dijun_tcb_map[next_pos].key_tp, __ATOMIC_RELAXED) == 0) {
                /* Safe backward-zeroing: because slot[pos+1] is 0, no live key's linear-probe
                 * chain passes through pos. Reclaim pos and any immediately preceding tombstones
                 * directly back to 0 so long-lived processes never saturate with tombstones. */
                __atomic_store_n(&g_dijun_tcb_map[pos].key_tp, 0, __ATOMIC_RELEASE);
                uint32_t back = (pos - 1U) & (DIJUN_TCB_MAP_CAP - 1U);
                for (uint32_t steps = 0; steps < DIJUN_TCB_MAP_CAP; ++steps) {
                    if (__atomic_load_n(&g_dijun_tcb_map[back].key_tp, __ATOMIC_RELAXED) != DIJUN_TCB_MAP_TOMBSTONE) {
                        break;
                    }
                    __atomic_store_n(&g_dijun_tcb_map[back].bionic_tp, 0, __ATOMIC_RELEASE);
                    __atomic_store_n(&g_dijun_tcb_map[back].key_tp, 0, __ATOMIC_RELEASE);
                    back = (back - 1U) & (DIJUN_TCB_MAP_CAP - 1U);
                }
            } else {
                __atomic_store_n(&g_dijun_tcb_map[pos].key_tp, DIJUN_TCB_MAP_TOMBSTONE, __ATOMIC_RELEASE);
            }
            return;
        }
    }
}

static void tcb_map_clear_all_tombstones_locked(void) {
    for (uint32_t i = 0; i < DIJUN_TCB_MAP_CAP; ++i) {
        uintptr_t k = __atomic_load_n(&g_dijun_tcb_map[i].key_tp, __ATOMIC_RELAXED);
        if (k == DIJUN_TCB_MAP_TOMBSTONE) {
            __atomic_store_n(&g_dijun_tcb_map[i].bionic_tp, 0, __ATOMIC_RELEASE);
            __atomic_store_n(&g_dijun_tcb_map[i].key_tp, 0, __ATOMIC_RELEASE);
        }
    }
}

static uintptr_t tcb_map_lookup_fast(uintptr_t cur_tp) {
    uint32_t idx = tcb_hash_tp(cur_tp);
    for (uint32_t i = 0; i < DIJUN_TCB_MAP_CAP; ++i) {
        uint32_t pos = (idx + i) & (DIJUN_TCB_MAP_CAP - 1U);
        uintptr_t k = __atomic_load_n(&g_dijun_tcb_map[pos].key_tp, __ATOMIC_ACQUIRE);
        if (k == 0) {
            return 0;
        }
        if (k == cur_tp) {
            uintptr_t v = __atomic_load_n(&g_dijun_tcb_map[pos].bionic_tp, __ATOMIC_ACQUIRE);
            return (v >= 0x10000ULL) ? v : 0;
        }
    }
    return 0;
}

/* =========================================================================
 * Lock-free async-signal-safe TPIDR_EL0 domain guard above host sigchain
 *
 * On OHOS AArch64, ld-musl installs signal_chain_handler (MUSL-SIGCHAIN) at
 * the kernel level for crash + dump signals (SIGSEGV, SIGBUS, SIGABRT,
 * SIGILL, SIGFPE, SIGTRAP, SIGSYS, SIGDUMP=35, etc.). If a thread receives
 * any signal while executing inside the isolated Bionic domain
 * (TPIDR_EL0 == bionic_tp), MUSL-SIGCHAIN / DFX_SignalHandler would read
 * musl pthread_self() / errno / TLS out of bionic_tp and fault silently with
 * 0 cppcrash logs.
 *
 * Installing dijun_kernel_sig_tramp via raw SYS_rt_sigaction on AArch64 sits
 * directly ABOVE signal_chain_handler in the kernel. When a signal arrives in
 * bionic_tp, it switches TPIDR_EL0 back to musl_tp using ONLY lock-free BSS
 * lookup (zero libc/TLS/errno calls), chains to the original host handler,
 * and restores bionic_tp if the handler returns.
 * ========================================================================= */
static void *g_sig_guard_prev_fn[65];
static unsigned long g_sig_guard_prev_flags[65];
static pthread_mutex_t g_sig_guard_lock = PTHREAD_MUTEX_INITIALIZER;

#if defined(__aarch64__) && defined(__linux__)
#ifndef SA_RESTORER
#define SA_RESTORER 0x04000000UL
#endif
typedef struct dijun_k_sigaction {
    void         *sa_handler_ptr;
    unsigned long sa_flags;
    void         *sa_restorer;
    uint64_t      sa_mask;
} dijun_k_sigaction_t;
_Static_assert(sizeof(dijun_k_sigaction_t) == 32, "Linux AArch64 kernel sigaction must be 32B");
#endif

static void dijun_kernel_sig_tramp(int sig, siginfo_t *info, void *uctx) {
    if (sig < 1 || sig > 64) {
        return;
    }
    uintptr_t cur_tp = dijun_tcb_read_tp();
    uintptr_t btp = tcb_map_lookup_fast(cur_tp);
    int switched = 0;
    if (btp != 0 && cur_tp == btp) {
        const dijun_bionic_tcb_t *tcb = (const dijun_bionic_tcb_t *)btp;
        if (__atomic_load_n(&tcb->magic, __ATOMIC_ACQUIRE) == DIJUN_TCB_MAGIC &&
            tcb->musl_tp != 0) {
            dijun_tcb_write_tp(tcb->musl_tp);
            switched = 1;
        }
    }

    void *prev_fn = __atomic_load_n(&g_sig_guard_prev_fn[sig], __ATOMIC_ACQUIRE);
    unsigned long prev_fl = __atomic_load_n(&g_sig_guard_prev_flags[sig], __ATOMIC_ACQUIRE);
    if (prev_fn != NULL && prev_fn != (void *)SIG_DFL && prev_fn != (void *)SIG_IGN &&
        prev_fn != (void *)dijun_kernel_sig_tramp) {
        if ((prev_fl & (unsigned long)SA_SIGINFO) != 0UL) {
            void (*sf)(int, siginfo_t *, void *) = (void (*)(int, siginfo_t *, void *))prev_fn;
            sf(sig, info, uctx);
        } else {
            void (*hf)(int) = (void (*)(int))prev_fn;
            hf(sig);
        }
    }

    if (switched) {
        dijun_tcb_write_tp(cur_tp);
    }
}

static int sig_should_ensure_onstack(int sig) {
    if (sig >= 32 && sig <= 64) {
        return 1;
    }
    switch (sig) {
    case SIGSEGV:
    case SIGBUS:
    case SIGABRT:
    case SIGILL:
    case SIGFPE:
    case SIGTRAP:
    case SIGSYS:
#ifdef SIGSTKFLT
    case SIGSTKFLT:
#endif
        return 1;
    default:
        return 0;
    }
}

int dijun_tcb_install_host_signal_guard_for_sig(int sig) {
    if (sig < 1 || sig > 64 || sig == SIGKILL || sig == SIGSTOP) {
        return -1;
    }
    /* R2 Lock-Free Fast Probe: avoid global mutex contention when kernel already
     * holds SIG_DFL, SIG_IGN, or dijun_kernel_sig_tramp; double-check under lock. */
#if defined(__aarch64__) && defined(__linux__)
    {
        dijun_k_sigaction_t probe_ksa;
        memset(&probe_ksa, 0, sizeof(probe_ksa));
        if (syscall(SYS_rt_sigaction, sig, NULL, &probe_ksa, (size_t)8) != 0) {
            return -1;
        }
        if (probe_ksa.sa_handler_ptr == NULL ||
            probe_ksa.sa_handler_ptr == (void *)SIG_DFL ||
            probe_ksa.sa_handler_ptr == (void *)SIG_IGN ||
            probe_ksa.sa_handler_ptr == (void *)dijun_kernel_sig_tramp) {
            return 0;
        }
    }
#else
    {
        struct sigaction probe_sa;
        memset(&probe_sa, 0, sizeof(probe_sa));
        if (sigaction(sig, NULL, &probe_sa) != 0) {
            return -1;
        }
        void *probe_fn = (probe_sa.sa_flags & SA_SIGINFO)
            ? (void *)probe_sa.sa_sigaction
            : (void *)probe_sa.sa_handler;
        if (probe_fn == NULL || probe_fn == (void *)SIG_DFL ||
            probe_fn == (void *)SIG_IGN || probe_fn == (void *)dijun_kernel_sig_tramp) {
            return 0;
        }
    }
#endif
    pthread_mutex_lock(&g_sig_guard_lock);
    void *saved_prev_fn = __atomic_load_n(&g_sig_guard_prev_fn[sig], __ATOMIC_ACQUIRE);
    unsigned long saved_prev_fl = __atomic_load_n(&g_sig_guard_prev_flags[sig], __ATOMIC_ACQUIRE);
#if defined(__aarch64__) && defined(__linux__)
    dijun_k_sigaction_t old_ksa;
    memset(&old_ksa, 0, sizeof(old_ksa));
    if (syscall(SYS_rt_sigaction, sig, NULL, &old_ksa, (size_t)8) != 0) {
        pthread_mutex_unlock(&g_sig_guard_lock);
        return -1;
    }
    if (old_ksa.sa_handler_ptr == NULL ||
        old_ksa.sa_handler_ptr == (void *)SIG_DFL ||
        old_ksa.sa_handler_ptr == (void *)SIG_IGN ||
        old_ksa.sa_handler_ptr == (void *)dijun_kernel_sig_tramp) {
        pthread_mutex_unlock(&g_sig_guard_lock);
        return 0;
    }
    __atomic_store_n(&g_sig_guard_prev_flags[sig], old_ksa.sa_flags, __ATOMIC_RELEASE);
    __atomic_store_n(&g_sig_guard_prev_fn[sig], old_ksa.sa_handler_ptr, __ATOMIC_RELEASE);

    dijun_k_sigaction_t new_ksa = old_ksa;
    new_ksa.sa_handler_ptr = (void *)dijun_kernel_sig_tramp;
    /* Preserve host sa_flags (including SA_ONSTACK) and guarantee SA_ONSTACK on crash/RT signals
     * so Bionic threads with a 64 KiB sigaltstack survive stack overflow cleanly. */
    new_ksa.sa_flags |= (unsigned long)SA_SIGINFO;
    if (sig_should_ensure_onstack(sig)) {
        new_ksa.sa_flags |= (unsigned long)SA_ONSTACK;
    }
    if ((old_ksa.sa_flags & (unsigned long)SA_RESTORER) == 0UL || old_ksa.sa_restorer == NULL) {
        new_ksa.sa_flags &= ~(unsigned long)SA_RESTORER;
        new_ksa.sa_restorer = NULL;
    }
    if (syscall(SYS_rt_sigaction, sig, &new_ksa, NULL, (size_t)8) != 0) {
        __atomic_store_n(&g_sig_guard_prev_flags[sig], saved_prev_fl, __ATOMIC_RELEASE);
        __atomic_store_n(&g_sig_guard_prev_fn[sig], saved_prev_fn, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&g_sig_guard_lock);
        return -1;
    }
    pthread_mutex_unlock(&g_sig_guard_lock);
    return 1;
#else
    struct sigaction old_sa;
    memset(&old_sa, 0, sizeof(old_sa));
    if (sigaction(sig, NULL, &old_sa) != 0) {
        pthread_mutex_unlock(&g_sig_guard_lock);
        return -1;
    }
    void *orig_fn = (old_sa.sa_flags & SA_SIGINFO)
        ? (void *)old_sa.sa_sigaction
        : (void *)old_sa.sa_handler;
    if (orig_fn == NULL || orig_fn == (void *)SIG_DFL || orig_fn == (void *)SIG_IGN ||
        orig_fn == (void *)dijun_kernel_sig_tramp) {
        pthread_mutex_unlock(&g_sig_guard_lock);
        return 0;
    }
    __atomic_store_n(&g_sig_guard_prev_flags[sig], (unsigned long)old_sa.sa_flags, __ATOMIC_RELEASE);
    __atomic_store_n(&g_sig_guard_prev_fn[sig], orig_fn, __ATOMIC_RELEASE);

    struct sigaction new_sa = old_sa;
    new_sa.sa_flags |= SA_SIGINFO;
    if (sig_should_ensure_onstack(sig)) {
        new_sa.sa_flags |= SA_ONSTACK;
    }
    new_sa.sa_sigaction = dijun_kernel_sig_tramp;
    if (sigaction(sig, &new_sa, NULL) != 0) {
        __atomic_store_n(&g_sig_guard_prev_flags[sig], saved_prev_fl, __ATOMIC_RELEASE);
        __atomic_store_n(&g_sig_guard_prev_fn[sig], saved_prev_fn, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&g_sig_guard_lock);
        return -1;
    }
    pthread_mutex_unlock(&g_sig_guard_lock);
    return 1;
#endif
}

void dijun_tcb_install_host_signal_guards(void) {
#if defined(__aarch64__) && defined(__linux__)
    static const int k_guard_sigs[] = {
        SIGSEGV, SIGBUS, SIGABRT, SIGILL, SIGFPE, SIGTRAP, SIGSYS,
#ifdef SIGSTKFLT
        SIGSTKFLT,
#endif
        SIGUSR1, SIGUSR2, SIGPROF, SIGALRM, SIGVTALRM
    };
    for (size_t i = 0; i < sizeof(k_guard_sigs) / sizeof(k_guard_sigs[0]); ++i) {
        (void)dijun_tcb_install_host_signal_guard_for_sig(k_guard_sigs[i]);
    }
    /* Also guard OHOS RT signals (e.g. SIGDUMP=35, GC/watchdog RT signals 32..64)
     * whenever a non-default host handler is already registered. */
    for (int sig = 32; sig <= 64; ++sig) {
        (void)dijun_tcb_install_host_signal_guard_for_sig(sig);
    }
#endif
}

void *dijun_tcb_signal_guard_unwrap(int sig, void *host_fn) {
    if (sig >= 1 && sig <= 64 && host_fn == (void *)dijun_kernel_sig_tramp) {
        void *prev = __atomic_load_n(&g_sig_guard_prev_fn[sig], __ATOMIC_ACQUIRE);
        if (prev) {
            return prev;
        }
    }
    return host_fn;
}

void *dijun_tcb_signal_guard_prev_fn(int sig) {
    if (sig < 1 || sig > 64) {
        return NULL;
    }
    return __atomic_load_n(&g_sig_guard_prev_fn[sig], __ATOMIC_ACQUIRE);
}

#if !defined(__aarch64__)
void dijun_tcb_reset_sig_guard_for_test(int sig) {
    if (sig < 1 || sig > 64) {
        return;
    }
    pthread_mutex_lock(&g_sig_guard_lock);
    __atomic_store_n(&g_sig_guard_prev_fn[sig], NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_sig_guard_prev_flags[sig], 0UL, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_sig_guard_lock);
}
#endif

int dijun_tcb_thread_altstack_install(dijun_tcb_thread_altstack_t *st, size_t bytes) {
    if (!st) {
        return -1;
    }
    memset(st, 0, sizeof(*st));
    if (bytes < DIJUN_BIONIC_SIGALTSTACK_BYTES) {
        bytes = DIJUN_BIONIC_SIGALTSTACK_BYTES;
    }
#ifdef MINSIGSTKSZ
    if (bytes < (size_t)MINSIGSTKSZ) {
        bytes = (size_t)MINSIGSTKSZ;
    }
#endif
    stack_t cur_ss;
    memset(&cur_ss, 0, sizeof(cur_ss));
    if (sigaltstack(NULL, &cur_ss) == 0 &&
        (cur_ss.ss_flags & SS_DISABLE) == 0 &&
        cur_ss.ss_size >= bytes) {
        return 0;
    }
    void *buf = malloc(bytes);
    if (!buf) {
        return -1;
    }
    stack_t new_ss;
    memset(&new_ss, 0, sizeof(new_ss));
    new_ss.ss_sp = buf;
    new_ss.ss_size = bytes;
    new_ss.ss_flags = 0;
    stack_t prev_ss;
    memset(&prev_ss, 0, sizeof(prev_ss));
    if (sigaltstack(&new_ss, &prev_ss) != 0) {
        free(buf);
        return -1;
    }
    st->buf = buf;
    st->size = bytes;
    st->prev_sp = prev_ss.ss_sp;
    st->prev_size = prev_ss.ss_size;
    st->prev_flags = prev_ss.ss_flags;
    st->have_prev = 1;
    st->installed = 1;
    return 1;
}

void dijun_tcb_thread_altstack_release(dijun_tcb_thread_altstack_t *st) {
    if (!st || !st->installed || !st->buf) {
        return;
    }
    stack_t cur_ss;
    memset(&cur_ss, 0, sizeof(cur_ss));
    int still_active = 1;
    if (sigaltstack(NULL, &cur_ss) == 0) {
        if ((cur_ss.ss_flags & SS_DISABLE) != 0 || cur_ss.ss_sp != st->buf) {
            /* Thread already switched away from our buffer; free without clobbering user stack. */
            still_active = 0;
        }
    }
    int detached = !still_active;
    if (still_active) {
        if (st->have_prev && (st->prev_flags & SS_DISABLE) == 0 &&
            st->prev_sp != NULL && st->prev_size > 0U) {
            stack_t prev_ss;
            memset(&prev_ss, 0, sizeof(prev_ss));
            prev_ss.ss_sp = st->prev_sp;
            prev_ss.ss_size = st->prev_size;
            prev_ss.ss_flags = st->prev_flags & ~SS_ONSTACK;
            if (sigaltstack(&prev_ss, NULL) == 0) {
                detached = 1;
            }
        }
        if (!detached) {
            stack_t dis_ss;
            memset(&dis_ss, 0, sizeof(dis_ss));
            dis_ss.ss_flags = SS_DISABLE;
            if (sigaltstack(&dis_ss, NULL) == 0) {
                detached = 1;
            }
        }
    }
    if (detached) {
        free(st->buf);
    }
    st->buf = NULL;
    st->size = 0U;
    st->installed = 0;
    st->have_prev = 0;
}

size_t dijun_tcb_tombstone_count_for_test(void) {
    size_t n = 0;
    pthread_mutex_lock(&g_tcb_map_lock);
    for (uint32_t i = 0; i < DIJUN_TCB_MAP_CAP; ++i) {
        if (__atomic_load_n(&g_dijun_tcb_map[i].key_tp, __ATOMIC_RELAXED) == DIJUN_TCB_MAP_TOMBSTONE) {
            n++;
        }
    }
    pthread_mutex_unlock(&g_tcb_map_lock);
    return n;
}

static uint32_t g_bionic_dtor_hooks_registered = 0U;

void dijun_tcb_register_bionic_dtor_hook(void) {
    __atomic_fetch_add(&g_bionic_dtor_hooks_registered, 1U, __ATOMIC_RELEASE);
}

void dijun_tcb_note_bionic_dtor_ran(void) {
    uintptr_t cur = dijun_tcb_read_tp();
    uintptr_t btp = tcb_map_lookup_fast(cur);
    if (!btp) {
        return;
    }
    dijun_tcb_block_t *blk = (dijun_tcb_block_t *)(btp - offsetof(dijun_tcb_block_t, bionic));
    if (__atomic_load_n(&blk->bionic.magic, __ATOMIC_ACQUIRE) == DIJUN_TCB_MAGIC) {
        __atomic_fetch_add(&blk->bionic_dtor_epoch, 1U, __ATOMIC_RELAXED);
    }
}

void dijun_tcb_notify_process_exiting(void) {
    __atomic_store_n(&g_process_exiting, 1, __ATOMIC_RELEASE);
}

int dijun_tcb_is_process_exiting(void) {
    return __atomic_load_n(&g_process_exiting, __ATOMIC_ACQUIRE);
}

void dijun_tcb_set_process_exiting_for_test(int val) {
    __atomic_store_n(&g_process_exiting, val ? 1 : 0, __ATOMIC_RELEASE);
}

static void tcb_atexit_mark(void) {
    dijun_tcb_notify_process_exiting();
}

void dijun_tcb_prepare_thread_exit(void) {
    uintptr_t cur = dijun_tcb_read_tp();
    uintptr_t btp = tcb_map_lookup_fast(cur);
    if (!btp && __atomic_load_n(&g_tcb_inited, __ATOMIC_ACQUIRE)) {
        dijun_tcb_block_t *blk = (dijun_tcb_block_t *)pthread_getspecific(g_tcb_key);
        if (blk && blk->bionic.magic == DIJUN_TCB_MAGIC) {
            btp = blk->bionic.bionic_tp;
        }
    }
    if (!btp) {
        return;
    }
    dijun_bionic_tcb_t *tcb = (dijun_bionic_tcb_t *)btp;
    if (tcb->magic != DIJUN_TCB_MAGIC) {
        return;
    }
    tcb->depth = 0;
    if (cur == btp && tcb->musl_tp != 0) {
        dijun_tcb_write_tp(tcb->musl_tp);
    }
}

static void tcb_thread_dtor(void *ptr) {
    dijun_tcb_block_t *blk = (dijun_tcb_block_t *)ptr;
    if (!blk) {
        return;
    }
    /* Ensure musl sees musl_tp before cleanup if destructor fired unexpectedly */
    uintptr_t musl_tp = blk->bionic.musl_tp;
    uintptr_t bionic_tp = blk->bionic.bionic_tp;
    blk->bionic.depth = 0;
    if (dijun_tcb_read_tp() == bionic_tp && musl_tp != 0) {
        dijun_tcb_write_tp(musl_tp);
    }

    /* W48-P6a: During process exit (atexit / exit_group), detached Mali worker threads
     * (e.g. mali-event-hand) may still be returning from syscalls; do not free TCB backing
     * blocks while the kernel is about to tear down the whole address space. */
    if (dijun_tcb_is_process_exiting()) {
        return;
    }

    /* Defer TCB reclamation across POSIX pthread_key destructor iterations whenever any
     * Bionic pthread_key_create / __cxa_thread_atexit destructor exists. Because g_tcb_key
     * is created before Bionic DSO DT_INIT_ARRAY runs, g_tcb_key < every Bionic key; on
     * OHOS ld-musl (__pthread_tsd_run_dtors scans keys 0..127 ascending), freeing blk on
     * pass 1 would UAF blk/mod_tls[] before Mali/libc++ key destructors execute.
     * Bounded to at most 2 defers (freed by pass <= 3, strictly < PTHREAD_DESTRUCTOR_ITERATIONS=4). */
    if (__atomic_load_n(&g_bionic_dtor_hooks_registered, __ATOMIC_ACQUIRE) > 0U) {
        if (blk->dtor_defer_passes == 0U) {
            blk->dtor_last_epoch = __atomic_load_n(&blk->bionic_dtor_epoch, __ATOMIC_RELAXED);
            blk->dtor_defer_passes = 1U;
            if (pthread_setspecific(g_tcb_key, blk) == 0) {
                return;
            }
        } else if (blk->dtor_defer_passes == 1U) {
            uint32_t cur_epoch = __atomic_load_n(&blk->bionic_dtor_epoch, __ATOMIC_RELAXED);
            if (cur_epoch != blk->dtor_last_epoch) {
                blk->dtor_last_epoch = cur_epoch;
                blk->dtor_defer_passes = 2U;
                if (pthread_setspecific(g_tcb_key, blk) == 0) {
                    return;
                }
            }
        }
    }

    pthread_mutex_lock(&g_tcb_map_lock);
    if (musl_tp) {
        tcb_map_remove_locked(musl_tp);
    }
    if (bionic_tp) {
        tcb_map_remove_locked(bionic_tp);
    }
    size_t prev_active = __atomic_fetch_sub(&g_active_tcb_count, 1, __ATOMIC_ACQ_REL);
    if (prev_active <= 1U) {
        tcb_map_clear_all_tombstones_locked();
    }
    pthread_mutex_unlock(&g_tcb_map_lock);

    __atomic_store_n(&blk->bionic.magic, 0ULL, __ATOMIC_RELEASE);

    for (uint32_t i = 0; i < DIJUN_TCB_MAX_MOD_TLS; ++i) {
        if (blk->bionic.mod_tls[i]) {
            free(blk->bionic.mod_tls[i]);
            blk->bionic.mod_tls[i] = NULL;
        }
    }
    free(blk);
}

static void tcb_do_init(void) {
    pthread_key_create(&g_tcb_key, tcb_thread_dtor);
    atexit(tcb_atexit_mark);
    __atomic_store_n(&g_tcb_inited, 1, __ATOMIC_RELEASE);
}

void dijun_tcb_init_once(void) {
    pthread_once(&g_tcb_once, tcb_do_init);
}

void dijun_tcb_register_tls_provider(dijun_tls_template_cb_t cb) {
    __atomic_store_n(&g_tls_provider, cb, __ATOMIC_RELEASE);
}

static uint64_t compute_stack_guard(uintptr_t seed) {
    uint64_t v = ((uint64_t)seed * 0x9e3779b97f4a7c15ULL) ^ 0x517cc1b727220a95ULL;
    v &= ~0xffULL; /* keep zero low byte like standard Bionic canary */
    if (v == 0) {
        v = 0x44494a554e353100ULL;
    }
    return v;
}

static void tcb_backfill_segv_guard_in_musl(int force_recheck) {
    if (dijun_tcb_is_process_exiting()) {
        return;
    }
    if (!force_recheck &&
        __atomic_load_n(&g_sig_guard_prev_fn[SIGSEGV], __ATOMIC_ACQUIRE) != NULL) {
        return;
    }
    int installed = dijun_tcb_install_host_signal_guard_for_sig(SIGSEGV);
#if defined(__aarch64__) && defined(__linux__)
    if (installed == 1) {
        /* Host registered/replaced SIGSEGV late (e.g. DFX_SignalHandler);
         * sweep sibling crash & RT dump signals in the same pass. */
        dijun_tcb_install_host_signal_guards();
    }
#else
    (void)installed;
#endif
}

uintptr_t dijun_tcb_ensure_current(void) {
    dijun_tcb_init_once();
    uintptr_t cur_tp = dijun_tcb_read_tp();
    uintptr_t mapped = tcb_map_lookup_fast(cur_tp);
    if (mapped != 0) {
        if (cur_tp != mapped) {
            tcb_backfill_segv_guard_in_musl(0);
        }
        return mapped;
    }

    dijun_tcb_block_t *existing = (dijun_tcb_block_t *)pthread_getspecific(g_tcb_key);
    if (existing && existing->bionic.magic == DIJUN_TCB_MAGIC) {
        if (cur_tp != existing->bionic.bionic_tp) {
            tcb_backfill_segv_guard_in_musl(0);
        }
        return existing->bionic.bionic_tp;
    }

    void *raw = NULL;
    if (posix_memalign(&raw, 16, sizeof(dijun_tcb_block_t)) != 0 || !raw) {
        return 0;
    }
    dijun_tcb_block_t *blk = (dijun_tcb_block_t *)raw;
    memset(blk, 0, sizeof(*blk));

    /* Copy musl pthread header + dtv immediately preceding cur_tp so any host/musl
     * helper or async signal reading [TPIDR_EL0 - 0x188 .. -0x8] keeps working. */
#if defined(__aarch64__)
    if (cur_tp > DIJUN_TCB_SHADOW_BYTES) {
        memcpy(blk->musl_pthread_shadow,
               (const void *)(cur_tp - DIJUN_TCB_SHADOW_BYTES),
               DIJUN_TCB_SHADOW_BYTES);
    }
#endif

    uintptr_t bionic_tp = (uintptr_t)&blk->bionic;
    uintptr_t guard = compute_stack_guard(bionic_tp ^ cur_tp);
    long tid = 1;
#if defined(__linux__) && defined(SYS_gettid)
    tid = syscall(SYS_gettid);
#endif

    blk->bionic.musl_tp = cur_tp;
    blk->bionic.bionic_tp = bionic_tp;
    blk->bionic.magic = DIJUN_TCB_MAGIC;
    blk->bionic.depth = 0;
    blk->bionic.bionic_errno = 0;
    blk->bionic.host_stack_guard = guard;

    blk->bionic.slots[DIJUN_BIONIC_SLOT_SELF] = (void *)bionic_tp;
    blk->bionic.slots[DIJUN_BIONIC_SLOT_THREAD_ID] = (void *)(uintptr_t)tid;
    blk->bionic.slots[DIJUN_BIONIC_SLOT_ERRNO] = (void *)&blk->bionic.bionic_errno;
    blk->bionic.slots[DIJUN_BIONIC_SLOT_OPENGL] = NULL;
    blk->bionic.slots[DIJUN_BIONIC_SLOT_OPENGL_API] = NULL;
    blk->bionic.slots[DIJUN_BIONIC_SLOT_STACK_GUARD] = (void *)guard;
    blk->bionic.slots[DIJUN_BIONIC_SLOT_TSAN] = NULL;
    blk->bionic.slots[7] = (void *)blk->bionic.dlerror_buf;

    pthread_mutex_lock(&g_tcb_map_lock);
    tcb_map_insert_locked(cur_tp, bionic_tp);
    tcb_map_insert_locked(bionic_tp, bionic_tp);
    __atomic_fetch_add(&g_active_tcb_count, 1, __ATOMIC_ACQ_REL);
    pthread_mutex_unlock(&g_tcb_map_lock);

    if (pthread_setspecific(g_tcb_key, blk) != 0) {
        blk->dtor_defer_passes = 2U;
        tcb_thread_dtor(blk);
        return 0;
    }
    /* New thread cold path (still in musl_tp): idempotently check whether host
     * registered/overwrote SIGSEGV (DFX_SignalHandler) after runtime acquire. */
    tcb_backfill_segv_guard_in_musl(1);
    return bionic_tp;
}

dijun_bionic_tcb_t *dijun_tcb_lookup_current(void) {
    uintptr_t btp = dijun_tcb_ensure_current();
    return (dijun_bionic_tcb_t *)(uintptr_t)btp;
}

uintptr_t dijun_tcb_enter_bionic_c(uintptr_t *out_prev_tp) {
    uintptr_t cur = dijun_tcb_read_tp();
    uintptr_t btp = tcb_map_lookup_fast(cur);
    if (!btp) {
        btp = dijun_tcb_ensure_current();
    }
    if (out_prev_tp) {
        *out_prev_tp = cur;
    }
    if (btp && cur != btp) {
        dijun_bionic_tcb_t *tcb = (dijun_bionic_tcb_t *)btp;
        if (tcb->depth < DIJUN_TCB_MAX_DEPTH) {
            tcb->ret_tp[tcb->depth] = cur;
            tcb->depth++;
        }
        dijun_tcb_write_tp(btp);
    }
    return btp;
}

void dijun_tcb_leave_bionic_c(uintptr_t prev_tp) {
    uintptr_t cur = dijun_tcb_read_tp();
    uintptr_t btp = tcb_map_lookup_fast(cur);
    if (!btp) {
        return;
    }
    dijun_bionic_tcb_t *tcb = (dijun_bionic_tcb_t *)btp;
    if (prev_tp != btp && cur == btp) {
        if (tcb->depth > 0) {
            tcb->depth--;
            dijun_tcb_write_tp(tcb->ret_tp[tcb->depth]);
        } else if (prev_tp) {
            dijun_tcb_write_tp(prev_tp);
        }
    }
}

uintptr_t dijun_tcb_enter_host_c(uintptr_t *out_prev_tp) {
    uintptr_t cur = dijun_tcb_read_tp();
    uintptr_t btp = tcb_map_lookup_fast(cur);
    if (out_prev_tp) {
        *out_prev_tp = cur;
    }
    if (btp && cur == btp) {
        dijun_bionic_tcb_t *tcb = (dijun_bionic_tcb_t *)btp;
        if (tcb->depth < DIJUN_TCB_MAX_DEPTH) {
            tcb->ret_tp[tcb->depth] = cur;
            tcb->depth++;
        }
        dijun_tcb_write_tp(tcb->musl_tp);
        return tcb->musl_tp;
    }
    return cur;
}

void dijun_tcb_leave_host_c(uintptr_t prev_tp) {
    uintptr_t cur = dijun_tcb_read_tp();
    uintptr_t btp = tcb_map_lookup_fast(cur);
    if (!btp) {
        return;
    }
    dijun_bionic_tcb_t *tcb = (dijun_bionic_tcb_t *)btp;
    if (prev_tp == btp && cur != btp) {
        if (tcb->depth > 0) {
            tcb->depth--;
            dijun_tcb_write_tp(tcb->ret_tp[tcb->depth]);
        } else {
            dijun_tcb_write_tp(btp);
        }
    }
}

intptr_t dijun_tlsdesc_resolve_c(const dijun_tlsdesc_arg_t *arg) {
    if (!arg || arg->mod_id >= DIJUN_TCB_MAX_MOD_TLS) {
        return 0;
    }
    uintptr_t cur_tp = dijun_tcb_read_tp();
    uintptr_t btp = tcb_map_lookup_fast(cur_tp);
    if (!btp) {
        btp = dijun_tcb_ensure_current();
    }
    if (!btp) {
        return 0;
    }
    dijun_bionic_tcb_t *tcb = (dijun_bionic_tcb_t *)btp;
    void *blk = tcb->mod_tls[arg->mod_id];
    if (!blk) {
        const void *init_img = NULL;
        size_t filesz = 0, memsz = 0, align = 16;
        dijun_tls_template_cb_t cb = __atomic_load_n(&g_tls_provider, __ATOMIC_ACQUIRE);
        if (cb) {
            cb(arg->mod_id, &init_img, &filesz, &memsz, &align);
        }
        if (memsz < 64U) {
            memsz = 64U;
        }
        if (align < 16U) {
            align = 16U;
        }
        if ((align & (align - 1U)) != 0) {
            align = 16U;
        }

        /* Temporarily switch back to musl_tp when invoking libc allocator */
        int swapped = 0;
        if (cur_tp == btp && tcb->musl_tp != 0) {
            dijun_tcb_write_tp(tcb->musl_tp);
            swapped = 1;
        }
        void *allocated = NULL;
        if (posix_memalign(&allocated, align, memsz) == 0 && allocated) {
            memset(allocated, 0, memsz);
            if (init_img && filesz > 0) {
                size_t copy_n = filesz <= memsz ? filesz : memsz;
                memcpy(allocated, init_img, copy_n);
            }
        }
        if (swapped) {
            dijun_tcb_write_tp(btp);
        }
        if (!allocated) {
            return 0;
        }
        tcb->mod_tls[arg->mod_id] = allocated;
        tcb->mod_tls_sizes[arg->mod_id] = memsz;
        tcb->tlsdesc_alloc_count++;
        blk = allocated;
    }
    uintptr_t target_addr = (uintptr_t)blk + (uintptr_t)arg->offset;
    uintptr_t rel_base = (cur_tp == btp) ? btp : cur_tp;
    return (intptr_t)(target_addr - rel_base);
}

size_t dijun_tcb_active_count(void) {
    return __atomic_load_n(&g_active_tcb_count, __ATOMIC_RELAXED);
}

void dijun_tcb_reset_for_test(void) {
#if !defined(__aarch64__)
    g_sim_cur_tp = 0;
#endif
}

void *dijun_tramp_wrap_bionic_fn(void *raw_bionic_fn) {
    if (!raw_bionic_fn) {
        return NULL;
    }
    pthread_mutex_lock(&g_tramp_alloc_lock);
    for (size_t i = 0; i < g_bionic_tramp_next; ++i) {
#if defined(__aarch64__)
        if (g_dijun_bionic_tramp_stubs[i] == raw_bionic_fn) {
            pthread_mutex_unlock(&g_tramp_alloc_lock);
            return raw_bionic_fn;
        }
#endif
        if (g_dijun_bionic_targets[i] == raw_bionic_fn) {
            pthread_mutex_unlock(&g_tramp_alloc_lock);
#if defined(__aarch64__)
            return g_dijun_bionic_tramp_stubs[i];
#else
            return raw_bionic_fn;
#endif
        }
    }
    if (g_bionic_tramp_next >= DIJUN_BIONIC_TRAMP_CAP) {
        pthread_mutex_unlock(&g_tramp_alloc_lock);
        return NULL;
    }
    size_t idx = g_bionic_tramp_next;
    __atomic_store_n(&g_dijun_bionic_targets[idx], raw_bionic_fn, __ATOMIC_RELEASE);
    g_bionic_tramp_next = idx + 1U;
    pthread_mutex_unlock(&g_tramp_alloc_lock);
#if defined(__aarch64__)
    return g_dijun_bionic_tramp_stubs[idx];
#else
    return raw_bionic_fn;
#endif
}

void *dijun_tramp_wrap_host_fn(void *raw_host_fn) {
    if (!raw_host_fn) {
        return NULL;
    }
    pthread_mutex_lock(&g_tramp_alloc_lock);
    for (size_t i = 0; i < g_host_tramp_next; ++i) {
#if defined(__aarch64__)
        if (g_dijun_host_tramp_stubs[i] == raw_host_fn) {
            pthread_mutex_unlock(&g_tramp_alloc_lock);
            return raw_host_fn;
        }
#endif
        if (g_dijun_host_targets[i] == raw_host_fn) {
            pthread_mutex_unlock(&g_tramp_alloc_lock);
#if defined(__aarch64__)
            return g_dijun_host_tramp_stubs[i];
#else
            return raw_host_fn;
#endif
        }
    }
    if (g_host_tramp_next >= DIJUN_HOST_TRAMP_CAP) {
        pthread_mutex_unlock(&g_tramp_alloc_lock);
        return NULL;
    }
    size_t idx = g_host_tramp_next;
    __atomic_store_n(&g_dijun_host_targets[idx], raw_host_fn, __ATOMIC_RELEASE);
    g_host_tramp_next = idx + 1U;
    pthread_mutex_unlock(&g_tramp_alloc_lock);
#if defined(__aarch64__)
    return g_dijun_host_tramp_stubs[idx];
#else
    return raw_host_fn;
#endif
}

size_t dijun_tramp_bionic_used(void) {
    size_t v;
    pthread_mutex_lock(&g_tramp_alloc_lock);
    v = g_bionic_tramp_next;
    pthread_mutex_unlock(&g_tramp_alloc_lock);
    return v;
}

size_t dijun_tramp_host_used(void) {
    size_t v;
    pthread_mutex_lock(&g_tramp_alloc_lock);
    v = g_host_tramp_next;
    pthread_mutex_unlock(&g_tramp_alloc_lock);
    return v;
}

#if !defined(__aarch64__)
void dijun_tramp_host_restore_for_test(size_t prev_used) {
    pthread_mutex_lock(&g_tramp_alloc_lock);
    if (prev_used < g_host_tramp_next) {
        for (size_t i = prev_used; i < g_host_tramp_next; ++i) {
            __atomic_store_n(&g_dijun_host_targets[i], NULL, __ATOMIC_RELEASE);
        }
        g_host_tramp_next = prev_used;
    }
    pthread_mutex_unlock(&g_tramp_alloc_lock);
}
#endif
