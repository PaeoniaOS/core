/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "dijun_bionic_abi.h"
#include "dijun_bionic_loader.h"
#include "dijun_host_shim_abi.h"
#include "dijun_mali_trace.h"
#include "dijun_ohos_wsi_bridge.h"
#include "dijun_tcb.h"

#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/dma-heap.h>
#include <locale.h>
#include <netdb.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/futex.h>
#endif

extern void *dijun_aimapper_v5_lookup_symbol(const char *name);

/* =========================================================================
 * 1. Bionic errno, assert, abort message, cmsg_nxthdr, locale helpers
 * ========================================================================= */

static int *bionic_errno_fn(void) {
    /* Runs inside musl_tp after host trampoline switch, so OS syscalls and Bionic
     * callers share the exact same thread-local Linux errno storage. */
    return &errno;
}

static void bionic_set_abort_message(const char *msg) {
    dijun_trace_logf("ABORT_MSG", -1, "%s", msg ? msg : "(null)");
}

static void bionic_assert_fn(const char *file, int line, const char *msg) {
    dijun_trace_logf("ASSERT", line, "%s:%d %s", file ? file : "?", line, msg ? msg : "");
}

static void bionic_assert2_fn(const char *file, int line, const char *fn, const char *msg) {
    dijun_trace_logf("ASSERT2", line, "%s:%d (%s) %s",
                     file ? file : "?", line, fn ? fn : "?", msg ? msg : "");
}

static int bionic_register_atfork(void (*prepare)(void), void (*parent)(void),
                                  void (*child)(void), void *dso_handle) {
    (void)dso_handle;
    void (*wp)(void) = prepare ? (void (*)(void))dijun_tramp_wrap_bionic_fn((void *)prepare) : NULL;
    void (*wpar)(void) = parent ? (void (*)(void))dijun_tramp_wrap_bionic_fn((void *)parent) : NULL;
    void (*wc)(void) = child ? (void (*)(void))dijun_tramp_wrap_bionic_fn((void *)child) : NULL;
    return pthread_atfork(wp, wpar, wc);
}

static int bionic_cxa_atexit(void (*func)(void *), void *arg, void *dso_handle) {
    /* Track or run safe no-op for isolated shared libraries unloaded explicitly */
    (void)func;
    (void)arg;
    (void)dso_handle;
    return 0;
}

static void bionic_cxa_finalize(void *dso_handle) {
    (void)dso_handle;
}

typedef int (*host_cxa_thread_atexit_fn_t)(void (*)(void *), void *, void *);
static uintptr_t g_host_cxa_thread_atexit_state = 0U; /* 0=unresolved, 1=missing, else fn */
static pthread_mutex_t g_host_cxa_resolve_lock = PTHREAD_MUTEX_INITIALIZER;

typedef struct bionic_thread_atexit_node {
    void (*raw_dtor)(void *);
    void *obj;
} bionic_thread_atexit_node_t;

static void bionic_cxa_thread_atexit_thunk(void *arg) {
    bionic_thread_atexit_node_t *node = (bionic_thread_atexit_node_t *)arg;
    if (!node) return;
    void (*dtor)(void *) = node->raw_dtor;
    void *obj = node->obj;
    free(node);
    /* W48-P6a: Skip isolated Bionic thread-local C++ destructors once process exit
     * has begun, and guarantee TPIDR_EL0 returns to musl_tp before musl TLS teardown. */
    dijun_tcb_note_bionic_dtor_ran();
    if (!dijun_tcb_is_process_exiting() && dtor) {
        void (*wdtor)(void *) = (void (*)(void *))dijun_tramp_wrap_bionic_fn((void *)dtor);
        if (wdtor) {
            wdtor(obj);
        }
    }
    dijun_tcb_prepare_thread_exit();
}

static int bionic_cxa_thread_atexit_impl(void (*dtor)(void *), void *obj, void *dso_handle) {
    (void)dso_handle;
    if (!dtor || dijun_tcb_is_process_exiting()) {
        return 0;
    }
    uintptr_t raw = __atomic_load_n(&g_host_cxa_thread_atexit_state, __ATOMIC_ACQUIRE);
    if (raw == 0U) {
        pthread_mutex_lock(&g_host_cxa_resolve_lock);
        raw = __atomic_load_n(&g_host_cxa_thread_atexit_state, __ATOMIC_RELAXED);
        if (raw == 0U) {
            void *sym = dlsym(RTLD_DEFAULT, "__cxa_thread_atexit_impl");
            raw = sym ? (uintptr_t)sym : 1U;
            __atomic_store_n(&g_host_cxa_thread_atexit_state, raw, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&g_host_cxa_resolve_lock);
    }
    if (raw == 1U) {
        return -1;
    }
    bionic_thread_atexit_node_t *node =
        (bionic_thread_atexit_node_t *)malloc(sizeof(*node));
    if (!node) {
        return -1;
    }
    node->raw_dtor = dtor;
    node->obj = obj;
    host_cxa_thread_atexit_fn_t fn = (host_cxa_thread_atexit_fn_t)raw;
#ifdef __GLIBC__
    /* Host glibc __cxa_thread_atexit_impl dereferences _dl_find_dso_for_object(dso)
     * without null check; anchor to host image while dropping Bionic dso_handle. */
    void *host_dso = (void *)&g_host_cxa_thread_atexit_state;
#else
    /* Pass NULL as dso_handle so musl never searches host DSO list for a Bionic address */
    void *host_dso = NULL;
#endif
    int rc = fn(bionic_cxa_thread_atexit_thunk, node, host_dso);
    if (rc != 0) {
        free(node);
    } else {
        dijun_tcb_register_bionic_dtor_hook();
    }
    return rc;
}

static struct cmsghdr *bionic_cmsg_nxthdr(struct msghdr *mhdr, struct cmsghdr *cmsg) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
    return CMSG_NXTHDR(mhdr, cmsg);
#pragma clang diagnostic pop
}

static char *bionic_gnu_strerror_r(int errnum, char *buf, size_t buflen) {
    if (!buf || buflen == 0) {
        return buf;
    }
    if (strerror_r(errnum, buf, buflen) != 0) {
        snprintf(buf, buflen, "errno %d", errnum);
    }
    return buf;
}

static long long bionic_strtoll_l(const char *nptr, char **endptr, int base, locale_t loc) {
    (void)loc;
    return strtoll(nptr, endptr, base);
}

static unsigned long long bionic_strtoull_l(const char *nptr, char **endptr, int base, locale_t loc) {
    (void)loc;
    return strtoull(nptr, endptr, base);
}

static long bionic_strtol_l(const char *nptr, char **endptr, int base, locale_t loc) {
    (void)loc;
    return strtol(nptr, endptr, base);
}

static unsigned long bionic_strtoul_l(const char *nptr, char **endptr, int base, locale_t loc) {
    (void)loc;
    return strtoul(nptr, endptr, base);
}

/* Bionic NDK API 35 <-> Host POSIX/musl/glibc locale, sysconf & pathconf bridges */
#define BIONIC_LC_ALL_MASK 0x1fbfU

static int map_bionic_lc_category(int bionic_cat, int *out_host_cat) {
    int host_cat = 0;
    int mapped = 0;
    switch (bionic_cat) {
    case 0:  host_cat = LC_CTYPE;          mapped = 1; break;
    case 1:  host_cat = LC_NUMERIC;        mapped = 1; break;
    case 2:  host_cat = LC_TIME;           mapped = 1; break;
    case 3:  host_cat = LC_COLLATE;        mapped = 1; break;
    case 4:  host_cat = LC_MONETARY;       mapped = 1; break;
    case 5:  host_cat = LC_MESSAGES;       mapped = 1; break;
    case 6:  host_cat = LC_ALL;            mapped = 1; break;
#ifdef LC_PAPER
    case 7:  host_cat = LC_PAPER;          mapped = 1; break;
#endif
#ifdef LC_NAME
    case 8:  host_cat = LC_NAME;           mapped = 1; break;
#endif
#ifdef LC_ADDRESS
    case 9:  host_cat = LC_ADDRESS;        mapped = 1; break;
#endif
#ifdef LC_TELEPHONE
    case 10: host_cat = LC_TELEPHONE;      mapped = 1; break;
#endif
#ifdef LC_MEASUREMENT
    case 11: host_cat = LC_MEASUREMENT;    mapped = 1; break;
#endif
#ifdef LC_IDENTIFICATION
    case 12: host_cat = LC_IDENTIFICATION; mapped = 1; break;
#endif
    default:
        break;
    }
    if (!mapped) {
        return -1;
    }
    *out_host_cat = host_cat;
    return 0;
}

static char *bionic_setlocale(int bionic_cat, const char *locale) {
    int host_cat = 0;
    if (map_bionic_lc_category(bionic_cat, &host_cat) != 0) {
        *bionic_errno_fn() = EINVAL;
        return NULL;
    }
    char *res = setlocale(host_cat, locale);
    if (!res) {
        *bionic_errno_fn() = errno;
    }
    return res;
}

static locale_t bionic_newlocale(int bionic_mask, const char *locale, locale_t base) {
    if (!locale) {
        *bionic_errno_fn() = EINVAL;
        return (locale_t)0;
    }
    unsigned int umask = (unsigned int)bionic_mask;
    if ((umask & ~BIONIC_LC_ALL_MASK) != 0U) {
        *bionic_errno_fn() = EINVAL;
        return (locale_t)0;
    }
    int host_mask = 0;
    if (umask == BIONIC_LC_ALL_MASK) {
        host_mask = LC_ALL_MASK;
    } else {
        if (umask & (1U << 0)) host_mask |= LC_CTYPE_MASK;
        if (umask & (1U << 1)) host_mask |= LC_NUMERIC_MASK;
        if (umask & (1U << 2)) host_mask |= LC_TIME_MASK;
        if (umask & (1U << 3)) host_mask |= LC_COLLATE_MASK;
        if (umask & (1U << 4)) host_mask |= LC_MONETARY_MASK;
        if (umask & (1U << 5)) host_mask |= LC_MESSAGES_MASK;
        if (umask & (1U << 7)) {
#ifdef LC_PAPER_MASK
            host_mask |= LC_PAPER_MASK;
#else
            *bionic_errno_fn() = EINVAL;
            return (locale_t)0;
#endif
        }
        if (umask & (1U << 8)) {
#ifdef LC_NAME_MASK
            host_mask |= LC_NAME_MASK;
#else
            *bionic_errno_fn() = EINVAL;
            return (locale_t)0;
#endif
        }
        if (umask & (1U << 9)) {
#ifdef LC_ADDRESS_MASK
            host_mask |= LC_ADDRESS_MASK;
#else
            *bionic_errno_fn() = EINVAL;
            return (locale_t)0;
#endif
        }
        if (umask & (1U << 10)) {
#ifdef LC_TELEPHONE_MASK
            host_mask |= LC_TELEPHONE_MASK;
#else
            *bionic_errno_fn() = EINVAL;
            return (locale_t)0;
#endif
        }
        if (umask & (1U << 11)) {
#ifdef LC_MEASUREMENT_MASK
            host_mask |= LC_MEASUREMENT_MASK;
#else
            *bionic_errno_fn() = EINVAL;
            return (locale_t)0;
#endif
        }
        if (umask & (1U << 12)) {
#ifdef LC_IDENTIFICATION_MASK
            host_mask |= LC_IDENTIFICATION_MASK;
#else
            *bionic_errno_fn() = EINVAL;
            return (locale_t)0;
#endif
        }
    }
    locale_t res = newlocale(host_mask, locale, base);
    if (res == (locale_t)0) {
        *bionic_errno_fn() = errno;
    }
    return res;
}

static long bionic_sysconf(int bionic_name) {
    /* NDK API 35 _SC_LEVEL1_ICACHE_LINESIZE (0x91) & _SC_LEVEL1_DCACHE_LINESIZE (0x94):
     * undefined in OHOS musl; query host when available (> 0) else return ARMv9 64B line. */
    if (bionic_name == 0x0091) {
#ifdef _SC_LEVEL1_ICACHE_LINESIZE
        int saved_err = errno;
        long v = sysconf(_SC_LEVEL1_ICACHE_LINESIZE);
        errno = saved_err;
        if (v > 0) return v;
#endif
        return 64L;
    }
    if (bionic_name == 0x0094) {
#ifdef _SC_LEVEL1_DCACHE_LINESIZE
        int saved_err = errno;
        long v = sysconf(_SC_LEVEL1_DCACHE_LINESIZE);
        errno = saved_err;
        if (v > 0) return v;
#endif
        return 64L;
    }

    int host_sc = 0;
    int mapped = 0;
    switch (bionic_name) {
#ifdef _SC_ARG_MAX
    case 0x0000: host_sc = _SC_ARG_MAX;                      mapped = 1; break;
#endif
#ifdef _SC_BC_BASE_MAX
    case 0x0001: host_sc = _SC_BC_BASE_MAX;                  mapped = 1; break;
#endif
#ifdef _SC_BC_DIM_MAX
    case 0x0002: host_sc = _SC_BC_DIM_MAX;                   mapped = 1; break;
#endif
#ifdef _SC_BC_SCALE_MAX
    case 0x0003: host_sc = _SC_BC_SCALE_MAX;                 mapped = 1; break;
#endif
#ifdef _SC_BC_STRING_MAX
    case 0x0004: host_sc = _SC_BC_STRING_MAX;                mapped = 1; break;
#endif
#ifdef _SC_CHILD_MAX
    case 0x0005: host_sc = _SC_CHILD_MAX;                    mapped = 1; break;
#endif
#ifdef _SC_CLK_TCK
    case 0x0006: host_sc = _SC_CLK_TCK;                      mapped = 1; break;
#endif
#ifdef _SC_COLL_WEIGHTS_MAX
    case 0x0007: host_sc = _SC_COLL_WEIGHTS_MAX;             mapped = 1; break;
#endif
#ifdef _SC_EXPR_NEST_MAX
    case 0x0008: host_sc = _SC_EXPR_NEST_MAX;                mapped = 1; break;
#endif
#ifdef _SC_LINE_MAX
    case 0x0009: host_sc = _SC_LINE_MAX;                     mapped = 1; break;
#endif
#ifdef _SC_NGROUPS_MAX
    case 0x000a: host_sc = _SC_NGROUPS_MAX;                  mapped = 1; break;
#endif
#ifdef _SC_OPEN_MAX
    case 0x000b: host_sc = _SC_OPEN_MAX;                     mapped = 1; break;
#endif
#ifdef _SC_PASS_MAX
    case 0x000c: host_sc = _SC_PASS_MAX;                     mapped = 1; break;
#endif
#ifdef _SC_2_C_BIND
    case 0x000d: host_sc = _SC_2_C_BIND;                     mapped = 1; break;
#endif
#ifdef _SC_2_C_DEV
    case 0x000e: host_sc = _SC_2_C_DEV;                      mapped = 1; break;
#endif
#ifdef _SC_2_C_VERSION
    case 0x000f: host_sc = _SC_2_C_VERSION;                  mapped = 1; break;
#endif
#ifdef _SC_2_CHAR_TERM
    case 0x0010: host_sc = _SC_2_CHAR_TERM;                  mapped = 1; break;
#endif
#ifdef _SC_2_FORT_DEV
    case 0x0011: host_sc = _SC_2_FORT_DEV;                   mapped = 1; break;
#endif
#ifdef _SC_2_FORT_RUN
    case 0x0012: host_sc = _SC_2_FORT_RUN;                   mapped = 1; break;
#endif
#ifdef _SC_2_LOCALEDEF
    case 0x0013: host_sc = _SC_2_LOCALEDEF;                  mapped = 1; break;
#endif
#ifdef _SC_2_SW_DEV
    case 0x0014: host_sc = _SC_2_SW_DEV;                     mapped = 1; break;
#endif
#ifdef _SC_2_UPE
    case 0x0015: host_sc = _SC_2_UPE;                        mapped = 1; break;
#endif
#ifdef _SC_2_VERSION
    case 0x0016: host_sc = _SC_2_VERSION;                    mapped = 1; break;
#endif
#ifdef _SC_JOB_CONTROL
    case 0x0017: host_sc = _SC_JOB_CONTROL;                  mapped = 1; break;
#endif
#ifdef _SC_SAVED_IDS
    case 0x0018: host_sc = _SC_SAVED_IDS;                    mapped = 1; break;
#endif
#ifdef _SC_VERSION
    case 0x0019: host_sc = _SC_VERSION;                      mapped = 1; break;
#endif
#ifdef _SC_RE_DUP_MAX
    case 0x001a: host_sc = _SC_RE_DUP_MAX;                   mapped = 1; break;
#endif
#ifdef _SC_STREAM_MAX
    case 0x001b: host_sc = _SC_STREAM_MAX;                   mapped = 1; break;
#endif
#ifdef _SC_TZNAME_MAX
    case 0x001c: host_sc = _SC_TZNAME_MAX;                   mapped = 1; break;
#endif
#ifdef _SC_XOPEN_CRYPT
    case 0x001d: host_sc = _SC_XOPEN_CRYPT;                  mapped = 1; break;
#endif
#ifdef _SC_XOPEN_ENH_I18N
    case 0x001e: host_sc = _SC_XOPEN_ENH_I18N;               mapped = 1; break;
#endif
#ifdef _SC_XOPEN_SHM
    case 0x001f: host_sc = _SC_XOPEN_SHM;                    mapped = 1; break;
#endif
#ifdef _SC_XOPEN_VERSION
    case 0x0020: host_sc = _SC_XOPEN_VERSION;                mapped = 1; break;
#endif
#ifdef _SC_XOPEN_XCU_VERSION
    case 0x0021: host_sc = _SC_XOPEN_XCU_VERSION;            mapped = 1; break;
#endif
#ifdef _SC_XOPEN_REALTIME
    case 0x0022: host_sc = _SC_XOPEN_REALTIME;               mapped = 1; break;
#endif
#ifdef _SC_XOPEN_REALTIME_THREADS
    case 0x0023: host_sc = _SC_XOPEN_REALTIME_THREADS;       mapped = 1; break;
#endif
#ifdef _SC_XOPEN_LEGACY
    case 0x0024: host_sc = _SC_XOPEN_LEGACY;                 mapped = 1; break;
#endif
#ifdef _SC_ATEXIT_MAX
    case 0x0025: host_sc = _SC_ATEXIT_MAX;                   mapped = 1; break;
#endif
#ifdef _SC_IOV_MAX
    case 0x0026: host_sc = _SC_IOV_MAX;                      mapped = 1; break;
#endif
#ifdef _SC_PAGESIZE
    case 0x0027: /* Bionic _SC_PAGESIZE */
    case 0x0028: /* Bionic _SC_PAGE_SIZE */
        host_sc = _SC_PAGESIZE;                              mapped = 1; break;
#endif
#ifdef _SC_XOPEN_UNIX
    case 0x0029: host_sc = _SC_XOPEN_UNIX;                   mapped = 1; break;
#endif
#ifdef _SC_XBS5_ILP32_OFF32
    case 0x002a: host_sc = _SC_XBS5_ILP32_OFF32;             mapped = 1; break;
#endif
#ifdef _SC_XBS5_ILP32_OFFBIG
    case 0x002b: host_sc = _SC_XBS5_ILP32_OFFBIG;            mapped = 1; break;
#endif
#ifdef _SC_XBS5_LP64_OFF64
    case 0x002c: host_sc = _SC_XBS5_LP64_OFF64;              mapped = 1; break;
#endif
#ifdef _SC_XBS5_LPBIG_OFFBIG
    case 0x002d: host_sc = _SC_XBS5_LPBIG_OFFBIG;            mapped = 1; break;
#endif
#ifdef _SC_AIO_LISTIO_MAX
    case 0x002e: host_sc = _SC_AIO_LISTIO_MAX;               mapped = 1; break;
#endif
#ifdef _SC_AIO_MAX
    case 0x002f: host_sc = _SC_AIO_MAX;                      mapped = 1; break;
#endif
#ifdef _SC_AIO_PRIO_DELTA_MAX
    case 0x0030: host_sc = _SC_AIO_PRIO_DELTA_MAX;           mapped = 1; break;
#endif
#ifdef _SC_DELAYTIMER_MAX
    case 0x0031: host_sc = _SC_DELAYTIMER_MAX;               mapped = 1; break;
#endif
#ifdef _SC_MQ_OPEN_MAX
    case 0x0032: host_sc = _SC_MQ_OPEN_MAX;                  mapped = 1; break;
#endif
#ifdef _SC_MQ_PRIO_MAX
    case 0x0033: host_sc = _SC_MQ_PRIO_MAX;                  mapped = 1; break;
#endif
#ifdef _SC_RTSIG_MAX
    case 0x0034: host_sc = _SC_RTSIG_MAX;                    mapped = 1; break;
#endif
#ifdef _SC_SEM_NSEMS_MAX
    case 0x0035: host_sc = _SC_SEM_NSEMS_MAX;                mapped = 1; break;
#endif
#ifdef _SC_SEM_VALUE_MAX
    case 0x0036: host_sc = _SC_SEM_VALUE_MAX;                mapped = 1; break;
#endif
#ifdef _SC_SIGQUEUE_MAX
    case 0x0037: host_sc = _SC_SIGQUEUE_MAX;                 mapped = 1; break;
#endif
#ifdef _SC_TIMER_MAX
    case 0x0038: host_sc = _SC_TIMER_MAX;                    mapped = 1; break;
#endif
#ifdef _SC_ASYNCHRONOUS_IO
    case 0x0039: host_sc = _SC_ASYNCHRONOUS_IO;              mapped = 1; break;
#endif
#ifdef _SC_FSYNC
    case 0x003a: host_sc = _SC_FSYNC;                        mapped = 1; break;
#endif
#ifdef _SC_MAPPED_FILES
    case 0x003b: host_sc = _SC_MAPPED_FILES;                 mapped = 1; break;
#endif
#ifdef _SC_MEMLOCK
    case 0x003c: host_sc = _SC_MEMLOCK;                      mapped = 1; break;
#endif
#ifdef _SC_MEMLOCK_RANGE
    case 0x003d: host_sc = _SC_MEMLOCK_RANGE;                mapped = 1; break;
#endif
#ifdef _SC_MEMORY_PROTECTION
    case 0x003e: host_sc = _SC_MEMORY_PROTECTION;            mapped = 1; break;
#endif
#ifdef _SC_MESSAGE_PASSING
    case 0x003f: host_sc = _SC_MESSAGE_PASSING;              mapped = 1; break;
#endif
#ifdef _SC_PRIORITIZED_IO
    case 0x0040: host_sc = _SC_PRIORITIZED_IO;               mapped = 1; break;
#endif
#ifdef _SC_PRIORITY_SCHEDULING
    case 0x0041: host_sc = _SC_PRIORITY_SCHEDULING;          mapped = 1; break;
#endif
#ifdef _SC_REALTIME_SIGNALS
    case 0x0042: host_sc = _SC_REALTIME_SIGNALS;             mapped = 1; break;
#endif
#ifdef _SC_SEMAPHORES
    case 0x0043: host_sc = _SC_SEMAPHORES;                   mapped = 1; break;
#endif
#ifdef _SC_SHARED_MEMORY_OBJECTS
    case 0x0044: host_sc = _SC_SHARED_MEMORY_OBJECTS;        mapped = 1; break;
#endif
#ifdef _SC_SYNCHRONIZED_IO
    case 0x0045: host_sc = _SC_SYNCHRONIZED_IO;              mapped = 1; break;
#endif
#ifdef _SC_TIMERS
    case 0x0046: host_sc = _SC_TIMERS;                       mapped = 1; break;
#endif
#ifdef _SC_GETGR_R_SIZE_MAX
    case 0x0047: host_sc = _SC_GETGR_R_SIZE_MAX;             mapped = 1; break;
#endif
#ifdef _SC_GETPW_R_SIZE_MAX
    case 0x0048: host_sc = _SC_GETPW_R_SIZE_MAX;             mapped = 1; break;
#endif
#ifdef _SC_LOGIN_NAME_MAX
    case 0x0049: host_sc = _SC_LOGIN_NAME_MAX;               mapped = 1; break;
#endif
#ifdef _SC_THREAD_DESTRUCTOR_ITERATIONS
    case 0x004a: host_sc = _SC_THREAD_DESTRUCTOR_ITERATIONS; mapped = 1; break;
#endif
#ifdef _SC_THREAD_KEYS_MAX
    case 0x004b: host_sc = _SC_THREAD_KEYS_MAX;              mapped = 1; break;
#endif
#ifdef _SC_THREAD_STACK_MIN
    case 0x004c: host_sc = _SC_THREAD_STACK_MIN;             mapped = 1; break;
#endif
#ifdef _SC_THREAD_THREADS_MAX
    case 0x004d: host_sc = _SC_THREAD_THREADS_MAX;           mapped = 1; break;
#endif
#ifdef _SC_TTY_NAME_MAX
    case 0x004e: host_sc = _SC_TTY_NAME_MAX;                 mapped = 1; break;
#endif
#ifdef _SC_THREADS
    case 0x004f: host_sc = _SC_THREADS;                      mapped = 1; break;
#endif
#ifdef _SC_THREAD_ATTR_STACKADDR
    case 0x0050: host_sc = _SC_THREAD_ATTR_STACKADDR;        mapped = 1; break;
#endif
#ifdef _SC_THREAD_ATTR_STACKSIZE
    case 0x0051: host_sc = _SC_THREAD_ATTR_STACKSIZE;        mapped = 1; break;
#endif
#ifdef _SC_THREAD_PRIORITY_SCHEDULING
    case 0x0052: host_sc = _SC_THREAD_PRIORITY_SCHEDULING;   mapped = 1; break;
#endif
#ifdef _SC_THREAD_PRIO_INHERIT
    case 0x0053: host_sc = _SC_THREAD_PRIO_INHERIT;          mapped = 1; break;
#endif
#ifdef _SC_THREAD_PRIO_PROTECT
    case 0x0054: host_sc = _SC_THREAD_PRIO_PROTECT;          mapped = 1; break;
#endif
#ifdef _SC_THREAD_SAFE_FUNCTIONS
    case 0x0055: host_sc = _SC_THREAD_SAFE_FUNCTIONS;        mapped = 1; break;
#endif
#ifdef _SC_NPROCESSORS_CONF
    case 0x0060: host_sc = _SC_NPROCESSORS_CONF;             mapped = 1; break;
#endif
#ifdef _SC_NPROCESSORS_ONLN
    case 0x0061: host_sc = _SC_NPROCESSORS_ONLN;             mapped = 1; break;
#endif
#ifdef _SC_PHYS_PAGES
    case 0x0062: host_sc = _SC_PHYS_PAGES;                   mapped = 1; break;
#endif
#ifdef _SC_AVPHYS_PAGES
    case 0x0063: host_sc = _SC_AVPHYS_PAGES;                 mapped = 1; break;
#endif
#ifdef _SC_MONOTONIC_CLOCK
    case 0x0064: host_sc = _SC_MONOTONIC_CLOCK;              mapped = 1; break;
#endif
#ifdef _SC_2_PBS
    case 0x0065: host_sc = _SC_2_PBS;                        mapped = 1; break;
#endif
#ifdef _SC_2_PBS_ACCOUNTING
    case 0x0066: host_sc = _SC_2_PBS_ACCOUNTING;             mapped = 1; break;
#endif
#ifdef _SC_2_PBS_CHECKPOINT
    case 0x0067: host_sc = _SC_2_PBS_CHECKPOINT;             mapped = 1; break;
#endif
#ifdef _SC_2_PBS_LOCATE
    case 0x0068: host_sc = _SC_2_PBS_LOCATE;                 mapped = 1; break;
#endif
#ifdef _SC_2_PBS_MESSAGE
    case 0x0069: host_sc = _SC_2_PBS_MESSAGE;                mapped = 1; break;
#endif
#ifdef _SC_2_PBS_TRACK
    case 0x006a: host_sc = _SC_2_PBS_TRACK;                  mapped = 1; break;
#endif
#ifdef _SC_ADVISORY_INFO
    case 0x006b: host_sc = _SC_ADVISORY_INFO;                mapped = 1; break;
#endif
#ifdef _SC_BARRIERS
    case 0x006c: host_sc = _SC_BARRIERS;                     mapped = 1; break;
#endif
#ifdef _SC_CLOCK_SELECTION
    case 0x006d: host_sc = _SC_CLOCK_SELECTION;              mapped = 1; break;
#endif
#ifdef _SC_CPUTIME
    case 0x006e: host_sc = _SC_CPUTIME;                      mapped = 1; break;
#endif
#ifdef _SC_HOST_NAME_MAX
    case 0x006f: host_sc = _SC_HOST_NAME_MAX;                mapped = 1; break;
#endif
#ifdef _SC_IPV6
    case 0x0070: host_sc = _SC_IPV6;                         mapped = 1; break;
#endif
#ifdef _SC_RAW_SOCKETS
    case 0x0071: host_sc = _SC_RAW_SOCKETS;                  mapped = 1; break;
#endif
#ifdef _SC_READER_WRITER_LOCKS
    case 0x0072: host_sc = _SC_READER_WRITER_LOCKS;          mapped = 1; break;
#endif
#ifdef _SC_REGEXP
    case 0x0073: host_sc = _SC_REGEXP;                       mapped = 1; break;
#endif
#ifdef _SC_SHELL
    case 0x0074: host_sc = _SC_SHELL;                        mapped = 1; break;
#endif
#ifdef _SC_SPAWN
    case 0x0075: host_sc = _SC_SPAWN;                        mapped = 1; break;
#endif
#ifdef _SC_SPIN_LOCKS
    case 0x0076: host_sc = _SC_SPIN_LOCKS;                   mapped = 1; break;
#endif
#ifdef _SC_SPORADIC_SERVER
    case 0x0077: host_sc = _SC_SPORADIC_SERVER;              mapped = 1; break;
#endif
#ifdef _SC_SS_REPL_MAX
    case 0x0078: host_sc = _SC_SS_REPL_MAX;                  mapped = 1; break;
#endif
#ifdef _SC_SYMLOOP_MAX
    case 0x0079: host_sc = _SC_SYMLOOP_MAX;                  mapped = 1; break;
#endif
#ifdef _SC_THREAD_CPUTIME
    case 0x007a: host_sc = _SC_THREAD_CPUTIME;               mapped = 1; break;
#endif
#ifdef _SC_THREAD_PROCESS_SHARED
    case 0x007b: host_sc = _SC_THREAD_PROCESS_SHARED;        mapped = 1; break;
#endif
#ifdef _SC_THREAD_ROBUST_PRIO_INHERIT
    case 0x007c: host_sc = _SC_THREAD_ROBUST_PRIO_INHERIT;   mapped = 1; break;
#endif
#ifdef _SC_THREAD_ROBUST_PRIO_PROTECT
    case 0x007d: host_sc = _SC_THREAD_ROBUST_PRIO_PROTECT;   mapped = 1; break;
#endif
#ifdef _SC_THREAD_SPORADIC_SERVER
    case 0x007e: host_sc = _SC_THREAD_SPORADIC_SERVER;       mapped = 1; break;
#endif
#ifdef _SC_TIMEOUTS
    case 0x007f: host_sc = _SC_TIMEOUTS;                     mapped = 1; break;
#endif
#ifdef _SC_TRACE
    case 0x0080: host_sc = _SC_TRACE;                        mapped = 1; break;
#endif
#ifdef _SC_TRACE_EVENT_FILTER
    case 0x0081: host_sc = _SC_TRACE_EVENT_FILTER;           mapped = 1; break;
#endif
#ifdef _SC_TRACE_EVENT_NAME_MAX
    case 0x0082: host_sc = _SC_TRACE_EVENT_NAME_MAX;         mapped = 1; break;
#endif
#ifdef _SC_TRACE_INHERIT
    case 0x0083: host_sc = _SC_TRACE_INHERIT;                mapped = 1; break;
#endif
#ifdef _SC_TRACE_LOG
    case 0x0084: host_sc = _SC_TRACE_LOG;                    mapped = 1; break;
#endif
#ifdef _SC_TRACE_NAME_MAX
    case 0x0085: host_sc = _SC_TRACE_NAME_MAX;               mapped = 1; break;
#endif
#ifdef _SC_TRACE_SYS_MAX
    case 0x0086: host_sc = _SC_TRACE_SYS_MAX;                mapped = 1; break;
#endif
#ifdef _SC_TRACE_USER_EVENT_MAX
    case 0x0087: host_sc = _SC_TRACE_USER_EVENT_MAX;         mapped = 1; break;
#endif
#ifdef _SC_TYPED_MEMORY_OBJECTS
    case 0x0088: host_sc = _SC_TYPED_MEMORY_OBJECTS;         mapped = 1; break;
#endif
#ifdef _SC_V7_ILP32_OFF32
    case 0x0089: host_sc = _SC_V7_ILP32_OFF32;               mapped = 1; break;
#endif
#ifdef _SC_V7_ILP32_OFFBIG
    case 0x008a: host_sc = _SC_V7_ILP32_OFFBIG;              mapped = 1; break;
#endif
#ifdef _SC_V7_LP64_OFF64
    case 0x008b: host_sc = _SC_V7_LP64_OFF64;                mapped = 1; break;
#endif
#ifdef _SC_V7_LPBIG_OFFBIG
    case 0x008c: host_sc = _SC_V7_LPBIG_OFFBIG;              mapped = 1; break;
#endif
#ifdef _SC_XOPEN_STREAMS
    case 0x008d: host_sc = _SC_XOPEN_STREAMS;                mapped = 1; break;
#endif
#ifdef _SC_XOPEN_UUCP
    case 0x008e: host_sc = _SC_XOPEN_UUCP;                   mapped = 1; break;
#endif
#ifdef _SC_LEVEL1_ICACHE_SIZE
    case 0x008f: host_sc = _SC_LEVEL1_ICACHE_SIZE;           mapped = 1; break;
#endif
#ifdef _SC_LEVEL1_ICACHE_ASSOC
    case 0x0090: host_sc = _SC_LEVEL1_ICACHE_ASSOC;          mapped = 1; break;
#endif
#ifdef _SC_LEVEL1_DCACHE_SIZE
    case 0x0092: host_sc = _SC_LEVEL1_DCACHE_SIZE;           mapped = 1; break;
#endif
#ifdef _SC_LEVEL1_DCACHE_ASSOC
    case 0x0093: host_sc = _SC_LEVEL1_DCACHE_ASSOC;          mapped = 1; break;
#endif
#ifdef _SC_LEVEL2_CACHE_SIZE
    case 0x0095: host_sc = _SC_LEVEL2_CACHE_SIZE;            mapped = 1; break;
#endif
#ifdef _SC_LEVEL2_CACHE_ASSOC
    case 0x0096: host_sc = _SC_LEVEL2_CACHE_ASSOC;           mapped = 1; break;
#endif
#ifdef _SC_LEVEL2_CACHE_LINESIZE
    case 0x0097: host_sc = _SC_LEVEL2_CACHE_LINESIZE;        mapped = 1; break;
#endif
#ifdef _SC_LEVEL3_CACHE_SIZE
    case 0x0098: host_sc = _SC_LEVEL3_CACHE_SIZE;            mapped = 1; break;
#endif
#ifdef _SC_LEVEL3_CACHE_ASSOC
    case 0x0099: host_sc = _SC_LEVEL3_CACHE_ASSOC;           mapped = 1; break;
#endif
#ifdef _SC_LEVEL3_CACHE_LINESIZE
    case 0x009a: host_sc = _SC_LEVEL3_CACHE_LINESIZE;        mapped = 1; break;
#endif
#ifdef _SC_LEVEL4_CACHE_SIZE
    case 0x009b: host_sc = _SC_LEVEL4_CACHE_SIZE;            mapped = 1; break;
#endif
#ifdef _SC_LEVEL4_CACHE_ASSOC
    case 0x009c: host_sc = _SC_LEVEL4_CACHE_ASSOC;           mapped = 1; break;
#endif
#ifdef _SC_LEVEL4_CACHE_LINESIZE
    case 0x009d: host_sc = _SC_LEVEL4_CACHE_LINESIZE;        mapped = 1; break;
#endif
#ifdef _SC_NSIG
    case 0x009e: host_sc = _SC_NSIG;                         mapped = 1; break;
#endif
    default:
        break;
    }
    if (!mapped) {
        *bionic_errno_fn() = EINVAL;
        return -1L;
    }
    return sysconf(host_sc);
}

static int map_bionic_pc_name(int bionic_name, int *out_host_pc) {
    int host_pc = 0;
    int mapped = 0;
    switch (bionic_name) {
#ifdef _PC_FILESIZEBITS
    case 0:  host_pc = _PC_FILESIZEBITS;       mapped = 1; break;
#endif
#ifdef _PC_LINK_MAX
    case 1:  host_pc = _PC_LINK_MAX;           mapped = 1; break;
#endif
#ifdef _PC_MAX_CANON
    case 2:  host_pc = _PC_MAX_CANON;          mapped = 1; break;
#endif
#ifdef _PC_MAX_INPUT
    case 3:  host_pc = _PC_MAX_INPUT;          mapped = 1; break;
#endif
#ifdef _PC_NAME_MAX
    case 4:  host_pc = _PC_NAME_MAX;           mapped = 1; break;
#endif
#ifdef _PC_PATH_MAX
    case 5:  host_pc = _PC_PATH_MAX;           mapped = 1; break;
#endif
#ifdef _PC_PIPE_BUF
    case 6:  host_pc = _PC_PIPE_BUF;           mapped = 1; break;
#endif
#ifdef _PC_2_SYMLINKS
    case 7:  host_pc = _PC_2_SYMLINKS;         mapped = 1; break;
#endif
#ifdef _PC_ALLOC_SIZE_MIN
    case 8:  host_pc = _PC_ALLOC_SIZE_MIN;     mapped = 1; break;
#endif
#ifdef _PC_REC_INCR_XFER_SIZE
    case 9:  host_pc = _PC_REC_INCR_XFER_SIZE; mapped = 1; break;
#endif
#ifdef _PC_REC_MAX_XFER_SIZE
    case 10: host_pc = _PC_REC_MAX_XFER_SIZE;  mapped = 1; break;
#endif
#ifdef _PC_REC_MIN_XFER_SIZE
    case 11: host_pc = _PC_REC_MIN_XFER_SIZE;  mapped = 1; break;
#endif
#ifdef _PC_REC_XFER_ALIGN
    case 12: host_pc = _PC_REC_XFER_ALIGN;     mapped = 1; break;
#endif
#ifdef _PC_SYMLINK_MAX
    case 13: host_pc = _PC_SYMLINK_MAX;        mapped = 1; break;
#endif
#ifdef _PC_CHOWN_RESTRICTED
    case 14: host_pc = _PC_CHOWN_RESTRICTED;   mapped = 1; break;
#endif
#ifdef _PC_NO_TRUNC
    case 15: host_pc = _PC_NO_TRUNC;           mapped = 1; break;
#endif
#ifdef _PC_VDISABLE
    case 16: host_pc = _PC_VDISABLE;           mapped = 1; break;
#endif
#ifdef _PC_ASYNC_IO
    case 17: host_pc = _PC_ASYNC_IO;           mapped = 1; break;
#endif
#ifdef _PC_PRIO_IO
    case 18: host_pc = _PC_PRIO_IO;            mapped = 1; break;
#endif
#ifdef _PC_SYNC_IO
    case 19: host_pc = _PC_SYNC_IO;            mapped = 1; break;
#endif
    default:
        break;
    }
    if (!mapped) {
        return -1;
    }
    *out_host_pc = host_pc;
    return 0;
}

static long bionic_pathconf(const char *path, int bionic_name) {
    int host_pc = 0;
    if (map_bionic_pc_name(bionic_name, &host_pc) != 0) {
        *bionic_errno_fn() = EINVAL;
        return -1L;
    }
    if (!path) {
        *bionic_errno_fn() = EFAULT;
        return -1L;
    }
    return pathconf(path, host_pc);
}

static long bionic_fpathconf(int fd, int bionic_name) {
    int host_pc = 0;
    if (map_bionic_pc_name(bionic_name, &host_pc) != 0) {
        *bionic_errno_fn() = EINVAL;
        return -1L;
    }
    return fpathconf(fd, host_pc);
}

/* Bionic stdio __sF[3] (152B FILE each on AArch64) & abort/vfprintf safety wrappers
 * so NDK libunwind.a error reporting routes safely to host musl stdout/stderr. */
typedef struct bionic_sfile_slot {
    uint8_t opaque[152];
} bionic_sfile_slot_t;

static bionic_sfile_slot_t g_bionic_sF[3];

static FILE *map_bionic_stream_nullable(FILE *fp) {
    if (!fp) return NULL;
    uintptr_t p = (uintptr_t)fp;
    uintptr_t base = (uintptr_t)g_bionic_sF;
    if (p == base) return stdin;
    if (p == base + sizeof(bionic_sfile_slot_t)) return stdout;
    if (p == base + 2U * sizeof(bionic_sfile_slot_t)) return stderr;
    return fp;
}

static FILE *map_bionic_stream(FILE *fp) {
    FILE *mapped = map_bionic_stream_nullable(fp);
    return mapped ? mapped : stderr;
}

static int bionic_vfprintf(FILE *stream, const char *fmt, va_list ap) {
    return vfprintf(map_bionic_stream(stream), fmt, ap);
}

static int bionic_fprintf(FILE *stream, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vfprintf(map_bionic_stream(stream), fmt, ap);
    va_end(ap);
    return r;
}

static size_t bionic_fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream) {
    return fwrite(ptr, size, nmemb, map_bionic_stream(stream));
}

static size_t bionic_fwrite_chk(const void *ptr, size_t size, size_t nmemb,
                                FILE *stream, size_t bos) {
    if (!ptr || !stream || size == 0 || nmemb == 0) return 0;
    if (bos != (size_t)-1 && nmemb > bos / size) {
        nmemb = bos / size;
    }
    return fwrite(ptr, size, nmemb, map_bionic_stream(stream));
}

static int bionic_fflush(FILE *stream) {
    return fflush(stream ? map_bionic_stream(stream) : NULL);
}

static int bionic_fputc(int c, FILE *stream) {
    FILE *hf = map_bionic_stream_nullable(stream);
    return hf ? fputc(c, hf) : EOF;
}

static int bionic_fputs(const char *s, FILE *stream) {
    FILE *hf = map_bionic_stream_nullable(stream);
    return (s && hf) ? fputs(s, hf) : EOF;
}

static size_t bionic_fread(void *ptr, size_t size, size_t nmemb, FILE *stream) {
    FILE *hf = map_bionic_stream_nullable(stream);
    return (ptr && hf) ? fread(ptr, size, nmemb, hf) : 0;
}

static char *bionic_fgets(char *s, int size, FILE *stream) {
    FILE *hf = map_bionic_stream_nullable(stream);
    return (s && hf) ? fgets(s, size, hf) : NULL;
}

static int bionic_fclose(FILE *stream) {
    FILE *hf = map_bionic_stream_nullable(stream);
    if (!hf) return EOF;
    if (hf == stdin || hf == stdout || hf == stderr) {
        return fflush(hf);
    }
    return fclose(hf);
}

static int bionic_feof(FILE *stream) {
    FILE *hf = map_bionic_stream_nullable(stream);
    return hf ? feof(hf) : 0;
}

static int bionic_ferror(FILE *stream) {
    FILE *hf = map_bionic_stream_nullable(stream);
    return hf ? ferror(hf) : 0;
}

static void bionic_clearerr(FILE *stream) {
    FILE *hf = map_bionic_stream_nullable(stream);
    if (hf) clearerr(hf);
}

static int bionic_fileno(FILE *stream) {
    FILE *hf = map_bionic_stream_nullable(stream);
    if (!hf) {
        *bionic_errno_fn() = EBADF;
        return -1;
    }
    return fileno(hf);
}

static int bionic_fseek(FILE *stream, long offset, int whence) {
    FILE *hf = map_bionic_stream_nullable(stream);
    if (!hf) {
        *bionic_errno_fn() = EBADF;
        return -1;
    }
    return fseek(hf, offset, whence);
}

static int bionic_fseeko(FILE *stream, off_t offset, int whence) {
    FILE *hf = map_bionic_stream_nullable(stream);
    if (!hf) {
        *bionic_errno_fn() = EBADF;
        return -1;
    }
    return fseeko(hf, offset, whence);
}

static off_t bionic_ftello(FILE *stream) {
    FILE *hf = map_bionic_stream_nullable(stream);
    if (!hf) {
        *bionic_errno_fn() = EBADF;
        return (off_t)-1;
    }
    return ftello(hf);
}

static int bionic_getc(FILE *stream) {
    FILE *hf = map_bionic_stream_nullable(stream);
    return hf ? fgetc(hf) : EOF;
}

static int bionic_ungetc(int c, FILE *stream) {
    FILE *hf = map_bionic_stream_nullable(stream);
    return hf ? ungetc(c, hf) : EOF;
}

static void bionic_setbuf(FILE *stream, char *buf) {
    FILE *hf = map_bionic_stream_nullable(stream);
    if (hf) setbuf(hf, buf);
}

/* Divergent AArch64 Bionic vs OHOS musl struct ABI adapters:
 *   getrusage:             Bionic=144B vs OHOS musl=272B (prevents 128B stack smash!)
 *   pthread_setschedparam: Bionic=4B   vs OHOS musl=48B
 *   getaddrinfo:           Bionic ai_canonname@24/ai_addr@32 vs OHOS musl ai_addr@24/ai_canonname@32 */
static int bionic_getrusage(int who, bionic_rusage_t *bru) {
    if (!bru) {
        *bionic_errno_fn() = EFAULT;
        return -1;
    }
    struct rusage hru;
    memset(&hru, 0, sizeof(hru));
    int rc = getrusage(who, &hru);
    if (rc == 0) {
        _Static_assert(sizeof(struct rusage) >= sizeof(bionic_rusage_t), "host rusage >= 144B");
        memcpy(bru, &hru, sizeof(*bru));
    }
    return rc;
}

static pid_t bionic_wait4(pid_t pid, int *wstatus, int options, bionic_rusage_t *bru) {
    struct rusage hru;
    memset(&hru, 0, sizeof(hru));
    pid_t rc = wait4(pid, wstatus, options, bru ? &hru : NULL);
    if (rc > 0 && bru) {
        _Static_assert(sizeof(struct rusage) >= sizeof(bionic_rusage_t), "host rusage >= 144B");
        memcpy(bru, &hru, sizeof(*bru));
    }
    return rc;
}

static int bionic_pthread_setschedparam(pthread_t thread, int policy,
                                        const bionic_sched_param_t *param) {
    if (!param) return EINVAL;
    struct sched_param hp;
    memset(&hp, 0, sizeof(hp));
    hp.sched_priority = param->sched_priority;
    return pthread_setschedparam(thread, policy, &hp);
}

static int bionic_pthread_getschedparam(pthread_t thread, int *policy,
                                        bionic_sched_param_t *param) {
    if (!policy || !param) return EINVAL;
    struct sched_param hp;
    memset(&hp, 0, sizeof(hp));
    int rc = pthread_getschedparam(thread, policy, &hp);
    if (rc == 0) {
        param->sched_priority = hp.sched_priority;
    }
    return rc;
}

static void bionic_freeaddrinfo(bionic_addrinfo_t *res) {
    while (res) {
        bionic_addrinfo_t *nxt = res->ai_next;
        free(res->ai_addr);
        free(res->ai_canonname);
        free(res);
        res = nxt;
    }
}

static int bionic_getaddrinfo(const char *node, const char *service,
                              const bionic_addrinfo_t *hints,
                              bionic_addrinfo_t **res) {
    if (!res) return EAI_FAIL;
    *res = NULL;
    struct addrinfo hh;
    memset(&hh, 0, sizeof(hh));
    if (hints) {
        hh.ai_flags = hints->ai_flags;
        hh.ai_family = hints->ai_family;
        hh.ai_socktype = hints->ai_socktype;
        hh.ai_protocol = hints->ai_protocol;
    }
    struct addrinfo *hres = NULL;
    int rc = getaddrinfo(node, service, hints ? &hh : NULL, &hres);
    if (rc != 0) {
        return rc;
    }
    bionic_addrinfo_t *head = NULL;
    bionic_addrinfo_t *tail = NULL;
    for (struct addrinfo *cur = hres; cur != NULL; cur = cur->ai_next) {
        bionic_addrinfo_t *bn = (bionic_addrinfo_t *)calloc(1, sizeof(*bn));
        if (!bn) {
            bionic_freeaddrinfo(head);
            freeaddrinfo(hres);
            return EAI_MEMORY;
        }
        bn->ai_flags = cur->ai_flags;
        bn->ai_family = cur->ai_family;
        bn->ai_socktype = cur->ai_socktype;
        bn->ai_protocol = cur->ai_protocol;
        bn->ai_addrlen = (uint32_t)cur->ai_addrlen;
        if (cur->ai_addr && cur->ai_addrlen > 0) {
            bn->ai_addr = malloc((size_t)cur->ai_addrlen);
            if (!bn->ai_addr) {
                free(bn);
                bionic_freeaddrinfo(head);
                freeaddrinfo(hres);
                return EAI_MEMORY;
            }
            memcpy(bn->ai_addr, cur->ai_addr, (size_t)cur->ai_addrlen);
        }
        if (cur->ai_canonname) {
            size_t clen = strlen(cur->ai_canonname) + 1U;
            bn->ai_canonname = (char *)malloc(clen);
            if (!bn->ai_canonname) {
                free(bn->ai_addr);
                free(bn);
                bionic_freeaddrinfo(head);
                freeaddrinfo(hres);
                return EAI_MEMORY;
            }
            memcpy(bn->ai_canonname, cur->ai_canonname, clen);
        }
        if (!head) head = bn;
        else tail->ai_next = bn;
        tail = bn;
    }
    freeaddrinfo(hres);
    *res = head;
    return 0;
}

static void bionic_abort(void) {
    dijun_trace_logf("BIONIC_ABORT", -1, "abort called inside isolated bionic domain");
    /* Restore musl_tp before raising SIGABRT so OHOS DFX_SignalHandler captures a full
     * cppcrash stack trace instead of silently dying in bionic_tp or skipping via _Exit. */
    dijun_tcb_prepare_thread_exit();
    (void)raise(SIGABRT);
    _Exit(134);
}

/* =========================================================================
 * 2. Fortify *_chk wrappers
 * ========================================================================= */

static void *bionic_memcpy_chk(void *dst, const void *src, size_t len, size_t dstlen) {
    if (len > dstlen) len = dstlen;
    return memcpy(dst, src, len);
}

static void *bionic_memmove_chk(void *dst, const void *src, size_t len, size_t dstlen) {
    if (len > dstlen) len = dstlen;
    return memmove(dst, src, len);
}

static void *bionic_memset_chk(void *dst, int c, size_t len, size_t dstlen) {
    if (len > dstlen) len = dstlen;
    return memset(dst, c, len);
}

static char *bionic_strcpy_chk(char *dst, const char *src, size_t dstlen) {
    size_t n = strlen(src);
    if (n >= dstlen) {
        if (dstlen == 0) return dst;
        memcpy(dst, src, dstlen - 1);
        dst[dstlen - 1] = '\0';
        return dst;
    }
    memcpy(dst, src, n + 1);
    return dst;
}

static char *bionic_strncpy_chk(char *dst, const char *src, size_t len, size_t dstlen) {
    if (len > dstlen) len = dstlen;
    return strncpy(dst, src, len);
}

static char *bionic_strncpy_chk2(char *dst, const char *src, size_t len, size_t dstlen, size_t srclen) {
    (void)srclen;
    if (len > dstlen) len = dstlen;
    return strncpy(dst, src, len);
}

static char *bionic_strcat_chk(char *dst, const char *src, size_t dstlen) {
    size_t dlen = strlen(dst);
    if (dlen >= dstlen) return dst;
    size_t rem = dstlen - dlen - 1;
    strncat(dst, src, rem);
    return dst;
}

static char *bionic_strncat_chk(char *dst, const char *src, size_t n, size_t dstlen) {
    size_t dlen = strlen(dst);
    if (dlen >= dstlen) return dst;
    size_t rem = dstlen - dlen - 1;
    if (n > rem) n = rem;
    return strncat(dst, src, n);
}

static size_t bionic_strlen_chk(const char *s, size_t s_len) {
    (void)s_len;
    return strlen(s);
}

static int bionic_vsnprintf_chk(char *dst, size_t len, int flags, size_t dstlen,
                                const char *fmt, va_list ap) {
    (void)flags;
    if (len > dstlen) len = dstlen;
    return vsnprintf(dst, len, fmt, ap);
}

static int bionic_snprintf_chk(char *dst, size_t len, int flags, size_t dstlen,
                               const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = bionic_vsnprintf_chk(dst, len, flags, dstlen, fmt, ap);
    va_end(ap);
    return r;
}

static ssize_t bionic_read_chk(int fd, void *buf, size_t count, size_t buf_size) {
    if (count > buf_size) count = buf_size;
    return read(fd, buf, count);
}

static ssize_t bionic_write_chk(int fd, const void *buf, size_t count, size_t buf_size) {
    if (count > buf_size) count = buf_size;
    return write(fd, buf, count);
}

static int bionic_open_2(const char *path, int flags) {
    return open(path, flags);
}

static int bionic_openat_2(int dirfd, const char *path, int flags) {
    return openat(dirfd, path, flags);
}

static int bionic_fd_isset_chk(int fd, const fd_set *set, size_t bos) {
    (void)bos;
    if (fd < 0 || fd >= FD_SETSIZE || !set) return 0;
    return FD_ISSET(fd, set);
}

static void bionic_fd_set_chk(int fd, fd_set *set, size_t bos) {
    (void)bos;
    if (fd < 0 || fd >= FD_SETSIZE || !set) return;
    FD_SET(fd, set);
}

/* =========================================================================
 * 3. pthread_mutex / cond / rwlock / attr ABI wrappers & worker trampoline
 * ========================================================================= */

typedef struct wrapped_handle_inner {
    uint32_t        magic;
    uint32_t        init_kind;
    void           *real_obj;
} wrapped_handle_inner_t;

_Static_assert(sizeof(wrapped_handle_inner_t) == 16U,
               "wrapped_handle_inner_t must be 16B");
_Static_assert(offsetof(wrapped_handle_inner_t, real_obj) == 8U,
               "wrapped_handle_inner_t.real_obj must sit at +8B");
_Static_assert(15U + sizeof(wrapped_handle_inner_t) <= sizeof(bionic_pthread_mutex_t),
               "aligned wrapped_handle_inner_t fits inside bionic_pthread_mutex_t");
_Static_assert(15U + sizeof(wrapped_handle_inner_t) <= sizeof(bionic_pthread_cond_t),
               "aligned wrapped_handle_inner_t fits inside bionic_pthread_cond_t");
_Static_assert(15U + sizeof(wrapped_handle_inner_t) <= sizeof(bionic_pthread_rwlock_t),
               "aligned wrapped_handle_inner_t fits inside bionic_pthread_rwlock_t");

#define WRAPPED_MAGIC 0x44494a4dU

static inline wrapped_handle_inner_t *aligned_handle_slot(void *raw_bionic) {
    /* Preserve [0..7] Bionic static initializer header untouched (zero memset race)
     * and align the 16B inner slot up to an 8-byte boundary:
     *   raw % 8 == 0 -> raw + 8  (occupies [8..23]  <= 40B/48B/56B)
     *   raw % 8 == 4 -> raw + 12 (occupies [12..27] <= 40B/48B/56B)
     *   worst 1B     -> raw + 15 (occupies [15..30] <= 40B/48B/56B)
     * Guarantees &slot->real_obj (slot + 8) is 100% 8-byte aligned on ARM64. */
    uintptr_t p = ((uintptr_t)raw_bionic + 8U + 7U) & ~(uintptr_t)7U;
    return (wrapped_handle_inner_t *)p;
}

static pthread_mutex_t g_lazy_init_lock = PTHREAD_MUTEX_INITIALIZER;

static int read_bionic_static_mutex_kind(const bionic_pthread_mutex_t *m) {
    /* Android Bionic: 0 = normal, 0x4000 = recursive, 0x8000 = errorcheck */
    uint32_t w0 = 0;
    memcpy(&w0, m->opaque, sizeof(w0));
    uint32_t bits = (w0 >> 14) & 0x3U;
    if (bits == 1U) return PTHREAD_MUTEX_RECURSIVE;
    if (bits == 2U) return PTHREAD_MUTEX_ERRORCHECK;
    return PTHREAD_MUTEX_NORMAL;
}

static pthread_mutex_t *unwrap_mutex(bionic_pthread_mutex_t *bm, int allow_lazy) {
    if (!bm) return NULL;
    wrapped_handle_inner_t *slot = aligned_handle_slot(bm);
    void *cur = __atomic_load_n(&slot->real_obj, __ATOMIC_ACQUIRE);
    if (cur && __atomic_load_n(&slot->magic, __ATOMIC_ACQUIRE) == WRAPPED_MAGIC) {
        return (pthread_mutex_t *)cur;
    }
    if (!allow_lazy) {
        return NULL;
    }
    pthread_mutex_lock(&g_lazy_init_lock);
    cur = __atomic_load_n(&slot->real_obj, __ATOMIC_RELAXED);
    if (__atomic_load_n(&slot->magic, __ATOMIC_RELAXED) != WRAPPED_MAGIC || !cur) {
        int kind = read_bionic_static_mutex_kind(bm);
        pthread_mutex_t *pm = (pthread_mutex_t *)calloc(1, sizeof(pthread_mutex_t));
        if (pm) {
            pthread_mutexattr_t attr;
            pthread_mutexattr_init(&attr);
            pthread_mutexattr_settype(&attr, kind);
            pthread_mutex_init(pm, &attr);
            pthread_mutexattr_destroy(&attr);
            slot->init_kind = (uint32_t)kind;
            __atomic_store_n(&slot->magic, WRAPPED_MAGIC, __ATOMIC_RELEASE);
            __atomic_store_n(&slot->real_obj, pm, __ATOMIC_RELEASE);
            cur = pm;
        }
    }
    pthread_mutex_unlock(&g_lazy_init_lock);
    return (pthread_mutex_t *)cur;
}

static int bionic_pthread_mutexattr_init(bionic_pthread_mutexattr_t *attr) {
    if (!attr) return EINVAL;
    *attr = PTHREAD_MUTEX_NORMAL;
    return 0;
}

static int bionic_pthread_mutexattr_destroy(bionic_pthread_mutexattr_t *attr) {
    (void)attr;
    return 0;
}

static int bionic_pthread_mutexattr_settype(bionic_pthread_mutexattr_t *attr, int type) {
    if (!attr) return EINVAL;
    int64_t high = (*attr) & ~0xffLL;
    *attr = high | (int64_t)(type & 0xf);
    return 0;
}

static int bionic_pthread_mutexattr_gettype(const bionic_pthread_mutexattr_t *attr, int *type) {
    if (!attr || !type) return EINVAL;
    *type = (int)((*attr) & 0xf);
    return 0;
}

static int bionic_pthread_mutexattr_setpshared(bionic_pthread_mutexattr_t *attr, int pshared) {
    if (!attr) return EINVAL;
    *attr = ((*attr) & ~(0xfLL << 8)) | (((int64_t)(pshared & 0xf)) << 8);
    return 0;
}

static int bionic_pthread_mutex_init(bionic_pthread_mutex_t *bm, const bionic_pthread_mutexattr_t *attr) {
    if (!bm) return EINVAL;
    int kind = attr ? (int)((*attr) & 0xf) : PTHREAD_MUTEX_NORMAL;
    int pshared = attr ? (int)(((*attr) >> 8) & 0xf) : PTHREAD_PROCESS_PRIVATE;
    pthread_mutex_t *pm = (pthread_mutex_t *)calloc(1, sizeof(pthread_mutex_t));
    if (!pm) return ENOMEM;
    pthread_mutexattr_t ma;
    pthread_mutexattr_init(&ma);
    pthread_mutexattr_settype(&ma, kind);
    pthread_mutexattr_setpshared(&ma, pshared);
    int rc = pthread_mutex_init(pm, &ma);
    pthread_mutexattr_destroy(&ma);
    if (rc != 0) {
        free(pm);
        return rc;
    }
    memset(bm, 0, sizeof(*bm));
    wrapped_handle_inner_t *slot = aligned_handle_slot(bm);
    slot->init_kind = (uint32_t)kind;
    __atomic_store_n(&slot->magic, WRAPPED_MAGIC, __ATOMIC_RELEASE);
    __atomic_store_n(&slot->real_obj, pm, __ATOMIC_RELEASE);
    return 0;
}

static int bionic_pthread_mutex_destroy(bionic_pthread_mutex_t *bm) {
    if (!bm) return EINVAL;
    wrapped_handle_inner_t *slot = aligned_handle_slot(bm);
    pthread_mutex_lock(&g_lazy_init_lock);
    uint32_t prev_magic = __atomic_exchange_n(&slot->magic, 0U, __ATOMIC_ACQ_REL);
    pthread_mutex_t *pm = (pthread_mutex_t *)__atomic_exchange_n(&slot->real_obj, NULL, __ATOMIC_ACQ_REL);
    pthread_mutex_unlock(&g_lazy_init_lock);
    int rc = 0;
    if (prev_magic == WRAPPED_MAGIC && pm) {
        rc = pthread_mutex_destroy(pm);
        free(pm);
    }
    return rc;
}

static int bionic_pthread_mutex_lock(bionic_pthread_mutex_t *bm) {
    pthread_mutex_t *pm = unwrap_mutex(bm, 1);
    return pm ? pthread_mutex_lock(pm) : EINVAL;
}

static int bionic_pthread_mutex_trylock(bionic_pthread_mutex_t *bm) {
    pthread_mutex_t *pm = unwrap_mutex(bm, 1);
    return pm ? pthread_mutex_trylock(pm) : EINVAL;
}

static int bionic_pthread_mutex_unlock(bionic_pthread_mutex_t *bm) {
    pthread_mutex_t *pm = unwrap_mutex(bm, 0);
    return pm ? pthread_mutex_unlock(pm) : EINVAL;
}

static int bionic_pthread_mutex_timedlock(bionic_pthread_mutex_t *bm, const struct timespec *ts) {
    pthread_mutex_t *pm = unwrap_mutex(bm, 1);
    return pm ? pthread_mutex_timedlock(pm, ts) : EINVAL;
}

/* Condvar wrappers (48B Bionic pthread_cond_t + 8B condattr_t) */
static pthread_cond_t *unwrap_cond(bionic_pthread_cond_t *bc, int allow_lazy) {
    if (!bc) return NULL;
    wrapped_handle_inner_t *slot = aligned_handle_slot(bc);
    void *cur = __atomic_load_n(&slot->real_obj, __ATOMIC_ACQUIRE);
    if (cur && __atomic_load_n(&slot->magic, __ATOMIC_ACQUIRE) == WRAPPED_MAGIC) {
        return (pthread_cond_t *)cur;
    }
    if (!allow_lazy) return NULL;
    pthread_mutex_lock(&g_lazy_init_lock);
    cur = __atomic_load_n(&slot->real_obj, __ATOMIC_RELAXED);
    if (__atomic_load_n(&slot->magic, __ATOMIC_RELAXED) != WRAPPED_MAGIC || !cur) {
        pthread_cond_t *pc = (pthread_cond_t *)calloc(1, sizeof(pthread_cond_t));
        if (pc) {
            pthread_cond_init(pc, NULL);
            slot->init_kind = 0U;
            __atomic_store_n(&slot->magic, WRAPPED_MAGIC, __ATOMIC_RELEASE);
            __atomic_store_n(&slot->real_obj, pc, __ATOMIC_RELEASE);
            cur = pc;
        }
    }
    pthread_mutex_unlock(&g_lazy_init_lock);
    return (pthread_cond_t *)cur;
}

static int bionic_pthread_condattr_init(bionic_pthread_condattr_t *attr) {
    if (!attr) return EINVAL;
    *attr = CLOCK_REALTIME;
    return 0;
}

static int bionic_pthread_condattr_destroy(bionic_pthread_condattr_t *attr) {
    (void)attr;
    return 0;
}

static int bionic_pthread_condattr_setclock(bionic_pthread_condattr_t *attr, clockid_t clk) {
    if (!attr) return EINVAL;
    *attr = (bionic_pthread_condattr_t)clk;
    return 0;
}

static int bionic_pthread_condattr_getclock(const bionic_pthread_condattr_t *attr, clockid_t *clk) {
    if (!attr || !clk) return EINVAL;
    *clk = (clockid_t)(*attr & 0xffffffffLL);
    return 0;
}

static int bionic_pthread_cond_init(bionic_pthread_cond_t *bc, const bionic_pthread_condattr_t *attr) {
    if (!bc) return EINVAL;
    pthread_cond_t *pc = (pthread_cond_t *)calloc(1, sizeof(pthread_cond_t));
    if (!pc) return ENOMEM;
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    if (attr) {
        pthread_condattr_setclock(&ca, (clockid_t)(*attr & 0xffffffffLL));
    }
    int rc = pthread_cond_init(pc, &ca);
    pthread_condattr_destroy(&ca);
    if (rc != 0) {
        free(pc);
        return rc;
    }
    memset(bc, 0, sizeof(*bc));
    wrapped_handle_inner_t *slot = aligned_handle_slot(bc);
    slot->init_kind = 0U;
    __atomic_store_n(&slot->magic, WRAPPED_MAGIC, __ATOMIC_RELEASE);
    __atomic_store_n(&slot->real_obj, pc, __ATOMIC_RELEASE);
    return 0;
}

static int bionic_pthread_cond_destroy(bionic_pthread_cond_t *bc) {
    if (!bc) return EINVAL;
    wrapped_handle_inner_t *slot = aligned_handle_slot(bc);
    pthread_mutex_lock(&g_lazy_init_lock);
    uint32_t prev_magic = __atomic_exchange_n(&slot->magic, 0U, __ATOMIC_ACQ_REL);
    pthread_cond_t *pc = (pthread_cond_t *)__atomic_exchange_n(&slot->real_obj, NULL, __ATOMIC_ACQ_REL);
    pthread_mutex_unlock(&g_lazy_init_lock);
    int rc = 0;
    if (prev_magic == WRAPPED_MAGIC && pc) {
        rc = pthread_cond_destroy(pc);
        free(pc);
    }
    return rc;
}

static int bionic_pthread_cond_wait(bionic_pthread_cond_t *bc, bionic_pthread_mutex_t *bm) {
    pthread_cond_t *pc = unwrap_cond(bc, 1);
    pthread_mutex_t *pm = unwrap_mutex(bm, 1);
    return (pc && pm) ? pthread_cond_wait(pc, pm) : EINVAL;
}

static int bionic_pthread_cond_timedwait(bionic_pthread_cond_t *bc,
                                         bionic_pthread_mutex_t *bm,
                                         const struct timespec *ts) {
    pthread_cond_t *pc = unwrap_cond(bc, 1);
    pthread_mutex_t *pm = unwrap_mutex(bm, 1);
    return (pc && pm) ? pthread_cond_timedwait(pc, pm, ts) : EINVAL;
}

static int bionic_pthread_cond_signal(bionic_pthread_cond_t *bc) {
    pthread_cond_t *pc = unwrap_cond(bc, 1);
    return pc ? pthread_cond_signal(pc) : EINVAL;
}

static int bionic_pthread_cond_broadcast(bionic_pthread_cond_t *bc) {
    pthread_cond_t *pc = unwrap_cond(bc, 1);
    return pc ? pthread_cond_broadcast(pc) : EINVAL;
}

/* rwlock wrappers (56B Bionic pthread_rwlock_t) */
static pthread_rwlock_t *unwrap_rwlock(bionic_pthread_rwlock_t *br, int allow_lazy) {
    if (!br) return NULL;
    wrapped_handle_inner_t *slot = aligned_handle_slot(br);
    void *cur = __atomic_load_n(&slot->real_obj, __ATOMIC_ACQUIRE);
    if (cur && __atomic_load_n(&slot->magic, __ATOMIC_ACQUIRE) == WRAPPED_MAGIC) {
        return (pthread_rwlock_t *)cur;
    }
    if (!allow_lazy) return NULL;
    pthread_mutex_lock(&g_lazy_init_lock);
    cur = __atomic_load_n(&slot->real_obj, __ATOMIC_RELAXED);
    if (__atomic_load_n(&slot->magic, __ATOMIC_RELAXED) != WRAPPED_MAGIC || !cur) {
        pthread_rwlock_t *pr = (pthread_rwlock_t *)calloc(1, sizeof(pthread_rwlock_t));
        if (pr) {
            pthread_rwlock_init(pr, NULL);
            slot->init_kind = 0U;
            __atomic_store_n(&slot->magic, WRAPPED_MAGIC, __ATOMIC_RELEASE);
            __atomic_store_n(&slot->real_obj, pr, __ATOMIC_RELEASE);
            cur = pr;
        }
    }
    pthread_mutex_unlock(&g_lazy_init_lock);
    return (pthread_rwlock_t *)cur;
}

static int bionic_pthread_rwlock_init(bionic_pthread_rwlock_t *br, const bionic_pthread_rwlockattr_t *attr) {
    (void)attr;
    if (!br) return EINVAL;
    pthread_rwlock_t *pr = (pthread_rwlock_t *)calloc(1, sizeof(pthread_rwlock_t));
    if (!pr) return ENOMEM;
    int rc = pthread_rwlock_init(pr, NULL);
    if (rc != 0) {
        free(pr);
        return rc;
    }
    memset(br, 0, sizeof(*br));
    wrapped_handle_inner_t *slot = aligned_handle_slot(br);
    slot->init_kind = 0U;
    __atomic_store_n(&slot->magic, WRAPPED_MAGIC, __ATOMIC_RELEASE);
    __atomic_store_n(&slot->real_obj, pr, __ATOMIC_RELEASE);
    return 0;
}

static int bionic_pthread_rwlock_destroy(bionic_pthread_rwlock_t *br) {
    if (!br) return EINVAL;
    wrapped_handle_inner_t *slot = aligned_handle_slot(br);
    pthread_mutex_lock(&g_lazy_init_lock);
    uint32_t prev_magic = __atomic_exchange_n(&slot->magic, 0U, __ATOMIC_ACQ_REL);
    pthread_rwlock_t *pr = (pthread_rwlock_t *)__atomic_exchange_n(&slot->real_obj, NULL, __ATOMIC_ACQ_REL);
    pthread_mutex_unlock(&g_lazy_init_lock);
    int rc = 0;
    if (prev_magic == WRAPPED_MAGIC && pr) {
        rc = pthread_rwlock_destroy(pr);
        free(pr);
    }
    return rc;
}

static int bionic_pthread_rwlock_rdlock(bionic_pthread_rwlock_t *br) {
    pthread_rwlock_t *pr = unwrap_rwlock(br, 1);
    return pr ? pthread_rwlock_rdlock(pr) : EINVAL;
}

static int bionic_pthread_rwlock_wrlock(bionic_pthread_rwlock_t *br) {
    pthread_rwlock_t *pr = unwrap_rwlock(br, 1);
    return pr ? pthread_rwlock_wrlock(pr) : EINVAL;
}

static int bionic_pthread_rwlock_tryrdlock(bionic_pthread_rwlock_t *br) {
    pthread_rwlock_t *pr = unwrap_rwlock(br, 1);
    return pr ? pthread_rwlock_tryrdlock(pr) : EINVAL;
}

static int bionic_pthread_rwlock_trywrlock(bionic_pthread_rwlock_t *br) {
    pthread_rwlock_t *pr = unwrap_rwlock(br, 1);
    return pr ? pthread_rwlock_trywrlock(pr) : EINVAL;
}

static int bionic_pthread_rwlock_unlock(bionic_pthread_rwlock_t *br) {
    pthread_rwlock_t *pr = unwrap_rwlock(br, 0);
    return pr ? pthread_rwlock_unlock(pr) : EINVAL;
}

/* pthread_create & attr wrappers: worker threads enter Bionic TCB automatically */
typedef struct bionic_thread_boot {
    void *(*start_routine)(void *);
    void *arg;
} bionic_thread_boot_t;

static void bionic_thread_cleanup_tp(void *arg) {
    dijun_tcb_thread_altstack_t *alt = (dijun_tcb_thread_altstack_t *)arg;
    /* Always restore musl_tp BEFORE tearing down sigaltstack and freeing host heap
     * buffer (strict Bionic/musl heap isolation and zero UAF on exit/cancel). */
    dijun_tcb_prepare_thread_exit();
    if (alt) {
        dijun_tcb_thread_altstack_release(alt);
    }
}

static void *bionic_thread_trampoline(void *p) {
    bionic_thread_boot_t boot = *(bionic_thread_boot_t *)p;
    free(p);
    void *ret = NULL;
    dijun_tcb_thread_altstack_t alt;
    (void)dijun_tcb_thread_altstack_install(&alt, DIJUN_BIONIC_SIGALTSTACK_BYTES);
    /* Register musl pthread cleanup BEFORE switching TPIDR_EL0 to bionic_tp so
     * musl records the cleanup frame on the real pthread's cancelbuf (not shadow),
     * and normal return / bionic_pthread_exit / pthread_cancel ALL release altstack. */
    pthread_cleanup_push(bionic_thread_cleanup_tp, &alt);
    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_bionic_c(&prev_tp);
    ret = boot.start_routine(boot.arg);
    dijun_tcb_leave_bionic_c(prev_tp);
    pthread_cleanup_pop(1);
    return ret;
}

__attribute__((noreturn)) static void bionic_pthread_exit(void *retval) {
    /* W48-P6a: Explicitly switch TPIDR_EL0 back to musl_tp and reset trampoline
     * depth before invoking host musl pthread_exit, preventing mali-event-hand
     * or any Bionic worker thread from entering musl unwind/destructor paths with
     * Bionic TPIDR_EL0 or non-zero call-stack depth. */
    dijun_tcb_prepare_thread_exit();
    pthread_exit(retval);
}

__attribute__((noreturn)) static void bionic_exit(int status) {
    dijun_tcb_notify_process_exiting();
    dijun_tcb_prepare_thread_exit();
    exit(status);
}

__attribute__((noreturn)) static void bionic__exit(int status) {
    dijun_tcb_notify_process_exiting();
    _exit(status);
}

static int bionic_pthread_attr_init(bionic_pthread_attr_t *ba) {
    if (!ba) return EINVAL;
    memset(ba, 0, sizeof(*ba));
    ba->stack_size = 1024U * 1024U;
    ba->guard_size = 4096U;
    return 0;
}

static int bionic_pthread_attr_destroy(bionic_pthread_attr_t *ba) {
    (void)ba;
    return 0;
}

static int bionic_pthread_attr_setdetachstate(bionic_pthread_attr_t *ba, int ds) {
    if (!ba) return EINVAL;
    if (ds == 1) ba->flags |= 1U;
    else ba->flags &= ~1U;
    return 0;
}

static int bionic_pthread_attr_setstacksize(bionic_pthread_attr_t *ba, size_t sz) {
    if (!ba || sz < 16384U) return EINVAL;
    ba->stack_size = sz;
    return 0;
}

static int bionic_pthread_create(pthread_t *thread, const bionic_pthread_attr_t *ba,
                                 void *(*start_routine)(void *), void *arg) {
    bionic_thread_boot_t *boot = (bionic_thread_boot_t *)malloc(sizeof(*boot));
    if (!boot) return ENOMEM;
    boot->start_routine = start_routine;
    boot->arg = arg;

    pthread_attr_t real_attr;
    pthread_attr_t *pa = NULL;
    if (ba) {
        pthread_attr_init(&real_attr);
        if (ba->flags & 1U) {
            pthread_attr_setdetachstate(&real_attr, PTHREAD_CREATE_DETACHED);
        }
        if (ba->stack_size >= 16384U) {
            pthread_attr_setstacksize(&real_attr, ba->stack_size);
        }
        pa = &real_attr;
    }
    int rc = pthread_create(thread, pa, bionic_thread_trampoline, boot);
    if (pa) {
        pthread_attr_destroy(pa);
    }
    if (rc != 0) {
        free(boot);
    }
    return rc;
}

static pthread_mutex_t g_bionic_once_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_bionic_once_cv   = PTHREAD_COND_INITIALIZER;

static int bionic_pthread_once(int32_t *once_ctrl, void (*init_routine)(void)) {
    if (!once_ctrl || !init_routine) return EINVAL;
    if (__atomic_load_n(once_ctrl, __ATOMIC_ACQUIRE) == 2) {
        return 0;
    }
    pthread_mutex_lock(&g_bionic_once_lock);
    while (__atomic_load_n(once_ctrl, __ATOMIC_ACQUIRE) == 1) {
        pthread_cond_wait(&g_bionic_once_cv, &g_bionic_once_lock);
    }
    if (__atomic_load_n(once_ctrl, __ATOMIC_RELAXED) == 0) {
        __atomic_store_n(once_ctrl, 1, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&g_bionic_once_lock);

        uintptr_t prev_tp = 0;
        (void)dijun_tcb_enter_bionic_c(&prev_tp);
        init_routine();
        dijun_tcb_leave_bionic_c(prev_tp);

        pthread_mutex_lock(&g_bionic_once_lock);
        __atomic_store_n(once_ctrl, 2, __ATOMIC_RELEASE);
        pthread_cond_broadcast(&g_bionic_once_cv);
    }
    pthread_mutex_unlock(&g_bionic_once_lock);
    return 0;
}

#define DIJUN_BIONIC_KEY_SLOTS 64U

static pthread_mutex_t g_bionic_key_lock = PTHREAD_MUTEX_INITIALIZER;
static void (*g_bionic_key_dtors[DIJUN_BIONIC_KEY_SLOTS])(void *);
static uint32_t g_bionic_key_ids[DIJUN_BIONIC_KEY_SLOTS];
static uint8_t g_bionic_key_used[DIJUN_BIONIC_KEY_SLOTS];

static void bionic_key_dtor_dispatch(uint32_t slot, void *val) {
    dijun_tcb_note_bionic_dtor_ran();
    if (dijun_tcb_is_process_exiting()) {
        return;
    }
    void (*raw_dtor)(void *) = __atomic_load_n(&g_bionic_key_dtors[slot], __ATOMIC_ACQUIRE);
    if (!raw_dtor) {
        return;
    }
    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_bionic_c(&prev_tp);
    raw_dtor(val);
    dijun_tcb_leave_bionic_c(prev_tp);
}

#define DEF_BIONIC_KEY_SHIM(N) static void bionic_key_dtor_shim_##N(void *v) { bionic_key_dtor_dispatch(N##U, v); }
#define DEF_BIONIC_KEY_SHIM8(B) \
    DEF_BIONIC_KEY_SHIM(B##0) DEF_BIONIC_KEY_SHIM(B##1) DEF_BIONIC_KEY_SHIM(B##2) DEF_BIONIC_KEY_SHIM(B##3) \
    DEF_BIONIC_KEY_SHIM(B##4) DEF_BIONIC_KEY_SHIM(B##5) DEF_BIONIC_KEY_SHIM(B##6) DEF_BIONIC_KEY_SHIM(B##7)
DEF_BIONIC_KEY_SHIM(0)  DEF_BIONIC_KEY_SHIM(1)  DEF_BIONIC_KEY_SHIM(2)  DEF_BIONIC_KEY_SHIM(3)
DEF_BIONIC_KEY_SHIM(4)  DEF_BIONIC_KEY_SHIM(5)  DEF_BIONIC_KEY_SHIM(6)  DEF_BIONIC_KEY_SHIM(7)
DEF_BIONIC_KEY_SHIM(8)  DEF_BIONIC_KEY_SHIM(9)  DEF_BIONIC_KEY_SHIM(10) DEF_BIONIC_KEY_SHIM(11)
DEF_BIONIC_KEY_SHIM(12) DEF_BIONIC_KEY_SHIM(13) DEF_BIONIC_KEY_SHIM(14) DEF_BIONIC_KEY_SHIM(15)
DEF_BIONIC_KEY_SHIM(16) DEF_BIONIC_KEY_SHIM(17) DEF_BIONIC_KEY_SHIM(18) DEF_BIONIC_KEY_SHIM(19)
DEF_BIONIC_KEY_SHIM(20) DEF_BIONIC_KEY_SHIM(21) DEF_BIONIC_KEY_SHIM(22) DEF_BIONIC_KEY_SHIM(23)
DEF_BIONIC_KEY_SHIM(24) DEF_BIONIC_KEY_SHIM(25) DEF_BIONIC_KEY_SHIM(26) DEF_BIONIC_KEY_SHIM(27)
DEF_BIONIC_KEY_SHIM(28) DEF_BIONIC_KEY_SHIM(29) DEF_BIONIC_KEY_SHIM(30) DEF_BIONIC_KEY_SHIM(31)
DEF_BIONIC_KEY_SHIM(32) DEF_BIONIC_KEY_SHIM(33) DEF_BIONIC_KEY_SHIM(34) DEF_BIONIC_KEY_SHIM(35)
DEF_BIONIC_KEY_SHIM(36) DEF_BIONIC_KEY_SHIM(37) DEF_BIONIC_KEY_SHIM(38) DEF_BIONIC_KEY_SHIM(39)
DEF_BIONIC_KEY_SHIM(40) DEF_BIONIC_KEY_SHIM(41) DEF_BIONIC_KEY_SHIM(42) DEF_BIONIC_KEY_SHIM(43)
DEF_BIONIC_KEY_SHIM(44) DEF_BIONIC_KEY_SHIM(45) DEF_BIONIC_KEY_SHIM(46) DEF_BIONIC_KEY_SHIM(47)
DEF_BIONIC_KEY_SHIM(48) DEF_BIONIC_KEY_SHIM(49) DEF_BIONIC_KEY_SHIM(50) DEF_BIONIC_KEY_SHIM(51)
DEF_BIONIC_KEY_SHIM(52) DEF_BIONIC_KEY_SHIM(53) DEF_BIONIC_KEY_SHIM(54) DEF_BIONIC_KEY_SHIM(55)
DEF_BIONIC_KEY_SHIM(56) DEF_BIONIC_KEY_SHIM(57) DEF_BIONIC_KEY_SHIM(58) DEF_BIONIC_KEY_SHIM(59)
DEF_BIONIC_KEY_SHIM(60) DEF_BIONIC_KEY_SHIM(61) DEF_BIONIC_KEY_SHIM(62) DEF_BIONIC_KEY_SHIM(63)
#undef DEF_BIONIC_KEY_SHIM8
#undef DEF_BIONIC_KEY_SHIM

static void (*const k_bionic_key_shims[DIJUN_BIONIC_KEY_SLOTS])(void *) = {
    bionic_key_dtor_shim_0,  bionic_key_dtor_shim_1,  bionic_key_dtor_shim_2,  bionic_key_dtor_shim_3,
    bionic_key_dtor_shim_4,  bionic_key_dtor_shim_5,  bionic_key_dtor_shim_6,  bionic_key_dtor_shim_7,
    bionic_key_dtor_shim_8,  bionic_key_dtor_shim_9,  bionic_key_dtor_shim_10, bionic_key_dtor_shim_11,
    bionic_key_dtor_shim_12, bionic_key_dtor_shim_13, bionic_key_dtor_shim_14, bionic_key_dtor_shim_15,
    bionic_key_dtor_shim_16, bionic_key_dtor_shim_17, bionic_key_dtor_shim_18, bionic_key_dtor_shim_19,
    bionic_key_dtor_shim_20, bionic_key_dtor_shim_21, bionic_key_dtor_shim_22, bionic_key_dtor_shim_23,
    bionic_key_dtor_shim_24, bionic_key_dtor_shim_25, bionic_key_dtor_shim_26, bionic_key_dtor_shim_27,
    bionic_key_dtor_shim_28, bionic_key_dtor_shim_29, bionic_key_dtor_shim_30, bionic_key_dtor_shim_31,
    bionic_key_dtor_shim_32, bionic_key_dtor_shim_33, bionic_key_dtor_shim_34, bionic_key_dtor_shim_35,
    bionic_key_dtor_shim_36, bionic_key_dtor_shim_37, bionic_key_dtor_shim_38, bionic_key_dtor_shim_39,
    bionic_key_dtor_shim_40, bionic_key_dtor_shim_41, bionic_key_dtor_shim_42, bionic_key_dtor_shim_43,
    bionic_key_dtor_shim_44, bionic_key_dtor_shim_45, bionic_key_dtor_shim_46, bionic_key_dtor_shim_47,
    bionic_key_dtor_shim_48, bionic_key_dtor_shim_49, bionic_key_dtor_shim_50, bionic_key_dtor_shim_51,
    bionic_key_dtor_shim_52, bionic_key_dtor_shim_53, bionic_key_dtor_shim_54, bionic_key_dtor_shim_55,
    bionic_key_dtor_shim_56, bionic_key_dtor_shim_57, bionic_key_dtor_shim_58, bionic_key_dtor_shim_59,
    bionic_key_dtor_shim_60, bionic_key_dtor_shim_61, bionic_key_dtor_shim_62, bionic_key_dtor_shim_63,
};

static int bionic_pthread_key_create(uint32_t *key_out, void (*destructor)(void *)) {
    _Static_assert(sizeof(pthread_key_t) == sizeof(uint32_t), "pthread_key_t size check");
    if (!key_out) return EINVAL;
    if (!destructor) {
        pthread_key_t hk = 0;
        int rc = pthread_key_create(&hk, NULL);
        if (rc == 0) {
            *key_out = (uint32_t)hk;
        }
        return rc;
    }

    uint32_t slot = DIJUN_BIONIC_KEY_SLOTS;
    pthread_mutex_lock(&g_bionic_key_lock);
    for (uint32_t i = 0; i < DIJUN_BIONIC_KEY_SLOTS; ++i) {
        if (!g_bionic_key_used[i]) {
            g_bionic_key_used[i] = 1U;
            __atomic_store_n(&g_bionic_key_dtors[i], destructor, __ATOMIC_RELEASE);
            slot = i;
            break;
        }
    }
    pthread_mutex_unlock(&g_bionic_key_lock);

    void (*host_dtor)(void *) = NULL;
    if (slot < DIJUN_BIONIC_KEY_SLOTS) {
        host_dtor = k_bionic_key_shims[slot];
    } else {
        host_dtor = (void (*)(void *))dijun_tramp_wrap_bionic_fn((void *)destructor);
    }

    pthread_key_t hk = 0;
    int rc = pthread_key_create(&hk, host_dtor);
    if (rc == 0) {
        dijun_tcb_register_bionic_dtor_hook();
        if (slot < DIJUN_BIONIC_KEY_SLOTS) {
            pthread_mutex_lock(&g_bionic_key_lock);
            g_bionic_key_ids[slot] = (uint32_t)hk;
            pthread_mutex_unlock(&g_bionic_key_lock);
        }
        *key_out = (uint32_t)hk;
    } else if (slot < DIJUN_BIONIC_KEY_SLOTS) {
        pthread_mutex_lock(&g_bionic_key_lock);
        __atomic_store_n(&g_bionic_key_dtors[slot], NULL, __ATOMIC_RELEASE);
        g_bionic_key_used[slot] = 0U;
        pthread_mutex_unlock(&g_bionic_key_lock);
    }
    return rc;
}

static int bionic_pthread_key_delete(uint32_t key) {
    int rc = pthread_key_delete((pthread_key_t)key);
    if (rc == 0) {
        pthread_mutex_lock(&g_bionic_key_lock);
        for (uint32_t i = 0; i < DIJUN_BIONIC_KEY_SLOTS; ++i) {
            if (g_bionic_key_used[i] && g_bionic_key_ids[i] == key) {
                __atomic_store_n(&g_bionic_key_dtors[i], NULL, __ATOMIC_RELEASE);
                g_bionic_key_ids[i] = 0U;
                g_bionic_key_used[i] = 0U;
                break;
            }
        }
        pthread_mutex_unlock(&g_bionic_key_lock);
    }
    return rc;
}

static void bionic_qsort(void *base, size_t nmemb, size_t size,
                         int (*compar)(const void *, const void *)) {
    if (!base || nmemb <= 1 || size == 0 || !compar) return;
    int (*wcmp)(const void *, const void *) =
        (int (*)(const void *, const void *))dijun_tramp_wrap_bionic_fn((void *)compar);
    qsort(base, nmemb, size, wcmp);
}

static void *bionic_bsearch(const void *key, const void *base, size_t nmemb, size_t size,
                            int (*compar)(const void *, const void *)) {
    if (!key || !base || nmemb == 0 || size == 0 || !compar) return NULL;
    int (*wcmp)(const void *, const void *) =
        (int (*)(const void *, const void *))dijun_tramp_wrap_bionic_fn((void *)compar);
    return (void *)(uintptr_t)bsearch(key, base, nmemb, size, wcmp);
}

/* =========================================================================
 * 4. 16-byte Bionic sem_t native futex implementation (no musl 32B overflow!)
 * ========================================================================= */

#define BIONIC_SEM_MAGIC 0x53454d31U
#define BIONIC_SEM_VALUE_MAX 0x3fffffffU

static int bionic_sem_init(bionic_sem_t *sem, int pshared, unsigned int value) {
    if (!sem || value > BIONIC_SEM_VALUE_MAX) {
        *bionic_errno_fn() = EINVAL;
        return -1;
    }
    sem->magic = BIONIC_SEM_MAGIC;
    __atomic_store_n(&sem->count, (uint32_t)value, __ATOMIC_RELAXED);
    __atomic_store_n(&sem->waiters, 0U, __ATOMIC_RELAXED);
    sem->flags = pshared ? 1U : 0U;
    return 0;
}

static int bionic_sem_destroy(bionic_sem_t *sem) {
    if (!sem) {
        *bionic_errno_fn() = EINVAL;
        return -1;
    }
    sem->magic = 0;
    return 0;
}

static int bionic_sem_trywait(bionic_sem_t *sem) {
    if (!sem) {
        *bionic_errno_fn() = EINVAL;
        return -1;
    }
    uint32_t cur = __atomic_load_n(&sem->count, __ATOMIC_RELAXED);
    while (cur > 0) {
        if (__atomic_compare_exchange_n(&sem->count, &cur, cur - 1U, 1,
                                             __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return 0;
        }
    }
    *bionic_errno_fn() = EAGAIN;
    return -1;
}

static int bionic_sem_timedwait(bionic_sem_t *sem, const struct timespec *abs_ts) {
    if (!sem) {
        *bionic_errno_fn() = EINVAL;
        return -1;
    }
    if (abs_ts && (abs_ts->tv_nsec < 0 || abs_ts->tv_nsec >= 1000000000L)) {
        *bionic_errno_fn() = EINVAL;
        return -1;
    }
    if (bionic_sem_trywait(sem) == 0) {
        return 0;
    }
    __atomic_fetch_add(&sem->waiters, 1U, __ATOMIC_RELAXED);
    for (;;) {
        if (bionic_sem_trywait(sem) == 0) {
            __atomic_fetch_sub(&sem->waiters, 1U, __ATOMIC_RELAXED);
            return 0;
        }
        struct timespec rel;
        struct timespec *rel_ptr = NULL;
        if (abs_ts) {
            struct timespec now;
            clock_gettime(CLOCK_REALTIME, &now);
            time_t sec = abs_ts->tv_sec - now.tv_sec;
            long nsec = abs_ts->tv_nsec - now.tv_nsec;
            if (nsec < 0) {
                sec -= 1;
                nsec += 1000000000L;
            }
            if (sec < 0 || (sec == 0 && nsec <= 0)) {
                __atomic_fetch_sub(&sem->waiters, 1U, __ATOMIC_RELAXED);
                *bionic_errno_fn() = ETIMEDOUT;
                return -1;
            }
            rel.tv_sec = sec;
            rel.tv_nsec = nsec;
            rel_ptr = &rel;
        }
#ifdef __linux__
        int futex_op = (sem->flags & 1U) ? FUTEX_WAIT : FUTEX_WAIT_PRIVATE;
        long r = syscall(SYS_futex, &sem->count, futex_op, 0, rel_ptr, NULL, 0);
        if (r < 0) {
            if (errno == ETIMEDOUT) {
                __atomic_fetch_sub(&sem->waiters, 1U, __ATOMIC_RELAXED);
                *bionic_errno_fn() = ETIMEDOUT;
                return -1;
            }
            if (errno == EINTR) {
                __atomic_fetch_sub(&sem->waiters, 1U, __ATOMIC_RELAXED);
                *bionic_errno_fn() = EINTR;
                return -1;
            }
        }
#endif
    }
}

static int bionic_sem_wait(bionic_sem_t *sem) {
    return bionic_sem_timedwait(sem, NULL);
}

static int bionic_sem_post(bionic_sem_t *sem) {
    if (!sem) {
        *bionic_errno_fn() = EINVAL;
        return -1;
    }
    uint32_t cur = __atomic_load_n(&sem->count, __ATOMIC_RELAXED);
    for (;;) {
        if (cur >= BIONIC_SEM_VALUE_MAX) {
            *bionic_errno_fn() = EOVERFLOW;
            return -1;
        }
        if (__atomic_compare_exchange_n(&sem->count, &cur, cur + 1U, 1,
                                             __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            break;
        }
    }
#ifdef __linux__
    if (__atomic_load_n(&sem->waiters, __ATOMIC_RELAXED) > 0) {
        int futex_op = (sem->flags & 1U) ? FUTEX_WAKE : FUTEX_WAKE_PRIVATE;
        syscall(SYS_futex, &sem->count, futex_op, 1, NULL, NULL, 0);
    }
#endif
    return 0;
}

static int bionic_sem_getvalue(bionic_sem_t *sem, int *sval) {
    if (!sem || !sval) {
        *bionic_errno_fn() = EINVAL;
        return -1;
    }
    *sval = (int)__atomic_load_n(&sem->count, __ATOMIC_ACQUIRE);
    return 0;
}

/* =========================================================================
 * 5. 8-byte Bionic sigset_t & 32-byte sigaction wrappers + signal proxy
 * ========================================================================= */

static void sigset_bionic_to_host(const bionic_sigset_t *bs, sigset_t *hs) {
    sigemptyset(hs);
    if (!bs) return;
    for (int sig = 1; sig <= 64; ++sig) {
        if ((bs->sig >> (unsigned)(sig - 1)) & 1ULL) {
            sigaddset(hs, sig);
        }
    }
}

static void sigset_host_to_bionic(const sigset_t *hs, bionic_sigset_t *bs) {
    if (!bs) return;
    bs->sig = 0ULL;
    for (int sig = 1; sig <= 64; ++sig) {
        if (sigismember(hs, sig) == 1) {
            bs->sig |= (1ULL << (unsigned)(sig - 1));
        }
    }
}

static int bionic_sigemptyset(bionic_sigset_t *set) {
    if (!set) { *bionic_errno_fn() = EINVAL; return -1; }
    set->sig = 0ULL;
    return 0;
}

static int bionic_sigfillset(bionic_sigset_t *set) {
    if (!set) { *bionic_errno_fn() = EINVAL; return -1; }
    set->sig = ~0ULL;
    return 0;
}

static int bionic_sigaddset(bionic_sigset_t *set, int sig) {
    if (!set || sig < 1 || sig > 64) { *bionic_errno_fn() = EINVAL; return -1; }
    set->sig |= (1ULL << (unsigned)(sig - 1));
    return 0;
}

static int bionic_sigdelset(bionic_sigset_t *set, int sig) {
    if (!set || sig < 1 || sig > 64) { *bionic_errno_fn() = EINVAL; return -1; }
    set->sig &= ~(1ULL << (unsigned)(sig - 1));
    return 0;
}

static int bionic_sigismember(const bionic_sigset_t *set, int sig) {
    if (!set || sig < 1 || sig > 64) { *bionic_errno_fn() = EINVAL; return -1; }
    return (int)((set->sig >> (unsigned)(sig - 1)) & 1ULL);
}

static int bionic_pthread_sigmask(int how, const bionic_sigset_t *set, bionic_sigset_t *oldset) {
    sigset_t hs, hold;
    const sigset_t *hsp = NULL;
    if (set) {
        sigset_bionic_to_host(set, &hs);
        hsp = &hs;
    }
    int rc = pthread_sigmask(how, hsp, oldset ? &hold : NULL);
    if (rc == 0 && oldset) {
        sigset_host_to_bionic(&hold, oldset);
    }
    return rc;
}

static pthread_mutex_t g_bionic_sig_lock = PTHREAD_MUTEX_INITIALIZER;
static void *g_bionic_sig_handlers[65];
static int g_bionic_sig_flags[65];

static void signal_tcb_proxy(int sig, siginfo_t *info, void *uctx) {
    if (sig < 1 || sig >= 65) return;
    void *fn = __atomic_load_n(&g_bionic_sig_handlers[sig], __ATOMIC_ACQUIRE);
    int fl = __atomic_load_n(&g_bionic_sig_flags[sig], __ATOMIC_RELAXED);
    if (!fn) return;
    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_bionic_c(&prev_tp);
    if (fl & SA_SIGINFO) {
        void (*sf)(int, void *, void *) = (void (*)(int, void *, void *))fn;
        sf(sig, info, uctx);
    } else {
        void (*hf)(int) = (void (*)(int))fn;
        hf(sig);
    }
    dijun_tcb_leave_bionic_c(prev_tp);
}

static int bionic_sigaction(int sig, const bionic_sigaction_t *act, bionic_sigaction_t *oldact) {
    if (sig < 1 || sig >= 65) {
        *bionic_errno_fn() = EINVAL;
        return -1;
    }
    pthread_mutex_lock(&g_bionic_sig_lock);
    void *saved_prev_fn = __atomic_load_n(&g_bionic_sig_handlers[sig], __ATOMIC_ACQUIRE);
    int saved_prev_fl = __atomic_load_n(&g_bionic_sig_flags[sig], __ATOMIC_RELAXED);

    struct sigaction ha, hold;
    memset(&ha, 0, sizeof(ha));
    memset(&hold, 0, sizeof(hold));
    int installed_custom = 0;
    if (act) {
        sigset_bionic_to_host(&act->sa_mask, &ha.sa_mask);
        ha.sa_flags = act->sa_flags;
        if (act->b_handler == SIG_DFL || act->b_handler == SIG_IGN) {
            ha.sa_handler = act->b_handler;
            __atomic_store_n(&g_bionic_sig_handlers[sig], NULL, __ATOMIC_RELEASE);
            __atomic_store_n(&g_bionic_sig_flags[sig], 0, __ATOMIC_RELAXED);
        } else {
            (void)dijun_tcb_ensure_current();
            __atomic_store_n(&g_bionic_sig_handlers[sig], (void *)act->b_handler, __ATOMIC_RELEASE);
            __atomic_store_n(&g_bionic_sig_flags[sig], act->sa_flags, __ATOMIC_RELAXED);
            ha.sa_flags |= SA_SIGINFO;
            ha.sa_sigaction = signal_tcb_proxy;
            installed_custom = 1;
        }
    }
    int rc = sigaction(sig, act ? &ha : NULL, oldact ? &hold : NULL);
    if (rc != 0 && act) {
        __atomic_store_n(&g_bionic_sig_handlers[sig], saved_prev_fn, __ATOMIC_RELEASE);
        __atomic_store_n(&g_bionic_sig_flags[sig], saved_prev_fl, __ATOMIC_RELAXED);
    }
    if (rc == 0 && installed_custom) {
        /* Re-ensure kernel TPIDR_EL0 domain guard stays above OHOS MUSL-SIGCHAIN */
        (void)dijun_tcb_install_host_signal_guard_for_sig(sig);
    }
    if (rc == 0 && oldact) {
        memset(oldact, 0, sizeof(*oldact));
        oldact->sa_flags = hold.sa_flags;
        sigset_host_to_bionic(&hold.sa_mask, &oldact->sa_mask);
        void *raw_old = (hold.sa_flags & SA_SIGINFO)
            ? (void *)hold.sa_sigaction
            : (void *)hold.sa_handler;
        void *unwrapped = dijun_tcb_signal_guard_unwrap(sig, raw_old);
        if (unwrapped == (void *)signal_tcb_proxy && saved_prev_fn) {
            oldact->b_handler = (void (*)(int))saved_prev_fn;
            oldact->sa_flags = saved_prev_fl;
        } else {
            oldact->b_handler = (void (*)(int))unwrapped;
        }
    }
    pthread_mutex_unlock(&g_bionic_sig_lock);
    return rc;
}

/* =========================================================================
 * 6. Android System Properties, liblog, atrace, dmabufheap, binder_ndk
 * ========================================================================= */

#define DIJUN_BIONIC_PROP_CAP 256U

typedef struct bionic_prop_entry {
    char key[92];
    char val[92];
    uint32_t serial;
} bionic_prop_entry_t;

static const bionic_prop_entry_t k_default_props[] = {
    /* Base platform & GPU bridge properties (12 retained verbatim) */
    { "ro.board.platform",                    "xring_o1",        1 },
    { "ro.hardware",                          "dijun",           1 },
    { "ro.hardware.vulkan",                   "mali",            1 },
    { "ro.hardware.gralloc",                  "dijun",           1 },
    { "ro.hardware.egl",                      "mali",            1 },
    { "ro.build.version.sdk",                 "35",              1 },
    { "ro.vendor.api_level",                  "202404",          1 },
    { "ro.opengles.version",                  "196610",          1 }, /* 3.2 */
    { "ro.sf.lcd_density",                    "560",             1 },
    { "vendor.mali.platform.config",          "xring",           1 },
    { "debug.egl.hw",                         "1",               1 },
    { "persist.sys.VkValidation",             "0",               1 },

    /* OS4.0.5.0 arm.gralloc.usage.prop (2 updated in-place + 10 added = 12) */
    { "ro.vendor.arm.gralloc.no_afbc_usage_flags",           "0x20000000",                                           1 },
    { "ro.vendor.arm.gralloc.no_afbc_usage_mask",            "0x60000000",                                           1 },
    { "ro.vendor.arm.gralloc.force_back_buffer_usage_flags", "0x40000000000000",                                     1 },
    { "ro.vendor.arm.gralloc.force_back_buffer_usage_mask",  "0x40000000000000",                                     1 },
    { "ro.vendor.arm.gralloc.shared_access_usage_flags",     "0x10000000",                                           1 },
    { "ro.vendor.arm.gralloc.shared_access_usage_mask",      "0x50000000",                                           1 },
    { "ro.vendor.arm.gralloc.afrc_rgba_usage_flags",         "0x50000000,0x60000000,0x40000000",                     1 },
    { "ro.vendor.arm.gralloc.afrc_rgba_usage_mask",          "0x70000000",                                           1 },
    { "ro.vendor.arm.gralloc.afrc_luma_usage_flags",         "0x50000000,0x60000000,0x40000000",                     1 },
    { "ro.vendor.arm.gralloc.afrc_luma_usage_mask",          "0x70000000",                                           1 },
    { "ro.vendor.arm.gralloc.afrc_chroma_usage_flags",       "0x100000000000000,0x80000000000000,0x180000000000000", 1 },
    { "ro.vendor.arm.gralloc.afrc_chroma_usage_mask",        "0x180000000000000",                                    1 },

    /* OS4.0.5.0 arm.egl.config.prop RGB configs (20) */
    { "ro.vendor.arm.egl.configs.r8_g8_b8_a8_32bit_fixed.hal_format",               "0x1",   1 },
    { "ro.vendor.arm.egl.configs.r8_g8_b8_a8_32bit_fixed.recordable",               "true",  1 },
    { "ro.vendor.arm.egl.configs.r8_g8_b8_a8_32bit_fixed.framebuffer_target",       "true",  1 },
    { "ro.vendor.arm.egl.configs.r8_g8_b8_a0_32bit_fixed.hal_format",               "0x2",   1 },
    { "ro.vendor.arm.egl.configs.r8_g8_b8_a0_32bit_fixed.recordable",               "false", 1 },
    { "ro.vendor.arm.egl.configs.r8_g8_b8_a0_32bit_fixed.framebuffer_target",       "false", 1 },
    { "ro.vendor.arm.egl.configs.r8_g8_b8_a0_24bit_fixed.hal_format",               "0x3",   1 },
    { "ro.vendor.arm.egl.configs.r8_g8_b8_a0_24bit_fixed.recordable",               "false", 1 },
    { "ro.vendor.arm.egl.configs.r8_g8_b8_a0_24bit_fixed.framebuffer_target",       "false", 1 },
    { "ro.vendor.arm.egl.configs.r5_g6_b5_a0_16bit_fixed.hal_format",               "0x4",   1 },
    { "ro.vendor.arm.egl.configs.r5_g6_b5_a0_16bit_fixed.recordable",               "false", 1 },
    { "ro.vendor.arm.egl.configs.r5_g6_b5_a0_16bit_fixed.framebuffer_target",       "true",  1 },
    { "ro.vendor.arm.egl.configs.r10_g10_b10_a2_32bit_fixed.hal_format",            "0x2b",  1 },
    { "ro.vendor.arm.egl.configs.r10_g10_b10_a2_32bit_fixed.recordable",            "false", 1 },
    { "ro.vendor.arm.egl.configs.r10_g10_b10_a2_32bit_fixed.framebuffer_target",    "false", 1 },
    { "ro.vendor.arm.egl.configs.r16_g16_b16_a16_64bit_float.hal_format",           "0x16",  1 },
    { "ro.vendor.arm.egl.configs.r16_g16_b16_a16_64bit_float.recordable",           "false", 1 },
    { "ro.vendor.arm.egl.configs.r16_g16_b16_a16_64bit_float.framebuffer_target",   "false", 1 },
    { "ro.vendor.arm.egl.configs.r8_g8_b8_a0_24bit_yuv_special.hal_format",         "0x23",  1 },
    { "ro.vendor.arm.egl.configs.r8_g8_b8_a0_24bit_yuv_special.framebuffer_target", "false", 1 },

    /* OS4.0.5.0 arm.egl.config.prop YUV configs (24) */
    { "ro.vendor.arm.egl.configs.yuyv.hal_format",   "0x102", 1 },
    { "ro.vendor.arm.egl.configs.yuyv.recordable",   "true",  1 },
    { "ro.vendor.arm.egl.configs.nv12.hal_format",   "0x100", 1 },
    { "ro.vendor.arm.egl.configs.nv12.recordable",   "true",  1 },
    { "ro.vendor.arm.egl.configs.nv21.hal_format",   "0x101", 1 },
    { "ro.vendor.arm.egl.configs.nv21.recordable",   "true",  1 },
    { "ro.vendor.arm.egl.configs.nv16.hal_format",   "0x10",  1 },
    { "ro.vendor.arm.egl.configs.nv16.recordable",   "true",  1 },
    { "ro.vendor.arm.egl.configs.yuv420.hal_format", "0x108", 1 },
    { "ro.vendor.arm.egl.configs.yuv420.recordable", "true",  1 },
    { "ro.vendor.arm.egl.configs.yvu420.hal_format", "0x10e", 1 },
    { "ro.vendor.arm.egl.configs.yvu420.recordable", "true",  1 },
    { "ro.vendor.arm.egl.configs.y410.hal_format",   "0x107", 1 },
    { "ro.vendor.arm.egl.configs.y410.recordable",   "true",  1 },
    { "ro.vendor.arm.egl.configs.y210.hal_format",   "0x106", 1 },
    { "ro.vendor.arm.egl.configs.y210.recordable",   "true",  1 },
    { "ro.vendor.arm.egl.configs.y0l2.hal_format",   "0x103", 1 },
    { "ro.vendor.arm.egl.configs.y0l2.recordable",   "true",  1 },
    { "ro.vendor.arm.egl.configs.p210.hal_format",   "0x105", 1 },
    { "ro.vendor.arm.egl.configs.p210.recordable",   "true",  1 },
    { "ro.vendor.arm.egl.configs.p010.hal_format",   "0x104", 1 },
    { "ro.vendor.arm.egl.configs.p010.recordable",   "true",  1 },
    { "ro.vendor.arm.egl.configs.q410.hal_format",   "0x10a", 1 },
    { "ro.vendor.arm.egl.configs.q410.recordable",   "true",  1 },

    /* OS4.0.5.0 gralloc_O1.prop (4) */
    { "vendor.xring.gralloc.afbc_enable",   "1",     1 },
    { "vendor.xring.gralloc.afbc_scramble", "1",     1 },
    { "vendor.xring.gralloc.version",       "17.10", 1 },
    { "vendor.xring.gralloc.loglevel",      "I",     1 },

    /* OS4.0.5.0 platform arch & dijun build fingerprints (4) */
    { "ro.arch",                     "arm64", 1 },
    { "ro.bionic.arch",              "arm64", 1 },
    { "ro.build.fingerprint",        "Xiaomi/dijun/dijun:15/AP3A.240905.015.A2/OS4.0.5.0.XODCN:user/release-keys", 1 },
    { "ro.vendor.build.fingerprint", "Xiaomi/dijun/dijun:15/AP3A.240905.015.A2/OS4.0.5.0.XODCN:user/release-keys", 1 }
};
_Static_assert(sizeof(k_default_props) / sizeof(k_default_props[0]) <= DIJUN_BIONIC_PROP_CAP,
               "default props exceed cap");
_Static_assert(sizeof(k_default_props) / sizeof(k_default_props[0]) == 76U,
               "expected 76 default properties");

static bionic_prop_entry_t g_prop_table[DIJUN_BIONIC_PROP_CAP];
static size_t g_prop_count = 0U;
static int g_prop_inited = 0;
static pthread_mutex_t g_prop_lock = PTHREAD_MUTEX_INITIALIZER;

static void ensure_prop_table_init_locked(void) {
    if (!g_prop_inited) {
        const size_t n = sizeof(k_default_props) / sizeof(k_default_props[0]);
        memcpy(g_prop_table, k_default_props, sizeof(k_default_props));
        g_prop_count = n;
        g_prop_inited = 1;
    }
}

static void env_prop_name(const char *prop, char *out, size_t cap) {
    size_t j = 0;
    const char *pfx = "DIJUN_PROP_";
    for (size_t i = 0; pfx[i] && j + 1 < cap; ++i) out[j++] = pfx[i];
    for (size_t i = 0; prop[i] && j + 1 < cap; ++i) {
        char c = prop[i];
        out[j++] = (c == '.' || c == '-') ? '_' : (char)toupper((unsigned char)c);
    }
    out[j] = '\0';
}

static void read_dpu_afbc_conf_flag(const char *key_eq, const char *alt_key_eq,
                                    int true_requires_one, char default_val,
                                    char *out, size_t cap) {
    if (!out || cap < 2U || !key_eq) return;
    out[0] = default_val;
    out[1] = '\0';
    const size_t key_len = strlen(key_eq);
    if (key_len == 0U) return;
    const size_t alt_len = (alt_key_eq && alt_key_eq[0]) ? strlen(alt_key_eq) : 0U;
    const char *env_conf = getenv("DIJUN_DPU_AFBC_CONF_PATH");
    const char *env_vendor_ro = getenv("DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH");
    const char *env_vendor_alt = getenv("DIJUN_DPU_AFBC_VENDOR_ALT_DEFAULT_PATH");
    const int has_env_vendor_ro = (env_vendor_ro && env_vendor_ro[0]) ? 1 : 0;
    const char *vendor_ro = has_env_vendor_ro
        ? env_vendor_ro
        : "/vendor/etc/dijun/dpu_afbc.conf.default";
    /* dpu_afbc_default.conf carries dijun_gpu_state_file (readable by normal/system_*_hap),
     * whereas dpu_afbc.conf.default carries vendor_etc_file (denied to unprivileged hap domains).
     * Keep explicit DIJUN_DPU_AFBC_VENDOR_DEFAULT_PATH overrides isolated unless ALT is set. */
    const char *vendor_ro_alt = (env_vendor_alt && env_vendor_alt[0])
        ? env_vendor_alt
        : (has_env_vendor_ro ? NULL : "/vendor/etc/dijun/dpu_afbc_default.conf");
    const char *paths[5] = {
        (env_conf && env_conf[0]) ? env_conf : NULL,
        "/data/vendor/dijun/dpu_afbc.conf",
        "/data/local/tmp/dpu_afbc.conf",
        vendor_ro,
        vendor_ro_alt
    };
    int fd = -1;
    for (int i = 0; i < 5; ++i) {
        if (!paths[i]) continue;
        fd = open(paths[i], O_RDONLY | O_CLOEXEC);
        if (fd >= 0) break;
    }
    if (fd < 0) return;
    char buf[1024]; /* Matches buffer_vdi ReadDpuAfbcConfig() kConfBufCap */
    size_t total = 0U;
    while (total < sizeof(buf) - 1U) {
        ssize_t r = read(fd, buf + total, (sizeof(buf) - 1U) - total);
        if (r < 0) {
            if (errno == EINTR) continue;
            total = 0U;
            break;
        }
        if (r == 0) break;
        total += (size_t)r;
    }
    close(fd);
    if (total == 0U) return;
    buf[total] = '\0';
    const char *p = buf;
    const char *end = buf + total;
    while (p < end) {
        const char *le = p;
        while (le < end && *le != '\n' && *le != '\r') ++le;
        while (p < le && (*p == ' ' || *p == '\t')) ++p;
        if (p < le && *p != '#') {
            const size_t ll = (size_t)(le - p);
            size_t mlen = 0U;
            if (ll >= key_len + 1U && memcmp(p, key_eq, key_len) == 0) {
                mlen = key_len;
            } else if (alt_len > 0U && ll >= alt_len + 1U && memcmp(p, alt_key_eq, alt_len) == 0) {
                mlen = alt_len;
            }
            if (mlen > 0U) {
                out[0] = true_requires_one
                    ? ((p[mlen] == '1') ? '1' : '0')
                    : ((p[mlen] == '0') ? '0' : '1');
                out[1] = '\0';
            }
        }
        p = le;
        while (p < end && (*p == '\n' || *p == '\r')) ++p;
    }
}

static const bionic_prop_entry_t *bionic_prop_find(const char *name) {
    if (!name || !name[0]) return NULL;
    char envk[128];
    env_prop_name(name, envk, sizeof(envk));
    const char *ev = getenv(envk);
    char conf_buf[4];
    if (!ev && strcmp(name, "vendor.xring.gralloc.afbc_scramble") == 0) {
        read_dpu_afbc_conf_flag("scramble=", NULL, 0, '1', conf_buf, sizeof(conf_buf));
        ev = conf_buf;
    } else if (!ev && strcmp(name, "vendor.xring.gralloc.afbc_enable") == 0) {
        read_dpu_afbc_conf_flag("enable=", "afbc=", 1, '1', conf_buf, sizeof(conf_buf));
        ev = conf_buf;
    }

    pthread_mutex_lock(&g_prop_lock);
    ensure_prop_table_init_locked();
    for (size_t i = 0; i < g_prop_count; ++i) {
        if (strcmp(g_prop_table[i].key, name) == 0) {
            if (ev && strcmp(g_prop_table[i].val, ev) != 0) {
                snprintf(g_prop_table[i].val, sizeof(g_prop_table[i].val), "%s", ev);
                g_prop_table[i].serial += 2U;
            }
            const bionic_prop_entry_t *res = &g_prop_table[i];
            pthread_mutex_unlock(&g_prop_lock);
            return res;
        }
    }
    if (ev && g_prop_count < DIJUN_BIONIC_PROP_CAP) {
        bionic_prop_entry_t *e = &g_prop_table[g_prop_count++];
        snprintf(e->key, sizeof(e->key), "%s", name);
        snprintf(e->val, sizeof(e->val), "%s", ev);
        e->serial = 1U;
        pthread_mutex_unlock(&g_prop_lock);
        return e;
    }
    pthread_mutex_unlock(&g_prop_lock);
    return NULL;
}

static int bionic_prop_get(const char *name, char *value) {
    if (!value) return 0;
    value[0] = '\0';
    const bionic_prop_entry_t *e = bionic_prop_find(name);
    if (!e) return 0;
    pthread_mutex_lock(&g_prop_lock);
    snprintf(value, 92, "%s", e->val);
    pthread_mutex_unlock(&g_prop_lock);
    return (int)strlen(value);
}

static void bionic_prop_read_callback(const bionic_prop_entry_t *pi,
                                      void (*cb)(void *cookie, const char *name,
                                                 const char *val, uint32_t serial),
                                      void *cookie) {
    if (!pi || !cb) return;
    char kbuf[92];
    char vbuf[92];
    uint32_t ser = 0U;
    pthread_mutex_lock(&g_prop_lock);
    memcpy(kbuf, pi->key, sizeof(kbuf));
    memcpy(vbuf, pi->val, sizeof(vbuf));
    kbuf[sizeof(kbuf) - 1U] = '\0';
    vbuf[sizeof(vbuf) - 1U] = '\0';
    ser = pi->serial;
    pthread_mutex_unlock(&g_prop_lock);

    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_bionic_c(&prev_tp);
    cb(cookie, kbuf, vbuf, ser);
    dijun_tcb_leave_bionic_c(prev_tp);
}

static int bionic_prop_set(const char *name, const char *value) {
    if (!name || !name[0] || !value) return -1;
    pthread_mutex_lock(&g_prop_lock);
    ensure_prop_table_init_locked();
    for (size_t i = 0; i < g_prop_count; ++i) {
        if (strcmp(g_prop_table[i].key, name) == 0) {
            snprintf(g_prop_table[i].val, sizeof(g_prop_table[i].val), "%s", value);
            g_prop_table[i].serial += 2U;
            pthread_mutex_unlock(&g_prop_lock);
            return 0;
        }
    }
    if (g_prop_count < DIJUN_BIONIC_PROP_CAP) {
        bionic_prop_entry_t *e = &g_prop_table[g_prop_count++];
        snprintf(e->key, sizeof(e->key), "%s", name);
        snprintf(e->val, sizeof(e->val), "%s", value);
        e->serial = 1U;
        pthread_mutex_unlock(&g_prop_lock);
        return 0;
    }
    pthread_mutex_unlock(&g_prop_lock);
    return -1;
}

static int bionic_log_write(int prio, const char *tag, const char *msg) {
    dijun_trace_logf(tag ? tag : "MALI_LOG", prio, "%s", msg ? msg : "");
    return 1;
}

static int bionic_log_print(int prio, const char *tag, const char *fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt ? fmt : "", ap);
    va_end(ap);
    dijun_trace_logf(tag ? tag : "MALI_LOG", prio, "%s", buf);
    return (int)strlen(buf);
}

static void bionic_log_assert(const char *cond, const char *tag, const char *fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt ? fmt : "", ap);
    va_end(ap);
    dijun_trace_logf(tag ? tag : "MALI_ASSERT", -1, "cond=%s %s", cond ? cond : "?", buf);
}

static uint64_t bionic_atrace_get_enabled_tags(void) { return 0ULL; }
static void bionic_atrace_begin_body(const char *name) { (void)name; }
static void bionic_atrace_end_body(void) {}
static void bionic_atrace_async_begin_body(const char *name, int32_t cookie) { (void)name; (void)cookie; }
static void bionic_atrace_async_end_body(const char *name, int32_t cookie) { (void)name; (void)cookie; }

/* In-process virtual Binder NDK stubs for IAllocator/default (zero Binder IPC) */
static int g_fake_allocator_binder_tag = 0x44494a41;
static void *bionic_AServiceManager_checkService(const char *inst) {
    dijun_trace_logf("BINDER", 0, "checkService(%s)", inst ? inst : "null");
    if (inst && strstr(inst, "IAllocator") != NULL) {
        return &g_fake_allocator_binder_tag;
    }
    return NULL;
}
static int bionic_AStatus_isOk(const void *st) { return st != NULL ? 1 : 0; }
static void bionic_AStatus_delete(void *st) { (void)st; }
static void bionic_AIBinder_decStrong(void *b) { (void)b; }

/* DmabufHeap direct /dev/dma_heap/system bridge */
typedef struct dijun_dmabuf_alloc {
    int heap_fd;
} dijun_dmabuf_alloc_t;

static void *bionic_CreateDmabufHeapBufferAllocator(void) {
    dijun_dmabuf_alloc_t *a = (dijun_dmabuf_alloc_t *)calloc(1, sizeof(*a));
    if (!a) return NULL;
    a->heap_fd = open("/dev/dma_heap/system", O_RDONLY | O_CLOEXEC);
    return a;
}

static void bionic_FreeDmabufHeapBufferAllocator(void *alloc) {
    dijun_dmabuf_alloc_t *a = (dijun_dmabuf_alloc_t *)alloc;
    if (!a) return;
    if (a->heap_fd >= 0) close(a->heap_fd);
    free(a);
}

static int bionic_MapDmabufHeapNameToIonHeap(void *alloc, const char *heap_name,
                                             const char *ion_name, unsigned int ion_flags,
                                             unsigned int legacy_mask, unsigned int legacy_flags) {
    (void)alloc; (void)heap_name; (void)ion_name;
    (void)ion_flags; (void)legacy_mask; (void)legacy_flags;
    return 0;
}

static int bionic_DmabufHeapAlloc(void *alloc, const char *heap_name,
                                  size_t len, unsigned int flags, size_t legacy_align) {
    (void)heap_name; (void)flags; (void)legacy_align;
    dijun_dmabuf_alloc_t *a = (dijun_dmabuf_alloc_t *)alloc;
    if (!a || len == 0) return -EINVAL;
    if (a->heap_fd >= 0) {
        struct dma_heap_allocation_data req;
        memset(&req, 0, sizeof(req));
        req.len = (uint64_t)len;
        req.fd_flags = O_RDWR | O_CLOEXEC;
        if (ioctl(a->heap_fd, DMA_HEAP_IOCTL_ALLOC, &req) == 0) {
            return (int)req.fd;
        }
    }
    return -ENODEV;
}

static bionic_native_handle_t *bionic_native_handle_init(char *storage, int numFds, int numInts) {
    if (!storage || numFds < 0 || numInts < 0) return NULL;
    bionic_native_handle_t *h = (bionic_native_handle_t *)storage;
    h->version = (int)sizeof(bionic_native_handle_t);
    h->numFds = numFds;
    h->numInts = numInts;
    return h;
}

/* =========================================================================
 * 7. Isolated Bionic dlopen / dlsym / dlclose / dladdr / dl_iterate_phdr
 * ========================================================================= */

static int g_fake_mapper_handle_tag = 0x4d415035;

static char *bionic_dlerr_buf(void) {
    dijun_bionic_tcb_t *tcb = dijun_tcb_lookup_current();
    return tcb ? tcb->dlerror_buf : NULL;
}

static void bionic_set_dlerr(const char *fmt, const char *arg) {
    char *buf = bionic_dlerr_buf();
    if (!buf) return;
    snprintf(buf, sizeof(((dijun_bionic_tcb_t *)0)->dlerror_buf), fmt, arg ? arg : "(null)");
}

static void bionic_clear_dlerr(void) {
    char *buf = bionic_dlerr_buf();
    if (buf) buf[0] = '\0';
}

static void *bionic_dlopen(const char *filename, int flag) {
    (void)flag;
    bionic_clear_dlerr();
    if (filename && strstr(filename, "mapper.") != NULL) {
        dijun_trace_logf("DLOPEN", 0, "mapper intercept: %s", filename);
        return &g_fake_mapper_handle_tag;
    }
    dijun_bionic_namespace_t *ns = dijun_bionic_ns_get_active();
    if (ns && filename) {
        dijun_bionic_dso_t *d = dijun_bionic_ns_find_by_name(ns, filename);
        if (d) {
            return d;
        }
    }
    if (filename && strstr(filename, "libGLES_mali") != NULL && ns) {
        dijun_bionic_dso_t *d = dijun_bionic_ns_find_by_name(ns, "libGLES_mali.so");
        if (d) return d;
    }
    bionic_set_dlerr("not found in bionic ns: %s", filename);
    return NULL;
}

static void *bionic_dlsym(void *handle, const char *symbol) {
    bionic_clear_dlerr();
    if (!symbol) return NULL;
    if (handle == &g_fake_mapper_handle_tag) {
        return dijun_aimapper_v5_lookup_symbol(symbol);
    }
    dijun_bionic_namespace_t *ns = dijun_bionic_ns_get_active();
    if (ns) {
        dijun_bionic_dso_t *opt = NULL;
        if (handle != NULL && handle != RTLD_DEFAULT && handle != RTLD_NEXT) {
            if (!dijun_bionic_ns_contains_dso(ns, handle)) {
                bionic_set_dlerr("invalid handle in bionic_dlsym: %s", symbol);
                return NULL;
            }
            opt = (dijun_bionic_dso_t *)handle;
        }
        void *p = dijun_bionic_ns_dlsym_raw(ns, opt, symbol);
        if (p) return p;
    }
    bionic_set_dlerr("symbol not found in bionic ns: %s", symbol);
    return NULL;
}

static int bionic_dlclose(void *handle) {
    (void)handle;
    return 0;
}

static const char *bionic_dlerror(void) {
    char *buf = bionic_dlerr_buf();
    if (!buf || !buf[0]) return NULL;
    return buf;
}

static int bionic_dladdr(const void *addr, void *info) {
    if (dijun_bionic_ns_dladdr(addr, info)) {
        return 1;
    }
    return dladdr(addr, (Dl_info *)info);
}

static int bionic_dl_iterate_phdr(int (*cb)(void *info, size_t size, void *data), void *data) {
    return dijun_bionic_ns_iterate_phdr(cb, data);
}

/* =========================================================================
 * 8. Unified Symbol Lookup Table for dijun_bionic_loader
 * ========================================================================= */

typedef struct bridge_sym_entry {
    const char *name;
    void       *addr;
    int         is_data;
} bridge_sym_entry_t;

static const bridge_sym_entry_t g_bionic_libc_table[] = {
    { "__errno",                         (void *)bionic_errno_fn, 0 },
    { "android_set_abort_message",       (void *)bionic_set_abort_message, 0 },
    { "__assert",                        (void *)bionic_assert_fn, 0 },
    { "__assert2",                       (void *)bionic_assert2_fn, 0 },
    { "__register_atfork",               (void *)bionic_register_atfork, 0 },
    { "__cxa_atexit",                    (void *)bionic_cxa_atexit, 0 },
    { "__cxa_finalize",                  (void *)bionic_cxa_finalize, 0 },
    { "__cxa_thread_atexit_impl",        (void *)bionic_cxa_thread_atexit_impl, 0 },
    { "__cmsg_nxthdr",                   (void *)bionic_cmsg_nxthdr, 0 },
    { "__gnu_strerror_r",                (void *)bionic_gnu_strerror_r, 0 },
    { "strtoll_l",                       (void *)bionic_strtoll_l, 0 },
    { "strtoull_l",                      (void *)bionic_strtoull_l, 0 },
    { "strtol_l",                        (void *)bionic_strtol_l, 0 },
    { "strtoul_l",                       (void *)bionic_strtoul_l, 0 },
    { "setlocale",                       (void *)bionic_setlocale, 0 },
    { "newlocale",                       (void *)bionic_newlocale, 0 },
    { "sysconf",                         (void *)bionic_sysconf, 0 },
    { "pathconf",                        (void *)bionic_pathconf, 0 },
    { "fpathconf",                       (void *)bionic_fpathconf, 0 },
    { "__sF",                            (void *)g_bionic_sF, 1 },
    { "fprintf",                         (void *)bionic_fprintf, 0 },
    { "vfprintf",                        (void *)bionic_vfprintf, 0 },
    { "fwrite",                          (void *)bionic_fwrite, 0 },
    { "__fwrite_chk",                    (void *)bionic_fwrite_chk, 0 },
    { "fflush",                          (void *)bionic_fflush, 0 },
    { "fputc",                           (void *)bionic_fputc, 0 },
    { "fputs",                           (void *)bionic_fputs, 0 },
    { "fread",                           (void *)bionic_fread, 0 },
    { "fgets",                           (void *)bionic_fgets, 0 },
    { "fclose",                          (void *)bionic_fclose, 0 },
    { "feof",                            (void *)bionic_feof, 0 },
    { "ferror",                          (void *)bionic_ferror, 0 },
    { "clearerr",                        (void *)bionic_clearerr, 0 },
    { "fileno",                          (void *)bionic_fileno, 0 },
    { "fseek",                           (void *)bionic_fseek, 0 },
    { "fseeko",                          (void *)bionic_fseeko, 0 },
    { "ftello",                          (void *)bionic_ftello, 0 },
    { "getc",                            (void *)bionic_getc, 0 },
    { "fgetc",                           (void *)bionic_getc, 0 },
    { "ungetc",                          (void *)bionic_ungetc, 0 },
    { "setbuf",                          (void *)bionic_setbuf, 0 },
    { "getrusage",                       (void *)bionic_getrusage, 0 },
    { "wait4",                           (void *)bionic_wait4, 0 },
    { "pthread_setschedparam",           (void *)bionic_pthread_setschedparam, 0 },
    { "pthread_getschedparam",           (void *)bionic_pthread_getschedparam, 0 },
    { "getaddrinfo",                     (void *)bionic_getaddrinfo, 0 },
    { "freeaddrinfo",                    (void *)bionic_freeaddrinfo, 0 },
    { "abort",                           (void *)bionic_abort, 0 },

    /* fortify */
    { "__memcpy_chk",                    (void *)bionic_memcpy_chk, 0 },
    { "__memmove_chk",                   (void *)bionic_memmove_chk, 0 },
    { "__memset_chk",                    (void *)bionic_memset_chk, 0 },
    { "__strcpy_chk",                    (void *)bionic_strcpy_chk, 0 },
    { "__strncpy_chk",                   (void *)bionic_strncpy_chk, 0 },
    { "__strncpy_chk2",                  (void *)bionic_strncpy_chk2, 0 },
    { "__strcat_chk",                    (void *)bionic_strcat_chk, 0 },
    { "__strncat_chk",                   (void *)bionic_strncat_chk, 0 },
    { "__strlen_chk",                    (void *)bionic_strlen_chk, 0 },
    { "__snprintf_chk",                  (void *)bionic_snprintf_chk, 0 },
    { "__vsnprintf_chk",                 (void *)bionic_vsnprintf_chk, 0 },
    { "__read_chk",                      (void *)bionic_read_chk, 0 },
    { "__write_chk",                     (void *)bionic_write_chk, 0 },
    { "__open_2",                        (void *)bionic_open_2, 0 },
    { "__openat_2",                      (void *)bionic_openat_2, 0 },
    { "__FD_ISSET_chk",                  (void *)bionic_fd_isset_chk, 0 },
    { "__FD_SET_chk",                    (void *)bionic_fd_set_chk, 0 },

    /* pthread ABI wrappers */
    { "pthread_mutexattr_init",          (void *)bionic_pthread_mutexattr_init, 0 },
    { "pthread_mutexattr_destroy",       (void *)bionic_pthread_mutexattr_destroy, 0 },
    { "pthread_mutexattr_settype",       (void *)bionic_pthread_mutexattr_settype, 0 },
    { "pthread_mutexattr_gettype",       (void *)bionic_pthread_mutexattr_gettype, 0 },
    { "pthread_mutexattr_setpshared",    (void *)bionic_pthread_mutexattr_setpshared, 0 },
    { "pthread_mutex_init",              (void *)bionic_pthread_mutex_init, 0 },
    { "pthread_mutex_destroy",           (void *)bionic_pthread_mutex_destroy, 0 },
    { "pthread_mutex_lock",              (void *)bionic_pthread_mutex_lock, 0 },
    { "pthread_mutex_trylock",           (void *)bionic_pthread_mutex_trylock, 0 },
    { "pthread_mutex_unlock",            (void *)bionic_pthread_mutex_unlock, 0 },
    { "pthread_mutex_timedlock",         (void *)bionic_pthread_mutex_timedlock, 0 },
    { "pthread_condattr_init",           (void *)bionic_pthread_condattr_init, 0 },
    { "pthread_condattr_destroy",        (void *)bionic_pthread_condattr_destroy, 0 },
    { "pthread_condattr_setclock",       (void *)bionic_pthread_condattr_setclock, 0 },
    { "pthread_condattr_getclock",       (void *)bionic_pthread_condattr_getclock, 0 },
    { "pthread_cond_init",               (void *)bionic_pthread_cond_init, 0 },
    { "pthread_cond_destroy",            (void *)bionic_pthread_cond_destroy, 0 },
    { "pthread_cond_wait",               (void *)bionic_pthread_cond_wait, 0 },
    { "pthread_cond_timedwait",          (void *)bionic_pthread_cond_timedwait, 0 },
    { "pthread_cond_signal",             (void *)bionic_pthread_cond_signal, 0 },
    { "pthread_cond_broadcast",          (void *)bionic_pthread_cond_broadcast, 0 },
    { "pthread_rwlock_init",             (void *)bionic_pthread_rwlock_init, 0 },
    { "pthread_rwlock_destroy",          (void *)bionic_pthread_rwlock_destroy, 0 },
    { "pthread_rwlock_rdlock",           (void *)bionic_pthread_rwlock_rdlock, 0 },
    { "pthread_rwlock_wrlock",           (void *)bionic_pthread_rwlock_wrlock, 0 },
    { "pthread_rwlock_tryrdlock",        (void *)bionic_pthread_rwlock_tryrdlock, 0 },
    { "pthread_rwlock_trywrlock",        (void *)bionic_pthread_rwlock_trywrlock, 0 },
    { "pthread_rwlock_unlock",           (void *)bionic_pthread_rwlock_unlock, 0 },
    { "pthread_attr_init",               (void *)bionic_pthread_attr_init, 0 },
    { "pthread_attr_destroy",            (void *)bionic_pthread_attr_destroy, 0 },
    { "pthread_attr_setdetachstate",     (void *)bionic_pthread_attr_setdetachstate, 0 },
    { "pthread_attr_setstacksize",       (void *)bionic_pthread_attr_setstacksize, 0 },
    { "pthread_create",                  (void *)bionic_pthread_create, 0 },
    { "pthread_exit",                    (void *)bionic_pthread_exit, 0 },
    { "pthread_once",                    (void *)bionic_pthread_once, 0 },
    { "pthread_key_create",              (void *)bionic_pthread_key_create, 0 },
    { "pthread_key_delete",              (void *)bionic_pthread_key_delete, 0 },
    { "exit",                            (void *)bionic_exit, 0 },
    { "_exit",                           (void *)bionic__exit, 0 },
    { "_Exit",                           (void *)bionic__exit, 0 },
    { "qsort",                           (void *)bionic_qsort, 0 },
    { "bsearch",                         (void *)bionic_bsearch, 0 },

    /* 16B sem_t */
    { "sem_init",                        (void *)bionic_sem_init, 0 },
    { "sem_destroy",                     (void *)bionic_sem_destroy, 0 },
    { "sem_wait",                        (void *)bionic_sem_wait, 0 },
    { "sem_trywait",                     (void *)bionic_sem_trywait, 0 },
    { "sem_timedwait",                   (void *)bionic_sem_timedwait, 0 },
    { "sem_post",                        (void *)bionic_sem_post, 0 },
    { "sem_getvalue",                    (void *)bionic_sem_getvalue, 0 },

    /* 8B sigset_t & 32B sigaction */
    { "sigemptyset",                     (void *)bionic_sigemptyset, 0 },
    { "sigfillset",                      (void *)bionic_sigfillset, 0 },
    { "sigaddset",                       (void *)bionic_sigaddset, 0 },
    { "sigdelset",                       (void *)bionic_sigdelset, 0 },
    { "sigismember",                     (void *)bionic_sigismember, 0 },
    { "pthread_sigmask",                 (void *)bionic_pthread_sigmask, 0 },
    { "sigaction",                       (void *)bionic_sigaction, 0 },

    /* properties, log, atrace, dmabufheap, binder_ndk */
    { "__system_property_find",          (void *)bionic_prop_find, 0 },
    { "__system_property_get",           (void *)bionic_prop_get, 0 },
    { "__system_property_read_callback", (void *)bionic_prop_read_callback, 0 },
    { "__system_property_set",           (void *)bionic_prop_set, 0 },
    { "__android_log_write",             (void *)bionic_log_write, 0 },
    { "__android_log_print",             (void *)bionic_log_print, 0 },
    { "__android_log_assert",            (void *)bionic_log_assert, 0 },
    { "atrace_get_enabled_tags",         (void *)bionic_atrace_get_enabled_tags, 0 },
    { "atrace_begin_body",               (void *)bionic_atrace_begin_body, 0 },
    { "atrace_end_body",                 (void *)bionic_atrace_end_body, 0 },
    { "atrace_async_begin_body",         (void *)bionic_atrace_async_begin_body, 0 },
    { "atrace_async_end_body",           (void *)bionic_atrace_async_end_body, 0 },
    { "AServiceManager_checkService",    (void *)bionic_AServiceManager_checkService, 0 },
    { "AStatus_isOk",                    (void *)bionic_AStatus_isOk, 0 },
    { "AStatus_delete",                  (void *)bionic_AStatus_delete, 0 },
    { "AIBinder_decStrong",              (void *)bionic_AIBinder_decStrong, 0 },
    { "CreateDmabufHeapBufferAllocator", (void *)bionic_CreateDmabufHeapBufferAllocator, 0 },
    { "FreeDmabufHeapBufferAllocator",   (void *)bionic_FreeDmabufHeapBufferAllocator, 0 },
    { "MapDmabufHeapNameToIonHeap",      (void *)bionic_MapDmabufHeapNameToIonHeap, 0 },
    { "DmabufHeapAlloc",                 (void *)bionic_DmabufHeapAlloc, 0 },
    { "native_handle_init",              (void *)bionic_native_handle_init, 0 },

    /* dynamic linker */
    { "dlopen",                          (void *)bionic_dlopen, 0 },
    { "dlsym",                           (void *)bionic_dlsym, 0 },
    { "dlclose",                         (void *)bionic_dlclose, 0 },
    { "dlerror",                         (void *)bionic_dlerror, 0 },
    { "dladdr",                          (void *)bionic_dladdr, 0 },
    { "dl_iterate_phdr",                 (void *)bionic_dl_iterate_phdr, 0 }
};

void *dijun_bionic_libc_lookup_symbol(const char *name) {
    if (!name) return NULL;
    size_t n = sizeof(g_bionic_libc_table) / sizeof(g_bionic_libc_table[0]);
    for (size_t i = 0; i < n; ++i) {
        if (strcmp(g_bionic_libc_table[i].name, name) == 0) {
            return g_bionic_libc_table[i].addr;
        }
    }
    return NULL;
}

void *dijun_bionic_bridge_resolve_unified(const char *name, void *user) {
    (void)user;
    void *p = dijun_bionic_libc_lookup_symbol(name);
    if (p) return p;
    p = dijun_ohos_wsi_lookup_symbol(name);
    if (p) return p;
    return dijun_aimapper_v5_lookup_symbol(name);
}

int dijun_bionic_prop_get_compat(const char *name, char *out_val, size_t cap) {
    if (!name || !out_val || cap == 0) return -1;
    out_val[0] = '\0';
    const bionic_prop_entry_t *e = bionic_prop_find(name);
    if (!e) return -1;
    pthread_mutex_lock(&g_prop_lock);
    snprintf(out_val, cap, "%s", e->val);
    pthread_mutex_unlock(&g_prop_lock);
    return (int)strlen(out_val);
}

#ifndef __OHOS__
size_t dijun_test_bionic_prop_table_audit(size_t *out_dups, size_t *out_truncs,
                                          size_t *out_max_klen, size_t *out_max_vlen) {
    size_t dups = 0U, truncs = 0U, max_k = 0U, max_v = 0U;
    pthread_mutex_lock(&g_prop_lock);
    ensure_prop_table_init_locked();
    size_t cnt = g_prop_count;
    for (size_t i = 0; i < cnt; ++i) {
        const char *knul = (const char *)memchr(g_prop_table[i].key, '\0', sizeof(g_prop_table[i].key));
        const char *vnul = (const char *)memchr(g_prop_table[i].val, '\0', sizeof(g_prop_table[i].val));
        if (!knul || !vnul || knul == g_prop_table[i].key) {
            truncs++;
            continue;
        }
        size_t kl = (size_t)(knul - g_prop_table[i].key);
        size_t vl = (size_t)(vnul - g_prop_table[i].val);
        if (kl >= 92U || vl >= 92U) {
            truncs++;
        }
        if (kl > max_k) max_k = kl;
        if (vl > max_v) max_v = vl;
        for (size_t j = i + 1U; j < cnt; ++j) {
            if (strncmp(g_prop_table[i].key, g_prop_table[j].key, sizeof(g_prop_table[i].key)) == 0) {
                dups++;
            }
        }
    }
    pthread_mutex_unlock(&g_prop_lock);
    if (out_dups) *out_dups = dups;
    if (out_truncs) *out_truncs = truncs;
    if (out_max_klen) *out_max_klen = max_k;
    if (out_max_vlen) *out_max_vlen = max_v;
    return cnt;
}
#endif

/* Public wrappers for host unit tests */
int dijun_test_bionic_sem_init(bionic_sem_t *s, int pshared, unsigned val) { return bionic_sem_init(s, pshared, val); }
int dijun_test_bionic_sem_wait(bionic_sem_t *s) { return bionic_sem_wait(s); }
int dijun_test_bionic_sem_trywait(bionic_sem_t *s) { return bionic_sem_trywait(s); }
int dijun_test_bionic_sem_timedwait(bionic_sem_t *s, const struct timespec *ts) { return bionic_sem_timedwait(s, ts); }
int dijun_test_bionic_sem_post(bionic_sem_t *s) { return bionic_sem_post(s); }
int dijun_test_bionic_sem_getvalue(bionic_sem_t *s, int *v) { return bionic_sem_getvalue(s, v); }
int dijun_test_bionic_sem_destroy(bionic_sem_t *s) { return bionic_sem_destroy(s); }

int dijun_test_bionic_sigaction(int sig, const bionic_sigaction_t *act, bionic_sigaction_t *oldact) {
    return bionic_sigaction(sig, act, oldact);
}
int dijun_test_bionic_pthread_sigmask(int how, const bionic_sigset_t *s, bionic_sigset_t *o) {
    return bionic_pthread_sigmask(how, s, o);
}
int dijun_test_bionic_sigaddset(bionic_sigset_t *s, int sig) { return bionic_sigaddset(s, sig); }
int dijun_test_bionic_sigismember(const bionic_sigset_t *s, int sig) { return bionic_sigismember(s, sig); }
int dijun_test_bionic_prop_get(const char *k, char *v) { return bionic_prop_get(k, v); }
int dijun_test_bionic_prop_set(const char *k, const char *v) { return bionic_prop_set(k, v); }
int dijun_test_bionic_mutex_init(bionic_pthread_mutex_t *m, const bionic_pthread_mutexattr_t *a) {
    return bionic_pthread_mutex_init(m, a);
}
int dijun_test_bionic_mutex_lock(bionic_pthread_mutex_t *m) { return bionic_pthread_mutex_lock(m); }
int dijun_test_bionic_mutex_unlock(bionic_pthread_mutex_t *m) { return bionic_pthread_mutex_unlock(m); }
int dijun_test_bionic_mutex_destroy(bionic_pthread_mutex_t *m) { return bionic_pthread_mutex_destroy(m); }
void *dijun_test_bionic_dlopen(const char *f, int fl) { return bionic_dlopen(f, fl); }
void *dijun_test_bionic_dlsym(void *h, const char *s) { return bionic_dlsym(h, s); }
int dijun_test_bionic_pthread_once(int32_t *o, void (*fn)(void)) { return bionic_pthread_once(o, fn); }
void dijun_test_bionic_qsort(void *b, size_t n, size_t sz, int (*cmp)(const void *, const void *)) {
    bionic_qsort(b, n, sz, cmp);
}
void dijun_test_bionic_prop_read_cb(const char *name,
                                    void (*cb)(void *, const char *, const char *, uint32_t),
                                    void *cookie) {
    bionic_prop_read_callback(bionic_prop_find(name), cb, cookie);
}
int dijun_test_bionic_pthread_create(pthread_t *t, const bionic_pthread_attr_t *ba,
                                     void *(*fn)(void *), void *arg) {
    return bionic_pthread_create(t, ba, fn, arg);
}
__attribute__((noreturn)) void dijun_test_bionic_pthread_exit(void *retval) {
    bionic_pthread_exit(retval);
}
int dijun_test_bionic_getrusage(int who, bionic_rusage_t *bru) {
    return bionic_getrusage(who, bru);
}
pid_t dijun_test_bionic_wait4(pid_t pid, int *wstatus, int options, bionic_rusage_t *bru) {
    return bionic_wait4(pid, wstatus, options, bru);
}
int dijun_test_bionic_pthread_key_create(uint32_t *key_out, void (*dtor)(void *)) {
    return bionic_pthread_key_create(key_out, dtor);
}
int dijun_test_bionic_pthread_key_delete(uint32_t key) {
    return bionic_pthread_key_delete(key);
}
int dijun_test_bionic_pthread_setschedparam(pthread_t th, int policy, const bionic_sched_param_t *p) {
    return bionic_pthread_setschedparam(th, policy, p);
}
int dijun_test_bionic_getaddrinfo(const char *node, const char *service,
                                  const bionic_addrinfo_t *hints, bionic_addrinfo_t **res) {
    return bionic_getaddrinfo(node, service, hints, res);
}
void dijun_test_bionic_freeaddrinfo(bionic_addrinfo_t *res) {
    bionic_freeaddrinfo(res);
}
void *dijun_test_bionic_sF_slot(int idx) {
    if (idx < 0 || idx > 2) return NULL;
    return (void *)&g_bionic_sF[idx];
}
int dijun_test_bionic_fileno(FILE *fp) { return bionic_fileno(fp); }
int dijun_test_bionic_fputs(const char *s, FILE *fp) { return bionic_fputs(s, fp); }
size_t dijun_test_bionic_fwrite_chk(const void *ptr, size_t sz, size_t nm, FILE *fp, size_t bos) {
    return bionic_fwrite_chk(ptr, sz, nm, fp, bos);
}
const char *dijun_test_bionic_dlerror(void) { return bionic_dlerror(); }
