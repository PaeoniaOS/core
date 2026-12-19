/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
/*
 * test_wgm_crash_and_abi_fixes.c
 * Targeted 3-mode (Normal / ASan+UBSan+LSan / TSan) regression suite for 2026-12-07
 * Mali-Hybris & PanVK fallback fixes:
 *   1. Kernel/host signal domain guard switching bionic_tp -> musl_tp -> bionic_tp
 *      for both SA_SIGINFO and plain sa_handler signals (+ SIGSEGV recovery in Normal mode).
 *   2. Bionic vs OHOS musl ABI bridges: getrusage (144B vs 272B stack-smash canary),
 *      pthread_setschedparam (4B vs 48B), getaddrinfo/freeaddrinfo (swapped ai_addr/ai_canonname),
 *      all FILE* stdio wrappers on g_bionic_sF[0..2].
 *   3. bionic_dlsym(RTLD_NEXT) and invalid-handle fail-closed (0 SIGSEGV).
 *   4. bionic_thread_trampoline pthread_cleanup_push ordering + high thread churn
 *      with backward-zeroing tombstone reclamation while main TCB stays live.
 *   5. Concurrent 8-thread Vulkan+EGL+TCB+lazy-mutex stress (0 TSan races) +
 *      VK_EXT_FENCE_HANDLE_SYNC_FD (0x08) verification.
 *   6. /vendor/lib64/mali_hybris/bionic/ primary isolation priority & musl ELF rejection.
 */

#include "dijun_bionic_abi.h"
#include "dijun_bionic_loader.h"
#include "dijun_gpu_router.h"
#include "dijun_tcb.h"

#include <arpa/inet.h>
#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern void *dijun_bionic_libc_lookup_symbol(const char *name);
extern int dijun_test_bionic_getrusage(int who, bionic_rusage_t *bru);
extern pid_t dijun_test_bionic_wait4(pid_t pid, int *wstatus, int options, bionic_rusage_t *bru);
extern int dijun_test_bionic_pthread_key_create(uint32_t *key_out, void (*dtor)(void *));
extern int dijun_test_bionic_pthread_key_delete(uint32_t key);
extern int dijun_test_bionic_sigaction(int sig, const bionic_sigaction_t *act, bionic_sigaction_t *oldact);
extern int dijun_test_bionic_pthread_setschedparam(pthread_t th, int policy, const bionic_sched_param_t *p);
extern int dijun_test_bionic_getaddrinfo(const char *node, const char *service,
                                         const bionic_addrinfo_t *hints, bionic_addrinfo_t **res);
extern void dijun_test_bionic_freeaddrinfo(bionic_addrinfo_t *res);
extern void *dijun_test_bionic_sF_slot(int idx);
extern int dijun_test_bionic_fileno(FILE *fp);
extern int dijun_test_bionic_fputs(const char *s, FILE *fp);
extern size_t dijun_test_bionic_fwrite_chk(const void *ptr, size_t sz, size_t nm, FILE *fp, size_t bos);
extern void *dijun_test_bionic_dlsym(void *h, const char *s);
extern const char *dijun_test_bionic_dlerror(void);
extern int dijun_test_bionic_pthread_create(pthread_t *t, const bionic_pthread_attr_t *ba,
                                            void *(*fn)(void *), void *arg);
extern __attribute__((noreturn)) void dijun_test_bionic_pthread_exit(void *retval);
extern int dijun_test_bionic_mutex_lock(bionic_pthread_mutex_t *m);
extern int dijun_test_bionic_mutex_unlock(bionic_pthread_mutex_t *m);
extern int dijun_test_bionic_mutex_destroy(bionic_pthread_mutex_t *m);

/* Vulkan mock hooks from dijun_vk_dual_icd.c */
typedef int32_t VkResult;
typedef void *VkInstance;
typedef void *VkPhysicalDevice;
typedef void *VkDevice;
typedef void *(*PFN_vkVoidFunction)(void);
extern PFN_vkVoidFunction vk_icdGetInstanceProcAddr(VkInstance instance, const char *pName);
extern void dijun_vk_test_bind_mock_backend(
    VkResult (*mock_create_dev)(VkPhysicalDevice, const void *, const void *, VkDevice *),
    PFN_vkVoidFunction (*mock_gdpa)(VkDevice, const char *));

#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define DIJUN_UNDER_SANITIZER 1
#endif
#endif
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#ifndef DIJUN_UNDER_SANITIZER
#define DIJUN_UNDER_SANITIZER 1
#endif
#endif

/* =========================================================================
 * 1. Signal Domain Guard Test (bionic_tp -> musl_tp -> bionic_tp)
 * ========================================================================= */
static volatile uintptr_t g_sigusr1_seen_tp = 0;
static volatile int g_sigusr1_hits = 0;
static volatile uintptr_t g_sigusr2_seen_tp = 0;
static volatile int g_sigusr2_hits = 0;

static void host_sigusr1_siginfo(int sig, siginfo_t *info, void *uctx) {
    (void)info;
    (void)uctx;
    if (sig == SIGUSR1) {
        g_sigusr1_seen_tp = dijun_tcb_read_tp();
        g_sigusr1_hits++;
    }
}

static void host_sigusr2_simple(int sig) {
    if (sig == SIGUSR2) {
        g_sigusr2_seen_tp = dijun_tcb_read_tp();
        g_sigusr2_hits++;
    }
}

#ifndef DIJUN_UNDER_SANITIZER
static sigjmp_buf g_segv_jmp;
static volatile uintptr_t g_segv_seen_tp = 0;
static void host_sigsegv_handler(int sig, siginfo_t *info, void *uctx) {
    (void)info;
    (void)uctx;
    if (sig == SIGSEGV) {
        g_segv_seen_tp = dijun_tcb_read_tp();
        siglongjmp(g_segv_jmp, 42);
    }
}
#endif

static void test_signal_domain_guard(void) {
    dijun_tcb_init_once();
    uintptr_t musl_tp = dijun_tcb_read_tp();
    uintptr_t bionic_tp = dijun_tcb_ensure_current();
    assert(musl_tp != 0 && bionic_tp != 0 && musl_tp != bionic_tp);

    struct sigaction sa1, old1, sa2, old2;
    memset(&sa1, 0, sizeof(sa1));
    sa1.sa_flags = SA_SIGINFO;
    sa1.sa_sigaction = host_sigusr1_siginfo;
    assert(sigaction(SIGUSR1, &sa1, &old1) == 0);
    assert(dijun_tcb_install_host_signal_guard_for_sig(SIGUSR1) == 1);
    /* Second install must be idempotent no-op returning 0 */
    assert(dijun_tcb_install_host_signal_guard_for_sig(SIGUSR1) == 0);

    memset(&sa2, 0, sizeof(sa2));
    sa2.sa_handler = host_sigusr2_simple;
    assert(sigaction(SIGUSR2, &sa2, &old2) == 0);
    assert(dijun_tcb_install_host_signal_guard_for_sig(SIGUSR2) == 1);

    /* Deliver both SA_SIGINFO & plain sa_handler signals WHILE TP == bionic_tp! */
    uintptr_t prev_tp = 0;
    assert(dijun_tcb_enter_bionic_c(&prev_tp) == bionic_tp);
    assert(dijun_tcb_read_tp() == bionic_tp);

    g_sigusr1_seen_tp = 0;
    g_sigusr1_hits = 0;
    assert(raise(SIGUSR1) == 0);
    assert(g_sigusr1_hits == 1);
    assert(g_sigusr1_seen_tp == musl_tp);
    assert(dijun_tcb_read_tp() == bionic_tp);

    g_sigusr2_seen_tp = 0;
    g_sigusr2_hits = 0;
    assert(raise(SIGUSR2) == 0);
    assert(g_sigusr2_hits == 1);
    assert(g_sigusr2_seen_tp == musl_tp);
    assert(dijun_tcb_read_tp() == bionic_tp);

    dijun_tcb_leave_bionic_c(prev_tp);
    assert(dijun_tcb_read_tp() == musl_tp);

    /* Fast path: signal delivered while already in musl_tp */
    g_sigusr1_seen_tp = 0;
    assert(raise(SIGUSR1) == 0);
    assert(g_sigusr1_hits == 2 && g_sigusr1_seen_tp == musl_tp);
    assert(dijun_tcb_read_tp() == musl_tp);

#ifndef DIJUN_UNDER_SANITIZER
    /* Real SIGSEGV delivery while TP == bionic_tp -> host handler sees musl_tp! */
    struct sigaction sas, olds;
    memset(&sas, 0, sizeof(sas));
    sas.sa_flags = SA_SIGINFO;
    sas.sa_sigaction = host_sigsegv_handler;
    assert(sigaction(SIGSEGV, &sas, &olds) == 0);
    assert(dijun_tcb_install_host_signal_guard_for_sig(SIGSEGV) == 1);
    g_segv_seen_tp = 0;
    if (sigsetjmp(g_segv_jmp, 1) == 0) {
        uintptr_t p2 = 0;
        (void)dijun_tcb_enter_bionic_c(&p2);
        assert(dijun_tcb_read_tp() == bionic_tp);
        raise(SIGSEGV);
        assert(0 && "unreachable after SIGSEGV");
    }
    assert(g_segv_seen_tp == musl_tp);
    assert(dijun_tcb_read_tp() == musl_tp);
    dijun_tcb_prepare_thread_exit();
    assert(sigaction(SIGSEGV, &olds, NULL) == 0);
#endif

    assert(sigaction(SIGUSR1, &old1, NULL) == 0);
    assert(sigaction(SIGUSR2, &old2, NULL) == 0);
    printf("[OK] test_signal_domain_guard (bionic_tp -> musl_tp -> bionic_tp verified)\n");
}

/* =========================================================================
 * 2. Bionic ABI Bridges (getrusage, pthread_setschedparam, getaddrinfo, FILE*)
 * ========================================================================= */
static void test_abi_bridges(void) {
    /* 2a. Symbol table completeness for all newly bridged ABI symbols */
    static const char *const k_syms[] = {
        "getrusage", "wait4", "pthread_setschedparam", "pthread_getschedparam",
        "pthread_key_create", "pthread_key_delete",
        "getaddrinfo", "freeaddrinfo",
        "fputc", "fputs", "fread", "fgets", "fclose",
        "feof", "ferror", "clearerr", "fileno", "fseek",
        "fseeko", "ftello", "getc", "fgetc", "ungetc",
        "setbuf", "__fwrite_chk", "abort"
    };
    for (size_t i = 0; i < sizeof(k_syms) / sizeof(k_syms[0]); ++i) {
        assert(dijun_bionic_libc_lookup_symbol(k_syms[i]) != NULL);
    }

    /* 2b. getrusage 144B buffer + 256B redzone canary (zero 128B musl overflow!) */
    struct {
        bionic_rusage_t ru;
        uint8_t canary[256];
    } rbuf;
    memset(&rbuf.ru, 0, sizeof(rbuf.ru));
    memset(rbuf.canary, 0xA5, sizeof(rbuf.canary));
    assert(dijun_test_bionic_getrusage(RUSAGE_SELF, &rbuf.ru) == 0);
    for (size_t i = 0; i < sizeof(rbuf.canary); ++i) {
        assert(rbuf.canary[i] == 0xA5U);
    }
    assert(dijun_test_bionic_getrusage(RUSAGE_SELF, NULL) == -1);

    /* 2b-ii. wait4 144B bionic_rusage_t + 256B redzone canary (single-threaded fork safe) */
    {
        pid_t child = fork();
        if (child == 0) {
            _exit(0);
        }
        assert(child > 0);
        struct {
            bionic_rusage_t ru;
            uint8_t canary[256];
        } wbuf;
        memset(&wbuf.ru, 0, sizeof(wbuf.ru));
        memset(wbuf.canary, 0x5A, sizeof(wbuf.canary));
        int wst = -1;
        pid_t wr = dijun_test_bionic_wait4(child, &wst, 0, &wbuf.ru);
        assert(wr == child);
        assert(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
        for (size_t i = 0; i < sizeof(wbuf.canary); ++i) {
            assert(wbuf.canary[i] == 0x5AU);
        }
    }

    /* 2c. pthread_setschedparam 4B Bionic struct */
    bionic_sched_param_t sp = { .sched_priority = 0 };
    assert(dijun_test_bionic_pthread_setschedparam(pthread_self(), SCHED_OTHER, &sp) == 0);
    assert(dijun_test_bionic_pthread_setschedparam(pthread_self(), SCHED_OTHER, NULL) == EINVAL);

    /* 2d. getaddrinfo / freeaddrinfo exact Bionic field layout (ai_canonname@24, ai_addr@32) */
    bionic_addrinfo_t hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST | AI_CANONNAME;
    bionic_addrinfo_t *res = NULL;
    assert(dijun_test_bionic_getaddrinfo("127.0.0.1", "80", &hints, &res) == 0);
    assert(res != NULL);
    assert(res->ai_family == AF_INET);
    assert(res->ai_addr != NULL && res->ai_addrlen >= sizeof(struct sockaddr_in));
    const struct sockaddr_in *sin = (const struct sockaddr_in *)res->ai_addr;
    assert(sin->sin_family == AF_INET);
    assert(ntohs(sin->sin_port) == 80);
    dijun_test_bionic_freeaddrinfo(res);

    /* 2e. FILE* translation on fake g_bionic_sF[0..2] */
    assert(dijun_test_bionic_fileno((FILE *)dijun_test_bionic_sF_slot(0)) == STDIN_FILENO);
    assert(dijun_test_bionic_fileno((FILE *)dijun_test_bionic_sF_slot(1)) == STDOUT_FILENO);
    assert(dijun_test_bionic_fileno((FILE *)dijun_test_bionic_sF_slot(2)) == STDERR_FILENO);
    assert(dijun_test_bionic_fileno(NULL) == -1);
    assert(dijun_test_bionic_fputs("", (FILE *)dijun_test_bionic_sF_slot(2)) >= 0);
    assert(dijun_test_bionic_fputs("x", NULL) == EOF);
    assert(dijun_test_bionic_fwrite_chk("abc", 1, 0, (FILE *)dijun_test_bionic_sF_slot(2), 3) == 0);
    printf("[OK] test_abi_bridges (getrusage 0-smash, sched_param, addrinfo swap, sF stdio)\n");
}

/* =========================================================================
 * 3. bionic_dlsym RTLD_NEXT & Invalid Handle Guard
 * ========================================================================= */
static void test_bionic_dlsym_guards(void) {
    assert(dijun_test_bionic_dlsym(RTLD_NEXT, "definitely_missing_sym_42") == NULL);
    assert(dijun_test_bionic_dlsym(RTLD_DEFAULT, "definitely_missing_sym_42") == NULL);
    assert(dijun_test_bionic_dlsym((void *)(uintptr_t)0xdeadbeef00ULL, "foo") == NULL);
    const char *err = dijun_test_bionic_dlerror();
    assert(err != NULL && strstr(err, "foo") != NULL);
    printf("[OK] test_bionic_dlsym_guards (RTLD_NEXT & bogus handle fail-closed, 0 SIGSEGV)\n");
}

/* =========================================================================
 * 4. bionic_thread_trampoline & TCB Map Tombstone Reclamation Under Churn
 * ========================================================================= */
static void *churn_worker(void *arg) {
    uintptr_t idx = (uintptr_t)arg;
    assert(dijun_tcb_read_tp() == dijun_tcb_ensure_current());
    if ((idx & 1U) != 0U) {
        dijun_test_bionic_pthread_exit((void *)(idx + 1U));
    }
    return (void *)(idx + 1U);
}

static void test_tcb_churn_and_thread_exit(void) {
    uintptr_t main_bionic = dijun_tcb_ensure_current();
    assert(main_bionic != 0);
#ifdef DIJUN_UNDER_SANITIZER
    const size_t n_threads = 256U;
#else
    const size_t n_threads = 2500U;
#endif
    for (size_t i = 0; i < n_threads; ++i) {
        pthread_t th;
        assert(dijun_test_bionic_pthread_create(&th, NULL, churn_worker, (void *)(uintptr_t)(i + 1U)) == 0);
        void *rv = NULL;
        assert(pthread_join(th, &rv) == 0);
        assert((uintptr_t)rv == i + 2U);
    }
    size_t tombs = dijun_tcb_tombstone_count_for_test();
    assert(tombs <= 16U);
    assert(dijun_tcb_ensure_current() == main_bionic);
    printf("[OK] test_tcb_churn_and_thread_exit (threads=%zu, tombstones=%zu)\n", n_threads, tombs);
}

/* =========================================================================
 * 5. VK_EXT_FENCE_HANDLE_SYNC_FD (0x08) & Concurrent Multi-Thread Stress
 * ========================================================================= */
typedef struct mock_import_fence_info {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    uint64_t fence;
    uint32_t flags;
    int32_t handleType;
    int32_t fd;
    uint32_t pad1;
} mock_import_fence_info_t;

static int g_mock_fence_received_fd = -999;
static int g_mock_fence_calls = 0;

static VkResult mock_vk_import_fence_fd(VkDevice dev, const mock_import_fence_info_t *info) {
    (void)dev;
    g_mock_fence_calls++;
    g_mock_fence_received_fd = info ? info->fd : -1;
    if (info && info->fd >= 0) {
        close(info->fd);
    }
    return 0;
}

static VkResult mock_vk_create_dev(VkPhysicalDevice pd, const void *ci, const void *alloc, VkDevice *out_dev) {
    (void)pd; (void)ci; (void)alloc;
    *out_dev = (VkDevice)(uintptr_t)0x564B4401ULL;
    return 0;
}

static PFN_vkVoidFunction mock_vk_gdpa(VkDevice dev, const char *name) {
    (void)dev;
    if (name && strcmp(name, "vkImportFenceFdKHR") == 0) {
        return (PFN_vkVoidFunction)mock_vk_import_fence_fd;
    }
    return NULL;
}

static bionic_pthread_mutex_t g_shared_bionic_mtx;
static int g_shared_counter = 0;

static void *mt_stress_worker(void *arg) {
    (void)arg;
    for (int i = 0; i < 64; ++i) {
        uintptr_t prev_tp = 0;
        (void)dijun_tcb_enter_bionic_c(&prev_tp);
        assert(dijun_test_bionic_mutex_lock(&g_shared_bionic_mtx) == 0);
        g_shared_counter++;
        assert(dijun_test_bionic_mutex_unlock(&g_shared_bionic_mtx) == 0);
        dijun_tcb_leave_bionic_c(prev_tp);

        /* Concurrent Vulkan proc-addr resolution */
        PFN_vkVoidFunction p = vk_icdGetInstanceProcAddr(NULL, "vkImportFenceFdKHR");
        assert(p != NULL);
    }
    return NULL;
}

static void test_vk_fence_and_concurrent_stress(void) {
    dijun_vk_test_bind_mock_backend(mock_vk_create_dev, mock_vk_gdpa);
    typedef VkResult (*pfn_cd)(VkPhysicalDevice, const void *, const void *, VkDevice *);
    typedef VkResult (*pfn_if)(VkDevice, const mock_import_fence_info_t *);
    pfn_cd fn_cd = (pfn_cd)vk_icdGetInstanceProcAddr(NULL, "vkCreateDevice");
    pfn_if fn_if = (pfn_if)vk_icdGetInstanceProcAddr(NULL, "vkImportFenceFdKHR");
    assert(fn_cd && fn_if);

    struct {
        int32_t sType; uint32_t pad0; const void *pNext; uint32_t flags;
        uint32_t qcnt; const void *qci; uint32_t lcnt; const char *const *ln;
        uint32_t ecnt; const char *const *en; const void *feat;
    } dci;
    memset(&dci, 0, sizeof(dci));
    VkDevice dev = NULL;
    assert(fn_cd((VkPhysicalDevice)(uintptr_t)1, &dci, NULL, &dev) == 0 && dev != NULL);

    /* Pass a regular pipe fd with VK_EXT_FENCE_HANDLE_SYNC_FD (0x08):
     * sanitizer must detect non-sync_file fd, close it, and pass fd=-1 cleanly! */
    int pfd[2] = {-1, -1};
    assert(pipe(pfd) == 0);
    g_mock_fence_received_fd = -999;
    g_mock_fence_calls = 0;
    mock_import_fence_info_t fi;
    memset(&fi, 0, sizeof(fi));
    fi.sType = 1000115000;
    fi.fence = 1;
    fi.handleType = 0x08; /* VK_EXTERNAL_FENCE_HANDLE_TYPE_SYNC_FD_BIT */
    fi.fd = pfd[0];
    assert(fn_if(dev, &fi) == 0);
    assert(g_mock_fence_calls == 1);
    assert(g_mock_fence_received_fd == -1);
    close(pfd[1]);

    /* 8-thread concurrent lazy bionic mutex + TCB + Vulkan ICD stress */
    memset(&g_shared_bionic_mtx, 0, sizeof(g_shared_bionic_mtx));
    g_shared_counter = 0;
    pthread_t th[8];
    for (int i = 0; i < 8; ++i) {
        assert(pthread_create(&th[i], NULL, mt_stress_worker, NULL) == 0);
    }
    for (int i = 0; i < 8; ++i) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    assert(g_shared_counter == 8 * 64);
    assert(dijun_test_bionic_mutex_destroy(&g_shared_bionic_mtx) == 0);
    dijun_vk_test_bind_mock_backend(NULL, NULL);
    printf("[OK] test_vk_fence_and_concurrent_stress (fence_sync_fd=0x08 sanitized, 8-thread 0 races)\n");
}

/* =========================================================================
 * 6. /vendor/lib64/mali_hybris/bionic/ Isolation Priority & Musl Rejection
 * ========================================================================= */
static void write_bytes(const char *path, const uint8_t *buf, size_t n) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    assert(write(fd, buf, n) == (ssize_t)n);
    close(fd);
}

static void test_bionic_subdir_isolation(void) {
    char tpl[] = "/tmp/dijun_bionic_iso_XXXXXX";
    char *vroot = mkdtemp(tpl);
    assert(vroot != NULL);

    char d_hyb[512], d_bio[512], d_os4[512];
    snprintf(d_hyb, sizeof(d_hyb), "%s/mali_hybris", vroot);
    snprintf(d_bio, sizeof(d_bio), "%s/mali_hybris/bionic", vroot);
    snprintf(d_os4, sizeof(d_os4), "%s/mali_hybris/os4_lib64", vroot);
    assert(mkdir(d_hyb, 0755) == 0 && mkdir(d_bio, 0755) == 0 && mkdir(d_os4, 0755) == 0);

    uint8_t elf_bionic[128] = { 0x7f, 'E', 'L', 'F', 2, 1, 1, 0 };
    memcpy(elf_bionic + 64, "Android\0libc.so\0", 16);
    uint8_t elf_musl[128] = { 0x7f, 'E', 'L', 'F', 2, 1, 1, 0 };
    memcpy(elf_musl + 64, "ld-musl-aarch64.so.1\0", 21);

    char p_bio_z[512], p_bio_cpp[512], p_bio_shim[512], p_bio_mali[512];
    char p_os4_cpp[512], p_hyb_musl_cpp[512];
    snprintf(p_bio_z, sizeof(p_bio_z), "%s/libz.so", d_bio);
    snprintf(p_bio_cpp, sizeof(p_bio_cpp), "%s/libc++.so", d_bio);
    snprintf(p_bio_shim, sizeof(p_bio_shim), "%s/libdijun_mali_bionic_shim.so", d_bio);
    snprintf(p_bio_mali, sizeof(p_bio_mali), "%s/libGLES_mali.so", d_bio);
    snprintf(p_os4_cpp, sizeof(p_os4_cpp), "%s/libc++.so", d_os4);
    snprintf(p_hyb_musl_cpp, sizeof(p_hyb_musl_cpp), "%s/libc++.so", d_hyb);

    write_bytes(p_bio_z, elf_bionic, sizeof(elf_bionic));
    write_bytes(p_bio_cpp, elf_bionic, sizeof(elf_bionic));
    write_bytes(p_bio_shim, elf_bionic, sizeof(elf_bionic));
    write_bytes(p_bio_mali, elf_bionic, sizeof(elf_bionic));
    write_bytes(p_os4_cpp, elf_bionic, sizeof(elf_bionic));
    write_bytes(p_hyb_musl_cpp, elf_musl, sizeof(elf_musl));

    setenv("DIJUN_MALI_VENDOR_DIR", vroot, 1);
    char rz[512], rcpp[512], rshim[512], rmali[512];
    dijun_mali_resolve_vendor_dep_paths(rz, sizeof(rz), rcpp, sizeof(rcpp),
                                        rshim, sizeof(rshim), rmali, sizeof(rmali));
    assert(strcmp(rz, p_bio_z) == 0);
    assert(strcmp(rcpp, p_bio_cpp) == 0);
    assert(strcmp(rshim, p_bio_shim) == 0);
    assert(strcmp(rmali, p_bio_mali) == 0);

    /* Remove bionic & os4 libc++.so -> musl libc++.so in mali_hybris/ MUST be rejected! */
    assert(unlink(p_bio_cpp) == 0 && unlink(p_os4_cpp) == 0);
    dijun_mali_resolve_vendor_dep_paths(rz, sizeof(rz), rcpp, sizeof(rcpp),
                                        rshim, sizeof(rshim), rmali, sizeof(rmali));
    assert(strcmp(rcpp, p_hyb_musl_cpp) != 0);

    unsetenv("DIJUN_MALI_VENDOR_DIR");
    unlink(p_bio_z);
    unlink(p_bio_shim);
    unlink(p_bio_mali);
    unlink(p_hyb_musl_cpp);
    rmdir(d_os4);
    rmdir(d_bio);
    rmdir(d_hyb);
    rmdir(vroot);
    printf("[OK] test_bionic_subdir_isolation (mali_hybris/bionic/ primary + musl rejected)\n");
}

/* =========================================================================
 * 7. Deferred TCB Teardown vs Bionic pthread_key_t Destructors (No UAF!)
 *    + bionic_sigaction oldact preservation & signal guard retention
 * ========================================================================= */
typedef struct key_dtor_probe {
    uintptr_t orig_bionic_tp;
    void     *expected_gl_slot;
    uint32_t  key_id;
    int       rearm_once;
    int       calls;
    int       ok;
} key_dtor_probe_t;

static void bionic_key_probe_dtor(void *val) {
    key_dtor_probe_t *p = (key_dtor_probe_t *)val;
    if (!p) return;
    uintptr_t tp_now = dijun_tcb_read_tp();
    dijun_bionic_tcb_t *tcb = (dijun_bionic_tcb_t *)tp_now;
    int matched = (tp_now == p->orig_bionic_tp &&
                   tcb != NULL &&
                   tcb->magic == DIJUN_TCB_MAGIC &&
                   tcb->slots[DIJUN_BIONIC_SLOT_OPENGL] == p->expected_gl_slot);
    if (!matched) {
        p->ok = 0;
    }
    p->calls++;
    if (p->rearm_once && p->calls == 1) {
        /* Re-arm once to verify pass-2 Bionic dtor STILL sees original intact TCB */
        (void)pthread_setspecific((pthread_key_t)p->key_id, p);
    }
}

static void *bionic_key_dtor_worker(void *arg) {
    key_dtor_probe_t *p = (key_dtor_probe_t *)arg;
    uintptr_t btp = dijun_tcb_ensure_current();
    assert(btp != 0);
    dijun_bionic_tcb_t *tcb = (dijun_bionic_tcb_t *)btp;
    tcb->slots[DIJUN_BIONIC_SLOT_OPENGL] = p->expected_gl_slot;
    p->orig_bionic_tp = btp;
    assert(pthread_setspecific((pthread_key_t)p->key_id, p) == 0);
    return NULL;
}

static volatile int g_bsig_a_hits = 0;
static volatile int g_bsig_b_hits = 0;
static void bionic_sig_handler_a(int sig) { if (sig == SIGUSR1) g_bsig_a_hits++; }
static void bionic_sig_handler_b(int sig) { if (sig == SIGUSR1) g_bsig_b_hits++; }

static void test_bionic_key_dtor_and_sigaction_oldact(void) {
    /* 7a. Bionic key created AFTER dijun_tcb_init_once() -> key > g_tcb_key.
     * Verify BOTH single-pass and 2-pass re-arming destructors see the ORIGINAL
     * intact bionic_tp + slots[OPENGL] (zero premature free, zero TCB re-alloc, 0 leaks). */
    dijun_tcb_init_once();
    (void)dijun_tcb_ensure_current();
    size_t base_active = dijun_tcb_active_count();

    uint32_t bkey = 0;
    assert(dijun_test_bionic_pthread_key_create(&bkey, bionic_key_probe_dtor) == 0);

    for (int rearm = 0; rearm <= 1; ++rearm) {
        key_dtor_probe_t probe;
        memset(&probe, 0, sizeof(probe));
        probe.expected_gl_slot = (void *)(uintptr_t)(0x12345670ULL + (uintptr_t)rearm);
        probe.key_id = bkey;
        probe.rearm_once = rearm;
        probe.ok = 1;

        pthread_t th;
        assert(pthread_create(&th, NULL, bionic_key_dtor_worker, &probe) == 0);
        assert(pthread_join(th, NULL) == 0);
        assert(probe.ok == 1);
        assert(probe.calls == (rearm ? 2 : 1));
    }
    assert(dijun_tcb_active_count() == base_active);
    assert(dijun_test_bionic_pthread_key_delete(bkey) == 0);

    /* 7b. bionic_sigaction must return PREVIOUS Bionic handler in oldact (not newly written)
     * and keep working when signal fires inside bionic_tp. */
    bionic_sigaction_t a1, a2, dfl, o1, o2, orig;
    memset(&a1, 0, sizeof(a1));
    memset(&a2, 0, sizeof(a2));
    memset(&dfl, 0, sizeof(dfl));
    a1.b_handler = bionic_sig_handler_a;
    a2.b_handler = bionic_sig_handler_b;
    dfl.b_handler = SIG_DFL;

    assert(dijun_test_bionic_sigaction(SIGUSR1, &a1, &orig) == 0);
    assert(dijun_test_bionic_sigaction(SIGUSR1, &a2, &o1) == 0);
    assert(o1.b_handler == bionic_sig_handler_a);

    g_bsig_b_hits = 0;
    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_bionic_c(&prev_tp);
    assert(raise(SIGUSR1) == 0);
    dijun_tcb_leave_bionic_c(prev_tp);
    assert(g_bsig_b_hits == 1);

    assert(dijun_test_bionic_sigaction(SIGUSR1, &dfl, &o2) == 0);
    assert(o2.b_handler == bionic_sig_handler_b);
    assert(dijun_test_bionic_sigaction(SIGUSR1, &orig, NULL) == 0);

    printf("[OK] test_bionic_key_dtor_and_sigaction_oldact (deferred TCB dtor 1+2 pass 0-UAF, oldact exact)\n");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    /* Run test_abi_bridges first (single-threaded) so fork() in wait4 test is TSan-clean */
    test_abi_bridges();
    test_signal_domain_guard();
    test_bionic_dlsym_guards();
    test_bionic_key_dtor_and_sigaction_oldact();
    test_tcb_churn_and_thread_exit();
    test_vk_fence_and_concurrent_stress();
    test_bionic_subdir_isolation();
    printf("TEST_WGM_CRASH_AND_ABI_FIXES=PASS\n");
    return 0;
}
