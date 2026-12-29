/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_BIONIC_LOADER_H
#define DIJUN_BIONIC_LOADER_H

#include <stddef.h>
#include <stdint.h>
#include "dijun_tcb.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_LOADER_MAX_DSOS      16U
#define DIJUN_LOADER_MAX_UNRES     256U

typedef struct dijun_symbol_override {
    const char *name;
    void       *addr;
} dijun_symbol_override_t;

typedef struct dijun_closure_stats {
    uint32_t dso_count;
    uint32_t tls_module_count;
    uint64_t relr_relocs;
    uint64_t android_rela_relocs;
    uint64_t rela_relocs;
    uint64_t jmp_relocs;
    uint64_t tlsdesc_relocs;
    uint64_t relative_relocs;
    uint64_t abs64_relocs;
    uint64_t glob_dat_relocs;
    uint64_t unknown_relocs;
    uint32_t total_imports;
    uint32_t resolved_override;
    uint32_t resolved_internal_bionic;
    uint32_t resolved_host_musl;
    uint32_t resolved_weak_null;
    uint32_t unresolved_strong;
    char     unresolved_names[DIJUN_LOADER_MAX_UNRES][128];
} dijun_closure_stats_t;

typedef struct dijun_bionic_namespace dijun_bionic_namespace_t;
typedef struct dijun_bionic_dso dijun_bionic_dso_t;

typedef void *(*dijun_sym_resolver_fn)(const char *name, void *user);

dijun_bionic_namespace_t *dijun_bionic_ns_create(dijun_sym_resolver_fn external_resolver,
                                                 void *resolver_user,
                                                 int wrap_host_trampolines);
void dijun_bionic_ns_destroy(dijun_bionic_namespace_t *ns);

/* Live load ELF64 AArch64 ET_DYN into isolated memory. */
dijun_bionic_dso_t *dijun_bionic_ns_load_live(dijun_bionic_namespace_t *ns,
                                              const char *path,
                                              char *err_buf,
                                              size_t err_cap);

/* Two-phase batch live load of multiple ELF64 AArch64 ET_DYN libraries under ns->lock:
 * Phase 1 maps & registers all DSOs into ns->dsos[] so cyclic strong symbols resolve;
 * Phase 2 applies all relocations (RELR/ANDROID_RELR/ANDROID_RELA/RELA/JMPREL) & RELRO;
 * Phase 3 runs DT_INIT / DT_INIT_ARRAY in order inside active Bionic TCB context. */
int dijun_bionic_ns_load_live_batch(dijun_bionic_namespace_t *ns,
                                    const char *const *paths,
                                    size_t count,
                                    dijun_bionic_dso_t **out_dsos,
                                    char *err_buf,
                                    size_t err_cap);

/* Look up symbol inside isolated Bionic namespace (optionally wrap in Host->Bionic trampoline). */
void *dijun_bionic_ns_dlsym_raw(dijun_bionic_namespace_t *ns,
                                dijun_bionic_dso_t *opt_dso,
                                const char *name);
void *dijun_bionic_ns_dlsym_wrapped(dijun_bionic_namespace_t *ns,
                                    dijun_bionic_dso_t *opt_dso,
                                    const char *name);

/* Pure ELF64 parsing & full closure audit usable on both x86_64 host and ARM64 target.
 * Runs DT_RELR, DT_ANDROID_RELA (APS2), DT_RELA, DT_JMPREL validation + 100% symbol closure
 * against internal Bionic DSOs, custom bridge resolver, and optional host export set. */
int dijun_loader_audit_elf_closure(const char **dso_paths,
                                   size_t dso_count,
                                   dijun_sym_resolver_fn bridge_resolver,
                                   dijun_sym_resolver_fn host_resolver,
                                   void *resolver_user,
                                   dijun_closure_stats_t *out_stats,
                                   char *err_buf,
                                   size_t err_cap);

/* Query parsed DT_SONAME / base / tls metadata */
const char *dijun_bionic_dso_soname(const dijun_bionic_dso_t *dso);
uintptr_t dijun_bionic_dso_base(const dijun_bionic_dso_t *dso);
dijun_bionic_dso_t *dijun_bionic_ns_find_by_name(dijun_bionic_namespace_t *ns, const char *name);
int dijun_bionic_ns_contains_dso(dijun_bionic_namespace_t *ns, const void *cand);

/* Active namespace registry for isolated dlopen/dlsym/dl_iterate_phdr callbacks */
void dijun_bionic_ns_set_active(dijun_bionic_namespace_t *ns);
dijun_bionic_namespace_t *dijun_bionic_ns_get_active(void);

/* Fill dl_phdr_info-compatible callback across loaded Bionic DSOs */
int dijun_bionic_ns_iterate_phdr(int (*cb)(void *info, size_t size, void *data), void *data);
int dijun_bionic_ns_dladdr(const void *addr, void *dlinfo_out);

/* Process-wide singleton runtime loading libz -> libc++ -> bionic_shim -> libGLES_mali */
typedef struct dijun_mali_runtime {
    dijun_bionic_namespace_t *ns;
    dijun_bionic_dso_t       *mali_dso;
    int                       initialized;
    char                      last_err[256];
} dijun_mali_runtime_t;

dijun_mali_runtime_t *dijun_mali_runtime_acquire(char *err_buf, size_t err_cap);
void dijun_mali_runtime_release(void);
void dijun_bionic_set_noexec_prefix_for_test(const char *prefix);

/* Preflight check matching OS4 libGLES_mali.so::0x1e94b0c (MALI_DEVICE_INFO):
 * verifies at least one character device /dev/mali0..9 exists and is R/W accessible
 * so absent /dev/mali0 fails closed instead of triggering SIGSEGV@0x0 at 0xf38a5c. */
int dijun_mali_devnode_preflight(char *err_buf, size_t err_cap);
#if !defined(__aarch64__)
typedef int (*dijun_mali_dev_probe_fn)(const char *path, uint32_t *out_mode, int *out_rw_errno);
void dijun_mali_test_set_devnode_policy(int enforce,
                                        const char *opt_dev_dir,
                                        dijun_mali_dev_probe_fn opt_probe);
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_BIONIC_LOADER_H */
