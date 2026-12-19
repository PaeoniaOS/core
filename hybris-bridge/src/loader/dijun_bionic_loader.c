/* SPDX-License-Identifier: Apache-2.0 */
#include "dijun_bionic_loader.h"

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *g_noexec_prefix_for_test = NULL;

void dijun_bionic_set_noexec_prefix_for_test(const char *prefix) {
    __atomic_store_n(&g_noexec_prefix_for_test, prefix, __ATOMIC_RELEASE);
}

static int dijun_loader_matches_noexec_prefix(const char *path) {
    const char *pfx = __atomic_load_n(&g_noexec_prefix_for_test, __ATOMIC_ACQUIRE);
    if (!pfx || !pfx[0] || !path) return 0;
    size_t n = strlen(pfx);
    return (strncmp(path, pfx, n) == 0) ? 1 : 0;
}

#ifndef DT_RELR
#define DT_RELR 36
#endif
#ifndef DT_RELRSZ
#define DT_RELRSZ 35
#endif
#ifndef DT_RELRENT
#define DT_RELRENT 37
#endif
#ifndef DT_ANDROID_RELR
#define DT_ANDROID_RELR 0x6fffe000
#endif
#ifndef DT_ANDROID_RELRSZ
#define DT_ANDROID_RELRSZ 0x6fffe001
#endif
#ifndef DT_ANDROID_RELRENT
#define DT_ANDROID_RELRENT 0x6fffe003
#endif
#ifndef DT_ANDROID_RELA
#define DT_ANDROID_RELA 0x60000011
#endif
#ifndef DT_ANDROID_RELASZ
#define DT_ANDROID_RELASZ 0x60000012
#endif
#ifndef DF_SYMBOLIC
#define DF_SYMBOLIC 0x00000002
#endif
#ifndef DF_1_NOW
#define DF_1_NOW 0x00000001
#endif

#ifndef R_AARCH64_NONE
#define R_AARCH64_NONE 0
#endif
#ifndef R_AARCH64_ABS64
#define R_AARCH64_ABS64 257
#endif
#ifndef R_AARCH64_COPY
#define R_AARCH64_COPY 1024
#endif
#ifndef R_AARCH64_GLOB_DAT
#define R_AARCH64_GLOB_DAT 1025
#endif
#ifndef R_AARCH64_JUMP_SLOT
#define R_AARCH64_JUMP_SLOT 1026
#endif
#ifndef R_AARCH64_RELATIVE
#define R_AARCH64_RELATIVE 1027
#endif
#ifndef R_AARCH64_TLSDESC
#define R_AARCH64_TLSDESC 1031
#endif

#define APS2_GROUPED_BY_INFO         (1U << 0)
#define APS2_GROUPED_BY_OFFSET_DELTA (1U << 1)
#define APS2_GROUPED_BY_ADDEND       (1U << 2)
#define APS2_GROUP_HAS_ADDEND        (1U << 3)

struct dijun_bionic_dso {
    char             soname[128];
    char             path[512];
    int              audit_only;
    uint32_t         mod_id;
    uint8_t         *file_buf;
    size_t           file_size;

    void            *map_base;
    size_t           map_span;
    uintptr_t        load_bias;
    uintptr_t        min_vaddr;

    const Elf64_Phdr *phdrs;
    Elf64_Phdr       *phdrs_owned;
    uint16_t          phnum;

    uintptr_t        relro_start;
    uintptr_t        relro_end;
    int              has_relro;

    const void      *tls_init_img;
    size_t           tls_filesz;
    size_t           tls_memsz;
    size_t           tls_align;
    int              has_tls;

    const Elf64_Dyn *dyn;
    size_t           dyn_count;
    uint32_t         dt_flags;

    const Elf64_Sym *dynsym;
    size_t           dynsym_count;
    const char      *dynstr;
    size_t           dynstr_sz;

    const uint32_t  *gnu_hash;
    uint32_t         gnu_nbuckets;
    uint32_t         gnu_symoffset;
    uint32_t         gnu_bloom_size;
    uint32_t         gnu_bloom_shift;
    const uint64_t  *gnu_bloom;
    const uint32_t  *gnu_buckets;
    const uint32_t  *gnu_chain;

    const uint32_t  *elf_hash;

    const uint64_t  *relr;
    size_t           relr_sz;

    const uint8_t   *android_rela;
    size_t           android_rela_sz;

    const Elf64_Rela *rela;
    size_t           rela_sz;

    const Elf64_Rela *jmprel;
    size_t           jmprel_sz;

    uintptr_t        init_func;
    const uintptr_t *init_array;
    size_t           init_array_cnt;
    uintptr_t        fini_func;
    const uintptr_t *fini_array;
    size_t           fini_array_cnt;

    dijun_tlsdesc_arg_t *tls_args;
    size_t               tls_args_cap;
    size_t               tls_args_used;

    int              init_called;
};

struct dijun_bionic_namespace {
    dijun_bionic_dso_t   *dsos[DIJUN_LOADER_MAX_DSOS];
    size_t                count;
    uint32_t              next_tls_mod_id;
    dijun_sym_resolver_fn external_resolver;
    void                 *resolver_user;
    int                   wrap_host_trampolines;
    pthread_mutex_t       lock;
};

static dijun_bionic_namespace_t *g_active_ns = NULL;

static void set_err(char *buf, size_t cap, const char *msg) {
    if (buf && cap > 0) {
        snprintf(buf, cap, "%s", msg ? msg : "unknown error");
    }
}

static size_t page_size_align_down(size_t v, size_t pgsz) {
    return v & ~(pgsz - 1U);
}

static size_t page_size_align_up(size_t v, size_t pgsz) {
    return (v + pgsz - 1U) & ~(pgsz - 1U);
}

static const void *dso_va_to_ptr(const dijun_bionic_dso_t *d, uintptr_t vaddr) {
    if (!d->audit_only) {
        return (const void *)(d->load_bias + vaddr);
    }
    for (uint16_t i = 0; i < d->phnum; ++i) {
        const Elf64_Phdr *ph = &d->phdrs[i];
        if (ph->p_type == PT_LOAD && vaddr >= ph->p_vaddr && vaddr < ph->p_vaddr + ph->p_filesz) {
            size_t foff = (size_t)(ph->p_offset + (vaddr - ph->p_vaddr));
            if (foff < d->file_size) {
                return d->file_buf + foff;
            }
        }
    }
    return NULL;
}

static uint32_t gnu_hash_name(const char *s) {
    uint32_t h = 5381U;
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        h = (h << 5) + h + *p;
    }
    return h;
}

static uint32_t elf_hash_name(const char *s) {
    uint32_t h = 0, g = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        h = (h << 4) + *p;
        g = h & 0xf0000000U;
        if (g) {
            h ^= (g >> 24);
        }
        h &= ~g;
    }
    return h;
}

static void *dso_lookup_defined(const dijun_bionic_dso_t *d, const char *name, int *out_is_func) {
    if (!d || !d->dynsym || !d->dynstr || !name) {
        return NULL;
    }
    if (d->gnu_hash && d->gnu_nbuckets > 0) {
        uint32_t h = gnu_hash_name(name);
        uint32_t word_idx = (h / 64U) % d->gnu_bloom_size;
        uint64_t bloom_word = d->gnu_bloom[word_idx];
        uint64_t mask = (1ULL << (h & 63U)) | (1ULL << ((h >> d->gnu_bloom_shift) & 63U));
        if ((bloom_word & mask) != mask) {
            return NULL;
        }
        uint32_t symidx = d->gnu_buckets[h % d->gnu_nbuckets];
        if (symidx >= d->gnu_symoffset) {
            uint32_t h1 = h | 1U;
            while (symidx < d->dynsym_count) {
                const uint32_t chain_val = d->gnu_chain[symidx - d->gnu_symoffset];
                if ((chain_val | 1U) == h1) {
                    const Elf64_Sym *sym = &d->dynsym[symidx];
                    if (sym->st_name < d->dynstr_sz && sym->st_shndx != SHN_UNDEF) {
                        const char *sname = d->dynstr + sym->st_name;
                        if (strcmp(sname, name) == 0) {
                            uint8_t stype = ELF64_ST_TYPE(sym->st_info);
                            if (out_is_func) {
                                *out_is_func = (stype == STT_FUNC);
                            }
                            return (void *)(uintptr_t)(d->audit_only
                                ? (0x70000000ULL + ((uintptr_t)d->mod_id << 32) + sym->st_value)
                                : (d->load_bias + sym->st_value));
                        }
                    }
                }
                if (chain_val & 1U) {
                    break;
                }
                symidx++;
            }
        }
        return NULL;
    }

    if (d->elf_hash) {
        uint32_t nbuckets = d->elf_hash[0];
        uint32_t nchains = d->elf_hash[1];
        if (nbuckets > 0) {
            const uint32_t *buckets = &d->elf_hash[2];
            const uint32_t *chains = &d->elf_hash[2U + nbuckets];
            uint32_t h = elf_hash_name(name);
            for (uint32_t i = buckets[h % nbuckets]; i != 0 && i < nchains && i < d->dynsym_count; i = chains[i]) {
                const Elf64_Sym *sym = &d->dynsym[i];
                if (sym->st_name < d->dynstr_sz && sym->st_shndx != SHN_UNDEF) {
                    if (strcmp(d->dynstr + sym->st_name, name) == 0) {
                        uint8_t stype = ELF64_ST_TYPE(sym->st_info);
                        if (out_is_func) {
                            *out_is_func = (stype == STT_FUNC);
                        }
                        return (void *)(uintptr_t)(d->audit_only
                            ? (0x70000000ULL + ((uintptr_t)d->mod_id << 32) + sym->st_value)
                            : (d->load_bias + sym->st_value));
                    }
                }
            }
        }
        return NULL;
    }

    for (size_t i = 1; i < d->dynsym_count; ++i) {
        const Elf64_Sym *sym = &d->dynsym[i];
        if (sym->st_shndx != SHN_UNDEF && sym->st_name < d->dynstr_sz) {
            if (strcmp(d->dynstr + sym->st_name, name) == 0) {
                uint8_t stype = ELF64_ST_TYPE(sym->st_info);
                if (out_is_func) {
                    *out_is_func = (stype == STT_FUNC);
                }
                return (void *)(uintptr_t)(d->audit_only
                    ? (0x70000000ULL + ((uintptr_t)d->mod_id << 32) + sym->st_value)
                    : (d->load_bias + sym->st_value));
            }
        }
    }
    return NULL;
}

static void ns_tls_template_provider(uint32_t mod_id,
                                     const void **out_init_img,
                                     size_t *out_filesz,
                                     size_t *out_memsz,
                                     size_t *out_align) {
    dijun_bionic_namespace_t *ns = __atomic_load_n(&g_active_ns, __ATOMIC_ACQUIRE);
    if (!ns) {
        return;
    }
    size_t cnt = __atomic_load_n(&ns->count, __ATOMIC_ACQUIRE);
    for (size_t i = 0; i < cnt && i < DIJUN_LOADER_MAX_DSOS; ++i) {
        dijun_bionic_dso_t *d = __atomic_load_n(&ns->dsos[i], __ATOMIC_ACQUIRE);
        if (d && d->has_tls && d->mod_id == mod_id) {
            *out_init_img = d->tls_init_img;
            *out_filesz = d->tls_filesz;
            *out_memsz = d->tls_memsz;
            *out_align = d->tls_align;
            return;
        }
    }
}

dijun_bionic_namespace_t *dijun_bionic_ns_create(dijun_sym_resolver_fn external_resolver,
                                                 void *resolver_user,
                                                 int wrap_host_trampolines) {
    dijun_tcb_init_once();
    dijun_bionic_namespace_t *ns = (dijun_bionic_namespace_t *)calloc(1, sizeof(*ns));
    if (!ns) {
        return NULL;
    }
    pthread_mutex_init(&ns->lock, NULL);
    ns->external_resolver = external_resolver;
    ns->resolver_user = resolver_user;
    ns->wrap_host_trampolines = wrap_host_trampolines;
    if (!__atomic_load_n(&g_active_ns, __ATOMIC_RELAXED)) {
        dijun_bionic_ns_set_active(ns);
    }
    dijun_tcb_register_tls_provider(ns_tls_template_provider);
    return ns;
}

void dijun_bionic_ns_set_active(dijun_bionic_namespace_t *ns) {
    __atomic_store_n(&g_active_ns, ns, __ATOMIC_RELEASE);
}

dijun_bionic_namespace_t *dijun_bionic_ns_get_active(void) {
    return __atomic_load_n(&g_active_ns, __ATOMIC_ACQUIRE);
}

static void destroy_dso(dijun_bionic_dso_t *d) {
    if (!d) {
        return;
    }
    if (!d->audit_only && d->init_called) {
        uintptr_t prev_tp = 0;
        (void)dijun_tcb_enter_bionic_c(&prev_tp);
        if (d->fini_array && d->fini_array_cnt > 0) {
            for (size_t i = d->fini_array_cnt; i > 0; --i) {
                uintptr_t fn_addr = d->fini_array[i - 1];
                if (fn_addr && fn_addr != (uintptr_t)-1) {
                    void (*fn)(void) = (void (*)(void))fn_addr;
                    fn();
                }
            }
        }
        if (d->fini_func) {
            void (*fn)(void) = (void (*)(void))d->fini_func;
            fn();
        }
        dijun_tcb_leave_bionic_c(prev_tp);
    }
    if (d->map_base && d->map_span > 0) {
        munmap(d->map_base, d->map_span);
    }
    free(d->phdrs_owned);
    free(d->tls_args);
    free(d->file_buf);
    free(d);
}

void dijun_bionic_ns_destroy(dijun_bionic_namespace_t *ns) {
    if (!ns) {
        return;
    }
    if (__atomic_load_n(&g_active_ns, __ATOMIC_ACQUIRE) == ns) {
        __atomic_store_n(&g_active_ns, NULL, __ATOMIC_RELEASE);
    }
    for (size_t i = ns->count; i > 0; --i) {
        destroy_dso(ns->dsos[i - 1]);
        ns->dsos[i - 1] = NULL;
    }
    pthread_mutex_destroy(&ns->lock);
    free(ns);
}

static int sleb128_read(const uint8_t **cursor, const uint8_t *end, int64_t *out_val) {
    int64_t result = 0;
    uint32_t shift = 0;
    uint8_t byte = 0;
    const uint8_t *p = *cursor;
    while (p < end) {
        byte = *p++;
        result |= ((int64_t)(byte & 0x7fU)) << shift;
        shift += 7U;
        if ((byte & 0x80U) == 0) {
            if (shift < 64U && (byte & 0x40U) != 0) {
                result |= (~0LL) << shift;
            }
            *cursor = p;
            *out_val = result;
            return 0;
        }
        if (shift >= 64U) {
            return -1;
        }
    }
    return -1;
}

typedef struct resolved_sym {
    void *addr;
    int   origin; /* 0=none, 1=override, 2=internal, 3=host, 4=weak_null */
    int   is_func;
} resolved_sym_t;

static int is_known_data_symbol(const char *name) {
    return strcmp(name, "stdin") == 0 ||
           strcmp(name, "stdout") == 0 ||
           strcmp(name, "stderr") == 0 ||
           strcmp(name, "environ") == 0 ||
           strcmp(name, "optarg") == 0 ||
           strcmp(name, "optind") == 0 ||
           strcmp(name, "opterr") == 0 ||
           strcmp(name, "optopt") == 0 ||
           strcmp(name, "tzname") == 0 ||
           strcmp(name, "timezone") == 0 ||
           strcmp(name, "daylight") == 0 ||
           strcmp(name, "__sF") == 0 ||
           strcmp(name, "__progname") == 0 ||
           strcmp(name, "ANDROID_HAL_MAPPER_VERSION") == 0;
}

static resolved_sym_t ns_resolve_symbol(dijun_bionic_namespace_t *ns,
                                        dijun_bionic_dso_t *self,
                                        const Elf64_Sym *sym,
                                        uint32_t r_type,
                                        const char *name,
                                        dijun_sym_resolver_fn extra_host_resolver) {
    resolved_sym_t res;
    memset(&res, 0, sizeof(res));
    if (!name || name[0] == '\0') {
        return res;
    }

    int stype = sym ? ELF64_ST_TYPE(sym->st_info) : STT_FUNC;
    int sbind = sym ? ELF64_ST_BIND(sym->st_info) : STB_GLOBAL;
    int want_func = !is_known_data_symbol(name) &&
                    (stype == STT_FUNC || (stype == STT_NOTYPE && r_type == R_AARCH64_JUMP_SLOT));

    /* 1. Explicit bridge overrides always win (allows ABI translation over host musl) */
    if (ns->external_resolver) {
        void *ov = ns->external_resolver(name, ns->resolver_user);
        if (ov) {
            res.addr = (ns->wrap_host_trampolines && want_func && !self->audit_only)
                ? dijun_tramp_wrap_host_fn(ov)
                : ov;
            res.origin = 1;
            res.is_func = want_func;
            return res;
        }
    }

    /* 2. If DF_SYMBOLIC, search self first before sibling Bionic DSOs */
    if (self && (self->dt_flags & DF_SYMBOLIC)) {
        int df = 0;
        void *p = dso_lookup_defined(self, name, &df);
        if (p) {
            res.addr = p;
            res.origin = 2;
            res.is_func = df;
            return res;
        }
    }

    /* 3. Search all loaded Bionic DSOs in namespace */
    for (size_t i = 0; i < ns->count; ++i) {
        dijun_bionic_dso_t *d = ns->dsos[i];
        if (!d) {
            continue;
        }
        int df = 0;
        void *p = dso_lookup_defined(d, name, &df);
        if (p) {
            res.addr = p;
            res.origin = 2;
            res.is_func = df;
            return res;
        }
    }

    /* 4. Host libc/libc++/_Unwind fallback (checked for ABI safety) */
    if (extra_host_resolver) {
        void *hp = extra_host_resolver(name, ns->resolver_user);
        if (hp) {
            res.addr = (ns->wrap_host_trampolines && want_func && !self->audit_only)
                ? dijun_tramp_wrap_host_fn(hp)
                : hp;
            res.origin = 3;
            res.is_func = want_func;
            return res;
        }
    }

#if !defined(DIJUN_NO_RTLD_FALLBACK)
    if (!self->audit_only) {
        void *hp = dlsym(RTLD_DEFAULT, name);
        if (hp) {
            res.addr = (ns->wrap_host_trampolines && want_func)
                ? dijun_tramp_wrap_host_fn(hp)
                : hp;
            res.origin = 3;
            res.is_func = want_func;
            return res;
        }
    }
#endif

    if (sbind == STB_WEAK) {
        res.addr = NULL;
        res.origin = 4;
        return res;
    }
    return res;
}

static void record_unresolved(dijun_closure_stats_t *st, const char *name) {
    if (!st) {
        return;
    }
    for (uint32_t i = 0; i < st->unresolved_strong && i < DIJUN_LOADER_MAX_UNRES; ++i) {
        if (strcmp(st->unresolved_names[i], name) == 0) {
            return;
        }
    }
    if (st->unresolved_strong < DIJUN_LOADER_MAX_UNRES) {
        snprintf(st->unresolved_names[st->unresolved_strong],
                 sizeof(st->unresolved_names[0]), "%s", name);
    }
    st->unresolved_strong++;
}

static int apply_single_reloc(dijun_bionic_namespace_t *ns,
                              dijun_bionic_dso_t *d,
                              uint64_t r_offset,
                              uint64_t r_info,
                              int64_t r_addend,
                              dijun_sym_resolver_fn extra_host_resolver,
                              dijun_closure_stats_t *st,
                              const char **out_bad_sym) {
    if (out_bad_sym) {
        *out_bad_sym = NULL;
    }
    uint32_t r_type = ELF64_R_TYPE(r_info);
    uint32_t r_sym = ELF64_R_SYM(r_info);
    uint64_t *slot = d->audit_only ? NULL : (uint64_t *)(d->load_bias + r_offset);

    switch (r_type) {
    case R_AARCH64_NONE:
        return 0;

    case R_AARCH64_RELATIVE:
        if (st) {
            st->relative_relocs++;
        }
        if (slot) {
            *slot = d->load_bias + (uint64_t)r_addend;
        }
        return 0;

    case R_AARCH64_ABS64:
    case R_AARCH64_GLOB_DAT:
    case R_AARCH64_JUMP_SLOT: {
        if (st) {
            if (r_type == R_AARCH64_ABS64) st->abs64_relocs++;
            else if (r_type == R_AARCH64_GLOB_DAT) st->glob_dat_relocs++;
            else st->jmp_relocs++;
        }
        if (r_sym == 0) {
            if (slot && r_type == R_AARCH64_ABS64) {
                *slot = d->load_bias + (uint64_t)r_addend;
            }
            return 0;
        }
        if (r_sym >= d->dynsym_count) {
            return -1;
        }
        const Elf64_Sym *sym = &d->dynsym[r_sym];
        const char *sname = (sym->st_name < d->dynstr_sz) ? (d->dynstr + sym->st_name) : "";
        resolved_sym_t rs;
        if (sym->st_shndx != SHN_UNDEF) {
            void *def = (void *)(uintptr_t)(d->audit_only
                ? (0x70000000ULL + ((uintptr_t)d->mod_id << 32) + sym->st_value)
                : (d->load_bias + sym->st_value));
            rs.addr = def;
            rs.origin = 2;
        } else {
            if (st) {
                st->total_imports++;
            }
            rs = ns_resolve_symbol(ns, d, sym, r_type, sname, extra_host_resolver);
            if (rs.origin == 0) {
                if (out_bad_sym) {
                    *out_bad_sym = sname;
                }
                record_unresolved(st, sname);
                return -2;
            }
            if (st) {
                if (rs.origin == 1) st->resolved_override++;
                else if (rs.origin == 2) st->resolved_internal_bionic++;
                else if (rs.origin == 3) st->resolved_host_musl++;
                else if (rs.origin == 4) st->resolved_weak_null++;
            }
        }
        if (slot) {
            uint64_t val = (uint64_t)(uintptr_t)rs.addr;
            if (r_type == R_AARCH64_ABS64 && val != 0) {
                val = (uint64_t)((int64_t)val + r_addend);
            }
            *slot = val;
        }
        return 0;
    }

    case R_AARCH64_TLSDESC: {
        if (st) {
            st->tlsdesc_relocs++;
        }
        if (r_sym != 0 && r_sym >= d->dynsym_count) {
            return -1;
        }
        uint64_t tls_off = (uint64_t)r_addend;
        uint32_t target_mod = d->mod_id;
        if (r_sym != 0) {
            const Elf64_Sym *sym = &d->dynsym[r_sym];
            if (sym->st_shndx != SHN_UNDEF) {
                tls_off += sym->st_value;
            } else {
                const char *sname = (sym->st_name < d->dynstr_sz) ? (d->dynstr + sym->st_name) : "";
                /* Find TLS symbol in sibling Bionic DSOs */
                int found_tls = 0;
                for (size_t i = 0; i < ns->count; ++i) {
                    dijun_bionic_dso_t *sib = ns->dsos[i];
                    if (!sib || !sib->has_tls) continue;
                    for (size_t k = 1; k < sib->dynsym_count; ++k) {
                        const Elf64_Sym *ss = &sib->dynsym[k];
                        if (ss->st_shndx != SHN_UNDEF && ss->st_name < sib->dynstr_sz &&
                            ELF64_ST_TYPE(ss->st_info) == STT_TLS &&
                            strcmp(sib->dynstr + ss->st_name, sname) == 0) {
                            target_mod = sib->mod_id;
                            tls_off = ss->st_value + (uint64_t)r_addend;
                            found_tls = 1;
                            break;
                        }
                    }
                    if (found_tls) break;
                }
                if (!found_tls && ELF64_ST_BIND(sym->st_info) != STB_WEAK) {
                    if (out_bad_sym) {
                        *out_bad_sym = sname;
                    }
                    record_unresolved(st, sname);
                    return -2;
                }
            }
        }
        if (slot) {
#if defined(__aarch64__)
            if (d->tls_args_used >= d->tls_args_cap) {
                return -4;
            }
            dijun_tlsdesc_arg_t *targ = &d->tls_args[d->tls_args_used++];
            targ->mod_id = target_mod;
            targ->reserved = 0;
            targ->offset = tls_off;
            slot[0] = (uint64_t)(uintptr_t)&dijun_tlsdesc_resolver;
            slot[1] = (uint64_t)(uintptr_t)targ;
#else
            (void)target_mod;
            (void)tls_off;
#endif
        }
        return 0;
    }

    default:
        if (st) {
            st->unknown_relocs++;
        }
        return -3;
    }
}

static void format_reloc_err(char *err_buf, size_t err_cap,
                             const char *sec_name, int rc,
                             uint64_t r_info, const char *bad_sym) {
    if (!err_buf || err_cap == 0) {
        return;
    }
    if (rc == -2) {
        snprintf(err_buf, err_cap, "%s unresolved strong symbol: %s",
                 sec_name, (bad_sym && bad_sym[0]) ? bad_sym : "<unnamed>");
    } else if (rc == -3) {
        snprintf(err_buf, err_cap, "%s unsupported reloc type %u",
                 sec_name, (unsigned)ELF64_R_TYPE(r_info));
    } else {
        snprintf(err_buf, err_cap, "%s relocation failed (rc=%d)", sec_name, rc);
    }
}

static int apply_relr(dijun_bionic_dso_t *d, dijun_closure_stats_t *st,
                      char *err_buf, size_t err_cap) {
    if (d->relr_sz == 0) {
        return 0;
    }
    if (!d->relr || (d->relr_sz % sizeof(uint64_t)) != 0U) {
        set_err(err_buf, err_cap, "DT_RELR invalid table pointer or unaligned size");
        return -1;
    }
    size_t count = d->relr_sz / sizeof(uint64_t);
    uint64_t where = 0;
    int have_base = 0;
    for (size_t i = 0; i < count; ++i) {
        uint64_t entry = d->relr[i];
        if ((entry & 1ULL) == 0ULL) {
            if ((entry & (sizeof(uint64_t) - 1ULL)) != 0ULL) {
                set_err(err_buf, err_cap, "DT_RELR unaligned base offset");
                return -1;
            }
            where = entry;
            have_base = 1;
            if (st) {
                st->relr_relocs++;
                st->relative_relocs++;
            }
            if (!d->audit_only) {
                uint64_t *p = (uint64_t *)(d->load_bias + where);
                *p += d->load_bias;
            }
            where += sizeof(uint64_t);
        } else {
            if (!have_base) {
                set_err(err_buf, err_cap, "DT_RELR leading bitmap without base address");
                return -1;
            }
            for (uint32_t bit = 0; bit < 63U; ++bit) {
                if ((entry >> (bit + 1U)) & 1ULL) {
                    uint64_t addr = where + (uint64_t)bit * sizeof(uint64_t);
                    if (st) {
                        st->relr_relocs++;
                        st->relative_relocs++;
                    }
                    if (!d->audit_only) {
                        uint64_t *p = (uint64_t *)(d->load_bias + addr);
                        *p += d->load_bias;
                    }
                }
            }
            where += 63ULL * sizeof(uint64_t);
        }
    }
    return 0;
}

static int apply_android_rela(dijun_bionic_namespace_t *ns,
                              dijun_bionic_dso_t *d,
                              dijun_sym_resolver_fn extra_host_resolver,
                              dijun_closure_stats_t *st,
                              char *err_buf,
                              size_t err_cap) {
    if (!d->android_rela || d->android_rela_sz < 4U) {
        return 0;
    }
    const uint8_t *cur = d->android_rela;
    const uint8_t *end = cur + d->android_rela_sz;
    if (memcmp(cur, "APS2", 4) != 0) {
        set_err(err_buf, err_cap, "DT_ANDROID_RELA missing APS2 header");
        return -1;
    }
    cur += 4;

    int64_t num_relocs = 0;
    int64_t r_offset = 0;
    if (sleb128_read(&cur, end, &num_relocs) != 0 ||
        sleb128_read(&cur, end, &r_offset) != 0 || num_relocs < 0) {
        set_err(err_buf, err_cap, "DT_ANDROID_RELA malformed header");
        return -1;
    }

    int64_t r_info = 0;
    int64_t r_addend = 0;
    int64_t remaining = num_relocs;

    while (remaining > 0) {
        int64_t group_size = 0, group_flags = 0;
        if (sleb128_read(&cur, end, &group_size) != 0 ||
            sleb128_read(&cur, end, &group_flags) != 0 || group_size <= 0) {
            set_err(err_buf, err_cap, "DT_ANDROID_RELA malformed group");
            return -1;
        }
        int64_t group_delta = 0;
        if (group_flags & APS2_GROUPED_BY_OFFSET_DELTA) {
            if (sleb128_read(&cur, end, &group_delta) != 0) {
                set_err(err_buf, err_cap, "DT_ANDROID_RELA malformed delta");
                return -1;
            }
        }
        if (group_flags & APS2_GROUPED_BY_INFO) {
            if (sleb128_read(&cur, end, &r_info) != 0) {
                set_err(err_buf, err_cap, "DT_ANDROID_RELA malformed info");
                return -1;
            }
        }
        if ((group_flags & APS2_GROUP_HAS_ADDEND) && (group_flags & APS2_GROUPED_BY_ADDEND)) {
            int64_t d_add = 0;
            if (sleb128_read(&cur, end, &d_add) != 0) {
                set_err(err_buf, err_cap, "DT_ANDROID_RELA malformed group addend");
                return -1;
            }
            r_addend += d_add;
        } else if (!(group_flags & APS2_GROUP_HAS_ADDEND)) {
            r_addend = 0;
        }

        for (int64_t i = 0; i < group_size; ++i) {
            if (group_flags & APS2_GROUPED_BY_OFFSET_DELTA) {
                r_offset += group_delta;
            } else {
                int64_t d_off = 0;
                if (sleb128_read(&cur, end, &d_off) != 0) {
                    set_err(err_buf, err_cap, "DT_ANDROID_RELA malformed offset");
                    return -1;
                }
                r_offset += d_off;
            }
            if (!(group_flags & APS2_GROUPED_BY_INFO)) {
                if (sleb128_read(&cur, end, &r_info) != 0) {
                    set_err(err_buf, err_cap, "DT_ANDROID_RELA malformed item info");
                    return -1;
                }
            }
            if ((group_flags & APS2_GROUP_HAS_ADDEND) && !(group_flags & APS2_GROUPED_BY_ADDEND)) {
                int64_t d_add = 0;
                if (sleb128_read(&cur, end, &d_add) != 0) {
                    set_err(err_buf, err_cap, "DT_ANDROID_RELA malformed item addend");
                    return -1;
                }
                r_addend += d_add;
            }
            if (st) {
                st->android_rela_relocs++;
            }
            const char *bad_sym = NULL;
            int rc = apply_single_reloc(ns, d, (uint64_t)r_offset, (uint64_t)r_info,
                                        r_addend, extra_host_resolver, st, &bad_sym);
            if (rc != 0 && !d->audit_only) {
                format_reloc_err(err_buf, err_cap, "DT_ANDROID_RELA", rc, (uint64_t)r_info, bad_sym);
                return rc;
            }
        }
        remaining -= group_size;
    }
    return 0;
}

static int parse_dynamic_tables(dijun_bionic_dso_t *d, char *err_buf, size_t err_cap) {
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)dso_va_to_ptr(d, d->min_vaddr);
    if (!eh) {
        if (d->audit_only && d->file_buf && d->file_size >= sizeof(Elf64_Ehdr)) {
            eh = (const Elf64_Ehdr *)d->file_buf;
        } else {
            set_err(err_buf, err_cap, "missing mapped ELF header");
            return -1;
        }
    }
    (void)eh;

    uintptr_t dyn_va = 0;
    size_t dyn_sz = 0;
    for (uint16_t i = 0; i < d->phnum; ++i) {
        const Elf64_Phdr *ph = &d->phdrs[i];
        if (ph->p_type == PT_DYNAMIC) {
            dyn_va = ph->p_vaddr;
            dyn_sz = ph->p_filesz;
        } else if (ph->p_type == PT_GNU_RELRO) {
            d->relro_start = ph->p_vaddr;
            d->relro_end = ph->p_vaddr + ph->p_memsz;
            d->has_relro = 1;
        } else if (ph->p_type == PT_TLS) {
            d->tls_filesz = ph->p_filesz;
            d->tls_memsz = ph->p_memsz;
            d->tls_align = ph->p_align ? ph->p_align : 16U;
            d->tls_init_img = ph->p_filesz > 0 ? dso_va_to_ptr(d, ph->p_vaddr) : NULL;
            d->has_tls = 1;
        }
    }
    if (dyn_va == 0 || dyn_sz == 0) {
        set_err(err_buf, err_cap, "no PT_DYNAMIC");
        return -1;
    }

    d->dyn = (const Elf64_Dyn *)dso_va_to_ptr(d, dyn_va);
    d->dyn_count = dyn_sz / sizeof(Elf64_Dyn);
    if (!d->dyn) {
        set_err(err_buf, err_cap, "cannot locate PT_DYNAMIC bytes");
        return -1;
    }

    uintptr_t symtab_va = 0, strtab_va = 0, gnu_hash_va = 0, hash_va = 0;
    uintptr_t relr_va = 0, and_rela_va = 0, rela_va = 0, jmprel_va = 0;
    uintptr_t init_va = 0, init_arr_va = 0, fini_va = 0, fini_arr_va = 0;
    size_t relr_ent = 0;
    uint32_t soname_off = UINT32_MAX;

    for (size_t i = 0; i < d->dyn_count && d->dyn[i].d_tag != DT_NULL; ++i) {
        const Elf64_Dyn *entry = &d->dyn[i];
        switch ((uint64_t)entry->d_tag) {
        case DT_SYMTAB:      symtab_va = entry->d_un.d_ptr; break;
        case DT_STRTAB:      strtab_va = entry->d_un.d_ptr; break;
        case DT_STRSZ:       d->dynstr_sz = entry->d_un.d_val; break;
        case DT_SONAME:      soname_off = (uint32_t)entry->d_un.d_val; break;
        case DT_FLAGS:       d->dt_flags |= (uint32_t)entry->d_un.d_val; break;
        case DT_SYMBOLIC:    d->dt_flags |= DF_SYMBOLIC; break;
        case DT_GNU_HASH:    gnu_hash_va = entry->d_un.d_ptr; break;
        case DT_HASH:        hash_va = entry->d_un.d_ptr; break;
        case DT_RELR:
        case DT_ANDROID_RELR:
            relr_va = entry->d_un.d_ptr;
            break;
        case DT_RELRSZ:
        case DT_ANDROID_RELRSZ:
            d->relr_sz = entry->d_un.d_val;
            break;
        case DT_RELRENT:
        case DT_ANDROID_RELRENT:
            relr_ent = entry->d_un.d_val;
            break;
        case DT_ANDROID_RELA:   and_rela_va = entry->d_un.d_ptr; break;
        case DT_ANDROID_RELASZ: d->android_rela_sz = entry->d_un.d_val; break;
        case DT_RELA:        rela_va = entry->d_un.d_ptr; break;
        case DT_RELASZ:      d->rela_sz = entry->d_un.d_val; break;
        case DT_JMPREL:      jmprel_va = entry->d_un.d_ptr; break;
        case DT_PLTRELSZ:    d->jmprel_sz = entry->d_un.d_val; break;
        case DT_INIT:        init_va = entry->d_un.d_ptr; break;
        case DT_INIT_ARRAY:  init_arr_va = entry->d_un.d_ptr; break;
        case DT_INIT_ARRAYSZ: d->init_array_cnt = entry->d_un.d_val / sizeof(uintptr_t); break;
        case DT_FINI:        fini_va = entry->d_un.d_ptr; break;
        case DT_FINI_ARRAY:  fini_arr_va = entry->d_un.d_ptr; break;
        case DT_FINI_ARRAYSZ: d->fini_array_cnt = entry->d_un.d_val / sizeof(uintptr_t); break;
        default: break;
        }
    }

    if (relr_ent != 0 && relr_ent != sizeof(uint64_t)) {
        set_err(err_buf, err_cap, "unsupported DT_RELRENT/DT_ANDROID_RELRENT size");
        return -1;
    }

    if (!symtab_va || !strtab_va) {
        set_err(err_buf, err_cap, "missing DT_SYMTAB or DT_STRTAB");
        return -1;
    }

    d->dynsym = (const Elf64_Sym *)dso_va_to_ptr(d, symtab_va);
    d->dynstr = (const char *)dso_va_to_ptr(d, strtab_va);
    if (!d->dynsym || !d->dynstr) {
        set_err(err_buf, err_cap, "failed to map dynsym/dynstr");
        return -1;
    }

    if (soname_off != UINT32_MAX && soname_off < d->dynstr_sz) {
        snprintf(d->soname, sizeof(d->soname), "%s", d->dynstr + soname_off);
    }

    if (hash_va) {
        d->elf_hash = (const uint32_t *)dso_va_to_ptr(d, hash_va);
        if (d->elf_hash) {
            d->dynsym_count = d->elf_hash[1];
        }
    }
    if (gnu_hash_va) {
        const uint32_t *gh = (const uint32_t *)dso_va_to_ptr(d, gnu_hash_va);
        if (gh) {
            d->gnu_hash = gh;
            d->gnu_nbuckets = gh[0];
            d->gnu_symoffset = gh[1];
            d->gnu_bloom_size = gh[2];
            d->gnu_bloom_shift = gh[3];
            d->gnu_bloom = (const uint64_t *)&gh[4];
            d->gnu_buckets = (const uint32_t *)&d->gnu_bloom[d->gnu_bloom_size];
            d->gnu_chain = &d->gnu_buckets[d->gnu_nbuckets];
            if (d->dynsym_count == 0 && d->gnu_nbuckets > 0) {
                uint32_t max_sym = d->gnu_symoffset;
                for (uint32_t b = 0; b < d->gnu_nbuckets; ++b) {
                    if (d->gnu_buckets[b] > max_sym) {
                        max_sym = d->gnu_buckets[b];
                    }
                }
                if (max_sym >= d->gnu_symoffset) {
                    while ((d->gnu_chain[max_sym - d->gnu_symoffset] & 1U) == 0U) {
                        max_sym++;
                    }
                    d->dynsym_count = max_sym + 1U;
                } else {
                    d->dynsym_count = d->gnu_symoffset;
                }
            }
        }
    }
    if (d->dynsym_count == 0 && strtab_va > symtab_va) {
        d->dynsym_count = (strtab_va - symtab_va) / sizeof(Elf64_Sym);
    }

    if (relr_va)     d->relr = (const uint64_t *)dso_va_to_ptr(d, relr_va);
    if (and_rela_va) d->android_rela = (const uint8_t *)dso_va_to_ptr(d, and_rela_va);
    if (rela_va)     d->rela = (const Elf64_Rela *)dso_va_to_ptr(d, rela_va);
    if (jmprel_va)   d->jmprel = (const Elf64_Rela *)dso_va_to_ptr(d, jmprel_va);

    if (!d->audit_only) {
        if (init_va)     d->init_func = d->load_bias + init_va;
        if (init_arr_va) d->init_array = (const uintptr_t *)(d->load_bias + init_arr_va);
        if (fini_va)     d->fini_func = d->load_bias + fini_va;
        if (fini_arr_va) d->fini_array = (const uintptr_t *)(d->load_bias + fini_arr_va);
    }
    return 0;
}

static dijun_bionic_dso_t *open_and_parse_dso(dijun_bionic_namespace_t *ns,
                                              const char *path,
                                              int audit_only,
                                              char *err_buf,
                                              size_t err_cap) {
    if (!ns || !path || ns->count >= DIJUN_LOADER_MAX_DSOS) {
        set_err(err_buf, err_cap, "namespace full or invalid argument");
        return NULL;
    }

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        set_err(err_buf, err_cap, "cannot open DSO file");
        return NULL;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(Elf64_Ehdr)) {
        close(fd);
        set_err(err_buf, err_cap, "fstat failed or truncated ELF");
        return NULL;
    }

    Elf64_Ehdr eh;
    if (pread(fd, &eh, sizeof(eh), 0) != (ssize_t)sizeof(eh) ||
        memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_machine != EM_AARCH64 ||
        eh.e_type != ET_DYN) {
        close(fd);
        set_err(err_buf, err_cap, "not an ELF64 AArch64 ET_DYN");
        return NULL;
    }

    size_t phsz = (size_t)eh.e_phnum * sizeof(Elf64_Phdr);
    Elf64_Phdr *phdrs = (Elf64_Phdr *)calloc(1, phsz ? phsz : 1U);
    if (!phdrs || pread(fd, phdrs, phsz, (off_t)eh.e_phoff) != (ssize_t)phsz) {
        free(phdrs);
        close(fd);
        set_err(err_buf, err_cap, "failed to read program headers");
        return NULL;
    }

    uintptr_t min_vaddr = UINTPTR_MAX;
    uintptr_t max_vaddr = 0;
    size_t max_align = 0x10000U;
    for (uint16_t i = 0; i < eh.e_phnum; ++i) {
        if (phdrs[i].p_type == PT_LOAD) {
            if (phdrs[i].p_vaddr < min_vaddr) min_vaddr = phdrs[i].p_vaddr;
            if (phdrs[i].p_vaddr + phdrs[i].p_memsz > max_vaddr) max_vaddr = phdrs[i].p_vaddr + phdrs[i].p_memsz;
            if (phdrs[i].p_align > max_align) max_align = phdrs[i].p_align;
        }
    }
    if (min_vaddr == UINTPTR_MAX || max_vaddr <= min_vaddr) {
        free(phdrs);
        close(fd);
        set_err(err_buf, err_cap, "no PT_LOAD segments");
        return NULL;
    }

    long ps_l = sysconf(_SC_PAGESIZE);
    size_t pgsz = ps_l > 0 ? (size_t)ps_l : 4096U;
    size_t seg_align = max_align > pgsz ? max_align : pgsz;
    min_vaddr = page_size_align_down(min_vaddr, seg_align);
    size_t total_span = page_size_align_up(max_vaddr - min_vaddr, pgsz);

    dijun_bionic_dso_t *d = (dijun_bionic_dso_t *)calloc(1, sizeof(*d));
    if (!d) {
        free(phdrs);
        close(fd);
        set_err(err_buf, err_cap, "oom");
        return NULL;
    }
    d->audit_only = audit_only;
    d->min_vaddr = min_vaddr;
    d->phnum = eh.e_phnum;
    snprintf(d->path, sizeof(d->path), "%s", path);
    const char *base_fn = strrchr(path, '/');
    snprintf(d->soname, sizeof(d->soname), "%s", base_fn ? base_fn + 1 : path);

    if (audit_only) {
        d->file_size = (size_t)st.st_size;
        d->file_buf = (uint8_t *)malloc(d->file_size);
        if (!d->file_buf || pread(fd, d->file_buf, d->file_size, 0) != (ssize_t)d->file_size) {
            free(phdrs);
            close(fd);
            destroy_dso(d);
            set_err(err_buf, err_cap, "failed to read file bytes");
            return NULL;
        }
        d->phdrs = (const Elf64_Phdr *)(d->file_buf + eh.e_phoff);
        free(phdrs);
    } else {
        /* Reserve contiguous anonymous VA window */
        void *res = mmap(NULL, total_span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (res == MAP_FAILED) {
            free(phdrs);
            close(fd);
            free(d);
            set_err(err_buf, err_cap, "mmap reserve failed");
            return NULL;
        }
        uintptr_t align_addr = ((uintptr_t)res + seg_align - 1U) & ~(seg_align - 1U);
        (void)align_addr;
        d->map_base = res;
        d->map_span = total_span;
        d->load_bias = (uintptr_t)res - min_vaddr;

        for (uint16_t i = 0; i < eh.e_phnum; ++i) {
            const Elf64_Phdr *ph = &phdrs[i];
            if (ph->p_type != PT_LOAD || ph->p_memsz == 0) {
                continue;
            }
            /* Strictly W^X: reject any segment marked both writable and executable */
            if ((ph->p_flags & (PF_W | PF_X)) == (PF_W | PF_X)) {
                free(phdrs);
                close(fd);
                destroy_dso(d);
                set_err(err_buf, err_cap, "rejected RWX PT_LOAD segment");
                return NULL;
            }
            uintptr_t seg_start = page_size_align_down(d->load_bias + ph->p_vaddr, pgsz);
            uintptr_t seg_file_end = d->load_bias + ph->p_vaddr + ph->p_filesz;
            uintptr_t seg_mem_end = page_size_align_up(d->load_bias + ph->p_vaddr + ph->p_memsz, pgsz);
            uintptr_t seg_end_file_pg = (ph->p_filesz > 0)
                ? page_size_align_up(seg_file_end, pgsz)
                : seg_start;
            off_t foff_aligned = (off_t)page_size_align_down(ph->p_offset, pgsz);

            int prot = ((ph->p_flags & PF_R) ? PROT_READ : 0) |
                       ((ph->p_flags & PF_W) ? PROT_WRITE : 0) |
                       ((ph->p_flags & PF_X) ? PROT_EXEC : 0);

            if (seg_end_file_pg > seg_start && ph->p_filesz > 0) {
                size_t map_len = seg_end_file_pg - seg_start;
                if ((prot & PROT_EXEC) != 0 && dijun_loader_matches_noexec_prefix(path)) {
                    free(phdrs);
                    close(fd);
                    destroy_dso(d);
                    set_err(err_buf, err_cap, "mmap PT_LOAD segment failed (PROT_EXEC EACCES)");
                    return NULL;
                }
                if (mmap((void *)seg_start, map_len, prot, MAP_PRIVATE | MAP_FIXED, fd, foff_aligned) == MAP_FAILED) {
                    free(phdrs);
                    close(fd);
                    destroy_dso(d);
                    set_err(err_buf, err_cap, "mmap PT_LOAD segment failed");
                    return NULL;
                }
            }
            /* Zero partial page tail + anonymous bss (handles p_filesz == 0 PT_LOAD too) */
            if ((ph->p_flags & PF_W) && !(ph->p_flags & PF_X)) {
                if (seg_end_file_pg > seg_file_end && ph->p_filesz > 0) {
                    memset((void *)seg_file_end, 0, seg_end_file_pg - seg_file_end);
                }
                if (seg_mem_end > seg_end_file_pg) {
                    size_t anon_len = seg_mem_end - seg_end_file_pg;
                    if (mmap((void *)seg_end_file_pg, anon_len, prot,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED) {
                        free(phdrs);
                        close(fd);
                        destroy_dso(d);
                        set_err(err_buf, err_cap, "mmap PT_LOAD bss failed");
                        return NULL;
                    }
                }
            }
        }
        d->phdrs_owned = phdrs;
        d->phdrs = d->phdrs_owned;
    }
    close(fd);

    if (parse_dynamic_tables(d, err_buf, err_cap) != 0) {
        destroy_dso(d);
        return NULL;
    }

    if (d->has_tls) {
        d->mod_id = ns->next_tls_mod_id++;
    } else {
        d->mod_id = (uint32_t)ns->count;
    }

    /* Pre-allocate TLSDESC argument table */
    size_t rela_cnt = d->rela_sz / sizeof(Elf64_Rela);
    d->tls_args_cap = rela_cnt + 256U;
    d->tls_args = (dijun_tlsdesc_arg_t *)calloc(d->tls_args_cap, sizeof(dijun_tlsdesc_arg_t));

    size_t idx = __atomic_load_n(&ns->count, __ATOMIC_RELAXED);
    __atomic_store_n(&ns->dsos[idx], d, __ATOMIC_RELEASE);
    __atomic_store_n(&ns->count, idx + 1U, __ATOMIC_RELEASE);
    return d;
}

static int apply_all_relocations(dijun_bionic_namespace_t *ns,
                                 dijun_bionic_dso_t *d,
                                 dijun_sym_resolver_fn extra_host_resolver,
                                 dijun_closure_stats_t *st,
                                 char *err_buf,
                                 size_t err_cap) {
    if (apply_relr(d, st, err_buf, err_cap) != 0) {
        return -1;
    }
    if (apply_android_rela(ns, d, extra_host_resolver, st, err_buf, err_cap) != 0) {
        return -1;
    }
    if (d->rela && d->rela_sz > 0) {
        size_t n = d->rela_sz / sizeof(Elf64_Rela);
        for (size_t i = 0; i < n; ++i) {
            if (st) st->rela_relocs++;
            const char *bad_sym = NULL;
            int rc = apply_single_reloc(ns, d, d->rela[i].r_offset, d->rela[i].r_info,
                                        d->rela[i].r_addend, extra_host_resolver, st, &bad_sym);
            if (rc != 0 && !d->audit_only) {
                format_reloc_err(err_buf, err_cap, "DT_RELA", rc, d->rela[i].r_info, bad_sym);
                return -1;
            }
        }
    }
    if (d->jmprel && d->jmprel_sz > 0) {
        size_t n = d->jmprel_sz / sizeof(Elf64_Rela);
        for (size_t i = 0; i < n; ++i) {
            const char *bad_sym = NULL;
            int rc = apply_single_reloc(ns, d, d->jmprel[i].r_offset, d->jmprel[i].r_info,
                                        d->jmprel[i].r_addend, extra_host_resolver, st, &bad_sym);
            if (rc != 0 && !d->audit_only) {
                format_reloc_err(err_buf, err_cap, "DT_JMPREL", rc, d->jmprel[i].r_info, bad_sym);
                return -1;
            }
        }
    }

    if (!d->audit_only && d->has_relro && d->relro_end > d->relro_start) {
        long ps_l = sysconf(_SC_PAGESIZE);
        size_t pgsz = ps_l > 0 ? (size_t)ps_l : 4096U;
        uintptr_t start = page_size_align_down(d->load_bias + d->relro_start, pgsz);
        uintptr_t end = page_size_align_down(d->load_bias + d->relro_end, pgsz);
        if (end > start) {
            mprotect((void *)start, end - start, PROT_READ);
        }
    }
    return 0;
}

int dijun_bionic_ns_load_live_batch(dijun_bionic_namespace_t *ns,
                                    const char *const *paths,
                                    size_t count,
                                    dijun_bionic_dso_t **out_dsos,
                                    char *err_buf,
                                    size_t err_cap) {
    if (!ns || (!paths && count > 0)) {
        set_err(err_buf, err_cap, "invalid argument");
        return -1;
    }
    if (count == 0) {
        return 0;
    }

    pthread_mutex_lock(&ns->lock);
    if (count > DIJUN_LOADER_MAX_DSOS - ns->count) {
        set_err(err_buf, err_cap, "namespace full");
        pthread_mutex_unlock(&ns->lock);
        return -1;
    }

    size_t base_count = ns->count;
    uint32_t base_tls_mod_id = ns->next_tls_mod_id;
    dijun_bionic_dso_t *loaded[DIJUN_LOADER_MAX_DSOS];
    memset(loaded, 0, sizeof(loaded));

    /* Phase 1: map & register all DSOs into ns->dsos[] before applying relocations */
    for (size_t i = 0; i < count; ++i) {
        if (!paths[i] || !paths[i][0]) {
            set_err(err_buf, err_cap, "empty DSO path in batch");
            goto fail;
        }
        char step_err[256];
        step_err[0] = '\0';
        loaded[i] = open_and_parse_dso(ns, paths[i], 0, step_err, sizeof(step_err));
        if (!loaded[i]) {
            if (err_buf && err_cap > 0) {
                snprintf(err_buf, err_cap, "%s: %s",
                         paths[i], step_err[0] ? step_err : "open_and_parse_dso failed");
            }
            goto fail;
        }
    }

    /* Phase 2: apply all relocations across the registered batch & seal PT_GNU_RELRO */
    for (size_t i = 0; i < count; ++i) {
        char step_err[256];
        step_err[0] = '\0';
        if (apply_all_relocations(ns, loaded[i], NULL, NULL, step_err, sizeof(step_err)) != 0) {
            if (err_buf && err_cap > 0) {
                snprintf(err_buf, err_cap, "%s: %s",
                         loaded[i]->path, step_err[0] ? step_err : "relocation failed");
            }
            goto fail;
        }
    }

    /* Phase 3: run DT_INIT + DT_INIT_ARRAY in order inside active Bionic TCB context */
    dijun_bionic_ns_set_active(ns);
    uintptr_t prev_tp = 0;
    (void)dijun_tcb_enter_bionic_c(&prev_tp);
    for (size_t i = 0; i < count; ++i) {
        dijun_bionic_dso_t *d = loaded[i];
        if (d->init_func) {
            void (*fn)(void) = (void (*)(void))d->init_func;
            fn();
        }
        if (d->init_array && d->init_array_cnt > 0) {
            for (size_t k = 0; k < d->init_array_cnt; ++k) {
                uintptr_t fn_addr = d->init_array[k];
                if (fn_addr && fn_addr != (uintptr_t)-1) {
                    void (*fn)(void) = (void (*)(void))fn_addr;
                    fn();
                }
            }
        }
        d->init_called = 1;
    }
    dijun_tcb_leave_bionic_c(prev_tp);

    if (out_dsos) {
        for (size_t i = 0; i < count; ++i) {
            out_dsos[i] = loaded[i];
        }
    }
    pthread_mutex_unlock(&ns->lock);
    return 0;

fail:
    while (__atomic_load_n(&ns->count, __ATOMIC_RELAXED) > base_count) {
        size_t next_c = __atomic_load_n(&ns->count, __ATOMIC_RELAXED) - 1U;
        __atomic_store_n(&ns->count, next_c, __ATOMIC_RELEASE);
        dijun_bionic_dso_t *old_d = __atomic_exchange_n(&ns->dsos[next_c], NULL, __ATOMIC_ACQ_REL);
        destroy_dso(old_d);
    }
    ns->next_tls_mod_id = base_tls_mod_id;
    pthread_mutex_unlock(&ns->lock);
    return -1;
}

dijun_bionic_dso_t *dijun_bionic_ns_load_live(dijun_bionic_namespace_t *ns,
                                              const char *path,
                                              char *err_buf,
                                              size_t err_cap) {
    if (!ns || !path) {
        set_err(err_buf, err_cap, "invalid argument");
        return NULL;
    }
    dijun_bionic_dso_t *d = NULL;
    if (dijun_bionic_ns_load_live_batch(ns, &path, 1, &d, err_buf, err_cap) != 0) {
        return NULL;
    }
    return d;
}

void *dijun_bionic_ns_dlsym_raw(dijun_bionic_namespace_t *ns,
                                dijun_bionic_dso_t *opt_dso,
                                const char *name) {
    if (!ns || !name) {
        return NULL;
    }
    int dummy = 0;
    if (opt_dso) {
        return dso_lookup_defined(opt_dso, name, &dummy);
    }
    size_t cnt = __atomic_load_n(&ns->count, __ATOMIC_ACQUIRE);
    if (cnt > DIJUN_LOADER_MAX_DSOS) cnt = DIJUN_LOADER_MAX_DSOS;
    for (size_t i = cnt; i > 0; --i) {
        dijun_bionic_dso_t *d = __atomic_load_n(&ns->dsos[i - 1], __ATOMIC_ACQUIRE);
        if (!d) continue;
        void *p = dso_lookup_defined(d, name, &dummy);
        if (p) {
            return p;
        }
    }
    return NULL;
}

void *dijun_bionic_ns_dlsym_wrapped(dijun_bionic_namespace_t *ns,
                                    dijun_bionic_dso_t *opt_dso,
                                    const char *name) {
    void *raw = dijun_bionic_ns_dlsym_raw(ns, opt_dso, name);
    if (!raw) {
        return NULL;
    }
    return dijun_tramp_wrap_bionic_fn(raw);
}

int dijun_loader_audit_elf_closure(const char **dso_paths,
                                   size_t dso_count,
                                   dijun_sym_resolver_fn bridge_resolver,
                                   dijun_sym_resolver_fn host_resolver,
                                   void *resolver_user,
                                   dijun_closure_stats_t *out_stats,
                                   char *err_buf,
                                   size_t err_cap) {
    dijun_closure_stats_t st;
    memset(&st, 0, sizeof(st));
    dijun_bionic_namespace_t *ns = dijun_bionic_ns_create(bridge_resolver, resolver_user, 0);
    if (!ns) {
        set_err(err_buf, err_cap, "failed to create audit namespace");
        return -1;
    }

    /* Phase 1: parse all DSOs first so mutual sibling exports are visible */
    for (size_t i = 0; i < dso_count; ++i) {
        if (!open_and_parse_dso(ns, dso_paths[i], 1, err_buf, err_cap)) {
            dijun_bionic_ns_destroy(ns);
            return -1;
        }
    }
    st.dso_count = (uint32_t)ns->count;
    st.tls_module_count = ns->next_tls_mod_id;

    /* Phase 2: apply RELR, APS2 ANDROID_RELA, RELA, JMPREL & audit every symbol */
    for (size_t i = 0; i < ns->count; ++i) {
        apply_all_relocations(ns, ns->dsos[i], host_resolver, &st, err_buf, err_cap);
    }

    if (out_stats) {
        *out_stats = st;
    }
    dijun_bionic_ns_destroy(ns);
    return (st.unresolved_strong == 0 && st.unknown_relocs == 0) ? 0 : -1;
}

const char *dijun_bionic_dso_soname(const dijun_bionic_dso_t *dso) {
    return dso ? dso->soname : "";
}

uintptr_t dijun_bionic_dso_base(const dijun_bionic_dso_t *dso) {
    return dso ? dso->load_bias : 0;
}

dijun_bionic_dso_t *dijun_bionic_ns_find_by_name(dijun_bionic_namespace_t *ns, const char *name) {
    if (!ns || !name) {
        return NULL;
    }
    const char *base_name = strrchr(name, '/');
    const char *needle = base_name ? base_name + 1 : name;
    size_t cnt = __atomic_load_n(&ns->count, __ATOMIC_ACQUIRE);
    if (cnt > DIJUN_LOADER_MAX_DSOS) cnt = DIJUN_LOADER_MAX_DSOS;
    for (size_t i = 0; i < cnt; ++i) {
        dijun_bionic_dso_t *d = __atomic_load_n(&ns->dsos[i], __ATOMIC_ACQUIRE);
        if (d && (strcmp(d->soname, needle) == 0 || strcmp(d->path, name) == 0)) {
            return d;
        }
    }
    return NULL;
}

int dijun_bionic_ns_contains_dso(dijun_bionic_namespace_t *ns, const void *cand) {
    if (!ns || !cand) {
        return 0;
    }
    size_t cnt = __atomic_load_n(&ns->count, __ATOMIC_ACQUIRE);
    if (cnt > DIJUN_LOADER_MAX_DSOS) cnt = DIJUN_LOADER_MAX_DSOS;
    for (size_t i = 0; i < cnt; ++i) {
        if ((const void *)__atomic_load_n(&ns->dsos[i], __ATOMIC_ACQUIRE) == cand) {
            return 1;
        }
    }
    return 0;
}

struct compat_dl_phdr_info {
    uintptr_t        dlpi_addr;
    const char      *dlpi_name;
    const Elf64_Phdr *dlpi_phdr;
    uint16_t         dlpi_phnum;
    uint64_t         dlpi_adds;
    uint64_t         dlpi_subs;
    size_t           dlpi_tls_modid;
    void            *dlpi_tls_data;
};

int dijun_bionic_ns_iterate_phdr(int (*cb)(void *info, size_t size, void *data), void *data) {
    dijun_bionic_namespace_t *ns = dijun_bionic_ns_get_active();
    if (!cb || !ns) {
        return 0;
    }
    size_t cnt = __atomic_load_n(&ns->count, __ATOMIC_ACQUIRE);
    if (cnt > DIJUN_LOADER_MAX_DSOS) cnt = DIJUN_LOADER_MAX_DSOS;
    for (size_t i = 0; i < cnt; ++i) {
        dijun_bionic_dso_t *d = __atomic_load_n(&ns->dsos[i], __ATOMIC_ACQUIRE);
        if (!d || d->audit_only) {
            continue;
        }
        struct compat_dl_phdr_info info;
        memset(&info, 0, sizeof(info));
        info.dlpi_addr = d->load_bias;
        info.dlpi_name = d->path;
        info.dlpi_phdr = d->phdrs;
        info.dlpi_phnum = d->phnum;
        info.dlpi_adds = cnt;
        info.dlpi_tls_modid = d->mod_id + 1U;
        uintptr_t prev_tp = 0;
        (void)dijun_tcb_enter_bionic_c(&prev_tp);
        int rc = cb(&info, sizeof(info), data);
        dijun_tcb_leave_bionic_c(prev_tp);
        if (rc != 0) {
            return rc;
        }
    }
    return 0;
}

typedef struct compat_dl_info {
    const char *dli_fname;
    void       *dli_fbase;
    const char *dli_sname;
    void       *dli_saddr;
} compat_dl_info_t;

int dijun_bionic_ns_dladdr(const void *addr, void *dlinfo_out) {
    dijun_bionic_namespace_t *ns = dijun_bionic_ns_get_active();
    compat_dl_info_t *out = (compat_dl_info_t *)dlinfo_out;
    if (!ns || !addr || !out) {
        return 0;
    }
    uintptr_t u = (uintptr_t)addr;
    size_t cnt = __atomic_load_n(&ns->count, __ATOMIC_ACQUIRE);
    if (cnt > DIJUN_LOADER_MAX_DSOS) cnt = DIJUN_LOADER_MAX_DSOS;
    for (size_t i = 0; i < cnt; ++i) {
        dijun_bionic_dso_t *d = __atomic_load_n(&ns->dsos[i], __ATOMIC_ACQUIRE);
        if (!d || d->audit_only) {
            continue;
        }
        uintptr_t lo = (uintptr_t)d->map_base;
        uintptr_t hi = lo + d->map_span;
        if (u >= lo && u < hi) {
            out->dli_fname = d->path;
            out->dli_fbase = (void *)(d->load_bias + d->min_vaddr);
            out->dli_sname = NULL;
            out->dli_saddr = NULL;
            uintptr_t best_val = 0;
            for (size_t k = 1; k < d->dynsym_count; ++k) {
                const Elf64_Sym *sym = &d->dynsym[k];
                if (sym->st_shndx == SHN_UNDEF || sym->st_value == 0) {
                    continue;
                }
                uintptr_t saddr = d->load_bias + sym->st_value;
                if (saddr <= u && saddr >= best_val && sym->st_name < d->dynstr_sz) {
                    best_val = saddr;
                    out->dli_sname = d->dynstr + sym->st_name;
                    out->dli_saddr = (void *)saddr;
                }
            }
            return 1;
        }
    }
    return 0;
}
