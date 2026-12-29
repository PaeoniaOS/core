/* SPDX-License-Identifier: Apache-2.0
 * bsp/common/ohos_crt_start.c
 *
 * Canonical single-source AArch64 OpenHarmony musl PIE `_start` trampoline
 * (Scrt1 equivalent) for all Xiaomi 15S Pro (dijun / XRING O1) OHOS binaries.
 *
 * Properties:
 *   - Emits explicit BTI landing pad (`bti c` / `hint #34`) compatible with
 *     `-mbranch-protection=pac-ret+b-key+bti` and `-mbranch-protection=standard`.
 *   - Calls `/lib/ld-musl-aarch64.so.1` `__libc_start_main` directly with zero
 *     external GCC Scrt1/crti/crtn dependencies, zero TLS relocations, zero
 *     `AARCH64_PAC_PLT` / `autia1716` emissions, and zero `abort`/`emutls`.
 *   - Optional `-DDIJUN_OHOS_CRT_PASS_LDSO_FINI=1` forwards initial `x0` as
 *     `ldso_fini` (matching musl `crt/aarch64/crt1.s`). Defaults to `0` so
 *     legacy callers that cleared `ldso_fini` keep identical runtime semantics.
 *   - Optional `-DDIJUN_OHOS_CRT_TRAP_WFI=1` uses `wfi` instead of `brk #0`
 *     in the unreachable tail loop after `__libc_start_main`.
 *   - Guarded by `#if defined(__aarch64__) && defined(__OHOS__)` so accidental
 *     inclusion in host x86_64/arm64 glibc unit tests stays a clean no-op.
 */
#if defined(__aarch64__) && defined(__OHOS__)

#include <stddef.h>

extern int main(int argc, char **argv, char **envp);
extern int __libc_start_main(int (*main_fn)(int, char **, char **),
                             int argc,
                             char **argv,
                             void (*init_fn)(void),
                             void (*fini_fn)(void),
                             void (*ldso_fini)(void));

__attribute__((used, visibility("hidden")))
void __dijun_ohos_start_c(long *sp, void (*ldso_fini)(void))
{
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
#if defined(DIJUN_OHOS_CRT_PASS_LDSO_FINI) && (DIJUN_OHOS_CRT_PASS_LDSO_FINI != 0)
    (void)__libc_start_main(main, argc, argv, NULL, NULL, ldso_fini);
#else
    (void)ldso_fini;
    (void)__libc_start_main(main, argc, argv, NULL, NULL, NULL);
#endif
    for (;;) {
#if defined(DIJUN_OHOS_CRT_TRAP_WFI) && (DIJUN_OHOS_CRT_TRAP_WFI != 0)
        __asm__ volatile("wfi" ::: "memory");
#else
        __asm__ volatile("brk #0" ::: "memory");
#endif
    }
}

__asm__(
    ".text\n"
    ".global _start\n"
    ".type _start, %function\n"
    ".balign 16\n"
    "_start:\n"
    "    bti c\n"
    "    mov x29, #0\n"
    "    mov x30, #0\n"
    "    mov x1, x0\n"
    "    mov x0, sp\n"
    "    and sp, x0, #-16\n"
    "    b __dijun_ohos_start_c\n"
    ".size _start, .-_start\n"
);

#endif /* defined(__aarch64__) && defined(__OHOS__) */
