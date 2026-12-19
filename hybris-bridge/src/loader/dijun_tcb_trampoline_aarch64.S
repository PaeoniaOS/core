/* SPDX-License-Identifier: Apache-2.0 */
    .text
    .align 4
    .global dijun_tramp_bionic_dispatch
    .hidden dijun_tramp_bionic_dispatch
    .type dijun_tramp_bionic_dispatch, %function
    .global dijun_tramp_host_dispatch
    .hidden dijun_tramp_host_dispatch
    .type dijun_tramp_host_dispatch, %function

/* Struct dijun_bionic_tcb_t offsets (asserted in dijun_tcb.c) */
    .equ TCB_MUSL_TP,    0x080
    .equ TCB_BIONIC_TP,  0x088
    .equ TCB_MAGIC,      0x090
    .equ TCB_DEPTH,      0x098
    .equ TCB_RET_LR,     0x0a0
    .equ TCB_RET_TP,     0x2a0
    .equ TCB_MAX_DEPTH,  64
    .equ MAP_MASK,       4095

/* Lookup g_dijun_tcb_map[cur_tp] into x10 (= bionic_tp or 0).
 * Uses GOT indirection so -shared -fPIC requires zero text relocations.
 * Clobbers ONLY x10..x14; preserves x0..x9, x15..x30, sp, q0..q31. */
.macro LOOKUP_TCB_IN_MAP cur_reg, miss_label
    lsr x10, \cur_reg, #4
    eor x10, x10, \cur_reg, lsr #15
    and x10, x10, #MAP_MASK
    adrp x11, :got:g_dijun_tcb_map
    ldr x11, [x11, :got_lo12:g_dijun_tcb_map]
    add x12, x11, x10, lsl #4
    ldar x13, [x12]
    cmp x13, \cur_reg
    b.eq 2f
    cbz x13, \miss_label
    mov w14, #255
1:
    add x10, x10, #1
    and x10, x10, #MAP_MASK
    add x12, x11, x10, lsl #4
    ldar x13, [x12]
    cmp x13, \cur_reg
    b.eq 2f
    cbz x13, \miss_label
    sub w14, w14, #1
    cbnz w14, 1b
    b \miss_label
2:
    add x12, x12, #8
    ldar x10, [x12]
    cmp x10, #16, lsl #12
    b.lo \miss_label
.endm

dijun_tramp_bionic_dispatch:
    bti c
    mrs x9, tpidr_el0
    LOOKUP_TCB_IN_MAP x9, .Lbionic_cold_ensure

.Lbionic_have_tcb:
    adrp x16, :got:g_dijun_bionic_targets
    ldr x16, [x16, :got_lo12:g_dijun_bionic_targets]
    add x16, x16, w15, uxtw #3
    ldar x16, [x16]
    cbz x16, .Lfail_null

    cmp x9, x10
    b.ne .Lbionic_do_switch
    br x16

.Lbionic_do_switch:
    ldr w11, [x10, #TCB_DEPTH]
    cmp w11, #TCB_MAX_DEPTH
    b.hs .Ltail_fallback_no_pop

    add x12, x10, #TCB_RET_LR
    str x30, [x12, w11, uxtw #3]
    add x12, x10, #TCB_RET_TP
    str x9, [x12, w11, uxtw #3]
    add w11, w11, #1
    str w11, [x10, #TCB_DEPTH]

    msr tpidr_el0, x10
    isb
    blr x16

    /* Fast return path: TPIDR_EL0 is still our dijun_bionic_tcb_t; verify
     * DIJUN_TCB_MAGIC (0x44494A554E544342) directly without hash-map probing.
     * Falls back to LOOKUP_TCB_IN_MAP only on unexpected TPIDR_EL0 mismatch. */
    mrs x10, tpidr_el0
    cbz x10, .Lbionic_ret_done
    ldr x11, [x10, #TCB_MAGIC]
    movz x12, #0x4342
    movk x12, #0x4e54, lsl #16
    movk x12, #0x4a55, lsl #32
    movk x12, #0x4449, lsl #48
    cmp x11, x12
    b.ne .Lbionic_ret_cold_lookup

.Lbionic_ret_pop:
    ldr w11, [x10, #TCB_DEPTH]
    cbz w11, .Lbionic_ret_done
    sub w11, w11, #1
    str w11, [x10, #TCB_DEPTH]
    add x12, x10, #TCB_RET_LR
    ldr x30, [x12, w11, uxtw #3]
    add x12, x10, #TCB_RET_TP
    ldr x9, [x12, w11, uxtw #3]
    msr tpidr_el0, x9
    isb
.Lbionic_ret_done:
    ret

.Lbionic_ret_cold_lookup:
    mov x9, x10
    LOOKUP_TCB_IN_MAP x9, .Lbionic_ret_done
    cbz x10, .Lbionic_ret_done
    b .Lbionic_ret_pop

.Ltail_fallback_no_pop:
    br x16

.Lbionic_cold_ensure:
    sub sp, sp, #240
    stp x29, x30, [sp, #0]
    stp x0,  x1,  [sp, #16]
    stp x2,  x3,  [sp, #32]
    stp x4,  x5,  [sp, #48]
    stp x6,  x7,  [sp, #64]
    stp x8,  x15, [sp, #80]
    stp q0,  q1,  [sp, #96]
    stp q2,  q3,  [sp, #128]
    stp q4,  q5,  [sp, #160]
    stp q6,  q7,  [sp, #192]
    adrp x16, :got:dijun_tcb_ensure_current
    ldr x16, [x16, :got_lo12:dijun_tcb_ensure_current]
    blr x16
    mov x10, x0
    ldp q6,  q7,  [sp, #192]
    ldp q4,  q5,  [sp, #160]
    ldp q2,  q3,  [sp, #128]
    ldp q0,  q1,  [sp, #96]
    ldp x8,  x15, [sp, #80]
    ldp x6,  x7,  [sp, #64]
    ldp x4,  x5,  [sp, #48]
    ldp x2,  x3,  [sp, #32]
    ldp x0,  x1,  [sp, #16]
    ldp x29, x30, [sp, #0]
    add sp, sp, #240
    cbz x10, .Lfail_null
    mrs x9, tpidr_el0
    b .Lbionic_have_tcb

dijun_tramp_host_dispatch:
    bti c
    adrp x16, :got:g_dijun_host_targets
    ldr x16, [x16, :got_lo12:g_dijun_host_targets]
    add x16, x16, w15, uxtw #3
    ldar x16, [x16]
    cbz x16, .Lfail_null

    mrs x9, tpidr_el0
    LOOKUP_TCB_IN_MAP x9, .Lhost_tail

    cmp x9, x10
    b.eq .Lhost_do_switch
.Lhost_tail:
    br x16

.Lhost_do_switch:
    ldr x11, [x10, #TCB_MAGIC]
    movz x12, #0x4342
    movk x12, #0x4e54, lsl #16
    movk x12, #0x4a55, lsl #32
    movk x12, #0x4449, lsl #48
    cmp x11, x12
    b.ne .Lhost_tail
    ldr x13, [x10, #TCB_MUSL_TP]
    cbz x13, .Lhost_tail
    ldr w11, [x10, #TCB_DEPTH]
    cmp w11, #TCB_MAX_DEPTH
    b.hs .Lhost_tail

    add x12, x10, #TCB_RET_LR
    str x30, [x12, w11, uxtw #3]
    add x12, x10, #TCB_RET_TP
    str x9, [x12, w11, uxtw #3]
    add w11, w11, #1
    str w11, [x10, #TCB_DEPTH]

    msr tpidr_el0, x13
    isb
    blr x16

    mrs x9, tpidr_el0
    LOOKUP_TCB_IN_MAP x9, .Lhost_ret_done
    ldr x11, [x10, #TCB_MAGIC]
    movz x12, #0x4342
    movk x12, #0x4e54, lsl #16
    movk x12, #0x4a55, lsl #32
    movk x12, #0x4449, lsl #48
    cmp x11, x12
    b.ne .Lhost_ret_done
    ldr w11, [x10, #TCB_DEPTH]
    cbz w11, .Lhost_ret_done
    sub w11, w11, #1
    str w11, [x10, #TCB_DEPTH]
    add x12, x10, #TCB_RET_LR
    ldr x30, [x12, w11, uxtw #3]
    add x12, x10, #TCB_RET_TP
    ldr x9, [x12, w11, uxtw #3]
    msr tpidr_el0, x9
    isb
.Lhost_ret_done:
    ret

.Lfail_null:
    mov x0, #-1
    ret

    .size dijun_tramp_bionic_dispatch, . - dijun_tramp_bionic_dispatch
    .size dijun_tramp_host_dispatch, . - dijun_tramp_host_dispatch

    .section .note.gnu.property,"a",@note
    .align 3
    .long 4
    .long 16
    .long 5
    .asciz "GNU"
    .long 0xc0000000
    .long 4
    .long 3
    .align 3
