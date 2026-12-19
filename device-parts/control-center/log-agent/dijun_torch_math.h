/* SPDX-License-Identifier: Apache-2.0
 * dijun_torch_math.h - SGM37864 256-level Weber-Fechner gamma dimming,
 * flash_therm thermal derating, and zero-fabrication dual-channel CCT allocation.
 *
 * Hardware & Safety Invariants (R4P10-W4 / Topic 3):
 *   - Driver IC: SGM37864@0x63, dual independent torch channels LED1 (0x05) & LED2 (0x06),
 *     step 1.96 mA, offset 0.98 mA, hardware cap 500 mA total across both dies.
 *   - Perceptual curve: I_total(0)=0; I_total(L)=12 + 488 * ((L-1)/254)^2.2 (L in 1..255).
 *   - Precomputed 0.01 mA (centi-mA) exact integer table: zero libm dependency,
 *     100% deterministic across host/ARM64.
 *   - flash_therm thermal protection:
 *       < 55 C      -> cap = 500 mA (normal)
 *       55 C .. 65C -> linear derate 500 mA -> 250 mA
 *       >= 65 C     -> hard clamp 120 mA
 *   - Zero fabrication gate:
 *       torch_dual_cct_verified == 0 (default): IGNORE cct_0_100, always 50/50 split.
 *       torch_dual_cct_verified == 1 (live CIT confirmed): I_cool + I_warm == I_eff <= 500 mA.
 */
#ifndef DIJUN_TORCH_MATH_H
#define DIJUN_TORCH_MATH_H

#include <ctype.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_TORCH_MAX_LEVEL          255U
#define DIJUN_TORCH_MAX_CCT            100U
#define DIJUN_TORCH_MAX_TOTAL_MA       500U
#define DIJUN_TORCH_MAX_TOTAL_CMA      50000U
#define DIJUN_TORCH_THERM_WARN_MC      55000
#define DIJUN_TORCH_THERM_CRIT_MC      65000
#define DIJUN_TORCH_THERM_SHUTOFF_MC   75000
#define DIJUN_TORCH_THERM_MIN_VALID_MC (-40000)
#define DIJUN_TORCH_THERM_MAX_VALID_MC 150000
#define DIJUN_TORCH_THERM_UNKNOWN_MC   (-2147483647 - 1)
#define DIJUN_TORCH_THERM_WARN_END_CMA 25000U
#define DIJUN_TORCH_THERM_CRIT_CMA     12000U

#define DIJUN_TORCH_THERM_STATE_NORMAL      0U
#define DIJUN_TORCH_THERM_STATE_WARN_DERATE 1U
#define DIJUN_TORCH_THERM_STATE_CRIT_CLAMP  2U
#define DIJUN_TORCH_THERM_STATE_SHUTOFF     3U

/* Exact round((12.0 + 488.0 * ((L-1)/254.0)^2.2) * 100.0) in centi-mA (0.01 mA) */
static const uint16_t kDijunTorchGammaCma[256] = {
        0U,  1200U,  1200U,  1201U,  1203U,  1205U,  1209U,  1213U,
     1218U,  1224U,  1231U,  1240U,  1249U,  1259U,  1271U,  1283U,
     1297U,  1311U,  1327U,  1344U,  1363U,  1382U,  1403U,  1424U,
     1448U,  1472U,  1497U,  1524U,  1552U,  1582U,  1612U,  1644U,
     1677U,  1712U,  1748U,  1785U,  1823U,  1863U,  1904U,  1947U,
     1991U,  2036U,  2083U,  2131U,  2180U,  2231U,  2284U,  2337U,
     2392U,  2449U,  2507U,  2566U,  2627U,  2689U,  2753U,  2818U,
     2885U,  2953U,  3023U,  3094U,  3166U,  3240U,  3316U,  3393U,
     3472U,  3552U,  3633U,  3716U,  3801U,  3887U,  3975U,  4064U,
     4155U,  4247U,  4341U,  4437U,  4534U,  4632U,  4732U,  4834U,
     4937U,  5042U,  5149U,  5257U,  5366U,  5478U,  5590U,  5705U,
     5821U,  5939U,  6058U,  6179U,  6301U,  6425U,  6551U,  6679U,
     6808U,  6938U,  7071U,  7205U,  7340U,  7477U,  7616U,  7757U,
     7899U,  8043U,  8189U,  8336U,  8485U,  8636U,  8788U,  8942U,
     9098U,  9255U,  9414U,  9575U,  9737U,  9901U, 10067U, 10235U,
    10404U, 10575U, 10748U, 10922U, 11099U, 11277U, 11456U, 11638U,
    11821U, 12006U, 12192U, 12380U, 12571U, 12762U, 12956U, 13151U,
    13348U, 13547U, 13748U, 13950U, 14154U, 14360U, 14568U, 14778U,
    14989U, 15202U, 15417U, 15633U, 15852U, 16072U, 16294U, 16517U,
    16743U, 16970U, 17200U, 17430U, 17663U, 17898U, 18134U, 18372U,
    18612U, 18854U, 19098U, 19343U, 19591U, 19840U, 20091U, 20344U,
    20598U, 20855U, 21113U, 21373U, 21635U, 21899U, 22165U, 22432U,
    22702U, 22973U, 23246U, 23521U, 23798U, 24076U, 24357U, 24639U,
    24923U, 25210U, 25498U, 25787U, 26079U, 26373U, 26668U, 26966U,
    27265U, 27566U, 27869U, 28174U, 28481U, 28790U, 29100U, 29413U,
    29727U, 30044U, 30362U, 30682U, 31004U, 31328U, 31654U, 31982U,
    32311U, 32643U, 32977U, 33312U, 33649U, 33989U, 34330U, 34673U,
    35018U, 35365U, 35714U, 36065U, 36418U, 36773U, 37129U, 37488U,
    37849U, 38211U, 38576U, 38942U, 39310U, 39681U, 40053U, 40427U,
    40803U, 41182U, 41562U, 41944U, 42328U, 42714U, 43102U, 43492U,
    43884U, 44277U, 44673U, 45071U, 45471U, 45873U, 46277U, 46682U,
    47090U, 47500U, 47912U, 48325U, 48741U, 49159U, 49578U, 50000U
};

typedef struct {
    uint32_t level;              /* 0..255 */
    uint32_t requested_cct;      /* 0..100 */
    uint32_t effective_cct;      /* 50 when dual_cct_verified==0 */
    uint32_t dual_cct_verified;  /* 0 or 1 */
    uint32_t led_polarity;       /* 0: LED1=Cool/LED2=Warm, 1: swapped */
    uint32_t raw_total_cma;      /* gamma curve output in 0.01 mA */
    uint32_t thermal_cap_cma;    /* flash_therm ceiling in 0.01 mA */
    uint32_t thermal_state;      /* 0=normal, 1=warn_derate(55..65C), 2=crit_clamp(>=65C or sensor fail), 3=shutoff(>=75C) */
    uint32_t thermal_sensor_ok;  /* 1=valid flash_therm read, 0=sensor read failed (conservative fail-safe clamp) */
    uint32_t eff_total_cma;      /* min(raw, cap) <= 50000 */
    uint32_t led1_cma;           /* LED1 current in 0.01 mA */
    uint32_t led2_cma;           /* LED2 current in 0.01 mA */
    uint32_t eff_total_ma;       /* rounded integer mA <= 500 */
    uint32_t led1_ma;            /* rounded integer mA; led1_ma + led2_ma <= eff_total_ma <= 500 */
    uint32_t led2_ma;
    uint8_t  led1_reg;           /* SGM37864 reg 0x05 (0..255) */
    uint8_t  led2_reg;           /* SGM37864 reg 0x06 (0..255) */
    uint8_t  led1_en;            /* 0 or 1 */
    uint8_t  led2_en;            /* 0 or 1 */
} dijun_torch_solution_t;

static inline uint32_t dijun_torch_legacy_gear_to_level(uint32_t gear) {
    static const uint32_t kGearLevels[6] = { 0U, 105U, 149U, 191U, 227U, 255U };
    return (gear <= 5U) ? kGearLevels[gear] : 255U;
}

static inline uint32_t dijun_torch_level_to_legacy_gear(uint32_t level) {
    if (level == 0U) return 0U;
    if (level <= 115U) return 1U;
    if (level <= 165U) return 2U;
    if (level <= 205U) return 3U;
    if (level <= 238U) return 4U;
    return 5U;
}

static inline uint8_t dijun_torch_cma_to_sgm37864_reg(uint32_t cma) {
    if (cma < 98U) return 0U;
    /* reg = clamp(round((I_ma - 0.98) / 1.96), 0, 255) in centi-mA */
    uint32_t num = (cma - 98U) + 98U; /* +0.5 * 196 for rounding */
    uint32_t reg = num / 196U;
    if (reg > 255U) reg = 255U;
    return (uint8_t)reg;
}

/* Normalize thermal_zone/temp raw integer to millidegrees Celsius.
 * Handles:
 *   - millidegrees C: |raw| >= 1500 (e.g. 25000 -> 25000 mC, 65000 -> 65000 mC)
 *   - deci-degrees C: 150 <= |raw| < 1500 or -150 < raw < -40 (e.g. 650 -> 65000 mC; NEVER 650 mC!)
 *   - whole degrees C: -40 <= raw < 150 (e.g. 65 -> 65000 mC)
 * Rejects out-of-range values (< -40000 or > 150000) with -ERANGE. */
static inline int dijun_torch_normalize_sysfs_temp_mc(long raw_val, int32_t *out_mc) {
    if (!out_mc) return -EINVAL;
    *out_mc = DIJUN_TORCH_THERM_UNKNOWN_MC;
    if (raw_val < (long)DIJUN_TORCH_THERM_MIN_VALID_MC ||
        raw_val > (long)DIJUN_TORCH_THERM_MAX_VALID_MC) {
        return -ERANGE;
    }
    long mc = 0L;
    if (raw_val >= 1500L || raw_val <= -1500L) {
        mc = raw_val;
    } else if ((raw_val >= 150L && raw_val < 1500L) ||
               (raw_val <= -150L && raw_val > -1500L) ||
               (raw_val < -40L && raw_val > -150L)) {
        mc = raw_val * 100L;
    } else {
        mc = raw_val * 1000L;
    }
    if (mc < (long)DIJUN_TORCH_THERM_MIN_VALID_MC ||
        mc > (long)DIJUN_TORCH_THERM_MAX_VALID_MC) {
        return -ERANGE;
    }
    *out_mc = (int32_t)mc;
    return 0;
}

static inline uint32_t dijun_torch_thermal_cap_cma(int32_t flash_therm_mc, uint32_t *state_out) {
    /* Fail-Closed conservative clamp when thermal sensor is missing/invalid (NEVER assume 25 C!) */
    if (flash_therm_mc == DIJUN_TORCH_THERM_UNKNOWN_MC ||
        flash_therm_mc < DIJUN_TORCH_THERM_MIN_VALID_MC ||
        flash_therm_mc > DIJUN_TORCH_THERM_MAX_VALID_MC) {
        if (state_out) *state_out = DIJUN_TORCH_THERM_STATE_CRIT_CLAMP;
        return DIJUN_TORCH_THERM_CRIT_CMA;
    }
    if (flash_therm_mc >= DIJUN_TORCH_THERM_SHUTOFF_MC) {
        if (state_out) *state_out = DIJUN_TORCH_THERM_STATE_SHUTOFF;
        return 0U;
    }
    if (flash_therm_mc >= DIJUN_TORCH_THERM_CRIT_MC) {
        if (state_out) *state_out = DIJUN_TORCH_THERM_STATE_CRIT_CLAMP;
        return DIJUN_TORCH_THERM_CRIT_CMA;
    }
    if (flash_therm_mc >= DIJUN_TORCH_THERM_WARN_MC) {
        if (state_out) *state_out = DIJUN_TORCH_THERM_STATE_WARN_DERATE;
        uint32_t delta = (uint32_t)(flash_therm_mc - DIJUN_TORCH_THERM_WARN_MC);
        uint32_t span  = (uint32_t)(DIJUN_TORCH_THERM_CRIT_MC - DIJUN_TORCH_THERM_WARN_MC);
        uint32_t drop  = (uint32_t)(((uint64_t)(DIJUN_TORCH_MAX_TOTAL_CMA - DIJUN_TORCH_THERM_WARN_END_CMA) *
                                     (uint64_t)delta) / (uint64_t)span);
        uint32_t cap = (drop >= DIJUN_TORCH_MAX_TOTAL_CMA)
                           ? DIJUN_TORCH_THERM_WARN_END_CMA
                           : (DIJUN_TORCH_MAX_TOTAL_CMA - drop);
        if (cap < DIJUN_TORCH_THERM_WARN_END_CMA) cap = DIJUN_TORCH_THERM_WARN_END_CMA;
        return cap;
    }
    if (state_out) *state_out = DIJUN_TORCH_THERM_STATE_NORMAL;
    return DIJUN_TORCH_MAX_TOTAL_CMA;
}

static inline int dijun_torch_solve(uint32_t level, uint32_t cct_0_100,
                                    uint32_t dual_cct_verified, uint32_t led_polarity,
                                    int32_t flash_therm_mc,
                                    dijun_torch_solution_t *out) {
    if (!out) return -EINVAL;
    if (level > DIJUN_TORCH_MAX_LEVEL || cct_0_100 > DIJUN_TORCH_MAX_CCT) {
        return -ERANGE;
    }
    memset(out, 0, sizeof(*out));
    out->level = level;
    out->requested_cct = cct_0_100;
    out->dual_cct_verified = dual_cct_verified ? 1U : 0U;
    out->led_polarity = led_polarity ? 1U : 0U;
    out->raw_total_cma = kDijunTorchGammaCma[level];
    out->thermal_sensor_ok = (flash_therm_mc != DIJUN_TORCH_THERM_UNKNOWN_MC &&
                              flash_therm_mc >= DIJUN_TORCH_THERM_MIN_VALID_MC &&
                              flash_therm_mc <= DIJUN_TORCH_THERM_MAX_VALID_MC) ? 1U : 0U;
    out->thermal_cap_cma = dijun_torch_thermal_cap_cma(flash_therm_mc, &out->thermal_state);

    uint32_t eff_cma = out->raw_total_cma;
    if (eff_cma > out->thermal_cap_cma) eff_cma = out->thermal_cap_cma;
    if (eff_cma > DIJUN_TORCH_MAX_TOTAL_CMA) eff_cma = DIJUN_TORCH_MAX_TOTAL_CMA;
    out->eff_total_cma = eff_cma;

    if (level == 0U || eff_cma == 0U) {
        if (out->thermal_state == DIJUN_TORCH_THERM_STATE_SHUTOFF) {
            out->level = 0U;
        }
        out->effective_cct = out->dual_cct_verified ? cct_0_100 : 50U;
        return 0;
    }

    if (!out->dual_cct_verified) {
        /* Mode B (default zero-fabrication safe mode): matched 50%/50% current share */
        out->effective_cct = 50U;
        out->led1_cma = eff_cma / 2U;
        out->led2_cma = eff_cma - out->led1_cma;
    } else {
        /* Mode A (live CIT confirmed dual-phosphor CCT): constant total current & heat */
        out->effective_cct = cct_0_100;
        uint32_t cool_cma = (uint32_t)(((uint64_t)eff_cma * (uint64_t)cct_0_100 + 50ULL) / 100ULL);
        if (cool_cma > eff_cma) cool_cma = eff_cma;
        uint32_t warm_cma = eff_cma - cool_cma;
        if (out->led_polarity == 0U) {
            out->led1_cma = cool_cma;
            out->led2_cma = warm_cma;
        } else {
            out->led1_cma = warm_cma;
            out->led2_cma = cool_cma;
        }
    }

    out->eff_total_ma = (eff_cma + 50U) / 100U;
    if (out->eff_total_ma > DIJUN_TORCH_MAX_TOTAL_MA) {
        out->eff_total_ma = DIJUN_TORCH_MAX_TOTAL_MA;
    }
    if (out->eff_total_ma == 0U) out->eff_total_ma = 1U;

    out->led1_ma = (out->led1_cma + 50U) / 100U;
    out->led2_ma = (out->led2_cma + 50U) / 100U;
    if (out->led1_ma + out->led2_ma > out->eff_total_ma) {
        if (out->led1_ma >= out->led2_ma && out->led1_ma > 0U) out->led1_ma--;
        else if (out->led2_ma > 0U) out->led2_ma--;
    }
    if (out->led1_ma + out->led2_ma > DIJUN_TORCH_MAX_TOTAL_MA) {
        uint32_t over = (out->led1_ma + out->led2_ma) - DIJUN_TORCH_MAX_TOTAL_MA;
        if (out->led2_ma >= over) out->led2_ma -= over;
        else {
            over -= out->led2_ma;
            out->led2_ma = 0U;
            out->led1_ma = (out->led1_ma > over) ? (out->led1_ma - over) : 0U;
        }
    }

    out->led1_reg = dijun_torch_cma_to_sgm37864_reg(out->led1_cma);
    out->led2_reg = dijun_torch_cma_to_sgm37864_reg(out->led2_cma);
    out->led1_en = (out->led1_cma >= 98U && out->led1_ma > 0U) ? 1U : 0U;
    out->led2_en = (out->led2_cma >= 98U && out->led2_ma > 0U) ? 1U : 0U;
    return 0;
}

/* Parse "SET_TORCH <level_0_255> [<cct_0_100>]", "SET_TORCH_GEAR <0..5>",
 * or "level=<0..255>\ncct=<0..100>\n" (also rejects explicit ma > 500 Fail-Closed). */
static inline int dijun_torch_parse_request(const char *req,
                                            uint32_t *out_level,
                                            uint32_t *out_cct) {
    if (!req || !req[0] || !out_level || !out_cct) return -EINVAL;
    while (*req == ' ' || *req == '\t') req++;

    if (strncmp(req, "SET_TORCH_GEAR", 14U) == 0 &&
        (req[14] == ' ' || req[14] == '\t')) {
        long gear = -1;
        char extra = '\0';
        if (sscanf(req + 15, "%ld %c", &gear, &extra) != 1) return -EINVAL;
        if (gear < 0 || gear > 5) return -ERANGE;
        *out_level = dijun_torch_legacy_gear_to_level((uint32_t)gear);
        *out_cct = 50U;
        return 0;
    }

    if (strncmp(req, "SET_TORCH", 9U) == 0 &&
        (req[9] == ' ' || req[9] == '\t')) {
        long lvl = -1, cct = 50;
        char extra = '\0';
        int n = sscanf(req + 10, "%ld %ld %c", &lvl, &cct, &extra);
        if (n != 1 && n != 2) return -EINVAL;
        if (lvl < 0 || lvl > 255 || cct < 0 || cct > 100) return -ERANGE;
        *out_level = (uint32_t)lvl;
        *out_cct = (uint32_t)cct;
        return 0;
    }

    /* Key=value form: level=.. / gear=.. / cct=.. / max_ma=.. / req_ma=.. */
    int has_level = 0, has_gear = 0;
    long lvl = 0, gear = 0, cct = 50, req_ma = 0;
    int has_ma = 0;

    const char *p = req;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        char line[96];
        if (llen >= sizeof(line)) return -EINVAL;
        memcpy(line, p, llen);
        line[llen] = '\0';
        while (llen > 0U && (line[llen - 1U] == '\r' || line[llen - 1U] == ' ')) {
            line[--llen] = '\0';
        }
        p = nl ? (nl + 1) : (p + llen);
        if (line[0] == '\0' || line[0] == '#') continue;

        char *eq = strchr(line, '=');
        if (!eq || eq == line || eq[1] == '\0') return -EINVAL;
        *eq = '\0';
        char *ep = NULL;
        errno = 0;
        long val = strtol(eq + 1, &ep, 10);
        if (errno != 0 || !ep || *ep != '\0') return -EINVAL;

        if (strcmp(line, "level") == 0) {
            if (val < 0 || val > 255) return -ERANGE;
            lvl = val;
            has_level = 1;
        } else if (strcmp(line, "gear") == 0 || strcmp(line, "torch_gear") == 0) {
            if (val < 0 || val > 5) return -ERANGE;
            gear = val;
            has_gear = 1;
        } else if (strcmp(line, "cct") == 0 || strcmp(line, "cct_0_100") == 0) {
            if (val < 0 || val > 100) return -ERANGE;
            cct = val;
        } else if (strcmp(line, "torch_ma") == 0 || strcmp(line, "req_ma") == 0 ||
                   strcmp(line, "max_ma") == 0) {
            if (val < 0 || val > (long)DIJUN_TORCH_MAX_TOTAL_MA) return -ERANGE;
            req_ma = val;
            has_ma = 1;
        } else {
            return -EINVAL;
        }
    }

    if (has_ma && req_ma > (long)DIJUN_TORCH_MAX_TOTAL_MA) return -ERANGE;
    if (has_level) {
        *out_level = (uint32_t)lvl;
    } else if (has_gear) {
        *out_level = dijun_torch_legacy_gear_to_level((uint32_t)gear);
    } else {
        return -EINVAL;
    }
    *out_cct = (uint32_t)cct;
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_TORCH_MATH_H */
