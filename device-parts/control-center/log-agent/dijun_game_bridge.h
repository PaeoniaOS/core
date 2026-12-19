/* SPDX-License-Identifier: Apache-2.0
 * dijun_game_bridge.h - Zero-extra-daemon Game Assistant bridge state validator,
 * OS4 31-game fastinput (300Hz) classifier, and Contract A v1 atomic formatter.
 *
 * Architecture Contract (R4P10 Stage 2 / Contract A SSOT):
 *   - Strictly aligns with bsp/include/dijun_r4p10_contracts.h Contract A:
 *       all 14 mandatory keys (schema_version=1, boot_id, mono_ms, ttl_ms=15000,
 *       active, event_type enum string, pid, uid, render_tid, min_fps, max_fps,
 *       perf_mode 0..3, game_bypass_enable, game_bypass_soc_min [20,95]).
 *   - Strictly NEVER emits or accepts deprecated keys:
 *       timestamp_ms, bypass_soc_min, bypass_threshold, bypass_enable.
 *   - ZERO patch to donor AppAssistant.hap / GameService.hap.
 *   - ZERO direct /sys/ writes from bridge layer (single-writer invariant).
 */
#ifndef DIJUN_GAME_BRIDGE_H
#define DIJUN_GAME_BRIDGE_H

#include "../../../include/dijun_r4p10_contracts.h"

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

#define DIJUN_GAME_BRIDGE_STATE_FILE    "game_bridge.state"
#define DIJUN_GAME_BYPASS_MIN_PCT       DIJUN_R4P10_GAME_BYPASS_SOC_MIN
#define DIJUN_GAME_BYPASS_MAX_PCT       DIJUN_R4P10_GAME_BYPASS_SOC_MAX
#define DIJUN_GAME_BYPASS_DEFAULT_PCT   DIJUN_R4P10_GAME_BYPASS_SOC_DEFAULT
#define DIJUN_GAME_BRIDGE_TTL_MS        DIJUN_R4P10_GAME_BRIDGE_TTL_DEFAULT_MS

/* Exact 31-entry (30 unique bundle IDs) fastinput list from Xiaomi OS4.0.5.0
 * odm/etc/touch/gameturbotool-fastinput.json (300 Hz touch report rate). */
static const char *const kDijunOs4FastinputGames[] = {
    "com.tencent.tmgp.sgame",
    "com.tencent.tmgp.pubgmhd",
    "com.tencent.lolm",
    "com.tencent.tmgp.cf",
    "com.tencent.tmgp.cod",
    "com.tencent.tmgp.speedmobile",
    "com.tencent.tmgp.supercell.brawlstars",
    "com.tencent.tmgp.WePop",
    "com.netease.mc.mi",
    "com.miHoYo.ys.mi",
    "com.miHoYo.GenshinImpact",
    "com.miHoYo.Yuanshen",
    "com.miHoYo.hkrpg",
    "com.mengguitg.mi",
    "com.fy.fcds.mi",
    "com.pokemon.awakening.mi",
    "com.carrot.carrotfantasy",
    "com.qiqi.game.dmmtwo.mi",
    "xtdyd.adh.mi",
    "com.hshuochairenwangzhe.mi",
    "com.zouchumigong02.mi",
    "com.qidian.dldl.mi",
    "com.fy.jldzz.mi",
    "com.outfit7.mytalkingtomfriends.mi",
    "com.je.skgame",
    "tldhz.adh.mi",
    "com.wonder.hxhcr.mi",
    "com.imangi.templerun2",
    "com.outfit7.herodash.mi",
    "com.kiloo.subwaysurf"
};

typedef struct {
    uint32_t                 schema_version;       /* 1 */
    char                     boot_id[DIJUN_R4P10_BOOT_ID_BUF_SIZE];
    uint64_t                 mono_ms;
    uint32_t                 ttl_ms;               /* [3000, 60000], default 15000 */
    uint32_t                 active;               /* 0=inactive/exit, 1=active foreground game */
    dijun_r4p10_game_event_t event_type;           /* none|launch|scene|fps_change|exit */
    char                     bundle[96];
    int32_t                  pid;
    uint32_t                 uid;
    int32_t                  render_tid;
    uint32_t                 min_fps;
    uint32_t                 max_fps;
    uint32_t                 perf_mode;            /* 0..3 */
    uint32_t                 game_bypass_enable;   /* 0 or 1 */
    uint32_t                 game_bypass_soc_min;  /* clamped to [20, 95], default 80 */
    uint32_t                 shorten_aibar;        /* 0 or 1 */
    uint32_t                 forbid_knuckle;       /* 0 or 1 */
    uint32_t                 fastinput_300hz;      /* derived: 1 if bundle in OS4 31-game list */
    uint32_t                 touch_game_mode;      /* derived: 0 or 1 */
    uint32_t                 touch_report_rate_hz; /* derived: 135 (idle), 240 (game), 300 (fastinput) */
    uint32_t                 edge_long_px;         /* derived: 0 or 60 */
    uint32_t                 edge_short_px;        /* derived: 0 or 70 */
} dijun_game_bridge_state_t;

static inline int dijun_game_is_fastinput_300hz(const char *bundle) {
    if (!bundle || !bundle[0]) return 0;
    size_t n = sizeof(kDijunOs4FastinputGames) / sizeof(kDijunOs4FastinputGames[0]);
    for (size_t i = 0U; i < n; ++i) {
        if (strcmp(bundle, kDijunOs4FastinputGames[i]) == 0) return 1;
    }
    return 0;
}

static inline int dijun_game_bundle_valid(const char *s) {
    if (!s) return 0;
    if (s[0] == '\0') return 1; /* Empty allowed when inactive/exiting */
    size_t len = strlen(s);
    if (len >= 96U) return 0;
    if (strstr(s, "..") != NULL) return 0;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '.' || c == '_' || c == '-')) return 0;
    }
    return 1;
}

static inline const char *dijun_game_perf_profile_name(uint32_t active, uint32_t perf_mode) {
    if (!active) return "DAILY_BALANCED";
    if (perf_mode >= 3U) return "EXTREME_TURBO";
    if (perf_mode == 2U) return "GEEK_PERFORMANCE";
    if (perf_mode == 1U) return "GAME_SMOOTH_60_120";
    return "DAILY_BALANCED";
}

static inline void dijun_game_bridge_to_v1(const dijun_game_bridge_state_t *st,
                                           dijun_r4p10_game_bridge_v1_t *v1) {
    if (!st || !v1) return;
    memset(v1, 0, sizeof(*v1));
    v1->schema_version = st->schema_version;
    memcpy(v1->boot_id, st->boot_id, sizeof(v1->boot_id));
    v1->boot_id[DIJUN_R4P10_BOOT_ID_LEN] = '\0';
    v1->mono_ms = st->mono_ms;
    v1->ttl_ms = st->ttl_ms;
    v1->active = st->active ? 1U : 0U;
    v1->event_type = st->event_type;
    v1->pid = st->pid;
    v1->uid = st->uid;
    v1->render_tid = st->render_tid;
    v1->min_fps = st->min_fps;
    v1->max_fps = st->max_fps;
    v1->perf_mode = st->perf_mode;
    v1->game_bypass_enable = st->game_bypass_enable ? 1U : 0U;
    v1->game_bypass_soc_min = st->game_bypass_soc_min;
}

/* Parse key=value bridge sync payload strictly under Contract A v1:
 *   - Rejects deprecated keys (timestamp_ms, bypass_soc_min, bypass_threshold, bypass_enable).
 *   - Parses canonical event_type enum strings (none|launch|scene|fps_change|exit).
 *   - Enforces auto-zero safety (render_tid=0, min_fps=0, max_fps=0, active=0, event_type=exit)
 *     on exit/inactive transitions. */
static inline int dijun_game_bridge_parse_and_normalize_v1(const char *body,
                                                           const char *boot_id,
                                                           uint64_t now_mono_ms,
                                                           dijun_game_bridge_state_t *out) {
    if (!body || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    out->schema_version = DIJUN_R4P10_GAME_BRIDGE_SCHEMA_VERSION;
    out->ttl_ms = DIJUN_R4P10_GAME_BRIDGE_TTL_DEFAULT_MS;
    out->game_bypass_soc_min = DIJUN_R4P10_GAME_BYPASS_SOC_DEFAULT;
    out->mono_ms = now_mono_ms;
    out->event_type = DIJUN_R4P10_GAME_EVENT_NONE;
    if (boot_id && dijun_r4p10_boot_id_is_valid(boot_id)) {
        memcpy(out->boot_id, boot_id, DIJUN_R4P10_BOOT_ID_LEN);
        out->boot_id[DIJUN_R4P10_BOOT_ID_LEN] = '\0';
    } else {
        snprintf(out->boot_id, sizeof(out->boot_id), "00000000-0000-0000-0000-000000000000");
    }

    int has_event_type = 0;
    const char *p = body;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        char line[160];
        if (llen >= sizeof(line)) return -EINVAL;
        memcpy(line, p, llen);
        line[llen] = '\0';
        while (llen > 0U && (line[llen - 1U] == '\r' || line[llen - 1U] == ' ')) {
            line[--llen] = '\0';
        }
        p = nl ? (nl + 1) : (p + llen);
        if (line[0] == '\0' || line[0] == '#') continue;

        char *eq = strchr(line, '=');
        if (!eq || eq == line) return -EINVAL;
        *eq = '\0';
        const char *k = line;
        const char *v = eq + 1;

        if (dijun_r4p10_is_deprecated_game_bridge_key(k) || strcmp(k, "bypass_enable") == 0) {
            return -EINVAL;
        }
        if (strcmp(k, "bundle") == 0) {
            if (!dijun_game_bundle_valid(v)) return -EINVAL;
            snprintf(out->bundle, sizeof(out->bundle), "%s", v);
            continue;
        }
        if (strcmp(k, DIJUN_R4P10_GB_KEY_EVENT_TYPE) == 0) {
            dijun_r4p10_game_event_t ev = DIJUN_R4P10_GAME_EVENT_NONE;
            if (!dijun_r4p10_game_event_from_str(v, &ev)) {
                return -EINVAL;
            }
            out->event_type = ev;
            has_event_type = 1;
            continue;
        }
        if (strcmp(k, DIJUN_R4P10_GB_KEY_BOOT_ID) == 0) {
            /* Producer always stamps authoritative kernel boot_id; accept valid format if supplied */
            if (!dijun_r4p10_boot_id_is_valid(v)) return -EINVAL;
            continue;
        }

        if (v[0] == '\0') return -EINVAL;
        char *ep = NULL;
        errno = 0;
        long lv = strtol(v, &ep, 10);
        if (errno != 0 || !ep || *ep != '\0') return -EINVAL;

        if (strcmp(k, DIJUN_R4P10_GB_KEY_SCHEMA_VERSION) == 0) {
            if (lv != (long)DIJUN_R4P10_GAME_BRIDGE_SCHEMA_VERSION) return -EINVAL;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_TTL_MS) == 0) {
            if (lv < (long)DIJUN_R4P10_GAME_BRIDGE_TTL_MIN_MS ||
                lv > (long)DIJUN_R4P10_GAME_BRIDGE_TTL_MAX_MS) {
                return -ERANGE;
            }
            out->ttl_ms = (uint32_t)lv;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_ACTIVE) == 0) {
            if (lv < 0 || lv > 1) return -ERANGE;
            out->active = (uint32_t)lv;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_PID) == 0) {
            if (lv < 0 || lv > 4194304L) return -ERANGE;
            out->pid = (int32_t)lv;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_UID) == 0) {
            if (lv < 0) return -ERANGE;
            out->uid = (uint32_t)lv;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_RENDER_TID) == 0) {
            if (lv < 0 || lv > 4194304L) return -ERANGE;
            out->render_tid = (int32_t)lv;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_MIN_FPS) == 0) {
            if (lv < 0 || lv > 240) return -ERANGE;
            out->min_fps = (uint32_t)lv;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_MAX_FPS) == 0) {
            if (lv < 0 || lv > 240) return -ERANGE;
            out->max_fps = (uint32_t)lv;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_PERF_MODE) == 0) {
            if (lv < (long)DIJUN_R4P10_GAME_PERF_MODE_MIN ||
                lv > (long)DIJUN_R4P10_GAME_PERF_MODE_MAX) {
                return -ERANGE;
            }
            out->perf_mode = (uint32_t)lv;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_GAME_BYPASS_ENABLE) == 0) {
            if (lv < 0 || lv > 1) return -ERANGE;
            out->game_bypass_enable = (uint32_t)lv;
        } else if (strcmp(k, DIJUN_R4P10_GB_KEY_GAME_BYPASS_SOC_MIN) == 0) {
            if (lv < 0 || lv > 100) return -ERANGE;
            uint32_t t = (uint32_t)lv;
            if (t < DIJUN_R4P10_GAME_BYPASS_SOC_MIN) t = DIJUN_R4P10_GAME_BYPASS_SOC_MIN;
            if (t > DIJUN_R4P10_GAME_BYPASS_SOC_MAX) t = DIJUN_R4P10_GAME_BYPASS_SOC_MAX;
            out->game_bypass_soc_min = t;
        } else if (strcmp(k, "shorten_aibar") == 0) {
            if (lv < 0 || lv > 1) return -ERANGE;
            out->shorten_aibar = (uint32_t)lv;
        } else if (strcmp(k, "forbid_knuckle") == 0) {
            if (lv < 0 || lv > 1) return -ERANGE;
            out->forbid_knuckle = (uint32_t)lv;
        } else {
            return -EINVAL;
        }
    }

    /* Safety normalization: exit, none, active==0, pid<=0, or empty bundle -> SAFE ZERO */
    if (!out->active ||
        out->event_type == DIJUN_R4P10_GAME_EVENT_EXIT ||
        (has_event_type && out->event_type == DIJUN_R4P10_GAME_EVENT_NONE) ||
        out->pid <= 0 || out->bundle[0] == '\0') {
        out->active = 0U;
        if (!has_event_type || out->event_type != DIJUN_R4P10_GAME_EVENT_NONE) {
            out->event_type = DIJUN_R4P10_GAME_EVENT_EXIT;
        }
        out->bundle[0] = '\0';
        out->pid = 0;
        out->uid = 0U;
        out->render_tid = 0;
        out->min_fps = 0U;
        out->max_fps = 0U;
        out->perf_mode = 0U;
        out->game_bypass_enable = 0U;
        out->fastinput_300hz = 0U;
        out->touch_game_mode = 0U;
        out->touch_report_rate_hz = 135U;
        out->edge_long_px = 0U;
        out->edge_short_px = 0U;
    } else {
        if (!has_event_type ||
            out->event_type == DIJUN_R4P10_GAME_EVENT_NONE ||
            out->event_type == DIJUN_R4P10_GAME_EVENT_EXIT) {
            out->event_type = DIJUN_R4P10_GAME_EVENT_LAUNCH;
        }
        out->fastinput_300hz = dijun_game_is_fastinput_300hz(out->bundle) ? 1U : 0U;
        out->touch_game_mode = 1U;
        out->touch_report_rate_hz = out->fastinput_300hz ? 300U : 240U;
        out->edge_long_px = 60U;
        out->edge_short_px = 70U;
    }

    if (now_mono_ms > 0ULL) {
        dijun_r4p10_game_bridge_v1_t v1;
        dijun_game_bridge_to_v1(out, &v1);
        if (dijun_r4p10_game_bridge_validate(&v1, out->boot_id, now_mono_ms) != DIJUN_R4P10_GB_VALID) {
            return -EINVAL;
        }
    }
    return 0;
}

static inline int dijun_game_bridge_parse_and_normalize(const char *body,
                                                        uint64_t now_mono_ms,
                                                        dijun_game_bridge_state_t *out) {
    return dijun_game_bridge_parse_and_normalize_v1(
        body, "00000000-0000-0000-0000-000000000000", now_mono_ms, out);
}

static inline int dijun_game_bridge_format_state(const dijun_game_bridge_state_t *st,
                                                 char *out, size_t cap) {
    if (!st || !out || cap < 384U) return -EINVAL;
    const char *bid = dijun_r4p10_boot_id_is_valid(st->boot_id)
                          ? st->boot_id
                          : "00000000-0000-0000-0000-000000000000";
    uint32_t ttl = dijun_r4p10_ttl_ms_is_valid(st->ttl_ms)
                       ? st->ttl_ms
                       : DIJUN_R4P10_GAME_BRIDGE_TTL_DEFAULT_MS;
    uint32_t soc_min = st->game_bypass_soc_min;
    if (soc_min < DIJUN_R4P10_GAME_BYPASS_SOC_MIN) soc_min = DIJUN_R4P10_GAME_BYPASS_SOC_MIN;
    if (soc_min > DIJUN_R4P10_GAME_BYPASS_SOC_MAX) soc_min = DIJUN_R4P10_GAME_BYPASS_SOC_MAX;
    int n = snprintf(
        out, cap,
        "# Atomic Game Assistant Bridge State v1 (Contract A SSOT)\n"
        DIJUN_R4P10_GB_KEY_SCHEMA_VERSION "=%u\n"
        DIJUN_R4P10_GB_KEY_BOOT_ID "=%s\n"
        DIJUN_R4P10_GB_KEY_MONO_MS "=%llu\n"
        DIJUN_R4P10_GB_KEY_TTL_MS "=%u\n"
        DIJUN_R4P10_GB_KEY_ACTIVE "=%u\n"
        DIJUN_R4P10_GB_KEY_EVENT_TYPE "=%s\n"
        DIJUN_R4P10_GB_KEY_PID "=%d\n"
        DIJUN_R4P10_GB_KEY_UID "=%u\n"
        DIJUN_R4P10_GB_KEY_RENDER_TID "=%d\n"
        DIJUN_R4P10_GB_KEY_MIN_FPS "=%u\n"
        DIJUN_R4P10_GB_KEY_MAX_FPS "=%u\n"
        DIJUN_R4P10_GB_KEY_PERF_MODE "=%u\n"
        DIJUN_R4P10_GB_KEY_GAME_BYPASS_ENABLE "=%u\n"
        DIJUN_R4P10_GB_KEY_GAME_BYPASS_SOC_MIN "=%u\n"
        "bundle=%s\n"
        "perf_profile=%s\n"
        "l3_mpam_mask=%s\n"
        "fastinput_300hz=%u\n"
        "touch_game_mode=%u\n"
        "touch_report_rate_hz=%u\n"
        "edge_long_px=%u\n"
        "edge_short_px=%u\n"
        "shorten_aibar=%u\n"
        "forbid_knuckle=%u\n",
        DIJUN_R4P10_GAME_BRIDGE_SCHEMA_VERSION,
        bid,
        (unsigned long long)st->mono_ms,
        ttl,
        st->active ? 1U : 0U,
        dijun_r4p10_game_event_to_str(st->event_type),
        (int)st->pid,
        st->uid,
        (int)st->render_tid,
        st->min_fps,
        st->max_fps,
        st->perf_mode,
        st->game_bypass_enable ? 1U : 0U,
        soc_min,
        st->bundle[0] ? st->bundle : "none",
        dijun_game_perf_profile_name(st->active, st->perf_mode),
        st->active ? "0xc0" : "0x00",
        st->fastinput_300hz ? 1U : 0U,
        st->touch_game_mode ? 1U : 0U,
        st->touch_report_rate_hz,
        st->edge_long_px,
        st->edge_short_px,
        st->shorten_aibar ? 1U : 0U,
        st->forbid_knuckle ? 1U : 0U);
    if (n <= 0 || (size_t)n >= cap) {
        out[0] = '\0';
        return -ENOSPC;
    }
    return n;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_GAME_BRIDGE_H */
