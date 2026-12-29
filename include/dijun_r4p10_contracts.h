/* SPDX-License-Identifier: Apache-2.0
 *
 * dijun_r4p10_contracts.h - R4P10 Cross-Track Authoritative Shared Contracts
 *
 * Single Source of Truth (SSOT) header for R4P10 Stage 2 parallel closure
 * across Display, PowerThermal, DeviceServices, and AudioBTAnCo tracks.
 *
 * Language compatibility:
 *   - Pure C11 (freestanding-safe; depends only on <stdbool.h>, <stddef.h>, <stdint.h>)
 *   - Pure C++17 (extern "C" linkage, static_assert enabled)
 *   - TypeScript mirror declarations included at the end of this header
 *
 * Contracts covered:
 *   - Contract A: /data/vendor/dijun/game_bridge.state v1 schema, boot_id/TTL/monotonic
 *                 freshness rules, deprecated key rejection, and normal vs game bypass decoupling
 *   - Contract B: SpatialDap / spatial audio effect backend profile (UI 0..4 <-> DSP 0..3) bidirectional mapping,
 *                 BT spatial audio, head tracker enable, and recenter sequence keys
 *   - Contract C: perf_daemon monotonic progress watchdog and thermal_scene.state v2
 *                 extension keys (anti-stale-game-refresh invariant + tz_valid_mask)
 */
#ifndef DIJUN_R4P10_CONTRACTS_H
#define DIJUN_R4P10_CONTRACTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__cplusplus)
#define DIJUN_R4P10_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
#define DIJUN_R4P10_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#else
#define DIJUN_R4P10_STATIC_ASSERT(cond, msg)
#endif

/* Internal freestanding ASCII string helpers (zero external libc dependencies) */
static inline size_t dijun_r4p10_strlen_(const char *s)
{
    size_t n = 0U;
    if (!s) {
        return 0U;
    }
    while (s[n] != '\0') {
        ++n;
    }
    return n;
}

static inline bool dijun_r4p10_streq_(const char *a, const char *b)
{
    size_t i = 0U;
    if (!a || !b) {
        return false;
    }
    while (a[i] != '\0' && b[i] != '\0') {
        if (a[i] != b[i]) {
            return false;
        }
        ++i;
    }
    return a[i] == b[i];
}

static inline bool dijun_r4p10_is_hex_char_(char c)
{
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

/* ============================================================================
 * CONTRACT A: /data/vendor/dijun/game_bridge.state v1 Authoritative Schema
 * ============================================================================
 * Persistence contract:
 *   - Path: /data/vendor/dijun/game_bridge.state
 *   - Write protocol: atomic write to sibling temp file + fsync(fd) + rename()
 *   - Permissions: 0644 (single producer: dijun_ctrl_agent; read-only consumers:
 *     dijun_xring_perf_daemon, pd_jeita_guard, touch/display bridges)
 *   - Consumers MUST NOT trust any file written by a previous boot (boot_id mismatch),
 *     nor any missing/future/expired mono_ms timestamp.
 *   - Normal daily 80% charging bypass (normal_bypass_enable) and game charging bypass
 *     (game_bypass_enable) are strictly decoupled orthogonal switches.
 */

#define DIJUN_R4P10_GAME_BRIDGE_PATH             "/data/vendor/dijun/game_bridge.state"
#define DIJUN_R4P10_GAME_BRIDGE_FILE_MODE        0644U
#define DIJUN_R4P10_GAME_BRIDGE_SCHEMA_VERSION   1U
#define DIJUN_R4P10_BOOT_ID_PROC_PATH            "/proc/sys/kernel/random/boot_id"
#define DIJUN_R4P10_BOOT_ID_LEN                  36U
#define DIJUN_R4P10_BOOT_ID_BUF_SIZE             37U

#define DIJUN_R4P10_GAME_BRIDGE_TTL_DEFAULT_MS   15000U
#define DIJUN_R4P10_GAME_BRIDGE_TTL_MIN_MS       3000U
#define DIJUN_R4P10_GAME_BRIDGE_TTL_MAX_MS       60000U

#define DIJUN_R4P10_GAME_PERF_MODE_MIN           0U
#define DIJUN_R4P10_GAME_PERF_MODE_MAX           3U

#define DIJUN_R4P10_GAME_BYPASS_SOC_DEFAULT      80U
#define DIJUN_R4P10_GAME_BYPASS_SOC_MIN          20U
#define DIJUN_R4P10_GAME_BYPASS_SOC_MAX          95U

/* Mandatory v1 keys for game_bridge.state */
#define DIJUN_R4P10_GB_KEY_SCHEMA_VERSION        "schema_version"
#define DIJUN_R4P10_GB_KEY_BOOT_ID               "boot_id"
#define DIJUN_R4P10_GB_KEY_MONO_MS               "mono_ms"
#define DIJUN_R4P10_GB_KEY_TTL_MS                "ttl_ms"
#define DIJUN_R4P10_GB_KEY_ACTIVE                "active"
#define DIJUN_R4P10_GB_KEY_EVENT_TYPE            "event_type"
#define DIJUN_R4P10_GB_KEY_PID                   "pid"
#define DIJUN_R4P10_GB_KEY_UID                   "uid"
#define DIJUN_R4P10_GB_KEY_RENDER_TID            "render_tid"
#define DIJUN_R4P10_GB_KEY_MIN_FPS               "min_fps"
#define DIJUN_R4P10_GB_KEY_MAX_FPS               "max_fps"
#define DIJUN_R4P10_GB_KEY_PERF_MODE             "perf_mode"
#define DIJUN_R4P10_GB_KEY_GAME_BYPASS_ENABLE    "game_bypass_enable"
#define DIJUN_R4P10_GB_KEY_GAME_BYPASS_SOC_MIN   "game_bypass_soc_min"

/* Orthogonal normal 80% charging bypass switch key (stored in charging policy, NOT game_bridge.state) */
#define DIJUN_R4P10_KEY_NORMAL_BYPASS_ENABLE     "normal_bypass_enable"

/* Deprecated / forbidden ambiguous keys (MUST NOT be emitted or relied upon in v1) */
#define DIJUN_R4P10_GB_DEPRECATED_TIMESTAMP_MS      "timestamp_ms"
#define DIJUN_R4P10_GB_DEPRECATED_BYPASS_SOC_MIN    "bypass_soc_min"
#define DIJUN_R4P10_GB_DEPRECATED_BYPASS_THRESHOLD  "bypass_threshold"

typedef enum {
    DIJUN_R4P10_GAME_EVENT_NONE       = 0,
    DIJUN_R4P10_GAME_EVENT_LAUNCH     = 1,
    DIJUN_R4P10_GAME_EVENT_SCENE      = 2,
    DIJUN_R4P10_GAME_EVENT_FPS_CHANGE = 3,
    DIJUN_R4P10_GAME_EVENT_EXIT       = 4,
    DIJUN_R4P10_GAME_EVENT_COUNT      = 5
} dijun_r4p10_game_event_t;

typedef enum {
    DIJUN_R4P10_GB_VALID                 = 0,
    DIJUN_R4P10_GB_ERR_NULL              = -1,
    DIJUN_R4P10_GB_ERR_SCHEMA_VERSION    = -2,
    DIJUN_R4P10_GB_ERR_BOOT_ID_FORMAT    = -3,
    DIJUN_R4P10_GB_ERR_BOOT_ID_MISMATCH  = -4,
    DIJUN_R4P10_GB_ERR_MONO_MISSING      = -5,
    DIJUN_R4P10_GB_ERR_MONO_FUTURE       = -6,
    DIJUN_R4P10_GB_ERR_TTL_RANGE         = -7,
    DIJUN_R4P10_GB_ERR_EXPIRED           = -8,
    DIJUN_R4P10_GB_ERR_EVENT_TYPE        = -9,
    DIJUN_R4P10_GB_ERR_PERF_MODE         = -10,
    DIJUN_R4P10_GB_ERR_BYPASS_RANGE      = -11,
    DIJUN_R4P10_GB_ERR_ACTIVE_IDENTITY   = -12
} dijun_r4p10_gb_status_t;

typedef struct {
    uint32_t schema_version;
    char     boot_id[DIJUN_R4P10_BOOT_ID_BUF_SIZE];
    uint64_t mono_ms;
    uint32_t ttl_ms;
    uint32_t active;
    dijun_r4p10_game_event_t event_type;
    int32_t  pid;
    uint32_t uid;
    int32_t  render_tid;
    uint32_t min_fps;
    uint32_t max_fps;
    uint32_t perf_mode;
    uint32_t game_bypass_enable;
    uint32_t game_bypass_soc_min;
} dijun_r4p10_game_bridge_v1_t;

static inline bool dijun_r4p10_boot_id_is_valid(const char *boot_id)
{
    size_t i = 0U;
    if (!boot_id || dijun_r4p10_strlen_(boot_id) != DIJUN_R4P10_BOOT_ID_LEN) {
        return false;
    }
    for (i = 0U; i < DIJUN_R4P10_BOOT_ID_LEN; ++i) {
        if (i == 8U || i == 13U || i == 18U || i == 23U) {
            if (boot_id[i] != '-') {
                return false;
            }
        } else if (!dijun_r4p10_is_hex_char_(boot_id[i])) {
            return false;
        }
    }
    return true;
}

static inline bool dijun_r4p10_is_deprecated_game_bridge_key(const char *key)
{
    if (!key) {
        return false;
    }
    return dijun_r4p10_streq_(key, DIJUN_R4P10_GB_DEPRECATED_TIMESTAMP_MS) ||
           dijun_r4p10_streq_(key, DIJUN_R4P10_GB_DEPRECATED_BYPASS_SOC_MIN) ||
           dijun_r4p10_streq_(key, DIJUN_R4P10_GB_DEPRECATED_BYPASS_THRESHOLD);
}

static inline const char *dijun_r4p10_game_event_to_str(dijun_r4p10_game_event_t ev)
{
    switch (ev) {
    case DIJUN_R4P10_GAME_EVENT_NONE:
        return "none";
    case DIJUN_R4P10_GAME_EVENT_LAUNCH:
        return "launch";
    case DIJUN_R4P10_GAME_EVENT_SCENE:
        return "scene";
    case DIJUN_R4P10_GAME_EVENT_FPS_CHANGE:
        return "fps_change";
    case DIJUN_R4P10_GAME_EVENT_EXIT:
        return "exit";
    default:
        return "none";
    }
}

static inline bool dijun_r4p10_game_event_from_str(const char *s, dijun_r4p10_game_event_t *out)
{
    if (!s || !out) {
        return false;
    }
    if (dijun_r4p10_streq_(s, "none")) {
        *out = DIJUN_R4P10_GAME_EVENT_NONE;
        return true;
    }
    if (dijun_r4p10_streq_(s, "launch")) {
        *out = DIJUN_R4P10_GAME_EVENT_LAUNCH;
        return true;
    }
    if (dijun_r4p10_streq_(s, "scene")) {
        *out = DIJUN_R4P10_GAME_EVENT_SCENE;
        return true;
    }
    if (dijun_r4p10_streq_(s, "fps_change")) {
        *out = DIJUN_R4P10_GAME_EVENT_FPS_CHANGE;
        return true;
    }
    if (dijun_r4p10_streq_(s, "exit")) {
        *out = DIJUN_R4P10_GAME_EVENT_EXIT;
        return true;
    }
    return false;
}

static inline bool dijun_r4p10_ttl_ms_is_valid(uint32_t ttl_ms)
{
    return (ttl_ms >= DIJUN_R4P10_GAME_BRIDGE_TTL_MIN_MS) &&
           (ttl_ms <= DIJUN_R4P10_GAME_BRIDGE_TTL_MAX_MS);
}

static inline bool dijun_r4p10_game_bypass_soc_is_valid(uint32_t soc_min)
{
    return (soc_min >= DIJUN_R4P10_GAME_BYPASS_SOC_MIN) &&
           (soc_min <= DIJUN_R4P10_GAME_BYPASS_SOC_MAX);
}

static inline dijun_r4p10_gb_status_t dijun_r4p10_game_bridge_validate(
    const dijun_r4p10_game_bridge_v1_t *st,
    const char *current_boot_id,
    uint64_t now_mono_ms)
{
    if (!st || !current_boot_id) {
        return DIJUN_R4P10_GB_ERR_NULL;
    }
    if (st->schema_version != DIJUN_R4P10_GAME_BRIDGE_SCHEMA_VERSION) {
        return DIJUN_R4P10_GB_ERR_SCHEMA_VERSION;
    }
    if (!dijun_r4p10_boot_id_is_valid(st->boot_id) ||
        !dijun_r4p10_boot_id_is_valid(current_boot_id)) {
        return DIJUN_R4P10_GB_ERR_BOOT_ID_FORMAT;
    }
    if (!dijun_r4p10_streq_(st->boot_id, current_boot_id)) {
        return DIJUN_R4P10_GB_ERR_BOOT_ID_MISMATCH;
    }
    if (st->mono_ms == 0ULL || now_mono_ms == 0ULL) {
        return DIJUN_R4P10_GB_ERR_MONO_MISSING;
    }
    if (st->mono_ms > now_mono_ms) {
        return DIJUN_R4P10_GB_ERR_MONO_FUTURE;
    }
    if (!dijun_r4p10_ttl_ms_is_valid(st->ttl_ms)) {
        return DIJUN_R4P10_GB_ERR_TTL_RANGE;
    }
    if ((now_mono_ms - st->mono_ms) > (uint64_t)st->ttl_ms) {
        return DIJUN_R4P10_GB_ERR_EXPIRED;
    }
    if ((uint32_t)st->event_type >= (uint32_t)DIJUN_R4P10_GAME_EVENT_COUNT) {
        return DIJUN_R4P10_GB_ERR_EVENT_TYPE;
    }
    if (st->perf_mode > DIJUN_R4P10_GAME_PERF_MODE_MAX) {
        return DIJUN_R4P10_GB_ERR_PERF_MODE;
    }
    if (st->active > 1U || st->game_bypass_enable > 1U ||
        !dijun_r4p10_game_bypass_soc_is_valid(st->game_bypass_soc_min)) {
        return DIJUN_R4P10_GB_ERR_BYPASS_RANGE;
    }
    if (st->active == 1U) {
        if (st->event_type == DIJUN_R4P10_GAME_EVENT_EXIT ||
            st->event_type == DIJUN_R4P10_GAME_EVENT_NONE ||
            st->pid <= 0) {
            return DIJUN_R4P10_GB_ERR_ACTIVE_IDENTITY;
        }
    }
    return DIJUN_R4P10_GB_VALID;
}

/* Decoupled charging bypass evaluator: normal 80% bypass and game bypass are strictly independent. */
static inline bool dijun_r4p10_should_engage_bypass(
    bool normal_bypass_enable,
    uint32_t normal_bypass_soc_min,
    bool game_bridge_valid_and_active,
    bool game_bypass_enable,
    uint32_t game_bypass_soc_min,
    uint32_t battery_soc_pct)
{
    bool normal_hit = normal_bypass_enable && (battery_soc_pct >= normal_bypass_soc_min);
    bool game_hit = game_bridge_valid_and_active &&
                    game_bypass_enable &&
                    dijun_r4p10_game_bypass_soc_is_valid(game_bypass_soc_min) &&
                    (battery_soc_pct >= game_bypass_soc_min);
    return normal_hit || game_hit;
}

/* ============================================================================
 * CONTRACT B: SpatialDap / spatial audio effect backend + Spatial Audio + Head Tracker Unified Keys
 * ============================================================================
 * Unified parameter keys across UI (DeviceServices), Audio VDI, Sidecar, and BT:
 *   - spatial_dap_dax3_profile:
 *       0 = OFF     -> bypass/original (DSP profile = -1)
 *       1 = DYNAMIC -> dsp:0
 *       2 = MOVIE   -> dsp:1
 *       3 = MUSIC   -> dsp:2
 *       4 = VOICE   -> dsp:3
 *   - bt_spatial_audio_enable:      0 | 1
 *   - bt_head_tracker_enable:       0 | 1 (fail-closed: must be 0 when spatial is 0)
 *   - bt_head_tracker_recenter_seq: uint32 monotonic counter (recenter on seq increment)
 *
 * Deprecated mismatched keys (MUST be removed from production wiring):
 *   - dijun_spatial_dap_profile
 *   - dijun_bt_spatial
 *   - dijun_bt_head_track
 */

#define DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE           "spatial_dap_dax3_profile"
#define DIJUN_R4P10_AUDIO_KEY_BT_SPATIAL_ENABLE       "bt_spatial_audio_enable"
#define DIJUN_R4P10_AUDIO_KEY_BT_HEAD_TRACKER_ENABLE  "bt_head_tracker_enable"
#define DIJUN_R4P10_AUDIO_KEY_BT_HT_RECENTER_SEQ      "bt_head_tracker_recenter_seq"

#define DIJUN_R4P10_AUDIO_DEPRECATED_SPATIAL_DAP_PROFILE    "dijun_spatial_dap_profile"
#define DIJUN_R4P10_AUDIO_DEPRECATED_BT_SPATIAL       "dijun_bt_spatial"
#define DIJUN_R4P10_AUDIO_DEPRECATED_BT_HEAD_TRACK    "dijun_bt_head_track"

typedef enum {
    DIJUN_R4P10_DAX3_UI_OFF     = 0,
    DIJUN_R4P10_DAX3_UI_DYNAMIC = 1,
    DIJUN_R4P10_DAX3_UI_MOVIE   = 2,
    DIJUN_R4P10_DAX3_UI_MUSIC   = 3,
    DIJUN_R4P10_DAX3_UI_VOICE   = 4,
    DIJUN_R4P10_DAX3_UI_COUNT   = 5
} dijun_r4p10_dax3_ui_profile_t;

typedef enum {
    DIJUN_R4P10_DAX3_DSP_INVALID = -1,
    DIJUN_R4P10_DAX3_DSP_DYNAMIC = 0,
    DIJUN_R4P10_DAX3_DSP_MOVIE   = 1,
    DIJUN_R4P10_DAX3_DSP_MUSIC   = 2,
    DIJUN_R4P10_DAX3_DSP_VOICE   = 3,
    DIJUN_R4P10_DAX3_DSP_COUNT   = 4
} dijun_r4p10_dax3_dsp_profile_t;

/* Pure C inline bidirectional spatial audio effect lookup tables (Fail-Closed on out-of-range inputs) */
static inline int32_t dijun_r4p10_dax3_ui_to_dsp(uint32_t ui_profile)
{
    static const int32_t kUiToDsp[DIJUN_R4P10_DAX3_UI_COUNT] = {
        DIJUN_R4P10_DAX3_DSP_INVALID, /* 0 = OFF */
        DIJUN_R4P10_DAX3_DSP_DYNAMIC, /* 1 = DYNAMIC -> dsp:0 */
        DIJUN_R4P10_DAX3_DSP_MOVIE,   /* 2 = MOVIE   -> dsp:1 */
        DIJUN_R4P10_DAX3_DSP_MUSIC,   /* 3 = MUSIC   -> dsp:2 */
        DIJUN_R4P10_DAX3_DSP_VOICE    /* 4 = VOICE   -> dsp:3 */
    };
    if (ui_profile >= (uint32_t)DIJUN_R4P10_DAX3_UI_COUNT) {
        return (int32_t)DIJUN_R4P10_DAX3_DSP_INVALID;
    }
    return kUiToDsp[ui_profile];
}

static inline uint32_t dijun_r4p10_dax3_dsp_to_ui(int32_t dsp_profile)
{
    static const uint32_t kDspToUi[DIJUN_R4P10_DAX3_DSP_COUNT] = {
        (uint32_t)DIJUN_R4P10_DAX3_UI_DYNAMIC, /* dsp:0 -> 1 = DYNAMIC */
        (uint32_t)DIJUN_R4P10_DAX3_UI_MOVIE,   /* dsp:1 -> 2 = MOVIE */
        (uint32_t)DIJUN_R4P10_DAX3_UI_MUSIC,   /* dsp:2 -> 3 = MUSIC */
        (uint32_t)DIJUN_R4P10_DAX3_UI_VOICE    /* dsp:3 -> 4 = VOICE */
    };
    if (dsp_profile < 0 || dsp_profile >= (int32_t)DIJUN_R4P10_DAX3_DSP_COUNT) {
        return (uint32_t)DIJUN_R4P10_DAX3_UI_OFF;
    }
    return kDspToUi[dsp_profile];
}

static inline bool dijun_r4p10_dax3_ui_is_enabled(uint32_t ui_profile)
{
    return dijun_r4p10_dax3_ui_to_dsp(ui_profile) >= 0;
}

static inline const char *dijun_r4p10_dax3_ui_profile_name(uint32_t ui_profile)
{
    static const char *const kNames[DIJUN_R4P10_DAX3_UI_COUNT] = {
        "OFF",
        "DYNAMIC",
        "MOVIE",
        "MUSIC",
        "VOICE"
    };
    if (ui_profile >= (uint32_t)DIJUN_R4P10_DAX3_UI_COUNT) {
        return "OFF";
    }
    return kNames[ui_profile];
}

static inline bool dijun_r4p10_bt_recenter_should_trigger(
    bool spatial_enable,
    bool head_tracker_enable,
    uint32_t incoming_seq,
    uint32_t last_applied_seq)
{
    return spatial_enable && head_tracker_enable &&
           (incoming_seq != 0U) && (incoming_seq != last_applied_seq);
}

/* ============================================================================
 * CONTRACT C: perf_daemon Monotonic Watchdog & thermal_scene.state v2 Keys
 * ============================================================================
 * Persistence contract:
 *   - Path: /data/vendor/dijun/thermal_scene.state (schema_version=2, atomic 0644)
 *   - perf_hb_mono_ms: updated only after a real completed perf_daemon tick
 *   - perf_hb_ttl_ms:  screen-on default 5000 ms, standby/AOD bounded ceiling 45000 ms;
 *                      on timeout/missing/future heartbeat, thermd MUST take over
 *   - tz_valid_mask:   64-bit mask of validated hardware thermal zones
 *   - game_state_origin_mono_ms: immutable copy of game_bridge.state::mono_ms;
 *                      rewriting thermal_scene.state MUST NEVER extend or refresh
 *                      an expired game state!
 */

#define DIJUN_R4P10_THERMAL_SCENE_PATH                "/data/vendor/dijun/thermal_scene.state"
#define DIJUN_R4P10_THERMAL_SCENE_SCHEMA_V2           2U

#define DIJUN_R4P10_TS_KEY_SCHEMA_VERSION             "schema_version"
#define DIJUN_R4P10_TS_KEY_PERF_HB_MONO_MS            "perf_hb_mono_ms"
#define DIJUN_R4P10_TS_KEY_PERF_HB_TTL_MS             "perf_hb_ttl_ms"
#define DIJUN_R4P10_TS_KEY_TZ_VALID_MASK              "tz_valid_mask"
#define DIJUN_R4P10_TS_KEY_GAME_STATE_ORIGIN_MONO_MS  "game_state_origin_mono_ms"

#define DIJUN_R4P10_PERF_HB_TTL_MIN_MS                1000U
#define DIJUN_R4P10_PERF_HB_TTL_SCREEN_ON_MS          5000U
#define DIJUN_R4P10_PERF_HB_TTL_STANDBY_MAX_MS        45000U

static inline uint32_t dijun_r4p10_perf_hb_ttl_effective(uint32_t declared_ttl_ms, bool standby_or_aod)
{
    uint32_t ceiling = standby_or_aod
                           ? DIJUN_R4P10_PERF_HB_TTL_STANDBY_MAX_MS
                           : DIJUN_R4P10_PERF_HB_TTL_SCREEN_ON_MS;
    if (declared_ttl_ms < DIJUN_R4P10_PERF_HB_TTL_MIN_MS) {
        return DIJUN_R4P10_PERF_HB_TTL_SCREEN_ON_MS;
    }
    if (declared_ttl_ms > ceiling) {
        return ceiling;
    }
    return declared_ttl_ms;
}

/* Returns true iff perf_daemon heartbeat is alive; false forces thermd fail-safe takeover. */
static inline bool dijun_r4p10_perf_hb_is_alive(
    uint64_t perf_hb_mono_ms,
    uint32_t perf_hb_ttl_ms,
    bool standby_or_aod,
    uint64_t now_mono_ms)
{
    uint32_t eff_ttl = dijun_r4p10_perf_hb_ttl_effective(perf_hb_ttl_ms, standby_or_aod);
    if (perf_hb_mono_ms == 0ULL || now_mono_ms == 0ULL) {
        return false;
    }
    if (perf_hb_mono_ms > now_mono_ms) {
        return false;
    }
    return (now_mono_ms - perf_hb_mono_ms) <= (uint64_t)eff_ttl;
}

/* Anti-stale-game-refresh invariant: check original game_state_origin_mono_ms, NEVER file mtime. */
static inline bool dijun_r4p10_game_origin_is_fresh(
    uint64_t game_state_origin_mono_ms,
    uint32_t game_ttl_ms,
    uint64_t now_mono_ms)
{
    if (game_state_origin_mono_ms == 0ULL || now_mono_ms == 0ULL) {
        return false;
    }
    if (game_state_origin_mono_ms > now_mono_ms) {
        return false;
    }
    if (!dijun_r4p10_ttl_ms_is_valid(game_ttl_ms)) {
        return false;
    }
    return (now_mono_ms - game_state_origin_mono_ms) <= (uint64_t)game_ttl_ms;
}

static inline bool dijun_r4p10_tz_mask_is_valid(uint64_t tz_valid_mask, uint32_t tz_bit)
{
    if (tz_bit >= 64U) {
        return false;
    }
    return (tz_valid_mask & (1ULL << tz_bit)) != 0ULL;
}

/* Compile-time contract invariant assertions */
DIJUN_R4P10_STATIC_ASSERT(DIJUN_R4P10_GAME_BRIDGE_SCHEMA_VERSION == 1U,
                          "game_bridge.state schema_version must be 1");
DIJUN_R4P10_STATIC_ASSERT(DIJUN_R4P10_BOOT_ID_LEN == 36U && DIJUN_R4P10_BOOT_ID_BUF_SIZE == 37U,
                          "boot_id must be 36-byte UUID + NUL");
DIJUN_R4P10_STATIC_ASSERT(DIJUN_R4P10_GAME_BRIDGE_TTL_MIN_MS <= DIJUN_R4P10_GAME_BRIDGE_TTL_DEFAULT_MS &&
                          DIJUN_R4P10_GAME_BRIDGE_TTL_DEFAULT_MS <= DIJUN_R4P10_GAME_BRIDGE_TTL_MAX_MS,
                          "game_bridge ttl_ms default must lie within [3000, 60000]");
DIJUN_R4P10_STATIC_ASSERT(DIJUN_R4P10_GAME_BYPASS_SOC_MIN == 20U &&
                          DIJUN_R4P10_GAME_BYPASS_SOC_DEFAULT == 80U &&
                          DIJUN_R4P10_GAME_BYPASS_SOC_MAX == 95U,
                          "game_bypass_soc_min bounds must be [20, 95] with default 80");
DIJUN_R4P10_STATIC_ASSERT(DIJUN_R4P10_DAX3_UI_OFF == 0 &&
                          DIJUN_R4P10_DAX3_UI_DYNAMIC == 1 &&
                          DIJUN_R4P10_DAX3_UI_MOVIE == 2 &&
                          DIJUN_R4P10_DAX3_UI_MUSIC == 3 &&
                          DIJUN_R4P10_DAX3_UI_VOICE == 4 &&
                          DIJUN_R4P10_DAX3_UI_COUNT == 5,
                          "DAX3 UI profile numbering must be 0=OFF, 1..4=DYNAMIC..VOICE");
DIJUN_R4P10_STATIC_ASSERT(DIJUN_R4P10_DAX3_DSP_INVALID == -1 &&
                          DIJUN_R4P10_DAX3_DSP_DYNAMIC == 0 &&
                          DIJUN_R4P10_DAX3_DSP_MOVIE == 1 &&
                          DIJUN_R4P10_DAX3_DSP_MUSIC == 2 &&
                          DIJUN_R4P10_DAX3_DSP_VOICE == 3 &&
                          DIJUN_R4P10_DAX3_DSP_COUNT == 4,
                          "DAX3 DSP profile numbering must be 0..3");
DIJUN_R4P10_STATIC_ASSERT(DIJUN_R4P10_PERF_HB_TTL_SCREEN_ON_MS == 5000U &&
                          DIJUN_R4P10_PERF_HB_TTL_STANDBY_MAX_MS == 45000U,
                          "perf_hb_ttl_ms screen-on/standby bounds mismatch");
DIJUN_R4P10_STATIC_ASSERT(DIJUN_R4P10_THERMAL_SCENE_SCHEMA_V2 == 2U,
                          "thermal_scene.state v2 schema version must be 2");

#ifdef __cplusplus
}
#endif

/* ============================================================================
 * TypeScript Mirror Reference (for org.paeoniaos.device.services ArkTS modules)
 * ============================================================================
 * export const DIJUN_R4P10_CONTRACTS = {
 *   GAME_BRIDGE_PATH: '/data/vendor/dijun/game_bridge.state',
 *   GAME_BRIDGE_SCHEMA_VERSION: 1,
 *   GAME_BRIDGE_TTL_DEFAULT_MS: 15000,
 *   GAME_BRIDGE_TTL_MIN_MS: 3000,
 *   GAME_BRIDGE_TTL_MAX_MS: 60000,
 *   GAME_PERF_MODE_MIN: 0,
 *   GAME_PERF_MODE_MAX: 3,
 *   GAME_BYPASS_SOC_DEFAULT: 80,
 *   GAME_BYPASS_SOC_MIN: 20,
 *   GAME_BYPASS_SOC_MAX: 95,
 *   GAME_EVENTS: ['none', 'launch', 'scene', 'fps_change', 'exit'] as const,
 *   DEPRECATED_GAME_KEYS: ['timestamp_ms', 'bypass_soc_min', 'bypass_threshold'] as const,
 *   KEYS: {
 *     SPATIAL_DAP_DAX3_PROFILE: 'spatial_dap_dax3_profile',
 *     BT_SPATIAL_AUDIO_ENABLE: 'bt_spatial_audio_enable',
 *     BT_HEAD_TRACKER_ENABLE: 'bt_head_tracker_enable',
 *     BT_HEAD_TRACKER_RECENTER_SEQ: 'bt_head_tracker_recenter_seq',
 *     NORMAL_BYPASS_ENABLE: 'normal_bypass_enable',
 *     GAME_BYPASS_ENABLE: 'game_bypass_enable',
 *     GAME_BYPASS_SOC_MIN: 'game_bypass_soc_min',
 *     PERF_HB_MONO_MS: 'perf_hb_mono_ms',
 *     PERF_HB_TTL_MS: 'perf_hb_ttl_ms',
 *     TZ_VALID_MASK: 'tz_valid_mask',
 *     GAME_STATE_ORIGIN_MONO_MS: 'game_state_origin_mono_ms',
 *   },
 *   DAX3_UI_PROFILE: { OFF: 0, DYNAMIC: 1, MOVIE: 2, MUSIC: 3, VOICE: 4 } as const,
 *   DAX3_UI_TO_DSP: { 0: -1, 1: 0, 2: 1, 3: 2, 4: 3 } as const,
 *   PERF_HB_TTL_SCREEN_ON_MS: 5000,
 *   PERF_HB_TTL_STANDBY_MAX_MS: 45000,
 * } as const;
 */

#endif /* DIJUN_R4P10_CONTRACTS_H */
