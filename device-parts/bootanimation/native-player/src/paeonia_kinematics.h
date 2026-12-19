/* SPDX-License-Identifier: Apache-2.0
 * paeonia_kinematics.h - Exact V23-Final 120fps kinematics, L1 sheen & E2 exit math.
 *
 * Truth source: check_studio.js & paeonia_v23_final_full_L1_with_exit_1440x3200_120fps.mp4
 * Brand palette verified from pixels & v20_rig.json:
 *   Crimson: #D62846 (214, 40, 70)   -> L1 tint #FF849C
 *   Blush:   #F38FA3 (243, 143, 163) -> L1 tint #FFF0F4
 *   Pine:    #23644C (35, 100, 76)   -> L1 tint #5FD0A2
 *   Text:    #EEEEEE (238, 238, 238) -> L1 sheen #FFFFFF
 *   OLED BG: #000000
 */
#ifndef PAEONIA_KINEMATICS_H
#define PAEONIA_KINEMATICS_H

#include <math.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Studio 1360x680 -> 1440x3200 exact integer offset matching V23-Final truth master & Recovery:
 *   ox = (1440 - 1360) / 2 = 40.0
 *   oy = (3200 - 680) / 2  = 1260.0
 */
#define PAEONIA_STUDIO_CX         680.0
#define PAEONIA_STUDIO_CY         340.0
#define PAEONIA_SCREEN_REF_W      1440.0
#define PAEONIA_SCREEN_REF_H      3200.0
#define PAEONIA_SCREEN_OFF_X      40.0
#define PAEONIA_SCREEN_OFF_Y      1260.0

#define PAEONIA_S_LOCK            0.78
#define PAEONIA_ICON_OX           510.5
#define PAEONIA_ICON_OY           510.5
#define PAEONIA_ICON_S_START      0.58
#define PAEONIA_ICON_S_END        (0.43 * PAEONIA_S_LOCK) /* 0.3354 */

#define PAEONIA_PART0_DUR         2.95
#define PAEONIA_PART1_DUR         3.20
#define PAEONIA_FLOW_FPS          120.0
#define PAEONIA_FLOW_FRAMES       143
#define PAEONIA_FLOW_END_T        ((double)(PAEONIA_FLOW_FRAMES - 1) / PAEONIA_FLOW_FPS) /* 1.183333 */
#define PAEONIA_EXIT_DUR          0.45

/* L1 Velvet Tidal Sheen constants (exact V23-Final) */
#define PAEONIA_L1_SHEEN_HW       165.0
#define PAEONIA_L1_SHEEN_DY       320.0
#define PAEONIA_L1_ICON_OP        0.96
#define PAEONIA_L1_DIM_AMT        0.28

static inline double pk_clamp01(double x)
{
    if (x <= 0.0) return 0.0;
    if (x >= 1.0) return 1.0;
    return x;
}

static inline double pk_smootherstep(double a, double b, double x)
{
    double u = pk_clamp01((x - a) / (b - a));
    return u * u * u * (u * (u * 6.0 - 15.0) + 10.0);
}

static inline double pk_cubic_bezier(double t, double x1, double y1, double x2, double y2)
{
    t = pk_clamp01(t);
    if (t <= 0.0) return 0.0;
    if (t >= 1.0) return 1.0;
    double u = t;
    for (int i = 0; i < 12; ++i) {
        double mu = 1.0 - u;
        double x = 3.0 * mu * mu * u * x1 + 3.0 * mu * u * u * x2 + u * u * u;
        double dx = 3.0 * mu * mu * x1 + 6.0 * mu * u * (x2 - x1) + 3.0 * u * u * (1.0 - x2);
        if (fabs(dx) < 1e-7) break;
        u = pk_clamp01(u - (x - t) / dx);
    }
    double mu = 1.0 - u;
    return 3.0 * mu * mu * u * y1 + 3.0 * mu * u * u * y2 + u * u * u;
}

typedef struct {
    double ix;      /* icon center in Studio X */
    double iy;      /* icon center in Studio Y */
    double sc;      /* base isotropic scale */
    double lean_rad;/* inertia lean angle in radians */
    double sx;      /* squash/stretch X */
    double sy;      /* squash/stretch Y */
    double breath;  /* L1 breathing scale multiplier */
} paeonia_icon_pose_t;

typedef struct {
    int    active;
    double wave_env;
    double sheen_cx; /* Studio X */
    double sheen_hw;
    double nx;
    double ny;
    double half_proj;
    double icon_op;
    double dim_amt;
} paeonia_sheen_state_t;

typedef struct {
    double alpha;
    double scale;
    double blur_px;
} paeonia_exit_state_t;

static inline void pk_solve_layout(double lock_mid_x,
                                   double *out_tx_lock,
                                   double *out_ty_lock,
                                   double *out_icon_x_end,
                                   double *out_icon_y_end)
{
    double tx = PAEONIA_STUDIO_CX - lock_mid_x * PAEONIA_S_LOCK - 1.50;
    double ty = PAEONIA_STUDIO_CY - 220.0 * PAEONIA_S_LOCK;
    if (out_tx_lock) *out_tx_lock = tx;
    if (out_ty_lock) *out_ty_lock = ty;
    if (out_icon_x_end) *out_icon_x_end = tx + (28.07 + PAEONIA_ICON_OX * 0.43) * PAEONIA_S_LOCK;
    if (out_icon_y_end) *out_icon_y_end = ty + (0.32 + PAEONIA_ICON_OY * 0.43) * PAEONIA_S_LOCK;
}

static inline void pk_flow_center_comp(double t, double *out_fx, double *out_fy)
{
    if (t >= PAEONIA_FLOW_END_T) {
        *out_fx = 0.0;
        *out_fy = 0.0;
        return;
    }
    double decay = 1.0 - pk_smootherstep(1.00, PAEONIA_FLOW_END_T, t);
    *out_fx = 1.50 * decay;
    *out_fy = 1.50 * decay;
}

static inline void pk_solve_icon_pose(double t,
                                      double icon_x_end,
                                      double icon_y_end,
                                      double breath,
                                      paeonia_icon_pose_t *out)
{
    double fx = 0.0, fy = 0.0;
    pk_flow_center_comp(t, &fx, &fy);
    double sx0 = PAEONIA_STUDIO_CX + fx;
    double sy0 = PAEONIA_STUDIO_CY + fy;
    if (t < 1.06) {
        out->ix = sx0;
        out->iy = sy0;
        out->sc = PAEONIA_ICON_S_START;
        out->lean_rad = 0.0;
        out->sx = 1.0;
        out->sy = 1.0;
        out->breath = breath;
        return;
    }
    double e_sc = pk_cubic_bezier(pk_clamp01((t - 1.06) / 0.78), 0.36, 0.00, 0.40, 1.06);
    double e_px = pk_cubic_bezier(pk_clamp01((t - 1.06) / 0.80), 0.36, 0.00, 0.36, 1.12);
    double vn = 0.0;
    if (t > 1.06 && t < 1.86) {
        double dt = 0.015;
        double e0 = pk_cubic_bezier(pk_clamp01((t - dt - 1.06) / 0.80), 0.36, 0.00, 0.36, 1.12);
        double e1 = pk_cubic_bezier(pk_clamp01((t + dt - 1.06) / 0.80), 0.36, 0.00, 0.36, 1.12);
        vn = ((e1 - e0) / (2.0 * dt)) * 0.56;
        if (vn < -0.35) vn = -0.35;
        if (vn > 1.0) vn = 1.0;
    }
    double av = fabs(vn) * (vn >= 0.0 ? 1.0 : 0.5);
    out->ix = sx0 + (icon_x_end - sx0) * e_px;
    out->iy = sy0 + (icon_y_end - sy0) * e_sc;
    out->sc = PAEONIA_ICON_S_START + (PAEONIA_ICON_S_END - PAEONIA_ICON_S_START) * e_sc;
    out->lean_rad = (2.6 * vn) * (3.14159265358979323846 / 180.0);
    out->sx = 1.0 + 0.022 * av;
    out->sy = 1.0 - 0.014 * av;
    out->breath = breath;
}

static inline void pk_solve_l1_sheen(double t_eff,
                                     double *out_breath,
                                     paeonia_sheen_state_t *out)
{
    const double dx = 2.0 * PAEONIA_L1_SHEEN_HW;
    const double dy = PAEONIA_L1_SHEEN_DY;
    const double len = hypot(dx, dy);
    out->active = 0;
    out->wave_env = 0.0;
    out->sheen_cx = -260.0;
    out->sheen_hw = PAEONIA_L1_SHEEN_HW;
    out->nx = dx / len;
    out->ny = dy / len;
    out->half_proj = len * 0.5;
    out->icon_op = PAEONIA_L1_ICON_OP;
    out->dim_amt = PAEONIA_L1_DIM_AMT;

    double br = 1.0;
    if (t_eff >= PAEONIA_PART0_DUR) {
        double p_loop = fmod(t_eff - PAEONIA_PART0_DUR, PAEONIA_PART1_DUR) / PAEONIA_PART1_DUR;
        double s = sin(3.14159265358979323846 * pk_clamp01(p_loop / 0.56));
        br = 1.0 + 0.048 * s * s;
        if (p_loop < 0.78) {
            double u = pk_clamp01(p_loop / 0.78);
            out->active = 1;
            out->wave_env = pow(sin(3.14159265358979323846 * u), 1.18);
            out->sheen_cx = 110.0 + 1140.0 * pk_cubic_bezier(u, 0.34, 0.0, 0.56, 1.0);
        }
    }
    if (out_breath) *out_breath = br;
}

static inline void pk_solve_e2_exit(double exit_prog, paeonia_exit_state_t *out)
{
    if (exit_prog <= 0.0) {
        out->alpha = 1.0;
        out->scale = 1.0;
        out->blur_px = 0.0;
        return;
    }
    double e = pk_cubic_bezier(pk_clamp01(exit_prog), 0.30, 0.0, 0.25, 1.0);
    double op = pow(1.0 - e, 1.15);
    if (op < 0.003) op = 0.0;
    out->alpha = op;
    out->scale = 1.0 - 0.05 * e;
    out->blur_px = 6.0 * e;
}

/* ---------- Theme Enumeration (Built-in paeonia + 1:1 UOB1 HMOS/HyperOS) ---------- */
typedef enum {
    PAEONIA_THEME_PAEONIA       = 0, /* Default: Option-C pure-realtime V23-Final L1 */
    PAEONIA_THEME_HMOS_RING     = 1, /* 1:1 UOB1 lossless HarmonyOS pure ring + WAV */
    PAEONIA_THEME_HMOS_STARDUST = 2, /* 1:1 UOB1 lossless HarmonyOS stardust + WAV */
    PAEONIA_THEME_HYPEROS       = 3, /* Legacy UOB1 streaming compatibility */
} paeonia_theme_id_t;

#ifdef __cplusplus
}
#endif

#endif /* PAEONIA_KINEMATICS_H */
