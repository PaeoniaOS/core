/* SPDX-License-Identifier: Apache-2.0
 * paeonia_shader.h - Option-C GLSL ES 3.00 shaders for built-in paeonia theme
 * plus 1:1 UOB1 streaming quad (hmos-ring, hmos-stardust, hyperos).
 *
 * Color pipeline (u_colorMode):
 *  -1 = raw premul sRGB (offscreen FBO intermediate pass for true 2-pass Gaussian blur)
 *   0 = 8bit-srgb  (RGBA_8888):    linear sRGB -> sRGB OETF -> IGN +-0.5/255
 *   1 = 10bit-srgb (RGBA_1010102): linear sRGB -> sRGB OETF -> IGN +-0.5/1023
 *   2 = 10bit-p3   (RGBA_1010102): linear sRGB -> D65 P3 3x3 -> sRGB OETF -> IGN +-0.5/1023
 *
 * Note: pure #000000 OLED pixels remain strictly zero (no dither added when lum <= 0.0003).
 */
#ifndef PAEONIA_SHADER_H
#define PAEONIA_SHADER_H

/* Shared GLSL ES 3.00 color-management & V23-Final sheenG helpers. */
#define PAEONIA_GLSL_COLOR_HELPERS \
"vec3 srgbToLinear(vec3 c) {\n" \
"  c = max(c, vec3(0.0));\n" \
"  return mix(c / 12.92, pow((c + 0.055) / 1.055, vec3(2.4)), step(vec3(0.04045), c));\n" \
"}\n" \
"vec3 linearToSrgb(vec3 c) {\n" \
"  c = max(c, vec3(0.0));\n" \
"  return mix(12.92 * c, 1.055 * pow(c, vec3(1.0 / 2.4)) - 0.055, step(vec3(0.0031308), c));\n" \
"}\n" \
"float ignDither(vec2 coord) {\n" \
"  vec3 magic = vec3(0.06711056, 0.00583715, 52.9829189);\n" \
"  return fract(magic.z * fract(dot(coord, magic.xy))) - 0.5;\n" \
"}\n" \
"vec3 linearSrgbToP3(vec3 c) {\n" \
"  return vec3(\n" \
"    0.822462 * c.r + 0.177538 * c.g,\n" \
"    0.033194 * c.r + 0.966806 * c.g,\n" \
"    0.017083 * c.r + 0.072397 * c.g + 0.910520 * c.b\n" \
"  );\n" \
"}\n" \
"vec3 applyColorMode(vec3 linSrgb, int mode, vec2 fragCoord) {\n" \
"  vec3 lin = max(linSrgb, vec3(0.0));\n" \
"  if (mode == 2) lin = max(linearSrgbToP3(lin), vec3(0.0));\n" \
"  vec3 outC = linearToSrgb(lin);\n" \
"  float lum = max(outC.r, max(outC.g, outC.b));\n" \
"  if (lum > 0.0003) {\n" \
"    float denom = (mode >= 1) ? 1023.0 : 255.0;\n" \
"    outC += ignDither(fragCoord) / denom;\n" \
"  }\n" \
"  return clamp(outC, 0.0, 1.0);\n" \
"}\n" \
"/* Exact V23-Final <linearGradient id='sheenG'> 5-stop sRGB luminance mask */\n" \
"float paeoniaSheenMask(vec2 studioPos, float sheenCx, float sheenHw) {\n" \
"  vec2 p1 = vec2(sheenCx - sheenHw, 180.0);\n" \
"  vec2 d = vec2(2.0 * sheenHw, 320.0);\n" \
"  float t = clamp(dot(studioPos - p1, d) / max(dot(d, d), 1.0), 0.0, 1.0);\n" \
"  float mid = 56.0 / 255.0;\n" \
"  if (t <= 0.22) return mix(0.0, mid, t / 0.22);\n" \
"  if (t <= 0.50) return mix(mid, 1.0, (t - 0.22) / 0.28);\n" \
"  if (t <= 0.78) return mix(1.0, mid, (t - 0.50) / 0.28);\n" \
"  return mix(mid, 0.0, (t - 0.78) / 0.22);\n" \
"}\n"

/* ---------- 1. Shared Quad VS ---------- */
static const char PAEONIA_QUAD_VS[] =
"#version 300 es\n"
"precision highp float;\n"
"uniform vec4 u_ndcRect; /* x0, y0(bottom), x1, y1(top) */\n"
"uniform vec4 u_uvRect;  /* u0, v0(top), u1, v1(bottom) */\n"
"out vec2 v_uv;\n"
"out vec2 v_local;\n"
"const vec2 C[6] = vec2[6](\n"
"  vec2(0.0, 0.0), vec2(1.0, 0.0), vec2(1.0, 1.0),\n"
"  vec2(0.0, 0.0), vec2(1.0, 1.0), vec2(0.0, 1.0)\n"
");\n"
"void main() {\n"
"  vec2 c = C[gl_VertexID];\n"
"  v_local = c;\n"
"  float x = mix(u_ndcRect.x, u_ndcRect.z, c.x);\n"
"  float y = mix(u_ndcRect.y, u_ndcRect.w, c.y);\n"
"  v_uv = vec2(mix(u_uvRect.x, u_uvRect.z, c.x), mix(u_uvRect.w, u_uvRect.y, c.y));\n"
"  gl_Position = vec4(x, y, 0.0, 1.0);\n"
"}\n";

/* ---------- 2. Fullscreen Triangle VS ---------- */
static const char PAEONIA_FULL_VS[] =
"#version 300 es\n"
"precision highp float;\n"
"const vec2 POS[3] = vec2[3](\n"
"  vec2(-1.0, -1.0),\n"
"  vec2( 3.0, -1.0),\n"
"  vec2(-1.0,  3.0)\n"
");\n"
"void main() {\n"
"  gl_Position = vec4(POS[gl_VertexID], 0.0, 1.0);\n"
"}\n";

/* ---------- 3. Theme Paeonia: Bloom Flow Texture FS (exact premul sRGB RGBA) ---------- */
static const char PAEONIA_BLOOM_FS[] =
"#version 300 es\n"
"precision highp float;\n"
"uniform sampler2D u_tex;\n"
"uniform float u_alpha;\n"
"uniform int   u_colorMode;\n"
"in vec2 v_uv;\n"
"out vec4 fragColor;\n"
PAEONIA_GLSL_COLOR_HELPERS
"void main() {\n"
"  vec4 smp = texture(u_tex, v_uv);\n"
"  float a = clamp(smp.a * u_alpha, 0.0, 1.0);\n"
"  if (a <= 0.0005) discard;\n"
"  vec3 srgb = clamp(smp.rgb / max(smp.a, 1e-4), 0.0, 1.0);\n"
"  if (u_colorMode < 0) {\n"
"    fragColor = vec4(srgb * a, a);\n"
"    return;\n"
"  }\n"
"  vec3 lin = srgbToLinear(srgb);\n"
"  vec3 outC = applyColorMode(lin, u_colorMode, gl_FragCoord.xy);\n"
"  fragColor = vec4(outC * a, a);\n"
"}\n";

/* ---------- 4. Theme Paeonia: Shared Rotated/Squashed Icon VS (Bloom + Peony SDF) ---------- */
static const char PAEONIA_PEONY_VS[] =
"#version 300 es\n"
"precision highp float;\n"
"uniform vec2 u_res;\n"
"uniform vec2 u_center;\n"      /* pixel center on target (screen or FBO ROI) */
"uniform vec4 u_rigBounds;\n"   /* (x0, y0, x1, y1) relative to (510.5, 510.5), scaled by icon_scale */
"uniform float u_angle;\n"      /* inertia lean angle (rad) */
"uniform vec2 u_squash;\n"      /* (sx * br, sy * br) */
"uniform vec2 u_studioOff;\n"   /* (40.0, 1260.0) adjusted for target origin & fit */
"uniform float u_fitScale;\n"
"out vec2 v_uv;\n"
"out vec2 v_studio;\n"
"const vec2 C[6] = vec2[6](\n"
"  vec2(0.0, 0.0), vec2(1.0, 0.0), vec2(1.0, 1.0),\n"
"  vec2(0.0, 0.0), vec2(1.0, 1.0), vec2(0.0, 1.0)\n"
");\n"
"void main() {\n"
"  vec2 c = C[gl_VertexID];\n"
"  v_uv = c;\n"
"  vec2 loc = mix(u_rigBounds.xy, u_rigBounds.zw, c) * u_squash;\n"
"  float cs = cos(u_angle), sn = sin(u_angle);\n"
"  vec2 rot = vec2(loc.x * cs - loc.y * sn, loc.x * sn + loc.y * cs);\n"
"  vec2 scr = u_center + rot;\n"
"  v_studio = (scr - u_studioOff) / max(u_fitScale, 1e-4);\n"
"  vec2 ndc = vec2((scr.x / u_res.x) * 2.0 - 1.0, 1.0 - (scr.y / u_res.y) * 2.0);\n"
"  gl_Position = vec4(ndc, 0.0, 1.0);\n"
"}\n";

static const char PAEONIA_PEONY_FS[] =
"#version 300 es\n"
"precision highp float;\n"
"uniform sampler2D u_peonySdf;\n"
"uniform float u_spread;\n"       /* SDF spread in rig units (48.0) */
"uniform float u_pxRig;\n"        /* 1 screen pixel in rig units */
"uniform float u_alpha;\n"
"uniform int   u_sheenActive;\n"
"uniform float u_sheenCx;\n"      /* Studio X center */
"uniform float u_sheenHw;\n"      /* 165.0 */
"uniform float u_sheenEnv;\n"
"uniform float u_sheenIconOp;\n"  /* 0.96 */
"uniform int   u_colorMode;\n"
"in vec2 v_uv;\n"
"in vec2 v_studio;\n"
"out vec4 fragColor;\n"
PAEONIA_GLSL_COLOR_HELPERS
"float sdfCov(float enc, float spread, float pxUnit) {\n"
"  float sd = (0.5 - enc) * (2.0 * spread);\n"
"  return clamp(0.5 - sd / max(pxUnit, 1e-4), 0.0, 1.0);\n"
"}\n"
"void main() {\n"
"  vec3 enc = texture(u_peonySdf, v_uv).rgb;\n"
"  float aR = sdfCov(enc.r, u_spread, u_pxRig);\n"
"  float aP = sdfCov(enc.g, u_spread, u_pxRig);\n"
"  float aG = sdfCov(enc.b, u_spread, u_pxRig);\n"
"  /* Exact V23-Final sRGB premultiplied composite order: [0..4] red -> [5] pink -> [6] green */\n"
"  vec3 colR = vec3(214.0/255.0,  40.0/255.0,  70.0/255.0);\n"
"  vec3 colP = vec3(243.0/255.0, 143.0/255.0, 163.0/255.0);\n"
"  vec3 colG = vec3( 35.0/255.0, 100.0/255.0,  76.0/255.0);\n"
"  vec3 basePremul = colR * aR;\n"
"  float baseA = aR;\n"
"  basePremul = colP * aP + basePremul * (1.0 - aP);\n"
"  baseA = aP + baseA * (1.0 - aP);\n"
"  basePremul = colG * aG + basePremul * (1.0 - aG);\n"
"  baseA = aG + baseA * (1.0 - aG);\n"
"  if (baseA <= 0.0005) discard;\n"
"  vec3 compPremul = basePremul;\n"
"  /* L1 Velvet Tidal Sheen: exact 5-stop sheenG sRGB mask SrcOver at (0.96 * waveEnv * maskA) */\n"
"  if (u_sheenActive != 0 && u_sheenEnv > 0.001) {\n"
"    float maskA = paeoniaSheenMask(v_studio, u_sheenCx, u_sheenHw);\n"
"    float shOp = clamp(u_sheenIconOp * u_sheenEnv, 0.0, 1.0);\n"
"    float shA = maskA * shOp;\n"
"    if (shA > 0.0005) {\n"
"      vec3 tR = vec3(255.0/255.0, 132.0/255.0, 156.0/255.0);\n"
"      vec3 tP = vec3(255.0/255.0, 240.0/255.0, 244.0/255.0);\n"
"      vec3 tG = vec3( 95.0/255.0, 208.0/255.0, 162.0/255.0);\n"
"      vec3 tPremul = tR * aR;\n"
"      tPremul = tP * aP + tPremul * (1.0 - aP);\n"
"      tPremul = tG * aG + tPremul * (1.0 - aG);\n"
"      /* SVG: <g mask='sheenM'><g opacity='0.96*waveEnv'>tPremul</g></g> SrcOver basePremul */\n"
"      compPremul = tPremul * shA + basePremul * (1.0 - shA);\n"
"    }\n"
"  }\n"
"  float outA = clamp(baseA * u_alpha, 0.0, 1.0);\n"
"  if (outA <= 0.0005) discard;\n"
"  vec3 srgb = clamp(compPremul / max(baseA, 1e-4), 0.0, 1.0);\n"
"  if (u_colorMode < 0) {\n"
"    fragColor = vec4(srgb * outA, outA);\n"
"    return;\n"
"  }\n"
"  vec3 outC = applyColorMode(srgbToLinear(srgb), u_colorMode, gl_FragCoord.xy);\n"
"  fragColor = vec4(outC * outA, outA);\n"
"}\n";

/* ---------- 5. Unified Wordmark Glyph SDF FS (HarmonyOS Porting, PaeoniaOS) ---------- */
static const char PAEONIA_GLYPH_VS[] =
"#version 300 es\n"
"precision highp float;\n"
"uniform vec4 u_ndcRect;\n"
"uniform vec4 u_uvRect;\n"
"uniform vec2 u_res;\n"
"uniform vec2 u_studioOff;\n"
"uniform float u_fitScale;\n"
"out vec2 v_uv;\n"
"out vec2 v_studio;\n"
"const vec2 C[6] = vec2[6](\n"
"  vec2(0.0, 0.0), vec2(1.0, 0.0), vec2(1.0, 1.0),\n"
"  vec2(0.0, 0.0), vec2(1.0, 1.0), vec2(0.0, 1.0)\n"
");\n"
"void main() {\n"
"  vec2 c = C[gl_VertexID];\n"
"  float x = mix(u_ndcRect.x, u_ndcRect.z, c.x);\n"
"  float y = mix(u_ndcRect.y, u_ndcRect.w, c.y);\n"
"  vec2 scr = vec2((x * 0.5 + 0.5) * u_res.x, (0.5 - y * 0.5) * u_res.y);\n"
"  v_studio = (scr - u_studioOff) / max(u_fitScale, 1e-4);\n"
"  v_uv = vec2(mix(u_uvRect.x, u_uvRect.z, c.x), mix(u_uvRect.w, u_uvRect.y, c.y));\n"
"  gl_Position = vec4(x, y, 0.0, 1.0);\n"
"}\n";

static const char PAEONIA_GLYPH_FS[] =
"#version 300 es\n"
"precision highp float;\n"
"uniform sampler2D u_atlas;\n"
"uniform float u_spreadUpm;\n"
"uniform float u_pxUpm;\n"
"uniform float u_alpha;\n"
"uniform vec3  u_baseColor;\n"
"uniform vec2  u_glyphCenter;\n"  /* (gxCanvas, gyCanvas) in Studio coords for exact per-glyph locDim */
"uniform int   u_sheenActive;\n"
"uniform float u_sheenCx;\n"
"uniform float u_sheenHw;\n"
"uniform float u_sheenHalfProj;\n"
"uniform vec2  u_sheenN;\n"
"uniform float u_sheenEnv;\n"
"uniform float u_sheenDimAmt;\n"
"uniform int   u_colorMode;\n"
"in vec2 v_uv;\n"
"in vec2 v_studio;\n"
"out vec4 fragColor;\n"
PAEONIA_GLSL_COLOR_HELPERS
"void main() {\n"
"  float enc = texture(u_atlas, v_uv).r;\n"
"  float sd = (0.5 - enc) * (2.0 * u_spreadUpm);\n"
"  float cov = clamp(0.5 - sd / max(u_pxUpm, 1e-4), 0.0, 1.0);\n"
"  if (cov <= 0.0005) discard;\n"
"  float dimMul = 1.0;\n"
"  float shA = 0.0;\n"
"  if (u_sheenActive != 0 && u_sheenEnv > 0.001) {\n"
"    /* Exact V23-Final check_studio.js lines 306-310: per-glyph locDim + exact sheenG mask */\n"
"    float proj = (u_glyphCenter.x - u_sheenCx) * u_sheenN.x + (u_glyphCenter.y - 340.0) * u_sheenN.y;\n"
"    float denom = max(u_sheenHalfProj * 1.15, 1.0);\n"
"    float locDim = exp(-(proj * proj) / (denom * denom));\n"
"    dimMul = 1.0 - u_sheenDimAmt * u_sheenEnv * locDim;\n"
"    float maskA = paeoniaSheenMask(v_studio, u_sheenCx, u_sheenHw);\n"
"    shA = clamp(maskA * u_sheenEnv, 0.0, 1.0);\n"
"  }\n"
"  float bA = clamp(cov * u_alpha * dimMul, 0.0, 1.0);\n"
"  float hA = clamp(cov * u_alpha * shA, 0.0, 1.0);\n"
"  float a = hA + bA * (1.0 - hA);\n"
"  if (a <= 0.0005) discard;\n"
"  vec3 premul = vec3(1.0) * hA + u_baseColor * bA * (1.0 - hA);\n"
"  if (u_colorMode < 0) {\n"
"    fragColor = vec4(clamp(premul, 0.0, 1.0), a);\n"
"    return;\n"
"  }\n"
"  vec3 srgb = clamp(premul / max(a, 1e-4), 0.0, 1.0);\n"
"  vec3 outC = applyColorMode(srgbToLinear(srgb), u_colorMode, gl_FragCoord.xy);\n"
"  fragColor = vec4(outC * a, a);\n"
"}\n";

/* ---------- 5b. True 2-Pass Separable Gaussian Blur FS (sRGB premultiplied) ---------- */
static const char PAEONIA_GAUSS_FS[] =
"#version 300 es\n"
"precision highp float;\n"
"uniform sampler2D u_tex;\n"
"uniform vec2  u_dir;\n"      /* (1/texW, 0) for H-pass, (0, 1/texH) for V-pass */
"uniform float u_sigma;\n"
"uniform int   u_radius;\n"
"uniform float u_alpha;\n"
"uniform int   u_colorMode;\n" /* -1 = raw premul sRGB to FBO, >=0 = convert to output space */
"in vec2 v_uv;\n"
"out vec4 fragColor;\n"
PAEONIA_GLSL_COLOR_HELPERS
"void main() {\n"
"  float inv2s2 = 0.5 / max(u_sigma * u_sigma, 1e-4);\n"
"  vec4 acc = texture(u_tex, v_uv);\n"
"  float wsum = 1.0;\n"
"  for (int i = 1; i <= 22; ++i) {\n"
"    if (i > u_radius) break;\n"
"    float fi = float(i);\n"
"    float w = exp(-fi * fi * inv2s2);\n"
"    vec2 off = u_dir * fi;\n"
"    acc += (texture(u_tex, v_uv + off) + texture(u_tex, v_uv - off)) * w;\n"
"    wsum += 2.0 * w;\n"
"  }\n"
"  vec4 res = (acc / wsum) * u_alpha;\n"
"  float a = clamp(res.a, 0.0, 1.0);\n"
"  if (a <= 0.0005) discard;\n"
"  vec3 srgb = clamp(res.rgb / max(res.a, 1e-4), 0.0, 1.0);\n"
"  if (u_colorMode < 0) {\n"
"    fragColor = vec4(srgb * a, a);\n"
"    return;\n"
"  }\n"
"  vec3 outC = applyColorMode(srgbToLinear(srgb), u_colorMode, gl_FragCoord.xy);\n"
"  fragColor = vec4(outC * a, a);\n"
"}\n";

/* ---------- 5c. Exact ROI Copy FS (sRGB premul FBO -> output color space) ---------- */
static const char PAEONIA_BLIT_FS[] =
"#version 300 es\n"
"precision highp float;\n"
"uniform sampler2D u_tex;\n"
"uniform float u_alpha;\n"
"uniform int   u_colorMode;\n"
"in vec2 v_uv;\n"
"out vec4 fragColor;\n"
PAEONIA_GLSL_COLOR_HELPERS
"void main() {\n"
"  vec4 smp = texture(u_tex, v_uv) * u_alpha;\n"
"  float a = clamp(smp.a, 0.0, 1.0);\n"
"  if (a <= 0.0005) discard;\n"
"  vec3 srgb = clamp(smp.rgb / max(smp.a, 1e-4), 0.0, 1.0);\n"
"  vec3 outC = applyColorMode(srgbToLinear(srgb), u_colorMode, gl_FragCoord.xy);\n"
"  fragColor = vec4(outC * a, a);\n"
"}\n";

/* ---------- 6. UOB1 1:1 Streaming Quad FS (hmos-ring / hmos-stardust / hyperos) ---------- */
static const char PAEONIA_UOBP_FS[] =
"#version 300 es\n"
"precision highp float;\n"
"uniform sampler2D u_tex;\n"
"uniform float u_gain;\n"
"uniform int   u_colorMode;\n"
"in vec2 v_uv;\n"
"out vec4 fragColor;\n"
PAEONIA_GLSL_COLOR_HELPERS
"void main() {\n"
"  vec3 srgb = clamp(texture(u_tex, v_uv).rgb * u_gain, 0.0, 1.0);\n"
"  if (max(srgb.r, max(srgb.g, srgb.b)) < (0.45 / 255.0)) {\n"
"    fragColor = vec4(0.0, 0.0, 0.0, 1.0);\n"
"    return;\n"
"  }\n"
"  vec3 lin = srgbToLinear(srgb);\n"
"  fragColor = vec4(applyColorMode(lin, u_colorMode, gl_FragCoord.xy), 1.0);\n"
"}\n";

#endif /* PAEONIA_SHADER_H */
