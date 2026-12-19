/* SPDX-License-Identifier: Apache-2.0
 * paeonia_renderer_gles.c - Pure C11 OpenGL ES 3.0 Option-C Renderer.
 * Built-in paeonia V23-Final real-time theme + 1:1 UOB1 playback (hmos-ring/stardust/hyperos).
 * Public export wordmark SDF baked reproducibly from Noto Sans Medium (SIL Open Font License 1.1).
 */
#include "paeonia_renderer_gles.h"

#include "paeonia_assets_data.h"
#include "paeonia_bloom_vec_data.h"
#include "paeonia_kinematics.h"
#include "paeonia_lz4.h"
#include "paeonia_shader.h"
#include "paeonia_vec_raster.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned int   GLenum;
typedef unsigned int   GLbitfield;
typedef int            GLint;
typedef int            GLsizei;
typedef unsigned int   GLuint;
typedef float          GLfloat;
typedef char           GLchar;

#define GL_TRIANGLES              0x0004
#define GL_ONE                    0x0001
#define GL_SRC_ALPHA              0x0302
#define GL_ONE_MINUS_SRC_ALPHA    0x0303
#define GL_BLEND                  0x0BE2
#define GL_DEPTH_TEST             0x0B71
#define GL_CULL_FACE              0x0B44
#define GL_UNPACK_ALIGNMENT       0x0CF5
#define GL_TEXTURE_2D             0x0DE1
#define GL_UNSIGNED_BYTE          0x1401
#define GL_RED                    0x1903
#define GL_RGB                    0x1907
#define GL_RGBA                   0x1908
#define GL_RGB8                   0x8051
#define GL_RGBA8                  0x8058
#define GL_R8                     0x8229
#define GL_LINEAR                 0x2601
#define GL_TEXTURE_MAG_FILTER     0x2800
#define GL_TEXTURE_MIN_FILTER     0x2801
#define GL_TEXTURE_WRAP_S         0x2802
#define GL_TEXTURE_WRAP_T         0x2803
#define GL_CLAMP_TO_EDGE          0x812F
#define GL_TEXTURE0               0x84C0
#define GL_COLOR_BUFFER_BIT       0x00004000
#define GL_FRAGMENT_SHADER        0x8B30
#define GL_VERTEX_SHADER          0x8B31
#define GL_COMPILE_STATUS         0x8B81
#define GL_LINK_STATUS            0x8B82
#define GL_FRAMEBUFFER            0x8D40
#define GL_COLOR_ATTACHMENT0      0x8CE0
#define GL_FRAMEBUFFER_COMPLETE   0x8CD5
#define GL_FRAMEBUFFER_BINDING    0x8CA6

#define PAEONIA_BLOOM_TEX_SZ      512
#define PAEONIA_BLOOM_SRC_SPAN    760.0f
#define PAEONIA_BLOOM_SRC_X0      (510.5f - PAEONIA_BLOOM_SRC_SPAN * 0.5f)
#define PAEONIA_BLOOM_SRC_Y0      (510.5f - PAEONIA_BLOOM_SRC_SPAN * 0.5f)

#define PAEONIA_ROI_REF_X0        80.0f
#define PAEONIA_ROI_REF_Y0        1344.0f
#define PAEONIA_ROI_FBO_W         1280
#define PAEONIA_ROI_FBO_H         512

typedef struct {
    GLuint (*CreateShader)(GLenum type);
    void   (*ShaderSource)(GLuint shader, GLsizei count, const GLchar *const *str, const GLint *len);
    void   (*CompileShader)(GLuint shader);
    void   (*GetShaderiv)(GLuint shader, GLenum pname, GLint *params);
    void   (*GetShaderInfoLog)(GLuint shader, GLsizei bufSize, GLsizei *length, GLchar *infoLog);
    void   (*DeleteShader)(GLuint shader);
    GLuint (*CreateProgram)(void);
    void   (*AttachShader)(GLuint prog, GLuint shader);
    void   (*LinkProgram)(GLuint prog);
    void   (*GetProgramiv)(GLuint prog, GLenum pname, GLint *params);
    void   (*GetProgramInfoLog)(GLuint prog, GLsizei bufSize, GLsizei *length, GLchar *infoLog);
    void   (*DeleteProgram)(GLuint prog);
    void   (*UseProgram)(GLuint prog);
    GLint  (*GetUniformLocation)(GLuint prog, const GLchar *name);
    void   (*Uniform1i)(GLint loc, GLint v0);
    void   (*Uniform1f)(GLint loc, GLfloat v0);
    void   (*Uniform2f)(GLint loc, GLfloat v0, GLfloat v1);
    void   (*Uniform3f)(GLint loc, GLfloat v0, GLfloat v1, GLfloat v2);
    void   (*Uniform4f)(GLint loc, GLfloat v0, GLfloat v1, GLfloat v2, GLfloat v3);
    void   (*GenVertexArrays)(GLsizei n, GLuint *arrays);
    void   (*BindVertexArray)(GLuint array);
    void   (*DeleteVertexArrays)(GLsizei n, const GLuint *arrays);
    void   (*GenTextures)(GLsizei n, GLuint *textures);
    void   (*BindTexture)(GLenum target, GLuint texture);
    void   (*DeleteTextures)(GLsizei n, const GLuint *textures);
    void   (*ActiveTexture)(GLenum texture);
    void   (*PixelStorei)(GLenum pname, GLint param);
    void   (*TexParameteri)(GLenum target, GLenum pname, GLint param);
    void   (*TexImage2D)(GLenum target, GLint level, GLint internalformat, GLsizei width,
                         GLsizei height, GLint border, GLenum format, GLenum type, const void *pixels);
    void   (*TexSubImage2D)(GLenum target, GLint level, GLint xoffset, GLint yoffset,
                            GLsizei width, GLsizei height, GLenum format, GLenum type, const void *pixels);
    void   (*Viewport)(GLint x, GLint y, GLsizei width, GLsizei height);
    void   (*ClearColor)(GLfloat r, GLfloat g, GLfloat b, GLfloat a);
    void   (*Clear)(GLbitfield mask);
    void   (*Enable)(GLenum cap);
    void   (*Disable)(GLenum cap);
    void   (*BlendFunc)(GLenum sfactor, GLenum dfactor);
    void   (*DrawArrays)(GLenum mode, GLint first, GLsizei count);
    void   (*GetIntegerv)(GLenum pname, GLint *data);
    void   (*GenFramebuffers)(GLsizei n, GLuint *framebuffers);
    void   (*BindFramebuffer)(GLenum target, GLuint framebuffer);
    void   (*FramebufferTexture2D)(GLenum target, GLenum attachment, GLenum textarget, GLuint texture, GLint level);
    GLenum (*CheckFramebufferStatus)(GLenum target);
    void   (*DeleteFramebuffers)(GLsizei n, const GLuint *framebuffers);
} gl_api_t;

struct paeonia_gles_renderer {
    gl_api_t gl;
    GLuint   vao;
    GLuint   prog_bloom;
    GLuint   prog_peony;
    GLuint   prog_glyph;
    GLuint   prog_gauss;
    GLuint   prog_blit;
    GLuint   prog_uobp;

    GLuint   tex_bloom;
    GLuint   tex_peony_sdf;
    GLuint   tex_atlas_sdf;
    GLuint   tex_uobp_static;
    GLuint   tex_uobp_dyn;
    const void *uobp_static_owner;
    const void *uobp_dyn_owner;

    /* Ping-pong + composition offscreen FBOs (1280x512 RGBA8, allocated once; used only when blur > 0.06) */
    int      fbo_ok;
    GLuint   fbo_a, tex_a;
    GLuint   fbo_b, tex_b;
    GLuint   fbo_c, tex_c;

    /* Pre-decompressed zero-malloc Bloom state */
    uint8_t *bloom_raw;
    uint8_t *bloom_rgba;
    paeonia_vec_raster_t vr;
    int      cached_bloom_idx;

    /* Bloom uniforms (shares PAEONIA_PEONY_VS for seamless rotation/squash handoff) */
    GLint b_res, b_center, b_rigBounds, b_angle, b_squash, b_studioOff, b_fitScale;
    GLint b_tex, b_alpha, b_colorMode;

    /* Peony SDF uniforms */
    GLint p_res, p_center, p_rigBounds, p_angle, p_squash, p_studioOff, p_fitScale;
    GLint p_peonySdf, p_spread, p_pxRig, p_alpha;
    GLint p_sheenActive, p_sheenCx, p_sheenHw, p_sheenEnv, p_sheenIconOp;
    GLint p_colorMode;

    /* Glyph SDF uniforms */
    GLint g_ndcRect, g_uvRect, g_res, g_studioOff, g_fitScale;
    GLint g_atlas, g_spreadUpm, g_pxUpm, g_alpha, g_baseColor, g_glyphCenter;
    GLint g_sheenActive, g_sheenCx, g_sheenHw, g_sheenHalfProj, g_sheenN, g_sheenEnv, g_sheenDimAmt, g_colorMode;

    /* 1D separable Gaussian blur uniforms */
    GLint s_ndcRect, s_uvRect, s_tex, s_dir, s_sigma, s_radius, s_alpha, s_colorMode;

    /* ROI blit uniforms */
    GLint t_ndcRect, t_uvRect, t_tex, t_alpha, t_colorMode;

    /* UOB1 1:1 quad uniforms */
    GLint q_ndcRect, q_uvRect, q_tex, q_gain, q_colorMode;
};

static int load_gl_api(paeonia_gl_loader_fn loader, void *user, gl_api_t *api,
                       int *out_has_fbo_api, char *err_buf, uint32_t err_cap)
{
    int has_fbo = 1;
#define LOAD_GL(field, sym) do { \
    void *p_ = loader((sym), user); \
    if (!p_) { \
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "missing GL sym: %s", (sym)); \
        return -1; \
    } \
    memcpy(&api->field, &p_, sizeof(p_)); \
} while (0)
#define LOAD_GL_OPT(field, sym) do { \
    void *p_ = loader((sym), user); \
    if (p_) { \
        memcpy(&api->field, &p_, sizeof(p_)); \
    } else { \
        has_fbo = 0; \
    } \
} while (0)

    LOAD_GL(CreateShader,        "glCreateShader");
    LOAD_GL(ShaderSource,        "glShaderSource");
    LOAD_GL(CompileShader,       "glCompileShader");
    LOAD_GL(GetShaderiv,         "glGetShaderiv");
    LOAD_GL(GetShaderInfoLog,    "glGetShaderInfoLog");
    LOAD_GL(DeleteShader,        "glDeleteShader");
    LOAD_GL(CreateProgram,       "glCreateProgram");
    LOAD_GL(AttachShader,        "glAttachShader");
    LOAD_GL(LinkProgram,         "glLinkProgram");
    LOAD_GL(GetProgramiv,        "glGetProgramiv");
    LOAD_GL(GetProgramInfoLog,   "glGetProgramInfoLog");
    LOAD_GL(DeleteProgram,       "glDeleteProgram");
    LOAD_GL(UseProgram,          "glUseProgram");
    LOAD_GL(GetUniformLocation,  "glGetUniformLocation");
    LOAD_GL(Uniform1i,           "glUniform1i");
    LOAD_GL(Uniform1f,           "glUniform1f");
    LOAD_GL(Uniform2f,           "glUniform2f");
    LOAD_GL(Uniform3f,           "glUniform3f");
    LOAD_GL(Uniform4f,           "glUniform4f");
    LOAD_GL(GenVertexArrays,     "glGenVertexArrays");
    LOAD_GL(BindVertexArray,     "glBindVertexArray");
    LOAD_GL(DeleteVertexArrays,  "glDeleteVertexArrays");
    LOAD_GL(GenTextures,         "glGenTextures");
    LOAD_GL(BindTexture,         "glBindTexture");
    LOAD_GL(DeleteTextures,      "glDeleteTextures");
    LOAD_GL(ActiveTexture,       "glActiveTexture");
    LOAD_GL(PixelStorei,         "glPixelStorei");
    LOAD_GL(TexParameteri,       "glTexParameteri");
    LOAD_GL(TexImage2D,          "glTexImage2D");
    LOAD_GL(TexSubImage2D,       "glTexSubImage2D");
    LOAD_GL(Viewport,            "glViewport");
    LOAD_GL(ClearColor,          "glClearColor");
    LOAD_GL(Clear,               "glClear");
    LOAD_GL(Enable,              "glEnable");
    LOAD_GL(Disable,             "glDisable");
    LOAD_GL(BlendFunc,           "glBlendFunc");
    LOAD_GL(DrawArrays,          "glDrawArrays");
    LOAD_GL_OPT(GetIntegerv,         "glGetIntegerv");
    LOAD_GL_OPT(GenFramebuffers,     "glGenFramebuffers");
    LOAD_GL_OPT(BindFramebuffer,     "glBindFramebuffer");
    LOAD_GL_OPT(FramebufferTexture2D,"glFramebufferTexture2D");
    LOAD_GL_OPT(CheckFramebufferStatus,"glCheckFramebufferStatus");
    LOAD_GL_OPT(DeleteFramebuffers,  "glDeleteFramebuffers");
#undef LOAD_GL_OPT
#undef LOAD_GL
    if (out_has_fbo_api) *out_has_fbo_api = has_fbo;
    return 0;
}

static GLuint compile_shader(const gl_api_t *gl, GLenum type, const char *src,
                             char *err_buf, uint32_t err_cap)
{
    GLuint sh = gl->CreateShader(type);
    if (!sh) return 0;
    gl->ShaderSource(sh, 1, &src, NULL);
    gl->CompileShader(sh);
    GLint ok = 0;
    gl->GetShaderiv(sh, GL_COMPILE_STATUS, &ok);
    if (!ok) {
        char log[512];
        GLsizei n = 0;
        memset(log, 0, sizeof(log));
        gl->GetShaderInfoLog(sh, (GLsizei)(sizeof(log) - 1u), &n, log);
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "shader compile fail: %s", log);
        gl->DeleteShader(sh);
        return 0;
    }
    return sh;
}

static GLuint link_program(const gl_api_t *gl, const char *vs_src, const char *fs_src,
                           char *err_buf, uint32_t err_cap)
{
    GLuint vs = compile_shader(gl, GL_VERTEX_SHADER, vs_src, err_buf, err_cap);
    if (!vs) return 0;
    GLuint fs = compile_shader(gl, GL_FRAGMENT_SHADER, fs_src, err_buf, err_cap);
    if (!fs) {
        gl->DeleteShader(vs);
        return 0;
    }
    GLuint prog = gl->CreateProgram();
    if (!prog) {
        gl->DeleteShader(vs);
        gl->DeleteShader(fs);
        return 0;
    }
    gl->AttachShader(prog, vs);
    gl->AttachShader(prog, fs);
    gl->LinkProgram(prog);
    gl->DeleteShader(vs);
    gl->DeleteShader(fs);

    GLint ok = 0;
    gl->GetProgramiv(prog, GL_LINK_STATUS, &ok);
    if (!ok) {
        char log[512];
        GLsizei n = 0;
        memset(log, 0, sizeof(log));
        gl->GetProgramInfoLog(prog, (GLsizei)(sizeof(log) - 1u), &n, log);
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "program link fail: %s", log);
        gl->DeleteProgram(prog);
        return 0;
    }
    return prog;
}

static void setup_linear_clamp_tex(const gl_api_t *gl, GLuint tex)
{
    gl->BindTexture(GL_TEXTURE_2D, tex);
    gl->TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    gl->TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    gl->TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    gl->TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
}

static int create_roi_fbo(const gl_api_t *gl, GLuint *out_fbo, GLuint *out_tex)
{
    GLuint fbo = 0, tex = 0;
    gl->GenFramebuffers(1, &fbo);
    gl->GenTextures(1, &tex);
    if (!fbo || !tex) {
        if (tex) gl->DeleteTextures(1, &tex);
        if (fbo) gl->DeleteFramebuffers(1, &fbo);
        return -1;
    }
    setup_linear_clamp_tex(gl, tex);
    gl->TexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8,
                   PAEONIA_ROI_FBO_W, PAEONIA_ROI_FBO_H,
                   0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
    gl->BindFramebuffer(GL_FRAMEBUFFER, fbo);
    gl->FramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, tex, 0);
    GLenum st = gl->CheckFramebufferStatus(GL_FRAMEBUFFER);
    if (st != GL_FRAMEBUFFER_COMPLETE) {
        gl->DeleteTextures(1, &tex);
        gl->DeleteFramebuffers(1, &fbo);
        return -1;
    }
    *out_fbo = fbo;
    *out_tex = tex;
    return 0;
}

paeonia_gles_renderer_t *paeonia_gles_create(paeonia_gl_loader_fn loader,
                                             void *loader_user,
                                             char *err_buf,
                                             uint32_t err_cap)
{
    if (!loader) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "null gl loader");
        return NULL;
    }
    paeonia_gles_renderer_t *r = (paeonia_gles_renderer_t *)calloc(1u, sizeof(*r));
    if (!r) return NULL;
    r->cached_bloom_idx = -1;

    int has_fbo_api = 0;
    if (load_gl_api(loader, loader_user, &r->gl, &has_fbo_api, err_buf, err_cap) != 0) {
        free(r);
        return NULL;
    }

    r->prog_bloom = link_program(&r->gl, PAEONIA_PEONY_VS, PAEONIA_BLOOM_FS, err_buf, err_cap);
    r->prog_peony = link_program(&r->gl, PAEONIA_PEONY_VS, PAEONIA_PEONY_FS, err_buf, err_cap);
    r->prog_glyph = link_program(&r->gl, PAEONIA_GLYPH_VS, PAEONIA_GLYPH_FS, err_buf, err_cap);
    r->prog_uobp  = link_program(&r->gl, PAEONIA_QUAD_VS, PAEONIA_UOBP_FS, err_buf, err_cap);
    if (!r->prog_bloom || !r->prog_peony || !r->prog_glyph || !r->prog_uobp) {
        paeonia_gles_destroy(r);
        return NULL;
    }

    /* Decompress Bloom vector payload & initialize zero-malloc scanline rasterizer */
    r->bloom_raw = (uint8_t *)malloc(PAEONIA_BLOOM_RAW_BYTES);
    r->bloom_rgba = (uint8_t *)calloc((size_t)PAEONIA_BLOOM_TEX_SZ * PAEONIA_BLOOM_TEX_SZ * 4u, 1u);
    if (!r->bloom_raw || !r->bloom_rgba ||
        paeonia_lz4_decompress_safe(k_paeonia_bloom_lz4, PAEONIA_BLOOM_LZ4_BYTES,
                                    r->bloom_raw, PAEONIA_BLOOM_RAW_BYTES) != (int)PAEONIA_BLOOM_RAW_BYTES ||
        paeonia_vec_raster_init(&r->vr, PAEONIA_BLOOM_TEX_SZ, PAEONIA_BLOOM_TEX_SZ, 8192) != 0) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "bloom vector decompress/init failed");
        paeonia_gles_destroy(r);
        return NULL;
    }

    /* Decompress 3-channel Peony SDF & unified Noto Sans Medium (OFL 1.1) SDF atlas */
    uint8_t *peony_rgb = (uint8_t *)malloc(PAEONIA_PEONY_RAW_BYTES);
    uint8_t *atlas_r8 = (uint8_t *)malloc(PAEONIA_ATLAS_RAW_BYTES);
    if (!peony_rgb || !atlas_r8 ||
        paeonia_lz4_decompress_safe(k_paeonia_peony_sdf_lz4, PAEONIA_PEONY_LZ4_BYTES,
                                    peony_rgb, PAEONIA_PEONY_RAW_BYTES) != (int)PAEONIA_PEONY_RAW_BYTES ||
        paeonia_lz4_decompress_safe(k_paeonia_atlas_sdf_lz4, PAEONIA_ATLAS_LZ4_BYTES,
                                    atlas_r8, PAEONIA_ATLAS_RAW_BYTES) != (int)PAEONIA_ATLAS_RAW_BYTES) {
        free(peony_rgb);
        free(atlas_r8);
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "SDF asset decompress failed");
        paeonia_gles_destroy(r);
        return NULL;
    }

    r->gl.GenVertexArrays(1, &r->vao);
    r->gl.GenTextures(1, &r->tex_bloom);
    r->gl.GenTextures(1, &r->tex_peony_sdf);
    r->gl.GenTextures(1, &r->tex_atlas_sdf);
    r->gl.GenTextures(1, &r->tex_uobp_static);
    r->gl.GenTextures(1, &r->tex_uobp_dyn);

    r->gl.ActiveTexture(GL_TEXTURE0);
    r->gl.PixelStorei(GL_UNPACK_ALIGNMENT, 1);

    setup_linear_clamp_tex(&r->gl, r->tex_bloom);
    r->gl.TexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8,
                     PAEONIA_BLOOM_TEX_SZ, PAEONIA_BLOOM_TEX_SZ,
                     0, GL_RGBA, GL_UNSIGNED_BYTE, r->bloom_rgba);

    setup_linear_clamp_tex(&r->gl, r->tex_peony_sdf);
    r->gl.TexImage2D(GL_TEXTURE_2D, 0, GL_RGB8,
                     (GLsizei)PAEONIA_PEONY_SDF_W, (GLsizei)PAEONIA_PEONY_SDF_H,
                     0, GL_RGB, GL_UNSIGNED_BYTE, peony_rgb);

    setup_linear_clamp_tex(&r->gl, r->tex_atlas_sdf);
    r->gl.TexImage2D(GL_TEXTURE_2D, 0, GL_R8,
                     (GLsizei)PAEONIA_ATLAS_W, (GLsizei)PAEONIA_ATLAS_H,
                     0, GL_RED, GL_UNSIGNED_BYTE, atlas_r8);

    setup_linear_clamp_tex(&r->gl, r->tex_uobp_static);
    setup_linear_clamp_tex(&r->gl, r->tex_uobp_dyn);

    /* Optional offscreen ROI FBO trio for true 2-pass separable Gaussian blur.
     * Any missing symbol, shader compile error, or incomplete FBO degrades safely to fbo_ok=0. */
    if (has_fbo_api) {
        char fbo_err[256] = {0};
        r->prog_gauss = link_program(&r->gl, PAEONIA_QUAD_VS, PAEONIA_GAUSS_FS, fbo_err, sizeof(fbo_err));
        r->prog_blit  = link_program(&r->gl, PAEONIA_QUAD_VS, PAEONIA_BLIT_FS, fbo_err, sizeof(fbo_err));
        if (r->prog_gauss && r->prog_blit) {
            GLint prev_fbo = 0;
            r->gl.GetIntegerv(GL_FRAMEBUFFER_BINDING, &prev_fbo);
            if (create_roi_fbo(&r->gl, &r->fbo_a, &r->tex_a) == 0 &&
                create_roi_fbo(&r->gl, &r->fbo_b, &r->tex_b) == 0 &&
                create_roi_fbo(&r->gl, &r->fbo_c, &r->tex_c) == 0) {
                r->fbo_ok = 1;
            } else {
                if (r->tex_a) r->gl.DeleteTextures(1, &r->tex_a);
                if (r->fbo_a) r->gl.DeleteFramebuffers(1, &r->fbo_a);
                if (r->tex_b) r->gl.DeleteTextures(1, &r->tex_b);
                if (r->fbo_b) r->gl.DeleteFramebuffers(1, &r->fbo_b);
                if (r->tex_c) r->gl.DeleteTextures(1, &r->tex_c);
                if (r->fbo_c) r->gl.DeleteFramebuffers(1, &r->fbo_c);
                r->fbo_a = r->tex_a = r->fbo_b = r->tex_b = r->fbo_c = r->tex_c = 0;
                r->fbo_ok = 0;
            }
            r->gl.BindFramebuffer(GL_FRAMEBUFFER, (GLuint)prev_fbo);
        }
        if (!r->fbo_ok) {
            if (r->prog_gauss) { r->gl.DeleteProgram(r->prog_gauss); r->prog_gauss = 0; }
            if (r->prog_blit)  { r->gl.DeleteProgram(r->prog_blit);  r->prog_blit = 0; }
        }
    }

    free(peony_rgb);
    free(atlas_r8);

    /* Query uniform locations */
#define LOC(prog, field, name) r->field = r->gl.GetUniformLocation(r->prog, (name))
    LOC(prog_bloom, b_res,       "u_res");
    LOC(prog_bloom, b_center,    "u_center");
    LOC(prog_bloom, b_rigBounds, "u_rigBounds");
    LOC(prog_bloom, b_angle,     "u_angle");
    LOC(prog_bloom, b_squash,    "u_squash");
    LOC(prog_bloom, b_studioOff, "u_studioOff");
    LOC(prog_bloom, b_fitScale,  "u_fitScale");
    LOC(prog_bloom, b_tex,       "u_tex");
    LOC(prog_bloom, b_alpha,     "u_alpha");
    LOC(prog_bloom, b_colorMode, "u_colorMode");

    LOC(prog_peony, p_res,           "u_res");
    LOC(prog_peony, p_center,        "u_center");
    LOC(prog_peony, p_rigBounds,     "u_rigBounds");
    LOC(prog_peony, p_angle,         "u_angle");
    LOC(prog_peony, p_squash,        "u_squash");
    LOC(prog_peony, p_studioOff,     "u_studioOff");
    LOC(prog_peony, p_fitScale,      "u_fitScale");
    LOC(prog_peony, p_peonySdf,      "u_peonySdf");
    LOC(prog_peony, p_spread,        "u_spread");
    LOC(prog_peony, p_pxRig,         "u_pxRig");
    LOC(prog_peony, p_alpha,         "u_alpha");
    LOC(prog_peony, p_sheenActive,   "u_sheenActive");
    LOC(prog_peony, p_sheenCx,       "u_sheenCx");
    LOC(prog_peony, p_sheenHw,       "u_sheenHw");
    LOC(prog_peony, p_sheenEnv,      "u_sheenEnv");
    LOC(prog_peony, p_sheenIconOp,   "u_sheenIconOp");
    LOC(prog_peony, p_colorMode,     "u_colorMode");

    LOC(prog_glyph, g_ndcRect,       "u_ndcRect");
    LOC(prog_glyph, g_uvRect,        "u_uvRect");
    LOC(prog_glyph, g_res,           "u_res");
    LOC(prog_glyph, g_studioOff,     "u_studioOff");
    LOC(prog_glyph, g_fitScale,      "u_fitScale");
    LOC(prog_glyph, g_atlas,         "u_atlas");
    LOC(prog_glyph, g_spreadUpm,     "u_spreadUpm");
    LOC(prog_glyph, g_pxUpm,         "u_pxUpm");
    LOC(prog_glyph, g_alpha,         "u_alpha");
    LOC(prog_glyph, g_baseColor,     "u_baseColor");
    LOC(prog_glyph, g_glyphCenter,   "u_glyphCenter");
    LOC(prog_glyph, g_sheenActive,   "u_sheenActive");
    LOC(prog_glyph, g_sheenCx,       "u_sheenCx");
    LOC(prog_glyph, g_sheenHw,       "u_sheenHw");
    LOC(prog_glyph, g_sheenHalfProj, "u_sheenHalfProj");
    LOC(prog_glyph, g_sheenN,        "u_sheenN");
    LOC(prog_glyph, g_sheenEnv,      "u_sheenEnv");
    LOC(prog_glyph, g_sheenDimAmt,   "u_sheenDimAmt");
    LOC(prog_glyph, g_colorMode,     "u_colorMode");

    if (r->fbo_ok) {
        LOC(prog_gauss, s_ndcRect,   "u_ndcRect");
        LOC(prog_gauss, s_uvRect,    "u_uvRect");
        LOC(prog_gauss, s_tex,       "u_tex");
        LOC(prog_gauss, s_dir,       "u_dir");
        LOC(prog_gauss, s_sigma,     "u_sigma");
        LOC(prog_gauss, s_radius,    "u_radius");
        LOC(prog_gauss, s_alpha,     "u_alpha");
        LOC(prog_gauss, s_colorMode, "u_colorMode");

        LOC(prog_blit, t_ndcRect,   "u_ndcRect");
        LOC(prog_blit, t_uvRect,    "u_uvRect");
        LOC(prog_blit, t_tex,       "u_tex");
        LOC(prog_blit, t_alpha,     "u_alpha");
        LOC(prog_blit, t_colorMode, "u_colorMode");
    }

    LOC(prog_uobp, q_ndcRect,   "u_ndcRect");
    LOC(prog_uobp, q_uvRect,    "u_uvRect");
    LOC(prog_uobp, q_tex,       "u_tex");
    LOC(prog_uobp, q_gain,      "u_gain");
    LOC(prog_uobp, q_colorMode, "u_colorMode");
#undef LOC

    return r;
}

void paeonia_gles_clear_black(paeonia_gles_renderer_t *r, int width, int height)
{
    if (!r || width <= 0 || height <= 0) return;
    r->gl.Viewport(0, 0, width, height);
    r->gl.Disable(GL_BLEND);
    r->gl.Disable(GL_DEPTH_TEST);
    r->gl.Disable(GL_CULL_FACE);
    r->gl.ClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    r->gl.Clear(GL_COLOR_BUFFER_BIT);
}

static void compute_fit_transform(int width, int height, float *out_fit, float *out_ox, float *out_oy)
{
    const float fw = (float)width;
    const float fh = (float)height;
    const float sx = fw / (float)PAEONIA_SCREEN_REF_W;
    const float sy = fh / (float)PAEONIA_SCREEN_REF_H;
    const float fit = (sx < sy) ? sx : sy;
    *out_fit = fit;
    *out_ox = 0.5f * fw - (float)(PAEONIA_SCREEN_REF_W * 0.5) * fit;
    *out_oy = 0.5f * fh - (float)(PAEONIA_SCREEN_REF_H * 0.5) * fit;
}

static void px_rect_to_ndc(float x0, float y0, float x1, float y1, float fw, float fh, float ndc[4])
{
    ndc[0] = (x0 / fw) * 2.0f - 1.0f;
    ndc[1] = 1.0f - (y1 / fh) * 2.0f;
    ndc[2] = (x1 / fw) * 2.0f - 1.0f;
    ndc[3] = 1.0f - (y0 / fh) * 2.0f;
}

static void draw_paeonia_icon(paeonia_gles_renderer_t *r,
                              double t_eff,
                              int in_loop,
                              const paeonia_icon_pose_t *ip,
                              const paeonia_sheen_state_t *sh,
                              float tgt_w,
                              float tgt_h,
                              float off_x,
                              float off_y,
                              float icon_scr_x,
                              float icon_scr_y,
                              float icon_scale,
                              float studio_off_x,
                              float studio_off_y,
                              float fit,
                              float alpha,
                              int color_mode)
{
    if (!in_loop && t_eff < PAEONIA_FLOW_END_T) {
        int fi = (int)llround(t_eff * PAEONIA_FLOW_FPS);
        if (fi < 0) fi = 0;
        if (fi >= (int)PAEONIA_BLOOM_FRAME_COUNT) fi = (int)PAEONIA_BLOOM_FRAME_COUNT - 1;
        if (fi != r->cached_bloom_idx) {
            if (paeonia_vec_raster_bloom_frame(&r->vr, r->bloom_raw, PAEONIA_BLOOM_RAW_BYTES,
                                               PAEONIA_BLOOM_FRAME_COUNT, (uint32_t)fi,
                                               PAEONIA_BLOOM_COORD_SCALE,
                                               PAEONIA_BLOOM_SRC_X0, PAEONIA_BLOOM_SRC_Y0,
                                               PAEONIA_BLOOM_SRC_SPAN,
                                               r->bloom_rgba) == 0) {
                r->gl.BindTexture(GL_TEXTURE_2D, r->tex_bloom);
                r->gl.PixelStorei(GL_UNPACK_ALIGNMENT, 1);
                r->gl.TexSubImage2D(GL_TEXTURE_2D, 0, 0, 0,
                                     PAEONIA_BLOOM_TEX_SZ, PAEONIA_BLOOM_TEX_SZ,
                                     GL_RGBA, GL_UNSIGNED_BYTE, r->bloom_rgba);
                r->cached_bloom_idx = fi;
            }
        }
        const float half_px = (PAEONIA_BLOOM_SRC_SPAN * 0.5f) * icon_scale;
        /* Use PAEONIA_PEONY_VS so f127..f141 inherit exact lean_rad & squash (zero handoff jump!) */
        r->gl.UseProgram(r->prog_bloom);
        r->gl.BindTexture(GL_TEXTURE_2D, r->tex_bloom);
        r->gl.Uniform2f(r->b_res, tgt_w, tgt_h);
        r->gl.Uniform2f(r->b_center, icon_scr_x - off_x, icon_scr_y - off_y);
        r->gl.Uniform4f(r->b_rigBounds, -half_px, -half_px, half_px, half_px);
        r->gl.Uniform1f(r->b_angle, (float)ip->lean_rad);
        r->gl.Uniform2f(r->b_squash, (float)(ip->sx * ip->breath), (float)(ip->sy * ip->breath));
        r->gl.Uniform2f(r->b_studioOff, studio_off_x - off_x, studio_off_y - off_y);
        r->gl.Uniform1f(r->b_fitScale, fit);
        r->gl.Uniform1i(r->b_tex, 0);
        r->gl.Uniform1f(r->b_alpha, alpha);
        r->gl.Uniform1i(r->b_colorMode, color_mode);
        r->gl.DrawArrays(GL_TRIANGLES, 0, 6);
    } else {
        const float bx0 = (PAEONIA_PEONY_SDF_X0 - PAEONIA_PEONY_SDF_OX) * icon_scale;
        const float by0 = (PAEONIA_PEONY_SDF_Y0 - PAEONIA_PEONY_SDF_OY) * icon_scale;
        const float bx1 = (PAEONIA_PEONY_SDF_X1 - PAEONIA_PEONY_SDF_OX) * icon_scale;
        const float by1 = (PAEONIA_PEONY_SDF_Y1 - PAEONIA_PEONY_SDF_OY) * icon_scale;
        const float px_rig = 1.0f / (icon_scale > 1e-4f ? icon_scale : 1e-4f);

        r->gl.UseProgram(r->prog_peony);
        r->gl.BindTexture(GL_TEXTURE_2D, r->tex_peony_sdf);
        r->gl.Uniform2f(r->p_res, tgt_w, tgt_h);
        r->gl.Uniform2f(r->p_center, icon_scr_x - off_x, icon_scr_y - off_y);
        r->gl.Uniform4f(r->p_rigBounds, bx0, by0, bx1, by1);
        r->gl.Uniform1f(r->p_angle, (float)ip->lean_rad);
        r->gl.Uniform2f(r->p_squash, (float)(ip->sx * ip->breath), (float)(ip->sy * ip->breath));
        r->gl.Uniform2f(r->p_studioOff, studio_off_x - off_x, studio_off_y - off_y);
        r->gl.Uniform1f(r->p_fitScale, fit);
        r->gl.Uniform1i(r->p_peonySdf, 0);
        r->gl.Uniform1f(r->p_spread, PAEONIA_PEONY_SDF_SPREAD);
        r->gl.Uniform1f(r->p_pxRig, px_rig);
        r->gl.Uniform1f(r->p_alpha, alpha);
        r->gl.Uniform1i(r->p_sheenActive, sh->active);
        r->gl.Uniform1f(r->p_sheenCx, (float)sh->sheen_cx);
        r->gl.Uniform1f(r->p_sheenHw, (float)sh->sheen_hw);
        r->gl.Uniform1f(r->p_sheenEnv, (float)sh->wave_env);
        r->gl.Uniform1f(r->p_sheenIconOp, (float)sh->icon_op);
        r->gl.Uniform1i(r->p_colorMode, color_mode);
        r->gl.DrawArrays(GL_TRIANGLES, 0, 6);
    }
}

typedef struct {
    int   visible;
    float sx0, sy0, sx1, sy1; /* screen bbox */
    float px_upm;
    float alpha;
    float blur_px;            /* screen-space Gaussian sigma */
    float gx_studio;          /* per-glyph center in Studio coords for exact L1 locDim */
    float gy_studio;
    float u0, v0, u1, v1;
} paeonia_glyph_cmd_t;

static void draw_glyph_cmd(paeonia_gles_renderer_t *r,
                           const paeonia_glyph_cmd_t *gc,
                           const paeonia_sheen_state_t *sh,
                           float tgt_w,
                           float tgt_h,
                           float off_x,
                           float off_y,
                           float coord_scale,
                           float studio_off_x,
                           float studio_off_y,
                           float fit,
                           float alpha,
                           int color_mode)
{
    float ndc[4];
    px_rect_to_ndc((gc->sx0 - off_x) * coord_scale,
                   (gc->sy0 - off_y) * coord_scale,
                   (gc->sx1 - off_x) * coord_scale,
                   (gc->sy1 - off_y) * coord_scale,
                   tgt_w, tgt_h, ndc);
    r->gl.UseProgram(r->prog_glyph);
    r->gl.BindTexture(GL_TEXTURE_2D, r->tex_atlas_sdf);
    r->gl.Uniform1i(r->g_atlas, 0);
    r->gl.Uniform2f(r->g_res, tgt_w, tgt_h);
    r->gl.Uniform2f(r->g_studioOff, (studio_off_x - off_x) * coord_scale, (studio_off_y - off_y) * coord_scale);
    r->gl.Uniform1f(r->g_fitScale, fit * coord_scale);
    r->gl.Uniform1f(r->g_spreadUpm, PAEONIA_ATLAS_SPREAD_UPM);
    r->gl.Uniform3f(r->g_baseColor, 238.0f / 255.0f, 238.0f / 255.0f, 238.0f / 255.0f);
    r->gl.Uniform2f(r->g_glyphCenter, gc->gx_studio, gc->gy_studio);
    r->gl.Uniform1i(r->g_sheenActive, sh->active);
    r->gl.Uniform1f(r->g_sheenCx, (float)sh->sheen_cx);
    r->gl.Uniform1f(r->g_sheenHw, (float)sh->sheen_hw);
    r->gl.Uniform1f(r->g_sheenHalfProj, (float)sh->half_proj);
    r->gl.Uniform2f(r->g_sheenN, (float)sh->nx, (float)sh->ny);
    r->gl.Uniform1f(r->g_sheenEnv, (float)sh->wave_env);
    r->gl.Uniform1f(r->g_sheenDimAmt, (float)sh->dim_amt);
    r->gl.Uniform4f(r->g_ndcRect, ndc[0], ndc[1], ndc[2], ndc[3]);
    r->gl.Uniform4f(r->g_uvRect, gc->u0, gc->v0, gc->u1, gc->v1);
    r->gl.Uniform1f(r->g_pxUpm, gc->px_upm / coord_scale);
    r->gl.Uniform1f(r->g_alpha, alpha);
    r->gl.Uniform1i(r->g_colorMode, color_mode);
    r->gl.DrawArrays(GL_TRIANGLES, 0, 6);
}

static void draw_gauss_pass(paeonia_gles_renderer_t *r,
                            GLuint src_tex,
                            float lx0, float ly0, float lx1, float ly1,
                            float dst_lx0, float dst_ly0, float dst_lx1, float dst_ly1,
                            float dst_w, float dst_h,
                            float roi_h,
                            float dir_x, float dir_y,
                            float sigma, int radius,
                            float alpha, int color_mode)
{
    float ndc[4];
    px_rect_to_ndc(dst_lx0, dst_ly0, dst_lx1, dst_ly1, dst_w, dst_h, ndc);
    float u0 = lx0 / (float)PAEONIA_ROI_FBO_W;
    float u1 = lx1 / (float)PAEONIA_ROI_FBO_W;
    float v_top = (roi_h - ly0) / (float)PAEONIA_ROI_FBO_H;
    float v_bot = (roi_h - ly1) / (float)PAEONIA_ROI_FBO_H;

    r->gl.UseProgram(r->prog_gauss);
    r->gl.BindTexture(GL_TEXTURE_2D, src_tex);
    r->gl.Uniform1i(r->s_tex, 0);
    r->gl.Uniform4f(r->s_ndcRect, ndc[0], ndc[1], ndc[2], ndc[3]);
    r->gl.Uniform4f(r->s_uvRect, u0, v_top, u1, v_bot);
    r->gl.Uniform2f(r->s_dir, dir_x, dir_y);
    r->gl.Uniform1f(r->s_sigma, sigma);
    r->gl.Uniform1i(r->s_radius, radius);
    r->gl.Uniform1f(r->s_alpha, alpha);
    r->gl.Uniform1i(r->s_colorMode, color_mode);
    r->gl.DrawArrays(GL_TRIANGLES, 0, 6);
}

/* ---------- Theme 1: PaeoniaOS V23-Final Pure-Realtime L1 ---------- */
void paeonia_gles_render_paeonia(paeonia_gles_renderer_t *r,
                                 int width,
                                 int height,
                                 double anim_t,
                                 double exit_prog,
                                 int color_mode)
{
    if (!r || width <= 0 || height <= 0) return;
    paeonia_gles_clear_black(r, width, height);

    const double t_eff = anim_t < 0.0 ? 0.0 : anim_t;
    paeonia_exit_state_t ex;
    pk_solve_e2_exit(exit_prog, &ex);
    if (ex.alpha <= 0.002) return;

    const float fw = (float)width;
    const float fh = (float)height;
    float fit = 1.0f, ox = 0.0f, oy = 0.0f;
    compute_fit_transform(width, height, &fit, &ox, &oy);

    const float studio_off_x = ox + (float)PAEONIA_SCREEN_OFF_X * fit;
    const float studio_off_y = oy + (float)PAEONIA_SCREEN_OFF_Y * fit;

    double tx_lock = 0.0, ty_lock = 0.0, icon_x_end = 0.0, icon_y_end = 0.0;
    pk_solve_layout(PAEONIA_LOCK_MID_X, &tx_lock, &ty_lock, &icon_x_end, &icon_y_end);

    double breath = 1.0;
    paeonia_sheen_state_t sh;
    pk_solve_l1_sheen(t_eff, &breath, &sh);

    paeonia_icon_pose_t ip;
    pk_solve_icon_pose(t_eff, icon_x_end, icon_y_end, breath, &ip);

    /* Apply E2 shrink about Studio center (680, 340) */
    const double e_sc = ex.scale;
    const double icon_st_x = PAEONIA_STUDIO_CX + (ip.ix - PAEONIA_STUDIO_CX) * e_sc;
    const double icon_st_y = PAEONIA_STUDIO_CY + (ip.iy - PAEONIA_STUDIO_CY) * e_sc;
    const float icon_scr_x = studio_off_x + (float)icon_st_x * fit;
    const float icon_scr_y = studio_off_y + (float)icon_st_y * fit;
    const float icon_scale = (float)(ip.sc * e_sc) * fit;

    const int in_loop = (t_eff >= PAEONIA_PART0_DUR);
    const int need_exit_blur = (ex.blur_px > 0.06);
    int any_glyph_blur = 0;

    paeonia_glyph_cmd_t gcmds[PAEONIA_WORDMARK_LEN];
    memset(gcmds, 0, sizeof(gcmds));
    if (t_eff >= 1.66) {
        for (uint32_t k = 0; k < PAEONIA_WORDMARK_LEN; ++k) {
            const paeonia_sdf_glyph_t *g = &k_paeonia_wordmark[k];
            const double t0 = 1.66 + (double)k * 0.044;
            if (t_eff < t0) continue;

            const double ug = pk_clamp01((t_eff - t0) / 0.72);
            const double eg = pk_cubic_bezier(ug, 0.34, 0.00, 0.36, 1.10);
            const double ec = pk_cubic_bezier(ug, 0.26, 0.70, 0.22, 1.00);
            const double op = pow(pk_smootherstep(0.0, 0.40, ug), 0.85);
            if (op <= 0.002) continue;

            const double dx = -(22.0 + (double)k * 5.2) * (1.0 - eg);
            const double dy = 14.0 * (1.0 - ec);
            const double sc_g = 0.88 + 0.12 * ec;
            const double blur_studio = (ug < 0.94 ? 4.0 * pow(1.0 - ec, 1.35) : 0.0);
            if (blur_studio > 0.06) any_glyph_blur = 1;

            const double eff_upm_to_studio = (double)g->scale * sc_g * PAEONIA_S_LOCK;
            const double gx_origin = tx_lock + ((double)g->cx + dx + ((double)g->tx - (double)g->cx) * sc_g) * PAEONIA_S_LOCK;
            const double gy_origin = ty_lock + ((double)g->cy + dy + ((double)g->ty - (double)g->cy) * sc_g) * PAEONIA_S_LOCK;

            const double ox_s = PAEONIA_STUDIO_CX + (gx_origin - PAEONIA_STUDIO_CX) * e_sc;
            const double oy_s = PAEONIA_STUDIO_CY + (gy_origin - PAEONIA_STUDIO_CY) * e_sc;
            const double unit_px = eff_upm_to_studio * e_sc * (double)fit;
            if (unit_px <= 1e-5) continue;

            gcmds[k].visible = 1;
            gcmds[k].sx0 = studio_off_x + (float)(ox_s * fit) + g->x0_upm * (float)unit_px;
            gcmds[k].sx1 = studio_off_x + (float)(ox_s * fit) + g->x1_upm * (float)unit_px;
            gcmds[k].sy0 = studio_off_y + (float)(oy_s * fit) + g->y0_upm * (float)unit_px;
            gcmds[k].sy1 = studio_off_y + (float)(oy_s * fit) + g->y1_upm * (float)unit_px;
            gcmds[k].px_upm = 1.0f / (float)unit_px;
            gcmds[k].alpha = (float)op;
            gcmds[k].blur_px = (float)(blur_studio * fit);
            gcmds[k].gx_studio = (float)(tx_lock + (double)g->cx * PAEONIA_S_LOCK);
            gcmds[k].gy_studio = (float)(ty_lock + (double)g->cy * PAEONIA_S_LOCK);
            gcmds[k].u0 = g->u0;
            gcmds[k].v0 = g->v0;
            gcmds[k].u1 = g->u1;
            gcmds[k].v1 = g->v1;
        }
    }

    r->gl.BindVertexArray(r->vao);
    r->gl.ActiveTexture(GL_TEXTURE0);

    /* Fast path: steady state, bloom intro & L1 sheen loop — ZERO offscreen FBO bandwidth! */
    if ((!any_glyph_blur && !need_exit_blur) || !r->fbo_ok) {
        r->gl.Enable(GL_BLEND);
        r->gl.BlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
        draw_paeonia_icon(r, t_eff, in_loop, &ip, &sh, fw, fh, 0.0f, 0.0f,
                          icon_scr_x, icon_scr_y, icon_scale, studio_off_x, studio_off_y,
                          fit, (float)ex.alpha, color_mode);
        for (uint32_t k = 0; k < PAEONIA_WORDMARK_LEN; ++k) {
            if (!gcmds[k].visible) continue;
            draw_glyph_cmd(r, &gcmds[k], &sh, fw, fh, 0.0f, 0.0f, 1.0f,
                           studio_off_x, studio_off_y, fit,
                           (float)(gcmds[k].alpha * ex.alpha), color_mode);
        }
        r->gl.Disable(GL_BLEND);
        return;
    }

    /* True 2-pass separable Gaussian blur path (sRGB premul FBO ROI).
     * When fit <= 1.0 (incl. native 1440x3200), fbo_scale == 1.0 (exact 1:1 pixel path).
     * When fit > 1.0 (e.g. 2160x3840 4K), fbo_scale < 1.0 scales ROI & sigma uniformly to fit 1280x512 with zero clipping. */
    GLint prev_fbo = 0;
    r->gl.GetIntegerv(GL_FRAMEBUFFER_BINDING, &prev_fbo);

    const float roi_x0 = floorf(ox + PAEONIA_ROI_REF_X0 * fit);
    const float roi_y0 = floorf(oy + PAEONIA_ROI_REF_Y0 * fit);
    const float rw_want = ceilf((float)PAEONIA_ROI_FBO_W * fit);
    const float rh_want = ceilf((float)PAEONIA_ROI_FBO_H * fit);
    float fbo_scale = 1.0f;
    if (rw_want > (float)PAEONIA_ROI_FBO_W) {
        float s = (float)PAEONIA_ROI_FBO_W / rw_want;
        if (s < fbo_scale) fbo_scale = s;
    }
    if (rh_want > (float)PAEONIA_ROI_FBO_H) {
        float s = (float)PAEONIA_ROI_FBO_H / rh_want;
        if (s < fbo_scale) fbo_scale = s;
    }
    const float fbo_rw = rw_want * fbo_scale;
    const float fbo_rh = rh_want * fbo_scale;
    int rw = (int)ceilf(fbo_rw);
    int rh = (int)ceilf(fbo_rh);
    if (rw > PAEONIA_ROI_FBO_W) rw = PAEONIA_ROI_FBO_W;
    if (rh > PAEONIA_ROI_FBO_H) rh = PAEONIA_ROI_FBO_H;
    if (rw < 1 || rh < 1) {
        r->gl.Disable(GL_BLEND);
        return;
    }

    const float fbo_w = (float)rw;
    const float fbo_h = (float)rh;
    const float fbo_icon_x = (icon_scr_x - roi_x0) * fbo_scale;
    const float fbo_icon_y = (icon_scr_y - roi_y0) * fbo_scale;
    const float fbo_icon_sc = icon_scale * fbo_scale;
    const float fbo_st_off_x = (studio_off_x - roi_x0) * fbo_scale;
    const float fbo_st_off_y = (studio_off_y - roi_y0) * fbo_scale;
    const float fbo_fit = fit * fbo_scale;

    /* Clear composition buffer fbo_c and draw icon into it (raw premul sRGB) */
    r->gl.BindFramebuffer(GL_FRAMEBUFFER, r->fbo_c);
    r->gl.Viewport(0, 0, rw, rh);
    r->gl.Disable(GL_BLEND);
    r->gl.ClearColor(0.0f, 0.0f, 0.0f, 0.0f);
    r->gl.Clear(GL_COLOR_BUFFER_BIT);
    r->gl.Enable(GL_BLEND);
    r->gl.BlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
    draw_paeonia_icon(r, t_eff, in_loop, &ip, &sh, fbo_w, fbo_h, 0.0f, 0.0f,
                      fbo_icon_x, fbo_icon_y, fbo_icon_sc, fbo_st_off_x, fbo_st_off_y,
                      fbo_fit, 1.0f, -1);

    /* Draw glyphs into fbo_c; any glyph with intro DOF blur gets its own 2-pass Gaussian blur */
    for (uint32_t k = 0; k < PAEONIA_WORDMARK_LEN; ++k) {
        const paeonia_glyph_cmd_t *gc = &gcmds[k];
        if (!gc->visible) continue;
        if (gc->blur_px > 0.06f) {
            const float sigma = gc->blur_px * fbo_scale;
            int rad = (int)ceilf(3.2f * sigma);
            if (rad < 1) rad = 1;
            if (rad > 22) rad = 22;
            const float pad = (float)rad + 2.0f;
            float lx0 = floorf((gc->sx0 - roi_x0) * fbo_scale - pad);
            float ly0 = floorf((gc->sy0 - roi_y0) * fbo_scale - pad);
            float lx1 = ceilf((gc->sx1 - roi_x0) * fbo_scale + pad);
            float ly1 = ceilf((gc->sy1 - roi_y0) * fbo_scale + pad);
            if (lx0 < 0.0f) lx0 = 0.0f;
            if (ly0 < 0.0f) ly0 = 0.0f;
            if (lx1 > fbo_w) lx1 = fbo_w;
            if (ly1 > fbo_h) ly1 = fbo_h;
            if (lx1 <= lx0 || ly1 <= ly0) continue;

            r->gl.BindFramebuffer(GL_FRAMEBUFFER, r->fbo_a);
            r->gl.Disable(GL_BLEND);
            r->gl.ClearColor(0.0f, 0.0f, 0.0f, 0.0f);
            r->gl.Clear(GL_COLOR_BUFFER_BIT);
            draw_glyph_cmd(r, gc, &sh, fbo_w, fbo_h, roi_x0, roi_y0, fbo_scale,
                           studio_off_x, studio_off_y, fit, 1.0f, -1);

            r->gl.BindFramebuffer(GL_FRAMEBUFFER, r->fbo_b);
            r->gl.Clear(GL_COLOR_BUFFER_BIT);
            draw_gauss_pass(r, r->tex_a, lx0, ly0, lx1, ly1, lx0, ly0, lx1, ly1,
                            fbo_w, fbo_h, fbo_h, 1.0f / (float)PAEONIA_ROI_FBO_W, 0.0f,
                            sigma, rad, 1.0f, -1);

            r->gl.BindFramebuffer(GL_FRAMEBUFFER, r->fbo_c);
            r->gl.Enable(GL_BLEND);
            r->gl.BlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
            draw_gauss_pass(r, r->tex_b, lx0, ly0, lx1, ly1, lx0, ly0, lx1, ly1,
                            fbo_w, fbo_h, fbo_h, 0.0f, 1.0f / (float)PAEONIA_ROI_FBO_H,
                            sigma, rad, gc->alpha, -1);
        } else {
            r->gl.BindFramebuffer(GL_FRAMEBUFFER, r->fbo_c);
            r->gl.Enable(GL_BLEND);
            r->gl.BlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
            draw_glyph_cmd(r, gc, &sh, fbo_w, fbo_h, roi_x0, roi_y0, fbo_scale,
                           studio_off_x, studio_off_y, fit, gc->alpha, -1);
        }
    }

    /* Final resolve to caller framebuffer (prev_fbo): E2 2-pass blur or exact blit + color management */
    if (need_exit_blur) {
        const float sigma = (float)(ex.blur_px * (double)fbo_fit);
        int rad = (int)ceilf(3.2f * sigma);
        if (rad < 1) rad = 1;
        if (rad > 22) rad = 22;

        r->gl.BindFramebuffer(GL_FRAMEBUFFER, r->fbo_a);
        r->gl.Disable(GL_BLEND);
        r->gl.Viewport(0, 0, rw, rh);
        r->gl.ClearColor(0.0f, 0.0f, 0.0f, 0.0f);
        r->gl.Clear(GL_COLOR_BUFFER_BIT);
        draw_gauss_pass(r, r->tex_c, 0.0f, 0.0f, fbo_rw, fbo_rh, 0.0f, 0.0f, fbo_rw, fbo_rh,
                        fbo_w, fbo_h, fbo_h, 1.0f / (float)PAEONIA_ROI_FBO_W, 0.0f,
                        sigma, rad, 1.0f, -1);

        r->gl.BindFramebuffer(GL_FRAMEBUFFER, (GLuint)prev_fbo);
        r->gl.Viewport(0, 0, width, height);
        r->gl.Enable(GL_BLEND);
        r->gl.BlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
        draw_gauss_pass(r, r->tex_a, 0.0f, 0.0f, fbo_rw, fbo_rh,
                        roi_x0, roi_y0, roi_x0 + rw_want, roi_y0 + rh_want,
                        fw, fh, fbo_h, 0.0f, 1.0f / (float)PAEONIA_ROI_FBO_H,
                        sigma, rad, (float)ex.alpha, color_mode);
    } else {
        float ndc[4];
        px_rect_to_ndc(roi_x0, roi_y0, roi_x0 + rw_want, roi_y0 + rh_want, fw, fh, ndc);
        r->gl.BindFramebuffer(GL_FRAMEBUFFER, (GLuint)prev_fbo);
        r->gl.Viewport(0, 0, width, height);
        r->gl.Enable(GL_BLEND);
        r->gl.BlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
        r->gl.UseProgram(r->prog_blit);
        r->gl.BindTexture(GL_TEXTURE_2D, r->tex_c);
        r->gl.Uniform1i(r->t_tex, 0);
        r->gl.Uniform4f(r->t_ndcRect, ndc[0], ndc[1], ndc[2], ndc[3]);
        r->gl.Uniform4f(r->t_uvRect, 0.0f, fbo_h / (float)PAEONIA_ROI_FBO_H,
                        fbo_rw / (float)PAEONIA_ROI_FBO_W, (fbo_h - fbo_rh) / (float)PAEONIA_ROI_FBO_H);
        r->gl.Uniform1f(r->t_alpha, (float)ex.alpha);
        r->gl.Uniform1i(r->t_colorMode, color_mode);
        r->gl.DrawArrays(GL_TRIANGLES, 0, 6);
    }

    r->gl.Disable(GL_BLEND);
}

/* ---------- UOB1 1:1 Streaming Renderer (hmos-ring / hmos-stardust / hyperos & custom .uobp) ---------- */
static void uobp_rect_to_ndc(uint16_t rx, uint16_t ry, uint16_t rw, uint16_t rh,
                             float fit, float ox, float oy, float fw, float fh,
                             float out_ndc[4])
{
    const float px_l = ox + (float)rx * fit;
    const float px_r = ox + (float)(rx + rw) * fit;
    const float px_t = oy + (float)ry * fit;
    const float px_b = oy + (float)(ry + rh) * fit;
    px_rect_to_ndc(px_l, px_t, px_r, px_b, fw, fh, out_ndc);
}

void paeonia_gles_render_uobp(paeonia_gles_renderer_t *r,
                              int width,
                              int height,
                              paeonia_uobp_pack_t *pack,
                              uint32_t frame_idx,
                              float fade_alpha,
                              int color_mode)
{
    if (!r || width <= 0 || height <= 0) return;
    paeonia_gles_clear_black(r, width, height);
    if (!pack || fade_alpha <= 0.0005f) return;

    const float gain = fade_alpha > 1.0f ? 1.0f : fade_alpha;
    const float cw = (float)(pack->canvas_w > 0u ? pack->canvas_w : 1440u);
    const float ch = (float)(pack->canvas_h > 0u ? pack->canvas_h : 3200u);
    const float fw = (float)width;
    const float fh = (float)height;
    const float sx = fw / cw;
    const float sy = fh / ch;
    const float fit = (sx < sy) ? sx : sy;
    const float ox = 0.5f * (fw - cw * fit);
    const float oy = 0.5f * (fh - ch * fit);

    r->gl.BindVertexArray(r->vao);
    r->gl.Disable(GL_BLEND);
    r->gl.UseProgram(r->prog_uobp);
    r->gl.ActiveTexture(GL_TEXTURE0);
    r->gl.PixelStorei(GL_UNPACK_ALIGNMENT, 1);
    r->gl.Uniform1i(r->q_tex, 0);
    r->gl.Uniform1f(r->q_gain, gain);
    r->gl.Uniform1i(r->q_colorMode, color_mode);
    r->gl.Uniform4f(r->q_uvRect, 0.0f, 0.0f, 1.0f, 1.0f);

    if (pack->has_static && pack->static_rgb && pack->static_w > 0u && pack->static_h > 0u) {
        r->gl.BindTexture(GL_TEXTURE_2D, r->tex_uobp_static);
        if (r->uobp_static_owner != pack->static_rgb) {
            r->gl.TexImage2D(GL_TEXTURE_2D, 0, GL_RGB8,
                             (GLsizei)pack->static_w, (GLsizei)pack->static_h,
                             0, GL_RGB, GL_UNSIGNED_BYTE, pack->static_rgb);
            r->uobp_static_owner = pack->static_rgb;
        }
        float ndc[4];
        uobp_rect_to_ndc(pack->static_x, pack->static_y, pack->static_w, pack->static_h,
                         fit, ox, oy, fw, fh, ndc);
        r->gl.Uniform4f(r->q_ndcRect, ndc[0], ndc[1], ndc[2], ndc[3]);
        r->gl.DrawArrays(GL_TRIANGLES, 0, 6);
    }

    paeonia_uobp_frame_t frm;
    int need_upload = 0;
    if (paeonia_uobp_get_frame(pack, frame_idx, &frm, &need_upload) == 0 &&
        frm.dst_w > 0u && frm.dst_h > 0u && frm.tex_w > 0u && frm.tex_h > 0u) {
        r->gl.BindTexture(GL_TEXTURE_2D, r->tex_uobp_dyn);
        if (need_upload || r->uobp_dyn_owner != pack) {
            r->gl.TexImage2D(GL_TEXTURE_2D, 0, GL_RGB8,
                             (GLsizei)frm.tex_w, (GLsizei)frm.tex_h,
                             0, GL_RGB, GL_UNSIGNED_BYTE, pack->scratch_rgb);
            r->uobp_dyn_owner = pack;
        }
        float ndc[4];
        uobp_rect_to_ndc(frm.dst_x, frm.dst_y, frm.dst_w, frm.dst_h,
                         fit, ox, oy, fw, fh, ndc);
        r->gl.Uniform4f(r->q_ndcRect, ndc[0], ndc[1], ndc[2], ndc[3]);
        r->gl.DrawArrays(GL_TRIANGLES, 0, 6);
    }
}

void paeonia_gles_destroy(paeonia_gles_renderer_t *r)
{
    if (!r) return;
    if (r->tex_bloom && r->gl.DeleteTextures) r->gl.DeleteTextures(1, &r->tex_bloom);
    if (r->tex_peony_sdf && r->gl.DeleteTextures) r->gl.DeleteTextures(1, &r->tex_peony_sdf);
    if (r->tex_atlas_sdf && r->gl.DeleteTextures) r->gl.DeleteTextures(1, &r->tex_atlas_sdf);
    if (r->tex_uobp_static && r->gl.DeleteTextures) r->gl.DeleteTextures(1, &r->tex_uobp_static);
    if (r->tex_uobp_dyn && r->gl.DeleteTextures) r->gl.DeleteTextures(1, &r->tex_uobp_dyn);
    if (r->tex_a && r->gl.DeleteTextures) r->gl.DeleteTextures(1, &r->tex_a);
    if (r->fbo_a && r->gl.DeleteFramebuffers) r->gl.DeleteFramebuffers(1, &r->fbo_a);
    if (r->tex_b && r->gl.DeleteTextures) r->gl.DeleteTextures(1, &r->tex_b);
    if (r->fbo_b && r->gl.DeleteFramebuffers) r->gl.DeleteFramebuffers(1, &r->fbo_b);
    if (r->tex_c && r->gl.DeleteTextures) r->gl.DeleteTextures(1, &r->tex_c);
    if (r->fbo_c && r->gl.DeleteFramebuffers) r->gl.DeleteFramebuffers(1, &r->fbo_c);
    if (r->vao && r->gl.DeleteVertexArrays) r->gl.DeleteVertexArrays(1, &r->vao);
    if (r->prog_bloom && r->gl.DeleteProgram) r->gl.DeleteProgram(r->prog_bloom);
    if (r->prog_peony && r->gl.DeleteProgram) r->gl.DeleteProgram(r->prog_peony);
    if (r->prog_glyph && r->gl.DeleteProgram) r->gl.DeleteProgram(r->prog_glyph);
    if (r->prog_gauss && r->gl.DeleteProgram) r->gl.DeleteProgram(r->prog_gauss);
    if (r->prog_blit && r->gl.DeleteProgram) r->gl.DeleteProgram(r->prog_blit);
    if (r->prog_uobp && r->gl.DeleteProgram) r->gl.DeleteProgram(r->prog_uobp);
    paeonia_vec_raster_free(&r->vr);
    free(r->bloom_raw);
    free(r->bloom_rgba);
    free(r);
}
