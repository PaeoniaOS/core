/* SPDX-License-Identifier: Apache-2.0
 * test_b000039_hwproductname.c - Host regression tests for b000039 patch 1:
 *   ro.boot.hwproductname injection in dijun_sidecar_init.c step7_properties_init()
 *   (required by libmodel_zoo.so AISFNREngine::preload 0x52888..0x529ac).
 */
#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "dijun_prop_area.h"

extern void dijun_sidecar_read_boot_kv_from_buf_for_test(const char *buf, const char *key,
                                                         const char *defval, char *out,
                                                         size_t cap);
extern int dijun_sidecar_apply_boot_hwproductname_for_test(struct dijun_prop_ctx *pctx,
                                                           const char *cmdline_buf);

static int g_pass = 0;
static int g_fail = 0;

#define HCHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, (msg), errno); } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') cnt++;
    }
    closedir(d);
    return cnt;
}

static char *read_all_file(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0) { fclose(fp); return NULL; }
    rewind(fp);
    char *buf = (char *)calloc(1u, (size_t)sz + 1u);
    if (!buf) { fclose(fp); return NULL; }
    if (sz > 0 && fread(buf, 1u, (size_t)sz, fp) != (size_t)sz) {
        free(buf);
        fclose(fp);
        return NULL;
    }
    fclose(fp);
    return buf;
}

int main(int argc, char **argv)
{
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    const char *bsp_root = (argc > 2 && argv[2][0]) ? argv[2] : "";
    int fd0 = count_open_fds();

    /* T1: Cmdline/bootconfig parser edge cases */
    char out[32];
    dijun_sidecar_read_boot_kv_from_buf_for_test(
        "androidboot.hwlevel=MP androidboot.hwc=CN", "androidboot.hwproductname",
        "dijun", out, sizeof(out));
    HCHECK(strcmp(out, "dijun") == 0, "T1 missing key falls back to dijun");

    dijun_sidecar_read_boot_kv_from_buf_for_test(
        "androidboot.hwproductname=dijun androidboot.hwc=CN", "androidboot.hwproductname",
        "fallback", out, sizeof(out));
    HCHECK(strcmp(out, "dijun") == 0, "T1 start-of-buffer key parsed");

    dijun_sidecar_read_boot_kv_from_buf_for_test(
        "foo=1 androidboot.hwproductname = \"jinghu\"\n", "androidboot.hwproductname",
        "dijun", out, sizeof(out));
    HCHECK(strcmp(out, "jinghu") == 0, "T1 quoted bootconfig value parsed");

    dijun_sidecar_read_boot_kv_from_buf_for_test(
        "fake_androidboot.hwproductname=bad androidboot.hwproductname_extra=nope androidboot.hwproductname=dijun",
        "androidboot.hwproductname", "fallback", out, sizeof(out));
    HCHECK(strcmp(out, "dijun") == 0, "T1 prefix/suffix lookalike keys ignored");

    dijun_sidecar_read_boot_kv_from_buf_for_test(
        "androidboot.hwproductname= androidboot.hwc=CN", "androidboot.hwproductname",
        "dijun", out, sizeof(out));
    HCHECK(strcmp(out, "dijun") == 0, "T1 empty value falls back to dijun");

    dijun_sidecar_read_boot_kv_from_buf_for_test(
        "androidboot.hwproductname=very_long_product_name_0123456789abcdef",
        "androidboot.hwproductname", "dijun", out, sizeof(out));
    HCHECK(strlen(out) == 31u && strncmp(out, "very_long_product_name_01234567", 31u) == 0,
           "T1 oversized value truncated cleanly to cap-1");

    dijun_sidecar_read_boot_kv_from_buf_for_test(
        NULL, "androidboot.hwproductname", "dijun", out, sizeof(out));
    HCHECK(strcmp(out, "dijun") == 0, "T1 NULL buffer falls back to dijun");

    /* T2: Property area injection and ro.* non-clobber semantics */
    char pdir[200];
    snprintf(pdir, sizeof(pdir), "%s/hwp_%ld", base, (long)getpid());
    (void)mkdir(pdir, 0755);

    struct dijun_prop_ctx pctx;
    HCHECK(dijun_prop_init(&pctx, pdir) == 0, "T2 dijun_prop_init ok");
    HCHECK(dijun_sidecar_apply_boot_hwproductname_for_test(&pctx, "androidboot.hwc=CN") == 0,
           "T2 default hwproductname injected");
    char got[64] = {0};
    HCHECK(dijun_prop_get(&pctx, "ro.boot.hwproductname", got, sizeof(got)) > 0 &&
           strcmp(got, "dijun") == 0, "T2 default ro.boot.hwproductname == dijun");

    /* Simulate build.prop override attempt on existing ro.* key */
    char bp[256];
    snprintf(bp, sizeof(bp), "%s/fake_build.prop", pdir);
    FILE *fp = fopen(bp, "wb");
    HCHECK(fp != NULL, "T2 create fake build.prop");
    if (fp) {
        fputs("ro.boot.hwproductname=wrong_model\nro.test.other=ok\n", fp);
        fclose(fp);
    }
    (void)dijun_prop_load_file(&pctx, bp, false);
    memset(got, 0, sizeof(got));
    HCHECK(dijun_prop_get(&pctx, "ro.boot.hwproductname", got, sizeof(got)) > 0 &&
           strcmp(got, "dijun") == 0, "T2 build.prop cannot clobber ro.boot.hwproductname");
    memset(got, 0, sizeof(got));
    HCHECK(dijun_prop_get(&pctx, "ro.test.other", got, sizeof(got)) > 0 &&
           strcmp(got, "ok") == 0, "T2 unrelated build.prop key loaded");
    dijun_prop_close(&pctx);

    /* Second prop area: explicit androidboot.hwproductname=o2s */
    char pdir2[200];
    snprintf(pdir2, sizeof(pdir2), "%s/hwp2_%ld", base, (long)getpid());
    (void)mkdir(pdir2, 0755);
    HCHECK(dijun_prop_init(&pctx, pdir2) == 0, "T2 second dijun_prop_init ok");
    HCHECK(dijun_sidecar_apply_boot_hwproductname_for_test(
               &pctx, "console=tty0 androidboot.hwproductname=o2s") == 0,
           "T2 explicit hwproductname injected");
    memset(got, 0, sizeof(got));
    HCHECK(dijun_prop_get(&pctx, "ro.boot.hwproductname", got, sizeof(got)) > 0 &&
           strcmp(got, "o2s") == 0, "T2 explicit ro.boot.hwproductname == o2s");
    dijun_prop_close(&pctx);

    /* Cleanup temp files */
    (void)unlink(bp);
    const char *pfiles[] = { "u:object_r:default_prop:s0", "properties_serial", "property_info" };
    for (size_t i = 0; i < 3; ++i) {
        char f[256];
        snprintf(f, sizeof(f), "%s/%s", pdir, pfiles[i]);
        (void)unlink(f);
        snprintf(f, sizeof(f), "%s/%s", pdir2, pfiles[i]);
        (void)unlink(f);
    }
    (void)rmdir(pdir);
    (void)rmdir(pdir2);

    /* T3: Static source ordering check in step7_properties_init() */
    if (bsp_root && bsp_root[0]) {
        char sp[512];
        snprintf(sp, sizeof(sp), "%s/bsp/sidecar-init/dijun_sidecar_init.c", bsp_root);
        char *src = read_all_file(sp);
        HCHECK(src != NULL, "T3 read dijun_sidecar_init.c");
        if (src) {
            const char *fn = strstr(src, "static int step7_properties_init(");
            HCHECK(fn != NULL, "T3 locate step7_properties_init");
            if (fn) {
                const char *p_read = strstr(fn, "read_boot_kv_or_default(\"androidboot.hwproductname\", \"dijun\"");
                const char *p_set = strstr(fn, "dijun_prop_set(pctx, \"ro.boot.hwproductname\", hwproductname)");
                const char *p_load = strstr(fn, "dijun_prop_load_file(pctx, \"/system/build.prop\", false)");
                HCHECK(p_read && p_set && p_load && p_read < p_set && p_set < p_load,
                       "T3 ro.boot.hwproductname read+set BEFORE /system/build.prop load");
            }
            free(src);
        }
    }

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1;
    HCHECK(fd_delta == 0, "T4 strict fd_delta == 0");
    printf("TEST_B000039_HWPRODUCTNAME pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
