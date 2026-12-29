/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_u1_fastcharge_sidecar_guard.c - Host unit test verifying b000032 final policy:
 * stock sidecar /vendor/bin/batterysecret is permanently retired and
 * --allow-fastcharge-auth compatibility tag reports retired_native_open_batterysecret.
 */
#define _GNU_SOURCE
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern const char *dijun_test_fastcharge_auth_tag(bool allow_fastcharge_auth);

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
            printf("PASS: %s\n", (msg));                                       \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__);          \
        }                                                                      \
    } while (0)

static char *slurp(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return NULL; }
    char *buf = (char *)malloc((size_t)sz + 1u);
    if (!buf) { fclose(fp); return NULL; }
    size_t nr = fread(buf, 1u, (size_t)sz, fp);
    fclose(fp);
    if (nr != (size_t)sz) { free(buf); return NULL; }
    buf[sz] = '\0';
    return buf;
}

int main(int argc, char **argv)
{
    const char *blocked = dijun_test_fastcharge_auth_tag(false);
    const char *retired = dijun_test_fastcharge_auth_tag(true);

    CHECK(blocked != NULL && strcmp(blocked, "SIDECAR_FASTCHARGE_GUARD=blocked_500ma_safe") == 0,
          "missing --allow-fastcharge-auth emits blocked_500ma_safe");
    CHECK(retired != NULL && strcmp(retired, "SIDECAR_FASTCHARGE_AUTH=retired_native_open_batterysecret") == 0,
          "--allow-fastcharge-auth emits retired_native_open_batterysecret");

    if (argc >= 2 && argv[1] && argv[1][0] != '\0') {
        char *src = slurp(argv[1]);
        CHECK(src != NULL, "read dijun_sidecar_init.c");
        if (src) {
            CHECK(strstr(src, "/vendor/bin/batterysecret") == NULL,
                  "no /vendor/bin/batterysecret spawn in dijun_sidecar_init.c");
            CHECK(strstr(src, "dijun_sidecar_bsec") == NULL,
                  "no dijun_sidecar_bsec domain reference in dijun_sidecar_init.c");
            CHECK(strstr(src, "use_oss") == NULL,
                  "no legacy use_oss flag in dijun_sidecar_init.c");
            CHECK(strstr(src, "stock_skipped.boot") == NULL,
                  "no legacy stock_skipped.boot sentinel in dijun_sidecar_init.c");
            CHECK(strstr(src, "xm_nodes") == NULL,
                  "no legacy xm_nodes chmod block in dijun_sidecar_init.c");
            CHECK(strstr(src, "SIDECAR_FASTCHARGE_AUTH=retired_native_open_batterysecret") != NULL,
                  "retired_native_open_batterysecret log token present");
            CHECK(strstr(src, "--allow-fastcharge-auth") != NULL,
                  "--allow-fastcharge-auth CLI flag retained for cfg compatibility");
            free(src);
        }
    }

    printf("TEST_U1_FASTCHARGE_SIDECAR_GUARD pass=%d fail=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
