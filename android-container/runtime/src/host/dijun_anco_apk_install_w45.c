/* SPDX-License-Identifier: Apache-2.0
 * dijun_anco_apk_install_w45.c - Dual-Write, Play-Store Auto-Sync,
 * & Stock Hald8Color Camera (com.android.camera) Desktop Shortcut Installer:
 *   1. Streaming 64-bit APK / AXML / ARSC / Adaptive Icon parser (via v3 core)
 *   2. `--live-install`: Real `nsenter` -> `/system/bin/cmd package install -r`
 *      inside OS4 container + atomic dual-write to SA 66816 broker DBs.
 *   3. `--sync-only`: Automatic post-install SceneBoard desktop icon sync when
 *      Google Play Store installs/updates an APK inside the container
 *      (`ACTION_PACKAGE_ADDED`/`REPLACED` -> `DijunAncoViewport.hap` Want target),
 *      without touching stock `SceneBoard.hap`!
 *   4. `--register-hald8_color-camera`: Registers stock OS4 Hald8Color Camera (`com.android.camera`
 *      -> `DijunAncoViewport.hap` Route-B Want) on HarmonyOS desktop without modifying
 *      stock `SceneBoard.hap`!
 *   5. `--live-uninstall <pkg>`: Clean removal from `bundle_framework_broker.db`
 *      + `bundleResource.db` (+ slave) and `/data/virt_service/installed/<pkg>.json`.
 *
 * Strictly zero chmod / fchmod / abort / __assert_fail / system / popen!
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

int dijun_anco_v2_run(int argc, char **argv);

static int copy_file_no_chmod(const char *src, const char *dst, unsigned int mode) {
    int sfd = open(src, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return -errno;
    const char *sl = strrchr(dst, '/');
    if (sl && sl > dst) {
        char par[W45_PATH_MAX];
        size_t pl = (size_t)(sl - dst);
        if (pl < sizeof(par)) {
            memcpy(par, dst, pl);
            par[pl] = '\0';
            (void)w45_mkdir_p(par, 0755);
        }
    }
    int dfd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, (mode_t)mode);
    if (dfd < 0) {
        int e = -errno;
        close(sfd);
        return e;
    }
    uint8_t buf[65536];
    for (;;) {
        ssize_t r = read(sfd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(sfd); close(dfd);
            return e;
        }
        if (r == 0) break;
        size_t off = 0;
        while (off < (size_t)r) {
            ssize_t w = write(dfd, buf + off, (size_t)r - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                int e = -errno;
                close(sfd); close(dfd);
                return e;
            }
            off += (size_t)w;
        }
    }
    close(sfd);
    close(dfd);
    return ANCO_OK;
}

static int exec_capture_stdout(const char *bin, char *const argv[], const char *stdin_file,
                               char *out_buf, size_t out_cap) {
    if (out_buf && out_cap > 0) out_buf[0] = '\0';
    int pfd[2] = {-1, -1};
    if (pipe2(pfd, O_CLOEXEC) != 0) return -errno;

    pid_t pid = fork();
    if (pid < 0) {
        int e = -errno;
        close(pfd[0]); close(pfd[1]);
        return e;
    }
    if (pid == 0) {
        close(pfd[0]);
        if (stdin_file && stdin_file[0]) {
            int ifd = open(stdin_file, O_RDONLY | O_CLOEXEC);
            if (ifd < 0) _exit(126);
            (void)dup2(ifd, STDIN_FILENO);
            if (ifd > 2) close(ifd);
        }
        (void)dup2(pfd[1], STDOUT_FILENO);
        (void)dup2(pfd[1], STDERR_FILENO);
        if (pfd[1] > 2) close(pfd[1]);
        execv(bin, argv);
        _exit(127);
    }
    close(pfd[1]);
    size_t got = 0;
    while (out_buf && got + 1 < out_cap) {
        ssize_t r = read(pfd[0], out_buf + got, out_cap - 1 - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    if (out_buf && out_cap > 0) out_buf[got] = '\0';
    char drain[512];
    while (read(pfd[0], drain, sizeof(drain)) > 0) {}
    close(pfd[0]);

    int st = 0;
    if (w45_waitpid_retry(pid, &st, 0) < 0) return -errno;
    if (!WIFEXITED(st)) return ANCO_ERR_IO;
    return WEXITSTATUS(st);
}

static void notify_store_helper_uds(const char *sock_path, const char *verb, const char *pkg_name) {
    if (!sock_path || !sock_path[0] || !pkg_name || !pkg_name[0]) return;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    w45_str_copy(addr.sun_path, sizeof(addr.sun_path), sock_path);
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0) {
        char cmd[320];
        int n = snprintf(cmd, sizeof(cmd), "%s %s\n", verb, pkg_name);
        if (n > 0) (void)send(fd, cmd, (size_t)n, MSG_NOSIGNAL);
    }
    close(fd);
}

static void publish_ohos_common_event_best_effort(const char *sysroot, const char *event_name,
                                                  const char *pkg_name) {
    if (!sysroot || strcmp(sysroot, "/") != 0) return;
    if (access("/system/bin/cem", X_OK) != 0) return;
    char *cem_argv[] = {
        "/system/bin/cem", "publish", "-e", (char *)event_name,
        "-b", (char *)pkg_name, NULL
    };
    char ignore[128];
    (void)exec_capture_stdout("/system/bin/cem", cem_argv, NULL, ignore, sizeof(ignore));
}

static void extract_json_field(const char *json, const char *key, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!json || !key) return;
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') ++p;
    if (*p != ':') return;
    ++p;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') ++p;
    if (*p != '"') return;
    ++p;
    size_t i = 0;
    while (p[i] != '\0' && p[i] != '"' && i + 1 < cap) {
        out[i] = p[i];
        ++i;
    }
    out[i] = '\0';
}

static const char *resolve_tool_bin(const char *override_p, const char *const *cands, size_t n) {
    if (override_p && override_p[0]) return override_p;
    for (size_t i = 0; i < n; ++i) {
        if (access(cands[i], X_OK) == 0) return cands[i];
    }
    return cands[0];
}

static bool is_valid_pkg_id(const char *s) {
    if (!s || !s[0] || strlen(s) > 180u || strstr(s, "..") != NULL) return false;
    bool dot = false;
    for (size_t i = 0; s[i]; ++i) {
        char c = s[i];
        if (c == '.') dot = true;
        else if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '_')) {
            return false;
        }
    }
    return dot;
}

static int run_register_hald8_color_camera(const char *sysroot, bool dry_run) {
    const char *pkg_name = ANCO_HALD8_COLOR_WHITESPACE_PKG;
    char reg_file[W45_PATH_MAX], store_sock[W45_PATH_MAX];
    (void)w45_join_root(reg_file, sizeof(reg_file), sysroot,
                        "/data/virt_service/installed/com.android.camera.json");
    const char *desc_json =
        "{\n"
        "  \"package\": \"com.android.camera\",\n"
        "  \"label\": \"经典胶片色彩相机 (Hald8Color Camera)\",\n"
        "  \"mainActivity\": \"com.android.camera.Camera\",\n"
        "  \"hostTargetBundle\": \"com.dijun.ancoviewport\",\n"
        "  \"hostTargetAbility\": \"EntryAbility\",\n"
        "  \"cameraRoute\": \"DIJUN_CAM_ROUTE_ANCO_B\",\n"
        "  \"priority\": 100,\n"
        "  \"sharedDcimDir\": \"/data/dijun-shared/DCIM/Camera\"\n"
        "}\n";
    if (!dry_run) {
        if (w45_write_file_atomic(reg_file, desc_json, strlen(desc_json), 0644) != ANCO_OK) {
            return 1;
        }
        (void)w45_join_root(store_sock, sizeof(store_sock), sysroot, W45_STORE_HELPER_SOCK);
        notify_store_helper_uds(store_sock, "ANCO_SYNC_DESKTOP", pkg_name);
        publish_ohos_common_event_best_effort(sysroot, "usual.event.PACKAGE_ADDED", pkg_name);
    }
    printf("{\"ok\":true,\"action\":\"register_hald8_color_camera\",\"package\":\"%s\","
           "\"route\":\"DIJUN_CAM_ROUTE_ANCO_B\",\"dry_run\":%s}\n",
           pkg_name, dry_run ? "true" : "false");
    return 0;
}

static int run_live_uninstall(const char *sysroot, const char *sqlite_ovr, const char *pkg_name) {
    if (!is_valid_pkg_id(pkg_name)) return 2;
    static const char *const kSqliteCands[] = { "/system/bin/sqlite3", "/bin/sqlite3", "/usr/bin/sqlite3" };
    const char *sqlite_bin = resolve_tool_bin(sqlite_ovr, kSqliteCands, 3);

    char sql_dir[W45_PATH_MAX], sql1_p[W45_PATH_MAX], sql2_p[W45_PATH_MAX];
    (void)w45_join_root(sql_dir, sizeof(sql_dir), sysroot, "/data/virt_service/uninstall_tmp");
    (void)w45_mkdir_p(sql_dir, 0755);
    snprintf(sql1_p, sizeof(sql1_p), "%s/rm_db1_%d.sql", sql_dir, (int)getpid());
    snprintf(sql2_p, sizeof(sql2_p), "%s/rm_db2_%d.sql", sql_dir, (int)getpid());

    char q1[512], q2[512];
    int n1 = snprintf(q1, sizeof(q1),
                      "DELETE FROM installed_bundle WHERE KEY='%s';\n", pkg_name);
    int n2 = snprintf(q2, sizeof(q2),
                      "DELETE FROM bundleResourceBroker WHERE NAME='%s' OR NAME LIKE '%s_%%';\n",
                      pkg_name, pkg_name);
    if (n1 <= 0 || n2 <= 0) return 2;
    (void)w45_write_file_atomic(sql1_p, q1, (size_t)n1, 0600);
    (void)w45_write_file_atomic(sql2_p, q2, (size_t)n2, 0600);

    char db1_p[W45_PATH_MAX], db2_p[W45_PATH_MAX], db2s_p[W45_PATH_MAX], out[512];
    (void)w45_join_root(db1_p, sizeof(db1_p), sysroot,
                        "/data/service/el1/public/bundle_framework_broker/bundle_framework_broker.db");
    (void)w45_join_root(db2_p, sizeof(db2_p), sysroot,
                        "/data/service/el1/public/bms/bundle_resources/bundleResource.db");
    (void)w45_join_root(db2s_p, sizeof(db2s_p), sysroot,
                        "/data/service/el1/public/bms/bundle_resources/bundleResource_slave.db");

    struct stat st;
    if (stat(db1_p, &st) == 0) {
        char *a1[] = { (char *)sqlite_bin, db1_p, NULL };
        (void)exec_capture_stdout(sqlite_bin, a1, sql1_p, out, sizeof(out));
    }
    if (stat(db2_p, &st) == 0) {
        char *a2[] = { (char *)sqlite_bin, db2_p, NULL };
        (void)exec_capture_stdout(sqlite_bin, a2, sql2_p, out, sizeof(out));
    }
    if (stat(db2s_p, &st) == 0) {
        char *as[] = { (char *)sqlite_bin, db2s_p, NULL };
        (void)exec_capture_stdout(sqlite_bin, as, sql2_p, out, sizeof(out));
    }
    (void)unlink(sql1_p);
    (void)unlink(sql2_p);

    char reg_rel[320], reg_file[W45_PATH_MAX], store_sock[W45_PATH_MAX];
    snprintf(reg_rel, sizeof(reg_rel), "/data/virt_service/installed/%s.json", pkg_name);
    (void)w45_join_root(reg_file, sizeof(reg_file), sysroot, reg_rel);
    (void)unlink(reg_file);

    (void)w45_join_root(store_sock, sizeof(store_sock), sysroot, W45_STORE_HELPER_SOCK);
    notify_store_helper_uds(store_sock, "ANCO_REMOVE_DESKTOP", pkg_name);
    publish_ohos_common_event_best_effort(sysroot, "usual.event.PACKAGE_REMOVED", pkg_name);

    printf("{\"ok\":true,\"action\":\"live_uninstall\",\"package\":\"%s\"}\n", pkg_name);
    return 0;
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    const char *sysroot = "/";
    const char *nsenter_bin_ovr = NULL;
    const char *sqlite3_bin_ovr = NULL;
    const char *cpid_ovr = NULL;
    const char *apk_arg = NULL;
    const char *stage_arg = NULL;
    const char *uninstall_pkg = NULL;
    bool live_install = false;
    bool sync_only = false;
    bool reg_hald8_color = false;
    bool dry_run = false;

    char **core_argv = (char **)calloc((size_t)argc + 2u, sizeof(char *));
    if (!core_argv) return 1;
    int core_argc = 0;
    core_argv[core_argc++] = argv[0];

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--live-install") == 0) {
            live_install = true;
        } else if (strcmp(argv[i], "--sync-only") == 0) {
            sync_only = true;
        } else if (strcmp(argv[i], "--register-hald8_color-camera") == 0) {
            reg_hald8_color = true;
        } else if (strcmp(argv[i], "--live-uninstall") == 0 && i + 1 < argc) {
            uninstall_pkg = argv[++i];
        } else if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
            sysroot = argv[++i];
        } else if (strcmp(argv[i], "--nsenter-bin") == 0 && i + 1 < argc) {
            nsenter_bin_ovr = argv[++i];
        } else if (strcmp(argv[i], "--sqlite3-bin") == 0 && i + 1 < argc) {
            sqlite3_bin_ovr = argv[++i];
        } else if (strcmp(argv[i], "--container-pid") == 0 && i + 1 < argc) {
            cpid_ovr = argv[++i];
        } else {
            if (strcmp(argv[i], "--dry-run") == 0 || strcmp(argv[i], "-d") == 0) {
                dry_run = true;
            } else if ((strcmp(argv[i], "--apk") == 0 || strcmp(argv[i], "-a") == 0) && i + 1 < argc) {
                apk_arg = argv[i + 1];
            } else if ((strcmp(argv[i], "--stage-dir") == 0 || strcmp(argv[i], "--out-dir") == 0 ||
                        strcmp(argv[i], "-s") == 0 || strcmp(argv[i], "-o") == 0) && i + 1 < argc) {
                stage_arg = argv[i + 1];
            }
            core_argv[core_argc++] = argv[i];
        }
    }

    if (reg_hald8_color) {
        free(core_argv);
        return run_register_hald8_color_camera(sysroot, dry_run);
    }

    if (uninstall_pkg) {
        free(core_argv);
        if (dry_run) {
            printf("{\"ok\":true,\"dry_run\":true,\"action\":\"live_uninstall\",\"package\":\"%s\"}\n",
                   uninstall_pkg);
            return 0;
        }
        return run_live_uninstall(sysroot, sqlite3_bin_ovr, uninstall_pkg);
    }

    int rc = dijun_anco_v2_run(core_argc, core_argv);
    free(core_argv);
    if (rc != 0 || dry_run || (!live_install && !sync_only) || !apk_arg || !stage_arg) {
        return rc;
    }

    char rec_path[W45_PATH_MAX], rec_json[4096] = {0}, pkg_name[192] = {0}, main_act[256] = {0};
    snprintf(rec_path, sizeof(rec_path), "%s/installed_record.json", stage_arg);
    if (w45_read_text_bounded(rec_path, rec_json, sizeof(rec_json), NULL) != ANCO_OK) {
        return 1;
    }
    extract_json_field(rec_json, "package", pkg_name, sizeof(pkg_name));
    if (!pkg_name[0]) extract_json_field(rec_json, "bundleName", pkg_name, sizeof(pkg_name));
    extract_json_field(rec_json, "mainActivity", main_act, sizeof(main_act));
    if (!pkg_name[0]) return 1;

    char sh_path[W45_PATH_MAX], sh_body[4096];
    snprintf(sh_path, sizeof(sh_path), "%s/install_and_sync_cmds.sh", stage_arg);
    int sh_n = snprintf(
        sh_body, sizeof(sh_body),
        "#!/bin/sh\n"
        "# Auto-generated Toybox POSIX sh W48 dual-write & SceneBoard sync script\n"
        "set -eu\n"
        "APK_SRC=\"${1:-%s}\"\n"
        "STAGE_DIR=\"${2:-%s}\"\n"
        "CPID_FILE=\"/data/virt_service/anco_ns_init.pid\"\n"
        "if [ ! -f \"${CPID_FILE}\" ]; then exit 4; fi\n"
        "read -r CPID < \"${CPID_FILE}\"\n"
        "mkdir -p /data/virt_service/anco_data/local/tmp\n"
        "cp \"${APK_SRC}\" \"/data/virt_service/anco_data/local/tmp/anco_stage.apk\"\n"
        "nsenter -t \"${CPID}\" -m -u -n -p /system/bin/cmd package install -r /data/local/tmp/anco_stage.apk\n"
        "rm -f /data/virt_service/anco_data/local/tmp/anco_stage.apk\n"
        "sqlite3 /data/service/el1/public/bundle_framework_broker/bundle_framework_broker.db < \"${STAGE_DIR}/bms_broker_db1.sql\"\n"
        "sqlite3 /data/service/el1/public/bms/bundle_resources/bundleResource.db < \"${STAGE_DIR}/bundle_res_db2.sql\"\n"
        "if [ -f /data/service/el1/public/bms/bundle_resources/bundleResource_slave.db ]; then\n"
        "  sqlite3 /data/service/el1/public/bms/bundle_resources/bundleResource_slave.db < \"${STAGE_DIR}/bundle_res_db2.sql\"\n"
        "fi\n"
        "# Launch entry via DijunAncoViewport.hap Want (stock SceneBoard untouched):\n"
        "# aa start -b com.dijun.ancoviewport -a EntryAbility --ps ancoPackage %s --ps ancoActivity \"%s\"\n",
        apk_arg, stage_arg, pkg_name, main_act);
    if (sh_n > 0) (void)w45_write_file_atomic(sh_path, sh_body, (size_t)sh_n, 0755);

    if (live_install && !sync_only) {
        char cpid_str[32] = {0};
        if (cpid_ovr && cpid_ovr[0]) {
            w45_str_copy(cpid_str, sizeof(cpid_str), cpid_ovr);
        } else {
            char pid_file[W45_PATH_MAX];
            (void)w45_join_root(pid_file, sizeof(pid_file), sysroot, W45_NS_PID_FILE);
            if (w45_read_text_bounded(pid_file, cpid_str, sizeof(cpid_str), NULL) != ANCO_OK) {
                fprintf(stderr, "container PID file missing: %s\n", pid_file);
                return 4;
            }
            size_t pl = strlen(cpid_str);
            while (pl > 0 && (cpid_str[pl - 1] == '\n' || cpid_str[pl - 1] == '\r')) {
                cpid_str[--pl] = '\0';
            }
        }
        if (!cpid_str[0]) return 4;

        char host_stage_apk[W45_PATH_MAX], cont_stage_apk[128];
        snprintf(cont_stage_apk, sizeof(cont_stage_apk), "/data/local/tmp/anco_pkg_%d.apk", (int)getpid());
        char cont_data_base[W45_PATH_MAX];
        (void)w45_join_root(cont_data_base, sizeof(cont_data_base), sysroot, W45_CONTAINER_DATA_DIR);
        snprintf(host_stage_apk, sizeof(host_stage_apk), "%s/local/tmp/anco_pkg_%d.apk", cont_data_base, (int)getpid());

        if (copy_file_no_chmod(apk_arg, host_stage_apk, 0644) != ANCO_OK) {
            return 5;
        }

        static const char *const kNsenterCands[] = { "/system/bin/nsenter", "/bin/nsenter", "/usr/bin/nsenter" };
        const char *nsenter_bin = resolve_tool_bin(nsenter_bin_ovr, kNsenterCands, 3);
        char *ns_argv[] = {
            (char *)nsenter_bin, "-t", cpid_str, "-m", "-u", "-n", "-p",
            "/system/bin/cmd", "package", "install", "-r", cont_stage_apk, NULL
        };
        char pm_out[2048] = {0};
        int pm_rc = exec_capture_stdout(nsenter_bin, ns_argv, NULL, pm_out, sizeof(pm_out));
        (void)unlink(host_stage_apk);

        if (pm_rc != 0 || strstr(pm_out, "Success") == NULL) {
            fprintf(stderr, "container cmd package install failed (rc=%d): %s\n", pm_rc, pm_out);
            return 6;
        }
    }

    static const char *const kSqliteCands[] = { "/system/bin/sqlite3", "/bin/sqlite3", "/usr/bin/sqlite3" };
    const char *sqlite_bin = resolve_tool_bin(sqlite3_bin_ovr, kSqliteCands, 3);

    char db1_p[W45_PATH_MAX], db2_p[W45_PATH_MAX], db2s_p[W45_PATH_MAX];
    char sql1_p[W45_PATH_MAX], sql2_p[W45_PATH_MAX];
    (void)w45_join_root(db1_p, sizeof(db1_p), sysroot,
                        "/data/service/el1/public/bundle_framework_broker/bundle_framework_broker.db");
    (void)w45_join_root(db2_p, sizeof(db2_p), sysroot,
                        "/data/service/el1/public/bms/bundle_resources/bundleResource.db");
    (void)w45_join_root(db2s_p, sizeof(db2s_p), sysroot,
                        "/data/service/el1/public/bms/bundle_resources/bundleResource_slave.db");
    snprintf(sql1_p, sizeof(sql1_p), "%s/bms_broker_db1.sql", stage_arg);
    snprintf(sql2_p, sizeof(sql2_p), "%s/bundle_res_db2.sql", stage_arg);

    char db1_dir[W45_PATH_MAX], db2_dir[W45_PATH_MAX];
    (void)w45_join_root(db1_dir, sizeof(db1_dir), sysroot, "/data/service/el1/public/bundle_framework_broker");
    (void)w45_join_root(db2_dir, sizeof(db2_dir), sysroot, "/data/service/el1/public/bms/bundle_resources");
    (void)w45_mkdir_p(db1_dir, 0755);
    (void)w45_mkdir_p(db2_dir, 0755);

    char sq_out[1024] = {0};
    char *sq1_argv[] = { (char *)sqlite_bin, db1_p, NULL };
    char *sq2_argv[] = { (char *)sqlite_bin, db2_p, NULL };
    if (exec_capture_stdout(sqlite_bin, sq1_argv, sql1_p, sq_out, sizeof(sq_out)) != 0 ||
        exec_capture_stdout(sqlite_bin, sq2_argv, sql2_p, sq_out, sizeof(sq_out)) != 0) {
        fprintf(stderr, "bms_broker sqlite3 dual-write failed: %s\n", sq_out);
        return 7;
    }
    struct stat st_slave;
    if (stat(db2s_p, &st_slave) == 0) {
        char *sqs_argv[] = { (char *)sqlite_bin, db2s_p, NULL };
        (void)exec_capture_stdout(sqlite_bin, sqs_argv, sql2_p, sq_out, sizeof(sq_out));
    }

    char reg_file[W45_PATH_MAX], store_sock[W45_PATH_MAX];
    char reg_rel[320];
    snprintf(reg_rel, sizeof(reg_rel), "/data/virt_service/installed/%s.json", pkg_name);
    (void)w45_join_root(reg_file, sizeof(reg_file), sysroot, reg_rel);
    (void)copy_file_no_chmod(rec_path, reg_file, 0644);

    (void)w45_join_root(store_sock, sizeof(store_sock), sysroot, W45_STORE_HELPER_SOCK);
    notify_store_helper_uds(store_sock, "ANCO_SYNC_DESKTOP", pkg_name);
    publish_ohos_common_event_best_effort(sysroot, "usual.event.PACKAGE_ADDED", pkg_name);

    return 0;
}
