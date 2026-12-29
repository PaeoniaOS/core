/* SPDX-License-Identifier: Apache-2.0
 * test_usb_udc_guard_v2.c - Comprehensive Unit, State-Machine & Concurrency Tests
 * for dijun_usb_udc_guard v3 (+ W48-P5).
 *
 * Covers:
 *   T01: Live acm.usb0+ffs.dijunhdc dwc3 absent NOOP & 0ms instant reappear rebind
 *   T02: Legacy f1+f2 symlink compatibility & instant reappear rebind
 *   T03: ACM-only reappear without ep1 & wedged fallback protection
 *   T04: TSan multi-threaded concurrent execution + zero FD leak + zero /dev/dri/card0
 *   T05: Concurrent flock singleton lock (fork + dual-fd contention prevents dual process)
 *   T06: ON-state ep1_ready && !has_ffs < 1500ms debounce (no false trigger) &
 *        >= 1500ms auto-relink ffs.dijunhdc + UDC rebind self-heal + backoff
 *   T07: OFF-state physical unlink of ffs.dijunhdc + first-15s golden rescue window
 *        protection + post-15s desktop-ready early serial privilege retraction +
 *        subsequent OFF->ON authenticated HDC re-enable without re-exposing serial
 *   T08: Real OHOS binary param workspace parser (prefix collision resistance) +
 *        100 steady-state healthy polls with STRICTLY ZERO /proc directory scans
 */
#define DIJUN_USB_GUARD_UNIT_TEST 1
#include "../src/dijun_usb_udc_guard.c"

#include <pthread.h>
#include <sys/wait.h>
#include <time.h>

#define CHECK_T(cond, msg)                                                            \
    do {                                                                              \
        if (!(cond)) {                                                                \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));         \
            return 1;                                                                 \
        }                                                                             \
    } while (0)

static int mkdir_p(const char *path)
{
    char tmp[512];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    return (mkdir(tmp, 0755) == 0 || errno == EEXIST) ? 0 : -1;
}

static int write_mock_bytes(const char *root, const char *rel, const void *data, size_t len)
{
    char path[512];
    join_path(path, sizeof(path), root, rel);
    char *sl = strrchr(path, '/');
    if (sl) {
        *sl = '\0';
        (void)mkdir_p(path);
        *sl = '/';
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    ssize_t w = write(fd, data, len);
    int err = (w < 0) ? errno : 0;
    close(fd);
    if (w < 0) return -err;
    return ((size_t)w == len) ? 0 : -EIO;
}

static int write_mock(const char *root, const char *rel, const char *txt)
{
    return write_mock_bytes(root, rel, txt, strlen(txt));
}

static int write_mock_hdc_ws(const char *root, const char *mode_val)
{
    unsigned char buf[128];
    memset(buf, 0, sizeof(buf));
    int n = snprintf((char *)(buf + 4), sizeof(buf) - 5, "persist.hdc.mode.usb=%s", mode_val);
    if (n <= 0) return -EINVAL;
    return write_mock_bytes(root,
                            "/dev/__parameters__/u:object_r:developtools_hdc_auth_param:s0",
                            buf, (size_t)n + 6u);
}

static int remove_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return 0;
    if (!S_ISDIR(st.st_mode)) return unlink(path);
    DIR *d = opendir(path);
    if (!d) return -1;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char c[512];
        snprintf(c, sizeof(c), "%s/%s", path, de->d_name);
        (void)remove_tree(c);
    }
    closedir(d);
    return rmdir(path);
}

static uint32_t count_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return 0;
    uint32_t n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') ++n;
    }
    closedir(d);
    return n;
}

static uint32_t count_card0_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return 0;
    uint32_t hits = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char p[128], tgt[256];
        snprintf(p, sizeof(p), "/proc/self/fd/%s", de->d_name);
        ssize_t n = readlink(p, tgt, sizeof(tgt) - 1);
        if (n > 0) {
            tgt[n] = '\0';
            if (strstr(tgt, "/dri/card") != NULL) ++hits;
        }
    }
    closedir(d);
    return hits;
}

struct fake_env_ctx {
    uint64_t now_ms;
    uint64_t uptime_ms;
    int hdc_usb_enabled;
    int desktop_ready;
};

static uint64_t fake_now_ms(void *ctx)
{
    return ((struct fake_env_ctx *)ctx)->now_ms;
}

static uint64_t fake_uptime_ms(void *ctx, const char *root)
{
    (void)root;
    return ((struct fake_env_ctx *)ctx)->uptime_ms;
}

static int fake_read_hdc_usb(void *ctx, const char *root)
{
    (void)root;
    return ((struct fake_env_ctx *)ctx)->hdc_usb_enabled;
}

static int fake_read_desktop_ready(void *ctx, const char *root)
{
    (void)root;
    return ((struct fake_env_ctx *)ctx)->desktop_ready;
}

static struct guard_ops make_fake_ops(struct fake_env_ctx *fctx)
{
    struct guard_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.ctx = fctx;
    ops.now_ms = fake_now_ms;
    ops.uptime_ms = fake_uptime_ms;
    ops.read_hdc_usb_mode = fake_read_hdc_usb;
    ops.read_desktop_ready = fake_read_desktop_ready;
    return ops;
}

static const char *udc_test_tmpdir(void)
{
    const char *d = getenv("DIJUN_TEST_TMPDIR");
    if (d && d[0]) return d;
    d = getenv("TMPDIR");
    if (d && d[0]) return d;
    return ".build_tmp";
}

static void setup_sysroot_base(char *root, size_t cap, bool use_live_names)
{
    char tmpl[512];
    snprintf(tmpl, sizeof(tmpl), "%s/udc_v3_test_XXXXXX", udc_test_tmpdir());
    char *d = mkdtemp(tmpl);
    snprintf(root, cap, "%s", d ? d : ".build_tmp/udc_v3_fail");

    (void)write_mock(root, "/sys/class/udc/e1ac0000.dwc3/state", "configured\n");
    (void)write_mock(root, "/sys/class/power_supply/usb/online", "1\n");
    (void)write_mock(root, "/dev/usb-ffs/hdc/ep1", "");
    (void)write_mock(root, "/config/usb_gadget/dijun/UDC", "e1ac0000.dwc3\n");
    (void)write_mock(root, "/config/usb_gadget/dijun/functions/acm.usb0/port_num", "0\n");
    (void)write_mock(root, "/config/usb_gadget/dijun/functions/ffs.dijunhdc/ready", "1\n");
    (void)write_mock(root, "/proc/uptime", "12.50 10.00\n");
    (void)write_mock_hdc_ws(root, "enable");

    char cfg_dir[512];
    join_path(cfg_dir, sizeof(cfg_dir), root, "/config/usb_gadget/dijun/configs/b.1");
    (void)mkdir_p(cfg_dir);

    char fn_acm[512], fn_ffs[512], ln_acm[512], ln_ffs[512];
    join_path(fn_acm, sizeof(fn_acm), root, "/config/usb_gadget/dijun/functions/acm.usb0");
    join_path(fn_ffs, sizeof(fn_ffs), root, "/config/usb_gadget/dijun/functions/ffs.dijunhdc");
    join_path(ln_acm, sizeof(ln_acm), root,
              use_live_names ? "/config/usb_gadget/dijun/configs/b.1/acm.usb0"
                             : "/config/usb_gadget/dijun/configs/b.1/f1");
    join_path(ln_ffs, sizeof(ln_ffs), root,
              use_live_names ? "/config/usb_gadget/dijun/configs/b.1/ffs.dijunhdc"
                             : "/config/usb_gadget/dijun/configs/b.1/f2");
    (void)symlink(fn_acm, ln_acm);
    (void)symlink(fn_ffs, ln_ffs);
}

static int test_dwc3_disappear_noop_and_instant_reappear(bool use_live_names)
{
    char root[512];
    setup_sysroot_base(root, sizeof(root), use_live_names);

    char gadget_dir[512], diag_path[512], udc_file[512], dwc3_dir[512], ln_ffs[512];
    join_path(gadget_dir, sizeof(gadget_dir), root, "/config/usb_gadget/dijun");
    join_path(diag_path, sizeof(diag_path), root, "/data/vendor/usb_udc_guard.log");
    join_path(udc_file, sizeof(udc_file), root, "/config/usb_gadget/dijun/UDC");
    join_path(dwc3_dir, sizeof(dwc3_dir), root, "/sys/class/udc/e1ac0000.dwc3");
    join_path(ln_ffs, sizeof(ln_ffs), root,
              use_live_names ? "/config/usb_gadget/dijun/configs/b.1/ffs.dijunhdc"
                             : "/config/usb_gadget/dijun/configs/b.1/f2");

    struct stat ffs_st_before;
    CHECK_T(lstat(ln_ffs, &ffs_st_before) == 0 && S_ISLNK(ffs_st_before.st_mode), "ffs link exists");

    struct guard_state gs;
    memset(&gs, 0, sizeof(gs));
    bool rebound = false;

    char det_udc[128] = {0}, det_gad[512] = {0};
    CHECK_T(detect_udc_name(root, "", det_udc, sizeof(det_udc)) && strcmp(det_udc, "e1ac0000.dwc3") == 0,
            "detect_udc_name prefers e1ac0000.dwc3");
    CHECK_T(detect_gadget_dir(root, "", det_gad, sizeof(det_gad)) && strcmp(det_gad, gadget_dir) == 0,
            "detect_gadget_dir detects /config/usb_gadget/dijun");

    /* 1. Healthy configured -> strictly NOOP with ZERO /proc scans */
    CHECK_T(guard_poll_once(root, "e1ac0000.dwc3", gadget_dir, 600000u, 10u, false, diag_path, &gs, &rebound) == 0,
            "poll healthy");
    CHECK_T(!rebound, "healthy must not rebind");
    CHECK_T(gs.proc_scan_count == 0u, "healthy poll performs zero /proc scans");

    gs.last_rebind_ms = mono_ms();
    gs.retries_in_episode = 2;
    gs.unconf_streak = 1;

    /* 2. Remove e1ac0000.dwc3 (OTG/unplug) -> STRICT NOOP & zero unlink */
    (void)remove_tree(dwc3_dir);
    (void)write_mock(root, "/sys/class/power_supply/usb/online", "0\n");
    (void)write_mock(root, "/config/usb_gadget/dijun/UDC", "");
    CHECK_T(chmod(udc_file, 0444) == 0, "chmod UDC ro while absent");

    for (int k = 0; k < 4; ++k) {
        CHECK_T(guard_poll_once(root, "e1ac0000.dwc3", gadget_dir, 600000u, 10u, false, diag_path, &gs, &rebound) == 0,
                "absent poll returns 0");
        CHECK_T(!rebound, "absent must strictly NOOP");
        CHECK_T(gs.last_rebind_ms == 0ULL && gs.retries_in_episode == 0 && gs.unconf_streak == 0,
                "absent must reset cooldown & retry counters");
    }

    char cur_udc[128] = "sentinel";
    CHECK_T(read_trimmed_line(udc_file, cur_udc, sizeof(cur_udc)) == 0 && cur_udc[0] == '\0',
            "UDC never written while dwc3 absent");
    struct stat ffs_st_mid;
    CHECK_T(lstat(ln_ffs, &ffs_st_mid) == 0 && ffs_st_mid.st_ino == ffs_st_before.st_ino,
            "ffs link NEVER unlinked during dwc3 absence");

    /* 3. dwc3 reappears -> 0s IMMEDIATE instant rebind */
    CHECK_T(chmod(udc_file, 0644) == 0, "restore UDC writable");
    (void)write_mock(root, "/sys/class/udc/e1ac0000.dwc3/state", "not attached\n");
    CHECK_T(guard_poll_once(root, "e1ac0000.dwc3", gadget_dir, 600000u, 10u, false, diag_path, &gs, &rebound) == 0,
            "reappear poll succeeds");
    CHECK_T(rebound, "reappear MUST immediately rebind with 0s cooldown delay");
    CHECK_T(read_trimmed_line(udc_file, cur_udc, sizeof(cur_udc)) == 0 &&
            strcmp(cur_udc, "e1ac0000.dwc3") == 0,
            "UDC immediately rebound to e1ac0000.dwc3");
    struct stat ffs_st_after;
    CHECK_T(lstat(ln_ffs, &ffs_st_after) == 0 && ffs_st_after.st_ino == ffs_st_before.st_ino,
            "ffs link preserved intact across instant rebind");

    if (use_live_names) {
        char f1_p[512];
        join_path(f1_p, sizeof(f1_p), root, "/config/usb_gadget/dijun/configs/b.1/f1");
        CHECK_T(!path_exists(f1_p), "no spurious f1 when acm.usb0 exists");
    } else {
        char acm_p[512];
        join_path(acm_p, sizeof(acm_p), root, "/config/usb_gadget/dijun/configs/b.1/acm.usb0");
        CHECK_T(!path_exists(acm_p), "no spurious acm.usb0 when f1 exists");
    }

    (void)remove_tree(root);
    return 0;
}

static int test_acm_only_reappear_without_ep1_and_wedged_fallback(void)
{
    char root[512];
    setup_sysroot_base(root, sizeof(root), true);

    char gadget_dir[512], diag_path[512], ep1_p[512], dwc3_dir[512], udc_file[512], ln_ffs[512];
    join_path(gadget_dir, sizeof(gadget_dir), root, "/config/usb_gadget/dijun");
    join_path(diag_path, sizeof(diag_path), root, "/data/vendor/usb_udc_guard.log");
    join_path(ep1_p, sizeof(ep1_p), root, "/dev/usb-ffs/hdc/ep1");
    join_path(dwc3_dir, sizeof(dwc3_dir), root, "/sys/class/udc/e1ac0000.dwc3");
    join_path(udc_file, sizeof(udc_file), root, "/config/usb_gadget/dijun/UDC");
    join_path(ln_ffs, sizeof(ln_ffs), root, "/config/usb_gadget/dijun/configs/b.1/ffs.dijunhdc");

    struct guard_state gs;
    memset(&gs, 0, sizeof(gs));
    bool rebound = false;

    (void)unlink(ep1_p);
    (void)remove_tree(dwc3_dir);
    (void)write_mock(root, "/config/usb_gadget/dijun/UDC", "");
    CHECK_T(guard_poll_once(root, "e1ac0000.dwc3", gadget_dir, 10000u, 10u, false, diag_path, &gs, &rebound) == 0 && !rebound,
            "absent with ep1 down NOOP");

    (void)write_mock(root, "/sys/class/udc/e1ac0000.dwc3/state", "not attached\n");
    CHECK_T(guard_poll_once(root, "e1ac0000.dwc3", gadget_dir, 10000u, 10u, false, diag_path, &gs, &rebound) == 0 && rebound,
            "reappear with acm ready & ep1 absent still instant rebinds");
    CHECK_T(path_exists(ln_ffs), "ffs.dijunhdc NOT unlinked on clean instant rebind");

    gs.last_rebind_ms = 0ULL;
    gs.retries_in_episode = 0;
    (void)write_mock(root, "/sys/class/udc/e1ac0000.dwc3/state", "attached\n");
    (void)write_mock(root, "/sys/class/power_supply/usb/online", "1\n");
    CHECK_T(guard_poll_once(root, "e1ac0000.dwc3", gadget_dir, 60000u, 5u, false, diag_path, &gs, &rebound) == 0 && !rebound,
            "wedged poll 1 waits streak");
    CHECK_T(guard_poll_once(root, "e1ac0000.dwc3", gadget_dir, 60000u, 5u, false, diag_path, &gs, &rebound) == 0 && rebound,
            "wedged poll 2 triggers fallback rebind");
    (void)write_mock(root, "/sys/class/udc/e1ac0000.dwc3/state", "attached\n");
    CHECK_T(guard_poll_once(root, "e1ac0000.dwc3", gadget_dir, 60000u, 5u, false, diag_path, &gs, &rebound) == 0 && !rebound,
            "wedged poll 3 respects cooldown");

    gs.last_rebind_ms = 0ULL;
    gs.unconf_streak = 0;
    (void)chmod(udc_file, 0444);
    (void)guard_poll_once(root, "e1ac0000.dwc3", gadget_dir, 60000u, 5u, false, diag_path, &gs, &rebound);
    CHECK_T(!rebound, "ro wedged poll 1 waits streak");
    (void)guard_poll_once(root, "e1ac0000.dwc3", gadget_dir, 60000u, 5u, false, diag_path, &gs, &rebound);
    CHECK_T(rebound && !path_exists(ln_ffs), "wedged kernel error triggers emergency acm-only fallback");
    (void)chmod(udc_file, 0644);

    (void)remove_tree(root);
    return 0;
}

static int test_singleton_flock_concurrent(void)
{
    char tmpl[512];
    snprintf(tmpl, sizeof(tmpl), "%s/udc_v3_singleton_XXXXXX", udc_test_tmpdir());
    char *root = mkdtemp(tmpl);
    CHECK_T(root != NULL, "mkdtemp singleton root");

    /* 1. Same-process dual-fd contention */
    int fd1 = -1, fd2 = -1;
    CHECK_T(acquire_singleton_lock(root, &fd1) == 0 && fd1 >= 0, "first flock acquires singleton lock");
    CHECK_T(acquire_singleton_lock(root, &fd2) == 1 && fd2 == -1, "second fd sees singleton held");

    /* 2. Cross-process fork contention (proves real dual-process exclusion) */
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    CHECK_T(pid >= 0, "fork singleton probe");
    if (pid == 0) {
        int cfd = -1;
        int rc = acquire_singleton_lock(root, &cfd);
        if (cfd >= 0) close(cfd);
        _exit(rc == 1 ? 0 : 99);
    }
    int status = 0;
    CHECK_T(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
            "child process rejected by flock while parent holds singleton lock");

    close(fd1);

    /* 3. After release, child acquires cleanly */
    fflush(stdout);
    fflush(stderr);
    pid = fork();
    CHECK_T(pid >= 0, "fork singleton acquire");
    if (pid == 0) {
        int cfd = -1;
        int rc = acquire_singleton_lock(root, &cfd);
        if (cfd >= 0) close(cfd);
        _exit(rc == 0 ? 0 : 98);
    }
    CHECK_T(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
            "child acquires cleanly after parent releases lock");

    (void)remove_tree(root);
    return 0;
}

/* W48-P5 Core Test: ON-state ep1_ready && !has_ffs >= 1500ms auto-relink self-heal
 * AND < 1500ms debounce no-false-trigger + flicker reset + backoff. */
static int test_w48_on_ffs_missing_debounce_and_self_heal(void)
{
    char root[512];
    setup_sysroot_base(root, sizeof(root), true);

    char gadget_dir[512], diag_path[512], ln_ffs[512], ep1_p[512], udc_file[512];
    join_path(gadget_dir, sizeof(gadget_dir), root, "/config/usb_gadget/dijun");
    join_path(diag_path, sizeof(diag_path), root, "/data/vendor/usb_udc_guard.log");
    join_path(ln_ffs, sizeof(ln_ffs), root, "/config/usb_gadget/dijun/configs/b.1/ffs.dijunhdc");
    join_path(ep1_p, sizeof(ep1_p), root, "/dev/usb-ffs/hdc/ep1");
    join_path(udc_file, sizeof(udc_file), root, "/config/usb_gadget/dijun/UDC");

    /* Simulate post-acm_fallback state: configured + UDC bound + ep1 ready + ffs.dijunhdc UNLINKED */
    CHECK_T(unlink(ln_ffs) == 0 && !path_exists(ln_ffs), "remove ffs.dijunhdc to simulate acm_fallback");

    struct fake_env_ctx fctx = {
        .now_ms = 10000ULL,
        .uptime_ms = 25000ULL,
        .hdc_usb_enabled = 1,
        .desktop_ready = 1
    };
    struct guard_ops ops = make_fake_ops(&fctx);
    struct guard_state gs;
    memset(&gs, 0, sizeof(gs));
    bool rebound = false;

    /* t=10000 (0ms), 10500 (500ms), 11499 (1499ms) -> STRICTLY debounce NOOP */
    uint64_t debounce_times[3] = { 10000ULL, 10500ULL, 11499ULL };
    for (int i = 0; i < 3; ++i) {
        fctx.now_ms = debounce_times[i];
        CHECK_T(guard_poll_once_ex(root, "e1ac0000.dwc3", gadget_dir, 10000u, 1u, false,
                                   diag_path, &ops, &gs, &rebound) == 0, "debounce poll ok");
        CHECK_T(!rebound && !path_exists(ln_ffs), "<1500ms must NOT prematurely rebind or relink");
    }

    /* Flicker test: ep1 briefly disappears at t=11500 -> timer must reset cleanly */
    CHECK_T(unlink(ep1_p) == 0, "transient ep1 drop");
    fctx.now_ms = 11500ULL;
    CHECK_T(guard_poll_once_ex(root, "e1ac0000.dwc3", gadget_dir, 10000u, 1u, false,
                               diag_path, &ops, &gs, &rebound) == 0 && !rebound, "ep1 drop resets timer");
    CHECK_T(gs.ffs_missing_since_ms == 0ULL, "debounce timer cleared on ep1 drop");

    /* ep1 returns at t=12000 -> at t=13000 (1000ms) still debounce; at t=13500 (1500ms) SELF-HEAL! */
    CHECK_T(write_mock(root, "/dev/usb-ffs/hdc/ep1", "") == 0, "restore ep1");
    fctx.now_ms = 12000ULL;
    CHECK_T(guard_poll_once_ex(root, "e1ac0000.dwc3", gadget_dir, 10000u, 1u, false,
                               diag_path, &ops, &gs, &rebound) == 0 && !rebound, "t=12000 start debounce");
    fctx.now_ms = 13499ULL;
    CHECK_T(guard_poll_once_ex(root, "e1ac0000.dwc3", gadget_dir, 10000u, 1u, false,
                               diag_path, &ops, &gs, &rebound) == 0 && !rebound, "t=13499 still debounce");
    fctx.now_ms = 13500ULL;
    CHECK_T(guard_poll_once_ex(root, "e1ac0000.dwc3", gadget_dir, 10000u, 1u, false,
                               diag_path, &ops, &gs, &rebound) == 0, "t=13500 self-heal ok");
    CHECK_T(rebound, ">=1500ms MUST trigger ffs_missing_self_heal");
    CHECK_T(path_exists(ln_ffs), "ffs.dijunhdc MUST be recreated by self-heal");
    CHECK_T(gs.ffs_heal_count == 1u, "ffs_heal_count == 1");
    char cur_udc[128] = "";
    CHECK_T(read_trimmed_line(udc_file, cur_udc, sizeof(cur_udc)) == 0 &&
            strcmp(cur_udc, "e1ac0000.dwc3") == 0, "UDC rebound to e1ac0000.dwc3");
    CHECK_T(gs.proc_scan_count == 0u, "self-heal path performs ZERO /proc scans");

    /* Verify independent short cooldown (<= 2000ms) prevents immediate storm at 1600ms
     * while healing at 2000ms instead of dead-waiting 10s cooldown_ms */
    CHECK_T(unlink(ln_ffs) == 0, "unlink ffs again");
    fctx.now_ms = 13600ULL;
    CHECK_T(guard_poll_once_ex(root, "e1ac0000.dwc3", gadget_dir, 10000u, 1u, false,
                               diag_path, &ops, &gs, &rebound) == 0 && !rebound, "start 2nd debounce");
    fctx.now_ms = 15100ULL; /* 1500ms debounce elapsed, 1600ms since 13500 < 2000ms cap */
    CHECK_T(guard_poll_once_ex(root, "e1ac0000.dwc3", gadget_dir, 10000u, 1u, false,
                               diag_path, &ops, &gs, &rebound) == 0 && !rebound, "2000ms cooldown blocks storm at 1.6s");
    fctx.now_ms = 15500ULL; /* 2000ms since 13500 -> heals cleanly without 10s penalty */
    CHECK_T(guard_poll_once_ex(root, "e1ac0000.dwc3", gadget_dir, 10000u, 1u, false,
                               diag_path, &ops, &gs, &rebound) == 0 && rebound && path_exists(ln_ffs),
            "after 2000ms ffs cooldown expires, self-heal succeeds cleanly");

    (void)remove_tree(root);
    return 0;
}

/* W48-P5 Core Test: OFF-state physical unlink of ffs.dijunhdc + first-15s golden rescue
 * window protection + desktop-ready early serial retraction + OFF->ON re-enable. */
static int test_w48_off_unlink_rescue_window_and_serial_retract(void)
{
    char root[512];
    setup_sysroot_base(root, sizeof(root), true);

    char gadget_dir[512], diag_path[512], ln_ffs[512], ln_acm[512], udc_file[512], marker[512];
    join_path(gadget_dir, sizeof(gadget_dir), root, "/config/usb_gadget/dijun");
    join_path(diag_path, sizeof(diag_path), root, "/data/vendor/usb_udc_guard.log");
    join_path(ln_ffs, sizeof(ln_ffs), root, "/config/usb_gadget/dijun/configs/b.1/ffs.dijunhdc");
    join_path(ln_acm, sizeof(ln_acm), root, "/config/usb_gadget/dijun/configs/b.1/acm.usb0");
    join_path(udc_file, sizeof(udc_file), root, "/config/usb_gadget/dijun/UDC");
    join_path(marker, sizeof(marker), root, DIJUN_USB_GUARD_RETRACT_MARKER_REL);

    /* Case 1: OFF during first-15s golden rescue window (uptime=8000ms) ->
     * MUST unlink ffs.dijunhdc, MUST preserve acm.usb0 & UDC bound, NO retraction marker! */
    struct fake_env_ctx fctx = {
        .now_ms = 8000ULL,
        .uptime_ms = 8000ULL,
        .hdc_usb_enabled = 0,
        .desktop_ready = 1
    };
    struct guard_ops ops = make_fake_ops(&fctx);
    struct guard_state gs;
    memset(&gs, 0, sizeof(gs));
    bool rebound = false;

    CHECK_T(guard_poll_once_ex(root, "e1ac0000.dwc3", gadget_dir, 10000u, 1u, false,
                               diag_path, &ops, &gs, &rebound) == 0, "OFF rescue-window poll ok");
    CHECK_T(rebound, "OFF unlinked ffs during rescue window");
    CHECK_T(!path_exists(ln_ffs), "ffs.dijunhdc MUST be physically unlinked when OFF");
    CHECK_T(path_exists(ln_acm), "acm.usb0 MUST be 100% preserved inside first-15s rescue window");
    CHECK_T(!path_exists(marker), "early_acm_retracted MUST NOT be created inside first-15s window");
    char cur_udc[128] = "";
    CHECK_T(read_trimmed_line(udc_file, cur_udc, sizeof(cur_udc)) == 0 &&
            strcmp(cur_udc, "e1ac0000.dwc3") == 0, "UDC stays bound for early ttyACM0 rescue");

    /* Case 2: OFF after 15s (uptime=30000ms) but desktop NOT ready (boot hang protection) ->
     * MUST STILL preserve acm.usb0! */
    fctx.now_ms = 30000ULL;
    fctx.uptime_ms = 30000ULL;
    fctx.desktop_ready = 0;
    CHECK_T(guard_poll_once_ex(root, "e1ac0000.dwc3", gadget_dir, 10000u, 1u, false,
                               diag_path, &ops, &gs, &rebound) == 0 && !rebound, "pre-desktop keeps acm");
    CHECK_T(path_exists(ln_acm) && !path_exists(marker), "pre-desktop boot hang retains ttyACM0 rescue");

    /* Case 3: OFF after 15s (uptime=35000ms) AND desktop ready ->
     * MUST retract acm.usb0, unbind UDC, create retraction marker (zero public-charger exposure)! */
    fctx.now_ms = 35000ULL;
    fctx.uptime_ms = 35000ULL;
    fctx.desktop_ready = 1;
    CHECK_T(guard_poll_once_ex(root, "e1ac0000.dwc3", gadget_dir, 10000u, 1u, false,
                               diag_path, &ops, &gs, &rebound) == 0 && rebound, "desktop-ready retracts serial");
    CHECK_T(!path_exists(ln_ffs) && !path_exists(ln_acm), "both ffs.dijunhdc and acm.usb0 removed");
    CHECK_T(path_exists(marker), "early_acm_retracted marker created");
    CHECK_T(read_trimmed_line(udc_file, cur_udc, sizeof(cur_udc)) == 0 && cur_udc[0] == '\0',
            "UDC unbound for zero public-charger exposure");
    CHECK_T(gs.serial_retract_count == 1u && gs.serial_retracted, "serial_retracted latched");

    /* Subsequent steady OFF polls are strict NOOP with zero /proc scan */
    for (int i = 0; i < 20; ++i) {
        fctx.now_ms += 2000ULL;
        fctx.uptime_ms += 2000ULL;
        CHECK_T(guard_poll_once_ex(root, "e1ac0000.dwc3", gadget_dir, 10000u, 1u, false,
                                   diag_path, &ops, &gs, &rebound) == 0 && !rebound, "steady OFF noop");
    }
    CHECK_T(gs.proc_scan_count == 0u, "OFF state performs ZERO /proc scans");

    /* Case 4: User enables USB Debugging in Developer Options (OFF -> ON) ->
     * After >=1500ms debounce with ep1 ready, links ffs.dijunhdc & rebinds UDC,
     * while keeping retracted early passwordless serial acm.usb0 unlinked! */
    fctx.hdc_usb_enabled = 1;
    fctx.now_ms = 80000ULL;
    fctx.uptime_ms = 80000ULL;
    CHECK_T(guard_poll_once_ex(root, "e1ac0000.dwc3", gadget_dir, 10000u, 1u, false,
                               diag_path, &ops, &gs, &rebound) == 0 && !rebound, "OFF->ON debounce start");
    fctx.now_ms = 81500ULL;
    fctx.uptime_ms = 81500ULL;
    CHECK_T(guard_poll_once_ex(root, "e1ac0000.dwc3", gadget_dir, 10000u, 1u, false,
                               diag_path, &ops, &gs, &rebound) == 0 && rebound, "OFF->ON heals ffs after 1500ms");
    CHECK_T(path_exists(ln_ffs), "ffs.dijunhdc linked on OFF->ON");
    CHECK_T(!path_exists(ln_acm), "retracted acm.usb0 stays unlinked when re-enabling authenticated HDC");
    CHECK_T(read_trimmed_line(udc_file, cur_udc, sizeof(cur_udc)) == 0 &&
            strcmp(cur_udc, "e1ac0000.dwc3") == 0, "UDC bound for authenticated HDC");

    (void)remove_tree(root);
    return 0;
}

/* W48-P5 Core Test: Real OHOS binary param workspace parser + 100 healthy ticks ZERO /proc scan */
static int test_w48_ohos_param_ws_and_zero_proc_scan_steady_state(void)
{
    char root[512];
    setup_sysroot_base(root, sizeof(root), true);

    /* Prefix-collision resistance: persist.hdc.mode.usbx=enable must NOT match persist.hdc.mode.usb */
    const unsigned char ws_collision[] =
        "\x00\x01\x00\x00" "persist.hdc.mode.usbx=enable\x00"
        "\x00\x02\x00\x00" "persist.hdc.mode.usb=disable\x00";
    CHECK_T(write_mock_bytes(root,
                             "/dev/__parameters__/u:object_r:developtools_hdc_auth_param:s0",
                             ws_collision, sizeof(ws_collision) - 1u) == 0, "write collision ws");
    CHECK_T(default_read_hdc_usb_mode(NULL, root) == 0, "prefix collision rejected -> disable (0)");

    /* Now flip real workspace to enable + bootevent_wms_param ready */
    CHECK_T(write_mock_hdc_ws(root, "enable") == 0, "write enable ws");
    CHECK_T(default_read_hdc_usb_mode(NULL, root) == 1, "real ws reads enable (1)");

    const unsigned char ws_wms[] = "\x00\x00\x00\x00" "bootevent.wms.fullscreen.ready=true\x00";
    CHECK_T(write_mock_bytes(root,
                             "/dev/__parameters__/u:object_r:bootevent_wms_param:s0",
                             ws_wms, sizeof(ws_wms) - 1u) == 0, "write wms ws");
    CHECK_T(default_read_desktop_ready(NULL, root) == 1, "real wms ws reads desktop_ready=1");

    /* Populate mock /proc with entries and run 100 steady-state healthy ticks -> proc_scan_count MUST stay 0 */
    CHECK_T(write_mock(root, "/proc/4242/comm", "hdcd\n") == 0, "mock hdcd comm");
    char gadget_dir[512], diag_path[512];
    join_path(gadget_dir, sizeof(gadget_dir), root, "/config/usb_gadget/dijun");
    join_path(diag_path, sizeof(diag_path), root, "/data/vendor/usb_udc_guard.log");

    struct guard_state gs;
    memset(&gs, 0, sizeof(gs));
    bool rebound = false;
    for (int i = 0; i < 100; ++i) {
        CHECK_T(guard_poll_once(root, "e1ac0000.dwc3", gadget_dir, 10000u, 1u, false,
                                diag_path, &gs, &rebound) == 0 && !rebound, "steady healthy poll");
    }
    CHECK_T(gs.proc_scan_count == 0u, "100 steady-state healthy polls trigger ZERO /proc traversals");

    (void)remove_tree(root);
    return 0;
}

/* #00-C T09: Standard OpenHarmony /config/usb_gadget/g1 + ffs.hdc + public_persist_parameters
 * ensures zero snap-back when Developer Options toggles USB Debugging ON/OFF! */
static int test_00c_g1_ffs_hdc_and_public_persist_toggle(void)
{
    char tmpl[512];
    snprintf(tmpl, sizeof(tmpl), "%s/udc_00c_g1_XXXXXX", udc_test_tmpdir());
    char *root = mkdtemp(tmpl);
    CHECK_T(root != NULL, "mkdtemp g1 root");

    (void)write_mock(root, "/sys/class/udc/e1ac0000.dwc3/state", "configured\n");
    (void)write_mock(root, "/sys/class/power_supply/usb/online", "1\n");
    (void)write_mock(root, "/config/usb_gadget/g1/UDC", "");
    (void)write_mock(root, "/config/usb_gadget/g1/functions/ffs.hdc/ready", "0\n");
    (void)write_mock(root, "/config/usb_gadget/dijun/UDC", "");
    (void)write_mock(root, "/proc/uptime", "42.00 30.00\n");
    (void)write_mock(root, "/data/service/el1/startup/parameters/public_persist_parameters",
                     "persist.hdc.mode.usb=disable\n");
    (void)write_mock(root, "/data/vendor/dijun/desktop_ready", "1\n");

    char g1_dir[512], cfg_dir[512], diag_path[512], udc_file[512], ln_ffs[512], fn_ffs[512];
    join_path(g1_dir, sizeof(g1_dir), root, "/config/usb_gadget/g1");
    join_path(cfg_dir, sizeof(cfg_dir), root, "/config/usb_gadget/g1/configs/b.1");
    join_path(diag_path, sizeof(diag_path), root, "/data/vendor/dijun/usb_udc_guard.log");
    join_path(udc_file, sizeof(udc_file), root, "/config/usb_gadget/g1/UDC");
    join_path(fn_ffs, sizeof(fn_ffs), root, "/config/usb_gadget/g1/functions/ffs.hdc");
    join_path(ln_ffs, sizeof(ln_ffs), root, "/config/usb_gadget/g1/configs/b.1/ffs.hdc");
    (void)mkdir_p(cfg_dir);

    /* 1. detect_gadget_dir MUST prefer /config/usb_gadget/g1 over /config/usb_gadget/dijun */
    char det_gad[512] = {0};
    CHECK_T(detect_gadget_dir(root, "", det_gad, sizeof(det_gad)) && strcmp(det_gad, g1_dir) == 0,
            "detect_gadget_dir prefers /config/usb_gadget/g1");
    CHECK_T(default_read_hdc_usb_mode(NULL, root) == 0, "public_persist_parameters reads disable (0)");

    struct guard_state gs;
    memset(&gs, 0, sizeof(gs));
    bool rebound = false;
    CHECK_T(guard_poll_once(root, "e1ac0000.dwc3", g1_dir, 10000u, 1u, false, diag_path, &gs, &rebound) == 0,
            "initial OFF poll ok");

    /* 2. User enables USB Debugging in Developer Options:
     *    public_persist_parameters -> enable, hdcd creates ep1, init.usb.configfs.cfg links ffs.hdc & binds g1/UDC.
     *    dijun_usb_udc_guard MUST treat g1 + ffs.hdc as healthy_active (ZERO unbind / ZERO snap-back)! */
    (void)write_mock(root, "/data/service/el1/startup/parameters/public_persist_parameters",
                     "persist.hdc.mode.usb=enable\n");
    (void)write_mock(root, "/dev/usb-ffs/hdc/ep1", "");
    (void)symlink(fn_ffs, ln_ffs);
    (void)write_mock(root, "/config/usb_gadget/g1/UDC", "e1ac0000.dwc3\n");
    CHECK_T(default_read_hdc_usb_mode(NULL, root) == 1, "public_persist_parameters reads enable (1)");

    for (int i = 0; i < 10; ++i) {
        CHECK_T(guard_poll_once(root, "e1ac0000.dwc3", g1_dir, 10000u, 1u, false, diag_path, &gs, &rebound) == 0,
                "ON poll ok");
        CHECK_T(!rebound, "guard MUST NOT touch UDC when init.usb.configfs.cfg bound g1/UDC");
    }
    char cur_udc[128] = "";
    CHECK_T(read_trimmed_line(udc_file, cur_udc, sizeof(cur_udc)) == 0 &&
            strcmp(cur_udc, "e1ac0000.dwc3") == 0, "g1/UDC stays bound");
    CHECK_T(path_exists(ln_ffs), "configs/b.1/ffs.hdc stays intact");

    /* 3. User disables USB Debugging in Developer Options -> guard cleanly unlinks ffs.hdc & unbinds g1/UDC,
     *    AND cleanly retires Stage-1 /config/usb_gadget/dijun/UDC if it was still bound! */
    (void)write_mock(root, "/config/usb_gadget/dijun/UDC", "e1ac0000.dwc3\n");
    (void)write_mock(root, "/data/service/el1/startup/parameters/public_persist_parameters",
                     "persist.hdc.mode.usb=disable\n");
    CHECK_T(guard_poll_once(root, "e1ac0000.dwc3", g1_dir, 10000u, 1u, false, diag_path, &gs, &rebound) == 0 && rebound,
            "ON->OFF unlinks ffs.hdc & unbinds g1/UDC + dijun/UDC");
    CHECK_T(!path_exists(ln_ffs), "ffs.hdc unlinked on OFF");
    CHECK_T(read_trimmed_line(udc_file, cur_udc, sizeof(cur_udc)) == 0 && cur_udc[0] == '\0',
            "g1/UDC unbound on OFF");
    char dijun_udc_file[512];
    join_path(dijun_udc_file, sizeof(dijun_udc_file), root, "/config/usb_gadget/dijun/UDC");
    CHECK_T(read_trimmed_line(dijun_udc_file, cur_udc, sizeof(cur_udc)) == 0 && cur_udc[0] == '\0',
            "dijun/UDC retired cleanly on desktop-ready OFF");

    /* Verify diag log mode has no world-writable 0666 bit */
    struct stat dst;
    if (stat(diag_path, &dst) == 0) {
        CHECK_T((dst.st_mode & 0002) == 0, "diag log is never world-writable");
    }

    (void)remove_tree(root);
    return 0;
}

static void *tsan_worker_fn(void *arg)
{
    int id = *(int *)arg;
    for (int i = 0; i < 10; ++i) {
        if (test_dwc3_disappear_noop_and_instant_reappear((id + i) % 2 == 0) != 0) {
            return (void *)(intptr_t)1;
        }
        if (test_w48_on_ffs_missing_debounce_and_self_heal() != 0) {
            return (void *)(intptr_t)2;
        }
        if (test_w48_off_unlink_rescue_window_and_serial_retract() != 0) {
            return (void *)(intptr_t)3;
        }
    }
    return NULL;
}

int main(void)
{
    uint32_t fds0 = count_fds();
    printf("=== Running dijun_usb_udc_guard v3 Full State-Machine & TSan Suite ===\n");
    CHECK_T(test_dwc3_disappear_noop_and_instant_reappear(true) == 0, "live acm.usb0+ffs.dijunhdc");
    printf("  [PASS] UDC_V3_T01_LIVE_SYMLINKS_DWC3_ABSENT_NOOP_INSTANT_REBIND\n");
    CHECK_T(test_dwc3_disappear_noop_and_instant_reappear(false) == 0, "legacy f1+f2");
    printf("  [PASS] UDC_V3_T02_LEGACY_F1_F2_COMPAT_AND_INSTANT_REBIND\n");
    CHECK_T(test_acm_only_reappear_without_ep1_and_wedged_fallback() == 0, "acm ready & wedged fallback");
    printf("  [PASS] UDC_V3_T03_ACM_READY_AND_WEDGED_FALLBACK_PROTECTION\n");
    CHECK_T(test_singleton_flock_concurrent() == 0, "concurrent flock singleton");
    printf("  [PASS] UDC_V3_T05_CONCURRENT_FLOCK_SINGLETON_LOCK\n");
    CHECK_T(test_w48_on_ffs_missing_debounce_and_self_heal() == 0, "ON ffs missing debounce & self-heal");
    printf("  [PASS] UDC_V3_T06_ON_FFS_MISSING_1500MS_DEBOUNCE_AND_SELF_HEAL\n");
    CHECK_T(test_w48_off_unlink_rescue_window_and_serial_retract() == 0, "OFF unlink + 15s rescue + retract");
    printf("  [PASS] UDC_V3_T07_OFF_UNLINK_RESCUE_15S_AND_DESKTOP_SERIAL_RETRACT\n");
    CHECK_T(test_w48_ohos_param_ws_and_zero_proc_scan_steady_state() == 0, "param ws + zero /proc scan");
    printf("  [PASS] UDC_V3_T08_OHOS_PARAM_WS_AND_ZERO_PROC_SCAN_STEADY_STATE\n");
    CHECK_T(test_00c_g1_ffs_hdc_and_public_persist_toggle() == 0, "g1 + ffs.hdc + public_persist toggle");
    printf("  [PASS] UDC_V4_T09_00C_G1_FFS_HDC_PUBLIC_PERSIST_NO_SNAPBACK\n");

    pthread_t th[2];
    int ids[2] = { 0, 1 };
    CHECK_T(pthread_create(&th[0], NULL, tsan_worker_fn, &ids[0]) == 0, "th0");
    CHECK_T(pthread_create(&th[1], NULL, tsan_worker_fn, &ids[1]) == 0, "th1");
    for (int i = 0; i < 2; ++i) {
        void *ret = NULL;
        CHECK_T(pthread_join(th[i], &ret) == 0 && ret == NULL, "tsan thread clean");
    }
    uint32_t fds1 = count_fds();
    CHECK_T(fds0 == fds1 && count_card0_fds() == 0, "zero FD leaks and zero card0 opens");
    printf("  [PASS] UDC_V3_T04_TSAN_CONCURRENT_FD_LEAK_ZERO (fds=%u->%u)\n", fds0, fds1);
    printf("W48_USB_UDC_GUARD_V3_ALL_TESTS_PASS\n");
    return 0;
}
