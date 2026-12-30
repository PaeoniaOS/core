#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
100% offline (offline) Mali-Hybris Dual-GPU deterministic 2-round (R1 == R2)
cross-build + ARM64 OHOS ELF security gate + real Mali ELF closure + Normal /
ASan+UBSan+LSan / TSan host test suite.
Zero adb/hdc/fastboot calls; zero binary artifacts written into open-source tree.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

HOME_DIR = Path.home()
SRC_PKG = Path(__file__).resolve().parent.parent
WS_ROOT = Path(os.environ.get("PAEONIA_WORKSPACE", "").strip() or os.environ.get("UNIOHOS_WORKSPACE", "").strip() or str(SRC_PKG.parents[1].parent))

W43_OUT = Path(os.environ.get("PAEONIA_MESA_OUT", "").strip() or os.environ.get("UNIOHOS_MESA_OUT", "").strip() or str(WS_ROOT / "local-build/mesa-out"))
MALI_SO = Path(os.environ.get("PAEONIA_MALI_SO", "").strip() or os.environ.get("UNIOHOS_MALI_SO", "").strip() or str(WS_ROOT / "local-byof/vendor/lib64/egl/libGLES_mali.so"))
OS4_LIBZ = Path(os.environ.get("PAEONIA_VENDOR_LIBZ", "").strip() or os.environ.get("UNIOHOS_VENDOR_LIBZ", "").strip() or str(WS_ROOT / "local-byof/vendor/lib64/libz.so"))
OS4_LIBCPP = Path(os.environ.get("PAEONIA_VENDOR_LIBCPP", "").strip() or os.environ.get("UNIOHOS_VENDOR_LIBCPP", "").strip() or str(WS_ROOT / "local-byof/vendor/sysroot/libc++.so"))
OHOS_MUSL = Path(os.environ.get("PAEONIA_OHOS_MUSL", "").strip() or os.environ.get("UNIOHOS_OHOS_MUSL", "").strip() or str(WS_ROOT / "local-byof/system/sysroot/ld-musl-aarch64.so.1"))
W43_EGL = W43_OUT / "libEGL_impl.so"
W43_VK = W43_OUT / "libvulkan_panfrost.so"
VENDOR_EROFS = Path(os.environ.get("PAEONIA_VENDOR_EROFS", "").strip() or os.environ.get("UNIOHOS_VENDOR_EROFS", "").strip() or str(WS_ROOT / "local-byof/images/vendor.erofs"))
FSCK_EROFS = Path(os.environ.get("PAEONIA_FSCK_EROFS", "").strip() or os.environ.get("UNIOHOS_FSCK_EROFS", "").strip() or shutil.which("fsck.erofs") or str(WS_ROOT / "uniohos-tools/erofs-utils/bin/fsck.erofs"))

EXPECTED_GLESV2_SHA256 = "a8b4d2a31a80344e85334721cab258e3201b4b5a9e41e9d1e3e661e6766e00f2"
EXPECTED_GLESV3_SHA256 = "7070f2aef19c85848919d0ee54ac7cb1318846ea49bd28c341339b034507904e"

# W49F BUG-GFX-00 + 2026-12-07 libc++.so isolation RUNPATH contract:
# /system/lib64/chipset-sdk-sp MUST precede $ORIGIN & /vendor/lib64/mali_hybris so OHOS libc++.so
# is ALWAYS resolved before any Bionic guest DSOs (eliminates libEGL_panvk_fallback dlopen SIGSEGV).
P3_OHOS_RPATH = "/system/lib64:/system/lib64/chipset-sdk-sp:/vendor/lib64:$ORIGIN:/vendor/lib64/mali_hybris"

NDK_BIN = (Path(os.environ.get("ANDROID_NDK_HOME", "").strip() or "/opt/android-ndk") / "toolchains/llvm/prebuilt/linux-x86_64/bin")
NDK_CXX = str(NDK_BIN / "aarch64-linux-android35-clang++")
NDK_UNWIND_A = (Path(os.environ.get("ANDROID_NDK_HOME", "").strip() or "/opt/android-ndk") / "toolchains/llvm/prebuilt/linux-x86_64/lib/clang/21/lib/linux/aarch64/libunwind.a")

UNIOHOS_LLVM_BIN = (Path(os.environ.get("PAEONIA_LLVM_ROOT", "").strip() or "/opt/ohos-llvm") / "bin")
OHOS_CLANG = str(UNIOHOS_LLVM_BIN / "clang")
LLVM_READELF = str(UNIOHOS_LLVM_BIN / "llvm-readelf")
OHOS_INC = str(HOME_DIR / "uniohos-sdk/openharmony/native/sysroot/usr/include")
OHOS_ARCH_INC = f"{OHOS_INC}/aarch64-linux-ohos"
OHOS_LIBC = str(HOME_DIR / "uniohos-sdk/openharmony/native/sysroot/usr/lib/aarch64-linux-ohos/libc.so")
CLANG_INC = str((Path(os.environ.get("PAEONIA_LLVM_ROOT", "").strip() or "/opt/ohos-llvm") / "lib/clang/18/include"))

DET_ENV = {
    **os.environ,
    "LC_ALL": "C",
    "LANG": "C",
    "SOURCE_DATE_EPOCH": "1700000000",
    "ZERO_AR_DATE": "1",
    "PYTHONDONTWRITEBYTECODE": "1",
}


def safe_clean_dir(target: Path) -> None:
    if not target.exists():
        return
    for p in sorted(target.rglob("*"), reverse=True):
        if p.is_symlink() or p.is_file():
            p.unlink()
        elif p.is_dir():
            p.rmdir()
    target.rmdir()


def run(cmd: list[str], cwd: Path = SRC_PKG, env: dict | None = None, capture: bool = False) -> str:
    res = subprocess.run(cmd, cwd=str(cwd), env=env or DET_ENV, text=True,
                         capture_output=capture, check=False)
    if res.returncode != 0:
        if capture:
            sys.stderr.write(res.stdout + "\n" + res.stderr + "\n")
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}")
    return res.stdout if capture else ""


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        while True:
            b = f.read(65536)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def nm_defined(path: Path) -> set[str]:
    out = run(["nm", "-D", "--defined-only", str(path)], capture=True)
    return {l.split()[-1].split("@")[0] for l in out.splitlines() if l.strip()}


def nm_undef(path: Path) -> set[str]:
    out = run(["nm", "-Du", str(path)], capture=True)
    return {l.split()[-1].split("@")[0] for l in out.splitlines() if l.strip()}


def extract_readonly_donor_gles(build_dir: Path) -> tuple[Path, Path]:
    donor_dir = build_dir / "donor_gles"
    if donor_dir.exists():
        safe_clean_dir(donor_dir)
    donor_dir.mkdir(parents=True)
    v2_out = donor_dir / "libGLESv2_impl.so"
    v3_out = donor_dir / "libGLESv3_impl.so"
    if VENDOR_EROFS.exists():
        run([str(FSCK_EROFS), f"--extract={donor_dir}", "--overwrite", str(VENDOR_EROFS)], capture=True)
        src_v2 = donor_dir / "lib64/passthrough/libGLESv2_impl.so"
        src_v3 = donor_dir / "lib64/passthrough/libGLESv3_impl.so"
        shutil.copy2(src_v2, v2_out)
        shutil.copy2(src_v3, v3_out)
        for child in list(donor_dir.iterdir()):
            if child not in (v2_out, v3_out) and child.is_dir():
                safe_clean_dir(child)
            elif child not in (v2_out, v3_out) and child.is_file():
                child.unlink()
    else:
        cand_dirs: list[Path] = []
        env_donor = os.environ.get("DIJUN_DONOR_GLES_DIR", "").strip()
        if env_donor:
            cand_dirs.append(Path(env_donor))
        cand_dirs.extend([
            WS_ROOT / "local-build/w43-mali-hybris-dual-gpu-20261126/build/donor_gles",
            WS_ROOT / "local-build/w44-mali-gpu-p3-20261127/build/donor_gles",
            WS_ROOT / "local-build/w47-gpu-dpu-vpu-fix-20261127/gpu/build/donor_gles",
        ])
        found_dir: Path | None = None
        for cdir in cand_dirs:
            if (cdir / "libGLESv2_impl.so").is_file() and (cdir / "libGLESv3_impl.so").is_file():
                found_dir = cdir
                break
        if found_dir is None:
            raise FileNotFoundError(
                f"Neither VENDOR_EROFS ({VENDOR_EROFS}) nor any verified donor_gles directory exists"
            )
        shutil.copy2(found_dir / "libGLESv2_impl.so", v2_out)
        shutil.copy2(found_dir / "libGLESv3_impl.so", v3_out)
    h2 = sha256_file(v2_out)
    h3 = sha256_file(v3_out)
    if (os.environ.get("PAEONIA_SKIP_DONOR_SHA", "").strip() or os.environ.get("UNIOHOS_SKIP_DONOR_SHA", "").strip()) != "1":
        assert h2 == EXPECTED_GLESV2_SHA256, f"Unexpected libGLESv2_impl.so sha256: {h2} (set PAEONIA_SKIP_DONOR_SHA=1 for custom donor builds)"
        assert h3 == EXPECTED_GLESV3_SHA256, f"Unexpected libGLESv3_impl.so sha256: {h3} (set PAEONIA_SKIP_DONOR_SHA=1 for custom donor builds)"
    return v2_out, v3_out


def prepare_generated_sources(work_dir: Path) -> tuple[Path, Path, Path, Path]:
    build_dir = work_dir / "build"
    build_dir.mkdir(parents=True, exist_ok=True)

    donor_v2, donor_v3 = extract_readonly_donor_gles(build_dir)
    gles_inc = build_dir / "dijun_gles_syms.inc"
    gles_asm = build_dir / "dijun_gles_dual_entry_aarch64.S"
    run([
        "python3", "-B", str(SRC_PKG / "tools/gen_gles_dual_shim.py"),
        "--glesv2", str(donor_v2),
        "--glesv3", str(donor_v3),
        "--mali-so", str(MALI_SO),
        "--out-inc", str(gles_inc),
        "--out-asm", str(gles_asm),
    ])

    tramp_s = build_dir / "dijun_trampoline_pools_aarch64.S"
    run(["python3", "-B", str(SRC_PKG / "tools/gen_trampoline_pools.py"),
         "--out", str(tramp_s), "--bionic-slots", "4096", "--host-slots", "1024"])

    musl_syms = sorted(nm_defined(OHOS_MUSL))
    lines = [
        "#ifndef DIJUN_OHOS_MUSL_EXPORTS_H",
        "#define DIJUN_OHOS_MUSL_EXPORTS_H",
        "#include <stddef.h>",
        "static const char *const g_ohos_musl_exports[] = {",
    ]
    for s in musl_syms:
        lines.append(f'    "{s}",')
    lines.extend([
        "};",
        f"static const size_t g_ohos_musl_exports_count = {len(musl_syms)}U;",
        "#endif",
        "",
    ])
    (build_dir / "ohos_musl_exports.h").write_text("\n".join(lines), encoding="utf-8")

    unw_dir = build_dir / "unw_objs"
    if unw_dir.exists():
        safe_clean_dir(unw_dir)
    unw_dir.mkdir(parents=True)
    run(["llvm-ar", "x", str(NDK_UNWIND_A)], cwd=unw_dir)
    unw_syms = [
        "_Unwind_DeleteException", "_Unwind_GetIP", "_Unwind_GetLanguageSpecificData",
        "_Unwind_GetRegionStart", "_Unwind_RaiseException", "_Unwind_Resume",
        "_Unwind_SetGR", "_Unwind_SetIP",
    ]
    redef = unw_dir / "redef.txt"
    redef.write_text("\n".join(f"{s} __dijun_raw{s}" for s in unw_syms) + "\n", encoding="utf-8")
    objs = sorted(unw_dir.glob("*.o"))
    for o in objs:
        run(["llvm-objcopy", f"--redefine-syms={redef}", str(o)], cwd=unw_dir)
    redef_a = build_dir / "libunwind_redef.a"
    if redef_a.exists():
        redef_a.unlink()
    run(["llvm-ar", "rcsD", str(redef_a)] + [str(o) for o in objs], cwd=unw_dir)
    return tramp_s, gles_asm, donor_v2, donor_v3


def build_round(work_dir: Path, round_dir: Path, tramp_s: Path, gles_asm: Path) -> dict[str, Path]:
    if round_dir.exists():
        safe_clean_dir(round_dir)
    round_dir.mkdir(parents=True)
    obj_dir = round_dir / "obj"
    obj_dir.mkdir()
    build_dir = work_dir / "build"

    prefix_maps = [
        f"-fdebug-prefix-map={round_dir}=/r",
        f"-ffile-prefix-map={round_dir}=/r",
        f"-fdebug-prefix-map={work_dir}=/w",
        f"-ffile-prefix-map={work_dir}=/w",
        f"-fdebug-prefix-map={SRC_PKG}=.",
        f"-ffile-prefix-map={SRC_PKG}=.",
        f"-fdebug-prefix-map={HOME_DIR}=/build",
        f"-ffile-prefix-map={HOME_DIR}=/build",
    ]

    # Target 1: libdijun_mali_bionic_shim.so (NDK r30 API 35)
    shim_so = round_dir / "libdijun_mali_bionic_shim.so"
    run([
        NDK_CXX, "-shared", "-fPIC", "-O2", "-std=c++17", "-mbranch-protection=standard",
        *prefix_maps,
        "-I", str(SRC_PKG / "include/ndk_std1"),
        "-I", str(SRC_PKG / "include"),
        "-nostdlib++",
        str(SRC_PKG / "src/bridge/dijun_mali_bionic_shim.cpp"),
        str(OS4_LIBCPP),
        "-Wl,--whole-archive", str(build_dir / "libunwind_redef.a"), "-Wl,--no-whole-archive",
        "-Wl,-soname,libdijun_mali_bionic_shim.so", "-Wl,--build-id=none",
        "-o", str(shim_so),
    ])

    ohos_cflags = [
        "--target=aarch64-linux-ohos", "-O2", "-fPIC", "-fno-plt",
        "-mbranch-protection=standard", "-fno-emulated-tls", "-fno-stack-protector",
        "-nostdinc",
        "-isystem", OHOS_ARCH_INC,
        "-isystem", OHOS_INC,
        "-isystem", CLANG_INC,
        "-I", str(SRC_PKG / "include"),
        "-I", str(build_dir),
        "-Wall", "-Wextra", "-Werror=implicit-function-declaration",
        *prefix_maps,
    ]
    ohos_ldflags = [
        "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib",
        "-Wl,--build-id=none", "-Wl,-z,relro", "-Wl,-z,now",
    ]

    # Target 2: libdijun_mali_hybris.so
    hybris_srcs = [
        SRC_PKG / "src/loader/dijun_tcb.c",
        SRC_PKG / "src/loader/dijun_tlsdesc_aarch64.S",
        SRC_PKG / "src/loader/dijun_tcb_trampoline_aarch64.S",
        tramp_s,
        SRC_PKG / "src/loader/dijun_bionic_loader.c",
        SRC_PKG / "src/bridge/dijun_bionic_libc_bridge.c",
        SRC_PKG / "src/bridge/dijun_ohos_wsi_bridge.c",
        SRC_PKG / "src/bridge/dijun_aimapper_v5.c",
        SRC_PKG / "src/router/dijun_mali_trace.c",
        SRC_PKG / "src/router/dijun_gpu_router.c",
        SRC_PKG / "src/router/dijun_mali_runtime.c",
        SRC_PKG / "src/router/dijun_gles_dual_router.c",
    ]
    hybris_objs = []
    for s in hybris_srcs:
        o = obj_dir / (s.stem + ".o")
        run([OHOS_CLANG, *ohos_cflags, "-c", str(s), "-o", str(o)])
        hybris_objs.append(str(o))

    hybris_so = round_dir / "libdijun_mali_hybris.so"
    run([
        OHOS_CLANG, *ohos_ldflags, "-shared",
        *hybris_objs, OHOS_LIBC,
        "-Wl,-soname,libdijun_mali_hybris.so",
        "-o", str(hybris_so),
    ])

    def link_ohos_client(src: Path, out_name: str, soname: str | None,
                         is_exe: bool = False, extra_defs: list[str] | None = None,
                         extra_srcs: list[Path] | None = None,
                         link_hybris: bool = True) -> Path:
        stem_tag = out_name.replace(".", "_")
        all_srcs = [src] + (list(extra_srcs) if extra_srcs else [])
        cflags = list(ohos_cflags)
        if extra_defs:
            cflags.extend(extra_defs)
        if is_exe:
            cflags = [c if c != "-fPIC" else "-fPIE" for c in cflags]
        objs = []
        for idx, sp in enumerate(all_srcs):
            o = obj_dir / f"{stem_tag}_{idx}.o"
            run([OHOS_CLANG, *cflags, "-c", str(sp), "-o", str(o)])
            objs.append(str(o))
        out_p = round_dir / out_name
        cmd = [OHOS_CLANG, *ohos_ldflags]
        if is_exe:
            crt1_o = obj_dir / "dijun_ohos_crt1.o"
            crt_cflags = [c if c != "-fPIC" else "-fPIE" for c in ohos_cflags]
            run([OHOS_CLANG, *crt_cflags, "-c", str(SRC_PKG / "src/router/dijun_ohos_crt1.c"), "-o", str(crt1_o)])
            if link_hybris:
                cmd.extend(["-pie", str(crt1_o), *objs, str(hybris_so),
                            OHOS_LIBC, f"-Wl,-rpath,{P3_OHOS_RPATH}", "-o", str(out_p)])
            else:
                cmd.extend(["-pie", str(crt1_o), *objs, OHOS_LIBC, "-o", str(out_p)])
        else:
            if link_hybris:
                cmd.extend(["-shared", *objs, str(hybris_so),
                            OHOS_LIBC, f"-Wl,-soname,{soname}", f"-Wl,-rpath,{P3_OHOS_RPATH}", "-o", str(out_p)])
            else:
                cmd.extend(["-shared", *objs,
                            OHOS_LIBC, f"-Wl,-soname,{soname}", f"-Wl,-rpath,{P3_OHOS_RPATH}", "-o", str(out_p)])
        run(cmd)
        return out_p

    egl_so = link_ohos_client(
        SRC_PKG / "src/router/dijun_egl_dual_impl.c", "libEGL_dijun_dual.so", "libEGL_impl.so",
        extra_defs=["-DDIJUN_LAZY_HYBRIS_DLOPEN=1"], link_hybris=False,
    )
    glesv2_so = link_ohos_client(
        gles_asm, "libGLESv2_dijun_dual.so", "libGLESv2_impl.so",
        extra_defs=["-DDIJUN_GLES_VER=2", "-DDIJUN_LAZY_HYBRIS_DLOPEN=1"],
        extra_srcs=[SRC_PKG / "src/router/dijun_gles_lazy_loader.c"], link_hybris=False,
    )
    glesv3_so = link_ohos_client(
        gles_asm, "libGLESv3_dijun_dual.so", "libGLESv3_impl.so",
        extra_defs=["-DDIJUN_GLES_VER=3", "-DDIJUN_LAZY_HYBRIS_DLOPEN=1"],
        extra_srcs=[SRC_PKG / "src/router/dijun_gles_lazy_loader.c"], link_hybris=False,
    )
    vk_so = link_ohos_client(
        SRC_PKG / "src/router/dijun_vk_dual_icd.c", "libvulkan_dijun_dual.so", "libvulkan_panfrost.so",
        extra_defs=["-DDIJUN_LAZY_HYBRIS_DLOPEN=1", "-DDIJUN_PRODUCTION_BUILD=1", "-fvisibility=hidden"],
        link_hybris=False,
    )
    probe_exe = link_ohos_client(SRC_PKG / "src/router/dijun_mali_dual_probe.c", "dijun_mali_dual_probe", None, is_exe=True)
    p2c_probe_exe = link_ohos_client(SRC_PKG / "src/router/dijun_mali_p2c_probe.c", "dijun_mali_p2c_probe", None, is_exe=True)
    p3_probe_exe = link_ohos_client(
        SRC_PKG / "src/router/dijun_mali_p3_dlopen_probe.c",
        "dijun_mali_p3_dlopen_probe",
        None,
        is_exe=True,
        link_hybris=False,
    )

    return {
        "libdijun_mali_bionic_shim.so": shim_so,
        "libdijun_mali_hybris.so": hybris_so,
        "libEGL_dijun_dual.so": egl_so,
        "libGLESv2_dijun_dual.so": glesv2_so,
        "libGLESv3_dijun_dual.so": glesv3_so,
        "libvulkan_dijun_dual.so": vk_so,
        "dijun_mali_dual_probe": probe_exe,
        "dijun_mali_p2c_probe": p2c_probe_exe,
        "dijun_mali_p3_dlopen_probe": p3_probe_exe,
    }


def check_ohos_elf_gates(artifacts: dict[str, Path], donor_v2: Path, donor_v3: Path) -> dict:
    report = {}
    ohos_targets = [
        "libdijun_mali_hybris.so",
        "libEGL_dijun_dual.so",
        "libGLESv2_dijun_dual.so",
        "libGLESv3_dijun_dual.so",
        "libvulkan_dijun_dual.so",
        "dijun_mali_dual_probe",
        "dijun_mali_p2c_probe",
        "dijun_mali_p3_dlopen_probe",
    ]
    rpath_required_targets = {
        "libEGL_dijun_dual.so",
        "libGLESv2_dijun_dual.so",
        "libGLESv3_dijun_dual.so",
        "libvulkan_dijun_dual.so",
        "dijun_mali_dual_probe",
        "dijun_mali_p2c_probe",
    }
    no_hybris_needed_targets = {
        "libEGL_dijun_dual.so",
        "libGLESv2_dijun_dual.so",
        "libGLESv3_dijun_dual.so",
        "libvulkan_dijun_dual.so",
        "dijun_mali_p3_dlopen_probe",
    }
    expected_sonames = {
        "libdijun_mali_hybris.so": "libdijun_mali_hybris.so",
        "libEGL_dijun_dual.so": "libEGL_impl.so",
        "libGLESv2_dijun_dual.so": "libGLESv2_impl.so",
        "libGLESv3_dijun_dual.so": "libGLESv3_impl.so",
        "libvulkan_dijun_dual.so": "libvulkan_panfrost.so",
    }
    forbidden_needed = {"libc.so.6", "libdl.so.2", "libpthread.so.0", "liblog.so", "libstdc++.so.6", "libgcc_s.so.1"}
    forbidden_exact = {"__errno", "__sF", "fchmod", "abort"}
    forbidden_pfx = ("__android", "__sF", "fchmod", "abort")
    ohos_libc_defs = nm_defined(Path(OHOS_LIBC))
    hybris_defs = nm_defined(artifacts["libdijun_mali_hybris.so"])

    for nm_k in ohos_targets:
        p = artifacts[nm_k]
        notes = run(["readelf", "-n", str(p)], capture=True)
        has_bti = "BTI" in notes
        has_pac = "PAC" in notes

        dyn = run(["readelf", "-d", str(p)], capture=True)
        llvm_dyn = run([LLVM_READELF, "-d", str(p)], capture=True)
        rels = run(["readelf", "-W", "-r", str(p)], capture=True)
        pac_plt = dyn.count("AARCH64_PAC_PLT") + rels.count("PAC_PLT")
        textrel = dyn.count("TEXTREL")

        soname = ""
        runpath = ""
        needed = []
        for l in llvm_dyn.splitlines():
            m_so = re.search(r"\(SONAME\)\s+Library soname:\s+\[([^\]]+)\]", l)
            if m_so:
                soname = m_so.group(1)
            m_rp = re.search(r"\(RUNPATH\)\s+Library runpath:\s+\[([^\]]+)\]", l)
            if m_rp:
                runpath = m_rp.group(1)
            m = re.search(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", l)
            if m:
                needed.append(m.group(1))
        bad_needed = [n for n in needed if n in forbidden_needed]

        if nm_k in rpath_required_targets:
            rp_entries = runpath.split(":") if runpath else []
            assert "/data/vendor" not in runpath, (
                f"{nm_k}: RUNPATH MUST NOT contain /data/vendor (BUG-GFX-00 gate): {runpath!r}"
            )
            assert "/vendor/lib64" in rp_entries and "/vendor/lib64/mali_hybris" in rp_entries, (
                f"{nm_k}: RUNPATH missing /vendor/lib64 entries: {runpath!r}"
            )
            assert "/system/lib64/chipset-sdk-sp" in rp_entries, (
                f"{nm_k}: RUNPATH missing OHOS /system/lib64/chipset-sdk-sp: {runpath!r}"
            )
            assert rp_entries.index("/system/lib64/chipset-sdk-sp") < rp_entries.index("/vendor/lib64/mali_hybris"), (
                f"{nm_k}: OHOS chipset-sdk-sp MUST precede mali_hybris in RUNPATH: {runpath!r}"
            )
            assert rp_entries.index("/system/lib64/chipset-sdk-sp") < rp_entries.index("$ORIGIN"), (
                f"{nm_k}: OHOS chipset-sdk-sp MUST precede $ORIGIN in RUNPATH: {runpath!r}"
            )
            assert runpath == P3_OHOS_RPATH, f"{nm_k}: unexpected RUNPATH={runpath!r} != {P3_OHOS_RPATH!r}"
        elif nm_k == "dijun_mali_p3_dlopen_probe":
            assert runpath == "", f"{nm_k}: pure dlopen probe must have empty RUNPATH, got {runpath!r}"

        if nm_k in no_hybris_needed_targets:
            assert "libdijun_mali_hybris.so" not in needed, (
                f"{nm_k}: MUST NOT carry hard DT_NEEDED libdijun_mali_hybris.so (isolated_gpu gate)! DT_NEEDED={needed}"
            )
            assert needed == ["libc.so"], f"{nm_k}: expected zero-hybris DT_NEEDED=['libc.so'], got {needed}"

        if nm_k in expected_sonames:
            assert soname == expected_sonames[nm_k], (
                f"{nm_k}: wrong DT_SONAME={soname!r} != {expected_sonames[nm_k]!r}"
            )

        ph = run(["readelf", "-W", "-l", str(p)], capture=True)
        rwx = sum(1 for l in ph.splitlines() if "LOAD " in l and " RWE " in l)
        relro = "GNU_RELRO" in ph and ("BIND_NOW" in dyn or "(NOW)" in dyn)

        dis = run(["llvm-objdump", "-d", str(p)], capture=True)
        autia1716 = len(re.findall(r"\bautia1716\b", dis))
        tprel = len(re.findall(r"R_AARCH64_TLS_TPREL|TPREL", rels))
        tlsdesc = len(re.findall(r"R_AARCH64_TLSDESC|TLSDESC", rels))
        home_path_leaks = p.read_bytes().count(str(HOME_DIR).encode("utf-8"))
        mirror_env_leaks = p.read_bytes().count(b"DIJUN_GPU_CONF_MIRROR")

        defs = nm_defined(p)
        unds = nm_undef(p)
        emutls = sum(1 for s in (defs | unds) if "emutls" in s)
        bad_und = sorted(s for s in unds if s in forbidden_exact or any(s.startswith(px) for px in forbidden_pfx))

        allowed_host_defs = (
            ohos_libc_defs
            if (nm_k == "libdijun_mali_hybris.so" or nm_k in no_hybris_needed_targets)
            else (ohos_libc_defs | hybris_defs)
        )
        unres_ohos = sorted(s for s in unds if s not in allowed_host_defs)
        assert not unres_ohos, f"{nm_k}: unresolved OHOS UND={unres_ohos}"
        assert has_bti and has_pac, f"{nm_k}: missing BTI/PAC property"
        assert relro, f"{nm_k}: missing FULL RELRO"
        assert pac_plt == 0, f"{nm_k}: PAC_PLT={pac_plt}"
        assert textrel == 0, f"{nm_k}: TEXTREL={textrel}"
        assert rwx == 0, f"{nm_k}: RWX PT_LOAD={rwx}"
        assert not bad_needed, f"{nm_k}: forbidden DT_NEEDED={bad_needed}"
        assert autia1716 == 0, f"{nm_k}: autia1716={autia1716}"
        assert tprel == 0, f"{nm_k}: TPREL={tprel}"
        assert tlsdesc == 0, f"{nm_k}: TLSDESC={tlsdesc}"
        assert home_path_leaks == 0, f"{nm_k}: home_path_leaks={home_path_leaks}"
        assert mirror_env_leaks == 0, f"{nm_k}: DIJUN_GPU_CONF_MIRROR leaked in prod ELF ({mirror_env_leaks})"
        assert emutls == 0, f"{nm_k}: emutls={emutls}"
        assert not bad_und, f"{nm_k}: forbidden UND={bad_und}"

        entry = {
            "size": p.stat().st_size,
            "sha256": sha256_file(p),
            "soname": soname,
            "runpath": runpath,
            "bti": has_bti,
            "pac": has_pac,
            "full_relro": relro,
            "pac_plt": pac_plt,
            "autia1716": autia1716,
            "tprel": tprel,
            "tlsdesc": tlsdesc,
            "home_path_leaks": home_path_leaks,
            "mirror_env_leaks": mirror_env_leaks,
            "emutls": emutls,
            "rwx": rwx,
            "textrel": textrel,
            "needed": needed,
            "bad_und": bad_und,
        }

        if nm_k == "libdijun_mali_hybris.so":
            tramp_lines = [l for l in dis.splitlines() if re.search(r"<dijun_tramp_(bionic|host)_\d+>:", l)]
            bti_ok = 0
            all_lines = dis.splitlines()
            idx_map = {l: idx for idx, l in enumerate(all_lines)}
            for tl in tramp_lines:
                idx = idx_map[tl]
                if idx + 1 < len(all_lines) and "bti\tc" in all_lines[idx + 1]:
                    bti_ok += 1
            assert len(tramp_lines) == 5120 and bti_ok == 5120, (
                f"trampoline BTI gate failed: {bti_ok}/{len(tramp_lines)}"
            )
            entry["trampoline_bti_c_slots"] = f"{bti_ok}/{len(tramp_lines)}"

            # R3.1-C mechanical asm invariants on libdijun_mali_hybris.so:
            # 1) dijun_kernel_sig_tramp MUST have zero external `bl` instructions (only `blr` to host handler).
            # 2) dijun_tramp_host_dispatch MUST start with `bti c`, use `ldar` on target table, and keep zero SP delta.
            # 3) dijun_tramp_bionic_dispatch MUST start with `bti c` and use `ldar` on target table.
            def extract_fn_disasm(fn_name: str) -> list[str]:
                hdr = f"<{fn_name}>:"
                out_l: list[str] = []
                in_fn = False
                for ln in all_lines:
                    if hdr in ln:
                        in_fn = True
                        continue
                    if in_fn:
                        if not ln.strip() or (ln.endswith(">:") and "<" in ln):
                            break
                        out_l.append(ln)
                return out_l

            sig_tramp_insns = extract_fn_disasm("dijun_kernel_sig_tramp")
            assert sig_tramp_insns, "dijun_kernel_sig_tramp missing from disassembly"
            sig_tramp_ext_bl = [l for l in sig_tramp_insns if re.search(r"\bbl\s+", l)]
            assert not sig_tramp_ext_bl, (
                f"dijun_kernel_sig_tramp MUST have 0 external bl calls, found: {sig_tramp_ext_bl}"
            )

            host_disp_insns = extract_fn_disasm("dijun_tramp_host_dispatch")
            assert host_disp_insns and "bti\tc" in host_disp_insns[0], "dijun_tramp_host_dispatch missing bti c"
            assert any("\tldar\t" in l or " ldar " in l for l in host_disp_insns[:10]), (
                "dijun_tramp_host_dispatch missing ldar acquire load on target table"
            )
            host_sp_mod = [l for l in host_disp_insns if re.search(r"\b(sub|add)\s+sp,", l)]
            assert not host_sp_mod, (
                f"dijun_tramp_host_dispatch MUST preserve zero SP delta, found: {host_sp_mod}"
            )

            bionic_disp_insns = extract_fn_disasm("dijun_tramp_bionic_dispatch")
            assert bionic_disp_insns and "bti\tc" in bionic_disp_insns[0], "dijun_tramp_bionic_dispatch missing bti c"
            assert any("\tldar\t" in l or " ldar " in l for l in bionic_disp_insns[:35]), (
                "dijun_tramp_bionic_dispatch missing ldar acquire load on target table"
            )

            entry["kernel_sig_tramp_external_bl"] = 0
            entry["host_dispatch_zero_sp_delta"] = True
            entry["host_dispatch_ldar_acquire"] = True

        if nm_k in ("libGLESv2_dijun_dual.so", "libGLESv3_dijun_dual.so"):
            exp_so = "libGLESv2_impl.so" if "v2" in nm_k else "libGLESv3_impl.so"
            assert soname == exp_so, f"{nm_k}: wrong DT_SONAME={soname} != {exp_so}"
            all_lines = dis.splitlines()
            idx_map = {l: idx for idx, l in enumerate(all_lines)}
            gl_hdrs = [l for l in all_lines if re.search(r"<gl[A-Za-z0-9_]+>:", l)]
            gl_bti = sum(1 for hl in gl_hdrs if idx_map[hl] + 1 < len(all_lines) and "bti\tc" in all_lines[idx_map[hl] + 1])
            assert len(gl_hdrs) == 358 and gl_bti == 358, f"{nm_k}: GLES bti c gate {gl_bti}/{len(gl_hdrs)}"
            entry["gles_bti_c_entrypoints"] = f"{gl_bti}/{len(gl_hdrs)}"

        report[nm_k] = entry

    shim_p = artifacts["libdijun_mali_bionic_shim.so"]
    shim_def = nm_defined(shim_p)
    shim_notes = run(["readelf", "-n", str(shim_p)], capture=True)
    shim_ph = run(["readelf", "-W", "-l", str(shim_p)], capture=True)
    shim_dyn = run(["readelf", "-d", str(shim_p)], capture=True)
    shim_rels = run(["readelf", "-W", "-r", str(shim_p)], capture=True)
    shim_tprel = len(re.findall(r"R_AARCH64_TLS_TPREL|TPREL", shim_rels))
    shim_tlsdesc = len(re.findall(r"R_AARCH64_TLSDESC|TLSDESC", shim_rels))
    shim_home_leaks = shim_p.read_bytes().count(str(HOME_DIR).encode("utf-8"))
    assert "BTI" in shim_notes and "PAC" in shim_notes, "bionic_shim missing BTI/PAC"
    assert "TEXTREL" not in shim_dyn, "bionic_shim has TEXTREL"
    assert sum(1 for l in shim_ph.splitlines() if "LOAD " in l and " RWE " in l) == 0, "bionic_shim RWX"
    assert shim_tprel == 0, f"bionic_shim TPREL={shim_tprel}"
    assert shim_tlsdesc == 0, f"bionic_shim TLSDESC={shim_tlsdesc}"
    assert shim_home_leaks == 0, f"bionic_shim home_path_leaks={shim_home_leaks}"

    mali_cpp_und = {s for s in nm_undef(MALI_SO) if ("android" in s or "aidl" in s) and (s.startswith("_ZN") or s.startswith("_ZNK"))}
    assert mali_cpp_und.issubset(shim_def), f"Missing Mali C++: {sorted(mali_cpp_und - shim_def)}"
    unw_want = {"_Unwind_DeleteException", "_Unwind_GetIP", "_Unwind_GetLanguageSpecificData",
                "_Unwind_GetRegionStart", "_Unwind_RaiseException", "_Unwind_Resume", "_Unwind_SetGR", "_Unwind_SetIP"}
    assert unw_want.issubset(shim_def), f"Missing Unwind: {sorted(unw_want - shim_def)}"

    egl_want = nm_defined(W43_EGL)
    egl_have = nm_defined(artifacts["libEGL_dijun_dual.so"])
    assert egl_want.issubset(egl_have), f"Missing EGL exports: {sorted(egl_want - egl_have)}"
    for req_egl_sym in (
        "eglGetPlatformDisplayEXT",
        "eglGetPlatformDisplay",
        "eglGetDisplay",
        "eglCreatePlatformWindowSurface",
        "eglQueryString",
        "eglGetProcAddress",
        "eglSetBlobCacheFuncsANDROID",
    ):
        assert req_egl_sym in egl_have, f"libEGL_dijun_dual.so missing {req_egl_sym} export"

    gles2_want = nm_defined(donor_v2)
    gles2_have = nm_defined(artifacts["libGLESv2_dijun_dual.so"])
    assert gles2_want == gles2_have and len(gles2_want) == 358

    gles3_want = nm_defined(donor_v3)
    gles3_have = nm_defined(artifacts["libGLESv3_dijun_dual.so"])
    assert gles3_want == gles3_have and len(gles3_want) == 358

    vk_want = nm_defined(W43_VK)
    vk_have = nm_defined(artifacts["libvulkan_dijun_dual.so"])
    vk_icd_req = {"vk_icdGetInstanceProcAddr", "vk_icdNegotiateLoaderICDInterfaceVersion", "vk_icdGetPhysicalDeviceProcAddr"}
    vk_leaked_test = sorted(s for s in vk_have if "test" in s.lower())
    assert not vk_leaked_test, f"libvulkan_dijun_dual.so leaked test symbols: {vk_leaked_test}"
    assert vk_have == vk_icd_req, f"libvulkan_dijun_dual.so unexpected exports: {sorted(vk_have)}"
    assert vk_icd_req.issubset(vk_have) and vk_want.issubset(vk_have)

    report["libdijun_mali_bionic_shim.so"] = {
        "size": shim_p.stat().st_size,
        "sha256": sha256_file(shim_p),
        "bti": True,
        "pac": True,
        "textrel": 0,
        "rwx": 0,
        "tprel": shim_tprel,
        "tlsdesc": shim_tlsdesc,
        "home_path_leaks": shim_home_leaks,
        "mali_cpp_match": f"{len(mali_cpp_und & shim_def)}/{len(mali_cpp_und)}",
        "unwind_match": f"{len(unw_want & shim_def)}/{len(unw_want)}",
    }
    report["parity_gates"] = {
        "egl_w43_exports": f"{len(egl_want & egl_have)}/{len(egl_want)}",
        "glesv2_w43_exports": f"{len(gles2_want & gles2_have)}/{len(gles2_want)}",
        "glesv3_w43_exports": f"{len(gles3_want & gles3_have)}/{len(gles3_want)}",
        "vulkan_icd_exports": f"{len(vk_want & vk_have)}/{len(vk_want)}",
        "vulkan_icd_defined_exports": sorted(vk_have),
        "vulkan_icd_leaked_test_syms": vk_leaked_test,
    }
    return report


def run_host_tests(work_dir: Path, out_dir: Path) -> dict:
    build_dir = work_dir / "build"
    host_bin = build_dir / "host_tests"
    if host_bin.exists():
        safe_clean_dir(host_bin)
    host_bin.mkdir(parents=True)

    # 1. test_real_mali_elf_closure (ASan+UBSan+LSan)
    closure_exe = host_bin / "test_real_mali_elf_closure"
    run([
        "clang", "-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
        "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
        str(SRC_PKG / "tests/test_real_mali_elf_closure.c"),
        str(SRC_PKG / "src/loader/dijun_bionic_loader.c"),
        str(SRC_PKG / "src/loader/dijun_tcb.c"),
        str(SRC_PKG / "src/bridge/dijun_bionic_libc_bridge.c"),
        str(SRC_PKG / "src/bridge/dijun_ohos_wsi_bridge.c"),
        str(SRC_PKG / "src/bridge/dijun_aimapper_v5.c"),
        str(SRC_PKG / "src/router/dijun_mali_trace.c"),
        "-lpthread", "-ldl", "-o", str(closure_exe),
    ])
    cl_out = run([
        str(closure_exe),
        str(OS4_LIBZ), str(OS4_LIBCPP),
        str(out_dir / "libdijun_mali_bionic_shim.so"),
        str(MALI_SO),
    ], capture=True)
    assert "TEST_REAL_MALI_ELF_CLOSURE=PASS" in cl_out, cl_out

    # 2. test_hybris_bridge_suite under Normal + ASan+UBSan+LSan + TSan
    suite_srcs = [
        str(SRC_PKG / "tests/test_hybris_bridge_suite.c"),
        str(SRC_PKG / "src/loader/dijun_tcb.c"),
        str(SRC_PKG / "src/loader/dijun_bionic_loader.c"),
        str(SRC_PKG / "src/bridge/dijun_bionic_libc_bridge.c"),
        str(SRC_PKG / "src/bridge/dijun_ohos_wsi_bridge.c"),
        str(SRC_PKG / "src/bridge/dijun_aimapper_v5.c"),
        str(SRC_PKG / "src/router/dijun_gpu_router.c"),
        str(SRC_PKG / "src/router/dijun_mali_runtime.c"),
        str(SRC_PKG / "src/router/dijun_gles_dual_router.c"),
        str(SRC_PKG / "src/router/dijun_egl_dual_impl.c"),
        str(SRC_PKG / "src/router/dijun_vk_dual_icd.c"),
        str(SRC_PKG / "src/router/dijun_mali_trace.c"),
    ]

    def build_host_suite(exe_out: Path, san_flag: str | None) -> None:
        san_args = [san_flag] if san_flag else []
        sub_objs = []
        for idx, csrc in enumerate(suite_srcs):
            co = host_bin / f"{exe_out.name}_{idx}.o"
            run([
                "clang", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
                "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
                "-c", csrc, "-o", str(co),
            ])
            sub_objs.append(str(co))
        shim_o = host_bin / f"{exe_out.name}_bionic_shim.o"
        run([
            "clang++", "-std=c++17", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
            "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
            "-c", str(SRC_PKG / "src/bridge/dijun_mali_bionic_shim.cpp"), "-o", str(shim_o),
        ])
        sub_objs.append(str(shim_o))
        run([
            "clang++", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
            *sub_objs, "-lpthread", "-ldl", "-o", str(exe_out),
        ])

    norm_exe = host_bin / "test_hybris_normal"
    build_host_suite(norm_exe, None)
    norm_out = run([str(norm_exe)], capture=True)
    assert "TEST_HYBRIS_BRIDGE_SUITE=PASS" in norm_out, norm_out
    assert "[OK] test_w48_p1_p3_p4_p6a_regressions" in norm_out, norm_out

    asan_exe = host_bin / "test_hybris_asan"
    build_host_suite(asan_exe, "-fsanitize=address,undefined")
    asan_out = run([str(asan_exe)], capture=True)
    assert "TEST_HYBRIS_BRIDGE_SUITE=PASS" in asan_out, asan_out
    assert "[OK] test_w48_p1_p3_p4_p6a_regressions" in asan_out, asan_out

    tsan_exe = host_bin / "test_hybris_tsan"
    build_host_suite(tsan_exe, "-fsanitize=thread")
    tsan_out = run([str(tsan_exe)], capture=True)
    assert "TEST_HYBRIS_BRIDGE_SUITE=PASS" in tsan_out, tsan_out
    assert "[OK] test_w48_p1_p3_p4_p6a_regressions" in tsan_out, tsan_out

    # 3. Stage P3 + W48-P1 isolated_gpu lazy-dlopen passthrough & /vendor/lib64 load test (Normal + ASan + TSan)
    iso_dir = host_bin / "iso_gpu"
    iso_dir.mkdir(parents=True, exist_ok=True)
    mock_egl_c = iso_dir / "mock_panvk_egl.c"
    mock_egl_c.write_text(
        '#include <stdint.h>\n'
        'void *eglGetDisplay(void *nd) { (void)nd; return (void *)(uintptr_t)0x45474C01ULL; }\n'
        'unsigned int eglInitialize(void *d, int32_t *maj, int32_t *min) {\n'
        '    if (d != (void *)(uintptr_t)0x45474C01ULL) return 0U;\n'
        '    if (maj) *maj = 1; if (min) *min = 5; return 1U;\n'
        '}\n'
        'const char *eglQueryString(void *d, int32_t nm) {\n'
        '    (void)d; return (nm == 0x3053) ? "Mesa Project (PanVK Mock)" : "";\n'
        '}\n'
        'unsigned int eglTerminate(void *d) { return d == (void *)(uintptr_t)0x45474C01ULL ? 1U : 0U; }\n',
        encoding="utf-8",
    )
    mock_gles_c = iso_dir / "mock_panvk_glesv2.c"
    mock_gles_c.write_text(
        'const unsigned char *glGetString(unsigned int nm) {\n'
        '    return (nm == 0x1F01U) ? (const unsigned char *)"zink Vulkan (PanVK Mock)" : (const unsigned char *)"";\n'
        '}\n'
        'void glClear(unsigned int mask) { (void)mask; }\n',
        encoding="utf-8",
    )
    mock_vk_c = iso_dir / "mock_panvk_vk.c"
    mock_vk_c.write_text(
        '#include <stdint.h>\n#include <string.h>\n'
        'typedef void *(*pfn_vk_void)(void);\n'
        'static int mock_vk_ci(void) { return 0x50414E56; }\n'
        'static int mock_vk_pd(void) { return 0x4D433136; }\n'
        'static int32_t mock_vk_su(void *dev, int32_t fmt, uint32_t u, uint64_t *out_u) {\n'
        '    (void)dev; (void)fmt; (void)u;\n'
        '    if (out_u) *out_u = 0x6ULL;\n'
        '    return 0;\n'
        '}\n'
        'static pfn_vk_void mock_vk_gdpa(void *dev, const char *nm) {\n'
        '    (void)dev;\n'
        '    if (nm && strcmp(nm, "vkGetSwapchainGrallocUsageOHOS") == 0) return (pfn_vk_void)(void *)mock_vk_su;\n'
        '    return (pfn_vk_void)0;\n'
        '}\n'
        'int32_t vk_icdNegotiateLoaderICDInterfaceVersion(uint32_t *ver) {\n'
        '    if (ver && *ver > 5U) *ver = 5U; return 0;\n'
        '}\n'
        'pfn_vk_void vk_icdGetInstanceProcAddr(void *inst, const char *nm) {\n'
        '    (void)inst;\n'
        '    if (nm && strcmp(nm, "vkCreateInstance") == 0) return (pfn_vk_void)(void *)mock_vk_ci;\n'
        '    if (nm && strcmp(nm, "vkGetDeviceProcAddr") == 0) return (pfn_vk_void)(void *)mock_vk_gdpa;\n'
        '    if (nm && strcmp(nm, "vkGetSwapchainGrallocUsageOHOS") == 0) return (pfn_vk_void)(void *)mock_vk_su;\n'
        '    return (pfn_vk_void)0;\n'
        '}\n'
        'pfn_vk_void vk_icdGetPhysicalDeviceProcAddr(void *inst, const char *nm) {\n'
        '    (void)inst;\n'
        '    if (nm && strcmp(nm, "vkGetPhysicalDeviceProperties") == 0) return (pfn_vk_void)(void *)mock_vk_pd;\n'
        '    return (pfn_vk_void)0;\n'
        '}\n',
        encoding="utf-8",
    )

    def run_isolated_gpu_variant(tag: str, san_flag: str | None) -> list[str]:
        vdir = iso_dir / tag
        sb_dir = vdir / "dev_dijun_gpu_fb"
        sb_dir.mkdir(parents=True, exist_ok=True)
        san_args = [san_flag] if san_flag else []
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args, str(mock_egl_c),
             "-o", str(sb_dir / "libEGL_panvk_fallback.so")])
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args, str(mock_gles_c),
             "-o", str(sb_dir / "libGLESv2_panvk_fallback.so")])
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args, str(mock_vk_c),
             "-o", str(sb_dir / "libvulkan_panfrost_fallback.so")])
        host_hybris = vdir / "host_libdijun_mali_hybris.so"
        host_hybris_testenv = vdir / "host_libdijun_mali_hybris_testenv.so"
        hyb_srcs = [
            str(SRC_PKG / "src/loader/dijun_tcb.c"),
            str(SRC_PKG / "src/loader/dijun_bionic_loader.c"),
            str(SRC_PKG / "src/bridge/dijun_bionic_libc_bridge.c"),
            str(SRC_PKG / "src/bridge/dijun_ohos_wsi_bridge.c"),
            str(SRC_PKG / "src/bridge/dijun_aimapper_v5.c"),
            str(SRC_PKG / "src/router/dijun_gpu_router.c"),
            str(SRC_PKG / "src/router/dijun_mali_runtime.c"),
            str(SRC_PKG / "src/router/dijun_gles_dual_router.c"),
            str(SRC_PKG / "src/router/dijun_mali_trace.c"),
        ]
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args,
             "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
             *hyb_srcs, "-ldl", "-lpthread", "-o", str(host_hybris)])
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args,
             "-DDIJUN_ROUTER_ENABLE_TEST_MIRROR_ENV=1",
             "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
             *hyb_srcs, "-ldl", "-lpthread", "-o", str(host_hybris_testenv)])
        host_egl = vdir / "host_libEGL_dijun_dual.so"
        host_gles = vdir / "host_libGLESv2_dijun_dual.so"
        host_gles3 = vdir / "host_libGLESv3_dijun_dual.so"
        host_vk = vdir / "host_libvulkan_dijun_dual.so"
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args, "-DDIJUN_LAZY_HYBRIS_DLOPEN=1",
             "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
             str(SRC_PKG / "src/router/dijun_egl_dual_impl.c"), "-ldl", "-lpthread", "-o", str(host_egl)])
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args,
             "-DDIJUN_LAZY_HYBRIS_DLOPEN=1", "-DDIJUN_GLES_LAZY_HOST_EXPORT=1", "-DDIJUN_GLES_VER=2",
             "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
             str(SRC_PKG / "src/router/dijun_gles_lazy_loader.c"), "-ldl", "-lpthread", "-o", str(host_gles)])
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args,
             "-DDIJUN_LAZY_HYBRIS_DLOPEN=1", "-DDIJUN_GLES_LAZY_HOST_EXPORT=1", "-DDIJUN_GLES_VER=3",
             "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
             str(SRC_PKG / "src/router/dijun_gles_lazy_loader.c"), "-ldl", "-lpthread", "-o", str(host_gles3)])
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args, "-DDIJUN_LAZY_HYBRIS_DLOPEN=1",
             "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
             str(SRC_PKG / "src/router/dijun_vk_dual_icd.c"), "-ldl", "-lpthread", "-o", str(host_vk)])
        iso_exe = vdir / f"test_p3_isolated_gpu_{tag}"
        run(["clang", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
             str(SRC_PKG / "tests/test_p3_isolated_gpu_passthrough.c"), "-ldl", "-lpthread", "-o", str(iso_exe)])
        out = run([str(iso_exe), str(host_egl), str(host_gles), str(host_vk), str(sb_dir), str(host_hybris), str(host_hybris_testenv)], capture=True)
        assert "TEST_P3_ISOLATED_GPU_PASSTHROUGH=PASS" in out, out
        assert "test_w48_p1_isolated_gpu_vendor_hybris_load" in out, out
        assert "test_b48_prod_mirror_env_ignored" in out, out
        assert "test_u2_vk_fallback_path_nonroot_ab_and_afbc" in out, out
        return out.strip().splitlines()

    iso_norm_out = run_isolated_gpu_variant("normal", None)
    iso_asan_out = run_isolated_gpu_variant("asan", "-fsanitize=address,undefined")
    iso_tsan_out = run_isolated_gpu_variant("tsan", "-fsanitize=thread")

    # 4. 2026-12-07 targeted crash/signal/ABI/isolation 3-mode regression suite
    wgm_srcs = [
        str(SRC_PKG / "tests/test_wgm_crash_and_abi_fixes.c"),
        str(SRC_PKG / "src/loader/dijun_tcb.c"),
        str(SRC_PKG / "src/loader/dijun_bionic_loader.c"),
        str(SRC_PKG / "src/bridge/dijun_bionic_libc_bridge.c"),
        str(SRC_PKG / "src/bridge/dijun_ohos_wsi_bridge.c"),
        str(SRC_PKG / "src/bridge/dijun_aimapper_v5.c"),
        str(SRC_PKG / "src/router/dijun_gpu_router.c"),
        str(SRC_PKG / "src/router/dijun_mali_runtime.c"),
        str(SRC_PKG / "src/router/dijun_gles_dual_router.c"),
        str(SRC_PKG / "src/router/dijun_egl_dual_impl.c"),
        str(SRC_PKG / "src/router/dijun_vk_dual_icd.c"),
        str(SRC_PKG / "src/router/dijun_mali_trace.c"),
    ]

    def run_wgm_variant(tag: str, san_flag: str | None) -> list[str]:
        san_args = [san_flag] if san_flag else []
        exe = host_bin / f"test_wgm_fixes_{tag}"
        objs = []
        for idx, csrc in enumerate(wgm_srcs):
            co = host_bin / f"wgm_{tag}_{idx}.o"
            run([
                "clang", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
                "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
                "-c", csrc, "-o", str(co),
            ])
            objs.append(str(co))
        run([
            "clang", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
            *objs, "-lpthread", "-ldl", "-o", str(exe),
        ])
        out = run([str(exe)], capture=True)
        assert "TEST_WGM_CRASH_AND_ABI_FIXES=PASS" in out, out
        return out.strip().splitlines()

    wgm_norm_out = run_wgm_variant("normal", None)
    wgm_asan_out = run_wgm_variant("asan", "-fsanitize=address,undefined")
    wgm_tsan_out = run_wgm_variant("tsan", "-fsanitize=thread")

    # 5. Batch P1 / R3.1-C reverse callback trampoline & sigaltstack/sigguard 3-mode suite
    r3p1c_srcs = [
        str(SRC_PKG / "tests/test_r3p1_c_callbacks_and_sigguard.c"),
        str(SRC_PKG / "src/loader/dijun_tcb.c"),
        str(SRC_PKG / "src/loader/dijun_bionic_loader.c"),
        str(SRC_PKG / "src/bridge/dijun_bionic_libc_bridge.c"),
        str(SRC_PKG / "src/bridge/dijun_ohos_wsi_bridge.c"),
        str(SRC_PKG / "src/bridge/dijun_aimapper_v5.c"),
        str(SRC_PKG / "src/router/dijun_gpu_router.c"),
        str(SRC_PKG / "src/router/dijun_mali_runtime.c"),
        str(SRC_PKG / "src/router/dijun_gles_dual_router.c"),
        str(SRC_PKG / "src/router/dijun_egl_dual_impl.c"),
        str(SRC_PKG / "src/router/dijun_vk_dual_icd.c"),
        str(SRC_PKG / "src/router/dijun_mali_trace.c"),
    ]

    def run_r3p1c_variant(tag: str, san_flag: str | None) -> list[str]:
        san_args = [san_flag] if san_flag else []
        exe = host_bin / f"test_r3p1_c_{tag}"
        objs = []
        for idx, csrc in enumerate(r3p1c_srcs):
            co = host_bin / f"r3p1c_{tag}_{idx}.o"
            run([
                "clang", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
                "-Wall", "-Wextra",
                "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
                "-c", csrc, "-o", str(co),
            ])
            objs.append(str(co))
        run([
            "clang", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
            *objs, "-lpthread", "-ldl", "-o", str(exe),
        ])
        out = run([str(exe)], capture=True)
        assert "TEST_R3P1_C_CALLBACKS_AND_SIGGUARD=PASS" in out, out
        return out.strip().splitlines()

    r3p1c_norm_out = run_r3p1c_variant("normal", None)
    r3p1c_asan_out = run_r3p1c_variant("asan", "-fsanitize=address,undefined")
    r3p1c_tsan_out = run_r3p1c_variant("tsan", "-fsanitize=thread")

    # 6. R4P8-G2 Mali-Hybris Vulkan presentation/release-fence gate & EGL platform/32-bit ABI 3-mode suite
    g2_srcs = [
        str(SRC_PKG / "tests/test_r4p8_g2_vk_pres_fence_and_egl_abi.c"),
        str(SRC_PKG / "src/loader/dijun_tcb.c"),
        str(SRC_PKG / "src/loader/dijun_bionic_loader.c"),
        str(SRC_PKG / "src/bridge/dijun_bionic_libc_bridge.c"),
        str(SRC_PKG / "src/bridge/dijun_ohos_wsi_bridge.c"),
        str(SRC_PKG / "src/bridge/dijun_aimapper_v5.c"),
        str(SRC_PKG / "src/router/dijun_gpu_router.c"),
        str(SRC_PKG / "src/router/dijun_mali_runtime.c"),
        str(SRC_PKG / "src/router/dijun_gles_dual_router.c"),
        str(SRC_PKG / "src/router/dijun_egl_dual_impl.c"),
        str(SRC_PKG / "src/router/dijun_vk_dual_icd.c"),
        str(SRC_PKG / "src/router/dijun_mali_trace.c"),
    ]

    def run_g2_variant(tag: str, san_flag: str | None) -> list[str]:
        san_args = [san_flag] if san_flag else []
        exe = host_bin / f"test_r4p8_g2_{tag}"
        objs = []
        for idx, csrc in enumerate(g2_srcs):
            co = host_bin / f"g2_{tag}_{idx}.o"
            run([
                "clang", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
                "-Wall", "-Wextra",
                "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
                "-c", csrc, "-o", str(co),
            ])
            objs.append(str(co))
        run([
            "clang", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
            *objs, "-lpthread", "-ldl", "-o", str(exe),
        ])
        out = run([str(exe)], capture=True)
        assert "TEST_R4P8_G2_VK_PRES_FENCE_AND_EGL_ABI=PASS" in out, out
        return out.strip().splitlines()

    g2_norm_out = run_g2_variant("normal", None)
    g2_asan_out = run_g2_variant("asan", "-fsanitize=address,undefined")
    g2_tsan_out = run_g2_variant("tsan", "-fsanitize=thread")

    # 7. R4P9 G2-Next !g_use_mali (PanVK/Mesa fallback) EGL platform translation, 32-bit ABI, GPA & Fail-Closed 3-mode suite
    g2next_srcs = [
        str(SRC_PKG / "tests/test_r4p9_g2_next_panvk_fallback_egl.c"),
        str(SRC_PKG / "src/loader/dijun_tcb.c"),
        str(SRC_PKG / "src/loader/dijun_bionic_loader.c"),
        str(SRC_PKG / "src/bridge/dijun_bionic_libc_bridge.c"),
        str(SRC_PKG / "src/bridge/dijun_ohos_wsi_bridge.c"),
        str(SRC_PKG / "src/bridge/dijun_aimapper_v5.c"),
        str(SRC_PKG / "src/router/dijun_gpu_router.c"),
        str(SRC_PKG / "src/router/dijun_mali_runtime.c"),
        str(SRC_PKG / "src/router/dijun_gles_dual_router.c"),
        str(SRC_PKG / "src/router/dijun_egl_dual_impl.c"),
        str(SRC_PKG / "src/router/dijun_vk_dual_icd.c"),
        str(SRC_PKG / "src/router/dijun_mali_trace.c"),
    ]

    def run_g2next_variant(tag: str, san_flag: str | None) -> list[str]:
        san_args = [san_flag] if san_flag else []
        exe = host_bin / f"test_r4p9_g2_next_{tag}"
        objs = []
        for idx, csrc in enumerate(g2next_srcs):
            co = host_bin / f"g2next_{tag}_{idx}.o"
            run([
                "clang", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
                "-Wall", "-Wextra",
                "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
                "-c", csrc, "-o", str(co),
            ])
            objs.append(str(co))
        run([
            "clang", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
            *objs, "-lpthread", "-ldl", "-o", str(exe),
        ])
        out = run([str(exe)], capture=True)
        assert "TEST_R4P9_G2_NEXT_PANVK_FALLBACK_EGL=PASS" in out, out
        return out.strip().splitlines()

    g2next_norm_out = run_g2next_variant("normal", None)
    g2next_asan_out = run_g2next_variant("asan", "-fsanitize=address,undefined")
    g2next_tsan_out = run_g2next_variant("tsan", "-fsanitize=thread")

    # 8. P1-A1 Weather 16x16 Mali TE dev->crc_cache AHB lifetime 3-mode regression suite
    p1a1_srcs = [
        str(SRC_PKG / "tests/test_p1_a1_vk_swapchain_ahb_lifetime.c"),
        str(SRC_PKG / "src/loader/dijun_tcb.c"),
        str(SRC_PKG / "src/loader/dijun_bionic_loader.c"),
        str(SRC_PKG / "src/bridge/dijun_bionic_libc_bridge.c"),
        str(SRC_PKG / "src/bridge/dijun_ohos_wsi_bridge.c"),
        str(SRC_PKG / "src/bridge/dijun_aimapper_v5.c"),
        str(SRC_PKG / "src/router/dijun_gpu_router.c"),
        str(SRC_PKG / "src/router/dijun_mali_runtime.c"),
        str(SRC_PKG / "src/router/dijun_gles_dual_router.c"),
        str(SRC_PKG / "src/router/dijun_egl_dual_impl.c"),
        str(SRC_PKG / "src/router/dijun_vk_dual_icd.c"),
        str(SRC_PKG / "src/router/dijun_mali_trace.c"),
    ]

    def run_p1a1_variant(tag: str, san_flag: str | None) -> list[str]:
        san_args = [san_flag] if san_flag else []
        exe = host_bin / f"test_p1_a1_vk_ahb_{tag}"
        objs = []
        for idx, csrc in enumerate(p1a1_srcs):
            co = host_bin / f"p1a1_{tag}_{idx}.o"
            extra_warn = ["-Werror"] if idx == 0 else []
            run([
                "clang", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
                "-Wall", "-Wextra", *extra_warn,
                "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
                "-c", csrc, "-o", str(co),
            ])
            objs.append(str(co))
        run([
            "clang", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
            *objs, "-lpthread", "-ldl", "-o", str(exe),
        ])
        out = run([str(exe)], capture=True)
        assert "TEST_P1_A1_VK_SWAPCHAIN_AHB_LIFETIME=PASS" in out, out
        return out.strip().splitlines()

    p1a1_norm_out = run_p1a1_variant("normal", None)
    p1a1_asan_out = run_p1a1_variant("asan", "-fsanitize=address,undefined")
    p1a1_tsan_out = run_p1a1_variant("tsan", "-fsanitize=thread")

    # 9. P3-2C Dual-Engine (Mali / PanVK / ANGLE) router, security hardening, fallback & 8T TSan 3-mode suite
    p32c_dir = host_bin / "p3_2c"
    p32c_dir.mkdir(parents=True, exist_ok=True)
    mock_angle_egl_c = p32c_dir / "mock_angle_egl.c"
    mock_angle_egl_c.write_text(
        '#include <stdint.h>\n'
        'void angle_private_sentinel_sym(void) {}\n'
        'void *eglGetDisplay(void *nd) { (void)nd; return (void *)(uintptr_t)0xA461E001ULL; }\n'
        'void *eglGetPlatformDisplay(unsigned int plat, void *nd, const intptr_t *al) {\n'
        '    (void)al;\n'
        '    if (plat == 0x34e0U && nd == (void *)(uintptr_t)0xA1B2C300ULL) return (void *)(uintptr_t)0xA461E001ULL;\n'
        '    return (void *)0;\n'
        '}\n'
        'void *eglGetPlatformDisplayEXT(unsigned int plat, void *nd, const int32_t *al) {\n'
        '    (void)al;\n'
        '    if (plat == 0x34e0U && nd == (void *)(uintptr_t)0xA1B2C300ULL) return (void *)(uintptr_t)0xA461E002ULL;\n'
        '    return (void *)0;\n'
        '}\n'
        'unsigned int eglInitialize(void *d, int32_t *maj, int32_t *min) {\n'
        '    if (d != (void *)(uintptr_t)0xA461E001ULL) return 0U;\n'
        '    if (maj) *maj = 1; if (min) *min = 5; return 1U;\n'
        '}\n'
        'const char *eglQueryString(void *d, int32_t nm) {\n'
        '    (void)d; return (nm == 0x3053) ? "ANGLE (PanVK Mock)" : "EGL_OHOS_image_native_buffer";\n'
        '}\n'
        'void *eglCreateWindowSurface(void *d, void *c, void *w, const int32_t *al) {\n'
        '    (void)d; (void)c; (void)w; (void)al; return (void *)(uintptr_t)0xA4615001ULL;\n'
        '}\n'
        'void *eglGetProcAddress(const char *nm) { (void)nm; return (void *)0; }\n',
        encoding="utf-8",
    )
    mock_angle_gles_c = p32c_dir / "mock_angle_gles.c"
    mock_angle_gles_c.write_text(
        'const unsigned char *glGetString(unsigned int nm) {\n'
        '    return (nm == 0x1F01U) ? (const unsigned char *)"ANGLE PanVK GLES3.2 Mock" : (const unsigned char *)"";\n'
        '}\n'
        'void glClear(unsigned int mask) { (void)mask; }\n',
        encoding="utf-8",
    )
    mock_angle_vk_c = p32c_dir / "mock_angle_vk.c"
    mock_angle_vk_c.write_text(
        '#include <stdint.h>\n#include <string.h>\n'
        'typedef void *(*pfn_vk_void)(void);\n'
        'static int mock_vk_ci(void) { return 0x50414E56; }\n'
        'static int mock_vk_pd(void) { return 0x4D433136; }\n'
        'int32_t vk_icdNegotiateLoaderICDInterfaceVersion(uint32_t *ver) {\n'
        '    if (ver && *ver > 5U) *ver = 5U; return 0;\n'
        '}\n'
        'pfn_vk_void vk_icdGetInstanceProcAddr(void *inst, const char *nm) {\n'
        '    (void)inst;\n'
        '    if (nm && strcmp(nm, "vkCreateInstance") == 0) return (pfn_vk_void)(void *)mock_vk_ci;\n'
        '    return (pfn_vk_void)0;\n'
        '}\n'
        'pfn_vk_void vk_icdGetPhysicalDeviceProcAddr(void *inst, const char *nm) {\n'
        '    (void)inst;\n'
        '    if (nm && strcmp(nm, "vkGetPhysicalDeviceProperties") == 0) return (pfn_vk_void)(void *)mock_vk_pd;\n'
        '    return (pfn_vk_void)0;\n'
        '}\n',
        encoding="utf-8",
    )
    mock_bionic_c = p32c_dir / "mock_bionic.c"
    mock_bionic_c.write_text(
        '__attribute__((section(".rodata.bionic_tag"), used)) const char g_tag[] = "Android\\0LIBC\\0";\n'
        'void *eglGetDisplay(void *nd) { (void)nd; return (void *)0; }\n'
        'const unsigned char *glGetString(unsigned int nm) { (void)nm; return (const unsigned char *)""; }\n'
        'void *vk_icdGetInstanceProcAddr(void *i, const char *n) { (void)i; (void)n; return (void *)0; }\n',
        encoding="utf-8",
    )
    mock_broken_egl_c = p32c_dir / "mock_broken_angle_egl.c"
    mock_broken_egl_c.write_text(
        '#include <stdint.h>\n'
        'void *eglGetDisplay(void *nd) { (void)nd; return (void *)(uintptr_t)1ULL; }\n',
        encoding="utf-8",
    )
    mock_hmi_c = p32c_dir / "mock_hmi.c"
    mock_hmi_c.write_text(
        'int HMI = 0x484D49;\n'
        'void *eglGetDisplay(void *nd) { (void)nd; return (void *)0; }\n'
        'const unsigned char *glGetString(unsigned int nm) { (void)nm; return (const unsigned char *)""; }\n'
        'void *vk_icdGetInstanceProcAddr(void *i, const char *n) { (void)i; (void)n; return (void *)0; }\n',
        encoding="utf-8",
    )
    # Pad mock_bionic.c so Android\0 sits inside first 8192 bytes (matching real Bionic ELF header/note placement)
    mock_bionic_note_s = p32c_dir / "mock_bionic_note.S"
    mock_bionic_note_s.write_text(
        '.section .note.android.ident,"a",@note\n'
        '.p2align 2\n'
        '.long 8\n'
        '.long 4\n'
        '.long 1\n'
        '.asciz "Android"\n'
        '.long 35\n',
        encoding="utf-8",
    )

    # Realistic P3-2B mocks: libGLESv2_angle.so exports EGL_* + 358+ GL symbols + TLS context;
    # libEGL_angle.so implements EnsureEGLLoaded() reading ANGLE_GLESV2_LIB -> DIJUN_GLESV2_FALLBACK_PATH -> ModuleDir.
    gles_inc_txt = (build_dir / "dijun_gles_syms.inc").read_text(encoding="utf-8")
    gles_sym_names = re.findall(r'"(gl[A-Za-z0-9_]+)"', gles_inc_txt)
    real_angle_gles_lines = [
        "#define _GNU_SOURCE",
        "#include <stdint.h>",
        "#include <string.h>",
        "static _Thread_local void *g_tls_ctx = (void *)0;",
        "void angle_private_sentinel_sym(void) {}",
        "const unsigned char *glGetString(unsigned int nm) {",
        "    if (nm == 0x1F01U) {",
        '        if (g_tls_ctx == (void *)(uintptr_t)0xC07E5701ULL) return (const unsigned char *)"ANGLE_CTX_OK_SINGLE_INSTANCE";',
        '        if (g_tls_ctx == (void *)0) return (const unsigned char *)"ANGLE_CTX_NULL_SPLIT_INSTANCE";',
        '        return (const unsigned char *)"ANGLE PanVK GLES3.2 Mock";',
        "    }",
        '    return (const unsigned char *)"";',
        "}",
        "void glViewport(int x, int y, int w, int h) { (void)x; (void)y; (void)w; (void)h; }",
        "void glClear(unsigned int mask) { (void)mask; }",
        "void *EGL_GetDisplay(void *nd) { (void)nd; return (void *)(uintptr_t)0xA461E101ULL; }",
        "void *EGL_GetPlatformDisplay(unsigned int plat, void *nd, const intptr_t *al) {",
        "    (void)al;",
        "    if (plat == 0x34e0U && nd == (void *)(uintptr_t)0xA1B2C300ULL) return (void *)(uintptr_t)0xA461E101ULL;",
        "    return (void *)0;",
        "}",
        "void *EGL_GetPlatformDisplayEXT(unsigned int plat, void *nd, const int32_t *al) {",
        "    (void)al;",
        "    if (plat == 0x34e0U && nd == (void *)(uintptr_t)0xA1B2C300ULL) return (void *)(uintptr_t)0xA461E102ULL;",
        "    return (void *)0;",
        "}",
        "unsigned int EGL_Initialize(void *d, int32_t *maj, int32_t *min) {",
        "    if (d != (void *)(uintptr_t)0xA461E101ULL) return 0U;",
        "    if (maj) *maj = 1; if (min) *min = 5; return 1U;",
        "}",
        "unsigned int EGL_MakeCurrent(void *d, void *dr, void *rd, void *ctx) {",
        "    (void)d; (void)dr; (void)rd; g_tls_ctx = ctx; return 1U;",
        "}",
        'const char *EGL_QueryString(void *d, int32_t nm) { (void)d; return (nm == 0x3053) ? "ANGLE Real P3-2B Mock" : "EGL_OHOS_image_native_buffer"; }',
        "void *EGL_CreateWindowSurface(void *d, void *c, void *w, const int32_t *al) { (void)d; (void)c; (void)w; (void)al; return (void *)(uintptr_t)0xA4615101ULL; }",
        "void *EGL_GetProcAddress(const char *nm) { (void)nm; return (void *)0; }",
    ]
    for s in gles_sym_names:
        if s in ("glGetString", "glViewport", "glClear"):
            continue
        real_angle_gles_lines.append(f"void {s}(void) {{}}")
    for idx in range(600):
        real_angle_gles_lines.append(f"void angle_pad_sym_{idx}(void) {{}}")
    mock_real_angle_gles_c = p32c_dir / "mock_real_angle_gles.c"
    mock_real_angle_gles_c.write_text("\n".join(real_angle_gles_lines) + "\n", encoding="utf-8")

    mock_real_angle_egl_c = p32c_dir / "mock_real_angle_egl.c"
    mock_real_angle_egl_c.write_text(
        '#define _GNU_SOURCE\n'
        '#include <dlfcn.h>\n#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n'
        'static void *g_lib = 0;\n'
        'static void ensure_loaded(void) {\n'
        '    if (g_lib) return;\n'
        '    const char *ev = getenv("ANGLE_GLESV2_LIB");\n'
        '    if (!ev || !ev[0]) ev = getenv("DIJUN_GLESV2_FALLBACK_PATH");\n'
        '    if (ev && ev[0]) { g_lib = dlopen(ev, RTLD_NOW | RTLD_LOCAL); if (g_lib) return; }\n'
        '    Dl_info di; memset(&di, 0, sizeof(di));\n'
        '    if (dladdr((void *)ensure_loaded, &di) && di.dli_fname) {\n'
        '        char p[512]; snprintf(p, sizeof(p), "%s", di.dli_fname);\n'
        '        char *sl = strrchr(p, \'/\');\n'
        '        if (sl) { snprintf(sl + 1, sizeof(p) - (size_t)(sl + 1 - p), "libGLESv2_angle.so"); g_lib = dlopen(p, RTLD_NOW | RTLD_LOCAL); }\n'
        '    }\n'
        '}\n'
        'void *eglGetDisplay(void *nd) { ensure_loaded(); void *(*fn)(void *) = g_lib ? dlsym(g_lib, "EGL_GetDisplay") : 0; return fn ? fn(nd) : 0; }\n'
        'void *eglGetPlatformDisplay(unsigned int p, void *n, const intptr_t *a) { ensure_loaded(); void *(*fn)(unsigned int, void *, const intptr_t *) = g_lib ? dlsym(g_lib, "EGL_GetPlatformDisplay") : 0; return fn ? fn(p, n, a) : 0; }\n'
        'void *eglGetPlatformDisplayEXT(unsigned int p, void *n, const int32_t *a) { ensure_loaded(); void *(*fn)(unsigned int, void *, const int32_t *) = g_lib ? dlsym(g_lib, "EGL_GetPlatformDisplayEXT") : 0; return fn ? fn(p, n, a) : 0; }\n'
        'unsigned int eglInitialize(void *d, int32_t *mj, int32_t *mn) { ensure_loaded(); unsigned int (*fn)(void *, int32_t *, int32_t *) = g_lib ? dlsym(g_lib, "EGL_Initialize") : 0; return fn ? fn(d, mj, mn) : 0U; }\n'
        'unsigned int eglMakeCurrent(void *d, void *dr, void *rd, void *c) { ensure_loaded(); unsigned int (*fn)(void *, void *, void *, void *) = g_lib ? dlsym(g_lib, "EGL_MakeCurrent") : 0; return fn ? fn(d, dr, rd, c) : 0U; }\n'
        'const char *eglQueryString(void *d, int32_t n) { ensure_loaded(); const char *(*fn)(void *, int32_t) = g_lib ? dlsym(g_lib, "EGL_QueryString") : 0; return fn ? fn(d, n) : ""; }\n'
        'void *eglCreateWindowSurface(void *d, void *c, void *w, const int32_t *a) { ensure_loaded(); void *(*fn)(void *, void *, void *, const int32_t *) = g_lib ? dlsym(g_lib, "EGL_CreateWindowSurface") : 0; return fn ? fn(d, c, w, a) : 0; }\n'
        'void *eglGetProcAddress(const char *n) { ensure_loaded(); void *(*fn)(const char *) = g_lib ? dlsym(g_lib, "EGL_GetProcAddress") : 0; return fn ? fn(n) : 0; }\n',
        encoding="utf-8",
    )
    mock_old_mesa_c = p32c_dir / "mock_old_mesa_gles.c"
    mock_old_mesa_c.write_text(
        'const unsigned char *glGetString(unsigned int nm) { (void)nm; return (const unsigned char *)"OLD_MESA_HIJACKED"; }\n',
        encoding="utf-8",
    )
    mock_hidden_router_c = p32c_dir / "mock_hidden_gles_router.c"
    mock_hidden_router_c.write_text(
        '__attribute__((section(".rodata.hyb_marker"), used)) static const char k_m1[] = "libdijun_mali_hybris.so";\n'
        '__attribute__((section(".rodata.hyb_marker"), used)) static const char k_m2[] = "DIJUN_MALI_HYBRIS_SO_PATH";\n'
        '__attribute__((visibility("hidden"))) void *dijun_gles_ensure_slot(unsigned int idx, int ver) { (void)idx; (void)ver; return (void *)0; }\n'
        'const unsigned char *glGetString(unsigned int nm) { (void)nm; return (const unsigned char *)"RECURSIVE_TRAP"; }\n',
        encoding="utf-8",
    )
    mock_mali_pos_hybris_c = p32c_dir / "mock_mali_pos_hybris.c"
    mock_mali_pos_hybris_c.write_text(
        '#define _GNU_SOURCE\n'
        '#include "dijun_gpu_router.h"\n#include "dijun_bionic_loader.h"\n#include "dijun_ohos_wsi_bridge.h"\n'
        '#include <stdint.h>\n#include <string.h>\n'
        'static dijun_mali_runtime_t g_fake_rt = { (dijun_bionic_namespace_t *)(uintptr_t)0x1111, (dijun_bionic_dso_t *)(uintptr_t)0x2222, 1, "" };\n'
        'static void *m_gd(void *n) { (void)n; return (void *)(uintptr_t)0x0A11D001ULL; }\n'
        'static unsigned int m_init(void *d, int32_t *mj, int32_t *mn) { (void)d; if (mj) *mj = 1; if (mn) *mn = 5; return 1U; }\n'
        'static void *m_cws(void *d, void *c, void *w, const int32_t *a) { (void)d; (void)c; (void)w; (void)a; return (void *)(uintptr_t)0x0A115001ULL; }\n'
        'static void *m_gpa(const char *n) { (void)n; return 0; }\n'
        'static const char *m_qs(void *d, int32_t n) { (void)d; return (n == 0x3053) ? "MALI_POSITIVE_FALLBACK" : ""; }\n'
        'static const unsigned char *m_gl_str(unsigned int nm) { return (nm == 0x1F01U) ? (const unsigned char *)"MALI_POSITIVE_FALLBACK" : (const unsigned char *)""; }\n'
        'dijun_mali_runtime_t *dijun_mali_runtime_acquire(char *e, size_t c) { (void)e; (void)c; return &g_fake_rt; }\n'
        'void *dijun_bionic_ns_dlsym_wrapped(dijun_bionic_namespace_t *ns, dijun_bionic_dso_t *d, const char *nm) {\n'
        '    (void)ns; (void)d;\n'
        '    if (!nm) return 0;\n'
        '    if (strcmp(nm, "eglGetDisplay") == 0) return (void *)m_gd;\n'
        '    if (strcmp(nm, "eglInitialize") == 0) return (void *)m_init;\n'
        '    if (strcmp(nm, "eglCreateWindowSurface") == 0) return (void *)m_cws;\n'
        '    if (strcmp(nm, "eglGetProcAddress") == 0) return (void *)m_gpa;\n'
        '    if (strcmp(nm, "eglQueryString") == 0) return (void *)m_qs;\n'
        '    if (strcmp(nm, "glGetString") == 0) return (void *)m_gl_str;\n'
        '    return 0;\n'
        '}\n'
        'void *dijun_bionic_ns_dlsym_raw(dijun_bionic_namespace_t *ns, dijun_bionic_dso_t *d, const char *nm) { (void)ns; (void)d; (void)nm; return 0; }\n'
        'void *dijun_tramp_wrap_bionic_fn(void *fn) { return fn; }\n'
        'void *dijun_tramp_wrap_host_fn(void *fn) { return fn; }\n'
        'bionic_ANativeWindow_t *dijun_ohos_wrap_window(void *w) { return (bionic_ANativeWindow_t *)w; }\n'
        'void dijun_ohos_release_wrapped_window(bionic_ANativeWindow_t *w) { (void)w; }\n'
        'bionic_ANativeWindowBuffer_t *dijun_ohos_wrap_buffer_to_nwb(void *b) { return (bionic_ANativeWindowBuffer_t *)b; }\n'
        'void dijun_ohos_release_nwb(bionic_ANativeWindowBuffer_t *b) { (void)b; }\n',
        encoding="utf-8",
    )

    def run_p32c_variant(tag: str, san_flag: str | None) -> list[str]:
        vdir = p32c_dir / tag
        vdir.mkdir(parents=True, exist_ok=True)
        san_args = [san_flag] if san_flag else []
        a_egl = vdir / "libEGL_angle.so"
        a_gles = vdir / "libGLESv2_angle.so"
        a_vk = vdir / "libvulkan_panfrost.so"
        a_bio = vdir / "mock_bionic_mali.so"
        a_brk = vdir / "mock_broken_angle_egl.so"
        a_hmi = vdir / "mock_hmi_mali.so"
        a_real_egl = vdir / "mock_real_angle_egl.so"
        a_real_gles = vdir / "mock_real_angle_gles.so"
        a_old_mesa = vdir / "mock_old_mesa_gles.so"
        a_hid_rtr = vdir / "prod_vis_libGLESv2_arm64layout.so"
        a_mali_pos = vdir / "mock_mali_pos_hybris.so"
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args, str(mock_angle_egl_c), "-o", str(a_egl)])
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args, str(mock_angle_gles_c), "-o", str(a_gles)])
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args, str(mock_angle_vk_c), "-o", str(a_vk)])
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args, str(mock_bionic_c), str(mock_bionic_note_s), "-o", str(a_bio)])
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args, str(mock_broken_egl_c), "-o", str(a_brk)])
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args, str(mock_hmi_c), "-o", str(a_hmi)])
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args, str(mock_real_angle_egl_c), "-ldl", "-o", str(a_real_egl)])
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args, str(mock_real_angle_gles_c), "-o", str(a_real_gles)])
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args, str(mock_old_mesa_c), "-o", str(a_old_mesa)])
        run(["clang", "-shared", "-fPIC", "-O1", "-g", "-fvisibility=hidden", *san_args, str(mock_hidden_router_c), "-o", str(a_hid_rtr)])
        run(["clang", "-shared", "-fPIC", "-O1", "-g", *san_args,
             "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
             str(mock_mali_pos_hybris_c),
             str(SRC_PKG / "src/router/dijun_gpu_router.c"),
             str(SRC_PKG / "src/router/dijun_gles_dual_router.c"),
             str(SRC_PKG / "src/router/dijun_mali_trace.c"),
             "-lpthread", "-ldl", "-o", str(a_mali_pos)])

        h_dir = iso_dir / tag
        exe = vdir / f"test_p3_2c_{tag}"
        run([
            "clang", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
            str(SRC_PKG / "tests/test_p3_2c_dual_engine_router.c"),
            str(SRC_PKG / "src/router/dijun_gpu_router.c"),
            str(SRC_PKG / "src/router/dijun_mali_trace.c"),
            "-lpthread", "-ldl", "-o", str(exe),
        ])
        env_p32c = dict(DET_ENV)
        env_p32c["DIJUN_TEST_TMPDIR"] = str(vdir)
        out = run([
            str(exe),
            str(SRC_PKG / "configs/gpu_engine.conf"),
            str(h_dir / "host_libdijun_mali_hybris.so"),
            str(h_dir / "host_libEGL_dijun_dual.so"),
            str(h_dir / "host_libGLESv2_dijun_dual.so"),
            str(h_dir / "host_libGLESv3_dijun_dual.so"),
            str(h_dir / "host_libvulkan_dijun_dual.so"),
            str(a_egl), str(a_gles), str(a_vk),
            str(a_bio), str(a_brk), str(a_hmi),
            str(a_real_egl), str(a_real_gles), str(a_old_mesa), str(a_hid_rtr),
            str(a_mali_pos),
        ], env=env_p32c, capture=True)
        assert "TEST_P3_2C_DUAL_ENGINE_ROUTER=PASS" in out, out
        return out.strip().splitlines()

    p32c_norm_out = run_p32c_variant("normal", None)
    p32c_asan_out = run_p32c_variant("asan", "-fsanitize=address,undefined")
    p32c_tsan_out = run_p32c_variant("tsan", "-fsanitize=thread")

    # 10. b000044 render_service vkCreateInstance Mali /dev/mali0..9 Fail-Closed preflight 3-mode suite
    b44_preflight_srcs = [
        str(SRC_PKG / "tests/test_b44_vk_mali_devnode_preflight.c"),
        str(SRC_PKG / "src/loader/dijun_tcb.c"),
        str(SRC_PKG / "src/loader/dijun_bionic_loader.c"),
        str(SRC_PKG / "src/bridge/dijun_bionic_libc_bridge.c"),
        str(SRC_PKG / "src/bridge/dijun_ohos_wsi_bridge.c"),
        str(SRC_PKG / "src/bridge/dijun_aimapper_v5.c"),
        str(SRC_PKG / "src/router/dijun_gpu_router.c"),
        str(SRC_PKG / "src/router/dijun_mali_runtime.c"),
        str(SRC_PKG / "src/router/dijun_gles_dual_router.c"),
        str(SRC_PKG / "src/router/dijun_egl_dual_impl.c"),
        str(SRC_PKG / "src/router/dijun_vk_dual_icd.c"),
        str(SRC_PKG / "src/router/dijun_mali_trace.c"),
    ]

    def run_b44_preflight_variant(tag: str, san_flag: str | None) -> list[str]:
        san_args = [san_flag] if san_flag else []
        exe = host_bin / f"test_b44_devnode_{tag}"
        objs = []
        for idx, csrc in enumerate(b44_preflight_srcs):
            co = host_bin / f"b44_pre_{tag}_{idx}.o"
            extra_warn = ["-Werror"] if idx == 0 else []
            run([
                "clang", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
                "-Wall", "-Wextra", *extra_warn,
                "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
                "-c", csrc, "-o", str(co),
            ])
            objs.append(str(co))
        run([
            "clang", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
            *objs, "-lpthread", "-ldl", "-o", str(exe),
        ])
        h_dir = iso_dir / tag
        env_b44 = dict(DET_ENV)
        env_b44["DIJUN_TEST_TMPDIR"] = str(h_dir)
        out = run([
            str(exe),
            str(h_dir / "host_libdijun_mali_hybris.so"),
            str(h_dir / "host_libEGL_dijun_dual.so"),
            str(h_dir / "host_libGLESv2_dijun_dual.so"),
            str(h_dir / "host_libvulkan_dijun_dual.so"),
            str(h_dir / "dev_dijun_gpu_fb"),
        ], env=env_b44, capture=True)
        assert "TEST_B44_VK_MALI_DEVNODE_PREFLIGHT=PASS" in out, out
        return out.strip().splitlines()

    b44_pre_norm_out = run_b44_preflight_variant("normal", None)
    b44_pre_asan_out = run_b44_preflight_variant("asan", "-fsanitize=address,undefined")
    b44_pre_tsan_out = run_b44_preflight_variant("tsan", "-fsanitize=thread")

    # 11. Wave G2-GPU: PanVK 3-move caps policy & RTUv2 passthrough/deny guard 3-mode suite
    g2_gpu_srcs = [
        str(SRC_PKG / "tests/test_g2_gpu_overtake_rtuv2_guard.c"),
        str(SRC_PKG / "src/loader/dijun_tcb.c"),
        str(SRC_PKG / "src/loader/dijun_bionic_loader.c"),
        str(SRC_PKG / "src/bridge/dijun_bionic_libc_bridge.c"),
        str(SRC_PKG / "src/bridge/dijun_ohos_wsi_bridge.c"),
        str(SRC_PKG / "src/bridge/dijun_aimapper_v5.c"),
        str(SRC_PKG / "src/router/dijun_gpu_router.c"),
        str(SRC_PKG / "src/router/dijun_mali_runtime.c"),
        str(SRC_PKG / "src/router/dijun_gles_dual_router.c"),
        str(SRC_PKG / "src/router/dijun_egl_dual_impl.c"),
        str(SRC_PKG / "src/router/dijun_vk_dual_icd.c"),
        str(SRC_PKG / "src/router/dijun_mali_trace.c"),
    ]

    def run_g2_gpu_variant(tag: str, san_flag: str | None) -> list[str]:
        san_args = [san_flag] if san_flag else []
        exe = host_bin / f"test_g2_gpu_overtake_rtuv2_{tag}"
        objs = []
        for idx, csrc in enumerate(g2_gpu_srcs):
            co = host_bin / f"g2_gpu_{tag}_{idx}.o"
            extra_warn = ["-Werror"] if idx == 0 else []
            run([
                "clang", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
                "-Wall", "-Wextra", *extra_warn,
                "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
                "-c", csrc, "-o", str(co),
            ])
            objs.append(str(co))
        run([
            "clang", "-O1", "-g", "-rdynamic", *san_args, "-fno-omit-frame-pointer",
            *objs, "-lpthread", "-ldl", "-o", str(exe),
        ])
        out = run([str(exe)], env=DET_ENV, capture=True)
        assert "TEST_G2_GPU_OVERTAKE_RTUV2_GUARD=PASS" in out, out
        # Separate binary with ZERO HiLogPrint/OH_LOG_Print symbol (negative test + errno preservation + TSan)
        no_hilog_exe = host_bin / f"test_g2_no_hilog_{tag}"
        no_hilog_0 = host_bin / f"g2_nohilog_{tag}_0.o"
        run([
            "clang", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror", "-DDIJUN_G2_NO_HILOG_MOCK=1",
            "-I", str(SRC_PKG / "include"), "-I", str(build_dir),
            "-c", g2_gpu_srcs[0], "-o", str(no_hilog_0),
        ])
        run([
            "clang", "-O1", "-g", *san_args, "-fno-omit-frame-pointer",
            str(no_hilog_0), *objs[1:], "-lpthread", "-ldl", "-o", str(no_hilog_exe),
        ])
        nh_out = run([str(no_hilog_exe)], env=DET_ENV, capture=True)
        assert "TEST_G2_NO_HILOG_NEGATIVE=PASS" in nh_out, nh_out
        return out.strip().splitlines() + nh_out.strip().splitlines()

    g2_gpu_norm_out = run_g2_gpu_variant("normal", None)
    g2_gpu_asan_out = run_g2_gpu_variant("asan", "-fsanitize=address,undefined")
    g2_gpu_tsan_out = run_g2_gpu_variant("tsan", "-fsanitize=thread")

    return {
        "real_mali_elf_closure_asan": cl_out.strip().splitlines(),
        "hybris_bridge_suite_normal": norm_out.strip().splitlines(),
        "hybris_bridge_suite_asan": asan_out.strip().splitlines(),
        "hybris_bridge_suite_tsan": tsan_out.strip().splitlines(),
        "isolated_gpu_passthrough_normal": iso_norm_out,
        "isolated_gpu_passthrough_asan": iso_asan_out,
        "isolated_gpu_passthrough_tsan": iso_tsan_out,
        "wgm_crash_and_abi_fixes_normal": wgm_norm_out,
        "wgm_crash_and_abi_fixes_asan": wgm_asan_out,
        "wgm_crash_and_abi_fixes_tsan": wgm_tsan_out,
        "r3p1_c_callbacks_and_sigguard_normal": r3p1c_norm_out,
        "r3p1_c_callbacks_and_sigguard_asan": r3p1c_asan_out,
        "r3p1_c_callbacks_and_sigguard_tsan": r3p1c_tsan_out,
        "r4p8_g2_vk_pres_fence_and_egl_abi_normal": g2_norm_out,
        "r4p8_g2_vk_pres_fence_and_egl_abi_asan": g2_asan_out,
        "r4p8_g2_vk_pres_fence_and_egl_abi_tsan": g2_tsan_out,
        "r4p9_g2_next_panvk_fallback_egl_normal": g2next_norm_out,
        "r4p9_g2_next_panvk_fallback_egl_asan": g2next_asan_out,
        "r4p9_g2_next_panvk_fallback_egl_tsan": g2next_tsan_out,
        "p1_a1_vk_swapchain_ahb_lifetime_normal": p1a1_norm_out,
        "p1_a1_vk_swapchain_ahb_lifetime_asan": p1a1_asan_out,
        "p1_a1_vk_swapchain_ahb_lifetime_tsan": p1a1_tsan_out,
        "p3_2c_dual_engine_router_normal": p32c_norm_out,
        "p3_2c_dual_engine_router_asan": p32c_asan_out,
        "p3_2c_dual_engine_router_tsan": p32c_tsan_out,
        "b44_vk_mali_devnode_preflight_normal": b44_pre_norm_out,
        "b44_vk_mali_devnode_preflight_asan": b44_pre_asan_out,
        "b44_vk_mali_devnode_preflight_tsan": b44_pre_tsan_out,
        "g2_gpu_overtake_rtuv2_guard_normal": g2_gpu_norm_out,
        "g2_gpu_overtake_rtuv2_guard_asan": g2_gpu_asan_out,
        "g2_gpu_overtake_rtuv2_guard_tsan": g2_gpu_tsan_out,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work-dir", type=Path, required=True,
                    help="External build & output directory (keeps open-source tree pure)")
    args = ap.parse_args()

    work_dir = args.work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    out_dir = work_dir / "out"
    out_dir.mkdir(parents=True, exist_ok=True)

    tramp_s, gles_asm, donor_v2, donor_v3 = prepare_generated_sources(work_dir)
    r1 = build_round(work_dir, work_dir / "build/r1", tramp_s, gles_asm)
    r2 = build_round(work_dir, work_dir / "build/r2", tramp_s, gles_asm)

    det_matches = {}
    for k in r1:
        h1 = sha256_file(r1[k])
        h2 = sha256_file(r2[k])
        assert h1 == h2, f"Non-deterministic build for {k}: R1={h1} R2={h2}"
        det_matches[k] = h1
        dst = out_dir / k
        shutil.copy2(r1[k], dst)
        if k in ("dijun_mali_dual_probe", "dijun_mali_p2c_probe", "dijun_mali_p3_dlopen_probe"):
            os.chmod(dst, 0o755)
        else:
            os.chmod(dst, 0o644)

    out_map = {k: out_dir / k for k in r1}
    elf_rep = check_ohos_elf_gates(out_map, donor_v2, donor_v3)
    test_rep = run_host_tests(work_dir, out_dir)

    summary = {
        "deterministic_r1_eq_r2": det_matches,
        "elf_and_parity_gates": elf_rep,
        "host_tests": test_rep,
    }
    (work_dir / "build/gpu_gate_summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print("ALL_W48_GPU_WSI_GATES=PASS")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
