# AGENTS.md (PaeoniaOS/core)

## 1. Identity & Real Status
- **Repository**: `PaeoniaOS/core` - Shared userspace runtime for HarmonyOS and OpenHarmony ports.
- **Real Status**: `Host-Tested-Only` (CI and clean-container host checks only; downstream hardware bring-up is out-of-band).
- **Scope**: Tooling and source components for porting; **not** a standalone operating system, with **zero** vendor closed-source images, firmware, or proprietary binaries committed.

## 2. Directory Ownership & Key Symbols
- `early-bringup/`: `stage1-init/` (`stage1_router.c`), `usb-udc-guard/` (`test_usb_udc_guard_v2.c`).
- `sidecar-runtime/`: Bionic namespace launcher (`dijun_sidecar_init.c`), mount guards, IPC headers.
- `hybris-bridge/`: `TPIDR_EL0` dual-TLS bridge skeleton and `tools/build_and_gate_all.py`.
- `android-container/`: runtime sources, `build_keymaster3_impl.py`, viewport HAP stubs.
- `device-parts/`: `bootanimation/native-player/` (`Makefile`), `control-center/` (`build_dijun_control_hap.py`).
- `include/`, `common/`, `.paeonia-hygiene.json` (`profile: core`, enforced by `PaeoniaOS/.github`), `.github/workflows/`.

## 3. Clean-Container Verified Commands & CI Boundary
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O -B ../.github/scripts/hygiene_gate.py --root . --profile core
make -C device-parts/bootanimation/native-player CC=gcc test-cpu
```
- **CI Verifies**: hygiene, script syntax (py_compile / bash -n), bootanimation test-cpu, and usb-udc-guard host C11 tests.
- **CI Does NOT Verify**: GPU tests requiring external UOB1 packs (test-gpu), ARM64 cross-builds, or on-device runtime.

## 4. Hard Invariants
- **DCO 1.1**: Every commit requires `Signed-off-by: Name <email>` (`git commit -s`); preserve single-branch `main`.
- **License Boundary**: `Apache-2.0` (`LICENSE`, `NOTICE`). Never mix `GPL-2.0-only` code into `Apache-2.0`/`MIT` directories or vice versa.
- **Zero Blobs & Zero Private URLs**: No vendor firmware/binaries/closed-source images, no workstation paths, and no uncreated/private repository 404 URLs.
- **No Middot Punctuation**: Keep docs, comments, and templates free of middot characters (`U+00B7` and `U+30FB`).
- **Cross-Repo Doc Sync**: On push/PR changes affecting layout, CLI, or status, sync this `README.md`/`README.zh-CN.md`, `PaeoniaOS/docs`, `PaeoniaOS/PaeoniaOS` (`manifests/devices.toml`), `PaeoniaOS/devices`, and org profile READMEs.

## 5. Anti-Hallucination & Known Limits
- `make -C device-parts/bootanimation/native-player test-gpu` requires host EGL/GLES3 **and** external UOB1 packs (not bundled here).
- Full runtime cross-builds require external OHOS/NDK toolchains passed via `PAEONIA_LLVM_ROOT`, `ANDROID_NDK_HOME`, or `PAEONIA_WORKSPACE`.
- Do not invent unexported scripts, unverified commands, or synthetic device test results; cite exact paths and exit codes.

## 6. PR Discipline
- Keep PRs in **Draft** until local self-checks, DCO sign-off, and cross-repo doc updates are complete.
- Do not insert bare `@username` or `@org/team` mentions in PR text, templates, or code comments.
- Preserve Scheme 1 single-user `.github/CODEOWNERS` routing (no `@.../team-*` entries).
