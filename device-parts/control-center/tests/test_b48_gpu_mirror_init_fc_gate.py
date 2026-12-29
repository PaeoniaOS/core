#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline Fail-Closed gate for b000048-r2 /dev/dijun_gpu_conf file_contexts & init cfg."""
from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
VENDOR_GUARD_FC = BSP_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/file_contexts"
DELTA_FC = BSP_ROOT / "bsp/security-codesign/selinux-audit/cil/file_contexts.r3_day0.delta"
INIT_CFG = BSP_ROOT / "bsp/dijun-control-app/configs/init.dijun.ctrl_agent.cfg"

VENDOR_MARKER = "# [vendor/etc/selinux/targeted/contexts/file_contexts]"
SYSTEM_MARKER = "# [system/etc/selinux/targeted/contexts/file_contexts]"

SYSTEM_BASELINE_FC = "/dev(/.*)? u:object_r:dev_file:s0\n"
TARGET_CTX = "u:object_r:dijun_gpu_state_file:s0"
DEV_FALLBACK_CTX = "u:object_r:dev_file:s0"

GPU_CONF_DIR = "/dev/dijun_gpu_conf"
GPU_CONF_FILE = "/dev/dijun_gpu_conf/gpu_engine.conf"
GPU_CONF_REGEX_SPEC = "/dev/dijun_gpu_conf(/.*)?"
GPU_CONF_TMP_SAMPLE = "/dev/dijun_gpu_conf/.gpu_engine.conf.tmp.abc123"
GPU_CONF_5ST_SAMPLE = "/dev/dijun_gpu_conf/.gpu_engine.conf.5st.deadbeef"

_LIBSELINUX_META = frozenset(".^$?*+|[({])}")
_REGEX_ESC_LETTERS = frozenset("dDwWsSbBAZxupP")
_FILE_TYPE_FLAGS = frozenset({"--", "-d", "-c", "-b", "-l", "-p", "-s"})
_CONTEXT_RE = re.compile(r"^u:object_r:[A-Za-z0-9_]+:s0(?::[A-Za-z0-9_,.-]+)?$")

REQUIRED_PFD_CMDS = (
    "mkdir /dev/dijun_gpu_conf 0755 root system",
    "restorecon /dev/dijun_gpu_conf",
    "start dijun_gpu_mirror_sync",
)


def spec_has_meta_chars(spec: str) -> bool:
    """Mirror libselinux spec_hasMetaChars() with strict Fail-Closed checks."""
    if not spec:
        return True
    i = 0
    n = len(spec)
    while i < n:
        ch = spec[i]
        if ch in _LIBSELINUX_META:
            return True
        if ch == "\\":
            if i + 1 >= n:
                return True
            if spec[i + 1] in _REGEX_ESC_LETTERS:
                return True
            i += 2
            continue
        i += 1
    return False


def unescape_exact_spec(spec: str) -> str:
    """Convert an exact literal (hasMetaChars=0) file_contexts spec to its path."""
    if spec_has_meta_chars(spec):
        raise ValueError(f"spec has metacharacters (not exact literal): {spec!r}")
    out: list[str] = []
    i = 0
    n = len(spec)
    while i < n:
        ch = spec[i]
        if ch == "\\":
            out.append(spec[i + 1])
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def parse_file_contexts(text: str, label: str = "fc") -> list[tuple[str, str, bool]]:
    """Parse file_contexts lines into (spec, context, has_meta_chars)."""
    rules: list[tuple[str, str, bool]] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) == 2:
            spec, ctx = parts
        elif len(parts) == 3 and parts[1] in _FILE_TYPE_FLAGS:
            spec, ctx = parts[0], parts[2]
        else:
            raise ValueError(f"{label}:{lineno}: malformed file_contexts line: {raw!r}")
        if not _CONTEXT_RE.fullmatch(ctx):
            raise ValueError(f"{label}:{lineno}: invalid SELinux context: {ctx!r}")
        rules.append((spec, ctx, spec_has_meta_chars(spec)))
    return rules


def split_delta_sections(text: str) -> tuple[str, str]:
    """Split file_contexts.r3_day0.delta into (vendor_text, system_text)."""
    v_hits = [m.start() for m in re.finditer(re.escape(VENDOR_MARKER), text)]
    s_hits = [m.start() for m in re.finditer(re.escape(SYSTEM_MARKER), text)]
    if len(v_hits) != 1 or len(s_hits) != 1:
        raise ValueError(
            f"delta must contain exactly 1 vendor and 1 system marker (got v={len(v_hits)}, s={len(s_hits)})"
        )
    v_pos, s_pos = v_hits[0], s_hits[0]
    if v_pos < s_pos:
        vendor_txt = text[v_pos + len(VENDOR_MARKER):s_pos]
        system_txt = text[s_pos + len(SYSTEM_MARKER):]
    else:
        system_txt = text[s_pos + len(SYSTEM_MARKER):v_pos]
        vendor_txt = text[v_pos + len(VENDOR_MARKER):]
    return vendor_txt, system_txt


def _build_exact_map(
    rules: list[tuple[str, str, bool]],
    label: str,
    strict_paths: frozenset[str] = frozenset({GPU_CONF_DIR, GPU_CONF_FILE}),
) -> dict[str, str]:
    exact: dict[str, str] = {}
    for spec, ctx, has_meta in rules:
        if has_meta:
            continue
        lit = unescape_exact_spec(spec)
        if lit in exact and exact[lit] != ctx and lit in strict_paths:
            raise ValueError(
                f"{label}: conflicting exact literal for {lit!r}: {exact[lit]} vs {ctx}"
            )
        exact[lit] = ctx
    return exact


def resolve_selinux_fc(
    path: str,
    system_rules: list[tuple[str, str, bool]],
    vendor_rules: list[tuple[str, str, bool]],
) -> tuple[str, str]:
    """Simulate OHOS selinux_adapter precedence: exact literal > system regex > vendor regex."""
    sys_exact = _build_exact_map(system_rules, "system")
    ven_exact = _build_exact_map(vendor_rules, "vendor")
    if path in sys_exact and path in ven_exact and sys_exact[path] != ven_exact[path]:
        raise ValueError(
            f"conflicting exact literal across system/vendor for {path!r}: "
            f"{sys_exact[path]} vs {ven_exact[path]}"
        )
    if path in sys_exact:
        return sys_exact[path], "system:exact"
    if path in ven_exact:
        return ven_exact[path], "vendor:exact"

    for spec, ctx, has_meta in reversed(system_rules):
        if has_meta and re.fullmatch(spec, path) is not None:
            return ctx, "system:regex"
    for spec, ctx, has_meta in reversed(vendor_rules):
        if has_meta and re.fullmatch(spec, path) is not None:
            return ctx, "vendor:regex"
    raise ValueError(f"no file_contexts match for {path!r}")


def _check_no_vendor_gpu_conf_regex(
    vendor_rules: list[tuple[str, str, bool]], label: str
) -> None:
    bad = [
        spec
        for spec, _ctx, has_meta in vendor_rules
        if has_meta and GPU_CONF_DIR in spec
    ]
    if bad:
        raise ValueError(
            f"{label}: forbidden regex rule(s) under {GPU_CONF_DIR} on vendor side: {bad}"
        )


def verify_vendor_fc_rules(vendor_text: str, label: str = "vendor_fc") -> None:
    """Gate vendor file_contexts: exact literals only, zero shadowing under system /dev(/.*)?."""
    sys_base = parse_file_contexts(SYSTEM_BASELINE_FC, "system_baseline")
    ven_rules = parse_file_contexts(vendor_text, label)
    _check_no_vendor_gpu_conf_regex(ven_rules, label)

    ven_exact = _build_exact_map(ven_rules, label)
    for target in (GPU_CONF_DIR, GPU_CONF_FILE):
        if target not in ven_exact:
            raise ValueError(f"{label}: missing exact literal (hasMetaChars=0) for {target!r}")
        if ven_exact[target] != TARGET_CTX:
            raise ValueError(
                f"{label}: wrong exact context for {target!r}: {ven_exact[target]} != {TARGET_CTX}"
            )
        ctx, src = resolve_selinux_fc(target, sys_base, ven_rules)
        if ctx != TARGET_CTX or src != "vendor:exact":
            raise ValueError(
                f"{label}: {target!r} resolved to ({ctx}, {src}), expected ({TARGET_CTX}, vendor:exact)"
            )

    other_ctx, other_src = resolve_selinux_fc("/dev/dijun_gpu_conf_other", sys_base, ven_rules)
    if other_ctx != DEV_FALLBACK_CTX or other_src != "system:regex":
        raise ValueError(
            f"{label}: unrelated path shadowed: ({other_ctx}, {other_src})"
        )


def verify_delta_fc_rules(delta_text: str) -> None:
    """Gate file_contexts.r3_day0.delta across both vendor and system sections."""
    vendor_txt, system_txt = split_delta_sections(delta_text)
    verify_vendor_fc_rules(vendor_txt, "delta[vendor]")

    sys_base = parse_file_contexts(SYSTEM_BASELINE_FC, "system_baseline")
    sys_delta = parse_file_contexts(system_txt, "delta[system]")
    ven_delta = parse_file_contexts(vendor_txt, "delta[vendor]")
    sys_combined = sys_base + sys_delta

    sys_exact = _build_exact_map(sys_delta, "delta[system]")
    for target in (GPU_CONF_DIR, GPU_CONF_FILE):
        if target not in sys_exact:
            raise ValueError(f"delta[system]: missing exact literal for {target!r}")
        if sys_exact[target] != TARGET_CTX:
            raise ValueError(
                f"delta[system]: wrong exact context for {target!r}: {sys_exact[target]}"
            )

    sys_gpu_regexes = [
        (spec, ctx)
        for spec, ctx, has_meta in sys_delta
        if has_meta and spec == GPU_CONF_REGEX_SPEC
    ]
    if not sys_gpu_regexes or any(ctx != TARGET_CTX for _s, ctx in sys_gpu_regexes):
        raise ValueError(
            f"delta[system]: missing or wrong {GPU_CONF_REGEX_SPEC} -> {TARGET_CTX} (got {sys_gpu_regexes})"
        )

    for target in (GPU_CONF_DIR, GPU_CONF_FILE):
        ctx, src = resolve_selinux_fc(target, sys_combined, ven_delta)
        if ctx != TARGET_CTX or src != "system:exact":
            raise ValueError(
                f"delta: {target!r} resolved to ({ctx}, {src}), expected ({TARGET_CTX}, system:exact)"
            )

    for tmp_path in (GPU_CONF_TMP_SAMPLE, GPU_CONF_5ST_SAMPLE, f"{GPU_CONF_DIR}/any_tmp"):
        ctx, src = resolve_selinux_fc(tmp_path, sys_combined, ven_delta)
        if ctx != TARGET_CTX or src != "system:regex":
            raise ValueError(
                f"delta: temp path {tmp_path!r} resolved to ({ctx}, {src}), expected ({TARGET_CTX}, system:regex)"
            )

    for unrelated in (f"{GPU_CONF_DIR}2", "/dev/dijun_other_probe"):
        ctx, src = resolve_selinux_fc(unrelated, sys_combined, ven_delta)
        if ctx != DEV_FALLBACK_CTX or src != "system:regex":
            raise ValueError(
                f"delta: unrelated path {unrelated!r} shadowed: ({ctx}, {src})"
            )


def verify_init_ctrl_agent_cfg(cfg_text: str) -> None:
    """Gate init.dijun.ctrl_agent.cfg JSON contract, ondemand flag, and post-fs-data order."""
    doc = json.loads(cfg_text)
    if not isinstance(doc, dict):
        raise ValueError("init cfg root must be a JSON object")

    services = doc.get("services")
    if not isinstance(services, list):
        raise ValueError("init cfg missing services list")

    sync_matches = [s for s in services if isinstance(s, dict) and s.get("name") == "dijun_gpu_mirror_sync"]
    agent_matches = [s for s in services if isinstance(s, dict) and s.get("name") == "dijun_ctrl_agent"]
    if len(sync_matches) != 1:
        raise ValueError(f"expected exactly 1 dijun_gpu_mirror_sync service, got {len(sync_matches)}")
    if len(agent_matches) != 1:
        raise ValueError(f"expected exactly 1 dijun_ctrl_agent service, got {len(agent_matches)}")

    sync_svc = sync_matches[0]
    if sync_svc.get("ondemand") is not True:
        raise ValueError(f"dijun_gpu_mirror_sync ondemand must be JSON true, got {sync_svc.get('ondemand')!r}")
    if type(sync_svc.get("once")) is not int or sync_svc.get("once") != 1:
        raise ValueError(f"dijun_gpu_mirror_sync once must be 1, got {sync_svc.get('once')!r}")
    if type(sync_svc.get("sandbox")) is not int or sync_svc.get("sandbox") != 0:
        raise ValueError(f"dijun_gpu_mirror_sync sandbox must be 0, got {sync_svc.get('sandbox')!r}")
    if sync_svc.get("secon") != "u:r:dijun_ctrl_agent:s0":
        raise ValueError(f"dijun_gpu_mirror_sync secon mismatch: {sync_svc.get('secon')!r}")
    if sync_svc.get("path") != ["/vendor/bin/dijun_ctrl_agent", "--sync-gpu-mirror"]:
        raise ValueError(f"dijun_gpu_mirror_sync path mismatch: {sync_svc.get('path')!r}")
    if sync_svc.get("uid") != "root" or sync_svc.get("gid") != ["system", "root", "user_data_rw"]:
        raise ValueError("dijun_gpu_mirror_sync uid/gid drift")
    if sync_svc.get("caps") != []:
        raise ValueError(f"dijun_gpu_mirror_sync caps must be [], got {sync_svc.get('caps')!r}")

    agent_svc = agent_matches[0]
    if agent_svc.get("ondemand") is not True or type(agent_svc.get("once")) is not int or agent_svc.get("once") != 0:
        raise ValueError("dijun_ctrl_agent main service ondemand/once drift")
    if type(agent_svc.get("sandbox")) is not int or agent_svc.get("sandbox") != 0:
        raise ValueError("dijun_ctrl_agent main service sandbox drift")
    if agent_svc.get("secon") != "u:r:dijun_ctrl_agent:s0":
        raise ValueError("dijun_ctrl_agent main service secon drift")

    jobs = doc.get("jobs")
    if not isinstance(jobs, list):
        raise ValueError("init cfg missing jobs list")
    pfd_jobs = [j for j in jobs if isinstance(j, dict) and j.get("name") == "post-fs-data"]
    if len(pfd_jobs) != 1:
        raise ValueError(f"expected exactly 1 post-fs-data job, got {len(pfd_jobs)}")
    cmds = pfd_jobs[0].get("cmds")
    if not isinstance(cmds, list) or not all(isinstance(c, str) for c in cmds):
        raise ValueError("post-fs-data cmds must be a list of strings")

    indices: list[int] = []
    for req in REQUIRED_PFD_CMDS:
        hits = [idx for idx, cmd in enumerate(cmds) if cmd == req]
        if len(hits) != 1:
            raise ValueError(f"post-fs-data command {req!r} expected once, got {len(hits)}")
        indices.append(hits[0])
    if not (indices[0] < indices[1] < indices[2]):
        raise ValueError(f"post-fs-data ordering broken for {REQUIRED_PFD_CMDS}: indices={indices}")
    sock_hits = [idx for idx, cmd in enumerate(cmds) if cmd == "restorecon /dev/unix/socket/dijun_ctrl_agent"]
    if len(sock_hits) != 1 or sock_hits[0] <= indices[2]:
        raise ValueError("restorecon /dev/unix/socket/dijun_ctrl_agent must remain after start dijun_gpu_mirror_sync")


class TestB48GpuMirrorInitFcGate(unittest.TestCase):
    def test_01_spec_has_meta_chars_matches_libselinux(self) -> None:
        for exact in (
            "/dev/dijun_gpu_conf",
            r"/dev/dijun_gpu_conf/gpu_engine\.conf",
            r"/dev/unix/socket/dijun/\.dijun_rild\.ready",
            r"/data/vendor/dijun/a\-b\\c",
        ):
            self.assertFalse(spec_has_meta_chars(exact), exact)
        self.assertEqual(
            unescape_exact_spec(r"/dev/dijun_gpu_conf/gpu_engine\.conf"),
            GPU_CONF_FILE,
        )
        for meta in (
            "",
            "/dev/dijun_gpu_conf/gpu_engine.conf",
            "/dev/dijun_gpu_conf(/.*)?",
            "/dev/dijun_gpu_conf/a*b",
            "/dev/dijun_gpu_conf/a+b",
            "/dev/dijun_gpu_conf/[ab]",
            "/dev/dijun_gpu_conf/{1,2}",
            "/dev/dijun_gpu_conf/a|b",
            "/dev/dijun_gpu_conf/^a",
            "/dev/dijun_gpu_conf/a$",
            "/dev/dijun_gpu_conf/trailing\\",
            r"/dev/dijun_gpu_conf/\d+",
            r"/dev/dijun_gpu_conf/unmatched)",
        ):
            self.assertTrue(spec_has_meta_chars(meta), meta)

    def test_02_vendor_guard_fc_positive(self) -> None:
        vendor_txt = VENDOR_GUARD_FC.read_text(encoding="utf-8")
        verify_vendor_fc_rules(vendor_txt, str(VENDOR_GUARD_FC.name))

    def test_03_delta_fc_positive_both_sections(self) -> None:
        delta_txt = DELTA_FC.read_text(encoding="utf-8")
        verify_delta_fc_rules(delta_txt)

    def test_04_init_cfg_positive_contract(self) -> None:
        cfg_txt = INIT_CFG.read_text(encoding="utf-8")
        verify_init_ctrl_agent_cfg(cfg_txt)

    def test_05_vendor_only_temp_gap_closed_by_system_regex(self) -> None:
        sys_base = parse_file_contexts(SYSTEM_BASELINE_FC, "system_baseline")
        ven_guard = parse_file_contexts(VENDOR_GUARD_FC.read_text(encoding="utf-8"), "vendor_guard")
        self.assertEqual(resolve_selinux_fc(GPU_CONF_DIR, sys_base, ven_guard), (TARGET_CTX, "vendor:exact"))
        self.assertEqual(resolve_selinux_fc(GPU_CONF_FILE, sys_base, ven_guard), (TARGET_CTX, "vendor:exact"))
        self.assertEqual(
            resolve_selinux_fc(GPU_CONF_TMP_SAMPLE, sys_base, ven_guard),
            (DEV_FALLBACK_CTX, "system:regex"),
        )
        _v_txt, s_txt = split_delta_sections(DELTA_FC.read_text(encoding="utf-8"))
        sys_full = sys_base + parse_file_contexts(s_txt, "delta[system]")
        self.assertEqual(
            resolve_selinux_fc(GPU_CONF_TMP_SAMPLE, sys_full, ven_guard),
            (TARGET_CTX, "system:regex"),
        )
        self.assertEqual(
            resolve_selinux_fc(GPU_CONF_5ST_SAMPLE, sys_full, ven_guard),
            (TARGET_CTX, "system:regex"),
        )

    def test_06_neg_b48_vendor_regex_shadowed_by_system_dev(self) -> None:
        sys_base = parse_file_contexts(SYSTEM_BASELINE_FC, "system_baseline")
        regressed_vendor_txt = f"{GPU_CONF_REGEX_SPEC} {TARGET_CTX}\n"
        regressed_vendor_rules = parse_file_contexts(regressed_vendor_txt, "regressed_vendor")
        self.assertEqual(
            resolve_selinux_fc(GPU_CONF_DIR, sys_base, regressed_vendor_rules),
            (DEV_FALLBACK_CTX, "system:regex"),
        )
        self.assertEqual(
            resolve_selinux_fc(GPU_CONF_FILE, sys_base, regressed_vendor_rules),
            (DEV_FALLBACK_CTX, "system:regex"),
        )
        with self.assertRaises(ValueError):
            verify_vendor_fc_rules(regressed_vendor_txt, "regressed_vendor")

        bad_delta = f"{VENDOR_MARKER}\n{regressed_vendor_txt}{SYSTEM_MARKER}\n{GPU_CONF_REGEX_SPEC} {TARGET_CTX}\n"
        with self.assertRaises(ValueError):
            verify_delta_fc_rules(bad_delta)

    def test_07_neg_unescaped_dot_rejected_as_metachar(self) -> None:
        unescaped_vendor = (
            f"{GPU_CONF_DIR} {TARGET_CTX}\n"
            f"{GPU_CONF_FILE} {TARGET_CTX}\n"
        )
        self.assertTrue(spec_has_meta_chars(GPU_CONF_FILE))
        with self.assertRaises(ValueError):
            unescape_exact_spec(GPU_CONF_FILE)
        with self.assertRaises(ValueError):
            verify_vendor_fc_rules(unescaped_vendor, "unescaped_vendor")

        delta_txt = DELTA_FC.read_text(encoding="utf-8")
        bad_delta_v = delta_txt.replace(r"/dev/dijun_gpu_conf/gpu_engine\.conf", GPU_CONF_FILE, 1)
        self.assertNotEqual(bad_delta_v, delta_txt)
        with self.assertRaises(ValueError):
            verify_delta_fc_rules(bad_delta_v)

    def test_08_neg_missing_system_regex_in_delta_rejected(self) -> None:
        delta_txt = DELTA_FC.read_text(encoding="utf-8")
        bad_delta = delta_txt.replace(
            f"{GPU_CONF_REGEX_SPEC}                               {TARGET_CTX}\n",
            "",
        )
        self.assertNotEqual(bad_delta, delta_txt)
        with self.assertRaises(ValueError):
            verify_delta_fc_rules(bad_delta)

    def test_09_neg_wrong_context_and_conflict_rejected(self) -> None:
        vendor_txt = VENDOR_GUARD_FC.read_text(encoding="utf-8")
        bad_ctx_vendor = vendor_txt.replace(
            f"{GPU_CONF_DIR}                                              {TARGET_CTX}",
            f"{GPU_CONF_DIR}                                              u:object_r:dijun_sidecar_data_file:s0",
        )
        self.assertNotEqual(bad_ctx_vendor, vendor_txt)
        with self.assertRaises(ValueError):
            verify_vendor_fc_rules(bad_ctx_vendor, "bad_ctx_vendor")

        sys_conflict = parse_file_contexts(f"{GPU_CONF_DIR} {DEV_FALLBACK_CTX}\n", "sys")
        ven_ok = parse_file_contexts(f"{GPU_CONF_DIR} {TARGET_CTX}\n", "ven")
        with self.assertRaises(ValueError):
            resolve_selinux_fc(GPU_CONF_DIR, sys_conflict, ven_ok)

    def test_10_neg_vendor_delta_regex_forbidden_even_with_literals(self) -> None:
        delta_txt = DELTA_FC.read_text(encoding="utf-8")
        bad_delta = delta_txt.replace(
            f"{VENDOR_MARKER}\n",
            f"{VENDOR_MARKER}\n{GPU_CONF_REGEX_SPEC} {TARGET_CTX}\n",
            1,
        )
        self.assertNotEqual(bad_delta, delta_txt)
        with self.assertRaises(ValueError):
            verify_delta_fc_rules(bad_delta)

    def test_11_neg_init_cfg_ondemand_false_and_order_scrambled(self) -> None:
        base_doc = json.loads(INIT_CFG.read_text(encoding="utf-8"))

        # ondemand: false (exact b000048 double-launch regression)
        bad_ondemand = json.loads(json.dumps(base_doc))
        for svc in bad_ondemand["services"]:
            if svc["name"] == "dijun_gpu_mirror_sync":
                svc["ondemand"] = False
        with self.assertRaises(ValueError):
            verify_init_ctrl_agent_cfg(json.dumps(bad_ondemand))

        # ondemand: 1 (non-bool truthy value)
        bad_ondemand_int = json.loads(json.dumps(base_doc))
        for svc in bad_ondemand_int["services"]:
            if svc["name"] == "dijun_gpu_mirror_sync":
                svc["ondemand"] = 1
        with self.assertRaises(ValueError):
            verify_init_ctrl_agent_cfg(json.dumps(bad_ondemand_int))

        # restorecon before mkdir
        bad_order_1 = json.loads(json.dumps(base_doc))
        cmds_1 = bad_order_1["jobs"][0]["cmds"]
        i_m = cmds_1.index(REQUIRED_PFD_CMDS[0])
        i_r = cmds_1.index(REQUIRED_PFD_CMDS[1])
        cmds_1[i_m], cmds_1[i_r] = cmds_1[i_r], cmds_1[i_m]
        with self.assertRaises(ValueError):
            verify_init_ctrl_agent_cfg(json.dumps(bad_order_1))

        # start before restorecon
        bad_order_2 = json.loads(json.dumps(base_doc))
        cmds_2 = bad_order_2["jobs"][0]["cmds"]
        i_r2 = cmds_2.index(REQUIRED_PFD_CMDS[1])
        i_s2 = cmds_2.index(REQUIRED_PFD_CMDS[2])
        cmds_2[i_r2], cmds_2[i_s2] = cmds_2[i_s2], cmds_2[i_r2]
        with self.assertRaises(ValueError):
            verify_init_ctrl_agent_cfg(json.dumps(bad_order_2))

        # invalid JSON
        with self.assertRaises(json.JSONDecodeError):
            verify_init_ctrl_agent_cfg("{bad-json")

    def test_12_neg_malformed_fc_line_rejected(self) -> None:
        with self.assertRaises(ValueError):
            parse_file_contexts("/dev/dijun_gpu_conf\n", "malformed")
        with self.assertRaises(ValueError):
            parse_file_contexts("/dev/dijun_gpu_conf not_a_context\n", "bad_ctx")


if __name__ == "__main__":
    unittest.main(verbosity=2)
